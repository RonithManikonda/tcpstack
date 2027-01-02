// The stack itself: one host with one Ethernet interface.
//
// It does no I/O and reads no clock. Whoever drives it does four things:
//
//     stack.receive(frame, now);          // for each frame that arrives
//     stack.poll(now);                    // when next_deadline() has come
//     while (auto f = stack.next_frame()) device.transmit(*f);  // after any call
//     sleep until stack.next_deadline(), or until a frame arrives
//
// `now` must never go backwards from one call to the next.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <vector>

#include "tcpstack/address.hpp"
#include "tcpstack/arp.hpp"
#include "tcpstack/ethernet.hpp"
#include "tcpstack/icmp.hpp"
#include "tcpstack/ipv4.hpp"
#include "tcpstack/net_device.hpp"
#include "tcpstack/rate_limiter.hpp"
#include "tcpstack/tcp.hpp"
#include "tcpstack/time.hpp"
#include "tcpstack/udp.hpp"

namespace tcpstack {

struct StackConfig {
    MacAddress mac{};
    Ipv4Address ip{};
    // The netmask, as the number of leading one bits: 24 is 255.255.255.0.
    // Written this way, a mask with holes in it can't be expressed.
    std::uint8_t prefix_length = 24;
    // Where packets for other networks go. 0.0.0.0 means there is no gateway.
    Ipv4Address gateway{};
    // The largest IP packet the interface sends.
    std::size_t mtu = NetDevice::kDefaultMtu;
    // Frames waiting for next_frame(). When full, new ones are dropped.
    std::size_t transmit_limit = 256;
    ArpCacheConfig arp{};
    // ICMP errors: this many at once, then one per interval. Without a limit, a
    // flood of bad packets would have us send a flood of our own, perhaps to a
    // victim whose address was forged as the source.
    std::uint32_t icmp_error_burst = 10;
    Duration icmp_error_interval = std::chrono::milliseconds(100);
    // Pings waiting for an answer, and answers waiting for next_ping_reply().
    // When full, the oldest is forgotten.
    std::size_t max_pings = 32;
    UdpConfig udp{};
    TcpConfig tcp{};
};

// What became of a packet the stack was asked to send.
enum class SendResult : std::uint8_t {
    ok,         // sent, or waiting for its next hop's MAC address
    too_big,    // larger than the MTU. The stack doesn't send fragments.
    no_route,   // no next hop, or not an address this host can send to
    no_buffer,  // the transmit queue or the ARP waiting room is full
    bad_port,   // sent from a UDP port that isn't bound, or to port 0
};

// An answer to send_ping.
struct PingReply {
    Ipv4Address source;
    std::uint16_t identifier = 0;
    std::uint16_t sequence = 0;
    Duration round_trip{};
    std::vector<std::uint8_t> data;  // as it came back; should be what was sent
};

// What came and went, and why anything was thrown away. A received frame is
// counted under at most one reason.
struct StackStats {
    std::uint64_t frames_received = 0;
    std::uint64_t frames_sent = 0;       // put in the transmit queue
    std::uint64_t packets_received = 0;  // IPv4 packets that passed every check

    std::uint64_t bad_ethernet = 0;       // cut short, or a group address as source
    std::uint64_t not_our_mac = 0;
    std::uint64_t unknown_ethertype = 0;
    std::uint64_t bad_arp = 0;
    std::uint64_t arp_conflicts = 0;      // another host claims our IP address
    Ipv4DropCounts bad_ipv4;
    std::uint64_t bad_source = 0;         // an address no single remote host can have
    std::uint64_t not_our_ip = 0;
    std::uint64_t unknown_protocol = 0;
    std::uint64_t bad_icmp = 0;
    std::uint64_t ignored_icmp = 0;       // a type or code with no use here
    std::uint64_t echo_requests = 0;      // received, and answered if there was room
    std::uint64_t unmatched_pings = 0;    // answers to no ping still waiting
    std::uint64_t unreachables_received = 0;
    std::uint64_t bad_udp = 0;
    std::uint64_t udp_no_port = 0;
    std::uint64_t udp_queue_full = 0;     // the application isn't reading fast enough
    std::uint64_t bad_tcp = 0;
    std::uint64_t tcp_no_match = 0;       // for no connection and no listener
    std::uint64_t tcp_ignored = 0;        // broadcast, or nothing handles it yet
    std::uint64_t tcp_resets_sent = 0;
    std::uint64_t icmp_errors_sent = 0;
    std::uint64_t icmp_errors_limited = 0;  // not sent, because of the rate limit
    std::uint64_t transmit_queue_full = 0;  // frames of our own
};

class Stack {
public:
    // Throws std::invalid_argument if the config can't describe a host: a MAC or
    // IP address that isn't a single host's, a prefix over 32, a gateway outside
    // the subnet, an MTU outside 68 to 65535 (68 is RFC 791's minimum), or an ARP
    // interval that isn't positive. Nothing after construction throws on account
    // of what the network sends.
    explicit Stack(const StackConfig& config);

    const StackConfig& config() const { return config_; }

    // Takes one Ethernet frame. Whatever is wrong with it, the worst that
    // happens is that it is dropped and counted.
    void receive(std::span<const std::uint8_t> frame, Instant now);

    // Does whatever is due by `now`. Calling it early or late is harmless.
    // Afterwards next_deadline() is later than `now`.
    void poll(Instant now);

    // When poll next has something to do; nullopt if only a frame or a call can
    // cause anything. It can change with every other call.
    std::optional<Instant> next_deadline() const;

    // The next frame to put on the wire, oldest first.
    std::optional<Frame> next_frame();

    // Sends one packet from this host. If the next hop's MAC address isn't known
    // it waits for ARP, and `ok` says nothing about whether that succeeds.
    SendResult send_ipv4(Ipv4Address destination, IpProtocol protocol,
                         std::span<const std::uint8_t> payload, Instant now);

    // Sends an ICMP echo request. `identifier` tells separate users of ping apart
    // and `sequence` one ping from the next. Using a pair again for the same
    // destination forgets the earlier ping. A broadcast address is no_route.
    SendResult send_ping(Ipv4Address destination, std::uint16_t identifier, std::uint16_t sequence,
                         std::span<const std::uint8_t> data, Instant now);
    // The next answer, in order of arrival. A ping that gets none leaves no trace:
    // how long to wait is up to the caller.
    std::optional<PingReply> next_ping_reply();

    // Opens a UDP port and returns its number. With port 0 the stack picks a free
    // one. nullopt if the port is taken or too many are open.
    std::optional<std::uint16_t> udp_bind(std::uint16_t port) { return udp_.bind(port); }
    // Closes it, dropping any datagrams not read yet.
    bool udp_close(std::uint16_t port) { return udp_.close(port); }

    // Sends one datagram from a bound port. It has to fit in one packet: MTU - 28
    // bytes. A broadcast address is allowed.
    SendResult udp_send_to(std::uint16_t port, Ipv4Address destination,
                           std::uint16_t destination_port, std::span<const std::uint8_t> data,
                           Instant now);
    // The oldest datagram waiting on a bound port.
    std::optional<UdpDatagram> udp_receive_from(std::uint16_t port) { return udp_.receive(port); }
    // The latest "destination unreachable" about something sent from this port, once.
    // Anyone can forge one, so it is a reason to stop waiting, not proof.
    std::optional<UdpUnreachable> udp_take_error(std::uint16_t port) {
        return udp_.take_error(port);
    }

    // Starts listening on a TCP port. False if it is 0 or taken, or there are too
    // many. Connections can't be accepted yet: a SYN to the port goes unanswered.
    bool tcp_listen(std::uint16_t port) { return tcp_.listen(port); }
    bool tcp_close_listener(std::uint16_t port) { return tcp_.close_listener(port); }

    const StackStats& stats() const { return stats_; }
    const ArpCache& arp_cache() const { return arp_; }

private:
    void receive_arp(std::span<const std::uint8_t> payload, Instant now);
    void receive_ipv4(const EthernetFrame& frame, Instant now);
    // `to_us` is false for a packet that was broadcast.
    void receive_icmp(const Ipv4Packet& packet, bool to_us, Instant now);
    void receive_echo_reply(Ipv4Address source, const IcmpMessage& message, Instant now);

    void receive_unreachable(const IcmpMessage& message);
    // `raw` is the whole IPv4 packet, for quoting in an ICMP error.
    void receive_udp(const Ipv4Packet& packet, bool to_us, std::span<const std::uint8_t> raw,
                     Instant now);

    void receive_tcp(const Ipv4Packet& packet, bool to_us, Instant now);
    // Answers a segment that is not wanted, unless it is a reset.
    void send_reset(Ipv4Address destination, const TcpSegment& segment, Instant now);

    // Tells the sender of `raw`, a whole IPv4 packet that was addressed to this
    // host alone, that nothing here takes it.
    void send_unreachable(UnreachableCode code, Ipv4Address source,
                          std::span<const std::uint8_t> raw, Instant now);
    SendResult send_icmp(Ipv4Address destination, const IcmpMessage& message, Instant now);

    // On this interface's own subnet, so reachable without the gateway.
    bool on_link(Ipv4Address ip) const;
    // The limited broadcast address, or this subnet's.
    bool is_broadcast(Ipv4Address ip) const;
    // Whether `ip` can be the address of one host other than this one.
    bool is_other_host(Ipv4Address ip) const;

    bool transmit(MacAddress destination, EtherType type, std::span<const std::uint8_t> payload);
    void send_arp_request(Ipv4Address ip);
    void send_released(MacAddress mac, const std::vector<ArpCache::Packet>& packets);

    struct SentPing {
        Ipv4Address destination;
        std::uint16_t identifier;
        std::uint16_t sequence;
        Instant sent;
    };

    StackConfig config_;
    std::uint32_t netmask_;
    ArpCache arp_;
    std::deque<Frame> transmit_queue_;
    std::uint16_t next_identification_ = 0;
    RateLimiter icmp_errors_;
    std::deque<SentPing> pings_;
    std::deque<PingReply> ping_replies_;
    UdpPorts udp_;
    TcpTable tcp_;
    StackStats stats_;
};

}  // namespace tcpstack
