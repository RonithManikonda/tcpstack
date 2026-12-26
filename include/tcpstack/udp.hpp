// UDP (RFC 768): the datagram format, and the ports datagrams are delivered to.
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <vector>

#include "tcpstack/address.hpp"
#include "tcpstack/bytes.hpp"

namespace tcpstack {

struct UdpPacket {
    static constexpr std::size_t kHeaderSize = 8;

    std::uint16_t source_port = 0;  // 0 if the sender expects no answer
    std::uint16_t destination_port = 0;
    std::span<const std::uint8_t> payload;  // a view into the parsed buffer
};

enum class UdpError : std::uint8_t {
    none,
    truncated,  // shorter than the header or than its length field says
    length,     // a length field below 8
    checksum,
};

struct UdpParseResult {
    UdpError error = UdpError::none;
    UdpPacket packet;  // only meaningful if error is none

    explicit operator bool() const { return error == UdpError::none; }
};

// `data` is the IPv4 payload. Bytes after the UDP length are ignored. A checksum
// field of 0 means the sender didn't compute one, and is accepted.
UdpParseResult parse_udp(std::span<const std::uint8_t> data, Ipv4Address source,
                         Ipv4Address destination);

// Writes the header and payload, always with a checksum. Fails `out` if the
// length doesn't fit in 16 bits.
void write_udp(Writer& out, const UdpPacket& packet, Ipv4Address source, Ipv4Address destination);

// A received datagram, as the application gets it.
struct UdpDatagram {
    Ipv4Address source;
    std::uint16_t source_port = 0;
    Ipv4Address destination;  // tells a broadcast from one sent to this host alone
    std::vector<std::uint8_t> data;
};

// Word from the network that an earlier datagram could not be delivered.
struct UdpUnreachable {
    Ipv4Address destination;
    std::uint16_t destination_port = 0;
    std::uint8_t code = 0;  // of the ICMP message; see UnreachableCode

    bool operator==(const UdpUnreachable&) const = default;
};

struct UdpConfig {
    std::size_t max_ports = 64;
    // Datagrams waiting on each port. UDP has no flow control, so when the
    // application falls behind, new ones are dropped.
    std::size_t max_queued = 64;
};

// The table of bound ports and what is waiting on each. It knows nothing about
// packets; the Stack puts it together with IP.
class UdpPorts {
public:
    // RFC 6335 §6: the range that is never assigned to a service.
    static constexpr std::uint16_t kFirstDynamicPort = 49152;

    explicit UdpPorts(const UdpConfig& config = {}) : config_(config) {}

    // Opens `port`, or a free dynamic one if it is 0, and returns its number.
    // nullopt if it is taken or there are too many already.
    std::optional<std::uint16_t> bind(std::uint16_t port);
    // Drops whatever is still waiting. False if the port wasn't bound.
    bool close(std::uint16_t port) { return ports_.erase(port) > 0; }
    bool is_bound(std::uint16_t port) const { return ports_.contains(port); }

    enum class Delivery { ok, no_port, queue_full };
    Delivery deliver(std::uint16_t port, UdpDatagram datagram);
    // The oldest datagram waiting on `port`.
    std::optional<UdpDatagram> receive(std::uint16_t port);

    // Only the latest error is kept: they are hints, and a sender that never
    // looks must not make them pile up. False if the port isn't bound.
    bool set_error(std::uint16_t port, const UdpUnreachable& error);
    // The error, if there has been one since the last call.
    std::optional<UdpUnreachable> take_error(std::uint16_t port);

private:
    struct Port {
        std::deque<UdpDatagram> queue;
        std::optional<UdpUnreachable> error;
    };

    UdpConfig config_;
    std::map<std::uint16_t, Port> ports_;
    std::uint16_t next_dynamic_ = kFirstDynamicPort;
};

}  // namespace tcpstack
