// ARP for IPv4 over Ethernet (RFC 826), and the cache that maps neighbours' IPv4
// addresses to their MAC addresses.
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

#include "tcpstack/address.hpp"
#include "tcpstack/bytes.hpp"
#include "tcpstack/time.hpp"

namespace tcpstack {

enum class ArpOperation : std::uint16_t {
    request = 1,
    reply = 2,
};

// Only the Ethernet/IPv4 form. The hardware and protocol type and length fields
// are implied: write_arp fills them in and parse_arp insists on them.
struct ArpPacket {
    static constexpr std::size_t kSize = 28;

    ArpOperation operation{};
    MacAddress sender_mac;
    Ipv4Address sender_ip;
    MacAddress target_mac;  // ignored in a request, and usually zero
    Ipv4Address target_ip;

    bool operator==(const ArpPacket&) const = default;
};

// Returns nullopt for a short packet, a hardware type other than Ethernet, a
// protocol type other than IPv4, wrong address lengths, or an operation other
// than request or reply. Bytes after the first 28 are Ethernet padding and are
// ignored.
std::optional<ArpPacket> parse_arp(std::span<const std::uint8_t> packet);

void write_arp(Writer& out, const ArpPacket& packet);

// What the cache keeps, and for how long. Every limit is a hard bound.
struct ArpCacheConfig {
    // Resolved entries. When full, the entry closest to expiry makes room,
    // or the lowest address if several expire together.
    std::size_t capacity = 64;
    // How long an answer is trusted. RFC 1122 §2.3.2.1 asks for a timeout so a
    // neighbour that changed its MAC is eventually noticed; it gives no number.
    Duration lifetime = std::chrono::seconds(60);

    // Addresses being resolved at once, and packets held per address.
    std::size_t max_pending_addresses = 16;
    std::size_t max_packets_per_address = 4;
    // How often to repeat an unanswered request. RFC 1122 §2.3.2.1 recommends at
    // most one per second per destination.
    Duration request_interval = std::chrono::seconds(1);
    // After this long without an answer, the held packets are dropped.
    Duration resolve_timeout = std::chrono::seconds(3);
};

struct ArpCacheStats {
    std::uint64_t evicted = 0;            // resolved entries pushed out by a full cache
    std::uint64_t pending_overflow = 0;   // held packets dropped because a limit was hit
    std::uint64_t pending_timed_out = 0;  // held packets dropped because no answer came
};

// The table only. Deciding when to send a request or learn from a received
// packet is the stack's job; the cache just remembers. It never reads a clock:
// every call that depends on time takes `now`.
class ArpCache {
public:
    using Packet = std::vector<std::uint8_t>;

    explicit ArpCache(ArpCacheConfig config = {}) : config_(config) {}

    // The MAC for `ip` if it is known and has not expired.
    std::optional<MacAddress> lookup(Ipv4Address ip, Instant now) const;

    // Records an answer, replacing any older one, and hands back the packets that
    // were waiting for it, oldest first.
    std::vector<Packet> insert(Ipv4Address ip, MacAddress mac, Instant now);

    // RFC 826's merge step: a packet from a neighbour we already know updates
    // that entry, but doesn't add one. Returns whether an entry was updated, and
    // like insert releases anything that was waiting.
    bool refresh(Ipv4Address ip, MacAddress mac, Instant now, std::vector<Packet>& released);

    enum class HoldResult {
        first,   // nothing was waiting for this address: send an ARP request
        queued,  // a request is already out
        dropped, // too many addresses are being resolved already
    };

    // Keeps a copy of `packet` until `ip` resolves. If this address already has
    // the maximum number of packets waiting, the oldest is dropped: RFC 1122
    // §2.3.2.2 asks to keep at least the latest one.
    HoldResult hold(Ipv4Address ip, std::span<const std::uint8_t> packet, Instant now);

    // Whether packets are waiting for this address, so an answer is expected.
    bool resolving(Ipv4Address ip) const { return pending_.contains(ip); }

    // Addresses whose last request has gone unanswered for request_interval, in
    // ascending order. Counts as asking again: the caller sends the requests.
    // Call expire first, or an address that has run out of time is asked for
    // once more.
    std::vector<Ipv4Address> take_repeats(Instant now);

    // When expire or take_repeats next has something to do about an unanswered
    // address, or nullopt if none is waiting. Expired entries don't count: lookup
    // ignores them, so nothing has to happen on time.
    std::optional<Instant> next_deadline() const;

    // Removes expired entries and gives up on resolutions that timed out.
    // Lookups already ignore expired entries; this frees their memory.
    void expire(Instant now);

    std::size_t size() const { return entries_.size(); }
    std::size_t pending_addresses() const { return pending_.size(); }
    const ArpCacheStats& stats() const { return stats_; }

private:
    struct Entry {
        MacAddress mac;
        Instant expires;
    };
    struct Pending {
        Instant started;
        Instant last_request;
        std::deque<Packet> packets;
    };

    void store(Ipv4Address ip, MacAddress mac, Instant now);
    std::vector<Packet> release(Ipv4Address ip);

    ArpCacheConfig config_;
    // Linear scans over these are fine at the sizes ARP needs (tens of entries).
    std::unordered_map<Ipv4Address, Entry> entries_;
    std::unordered_map<Ipv4Address, Pending> pending_;
    ArpCacheStats stats_;
};

}  // namespace tcpstack
