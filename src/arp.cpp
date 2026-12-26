#include "tcpstack/arp.hpp"

#include <algorithm>
#include <iterator>
#include <utility>

namespace tcpstack {
namespace {

// RFC 826 field values for IPv4 over Ethernet.
constexpr std::uint16_t kHardwareEthernet = 1;
constexpr std::uint16_t kProtocolIpv4 = 0x0800;
constexpr std::uint8_t kMacLength = 6;
constexpr std::uint8_t kIpv4Length = 4;

}  // namespace

std::optional<ArpPacket> parse_arp(std::span<const std::uint8_t> packet) {
    Reader in(packet);
    const std::uint16_t hardware = in.u16();
    const std::uint16_t protocol = in.u16();
    const std::uint8_t hardware_length = in.u8();
    const std::uint8_t protocol_length = in.u8();
    const std::uint16_t operation = in.u16();

    ArpPacket out;
    out.sender_mac = MacAddress::read(in);
    out.sender_ip = Ipv4Address(in.u32());
    out.target_mac = MacAddress::read(in);
    out.target_ip = Ipv4Address(in.u32());
    if (!in.ok()) return std::nullopt;

    if (hardware != kHardwareEthernet || protocol != kProtocolIpv4 ||
        hardware_length != kMacLength || protocol_length != kIpv4Length) {
        return std::nullopt;
    }
    if (operation != static_cast<std::uint16_t>(ArpOperation::request) &&
        operation != static_cast<std::uint16_t>(ArpOperation::reply)) {
        return std::nullopt;
    }
    out.operation = static_cast<ArpOperation>(operation);
    return out;
}

void write_arp(Writer& out, const ArpPacket& packet) {
    out.u16(kHardwareEthernet);
    out.u16(kProtocolIpv4);
    out.u8(kMacLength);
    out.u8(kIpv4Length);
    out.u16(static_cast<std::uint16_t>(packet.operation));
    out.bytes(packet.sender_mac.bytes());
    out.u32(packet.sender_ip.value());
    out.bytes(packet.target_mac.bytes());
    out.u32(packet.target_ip.value());
}

std::optional<MacAddress> ArpCache::lookup(Ipv4Address ip, Instant now) const {
    const auto it = entries_.find(ip);
    if (it == entries_.end() || it->second.expires <= now) return std::nullopt;
    return it->second.mac;
}

std::vector<ArpCache::Packet> ArpCache::insert(Ipv4Address ip, MacAddress mac, Instant now) {
    store(ip, mac, now);
    return release(ip);
}

bool ArpCache::refresh(Ipv4Address ip, MacAddress mac, Instant now,
                       std::vector<Packet>& released) {
    const auto it = entries_.find(ip);
    // An expired entry still counts as known. The neighbour is evidently alive
    // and answering again is cheaper than a fresh request.
    if (it == entries_.end()) return false;
    it->second = Entry{mac, now + config_.lifetime};
    released = release(ip);
    return true;
}

ArpCache::HoldResult ArpCache::hold(Ipv4Address ip, std::span<const std::uint8_t> packet,
                                    Instant now) {
    auto it = pending_.find(ip);
    if (it != pending_.end() && now - it->second.started >= config_.resolve_timeout) {
        // The last attempt went unanswered. Start over, so the caller asks again.
        stats_.pending_timed_out += it->second.packets.size();
        pending_.erase(it);
        it = pending_.end();
    }

    HoldResult result = HoldResult::queued;
    if (it == pending_.end()) {
        if (pending_.size() >= config_.max_pending_addresses) expire(now);
        if (pending_.size() >= config_.max_pending_addresses || config_.max_packets_per_address == 0) {
            ++stats_.pending_overflow;
            return HoldResult::dropped;
        }
        it = pending_.emplace(ip, Pending{now, now, {}}).first;
        result = HoldResult::first;
    }

    auto& packets = it->second.packets;
    if (packets.size() >= config_.max_packets_per_address) {
        packets.pop_front();
        ++stats_.pending_overflow;
    }
    packets.emplace_back(packet.begin(), packet.end());
    return result;
}

void ArpCache::expire(Instant now) {
    std::erase_if(entries_, [now](const auto& kv) { return kv.second.expires <= now; });
    std::erase_if(pending_, [&](const auto& kv) {
        if (now - kv.second.started < config_.resolve_timeout) return false;
        stats_.pending_timed_out += kv.second.packets.size();
        return true;
    });
}

std::vector<Ipv4Address> ArpCache::take_repeats(Instant now) {
    std::vector<Ipv4Address> out;
    for (auto& [ip, pending] : pending_) {
        if (now - pending.last_request < config_.request_interval) continue;
        pending.last_request = now;
        out.push_back(ip);
    }
    // The requests go out in this order, so it can't be the hash map's.
    std::ranges::sort(out);
    return out;
}

std::optional<Instant> ArpCache::next_deadline() const {
    std::optional<Instant> next;
    for (const auto& [ip, pending] : pending_) {
        const Instant due = std::min(pending.started + config_.resolve_timeout,
                                     pending.last_request + config_.request_interval);
        if (!next || due < *next) next = due;
    }
    return next;
}

void ArpCache::store(Ipv4Address ip, MacAddress mac, Instant now) {
    if (config_.capacity == 0) return;
    const auto it = entries_.find(ip);
    if (it == entries_.end() && entries_.size() >= config_.capacity) {
        // Everything was learned with the same lifetime, so the entry closest to
        // expiry is also the one least recently confirmed. Entries learned at the
        // same instant tie, and then the lowest address goes: the map's own order
        // depends on the standard library, and a simulated run must not.
        const auto victim = std::ranges::min_element(entries_, {}, [](const auto& kv) {
            return std::pair(kv.second.expires, kv.first);
        });
        // An entry that already expired isn't a real loss.
        if (victim->second.expires > now) ++stats_.evicted;
        entries_.erase(victim);
    }
    entries_.insert_or_assign(ip, Entry{mac, now + config_.lifetime});
}

std::vector<ArpCache::Packet> ArpCache::release(Ipv4Address ip) {
    const auto it = pending_.find(ip);
    if (it == pending_.end()) return {};
    std::vector<Packet> out(std::make_move_iterator(it->second.packets.begin()),
                            std::make_move_iterator(it->second.packets.end()));
    pending_.erase(it);
    return out;
}

}  // namespace tcpstack
