// What every parser must get right on any input, shared by the libFuzzer targets
// in this folder and by the seeded mutation test (test/test_mutation.cpp), which
// runs everywhere.
//
// Crashes and over-reads are the sanitizers' job. These checks add the
// properties a sanitizer can't see: views stay inside the input, and whatever
// parses can be built again and parses back to the same thing. Each returns
// nullptr if all is well, or a short description of the broken property.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "tcpstack/address.hpp"
#include "tcpstack/arp.hpp"
#include "tcpstack/bytes.hpp"
#include "tcpstack/checksum.hpp"
#include "tcpstack/ethernet.hpp"
#include "tcpstack/ipv4.hpp"
#include "tcpstack/stack.hpp"
#include "tcpstack/tcp_header.hpp"

namespace tcpstack::fuzz {

using Bytes = std::span<const std::uint8_t>;

// Which layers an input got through, so the mutation test can tell whether its
// inputs reach the interesting code or are all thrown out at the first header.
struct Reached {
    bool arp = false;
    bool ipv4 = false;
    bool tcp = false;
};

inline bool inside(Bytes part, Bytes whole) {
    if (part.empty()) return true;
    return part.data() >= whole.data() && part.data() + part.size() <= whole.data() + whole.size();
}

inline bool same_bytes(Bytes a, Bytes b) { return std::ranges::equal(a, b); }

inline const char* check_ethernet(Bytes data, std::optional<EthernetFrame>* parsed = nullptr) {
    const auto frame = parse_ethernet(data);
    if (!frame) return nullptr;
    if (!inside(frame->payload, data)) return "ethernet: payload outside the input";
    if (frame->payload.size() != data.size() - EthernetHeader::kSize) {
        return "ethernet: payload is not the rest of the frame";
    }

    std::array<std::uint8_t, EthernetHeader::kSize> buffer{};
    Writer out(buffer);
    write_ethernet(out, frame->header);
    if (!out.ok() || !same_bytes(out.written(), data.first(EthernetHeader::kSize))) {
        return "ethernet: rebuilt header differs";
    }
    if (parsed) *parsed = *frame;
    return nullptr;
}

inline const char* check_arp(Bytes data, Reached* reached = nullptr) {
    const auto packet = parse_arp(data);
    if (!packet) return nullptr;
    if (reached) reached->arp = true;

    // parse_arp accepts exactly one value in each fixed field, so the rebuilt
    // packet must match the input byte for byte.
    std::array<std::uint8_t, ArpPacket::kSize> buffer{};
    Writer out(buffer);
    write_arp(out, *packet);
    if (!out.ok() || !same_bytes(out.written(), data.first(ArpPacket::kSize))) {
        return "arp: rebuilt packet differs";
    }
    return nullptr;
}

inline const char* check_ipv4(Bytes data, std::optional<Ipv4Packet>* parsed = nullptr,
                              Reached* reached = nullptr) {
    const auto result = parse_ipv4(data);
    if (!result) return nullptr;
    if (reached) reached->ipv4 = true;
    const auto& packet = result.packet;
    if (!inside(packet.options, data) || !inside(packet.payload, data)) {
        return "ipv4: options or payload outside the input";
    }
    const std::size_t header_length = Ipv4Header::kMinSize + packet.options.size();
    if (header_length > Ipv4Header::kMaxSize || header_length % 4 != 0) {
        return "ipv4: impossible header length";
    }
    const std::size_t total_length = std::size_t{data[2]} << 8 | data[3];
    if (header_length + packet.payload.size() != total_length) {
        return "ipv4: payload doesn't end at the total length";
    }

    // write_ipv4 drops options, so compare the header fields, not the bytes.
    std::array<std::uint8_t, Ipv4Header::kMinSize> buffer{};
    Writer out(buffer);
    write_ipv4(out, packet.header, 0);
    const auto again = parse_ipv4(out.written());
    if (!out.ok() || !again || again.packet.header != packet.header) {
        return "ipv4: rebuilt header parses differently";
    }
    if (parsed) *parsed = packet;
    return nullptr;
}

inline const char* check_tcp_options(Bytes data) {
    TcpOptions options;
    if (parse_tcp_options(data, options) != TcpError::none) return nullptr;
    if (options.sack_count > TcpOptions::kMaxSackBlocks) return "tcp: too many SACK blocks";
    return nullptr;
}

inline const char* check_tcp(Bytes data, Ipv4Address source, Ipv4Address destination,
                             Reached* reached = nullptr) {
    const auto result = parse_tcp(data, source, destination);
    if (!result) return nullptr;
    if (reached) reached->tcp = true;
    const auto& segment = result.segment;
    if (!inside(segment.payload, data)) return "tcp: payload outside the input";
    if (segment.options.sack_count > TcpOptions::kMaxSackBlocks) return "tcp: too many SACK blocks";

    // Options can arrive in any order, repeated or padded in odd ways, and
    // write_tcp lays them out its own way. So rebuild, parse again, and compare
    // what was understood. A mix that fits the 40 bytes as sent can still be too
    // big in write_tcp's layout, which pads with NOPs; then writing must fail.
    std::vector<std::uint8_t> buffer(TcpHeader::kMinSize + TcpHeader::kMaxOptions +
                                     segment.payload.size());
    Writer out(buffer);
    write_tcp(out, segment.header, segment.options, segment.payload, source, destination);
    const bool fits = tcp_options_size(segment.options) <= TcpHeader::kMaxOptions;
    if (out.ok() != fits) return "tcp: write_tcp disagrees with tcp_options_size";
    if (!fits) return nullptr;

    const auto again = parse_tcp(out.written(), source, destination);
    if (!again) return "tcp: rebuilt segment doesn't parse";
    if (again.segment.header != segment.header) return "tcp: rebuilt header differs";
    if (again.segment.options != segment.options) return "tcp: rebuilt options differ";
    if (!same_bytes(again.segment.payload, segment.payload)) return "tcp: rebuilt payload differs";
    return nullptr;
}

// A whole frame, layer by layer, as the stack will take it apart.
inline const char* check_frame(Bytes data, Reached* reached = nullptr) {
    std::optional<EthernetFrame> frame;
    if (const char* why = check_ethernet(data, &frame)) return why;
    if (!frame) return nullptr;

    if (frame->header.type == EtherType::arp) return check_arp(frame->payload, reached);
    if (frame->header.type != EtherType::ipv4) return nullptr;

    std::optional<Ipv4Packet> packet;
    if (const char* why = check_ipv4(frame->payload, &packet, reached)) return why;
    if (!packet || packet->header.protocol != IpProtocol::tcp) return nullptr;
    return check_tcp(packet->payload, packet->header.source, packet->header.destination, reached);
}

// Feeds one frame to a stack and looks at what it sends in return: only packets
// any parser would accept, from its own addresses, no longer than the MTU. A
// frame can set off one answer, plus whatever was waiting for ARP.
inline const char* check_stack(Stack& stack, Bytes data, Instant now) {
    const StackConfig& config = stack.config();
    const std::uint64_t sent_before = stack.stats().frames_sent;
    stack.receive(data, now);
    if (stack.stats().frames_sent - sent_before > 1 + config.arp.max_packets_per_address) {
        return "stack: too many answers";
    }
    while (const auto frame = stack.next_frame()) {
        if (frame->size() > EthernetHeader::kSize + config.mtu) return "stack: frame over the MTU";
        const auto ethernet = parse_ethernet(*frame);
        if (!ethernet || ethernet->header.source != config.mac) return "stack: bad Ethernet header";
        if (ethernet->header.type == EtherType::arp) {
            const auto arp = parse_arp(ethernet->payload);
            if (!arp || arp->sender_ip != config.ip || arp->sender_mac != config.mac) {
                return "stack: bad ARP packet";
            }
        } else {
            const auto ip = parse_ipv4(ethernet->payload);
            if (!ip || ip.packet.header.source != config.ip) return "stack: bad IPv4 packet";
        }
        if (const char* why = check_frame(*frame)) return why;
    }
    if (stack.arp_cache().size() > config.arp.capacity) return "stack: ARP cache over its limit";
    return nullptr;
}

// Fuzzers and random mutations almost never produce a valid checksum, so
// everything behind one would go untested. These write a correct checksum into
// a mutable copy before it is parsed. They do nothing if the header is cut short.

// `packet` starts at the IPv4 header.
inline void fix_ipv4_checksum(std::span<std::uint8_t> packet) {
    if (packet.empty()) return;
    const std::size_t header_length = std::size_t{packet[0] & 0x0fu} * 4;
    if (header_length < Ipv4Header::kMinSize || header_length > packet.size()) return;
    packet[10] = packet[11] = 0;
    const std::uint16_t sum = internet_checksum(packet.first(header_length));
    packet[10] = static_cast<std::uint8_t>(sum >> 8);
    packet[11] = static_cast<std::uint8_t>(sum);
}

// `segment` is the whole TCP segment, header to end of data.
inline void fix_tcp_checksum(std::span<std::uint8_t> segment, Ipv4Address source,
                             Ipv4Address destination) {
    if (segment.size() < TcpHeader::kMinSize || segment.size() > 0xffff) return;
    segment[16] = segment[17] = 0;
    auto sum = pseudo_header_checksum(source, destination, static_cast<std::uint8_t>(IpProtocol::tcp),
                                      static_cast<std::uint16_t>(segment.size()));
    sum.add(segment);
    segment[16] = static_cast<std::uint8_t>(sum.value() >> 8);
    segment[17] = static_cast<std::uint8_t>(sum.value());
}

}  // namespace tcpstack::fuzz
