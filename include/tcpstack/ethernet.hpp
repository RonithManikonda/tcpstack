// Ethernet II framing (RFC 894): destination, source, a 16-bit type, then the
// payload. The preamble and the trailing frame check sequence belong to the
// hardware and are not part of a frame here.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "tcpstack/address.hpp"
#include "tcpstack/bytes.hpp"

namespace tcpstack {

// What the payload is. A received frame can hold values not listed here.
enum class EtherType : std::uint16_t {
    ipv4 = 0x0800,
    arp = 0x0806,
};

struct EthernetHeader {
    static constexpr std::size_t kSize = 14;

    MacAddress destination;
    MacAddress source;
    EtherType type{};

    bool operator==(const EthernetHeader&) const = default;
};

struct EthernetFrame {
    EthernetHeader header;
    // A view into the parsed buffer. It can be longer than the packet inside:
    // short frames are padded to 60 bytes, and only the inner protocol knows
    // where its data ends.
    std::span<const std::uint8_t> payload;
};

// Returns nullopt if the header is cut short, or if the type field is below
// 0x0600. Such a frame is in the older 802.3 format, where that field is a length.
std::optional<EthernetFrame> parse_ethernet(std::span<const std::uint8_t> frame);

// Appends the header; the payload is written after it. Doesn't pad.
void write_ethernet(Writer& out, const EthernetHeader& header);

}  // namespace tcpstack
