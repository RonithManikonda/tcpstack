// IPv4 headers (RFC 791). The stack neither sends nor reassembles fragments, so a
// received fragment is reported as one and dropped by the caller.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "tcpstack/address.hpp"
#include "tcpstack/bytes.hpp"

namespace tcpstack {

// The protocol field. A received packet can hold values not listed here.
enum class IpProtocol : std::uint8_t {
    icmp = 1,
    tcp = 6,
    udp = 17,
};

struct Ipv4Header {
    static constexpr std::size_t kMinSize = 20;
    static constexpr std::size_t kMaxSize = 60;
    // Linux's default (net.ipv4.ip_default_ttl). RFC 1122 §3.2.1.7 only asks
    // for something configurable and large enough.
    static constexpr std::uint8_t kDefaultTtl = 64;

    std::uint8_t tos = 0;  // DSCP and ECN; carried through, not interpreted
    std::uint16_t identification = 0;
    bool dont_fragment = false;
    std::uint8_t ttl = kDefaultTtl;
    IpProtocol protocol{};
    Ipv4Address source;
    Ipv4Address destination;

    bool operator==(const Ipv4Header&) const = default;
};

// Why a packet was refused. `none` means it parsed.
enum class Ipv4Error : std::uint8_t {
    none,
    truncated,      // shorter than its header or its total length says
    version,        // not 4
    header_length,  // IHL below 5, or above the total length
    checksum,
    fragment,       // more-fragments set or a non-zero offset
};

struct Ipv4Packet {
    Ipv4Header header;
    // Views into the parsed buffer. Options are skipped, not interpreted. The
    // payload ends where the total length says, not where the buffer does:
    // Ethernet pads short frames.
    std::span<const std::uint8_t> options;
    std::span<const std::uint8_t> payload;
};

struct Ipv4ParseResult {
    Ipv4Error error = Ipv4Error::none;
    Ipv4Packet packet;  // only meaningful if error is none

    explicit operator bool() const { return error == Ipv4Error::none; }
};

// Never reads past `data`, whatever its length fields claim. The TTL isn't
// checked: RFC 1122 §3.2.1.7 says a host must not drop a packet for a low TTL.
Ipv4ParseResult parse_ipv4(std::span<const std::uint8_t> data);

// Writes a 20-byte header with no options and a correct checksum for a payload
// of `payload_length` bytes, which the caller writes next. Fails `out` if the
// total length doesn't fit in 16 bits.
void write_ipv4(Writer& out, const Ipv4Header& header, std::size_t payload_length);

// Refused packets by reason, so the stack can report why it dropped things.
struct Ipv4DropCounts {
    std::array<std::uint64_t, 6> by_error{};

    void count(Ipv4Error error) { ++by_error[static_cast<std::size_t>(error)]; }
    std::uint64_t operator[](Ipv4Error error) const {
        return by_error[static_cast<std::size_t>(error)];
    }
};

}  // namespace tcpstack
