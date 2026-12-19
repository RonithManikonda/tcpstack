// TCP segment headers and options (RFC 9293 §3.1), plus the options from later
// RFCs that the stack uses: window scale and timestamps (RFC 7323), and SACK
// (RFC 2018). Sequence numbers are plain integers here; wraparound arithmetic
// comes with the connection code.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "tcpstack/address.hpp"
#include "tcpstack/bytes.hpp"

namespace tcpstack {

// Bits of the flags byte. The four reserved bits before it are ignored on
// receipt and sent as zero.
namespace tcp_flags {
inline constexpr std::uint8_t fin = 0x01;
inline constexpr std::uint8_t syn = 0x02;
inline constexpr std::uint8_t rst = 0x04;
inline constexpr std::uint8_t psh = 0x08;
inline constexpr std::uint8_t ack = 0x10;
inline constexpr std::uint8_t urg = 0x20;
inline constexpr std::uint8_t ece = 0x40;
inline constexpr std::uint8_t cwr = 0x80;
}  // namespace tcp_flags

struct TcpHeader {
    static constexpr std::size_t kMinSize = 20;
    static constexpr std::size_t kMaxOptions = 40;

    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;
    std::uint32_t seq = 0;
    std::uint32_t ack = 0;
    std::uint8_t flags = 0;
    std::uint16_t window = 0;  // unscaled, as on the wire
    std::uint16_t urgent = 0;

    constexpr bool has(std::uint8_t flag) const { return (flags & flag) == flag; }

    bool operator==(const TcpHeader&) const = default;
};

struct SackBlock {
    std::uint32_t left = 0;   // first sequence number in the block
    std::uint32_t right = 0;  // one past the last

    bool operator==(const SackBlock&) const = default;
};

struct TcpTimestamps {
    std::uint32_t value = 0;
    std::uint32_t echo_reply = 0;

    bool operator==(const TcpTimestamps&) const = default;
};

// The options the stack understands. Anything else is skipped on receipt.
struct TcpOptions {
    // Four blocks fill 34 of the 40 option bytes (RFC 2018 §3).
    static constexpr std::size_t kMaxSackBlocks = 4;

    std::optional<std::uint16_t> mss;
    // The raw shift count. RFC 7323 §2.3 says to treat anything above 14 as
    // 14; that is the connection's job, so the value received is kept here.
    std::optional<std::uint8_t> window_scale;
    bool sack_permitted = false;
    std::optional<TcpTimestamps> timestamps;
    std::array<SackBlock, kMaxSackBlocks> sack_blocks{};
    std::size_t sack_count = 0;

    std::span<const SackBlock> sacks() const { return std::span(sack_blocks).first(sack_count); }

    bool operator==(const TcpOptions&) const = default;
};

enum class TcpError : std::uint8_t {
    none,
    truncated,    // shorter than the fixed header or its data offset
    data_offset,  // below 5 words
    checksum,
    bad_option,   // an option length of 0 or 1, or one running past the header
};

struct TcpSegment {
    TcpHeader header;
    TcpOptions options;
    std::span<const std::uint8_t> payload;  // a view into the parsed buffer
};

struct TcpParseResult {
    TcpError error = TcpError::none;
    TcpSegment segment;  // only meaningful if error is none

    explicit operator bool() const { return error == TcpError::none; }
};

// `segment` is the IPv4 payload: TCP header, options and data. The checksum
// covers the IPv4 pseudo-header, so the addresses are needed to check it.
TcpParseResult parse_tcp(std::span<const std::uint8_t> segment, Ipv4Address source,
                         Ipv4Address destination);

// Reads only the options area. Exposed for tests and fuzzing.
TcpError parse_tcp_options(std::span<const std::uint8_t> bytes, TcpOptions& out);

// The size write_tcp gives the options, padded to a multiple of 4. Above
// TcpHeader::kMaxOptions they don't fit, and write_tcp fails.
std::size_t tcp_options_size(const TcpOptions& options);

// Writes the header, options and payload with the checksum filled in.
void write_tcp(Writer& out, const TcpHeader& header, const TcpOptions& options,
               std::span<const std::uint8_t> payload, Ipv4Address source,
               Ipv4Address destination);

}  // namespace tcpstack
