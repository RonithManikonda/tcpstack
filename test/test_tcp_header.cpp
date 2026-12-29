#include "tcpstack/tcp_header.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "tcpstack/checksum.hpp"
#include "tcpstack/hex.hpp"

using tcpstack::Ipv4Address;
using tcpstack::parse_tcp;
using tcpstack::parse_tcp_options;
using tcpstack::SackBlock;
using tcpstack::SeqNum;
using tcpstack::tcp_options_size;
using tcpstack::TcpError;
using tcpstack::TcpHeader;
using tcpstack::TcpOptions;
using tcpstack::TcpTimestamps;
using tcpstack::write_tcp;
using tcpstack::Writer;
namespace tcp_flags = tcpstack::tcp_flags;
using Bytes = std::vector<std::uint8_t>;

namespace {

Bytes hex(std::string_view text) {
    const auto bytes = tcpstack::parse_hex(text);
    EXPECT_TRUE(bytes.has_value()) << text;
    return bytes.value_or(Bytes{});
}

const Ipv4Address kClient(10, 0, 0, 1);
const Ipv4Address kServer(10, 0, 0, 2);

// A SYN from 10.0.0.1:40000 to 10.0.0.2:80 with the options Linux sends, in
// Linux's order: MSS 1460, SACK-permitted, timestamps 1/0, NOP, window scale 7.
// The checksum 9366 was computed separately, not with this library.
constexpr std::string_view kSynHex =
    "9c40 0050 01020304 00000000 a002 ffff 9366 0000"
    " 020405b4 0402 080a 00000001 00000000 01 030307";

const TcpHeader kSynHeader{
    .source_port = 40000,
    .destination_port = 80,
    .seq = SeqNum(0x01020304),
    .ack = SeqNum(0),
    .flags = tcp_flags::syn,
    .window = 0xffff,
    .urgent = 0,
};

TcpOptions syn_options() {
    TcpOptions options;
    options.mss = 1460;
    options.window_scale = 7;
    options.sack_permitted = true;
    options.timestamps = TcpTimestamps{1, 0};
    return options;
}

// The server's reply: ACK|PSH carrying "hello", with timestamps and one SACK
// block (0x100, 0x200). Checksum 2d12, computed separately as well.
constexpr std::string_view kDataHex =
    "0050 9c40 0a0b0c0d 01020305 b018 0200 2d12 0000"
    " 0101080a 00000002 00000001 0101050a 00000100 00000200 68656c6c6f";

Bytes write(const TcpHeader& header, const TcpOptions& options, std::span<const std::uint8_t> payload,
            Ipv4Address source, Ipv4Address destination) {
    std::array<std::uint8_t, 128> buffer{};
    Writer out(buffer);
    write_tcp(out, header, options, payload, source, destination);
    EXPECT_TRUE(out.ok());
    return Bytes(out.written().begin(), out.written().end());
}

// Builds a segment around hand-written option bytes, with a valid checksum.
Bytes segment_with_options(std::string_view options_hex) {
    const Bytes options = hex(options_hex);
    Bytes segment = hex("9c40 0050 00000001 00000000 0000 1000 0000 0000");
    segment[12] = static_cast<std::uint8_t>((20 + options.size()) / 4 << 4);
    segment.insert(segment.end(), options.begin(), options.end());
    auto sum = tcpstack::pseudo_header_checksum(kClient, kServer, 6,
                                                static_cast<std::uint16_t>(segment.size()));
    sum.add(segment);
    segment[16] = static_cast<std::uint8_t>(sum.value() >> 8);
    segment[17] = static_cast<std::uint8_t>(sum.value());
    return segment;
}

TcpOptions options_of(std::string_view options_hex) {
    TcpOptions options;
    EXPECT_EQ(parse_tcp_options(hex(options_hex), options), TcpError::none) << options_hex;
    return options;
}

}  // namespace

TEST(TcpHeader, ParseLinuxStyleSyn) {
    const Bytes segment = hex(kSynHex);
    const auto result = parse_tcp(segment, kClient, kServer);
    ASSERT_TRUE(result);
    EXPECT_EQ(result.segment.header, kSynHeader);
    EXPECT_TRUE(result.segment.header.has(tcp_flags::syn));
    EXPECT_FALSE(result.segment.header.has(tcp_flags::ack));
    EXPECT_EQ(result.segment.options, syn_options());
    EXPECT_TRUE(result.segment.payload.empty());
}

TEST(TcpHeader, WriteSynMatchesTheWireBytes) {
    EXPECT_EQ(write(kSynHeader, syn_options(), {}, kClient, kServer), hex(kSynHex));
}

TEST(TcpHeader, ParseDataSegmentWithSack) {
    const Bytes segment = hex(kDataHex);  // the payload is a view into it
    const auto result = parse_tcp(segment, kServer, kClient);
    ASSERT_TRUE(result);
    const auto& header = result.segment.header;
    EXPECT_EQ(header.seq, SeqNum(0x0a0b0c0d));
    EXPECT_EQ(header.ack, SeqNum(0x01020305));
    EXPECT_TRUE(header.has(tcp_flags::ack | tcp_flags::psh));
    EXPECT_EQ(header.window, 512);
    const auto& options = result.segment.options;
    EXPECT_EQ(options.timestamps, (TcpTimestamps{2, 1}));
    ASSERT_EQ(options.sack_count, 1u);
    EXPECT_EQ(options.sacks()[0], (SackBlock{SeqNum(0x100), SeqNum(0x200)}));
    EXPECT_EQ(Bytes(result.segment.payload.begin(), result.segment.payload.end()), hex("68656c6c6f"));
}

TEST(TcpHeader, WriteDataSegmentMatchesTheWireBytes) {
    const TcpHeader header{
        .source_port = 80,
        .destination_port = 40000,
        .seq = SeqNum(0x0a0b0c0d),
        .ack = SeqNum(0x01020305),
        .flags = tcp_flags::ack | tcp_flags::psh,
        .window = 512,
        .urgent = 0,
    };
    TcpOptions options;
    options.timestamps = TcpTimestamps{2, 1};
    options.sack_blocks[0] = SackBlock{SeqNum(0x100), SeqNum(0x200)};
    options.sack_count = 1;
    EXPECT_EQ(write(header, options, hex("68656c6c6f"), kServer, kClient), hex(kDataHex));
}

// The pseudo-header ties the segment to its addresses (RFC 9293 §3.1).
TEST(TcpHeader, ChecksumCoversTheAddresses) {
    EXPECT_EQ(parse_tcp(hex(kSynHex), kClient, Ipv4Address(10, 0, 0, 3)).error,
              TcpError::checksum);
    EXPECT_EQ(parse_tcp(hex(kSynHex), kServer, kClient).error, TcpError::none)
        << "swapping the addresses leaves the one's complement sum unchanged";
}

TEST(TcpHeader, EveryBitFlipIsCaught) {
    const Bytes good = hex(kDataHex);
    for (std::size_t bit = 0; bit < good.size() * 8; ++bit) {
        Bytes segment = good;
        segment[bit / 8] ^= static_cast<std::uint8_t>(0x80 >> bit % 8);
        EXPECT_FALSE(parse_tcp(segment, kServer, kClient)) << "bit " << bit;
    }
}

TEST(TcpHeader, EveryTruncationIsRefused) {
    const Bytes segment = hex(kSynHex);
    for (std::size_t n = 0; n < segment.size(); ++n) {
        EXPECT_EQ(parse_tcp(std::span(segment).first(n), kClient, kServer).error,
                  TcpError::truncated)
            << n << " bytes";
    }
}

TEST(TcpHeader, DataOffsetBelowFiveIsRefused) {
    for (const std::uint8_t offset : {0, 1, 4}) {
        Bytes segment = hex(kSynHex);
        segment[12] = static_cast<std::uint8_t>(offset << 4);
        EXPECT_EQ(parse_tcp(segment, kClient, kServer).error, TcpError::data_offset)
            << int{offset};
    }
}

TEST(TcpHeader, ReservedBitsAreIgnored) {
    Bytes segment = segment_with_options("");
    segment[12] |= 0x0f;
    // Fix the checksum for the changed byte: the low nibble sits in the high
    // byte of a 16-bit word, so the sum grows by 0x0f00.
    const std::uint16_t old_sum = static_cast<std::uint16_t>(segment[16] << 8 | segment[17]);
    std::uint32_t sum = static_cast<std::uint16_t>(~old_sum) + 0x0f00u;
    sum = (sum & 0xffff) + (sum >> 16);
    const auto fixed = static_cast<std::uint16_t>(~sum);
    segment[16] = static_cast<std::uint8_t>(fixed >> 8);
    segment[17] = static_cast<std::uint8_t>(fixed);
    EXPECT_TRUE(parse_tcp(segment, kClient, kServer));
}

TEST(TcpOptions, NopAndEndOfList) {
    const auto options = options_of("01 01 020405b4 00 ffffff");
    EXPECT_EQ(options.mss, 1460);
    // Nothing after end-of-list is read, not even the junk kind 0xff.
    EXPECT_EQ(options_of("00 02"), TcpOptions{});
}

TEST(TcpOptions, UnknownKindsAreSkippedByLength) {
    // Kind 30 (MPTCP) with 4 bytes of data, then window scale.
    const auto options = options_of("1e06 01020304 030305 00");
    EXPECT_EQ(options.window_scale, 5);
}

// RFC 9293 §3.1, MUST-7: an illegal option length such as zero must not hang
// or crash the parser.
TEST(TcpOptions, IllegalLengthsAreRefused) {
    for (const std::string_view bad : {"0200", "0201", "1e00", "02", "020405", "080a0000", "05ff"}) {
        TcpOptions options;
        EXPECT_EQ(parse_tcp_options(hex(bad), options), TcpError::bad_option) << bad;
    }
    EXPECT_EQ(parse_tcp(segment_with_options("0200 0000"), kClient, kServer).error,
              TcpError::bad_option);
}

// MSS with length 3, window scale 2, SACK-permitted 3, timestamps 6, SACK 3.
TEST(TcpOptions, KnownKindsWithTheWrongLengthAreIgnored) {
    const auto options = options_of("020305 0302 040301 0806 00000001 0503 01 00");
    EXPECT_EQ(options, TcpOptions{});
}

TEST(TcpOptions, SackBlockCounts) {
    EXPECT_EQ(options_of("050a 00000001 00000002").sack_count, 1u);
    const auto four = options_of(
        "0522 00000001 00000002 00000003 00000004 00000005 00000006 00000007 00000008");
    ASSERT_EQ(four.sack_count, 4u);
    EXPECT_EQ(four.sacks()[3], (SackBlock{SeqNum(7), SeqNum(8)}));
    // Zero blocks, five blocks, and a length that isn't 2 + 8n are all ignored.
    EXPECT_EQ(options_of("0502").sack_count, 0u);
    EXPECT_EQ(options_of("052a" + std::string(80, '0')).sack_count, 0u);
    EXPECT_EQ(options_of("050b 00000001 00000002 00").sack_count, 0u);
}

// RFC 7323 §2.3: a shift above 14 is clamped by the connection, not here.
TEST(TcpOptions, WindowScaleAbove14IsKeptRaw) {
    EXPECT_EQ(options_of("030320").window_scale, 32);
}

TEST(TcpOptions, WriteThenParseEveryCombination) {
    for (int mask = 0; mask < 32; ++mask) {
        TcpOptions options;
        if (mask & 1) options.mss = 536;
        if (mask & 2) options.window_scale = 14;
        if (mask & 4) options.sack_permitted = true;
        if (mask & 8) options.timestamps = TcpTimestamps{0xdeadbeef, 0x01020304};
        if (mask & 16) {
            options.sack_blocks[0] = SackBlock{SeqNum(10), SeqNum(20)};
            options.sack_blocks[1] = SackBlock{SeqNum(0xfffffff0), SeqNum(0x10)};  // across the wrap
            options.sack_count = 2;
        }
        const std::size_t size = tcp_options_size(options);
        EXPECT_EQ(size % 4, 0u) << mask;
        ASSERT_LE(size, TcpHeader::kMaxOptions) << mask;

        const Bytes segment = write(kSynHeader, options, hex("aa"), kClient, kServer);
        ASSERT_EQ(segment.size(), TcpHeader::kMinSize + size + 1) << mask;
        const auto result = parse_tcp(segment, kClient, kServer);
        ASSERT_TRUE(result) << mask;
        EXPECT_EQ(result.segment.options, options) << mask;
        EXPECT_EQ(result.segment.header, kSynHeader) << mask;
    }
}

TEST(TcpOptions, WriteFailsWhenOptionsDontFit) {
    TcpOptions options;
    options.timestamps = TcpTimestamps{1, 2};
    options.sack_count = 3;  // 12 + 28 = 40: fits exactly
    EXPECT_EQ(tcp_options_size(options), 40u);
    std::array<std::uint8_t, 128> buffer{};
    Writer fits(buffer);
    write_tcp(fits, kSynHeader, options, {}, kClient, kServer);
    EXPECT_TRUE(fits.ok());

    options.sack_count = 4;  // 12 + 36 = 48
    Writer too_many(buffer);
    write_tcp(too_many, kSynHeader, options, {}, kClient, kServer);
    EXPECT_FALSE(too_many.ok());
}

TEST(TcpHeader, WriteFailsIfTheBufferIsTooSmall) {
    const std::size_t needed = hex(kSynHex).size();
    std::array<std::uint8_t, 64> buffer{};
    for (std::size_t n = 0; n < needed; ++n) {
        Writer out{std::span(buffer).first(n)};
        write_tcp(out, kSynHeader, syn_options(), {}, kClient, kServer);
        EXPECT_FALSE(out.ok()) << n << " bytes";
        EXPECT_EQ(out.size(), 0u);
    }
}
