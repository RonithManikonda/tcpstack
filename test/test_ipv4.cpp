#include "tcpstack/ipv4.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "tcpstack/checksum.hpp"
#include "tcpstack/hex.hpp"

using tcpstack::IpProtocol;
using tcpstack::Ipv4Address;
using tcpstack::Ipv4DropCounts;
using tcpstack::Ipv4Error;
using tcpstack::Ipv4Header;
using tcpstack::parse_ipv4;
using tcpstack::write_ipv4;
using tcpstack::Writer;
using Bytes = std::vector<std::uint8_t>;

namespace {

Bytes hex(std::string_view text) {
    const auto bytes = tcpstack::parse_hex(text);
    EXPECT_TRUE(bytes.has_value()) << text;
    return bytes.value_or(Bytes{});
}

// A UDP packet from 192.168.0.1 to 192.168.0.199, total length 115, with its
// real checksum b861.
constexpr std::string_view kHeaderHex = "4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7";
constexpr std::size_t kPayloadLength = 0x73 - 20;

const Ipv4Header kHeader{
    .tos = 0,
    .identification = 0,
    .dont_fragment = true,
    .ttl = 64,
    .protocol = IpProtocol::udp,
    .source = Ipv4Address(192, 168, 0, 1),
    .destination = Ipv4Address(192, 168, 0, 199),
};

Bytes packet_with_payload() {
    Bytes packet = hex(kHeaderHex);
    for (std::size_t i = 0; i < kPayloadLength; ++i) {
        packet.push_back(static_cast<std::uint8_t>(i));
    }
    return packet;
}

// Recomputes the checksum after a test has edited header fields, so the
// packet is refused for the field and not for the checksum.
void fix_checksum(Bytes& packet) {
    const std::size_t ihl = std::size_t{packet[0] & 0x0fu} * 4;
    packet[10] = packet[11] = 0;
    const std::uint16_t sum = tcpstack::internet_checksum(std::span(packet).first(ihl));
    packet[10] = static_cast<std::uint8_t>(sum >> 8);
    packet[11] = static_cast<std::uint8_t>(sum);
}

}  // namespace

TEST(Ipv4, ParseKnownPacket) {
    const Bytes packet = packet_with_payload();
    const auto result = parse_ipv4(packet);
    ASSERT_TRUE(result);
    EXPECT_EQ(result.packet.header, kHeader);
    EXPECT_TRUE(result.packet.options.empty());
    ASSERT_EQ(result.packet.payload.size(), kPayloadLength);
    EXPECT_EQ(result.packet.payload.data(), packet.data() + 20);
}

TEST(Ipv4, WriteProducesTheKnownHeaderAndChecksum) {
    std::array<std::uint8_t, Ipv4Header::kMinSize> buffer{};
    Writer out(buffer);
    write_ipv4(out, kHeader, kPayloadLength);
    ASSERT_TRUE(out.ok());
    EXPECT_EQ(Bytes(out.written().begin(), out.written().end()), hex(kHeaderHex));
}

TEST(Ipv4, WriteThenParseRoundTrips) {
    const Ipv4Header header{
        .tos = 0xb8,
        .identification = 0xbeef,
        .dont_fragment = false,
        .ttl = 1,
        .protocol = IpProtocol::tcp,
        .source = Ipv4Address(10, 0, 0, 1),
        .destination = Ipv4Address(10, 0, 0, 2),
    };
    const Bytes payload = hex("de ad be ef 01");
    std::array<std::uint8_t, 64> buffer{};
    Writer out(buffer);
    // Starts mid-buffer, so the checksum has to cover only the IP header.
    out.u8(0x99);
    write_ipv4(out, header, payload.size());
    out.bytes(payload);
    ASSERT_TRUE(out.ok());

    const auto result = parse_ipv4(out.written().subspan(1));
    ASSERT_TRUE(result);
    EXPECT_EQ(result.packet.header, header);
    EXPECT_EQ(Bytes(result.packet.payload.begin(), result.packet.payload.end()), payload);
}

// Ethernet pads a frame to 60 bytes, so the IP packet can be shorter than the
// buffer. The payload must end at the total length.
TEST(Ipv4, PayloadEndsAtTotalLengthNotBufferEnd) {
    Bytes packet = hex("4500 001a 0001 0000 4006 0000 0a000001 0a000002 010203040506");
    fix_checksum(packet);
    packet.resize(46, 0);
    const auto result = parse_ipv4(packet);
    ASSERT_TRUE(result);
    EXPECT_EQ(Bytes(result.packet.payload.begin(), result.packet.payload.end()),
              hex("010203040506"));
}

TEST(Ipv4, OptionsAreSkipped) {
    // IHL 6: one word of options (three NOPs and end-of-list), then "abcd".
    Bytes packet = hex("4600 001c 0000 0000 4011 0000 0a000001 0a000002 01010100 61626364");
    fix_checksum(packet);
    const auto result = parse_ipv4(packet);
    ASSERT_TRUE(result);
    EXPECT_EQ(Bytes(result.packet.options.begin(), result.packet.options.end()), hex("01010100"));
    EXPECT_EQ(Bytes(result.packet.payload.begin(), result.packet.payload.end()), hex("61626364"));
}

TEST(Ipv4, EveryTruncationIsRefused) {
    const Bytes packet = packet_with_payload();
    for (std::size_t n = 0; n < packet.size(); ++n) {
        EXPECT_EQ(parse_ipv4(std::span(packet).first(n)).error, Ipv4Error::truncated)
            << n << " bytes";
    }
}

TEST(Ipv4, RefusesOtherVersions) {
    Bytes packet = packet_with_payload();
    packet[0] = 0x65;
    fix_checksum(packet);
    EXPECT_EQ(parse_ipv4(packet).error, Ipv4Error::version);
}

TEST(Ipv4, RefusesBadHeaderLengths) {
    struct Case {
        std::uint8_t version_ihl;
        std::uint16_t total_length;
        const char* what;
    };
    const Case cases[] = {
        {0x40, 115, "IHL 0"},
        {0x44, 115, "IHL 4, shorter than the fixed header"},
        {0x4f, 40, "IHL 15 (60 bytes) above a total length of 40"},
        {0x45, 19, "total length 19, below the header"},
        {0x45, 0, "total length 0"},
    };
    for (const auto& c : cases) {
        Bytes packet = packet_with_payload();
        packet[0] = c.version_ihl;
        packet[2] = static_cast<std::uint8_t>(c.total_length >> 8);
        packet[3] = static_cast<std::uint8_t>(c.total_length);
        EXPECT_EQ(parse_ipv4(packet).error, Ipv4Error::header_length) << c.what;
    }
}

TEST(Ipv4, TotalLengthBeyondTheBufferIsTruncation) {
    Bytes packet = packet_with_payload();
    packet[3] = 0x74;  // one byte more than is there
    fix_checksum(packet);
    EXPECT_EQ(parse_ipv4(packet).error, Ipv4Error::truncated);
}

// The Internet checksum catches every single-bit error (RFC 1071 §1), so no
// flipped header bit may get through as a valid packet.
TEST(Ipv4, EverySingleBitErrorInTheHeaderIsRefused) {
    const Bytes good = packet_with_payload();
    for (std::size_t bit = 0; bit < Ipv4Header::kMinSize * 8; ++bit) {
        Bytes packet = good;
        packet[bit / 8] ^= static_cast<std::uint8_t>(0x80 >> bit % 8);
        EXPECT_FALSE(parse_ipv4(packet)) << "bit " << bit;
    }
    Bytes packet = good;
    packet[8] ^= 0x01;  // TTL
    EXPECT_EQ(parse_ipv4(packet).error, Ipv4Error::checksum);
}

TEST(Ipv4, FragmentsAreRefused) {
    for (const std::uint16_t flags_offset : {0x2000, 0x0001, 0x00b9, 0x1fff, 0x6000}) {
        Bytes packet = packet_with_payload();
        packet[6] = static_cast<std::uint8_t>(flags_offset >> 8);
        packet[7] = static_cast<std::uint8_t>(flags_offset);
        fix_checksum(packet);
        EXPECT_EQ(parse_ipv4(packet).error, Ipv4Error::fragment) << std::hex << flags_offset;
    }
}

// RFC 791 §3.1: the reserved flag "must be zero", but being strict about it on
// receipt helps nobody.
TEST(Ipv4, ReservedFlagIsIgnored) {
    Bytes packet = packet_with_payload();
    packet[6] = 0x80;
    fix_checksum(packet);
    const auto result = parse_ipv4(packet);
    ASSERT_TRUE(result);
    EXPECT_FALSE(result.packet.header.dont_fragment);
}

// RFC 1122 §3.2.1.7: a host must not drop a packet just because its TTL is low.
TEST(Ipv4, ZeroTtlIsAccepted) {
    Bytes packet = packet_with_payload();
    packet[8] = 0;
    fix_checksum(packet);
    const auto result = parse_ipv4(packet);
    ASSERT_TRUE(result);
    EXPECT_EQ(result.packet.header.ttl, 0);
}

TEST(Ipv4, WriteFailsIfTheBufferIsTooSmall) {
    std::array<std::uint8_t, Ipv4Header::kMinSize> buffer{};
    for (std::size_t n = 0; n < buffer.size(); ++n) {
        Writer out{std::span(buffer).first(n)};
        write_ipv4(out, kHeader, 0);
        EXPECT_FALSE(out.ok()) << n << " bytes";
        EXPECT_EQ(out.size(), 0u);
    }
}

TEST(Ipv4, WriteRefusesATotalLengthAbove65535) {
    std::array<std::uint8_t, Ipv4Header::kMinSize> buffer{};
    Writer fits(buffer);
    write_ipv4(fits, kHeader, 0xffff - 20);
    EXPECT_TRUE(fits.ok());

    Writer too_big(buffer);
    write_ipv4(too_big, kHeader, 0xffff - 19);
    EXPECT_FALSE(too_big.ok());
}

TEST(Ipv4, DropCountsByReason) {
    Ipv4DropCounts drops;
    drops.count(Ipv4Error::fragment);
    drops.count(Ipv4Error::fragment);
    drops.count(Ipv4Error::checksum);
    EXPECT_EQ(drops[Ipv4Error::fragment], 2u);
    EXPECT_EQ(drops[Ipv4Error::checksum], 1u);
    EXPECT_EQ(drops[Ipv4Error::truncated], 0u);
}
