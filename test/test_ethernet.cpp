#include "tcpstack/ethernet.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "tcpstack/hex.hpp"

using tcpstack::EthernetHeader;
using tcpstack::EtherType;
using tcpstack::MacAddress;
using tcpstack::parse_ethernet;
using tcpstack::write_ethernet;
using tcpstack::Writer;
using Bytes = std::vector<std::uint8_t>;

namespace {

Bytes hex(std::string_view text) {
    const auto bytes = tcpstack::parse_hex(text);
    EXPECT_TRUE(bytes.has_value()) << text;
    return bytes.value_or(Bytes{});
}

const EthernetHeader kHeader{
    .destination = MacAddress({0x02, 0, 0, 0, 0, 0x01}),
    .source = MacAddress({0x02, 0, 0, 0, 0, 0x02}),
    .type = EtherType::ipv4,
};

}  // namespace

TEST(Ethernet, Parse) {
    const Bytes frame = hex("020000000001 020000000002 0800 4500ab");
    const auto parsed = parse_ethernet(frame);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->header, kHeader);
    EXPECT_TRUE(std::ranges::equal(parsed->payload, hex("4500ab")));
}

TEST(Ethernet, Write) {
    std::array<std::uint8_t, 17> buffer{};
    Writer out(buffer);
    write_ethernet(out, kHeader);
    EXPECT_EQ(out.size(), EthernetHeader::kSize);
    out.bytes(hex("4500ab"));
    ASSERT_TRUE(out.ok());
    EXPECT_TRUE(
        std::ranges::equal(out.written(), hex("020000000001 020000000002 0800 4500ab")));
}

TEST(Ethernet, EveryTruncatedHeaderIsRejected) {
    const Bytes frame = hex("ffffffffffff 020000000002 0806");
    for (std::size_t n = 0; n < frame.size(); ++n) {
        // A copy of exactly n bytes, so that ASan sees any read past the end.
        const Bytes cut(frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(n));
        EXPECT_FALSE(parse_ethernet(cut).has_value()) << n << " bytes";
    }
    const auto whole = parse_ethernet(frame);
    ASSERT_TRUE(whole.has_value());
    EXPECT_EQ(whole->header.type, EtherType::arp);
    EXPECT_TRUE(whole->header.destination.is_broadcast());
    EXPECT_TRUE(whole->payload.empty());
}

// IEEE 802.3 §3.2.6: 0x0600 and up is a type, anything smaller isn't.
TEST(Ethernet, LengthFieldIsNotAType) {
    for (const std::string_view length : {"0000", "002e", "05dc", "05ff"}) {
        Bytes frame = hex("020000000001 020000000002");
        const Bytes field = hex(length);
        frame.insert(frame.end(), field.begin(), field.end());
        frame.resize(60);
        EXPECT_FALSE(parse_ethernet(frame).has_value()) << length;
    }
    EXPECT_TRUE(parse_ethernet(hex("020000000001 020000000002 0600")).has_value());
}

// Deciding what to do with an unknown protocol is up to the caller.
TEST(Ethernet, UnknownTypeIsKept) {
    const auto parsed = parse_ethernet(hex("020000000001 020000000002 86dd"));
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(static_cast<std::uint16_t>(parsed->header.type), 0x86dd);
}

TEST(Ethernet, PaddingStaysInThePayload) {
    Bytes frame = hex("020000000001 020000000002 0800 4500ab");
    frame.resize(60);
    const auto parsed = parse_ethernet(frame);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->payload.size(), 60 - EthernetHeader::kSize);
}

TEST(Ethernet, WriteFailsIfTheBufferIsTooSmall) {
    std::array<std::uint8_t, EthernetHeader::kSize> buffer{};
    for (std::size_t n = 0; n < buffer.size(); ++n) {
        Writer out{std::span(buffer).first(n)};
        write_ethernet(out, kHeader);
        EXPECT_FALSE(out.ok()) << n << " bytes";
        EXPECT_EQ(out.size(), 0u);
    }
}
