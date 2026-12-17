#include "tcpstack/address.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>

#include "seed.hpp"

using tcpstack::Ipv4Address;
using tcpstack::MacAddress;
using tcpstack::Reader;

static_assert(Ipv4Address(10, 0, 0, 1).value() == 0x0a000001);
static_assert(MacAddress::broadcast().is_broadcast());

TEST(MacAddress, ParseAndPrint) {
    const auto mac = MacAddress::parse("02:00:5e:10:0A:fF");
    ASSERT_TRUE(mac.has_value());
    EXPECT_EQ(*mac, MacAddress({0x02, 0x00, 0x5e, 0x10, 0x0a, 0xff}));
    EXPECT_EQ(mac->to_string(), "02:00:5e:10:0a:ff");
    EXPECT_EQ(MacAddress{}.to_string(), "00:00:00:00:00:00");
}

TEST(MacAddress, ParseRejectsAnythingElse) {
    for (const std::string_view text : {
             "",
             "02:00:5e:10:0a",
             "02:00:5e:10:0a:",
             "02:00:5e:10:0a:f",
             "02:00:5e:10:0a:ff:",
             "02:00:5e:10:0a:ff:00",
             "02-00-5e-10-0a-ff",
             "02:00:5e:10:0a-ff",
             "02005e100aff",
             "02:00:5e:10:0a:fg",
             "02:00:5e:10:0a:  ",
             "02:00:5e:10:0a: f",
             "02:00:5e:10:0a:f ",
             " 2:00:5e:10:0a:ff",
             "0:002:5e:10:0a:ff",
         }) {
        EXPECT_FALSE(MacAddress::parse(text).has_value()) << '"' << text << '"';
    }
}

TEST(MacAddress, GroupBit) {
    EXPECT_TRUE(MacAddress::broadcast().is_multicast());
    // IPv4 multicast maps onto 01:00:5e (RFC 1112 §6.4).
    const MacAddress group({0x01, 0x00, 0x5e, 0x00, 0x00, 0x01});
    EXPECT_TRUE(group.is_multicast());
    EXPECT_FALSE(group.is_broadcast());
    // Only the first byte's lowest bit counts.
    EXPECT_FALSE(MacAddress({0xfe, 0xff, 0xff, 0xff, 0xff, 0xff}).is_multicast());
}

TEST(MacAddress, ReadTakesSixBytesOrFails) {
    const std::array<std::uint8_t, 7> data{1, 2, 3, 4, 5, 6, 7};
    Reader in(data);
    EXPECT_EQ(MacAddress::read(in), MacAddress({1, 2, 3, 4, 5, 6}));
    EXPECT_TRUE(in.ok());
    EXPECT_EQ(in.remaining(), 1u);

    Reader cut(std::span(data).first(5));
    EXPECT_EQ(MacAddress::read(cut), MacAddress{});
    EXPECT_FALSE(cut.ok());
}

TEST(Ipv4Address, ParseAndPrint) {
    EXPECT_EQ(Ipv4Address::parse("192.168.0.199"), Ipv4Address(192, 168, 0, 199));
    EXPECT_EQ(Ipv4Address::parse("0.0.0.0"), Ipv4Address{});
    EXPECT_EQ(Ipv4Address::parse("255.255.255.255"), Ipv4Address(0xffffffff));
    EXPECT_EQ(Ipv4Address(192, 168, 0, 199).to_string(), "192.168.0.199");
    EXPECT_EQ(Ipv4Address{}.to_string(), "0.0.0.0");
}

TEST(Ipv4Address, ParseRejectsAnythingElse) {
    for (const std::string_view text : {
             "",
             ".",
             "...",
             "10",
             "10.0.1",
             "10.0.0.",
             "10.0.0.1.",
             "10.0.0.1.2",
             ".10.0.0.1",
             "10..0.1",
             "10.0.0.256",
             "10.0.0.99999999999999999999",
             "10.0.0.-1",
             "10.0.0.+1",
             "10.0.0.0x1",
             "10.0.0.a",
             "10,0,0,1",
             " 10.0.0.1",
             "10.0.0.1 ",
             "10.0. 0.1",
             "10.0.0.01",
             "010.0.0.1",
             "10.0.00.1",
         }) {
        EXPECT_FALSE(Ipv4Address::parse(text).has_value()) << '"' << text << '"';
    }
}

// A string_view needn't be null-terminated, so the parser has to stop at its end.
TEST(Ipv4Address, ParseStopsAtTheEndOfTheView) {
    const std::string_view text = "10.0.0.123";
    EXPECT_EQ(Ipv4Address::parse(text.substr(0, 8)), Ipv4Address(10, 0, 0, 1));
    EXPECT_FALSE(Ipv4Address::parse(text.substr(0, 7)).has_value());
}

TEST(Ipv4Address, OrderIsNumeric) {
    EXPECT_LT(Ipv4Address(9, 255, 255, 255), Ipv4Address(10, 0, 0, 0));
    EXPECT_LT(Ipv4Address(10, 0, 0, 2), Ipv4Address(10, 0, 0, 10));
    EXPECT_LT(Ipv4Address(127, 0, 0, 1), Ipv4Address(128, 0, 0, 1));
}

TEST(Address, RandomRoundTrips) {
    const auto seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    std::mt19937_64 rng(seed);
    for (int round = 0; round < 2000; ++round) {
        const Ipv4Address ip(static_cast<std::uint32_t>(rng()));
        ASSERT_EQ(Ipv4Address::parse(ip.to_string()), ip) << ip.to_string();

        std::array<std::uint8_t, MacAddress::kSize> bytes{};
        for (auto& b : bytes) b = static_cast<std::uint8_t>(rng());
        const MacAddress mac(bytes);
        ASSERT_EQ(MacAddress::parse(mac.to_string()), mac) << mac.to_string();
    }
}

TEST(Address, WorkAsHashKeys) {
    std::unordered_set<Ipv4Address> ips{Ipv4Address(10, 0, 0, 1), Ipv4Address(10, 0, 0, 2)};
    EXPECT_FALSE(ips.insert(Ipv4Address(10, 0, 0, 1)).second);
    EXPECT_TRUE(ips.contains(Ipv4Address(10, 0, 0, 2)));
    EXPECT_FALSE(ips.contains(Ipv4Address(10, 0, 0, 3)));

    // Every byte has to reach the hash, or neighbours on one link would collide.
    std::unordered_set<std::size_t> hashes{std::hash<MacAddress>{}(MacAddress{})};
    for (std::size_t i = 0; i < MacAddress::kSize; ++i) {
        std::array<std::uint8_t, MacAddress::kSize> bytes{};
        bytes[i] = 1;
        EXPECT_TRUE(hashes.insert(std::hash<MacAddress>{}(MacAddress(bytes))).second) << i;
    }
}
