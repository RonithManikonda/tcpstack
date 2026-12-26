#include "tcpstack/arp.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <string_view>
#include <vector>

#include "seed.hpp"
#include "tcpstack/hex.hpp"

using tcpstack::ArpCache;
using tcpstack::ArpCacheConfig;
using tcpstack::ArpOperation;
using tcpstack::ArpPacket;
using tcpstack::Instant;
using tcpstack::Ipv4Address;
using tcpstack::MacAddress;
using tcpstack::parse_arp;
using tcpstack::write_arp;
using tcpstack::Writer;
using Bytes = std::vector<std::uint8_t>;
using HoldResult = ArpCache::HoldResult;
using namespace std::chrono_literals;

namespace {

Bytes hex(std::string_view text) {
    const auto bytes = tcpstack::parse_hex(text);
    EXPECT_TRUE(bytes.has_value()) << text;
    return bytes.value_or(Bytes{});
}

// Who has 10.0.0.2? Tell 10.0.0.1 (02:00:00:00:00:01).
constexpr std::string_view kRequestHex =
    "0001 0800 06 04 0001 020000000001 0a000001 000000000000 0a000002";

const ArpPacket kRequest{
    .operation = ArpOperation::request,
    .sender_mac = MacAddress({0x02, 0, 0, 0, 0, 0x01}),
    .sender_ip = Ipv4Address(10, 0, 0, 1),
    .target_mac = MacAddress{},
    .target_ip = Ipv4Address(10, 0, 0, 2),
};

const Ipv4Address kIp(10, 0, 0, 7);
const MacAddress kMac({0x02, 0, 0, 0, 0, 0x07});
const MacAddress kOtherMac({0x02, 0, 0, 0, 0, 0x08});

Instant at(std::chrono::milliseconds ms) { return Instant(ms); }

Ipv4Address nth_ip(std::uint32_t n) { return Ipv4Address(0x0a000000 + n); }

}  // namespace

TEST(Arp, ParseRequest) {
    const auto parsed = parse_arp(hex(kRequestHex));
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(*parsed, kRequest);
}

TEST(Arp, WriteMatchesTheWireBytes) {
    std::array<std::uint8_t, ArpPacket::kSize> buffer{};
    Writer out(buffer);
    write_arp(out, kRequest);
    ASSERT_TRUE(out.ok());
    EXPECT_EQ(Bytes(out.written().begin(), out.written().end()), hex(kRequestHex));
}

TEST(Arp, RoundTripReply) {
    const ArpPacket reply{
        .operation = ArpOperation::reply,
        .sender_mac = MacAddress({0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}),
        .sender_ip = Ipv4Address(192, 168, 1, 20),
        .target_mac = MacAddress({0x02, 0, 0, 0, 0, 0x01}),
        .target_ip = Ipv4Address(192, 168, 1, 1),
    };
    std::array<std::uint8_t, ArpPacket::kSize> buffer{};
    Writer out(buffer);
    write_arp(out, reply);
    EXPECT_EQ(parse_arp(out.written()), reply);
}

// A 60-byte Ethernet frame carries ARP's 28 bytes plus 18 bytes of padding.
TEST(Arp, IgnoresEthernetPadding) {
    Bytes packet = hex(kRequestHex);
    packet.resize(46, 0);
    EXPECT_EQ(parse_arp(packet), kRequest);
}

TEST(Arp, EveryTruncationFails) {
    const Bytes packet = hex(kRequestHex);
    for (std::size_t n = 0; n < packet.size(); ++n) {
        EXPECT_FALSE(parse_arp(std::span(packet).first(n)).has_value()) << n << " bytes";
    }
}

TEST(Arp, RejectsOtherHardwareAndProtocols) {
    struct Case {
        std::size_t offset;
        std::uint8_t value;
        const char* what;
    };
    const Case cases[] = {
        {1, 6, "hardware type 6 (IEEE 802)"},
        {2, 0x86, "protocol type 0x86dd (IPv6)"},
        {4, 8, "hardware length 8"},
        {5, 16, "protocol length 16"},
        {7, 0, "operation 0"},
        {7, 3, "operation 3 (RARP request)"},
    };
    for (const auto& c : cases) {
        Bytes packet = hex(kRequestHex);
        packet[c.offset] = c.value;
        EXPECT_FALSE(parse_arp(packet).has_value()) << c.what;
    }
}

TEST(Arp, WriteFailsIfTheBufferIsTooSmall) {
    std::array<std::uint8_t, ArpPacket::kSize> buffer{};
    for (std::size_t n = 0; n < buffer.size(); ++n) {
        Writer out{std::span(buffer).first(n)};
        write_arp(out, kRequest);
        EXPECT_FALSE(out.ok()) << n << " bytes";
        EXPECT_EQ(out.size(), 0u);
    }
}

TEST(ArpCache, LookupFindsInsertedEntryUntilItExpires) {
    ArpCache cache({.lifetime = 60s});
    EXPECT_EQ(cache.lookup(kIp, at(0ms)), std::nullopt);

    cache.insert(kIp, kMac, at(1000ms));
    EXPECT_EQ(cache.lookup(kIp, at(1000ms)), kMac);
    EXPECT_EQ(cache.lookup(kIp, at(60999ms)), kMac);
    // Expired exactly one lifetime after it was learned.
    EXPECT_EQ(cache.lookup(kIp, at(61000ms)), std::nullopt);
}

TEST(ArpCache, InsertReplacesAndRestartsTheLifetime) {
    ArpCache cache({.lifetime = 10s});
    cache.insert(kIp, kMac, at(0ms));
    cache.insert(kIp, kOtherMac, at(5000ms));
    EXPECT_EQ(cache.lookup(kIp, at(12000ms)), kOtherMac);
    EXPECT_EQ(cache.size(), 1u);
}

// RFC 826, "Packet Reception": the merge step updates a known sender but only
// adds an entry when the packet was aimed at us, which is insert's job.
TEST(ArpCache, RefreshOnlyUpdatesKnownEntries) {
    ArpCache cache({.lifetime = 10s});
    std::vector<ArpCache::Packet> released;
    EXPECT_FALSE(cache.refresh(kIp, kMac, at(0ms), released));
    EXPECT_EQ(cache.size(), 0u);

    cache.insert(kIp, kMac, at(0ms));
    EXPECT_TRUE(cache.refresh(kIp, kOtherMac, at(8000ms), released));
    EXPECT_EQ(cache.lookup(kIp, at(17000ms)), kOtherMac);
}

TEST(ArpCache, FullCacheEvictsTheEntryClosestToExpiry) {
    ArpCache cache({.capacity = 3, .lifetime = 10s});
    cache.insert(nth_ip(1), kMac, at(0ms));
    cache.insert(nth_ip(2), kMac, at(1000ms));
    cache.insert(nth_ip(3), kMac, at(2000ms));
    cache.insert(nth_ip(1), kMac, at(3000ms));  // confirmed again: now the newest

    cache.insert(nth_ip(4), kMac, at(4000ms));
    EXPECT_EQ(cache.size(), 3u);
    EXPECT_EQ(cache.lookup(nth_ip(2), at(4000ms)), std::nullopt);
    EXPECT_EQ(cache.lookup(nth_ip(1), at(4000ms)), kMac);
    EXPECT_EQ(cache.stats().evicted, 1u);
}

// Neighbours learned at the same instant are equally close to expiry. Which one
// goes must not depend on the order they were learned in or on the hash table,
// or the same seed could play out differently on another standard library.
TEST(ArpCache, EvictionTiesGoToTheLowestAddress) {
    constexpr std::uint32_t kCount = 16;
    for (const bool ascending : {true, false}) {
        SCOPED_TRACE(ascending ? "learned in ascending order" : "learned in descending order");
        ArpCache cache({.capacity = kCount, .lifetime = 10s});
        for (std::uint32_t i = 0; i < kCount; ++i) {
            cache.insert(nth_ip(ascending ? i : kCount - 1 - i), kMac, at(0ms));
        }
        for (std::uint32_t i = 0; i < kCount; ++i) {
            ASSERT_EQ(cache.lookup(nth_ip(i), at(1ms)), kMac) << i;
            cache.insert(nth_ip(100 + i), kMac, at(1ms));
            ASSERT_EQ(cache.lookup(nth_ip(i), at(1ms)), std::nullopt) << i;
            ASSERT_EQ(cache.size(), kCount);
        }
        EXPECT_EQ(cache.stats().evicted, kCount);
    }
}

TEST(ArpCache, ReplacingAnExpiredEntryIsNotCountedAsEviction) {
    ArpCache cache({.capacity = 1, .lifetime = 10s});
    cache.insert(nth_ip(1), kMac, at(0ms));
    cache.insert(nth_ip(2), kMac, at(20000ms));
    EXPECT_EQ(cache.stats().evicted, 0u);
    EXPECT_EQ(cache.lookup(nth_ip(2), at(20000ms)), kMac);
}

TEST(ArpCache, ZeroCapacityStoresNothingButStillReleases) {
    ArpCache cache({.capacity = 0});
    cache.hold(kIp, hex("01"), at(0ms));
    EXPECT_EQ(cache.insert(kIp, kMac, at(0ms)).size(), 1u);
    EXPECT_EQ(cache.lookup(kIp, at(0ms)), std::nullopt);
}

TEST(ArpCache, HeldPacketsAreReleasedInOrderByTheAnswer) {
    ArpCache cache;
    EXPECT_EQ(cache.hold(kIp, hex("01"), at(0ms)), HoldResult::first);
    EXPECT_EQ(cache.hold(kIp, hex("02 02"), at(10ms)), HoldResult::queued);
    EXPECT_EQ(cache.pending_addresses(), 1u);

    const auto released = cache.insert(kIp, kMac, at(20ms));
    ASSERT_EQ(released.size(), 2u);
    EXPECT_EQ(released[0], hex("01"));
    EXPECT_EQ(released[1], hex("02 02"));
    EXPECT_EQ(cache.pending_addresses(), 0u);
}

TEST(ArpCache, RefreshAlsoReleasesHeldPackets) {
    ArpCache cache;
    cache.insert(kIp, kMac, at(0ms));
    cache.hold(kIp, hex("aa"), at(0ms));
    std::vector<ArpCache::Packet> released;
    ASSERT_TRUE(cache.refresh(kIp, kMac, at(1ms), released));
    ASSERT_EQ(released.size(), 1u);
    EXPECT_EQ(released[0], hex("aa"));
}

// RFC 1122 §2.3.2.2: keep at least the latest packet for an unresolved address.
TEST(ArpCache, FullQueueDropsTheOldestPacket) {
    ArpCache cache({.max_packets_per_address = 2});
    cache.hold(kIp, hex("01"), at(0ms));
    cache.hold(kIp, hex("02"), at(0ms));
    cache.hold(kIp, hex("03"), at(0ms));
    EXPECT_EQ(cache.stats().pending_overflow, 1u);

    const auto released = cache.insert(kIp, kMac, at(0ms));
    ASSERT_EQ(released.size(), 2u);
    EXPECT_EQ(released[0], hex("02"));
    EXPECT_EQ(released[1], hex("03"));
}

TEST(ArpCache, TooManyUnresolvedAddressesDropsTheNewOne) {
    ArpCache cache({.max_pending_addresses = 2});
    EXPECT_EQ(cache.hold(nth_ip(1), hex("01"), at(0ms)), HoldResult::first);
    EXPECT_EQ(cache.hold(nth_ip(2), hex("02"), at(0ms)), HoldResult::first);
    EXPECT_EQ(cache.hold(nth_ip(3), hex("03"), at(0ms)), HoldResult::dropped);
    // An address already waiting can still queue more.
    EXPECT_EQ(cache.hold(nth_ip(1), hex("04"), at(0ms)), HoldResult::queued);
    EXPECT_EQ(cache.stats().pending_overflow, 1u);
    EXPECT_EQ(cache.pending_addresses(), 2u);
}

TEST(ArpCache, TimedOutResolutionsMakeRoomForNewOnes) {
    ArpCache cache({.max_pending_addresses = 1, .resolve_timeout = 3s});
    cache.hold(nth_ip(1), hex("01"), at(0ms));
    EXPECT_EQ(cache.hold(nth_ip(2), hex("02"), at(2999ms)), HoldResult::dropped);
    EXPECT_EQ(cache.hold(nth_ip(2), hex("02"), at(3000ms)), HoldResult::first);
    EXPECT_EQ(cache.stats().pending_timed_out, 1u);
}

TEST(ArpCache, HoldAfterTimeoutStartsOverAndAsksAgain) {
    ArpCache cache({.resolve_timeout = 3s});
    cache.hold(kIp, hex("01"), at(0ms));
    cache.hold(kIp, hex("02"), at(1000ms));
    EXPECT_EQ(cache.hold(kIp, hex("03"), at(3000ms)), HoldResult::first);
    EXPECT_EQ(cache.stats().pending_timed_out, 2u);

    const auto released = cache.insert(kIp, kMac, at(3500ms));
    ASSERT_EQ(released.size(), 1u);
    EXPECT_EQ(released[0], hex("03"));
}

TEST(ArpCache, ExpireFreesEntriesAndStaleResolutions) {
    ArpCache cache({.lifetime = 10s, .resolve_timeout = 3s});
    cache.insert(nth_ip(1), kMac, at(0ms));
    cache.insert(nth_ip(2), kMac, at(5000ms));
    cache.hold(nth_ip(3), hex("01"), at(0ms));
    cache.hold(nth_ip(4), hex("02"), at(9000ms));

    cache.expire(at(10000ms));
    EXPECT_EQ(cache.size(), 1u);
    EXPECT_EQ(cache.lookup(nth_ip(2), at(10000ms)), kMac);
    EXPECT_EQ(cache.pending_addresses(), 1u);
    EXPECT_EQ(cache.stats().pending_timed_out, 1u);
}

// Random operations over a small address space must never break a limit, and
// every held packet must leave exactly once: released, dropped or timed out.
TEST(ArpCache, RandomOperationsStayWithinBounds) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    std::mt19937_64 rng(seed);

    const ArpCacheConfig config{
        .capacity = 8,
        .lifetime = 5s,
        .max_pending_addresses = 4,
        .max_packets_per_address = 3,
        .resolve_timeout = 1s,
    };
    ArpCache cache(config);
    std::uint64_t held = 0;
    std::uint64_t released = 0;
    std::uint64_t refused = 0;
    auto now = at(0ms);

    for (int i = 0; i < 20000; ++i) {
        now += std::chrono::milliseconds(rng() % 50);
        const auto ip = nth_ip(static_cast<std::uint32_t>(rng() % 24));
        switch (rng() % 5) {
            case 0:
            case 1: {
                const Bytes packet(1 + rng() % 4, static_cast<std::uint8_t>(i));
                if (cache.hold(ip, packet, now) == HoldResult::dropped) ++refused;
                ++held;
                break;
            }
            case 2:
                released += cache.insert(ip, kMac, now).size();
                break;
            case 3: {
                std::vector<ArpCache::Packet> out;
                cache.refresh(ip, kOtherMac, now, out);
                released += out.size();
                break;
            }
            default:
                cache.expire(now);
                break;
        }
        ASSERT_LE(cache.size(), config.capacity);
        ASSERT_LE(cache.pending_addresses(), config.max_pending_addresses);
    }

    // Collect whatever is still waiting.
    for (std::uint32_t n = 0; n < 24; ++n) released += cache.insert(nth_ip(n), kMac, now).size();
    const auto& stats = cache.stats();
    // A refused hold counts in pending_overflow but was never stored.
    EXPECT_EQ(held - refused, released + (stats.pending_overflow - refused) + stats.pending_timed_out);
}
