// Impairments on sim::Link. The perfect link is covered by test_link.cpp.
#include <gtest/gtest.h>

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "seed.hpp"
#include "tcpstack/checksum.hpp"
#include "tcpstack/sim/link.hpp"
#include "tcpstack/sim/random.hpp"

using tcpstack::Duration;
using tcpstack::Frame;
using tcpstack::Instant;
using tcpstack::internet_checksum;
using tcpstack::sim::below;
using tcpstack::sim::chance;
using tcpstack::sim::Clock;
using tcpstack::sim::EventQueue;
using tcpstack::sim::Impairments;
using tcpstack::sim::Link;
using tcpstack::sim::LinkConfig;
using tcpstack::sim::LinkStats;
using tcpstack::sim::Rng;
using namespace std::chrono_literals;

namespace {

// A frame that carries its number in the first four bytes.
Frame numbered_frame(std::uint32_t number, std::size_t size = 64) {
    Frame frame(size, 0x5a);
    for (std::size_t i = 0; i < 4; ++i) frame[i] = static_cast<std::uint8_t>(number >> (24 - 8 * i));
    return frame;
}

std::uint32_t number_of(const Frame& frame) {
    std::uint32_t number = 0;
    for (std::size_t i = 0; i < 4; ++i) number = number << 8 | frame[i];
    return number;
}

struct Arrival {
    Instant at;
    Frame frame;

    bool operator==(const Arrival&) const = default;
};

// A link that records everything that arrives at either end.
struct Fixture {
    Clock clock;
    EventQueue events{clock};
    Rng rng;
    Link link;
    std::vector<Arrival> at_a;
    std::vector<Arrival> at_b;

    Fixture(const LinkConfig& config, std::uint64_t seed) : rng(seed), link(events, config, rng) {
        link.a().set_on_arrival([this] { at_a.push_back({clock.now(), *link.a().receive()}); });
        link.b().set_on_arrival([this] { at_b.push_back({clock.now(), *link.b().receive()}); });
    }

    // Sends `count` numbered frames from a, one every `gap`, and waits for them.
    void send(std::uint32_t count, Duration gap = 10us, std::size_t size = 64) {
        for (std::uint32_t i = 0; i < count; ++i) {
            ASSERT_TRUE(link.a().transmit(numbered_frame(i, size)));
            events.run_until(clock.now() + gap);
        }
        events.run_until(clock.now() + 1s);
    }
};

LinkConfig a_to_b(const Impairments& impairments) {
    LinkConfig config;
    config.a_to_b = impairments;
    return config;
}

void expect_balanced(const LinkStats& stats) {
    EXPECT_EQ(stats.sent - stats.lost + stats.duplicated,
              stats.delivered + stats.dropped_receive_full);
}

}  // namespace

TEST(SimRandom, ChanceIsExactAtTheEnds) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    Rng rng(seed);
    for (int i = 0; i < 1000; ++i) {
        EXPECT_FALSE(chance(rng, 0));
        EXPECT_TRUE(chance(rng, 1));
        EXPECT_LT(below(rng, 3), 3u);
        EXPECT_EQ(below(rng, 1), 0u);
    }
}

TEST(SimImpairments, APerfectLinkDrawsNothing) {
    Fixture f(LinkConfig{}, 1);
    f.send(100);
    EXPECT_EQ(f.at_b.size(), 100u);
    EXPECT_EQ(f.rng, Rng(1));
}

TEST(SimImpairments, ApplyToOneDirectionOnly) {
    Fixture f(a_to_b({.loss = 1}), test_seed());
    for (std::uint32_t i = 0; i < 20; ++i) {
        EXPECT_TRUE(f.link.a().transmit(numbered_frame(i)));  // the sender can't tell
        EXPECT_TRUE(f.link.b().transmit(numbered_frame(i)));
    }
    f.events.run_until(Instant(1s));
    EXPECT_TRUE(f.at_b.empty());
    EXPECT_EQ(f.at_a.size(), 20u);
    EXPECT_EQ(f.link.a().sent_stats().sent, 20u);
    EXPECT_EQ(f.link.a().sent_stats().lost, 20u);
    EXPECT_EQ(f.link.b().sent_stats().lost, 0u);

    LinkConfig other_way;
    other_way.b_to_a.loss = 1;
    Fixture g(other_way, test_seed());
    EXPECT_TRUE(g.link.a().transmit(numbered_frame(0)));
    EXPECT_TRUE(g.link.b().transmit(numbered_frame(0)));
    g.events.run_until(Instant(1s));
    EXPECT_EQ(g.at_b.size(), 1u);
    EXPECT_TRUE(g.at_a.empty());
}

TEST(SimImpairments, ALostFrameStillUsesTheWire) {
    LinkConfig config = a_to_b({.loss = 1});
    config.queue_limit = 1;
    Fixture f(config, test_seed());
    ASSERT_TRUE(f.link.a().transmit(numbered_frame(0)));
    EXPECT_FALSE(f.link.a().transmit(numbered_frame(1)));
    f.events.run_until(Instant(f.link.transmission_time(64)));
    EXPECT_TRUE(f.link.a().transmit(numbered_frame(2)));
}

TEST(SimImpairments, DuplicatesArriveTogether) {
    Fixture f(a_to_b({.duplicate = 1}), test_seed());
    f.send(50);
    ASSERT_EQ(f.at_b.size(), 100u);
    for (std::uint32_t i = 0; i < 50; ++i) {
        EXPECT_EQ(f.at_b[2 * i].frame, numbered_frame(i));
        EXPECT_EQ(f.at_b[2 * i], f.at_b[2 * i + 1]);
    }
    EXPECT_EQ(f.link.a().sent_stats().sent, 50u);
    EXPECT_EQ(f.link.a().sent_stats().duplicated, 50u);
}

TEST(SimImpairments, CorruptionFlipsOneBitAnywhere) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    Fixture f(a_to_b({.corrupt = 1}), seed);
    f.send(4000, 10us, 16);
    ASSERT_EQ(f.at_b.size(), 4000u);

    std::set<std::size_t> flipped;
    for (std::uint32_t i = 0; i < 4000; ++i) {
        const Frame original = numbered_frame(i, 16);
        const Frame& damaged = f.at_b[i].frame;
        ASSERT_EQ(damaged.size(), original.size());
        int bits = 0;
        for (std::size_t byte = 0; byte < original.size(); ++byte) {
            const auto difference = static_cast<std::uint8_t>(original[byte] ^ damaged[byte]);
            if (difference == 0) continue;
            bits += std::popcount(difference);
            flipped.insert(8 * byte + static_cast<std::size_t>(std::countl_zero(difference)));
        }
        ASSERT_EQ(bits, 1) << "frame " << i;
        // The reason for flipping only one: the checksum can't miss it.
        ASSERT_NE(internet_checksum(damaged), internet_checksum(original)) << "frame " << i;
    }
    EXPECT_EQ(flipped.size(), 16u * 8u);  // no bit is out of reach
    EXPECT_EQ(f.link.a().sent_stats().corrupted, 4000u);
}

TEST(SimImpairments, CopiesAreCorruptedSeparately) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    Fixture f(a_to_b({.duplicate = 1, .corrupt = 0.5}), seed);
    f.send(200);
    ASSERT_EQ(f.at_b.size(), 400u);
    int one_good_one_bad = 0;
    for (std::uint32_t i = 0; i < 200; ++i) {
        const bool first = f.at_b[2 * i].frame == numbered_frame(i);
        const bool second = f.at_b[2 * i + 1].frame == numbered_frame(i);
        one_good_one_bad += first != second;
    }
    EXPECT_GT(one_good_one_bad, 0);
}

TEST(SimImpairments, ReorderingLetsLaterFramesOvertake) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    Fixture f(a_to_b({.reorder = 0.2, .reorder_delay = 100us}), seed);
    f.send(1000);
    ASSERT_EQ(f.at_b.size(), 1000u);

    std::set<std::uint32_t> seen;
    std::uint64_t late = 0;
    int overtaken = 0;
    std::uint32_t highest = 0;
    for (const auto& [at, frame] : f.at_b) {
        const std::uint32_t number = number_of(frame);
        EXPECT_EQ(frame, numbered_frame(number));
        EXPECT_TRUE(seen.insert(number).second) << number;
        // One frame every 10 us never queues, so its undisturbed arrival is known.
        const Instant on_time = Instant(number * 10us + f.link.transmission_time(64) + 1ms);
        EXPECT_GE(at, on_time);
        EXPECT_LE(at, on_time + 100us);
        late += at != on_time;
        overtaken += number < highest;
        highest = std::max(highest, number);
    }
    EXPECT_GT(overtaken, 0);
    EXPECT_EQ(late, f.link.a().sent_stats().delayed);  // a held-back frame is never on time
}

TEST(SimImpairments, AHeldBackFrameIsAlwaysLate) {
    // With the shortest possible bound there is only one delay to pick.
    Fixture f(a_to_b({.reorder = 1, .reorder_delay = 1ns}), test_seed());
    f.send(10);
    ASSERT_EQ(f.at_b.size(), 10u);
    for (std::uint32_t i = 0; i < 10; ++i) {
        EXPECT_EQ(f.at_b[i].at, Instant(i * 10us + f.link.transmission_time(64) + 1ms + 1ns));
    }
}

TEST(SimImpairments, RatesAreAboutRight) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    Fixture f(a_to_b({.loss = 0.1, .duplicate = 0.1, .reorder = 0.1, .corrupt = 0.1}), seed);
    f.send(20'000);
    const LinkStats& stats = f.link.a().sent_stats();
    // Standard deviations are under 45, so these margins hold for any seed you
    // are likely to try.
    EXPECT_NEAR(static_cast<double>(stats.lost), 2000, 300);
    EXPECT_NEAR(static_cast<double>(stats.duplicated), 1800, 300);
    EXPECT_NEAR(static_cast<double>(stats.delayed), 1980, 300);
    EXPECT_NEAR(static_cast<double>(stats.corrupted), 1980, 300);
    expect_balanced(stats);
}

TEST(SimImpairments, TheSeedDecidesEverything) {
    const Impairments rough{.loss = 0.2, .duplicate = 0.2, .reorder = 0.3, .corrupt = 0.2};
    LinkConfig config;
    config.a_to_b = rough;
    config.b_to_a = rough;
    config.queue_limit = 4;
    const auto run = [&](std::uint64_t seed) {
        // The traffic draws from the same Rng as the link, as a real run's would.
        Fixture f(config, seed);
        for (std::uint32_t i = 0; i < 1000; ++i) {
            auto& end = below(f.rng, 2) == 0 ? f.link.a() : f.link.b();
            end.transmit(numbered_frame(i, 14 + static_cast<std::size_t>(below(f.rng, 1501))));
            f.events.run_until(f.clock.now() + Duration(static_cast<Duration::rep>(below(f.rng, 100'000))));
        }
        f.events.run_until(f.clock.now() + 1s);
        expect_balanced(f.link.a().sent_stats());
        expect_balanced(f.link.b().sent_stats());
        return std::pair(std::move(f.at_a), std::move(f.at_b));
    };
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    const auto first = run(seed);
    EXPECT_TRUE(first == run(seed));
    EXPECT_FALSE(first == run(seed + 1));
}

// A fixed seed and its expected result, so that a seed from a failing CI run on
// Linux means the same thing on a Mac.
TEST(SimImpairments, ASeedMeansTheSameOnEveryPlatform) {
    Fixture f(a_to_b({.loss = 0.5}), 42);
    f.send(32);
    std::string fates(32, '.');
    for (const auto& arrival : f.at_b) fates[number_of(arrival.frame)] = '#';
    EXPECT_EQ(fates, "###.#.#....######...#.....#.#.#.");
}

TEST(SimImpairments, RefusesBadSettings) {
    Clock clock;
    EventQueue events(clock);
    Rng rng(1);
    const auto build = [&](const Impairments& impairments) {
        LinkConfig forwards;
        forwards.a_to_b = impairments;
        Link one(events, forwards, rng);
        LinkConfig backwards;
        backwards.b_to_a = impairments;
        Link two(events, backwards, rng);
    };
    EXPECT_NO_THROW(build({.loss = 1, .duplicate = 1, .reorder = 1, .corrupt = 1}));
    EXPECT_THROW(build({.loss = -0.1}), std::invalid_argument);
    EXPECT_THROW(build({.duplicate = 1.1}), std::invalid_argument);
    EXPECT_THROW(build({.corrupt = std::numeric_limits<double>::quiet_NaN()}),
                 std::invalid_argument);
    EXPECT_THROW(build({.reorder = 0.1, .reorder_delay = 0ns}), std::invalid_argument);
    EXPECT_NO_THROW(build({.reorder_delay = 0ns}));  // unused, so harmless

    // Impairments without an Rng would silently do nothing.
    EXPECT_THROW(Link(events, a_to_b({.loss = 0.1})), std::invalid_argument);
}
