#include "tcpstack/sim/link.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <random>
#include <vector>

#include "seed.hpp"
#include "tcpstack/net_device.hpp"

using tcpstack::Duration;
using tcpstack::Frame;
using tcpstack::Instant;
using tcpstack::NetDevice;
using tcpstack::sim::Clock;
using tcpstack::sim::EventQueue;
using tcpstack::sim::Link;
using tcpstack::sim::LinkConfig;
using tcpstack::sim::LinkStats;
using namespace std::chrono_literals;

namespace {

// Not a valid Ethernet frame, which the link doesn't care about: just `size`
// bytes that say which frame they are.
Frame make_frame(std::size_t size, std::uint8_t tag) {
    Frame frame(size);
    for (std::size_t i = 0; i < size; ++i) frame[i] = static_cast<std::uint8_t>(tag + i);
    return frame;
}

// At 100 Mbit/s a byte takes 80 ns. With 24 bytes of preamble, FCS and gap, a
// 1000-byte frame is on the wire for 1024 * 80 ns.
constexpr Duration kThousandByteFrame = 81'920ns;

struct Fixture {
    Clock clock;
    EventQueue events{clock};
    Link link;

    explicit Fixture(const LinkConfig& config = {}) : link(events, config) {}
};

}  // namespace

TEST(SimLink, TransmissionTimeFollowsTheBitRate) {
    Fixture f;
    EXPECT_EQ(f.link.transmission_time(1000), kThousandByteFrame);
    EXPECT_EQ(f.link.transmission_time(1514), 1538 * 80ns);
    // Anything shorter than 60 bytes is padded to 60 by the sender.
    EXPECT_EQ(f.link.transmission_time(14), 84 * 80ns);
    EXPECT_EQ(f.link.transmission_time(60), 84 * 80ns);
    EXPECT_EQ(f.link.transmission_time(61), 85 * 80ns);
}

TEST(SimLink, TransmissionTimeRoundsUp) {
    // 7 Gbit/s doesn't divide evenly: a 60-byte frame takes 68.57 ns, and a
    // frame must never be on the wire for less than its size allows.
    LinkConfig config;
    config.bits_per_second = 7'000'000'000;
    config.per_frame_overhead = 0;
    Fixture f(config);
    EXPECT_EQ(f.link.transmission_time(60), 69ns);
}

TEST(SimLink, FrameArrivesAfterSendingTimeAndLatency) {
    Fixture f;
    const Frame frame = make_frame(1000, 1);
    ASSERT_TRUE(f.link.a().transmit(frame));
    EXPECT_FALSE(f.link.b().receive().has_value());

    const Instant arrival = Instant(1ms + kThousandByteFrame);
    f.events.run_until(arrival - 1ns);
    EXPECT_FALSE(f.link.b().receive().has_value());
    f.events.run_until(arrival);
    const auto received = f.link.b().receive();
    ASSERT_TRUE(received.has_value());
    EXPECT_EQ(*received, frame);
    EXPECT_FALSE(f.link.b().receive().has_value());
    EXPECT_FALSE(f.link.a().receive().has_value());  // nothing came back
}

TEST(SimLink, UnlimitedBandwidthCostsOnlyLatency) {
    LinkConfig config;
    config.bits_per_second = 0;
    config.latency = 5ms;
    Fixture f(config);
    for (std::uint8_t i = 0; i < 10; ++i) ASSERT_TRUE(f.link.a().transmit(make_frame(1514, i)));
    f.events.run_until(Instant(5ms));
    for (std::uint8_t i = 0; i < 10; ++i) {
        const auto received = f.link.b().receive();
        ASSERT_TRUE(received.has_value());
        EXPECT_EQ(*received, make_frame(1514, i));
    }
}

TEST(SimLink, BackToBackFramesQueueBehindEachOther) {
    Fixture f;
    std::vector<Instant> arrivals;
    f.link.b().set_on_arrival([&] { arrivals.push_back(f.clock.now()); });
    for (std::uint8_t i = 0; i < 3; ++i) ASSERT_TRUE(f.link.a().transmit(make_frame(1000, i)));
    f.events.run_until(Instant(1s));

    const Instant first = Instant(1ms + kThousandByteFrame);
    const std::vector<Instant> expected{first, first + kThousandByteFrame,
                                        first + 2 * kThousandByteFrame};
    EXPECT_EQ(arrivals, expected);
    for (std::uint8_t i = 0; i < 3; ++i) EXPECT_EQ(f.link.b().receive(), make_frame(1000, i));
}

TEST(SimLink, AnIdleWireStartsSendingAtOnce) {
    Fixture f;
    ASSERT_TRUE(f.link.a().transmit(make_frame(1000, 0)));
    f.events.run_until(Instant(10ms));  // long after the first frame
    ASSERT_TRUE(f.link.a().transmit(make_frame(1000, 1)));
    std::optional<Instant> arrival;
    f.link.b().set_on_arrival([&] { arrival = f.clock.now(); });
    f.events.run_until(Instant(1s));
    EXPECT_EQ(arrival, Instant(10ms + 1ms + kThousandByteFrame));
}

TEST(SimLink, DirectionsAreIndependent) {
    // Full duplex: traffic one way doesn't slow the other.
    Fixture f;
    std::optional<Instant> at_a;
    std::optional<Instant> at_b;
    f.link.a().set_on_arrival([&] { at_a = f.clock.now(); });
    f.link.b().set_on_arrival([&] { at_b = f.clock.now(); });
    ASSERT_TRUE(f.link.a().transmit(make_frame(1000, 1)));
    ASSERT_TRUE(f.link.b().transmit(make_frame(1000, 2)));
    f.events.run_until(Instant(1s));
    EXPECT_EQ(at_a, Instant(1ms + kThousandByteFrame));
    EXPECT_EQ(at_a, at_b);
    EXPECT_EQ(f.link.a().receive(), make_frame(1000, 2));
    EXPECT_EQ(f.link.b().receive(), make_frame(1000, 1));
}

TEST(SimLink, EnforcesTheMtu) {
    Fixture f;
    NetDevice& device = f.link.a();  // used only through the interface
    EXPECT_EQ(device.mtu(), 1500u);
    EXPECT_TRUE(device.transmit(make_frame(1514, 0)));
    EXPECT_FALSE(device.transmit(make_frame(1515, 0)));
    EXPECT_TRUE(device.transmit(make_frame(14, 0)));
    EXPECT_FALSE(device.transmit(make_frame(13, 0)));  // not even a header
    EXPECT_FALSE(device.transmit({}));
    EXPECT_EQ(f.link.a().sent_stats().sent, 2u);
    EXPECT_EQ(f.link.a().sent_stats().dropped_bad_size, 3u);
}

TEST(SimLink, TransmitQueueDropsTail) {
    LinkConfig config;
    config.queue_limit = 3;
    Fixture f(config);
    for (std::uint8_t i = 0; i < 5; ++i) {
        EXPECT_EQ(f.link.a().transmit(make_frame(1000, i)), i < 3) << int{i};
    }
    EXPECT_EQ(f.link.a().sent_stats().dropped_queue_full, 2u);

    // Once the first frame is fully on the wire there is room for one more.
    f.events.run_until(Instant(kThousandByteFrame - 1ns));
    EXPECT_FALSE(f.link.a().transmit(make_frame(1000, 5)));
    f.events.run_until(Instant(kThousandByteFrame));
    EXPECT_TRUE(f.link.a().transmit(make_frame(1000, 6)));

    f.events.run_until(Instant(1s));
    std::vector<std::uint8_t> tags;
    while (const auto frame = f.link.b().receive()) tags.push_back(frame->front());
    EXPECT_EQ(tags, (std::vector<std::uint8_t>{0, 1, 2, 6}));
}

TEST(SimLink, ReceiveQueueIsBounded) {
    LinkConfig config;
    config.receive_limit = 2;
    Fixture f(config);
    int arrivals = 0;
    f.link.b().set_on_arrival([&] { ++arrivals; });
    for (std::uint8_t i = 0; i < 4; ++i) ASSERT_TRUE(f.link.a().transmit(make_frame(100, i)));
    f.events.run_until(Instant(1s));
    EXPECT_EQ(arrivals, 2);
    const LinkStats& stats = f.link.b().received_stats();
    EXPECT_EQ(stats.delivered, 2u);
    EXPECT_EQ(stats.dropped_receive_full, 2u);
    EXPECT_EQ(stats.bytes_delivered, 200u);
    EXPECT_EQ(f.link.b().receive(), make_frame(100, 0));
    EXPECT_EQ(f.link.b().receive(), make_frame(100, 1));
    EXPECT_FALSE(f.link.b().receive().has_value());
}

TEST(SimLink, TransmitKeepsItsOwnCopy) {
    Fixture f;
    Frame frame = make_frame(64, 7);
    ASSERT_TRUE(f.link.a().transmit(frame));
    std::fill(frame.begin(), frame.end(), 0);  // the caller reuses its buffer
    f.events.run_until(Instant(1s));
    EXPECT_EQ(f.link.b().receive(), make_frame(64, 7));
}

// Random sizes and send times in both directions: every accepted frame arrives,
// in order, unchanged, never earlier than latency plus its own sending time,
// and the wire is never busy with two frames at once.
TEST(SimLink, RandomTrafficArrivesInOrderAndOnTime) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    std::mt19937_64 rng(seed);

    LinkConfig config;
    config.queue_limit = 8;
    Fixture f(config);
    struct Sent {
        Frame frame;
        Instant at;
    };
    std::vector<Sent> sent[2];
    std::vector<std::pair<Frame, Instant>> received[2];
    f.link.b().set_on_arrival([&] { received[0].emplace_back(*f.link.b().receive(), f.clock.now()); });
    f.link.a().set_on_arrival([&] { received[1].emplace_back(*f.link.a().receive(), f.clock.now()); });

    std::uint64_t dropped = 0;
    for (int i = 0; i < 2000; ++i) {
        f.events.run_until(f.clock.now() + Duration(static_cast<Duration::rep>(rng() % 40'000)));
        const int side = static_cast<int>(rng() % 2);
        Frame frame = make_frame(14 + rng() % 1501, static_cast<std::uint8_t>(i));
        auto& end = side == 0 ? f.link.a() : f.link.b();
        if (end.transmit(frame)) {
            sent[side].push_back({std::move(frame), f.clock.now()});
        } else {
            ++dropped;
        }
    }
    f.events.run_until(f.clock.now() + 1s);
    EXPECT_GT(dropped, 0u);  // the queue limit was actually reached

    for (int side = 0; side < 2; ++side) {
        ASSERT_EQ(received[side].size(), sent[side].size());
        Instant previous{};
        for (std::size_t i = 0; i < sent[side].size(); ++i) {
            const auto& [frame, arrival] = received[side][i];
            EXPECT_EQ(frame, sent[side][i].frame) << i;
            EXPECT_GE(arrival, sent[side][i].at + config.latency +
                                   f.link.transmission_time(frame.size()));
            // Back to back at best: one frame's sending time after the last.
            EXPECT_GE(arrival, previous + f.link.transmission_time(frame.size()));
            previous = arrival;
        }
    }
    EXPECT_EQ(f.link.a().sent_stats().dropped_queue_full + f.link.b().sent_stats().dropped_queue_full,
              dropped);
}
