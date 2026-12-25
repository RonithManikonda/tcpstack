#include "tcpstack/sim/world.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

#include "seed.hpp"

using tcpstack::Duration;
using tcpstack::Frame;
using tcpstack::Instant;
using tcpstack::sim::below;
using tcpstack::sim::Link;
using tcpstack::sim::LinkConfig;
using tcpstack::sim::StepBudgetExceeded;
using tcpstack::sim::World;
using namespace std::chrono_literals;

namespace {

struct Seen {
    Instant at;
    char end;
    Frame frame;

    bool operator==(const Seen&) const = default;
};

LinkConfig bad_network() {
    LinkConfig config;
    config.a_to_b = {.loss = 0.1, .duplicate = 0.1, .reorder = 0.2, .corrupt = 0.1};
    config.b_to_a = config.a_to_b;
    return config;
}

// a sends 50 numbered frames of random size at random times, and repeats each
// one until something with its number comes back. b echoes whatever arrives. So
// timers, answers and every impairment feed into the trace, which is everything
// tapped at either end.
std::vector<Seen> trace_of(std::uint64_t seed) {
    World world(seed);
    Link& link = world.add_link(bad_network());
    std::vector<Seen> trace;
    link.a().set_tap([&](Instant t, auto f) { trace.push_back({t, 'a', {f.begin(), f.end()}}); });
    link.b().set_tap([&](Instant t, auto f) { trace.push_back({t, 'b', {f.begin(), f.end()}}); });

    constexpr std::size_t kFrames = 50;
    std::vector<bool> answered(kFrames);
    std::function<void(std::size_t, Frame)> send = [&](std::size_t number, Frame frame) {
        if (answered[number]) return;
        link.a().transmit(frame);
        world.events().schedule_in(20ms, [&send, number, frame] { send(number, frame); });
    };
    link.a().set_on_arrival([&] {
        const std::size_t number = link.a().receive()->front();
        if (number < kFrames) answered[number] = true;  // it may have been corrupted
    });
    link.b().set_on_arrival([&] { link.b().transmit(*link.b().receive()); });

    for (std::size_t i = 0; i < kFrames; ++i) {
        const Duration start = std::chrono::microseconds(below(world.rng(), 10'000));
        const Frame frame(14 + below(world.rng(), 1000), static_cast<std::uint8_t>(i));
        world.events().schedule_in(start, [&send, i, frame] { send(i, frame); });
    }
    world.run_until_idle();
    return trace;
}

// An event that schedules itself again every `period`, forever.
struct Repeating {
    World& world;
    Duration period;
    int runs = 0;

    void operator()() {
        ++runs;
        world.events().schedule_in(period, std::ref(*this));
    }
};

}  // namespace

TEST(World, SameSeedGivesTheSameFrameTrace) {
    const std::uint64_t first = test_seed();
    for (std::uint64_t seed = first; seed < first + 20; ++seed) {
        SCOPED_TRACE(seed_message(seed));
        const auto trace = trace_of(seed);
        EXPECT_GE(trace.size(), 150u);  // each frame sent, echoed and seen coming back
        // Not EXPECT_EQ, which would print both traces in full.
        EXPECT_TRUE(trace == trace_of(seed));
        EXPECT_FALSE(trace == trace_of(seed + 1));
    }
}

TEST(World, StartsAtZeroWithNothingToDo) {
    World world(42);
    EXPECT_EQ(world.seed(), 42u);
    world.run_until_idle();
    EXPECT_EQ(world.now(), Instant());
    EXPECT_EQ(world.steps(), 0u);
}

TEST(World, RunUntilIdleStopsAtTheLastEvent) {
    World world(1);
    std::vector<Instant> ran;
    world.events().schedule_in(1ms, [&] {
        ran.push_back(world.now());
        world.events().schedule_in(2ms, [&] { ran.push_back(world.now()); });
    });
    world.run_until_idle();
    EXPECT_EQ(ran, (std::vector{Instant(1ms), Instant(3ms)}));
    EXPECT_EQ(world.now(), Instant(3ms));
    EXPECT_EQ(world.steps(), 2u);
}

TEST(World, DeadlineIsInclusiveAndTheClockReachesIt) {
    World world(1);
    Repeating tick{world, 10ms};
    world.events().schedule_in(10ms, std::ref(tick));
    world.run_until(Instant(30ms));
    EXPECT_EQ(tick.runs, 3);
    world.run_for(9ms);
    EXPECT_EQ(tick.runs, 3);
    EXPECT_EQ(world.now(), Instant(39ms));
    world.run_for(1ms);
    EXPECT_EQ(tick.runs, 4);

    EXPECT_THROW(world.run_until(Instant(39ms)), std::logic_error);
    EXPECT_EQ(world.now(), Instant(40ms));
}

TEST(World, ConditionStopsRightAfterTheEventThatMetIt) {
    World world(1);
    Repeating tick{world, 0ns};  // the next event is due at the same instant
    world.events().schedule_in(5ms, std::ref(tick));
    EXPECT_TRUE(world.run_until([&] { return tick.runs == 3; }, 1s));
    EXPECT_EQ(tick.runs, 3);
    EXPECT_EQ(world.now(), Instant(5ms));
    // Already true, so nothing runs.
    EXPECT_TRUE(world.run_until([&] { return tick.runs == 3; }, 1s));
    EXPECT_EQ(tick.runs, 3);
}

TEST(World, ConditionTimesOut) {
    World world(1);
    Repeating tick{world, 10ms};
    world.events().schedule_in(10ms, std::ref(tick));
    EXPECT_FALSE(world.run_until([] { return false; }, 25ms));
    EXPECT_EQ(tick.runs, 2);
    EXPECT_EQ(world.now(), Instant(25ms));
    // An event exactly at the deadline still counts.
    EXPECT_TRUE(world.run_until([&] { return tick.runs == 3; }, 5ms));
}

TEST(World, ConditionOnAnIdleWorldStillReachesTheDeadline) {
    World world(1);
    EXPECT_FALSE(world.run_until([] { return false; }, 1s));
    EXPECT_EQ(world.now(), Instant(1s));
    // One that looks at the clock is met by the deadline itself, with no event.
    EXPECT_TRUE(world.run_until([&] { return world.now() >= Instant(2s); }, 1s));
}

TEST(World, LivelockRunsOutOfBudgetInEveryKindOfRun) {
    const std::vector<std::function<void(World&)>> runs = {
        [](World& w) { w.run_until_idle(); },
        [](World& w) { w.run_until(Instant(1s)); },
        [](World& w) { w.run_until([] { return false; }, 1s); },
    };
    for (std::size_t i = 0; i < runs.size(); ++i) {
        SCOPED_TRACE(i);
        World world(77, 1000);
        Repeating stuck{world, 0ns};
        world.events().schedule_in(1ms, std::ref(stuck));
        EXPECT_THROW(runs[i](world), StepBudgetExceeded);
        EXPECT_EQ(stuck.runs, 1000);
        EXPECT_EQ(world.steps(), 1000u);
        EXPECT_EQ(world.now(), Instant(1ms));
    }
}

TEST(World, HostsThatAnswerForeverRunOutOfBudget) {
    World world(77, 1000);
    Link& link = world.add_link();
    link.a().set_on_arrival([&] { link.a().transmit(*link.a().receive()); });
    link.b().set_on_arrival([&] { link.b().transmit(*link.b().receive()); });
    link.a().transmit(Frame(60));
    try {
        world.run_until_idle();
        FAIL() << "should have thrown";
    } catch (const StepBudgetExceeded& e) {
        // Enough to replay it.
        EXPECT_NE(std::string(e.what()).find("seed 77"), std::string::npos) << e.what();
    }
}

TEST(World, BudgetCoversTheWholeLifeOfTheWorld) {
    World world(1, 3);
    for (int i = 0; i < 3; ++i) world.events().schedule_in(1ms, [] {});
    world.run_until_idle();  // exactly the budget is fine
    world.run_for(1s);       // and so is running with nothing to do
    world.events().schedule_in(1ms, [] {});
    EXPECT_THROW(world.run_until_idle(), StepBudgetExceeded);
}

TEST(World, LinksStayPutAndShareOneClock) {
    World world(1);
    LinkConfig config;
    config.bits_per_second = 0;
    config.latency = 1ms;
    Link& first = world.add_link(config);
    config.latency = 2ms;
    Link& second = world.add_link(config);
    for (int i = 0; i < 100; ++i) world.add_link();

    // A frame relayed from one link to the next.
    first.b().set_on_arrival([&] { second.a().transmit(*first.b().receive()); });
    first.a().transmit(Frame(60, 0x5a));
    world.run_until_idle();
    EXPECT_EQ(world.now(), Instant(3ms));
    EXPECT_EQ(second.b().receive(), Frame(60, 0x5a));
}
