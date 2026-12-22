#include "tcpstack/sim/event_queue.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <random>
#include <stdexcept>
#include <utility>
#include <vector>

#include "seed.hpp"

using tcpstack::Instant;
using tcpstack::sim::Clock;
using tcpstack::sim::EventId;
using tcpstack::sim::EventQueue;
using namespace std::chrono_literals;

TEST(EventQueue, RunsEarliestFirstAndMovesTheClock) {
    Clock clock;
    EventQueue queue(clock);
    std::vector<std::pair<int, Instant>> ran;
    auto record = [&](int n) { return [&, n] { ran.emplace_back(n, clock.now()); }; };

    queue.schedule_at(Instant(30ms), record(3));
    queue.schedule_at(Instant(10ms), record(1));
    queue.schedule_in(20ms, record(2));
    ASSERT_EQ(queue.size(), 3u);
    EXPECT_EQ(queue.next_time(), Instant(10ms));

    while (queue.run_one()) {
    }
    const std::vector<std::pair<int, Instant>> expected{
        {1, Instant(10ms)}, {2, Instant(20ms)}, {3, Instant(30ms)}};
    EXPECT_EQ(ran, expected);
    EXPECT_EQ(clock.now(), Instant(30ms));
    EXPECT_TRUE(queue.empty());
    EXPECT_FALSE(queue.run_one());
}

TEST(EventQueue, SameInstantRunsInSchedulingOrder) {
    Clock clock;
    EventQueue queue(clock);
    std::vector<int> ran;
    for (int i = 0; i < 100; ++i) {
        queue.schedule_at(Instant(5ms), [&ran, i] { ran.push_back(i); });
    }
    queue.run_until(Instant(5ms));
    ASSERT_EQ(ran.size(), 100u);
    EXPECT_TRUE(std::is_sorted(ran.begin(), ran.end()));
}

TEST(EventQueue, EventScheduledForNowRunsAfterThoseAlreadyWaiting) {
    Clock clock;
    EventQueue queue(clock);
    std::vector<int> ran;
    queue.schedule_at(Instant(1ms), [&] {
        ran.push_back(1);
        queue.schedule_in(0s, [&] { ran.push_back(3); });
    });
    queue.schedule_at(Instant(1ms), [&] { ran.push_back(2); });

    EXPECT_EQ(queue.run_until(Instant(1ms)), 3u);
    EXPECT_EQ(ran, (std::vector<int>{1, 2, 3}));
}

TEST(EventQueue, CancelRemovesOnlyThatEvent) {
    Clock clock;
    EventQueue queue(clock);
    std::vector<int> ran;
    const EventId a = queue.schedule_at(Instant(1ms), [&] { ran.push_back(1); });
    const EventId b = queue.schedule_at(Instant(1ms), [&] { ran.push_back(2); });
    EXPECT_NE(a, b);

    EXPECT_TRUE(queue.cancel(a));
    EXPECT_FALSE(queue.cancel(a));          // already gone
    EXPECT_FALSE(queue.cancel(EventId{}));  // never named anything
    queue.run_until(Instant(1s));
    EXPECT_EQ(ran, (std::vector<int>{2}));
    EXPECT_FALSE(queue.cancel(b));  // already ran
}

TEST(EventQueue, AnEventCanCancelALaterOne) {
    // The shape of a retransmit timer cancelled by an ACK that arrives first.
    Clock clock;
    EventQueue queue(clock);
    bool timer_fired = false;
    const EventId timer = queue.schedule_at(Instant(200ms), [&] { timer_fired = true; });
    queue.schedule_at(Instant(50ms), [&] { EXPECT_TRUE(queue.cancel(timer)); });
    queue.run_until(Instant(1s));
    EXPECT_FALSE(timer_fired);
}

TEST(EventQueue, RunUntilStopsAtTheDeadlineAndLeavesTheClockThere) {
    Clock clock;
    EventQueue queue(clock);
    int ran = 0;
    queue.schedule_at(Instant(10ms), [&] { ++ran; });
    queue.schedule_at(Instant(20ms), [&] { ++ran; });  // exactly at the deadline: runs
    queue.schedule_at(Instant(20ms) + 1ns, [&] { ++ran; });

    EXPECT_EQ(queue.run_until(Instant(20ms)), 2u);
    EXPECT_EQ(ran, 2);
    EXPECT_EQ(clock.now(), Instant(20ms));
    EXPECT_EQ(queue.size(), 1u);

    EXPECT_EQ(queue.run_until(Instant(5s)), 1u);
    EXPECT_EQ(clock.now(), Instant(5s));  // idle time still passes
}

TEST(EventQueue, RefusesThePast) {
    Clock clock(Instant(1s));
    EventQueue queue(clock);
    EXPECT_THROW(queue.schedule_at(Instant(1s) - 1ns, [] {}), std::logic_error);
    EXPECT_THROW(queue.schedule_in(-1ns, [] {}), std::logic_error);
    EXPECT_THROW(queue.run_until(Instant(0s)), std::logic_error);
    EXPECT_TRUE(queue.empty());
    queue.schedule_at(Instant(1s), [] {});  // now itself is fine
    EXPECT_EQ(queue.size(), 1u);
}

TEST(EventQueue, IsBounded) {
    Clock clock;
    EventQueue queue(clock, 3);
    for (int i = 0; i < 3; ++i) queue.schedule_in(1ms, [] {});
    EXPECT_THROW(queue.schedule_in(1ms, [] {}), std::length_error);
    EXPECT_EQ(queue.size(), 3u);
    queue.run_one();
    queue.schedule_in(1ms, [] {});  // room again
    EXPECT_EQ(queue.size(), 3u);
}

// Random schedules, cancels and nested scheduling, checked against a plain
// sort by (time, scheduling order), the definition of the order we promise.
// Run twice to check the trace is a pure function of the seed.
namespace {

struct RandomRun {
    std::vector<std::uint32_t> ran;  // event numbers in the order they ran
    std::vector<std::pair<Instant, std::uint32_t>> expected;
};

RandomRun random_run(std::uint64_t seed) {
    std::mt19937_64 rng(seed);
    Clock clock;
    EventQueue queue(clock);
    RandomRun run;
    std::vector<std::pair<EventId, std::size_t>> pending;  // id, index into expected
    std::vector<bool> cancelled;
    std::uint32_t next = 0;

    auto schedule = [&](auto& self, Instant at) -> void {
        const std::uint32_t n = next++;
        run.expected.emplace_back(at, n);
        cancelled.push_back(false);
        const bool nests = rng() % 4 == 0 && next < 2000;
        const Instant child_at = at + std::chrono::milliseconds(rng() % 3);
        const EventId id = queue.schedule_at(at, [&, n, nests, child_at, self] {
            run.ran.push_back(n);
            if (nests) self(self, child_at);
        });
        pending.emplace_back(id, run.expected.size() - 1);
    };

    for (int i = 0; i < 500; ++i) {
        schedule(schedule, Instant(std::chrono::milliseconds(rng() % 50)));
    }
    for (int i = 0; i < 100; ++i) {
        const auto [id, index] = pending[rng() % pending.size()];
        if (queue.cancel(id)) cancelled[index] = true;
    }
    queue.run_until(Instant(10s));

    // Nested events are scheduled later than everything above, so their
    // sequence numbers are larger; within an Instant the order is by number.
    std::vector<std::pair<Instant, std::uint32_t>> kept;
    for (std::size_t i = 0; i < run.expected.size(); ++i) {
        if (!cancelled[i]) kept.push_back(run.expected[i]);
    }
    std::sort(kept.begin(), kept.end());
    run.expected = std::move(kept);
    return run;
}

}  // namespace

TEST(EventQueue, RandomScheduleMatchesTheReferenceOrder) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    const RandomRun first = random_run(seed);
    std::vector<std::uint32_t> expected_order;
    for (const auto& [at, n] : first.expected) expected_order.push_back(n);
    EXPECT_EQ(first.ran, expected_order);
    EXPECT_GT(first.ran.size(), 400u);

    EXPECT_EQ(random_run(seed).ran, first.ran);
}
