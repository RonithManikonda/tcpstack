#include "tcpstack/sim/clock.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <stdexcept>

using tcpstack::Instant;
using tcpstack::sim::Clock;
using namespace std::chrono_literals;

TEST(SimClock, StartsAtZeroOrTheGivenInstant) {
    EXPECT_EQ(Clock().now(), Instant());
    EXPECT_EQ(Clock(Instant(7s)).now(), Instant(7s));
}

TEST(SimClock, MovesOnlyWhenTold) {
    Clock clock;
    clock.advance_by(10ms);
    EXPECT_EQ(clock.now(), Instant(10ms));
    clock.advance_to(Instant(1s));
    EXPECT_EQ(clock.now(), Instant(1s));
    EXPECT_EQ(clock.now(), Instant(1s));  // reading it twice changes nothing
}

TEST(SimClock, StandingStillIsAllowed) {
    Clock clock(Instant(3s));
    clock.advance_to(Instant(3s));
    clock.advance_by(0s);
    EXPECT_EQ(clock.now(), Instant(3s));
}

TEST(SimClock, RefusesToGoBackwards) {
    Clock clock(Instant(3s));
    EXPECT_THROW(clock.advance_to(Instant(3s) - 1ns), std::logic_error);
    EXPECT_THROW(clock.advance_by(-1ns), std::logic_error);
    EXPECT_EQ(clock.now(), Instant(3s));
}
