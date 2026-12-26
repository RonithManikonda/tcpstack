#include "tcpstack/rate_limiter.hpp"

#include <gtest/gtest.h>

#include <chrono>

using tcpstack::Duration;
using tcpstack::Instant;
using tcpstack::RateLimiter;
using namespace std::chrono_literals;

namespace {

Instant at(Duration d) { return Instant(d); }

int allowed(RateLimiter& limiter, Instant now, int tries = 100) {
    int count = 0;
    for (int i = 0; i < tries; ++i) count += limiter.allow(now);
    return count;
}

}  // namespace

TEST(RateLimiter, AllowsABurstThenOnePerInterval) {
    RateLimiter limiter(3, 100ms);
    EXPECT_EQ(allowed(limiter, at(0ms)), 3);
    EXPECT_EQ(allowed(limiter, at(99ms)), 0);
    EXPECT_EQ(allowed(limiter, at(100ms)), 1);
    EXPECT_EQ(allowed(limiter, at(310ms)), 2);
    EXPECT_EQ(allowed(limiter, at(399ms)), 0);
    EXPECT_EQ(allowed(limiter, at(400ms)), 1);  // the 10 ms left over at 310 counted
}

TEST(RateLimiter, NeverSavesUpMoreThanTheBurst) {
    RateLimiter limiter(3, 100ms);
    // It starts full, whatever the driver's clock reads first.
    EXPECT_EQ(allowed(limiter, at(std::chrono::hours(24 * 365 * 200))), 3);
    RateLimiter other(3, 100ms);
    EXPECT_EQ(allowed(other, at(0ms)), 3);
    EXPECT_EQ(allowed(other, at(1h)), 3);
    EXPECT_EQ(allowed(other, at(1h + 99ms)), 0);
}

TEST(RateLimiter, LongRunRateIsOnePerInterval) {
    RateLimiter limiter(5, 7ms);
    int count = 0;
    for (int ms = 0; ms < 7000; ++ms) count += limiter.allow(at(std::chrono::milliseconds(ms)));
    EXPECT_GE(count, 1000);
    EXPECT_LE(count, 1005);
}

TEST(RateLimiter, ZeroBurstBlocksAndZeroIntervalDoesNot) {
    RateLimiter never(0, 1ms);
    EXPECT_EQ(allowed(never, at(1h)), 0);
    RateLimiter always(0, 0ms);
    EXPECT_EQ(allowed(always, at(0ms)), 100);
}
