#include "tcpstack/time.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <limits>
#include <sstream>
#include <type_traits>

using tcpstack::Duration;
using tcpstack::Instant;
using tcpstack::to_string;
using namespace std::chrono_literals;

// The point of the types: the unit is always written down, and Instant and
// Duration cannot be mixed up.
static_assert(!std::is_convertible_v<int, Duration>);
static_assert(!std::is_convertible_v<Duration, Instant>);
static_assert(!std::is_convertible_v<Instant, Duration>);
static_assert(std::is_convertible_v<std::chrono::milliseconds, Duration>);

template <typename A, typename B>
concept Addable = requires(A a, B b) { a + b; };
static_assert(Addable<Instant, Duration>);
static_assert(Addable<Duration, Instant>);
static_assert(!Addable<Instant, Instant>);
static_assert(!Addable<Instant, int>);

TEST(Time, ArithmeticBetweenInstantsAndDurations) {
    const Instant start(5s);
    const Instant later = start + 250ms;
    EXPECT_EQ(later.since_epoch(), 5250ms);
    EXPECT_EQ(later - start, 250ms);
    EXPECT_EQ(start - later, -250ms);
    EXPECT_EQ(later - 250ms, start);
    EXPECT_EQ(250ms + start, later);

    Instant t = start;
    t += 1s;
    t -= 500ms;
    EXPECT_EQ(t, Instant(5500ms));
}

TEST(Time, OrderingFollowsTheEpochOffset) {
    EXPECT_LT(Instant(1ns), Instant(2ns));
    EXPECT_EQ(Instant(), Instant(0s));
    EXPECT_GT(Instant(1s), Instant(999'999'999ns));
}

TEST(Time, ConstexprUsable) {
    constexpr Instant t = Instant(1s) + 2ms - 1ms;
    static_assert(t.since_epoch() == 1001ms);
    SUCCEED();
}

TEST(Time, PrintsSecondsWithEveryNanosecond) {
    EXPECT_EQ(to_string(Instant()), "0.000000000s");
    EXPECT_EQ(to_string(Instant(1250ms)), "1.250000000s");
    EXPECT_EQ(to_string(Instant(1ns)), "0.000000001s");
    EXPECT_EQ(to_string(Duration(-1500ms)), "-1.500000000s");

    std::ostringstream os;
    os << Instant(3s + 7us);
    EXPECT_EQ(os.str(), "3.000007000s");
}

TEST(Time, PrintsTheExtremes) {
    // The most negative count cannot be negated in int64_t; it must still print.
    EXPECT_EQ(to_string(Duration(std::numeric_limits<std::int64_t>::min())),
              "-9223372036.854775808s");
    EXPECT_EQ(to_string(Duration(std::numeric_limits<std::int64_t>::max())),
              "9223372036.854775807s");
}
