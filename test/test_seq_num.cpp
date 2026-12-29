#include "tcpstack/seq_num.hpp"

#include <gtest/gtest.h>

#include <compare>
#include <cstdint>
#include <limits>
#include <random>
#include <sstream>
#include <type_traits>

#include "seed.hpp"

using tcpstack::SeqNum;
using tcpstack::to_string;

namespace {

constexpr std::uint32_t kMax = std::numeric_limits<std::uint32_t>::max();
constexpr std::uint32_t kHalf = std::uint32_t{1} << 31;

// Starting points around the places where 32-bit arithmetic changes: the wrap,
// and the middle, where a signed reading of the value changes sign.
constexpr std::uint32_t kEdges[] = {0,         1,     2,         1000,     kHalf - 1, kHalf,
                                    kHalf + 1, 0xfffffc18, kMax - 1, kMax};

}  // namespace

// A plain integer must not slip in, and two positions can't be added.
static_assert(!std::is_convertible_v<std::uint32_t, SeqNum>);
static_assert(!std::is_convertible_v<SeqNum, std::uint32_t>);
template <typename A, typename B>
concept Addable = requires(A a, B b) { a + b; };
static_assert(Addable<SeqNum, std::uint32_t>);
static_assert(!Addable<SeqNum, SeqNum>);
template <typename A, typename B>
concept LessComparable = requires(A a, B b) { a < b; };
static_assert(LessComparable<SeqNum, SeqNum>);
static_assert(!LessComparable<SeqNum, std::uint32_t>);

// Usable in constant expressions.
static_assert(SeqNum(kMax) < SeqNum(0));

TEST(SeqNum, ArithmeticWraps) {
    EXPECT_EQ(SeqNum(kMax) + 1, SeqNum(0));
    EXPECT_EQ(SeqNum(0) - 1, SeqNum(kMax));
    EXPECT_EQ(SeqNum(0xfffffff0) + 0x20, SeqNum(0x10));
    EXPECT_EQ(SeqNum(0x10) - 0x20, SeqNum(0xfffffff0));

    SeqNum s(kMax - 1);
    s += 3;
    EXPECT_EQ(s, SeqNum(1));
    s -= 3;
    EXPECT_EQ(s, SeqNum(kMax - 1));
}

TEST(SeqNum, DifferenceIsSignedAndTakesTheShortWay) {
    EXPECT_EQ(SeqNum(1500) - SeqNum(1000), 500);
    EXPECT_EQ(SeqNum(1000) - SeqNum(1500), -500);
    EXPECT_EQ(SeqNum(0x10) - SeqNum(0xfffffff0), 0x20);
    EXPECT_EQ(SeqNum(0xfffffff0) - SeqNum(0x10), -0x20);
}

// RFC 9293 §3.4: comparisons are modulo 2^32.
TEST(SeqNum, OrderHoldsAcrossTheWrap) {
    for (const std::uint32_t start : kEdges) {
        for (const std::uint32_t distance : {1u, 2u, 1460u, 0x40000000u, kHalf - 1}) {
            SCOPED_TRACE(testing::Message() << start << " + " << distance);
            const SeqNum a(start);
            const SeqNum b = a + distance;
            EXPECT_TRUE(a < b);
            EXPECT_TRUE(a <= b);
            EXPECT_FALSE(a > b);
            EXPECT_FALSE(a >= b);
            EXPECT_TRUE(b > a);
            EXPECT_TRUE(b >= a);
            EXPECT_FALSE(b < a);
            EXPECT_FALSE(b <= a);
            EXPECT_NE(a, b);
            EXPECT_EQ(b - a, static_cast<std::int32_t>(distance));
            EXPECT_EQ(a - b, -static_cast<std::int32_t>(distance));
        }
    }
}

TEST(SeqNum, EqualValuesAreNeitherBeforeNorAfter) {
    for (const std::uint32_t value : kEdges) {
        const SeqNum a(value);
        const SeqNum b(value);
        EXPECT_EQ(a, b);
        EXPECT_FALSE(a < b);
        EXPECT_FALSE(a > b);
        EXPECT_TRUE(a <= b);
        EXPECT_TRUE(a >= b);
        EXPECT_EQ(a - b, 0);
    }
}

TEST(SeqNum, HalfTheSpaceApartIsUnordered) {
    for (const std::uint32_t start : kEdges) {
        SCOPED_TRACE(start);
        const SeqNum a(start);
        const SeqNum b = a + kHalf;
        EXPECT_EQ(a <=> b, std::partial_ordering::unordered);
        EXPECT_EQ(b <=> a, std::partial_ordering::unordered);
        EXPECT_FALSE(a < b);
        EXPECT_FALSE(a <= b);
        EXPECT_FALSE(a > b);
        EXPECT_FALSE(a >= b);
        EXPECT_NE(a, b);
        EXPECT_EQ(a - b, std::numeric_limits<std::int32_t>::min());
        EXPECT_EQ(b - a, std::numeric_limits<std::int32_t>::min());

        // One step further and b is before a, by the shorter way round.
        EXPECT_TRUE(b + 1 < a);
    }
}

// The reason it isn't a strong ordering, and why it must not sort a container.
TEST(SeqNum, OrderIsNotTransitiveAroundTheCircle) {
    const SeqNum a(0);
    const SeqNum b(0x60000000);
    const SeqNum c(0xc0000000);
    EXPECT_LT(a, b);
    EXPECT_LT(b, c);
    EXPECT_LT(c, a);
}

// RFC 9293 §3.4, "acceptable ack": SND.UNA < SEG.ACK =< SND.NXT, here with
// 1000 bytes in flight across the wrap.
TEST(SeqNum, AcceptableAckAcrossTheWrap) {
    const SeqNum una(kMax - 499);
    const SeqNum nxt = una + 1000;
    ASSERT_EQ(nxt, SeqNum(500));
    const auto acceptable = [&](SeqNum ack) { return una < ack && ack <= nxt; };

    EXPECT_FALSE(acceptable(una - 1));
    EXPECT_FALSE(acceptable(una));  // a duplicate
    EXPECT_TRUE(acceptable(una + 1));
    EXPECT_TRUE(acceptable(SeqNum(kMax)));
    EXPECT_TRUE(acceptable(SeqNum(0)));
    EXPECT_TRUE(acceptable(nxt));
    EXPECT_FALSE(acceptable(nxt + 1));  // acknowledges bytes never sent
    EXPECT_FALSE(acceptable(una + kHalf));
}

// RFC 9293 §3.4: RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND.
TEST(SeqNum, InWindow) {
    for (const std::uint32_t start : kEdges) {
        SCOPED_TRACE(start);
        const SeqNum first(start);
        for (const std::uint32_t size : {1u, 65535u, 0x40000000u, kHalf, kMax}) {
            SCOPED_TRACE(size);
            EXPECT_TRUE(first.in_window(first, size));
            EXPECT_TRUE((first + (size - 1)).in_window(first, size));
            EXPECT_FALSE((first + size).in_window(first, size));
            EXPECT_FALSE((first - 1).in_window(first, size));
        }
        EXPECT_FALSE(first.in_window(first, 0));
        EXPECT_FALSE((first - 1).in_window(first, 0));
        EXPECT_FALSE((first + 1).in_window(first, 0));
    }
}

// Against a model with no wrap: 64-bit stream offsets. The sequence numbers are
// those offsets cut to 32 bits, and must order and subtract the same way for
// any two offsets less than 2^31 apart.
TEST(SeqNum, AgreesWithSixtyFourBitOffsets) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    std::mt19937_64 rng(seed);
    for (int i = 0; i < 100'000; ++i) {
        // Half the pairs sit close to a multiple of 2^32.
        const std::uint64_t wraps = (1 + rng() % 1000) << 32;
        const std::uint64_t x = rng() % 2 == 0 ? wraps + rng() % kHalf : wraps + rng() % 4096 - 2048;
        const std::uint64_t reach = rng() % 2 == 0 ? 4096 : kHalf;
        const std::uint64_t y = x + rng() % (2 * reach - 1) - (reach - 1);
        const SeqNum a(static_cast<std::uint32_t>(x));
        const SeqNum b(static_cast<std::uint32_t>(y));
        ASSERT_EQ(a < b, x < y) << x << ' ' << y;
        ASSERT_EQ(a <= b, x <= y) << x << ' ' << y;
        ASSERT_EQ(a > b, x > y) << x << ' ' << y;
        ASSERT_EQ(a >= b, x >= y) << x << ' ' << y;
        ASSERT_EQ(a == b, x == y) << x << ' ' << y;
        ASSERT_EQ(a - b, static_cast<std::int64_t>(x - y)) << x << ' ' << y;

        const std::uint32_t size = static_cast<std::uint32_t>(rng() % kHalf);
        ASSERT_EQ(b.in_window(a, size), x <= y && y < x + size) << x << ' ' << y << ' ' << size;
    }
}

TEST(SeqNum, PrintsTheDecimalValue) {
    EXPECT_EQ(to_string(SeqNum(kMax)), "4294967295");
    std::ostringstream out;
    out << SeqNum(1000);
    EXPECT_EQ(out.str(), "1000");
}
