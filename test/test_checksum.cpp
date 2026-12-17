#include "tcpstack/checksum.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <string_view>
#include <vector>

#include "seed.hpp"
#include "tcpstack/hex.hpp"

using tcpstack::Checksum;
using tcpstack::internet_checksum;
using tcpstack::Ipv4Address;
using tcpstack::pseudo_header_checksum;
using Bytes = std::vector<std::uint8_t>;

namespace {

Bytes hex(std::string_view text) {
    const auto bytes = tcpstack::parse_hex(text);
    EXPECT_TRUE(bytes.has_value()) << text;
    return bytes.value_or(Bytes{});
}

// The definition taken literally: pad to whole words, then add them one at a
// time in 16 bits with an end-around carry after each.
std::uint16_t naive_checksum(Bytes data) {
    if (data.size() % 2 != 0) data.push_back(0);
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < data.size(); i += 2) {
        sum += data[i] * 256u + data[i + 1];
        if (sum > 0xffff) sum -= 0xffff;
    }
    return static_cast<std::uint16_t>(0xffff - sum);
}

Bytes random_bytes(std::mt19937_64& rng, std::size_t size) {
    Bytes out(size);
    for (auto& b : out) b = static_cast<std::uint8_t>(rng());
    return out;
}

constexpr std::uint8_t kTcp = 6;
constexpr std::uint8_t kUdp = 17;

}  // namespace

// RFC 1071 §3 works this one out by hand; the sum is ddf2.
TEST(Checksum, Rfc1071Example) {
    EXPECT_EQ(internet_checksum(hex("0001 f203 f4f5 f6f7")), 0xffff - 0xddf2);
}

// The RFC's second example cuts the same bytes after the third one.
TEST(Checksum, Rfc1071ExampleSplitAtAnOddByte) {
    Checksum sum;
    sum.add(hex("0001f2"));
    sum.add(hex("03f4f5f6f7"));
    EXPECT_EQ(sum.value(), 0xffff - 0xddf2);
}

TEST(Checksum, Ipv4Header) {
    EXPECT_EQ(internet_checksum(hex("4500 0073 0000 4000 4011 0000 c0a8 0001 c0a8 00c7")), 0xb861);
    EXPECT_EQ(internet_checksum(hex("4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7")), 0);
}

TEST(Checksum, ShortInputs) {
    EXPECT_EQ(internet_checksum({}), 0xffff);
    EXPECT_EQ(Checksum{}.value(), 0xffff);
    // A lone byte is the high half of its word.
    EXPECT_EQ(internet_checksum(hex("12")), 0xffff - 0x1200);
    EXPECT_EQ(internet_checksum(hex("0012")), 0xffff - 0x0012);
}

// The sum is 0x1ffff. Folding it gives 0x10000, which has to be folded again.
TEST(Checksum, FoldingCanCarryTwice) {
    EXPECT_EQ(internet_checksum(hex("ffff ffff 0001")), 0xfffe);
}

// Enough 0xffff words to overflow a 32-bit accumulator.
TEST(Checksum, LongRunOfOnesDoesNotOverflow) {
    const Bytes data(200'001, 0xff);
    EXPECT_EQ(internet_checksum(data), naive_checksum(data));
}

TEST(Checksum, ValueCanBeReadPartWay) {
    Checksum sum;
    sum.add(hex("000102"));
    EXPECT_EQ(sum.value(), internet_checksum(hex("000102")));
    sum.add({});
    EXPECT_EQ(sum.value(), internet_checksum(hex("000102")));
    sum.add(hex("030405"));
    EXPECT_EQ(sum.value(), internet_checksum(hex("000102030405")));
}

TEST(Checksum, EveryTwoWayAndThreeWaySplit) {
    const Bytes data = hex("ff01 80fe 7f03 04c5 06");
    const std::span<const std::uint8_t> all(data);
    const auto expected = naive_checksum(data);
    for (std::size_t a = 0; a <= data.size(); ++a) {
        for (std::size_t b = a; b <= data.size(); ++b) {
            Checksum sum;
            sum.add(all.first(a));
            sum.add(all.subspan(a, b - a));
            sum.add(all.subspan(b));
            EXPECT_EQ(sum.value(), expected) << "cuts at " << a << " and " << b;
        }
    }
}

TEST(Checksum, RandomPiecesMatchNaive) {
    const auto seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    std::mt19937_64 rng(seed);
    for (int round = 0; round < 2000; ++round) {
        const Bytes data = random_bytes(rng, rng() % 1600);
        const auto expected = naive_checksum(data);
        ASSERT_EQ(internet_checksum(data), expected) << "round " << round;

        Checksum sum;
        std::span<const std::uint8_t> rest(data);
        while (!rest.empty()) {
            // Mostly tiny pieces, some of them empty, so odd cuts follow each other.
            const std::size_t limit = rng() % 4 == 0 ? rest.size() : std::size_t{7};
            const std::size_t n = std::min<std::size_t>(rng() % (limit + 1), rest.size());
            sum.add(rest.first(n));
            rest = rest.subspan(n);
        }
        ASSERT_EQ(sum.value(), expected) << "round " << round;
    }
}

TEST(Checksum, EverySingleBitErrorIsDetected) {
    Bytes data = hex("4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7");
    for (std::size_t bit = 0; bit < data.size() * 8; ++bit) {
        const auto mask = static_cast<std::uint8_t>(1u << (bit % 8));
        data[bit / 8] ^= mask;
        EXPECT_NE(internet_checksum(data), 0) << "bit " << bit;
        data[bit / 8] ^= mask;
    }
}

// RFC 9293 §3.1: source, destination, zero, protocol, TCP length.
TEST(PseudoHeader, MatchesTheBytesWrittenOut) {
    const Bytes segment = hex("1f90 c001 0000 0001 0000 0000 5002 ffff 0000 0000 6869 21");
    const auto length = static_cast<std::uint16_t>(segment.size());
    ASSERT_EQ(length, 0x17);

    Bytes flat = hex("c0a80001 0a0000c7 00 06 0017");
    flat.insert(flat.end(), segment.begin(), segment.end());

    auto sum = pseudo_header_checksum({192, 168, 0, 1}, {10, 0, 0, 199}, kTcp, length);
    sum.add(segment);
    EXPECT_EQ(sum.value(), naive_checksum(flat));
}

// Summed by hand: the pseudo-header words add up to 18233 and the datagram's to
// 98e1, together 21b14, which folds to 1b16. The complement is e4e9.
TEST(PseudoHeader, UdpKnownValue) {
    auto sum = pseudo_header_checksum({192, 168, 0, 1}, {192, 168, 0, 199}, kUdp, 10);
    auto received = sum;

    sum.add(hex("0035 3039 000a 0000 6869"));
    EXPECT_EQ(sum.value(), 0xe4e9);

    received.add(hex("0035 3039 000a e4e9 6869"));
    EXPECT_EQ(received.value(), 0);
}

TEST(PseudoHeader, EveryFieldCounts) {
    const Ipv4Address a(192, 168, 0, 1);
    const Ipv4Address b(192, 168, 0, 199);
    const Ipv4Address other(192, 168, 0, 2);
    const auto base = pseudo_header_checksum(a, b, kTcp, 20).value();
    EXPECT_NE(pseudo_header_checksum(other, b, kTcp, 20).value(), base);
    EXPECT_NE(pseudo_header_checksum(a, other, kTcp, 20).value(), base);
    EXPECT_NE(pseudo_header_checksum(a, b, kUdp, 20).value(), base);
    EXPECT_NE(pseudo_header_checksum(a, b, kTcp, 21).value(), base);
}
