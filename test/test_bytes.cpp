#include "tcpstack/bytes.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <random>
#include <span>
#include <vector>

#include "seed.hpp"

using tcpstack::Reader;
using tcpstack::Writer;
using Bytes = std::vector<std::uint8_t>;

namespace {

Bytes to_vector(std::span<const std::uint8_t> s) {
    return {s.begin(), s.end()};
}

constexpr std::size_t kHuge = std::numeric_limits<std::size_t>::max();

}  // namespace

TEST(Reader, ReadsBigEndianInOrder) {
    const Bytes data{0x01, 0x02, 0x03, 0xff, 0xfe, 0xfd, 0xfc, 0xaa, 0xbb};
    Reader in(data);
    EXPECT_EQ(in.u8(), 0x01);
    EXPECT_EQ(in.u16(), 0x0203);
    EXPECT_EQ(in.u32(), 0xfffefdfcu);
    EXPECT_EQ(to_vector(in.rest()), (Bytes{0xaa, 0xbb}));
    EXPECT_EQ(in.remaining(), 2u);
    EXPECT_EQ(to_vector(in.bytes(2)), (Bytes{0xaa, 0xbb}));
    EXPECT_EQ(in.remaining(), 0u);
    EXPECT_TRUE(in.ok());
}

TEST(Reader, BytesIsAViewIntoTheInput) {
    const Bytes data{1, 2, 3, 4};
    Reader in(data);
    in.skip(1);
    EXPECT_EQ(in.bytes(2).data(), data.data() + 1);
}

// The record is u8, u16, u32, 3 bytes, 2 skipped. Each prefix gets its own
// allocation of exactly that size, so ASan sees a read even one byte too far.
TEST(Reader, EveryTruncationFails) {
    const Bytes full{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    for (std::size_t len = 0; len <= full.size(); ++len) {
        SCOPED_TRACE(len);
        const Bytes data(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(len));
        Reader in(data);
        EXPECT_EQ(in.u8(), len >= 1 ? 0x01 : 0);
        EXPECT_EQ(in.u16(), len >= 3 ? 0x0203 : 0);
        EXPECT_EQ(in.u32(), len >= 7 ? 0x04050607u : 0u);
        EXPECT_EQ(to_vector(in.bytes(3)), len >= 10 ? (Bytes{8, 9, 10}) : Bytes{});
        in.skip(2);
        EXPECT_EQ(in.ok(), len == full.size());
        EXPECT_EQ(in.remaining(), 0u);
    }
}

TEST(Reader, StaysFailedEvenIfALaterReadWouldFit) {
    const Bytes data{1, 2, 3};
    Reader in(data);
    EXPECT_EQ(in.u32(), 0u);
    EXPECT_FALSE(in.ok());
    EXPECT_EQ(in.u8(), 0);
    EXPECT_TRUE(in.bytes(1).empty());
    EXPECT_TRUE(in.rest().empty());
    in.skip(0);
    EXPECT_FALSE(in.ok());
}

TEST(Reader, HugeLengthDoesNotWrapAround) {
    const Bytes data{1, 2, 3};
    Reader in(data);
    in.skip(1);
    EXPECT_TRUE(in.bytes(kHuge).empty());
    EXPECT_FALSE(in.ok());
}

TEST(Reader, EmptyInput) {
    Reader in({});
    EXPECT_TRUE(in.bytes(0).empty());
    EXPECT_TRUE(in.ok());
    EXPECT_EQ(in.u8(), 0);
    EXPECT_FALSE(in.ok());
}

TEST(Reader, ExplicitFailDropsTheRest) {
    const Bytes data{1, 2, 3};
    Reader in(data);
    in.fail();
    EXPECT_FALSE(in.ok());
    EXPECT_EQ(in.remaining(), 0u);
}

TEST(Writer, WritesBigEndianInOrder) {
    Bytes buffer(12, 0xee);
    Writer out(buffer);
    out.u8(0x01);
    out.u16(0x0203);
    out.u32(0xfffefdfc);
    out.bytes(Bytes{0xaa, 0xbb});
    out.zeros(2);
    EXPECT_TRUE(out.ok());
    EXPECT_EQ(out.size(), 11u);
    EXPECT_EQ(out.remaining(), 1u);
    EXPECT_EQ(to_vector(out.written()),
              (Bytes{0x01, 0x02, 0x03, 0xff, 0xfe, 0xfd, 0xfc, 0xaa, 0xbb, 0, 0}));
    EXPECT_EQ(buffer.back(), 0xee) << "wrote past what was asked for";
}

TEST(Writer, EveryShortBufferFails) {
    constexpr std::size_t kNeeded = 12;
    for (std::size_t len = 0; len <= kNeeded; ++len) {
        SCOPED_TRACE(len);
        Bytes buffer(len);
        Writer out(buffer);
        out.u8(1);
        out.u16(2);
        out.u32(3);
        out.bytes(Bytes{4, 5, 6});
        out.zeros(2);
        EXPECT_EQ(out.ok(), len == kNeeded);
        EXPECT_EQ(out.size(), len == kNeeded ? kNeeded : 0);
        EXPECT_EQ(out.remaining(), 0u);
    }
}

TEST(Writer, WriteThatDoesNotFitChangesNothing) {
    Bytes buffer(3, 0xee);
    Writer out(buffer);
    out.u32(0x01020304);
    EXPECT_FALSE(out.ok());
    out.u8(0x01);  // would fit, but the writer has already failed
    out.patch_u16(0, 0x0102);
    EXPECT_EQ(buffer, Bytes(3, 0xee));
    EXPECT_TRUE(out.written().empty());
}

TEST(Writer, HugeLengthDoesNotWrapAround) {
    Bytes buffer(4);
    Writer out(buffer);
    out.u8(1);
    out.zeros(kHuge);
    EXPECT_FALSE(out.ok());
}

TEST(Writer, PatchOverwritesEarlierBytes) {
    Bytes buffer(8);
    Writer out(buffer);
    out.u16(0);
    out.u32(0x11223344);
    out.patch_u16(0, 0xabcd);
    out.patch_u16(4, 0x5566);  // the last position that is fully written
    EXPECT_TRUE(out.ok());
    EXPECT_EQ(to_vector(out.written()), (Bytes{0xab, 0xcd, 0x11, 0x22, 0x55, 0x66}));
}

// There is room in the buffer in each case, but those bytes aren't written yet.
TEST(Writer, PatchOutsideWrittenBytesFails) {
    for (const std::size_t offset : {std::size_t{3}, std::size_t{4}, std::size_t{5}, kHuge}) {
        SCOPED_TRACE(offset);
        Bytes buffer(8);
        Writer out(buffer);
        out.u32(0);
        out.patch_u16(offset, 0xffff);
        EXPECT_FALSE(out.ok());
        EXPECT_EQ(buffer, Bytes(8));
    }
}

TEST(Bytes, UsableInConstantExpressions) {
    constexpr std::uint32_t value = [] {
        std::array<std::uint8_t, 6> buffer{};
        Writer out(buffer);
        out.u16(0);
        out.u32(0x01020304);
        out.patch_u16(0, 0xbeef);
        Reader in(out.written());
        return in.u16() == 0xbeef ? in.u32() : 0;
    }();
    static_assert(value == 0x01020304);
}

// Random fields written into a buffer of random size, then read back. The
// expected outcome comes from adding up the field sizes.
TEST(Bytes, RandomFieldsRoundTrip) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    std::mt19937_64 rng(seed);
    int fitted = 0;

    constexpr int kRounds = 5000;
    for (int round = 0; round < kRounds; ++round) {
        SCOPED_TRACE(round);
        std::vector<Bytes> fields(rng() % 8);
        Bytes expected;
        for (Bytes& field : fields) {
            constexpr std::array<std::size_t, 3> kIntSizes{1, 2, 4};
            // Half are integer sized; those go through u8/u16/u32 below.
            field.resize(rng() % 2 ? kIntSizes[rng() % 3] : rng() % 12);
            for (auto& b : field) b = static_cast<std::uint8_t>(rng());
            expected.insert(expected.end(), field.begin(), field.end());
        }

        Bytes buffer(rng() % 64);
        const bool fits = expected.size() <= buffer.size();
        fitted += fits;

        Writer out(buffer);
        for (const Bytes& f : fields) {
            switch (f.size()) {
                case 1: out.u8(f[0]); break;
                case 2: out.u16(static_cast<std::uint16_t>(f[0] * 256 + f[1])); break;
                case 4:
                    out.u32(f[0] * 16777216u + f[1] * 65536u + f[2] * 256u + f[3]);
                    break;
                default: out.bytes(f);
            }
        }
        ASSERT_EQ(out.ok(), fits);
        ASSERT_EQ(to_vector(out.written()), fits ? expected : Bytes{});
        if (!fits) continue;

        Reader in(out.written());
        for (const Bytes& f : fields) {
            switch (f.size()) {
                case 1: ASSERT_EQ(in.u8(), f[0]); break;
                case 2: ASSERT_EQ(in.u16(), f[0] * 256 + f[1]); break;
                case 4:
                    ASSERT_EQ(in.u32(), f[0] * 16777216u + f[1] * 65536u + f[2] * 256u + f[3]);
                    break;
                default: ASSERT_EQ(to_vector(in.bytes(f.size())), f);
            }
        }
        ASSERT_TRUE(in.ok());
        ASSERT_EQ(in.remaining(), 0u);
    }
    // Both outcomes have to be common for this to test anything.
    EXPECT_GT(fitted, kRounds / 10);
    EXPECT_LT(fitted, kRounds * 9 / 10);
}
