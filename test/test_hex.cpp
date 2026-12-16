#include "tcpstack/hex.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

using tcpstack::hex_dump;
using tcpstack::parse_hex;
using Bytes = std::vector<std::uint8_t>;

TEST(HexDump, EmptyInputIsEmpty) {
    EXPECT_EQ(hex_dump({}), "");
}

TEST(HexDump, FullLine) {
    Bytes bytes;
    for (int i = 0; i < 16; ++i) bytes.push_back(static_cast<std::uint8_t>('A' + i));
    EXPECT_EQ(hex_dump(bytes),
              "00000000  41 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50  |ABCDEFGHIJKLMNOP|\n");
}

TEST(HexDump, ShortLastLineKeepsTheTextColumnAligned) {
    const Bytes bytes(17, 0x2e);
    EXPECT_EQ(hex_dump(bytes),
              "00000000  2e 2e 2e 2e 2e 2e 2e 2e  2e 2e 2e 2e 2e 2e 2e 2e  |................|\n"
              "00000010  2e                                                |.|\n");
}

TEST(HexDump, OnlyPrintableAsciiIsShownAsText) {
    const std::string dump = hex_dump(Bytes{0x00, 0x1f, 0x20, 0x7e, 0x7f, 0x80, 0xff});
    EXPECT_NE(dump.find("|.. ~...|"), std::string::npos) << dump;
}

TEST(ParseHex, AcceptsPackedSpacedAndMixedCase) {
    const Bytes expected{0x45, 0x00, 0xab, 0xCD};
    EXPECT_EQ(parse_hex("4500abcd"), expected);
    EXPECT_EQ(parse_hex("45 00 AB cd"), expected);
    EXPECT_EQ(parse_hex("  4500\n\tabCD\r\n"), expected);
}

TEST(ParseHex, EmptyAndBlankGiveNoBytes) {
    EXPECT_EQ(parse_hex(""), Bytes{});
    EXPECT_EQ(parse_hex(" \n"), Bytes{});
}

TEST(ParseHex, RejectsMalformedInput) {
    EXPECT_FALSE(parse_hex("4"));
    EXPECT_FALSE(parse_hex("45 0"));
    EXPECT_FALSE(parse_hex("4 5"));
    EXPECT_FALSE(parse_hex("0x45"));
    EXPECT_FALSE(parse_hex("4g"));
    EXPECT_FALSE(parse_hex("g4"));
    EXPECT_FALSE(parse_hex("45:00"));
    EXPECT_FALSE(parse_hex("\xff\xff"));
}

TEST(ParseHex, EveryByteValueRoundTrips) {
    constexpr char digits[] = "0123456789abcdef";
    for (int value = 0; value < 256; ++value) {
        const std::string text{digits[value / 16], digits[value % 16]};
        EXPECT_EQ(parse_hex(text), Bytes{static_cast<std::uint8_t>(value)}) << text;
    }
}
