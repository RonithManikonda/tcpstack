#include "tcpstack/hex.hpp"

#include <algorithm>
#include <cstddef>

namespace tcpstack {
namespace {

constexpr std::string_view kDigits = "0123456789abcdef";
constexpr std::size_t kBytesPerLine = 16;

// The <cctype> functions depend on the locale and are undefined for negative
// chars, so the few checks needed here are spelled out.
bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

bool is_printable(std::uint8_t b) {
    return b >= 0x20 && b < 0x7f;
}

std::optional<std::uint8_t> digit_value(char c) {
    if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
    return std::nullopt;
}

void append_byte(std::string& out, std::uint8_t b) {
    out += kDigits[b >> 4];
    out += kDigits[b & 0xf];
}

void append_offset(std::string& out, std::size_t offset) {
    for (int shift = 28; shift >= 0; shift -= 4) {
        out += kDigits[(offset >> shift) & 0xf];
    }
}

}  // namespace

std::string hex_dump(std::span<const std::uint8_t> bytes) {
    std::string out;
    for (std::size_t start = 0; start < bytes.size(); start += kBytesPerLine) {
        const auto line = bytes.subspan(start, std::min(kBytesPerLine, bytes.size() - start));

        append_offset(out, start);
        out += ' ';
        for (std::size_t i = 0; i < kBytesPerLine; ++i) {
            if (i % 8 == 0) out += ' ';
            // Pad short lines so the ASCII column stays lined up.
            if (i < line.size()) {
                append_byte(out, line[i]);
                out += ' ';
            } else {
                out += "   ";
            }
        }

        out += " |";
        for (const std::uint8_t b : line) {
            out += is_printable(b) ? static_cast<char>(b) : '.';
        }
        out += "|\n";
    }
    return out;
}

std::optional<std::vector<std::uint8_t>> parse_hex(std::string_view text) {
    std::vector<std::uint8_t> out;
    std::size_t i = 0;
    while (i < text.size()) {
        if (is_space(text[i])) {
            ++i;
            continue;
        }
        if (i + 1 == text.size()) return std::nullopt;
        const auto high = digit_value(text[i]);
        const auto low = digit_value(text[i + 1]);
        if (!high || !low) return std::nullopt;
        out.push_back(static_cast<std::uint8_t>(*high << 4 | *low));
        i += 2;
    }
    return out;
}

}  // namespace tcpstack
