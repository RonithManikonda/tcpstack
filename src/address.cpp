#include "tcpstack/address.hpp"

#include <charconv>
#include <system_error>

#include "tcpstack/hex.hpp"

namespace tcpstack {

std::optional<MacAddress> MacAddress::parse(std::string_view text) {
    if (text.size() != kSize * 3 - 1) return std::nullopt;

    std::array<std::uint8_t, kSize> bytes{};
    for (std::size_t i = 0; i < kSize; ++i) {
        if (i > 0 && text[i * 3 - 1] != ':') return std::nullopt;
        // parse_hex skips whitespace, so two spaces come back as no bytes at all.
        const auto byte = parse_hex(text.substr(i * 3, 2));
        if (!byte || byte->size() != 1) return std::nullopt;
        bytes[i] = byte->front();
    }
    return MacAddress(bytes);
}

std::string MacAddress::to_string() const {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    for (const std::uint8_t b : bytes_) {
        if (!out.empty()) out += ':';
        out += digits[b >> 4];
        out += digits[b & 0xf];
    }
    return out;
}

std::optional<Ipv4Address> Ipv4Address::parse(std::string_view text) {
    const char* at = text.data();
    const char* const end = at + text.size();

    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
        if (i > 0) {
            if (at == end || *at != '.') return std::nullopt;
            ++at;
        }
        // from_chars takes no sign or whitespace here and reports anything over 255.
        std::uint8_t octet = 0;
        const auto [next, error] = std::from_chars(at, end, octet);
        if (error != std::errc{}) return std::nullopt;
        if (*at == '0' && next - at > 1) return std::nullopt;
        value = value << 8 | octet;
        at = next;
    }
    if (at != end) return std::nullopt;
    return Ipv4Address(value);
}

std::string Ipv4Address::to_string() const {
    std::string out;
    for (int shift = 24; shift >= 0; shift -= 8) {
        if (!out.empty()) out += '.';
        out += std::to_string(value_ >> shift & 0xff);
    }
    return out;
}

}  // namespace tcpstack
