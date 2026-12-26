// Link-layer and network-layer addresses. Both are small value types that can be
// compared, ordered and used as keys in unordered containers.
#pragma once

#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "tcpstack/bytes.hpp"

namespace tcpstack {

// A 48-bit Ethernet address, kept in the order its bytes go on the wire.
class MacAddress {
public:
    static constexpr std::size_t kSize = 6;

    // All zeros, which is no real interface's address.
    constexpr MacAddress() = default;
    constexpr explicit MacAddress(const std::array<std::uint8_t, kSize>& bytes) : bytes_(bytes) {}

    static constexpr MacAddress broadcast() {
        return MacAddress({0xff, 0xff, 0xff, 0xff, 0xff, 0xff});
    }

    // Six pairs of hex digits joined by colons, in either case.
    static std::optional<MacAddress> parse(std::string_view text);

    // If fewer than six bytes are left, `in` fails and the result is all zeros.
    static constexpr MacAddress read(Reader& in) {
        MacAddress out;
        const auto bytes = in.bytes(kSize);
        std::copy(bytes.begin(), bytes.end(), out.bytes_.begin());
        return out;
    }

    constexpr const std::array<std::uint8_t, kSize>& bytes() const { return bytes_; }

    constexpr bool is_broadcast() const { return *this == broadcast(); }

    // The lowest bit of the first byte marks a group address. Broadcast is one
    // too. A frame can be sent to a group but never comes from one.
    constexpr bool is_multicast() const { return (bytes_[0] & 1) != 0; }

    std::string to_string() const;  // lower case

    constexpr auto operator<=>(const MacAddress&) const = default;

private:
    std::array<std::uint8_t, kSize> bytes_{};
};

// An IPv4 address, held as an integer in host order: 10.0.0.1 is 0x0a000001. It
// goes through Reader and Writer as a u32.
class Ipv4Address {
public:
    // 0.0.0.0, "no address".
    constexpr Ipv4Address() = default;
    constexpr explicit Ipv4Address(std::uint32_t value) : value_(value) {}
    constexpr Ipv4Address(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d)
        : value_(std::uint32_t{a} << 24 | std::uint32_t{b} << 16 | std::uint32_t{c} << 8 | d) {}

    // Exactly four decimal numbers from 0 to 255. Leading zeros are refused:
    // inet_aton reads 010 as octal 8 and other parsers read it as 10, so there is
    // no safe way to guess.
    static std::optional<Ipv4Address> parse(std::string_view text);

    constexpr std::uint32_t value() const { return value_; }

    constexpr bool is_unspecified() const { return value_ == 0; }
    constexpr bool is_loopback() const { return value_ >> 24 == 127; }
    constexpr bool is_multicast() const { return value_ >> 28 == 0xe; }  // 224.0.0.0/4
    // 255.255.255.255. A subnet's own broadcast address depends on its prefix,
    // which only the interface knows.
    constexpr bool is_limited_broadcast() const { return value_ == 0xffffffff; }

    std::string to_string() const;

    constexpr auto operator<=>(const Ipv4Address&) const = default;

private:
    std::uint32_t value_ = 0;
};

}  // namespace tcpstack

template <>
struct std::hash<tcpstack::MacAddress> {
    std::size_t operator()(const tcpstack::MacAddress& mac) const noexcept {
        std::uint64_t packed = 0;
        for (const std::uint8_t b : mac.bytes()) packed = packed << 8 | b;
        return std::hash<std::uint64_t>{}(packed);
    }
};

template <>
struct std::hash<tcpstack::Ipv4Address> {
    std::size_t operator()(const tcpstack::Ipv4Address& ip) const noexcept {
        return std::hash<std::uint32_t>{}(ip.value());
    }
};
