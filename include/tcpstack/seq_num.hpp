// TCP sequence numbers (RFC 9293 §3.4). They count bytes modulo 2^32, so they
// wrap from 2^32 - 1 to 0, and "less than" means "a short way before" on a
// circle rather than smaller as an integer.
#pragma once

#include <compare>
#include <cstdint>
#include <iosfwd>
#include <string>

namespace tcpstack {

// A position in the sequence space. Kept apart from the integers so that a
// plain `<`, which is right until a connection happens to cross the wrap,
// cannot be written by accident. A position plus a count of bytes is a
// position; the difference of two positions is a signed count.
class SeqNum {
public:
    constexpr SeqNum() = default;
    constexpr explicit SeqNum(std::uint32_t value) : value_(value) {}

    constexpr std::uint32_t value() const { return value_; }

    constexpr SeqNum& operator+=(std::uint32_t n) {
        value_ += n;
        return *this;
    }
    constexpr SeqNum& operator-=(std::uint32_t n) {
        value_ -= n;
        return *this;
    }
    friend constexpr SeqNum operator+(SeqNum s, std::uint32_t n) { return s += n; }
    friend constexpr SeqNum operator-(SeqNum s, std::uint32_t n) { return s -= n; }

    // How far `a` is past `b`, negative if it is before it, going the short way
    // round. Two positions exactly 2^31 apart give -2^31 in both directions.
    friend constexpr std::int32_t operator-(SeqNum a, SeqNum b) {
        return static_cast<std::int32_t>(a.value_ - b.value_);
    }

    constexpr bool operator==(const SeqNum&) const = default;

    // Two positions exactly 2^31 apart are neither before nor after each other:
    // they compare unordered, so <, <=, > and >= are all false. TCP windows are
    // at most 2^30 bytes (RFC 7323 §2.3), so only a bogus segment gets there,
    // and it then fails whichever check it was put to.
    //
    // This is not a total order. a < b and b < c do not give a < c once the
    // three span half the circle, so don't sort by it or use it as a map key
    // unless every value lies within one window.
    friend constexpr std::partial_ordering operator<=>(SeqNum a, SeqNum b) {
        const std::uint32_t ahead = a.value_ - b.value_;
        if (ahead == 0) return std::partial_ordering::equivalent;
        if (ahead == kHalf) return std::partial_ordering::unordered;
        return ahead < kHalf ? std::partial_ordering::greater : std::partial_ordering::less;
    }

    // Whether this is one of the `size` positions starting at `first`: the
    // RFC's `first =< this < first + size`. Measuring forward from `first`
    // needs one comparison, and is right for any size, including 0.
    constexpr bool in_window(SeqNum first, std::uint32_t size) const {
        return value_ - first.value_ < size;
    }

private:
    static constexpr std::uint32_t kHalf = std::uint32_t{1} << 31;

    std::uint32_t value_ = 0;
};

// The plain decimal value, as in "4294967295".
std::string to_string(SeqNum s);
std::ostream& operator<<(std::ostream& os, SeqNum s);

}  // namespace tcpstack
