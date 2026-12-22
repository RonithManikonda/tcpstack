// Points in time for the core. The core never reads a clock: whoever drives it
// (the simulator, or the Linux driver) passes the current Instant in. An Instant
// is only meaningful compared with other Instants from the same driver.
#pragma once

#include <chrono>
#include <compare>
#include <iosfwd>
#include <string>

namespace tcpstack {

// A length of time. std::chrono::nanoseconds is already the strong type we
// want: it does not convert from a bare integer, so `timeout = 3` will not
// compile and the unit is always written down, while 3s or 200ms convert to it
// without loss. 64-bit nanoseconds cover about 292 years.
using Duration = std::chrono::nanoseconds;

// A point in time. Kept apart from Duration so that adding two Instants, or
// passing an Instant where a timeout is expected, does not compile: an Instant
// plus a Duration is an Instant, and the difference of two Instants is a
// Duration.
class Instant {
public:
    // The driver's epoch: the simulator starts at 0, a real driver at whatever
    // its monotonic clock reads.
    constexpr Instant() = default;
    constexpr explicit Instant(Duration since_epoch) : since_epoch_(since_epoch) {}

    constexpr Duration since_epoch() const { return since_epoch_; }

    constexpr Instant& operator+=(Duration d) {
        since_epoch_ += d;
        return *this;
    }
    constexpr Instant& operator-=(Duration d) {
        since_epoch_ -= d;
        return *this;
    }
    friend constexpr Instant operator+(Instant t, Duration d) { return t += d; }
    friend constexpr Instant operator+(Duration d, Instant t) { return t += d; }
    friend constexpr Instant operator-(Instant t, Duration d) { return t -= d; }
    friend constexpr Duration operator-(Instant a, Instant b) {
        return a.since_epoch_ - b.since_epoch_;
    }

    constexpr auto operator<=>(const Instant&) const = default;

private:
    Duration since_epoch_{};
};

// Seconds since the epoch with all nine decimals, e.g. "1.250000000s", so that
// two Instants a nanosecond apart never print the same. Used in test failures
// and traces.
std::string to_string(Instant t);
std::string to_string(Duration d);
std::ostream& operator<<(std::ostream& os, Instant t);

}  // namespace tcpstack
