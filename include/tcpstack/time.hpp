// Points in time for the core. The core never reads a clock: whoever drives it
// (the simulator, or the Linux driver) passes the current Instant in. An Instant
// is only meaningful compared with other Instants from the same driver.
#pragma once

#include <chrono>
#include <compare>

namespace tcpstack {

using Duration = std::chrono::nanoseconds;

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
    friend constexpr Instant operator+(Instant t, Duration d) { return t += d; }
    friend constexpr Duration operator-(Instant a, Instant b) {
        return a.since_epoch_ - b.since_epoch_;
    }

    constexpr auto operator<=>(const Instant&) const = default;

private:
    Duration since_epoch_{};
};

}  // namespace tcpstack
