// The simulator's fake clock. Time only moves when the simulation moves it, so a
// run takes as long as its events need to compute, not as long as its timeouts
// say, and two runs with the same inputs see exactly the same Instants.
#pragma once

#include <stdexcept>

#include "tcpstack/time.hpp"

namespace tcpstack::sim {

class Clock {
public:
    // Starts at Instant{} (zero) unless told otherwise.
    constexpr Clock() = default;
    constexpr explicit Clock(Instant start) : now_(start) {}

    constexpr Instant now() const { return now_; }

    // Moving backwards is always a bug in the caller (an event scheduled in the
    // past, say), and would break every timer above it, so it throws instead of
    // being clamped. Advancing to the current time is allowed.
    void advance_to(Instant t) {
        if (t < now_) {
            throw std::logic_error("sim::Clock moved backwards from " + to_string(now_) + " to " +
                                   to_string(t));
        }
        now_ = t;
    }

    void advance_by(Duration d) {
        if (d < Duration::zero()) {
            throw std::logic_error("sim::Clock advanced by a negative duration " + to_string(d));
        }
        now_ += d;
    }

private:
    Instant now_{};
};

}  // namespace tcpstack::sim
