// A token bucket: up to `burst` events at once, and one more per `interval` after
// that. Like the rest of the core it takes the time as an argument.
#pragma once

#include <cstdint>

#include "tcpstack/time.hpp"

namespace tcpstack {

class RateLimiter {
public:
    // Starts full. An interval of zero or less means no limit.
    RateLimiter(std::uint32_t burst, Duration interval)
        : burst_(burst), interval_(interval), tokens_(burst) {}

    // Whether one more event may happen now; if so, it counts.
    bool allow(Instant now) {
        if (interval_ <= Duration::zero()) return true;
        const std::int64_t earned = (now - refilled_) / interval_;
        if (earned >= std::int64_t{burst_} - tokens_) {
            // Full. Time spent full earns nothing towards the next token.
            tokens_ = burst_;
            refilled_ = now;
        } else if (earned > 0) {
            tokens_ += static_cast<std::uint32_t>(earned);
            // Keep the part of an interval that is left over.
            refilled_ += earned * interval_;
        }
        if (tokens_ == 0) return false;
        --tokens_;
        return true;
    }

private:
    std::uint32_t burst_;
    Duration interval_;
    std::uint32_t tokens_;
    Instant refilled_{};
};

}  // namespace tcpstack
