// Randomness for the simulator. A simulation has one Rng, seeded once, and
// everything random in it draws from that Rng. Because events run in a
// deterministic order, so do the draws, and the seed alone reproduces a run.
//
// The helpers here replace the std:: distributions, whose results the standard
// leaves to the library: the same seed would lose different packets on Linux and
// macOS. mt19937_64 itself is fully specified.
#pragma once

#include <cstdint>
#include <random>

namespace tcpstack::sim {

using Rng = std::mt19937_64;

// True with the given probability: never for 0, always for 1. Uses 53 random
// bits, as many as a double holds exactly, so there is no rounding that could
// differ between platforms.
inline bool chance(Rng& rng, double probability) {
    return static_cast<double>(rng() >> 11) * 0x1.0p-53 < probability;
}

// A number in [0, n). n must not be 0. The bias from the modulo is below n / 2^64.
inline std::uint64_t below(Rng& rng, std::uint64_t n) { return rng() % n; }

}  // namespace tcpstack::sim
