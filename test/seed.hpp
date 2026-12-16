// The seed for a randomized test: TCPSTACK_SEED if set, otherwise a fixed
// default so that a normal run is repeatable. Put it in the failure message with
// SCOPED_TRACE(seed_message(seed)).
#pragma once

#include <cstdint>
#include <cstdlib>
#include <string>

inline std::uint64_t test_seed() {
    const char* text = std::getenv("TCPSTACK_SEED");
    return text ? std::strtoull(text, nullptr, 0) : 1;
}

inline std::string seed_message(std::uint64_t seed) {
    return "replay with TCPSTACK_SEED=" + std::to_string(seed);
}
