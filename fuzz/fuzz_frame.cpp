// A whole Ethernet frame through every parser it reaches. Checksums are left as
// the fuzzer wrote them, so this mostly exercises the refusal paths; the
// per-protocol targets fix checksums up to get deeper.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>

#include "checks.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (const char* why = tcpstack::fuzz::check_frame(std::span(data, size))) {
        std::fprintf(stderr, "%s\n", why);
        std::abort();
    }
    return 0;
}
