// An IPv4 packet. The first input byte chooses whether the header checksum is
// fixed up, so both the checksum test and everything after it get explored.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <vector>

#include "checks.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) return 0;
    // An exact-size heap copy, so ASan sees a read one byte past the end.
    std::vector<std::uint8_t> packet(data + 1, data + size);
    if (data[0] & 1) tcpstack::fuzz::fix_ipv4_checksum(packet);
    if (const char* why = tcpstack::fuzz::check_ipv4(packet)) {
        std::fprintf(stderr, "%s\n", why);
        std::abort();
    }
    return 0;
}
