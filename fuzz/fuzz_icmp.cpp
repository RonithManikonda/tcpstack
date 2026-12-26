// An ICMP message. The first input byte chooses whether the checksum is fixed up.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <vector>

#include "checks.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) return 0;
    std::vector<std::uint8_t> message(data + 1, data + size);
    if (data[0] & 1) tcpstack::fuzz::fix_icmp_checksum(message);
    if (const char* why = tcpstack::fuzz::check_icmp(message)) {
        std::fprintf(stderr, "%s\n", why);
        std::abort();
    }
    return 0;
}
