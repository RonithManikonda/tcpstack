// A TCP segment (header, options and data) between two fixed addresses. The
// first input byte chooses whether the checksum is fixed up; without that the
// fuzzer would almost never get past it to the options.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <vector>

#include "checks.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace tcpstack;
    if (size == 0) return 0;
    const Ipv4Address source(10, 0, 0, 1);
    const Ipv4Address destination(10, 0, 0, 2);

    std::vector<std::uint8_t> segment(data + 1, data + size);
    if (data[0] & 1) fuzz::fix_tcp_checksum(segment, source, destination);
    const char* why = fuzz::check_tcp(segment, source, destination);
    // The options parser on its own, given bytes that never went through the
    // header's data offset.
    if (!why) why = fuzz::check_tcp_options(segment);
    if (why) {
        std::fprintf(stderr, "%s\n", why);
        std::abort();
    }
    return 0;
}
