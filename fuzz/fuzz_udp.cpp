// A UDP datagram between two fixed addresses. The first input byte chooses whether
// the checksum is fixed up.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <vector>

#include "checks.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) return 0;
    const tcpstack::Ipv4Address source(10, 0, 0, 1);
    const tcpstack::Ipv4Address destination(10, 0, 0, 2);

    std::vector<std::uint8_t> datagram(data + 1, data + size);
    if (data[0] & 1) tcpstack::fuzz::fix_udp_checksum(datagram, source, destination);
    if (const char* why = tcpstack::fuzz::check_udp(datagram, source, destination)) {
        std::fprintf(stderr, "%s\n", why);
        std::abort();
    }
    return 0;
}
