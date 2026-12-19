// The ARP body of a frame, without the Ethernet header in front.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>

#include "checks.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (const char* why = tcpstack::fuzz::check_arp(std::span(data, size))) {
        std::fprintf(stderr, "%s\n", why);
        std::abort();
    }
    return 0;
}
