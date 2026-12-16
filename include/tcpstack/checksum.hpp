// The Internet checksum (RFC 1071), used by IPv4, ICMP, UDP and TCP: the one's
// complement of the one's complement sum of the data taken as big-endian 16-bit
// words, with a zero byte appended if the length is odd.
//
// To check received data, sum it with its checksum field left in place: the
// result is 0 if the data is intact.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace tcpstack {

// Sums data that arrives in pieces. The result is the same as for one contiguous
// buffer wherever the cuts fall, including in the middle of a 16-bit word.
class Checksum {
public:
    void add(std::span<const std::uint8_t> data);

    // The checksum of everything added so far, in host order. Doesn't change the
    // state, so more data can follow.
    std::uint16_t value() const;

private:
    // Carries collect in the upper bits and are folded in at the end (RFC 1071
    // §2, "Deferred Carries"). 64 bits can't overflow below 2^48 words.
    std::uint64_t sum_ = 0;
    bool odd_ = false;  // an odd number of bytes has been added
};

// The checksum of a single buffer.
std::uint16_t internet_checksum(std::span<const std::uint8_t> data);

// A checksum that already covers the IPv4 pseudo-header. TCP (RFC 9293 §3.1) and
// UDP (RFC 768) include it so that a segment delivered to the wrong address or
// protocol is caught. Addresses are in host order. `length` is that of the TCP or
// UDP header plus its data; the caller adds those bytes next.
Checksum pseudo_header_checksum(std::uint32_t source, std::uint32_t destination,
                                std::uint8_t protocol, std::uint16_t length);

}  // namespace tcpstack
