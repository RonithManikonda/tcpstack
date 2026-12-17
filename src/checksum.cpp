#include "tcpstack/checksum.hpp"

#include <array>

#include "tcpstack/bytes.hpp"

namespace tcpstack {

void Checksum::add(std::span<const std::uint8_t> data) {
    if (data.empty()) return;

    // The previous piece stopped halfway through a word, and its last byte was
    // counted as the high half. This byte is the low half.
    if (odd_) {
        sum_ += data.front();
        data = data.subspan(1);
        odd_ = false;
    }

    std::size_t i = 0;
    for (; i + 1 < data.size(); i += 2) {
        sum_ += static_cast<std::uint32_t>(data[i]) << 8 | data[i + 1];
    }
    if (i < data.size()) {
        sum_ += static_cast<std::uint32_t>(data[i]) << 8;
        odd_ = true;
    }
}

std::uint16_t Checksum::value() const {
    // Adding the carries back in can carry again, so repeat until none are left.
    std::uint64_t sum = sum_;
    while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum & 0xffff);
}

std::uint16_t internet_checksum(std::span<const std::uint8_t> data) {
    Checksum sum;
    sum.add(data);
    return sum.value();
}

Checksum pseudo_header_checksum(Ipv4Address source, Ipv4Address destination,
                                std::uint8_t protocol, std::uint16_t length) {
    std::array<std::uint8_t, 12> header{};
    Writer out(header);
    out.u32(source.value());
    out.u32(destination.value());
    out.u8(0);
    out.u8(protocol);
    out.u16(length);

    Checksum sum;
    sum.add(out.written());
    return sum;
}

}  // namespace tcpstack
