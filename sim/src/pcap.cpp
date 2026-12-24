#include "tcpstack/sim/pcap.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <ostream>
#include <stdexcept>

#include "tcpstack/bytes.hpp"

namespace tcpstack::sim {

namespace {

// This magic number says that timestamps count nanoseconds. The usual one,
// 0xa1b2c3d4, means microseconds, too coarse for the simulator: two short frames
// on a 1 Gbit/s link are 672 ns apart.
constexpr std::uint32_t kNanosecondMagic = 0xa1b23c4d;
constexpr std::uint32_t kLinkTypeEthernet = 1;

constexpr std::size_t kFileHeaderSize = 24;
constexpr std::size_t kRecordHeaderSize = 16;

void put(std::ostream& out, std::span<const std::uint8_t> bytes) {
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
}

}  // namespace

// The format allows either byte order, and readers tell which from the magic
// number. Always using big-endian makes a run's capture the same on every machine.
PcapWriter::PcapWriter(std::ostream& out) : out_(out) {
    std::array<std::uint8_t, kFileHeaderSize> buffer;
    Writer header(buffer);
    header.u32(kNanosecondMagic);
    header.u16(2);  // version 2.4
    header.u16(4);
    header.u32(0);  // time zone offset, always 0
    header.u32(0);  // timestamp accuracy, always 0
    header.u32(kSnapLength);
    header.u32(kLinkTypeEthernet);
    put(out_, header.written());
}

void PcapWriter::write(Instant at, std::span<const std::uint8_t> frame) {
    const Duration since_epoch = at.since_epoch();
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(since_epoch);
    if (since_epoch < Duration::zero() ||
        seconds.count() > std::numeric_limits<std::uint32_t>::max()) {
        throw std::out_of_range("sim::PcapWriter: time does not fit in a pcap timestamp");
    }
    const auto saved = frame.first(std::min(frame.size(), kSnapLength));

    std::array<std::uint8_t, kRecordHeaderSize> buffer;
    Writer header(buffer);
    header.u32(static_cast<std::uint32_t>(seconds.count()));
    header.u32(static_cast<std::uint32_t>((since_epoch - seconds).count()));
    header.u32(static_cast<std::uint32_t>(saved.size()));
    header.u32(static_cast<std::uint32_t>(frame.size()));
    put(out_, header.written());
    put(out_, saved);
}

}  // namespace tcpstack::sim
