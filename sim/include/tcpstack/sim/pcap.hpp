// Writes captured frames as a pcap file, which Wireshark and tcpdump open. The
// format is described in pcap-savefile(5).
//
//     std::ofstream file("run.pcap", std::ios::binary);
//     PcapWriter pcap(file);
//     link.a().set_tap([&](Instant t, auto frame) { pcap.write(t, frame); });
#pragma once

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <span>

#include "tcpstack/time.hpp"

namespace tcpstack::sim {

class PcapWriter {
public:
    // Frames longer than this are cut short in the file, with their real length
    // recorded. It is tcpdump's default, and readers may refuse a larger one.
    static constexpr std::size_t kSnapLength = 262'144;

    // Writes the file header. `out` must outlive the writer and, if it is a file,
    // be opened in binary mode. A failed write is not reported here: it leaves the
    // stream in a failed state for the caller to check.
    explicit PcapWriter(std::ostream& out);

    PcapWriter(const PcapWriter&) = delete;
    PcapWriter& operator=(const PcapWriter&) = delete;

    // Appends one Ethernet frame. The simulator's epoch becomes 1970-01-01, so
    // readers should show times relative to the start. Throws std::out_of_range if
    // `at` is before the epoch or past the format's 32-bit seconds (136 years).
    void write(Instant at, std::span<const std::uint8_t> frame);

private:
    std::ostream& out_;
};

}  // namespace tcpstack::sim
