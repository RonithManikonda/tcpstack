#include "tcpstack/ethernet.hpp"

namespace tcpstack {
namespace {

// Smallest value that is a type rather than a length (IEEE 802.3 §3.2.6).
constexpr std::uint16_t kMinType = 0x0600;

}  // namespace

std::optional<EthernetFrame> parse_ethernet(std::span<const std::uint8_t> frame) {
    Reader in(frame);
    EthernetFrame out;
    out.header.destination = MacAddress::read(in);
    out.header.source = MacAddress::read(in);
    const std::uint16_t type = in.u16();
    if (!in.ok() || type < kMinType) return std::nullopt;

    out.header.type = static_cast<EtherType>(type);
    out.payload = in.rest();
    return out;
}

void write_ethernet(Writer& out, const EthernetHeader& header) {
    out.bytes(header.destination.bytes());
    out.bytes(header.source.bytes());
    out.u16(static_cast<std::uint16_t>(header.type));
}

}  // namespace tcpstack
