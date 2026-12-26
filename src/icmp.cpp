#include "tcpstack/icmp.hpp"

#include "tcpstack/checksum.hpp"

namespace tcpstack {

IcmpParseResult parse_icmp(std::span<const std::uint8_t> packet) {
    IcmpParseResult result;
    Reader in(packet);
    IcmpMessage& message = result.message;
    message.type = static_cast<IcmpType>(in.u8());
    message.code = in.u8();
    in.skip(2);  // checksum, verified over the whole message below
    message.identifier = in.u16();
    message.sequence = in.u16();
    message.body = in.rest();
    if (!in.ok()) {
        result.error = IcmpError::truncated;
    } else if (internet_checksum(packet) != 0) {
        // No pseudo-header: unlike TCP and UDP, ICMP covers only itself.
        result.error = IcmpError::checksum;
    }
    return result;
}

void write_icmp(Writer& out, const IcmpMessage& message) {
    const std::size_t start = out.size();
    out.u8(static_cast<std::uint8_t>(message.type));
    out.u8(message.code);
    out.u16(0);  // checksum, patched below
    out.u16(message.identifier);
    out.u16(message.sequence);
    out.bytes(message.body);
    if (!out.ok()) return;
    out.patch_u16(start + 2, internet_checksum(out.written().subspan(start)));
}

}  // namespace tcpstack
