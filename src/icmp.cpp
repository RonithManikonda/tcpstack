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

std::optional<IcmpQuote> parse_icmp_quote(std::span<const std::uint8_t> body) {
    constexpr std::size_t kMinPayload = 8;  // RFC 792; RFC 1122 §3.2.2
    IcmpQuote quote;
    Reader in(body);
    const std::uint8_t version_ihl = in.u8();
    in.skip(5);  // TOS, total length, identification
    const std::uint16_t fragment_offset = in.u16() & 0x1fff;
    in.skip(1);  // TTL
    quote.protocol = static_cast<IpProtocol>(in.u8());
    in.skip(2);  // checksum
    quote.source = Ipv4Address(in.u32());
    quote.destination = Ipv4Address(in.u32());

    const std::size_t header_length = std::size_t{version_ihl & 0x0fu} * 4;
    if (version_ihl >> 4 != 4 || header_length < Ipv4Header::kMinSize) return std::nullopt;
    in.skip(header_length - Ipv4Header::kMinSize);
    quote.payload = in.rest();
    if (!in.ok() || fragment_offset != 0 || quote.payload.size() < kMinPayload) return std::nullopt;
    return quote;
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
