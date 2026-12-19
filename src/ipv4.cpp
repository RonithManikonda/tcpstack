#include "tcpstack/ipv4.hpp"

#include "tcpstack/checksum.hpp"

namespace tcpstack {
namespace {

// Flags and fragment offset share one 16-bit field (RFC 791 §3.1).
constexpr std::uint16_t kDontFragment = 0x4000;
constexpr std::uint16_t kMoreFragments = 0x2000;
constexpr std::uint16_t kOffsetMask = 0x1fff;

}  // namespace

Ipv4ParseResult parse_ipv4(std::span<const std::uint8_t> data) {
    Ipv4ParseResult result;
    auto fail = [&result](Ipv4Error error) {
        result.error = error;
        return result;
    };

    Reader in(data);
    const std::uint8_t version_ihl = in.u8();
    auto& header = result.packet.header;
    header.tos = in.u8();
    const std::uint16_t total_length = in.u16();
    header.identification = in.u16();
    const std::uint16_t flags_offset = in.u16();
    header.ttl = in.u8();
    header.protocol = static_cast<IpProtocol>(in.u8());
    in.skip(2);  // checksum, verified over the whole header below
    header.source = Ipv4Address(in.u32());
    header.destination = Ipv4Address(in.u32());
    if (!in.ok()) return fail(Ipv4Error::truncated);

    if (version_ihl >> 4 != 4) return fail(Ipv4Error::version);
    const std::size_t header_length = std::size_t{version_ihl & 0x0fu} * 4;
    if (header_length < Ipv4Header::kMinSize || header_length > total_length) {
        return fail(Ipv4Error::header_length);
    }
    // Checked after the header length, so a packet that is merely cut short
    // reports truncation rather than a nonsensical header.
    if (total_length > data.size()) return fail(Ipv4Error::truncated);

    const auto header_bytes = data.first(header_length);
    if (internet_checksum(header_bytes) != 0) return fail(Ipv4Error::checksum);

    if ((flags_offset & kMoreFragments) != 0 || (flags_offset & kOffsetMask) != 0) {
        return fail(Ipv4Error::fragment);
    }
    // The reserved flag bit must be sent as zero but is ignored on receipt.
    header.dont_fragment = (flags_offset & kDontFragment) != 0;

    result.packet.options = header_bytes.subspan(Ipv4Header::kMinSize);
    result.packet.payload = data.subspan(header_length, total_length - header_length);
    return result;
}

void write_ipv4(Writer& out, const Ipv4Header& header, std::size_t payload_length) {
    const std::size_t start = out.size();
    const std::size_t total_length = Ipv4Header::kMinSize + payload_length;
    if (total_length > 0xffff) {
        // Claim more than any buffer has, which fails the writer.
        out.zeros(out.remaining() + 1);
        return;
    }

    out.u8(0x45);  // version 4, five 32-bit words
    out.u8(header.tos);
    out.u16(static_cast<std::uint16_t>(total_length));
    out.u16(header.identification);
    out.u16(header.dont_fragment ? kDontFragment : 0);
    out.u8(header.ttl);
    out.u8(static_cast<std::uint8_t>(header.protocol));
    out.u16(0);  // checksum, patched below
    out.u32(header.source.value());
    out.u32(header.destination.value());
    if (!out.ok()) return;

    const auto written = out.written().subspan(start, Ipv4Header::kMinSize);
    out.patch_u16(start + 10, internet_checksum(written));
}

}  // namespace tcpstack
