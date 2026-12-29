#include "tcpstack/tcp_header.hpp"

#include "tcpstack/checksum.hpp"

namespace tcpstack {
namespace {

constexpr std::uint8_t kProtocolTcp = 6;

// Option kinds (IANA "TCP Option Kind Numbers").
constexpr std::uint8_t kEnd = 0;
constexpr std::uint8_t kNop = 1;
constexpr std::uint8_t kMss = 2;
constexpr std::uint8_t kWindowScale = 3;
constexpr std::uint8_t kSackPermitted = 4;
constexpr std::uint8_t kSack = 5;
constexpr std::uint8_t kTimestamps = 8;

constexpr std::size_t kMssLength = 4;
constexpr std::size_t kWindowScaleLength = 3;
constexpr std::size_t kSackPermittedLength = 2;
constexpr std::size_t kTimestampsLength = 10;
constexpr std::size_t kSackBlockLength = 8;

// Interprets one option whose length has already been checked against the
// buffer. A known kind with the wrong length is ignored, as Linux does: the
// rest of the segment may still be fine.
void read_option(std::uint8_t kind, std::span<const std::uint8_t> body, TcpOptions& out) {
    Reader in(body);
    switch (kind) {
        case kMss:
            if (body.size() == kMssLength - 2) out.mss = in.u16();
            break;
        case kWindowScale:
            if (body.size() == kWindowScaleLength - 2) out.window_scale = in.u8();
            break;
        case kSackPermitted:
            if (body.size() == kSackPermittedLength - 2) out.sack_permitted = true;
            break;
        case kTimestamps:
            if (body.size() == kTimestampsLength - 2) {
                const std::uint32_t value = in.u32();
                out.timestamps = TcpTimestamps{value, in.u32()};
            }
            break;
        case kSack: {
            const std::size_t n = body.size() / kSackBlockLength;
            if (body.size() % kSackBlockLength != 0 || n == 0 || n > TcpOptions::kMaxSackBlocks) {
                break;
            }
            // A later SACK option replaces an earlier one. Clear the old blocks
            // so none survive past the new count, where operator== would see them.
            out.sack_blocks = {};
            for (std::size_t i = 0; i < n; ++i) {
                const SeqNum left(in.u32());
                out.sack_blocks[i] = SackBlock{left, SeqNum(in.u32())};
            }
            out.sack_count = n;
            break;
        }
        default:
            break;  // unknown: skipped by its length
    }
}

}  // namespace

TcpError parse_tcp_options(std::span<const std::uint8_t> bytes, TcpOptions& out) {
    Reader in(bytes);
    while (in.remaining() > 0) {
        const std::uint8_t kind = in.u8();
        if (kind == kEnd) break;  // the rest is padding
        if (kind == kNop) continue;
        // Every other option carries a length that counts the kind and length
        // bytes themselves. RFC 9293 §3.1 (MUST-7) requires coping with an
        // illegal one such as 0, which would otherwise loop forever.
        if (in.remaining() == 0) return TcpError::bad_option;
        const std::uint8_t length = in.u8();
        if (length < 2 || length - 2u > in.remaining()) return TcpError::bad_option;
        read_option(kind, in.bytes(length - 2u), out);
    }
    return TcpError::none;
}

TcpParseResult parse_tcp(std::span<const std::uint8_t> segment, Ipv4Address source,
                         Ipv4Address destination) {
    TcpParseResult result;
    auto fail = [&result](TcpError error) {
        result.error = error;
        return result;
    };

    Reader in(segment);
    auto& header = result.segment.header;
    header.source_port = in.u16();
    header.destination_port = in.u16();
    header.seq = SeqNum(in.u32());
    header.ack = SeqNum(in.u32());
    const std::uint8_t offset_reserved = in.u8();
    header.flags = in.u8();
    header.window = in.u16();
    in.skip(2);  // checksum, verified over the whole segment below
    header.urgent = in.u16();
    if (!in.ok()) return fail(TcpError::truncated);

    const std::size_t header_length = std::size_t{offset_reserved} >> 4 << 2;
    if (header_length < TcpHeader::kMinSize) return fail(TcpError::data_offset);
    if (header_length > segment.size()) return fail(TcpError::truncated);

    // The length goes into the pseudo-header as 16 bits. An IPv4 payload can't
    // be longer, but this function can be handed any span.
    if (segment.size() > 0xffff) return fail(TcpError::truncated);
    auto sum = pseudo_header_checksum(source, destination, kProtocolTcp,
                                      static_cast<std::uint16_t>(segment.size()));
    sum.add(segment);
    if (sum.value() != 0) return fail(TcpError::checksum);

    const auto options = segment.subspan(TcpHeader::kMinSize, header_length - TcpHeader::kMinSize);
    if (const auto error = parse_tcp_options(options, result.segment.options);
        error != TcpError::none) {
        return fail(error);
    }
    result.segment.payload = segment.subspan(header_length);
    return result;
}

std::size_t tcp_options_size(const TcpOptions& options) {
    std::size_t size = 0;
    if (options.mss) size += kMssLength;
    // SACK-permitted and timestamps share a word: 2 + 10 = 12 bytes. Alone,
    // each is padded with NOPs in front.
    if (options.timestamps) size += 2 + kTimestampsLength;
    else if (options.sack_permitted) size += 2 + kSackPermittedLength;
    if (options.window_scale) size += 1 + kWindowScaleLength;
    if (options.sack_count > 0) size += 2 + 2 + options.sack_count * kSackBlockLength;
    return size;
}

void write_tcp(Writer& out, const TcpHeader& header, const TcpOptions& options,
               std::span<const std::uint8_t> payload, Ipv4Address source,
               Ipv4Address destination) {
    const std::size_t start = out.size();
    const std::size_t options_size = tcp_options_size(options);
    const std::size_t header_length = TcpHeader::kMinSize + options_size;
    const std::size_t total = header_length + payload.size();
    if (options_size > TcpHeader::kMaxOptions || options.sack_count > TcpOptions::kMaxSackBlocks ||
        total > 0xffff) {
        out.zeros(out.remaining() + 1);  // fails the writer
        return;
    }

    out.u16(header.source_port);
    out.u16(header.destination_port);
    out.u32(header.seq.value());
    out.u32(header.ack.value());
    out.u8(static_cast<std::uint8_t>(header_length / 4 << 4));
    out.u8(header.flags);
    out.u16(header.window);
    out.u16(0);  // checksum, patched below
    out.u16(header.urgent);

    // The same layout as Linux, so captures look familiar.
    if (options.mss) {
        out.u8(kMss);
        out.u8(kMssLength);
        out.u16(*options.mss);
    }
    if (options.timestamps) {
        if (options.sack_permitted) {
            out.u8(kSackPermitted);
            out.u8(kSackPermittedLength);
        } else {
            out.u8(kNop);
            out.u8(kNop);
        }
        out.u8(kTimestamps);
        out.u8(kTimestampsLength);
        out.u32(options.timestamps->value);
        out.u32(options.timestamps->echo_reply);
    } else if (options.sack_permitted) {
        out.u8(kNop);
        out.u8(kNop);
        out.u8(kSackPermitted);
        out.u8(kSackPermittedLength);
    }
    if (options.window_scale) {
        out.u8(kNop);
        out.u8(kWindowScale);
        out.u8(kWindowScaleLength);
        out.u8(*options.window_scale);
    }
    if (options.sack_count > 0) {
        out.u8(kNop);
        out.u8(kNop);
        out.u8(kSack);
        out.u8(static_cast<std::uint8_t>(2 + options.sack_count * kSackBlockLength));
        for (const auto& block : options.sacks()) {
            out.u32(block.left.value());
            out.u32(block.right.value());
        }
    }
    out.bytes(payload);
    if (!out.ok()) return;

    auto sum = pseudo_header_checksum(source, destination, kProtocolTcp,
                                      static_cast<std::uint16_t>(total));
    sum.add(out.written().subspan(start, total));
    out.patch_u16(start + 16, sum.value());
}

}  // namespace tcpstack
