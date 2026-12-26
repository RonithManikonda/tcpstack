// ICMP for IPv4 (RFC 792): echo, which is what ping uses, and destination
// unreachable.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "tcpstack/address.hpp"
#include "tcpstack/bytes.hpp"
#include "tcpstack/ipv4.hpp"

namespace tcpstack {

// The types the stack does something with. A received message can hold others.
enum class IcmpType : std::uint8_t {
    echo_reply = 0,
    destination_unreachable = 3,
    echo_request = 8,
};

// The codes of destination_unreachable that a host sends (RFC 1122 §3.2.2.1).
enum class UnreachableCode : std::uint8_t {
    protocol = 2,
    port = 3,
};

struct IcmpMessage {
    static constexpr std::size_t kHeaderSize = 8;

    IcmpType type{};
    std::uint8_t code = 0;
    // The second half of the header. What it means depends on the type: identifier
    // and sequence number for echo, unused for destination unreachable.
    std::uint16_t identifier = 0;
    std::uint16_t sequence = 0;
    // Echo data, or the start of the packet an error is about. A view into the
    // parsed buffer.
    std::span<const std::uint8_t> body;
};

enum class IcmpError : std::uint8_t {
    none,
    truncated,  // shorter than the header
    checksum,
};

struct IcmpParseResult {
    IcmpError error = IcmpError::none;
    IcmpMessage message;  // only meaningful if error is none

    explicit operator bool() const { return error == IcmpError::none; }
};

// `packet` is the IPv4 payload. ICMP has no length field of its own, so all of it
// is the message.
IcmpParseResult parse_icmp(std::span<const std::uint8_t> packet);

// The start of the packet that an ICMP error is about, taken from its body.
struct IcmpQuote {
    IpProtocol protocol{};
    Ipv4Address source;  // whoever sent the packet, so normally this host
    Ipv4Address destination;
    // At least 8 bytes, which is where UDP and TCP have their ports.
    std::span<const std::uint8_t> payload;
};

// parse_ipv4 won't do for this: a quote is cut short, so its total length points
// past its end. Returns nullopt if it isn't IPv4, is a later fragment (which has no
// ports), or holds less than the header and 8 bytes that every error must quote.
// The checksum isn't checked: the ICMP one covers the quote already.
std::optional<IcmpQuote> parse_icmp_quote(std::span<const std::uint8_t> body);

// Writes the header and body with the checksum filled in.
void write_icmp(Writer& out, const IcmpMessage& message);

}  // namespace tcpstack
