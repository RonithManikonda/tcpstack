#include "tcpstack/udp.hpp"

#include <utility>

#include "tcpstack/checksum.hpp"
#include "tcpstack/ipv4.hpp"

namespace tcpstack {
namespace {

std::uint16_t udp_checksum(std::span<const std::uint8_t> datagram, Ipv4Address source,
                           Ipv4Address destination) {
    Checksum sum =
        pseudo_header_checksum(source, destination, static_cast<std::uint8_t>(IpProtocol::udp),
                               static_cast<std::uint16_t>(datagram.size()));
    sum.add(datagram);
    return sum.value();
}

}  // namespace

UdpParseResult parse_udp(std::span<const std::uint8_t> data, Ipv4Address source,
                         Ipv4Address destination) {
    UdpParseResult result;
    auto fail = [&result](UdpError error) {
        result.error = error;
        return result;
    };

    Reader in(data);
    result.packet.source_port = in.u16();
    result.packet.destination_port = in.u16();
    const std::size_t length = in.u16();
    const std::uint16_t checksum = in.u16();
    if (!in.ok()) return fail(UdpError::truncated);
    if (length < UdpPacket::kHeaderSize) return fail(UdpError::length);
    if (length > data.size()) return fail(UdpError::truncated);

    const auto datagram = data.first(length);
    if (checksum != 0 && udp_checksum(datagram, source, destination) != 0) {
        return fail(UdpError::checksum);
    }
    result.packet.payload = datagram.subspan(UdpPacket::kHeaderSize);
    return result;
}

void write_udp(Writer& out, const UdpPacket& packet, Ipv4Address source, Ipv4Address destination) {
    const std::size_t start = out.size();
    const std::size_t length = UdpPacket::kHeaderSize + packet.payload.size();
    if (length > 0xffff) {
        // Claim more than any buffer has, which fails the writer.
        out.zeros(out.remaining() + 1);
        return;
    }
    out.u16(packet.source_port);
    out.u16(packet.destination_port);
    out.u16(static_cast<std::uint16_t>(length));
    out.u16(0);  // checksum, patched below
    out.bytes(packet.payload);
    if (!out.ok()) return;

    const std::uint16_t checksum = udp_checksum(out.written().subspan(start), source, destination);
    // A 0 in the field means "no checksum", so a checksum of 0 is sent as ffff,
    // the other way to write zero in one's complement (RFC 768).
    out.patch_u16(start + 6, checksum == 0 ? 0xffff : checksum);
}

std::optional<std::uint16_t> UdpPorts::bind(std::uint16_t port) {
    if (ports_.size() >= config_.max_ports) return std::nullopt;
    if (port != 0) {
        if (!ports_.try_emplace(port).second) return std::nullopt;
        return port;
    }
    // Take them in turn, so that a port just closed isn't handed out again while
    // answers meant for its last owner may still arrive.
    for (std::uint32_t tries = 0x10000 - kFirstDynamicPort; tries > 0; --tries) {
        const std::uint16_t candidate = next_dynamic_;
        next_dynamic_ = candidate == 0xffff ? kFirstDynamicPort
                                            : static_cast<std::uint16_t>(candidate + 1);
        if (ports_.try_emplace(candidate).second) return candidate;
    }
    return std::nullopt;
}

UdpPorts::Delivery UdpPorts::deliver(std::uint16_t port, UdpDatagram datagram) {
    const auto it = ports_.find(port);
    if (it == ports_.end()) return Delivery::no_port;
    auto& queue = it->second.queue;
    if (queue.size() >= config_.max_queued) return Delivery::queue_full;
    queue.push_back(std::move(datagram));
    return Delivery::ok;
}

std::optional<UdpDatagram> UdpPorts::receive(std::uint16_t port) {
    const auto it = ports_.find(port);
    if (it == ports_.end() || it->second.queue.empty()) return std::nullopt;
    UdpDatagram datagram = std::move(it->second.queue.front());
    it->second.queue.pop_front();
    return datagram;
}

bool UdpPorts::set_error(std::uint16_t port, const UdpUnreachable& error) {
    const auto it = ports_.find(port);
    if (it == ports_.end()) return false;
    it->second.error = error;
    return true;
}

std::optional<UdpUnreachable> UdpPorts::take_error(std::uint16_t port) {
    const auto it = ports_.find(port);
    if (it == ports_.end()) return std::nullopt;
    return std::exchange(it->second.error, std::nullopt);
}

}  // namespace tcpstack
