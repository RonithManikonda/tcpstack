#include "tcpstack/stack.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>

#include "tcpstack/bytes.hpp"

namespace tcpstack {
namespace {

// Every host must be able to take a packet this small whole (RFC 791 §3.2).
constexpr std::size_t kMinMtu = 68;

// The largest ICMP error, IPv4 header included (RFC 1812 §4.3.2.3).
constexpr std::size_t kMaxIcmpError = 576;

constexpr std::uint32_t mask_of(std::uint8_t prefix_length) {
    // Shifting a 32-bit value by 32 is undefined, so /0 is its own case.
    return prefix_length == 0 ? 0 : 0xffffffffu << (32 - prefix_length);
}

// RFC 1122 §3.2.1.3: network 0, loopback, multicast, class E (240 and up) and the
// limited broadcast address never name one host on a real network.
constexpr bool names_one_host(Ipv4Address ip) {
    const std::uint32_t first = ip.value() >> 24;
    return first != 0 && !ip.is_loopback() && first < 224;
}

}  // namespace

Stack::Stack(const StackConfig& config)
    : config_(config), netmask_(mask_of(std::min<std::uint8_t>(config.prefix_length, 32))),
      arp_(config.arp),
      icmp_errors_(config.icmp_error_burst, config.icmp_error_interval),
      udp_(config.udp),
      tcp_(config.tcp) {
    auto require = [](bool ok, const char* what) {
        if (!ok) throw std::invalid_argument(what);
    };
    require(config.prefix_length <= 32, "Stack: prefix_length is above 32");
    require(config.mac != MacAddress() && !config.mac.is_multicast(),
            "Stack: mac is not a single interface's address");
    require(names_one_host(config.ip) && !is_broadcast(config.ip),
            "Stack: ip is not a single host's address");
    require(config.gateway.is_unspecified() ||
                (is_other_host(config.gateway) && on_link(config.gateway)),
            "Stack: gateway is not another host on the subnet");
    require(config.mtu >= kMinMtu && config.mtu <= 0xffff, "Stack: mtu is outside 68 to 65535");
    // With a zero interval, poll would always have something due.
    require(config.arp.request_interval > Duration::zero() &&
                config.arp.resolve_timeout > Duration::zero(),
            "Stack: ARP intervals must be positive");
}

void Stack::receive(std::span<const std::uint8_t> frame, Instant now) {
    ++stats_.frames_received;
    const auto ethernet = parse_ethernet(frame);
    if (!ethernet || ethernet->header.source.is_multicast()) {
        ++stats_.bad_ethernet;
        return;
    }
    // Multicast groups would need joining, which the stack can't do.
    const MacAddress& destination = ethernet->header.destination;
    if (destination != config_.mac && !destination.is_broadcast()) {
        ++stats_.not_our_mac;
        return;
    }
    switch (ethernet->header.type) {
        case EtherType::arp:
            receive_arp(ethernet->payload, now);
            break;
        case EtherType::ipv4:
            receive_ipv4(*ethernet, now);
            break;
        default:
            ++stats_.unknown_ethertype;
    }
}

// RFC 826, "Packet Reception", with some refusals of our own: ARP has no
// authentication and no checksum, so be careful what goes in the cache.
void Stack::receive_arp(std::span<const std::uint8_t> payload, Instant now) {
    const auto packet = parse_arp(payload);
    if (!packet || packet->sender_mac.is_multicast()) {
        ++stats_.bad_arp;
        return;
    }
    if (packet->sender_ip == config_.ip) {
        // Two hosts with one address. RFC 5227 describes defending it; here it is
        // only counted. Answering or learning would make things worse.
        ++stats_.arp_conflicts;
        return;
    }

    const bool request = packet->operation == ArpOperation::request;
    // A probe asks whether an address is taken before using it. Its sender is
    // 0.0.0.0, which must be answered but never learned (RFC 5227 §2.1.1).
    const bool probe = request && packet->sender_ip.is_unspecified();
    if (!probe && !(is_other_host(packet->sender_ip) && on_link(packet->sender_ip))) {
        ++stats_.bad_arp;
        return;
    }

    const bool for_us = packet->target_ip == config_.ip;
    if (!probe) {
        std::vector<ArpCache::Packet> released;
        // A host that asks for us is about to talk to us, so it is worth learning.
        // A reply is only learned if we asked: otherwise anyone could push out
        // the neighbours we do use.
        if (!arp_.refresh(packet->sender_ip, packet->sender_mac, now, released) && for_us &&
            (request || arp_.resolving(packet->sender_ip))) {
            released = arp_.insert(packet->sender_ip, packet->sender_mac, now);
        }
        send_released(packet->sender_mac, released);
    }

    if (request && for_us) {
        std::array<std::uint8_t, ArpPacket::kSize> reply{};
        Writer out(reply);
        write_arp(out, {ArpOperation::reply, config_.mac, config_.ip, packet->sender_mac,
                        packet->sender_ip});
        transmit(packet->sender_mac, EtherType::arp, out.written());
    }
}

void Stack::receive_ipv4(const EthernetFrame& frame, Instant now) {
    const auto result = parse_ipv4(frame.payload);
    if (!result) {
        stats_.bad_ipv4.count(result.error);
        return;
    }
    const Ipv4Header& header = result.packet.header;
    if (!is_other_host(header.source)) {
        ++stats_.bad_source;
        return;
    }
    // A packet for one host has no business in a broadcast frame. RFC 1122 §3.3.6
    // says to drop it: answering would let one frame set off every host at once.
    const bool ours = header.destination == config_.ip && !frame.header.destination.is_broadcast();
    if (!ours && !is_broadcast(header.destination)) {
        ++stats_.not_our_ip;
        return;
    }
    ++stats_.packets_received;
    // The packet as it arrived, without the frame's padding.
    const auto raw = frame.payload.first(Ipv4Header::kMinSize + result.packet.options.size() +
                                         result.packet.payload.size());
    switch (header.protocol) {
        case IpProtocol::icmp:
            receive_icmp(result.packet, ours, now);
            break;
        case IpProtocol::udp:
            receive_udp(result.packet, ours, raw, now);
            break;
        case IpProtocol::tcp:
            receive_tcp(result.packet, ours, now);
            break;
        default:
            ++stats_.unknown_protocol;
            // RFC 1122 §3.2.2: never an error about a broadcast.
            if (ours) send_unreachable(UnreachableCode::protocol, header.source, raw, now);
    }
}

void Stack::receive_icmp(const Ipv4Packet& packet, bool to_us, Instant now) {
    const auto result = parse_icmp(packet.payload);
    if (!result) {
        ++stats_.bad_icmp;
        return;
    }
    const IcmpMessage& message = result.message;
    switch (message.type) {
        case IcmpType::echo_request:
            // A ping to everyone may be ignored (RFC 1122 §3.2.2.6), and should be:
            // with a forged source it makes the whole subnet answer the victim.
            if (!to_us || message.code != 0) break;
            ++stats_.echo_requests;
            // The same message back, with only the type changed.
            send_icmp(packet.header.source,
                      {IcmpType::echo_reply, 0, message.identifier, message.sequence, message.body},
                      now);
            return;
        case IcmpType::echo_reply:
            if (!to_us || message.code != 0) break;
            receive_echo_reply(packet.header.source, message, now);
            return;
        case IcmpType::destination_unreachable:
            if (!to_us) break;
            receive_unreachable(message);
            return;
    }
    // RFC 1122 §3.2.2: unknown types are dropped without a word.
    ++stats_.ignored_icmp;
}

void Stack::receive_echo_reply(Ipv4Address source, const IcmpMessage& message, Instant now) {
    const auto ping = std::ranges::find_if(pings_, [&](const SentPing& p) {
        return p.destination == source && p.identifier == message.identifier &&
               p.sequence == message.sequence;
    });
    if (ping == pings_.end()) {  // late, a duplicate, or never asked for
        ++stats_.unmatched_pings;
        return;
    }
    if (ping_replies_.size() >= config_.max_pings) ping_replies_.pop_front();
    ping_replies_.push_back({source, message.identifier, message.sequence, now - ping->sent,
                             {message.body.begin(), message.body.end()}});
    pings_.erase(ping);
}

// RFC 1122 §3.2.2.1: these must be passed on to whoever sent the packet.
void Stack::receive_unreachable(const IcmpMessage& message) {
    ++stats_.unreachables_received;
    const auto quote = parse_icmp_quote(message.body);
    if (!quote || quote->source != config_.ip || quote->protocol != IpProtocol::udp) return;
    Reader ports(quote->payload);
    const std::uint16_t source_port = ports.u16();
    const std::uint16_t destination_port = ports.u16();
    udp_.set_error(source_port, {quote->destination, destination_port, message.code});
}

void Stack::receive_udp(const Ipv4Packet& packet, bool to_us, std::span<const std::uint8_t> raw,
                        Instant now) {
    const Ipv4Header& ip = packet.header;
    const auto result = parse_udp(packet.payload, ip.source, ip.destination);
    if (!result) {
        ++stats_.bad_udp;
        return;
    }
    const UdpPacket& udp = result.packet;
    const auto delivery = udp_.deliver(
        udp.destination_port, {ip.source, udp.source_port, ip.destination,
                               {udp.payload.begin(), udp.payload.end()}});
    switch (delivery) {
        case UdpPorts::Delivery::ok:
            break;
        case UdpPorts::Delivery::queue_full:
            ++stats_.udp_queue_full;
            break;
        case UdpPorts::Delivery::no_port:
            ++stats_.udp_no_port;
            if (to_us) send_unreachable(UnreachableCode::port, ip.source, raw, now);
            break;
    }
}

void Stack::receive_tcp(const Ipv4Packet& packet, bool to_us, Instant now) {
    const Ipv4Header& ip = packet.header;
    const auto result = parse_tcp(packet.payload, ip.source, ip.destination);
    if (!result) {
        ++stats_.bad_tcp;
        return;
    }
    // A connection has two ends. RFC 9293 §3.9.2.3 (MUST-57) has a broadcast SYN
    // dropped in silence, and no other segment makes more sense as a broadcast.
    if (!to_us) {
        ++stats_.tcp_ignored;
        return;
    }
    const TcpSegment& segment = result.segment;
    const TcpConnectionId id{{ip.destination, segment.header.destination_port},
                             {ip.source, segment.header.source_port}};
    switch (tcp_.find(id).owner) {
        case TcpTable::Owner::nobody:
            ++stats_.tcp_no_match;
            send_reset(ip.source, segment, now);
            break;
        case TcpTable::Owner::listener:
            // RFC 9293 §3.10.7.2: a listener has sent nothing, so there is nothing
            // to acknowledge. Most likely the peer has a connection from before a
            // restart. A SYN should open a connection, but that isn't there yet.
            if (segment.header.has(tcp_flags::ack)) {
                send_reset(ip.source, segment, now);
            } else {
                ++stats_.tcp_ignored;
            }
            break;
        case TcpTable::Owner::connection:
            ++stats_.tcp_ignored;  // nothing opens connections yet
            break;
    }
}

// Not rate limited like ICMP errors: a reset is never larger than what it
// answers and never answered itself, so it can't be used to amplify a flood.
void Stack::send_reset(Ipv4Address destination, const TcpSegment& segment, Instant now) {
    const auto header = tcp_reset_for(segment);
    if (!header) return;
    std::array<std::uint8_t, TcpHeader::kMinSize> packet{};
    Writer out(packet);
    write_tcp(out, *header, {}, {}, config_.ip, destination);
    if (send_ipv4(destination, IpProtocol::tcp, packet, now) == SendResult::ok) {
        ++stats_.tcp_resets_sent;
    }
}

SendResult Stack::udp_send_to(std::uint16_t port, Ipv4Address destination,
                              std::uint16_t destination_port, std::span<const std::uint8_t> data,
                              Instant now) {
    if (!udp_.is_bound(port) || destination_port == 0) return SendResult::bad_port;
    // Checked here so that an enormous span isn't copied first.
    if (data.size() > config_.mtu - Ipv4Header::kMinSize - UdpPacket::kHeaderSize) {
        return SendResult::too_big;
    }
    std::vector<std::uint8_t> packet(UdpPacket::kHeaderSize + data.size());
    Writer out(packet);
    write_udp(out, {port, destination_port, data}, config_.ip, destination);
    return send_ipv4(destination, IpProtocol::udp, packet, now);
}

void Stack::send_unreachable(UnreachableCode code, Ipv4Address source,
                             std::span<const std::uint8_t> raw, Instant now) {
    if (!icmp_errors_.allow(now)) {
        ++stats_.icmp_errors_limited;
        return;
    }
    // Quote as much of the packet as fits. The sender needs at least its header
    // and first 8 bytes to tell which of its packets this is about.
    const std::size_t room = std::min(kMaxIcmpError, config_.mtu) - Ipv4Header::kMinSize -
                             IcmpMessage::kHeaderSize;
    const IcmpMessage message{IcmpType::destination_unreachable, static_cast<std::uint8_t>(code), 0,
                              0, raw.first(std::min(raw.size(), room))};
    if (send_icmp(source, message, now) == SendResult::ok) ++stats_.icmp_errors_sent;
}

SendResult Stack::send_icmp(Ipv4Address destination, const IcmpMessage& message, Instant now) {
    std::vector<std::uint8_t> packet(IcmpMessage::kHeaderSize + message.body.size());
    Writer out(packet);
    write_icmp(out, message);
    return send_ipv4(destination, IpProtocol::icmp, packet, now);
}

SendResult Stack::send_ping(Ipv4Address destination, std::uint16_t identifier,
                            std::uint16_t sequence, std::span<const std::uint8_t> data,
                            Instant now) {
    // Whoever answered a broadcast would do so from an address that matches no ping.
    if (is_broadcast(destination)) return SendResult::no_route;
    const SendResult result =
        send_icmp(destination, {IcmpType::echo_request, 0, identifier, sequence, data}, now);
    if (result != SendResult::ok || config_.max_pings == 0) return result;

    std::erase_if(pings_, [&](const SentPing& p) {
        return p.destination == destination && p.identifier == identifier && p.sequence == sequence;
    });
    if (pings_.size() >= config_.max_pings) pings_.pop_front();
    pings_.push_back({destination, identifier, sequence, now});
    return result;
}

std::optional<PingReply> Stack::next_ping_reply() {
    if (ping_replies_.empty()) return std::nullopt;
    PingReply reply = std::move(ping_replies_.front());
    ping_replies_.pop_front();
    return reply;
}

void Stack::poll(Instant now) {
    arp_.expire(now);
    for (const Ipv4Address ip : arp_.take_repeats(now)) send_arp_request(ip);
}

std::optional<Instant> Stack::next_deadline() const { return arp_.next_deadline(); }

std::optional<Frame> Stack::next_frame() {
    if (transmit_queue_.empty()) return std::nullopt;
    Frame frame = std::move(transmit_queue_.front());
    transmit_queue_.pop_front();
    return frame;
}

SendResult Stack::send_ipv4(Ipv4Address destination, IpProtocol protocol,
                            std::span<const std::uint8_t> payload, Instant now) {
    if (payload.size() > config_.mtu - Ipv4Header::kMinSize) return SendResult::too_big;

    const bool broadcast = is_broadcast(destination);
    // There is no loopback path, so our own address is refused along with the
    // ones no host can have.
    if (!broadcast && !is_other_host(destination)) return SendResult::no_route;
    const Ipv4Address next_hop = on_link(destination) ? destination : config_.gateway;
    if (!broadcast && next_hop.is_unspecified()) return SendResult::no_route;

    Ipv4Header header;
    // Routers may fragment what we send, since without path MTU discovery nothing
    // here would react to a refusal. So don't-fragment stays clear, and the
    // identification has to differ between packets (RFC 6864 §4.3).
    header.identification = next_identification_++;
    header.protocol = protocol;
    header.source = config_.ip;
    header.destination = destination;
    ArpCache::Packet packet(Ipv4Header::kMinSize + payload.size());
    Writer out(packet);
    write_ipv4(out, header, payload.size());
    out.bytes(payload);

    auto send_to = [&](MacAddress mac) {
        return transmit(mac, EtherType::ipv4, packet) ? SendResult::ok : SendResult::no_buffer;
    };
    if (broadcast) return send_to(MacAddress::broadcast());
    if (const auto mac = arp_.lookup(next_hop, now)) return send_to(*mac);

    switch (arp_.hold(next_hop, packet, now)) {
        case ArpCache::HoldResult::first:
            send_arp_request(next_hop);
            return SendResult::ok;
        case ArpCache::HoldResult::queued:
            return SendResult::ok;
        case ArpCache::HoldResult::dropped:
            break;
    }
    return SendResult::no_buffer;
}

bool Stack::on_link(Ipv4Address ip) const {
    return ((ip.value() ^ config_.ip.value()) & netmask_) == 0;
}

bool Stack::is_broadcast(Ipv4Address ip) const {
    if (ip.is_limited_broadcast()) return true;
    // A /31 has two hosts and no broadcast address (RFC 3021), and a /32 is one host.
    return config_.prefix_length < 31 && on_link(ip) && (ip.value() | netmask_) == 0xffffffff;
}

bool Stack::is_other_host(Ipv4Address ip) const {
    return names_one_host(ip) && ip != config_.ip && !is_broadcast(ip);
}

bool Stack::transmit(MacAddress destination, EtherType type,
                     std::span<const std::uint8_t> payload) {
    if (transmit_queue_.size() >= config_.transmit_limit) {
        ++stats_.transmit_queue_full;
        return false;
    }
    Frame frame(EthernetHeader::kSize + payload.size());
    Writer out(frame);
    write_ethernet(out, {destination, config_.mac, type});
    out.bytes(payload);
    transmit_queue_.push_back(std::move(frame));
    ++stats_.frames_sent;
    return true;
}

void Stack::send_arp_request(Ipv4Address ip) {
    std::array<std::uint8_t, ArpPacket::kSize> request{};
    Writer out(request);
    write_arp(out, {ArpOperation::request, config_.mac, config_.ip, MacAddress(), ip});
    transmit(MacAddress::broadcast(), EtherType::arp, out.written());
}

void Stack::send_released(MacAddress mac, const std::vector<ArpCache::Packet>& packets) {
    for (const auto& packet : packets) transmit(mac, EtherType::ipv4, packet);
}

}  // namespace tcpstack
