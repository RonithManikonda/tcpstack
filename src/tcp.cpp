#include "tcpstack/tcp.hpp"

namespace tcpstack {

std::uint32_t tcp_segment_length(const TcpSegment& segment) {
    // A parsed payload came out of one IPv4 packet, so it fits easily.
    auto length = static_cast<std::uint32_t>(segment.payload.size());
    if (segment.header.has(tcp_flags::syn)) ++length;
    if (segment.header.has(tcp_flags::fin)) ++length;
    return length;
}

std::optional<TcpHeader> tcp_reset_for(const TcpSegment& segment) {
    const TcpHeader& in = segment.header;
    // Otherwise two hosts could go on resetting each other for ever.
    if (in.has(tcp_flags::rst)) return std::nullopt;

    // The numbers are chosen so that the sender believes the reset. It checks the
    // sequence number against what it expects from us, which is what it just
    // acknowledged. If it acknowledged nothing it expects nothing yet, and looks
    // for an acknowledgment of exactly what it sent.
    TcpHeader out;
    out.source_port = in.destination_port;
    out.destination_port = in.source_port;
    if (in.has(tcp_flags::ack)) {
        out.seq = in.ack;
        out.flags = tcp_flags::rst;
    } else {
        out.ack = in.seq + tcp_segment_length(segment);
        out.flags = tcp_flags::rst | tcp_flags::ack;
    }
    return out;
}

bool TcpTable::listen(std::uint16_t port) {
    if (port == 0 || listeners_.size() >= config_.max_listeners) return false;
    return listeners_.insert(port).second;
}

TcpConnection* TcpTable::insert(const TcpConnectionId& id, const TcpConnection& connection) {
    if (connections_.size() >= config_.max_connections) return nullptr;
    const auto [it, added] = connections_.try_emplace(id, connection);
    return added ? &it->second : nullptr;
}

TcpTable::Match TcpTable::find(const TcpConnectionId& id) {
    if (const auto it = connections_.find(id); it != connections_.end()) {
        return {Owner::connection, &it->second};
    }
    return {is_listening(id.local.port) ? Owner::listener : Owner::nobody, nullptr};
}

}  // namespace tcpstack
