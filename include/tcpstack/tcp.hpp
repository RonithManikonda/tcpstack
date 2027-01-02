// TCP (RFC 9293) above the segment format: what is known about each connection,
// who a segment belongs to, and the reset that answers one nobody wants.
#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>

#include "tcpstack/address.hpp"
#include "tcpstack/seq_num.hpp"
#include "tcpstack/tcp_header.hpp"

namespace tcpstack {

// The states a connection can be in (RFC 9293 §3.3.2). Two of the RFC's states
// are missing. CLOSED means there is no connection, so there is no record to hold
// it, and LISTEN belongs to a port rather than to a connection.
enum class TcpState : std::uint8_t {
    syn_sent,
    syn_received,
    established,
    fin_wait_1,
    fin_wait_2,
    close_wait,
    closing,
    last_ack,
    time_wait,
};

// One end of a connection.
struct TcpEndpoint {
    Ipv4Address ip;
    std::uint16_t port = 0;

    auto operator<=>(const TcpEndpoint&) const = default;
};

// The 4-tuple. All of it is needed: one local port serves many remote hosts, and
// one remote host may connect to it from several ports at once.
struct TcpConnectionId {
    TcpEndpoint local;
    TcpEndpoint remote;

    auto operator<=>(const TcpConnectionId&) const = default;
};

// What the RFC calls the transmission control block, with its names for the
// sequence variables (§3.3.1).
struct TcpConnection {
    TcpState state = TcpState::syn_sent;

    SeqNum iss{};               // the first sequence number we used
    SeqNum snd_una{};           // the oldest one not acknowledged yet
    SeqNum snd_nxt{};           // the next one to send
    std::uint32_t snd_wnd = 0;  // how far past snd_una the peer lets us send

    SeqNum irs{};               // the first sequence number the peer used
    SeqNum rcv_nxt{};           // the next one expected
    std::uint32_t rcv_wnd = 0;  // how far past rcv_nxt the peer may send
};

// How much of the sequence space a segment takes up, SEG.LEN in the RFC: its
// data, plus one each for SYN and FIN.
std::uint32_t tcp_segment_length(const TcpSegment& segment);

// The reset that answers a segment no connection wants (RFC 9293 §3.10.7.1),
// with its ports already turned round. nullopt if the segment is itself a reset.
std::optional<TcpHeader> tcp_reset_for(const TcpSegment& segment);

struct TcpConfig {
    std::size_t max_listeners = 64;
    std::size_t max_connections = 1024;
};

// The ports being listened on and the connections that exist. Like UdpPorts it
// knows nothing about packets.
class TcpTable {
public:
    explicit TcpTable(const TcpConfig& config = {}) : config_(config) {}

    // False if the port is 0 or already listened on, or there are too many.
    bool listen(std::uint16_t port);
    // Connections already made through the port carry on. False if nothing listened.
    bool close_listener(std::uint16_t port) { return listeners_.erase(port) > 0; }
    bool is_listening(std::uint16_t port) const { return listeners_.contains(port); }

    // Adds a connection. nullptr if there is one with this id, or too many. The
    // pointer stays good until that connection is erased.
    TcpConnection* insert(const TcpConnectionId& id, const TcpConnection& connection);
    bool erase(const TcpConnectionId& id) { return connections_.erase(id) > 0; }
    std::size_t connection_count() const { return connections_.size(); }

    // Who a segment is for. A connection comes before a listener on the same
    // port: the listener is only there for hosts that aren't connected yet.
    enum class Owner : std::uint8_t { nobody, listener, connection };
    struct Match {
        Owner owner = Owner::nobody;
        TcpConnection* connection = nullptr;  // set if owner is connection
    };
    Match find(const TcpConnectionId& id);

private:
    TcpConfig config_;
    std::set<std::uint16_t> listeners_;
    // Ordered, not hashed: remote hosts choose half of the key, and could choose
    // it to make every connection land in one hash bucket.
    std::map<TcpConnectionId, TcpConnection> connections_;
};

}  // namespace tcpstack
