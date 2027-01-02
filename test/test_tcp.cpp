#include "tcpstack/tcp.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "tcpstack/sim/stack_host.hpp"
#include "tcpstack/sim/world.hpp"

using namespace tcpstack;
using namespace std::chrono_literals;
using namespace tcpstack::tcp_flags;
using tcpstack::sim::Link;
using tcpstack::sim::StackHost;
using tcpstack::sim::World;
using Bytes = std::vector<std::uint8_t>;
using Owner = TcpTable::Owner;

namespace {

const MacAddress kMac({0x02, 0, 0, 0, 0, 0x01});
const MacAddress kPeerMac({0x02, 0, 0, 0, 0, 0x02});
const Ipv4Address kIp(10, 0, 0, 1);
const Ipv4Address kPeerIp(10, 0, 0, 2);
const Ipv4Address kSubnetBroadcast(10, 0, 0, 255);

// From the peer's port 40000 to our port 80.
TcpHeader header(std::uint8_t flags, std::uint32_t seq = 1000, std::uint32_t ack_number = 0) {
    return {.source_port = 40000, .destination_port = 80, .seq = SeqNum(seq),
            .ack = SeqNum(ack_number), .flags = flags, .window = 1024};
}

// What a reset to the peer's port 40000 looks like.
TcpHeader reset(std::uint8_t flags, std::uint32_t seq, std::uint32_t ack_number) {
    return {.source_port = 80, .destination_port = 40000, .seq = SeqNum(seq),
            .ack = SeqNum(ack_number), .flags = flags};
}

Bytes tcp_bytes(const TcpHeader& h, const Bytes& data, Ipv4Address from, Ipv4Address to) {
    Bytes bytes(TcpHeader::kMinSize + data.size());
    Writer out(bytes);
    write_tcp(out, h, {}, data, from, to);
    EXPECT_TRUE(out.ok());
    return bytes;
}

// One stack that already knows the peer's MAC address, so answers go out at once.
struct Host {
    Host() : stack({.mac = kMac, .ip = kIp}) {
        Bytes frame(EthernetHeader::kSize + ArpPacket::kSize);
        Writer out(frame);
        write_ethernet(out, {MacAddress::broadcast(), kPeerMac, EtherType::arp});
        write_arp(out, {ArpOperation::request, kPeerMac, kPeerIp, MacAddress(), kIp});
        stack.receive(frame, Instant());
        while (stack.next_frame()) {
        }
    }

    // `damage` is xored into the last byte of the segment.
    void receive(const TcpHeader& h, const Bytes& data = {}, Ipv4Address to = kIp,
                 std::uint8_t damage = 0) {
        const Bytes segment = tcp_bytes(h, data, kPeerIp, to);
        Ipv4Header ip;
        ip.protocol = IpProtocol::tcp;
        ip.source = kPeerIp;
        ip.destination = to;
        Bytes frame(EthernetHeader::kSize + Ipv4Header::kMinSize + segment.size());
        Writer out(frame);
        write_ethernet(out, {to == kIp ? kMac : MacAddress::broadcast(), kPeerMac, EtherType::ipv4});
        write_ipv4(out, ip, segment.size());
        out.bytes(segment);
        EXPECT_TRUE(out.ok());
        frame.back() ^= damage;
        stack.receive(frame, Instant());
    }

    // The header of the next segment sent to the peer. Anything else is a failure.
    std::optional<TcpHeader> sent() {
        const auto frame = stack.next_frame();
        if (!frame) return std::nullopt;
        const auto ethernet = parse_ethernet(*frame);
        EXPECT_TRUE(ethernet && ethernet->header.destination == kPeerMac);
        const auto ip = parse_ipv4(ethernet->payload);
        EXPECT_TRUE(ip && ip.packet.header.protocol == IpProtocol::tcp);
        EXPECT_EQ(ip.packet.header.destination, kPeerIp);
        const auto tcp = parse_tcp(ip.packet.payload, kIp, kPeerIp);
        EXPECT_TRUE(tcp);
        EXPECT_TRUE(tcp.segment.payload.empty());
        return tcp.segment.header;
    }

    Stack stack;
};

}  // namespace

// ---- Resets --------------------------------------------------------------------

// RFC 9293 §3.10.7.1, with every combination of flags.
TEST(TcpReset, FollowsTheRfcForEveryFlagCombination) {
    const Bytes data(10);
    for (unsigned bits = 0; bits < 256; ++bits) {
        const auto flags = static_cast<std::uint8_t>(bits);
        const auto answer = tcp_reset_for({header(flags, 1000, 7777), {}, data});
        if ((flags & rst) != 0) {
            EXPECT_EQ(answer, std::nullopt) << bits;
        } else if ((flags & ack) != 0) {
            EXPECT_EQ(answer, reset(rst, 7777, 0)) << bits;
        } else {
            const std::uint32_t end = 1010u + ((flags & syn) != 0) + ((flags & fin) != 0);
            EXPECT_EQ(answer, reset(rst | ack, 0, end)) << bits;
        }
    }
}

TEST(TcpReset, AcknowledgesAcrossTheWrap) {
    EXPECT_EQ(tcp_reset_for({header(syn, 0xffffffff), {}, {}}), reset(rst | ack, 0, 0));
    const Bytes data(5);
    EXPECT_EQ(tcp_reset_for({header(syn | fin, 0xfffffffe), {}, data}), reset(rst | ack, 0, 5));
}

// ---- The table -------------------------------------------------------------------

TEST(TcpTable, ListenersAreUniqueAndBounded) {
    TcpTable table({.max_listeners = 2});
    EXPECT_FALSE(table.listen(0));
    EXPECT_TRUE(table.listen(80));
    EXPECT_FALSE(table.listen(80));
    EXPECT_TRUE(table.listen(81));
    EXPECT_FALSE(table.listen(82));
    EXPECT_TRUE(table.close_listener(80));
    EXPECT_FALSE(table.close_listener(80));
    EXPECT_FALSE(table.is_listening(80));
    EXPECT_TRUE(table.listen(82));
}

TEST(TcpTable, EveryPartOfTheTupleCounts) {
    TcpTable table;
    const TcpConnectionId id{{kIp, 80}, {kPeerIp, 40000}};
    TcpConnection* const first = table.insert(id, {.state = TcpState::established});
    ASSERT_NE(first, nullptr);

    const std::vector<TcpConnectionId> others{
        {{kPeerIp, 80}, {kPeerIp, 40000}},
        {{kIp, 81}, {kPeerIp, 40000}},
        {{kIp, 80}, {kIp, 40000}},
        {{kIp, 80}, {kPeerIp, 40001}},
        {{kPeerIp, 40000}, {kIp, 80}},  // the other end's view
    };
    for (const auto& other : others) {
        EXPECT_EQ(table.find(other).owner, Owner::nobody);
        EXPECT_NE(table.insert(other, {}), nullptr);
    }
    EXPECT_EQ(table.connection_count(), 6u);
    // Adding and removing others doesn't move a connection.
    for (const auto& other : others) EXPECT_TRUE(table.erase(other));
    EXPECT_EQ(table.find(id).connection, first);
    EXPECT_EQ(first->state, TcpState::established);
}

TEST(TcpTable, AConnectionComesBeforeItsListener) {
    TcpTable table;
    table.listen(80);
    const TcpConnectionId id{{kIp, 80}, {kPeerIp, 40000}};
    EXPECT_EQ(table.find(id).owner, Owner::listener);
    EXPECT_EQ(table.find(id).connection, nullptr);

    table.insert(id, {});
    EXPECT_EQ(table.find(id).owner, Owner::connection);
    EXPECT_EQ(table.find({{kIp, 80}, {kPeerIp, 40001}}).owner, Owner::listener);

    // It outlives the listener, and the other way round.
    table.close_listener(80);
    EXPECT_EQ(table.find(id).owner, Owner::connection);
    table.listen(80);
    table.erase(id);
    EXPECT_EQ(table.find(id).owner, Owner::listener);
}

TEST(TcpTable, ConnectionsAreUniqueAndBounded) {
    TcpTable table({.max_connections = 2});
    auto id = [](std::uint16_t port) { return TcpConnectionId{{kIp, 80}, {kPeerIp, port}}; };
    ASSERT_NE(table.insert(id(1), {.state = TcpState::established}), nullptr);
    EXPECT_EQ(table.insert(id(1), {}), nullptr);
    EXPECT_EQ(table.find(id(1)).connection->state, TcpState::established);  // not replaced
    EXPECT_NE(table.insert(id(2), {}), nullptr);
    EXPECT_EQ(table.insert(id(3), {}), nullptr);
    EXPECT_TRUE(table.erase(id(1)));
    EXPECT_FALSE(table.erase(id(1)));
    EXPECT_NE(table.insert(id(3), {}), nullptr);
}

// ---- One stack -------------------------------------------------------------------

TEST(StackTcp, ClosedPortAnswersWithAReset) {
    Host host;
    host.receive(header(syn));
    EXPECT_EQ(host.sent(), reset(rst | ack, 0, 1001));
    host.receive(header(ack | psh, 1000, 5000), Bytes(100));
    EXPECT_EQ(host.sent(), reset(rst, 5000, 0));
    EXPECT_FALSE(host.sent());
    EXPECT_EQ(host.stack.stats().tcp_no_match, 2u);
    EXPECT_EQ(host.stack.stats().tcp_resets_sent, 2u);
    EXPECT_EQ(host.stack.stats().icmp_errors_sent, 0u);  // TCP has its own way to refuse
}

TEST(StackTcp, StaysSilentWhenItShould) {
    Host host;
    host.receive(header(rst, 1000));
    host.receive(header(rst | ack, 1000, 5000));
    EXPECT_EQ(host.stack.stats().tcp_no_match, 2u);

    // RFC 9293 §3.9.2.3 (MUST-57).
    host.receive(header(syn), {}, kSubnetBroadcast);
    EXPECT_EQ(host.stack.stats().tcp_ignored, 1u);

    // If the checksum is wrong, so may be the port it seemed to be for.
    host.receive(header(syn), Bytes(4), kIp, 0x01);
    EXPECT_EQ(host.stack.stats().bad_tcp, 1u);

    EXPECT_FALSE(host.sent());
    EXPECT_EQ(host.stack.stats().tcp_resets_sent, 0u);
}

// RFC 9293 §3.10.7.2: resets are ignored, and any acknowledgment is refused.
TEST(StackTcp, ListenerRefusesAcknowledgments) {
    Host host;
    ASSERT_TRUE(host.stack.tcp_listen(80));
    host.receive(header(ack, 1000, 5000));
    EXPECT_EQ(host.sent(), reset(rst, 5000, 0));
    host.receive(header(syn | ack, 1000, 6000));
    EXPECT_EQ(host.sent(), reset(rst, 6000, 0));

    host.receive(header(rst));
    host.receive(header(rst | ack, 1000, 5000));
    host.receive(header(fin));
    host.receive(header(syn));  // not refused: somebody is listening
    EXPECT_FALSE(host.sent());
    EXPECT_EQ(host.stack.stats().tcp_no_match, 0u);

    host.stack.tcp_close_listener(80);
    host.receive(header(syn));
    EXPECT_EQ(host.sent(), reset(rst | ack, 0, 1001));
}

// ---- Two stacks ------------------------------------------------------------------

// Neither side knows the connection, so if resets were answered this would never
// go idle. The small step budget makes that fail at once.
TEST(TcpSim, AResetEndsTheExchange) {
    World world(1, 100);
    Link& link = world.add_link();
    StackHost a(world, link.a(), {.mac = kMac, .ip = kIp});
    StackHost b(world, link.b(), {.mac = kPeerMac, .ip = kPeerIp});
    for (const std::uint8_t flags : {syn, ack}) {
        const Bytes segment = tcp_bytes(header(flags), {}, kIp, kPeerIp);
        ASSERT_EQ(a.stack().send_ipv4(kPeerIp, IpProtocol::tcp, segment, world.now()),
                  SendResult::ok);
        a.pump();
        world.run_until_idle();
    }
    EXPECT_EQ(b.stack().stats().tcp_resets_sent, 2u);
    EXPECT_EQ(a.stack().stats().tcp_no_match, 2u);
    EXPECT_EQ(a.stack().stats().tcp_resets_sent, 0u);
}
