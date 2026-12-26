#include "tcpstack/udp.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "seed.hpp"
#include "tcpstack/hex.hpp"
#include "tcpstack/sim/stack_host.hpp"
#include "tcpstack/sim/world.hpp"

using namespace tcpstack;
using namespace std::chrono_literals;
using tcpstack::sim::below;
using tcpstack::sim::Link;
using tcpstack::sim::LinkConfig;
using tcpstack::sim::StackHost;
using tcpstack::sim::World;
using Bytes = std::vector<std::uint8_t>;

namespace {

const MacAddress kMac({0x02, 0, 0, 0, 0, 0x01});
const MacAddress kPeerMac({0x02, 0, 0, 0, 0, 0x02});
const Ipv4Address kIp(10, 0, 0, 1);
const Ipv4Address kPeerIp(10, 0, 0, 2);
const Ipv4Address kSubnetBroadcast(10, 0, 0, 255);

Bytes hex(std::string_view text) {
    const auto bytes = parse_hex(text);
    EXPECT_TRUE(bytes.has_value()) << text;
    return bytes.value_or(Bytes{});
}

// 10.0.0.1:1000 to 10.0.0.2:53, "abc". By hand: the pseudo-header sums to 141f,
// ports and length bring it to 1847, the data to dca9; the complement is 2356.
constexpr std::string_view kPacketHex = "03e8 0035 000b 2356 616263";

Bytes udp_bytes(const UdpPacket& packet) {
    Bytes bytes(UdpPacket::kHeaderSize + packet.payload.size());
    Writer out(bytes);
    write_udp(out, packet, kIp, kPeerIp);
    EXPECT_TRUE(out.ok());
    return bytes;
}

UdpError error_of(const Bytes& bytes) { return parse_udp(bytes, kIp, kPeerIp).error; }

UdpDatagram datagram(std::uint8_t mark) { return {kPeerIp, 9, kIp, {mark}}; }

// Two hosts on one link. a is 10.0.0.1 and b is 10.0.0.2.
struct Pair {
    explicit Pair(std::uint64_t seed = 1, const LinkConfig& config = {}, UdpConfig udp = {})
        : world(seed),
          link(world.add_link(config)),
          a(world, link.a(), {.mac = kMac, .ip = kIp, .arp = arp(), .udp = udp}),
          b(world, link.b(), {.mac = kPeerMac, .ip = kPeerIp, .arp = arp(), .udp = udp}) {}

    // A damaged ARP reply blocks everything until its entry expires, so on a bad
    // network let that be soon.
    static ArpCacheConfig arp() { return {.lifetime = 2s}; }

    SendResult send(StackHost& from, std::uint16_t port, Ipv4Address to, std::uint16_t to_port,
                    const Bytes& data) {
        const auto result = from.stack().udp_send_to(port, to, to_port, data, world.now());
        from.pump();
        return result;
    }

    World world;
    Link& link;
    StackHost a;
    StackHost b;
};

}  // namespace

// ---- Datagrams ---------------------------------------------------------------

TEST(Udp, ParsesAndWrites) {
    const Bytes bytes = hex(kPacketHex);
    const auto result = parse_udp(bytes, kIp, kPeerIp);
    ASSERT_TRUE(result);
    EXPECT_EQ(result.packet.source_port, 1000);
    EXPECT_EQ(result.packet.destination_port, 53);
    EXPECT_EQ(Bytes(result.packet.payload.begin(), result.packet.payload.end()), hex("616263"));
    EXPECT_EQ(udp_bytes(result.packet), bytes);
}

TEST(Udp, EveryTruncationFails) {
    const Bytes bytes = hex(kPacketHex);
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        EXPECT_EQ(error_of(Bytes(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(n))),
                  UdpError::truncated)
            << n;
    }
}

TEST(Udp, LengthFieldDecidesWhereTheDataEnds) {
    Bytes bytes = hex(kPacketHex);
    bytes.push_back(0xff);
    const auto result = parse_udp(bytes, kIp, kPeerIp);
    ASSERT_TRUE(result);
    EXPECT_EQ(result.packet.payload.size(), 3u);

    for (std::uint8_t length = 0; length < 8; ++length) {
        bytes[5] = length;
        EXPECT_EQ(error_of(bytes), UdpError::length) << int{length};
    }
    // Exactly the header is fine: an empty datagram is a real one.
    EXPECT_TRUE(parse_udp(udp_bytes({1, 2, {}}), kIp, kPeerIp));
}

TEST(Udp, ChecksumCoversDataAndAddresses) {
    const Bytes bytes = hex(kPacketHex);
    for (std::size_t bit = 0; bit < bytes.size() * 8; ++bit) {
        if (bit / 8 == 4 || bit / 8 == 5) continue;  // the length, which fails in its own way
        Bytes damaged = bytes;
        damaged[bit / 8] ^= static_cast<std::uint8_t>(1u << bit % 8);
        EXPECT_EQ(error_of(damaged), UdpError::checksum) << bit;
    }
    EXPECT_EQ(parse_udp(bytes, kIp, Ipv4Address(10, 0, 0, 3)).error, UdpError::checksum);
}

// RFC 768: a field of zero means there is no checksum, so nothing can be wrong
// with it.
TEST(Udp, ZeroChecksumMeansNone) {
    Bytes bytes = hex(kPacketHex);
    bytes[6] = bytes[7] = 0;
    bytes[9] ^= 0xff;
    EXPECT_TRUE(parse_udp(bytes, kIp, kPeerIp));
}

// This data brings the sum to ffff, whose complement is 0. Sent as it is, it would
// say "no checksum".
TEST(Udp, ComputedZeroIsSentAsAllOnes) {
    const Bytes data = hex("e7ba");
    const Bytes bytes = udp_bytes({1000, 53, data});
    EXPECT_EQ(bytes, hex("03e8 0035 000a ffff e7ba"));
    EXPECT_TRUE(parse_udp(bytes, kIp, kPeerIp));
    Bytes damaged = bytes;
    damaged[8] ^= 1;
    EXPECT_EQ(error_of(damaged), UdpError::checksum);
}

TEST(Udp, WriteFailsIfItDoesNotFit) {
    Bytes small(10);
    Writer out(small);
    write_udp(out, {1, 2, Bytes(3)}, kIp, kPeerIp);
    EXPECT_FALSE(out.ok());

    const Bytes data(0x10000 - 8);  // one more than the length field can say
    Bytes big(0x20000);
    Writer large(big);
    write_udp(large, {1, 2, data}, kIp, kPeerIp);
    EXPECT_FALSE(large.ok());
}

// ---- Quotes in ICMP errors -----------------------------------------------------

TEST(IcmpQuote, ReadsAPacketThatIsCutShort) {
    // A total length of 1500, but only 8 bytes after the header.
    const Bytes body = hex("45 00 05dc 0001 0000 40 11 0000 0a000001 0a000002 03e8 0035 05c8 0000");
    const auto quote = parse_icmp_quote(body);
    ASSERT_TRUE(quote);
    EXPECT_EQ(quote->protocol, IpProtocol::udp);
    EXPECT_EQ(quote->source, kIp);
    EXPECT_EQ(quote->destination, kPeerIp);
    EXPECT_EQ(quote->payload.size(), 8u);

    for (std::size_t n = 0; n < body.size(); ++n) {
        EXPECT_FALSE(parse_icmp_quote(std::span(body).first(n))) << n;
    }
    auto with = [&](std::size_t at, std::uint8_t value) {
        Bytes changed = body;
        changed[at] = value;
        return parse_icmp_quote(changed).has_value();
    };
    EXPECT_FALSE(with(0, 0x65));  // version 6
    EXPECT_FALSE(with(0, 0x44));  // header length below 20
    EXPECT_FALSE(with(0, 0x46));  // options, which leave only 4 bytes
    EXPECT_FALSE(with(7, 0x01));  // a later fragment
    EXPECT_TRUE(with(6, 0x20));   // the first fragment does have the ports
}

// ---- Ports ---------------------------------------------------------------------

TEST(UdpPorts, BindAndClose) {
    UdpPorts ports({.max_ports = 3});
    EXPECT_EQ(ports.bind(53), 53);
    EXPECT_EQ(ports.bind(53), std::nullopt);
    EXPECT_EQ(ports.bind(0), 49152);
    EXPECT_EQ(ports.bind(0), 49153);
    EXPECT_EQ(ports.bind(80), std::nullopt);  // full
    EXPECT_TRUE(ports.close(49152));
    EXPECT_FALSE(ports.close(49152));
    EXPECT_EQ(ports.bind(0), 49154);  // not the one just closed
}

TEST(UdpPorts, DynamicPortsWrapAroundAndSkipTakenOnes) {
    UdpPorts ports({.max_ports = 20000});
    ASSERT_TRUE(ports.bind(50000));
    constexpr int kDynamic = 65536 - 49152;
    for (int i = 0; i < kDynamic - 1; ++i) {
        const auto port = ports.bind(0);
        ASSERT_TRUE(port) << i;
        ASSERT_GE(*port, 49152);
    }
    EXPECT_EQ(ports.bind(0), std::nullopt);  // every one is taken
    ports.close(49160);
    EXPECT_EQ(ports.bind(0), 49160);
}

TEST(UdpPorts, QueuesAreBoundedAndSeparate) {
    UdpPorts ports({.max_queued = 2});
    ports.bind(1);
    ports.bind(2);
    using Delivery = UdpPorts::Delivery;
    EXPECT_EQ(ports.deliver(1, datagram(10)), Delivery::ok);
    EXPECT_EQ(ports.deliver(1, datagram(11)), Delivery::ok);
    EXPECT_EQ(ports.deliver(1, datagram(12)), Delivery::queue_full);
    EXPECT_EQ(ports.deliver(2, datagram(20)), Delivery::ok);
    EXPECT_EQ(ports.deliver(3, datagram(30)), Delivery::no_port);
    EXPECT_EQ(ports.receive(1)->data, Bytes{10});
    EXPECT_EQ(ports.receive(1)->data, Bytes{11});
    EXPECT_FALSE(ports.receive(1));
    EXPECT_FALSE(ports.receive(3));

    // What was waiting goes with the port, and the next owner doesn't see it.
    ports.close(2);
    ports.bind(2);
    EXPECT_FALSE(ports.receive(2));
}

// ---- Two stacks ----------------------------------------------------------------

TEST(UdpSim, RequestAndAnswer) {
    Pair net;
    ASSERT_EQ(net.b.stack().udp_bind(53), 53);
    const auto client = net.a.stack().udp_bind(0);
    ASSERT_TRUE(client);

    EXPECT_EQ(net.send(net.a, *client, kPeerIp, 53, hex("0102")), SendResult::ok);
    net.world.run_until_idle();
    const auto request = net.b.stack().udp_receive_from(53);
    ASSERT_TRUE(request);
    EXPECT_EQ(request->source, kIp);
    EXPECT_EQ(request->source_port, *client);
    EXPECT_EQ(request->destination, kPeerIp);
    EXPECT_EQ(request->data, hex("0102"));

    const Bytes largest(1472, 7);
    EXPECT_EQ(net.send(net.b, 53, request->source, request->source_port, largest), SendResult::ok);
    net.world.run_until_idle();
    const auto answer = net.a.stack().udp_receive_from(*client);
    ASSERT_TRUE(answer);
    EXPECT_EQ(answer->source_port, 53);
    EXPECT_EQ(answer->data, largest);
}

TEST(UdpSim, ClosedPortComesBackAsAnError) {
    Pair net;
    net.a.stack().udp_bind(1000);
    net.send(net.a, 1000, kPeerIp, 9, Bytes(600));  // longer than the quote will be
    net.world.run_until_idle();
    EXPECT_EQ(net.b.stack().stats().udp_no_port, 1u);
    const UdpUnreachable expected{kPeerIp, 9, static_cast<std::uint8_t>(UnreachableCode::port)};
    EXPECT_EQ(net.a.stack().udp_take_error(1000), expected);
    EXPECT_EQ(net.a.stack().udp_take_error(1000), std::nullopt);  // told once

    // If the sender has gone by then, there is nobody to tell.
    net.send(net.a, 1000, kPeerIp, 9, {});
    net.a.stack().udp_close(1000);
    net.world.run_until_idle();
    EXPECT_EQ(net.a.stack().stats().unreachables_received, 2u);
    net.a.stack().udp_bind(1000);
    EXPECT_EQ(net.a.stack().udp_take_error(1000), std::nullopt);
}

// RFC 1122 §3.2.2: a broadcast to a closed port must not make every host answer.
TEST(UdpSim, BroadcastReachesOpenPortsAndIsNeverRefused) {
    Pair net;
    net.a.stack().udp_bind(68);
    net.b.stack().udp_bind(67);
    EXPECT_EQ(net.send(net.a, 68, kSubnetBroadcast, 67, hex("01")), SendResult::ok);
    EXPECT_EQ(net.send(net.a, 68, kSubnetBroadcast, 9, hex("02")), SendResult::ok);
    net.world.run_until_idle();
    const auto got = net.b.stack().udp_receive_from(67);
    ASSERT_TRUE(got);
    EXPECT_EQ(got->destination, kSubnetBroadcast);
    EXPECT_EQ(net.b.stack().stats().udp_no_port, 1u);
    EXPECT_EQ(net.b.stack().stats().frames_sent, 0u);
}

TEST(UdpSim, RefusesWhatItCannotSend) {
    Pair net;
    EXPECT_EQ(net.send(net.a, 1000, kPeerIp, 9, {}), SendResult::bad_port);  // not bound
    net.a.stack().udp_bind(1000);
    EXPECT_EQ(net.send(net.a, 1000, kPeerIp, 0, {}), SendResult::bad_port);
    EXPECT_EQ(net.send(net.a, 1000, kPeerIp, 9, Bytes(1473)), SendResult::too_big);
    EXPECT_EQ(net.a.stack().stats().frames_sent, 0u);
}

TEST(UdpSim, SlowReaderLosesTheNewest) {
    Pair net(1, {}, {.max_queued = 3});
    net.a.stack().udp_bind(1);
    net.b.stack().udp_bind(2);
    for (std::uint8_t i = 0; i < 5; ++i) {
        net.send(net.a, 1, kPeerIp, 2, {i});
        net.world.run_until_idle();
    }
    EXPECT_EQ(net.b.stack().stats().udp_queue_full, 2u);
    for (std::uint8_t i = 0; i < 3; ++i) EXPECT_EQ(net.b.stack().udp_receive_from(2)->data, Bytes{i});
    EXPECT_FALSE(net.b.stack().udp_receive_from(2));
}

// UDP promises nothing about arrival, but what does arrive must be whole. Each
// datagram's contents follow from the number in its first two bytes.
TEST(UdpSim, BadNetworkNeverDeliversDamagedData) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    LinkConfig bad;
    bad.a_to_b = {.loss = 0.1, .duplicate = 0.1, .reorder = 0.2, .corrupt = 0.2};
    bad.b_to_a = bad.a_to_b;
    Pair net(seed, bad);
    net.a.stack().udp_bind(1);
    net.b.stack().udp_bind(2);

    auto make = [](std::size_t number, std::size_t size) {
        Bytes data(size, static_cast<std::uint8_t>(number * 31));
        data[0] = static_cast<std::uint8_t>(number >> 8);
        data[1] = static_cast<std::uint8_t>(number);
        return data;
    };
    constexpr std::size_t kCount = 1000;
    std::vector<std::size_t> sizes;
    std::vector<int> arrivals(kCount);
    for (std::size_t i = 0; i < kCount; ++i) {
        sizes.push_back(2 + below(net.world.rng(), 1400));
        net.send(net.a, 1, kPeerIp, 2, make(i, sizes[i]));
        net.world.run_for(100ms);
        while (const auto got = net.b.stack().udp_receive_from(2)) {
            ASSERT_GE(got->data.size(), 2u);
            const std::size_t number = std::size_t{got->data[0]} << 8 | got->data[1];
            ASSERT_LT(number, sizes.size());
            ASSERT_EQ(got->data, make(number, sizes[number]));
            EXPECT_EQ(got->source_port, 1);
            ++arrivals[number];
        }
    }
    // A link duplicates a frame at most once.
    EXPECT_LE(*std::ranges::max_element(arrivals), 2);
    const auto arrived = std::ranges::count_if(arrivals, [](int n) { return n > 0; });
    EXPECT_GT(arrived, static_cast<std::ptrdiff_t>(kCount * 2 / 5));
}
