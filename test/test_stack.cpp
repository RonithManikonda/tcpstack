#include "tcpstack/stack.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <vector>

#include "seed.hpp"
#include "tcpstack/sim/stack_host.hpp"
#include "tcpstack/sim/world.hpp"

using namespace tcpstack;
using namespace std::chrono_literals;
using tcpstack::sim::Link;
using tcpstack::sim::LinkConfig;
using tcpstack::sim::StackHost;
using tcpstack::sim::World;
using Bytes = std::vector<std::uint8_t>;

namespace {

const MacAddress kMac({0x02, 0, 0, 0, 0, 0x01});
const MacAddress kPeerMac({0x02, 0, 0, 0, 0, 0x02});
const MacAddress kThirdMac({0x02, 0, 0, 0, 0, 0x03});
const Ipv4Address kIp(10, 0, 0, 1);
const Ipv4Address kPeerIp(10, 0, 0, 2);
const Ipv4Address kGateway(10, 0, 0, 254);
const Ipv4Address kFarAway(192, 0, 2, 7);

// A protocol number the stack will never implement (RFC 3692: experiments).
constexpr auto kExperiment = static_cast<IpProtocol>(253);

StackConfig config() { return {.mac = kMac, .ip = kIp, .gateway = kGateway}; }

Instant at(Duration d) { return Instant(d); }

Bytes arp_frame(const ArpPacket& packet, MacAddress to = kMac, MacAddress from = kPeerMac) {
    Bytes frame(EthernetHeader::kSize + ArpPacket::kSize);
    Writer out(frame);
    write_ethernet(out, {to, from, EtherType::arp});
    write_arp(out, packet);
    EXPECT_TRUE(out.ok());
    return frame;
}

Bytes reply_from(Ipv4Address ip, MacAddress mac) {
    return arp_frame({ArpOperation::reply, mac, ip, kMac, kIp}, kMac, mac);
}

Bytes request_from(Ipv4Address ip, MacAddress mac, Ipv4Address target = kIp) {
    return arp_frame({ArpOperation::request, mac, ip, MacAddress(), target},
                     MacAddress::broadcast(), mac);
}

Bytes ipv4_frame(Ipv4Address source, Ipv4Address destination, MacAddress to = kMac) {
    const Bytes data{1, 2, 3, 4};
    Ipv4Header header;
    header.protocol = kExperiment;
    header.source = source;
    header.destination = destination;
    Bytes frame(EthernetHeader::kSize + Ipv4Header::kMinSize + data.size());
    Writer out(frame);
    write_ethernet(out, {to, kPeerMac, EtherType::ipv4});
    write_ipv4(out, header, data.size());
    out.bytes(data);
    EXPECT_TRUE(out.ok());
    return frame;
}

// What the stack sent, taken apart. Holds copies, so nothing dangles.
struct Sent {
    EthernetHeader ethernet;
    std::optional<ArpPacket> arp;
    std::optional<Ipv4Header> ip;
    Bytes payload;
};

std::vector<Sent> drain(Stack& stack) {
    std::vector<Sent> all;
    while (const auto frame = stack.next_frame()) {
        const auto ethernet = parse_ethernet(*frame);
        if (!ethernet) {
            ADD_FAILURE() << "sent a bad Ethernet frame";
            continue;
        }
        Sent sent{ethernet->header, parse_arp(ethernet->payload), std::nullopt, {}};
        if (sent.ethernet.type == EtherType::ipv4) {
            const auto ip = parse_ipv4(ethernet->payload);
            EXPECT_TRUE(ip) << "sent a bad IPv4 packet";
            sent.ip = ip.packet.header;
            sent.payload.assign(ip.packet.payload.begin(), ip.packet.payload.end());
        }
        all.push_back(std::move(sent));
    }
    return all;
}

// The one frame sent, which must be an ARP request for `ip`.
void expect_arp_request(Stack& stack, Ipv4Address ip) {
    const auto sent = drain(stack);
    ASSERT_EQ(sent.size(), 1u);
    EXPECT_EQ(sent[0].ethernet, (EthernetHeader{MacAddress::broadcast(), kMac, EtherType::arp}));
    EXPECT_EQ(sent[0].arp, (ArpPacket{ArpOperation::request, kMac, kIp, MacAddress(), ip}));
}

}  // namespace

TEST(StackConfigTest, RefusesWhatCannotBeAHost) {
    EXPECT_NO_THROW(Stack{config()});
    auto refuses = [](auto change) {
        StackConfig c = config();
        change(c);
        EXPECT_THROW(Stack{c}, std::invalid_argument);
    };
    refuses([](auto& c) { c.mac = MacAddress(); });
    refuses([](auto& c) { c.mac = MacAddress::broadcast(); });
    refuses([](auto& c) { c.ip = Ipv4Address(); });
    refuses([](auto& c) { c.ip = Ipv4Address(127, 0, 0, 1); });
    refuses([](auto& c) { c.ip = Ipv4Address(224, 0, 0, 1); });
    refuses([](auto& c) { c.ip = Ipv4Address(10, 0, 0, 255); });  // the subnet's broadcast
    refuses([](auto& c) { c.prefix_length = 33; });
    refuses([](auto& c) { c.gateway = Ipv4Address(10, 0, 1, 1); });  // off the subnet
    refuses([](auto& c) { c.gateway = c.ip; });
    refuses([](auto& c) { c.mtu = 67; });
    refuses([](auto& c) { c.mtu = 65536; });
    refuses([](auto& c) { c.arp.request_interval = 0s; });
}

// ---- Input -------------------------------------------------------------------

TEST(StackInput, DropsFramesItCannotUse) {
    Stack stack(config());
    stack.receive(Bytes(13), at(0s));
    EXPECT_EQ(stack.stats().bad_ethernet, 1u);

    Bytes frame = ipv4_frame(kPeerIp, kIp);
    frame[6] |= 1;  // a group address as the source
    stack.receive(frame, at(0s));
    EXPECT_EQ(stack.stats().bad_ethernet, 2u);

    stack.receive(ipv4_frame(kPeerIp, kIp, kThirdMac), at(0s));
    EXPECT_EQ(stack.stats().not_our_mac, 1u);

    frame = ipv4_frame(kPeerIp, kIp);
    frame[12] = 0x86;  // IPv6
    frame[13] = 0xdd;
    stack.receive(frame, at(0s));
    EXPECT_EQ(stack.stats().unknown_ethertype, 1u);

    frame = ipv4_frame(kPeerIp, kIp);
    frame[EthernetHeader::kSize + 10] ^= 1;
    stack.receive(frame, at(0s));
    EXPECT_EQ(stack.stats().bad_ipv4[Ipv4Error::checksum], 1u);

    EXPECT_EQ(stack.stats().frames_received, 5u);
    EXPECT_EQ(stack.stats().packets_received, 0u);
    EXPECT_TRUE(drain(stack).empty());
}

TEST(StackInput, TakesItsOwnAddressAndBroadcasts) {
    Stack stack(config());
    stack.receive(ipv4_frame(kPeerIp, kIp), at(0s));
    stack.receive(ipv4_frame(kPeerIp, Ipv4Address(10, 0, 0, 255), MacAddress::broadcast()), at(0s));
    stack.receive(ipv4_frame(kPeerIp, Ipv4Address(255, 255, 255, 255), MacAddress::broadcast()),
                  at(0s));
    EXPECT_EQ(stack.stats().packets_received, 3u);

    stack.receive(ipv4_frame(kPeerIp, Ipv4Address(10, 0, 0, 3)), at(0s));
    stack.receive(ipv4_frame(kPeerIp, Ipv4Address(10, 0, 1, 255)), at(0s));  // another subnet's
    stack.receive(ipv4_frame(kPeerIp, Ipv4Address(224, 0, 0, 1), MacAddress::broadcast()), at(0s));
    // RFC 1122 §3.3.6: one host's packet in a frame sent to everyone.
    stack.receive(ipv4_frame(kPeerIp, kIp, MacAddress::broadcast()), at(0s));
    EXPECT_EQ(stack.stats().packets_received, 3u);
    EXPECT_EQ(stack.stats().not_our_ip, 4u);
}

// RFC 1122 §3.2.1.3: these must be silently discarded.
TEST(StackInput, DropsSourcesNoOtherHostCanHave) {
    const Ipv4Address sources[] = {
        Ipv4Address(),        Ipv4Address(127, 0, 0, 1),       Ipv4Address(224, 0, 0, 5),
        Ipv4Address(240, 0, 0, 1), Ipv4Address(255, 255, 255, 255), Ipv4Address(10, 0, 0, 255),
        kIp,
    };
    Stack stack(config());
    for (const Ipv4Address source : sources) stack.receive(ipv4_frame(source, kIp), at(0s));
    EXPECT_EQ(stack.stats().bad_source, std::size(sources));
    EXPECT_EQ(stack.stats().packets_received, 0u);
}

// ---- ARP ---------------------------------------------------------------------

TEST(StackArp, AnswersARequestAndLearnsTheAsker) {
    Stack stack(config());
    stack.receive(request_from(kPeerIp, kPeerMac), at(0s));
    const auto sent = drain(stack);
    ASSERT_EQ(sent.size(), 1u);
    EXPECT_EQ(sent[0].ethernet, (EthernetHeader{kPeerMac, kMac, EtherType::arp}));
    EXPECT_EQ(sent[0].arp, (ArpPacket{ArpOperation::reply, kMac, kIp, kPeerMac, kPeerIp}));
    EXPECT_EQ(stack.arp_cache().lookup(kPeerIp, at(0s)), kPeerMac);
}

TEST(StackArp, OverheardRequestsUpdateButDoNotAdd) {
    Stack stack(config());
    stack.receive(request_from(kPeerIp, kPeerMac, kGateway), at(0s));
    EXPECT_TRUE(drain(stack).empty());
    EXPECT_EQ(stack.arp_cache().size(), 0u);

    stack.receive(request_from(kPeerIp, kPeerMac), at(0s));
    drain(stack);
    stack.receive(request_from(kPeerIp, kThirdMac, kGateway), at(1s));  // the peer's new card
    EXPECT_EQ(stack.arp_cache().lookup(kPeerIp, at(1s)), kThirdMac);
}

// RFC 5227 §2.1.1: the asker has no address yet.
TEST(StackArp, AnswersAProbeWithoutLearningZero) {
    Stack stack(config());
    stack.receive(request_from(Ipv4Address(), kPeerMac), at(0s));
    const auto sent = drain(stack);
    ASSERT_EQ(sent.size(), 1u);
    EXPECT_EQ(sent[0].arp, (ArpPacket{ArpOperation::reply, kMac, kIp, kPeerMac, Ipv4Address()}));
    EXPECT_EQ(stack.arp_cache().size(), 0u);
}

TEST(StackArp, IgnoresRepliesNobodyAskedForAndImpossibleSenders) {
    Stack stack(config());
    stack.receive(reply_from(kPeerIp, kPeerMac), at(0s));
    EXPECT_EQ(stack.arp_cache().size(), 0u);

    stack.receive(request_from(kIp, kPeerMac), at(0s));
    EXPECT_EQ(stack.stats().arp_conflicts, 1u);

    stack.receive(request_from(kFarAway, kPeerMac), at(0s));  // not on this subnet
    stack.receive(request_from(Ipv4Address(10, 0, 0, 255), kPeerMac), at(0s));
    stack.receive(arp_frame({ArpOperation::request, MacAddress::broadcast(), kPeerIp, MacAddress(), kIp}),
                  at(0s));
    EXPECT_EQ(stack.stats().bad_arp, 3u);
    EXPECT_EQ(stack.arp_cache().size(), 0u);
    EXPECT_TRUE(drain(stack).empty());
}

// ---- Output ------------------------------------------------------------------

TEST(StackOutput, WaitsForArpThenSendsInOrder) {
    Stack stack(config());
    EXPECT_EQ(stack.next_deadline(), std::nullopt);
    EXPECT_EQ(stack.send_ipv4(kPeerIp, kExperiment, Bytes{1}, at(0s)), SendResult::ok);
    EXPECT_EQ(stack.send_ipv4(kPeerIp, kExperiment, Bytes{2}, at(1ms)), SendResult::ok);
    expect_arp_request(stack, kPeerIp);

    stack.receive(reply_from(kPeerIp, kPeerMac), at(2ms));
    const auto sent = drain(stack);
    ASSERT_EQ(sent.size(), 2u);
    for (const auto& s : sent) {
        EXPECT_EQ(s.ethernet, (EthernetHeader{kPeerMac, kMac, EtherType::ipv4}));
        ASSERT_TRUE(s.ip);
        EXPECT_EQ(s.ip->source, kIp);
        EXPECT_EQ(s.ip->destination, kPeerIp);
        EXPECT_EQ(s.ip->protocol, kExperiment);
        EXPECT_FALSE(s.ip->dont_fragment);
    }
    EXPECT_EQ(sent[0].payload, Bytes{1});
    EXPECT_EQ(sent[1].payload, Bytes{2});
    EXPECT_NE(sent[0].ip->identification, sent[1].ip->identification);  // RFC 6864 §4.3
    EXPECT_EQ(stack.next_deadline(), std::nullopt);

    stack.send_ipv4(kPeerIp, kExperiment, Bytes{3}, at(3ms));  // known now: straight out
    EXPECT_EQ(drain(stack).size(), 1u);
}

TEST(StackOutput, OtherNetworksGoThroughTheGateway) {
    Stack stack(config());
    EXPECT_EQ(stack.send_ipv4(kFarAway, kExperiment, Bytes{9}, at(0s)), SendResult::ok);
    expect_arp_request(stack, kGateway);
    stack.receive(reply_from(kGateway, kThirdMac), at(1ms));
    const auto sent = drain(stack);
    ASSERT_EQ(sent.size(), 1u);
    EXPECT_EQ(sent[0].ethernet.destination, kThirdMac);
    ASSERT_TRUE(sent[0].ip);
    EXPECT_EQ(sent[0].ip->destination, kFarAway);  // the packet itself still names the far host
}

TEST(StackOutput, ThePrefixDecidesWhatIsLocal) {
    // 10.0.0.130 is on our /24 but not on our /25.
    const Ipv4Address target(10, 0, 0, 130);
    StackConfig c = config();
    c.gateway = Ipv4Address(10, 0, 0, 126);
    Stack wide(c);
    wide.send_ipv4(target, kExperiment, {}, at(0s));
    expect_arp_request(wide, target);

    c.prefix_length = 25;
    Stack narrow(c);
    narrow.send_ipv4(target, kExperiment, {}, at(0s));
    expect_arp_request(narrow, c.gateway);

    // With /0 every address is local, and shifting by 32 must not go wrong.
    c.prefix_length = 0;
    Stack flat(c);
    flat.send_ipv4(kFarAway, kExperiment, {}, at(0s));
    expect_arp_request(flat, kFarAway);
}

// RFC 3021: both addresses of a /31 are hosts.
TEST(StackOutput, SlashThirtyOneHasNoBroadcast) {
    const StackConfig c{.mac = kMac, .ip = Ipv4Address(10, 0, 0, 2), .prefix_length = 31};
    Stack stack(c);
    EXPECT_EQ(stack.send_ipv4(Ipv4Address(10, 0, 0, 3), kExperiment, {}, at(0s)), SendResult::ok);
    const auto sent = drain(stack);
    ASSERT_EQ(sent.size(), 1u);
    EXPECT_EQ(sent[0].ethernet.type, EtherType::arp);
}

TEST(StackOutput, BroadcastNeedsNoArp) {
    Stack stack(config());
    for (const Ipv4Address to : {Ipv4Address(255, 255, 255, 255), Ipv4Address(10, 0, 0, 255)}) {
        EXPECT_EQ(stack.send_ipv4(to, kExperiment, {}, at(0s)), SendResult::ok);
        const auto sent = drain(stack);
        ASSERT_EQ(sent.size(), 1u);
        EXPECT_EQ(sent[0].ethernet, (EthernetHeader{MacAddress::broadcast(), kMac, EtherType::ipv4}));
    }
}

TEST(StackOutput, RefusesWhatItCannotSend) {
    StackConfig c = config();
    c.gateway = Ipv4Address();
    Stack stack(c);
    EXPECT_EQ(stack.send_ipv4(kFarAway, kExperiment, {}, at(0s)), SendResult::no_route);
    EXPECT_EQ(stack.send_ipv4(kIp, kExperiment, {}, at(0s)), SendResult::no_route);
    EXPECT_EQ(stack.send_ipv4(Ipv4Address(), kExperiment, {}, at(0s)), SendResult::no_route);
    EXPECT_EQ(stack.send_ipv4(Ipv4Address(224, 0, 0, 1), kExperiment, {}, at(0s)), SendResult::no_route);

    EXPECT_EQ(stack.send_ipv4(kPeerIp, kExperiment, Bytes(1481), at(0s)), SendResult::too_big);
    EXPECT_TRUE(drain(stack).empty());
    EXPECT_EQ(stack.send_ipv4(kPeerIp, kExperiment, Bytes(1480), at(0s)), SendResult::ok);
}

TEST(StackOutput, EveryQueueIsBounded) {
    StackConfig c = config();
    c.transmit_limit = 3;
    c.arp.max_pending_addresses = 1;
    Stack stack(c);
    const Ipv4Address broadcast(255, 255, 255, 255);
    for (int i = 0; i < 3; ++i) {
        EXPECT_EQ(stack.send_ipv4(broadcast, kExperiment, {}, at(0s)), SendResult::ok);
    }
    EXPECT_EQ(stack.send_ipv4(broadcast, kExperiment, {}, at(0s)), SendResult::no_buffer);
    EXPECT_EQ(stack.stats().transmit_queue_full, 1u);
    EXPECT_EQ(drain(stack).size(), 3u);

    EXPECT_EQ(stack.send_ipv4(kPeerIp, kExperiment, {}, at(0s)), SendResult::ok);
    EXPECT_EQ(stack.send_ipv4(kGateway, kExperiment, {}, at(0s)), SendResult::no_buffer);
}

// ---- Timers ------------------------------------------------------------------

TEST(StackTimers, RepeatsAnArpRequestThenGivesUp) {
    Stack stack(config());  // asks every second, gives up after three
    stack.send_ipv4(kPeerIp, kExperiment, {}, at(0s));
    expect_arp_request(stack, kPeerIp);

    ASSERT_EQ(stack.next_deadline(), at(1s));
    stack.poll(at(999ms));  // early
    EXPECT_TRUE(drain(stack).empty());
    stack.poll(at(1s));
    expect_arp_request(stack, kPeerIp);

    ASSERT_EQ(stack.next_deadline(), at(2s));
    stack.poll(at(2500ms));  // late
    expect_arp_request(stack, kPeerIp);

    ASSERT_EQ(stack.next_deadline(), at(3s));
    stack.poll(at(3s));
    EXPECT_TRUE(drain(stack).empty());
    EXPECT_EQ(stack.next_deadline(), std::nullopt);
    EXPECT_EQ(stack.arp_cache().stats().pending_timed_out, 1u);

    // An answer that comes too late has nothing to release.
    stack.receive(reply_from(kPeerIp, kPeerMac), at(4s));
    EXPECT_TRUE(drain(stack).empty());
}

TEST(StackTimers, RepeatsGoOutInAddressOrder) {
    Stack stack(config());
    for (const std::uint8_t last : {9, 3, 200, 41, 7, 120}) {
        stack.send_ipv4(Ipv4Address(10, 0, 0, last), kExperiment, {}, at(0s));
    }
    drain(stack);
    stack.poll(at(1s));
    std::vector<std::uint32_t> asked;
    for (const auto& sent : drain(stack)) asked.push_back(sent.arp->target_ip.value() & 0xff);
    EXPECT_EQ(asked, (std::vector<std::uint32_t>{3, 7, 9, 41, 120, 200}));
}

// ---- Two stacks in the simulator ---------------------------------------------

TEST(StackSim, TwoStacksExchangePackets) {
    World world(1);
    Link& link = world.add_link();
    StackHost a(world, link.a(), config());
    StackHost b(world, link.b(), {.mac = kPeerMac, .ip = kPeerIp});

    a.stack().send_ipv4(kPeerIp, kExperiment, Bytes(100), world.now());
    a.pump();
    world.run_until_idle();  // no timer may be left behind once ARP has resolved
    EXPECT_EQ(b.stack().stats().packets_received, 1u);

    // b learned a's address from the request, so it can send without asking.
    // (a has also had one packet by now: b's complaint that it doesn't know the
    // protocol.)
    const auto before = b.stack().stats().frames_sent;
    EXPECT_EQ(a.stack().stats().unreachables_received, 1u);
    b.stack().send_ipv4(kIp, kExperiment, Bytes(100), world.now());
    b.pump();
    world.run_until_idle();
    EXPECT_EQ(a.stack().stats().unknown_protocol, 1u);
    EXPECT_EQ(b.stack().stats().frames_sent, before + 1);
}

// Requests and replies get lost, and the timer has to make up for it. With three
// tries and 30% loss each way most attempts resolve and some don't; either way
// the run ends with nothing left waiting.
TEST(StackSim, ArpSurvivesLoss) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    int delivered = 0;
    constexpr int kTrials = 200;
    for (int trial = 0; trial < kTrials; ++trial) {
        World world(seed + static_cast<std::uint64_t>(trial));
        LinkConfig lossy;
        lossy.a_to_b.loss = lossy.b_to_a.loss = 0.3;
        Link& link = world.add_link(lossy);
        StackHost a(world, link.a(), config());
        StackHost b(world, link.b(), {.mac = kPeerMac, .ip = kPeerIp});
        a.stack().send_ipv4(kPeerIp, kExperiment, {}, world.now());
        a.pump();
        world.run_until_idle();
        EXPECT_LE(world.now(), at(4s));
        EXPECT_EQ(a.stack().arp_cache().pending_addresses(), 0u);
        delivered += b.stack().stats().packets_received > 0;
    }
    // Resolving succeeds with 1 - 0.51^3 = 0.87, and then the packet itself has to
    // arrive: 0.61. A single try would give 0.34.
    EXPECT_GT(delivered, kTrials * 45 / 100);
    EXPECT_LT(delivered, kTrials * 80 / 100);
}
