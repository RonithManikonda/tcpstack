#include "tcpstack/icmp.hpp"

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
constexpr auto kExperiment = static_cast<IpProtocol>(253);

Bytes hex(std::string_view text) {
    const auto bytes = parse_hex(text);
    EXPECT_TRUE(bytes.has_value()) << text;
    return bytes.value_or(Bytes{});
}

// Type 8, code 0, identifier 1, sequence 2, data "abc". By hand:
// 0800 + 0001 + 0002 + 6162 + 6300 = cc65, and its complement is 339a.
constexpr std::string_view kEchoHex = "08 00 339a 0001 0002 616263";

Instant at(Duration d) { return Instant(d); }

StackConfig config() { return {.mac = kMac, .ip = kIp}; }

Bytes icmp_bytes(const IcmpMessage& message) {
    Bytes bytes(IcmpMessage::kHeaderSize + message.body.size());
    Writer out(bytes);
    write_icmp(out, message);
    EXPECT_TRUE(out.ok());
    return bytes;
}

// A packet from the peer. `padding` is added after it, as Ethernet does.
Bytes frame_with(IpProtocol protocol, const Bytes& payload, Ipv4Address to = kIp,
                 std::size_t padding = 0) {
    Ipv4Header header;
    header.protocol = protocol;
    header.source = kPeerIp;
    header.destination = to;
    Bytes frame(EthernetHeader::kSize + Ipv4Header::kMinSize + payload.size() + padding);
    Writer out(frame);
    write_ethernet(out, {to == kIp ? kMac : MacAddress::broadcast(), kPeerMac, EtherType::ipv4});
    write_ipv4(out, header, payload.size());
    out.bytes(payload);
    EXPECT_TRUE(out.ok());
    return frame;
}

// So that answers go out at once instead of waiting for ARP.
void introduce_peer(Stack& stack, Instant now) {
    Bytes frame(EthernetHeader::kSize + ArpPacket::kSize);
    Writer out(frame);
    write_ethernet(out, {MacAddress::broadcast(), kPeerMac, EtherType::arp});
    write_arp(out, {ArpOperation::request, kPeerMac, kPeerIp, MacAddress(), kIp});
    stack.receive(frame, now);
    while (stack.next_frame()) {
    }
}

struct SentIcmp {
    Ipv4Header ip;
    IcmpMessage message;  // body moved to `body`
    Bytes body;
};

std::optional<SentIcmp> next_icmp(Stack& stack) {
    const auto frame = stack.next_frame();
    if (!frame) return std::nullopt;
    const auto ethernet = parse_ethernet(*frame);
    if (!ethernet || ethernet->header.type != EtherType::ipv4) return std::nullopt;
    const auto ip = parse_ipv4(ethernet->payload);
    if (!ip || ip.packet.header.protocol != IpProtocol::icmp) return std::nullopt;
    const auto icmp = parse_icmp(ip.packet.payload);
    if (!icmp) return std::nullopt;
    SentIcmp sent{ip.packet.header, icmp.message, {icmp.message.body.begin(), icmp.message.body.end()}};
    sent.message.body = {};
    return sent;
}

}  // namespace

// ---- Messages ----------------------------------------------------------------

TEST(Icmp, ParsesAndWritesAnEchoRequest) {
    const Bytes bytes = hex(kEchoHex);
    const auto result = parse_icmp(bytes);
    ASSERT_TRUE(result);
    EXPECT_EQ(result.message.type, IcmpType::echo_request);
    EXPECT_EQ(result.message.code, 0);
    EXPECT_EQ(result.message.identifier, 1);
    EXPECT_EQ(result.message.sequence, 2);
    EXPECT_EQ(Bytes(result.message.body.begin(), result.message.body.end()), hex("616263"));
    EXPECT_EQ(icmp_bytes(result.message), bytes);
}

TEST(Icmp, EveryTruncationFails) {
    const Bytes bytes = hex(kEchoHex);
    for (std::size_t n = 0; n < bytes.size(); ++n) {
        const Bytes cut(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(n));
        // With no length field, a cut in the data only shows in the checksum.
        const auto expected = n < IcmpMessage::kHeaderSize ? IcmpError::truncated : IcmpError::checksum;
        EXPECT_EQ(parse_icmp(cut).error, expected) << n;
    }
}

TEST(Icmp, EveryFlippedBitFailsTheChecksum) {
    const Bytes bytes = hex(kEchoHex);
    for (std::size_t bit = 0; bit < bytes.size() * 8; ++bit) {
        Bytes damaged = bytes;
        damaged[bit / 8] ^= static_cast<std::uint8_t>(1u << bit % 8);
        EXPECT_EQ(parse_icmp(damaged).error, IcmpError::checksum) << bit;
    }
}

TEST(Icmp, WriteFailsIfTheBufferIsTooSmall) {
    const Bytes data(5);
    Bytes buffer(IcmpMessage::kHeaderSize + data.size() - 1);
    Writer out(buffer);
    write_icmp(out, {IcmpType::echo_request, 0, 1, 1, data});
    EXPECT_FALSE(out.ok());
}

// ---- Echo --------------------------------------------------------------------

TEST(StackEcho, AnswersWithTheSameContents) {
    Stack stack(config());
    introduce_peer(stack, at(0s));
    const Bytes data = hex("00 01 02 03 04");
    stack.receive(frame_with(IpProtocol::icmp, icmp_bytes({IcmpType::echo_request, 0, 77, 3, data}),
                             kIp, 13),
                  at(1ms));
    const auto sent = next_icmp(stack);
    ASSERT_TRUE(sent);
    EXPECT_EQ(sent->ip.source, kIp);
    EXPECT_EQ(sent->ip.destination, kPeerIp);
    EXPECT_EQ(sent->message.type, IcmpType::echo_reply);
    EXPECT_EQ(sent->message.code, 0);
    EXPECT_EQ(sent->message.identifier, 77);
    EXPECT_EQ(sent->message.sequence, 3);
    EXPECT_EQ(sent->body, data);  // and not the padding
    EXPECT_FALSE(stack.next_frame());
}

TEST(StackEcho, StaysSilentWhenItShould) {
    Stack stack(config());
    introduce_peer(stack, at(0s));
    const Bytes request = icmp_bytes({IcmpType::echo_request, 0, 1, 1, {}});
    stack.receive(frame_with(IpProtocol::icmp, request, kSubnetBroadcast), at(0s));
    EXPECT_EQ(stack.stats().ignored_icmp, 1u);

    // RFC 1122 §3.2.2: a type we don't know is dropped, not complained about.
    const auto timestamp = static_cast<IcmpType>(13);
    stack.receive(frame_with(IpProtocol::icmp, icmp_bytes({timestamp, 0, 1, 1, {}})), at(0s));
    EXPECT_EQ(stack.stats().ignored_icmp, 2u);

    Bytes damaged = request;
    damaged[5] ^= 1;
    stack.receive(frame_with(IpProtocol::icmp, damaged), at(0s));
    EXPECT_EQ(stack.stats().bad_icmp, 1u);

    const Bytes quote(28);
    stack.receive(frame_with(IpProtocol::icmp,
                             icmp_bytes({IcmpType::destination_unreachable, 3, 0, 0, quote})),
                  at(0s));
    EXPECT_EQ(stack.stats().unreachables_received, 1u);

    EXPECT_FALSE(stack.next_frame());
}

// ---- Ping client ---------------------------------------------------------------

TEST(StackPing, MatchesRepliesToRequests) {
    Stack stack(config());
    introduce_peer(stack, at(0s));
    const Bytes data = hex("aa bb");
    ASSERT_EQ(stack.send_ping(kPeerIp, 5, 1, data, at(10ms)), SendResult::ok);
    const auto sent = next_icmp(stack);
    ASSERT_TRUE(sent);
    EXPECT_EQ(sent->message.type, IcmpType::echo_request);
    EXPECT_EQ(sent->body, data);

    auto reply = [&](std::uint16_t identifier, std::uint16_t sequence) {
        return frame_with(IpProtocol::icmp,
                          icmp_bytes({IcmpType::echo_reply, 0, identifier, sequence, data}));
    };
    stack.receive(reply(5, 2), at(12ms));
    stack.receive(reply(6, 1), at(12ms));
    EXPECT_EQ(stack.stats().unmatched_pings, 2u);
    EXPECT_FALSE(stack.next_ping_reply());

    stack.receive(reply(5, 1), at(13ms));
    stack.receive(reply(5, 1), at(14ms));  // a duplicate is not a second answer
    EXPECT_EQ(stack.stats().unmatched_pings, 3u);
    const auto got = stack.next_ping_reply();
    ASSERT_TRUE(got);
    EXPECT_EQ(got->source, kPeerIp);
    EXPECT_EQ(got->identifier, 5);
    EXPECT_EQ(got->sequence, 1);
    EXPECT_EQ(got->round_trip, 3ms);
    EXPECT_EQ(got->data, data);
    EXPECT_FALSE(stack.next_ping_reply());
}

TEST(StackPing, ForgetsTheOldestWhenFull) {
    StackConfig c = config();
    c.max_pings = 2;
    Stack stack(c);
    introduce_peer(stack, at(0s));
    for (const std::uint16_t sequence : {1, 2, 3}) stack.send_ping(kPeerIp, 1, sequence, {}, at(0s));
    stack.send_ping(kPeerIp, 1, 3, {}, at(5ms));  // again: takes no second place, and restarts the clock
    for (const std::uint16_t sequence : {1, 2, 3}) {
        stack.receive(frame_with(IpProtocol::icmp,
                                 icmp_bytes({IcmpType::echo_reply, 0, 1, sequence, {}})),
                      at(6ms));
    }
    const auto second = stack.next_ping_reply();
    const auto third = stack.next_ping_reply();
    ASSERT_TRUE(second && third);
    EXPECT_EQ(second->sequence, 2);
    EXPECT_EQ(second->round_trip, 6ms);
    EXPECT_EQ(third->sequence, 3);
    EXPECT_EQ(third->round_trip, 1ms);
    EXPECT_FALSE(stack.next_ping_reply());
    EXPECT_EQ(stack.stats().unmatched_pings, 1u);
}

TEST(StackPing, RefusesWhatCannotBeAnswered) {
    Stack stack(config());
    EXPECT_EQ(stack.send_ping(kSubnetBroadcast, 1, 1, {}, at(0s)), SendResult::no_route);
    EXPECT_EQ(stack.send_ping(kPeerIp, 1, 1, Bytes(1473), at(0s)), SendResult::too_big);
    EXPECT_FALSE(stack.next_frame());
}

// ---- Destination unreachable -------------------------------------------------

TEST(StackUnreachable, QuotesThePacketItIsAbout) {
    Stack stack(config());
    introduce_peer(stack, at(0s));
    const Bytes frame = frame_with(kExperiment, hex("01 02 03 04 05 06 07 08 09"), kIp, 20);
    stack.receive(frame, at(0s));
    const auto sent = next_icmp(stack);
    ASSERT_TRUE(sent);
    EXPECT_EQ(sent->ip.destination, kPeerIp);
    EXPECT_EQ(sent->message.type, IcmpType::destination_unreachable);
    EXPECT_EQ(sent->message.code, 2);  // protocol unreachable
    EXPECT_EQ(sent->message.identifier, 0);
    EXPECT_EQ(sent->message.sequence, 0);
    // RFC 1122 §3.2.2: header and data unchanged. The padding was never part of it.
    EXPECT_EQ(sent->body, Bytes(frame.begin() + EthernetHeader::kSize, frame.end() - 20));
    EXPECT_EQ(stack.stats().icmp_errors_sent, 1u);
}

// RFC 1812 §4.3.2.3: at most 576 bytes, and never more than the link carries.
TEST(StackUnreachable, LimitsTheQuote) {
    for (const std::size_t mtu : {std::size_t{1500}, std::size_t{68}}) {
        StackConfig c = config();
        c.mtu = mtu;
        Stack stack(c);
        introduce_peer(stack, at(0s));
        stack.receive(frame_with(kExperiment, Bytes(1000)), at(0s));
        const auto sent = next_icmp(stack);
        ASSERT_TRUE(sent) << mtu;
        EXPECT_EQ(sent->body.size(), std::min<std::size_t>(mtu, 576) - 28) << mtu;
    }
}

TEST(StackUnreachable, NeverAnswersABroadcast) {
    Stack stack(config());
    introduce_peer(stack, at(0s));
    stack.receive(frame_with(kExperiment, Bytes(8), kSubnetBroadcast), at(0s));
    EXPECT_EQ(stack.stats().unknown_protocol, 1u);
    EXPECT_FALSE(stack.next_frame());
}

TEST(StackUnreachable, IsRateLimited) {
    Stack stack(config());  // 10 at once, then one per 100 ms
    introduce_peer(stack, at(0s));
    auto answers = [&](Instant now) {
        int count = 0;
        for (int i = 0; i < 50; ++i) stack.receive(frame_with(kExperiment, Bytes(8)), now);
        while (stack.next_frame()) ++count;
        return count;
    };
    EXPECT_EQ(answers(at(1s)), 10);
    EXPECT_EQ(stack.stats().icmp_errors_limited, 40u);
    EXPECT_EQ(answers(at(1050ms)), 0);
    EXPECT_EQ(answers(at(1100ms)), 1);

    // Echo is not an error and isn't held back.
    stack.receive(frame_with(IpProtocol::icmp, icmp_bytes({IcmpType::echo_request, 0, 1, 1, {}})),
                  at(1100ms));
    EXPECT_TRUE(stack.next_frame());
}

// ---- In the simulator ----------------------------------------------------------

TEST(PingSim, TwoStacksPingEachOther) {
    World world(1);
    LinkConfig fast;
    fast.latency = 5ms;
    fast.bits_per_second = 0;
    Link& link = world.add_link(fast);
    StackHost a(world, link.a(), config());
    StackHost b(world, link.b(), {.mac = kPeerMac, .ip = kPeerIp});
    const Bytes data(1472, 0x5a);  // fills a whole 1500-byte packet

    a.stack().send_ping(kPeerIp, 1, 1, data, world.now());
    a.pump();
    world.run_until_idle();
    auto reply = a.stack().next_ping_reply();
    ASSERT_TRUE(reply);
    EXPECT_EQ(reply->data, data);
    EXPECT_EQ(reply->round_trip, 20ms);  // ARP there and back, then the ping

    b.stack().send_ping(kIp, 9, 1, data, world.now());
    b.pump();
    world.run_until_idle();
    reply = b.stack().next_ping_reply();
    ASSERT_TRUE(reply);
    EXPECT_EQ(reply->round_trip, 10ms);  // both know each other now
}

// A bad network can lose a ping but not invent or change one: each is answered at
// most once and with the data it was sent with.
TEST(PingSim, BadNetworkNeverGivesAWrongAnswer) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    World world(seed);
    LinkConfig bad;
    bad.a_to_b = {.loss = 0.1, .duplicate = 0.1, .reorder = 0.2, .corrupt = 0.1};
    bad.b_to_a = bad.a_to_b;
    Link& link = world.add_link(bad);
    // ARP has no checksum, so a damaged reply can put a wrong MAC in the cache, and
    // nothing gets through until the entry expires. After the usual 60 seconds
    // that would be most of the run.
    StackConfig config_a = config();
    config_a.arp.lifetime = 2s;
    StackConfig config_b{.mac = kPeerMac, .ip = kPeerIp, .arp = config_a.arp};
    StackHost a(world, link.a(), config_a);
    StackHost b(world, link.b(), config_b);

    constexpr std::uint16_t kPings = 500;
    std::vector<int> answers(kPings);
    auto data_of = [](std::uint16_t n) { return Bytes(1 + n % 100, static_cast<std::uint8_t>(n)); };
    for (std::uint16_t n = 0; n < kPings; ++n) {
        a.stack().send_ping(kPeerIp, 1, n, data_of(n), world.now());
        a.pump();
        world.run_for(200ms);
        while (const auto reply = a.stack().next_ping_reply()) {
            ASSERT_LT(reply->sequence, kPings);
            ++answers[reply->sequence];
            EXPECT_EQ(reply->data, data_of(reply->sequence));
        }
    }
    int answered = 0;
    for (const int count : answers) {
        EXPECT_LE(count, 1);
        answered += count;
    }
    // A ping survives if neither direction loses or corrupts it, about 0.66 of
    // the time, less what bad ARP entries cost.
    EXPECT_GT(answered, kPings * 2 / 5);
    EXPECT_LT(answered, kPings * 9 / 10);
}
