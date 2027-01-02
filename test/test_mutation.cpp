// Seeded random mutation of valid frames, run through every parser with the same
// checks the libFuzzer targets use (fuzz/checks.hpp). libFuzzer only builds with
// Linux clang; this runs in every configuration, under ASan and UBSan too, and is
// replayed from its seed like any other random test.
#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <random>
#include <span>
#include <vector>

#include "checks.hpp"
#include "seed.hpp"
#include "tcpstack/hex.hpp"

using namespace tcpstack;
using Bytes = std::vector<std::uint8_t>;

namespace {

const MacAddress kMacA({0x02, 0x00, 0x00, 0x00, 0x00, 0x01});
const MacAddress kMacB({0x02, 0x00, 0x00, 0x00, 0x00, 0x02});
const Ipv4Address kIpA(10, 0, 0, 1);
const Ipv4Address kIpB(10, 0, 0, 2);

constexpr std::size_t kEthernetMin = 60;  // without the frame check sequence

Bytes finish(std::vector<std::uint8_t> buffer, const Writer& out) {
    EXPECT_TRUE(out.ok());
    buffer.resize(out.size());
    if (buffer.size() < kEthernetMin) buffer.resize(kEthernetMin, 0);  // Ethernet padding
    return buffer;
}

Bytes arp_frame() {
    Bytes buffer(128);
    Writer out(buffer);
    write_ethernet(out, {MacAddress::broadcast(), kMacA, EtherType::arp});
    write_arp(out, {ArpOperation::request, kMacA, kIpA, MacAddress(), kIpB});
    return finish(std::move(buffer), out);
}

Bytes tcp_frame(const TcpHeader& header, const TcpOptions& options, std::span<const std::uint8_t> data) {
    Bytes buffer(2048);
    Writer out(buffer);
    write_ethernet(out, {kMacB, kMacA, EtherType::ipv4});
    Ipv4Header ip;
    ip.protocol = IpProtocol::tcp;
    ip.source = kIpA;
    ip.destination = kIpB;
    ip.dont_fragment = true;
    write_ipv4(out, ip, TcpHeader::kMinSize + tcp_options_size(options) + data.size());
    write_tcp(out, header, options, data, kIpA, kIpB);
    return finish(std::move(buffer), out);
}

// A SYN with every option the stack understands.
Bytes syn_frame() {
    TcpHeader header{.source_port = 40000, .destination_port = 80, .seq = SeqNum(1000),
                     .flags = tcp_flags::syn, .window = 65535};
    TcpOptions options;
    options.mss = 1460;
    options.sack_permitted = true;
    options.timestamps = TcpTimestamps{1, 0};
    options.window_scale = 7;
    return tcp_frame(header, options, {});
}

// A data segment carrying SACK blocks and timestamps.
Bytes data_frame() {
    TcpHeader header{.source_port = 80, .destination_port = 40000, .seq = SeqNum(5000),
                     .ack = SeqNum(1001), .flags = tcp_flags::ack | tcp_flags::psh, .window = 512};
    TcpOptions options;
    options.timestamps = TcpTimestamps{77, 66};
    options.sack_blocks[0] = {SeqNum(2000), SeqNum(3000)};
    options.sack_blocks[1] = {SeqNum(4000), SeqNum(4500)};
    options.sack_count = 2;
    const Bytes data{'h', 'e', 'l', 'l', 'o', ',', ' ', 't', 'c', 'p'};
    return tcp_frame(header, options, data);
}

Bytes icmp_frame(IcmpType type) {
    const Bytes data{'p', 'i', 'n', 'g', 1, 2, 3};  // odd, so the checksum has to pad
    Bytes buffer(128);
    Writer out(buffer);
    write_ethernet(out, {kMacB, kMacA, EtherType::ipv4});
    Ipv4Header ip;
    ip.protocol = IpProtocol::icmp;
    ip.source = kIpA;
    ip.destination = kIpB;
    write_ipv4(out, ip, IcmpMessage::kHeaderSize + data.size());
    // ICMP's checksum must not include what comes before it in the buffer.
    write_icmp(out, {type, 0, 7, 1, data});
    return finish(std::move(buffer), out);
}

Bytes udp_frame() {
    const Bytes data{'q', 'u', 'e', 'r', 'y'};
    Bytes buffer(128);
    Writer out(buffer);
    write_ethernet(out, {kMacB, kMacA, EtherType::ipv4});
    Ipv4Header ip;
    ip.protocol = IpProtocol::udp;
    ip.source = kIpA;
    ip.destination = kIpB;
    write_ipv4(out, ip, UdpPacket::kHeaderSize + data.size());
    write_udp(out, {40000, 53, data}, kIpA, kIpB);
    return finish(std::move(buffer), out);
}

// IPv4 with a 4-byte option (IHL 6), and eight zero bytes where the UDP header
// should be.
Bytes ipv4_options_frame() {
    Bytes buffer(128);
    Writer out(buffer);
    write_ethernet(out, {kMacB, kMacA, EtherType::ipv4});
    const std::size_t ip_start = out.size();
    out.u8(0x46);
    out.u8(0);
    out.u16(24 + 8);  // header with options, then 8 bytes
    out.u16(0x1234);
    out.u16(0);
    out.u8(64);
    out.u8(static_cast<std::uint8_t>(IpProtocol::udp));
    out.u16(0);
    out.u32(kIpA.value());
    out.u32(kIpB.value());
    out.u32(0x01010100);  // NOP NOP NOP end-of-list
    out.zeros(8);
    Bytes frame = finish(std::move(buffer), out);
    fuzz::fix_ipv4_checksum(std::span(frame).subspan(ip_start));
    return frame;
}

// Values that tend to sit on a boundary of some length or flag check.
constexpr std::uint8_t kInteresting[] = {0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x08, 0x0a, 0x0f,
                                         0x10, 0x20, 0x3f, 0x40, 0x45, 0x4f, 0x50, 0x7f, 0x80,
                                         0xa0, 0xf0, 0xfe, 0xff};

void mutate(Bytes& frame, std::mt19937_64& rng) {
    const std::size_t count = 1 + rng() % 4;
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t at = frame.empty() ? 0 : rng() % frame.size();
        switch (rng() % 7) {
            case 0:
                if (!frame.empty()) frame[at] ^= static_cast<std::uint8_t>(1u << rng() % 8);
                break;
            case 1:
                if (!frame.empty()) frame[at] = static_cast<std::uint8_t>(rng());
                break;
            case 2:
                if (!frame.empty()) frame[at] = kInteresting[rng() % std::size(kInteresting)];
                break;
            case 3:  // cut short, sometimes inside a header
                frame.resize(frame.empty() ? 0 : rng() % frame.size());
                break;
            case 4:  // trailing junk
                for (std::size_t n = 1 + rng() % 16; n > 0; --n) {
                    frame.push_back(static_cast<std::uint8_t>(rng()));
                }
                break;
            case 5:  // shifts every field after it
                frame.insert(frame.begin() + static_cast<std::ptrdiff_t>(at),
                             static_cast<std::uint8_t>(rng()));
                break;
            case 6:
                if (!frame.empty()) frame.erase(frame.begin() + static_cast<std::ptrdiff_t>(at));
                break;
        }
    }
}

// Most mutations break a checksum and stop there. Repairing them on half the
// inputs lets the rest reach the options parser and the round trips.
void fix_checksums(Bytes& frame) {
    if (frame.size() < EthernetHeader::kSize) return;
    if (frame[12] != 0x08 || frame[13] != 0x00) return;
    fuzz::fix_packet_checksums(std::span(frame).subspan(EthernetHeader::kSize));
}

}  // namespace

TEST(Mutation, SeedFramesPassEveryCheck) {
    for (const Bytes& frame : {arp_frame(), syn_frame(), data_frame(), ipv4_options_frame(),
                              icmp_frame(IcmpType::echo_request), icmp_frame(IcmpType::echo_reply),
                              udp_frame()}) {
        fuzz::Reached reached;
        EXPECT_EQ(fuzz::check_frame(frame, &reached), nullptr) << hex_dump(frame);
        EXPECT_TRUE(reached.arp || reached.ipv4) << hex_dump(frame);
    }
    fuzz::Reached reached;
    ASSERT_EQ(fuzz::check_frame(syn_frame(), &reached), nullptr);
    EXPECT_TRUE(reached.tcp);
    ASSERT_EQ(fuzz::check_frame(icmp_frame(IcmpType::echo_request), &reached), nullptr);
    EXPECT_TRUE(reached.icmp);
    ASSERT_EQ(fuzz::check_frame(udp_frame(), &reached), nullptr);
    EXPECT_TRUE(reached.udp);
}

TEST(Mutation, MutatedFramesNeverBreakAParser) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    std::mt19937_64 rng(seed);

    const std::vector<Bytes> seeds{arp_frame(), syn_frame(), data_frame(), ipv4_options_frame(),
                              icmp_frame(IcmpType::echo_request), icmp_frame(IcmpType::echo_reply),
                              udp_frame()};
    constexpr int kRounds = 40000;
    int arp = 0, ipv4 = 0, icmp = 0, tcp = 0, udp = 0;
    // One stack sees every frame, at the address most of them are sent to, so
    // whatever they do to its state adds up.
    Stack stack({.mac = kMacB, .ip = kIpB});
    stack.udp_bind(53);
    stack.tcp_listen(80);  // where the SYNs go; the data segments are for a closed port
    std::uint64_t datagrams = 0;
    Instant now;
    for (int round = 0; round < kRounds; ++round) {
        Bytes frame = seeds[rng() % seeds.size()];
        mutate(frame, rng);
        if (rng() % 2 == 0) fix_checksums(frame);

        // An exact-size heap copy: a vector may have spare capacity after its
        // end, where an over-read wouldn't be reported.
        const auto copy = std::make_unique<std::uint8_t[]>(frame.size());
        std::copy(frame.begin(), frame.end(), copy.get());
        const std::span<const std::uint8_t> input(copy.get(), frame.size());

        fuzz::Reached reached;
        const char* why = fuzz::check_frame(input, &reached);
        ASSERT_EQ(why, nullptr) << "round " << round << ": " << why << "\n" << hex_dump(frame);
        now += std::chrono::milliseconds(rng() % 100);
        if (rng() % 8 == 0) stack.send_ipv4(kIpA, IpProtocol::udp, {}, now);
        why = fuzz::check_stack(stack, input, now);
        ASSERT_EQ(why, nullptr) << "round " << round << ": " << why << "\n" << hex_dump(frame);
        stack.poll(now);
        const auto next = stack.next_deadline();
        ASSERT_TRUE(!next || *next > now) << "round " << round;

        if (stack.udp_receive_from(53)) ++datagrams;

        arp += reached.arp;
        ipv4 += reached.ipv4;
        icmp += reached.icmp;
        tcp += reached.tcp;
        udp += reached.udp;
    }
    // The mutations are only useful if a good share still gets through each
    // layer; otherwise the deep code is never fed anything.
    EXPECT_GT(arp, kRounds / 50);
    EXPECT_GT(ipv4, kRounds / 10);
    EXPECT_GT(icmp, kRounds / 20);
    EXPECT_GT(tcp, kRounds / 20);
    EXPECT_GT(udp, kRounds / 40);  // only one seed frame in seven is UDP
    // And some must get an answer out of the stack.
    EXPECT_GT(stack.stats().echo_requests, static_cast<std::uint64_t>(kRounds / 100));
    EXPECT_GT(datagrams, static_cast<std::uint64_t>(kRounds / 100));
    EXPECT_GT(stack.stats().tcp_resets_sent, static_cast<std::uint64_t>(kRounds / 100));
}

// The options area alone, from random bytes: every length, kind and truncation.
TEST(Mutation, RandomTcpOptions) {
    const std::uint64_t seed = test_seed();
    SCOPED_TRACE(seed_message(seed));
    std::mt19937_64 rng(seed);

    for (int round = 0; round < 40000; ++round) {
        const std::size_t size = rng() % (TcpHeader::kMaxOptions + 1);
        const auto bytes = std::make_unique<std::uint8_t[]>(size);
        for (std::size_t i = 0; i < size; ++i) {
            // Mostly small kinds and lengths, which is where the options live.
            bytes[i] = static_cast<std::uint8_t>(rng() % 4 == 0 ? rng() : rng() % 12);
        }
        const std::span<const std::uint8_t> input(bytes.get(), size);
        ASSERT_EQ(fuzz::check_tcp_options(input), nullptr) << hex_dump(input);
    }
}

// Turned up while writing the round trip in fuzz::check_tcp, which compares whole
// TcpOptions: two SACK options in one segment, the second with fewer blocks, left
// the first one's extra blocks behind. They were invisible through sacks() but
// made two equal option sets compare unequal. Random mutation rarely builds this
// shape, so it gets a test of its own.
TEST(Mutation, SecondSackOptionReplacesTheFirst) {
    const auto bytes = parse_hex(
        "0101 051a 00000001 00000002 00000003 00000004 00000005 00000006"
        " 0101 050a 00000007 00000008");
    ASSERT_TRUE(bytes);
    TcpOptions options;
    ASSERT_EQ(parse_tcp_options(*bytes, options), TcpError::none);
    TcpOptions expected;
    expected.sack_blocks[0] = {SeqNum(7), SeqNum(8)};
    expected.sack_count = 1;
    EXPECT_EQ(options, expected);
}
