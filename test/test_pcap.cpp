#include "tcpstack/sim/pcap.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "tcpstack/bytes.hpp"
#include "tcpstack/hex.hpp"
#include "tcpstack/sim/link.hpp"

using tcpstack::Duration;
using tcpstack::Frame;
using tcpstack::hex_dump;
using tcpstack::Instant;
using tcpstack::parse_hex;
using tcpstack::Reader;
using tcpstack::sim::Clock;
using tcpstack::sim::EventQueue;
using tcpstack::sim::Link;
using tcpstack::sim::LinkConfig;
using tcpstack::sim::PcapWriter;
using tcpstack::sim::Rng;
using namespace std::chrono_literals;

namespace {

constexpr std::size_t kFileHeader = 24;
constexpr std::size_t kRecordHeader = 16;

std::vector<std::uint8_t> bytes_of(const std::ostringstream& out) {
    const std::string text = out.str();
    return {text.begin(), text.end()};
}

// Compares as hex dumps, so a failure shows which bytes differ.
void expect_bytes(const std::ostringstream& out, std::string_view expected) {
    const auto wanted = parse_hex(expected);
    ASSERT_TRUE(wanted.has_value());
    EXPECT_EQ(hex_dump(bytes_of(out)), hex_dump(*wanted));
}

struct Record {
    Instant at;
    Frame frame;

    bool operator==(const Record&) const = default;
};

// Reads a capture back, or nullopt if its records don't fill it exactly.
std::optional<std::vector<Record>> read_records(const std::ostringstream& out) {
    const auto file = bytes_of(out);
    Reader in(file);
    in.bytes(kFileHeader);
    std::vector<Record> records;
    while (in.ok() && in.remaining() > 0) {
        const std::chrono::seconds seconds(in.u32());
        const std::chrono::nanoseconds fraction(in.u32());
        const std::uint32_t saved = in.u32();
        if (in.u32() != saved) return std::nullopt;
        const auto frame = in.bytes(saved);
        records.push_back({Instant(seconds + fraction), Frame(frame.begin(), frame.end())});
    }
    if (!in.ok()) return std::nullopt;
    return records;
}

// Both ends of a link, each captured to its own file.
struct CapturedLink {
    Clock clock;
    EventQueue events{clock};
    Rng rng{1};
    Link link;
    std::ostringstream a_file, b_file;
    PcapWriter a_pcap{a_file}, b_pcap{b_file};

    explicit CapturedLink(const LinkConfig& config) : link(events, config, rng) {
        link.a().set_tap([this](Instant t, auto frame) { a_pcap.write(t, frame); });
        link.b().set_tap([this](Instant t, auto frame) { b_pcap.write(t, frame); });
    }

    void run() {
        while (events.run_one()) {
        }
    }
};

// Frames take no time to send and exactly 1 ms to arrive.
LinkConfig latency_only() {
    LinkConfig config;
    config.bits_per_second = 0;
    config.latency = 1ms;
    return config;
}

}  // namespace

TEST(Pcap, FileHeaderBytes) {
    std::ostringstream out;
    PcapWriter pcap(out);
    expect_bytes(out,
                 "a1 b2 3c 4d"    // magic: big-endian, nanosecond timestamps
                 "00 02 00 04"    // version 2.4
                 "00 00 00 00"    // time zone offset
                 "00 00 00 00"    // timestamp accuracy
                 "00 04 00 00"    // snapshot length 262144
                 "00 00 00 01");  // link type Ethernet
}

TEST(Pcap, RecordBytes) {
    std::ostringstream out;
    PcapWriter pcap(out);
    out.str("");  // the header is tested above

    const Frame first{0xde, 0xad, 0xbe, 0xef, 0x0a};
    pcap.write(Instant(258s + 999'999'999ns), first);
    pcap.write(Instant(259s), Frame{0x0d});
    expect_bytes(out,
                 "00 00 01 02"     // seconds
                 "3b 9a c9 ff"     // nanoseconds
                 "00 00 00 05"     // bytes in the file
                 "00 00 00 05"     // bytes in the frame
                 "de ad be ef 0a"  // not padded: the next record follows at once
                 "00 00 01 03 00 00 00 00 00 00 00 01 00 00 00 01 0d");
}

TEST(Pcap, LongFrameIsCutButKeepsItsRealLength) {
    std::ostringstream out;
    PcapWriter pcap(out);
    pcap.write(Instant(), Frame(PcapWriter::kSnapLength, 0x11));
    pcap.write(Instant(), Frame(PcapWriter::kSnapLength + 1, 0x22));

    const auto file = bytes_of(out);
    ASSERT_EQ(file.size(), kFileHeader + 2 * (kRecordHeader + PcapWriter::kSnapLength));
    Reader in(file);
    in.bytes(kFileHeader + 8);
    EXPECT_EQ(in.u32(), PcapWriter::kSnapLength);
    EXPECT_EQ(in.u32(), PcapWriter::kSnapLength);
    in.bytes(PcapWriter::kSnapLength + 8);
    EXPECT_EQ(in.u32(), PcapWriter::kSnapLength);
    EXPECT_EQ(in.u32(), PcapWriter::kSnapLength + 1);
}

TEST(Pcap, RefusesTimesTheFormatCannotHold) {
    std::ostringstream out;
    PcapWriter pcap(out);
    const std::chrono::seconds last(std::numeric_limits<std::uint32_t>::max());
    const Frame frame(14);

    EXPECT_THROW(pcap.write(Instant(-1ns), frame), std::out_of_range);
    EXPECT_THROW(pcap.write(Instant(last + 1s), frame), std::out_of_range);
    EXPECT_EQ(bytes_of(out).size(), kFileHeader) << "a refused frame must leave nothing behind";

    pcap.write(Instant(last + 999'999'999ns), frame);
    const auto records = read_records(out);
    ASSERT_TRUE(records.has_value());
    ASSERT_EQ(records->size(), 1u);
    EXPECT_EQ(records->front().at, Instant(last + 999'999'999ns));
}

TEST(LinkTap, EachEndSeesItsOwnSideOfAnExchange) {
    CapturedLink net(latency_only());
    const Frame ping(60, 0x01), pong(60, 0x02);
    // b answers from inside on_arrival, so its capture must already hold the ping.
    net.link.b().set_on_arrival([&] { net.link.b().transmit(pong); });
    net.link.a().transmit(ping);
    net.run();

    using Records = std::vector<Record>;
    EXPECT_EQ(read_records(net.a_file), (Records{{Instant(), ping}, {Instant(2ms), pong}}));
    EXPECT_EQ(read_records(net.b_file), (Records{{Instant(1ms), ping}, {Instant(1ms), pong}}));
}

TEST(LinkTap, LostFrameIsSeenOnlyBySender) {
    LinkConfig config = latency_only();
    config.a_to_b.loss = 1;
    CapturedLink net(config);
    net.link.a().transmit(Frame(60));
    net.run();
    EXPECT_EQ(read_records(net.a_file)->size(), 1u);
    EXPECT_EQ(read_records(net.b_file)->size(), 0u);
}

TEST(LinkTap, DuplicateAndCorruptCopiesAreSeenAsTheyArrive) {
    LinkConfig config = latency_only();
    config.a_to_b.duplicate = 1;
    config.a_to_b.corrupt = 1;
    CapturedLink net(config);
    const Frame sent(60, 0x5a);
    net.link.a().transmit(sent);
    net.run();

    const auto at_a = read_records(net.a_file);
    const auto at_b = read_records(net.b_file);
    ASSERT_EQ(at_a->size(), 1u);
    EXPECT_EQ(at_a->front().frame, sent);
    ASSERT_EQ(at_b->size(), 2u);
    for (const Record& record : *at_b) {
        EXPECT_NE(record.frame, sent);
        EXPECT_EQ(record.frame, net.link.b().receive());
    }
}

TEST(LinkTap, DroppedFramesAreNotSeen) {
    LinkConfig config;  // has a bit rate, so the transmit queue can fill
    config.queue_limit = 2;
    config.receive_limit = 1;
    CapturedLink net(config);
    EXPECT_FALSE(net.link.a().transmit(Frame(13)));  // too short
    EXPECT_TRUE(net.link.a().transmit(Frame(60)));
    EXPECT_TRUE(net.link.a().transmit(Frame(60)));
    EXPECT_FALSE(net.link.a().transmit(Frame(60)));  // transmit queue full
    net.run();                                       // the second finds b's receive queue full
    EXPECT_EQ(read_records(net.a_file)->size(), 2u);
    EXPECT_EQ(read_records(net.b_file)->size(), 1u);
}

TEST(LinkTap, CanBeRemoved) {
    CapturedLink net(latency_only());
    net.link.a().set_tap({});
    net.link.a().transmit(Frame(60));
    net.run();
    EXPECT_EQ(read_records(net.a_file)->size(), 0u);
    EXPECT_EQ(read_records(net.b_file)->size(), 1u);
}
