// A conversation with a Stack: the input is cut into frames, and each goes in at
// a later time than the one before. Every chunk starts with a control byte, the
// milliseconds since the last frame, and a two-byte length. The control byte says
// whether to fix the frame's addresses and checksums up, without which few inputs
// would get past the first checks, and whether the stack sends something first.
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <vector>

#include "checks.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace tcpstack;
    const MacAddress mac({0x02, 0, 0, 0, 0, 0x02});
    const Ipv4Address ip(10, 0, 0, 2);
    Stack stack({.mac = mac, .ip = ip, .gateway = Ipv4Address(10, 0, 0, 1)});
    stack.udp_bind(53);
    stack.tcp_listen(80);
    Instant now;

    Reader in(std::span(data, size));
    while (in.remaining() > 0) {
        const std::uint8_t control = in.u8();
        now += std::chrono::milliseconds(16 * in.u8());
        const std::size_t length = in.u16();
        const auto bytes = in.bytes(std::min(length, in.remaining()));
        if (!in.ok()) break;

        std::vector<std::uint8_t> frame(bytes.begin(), bytes.end());
        if ((control & 1) != 0 && frame.size() >= EthernetHeader::kSize) {
            std::copy(mac.bytes().begin(), mac.bytes().end(), frame.begin());
            const auto packet = std::span(frame).subspan(EthernetHeader::kSize);
            const bool arp = frame[12] == 0x08 && frame[13] == 0x06;
            // Where the target of an ARP packet or the destination of an IPv4
            // packet is. The writer does nothing if it doesn't fit.
            const std::size_t at = arp ? 24 : 16;
            if (packet.size() > at) Writer(packet.subspan(at)).u32(ip.value());
            if (!arp) fuzz::fix_packet_checksums(packet);
        }
        // To the gateway or to the neighbour the frame may be about.
        if ((control & 2) != 0) {
            const Ipv4Address to((control & 4) != 0 ? 0x08080808u : 0x0a000003u);
            stack.send_ipv4(to, IpProtocol::udp, bytes.first(std::min<std::size_t>(bytes.size(), 8)), now);
        }

        const char* why = fuzz::check_stack(stack, frame, now);
        stack.poll(now);
        const auto next = stack.next_deadline();
        if (!why && next && *next <= now) why = "stack: poll left something due";
        if (why) {
            std::fprintf(stderr, "%s\n", why);
            std::abort();
        }
    }
    return 0;
}
