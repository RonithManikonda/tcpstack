# tcpstack

[![ci](https://github.com/RonithManikonda/tcpstack/actions/workflows/ci.yml/badge.svg)](https://github.com/RonithManikonda/tcpstack/actions/workflows/ci.yml)

A userspace TCP/IP stack in C++20: raw Ethernet frames in, reliable byte
streams out.

**Status: just started.** The groundwork exists: a hex dump helper, the
bounds-checked byte reader and writer, the Internet checksum, and MAC and IPv4
address types. Ethernet II, ARP, IPv4 and TCP headers (with MSS, window scale,
SACK and timestamp options) can be parsed and built, and there is a bounded ARP
cache. Every parser is fuzzed. The simulator has its first pieces: a fake
clock, a deterministic event queue, and a point-to-point link with latency, a
bit rate, an MTU and bounded queues, which can lose, duplicate, reorder and
corrupt frames from a seeded generator. Either end of a link can be captured to a
pcap file that opens in Wireshark. A `World` ties these to one seed and runs them
until they go idle, reach a deadline or meet a condition.

On top of these there is now a `Stack`: one host with one interface. It answers
and sends ARP requests, picks the next hop, checks incoming IPv4 packets and tells
its driver when it next needs to be called. It answers pings, sends its own, and
reports protocols it doesn't know with a rate-limited ICMP error. Two of them can
ping each other in the simulator, and exchange UDP datagrams between bound ports;
a datagram to a closed port comes back to its sender as an error.

TCP is only beginning. Segments are matched to a connection or a listening port,
and one that belongs to neither is answered with a reset, so connecting to a
closed port is refused at once. Nothing can open a connection yet.

[docs/simulator.md](docs/simulator.md) explains how the simulator works, how to
replay a failing seed and how to open its capture.

## Goal

The stack is done when both of these hold:

- On Linux, `curl` downloads a large file from an HTTP server running on this
  stack, with packet loss on the link, and the checksum matches.
- Thousands of seeded, simulated lossy transfers arrive byte for byte.

## Design target

- **The core does no I/O.** It takes a frame and the current time, and returns
  frames to send and the next deadline. No sockets, threads, clocks or global
  randomness inside, so the same code can run on a simulated network and on a
  Linux TAP device.
- **Everything is replayable.** The simulated network runs on a fake clock and
  one seeded random number generator. A failing run is reproduced from its seed.
- **Never trust a packet.** All parsing is bounds-checked. Malformed input is
  dropped and counted; it never crashes the stack.
- **Bounded memory.** Every queue, buffer, cache and table has a limit.

## Out of scope

IPv6, TLS, sending or reassembling IP fragments, routing beyond a default
gateway, path MTU discovery, and ECN.

## Building

Needs CMake 3.20+ and a C++20 compiler. The first configure downloads
GoogleTest.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

`scripts/check.sh` does that and then repeats it with AddressSanitizer and
UndefinedBehaviorSanitizer on. It can also run other configs by name:

```bash
scripts/check.sh                 # default and asan-ubsan
scripts/check.sh release tsan    # just these
```

## Fuzzing

Each parser has a libFuzzer target in `fuzz/`. Besides the crashes and
over-reads that AddressSanitizer and UndefinedBehaviorSanitizer catch, the
targets check that views stay inside the input and that anything that parses
can be built again and parses back the same. libFuzzer needs clang on Linux:

```bash
scripts/fuzz.sh          # 60 seconds per target
scripts/fuzz.sh 600      # longer
```

CI runs it on every push. The same checks also run in the normal test suite on
every platform, as a seeded random-mutation test (`test/test_mutation.cpp`).
