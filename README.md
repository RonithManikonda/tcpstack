# tcpstack

A userspace TCP/IP stack in C++20: raw Ethernet frames in, reliable byte
streams out.

**Status: just started.** The build, the test setup and a small hex dump helper
exist. There is no networking code yet.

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

To run the tests under AddressSanitizer and UndefinedBehaviorSanitizer:

```bash
cmake -S . -B build-asan-ubsan -DCMAKE_BUILD_TYPE=Debug -DTCPSTACK_SANITIZER=address,undefined
cmake --build build-asan-ubsan -j
ctest --test-dir build-asan-ubsan --output-on-failure
```
