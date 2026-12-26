# The simulator

Most TCP bugs need bad luck: the one ACK that mattered was lost, or two segments
swapped places just as a timer fired. On a real network that luck can't be
repeated. The simulator in `sim/` makes it repeatable. It is a fake network
running on a fake clock, where a single number, the seed, decides everything
that goes wrong.

## Why the core does no I/O

The protocol code never opens a socket, reads a clock, starts a thread or asks
the system for a random number. Time, frames and secrets are passed in. The
design for the whole stack is: give it a frame and the current time, get back
frames to send and the time it next wants to be called. `Stack` has exactly that
interface: `receive`, `next_frame`, `poll` and `next_deadline`.

That buys three things:

- **The same code runs in both places.** Frames go through `NetDevice`, a small
  interface to send and receive them. The simulated link implements it now, and
  a Linux TAP device will later. What is tested is what runs.
- **Time is free.** A test of a two-minute timeout sets the clock two minutes
  ahead. Nothing sleeps.
- **Nothing outside can interfere.** Scheduling, machine load and other traffic
  can't change the result, so a failure means a bug.

The cost is that something else has to drive the core and keep its timers. In
tests that is the simulator.

## The pieces

| Type | What it does |
|---|---|
| `World` | One run, made from one seed. Owns the clock, the queue, the generator and the links. |
| `Clock` | Simulated time. Starts at 0 and only moves when an event is run. |
| `EventQueue` | Callbacks waiting for their time, earliest first. |
| `Rng` | The one random generator. |
| `Link` | A cable between two `NetDevice`s, with latency, a bit rate, an MTU and bounded queues. Each direction can lose, duplicate, reorder and corrupt frames. |
| `StackHost` | Drives one `Stack` from one end of a link: passes frames both ways and calls `poll` when its deadline comes. |
| `PcapWriter` | Saves the frames seen at one end of a link to a file. |

A run is a loop: take the earliest event, move the clock to its time, call it.
Sending a frame schedules its arrival, the arrival wakes the receiver, and the
receiver may send again. (`run_until` and `run_for` also move the clock on to
their deadline at the end.)

## How a run stays deterministic

The same seed and the same code give the same frames at the same nanosecond.
Each rule below removes one way for two runs to differ.

- **Ties have an order.** Events due at the same instant run in the order they
  were scheduled, never by address or hash.
- **One generator, drawn from in event order.** Since the events repeat, so do
  the draws.
- **No `std::` distributions.** The standard fixes the output of `mt19937_64` but
  not of `uniform_int_distribution` and the like, so one seed could lose different
  packets on Linux and macOS. `sim::chance` and `sim::below` are used instead.
- **Times are whole nanoseconds.** The time a frame spends on the wire is computed
  with integers and rounded up.
- **The budget counts events, not seconds.** A `World` runs at most a million
  events unless told otherwise, then throws `StepBudgetExceeded`. A stack stuck in
  a loop therefore fails, at the same event on every machine, instead of hanging.

`World.SameSeedGivesTheSameFrameTrace` checks this: for 20 seeds it runs lossy
traffic twice and compares every frame and time at both ends. An impairments test
also checks one seed's outcome against fixed values on every platform in CI.

Code that runs in a simulation has to keep to the rules too. Draw from
`world.rng()`, schedule on `world.events()`, and don't let the iteration order of
an unordered container decide what gets sent.

## Replaying a failure

Randomized tests use seed 1 unless `TCPSTACK_SEED` is set, and print the seed when
they fail:

```
replay with TCPSTACK_SEED=17
```

Set it and run just that test:

```bash
TCPSTACK_SEED=17 build/test/test_world --gtest_filter='World.SameSeed*'
```

A seed belongs to the code it failed on. An extra random draw, or a frame sent
earlier, shifts every draw after it, so after a change the same seed can be a
different run. Replay on the commit that failed, and once the cause is known, write
a small test that forces it (`loss = 1` for one direction, say) instead of relying
on the seed to keep hitting it.

## Opening a capture

A tap on either end of a link sees what tcpdump on that host would. This program
sends five frames over a link that loses each with probability one half, and
captures both ends. With this seed the fourth is lost:

```cpp
#include <chrono>
#include <fstream>

#include "tcpstack/sim/pcap.hpp"
#include "tcpstack/sim/world.hpp"

using namespace tcpstack::sim;

int main() {
    World world(42);
    LinkConfig config;
    config.a_to_b.loss = 0.5;
    Link& link = world.add_link(config);

    std::ofstream a_file("a.pcap", std::ios::binary), b_file("b.pcap", std::ios::binary);
    PcapWriter a_pcap(a_file), b_pcap(b_file);
    link.a().set_tap([&](auto at, auto frame) { a_pcap.write(at, frame); });
    link.b().set_tap([&](auto at, auto frame) { b_pcap.write(at, frame); });

    for (int i = 0; i < 5; ++i) {
        link.a().transmit(tcpstack::Frame(60));
        world.run_for(std::chrono::milliseconds(10));
    }
}
```

Save it as `capture.cpp` in the top folder. With the project built in `build/`:

```bash
c++ -std=c++20 -Iinclude -Isim/include capture.cpp build/libtcpstack_sim.a build/libtcpstack.a -o capture
./capture
tcpdump -tt -nn -e -r a.pcap
tcpdump -tt -nn -e -r b.pcap
```

Wireshark opens the same files. In a test, add the same taps to the link and run
the failing seed.

Simulated time 0 is saved as 1970-01-01, so show times relative to the start. Then
compare the two files:

- in the sender's file only: lost on the way, or dropped because the receive queue
  was full
- twice in the receiver's file: duplicated
- in a different order: reordered
- different bytes: corrupted
- in neither file: `transmit()` refused it, because the size was wrong or the
  transmit queue was full

`sent_stats()` and `received_stats()` on each end count all of these.

## What it doesn't show

- Links are point to point. There is no switch, and no other traffic.
- Impairments are independent for each frame. Real loss often comes in bursts;
  here, only a full queue does that.
- Corruption flips one bit per copy, which the Internet checksum always catches.
  Damage that a checksum misses is not simulated.
- Handling an event takes no simulated time, so a slow CPU never shows up.
- Both ends will be this stack, so a misreading of an RFC can agree with itself.
  Only a different implementation catches that, which is why the project also has
  to work with the Linux kernel.
