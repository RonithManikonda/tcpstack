// A simulated point-to-point Ethernet link: a cable between two NetDevices.
//
// Each direction is independent (full duplex) and works like a real
// interface's transmit side. A frame waits in a bounded queue, is put on the
// wire one at a time at the link's bit rate, then arrives at the other end
// `latency` later. A frame that finds the queue full is dropped (drop-tail),
// which is how a real bottleneck tells TCP to slow down. Arrived frames wait in
// the far end's receive queue, which is bounded too.
//
// A direction can also be impaired: it loses, duplicates, delays or corrupts
// frames at random, drawing from the simulation's one Rng.
//
// All timing goes through the EventQueue, so it is exact and repeatable. The
// Link must outlive every event it scheduled: create it after the queue, or at
// least destroy the queue first.
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <span>
#include <utility>

#include "tcpstack/net_device.hpp"
#include "tcpstack/sim/event_queue.hpp"
#include "tcpstack/sim/random.hpp"
#include "tcpstack/time.hpp"

namespace tcpstack::sim {

// What goes wrong in one direction. Each field but reorder_delay is a
// probability in [0, 1]. The default is a perfect wire.
//
// The impairments act after the frame has been sent, so the sender sees nothing:
// transmit() returns true and the frame takes its time on the wire even if it is
// then lost.
struct Impairments {
    // The frame never arrives. Decided once per frame, before duplication.
    double loss = 0;
    // A second copy arrives. Each copy is then delayed or corrupted on its own.
    double duplicate = 0;
    // The copy is held back for a random time in (0, reorder_delay], so frames
    // sent after it can overtake it. If none are sent in that time, it is just
    // late.
    double reorder = 0;
    Duration reorder_delay = std::chrono::milliseconds(5);
    // One random bit of the copy is flipped, anywhere in the frame. Real Ethernet
    // drops most damaged frames by their frame check sequence, so this stands
    // for damage done where that doesn't look, such as in a router's memory. Only
    // one bit, because the Internet checksum always catches that, whereas several
    // flips can cancel out and no TCP could then deliver the right bytes.
    double corrupt = 0;

    bool operator==(const Impairments&) const = default;
};

struct LinkConfig {
    // One-way propagation delay: from the last bit leaving to it arriving.
    Duration latency = std::chrono::milliseconds(1);
    // Wire speed. 0 means infinitely fast: frames still queue, but take no
    // time to send.
    std::uint64_t bits_per_second = 100'000'000;
    std::size_t mtu = NetDevice::kDefaultMtu;
    // Frames a direction holds that have not finished going onto the wire,
    // including the one being sent.
    std::size_t queue_limit = 64;
    // Frames that have arrived and not yet been read by receive().
    std::size_t receive_limit = 256;
    // Bytes on the wire besides the frame: preamble and start delimiter (8),
    // frame check sequence (4) and the gap before the next frame (12), as in
    // IEEE 802.3. Short frames are also padded to 60 bytes before this.
    std::size_t per_frame_overhead = 24;
    // What goes wrong for frames sent by a() and by b().
    Impairments a_to_b{};
    Impairments b_to_a{};
};

// Counters for one direction. Once nothing is in flight,
// sent - lost + duplicated == delivered + dropped_receive_full.
struct LinkStats {
    std::uint64_t sent = 0;       // accepted by transmit()
    std::uint64_t delivered = 0;  // put in the far end's receive queue
    std::uint64_t bytes_delivered = 0;
    std::uint64_t dropped_bad_size = 0;
    std::uint64_t dropped_queue_full = 0;
    std::uint64_t dropped_receive_full = 0;
    // Impairments. `delayed` and `corrupted` count copies, not frames.
    std::uint64_t lost = 0;
    std::uint64_t duplicated = 0;
    std::uint64_t delayed = 0;
    std::uint64_t corrupted = 0;

    bool operator==(const LinkStats&) const = default;
};

class Link {
public:
    class Endpoint;

private:
    // One direction of the link: the transmit side of one endpoint and the
    // receive side of the other.
    struct Direction {
        // When each frame still in the transmit queue finishes going onto the
        // wire, in order. Frames whose time has passed are no longer queued, so
        // the queue length is found without scheduling an event per departure.
        std::deque<Instant> finishing;
        Instant wire_free{};  // when the wire is free for the next frame
        std::deque<Frame> arrived;
        std::function<void()> on_arrival;
        Impairments impairments;
        LinkStats stats;
    };

public:
    class Endpoint final : public NetDevice {
    public:
        std::size_t mtu() const override;
        bool transmit(std::span<const std::uint8_t> frame) override;
        std::optional<Frame> receive() override;

        // Called each time a frame is added to this endpoint's receive queue,
        // so the simulation can wake the stack attached here.
        void set_on_arrival(std::function<void()> callback);

        // Shows every frame that passes this end, with the time, as tcpdump on
        // this host would: frames it sends when transmit() accepts them, and
        // frames that arrive when they join its receive queue, just before
        // on_arrival. So a frame lost on the way is seen at the sending end only,
        // and a corrupted one looks different at each end. The span is valid
        // only during the call. An empty function removes the tap.
        using Tap = std::function<void(Instant, std::span<const std::uint8_t>)>;
        void set_tap(Tap tap) { tap_ = std::move(tap); }

        // Frames sent from here, and frames arriving here.
        const LinkStats& sent_stats() const { return out_->stats; }
        const LinkStats& received_stats() const { return in_->stats; }

    private:
        friend class Link;
        Endpoint(Link& link, Direction& out, Direction& in) : link_(link), out_(&out), in_(&in) {}

        Link& link_;
        Direction* out_;
        Direction* in_;
        Tap tap_;
    };

    // `rng` is the simulation's generator, shared by everything random in it, and
    // must outlive the Link. Throws std::invalid_argument if a probability is
    // outside [0, 1] or a reordering direction has no positive reorder_delay.
    Link(EventQueue& events, const LinkConfig& config, Rng& rng);

    // A link with no impairments needs no randomness. Throws
    // std::invalid_argument if the config has any.
    explicit Link(EventQueue& events, const LinkConfig& config = {});

    Link(const Link&) = delete;
    Link& operator=(const Link&) = delete;

    Endpoint& a() { return a_; }
    Endpoint& b() { return b_; }
    const LinkConfig& config() const { return config_; }

    // How long a frame of `size` bytes occupies the wire, rounded up to a
    // whole nanosecond.
    Duration transmission_time(std::size_t size) const;

private:
    Link(EventQueue& events, const LinkConfig& config, Rng* rng);

    bool send(Direction& out, std::span<const std::uint8_t> frame);
    // Draws one copy's fate and schedules its arrival, at `on_time` or later.
    void deliver(Direction& out, Frame frame, Instant on_time);
    // The end that receives what goes in this direction.
    Endpoint& receiver(const Direction& out) { return &out == &a_to_b_ ? b_ : a_; }
    // Like sim::chance, but an impairment that is off draws nothing.
    bool happens(double probability);

    EventQueue& events_;
    LinkConfig config_;
    Rng* rng_;  // null only if neither direction is impaired
    Direction a_to_b_;
    Direction b_to_a_;
    Endpoint a_;
    Endpoint b_;
};

}  // namespace tcpstack::sim
