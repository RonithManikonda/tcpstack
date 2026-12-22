// A simulated point-to-point Ethernet link: a cable between two NetDevices.
//
// Each direction is independent (full duplex) and works like a real
// interface's transmit side. A frame waits in a bounded queue, is put on the
// wire one at a time at the link's bit rate, then arrives at the other end
// `latency` later. A frame that finds the queue full is dropped (drop-tail),
// which is how a real bottleneck tells TCP to slow down. Arrived frames wait in
// the far end's receive queue, which is bounded too.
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

#include "tcpstack/net_device.hpp"
#include "tcpstack/sim/event_queue.hpp"
#include "tcpstack/time.hpp"

namespace tcpstack::sim {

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
};

// Counters for one direction.
struct LinkStats {
    std::uint64_t sent = 0;       // accepted by transmit()
    std::uint64_t delivered = 0;  // put in the far end's receive queue
    std::uint64_t bytes_delivered = 0;
    std::uint64_t dropped_bad_size = 0;
    std::uint64_t dropped_queue_full = 0;
    std::uint64_t dropped_receive_full = 0;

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

        // Frames sent from here, and frames arriving here.
        const LinkStats& sent_stats() const { return out_->stats; }
        const LinkStats& received_stats() const { return in_->stats; }

    private:
        friend class Link;
        Endpoint(Link& link, Direction& out, Direction& in) : link_(link), out_(&out), in_(&in) {}

        Link& link_;
        Direction* out_;
        Direction* in_;
    };

    Link(EventQueue& events, const LinkConfig& config = {});

    Link(const Link&) = delete;
    Link& operator=(const Link&) = delete;

    Endpoint& a() { return a_; }
    Endpoint& b() { return b_; }
    const LinkConfig& config() const { return config_; }

    // How long a frame of `size` bytes occupies the wire, rounded up to a
    // whole nanosecond.
    Duration transmission_time(std::size_t size) const;

private:
    bool send(Direction& out, std::span<const std::uint8_t> frame);

    EventQueue& events_;
    LinkConfig config_;
    Direction a_to_b_;
    Direction b_to_a_;
    Endpoint a_;
    Endpoint b_;
};

}  // namespace tcpstack::sim
