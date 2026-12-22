#include "tcpstack/sim/link.hpp"

#include <algorithm>
#include <utility>

namespace tcpstack::sim {

namespace {

// Ethernet's minimum frame without the frame check sequence. Shorter frames are
// padded by the sender's hardware, so they take this long on the wire anyway.
constexpr std::size_t kMinWireFrame = 60;

}  // namespace

Link::Link(EventQueue& events, const LinkConfig& config)
    : events_(events),
      config_(config),
      a_(*this, a_to_b_, b_to_a_),
      b_(*this, b_to_a_, a_to_b_) {}

Duration Link::transmission_time(std::size_t size) const {
    if (config_.bits_per_second == 0) return Duration::zero();
    const std::uint64_t bits =
        8 * static_cast<std::uint64_t>(std::max(size, kMinWireFrame) + config_.per_frame_overhead);
    // Round up, so that a frame is never on the wire for less than its size
    // allows. Fits easily: even a 64 KiB frame is under 2^20 bits, times 10^9.
    const std::uint64_t ns = (bits * 1'000'000'000 + config_.bits_per_second - 1) /
                             config_.bits_per_second;
    return Duration(static_cast<Duration::rep>(ns));
}

bool Link::send(Direction& out, std::span<const std::uint8_t> frame) {
    if (frame.size() < EthernetHeader::kSize || frame.size() > config_.mtu + EthernetHeader::kSize) {
        ++out.stats.dropped_bad_size;
        return false;
    }

    const Instant now = events_.clock().now();
    while (!out.finishing.empty() && out.finishing.front() <= now) out.finishing.pop_front();
    if (out.finishing.size() >= config_.queue_limit) {
        ++out.stats.dropped_queue_full;
        return false;
    }

    const Instant start = std::max(now, out.wire_free);
    const Instant finished = start + transmission_time(frame.size());
    out.wire_free = finished;
    out.finishing.push_back(finished);
    ++out.stats.sent;

    events_.schedule_at(finished + config_.latency,
                        [this, &out, copy = Frame(frame.begin(), frame.end())]() mutable {
                            if (out.arrived.size() >= config_.receive_limit) {
                                ++out.stats.dropped_receive_full;
                                return;
                            }
                            ++out.stats.delivered;
                            out.stats.bytes_delivered += copy.size();
                            out.arrived.push_back(std::move(copy));
                            if (out.on_arrival) out.on_arrival();
                        });
    return true;
}

std::size_t Link::Endpoint::mtu() const { return link_.config_.mtu; }

bool Link::Endpoint::transmit(std::span<const std::uint8_t> frame) {
    return link_.send(*out_, frame);
}

std::optional<Frame> Link::Endpoint::receive() {
    if (in_->arrived.empty()) return std::nullopt;
    Frame frame = std::move(in_->arrived.front());
    in_->arrived.pop_front();
    return frame;
}

void Link::Endpoint::set_on_arrival(std::function<void()> callback) {
    in_->on_arrival = std::move(callback);
}

}  // namespace tcpstack::sim
