#include "tcpstack/sim/link.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace tcpstack::sim {

namespace {

// Ethernet's minimum frame without the frame check sequence. Shorter frames are
// padded by the sender's hardware, so they take this long on the wire anyway.
constexpr std::size_t kMinWireFrame = 60;

void validate(const Impairments& impairments) {
    for (const double p : {impairments.loss, impairments.duplicate, impairments.reorder,
                           impairments.corrupt}) {
        // Written so that NaN fails too.
        if (!(p >= 0 && p <= 1)) {
            throw std::invalid_argument("sim::Link: impairment probability outside [0, 1]");
        }
    }
    if (impairments.reorder > 0 && impairments.reorder_delay <= Duration::zero()) {
        throw std::invalid_argument("sim::Link: reordering needs a positive reorder_delay");
    }
}

bool impaired(const Impairments& impairments) {
    return impairments.loss > 0 || impairments.duplicate > 0 || impairments.reorder > 0 ||
           impairments.corrupt > 0;
}

}  // namespace

Link::Link(EventQueue& events, const LinkConfig& config, Rng& rng) : Link(events, config, &rng) {}

Link::Link(EventQueue& events, const LinkConfig& config) : Link(events, config, nullptr) {}

Link::Link(EventQueue& events, const LinkConfig& config, Rng* rng)
    : events_(events),
      config_(config),
      rng_(rng),
      a_(*this, a_to_b_, b_to_a_),
      b_(*this, b_to_a_, a_to_b_) {
    validate(config.a_to_b);
    validate(config.b_to_a);
    if (rng == nullptr && (impaired(config.a_to_b) || impaired(config.b_to_a))) {
        throw std::invalid_argument("sim::Link: an impaired link needs an Rng");
    }
    a_to_b_.impairments = config.a_to_b;
    b_to_a_.impairments = config.b_to_a;
}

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

    if (happens(out.impairments.loss)) {
        ++out.stats.lost;
        return true;
    }
    const Instant on_time = finished + config_.latency;
    const bool duplicate = happens(out.impairments.duplicate);
    deliver(out, Frame(frame.begin(), frame.end()), on_time);
    if (duplicate) {
        ++out.stats.duplicated;
        deliver(out, Frame(frame.begin(), frame.end()), on_time);
    }
    return true;
}

bool Link::happens(double probability) { return probability > 0 && chance(*rng_, probability); }

void Link::deliver(Direction& out, Frame frame, Instant on_time) {
    if (happens(out.impairments.corrupt)) {
        ++out.stats.corrupted;
        const std::uint64_t bit = below(*rng_, 8 * static_cast<std::uint64_t>(frame.size()));
        frame[static_cast<std::size_t>(bit / 8)] ^= static_cast<std::uint8_t>(0x80u >> (bit % 8));
    }
    Instant arrival = on_time;
    if (happens(out.impairments.reorder)) {
        ++out.stats.delayed;
        const auto longest = static_cast<std::uint64_t>(out.impairments.reorder_delay.count());
        arrival += Duration(static_cast<Duration::rep>(1 + below(*rng_, longest)));
    }

    events_.schedule_at(arrival, [this, &out, frame = std::move(frame)]() mutable {
        if (out.arrived.size() >= config_.receive_limit) {
            ++out.stats.dropped_receive_full;
            return;
        }
        ++out.stats.delivered;
        out.stats.bytes_delivered += frame.size();
        if (const auto& tap = receiver(out).tap_) tap(events_.clock().now(), frame);
        out.arrived.push_back(std::move(frame));
        if (out.on_arrival) out.on_arrival();
    });
}

std::size_t Link::Endpoint::mtu() const { return link_.config_.mtu; }

bool Link::Endpoint::transmit(std::span<const std::uint8_t> frame) {
    if (!link_.send(*out_, frame)) return false;
    if (tap_) tap_(link_.events_.clock().now(), frame);
    return true;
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
