#include "tcpstack/sim/event_queue.hpp"

#include <stdexcept>
#include <string>

namespace tcpstack::sim {

EventId EventQueue::schedule_at(Instant at, Callback callback) {
    if (at < clock_.now()) {
        throw std::logic_error("event scheduled at " + to_string(at) + ", before now " +
                               to_string(clock_.now()));
    }
    if (events_.size() >= limit_) {
        throw std::length_error("sim::EventQueue is full (" + std::to_string(limit_) +
                                " pending events)");
    }
    const std::uint64_t sequence = next_sequence_++;
    events_.emplace(Key{at, sequence}, std::move(callback));
    return EventId(at, sequence);
}

EventId EventQueue::schedule_in(Duration delay, Callback callback) {
    if (delay < Duration::zero()) {
        throw std::logic_error("event scheduled with a negative delay " + to_string(delay));
    }
    return schedule_at(clock_.now() + delay, std::move(callback));
}

bool EventQueue::cancel(EventId id) { return events_.erase(Key{id.at_, id.sequence_}) == 1; }

Instant EventQueue::next_time() const { return events_.begin()->first.first; }

bool EventQueue::run_one() {
    if (events_.empty()) return false;
    auto node = events_.extract(events_.begin());
    clock_.advance_to(node.key().first);
    // Run from the extracted node: the callback may schedule or cancel freely
    // without invalidating anything we still hold.
    node.mapped()();
    return true;
}

std::size_t EventQueue::run_until(Instant deadline) {
    if (deadline < clock_.now()) {
        throw std::logic_error("run_until " + to_string(deadline) + ", before now " +
                               to_string(clock_.now()));
    }
    std::size_t ran = 0;
    while (!events_.empty() && next_time() <= deadline) {
        run_one();
        ++ran;
    }
    clock_.advance_to(deadline);
    return ran;
}

}  // namespace tcpstack::sim
