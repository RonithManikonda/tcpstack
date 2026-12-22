// Discrete-event queue for the simulator: callbacks scheduled at Instants on a
// sim::Clock, run earliest first.
//
// Determinism is the point. Events at the same Instant run in the order they
// were scheduled (FIFO), never in an order that depends on addresses, hashing
// or the standard library. Each event gets a sequence number when it is
// scheduled, and the queue is ordered on (time, sequence). Together with one
// seeded RNG this makes a whole simulated run a pure function of its seed.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <utility>

#include "tcpstack/sim/clock.hpp"
#include "tcpstack/time.hpp"

namespace tcpstack::sim {

// Names a scheduled event so it can be cancelled. Stays unique for the life of
// the queue, so cancelling an event that already ran (or was already
// cancelled) is a harmless no-op rather than cancelling some later event.
class EventId {
public:
    constexpr EventId() = default;
    constexpr bool operator==(const EventId&) const = default;

private:
    friend class EventQueue;
    constexpr EventId(Instant at, std::uint64_t sequence) : at_(at), sequence_(sequence) {}

    Instant at_{};
    std::uint64_t sequence_ = 0;  // 0 never names an event.
};

class EventQueue {
public:
    using Callback = std::function<void()>;

    // Bounded like everything else: a simulation that schedules without limit
    // (a retransmit loop that never backs off, say) fails at `limit` instead of
    // eating memory.
    static constexpr std::size_t kDefaultLimit = 1 << 20;

    explicit EventQueue(Clock& clock, std::size_t limit = kDefaultLimit)
        : clock_(clock), limit_(limit) {}

    EventQueue(const EventQueue&) = delete;
    EventQueue& operator=(const EventQueue&) = delete;

    // Throws std::logic_error for a time before clock.now(), and
    // std::length_error when `limit` events are already pending. Both are bugs
    // in the simulation, not conditions it should handle.
    EventId schedule_at(Instant at, Callback callback);
    EventId schedule_in(Duration delay, Callback callback);

    // True if the event was pending and is now removed.
    bool cancel(EventId id);

    bool empty() const { return events_.empty(); }
    std::size_t size() const { return events_.size(); }
    std::size_t limit() const { return limit_; }
    const Clock& clock() const { return clock_; }

    // The time of the earliest pending event. Only meaningful if !empty().
    Instant next_time() const;

    // Advances the clock to the earliest event and runs it. The event is taken
    // off the queue before it runs, so it may schedule or cancel others,
    // including ones at the current Instant: those run after every event that
    // was already scheduled for it. Returns false if there was nothing to run.
    bool run_one();

    // Runs every event due at or before `deadline`, including ones scheduled
    // while doing so, then leaves the clock at `deadline`. Returns how many
    // events ran. A deadline in the past throws, like Clock::advance_to.
    std::size_t run_until(Instant deadline);

private:
    using Key = std::pair<Instant, std::uint64_t>;

    Clock& clock_;
    std::size_t limit_;
    std::uint64_t next_sequence_ = 1;
    // An ordered map rather than a priority queue: it keeps (time, sequence)
    // order and also allows cancelling by key in O(log n).
    std::map<Key, Callback> events_;
};

}  // namespace tcpstack::sim
