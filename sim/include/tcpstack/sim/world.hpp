// One simulated run: the clock, the event queue, the random generator and the
// links that share them, made from a single seed.
//
//     World world(seed);
//     Link& link = world.add_link(config);
//     ... attach something to link.a() and link.b() ...
//     bool ok = world.run_until([&] { return finished; }, 30s);
//
// Everything random must draw from rng() and everything timed must go through
// events(). Then the seed and the code decide the whole run, down to the time of
// every frame.
#pragma once

#include <cstdint>
#include <deque>
#include <functional>
#include <stdexcept>

#include "tcpstack/sim/clock.hpp"
#include "tcpstack/sim/event_queue.hpp"
#include "tcpstack/sim/link.hpp"
#include "tcpstack/sim/random.hpp"
#include "tcpstack/time.hpp"

namespace tcpstack::sim {

// The run used up its step budget. what() names the seed and the simulated time.
class StepBudgetExceeded : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class World {
public:
    static constexpr std::uint64_t kDefaultStepBudget = 1'000'000;

    // `step_budget` is how many events may run over the World's whole life. Two
    // hosts that answer each other forever, or a timer that rearms itself for the
    // current instant, would otherwise hang the test: in the second case no
    // deadline helps, because simulated time stands still. A limit on real time
    // would catch both, but at a different event on every machine.
    explicit World(std::uint64_t seed, std::uint64_t step_budget = kDefaultStepBudget)
        : seed_(seed), step_budget_(step_budget), rng_(seed) {}

    std::uint64_t seed() const { return seed_; }
    Instant now() const { return clock_.now(); }
    // Events run so far.
    std::uint64_t steps() const { return steps_; }

    EventQueue& events() { return events_; }
    Rng& rng() { return rng_; }

    // The World owns the link, and the reference stays valid as long as the World
    // does. Throws std::invalid_argument for a bad config, like Link.
    Link& add_link(const LinkConfig& config = {}) {
        return links_.emplace_back(events_, config, rng_);
    }

    // All of these throw StepBudgetExceeded instead of running an event past the
    // budget. Whatever an event throws passes through.

    // Runs until no events are left. The clock stays at the last one. Something
    // with a periodic timer never goes idle, so give it a deadline instead.
    void run_until_idle();

    // Runs every event due at or before `deadline` and leaves the clock there. A
    // deadline in the past throws std::logic_error.
    void run_until(Instant deadline);
    void run_for(Duration duration) { run_until(now() + duration); }

    // Runs until `done` returns true, and stops right after the event that made it
    // so. `done` is called before the first event and after each one. If it is
    // still false when `timeout` has passed, it gets a last look with the clock at
    // the deadline, and that is the result.
    bool run_until(const std::function<bool()>& done, Duration timeout);

private:
    // Runs the earliest event, which must exist.
    void step();

    std::uint64_t seed_;
    std::uint64_t step_budget_;
    std::uint64_t steps_ = 0;
    Clock clock_;
    EventQueue events_{clock_};
    Rng rng_;
    // A deque because Links can't move, and growing it leaves them in place.
    std::deque<Link> links_;
};

}  // namespace tcpstack::sim
