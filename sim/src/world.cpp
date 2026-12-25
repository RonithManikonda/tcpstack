#include "tcpstack/sim/world.hpp"

#include <string>

namespace tcpstack::sim {

void World::step() {
    if (steps_ >= step_budget_) {
        throw StepBudgetExceeded("sim::World: still busy after " + std::to_string(steps_) +
                                 " events, at " + to_string(now()) + " with " +
                                 std::to_string(events_.size()) + " pending (seed " +
                                 std::to_string(seed_) + ")");
    }
    ++steps_;
    events_.run_one();
}

void World::run_until_idle() {
    while (!events_.empty()) step();
}

void World::run_until(Instant deadline) {
    while (!events_.empty() && events_.next_time() <= deadline) step();
    clock_.advance_to(deadline);
}

bool World::run_until(const std::function<bool()>& done, Duration timeout) {
    const Instant deadline = now() + timeout;
    if (done()) return true;
    while (!events_.empty() && events_.next_time() <= deadline) {
        step();
        if (done()) return true;
    }
    clock_.advance_to(deadline);
    return done();
}

}  // namespace tcpstack::sim
