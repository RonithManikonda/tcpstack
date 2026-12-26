// Plugs a Stack into one end of a simulated link and drives it: arriving frames
// go in, frames it wants to send go out, and poll() runs when its deadline comes.
//
//     World world(seed);
//     Link& link = world.add_link();
//     StackHost a(world, link.a(), config_a), b(world, link.b(), config_b);
//     a.stack().send_ipv4(...);
//     a.pump();
//     world.run_for(1s);
#pragma once

#include <optional>

#include "tcpstack/sim/world.hpp"
#include "tcpstack/stack.hpp"

namespace tcpstack::sim {

class StackHost {
public:
    // The link's MTU replaces the one in `config`. The host must outlive the
    // World's run: events point at it.
    StackHost(World& world, Link::Endpoint& end, StackConfig config);
    StackHost(const StackHost&) = delete;
    StackHost& operator=(const StackHost&) = delete;

    Stack& stack() { return stack_; }

    // Sends what the stack has queued and sets the timer for its next deadline.
    // Call it after using stack() directly; events do it themselves.
    void pump();

private:
    void on_timer();

    World& world_;
    Link::Endpoint& end_;
    Stack stack_;
    std::optional<Instant> timer_at_;
    EventId timer_;
};

}  // namespace tcpstack::sim
