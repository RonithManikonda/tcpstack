#include "tcpstack/sim/stack_host.hpp"

#include <algorithm>

namespace tcpstack::sim {
namespace {

StackConfig with_mtu(StackConfig config, std::size_t mtu) {
    config.mtu = mtu;
    return config;
}

}  // namespace

StackHost::StackHost(World& world, Link::Endpoint& end, StackConfig config)
    : world_(world), end_(end), stack_(with_mtu(config, end.mtu())) {
    end_.set_on_arrival([this] {
        while (const auto frame = end_.receive()) stack_.receive(*frame, world_.now());
        pump();
    });
}

void StackHost::pump() {
    // A frame the link refuses is lost, as on a real interface.
    while (const auto frame = stack_.next_frame()) end_.transmit(*frame);

    const auto deadline = stack_.next_deadline();
    if (deadline == timer_at_) return;
    if (timer_at_) world_.events().cancel(timer_);
    timer_at_ = deadline;
    if (deadline) {
        // One that has already passed is due now; the queue refuses the past.
        timer_ = world_.events().schedule_at(std::max(*deadline, world_.now()),
                                             [this] { on_timer(); });
    }
}

void StackHost::on_timer() {
    timer_at_.reset();
    stack_.poll(world_.now());
    pump();
}

}  // namespace tcpstack::sim
