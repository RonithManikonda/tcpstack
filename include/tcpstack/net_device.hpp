// Where Ethernet frames enter and leave. The stack never talks to hardware: its
// driver moves frames between a NetDevice and the core. The simulator's links
// and, later, the Linux TAP device are the two implementations.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "tcpstack/ethernet.hpp"

namespace tcpstack {

// A whole Ethernet frame: header and payload, no preamble or frame check
// sequence (see ethernet.hpp).
using Frame = std::vector<std::uint8_t>;

class NetDevice {
public:
    // The usual Ethernet MTU.
    static constexpr std::size_t kDefaultMtu = 1500;

    virtual ~NetDevice() = default;

    // The largest payload a frame may carry, i.e. the largest IP packet. The
    // largest whole frame is mtu() + EthernetHeader::kSize.
    virtual std::size_t mtu() const = 0;

    // Hands a frame over for sending. Like a real interface, a device is free
    // to drop: false means it did (too long, too short, or the transmit queue
    // is full) and nothing was sent. The device keeps its own copy, so the
    // caller's buffer can be reused at once.
    virtual bool transmit(std::span<const std::uint8_t> frame) = 0;

    // The next frame that has arrived, oldest first, or nullopt if none has.
    virtual std::optional<Frame> receive() = 0;

protected:
    NetDevice() = default;
    NetDevice(const NetDevice&) = default;
    NetDevice& operator=(const NetDevice&) = default;
};

}  // namespace tcpstack
