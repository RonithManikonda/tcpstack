#include "tcpstack/time.hpp"

#include <cstdint>
#include <cstdio>
#include <ostream>

namespace tcpstack {

std::string to_string(Duration d) {
    const std::int64_t ns = d.count();
    // Work on the magnitude as unsigned so that the most negative value, whose
    // negation does not fit in int64_t, still prints correctly.
    const std::uint64_t magnitude =
        ns < 0 ? std::uint64_t{0} - static_cast<std::uint64_t>(ns) : static_cast<std::uint64_t>(ns);
    char text[32];
    std::snprintf(text, sizeof text, "%s%llu.%09llus", ns < 0 ? "-" : "",
                  static_cast<unsigned long long>(magnitude / 1'000'000'000),
                  static_cast<unsigned long long>(magnitude % 1'000'000'000));
    return text;
}

std::string to_string(Instant t) { return to_string(t.since_epoch()); }

std::ostream& operator<<(std::ostream& os, Instant t) { return os << to_string(t); }

}  // namespace tcpstack
