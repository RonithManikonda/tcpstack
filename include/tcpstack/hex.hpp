// Packet bytes to text and back, for tests, logs and error messages.
#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tcpstack {

// Classic dump, 16 bytes a line: offset, hex, then printable ASCII ('.' for the
// rest). The layout matches `hexdump -C` without its closing offset line or its
// '*' for repeated lines. Empty input gives an empty string.
std::string hex_dump(std::span<const std::uint8_t> bytes);

// Parses hex digits such as "45 00 00 3c" or "4500003c". Whitespace may separate
// bytes but not the two digits of one byte. Returns nullopt on anything else, so
// a typo in a test packet can't silently turn into a different packet.
std::optional<std::vector<std::uint8_t>> parse_hex(std::string_view text);

}  // namespace tcpstack
