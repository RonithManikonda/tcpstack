// Bounds-checked big-endian access to packet bytes.
//
// Packets come from the network, so any length in them can be a lie. Reader and
// Writer never touch memory outside the span they were given. The first access
// that doesn't fit fails the whole object, and it stays failed. A parser can
// therefore read every field in a row and check ok() once at the end:
//
//     Reader in(frame);
//     const auto type = in.u16();
//     const auto body = in.bytes(in.u16());
//     if (!in.ok()) return std::nullopt;
//
// Neither class owns its buffer, which has to outlive it and any span it returned.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace tcpstack {

class Reader {
public:
    constexpr explicit Reader(std::span<const std::uint8_t> data) : rest_(data) {}

    // Integers come back in host order. After a failure they are all 0.
    constexpr std::uint8_t u8() { return static_cast<std::uint8_t>(read_be(1)); }
    constexpr std::uint16_t u16() { return static_cast<std::uint16_t>(read_be(2)); }
    constexpr std::uint32_t u32() { return read_be(4); }

    // A view of the next n bytes, or an empty one if fewer than n are left.
    constexpr std::span<const std::uint8_t> bytes(std::size_t n) {
        if (n > rest_.size()) {
            fail();
            return {};
        }
        const auto taken = rest_.first(n);
        rest_ = rest_.subspan(n);
        return taken;
    }

    constexpr void skip(std::size_t n) { bytes(n); }

    // Everything not read yet; doesn't consume it.
    constexpr std::span<const std::uint8_t> rest() const { return rest_; }
    constexpr std::size_t remaining() const { return rest_.size(); }

    constexpr bool ok() const { return ok_; }

    // For parsers that find a bad value rather than a short buffer.
    constexpr void fail() {
        ok_ = false;
        // With nothing left, later reads fail by themselves and a loop on
        // remaining() ends.
        rest_ = {};
    }

private:
    constexpr std::uint32_t read_be(std::size_t n) {
        std::uint32_t value = 0;
        for (const std::uint8_t b : bytes(n)) value = value << 8 | b;
        return value;
    }

    std::span<const std::uint8_t> rest_;
    bool ok_ = true;
};

class Writer {
public:
    constexpr explicit Writer(std::span<std::uint8_t> buffer) : buffer_(buffer) {}

    constexpr void u8(std::uint8_t value) { store_be(claim(1), value); }
    constexpr void u16(std::uint16_t value) { store_be(claim(2), value); }
    constexpr void u32(std::uint32_t value) { store_be(claim(4), value); }

    // `data` must not overlap the output buffer.
    constexpr void bytes(std::span<const std::uint8_t> data) {
        const auto out = claim(data.size());
        std::copy_n(data.begin(), out.size(), out.begin());
    }

    constexpr void zeros(std::size_t n) { std::ranges::fill(claim(n), std::uint8_t{0}); }

    // Overwrites two bytes that were already written. Lengths and checksums sit
    // in the header but are only known once what follows them is in place.
    constexpr void patch_u16(std::size_t offset, std::uint16_t value) {
        if (!ok_ || offset > size_ || size_ - offset < 2) {
            ok_ = false;
            return;
        }
        store_be(buffer_.subspan(offset, 2), value);
    }

    // Bytes written so far. Empty after a failure, so a packet that didn't fit
    // can't be sent half finished.
    constexpr std::span<const std::uint8_t> written() const {
        return ok_ ? buffer_.first(size_) : buffer_.first(0);
    }
    constexpr std::size_t size() const { return written().size(); }
    constexpr std::size_t remaining() const { return ok_ ? buffer_.size() - size_ : 0; }

    constexpr bool ok() const { return ok_; }

private:
    // The next n bytes of the buffer, or an empty span if they don't fit.
    constexpr std::span<std::uint8_t> claim(std::size_t n) {
        if (n > remaining()) ok_ = false;
        if (!ok_) return {};
        const auto out = buffer_.subspan(size_, n);
        size_ += n;
        return out;
    }

    static constexpr void store_be(std::span<std::uint8_t> out, std::uint32_t value) {
        for (std::size_t i = out.size(); i > 0; --i) {
            out[i - 1] = static_cast<std::uint8_t>(value & 0xff);
            value >>= 8;
        }
    }

    std::span<std::uint8_t> buffer_;
    std::size_t size_ = 0;
    bool ok_ = true;
};

}  // namespace tcpstack
