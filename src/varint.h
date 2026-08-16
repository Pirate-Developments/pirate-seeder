// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// Bitcoin/Zcash-style CompactSize varint and little-endian integer helpers,
// shared by the P2P wire protocol (wire.cpp) and the address database's own
// on-disk format (addrdb.cpp).

#pragma once

#include <cstdint>
#include <cstring>
#include <optional>
#include <stdexcept>
#include <vector>

namespace seeder {

class ByteWriter {
public:
    std::vector<uint8_t> bytes;

    void U8(uint8_t v) { bytes.push_back(v); }
    void U16LE(uint16_t v) { bytes.push_back(v & 0xFF); bytes.push_back((v >> 8) & 0xFF); }
    void U32LE(uint32_t v) { for (int i = 0; i < 4; i++) bytes.push_back((v >> (8 * i)) & 0xFF); }
    void U64LE(uint64_t v) { for (int i = 0; i < 8; i++) bytes.push_back((v >> (8 * i)) & 0xFF); }
    void I32LE(int32_t v) { U32LE(static_cast<uint32_t>(v)); }
    void I64LE(int64_t v) { U64LE(static_cast<uint64_t>(v)); }

    void CompactSize(uint64_t v) {
        if (v < 0xFD) {
            U8(static_cast<uint8_t>(v));
        } else if (v <= 0xFFFF) {
            U8(0xFD);
            U16LE(static_cast<uint16_t>(v));
        } else if (v <= 0xFFFFFFFF) {
            U8(0xFE);
            U32LE(static_cast<uint32_t>(v));
        } else {
            U8(0xFF);
            U64LE(v);
        }
    }

    void Raw(const std::vector<uint8_t>& data) { bytes.insert(bytes.end(), data.begin(), data.end()); }
    void Raw(const uint8_t* data, size_t len) { bytes.insert(bytes.end(), data, data + len); }
    void Str(const std::string& s) {
        CompactSize(s.size());
        bytes.insert(bytes.end(), s.begin(), s.end());
    }
};

// Bounds-checked reader over a byte buffer; every accessor throws
// std::out_of_range on underflow instead of reading past the end, since this
// is the parser for data received from untrusted peers on the network.
class ByteReader {
public:
    ByteReader(const uint8_t* data, size_t len) : m_data(data), m_len(len) {}
    explicit ByteReader(const std::vector<uint8_t>& v) : m_data(v.data()), m_len(v.size()) {}

    size_t Remaining() const { return m_len - m_pos; }

    void Need(size_t n) const {
        // Written as `n > m_len - m_pos` rather than `m_pos + n > m_len`:
        // the latter lets an attacker-controlled `n` close to SIZE_MAX wrap
        // `m_pos + n` back down to a small value, bypassing the check
        // entirely. `m_len - m_pos` can't underflow (m_pos <= m_len is
        // maintained by every accessor), so this form is safe for any `n`.
        if (n > m_len - m_pos) throw std::out_of_range("ByteReader: underflow");
    }

    uint8_t U8() { Need(1); return m_data[m_pos++]; }
    uint16_t U16LE() { Need(2); uint16_t v = m_data[m_pos] | (m_data[m_pos + 1] << 8); m_pos += 2; return v; }
    uint32_t U32LE() {
        Need(4);
        uint32_t v = static_cast<uint32_t>(m_data[m_pos]) | (static_cast<uint32_t>(m_data[m_pos + 1]) << 8) |
                     (static_cast<uint32_t>(m_data[m_pos + 2]) << 16) | (static_cast<uint32_t>(m_data[m_pos + 3]) << 24);
        m_pos += 4;
        return v;
    }
    uint64_t U64LE() {
        uint64_t lo = U32LE();
        uint64_t hi = U32LE();
        return lo | (hi << 32);
    }
    int32_t I32LE() { return static_cast<int32_t>(U32LE()); }
    int64_t I64LE() { return static_cast<int64_t>(U64LE()); }

    uint64_t CompactSize() {
        uint8_t first = U8();
        if (first < 0xFD) return first;
        if (first == 0xFD) return U16LE();
        if (first == 0xFE) return U32LE();
        return U64LE();
    }

    std::vector<uint8_t> Raw(size_t n) {
        Need(n);
        std::vector<uint8_t> out(m_data + m_pos, m_data + m_pos + n);
        m_pos += n;
        return out;
    }

    // `max_len` bounds bytes actually copied out, same as Raw(n)'s callers
    // are expected to pre-check `n` themselves - Need(len) alone only rules
    // out reading past the buffer, not an attacker declaring a technically
    // in-buffer-sized-but-absurd length (e.g. claiming the rest of a 4MB
    // message payload is one field) to force a large allocation/copy.
    std::string Str(uint64_t max_len = UINT64_MAX) {
        uint64_t len = CompactSize();
        if (len > max_len) throw std::out_of_range("ByteReader: string exceeds max_len");
        Need(len);
        std::string s(reinterpret_cast<const char*>(m_data + m_pos), len);
        m_pos += len;
        return s;
    }

private:
    const uint8_t* m_data;
    size_t m_len;
    size_t m_pos = 0;
};

}  // namespace seeder
