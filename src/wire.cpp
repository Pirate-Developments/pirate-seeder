// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.

#include "wire.h"

#include <algorithm>
#include <cstring>
#include <openssl/evp.h>
#include <stdexcept>

#include "varint.h"

namespace seeder {
namespace {

std::array<uint8_t, 32> Sha256(const uint8_t* data, size_t len) {
    std::array<uint8_t, 32> out{};
    unsigned int out_len = 0;
    EVP_Digest(data, len, out.data(), &out_len, EVP_sha256(), nullptr);
    return out;
}

void WritePortBE(ByteWriter& w, uint16_t port) {
    w.U8((port >> 8) & 0xFF);
    w.U8(port & 0xFF);
}

uint16_t ReadPortBE(ByteReader& r) {
    uint8_t hi = r.U8(), lo = r.U8();
    return (static_cast<uint16_t>(hi) << 8) | lo;
}

// Legacy (pre-addrv2) 16-byte address body. Addresses that can't be
// represented this way (Tor v3, I2P) serialize as the all-zero
// "unspecified" placeholder, matching TreasureChest's own
// CNetAddr::SerializeV1Array fallback for the same case.
void WriteAddrV1Raw(ByteWriter& w, const NetAddr& addr) {
    std::array<uint8_t, 16> raw{};
    if (addr.IsIPv4()) {
        static const uint8_t kV4Prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        std::memcpy(raw.data(), kV4Prefix, 12);
        struct in_addr a;
        addr.GetInAddr(&a);
        std::memcpy(raw.data() + 12, &a, 4);
    } else if (addr.IsIPv6()) {
        struct in6_addr a;
        addr.GetIn6Addr(&a);
        std::memcpy(raw.data(), &a, 16);
    }
    // else: leave all-zero (Tor/I2P/unroutable can't be expressed in v1).
    w.Raw(raw.data(), 16);
}

NetAddr ReadAddrV1Raw(ByteReader& r) {
    auto raw = r.Raw(16);
    static const uint8_t kV4Prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (std::equal(raw.begin(), raw.begin() + 12, kV4Prefix)) {
        struct in_addr a;
        std::memcpy(&a, raw.data() + 12, 4);
        return NetAddr(a);
    }
    struct in6_addr a6;
    std::memcpy(&a6, raw.data(), 16);
    return NetAddr(a6);
}

// Writes a CAddress in pre-BIP155 form: [time?] services(u64) addr(16) port(BE16).
void WriteCAddressV1(ByteWriter& w, const AddrEntry& e, bool with_time) {
    if (with_time) w.U32LE(e.time);
    w.U64LE(e.services);
    WriteAddrV1Raw(w, e.addr.Addr());
    WritePortBE(w, e.addr.GetPort());
}

AddrEntry ReadCAddressV1(ByteReader& r, bool with_time) {
    AddrEntry e;
    if (with_time) e.time = r.U32LE();
    e.services = r.U64LE();
    NetAddr addr = ReadAddrV1Raw(r);
    uint16_t port = ReadPortBE(r);
    e.addr = Service(addr, port);
    return e;
}

std::optional<Network> FromBip155NetworkId(uint8_t id) {
    switch (id) {
        case 1: return Network::IPv4;
        case 2: return Network::IPv6;
        case 4: return Network::Tor;
        case 5: return Network::I2P;
        default: return std::nullopt;  // TORV2(3), CJDNS(6), or unknown/future
    }
}

size_t Bip155ExpectedSize(Network net) {
    switch (net) {
        case Network::IPv4: return 4;
        case Network::IPv6: return 16;
        case Network::Tor: return 32;
        case Network::I2P: return 32;
        default: return 0;
    }
}

}  // namespace

std::array<uint8_t, 4> Checksum(const uint8_t* data, size_t len) {
    auto once = Sha256(data, len);
    auto twice = Sha256(once.data(), once.size());
    return {twice[0], twice[1], twice[2], twice[3]};
}

std::vector<uint8_t> BuildMessage(const std::array<uint8_t, 4>& magic, const std::string& command,
                                   const std::vector<uint8_t>& payload) {
    ByteWriter w;
    w.Raw(magic.data(), magic.size());
    std::array<char, kCommandSize> cmd{};
    std::memcpy(cmd.data(), command.data(), std::min(command.size(), kCommandSize));
    w.Raw(reinterpret_cast<const uint8_t*>(cmd.data()), kCommandSize);
    w.U32LE(static_cast<uint32_t>(payload.size()));
    auto sum = Checksum(payload.data(), payload.size());
    w.Raw(sum.data(), sum.size());
    w.Raw(payload);
    return w.bytes;
}

std::optional<ParsedMessage> TakeMessage(std::vector<uint8_t>& buf, const std::array<uint8_t, 4>& magic) {
    // Resynchronize on the magic bytes in case the stream is misaligned
    // (matches the original crawler's defensive re-sync behavior).
    auto it = std::search(buf.begin(), buf.end(), magic.begin(), magic.end());
    if (it == buf.end()) {
        // Keep at most kHeaderSize-1 trailing bytes - anything before that
        // can never be the start of a header we haven't seen yet.
        if (buf.size() > kHeaderSize) buf.erase(buf.begin(), buf.end() - (kHeaderSize - 1));
        return std::nullopt;
    }
    buf.erase(buf.begin(), it);
    if (buf.size() < kHeaderSize) return std::nullopt;

    ByteReader hr(buf.data(), kHeaderSize);
    hr.Raw(4);  // magic, already matched
    auto cmd_bytes = hr.Raw(kCommandSize);
    uint32_t size = hr.U32LE();
    auto checksum = hr.Raw(4);

    if (size > kMaxMessageSize) throw std::runtime_error("oversized message");
    if (buf.size() < kHeaderSize + size) return std::nullopt;

    std::string command(reinterpret_cast<const char*>(cmd_bytes.data()), cmd_bytes.size());
    auto nul = command.find('\0');
    if (nul != std::string::npos) command.resize(nul);

    std::vector<uint8_t> payload(buf.begin() + kHeaderSize, buf.begin() + kHeaderSize + size);
    auto expected = Checksum(payload.data(), payload.size());
    if (!std::equal(expected.begin(), expected.end(), checksum.begin()))
        throw std::runtime_error("checksum mismatch");

    buf.erase(buf.begin(), buf.begin() + kHeaderSize + size);
    return ParsedMessage{command, payload};
}

std::vector<uint8_t> BuildVersionPayload(const Service& you, uint64_t nonce, const std::string& user_agent) {
    ByteWriter w;
    w.I32LE(kProtocolVersion);
    w.U64LE(0);  // nLocalServices: we crawl, we don't serve blocks/txs
    w.I64LE(static_cast<int64_t>(time(nullptr)));

    AddrEntry you_entry{0, 0, you};
    WriteCAddressV1(w, you_entry, /*with_time=*/false);
    struct in_addr zero_addr{};
    AddrEntry me_entry{0, 0, Service(NetAddr(zero_addr), 0)};
    WriteCAddressV1(w, me_entry, /*with_time=*/false);

    w.U64LE(nonce);
    w.Str(user_agent);
    w.I32LE(0);   // start_height: we don't track the chain
    w.U8(0);      // fRelay = false: don't relay transactions to us
    return w.bytes;
}

VersionPayload ParseVersionPayload(const std::vector<uint8_t>& payload) {
    ByteReader r(payload);
    VersionPayload v;
    v.version = r.I32LE();
    v.services = r.U64LE();
    v.time = r.I64LE();
    ReadCAddressV1(r, /*with_time=*/false);  // addrMe, from the peer's point of view - unused
    if (r.Remaining() > 0) {
        ReadCAddressV1(r, /*with_time=*/false);  // addrFrom
        r.U64LE();                               // nonce
    }
    if (r.Remaining() > 0) v.subver = r.Str(kMaxSubverLength);
    if (r.Remaining() > 0) v.start_height = r.I32LE();
    // fRelay, if present, isn't needed by a crawler.
    return v;
}

std::vector<AddrEntry> ParseAddrPayload(const std::vector<uint8_t>& payload) {
    ByteReader r(payload);
    uint64_t count = r.CompactSize();
    std::vector<AddrEntry> out;
    out.reserve(std::min<uint64_t>(count, 1000));
    for (uint64_t i = 0; i < count; i++) out.push_back(ReadCAddressV1(r, /*with_time=*/true));
    return out;
}

std::vector<AddrEntry> ParseAddrV2Payload(const std::vector<uint8_t>& payload) {
    ByteReader r(payload);
    uint64_t count = r.CompactSize();
    std::vector<AddrEntry> out;
    out.reserve(std::min<uint64_t>(count, 1000));
    for (uint64_t i = 0; i < count; i++) {
        AddrEntry e;
        e.time = r.U32LE();
        e.services = r.CompactSize();
        uint8_t net_id = r.U8();
        uint64_t addr_len = r.CompactSize();
        if (addr_len > 512) throw std::runtime_error("addrv2 address too long");
        auto raw = r.Raw(addr_len);
        uint16_t port = ReadPortBE(r);

        auto net = FromBip155NetworkId(net_id);
        if (!net || Bip155ExpectedSize(*net) != raw.size())
            continue;  // unsupported/malformed network id - skip, don't abort the message
        e.addr = Service(NetAddr(*net, std::move(raw)), port);
        out.push_back(std::move(e));
    }
    return out;
}

}  // namespace seeder
