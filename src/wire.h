// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// Pirate Chain P2P wire protocol: message framing, the version/verack/
// sendaddrv2/getaddr/addr/addrv2 messages this crawler needs, and the
// network constants (magic bytes, ports, protocol version) copied from
// TreasureChest's src/chainparams.cpp and src/version.h. Update these
// together with TreasureChest if either ever changes.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "netaddr.h"

namespace seeder {

enum class ChainNet { Main, Test };

struct ChainParams {
    std::array<uint8_t, 4> magic;
    uint16_t default_port;
};

// Pirate is built on Komodo's asset-chain framework: chainparams.cpp's
// static CMainParams/CTestNetParams pchMessageStart/nDefaultPort values
// (what this used to hardcode) are NOT what actually ends up on the wire.
// For any non-KMD chain, komodo_utils.cpp's komodo_port() hashes the chain's
// fixed name/supply/params into a P2P port and ASSETCHAINS_MAGIC at startup,
// and chainparams.cpp then overwrites pchMessageStart from that computed
// magic (see the `if (!chainName.isKMD())` block). pirated prints the
// result once on startup:
//   >>>>>>>>>> PIRATE: p2p.<port> rpc.<port> magic.<hex> ...
// Mainnet's values below came from that exact line on a real running node
// (2026-08-10) and decompose as pchMessageStart[i] = (magic >> 8*i) & 0xff:
// magic 0x17b6e058 -> bytes {0x58, 0xe0, 0xb6, 0x17}. Since none of the
// hashed inputs are configurable, this should be identical on every real
// Pirate mainnet node - not specific to the node it was read from.
//
// Testnet's equivalent hasn't been confirmed the same way and is left as
// the (very likely also wrong, same reasoning) static default until it is -
// grep a testnet pirated's own startup log for the same ">>>>>>>>>>" line
// before trusting it.
inline ChainParams GetChainParams(ChainNet net) {
    switch (net) {
        case ChainNet::Main: return {{0x58, 0xe0, 0xb6, 0x17}, 45452};
        case ChainNet::Test: return {{0x5a, 0x1f, 0x7e, 0x62}, 17770};  // UNVERIFIED, see above
    }
    return {{0, 0, 0, 0}, 0};
}

// src/version.h
inline constexpr int32_t kProtocolVersion = 170014;
inline constexpr int32_t kMinPeerProtocolVersion = 170013;
// src/protocol.h: CAddress::nServices bit for a full node.
inline constexpr uint64_t kNodeNetwork = 1;
// A message's payload is bounded generously above any legitimate
// version/verack/sendaddrv2/getaddr/addr/addrv2 reply, protecting against a
// peer that lies about a message's size to force a large allocation.
inline constexpr uint32_t kMaxMessageSize = 4 * 1024 * 1024;
// Matches Bitcoin Core's MAX_SUBVERSION_LENGTH - a peer's user-agent string
// has no legitimate reason to be long, and without a cap here a peer could
// otherwise burn up to the full kMaxMessageSize on this one field.
inline constexpr uint64_t kMaxSubverLength = 256;

constexpr size_t kCommandSize = 12;
constexpr size_t kHeaderSize = 4 + kCommandSize + 4 + 4;

struct MessageHeader {
    std::array<uint8_t, 4> magic{};
    std::string command;
    uint32_t payload_size = 0;
    std::array<uint8_t, 4> checksum{};
};

// Returns the first 4 bytes of SHA256(SHA256(data)) - the standard Bitcoin-
// family message checksum.
std::array<uint8_t, 4> Checksum(const uint8_t* data, size_t len);

// Frames `payload` behind a header for `command`, ready to write to the wire.
std::vector<uint8_t> BuildMessage(const std::array<uint8_t, 4>& magic, const std::string& command,
                                   const std::vector<uint8_t>& payload = {});

// Attempts to parse one full message out of the front of `buf`. Returns the
// header and payload and erases the consumed bytes from `buf` on success;
// returns nullopt if `buf` doesn't yet contain a full message (caller should
// wait for more data). Throws std::runtime_error on a malformed/oversized
// message - the caller should treat that as ban-worthy peer behavior.
struct ParsedMessage {
    std::string command;
    std::vector<uint8_t> payload;
};
std::optional<ParsedMessage> TakeMessage(std::vector<uint8_t>& buf, const std::array<uint8_t, 4>& magic);

struct VersionPayload {
    int32_t version = 0;
    uint64_t services = 0;
    int64_t time = 0;
    std::string subver;
    int32_t start_height = 0;
};

// Builds our outbound "version" message payload (addrYou/addrMe are always
// legacy/v1-shaped here, matching TreasureChest's own CNode::PushVersion -
// the version message predates any addrv2 negotiation).
std::vector<uint8_t> BuildVersionPayload(const Service& you, uint64_t nonce, const std::string& user_agent);

// Parses an incoming "version" payload. Throws std::out_of_range if it's
// too short to contain the mandatory fields.
VersionPayload ParseVersionPayload(const std::vector<uint8_t>& payload);

struct AddrEntry {
    uint32_t time = 0;
    uint64_t services = 0;
    Service addr;
};

// Parses a legacy "addr" payload (fixed 16-byte IPv4/IPv6 addresses only).
std::vector<AddrEntry> ParseAddrPayload(const std::vector<uint8_t>& payload);

// Parses an "addrv2" (BIP155) payload. Entries for network ids this crawler
// doesn't support connecting to (TORV2, CJDNS, or anything unrecognized) are
// silently skipped rather than aborting the whole message, same as
// TreasureChest's own parser does for forward-compatibility.
std::vector<AddrEntry> ParseAddrV2Payload(const std::vector<uint8_t>& payload);

}  // namespace seeder
