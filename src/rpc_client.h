// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// A tiny JSON-RPC client for pirated's own HTTP RPC (Basic Auth, standard
// Bitcoin-family request/reply shape), used only to call `getnetworkinfo`.
// That call reports the actual I2P SAM and Tor SOCKS proxy addresses
// pirated ended up using - the authoritative answer, since pirated may have
// reassigned either port at startup if the one it was told to use was
// already taken (its own RPC help text says so explicitly for -i2psam).
// Reading PIRATE.conf's static -i2psam/-onion values instead, as this
// seeder used to, can't see that reassignment.

#pragma once

#include <optional>
#include <string>

#include "netaddr.h"

namespace seeder {

struct RpcCredentials {
    Service addr;  // pirated's RPC endpoint, typically 127.0.0.1:<rpcport>
    std::string user;
    std::string password;
};

struct NetworkInfo {
    std::optional<Service> i2p_proxy;
    std::optional<Service> onion_proxy;
};

// Calls getnetworkinfo and extracts the i2p/onion proxy addresses from its
// `networks` array. Returns nullopt on any connection, auth, HTTP, or JSON
// failure - pirated being unreachable (not yet started, wrong credentials,
// RPC disabled) is an expected, non-fatal condition for the caller to retry
// later, not something to throw over.
std::optional<NetworkInfo> QueryNetworkInfo(const RpcCredentials& creds, int timeout_ms);

}  // namespace seeder
