// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// Minimal I2P SAM v3 client, used to crawl .b32.i2p peers through
// TreasureChest's embedded i2pd (or any other local I2P router exposing a
// SAM bridge - default 127.0.0.1:7656, matching lightwalletd's own
// -i2p-sam-addr default and PIRATE.conf's -i2psam).
//
// SAM sessions are stateful and tied to a control connection: SESSION CREATE
// registers a session ID on one socket, and any later socket can open an
// outbound stream against that ID with STREAM CONNECT. This client keeps one
// long-lived session (created once, blocking, at startup) and opens a new
// blocking socket per outbound stream, since establishing an I2P stream
// involves real I2P-network tunnel-building latency (frequently seconds) -
// that's why I2P dials run on their own small worker pool rather than in the
// main libevent loop used for direct/SOCKS5 connections.

#pragma once

#include <optional>
#include <string>

#include "netaddr.h"

namespace seeder {

class SamSession {
public:
    // Connects to the SAM bridge at `sam_addr` and creates a transient
    // STREAM-style session. Returns nullopt on any failure (bridge
    // unreachable, handshake rejected, etc.) - callers should treat that as
    // "I2P crawling unavailable" rather than a fatal error.
    static std::optional<SamSession> Create(const Service& sam_addr, int timeout_ms = 10000);

    ~SamSession();
    SamSession(const SamSession&) = delete;
    SamSession& operator=(const SamSession&) = delete;
    SamSession(SamSession&& other) noexcept;
    SamSession& operator=(SamSession&& other) noexcept;

    // Opens a new blocking, connected socket to `dest` (a .b32.i2p address,
    // or a full base64 I2P destination) through this session. On success the
    // returned socket is a raw bidirectional stream to the peer - write/read
    // the normal P2P wire protocol on it directly. Blocks up to `timeout_ms`.
    std::optional<Socket> Connect(const std::string& dest, int timeout_ms = 60000) const;

    bool Valid() const { return m_control.Valid(); }

private:
    SamSession(Service sam_addr, std::string session_id, Socket control)
        : m_sam_addr(sam_addr), m_session_id(std::move(session_id)), m_control(std::move(control)) {}

    Service m_sam_addr;
    std::string m_session_id;
    Socket m_control;  // kept open only to keep the session alive
};

}  // namespace seeder
