// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// Event-driven P2P crawler: connects to a peer, does the version/verack
// handshake, asks for its address book (sendaddrv2 + getaddr), and reports
// what it learns back to an AddrDb. Replaces bitcoin-seeder's
// one-blocking-thread-per-peer design with libevent bufferevents, so one
// thread can have many crawls in flight at once.
//
// Direct IPv4/IPv6 connections are fully async via libevent. SOCKS5 (Tor)
// and SAM (I2P) dials involve a proxy handshake libevent has no native
// support for, so those run on a small blocking worker pool and hand the
// resulting connected socket off to the same async per-connection state
// machine used for direct connections - the P2P protocol handling is
// written once regardless of how the socket was obtained.
//
// Every session speaks TLS 1.3, not plaintext: TreasureChest's net.cpp
// enforces TLS on P2P connections by default (-tlsenforcement=true) and
// closes the socket outright on a failed handshake, with no plaintext
// fallback unless the peer is explicitly allowlisted on the *remote* end
// via -plaintextpeer - not something this seeder can rely on for the
// general network. Every bufferevent this crawler creates is therefore an
// OpenSSL-wrapped one (BUFFEREVENT_SSL_CONNECTING), for both the direct and
// the proxied-dial path. Certificate validation is off (SSL_VERIFY_NONE),
// matching pirated's own default (-tlsvalidate=false, and its
// SSL_VERIFY_PEER is not combined with FAIL_IF_NO_PEER_CERT, so it accepts
// a client that presents no certificate) - the self-signed certs peers
// generate for themselves have no CA to validate against anyway.

#pragma once

#include <atomic>
#include <condition_variable>
#include <deque>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <mutex>
#include <openssl/ssl.h>
#include <optional>
#include <set>
#include <shared_mutex>
#include <thread>
#include <vector>

#include "addrdb.h"
#include "rpc_client.h"
#include "sam.h"
#include "wire.h"

namespace seeder {

class Crawler {
public:
    struct Options {
        ChainNet chain;
        int max_concurrent = 64;
        int timeout_seconds = 30;
        int tor_timeout_seconds = 120;
        std::string user_agent = "/pirate-seeder:1.0.0/";
        // Logs one line per finished crawl session to stderr: the peer,
        // why the session ended (connect refused/timed out/EOF/protocol
        // error), and what (if anything) was learned. Off by default since
        // it's one line per attempted peer; turn on to diagnose a seeder
        // that's running but not marking anything good.
        bool debug = false;
    };

    Crawler(Options opts, AddrDb& db);
    ~Crawler();

    // Must be called before Run(). `sam` is the already-established session
    // from the caller's initial SamSession::Create() attempt (may be
    // nullopt if that failed); `sam_addr`/`timeout_ms` are remembered so
    // Run()'s background reconnect loop can keep retrying SamSession::Create
    // against the same bridge for as long as the process runs, rather than
    // only ever getting the one attempt made before Run() was called.
    void SetSamSession(std::optional<SamSession> sam, Service sam_addr, int timeout_ms = 5000);

    // Optional: if set, the same background loop that retries the I2P SAM
    // session also periodically calls pirated's getnetworkinfo RPC and
    // adopts whatever I2P SAM / Tor SOCKS proxy addresses it reports -
    // pirated may have reassigned either port at startup if the configured
    // one was already taken, which a static -i2psam/-onion config (or this
    // process's own command-line flags) can't see. `tor_proxy_explicit`
    // means the operator passed -o/--onion directly, which always wins over
    // whatever RPC discovery would otherwise set.
    void SetRpcCredentials(std::optional<RpcCredentials> creds, bool tor_proxy_explicit);

    // Runs forever on the calling thread's own event_base, pulling work
    // from `db` and dispatching proxy dials to `dial_threads` background
    // workers. Returns only on Stop().
    void Run(int dial_threads);
    void Stop();

    // Point-in-time connectivity snapshot for the periodic stats line.
    // `reconnect_attempts` is I2P-only (always 0 for Tor, which has no
    // persistent session to reconnect - each dial just redials the SOCKS5
    // proxy fresh, so its own retry already happens through the normal
    // crawl/backoff cycle).
    struct ProxyStatus {
        bool up = false;
        int64_t last_success = 0;  // unix time, 0 = never
        int64_t last_attempt = 0;  // unix time, 0 = never
        uint64_t reconnect_attempts = 0;
    };
    ProxyStatus GetTorStatus() const;
    ProxyStatus GetI2PStatus() const;

private:
    struct Session;

    void ScheduleMore();
    void StartSession(const CrawlResult& target);
    void FinishSession(Session* s);

    static void RefillTimerCb(evutil_socket_t fd, short what, void* arg);
    static void ReadCb(struct bufferevent* bev, void* arg);
    static void EventCb(struct bufferevent* bev, short events, void* arg);
    static void DialCompleteCb(evutil_socket_t fd, short what, void* arg);

    void OnReadable(Session* s);
    void OnEvent(Session* s, short events);
    void ProcessMessage(Session* s, const std::string& command, const std::vector<uint8_t>& payload);

    // Wraps `fd` (or -1, to be connected later via bufferevent_socket_connect
    // on the returned bufferevent) in a client-mode TLS bufferevent.
    struct bufferevent* NewTlsBufferevent(evutil_socket_t fd);

    // Blocking-dial worker loop (SOCKS5/SAM only).
    void DialWorkerLoop();
    struct PendingDial {
        Session* session;
    };

    // Runs alongside the dial workers, once every 60s: if RPC credentials
    // are configured, refreshes the I2P/Tor proxy addresses from pirated's
    // getnetworkinfo (see SetRpcCredentials); then, whenever the I2P SAM
    // session is absent or dead, retries SamSession::Create() against the
    // (possibly just-updated) bridge address, so a seeder started before
    // i2pd came up - or one whose session died mid-run, see the failure
    // counter in DialWorkerLoop - recovers on its own instead of needing a
    // restart.
    void I2PReconnectLoop();

    Options m_opts;
    AddrDb& m_db;
    struct event_base* m_base = nullptr;
    struct event* m_refill_timer = nullptr;
    SSL_CTX* m_tls_ctx = nullptr;

    // m_sam is read by every dial-worker thread (DialWorkerLoop) and the
    // event-loop thread (ScheduleMore), and now also written by
    // I2PReconnectLoop whenever it recreates a dead session - hence the
    // shared_mutex, where it used to need none (set once before Run(), by a
    // single method, never mutated again).
    mutable std::shared_mutex m_sam_mutex;
    std::optional<SamSession> m_sam;
    // Bumped every time m_sam is replaced (SetSamSession, I2PReconnectLoop,
    // or a dial-worker's own failure-triggered reset). Lets a dial-worker
    // that observed a session failing, then had to drop its shared_lock to
    // acquire an exclusive one, confirm nobody already replaced that same
    // session (e.g. I2PReconnectLoop, racing it) before tearing it down -
    // otherwise it could destroy a session that was already fixed.
    std::atomic<uint64_t> m_sam_generation{0};
    Service m_sam_addr;
    int m_sam_connect_timeout_ms = 5000;
    std::atomic<int> m_i2p_consecutive_dial_failures{0};
    std::atomic<int64_t> m_i2p_last_attempt{0};
    std::atomic<int64_t> m_i2p_last_success{0};
    std::atomic<uint64_t> m_i2p_reconnect_attempts{0};
    // A handful of failed I2P dials in a row is normal (I2P peers routinely
    // time out for reasons unrelated to the SAM bridge itself - LeaseSet
    // lookup misses, tunnel build failures); this many in a row is treated
    // as "the session itself is probably dead" and forces a reconnect.
    static constexpr int kI2PFailureThreshold = 8;

    // Set once via SetRpcCredentials, read-only after that (no mutex needed
    // - only I2PReconnectLoop ever reads it, after Run() has started).
    std::optional<RpcCredentials> m_rpc_creds;
    bool m_tor_proxy_explicit = false;

    // Tor has no persistent session - each dial makes a fresh SOCKS5
    // CONNECT to the proxy - so "status" here just means "did the most
    // recent attempt to reach the proxy itself succeed", tracked with a
    // little hysteresis (immediate up on any success, a few in a row before
    // flipping to down) so one blip doesn't flap the reported status.
    std::atomic<bool> m_tor_up{false};
    std::atomic<int> m_tor_consecutive_failures{0};
    std::atomic<int64_t> m_tor_last_attempt{0};
    std::atomic<int64_t> m_tor_last_success{0};
    static constexpr int kTorDownThreshold = 3;

    std::atomic<int> m_in_flight{0};
    std::atomic<bool> m_stopping{false};
    // Only ever touched from the event-loop thread (StartSession/
    // FinishSession/DialCompleteCb all run there), including the final
    // sweep after event_base_dispatch() returns - no locking needed.
    std::set<Session*> m_sessions;

    std::mutex m_dial_queue_mutex;
    std::condition_variable m_dial_queue_cv;
    std::deque<PendingDial> m_dial_queue;
    std::vector<std::thread> m_dial_threads;
    std::thread m_i2p_reconnect_thread;
};

}  // namespace seeder
