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

#pragma once

#include <atomic>
#include <condition_variable>
#include <deque>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <mutex>
#include <optional>
#include <set>
#include <thread>
#include <vector>

#include "addrdb.h"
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

    // Must be called before Run() if I2P crawling should be enabled.
    void SetSamSession(std::optional<SamSession> sam) { m_sam = std::move(sam); }

    // Runs forever on the calling thread's own event_base, pulling work
    // from `db` and dispatching proxy dials to `dial_threads` background
    // workers. Returns only on Stop().
    void Run(int dial_threads);
    void Stop();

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

    // Blocking-dial worker loop (SOCKS5/SAM only).
    void DialWorkerLoop();
    struct PendingDial {
        Session* session;
    };

    Options m_opts;
    AddrDb& m_db;
    struct event_base* m_base = nullptr;
    struct event* m_refill_timer = nullptr;
    std::optional<SamSession> m_sam;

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
};

}  // namespace seeder
