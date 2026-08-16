// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// Minimal authoritative DNS server answering A/AAAA/NS/SOA for one
// configured hostname with the best currently-known peer addresses, plus
// bitcoin-seeder's "x<hex-service-flags>.host" filtered-query convention.
// Rewritten from bitcoin-seeder's dns.{h,c} on top of libevent instead of a
// hand-rolled thread+recvmsg loop, with the DNS name-compression-pointer
// parser made iterative with an explicit hop limit (the original recursed
// on attacker-controlled pointer chains, bounded only implicitly by the
// invariant that each pointer must point strictly backwards).

#pragma once

#include <atomic>
#include <cstdint>
#include <event2/event.h>
#include <map>
#include <mutex>
#include <set>
#include <string>

#include "addrdb.h"
#include "netaddr.h"

namespace seeder {

class DnsServer {
public:
    struct Options {
        std::string host;  // hostname this server is authoritative for
        std::string ns;    // nameserver hostname reported in NS/SOA records
        std::string mbox;  // SOA RNAME (an email address with '@' replaced by '.')
        int data_ttl = 3600;
        int ns_ttl = 40000;
        uint16_t port = 53;
        std::set<uint64_t> filter_whitelist;
    };

    DnsServer(Options opts, AddrDb& db);
    ~DnsServer();
    DnsServer(const DnsServer&) = delete;
    DnsServer& operator=(const DnsServer&) = delete;

    // Binds (SO_REUSEPORT, so multiple instances may share one port) and
    // registers a read event on `base`. Returns false on failure.
    bool Start(struct event_base* base);

    // Read from StatsThread, a different thread than the one that increments
    // these (the event-loop thread running OnReadable) - hence atomic.
    uint64_t RequestCount() const { return m_request_count; }
    uint64_t DbQueryCount() const { return m_db_query_count; }

private:
    static void ReadCallback(evutil_socket_t fd, short what, void* arg);
    void OnReadable();

    // Builds a reply for one UDP datagram; returns empty if nothing should
    // be sent back (e.g. we got a response instead of a query).
    std::vector<uint8_t> Handle(const uint8_t* in, size_t in_len);

    // Cached, randomly-rotated address list per requested service-flag
    // filter, refreshed from `m_db` only occasionally (this mirrors the
    // original's cacheHit() heuristic: refresh more often while a filter is
    // being hit a lot, less often once it settles).
    struct Cache {
        std::vector<NetAddr> addrs;
        unsigned hits = 0;
        time_t fetched_at = 0;
    };
    std::vector<NetAddr> GetAddrs(uint64_t requested_services, bool want_v4, bool want_v6, int max);

    Options m_opts;
    AddrDb& m_db;
    Socket m_socket;
    struct event* m_event = nullptr;
    std::atomic<uint64_t> m_request_count{0};
    std::atomic<uint64_t> m_db_query_count{0};

    std::mutex m_cache_mutex;
    std::map<uint64_t, Cache> m_cache;
};

}  // namespace seeder
