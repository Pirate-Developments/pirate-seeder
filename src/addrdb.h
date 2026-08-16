// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// Address database and reliability scoring, ported from bitcoin-seeder's
// db.{h,cpp}. The scoring design (exponentially-weighted reliability over
// 2h/8h/1d/1w/1M windows) is unchanged - it's a proven approach that doesn't
// need reinventing, just modern locking and a BIP155-aware (Tor v3/I2P
// capable) persistence format.

#pragma once

#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <vector>

#include "netaddr.h"

namespace seeder {

// Minimum peer protocol version this seeder will report as "good" -
// TreasureChest's own MIN_PEER_PROTO_VERSION (src/version.h). Keep these in
// sync.
inline constexpr int kRequireProtocolVersion = 170013;

class AddrStat {
public:
    void Update(bool good, double age_seconds, double tau_seconds);

    float weight = 0, count = 0, reliability = 0;
};

struct AddrReport {
    Service ip;
    int32_t client_version = 0;
    int32_t blocks = 0;
    double uptime[5] = {0, 0, 0, 0, 0};
    std::string client_subversion;
    int64_t last_success = 0;
    bool good = false;
    uint64_t services = 0;
};

class AddrInfo {
public:
    Service ip;
    uint64_t services = 0;
    int64_t last_try = 0;
    int64_t our_last_try = 0;
    int64_t our_last_success = 0;
    int64_t ignore_till = 0;
    AddrStat stat_2h, stat_8h, stat_1d, stat_1w, stat_1m;
    int32_t client_version = 0;
    int32_t blocks = 0;
    int32_t total = 0;
    int32_t success = 0;
    std::string client_subversion;

    AddrReport GetReport() const;
    // `expected_port` is the chain's default P2P port (45452 for mainnet -
    // see wire.h's GetChainParams for why that isn't the more commonly
    // quoted 7770) - a peer answering on any other port is never reported good.
    bool IsGood(uint16_t expected_port) const;
    int GetBanTime(uint16_t expected_port) const;
    int GetIgnoreTime() const;
    void Update(bool good);
};

struct AddrDbStats {
    int banned = 0, avail = 0, tracked = 0, new_ = 0, good = 0, age = 0;

    // Address-distribution breakdown by network, so an operator can see e.g.
    // whether the Tor/I2P share of the good set actually reflects a working
    // crawl there rather than 0 good addresses hiding behind an aggregate
    // "good" count made up entirely of IPv4 peers.
    struct NetworkCounts {
        int avail = 0;  // addresses known in this network (any state)
        int good = 0;   // of those, currently answered out to DNS queries
    };
    NetworkCounts ipv4, ipv6, tor, i2p;
};

struct CrawlResult {
    Service service;
    bool good = false;
    int ban_seconds = 0;
    int height = 0;
    int client_version = 0;
    std::string client_subversion;
    int64_t our_last_success = 0;
};

// A peer address plus the services it advertised (used for CAddrDb::Add).
struct DiscoveredAddr {
    Service service;
    uint64_t services = 0;
    uint32_t time = 0;
};

class AddrDb {
public:
    explicit AddrDb(uint16_t expected_port) : m_expected_port(expected_port) {}

    // Adds one discovered address (from a peer's `addr`/`addrv2` reply, or
    // from bootstrapping off the fixed seed hostnames).
    void Add(const DiscoveredAddr& addr, bool force = false);
    void Add(const std::vector<DiscoveredAddr>& addrs, bool force = false);

    // Pulls up to `max` addresses to test; caller must report each one back
    // via ResultMany(). `wait_hint` is set to a suggested backoff (seconds)
    // when nothing is currently available to test.
    void GetMany(std::vector<CrawlResult>& out, int max, int& wait_hint);
    void ResultMany(const std::vector<CrawlResult>& results);

    // Re-queues addresses pulled via GetMany that weren't actually tested
    // (e.g. a Tor/I2P address when no proxy/SAM session is available), with
    // no reliability-stat penalty.
    void SkipMany(const std::vector<Service>& services);

    // Random sample of currently-good addresses matching `requested_services`,
    // for the DNS server to answer queries with.
    void GetIPs(std::set<NetAddr>& out, uint64_t requested_services, int max);

    void GetStats(AddrDbStats& out) const;
    void ResetIgnores();
    std::vector<AddrReport> GetAll() const;

    bool Save(const std::string& path) const;
    bool Load(const std::string& path);

    std::map<Service, int64_t> banned;  // address -> unban unix time

private:
    mutable std::shared_mutex m_mutex;
    uint16_t m_expected_port;
    int m_next_id = 0;
    std::map<int, AddrInfo> m_id_to_info;
    std::map<Service, int> m_service_to_id;
    std::deque<int> m_our_id;   // addresses we've tried, in the order we tried them
    std::set<int> m_unknown_id;  // addresses never tried
    std::set<int> m_good_id;

    void AddLocked(const DiscoveredAddr& addr, bool force);
    bool GetOneLocked(CrawlResult& out, int& wait_hint);
};

}  // namespace seeder
