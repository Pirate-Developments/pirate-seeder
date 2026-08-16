// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// pirate-seeder: crawls the Pirate Chain P2P network and exposes a list of
// reliable nodes via a built-in authoritative DNS server, plus a SAM client
// to crawl I2P peers through a local i2pd (see README.md).

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdio>
#include <event2/thread.h>
#include <getopt.h>
#include <string>
#include <thread>
#include <vector>

#include "addrdb.h"
#include "crawler.h"
#include "dns_server.h"
#include "pirate_conf.h"
#include "wire.h"

using namespace seeder;

namespace {

std::atomic<bool> g_shutdown{false};
void HandleSignal(int) { g_shutdown = true; }

struct Options {
    std::string host;
    std::string ns;
    std::string mbox;
    int crawl_threads = 64;
    int dial_threads = 8;
    int dns_threads = 4;
    uint16_t dns_port = 53;
    bool testnet = false;
    bool wipe_ban = false;
    bool wipe_ignore = false;
    bool debug = false;
    std::string tor_proxy;
    std::string ipv4_proxy;
    std::string ipv6_proxy;
    std::string i2p_sam;
    std::string pirate_conf_path;
    std::set<uint64_t> filter_whitelist;
    std::string db_path = "dnsseed.dat";
};

void PrintHelp(const char* argv0) {
    fprintf(stderr,
            "pirate-seeder\n"
            "Usage: %s -h <host> -n <ns> [-m <mbox>] [options]\n\n"
            "Options:\n"
            "  -h, --host <host>       Hostname of the DNS seed\n"
            "  -n, --ns <ns>           Hostname of the nameserver\n"
            "  -m, --mbox <mbox>       Contact e-mail for SOA records ('@' replaced by '.')\n"
            "  -t, --threads <n>       Concurrent P2P crawl sessions (default 64)\n"
            "      --dial-threads <n>  Worker threads for SOCKS5/SAM dials (default 8)\n"
            "  -d, --dnsthreads <n>    DNS server instances, SO_REUSEPORT (default 4)\n"
            "  -p, --port <port>       UDP port for the DNS server (default 53)\n"
            "  -o, --onion <ip:port>   SOCKS5 proxy for Tor peers (e.g. a local Tor at 127.0.0.1:9050)\n"
            "  -i, --proxyipv4 <a:p>   SOCKS5 proxy for IPv4 peers\n"
            "  -k, --proxyipv6 <a:p>   SOCKS5 proxy for IPv6 peers\n"
            "      --i2p-sam <ip:port> I2P SAM bridge for crawling I2P peers (default: discovered\n"
            "                          from --pirate-conf's -i2psam, else 127.0.0.1:7656 is tried)\n"
            "      --pirate-conf <path> PIRATE.conf to read -i2psam from (default: ~/.komodo/PIRATE/PIRATE.conf)\n"
            "  -w, --filter <f1,f2,..> Allowed service-flag filters for x<hex>.host queries\n"
            "      --db <path>         Address database path (default: dnsseed.dat)\n"
            "      --testnet           Use testnet parameters\n"
            "      --wipeban           Clear the persisted ban list on startup\n"
            "      --wipeignore        Clear persisted ignore timers on startup\n"
            "      --debug             Log one line per finished crawl session to stderr\n"
            "                          (peer, good/bad, why it ended) - for diagnosing a\n"
            "                          seeder that's running but never marking anything good\n"
            "  -?, --help              Show this text\n",
            argv0);
}

Options ParseArgs(int argc, char** argv) {
    Options o;
    static struct option long_options[] = {
        {"host", required_argument, nullptr, 'h'},
        {"ns", required_argument, nullptr, 'n'},
        {"mbox", required_argument, nullptr, 'm'},
        {"threads", required_argument, nullptr, 't'},
        {"dnsthreads", required_argument, nullptr, 'd'},
        {"port", required_argument, nullptr, 'p'},
        {"onion", required_argument, nullptr, 'o'},
        {"proxyipv4", required_argument, nullptr, 'i'},
        {"proxyipv6", required_argument, nullptr, 'k'},
        {"filter", required_argument, nullptr, 'w'},
        {"db", required_argument, nullptr, 1001},
        {"dial-threads", required_argument, nullptr, 1002},
        {"i2p-sam", required_argument, nullptr, 1003},
        {"pirate-conf", required_argument, nullptr, 1004},
        {"testnet", no_argument, nullptr, 1005},
        {"wipeban", no_argument, nullptr, 1006},
        {"wipeignore", no_argument, nullptr, 1007},
        {"debug", no_argument, nullptr, 1008},
        {"help", no_argument, nullptr, '?'},
        {nullptr, 0, nullptr, 0},
    };

    bool show_help = false;
    int c;
    while ((c = getopt_long(argc, argv, "h:n:m:t:d:p:o:i:k:w:?", long_options, nullptr)) != -1) {
        switch (c) {
            case 'h': o.host = optarg; break;
            case 'n': o.ns = optarg; break;
            case 'm': o.mbox = optarg; break;
            case 't': o.crawl_threads = std::clamp(atoi(optarg), 1, 4000); break;
            case 'd': o.dns_threads = std::clamp(atoi(optarg), 1, 64); break;
            case 'p': o.dns_port = static_cast<uint16_t>(atoi(optarg)); break;
            case 'o': o.tor_proxy = optarg; break;
            case 'i': o.ipv4_proxy = optarg; break;
            case 'k': o.ipv6_proxy = optarg; break;
            case 'w': {
                char* ptr = optarg;
                while (*ptr) {
                    char* end;
                    unsigned long v = strtoul(ptr, &end, 0);
                    if (end == ptr) break;
                    o.filter_whitelist.insert(v);
                    ptr = (*end == ',') ? end + 1 : end;
                }
                break;
            }
            case 1001: o.db_path = optarg; break;
            case 1002: o.dial_threads = std::clamp(atoi(optarg), 1, 64); break;
            case 1003: o.i2p_sam = optarg; break;
            case 1004: o.pirate_conf_path = optarg; break;
            case 1005: o.testnet = true; break;
            case 1006: o.wipe_ban = true; break;
            case 1007: o.wipe_ignore = true; break;
            case 1008: o.debug = true; break;
            case '?': show_help = true; break;
        }
    }
    if (o.filter_whitelist.empty()) o.filter_whitelist = {1, 5, 9, 13};
    if (o.host.empty() || o.ns.empty() || show_help) {
        PrintHelp(argv[0]);
        exit(o.host.empty() || o.ns.empty() ? 1 : 0);
    }
    return o;
}

const std::vector<std::string> kBootstrapSeeds = {
    "pirate1.cryptoforge.cc",   "pirate2.cryptoforge.cc",  "pirate3.cryptoforge.cc",
    "explorer.cryptoforge.cc",  "explorer.piratechain.com", "seed.dexstats.info",
    "seed.komodostats.com",     "bootstrap.arrr.black",
};

void SeederThread(AddrDb* db, uint16_t port) {
    while (!g_shutdown) {
        for (const auto& seed : kBootstrapSeeds) {
            std::vector<NetAddr> ips;
            if (LookupHost(seed, ips)) {
                std::vector<DiscoveredAddr> discovered;
                // Assume a bootstrap seed is a full node until a real handshake with it
                // says otherwise - AddrInfo::IsGood() requires the NODE_NETWORK bit, and
                // nothing else ever sets it for these (a peer's own "addr" gossip entries
                // carry real service bits already; only these seed-sourced ones don't).
                for (const auto& ip : ips)
                    discovered.push_back({Service(ip, port), kNodeNetwork, static_cast<uint32_t>(time(nullptr))});
                db->Add(discovered, true);
            }
        }
        for (int i = 0; i < 1800 && !g_shutdown; i++) std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}

// "up"/"down (Ns ago)"/"never connected"/"not configured", for the Tor and
// I2P fields of the stats line. `configured` is Tor-specific (no -o flag ==
// nothing to report on); I2P is always attempted (falls back to i2pd's
// default bridge address even with no explicit flag), so callers pass true
// for it.
std::string FormatProxyStatus(bool configured, const Crawler::ProxyStatus& st, time_t now) {
    if (!configured) return "not configured";
    if (st.last_attempt == 0) return "not yet tested";
    if (st.up) return "up";
    std::string s = st.last_success ? "down (last ok " + std::to_string(now - st.last_success) + "s ago)"
                                     : "down (never connected)";
    if (st.reconnect_attempts) s += ", " + std::to_string(st.reconnect_attempts) + " reconnect attempt(s)";
    return s;
}

void StatsThread(AddrDb* db, const std::vector<std::unique_ptr<DnsServer>>* dns, const Crawler* crawler) {
    while (!g_shutdown) {
        AddrDbStats stats;
        db->GetStats(stats);
        uint64_t requests = 0, queries = 0;
        for (const auto& d : *dns) {
            requests += d->RequestCount();
            queries += d->DbQueryCount();
        }
        char timebuf[32];
        time_t now = time(nullptr);
        strftime(timebuf, sizeof(timebuf), "%F %T", localtime(&now));

        std::string tor_status = FormatProxyStatus(GetProxy(Network::Tor).has_value(), crawler->GetTorStatus(), now);
        std::string i2p_status = FormatProxyStatus(true, crawler->GetI2PStatus(), now);

        printf("\r\x1b[2K%s %d/%d available (%d tried, %d new, %d active), %d banned; %llu DNS requests, %llu db queries"
               " | by network (good/avail): ipv4 %d/%d, ipv6 %d/%d, tor %d/%d, i2p %d/%d"
               " | tor: %s | i2p: %s",
               timebuf, stats.good, stats.avail, stats.tracked, stats.new_,
               stats.avail - stats.tracked - stats.new_, stats.banned,
               static_cast<unsigned long long>(requests), static_cast<unsigned long long>(queries),
               stats.ipv4.good, stats.ipv4.avail, stats.ipv6.good, stats.ipv6.avail,
               stats.tor.good, stats.tor.avail, stats.i2p.good, stats.i2p.avail,
               tor_status.c_str(), i2p_status.c_str());
        fflush(stdout);
        for (int i = 0; i < 5 && !g_shutdown; i++) std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}

void DumperThread(AddrDb* db, const std::string& path) {
    int wait_seconds = 100;
    while (!g_shutdown) {
        for (int i = 0; i < wait_seconds && !g_shutdown; i++) std::this_thread::sleep_for(std::chrono::seconds(1));
        wait_seconds = std::min(wait_seconds * 2, 3200);
        db->Save(path);
    }
    db->Save(path);  // final save on shutdown
}

}  // namespace

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, HandleSignal);
    signal(SIGTERM, HandleSignal);
    setvbuf(stdout, nullptr, _IONBF, 0);

    Options o = ParseArgs(argc, argv);
    ChainNet chain = o.testnet ? ChainNet::Test : ChainNet::Main;
    auto params = GetChainParams(chain);

    printf("pirate-seeder starting (%s, port %u)\n", o.testnet ? "testnet" : "mainnet", params.default_port);

    if (!o.tor_proxy.empty()) {
        Service proxy(o.tor_proxy, 9050);
        SetProxy(Network::Tor, proxy);
        printf("Tor peers via SOCKS5 proxy %s\n", proxy.ToStringIPPort().c_str());
    }
    if (!o.ipv4_proxy.empty()) SetProxy(Network::IPv4, Service(o.ipv4_proxy, 9050));
    if (!o.ipv6_proxy.empty()) SetProxy(Network::IPv6, Service(o.ipv6_proxy, 9050));

    // Resolve PIRATE.conf once - used below both for I2P SAM discovery and
    // for RPC credentials (getnetworkinfo-based Tor/I2P proxy discovery).
    std::string conf_path = o.pirate_conf_path;
    if (conf_path.empty()) {
        const char* home = getenv("HOME");
        if (home) conf_path = std::string(home) + "/.komodo/PIRATE/PIRATE.conf";
    }
    PirateConf conf;
    if (!conf_path.empty()) conf = PirateConf::Load(conf_path);

    // I2P SAM bridge: explicit --i2p-sam wins; otherwise try to learn it
    // from PIRATE.conf's -i2psam (same key lightwalletd reads), falling
    // back to i2pd's own default. Either way, this is only the *starting*
    // guess - if RPC credentials are available below, the crawler's
    // background loop replaces it with pirated's actual answer once it can
    // ask, which also catches a port pirated reassigned at startup.
    std::string sam_addr_str = o.i2p_sam;
    if (sam_addr_str.empty() && conf.Loaded()) sam_addr_str = conf.Get("i2psam");
    if (sam_addr_str.empty()) sam_addr_str = "127.0.0.1:7656";
    std::optional<SamSession> sam;
    if (auto session = SamSession::Create(Service(sam_addr_str, 7656), 5000)) {
        sam = std::move(session);
        printf("I2P peers via SAM bridge %s\n", sam_addr_str.c_str());
    } else {
        printf("No I2P SAM bridge reachable at %s - I2P peers will be skipped\n", sam_addr_str.c_str());
    }

    AddrDb db(params.default_port);
    if (db.Load(o.db_path)) {
        printf("Loaded %s\n", o.db_path.c_str());
        if (o.wipe_ban) db.banned.clear();
        if (o.wipe_ignore) db.ResetIgnores();
    }

    // Constructed here (rather than down by crawler_thread, where it used to
    // be) so a valid pointer exists before stats_thread starts below - the
    // periodic stats line reports Tor/I2P connectivity through it.
    Crawler::Options crawl_opts;
    crawl_opts.chain = chain;
    crawl_opts.max_concurrent = o.crawl_threads;
    crawl_opts.debug = o.debug;
    Crawler crawler(crawl_opts, db);
    crawler.SetSamSession(std::move(sam), Service(sam_addr_str, 7656), 5000);

    // RPC-based Tor/I2P proxy discovery: only possible if PIRATE.conf gave
    // us all three of rpcuser/rpcpassword/rpcport - rpcport in particular
    // isn't guessed, since (unlike the P2P port) it has no chain-derived
    // default to fall back to; if it's not explicitly configured, RPC
    // discovery is skipped rather than guessing and potentially talking to
    // the wrong service.
    bool tor_proxy_explicit = !o.tor_proxy.empty();
    std::string rpc_user = conf.Get("rpcuser"), rpc_password = conf.Get("rpcpassword"), rpc_port_str = conf.Get("rpcport");
    if (conf.Loaded() && !rpc_user.empty() && !rpc_password.empty() && !rpc_port_str.empty()) {
        RpcCredentials creds;
        creds.addr = Service(conf.Get("rpcbind", "127.0.0.1"), static_cast<uint16_t>(std::strtoul(rpc_port_str.c_str(), nullptr, 10)));
        creds.user = rpc_user;
        creds.password = rpc_password;
        printf("Tor/I2P proxy auto-discovery via pirated RPC at %s\n", creds.addr.ToStringIPPort().c_str());
        crawler.SetRpcCredentials(std::move(creds), tor_proxy_explicit);
    } else {
        crawler.SetRpcCredentials(std::nullopt, tor_proxy_explicit);
    }

    std::vector<std::unique_ptr<DnsServer>> dns_servers;
    std::vector<struct event_base*> dns_bases;
    std::vector<std::thread> dns_threads;
    if (!o.ns.empty()) {
        evthread_use_pthreads();
        DnsServer::Options dns_opts;
        dns_opts.host = o.host;
        dns_opts.ns = o.ns;
        dns_opts.mbox = o.mbox;
        dns_opts.port = o.dns_port;
        dns_opts.filter_whitelist = o.filter_whitelist;
        // Each instance gets its own event_base + dispatch thread rather
        // than sharing one base across all of them - SO_REUSEPORT gives
        // every instance its own kernel-side socket queue, but that only
        // pays off if a separate thread/core is actually draining each one
        // in parallel. Sharing a single event_base here used to mean
        // --dnsthreads bought more listening sockets but not more
        // concurrent processing: still just one thread, serialized.
        for (int i = 0; i < o.dns_threads; i++) {
            struct event_base* base = event_base_new();
            auto server = std::make_unique<DnsServer>(dns_opts, db);
            if (!server->Start(base)) {
                fprintf(stderr, "Failed to start DNS server instance %d (need root/CAP_NET_BIND_SERVICE for port %u?)\n", i, o.dns_port);
                return 1;
            }
            dns_bases.push_back(base);
            dns_servers.push_back(std::move(server));
            dns_threads.emplace_back([base] { event_base_dispatch(base); });
        }
        printf("DNS server: %d instance(s) for %s (ns %s) on port %u\n", o.dns_threads, o.host.c_str(), o.ns.c_str(), o.dns_port);
    }

    std::thread seeder_thread(SeederThread, &db, params.default_port);
    std::thread stats_thread(StatsThread, &db, &dns_servers, &crawler);
    std::thread dumper_thread(DumperThread, &db, o.db_path);

    std::thread crawler_thread([&] { crawler.Run(o.dial_threads); });

    while (!g_shutdown) std::this_thread::sleep_for(std::chrono::milliseconds(200));

    printf("\nShutting down...\n");
    crawler.Stop();
    for (auto* base : dns_bases) event_base_loopexit(base, nullptr);
    crawler_thread.join();
    for (auto& t : dns_threads) t.join();
    seeder_thread.join();
    stats_thread.join();
    dumper_thread.join();
    for (auto* base : dns_bases) event_base_free(base);
    return 0;
}
