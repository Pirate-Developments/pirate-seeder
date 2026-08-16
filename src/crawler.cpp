// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.

#include "crawler.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/bufferevent_ssl.h>
#include <event2/thread.h>
#include <openssl/err.h>
#include <random>

namespace seeder {

struct Crawler::Session {
    Crawler* owner = nullptr;
    CrawlResult target;
    struct bufferevent* bev = nullptr;
    std::vector<uint8_t> inbuf;
    bool want_addr = false;
    bool done = false;
    bool success = false;
    int ban_seconds = 0;
    int32_t client_version = 0;
    std::string subver;
    int32_t start_height = 0;
    uint64_t nonce = 0;
    std::vector<DiscoveredAddr> learned;
    int dial_fd = -1;  // set by a dial worker before handoff to the loop thread
    std::string end_reason;  // debug-only: why the session ended
};

namespace {
uint64_t RandomNonce() {
    static thread_local std::mt19937_64 rng(std::random_device{}());
    return rng();
}
}  // namespace

Crawler::Crawler(Options opts, AddrDb& db) : m_opts(std::move(opts)), m_db(db) {
    m_tls_ctx = SSL_CTX_new(TLS_client_method());
    if (!m_tls_ctx) {
        fprintf(stderr, "pirate-seeder: SSL_CTX_new failed, cannot crawl (TLS is mandatory on this network)\n");
        abort();
    }
    SSL_CTX_set_min_proto_version(m_tls_ctx, TLS1_3_VERSION);
    // No CA to validate a peer's self-signed cert against, and pirated
    // doesn't ask for one back - see the TLS note atop crawler.h.
    SSL_CTX_set_verify(m_tls_ctx, SSL_VERIFY_NONE, nullptr);
}

void Crawler::SetSamSession(std::optional<SamSession> sam, Service sam_addr, int timeout_ms) {
    std::unique_lock lock(m_sam_mutex);
    int64_t now = time(nullptr);
    m_i2p_last_attempt = now;
    if (sam) m_i2p_last_success = now;
    m_sam = std::move(sam);
    m_sam_generation++;
    m_sam_addr = sam_addr;
    m_sam_connect_timeout_ms = timeout_ms;
}

void Crawler::SetRpcCredentials(std::optional<RpcCredentials> creds, bool tor_proxy_explicit) {
    m_rpc_creds = std::move(creds);
    m_tor_proxy_explicit = tor_proxy_explicit;
}

Crawler::~Crawler() {
    if (m_refill_timer) event_free(m_refill_timer);
    if (m_base) event_base_free(m_base);
    if (m_tls_ctx) SSL_CTX_free(m_tls_ctx);
}

struct bufferevent* Crawler::NewTlsBufferevent(evutil_socket_t fd) {
    SSL* ssl = SSL_new(m_tls_ctx);
    return bufferevent_openssl_socket_new(m_base, fd, ssl, BUFFEREVENT_SSL_CONNECTING, BEV_OPT_CLOSE_ON_FREE);
}

void Crawler::Stop() {
    m_stopping = true;
    if (m_base) event_base_loopexit(m_base, nullptr);
}

void Crawler::Run(int dial_threads) {
    evthread_use_pthreads();
    m_base = event_base_new();

    for (int i = 0; i < dial_threads; i++) m_dial_threads.emplace_back([this] { DialWorkerLoop(); });
    m_i2p_reconnect_thread = std::thread([this] { I2PReconnectLoop(); });

    struct timeval tv{1, 0};
    m_refill_timer = event_new(m_base, -1, EV_PERSIST, &Crawler::RefillTimerCb, this);
    event_add(m_refill_timer, &tv);

    event_base_dispatch(m_base);

    {
        std::lock_guard<std::mutex> lock(m_dial_queue_mutex);
        m_stopping = true;
    }
    m_dial_queue_cv.notify_all();
    for (auto& t : m_dial_threads) t.join();
    m_i2p_reconnect_thread.join();

    // Anything still in flight when the loop exited never got to
    // FinishSession - clean it up explicitly rather than leaking it.
    for (Session* s : m_sessions) {
        if (s->bev) bufferevent_free(s->bev);
        delete s;
    }
    m_sessions.clear();
}

void Crawler::RefillTimerCb(evutil_socket_t, short, void* arg) {
    static_cast<Crawler*>(arg)->ScheduleMore();
}

void Crawler::ScheduleMore() {
    int capacity = m_opts.max_concurrent - m_in_flight.load();
    if (capacity <= 0) return;

    std::vector<CrawlResult> targets;
    int wait_hint = 5;
    m_db.GetMany(targets, capacity, wait_hint);

    std::vector<Service> skip;
    for (const auto& target : targets) {
        Network net = target.service.GetNetwork();
        if (net == Network::Tor && !GetProxy(Network::Tor)) {
            skip.push_back(target.service);
            continue;
        }
        if (net == Network::I2P) {
            bool sam_ready;
            {
                std::shared_lock lock(m_sam_mutex);
                sam_ready = m_sam && m_sam->Valid();
            }
            if (!sam_ready) {
                skip.push_back(target.service);
                continue;
            }
        }
        m_in_flight++;
        StartSession(target);
    }
    if (!skip.empty()) m_db.SkipMany(skip);
}

void Crawler::StartSession(const CrawlResult& target) {
    auto* s = new Session();
    s->owner = this;
    s->target = target;
    s->want_addr = target.our_last_success + 86400 < time(nullptr);
    s->nonce = RandomNonce();
    m_sessions.insert(s);

    Network net = target.service.GetNetwork();
    bool needs_worker_dial = net == Network::Tor || net == Network::I2P || GetProxy(net).has_value();

    if (needs_worker_dial) {
        std::lock_guard<std::mutex> lock(m_dial_queue_mutex);
        m_dial_queue.push_back({s});
        m_dial_queue_cv.notify_one();
        return;
    }

    s->bev = NewTlsBufferevent(-1);
    bufferevent_setcb(s->bev, &Crawler::ReadCb, nullptr, &Crawler::EventCb, s);
    struct timeval tv{m_opts.timeout_seconds, 0};
    bufferevent_set_timeouts(s->bev, &tv, &tv);
    bufferevent_enable(s->bev, EV_READ | EV_WRITE);

    struct sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    target.service.GetSockAddr(&ss, &len);
    if (bufferevent_socket_connect(s->bev, reinterpret_cast<struct sockaddr*>(&ss), len) < 0) {
        // A synchronous failure here (e.g. no local route to an IPv6 peer at
        // all) never reaches OnEvent, so no BEV_EVENT_* fires to record a reason.
        s->end_reason = std::string("connect() failed synchronously: ") +
                         evutil_socket_error_to_string(EVUTIL_SOCKET_ERROR());
        FinishSession(s);
    }
}

void Crawler::DialWorkerLoop() {
    for (;;) {
        PendingDial pd;
        {
            std::unique_lock<std::mutex> lock(m_dial_queue_mutex);
            m_dial_queue_cv.wait(lock, [this] { return m_stopping.load() || !m_dial_queue.empty(); });
            if (m_stopping && m_dial_queue.empty()) return;
            pd = m_dial_queue.front();
            m_dial_queue.pop_front();
        }

        Session* s = pd.session;
        Network net = s->target.service.GetNetwork();
        int timeout_ms = (net == Network::Tor ? m_opts.tor_timeout_seconds : m_opts.timeout_seconds) * 1000;
        Socket sock;

        if (net == Network::I2P) {
            std::shared_lock lock(m_sam_mutex);
            uint64_t seen_gen = m_sam_generation;
            if (m_sam && m_sam->Valid()) {
                if (auto stream = m_sam->Connect(s->target.service.Addr().ToString(), timeout_ms)) {
                    sock = std::move(*stream);
                    m_i2p_consecutive_dial_failures = 0;
                    m_i2p_last_success = time(nullptr);
                } else if (m_i2p_consecutive_dial_failures.fetch_add(1) + 1 >= kI2PFailureThreshold) {
                    // Enough dials have failed in a row that the session
                    // itself is the likely culprit (a dead SAM control
                    // connection doesn't fail loudly - Valid() alone can't
                    // tell) - drop it so I2PReconnectLoop re-establishes one.
                    lock.unlock();
                    std::unique_lock ulock(m_sam_mutex);
                    // Only tear down the session actually observed failing -
                    // if it's already been replaced (e.g. I2PReconnectLoop
                    // winning the race) since the shared_lock was released,
                    // leave the new one alone rather than discarding it.
                    if (m_sam_generation == seen_gen) {
                        m_sam.reset();
                        m_sam_generation++;
                    }
                    m_i2p_consecutive_dial_failures = 0;
                }
            }
        } else if (auto proxy = GetProxy(net)) {
            Socket psock = ConnectSocketBlocking(*proxy, timeout_ms);
            bool proxy_reached = psock.Valid();
            if (proxy_reached && Socks5Handshake(psock.Get(), s->target.service, timeout_ms)) sock = std::move(psock);
            if (net == Network::Tor) {
                m_tor_last_attempt = time(nullptr);
                if (proxy_reached) {
                    m_tor_up = true;
                    m_tor_last_success = time(nullptr);
                    m_tor_consecutive_failures = 0;
                } else if (m_tor_consecutive_failures.fetch_add(1) + 1 >= kTorDownThreshold) {
                    m_tor_up = false;
                }
            }
        }

        s->dial_fd = sock.Release();
        if (s->dial_fd < 0)
            s->end_reason = (net == Network::I2P) ? "SAM connect failed" : "SOCKS5 connect/handshake failed";
        event_base_once(m_base, -1, EV_TIMEOUT, &Crawler::DialCompleteCb, s, nullptr);
    }
}

void Crawler::I2PReconnectLoop() {
    constexpr int kRetryIntervalSeconds = 60;
    while (!m_stopping) {
        for (int i = 0; i < kRetryIntervalSeconds && !m_stopping; i++) std::this_thread::sleep_for(std::chrono::seconds(1));
        if (m_stopping) break;

        // Re-checked every tick, not just while the I2P session is down:
        // pirated can rebind either proxy to a different port at any
        // restart (see SetRpcCredentials' comment), and the I2P session
        // object doesn't necessarily notice its bridge died until enough
        // dials have failed against it - polling the authoritative address
        // directly catches a change sooner, and catches the Tor address
        // (which has no "session" to notice anything failing) at all.
        if (m_rpc_creds) {
            if (auto info = QueryNetworkInfo(*m_rpc_creds, /*timeout_ms=*/5000)) {
                if (!m_tor_proxy_explicit && info->onion_proxy) {
                    auto current = GetProxy(Network::Tor);
                    if (!current || !(*current == *info->onion_proxy)) {
                        SetProxy(Network::Tor, *info->onion_proxy);
                        fprintf(stderr, "pirate-seeder: Tor SOCKS proxy discovered via RPC (%s)\n",
                                info->onion_proxy->ToStringIPPort().c_str());
                    }
                }
                if (info->i2p_proxy) {
                    std::unique_lock lock(m_sam_mutex);
                    if (!(m_sam_addr == *info->i2p_proxy)) {
                        fprintf(stderr, "pirate-seeder: I2P SAM address discovered via RPC (%s -> %s)\n",
                                m_sam_addr.ToStringIPPort().c_str(), info->i2p_proxy->ToStringIPPort().c_str());
                        m_sam_addr = *info->i2p_proxy;
                        m_sam.reset();  // force a fresh session against the new address
                        m_sam_generation++;
                    }
                }
            }
        }

        Service sam_addr;
        int timeout_ms;
        {
            std::shared_lock lock(m_sam_mutex);
            if (m_sam && m_sam->Valid()) continue;  // already up, nothing to do
            sam_addr = m_sam_addr;
            timeout_ms = m_sam_connect_timeout_ms;
        }

        m_i2p_last_attempt = time(nullptr);
        m_i2p_reconnect_attempts++;
        auto session = SamSession::Create(sam_addr, timeout_ms);
        if (!session) continue;

        std::unique_lock lock(m_sam_mutex);
        m_sam = std::move(session);
        m_sam_generation++;
        m_i2p_last_success = time(nullptr);
        fprintf(stderr, "pirate-seeder: I2P SAM bridge reconnected (%s)\n", sam_addr.ToStringIPPort().c_str());
    }
}

Crawler::ProxyStatus Crawler::GetTorStatus() const {
    ProxyStatus st;
    st.up = m_tor_up;
    st.last_attempt = m_tor_last_attempt;
    st.last_success = m_tor_last_success;
    return st;
}

Crawler::ProxyStatus Crawler::GetI2PStatus() const {
    ProxyStatus st;
    {
        std::shared_lock lock(m_sam_mutex);
        st.up = m_sam && m_sam->Valid();
    }
    st.last_attempt = m_i2p_last_attempt;
    st.last_success = m_i2p_last_success;
    st.reconnect_attempts = m_i2p_reconnect_attempts;
    return st;
}

void Crawler::DialCompleteCb(evutil_socket_t, short, void* arg) {
    auto* s = static_cast<Session*>(arg);
    Crawler* self = s->owner;
    if (s->dial_fd < 0) {
        self->FinishSession(s);
        return;
    }
    // The proxy-dialed socket is already TCP-connected, but the TLS
    // handshake with the actual peer still needs to happen on top of it -
    // BUFFEREVENT_SSL_CONNECTING performs that handshake regardless of how
    // the underlying fd got connected, and fires BEV_EVENT_CONNECTED (below,
    // in OnEvent) once it completes, same as the direct-connect path.
    s->bev = self->NewTlsBufferevent(s->dial_fd);
    bufferevent_setcb(s->bev, &Crawler::ReadCb, nullptr, &Crawler::EventCb, s);
    struct timeval tv{self->m_opts.timeout_seconds, 0};
    bufferevent_set_timeouts(s->bev, &tv, &tv);
    bufferevent_enable(s->bev, EV_READ | EV_WRITE);
}

void Crawler::ReadCb(struct bufferevent*, void* arg) {
    auto* s = static_cast<Session*>(arg);
    s->owner->OnReadable(s);
}

void Crawler::EventCb(struct bufferevent*, short events, void* arg) {
    auto* s = static_cast<Session*>(arg);
    s->owner->OnEvent(s, events);
}

void Crawler::OnEvent(Session* s, short events) {
    if (events & BEV_EVENT_CONNECTED) {
        auto payload = BuildVersionPayload(s->target.service, s->nonce, m_opts.user_agent);
        auto msg = BuildMessage(GetChainParams(m_opts.chain).magic, "version", payload);
        bufferevent_write(s->bev, msg.data(), msg.size());
        return;
    }
    if (events & BEV_EVENT_ERROR) {
        unsigned long ssl_err = bufferevent_get_openssl_error(s->bev);
        if (ssl_err) {
            char buf[256];
            ERR_error_string_n(ssl_err, buf, sizeof(buf));
            s->end_reason = std::string("TLS error: ") + buf;
        } else {
            int err = EVUTIL_SOCKET_ERROR();
            s->end_reason = std::string("socket error: ") + evutil_socket_error_to_string(err);
        }
        FinishSession(s);
        return;
    }
    if (events & BEV_EVENT_TIMEOUT) {
        s->end_reason = s->client_version ? "timed out waiting for verack/addr" : "timed out waiting for version (connected but peer sent nothing)";
        FinishSession(s);
        return;
    }
    if (events & BEV_EVENT_EOF) {
        s->end_reason = s->client_version ? "peer closed connection after version" : "peer closed connection before sending version";
        FinishSession(s);
    }
}

void Crawler::OnReadable(Session* s) {
    struct evbuffer* input = bufferevent_get_input(s->bev);
    size_t len = evbuffer_get_length(input);
    if (len > 0) {
        size_t old_size = s->inbuf.size();
        s->inbuf.resize(old_size + len);
        evbuffer_remove(input, s->inbuf.data() + old_size, len);
    }

    try {
        while (auto msg = TakeMessage(s->inbuf, GetChainParams(m_opts.chain).magic)) {
            ProcessMessage(s, msg->command, msg->payload);
            if (s->done) break;
        }
    } catch (const std::exception& e) {
        s->ban_seconds = 100000;  // malformed/checksum-failing traffic: treat like the original's hard ban
        s->end_reason = std::string("malformed message: ") + e.what();
        s->done = true;
    }

    if (s->done) FinishSession(s);
}

void Crawler::ProcessMessage(Session* s, const std::string& command, const std::vector<uint8_t>& payload) {
    const auto magic = GetChainParams(m_opts.chain).magic;

    if (command == "version") {
        VersionPayload v;
        try {
            v = ParseVersionPayload(payload);
        } catch (const std::exception&) {
            s->ban_seconds = 100000;
            s->done = true;
            return;
        }
        s->client_version = v.version;
        s->subver = v.subver;
        s->start_height = v.start_height;
        auto sendaddrv2 = BuildMessage(magic, "sendaddrv2");
        bufferevent_write(s->bev, sendaddrv2.data(), sendaddrv2.size());
        auto verack = BuildMessage(magic, "verack");
        bufferevent_write(s->bev, verack.data(), verack.size());
        return;
    }

    if (command == "verack") {
        if (s->want_addr) {
            auto getaddr = BuildMessage(magic, "getaddr");
            bufferevent_write(s->bev, getaddr.data(), getaddr.size());
        } else {
            s->success = true;
            s->end_reason = "ok (handshake only, addr not requested this cycle)";
            s->done = true;
        }
        return;
    }

    if (command == "addr" || command == "addrv2") {
        std::vector<AddrEntry> entries;
        try {
            entries = command == "addr" ? ParseAddrPayload(payload) : ParseAddrV2Payload(payload);
        } catch (const std::exception& e) {
            s->ban_seconds = 100000;
            s->end_reason = std::string("malformed ") + command + ": " + e.what();
            s->done = true;
            return;
        }
        int64_t now = time(nullptr);
        for (auto& e : entries) {
            uint32_t t = e.time;
            if (t <= 100000000 || t > now + 600) t = static_cast<uint32_t>(now - 5 * 86400);
            if (static_cast<int64_t>(t) > now - 604800) s->learned.push_back({e.addr, e.services, t});
            if (s->learned.size() > 1000) break;
        }
        s->success = true;
        s->end_reason = "ok (" + command + ", " + std::to_string(s->learned.size()) + " addrs)";
        s->done = true;
        return;
    }
    // Unrecognized commands (ping, sporks, etc.) are simply ignored - a
    // crawler only needs the version/verack/addr exchange.
}

void Crawler::FinishSession(Session* s) {
    if (m_opts.debug) {
        if (s->end_reason.empty()) s->end_reason = "unknown (no event recorded)";
        fprintf(stderr, "[pirate-seeder debug] %s good=%d ban=%d subver=%s reason=%s\n",
                s->target.service.ToStringIPPort().c_str(), s->success, s->ban_seconds,
                s->subver.empty() ? "-" : s->subver.c_str(), s->end_reason.c_str());
    }
    CrawlResult r;
    r.service = s->target.service;
    r.good = s->success;
    r.ban_seconds = s->ban_seconds;
    r.height = s->start_height;
    r.client_version = s->client_version;
    r.client_subversion = s->subver;
    r.our_last_success = s->target.our_last_success;
    m_db.ResultMany({r});
    if (!s->learned.empty()) m_db.Add(s->learned);

    m_sessions.erase(s);
    if (s->bev) bufferevent_free(s->bev);
    delete s;
    m_in_flight--;
}

}  // namespace seeder
