// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.

#include "dns_server.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <random>
#include <sys/socket.h>
#include <unistd.h>

#include "varint.h"

namespace seeder {
namespace {

constexpr size_t kMaxUdpReply = 512;      // classic (non-EDNS0) DNS-over-UDP limit
constexpr size_t kMaxJumps = 64;          // hard bound on compression-pointer chains
constexpr size_t kMaxLabelLen = 63;
constexpr size_t kMaxNameLen = 255;

enum class QType : uint16_t { A = 1, NS = 2, SOA = 6, AAAA = 28, ANY = 255 };
enum class QClass : uint16_t { IN = 1, ANY = 255 };

std::mt19937& Rng() {
    static thread_local std::mt19937 rng(std::random_device{}());
    return rng;
}

std::string ToLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
    return s;
}

// Iteratively decodes a (possibly compressed) name starting at `start`.
// `consumed` is set to how many bytes of the *original, non-jumped* stream
// the name occupied (i.e. where parsing should resume for what follows the
// name in the question/record). Returns false on any malformed input.
bool ParseName(const uint8_t* buf, size_t len, size_t start, std::string& name_out, size_t& consumed) {
    name_out.clear();
    size_t pos = start;
    bool jumped = false;
    size_t jumps = 0;
    bool first = true;

    for (;;) {
        if (pos >= len) return false;
        uint8_t label_len = buf[pos];

        if (label_len == 0) {
            pos += 1;
            if (!jumped) consumed = pos - start;
            return name_out.size() <= kMaxNameLen;
        }
        if ((label_len & 0xC0) == 0xC0) {
            if (pos + 1 >= len) return false;
            size_t target = ((static_cast<size_t>(label_len) & 0x3F) << 8) | buf[pos + 1];
            if (!jumped) {
                consumed = pos + 2 - start;
                jumped = true;
            }
            if (++jumps > kMaxJumps) return false;
            if (target >= pos) return false;  // must point strictly backward - forbids loops
            pos = target;
            continue;
        }
        if (label_len > kMaxLabelLen) return false;
        if (pos + 1 + label_len > len) return false;
        if (!first) name_out += '.';
        first = false;
        name_out.append(reinterpret_cast<const char*>(buf + pos + 1), label_len);
        pos += 1 + label_len;
        if (name_out.size() > kMaxNameLen) return false;
    }
}

void WriteU16BE(ByteWriter& w, uint16_t v) { w.U8((v >> 8) & 0xFF); w.U8(v & 0xFF); }
void WriteU32BE(ByteWriter& w, uint32_t v) {
    w.U8((v >> 24) & 0xFF); w.U8((v >> 16) & 0xFF); w.U8((v >> 8) & 0xFF); w.U8(v & 0xFF);
}

void WriteNamePointer(ByteWriter& w, uint16_t offset) {
    w.U8(0xC0 | ((offset >> 8) & 0x3F));
    w.U8(offset & 0xFF);
}

void WriteNameLiteral(ByteWriter& w, const std::string& name) {
    size_t start = 0;
    while (start < name.size()) {
        size_t dot = name.find('.', start);
        size_t end = (dot == std::string::npos) ? name.size() : dot;
        size_t label_len = end - start;
        if (label_len > 0 && label_len <= kMaxLabelLen) {
            w.U8(static_cast<uint8_t>(label_len));
            w.Raw(reinterpret_cast<const uint8_t*>(name.data() + start), label_len);
        }
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    w.U8(0);
}

// Writes NAME(pointer to `question_offset`) TYPE CLASS TTL, leaving the
// caller to append RDLENGTH + RDATA. Returns the position where the
// 2-byte RDLENGTH placeholder must later be patched.
void WriteRecordHeader(ByteWriter& w, uint16_t question_offset, QType type, int ttl) {
    WriteNamePointer(w, question_offset);
    WriteU16BE(w, static_cast<uint16_t>(type));
    WriteU16BE(w, static_cast<uint16_t>(QClass::IN));
    WriteU32BE(w, static_cast<uint32_t>(ttl));
}

void WriteRecordA(ByteWriter& w, uint16_t q_off, int ttl, const NetAddr& ip) {
    WriteRecordHeader(w, q_off, QType::A, ttl);
    WriteU16BE(w, 4);
    // Zero-initialized: GetInAddr() only fills `a` when `ip` is actually
    // IPv4, leaving it untouched on a type mismatch. Callers are only
    // supposed to reach here after checking IsIPv4(), but this keeps a
    // future caller mistake from writing uninitialized stack bytes onto the
    // wire as a forged record instead of an all-zeros one.
    struct in_addr a{};
    ip.GetInAddr(&a);
    w.Raw(reinterpret_cast<const uint8_t*>(&a), 4);
}

void WriteRecordAAAA(ByteWriter& w, uint16_t q_off, int ttl, const NetAddr& ip) {
    WriteRecordHeader(w, q_off, QType::AAAA, ttl);
    WriteU16BE(w, 16);
    struct in6_addr a{};  // see WriteRecordA's comment
    ip.GetIn6Addr(&a);
    w.Raw(reinterpret_cast<const uint8_t*>(&a), 16);
}

void WriteRecordNs(ByteWriter& w, uint16_t q_off, int ttl, const std::string& ns) {
    WriteRecordHeader(w, q_off, QType::NS, ttl);
    size_t len_pos = w.bytes.size();
    WriteU16BE(w, 0);  // placeholder
    WriteNameLiteral(w, ns);
    uint16_t rdlen = static_cast<uint16_t>(w.bytes.size() - len_pos - 2);
    w.bytes[len_pos] = (rdlen >> 8) & 0xFF;
    w.bytes[len_pos + 1] = rdlen & 0xFF;
}

void WriteRecordSoa(ByteWriter& w, uint16_t q_off, int ttl, const std::string& ns, const std::string& mbox) {
    WriteRecordHeader(w, q_off, QType::SOA, ttl);
    size_t len_pos = w.bytes.size();
    WriteU16BE(w, 0);
    WriteNameLiteral(w, ns);
    WriteNameLiteral(w, mbox);
    WriteU32BE(w, static_cast<uint32_t>(time(nullptr)));  // serial
    WriteU32BE(w, 604800);                                // refresh
    WriteU32BE(w, 86400);                                 // retry
    WriteU32BE(w, 2592000);                               // expire
    WriteU32BE(w, 604800);                                // minimum
    uint16_t rdlen = static_cast<uint16_t>(w.bytes.size() - len_pos - 2);
    w.bytes[len_pos] = (rdlen >> 8) & 0xFF;
    w.bytes[len_pos + 1] = rdlen & 0xFF;
}

}  // namespace

DnsServer::DnsServer(Options opts, AddrDb& db) : m_opts(std::move(opts)), m_db(db) {}
DnsServer::~DnsServer() {
    if (m_event) event_free(m_event);
}

bool DnsServer::Start(struct event_base* base) {
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    m_socket = Socket(fd);

    int off = 0;
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));  // dual-stack: accept IPv4-mapped too
    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_any;
    addr.sin6_port = htons(m_opts.port);
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) return false;

    evutil_make_socket_nonblocking(fd);
    m_event = event_new(base, fd, EV_READ | EV_PERSIST, &DnsServer::ReadCallback, this);
    if (!m_event) return false;
    return event_add(m_event, nullptr) == 0;
}

void DnsServer::ReadCallback(evutil_socket_t, short, void* arg) {
    static_cast<DnsServer*>(arg)->OnReadable();
}

void DnsServer::OnReadable() {
    uint8_t buf[2048];
    struct sockaddr_storage from{};
    socklen_t from_len = sizeof(from);

    for (;;) {  // drain the socket - edge-triggered-friendly and avoids per-packet event re-arm overhead
        ssize_t n = recvfrom(m_socket.Get(), buf, sizeof(buf), 0, reinterpret_cast<struct sockaddr*>(&from), &from_len);
        if (n <= 0) return;
        m_request_count++;

        std::vector<uint8_t> reply;
        try {
            reply = Handle(buf, static_cast<size_t>(n));
        } catch (const std::exception&) {
            continue;  // malformed query - drop it rather than reply with garbage
        }
        if (!reply.empty())
            sendto(m_socket.Get(), reply.data(), reply.size(), 0, reinterpret_cast<struct sockaddr*>(&from), from_len);
    }
}

std::vector<NetAddr> DnsServer::GetAddrs(uint64_t requested_services, bool want_v4, bool want_v6, int max) {
    std::lock_guard<std::mutex> lock(m_cache_mutex);
    Cache& c = m_cache[requested_services];
    time_t now = time(nullptr);
    c.hits++;
    // Same intent as the original's cacheHit() heuristic: refresh more
    // eagerly while a filter bucket is popular, settle to at most once per
    // 5s once it's been sampled enough that a fresh shuffle isn't needed.
    bool stale = c.addrs.empty() || (c.hits > c.addrs.size() * c.addrs.size() / 400) ||
                 (c.hits * c.hits > c.addrs.size() / 20 && now - c.fetched_at > 5);
    if (stale) {
        std::set<NetAddr> ips;
        m_db.GetIPs(ips, requested_services, 1000);
        m_db_query_count++;
        c.addrs.assign(ips.begin(), ips.end());
        std::shuffle(c.addrs.begin(), c.addrs.end(), Rng());
        c.hits = 0;
        c.fetched_at = now;
    }

    std::vector<NetAddr> out;
    for (const auto& a : c.addrs) {
        if (static_cast<int>(out.size()) >= max) break;
        if ((want_v4 && a.IsIPv4()) || (want_v6 && a.IsIPv6())) out.push_back(a);
    }
    return out;
}

std::vector<uint8_t> DnsServer::Handle(const uint8_t* in, size_t in_len) {
    if (in_len < 12) return {};

    uint8_t flags1 = in[2];
    if (flags1 & 0x80) return {};        // it's a response, not a query - ignore
    if (((flags1 & 0x78) >> 3) != 0) {   // non-zero opcode: reply NOTIMP, no question echoed
        ByteWriter w;
        w.U8(in[0]); w.U8(in[1]);
        w.U8(flags1 & ~0x02);
        w.U8(0x80 | 0x04);  // QR=1, RCODE=NOTIMP(4)
        for (int i = 0; i < 6; i++) w.U8(0);
        return w.bytes;
    }

    uint16_t qdcount = (static_cast<uint16_t>(in[4]) << 8) | in[5];
    if (qdcount != 1) return {};  // 0 or >1 questions: original silently drops these too

    size_t name_start = 12;
    std::string name;
    size_t name_len = 0;
    if (!ParseName(in, in_len, name_start, name, name_len)) return {};
    size_t after_name = name_start + name_len;
    if (after_name + 4 > in_len) return {};

    auto qtype = static_cast<QType>((static_cast<uint16_t>(in[after_name]) << 8) | in[after_name + 1]);
    auto qclass = static_cast<QClass>((static_cast<uint16_t>(in[after_name + 2]) << 8) | in[after_name + 3]);

    bool class_ok = qclass == QClass::IN || qclass == QClass::ANY;

    // Match either the bare configured host, or bitcoin-seeder's
    // "x<hex-service-flags>.<host>" filtered-query convention.
    std::string lower_name = ToLower(name);
    std::string lower_host = ToLower(m_opts.host);
    uint64_t requested_services = 0;
    bool name_ok = lower_name == lower_host;
    if (!name_ok && lower_name.size() > lower_host.size() + 2 && lower_name[0] == 'x' &&
        lower_name.compare(lower_name.size() - lower_host.size() - 1, lower_host.size() + 1, "." + lower_host) == 0) {
        std::string hex = lower_name.substr(1, lower_name.size() - lower_host.size() - 2);
        if (!hex.empty() && hex.size() <= 16 && hex.find_first_not_of("0123456789abcdef") == std::string::npos) {
            uint64_t flags = std::stoull(hex, nullptr, 16);
            if (m_opts.filter_whitelist.count(flags)) {
                requested_services = flags;
                name_ok = true;
            }
        }
    }

    ByteWriter w;
    w.U8(in[0]); w.U8(in[1]);            // id
    w.U8((flags1 & ~0x02) | 0x80);        // QR=1, TC=0, keep RD as sent
    uint8_t flags2_error = name_ok ? 0 : 5;  // RCODE 5 = REFUSED
    w.U8(0x00 | flags2_error);             // RA=0, RCODE

    if (!name_ok) {
        for (int i = 0; i < 6; i++) w.U8(0);
        return w.bytes;
    }

    WriteU16BE(w, 1);  // QDCOUNT
    size_t ancount_pos, nscount_pos;
    WriteU16BE(w, 0); ancount_pos = w.bytes.size() - 2;
    WriteU16BE(w, 0); nscount_pos = w.bytes.size() - 2;
    WriteU16BE(w, 0);  // ARCOUNT

    // Echo the question verbatim.
    w.Raw(in + 12, after_name + 4 - 12);

    const uint16_t q_off = 12;
    int answers = 0;

    auto room_left = [&] { return w.bytes.size() < kMaxUdpReply ? kMaxUdpReply - w.bytes.size() : 0; };

    if ((qtype == QType::NS || qtype == QType::ANY) && class_ok && room_left() > 32) {
        WriteRecordNs(w, q_off, m_opts.ns_ttl, m_opts.ns);
        answers++;
    }
    if ((qtype == QType::SOA || qtype == QType::ANY) && class_ok && !m_opts.mbox.empty() && room_left() > 64) {
        WriteRecordSoa(w, q_off, m_opts.ns_ttl, m_opts.ns, m_opts.mbox);
        answers++;
    }
    if ((qtype == QType::A || qtype == QType::AAAA || qtype == QType::ANY) && class_ok) {
        bool want_v4 = qtype == QType::A || qtype == QType::ANY;
        bool want_v6 = qtype == QType::AAAA || qtype == QType::ANY;
        for (const auto& addr : GetAddrs(requested_services, want_v4, want_v6, 32)) {
            size_t need = addr.IsIPv4() ? 14 : 26;
            if (room_left() < need) break;
            if (addr.IsIPv4())
                WriteRecordA(w, q_off, m_opts.data_ttl, addr);
            else
                WriteRecordAAAA(w, q_off, m_opts.data_ttl, addr);
            answers++;
        }
    }

    bool wrote_ns = qtype == QType::NS || qtype == QType::ANY;
    int authority = 0;
    if (answers > 0 && !wrote_ns) {
        if (room_left() > 32) {
            WriteRecordNs(w, q_off, m_opts.ns_ttl, m_opts.ns);
            authority++;
        }
    } else if (answers == 0) {
        // Negative response: SOA in authority, not NS, to avoid a referral loop.
        WriteRecordSoa(w, q_off, m_opts.ns_ttl, m_opts.ns, m_opts.mbox);
        authority++;
    }

    w.bytes[ancount_pos] = (answers >> 8) & 0xFF;
    w.bytes[ancount_pos + 1] = answers & 0xFF;
    w.bytes[nscount_pos] = (authority >> 8) & 0xFF;
    w.bytes[nscount_pos + 1] = authority & 0xFF;
    w.bytes[2] |= 0x04;  // AA

    return w.bytes;
}

}  // namespace seeder
