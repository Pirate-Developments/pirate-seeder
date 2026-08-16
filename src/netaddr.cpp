// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.

#include "netaddr.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/evp.h>
#include <poll.h>
#include <stdexcept>
#include <unistd.h>

namespace seeder {
namespace {

const char kBase32Alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";

std::string EncodeBase32(const std::vector<uint8_t>& data, bool pad = false) {
    std::string ret;
    ret.reserve((data.size() + 4) / 5 * 8);
    int mode = 0, left = 0;
    for (uint8_t enc : data) {
        switch (mode) {
            case 0: ret += kBase32Alphabet[enc >> 3]; left = (enc & 7) << 2; mode = 1; break;
            case 1: ret += kBase32Alphabet[left | (enc >> 6)]; ret += kBase32Alphabet[(enc >> 1) & 31]; left = (enc & 1) << 4; mode = 2; break;
            case 2: ret += kBase32Alphabet[left | (enc >> 4)]; left = (enc & 15) << 1; mode = 3; break;
            case 3: ret += kBase32Alphabet[left | (enc >> 7)]; ret += kBase32Alphabet[(enc >> 2) & 31]; left = (enc & 3) << 3; mode = 4; break;
            case 4: ret += kBase32Alphabet[left | (enc >> 5)]; ret += kBase32Alphabet[enc & 31]; mode = 0; break;
        }
    }
    static const int kPadding[5] = {0, 6, 4, 3, 1};
    if (mode) {
        ret += kBase32Alphabet[left];
        if (pad)
            ret.append(kPadding[mode], '=');
    }
    return ret;
}

// Decodes base32 text (padding optional); returns nullopt on malformed input.
std::optional<std::vector<uint8_t>> DecodeBase32(const std::string& str) {
    static int table[256];
    static bool init = false;
    if (!init) {
        std::fill(std::begin(table), std::end(table), -1);
        for (int i = 0; i < 32; i++) table[static_cast<unsigned char>(kBase32Alphabet[i])] = i;
        init = true;
    }
    std::vector<uint8_t> ret;
    ret.reserve(str.size() * 5 / 8);
    int mode = 0, left = 0;
    for (char c : str) {
        if (c == '=') break;
        int dec = table[static_cast<unsigned char>(c)];
        if (dec == -1) return std::nullopt;
        switch (mode) {
            case 0: left = dec; mode = 1; break;
            case 1: ret.push_back((left << 3) | (dec >> 2)); left = dec & 3; mode = 2; break;
            case 2: left = (left << 5) | dec; mode = 3; break;
            case 3: ret.push_back((left << 1) | (dec >> 4)); left = dec & 15; mode = 4; break;
            case 4: ret.push_back((left << 4) | (dec >> 1)); left = dec & 1; mode = 5; break;
            case 5: left = (left << 5) | dec; mode = 6; break;
            case 6: ret.push_back((left << 2) | (dec >> 3)); left = dec & 7; mode = 7; break;
            case 7: ret.push_back((left << 5) | dec); mode = 0; break;
        }
    }
    return ret;
}

std::vector<uint8_t> Sha3_256(const uint8_t* data, size_t len) {
    std::vector<uint8_t> out(32);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    unsigned int out_len = 0;
    EVP_DigestInit_ex(ctx, EVP_sha3_256(), nullptr);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, out.data(), &out_len);
    EVP_MD_CTX_free(ctx);
    return out;
}

// Tor v3 onion addresses encode base32(pubkey(32) || checksum(2) || version(1)),
// checksum = SHA3-256(".onion checksum" || pubkey || version)[0:2]. See Tor's
// rend-spec-v3.txt section 6. Returns the 32-byte pubkey, or nullopt if the
// text isn't a validly-checksummed v3 onion address.
std::optional<std::vector<uint8_t>> DecodeOnionV3(const std::string& base32_part) {
    auto raw = DecodeBase32(base32_part);
    if (!raw || raw->size() != 35) return std::nullopt;
    const std::vector<uint8_t>& b = *raw;
    if (b[34] != 3) return std::nullopt;  // version
    std::string preimage(".onion checksum");
    preimage.append(reinterpret_cast<const char*>(b.data()), 33);
    auto digest = Sha3_256(reinterpret_cast<const uint8_t*>(preimage.data()), preimage.size());
    if (digest[0] != b[32] || digest[1] != b[33]) return std::nullopt;
    return std::vector<uint8_t>(b.begin(), b.begin() + 32);
}

std::string EncodeOnionV3(const std::vector<uint8_t>& pubkey) {
    std::string preimage(".onion checksum");
    preimage.append(reinterpret_cast<const char*>(pubkey.data()), pubkey.size());
    preimage += static_cast<char>(3);
    auto digest = Sha3_256(reinterpret_cast<const uint8_t*>(preimage.data()), preimage.size());
    std::vector<uint8_t> full = pubkey;
    full.push_back(digest[0]);
    full.push_back(digest[1]);
    full.push_back(3);
    return EncodeBase32(full) + ".onion";
}

struct ProxyEntry {
    bool set = false;
    Service addr;
};
ProxyEntry g_proxies[static_cast<size_t>(Network::Max)];

}  // namespace

void SetProxy(Network net, const Service& proxy) {
    g_proxies[static_cast<size_t>(net)] = {true, proxy};
}

std::optional<Service> GetProxy(Network net) {
    const auto& entry = g_proxies[static_cast<size_t>(net)];
    if (!entry.set) return std::nullopt;
    return entry.addr;
}

// ---- NetAddr -----------------------------------------------------------

NetAddr::NetAddr(const struct in_addr& ipv4) : m_net(Network::IPv4), m_raw(4) {
    std::memcpy(m_raw.data(), &ipv4, 4);
}

NetAddr::NetAddr(const struct in6_addr& ipv6) : m_net(Network::IPv6), m_raw(16) {
    std::memcpy(m_raw.data(), &ipv6, 16);
}

NetAddr::NetAddr(Network net, std::vector<uint8_t> raw) : m_net(net), m_raw(std::move(raw)) {
    size_t expected = 0;
    switch (net) {
        case Network::IPv4: expected = 4; break;
        case Network::IPv6: expected = 16; break;
        case Network::Tor: expected = 32; break;
        case Network::I2P: expected = 32; break;
        default: throw std::invalid_argument("unsupported network");
    }
    if (m_raw.size() != expected) throw std::invalid_argument("address size mismatch for network");
}

namespace {
// Parses a ".onion" or ".b32.i2p" address without ever going through
// LookupHost - LookupHost itself calls this to special-case such names, and
// having it instead construct a full NetAddr(str, ...) would recurse
// forever for any ordinary hostname (LookupHost -> NetAddr ctor ->
// LookupHost -> ...).
std::optional<NetAddr> TryParseOnionOrI2P(const std::string& str) {
    if (str.size() > 6 && str.compare(str.size() - 6, 6, ".onion") == 0) {
        if (auto pk = DecodeOnionV3(str.substr(0, str.size() - 6)))
            return NetAddr(Network::Tor, std::move(*pk));
        return std::nullopt;
    }
    if (str.size() > 8 && str.compare(str.size() - 8, 8, ".b32.i2p") == 0) {
        std::string b32 = str.substr(0, str.size() - 8);
        // 52 base32 chars encode exactly 32 bytes; pad to a multiple of 8
        // characters so the decoder's bit-grouping lines up.
        while (b32.size() % 8) b32 += '=';
        if (auto raw = DecodeBase32(b32); raw && raw->size() == 32)
            return NetAddr(Network::I2P, std::move(*raw));
        return std::nullopt;
    }
    return std::nullopt;
}
}  // namespace

NetAddr::NetAddr(const std::string& str, bool allow_lookup) {
    bool is_onion = str.size() > 6 && str.compare(str.size() - 6, 6, ".onion") == 0;
    bool is_i2p = !is_onion && str.size() > 8 && str.compare(str.size() - 8, 8, ".b32.i2p") == 0;
    if (is_onion || is_i2p) {
        // Whether or not it actually decodes, a name shaped like this is
        // never a hostname to resolve via DNS - stay Unroutable on failure.
        if (auto special = TryParseOnionOrI2P(str)) *this = *special;
        return;
    }

    std::vector<NetAddr> resolved;
    if (LookupHost(str, resolved, 1, allow_lookup) && !resolved.empty())
        *this = resolved[0];
}

bool NetAddr::IsRFC1918() const {
    if (!IsIPv4()) return false;
    return Byte(0) == 10 || (Byte(0) == 172 && Byte(1) >= 16 && Byte(1) <= 31) ||
           (Byte(0) == 192 && Byte(1) == 168);
}

bool NetAddr::IsRFC3927() const { return IsIPv4() && Byte(0) == 169 && Byte(1) == 254; }
bool NetAddr::IsReserved() const { return IsIPv4() && Byte(0) >= 240; }

bool NetAddr::IsRFC3849() const {
    return IsIPv6() && Byte(0) == 0x20 && Byte(1) == 0x01 && Byte(2) == 0x0D && Byte(3) == 0xB8;
}
bool NetAddr::IsRFC3964() const { return IsIPv6() && Byte(0) == 0x20 && Byte(1) == 0x02; }
bool NetAddr::IsRFC4380() const {
    return IsIPv6() && Byte(0) == 0x20 && Byte(1) == 0x01 && Byte(2) == 0x00 && Byte(3) == 0x00;
}
bool NetAddr::IsRFC4862() const {
    return IsIPv6() && Byte(0) == 0xFE && Byte(1) == 0x80 && Byte(2) == 0 && Byte(3) == 0 &&
           Byte(4) == 0 && Byte(5) == 0 && Byte(6) == 0 && Byte(7) == 0;
}
bool NetAddr::IsRFC4193() const { return IsIPv6() && (Byte(0) & 0xFE) == 0xFC; }
bool NetAddr::IsRFC6052() const {
    static const uint8_t kPrefix[12] = {0, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0};
    return IsIPv6() && std::equal(m_raw.begin(), m_raw.begin() + 12, kPrefix);
}
bool NetAddr::IsRFC6145() const {
    static const uint8_t kPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0};
    return IsIPv6() && std::equal(m_raw.begin(), m_raw.begin() + 12, kPrefix);
}
bool NetAddr::IsRFC4843() const {
    return IsIPv6() && Byte(0) == 0x20 && Byte(1) == 0x01 && Byte(2) == 0x00 && (Byte(3) & 0xF0) == 0x10;
}

bool NetAddr::IsLocal() const {
    if (IsIPv4()) return Byte(0) == 127 || Byte(0) == 0;
    if (IsIPv6()) {
        static const uint8_t kLoopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        return std::equal(m_raw.begin(), m_raw.end(), kLoopback);
    }
    return false;
}

bool NetAddr::IsMulticast() const {
    if (IsIPv4()) return (Byte(0) & 0xF0) == 0xE0;
    if (IsIPv6()) return Byte(0) == 0xFF;
    return false;
}

bool NetAddr::IsValid() const {
    if (m_net == Network::Unroutable) return false;
    if (IsRFC3849()) return false;
    if (IsIPv4()) {
        uint32_t as_int;
        std::memcpy(&as_int, m_raw.data(), 4);
        if (as_int == 0 || as_int == INADDR_NONE) return false;
    }
    if (IsIPv6()) {
        static const uint8_t kUnspecified[16] = {};
        if (std::equal(m_raw.begin(), m_raw.end(), kUnspecified)) return false;
    }
    return true;
}

bool NetAddr::IsRoutable() const {
    return IsValid() && !(IsReserved() || IsRFC1918() || IsRFC3927() || IsRFC4862() ||
                           (IsRFC4193() && !IsTor() && !IsI2P()) || IsRFC4843() || IsLocal());
}

std::string NetAddr::ToString() const {
    switch (m_net) {
        case Network::IPv4: {
            char buf[INET_ADDRSTRLEN];
            struct in_addr a;
            std::memcpy(&a, m_raw.data(), 4);
            return inet_ntop(AF_INET, &a, buf, sizeof(buf));
        }
        case Network::IPv6: {
            char buf[INET6_ADDRSTRLEN];
            struct in6_addr a;
            std::memcpy(&a, m_raw.data(), 16);
            return inet_ntop(AF_INET6, &a, buf, sizeof(buf));
        }
        case Network::Tor:
            return EncodeOnionV3(m_raw);
        case Network::I2P:
            return EncodeBase32(m_raw) + ".b32.i2p";
        default:
            return "unroutable";
    }
}

std::vector<uint8_t> NetAddr::GetGroup() const {
    std::vector<uint8_t> ret;
    if (IsLocal() || !IsRoutable()) {
        ret.push_back(255);
        return ret;
    }
    if (IsTor() || IsI2P()) {
        ret.push_back(static_cast<uint8_t>(m_net));
        ret.insert(ret.end(), m_raw.begin(), m_raw.begin() + std::min<size_t>(4, m_raw.size()));
        return ret;
    }
    if (IsIPv4()) {
        ret.push_back(static_cast<uint8_t>(Network::IPv4));
        ret.push_back(Byte(0));
        ret.push_back(Byte(1));
        return ret;
    }
    // IPv6: /32 group.
    ret.push_back(static_cast<uint8_t>(Network::IPv6));
    ret.insert(ret.end(), m_raw.begin(), m_raw.begin() + 4);
    return ret;
}

bool NetAddr::GetInAddr(struct in_addr* out) const {
    if (!IsIPv4()) return false;
    std::memcpy(out, m_raw.data(), 4);
    return true;
}

bool NetAddr::GetIn6Addr(struct in6_addr* out) const {
    if (!IsIPv6()) return false;
    std::memcpy(out, m_raw.data(), 16);
    return true;
}

// ---- Service ------------------------------------------------------------

Service::Service(const struct sockaddr_in& addr)
    : m_addr(addr.sin_addr), m_port(ntohs(addr.sin_port)) {}
Service::Service(const struct sockaddr_in6& addr)
    : m_addr(addr.sin6_addr), m_port(ntohs(addr.sin6_port)) {}

Service::Service(const std::string& str, uint16_t port_default, bool allow_lookup) {
    std::string host;
    uint16_t port = port_default;
    SplitHostPort(str, port_default, host, port);
    NetAddr addr(host, allow_lookup);
    m_addr = addr;
    m_port = port;
}

bool Service::GetSockAddr(struct sockaddr_storage* out, socklen_t* out_len) const {
    std::memset(out, 0, sizeof(*out));
    if (m_addr.IsIPv4()) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(out);
        struct in_addr a;
        if (!m_addr.GetInAddr(&a)) return false;
        sin->sin_family = AF_INET;
        sin->sin_addr = a;
        sin->sin_port = htons(m_port);
        *out_len = sizeof(*sin);
        return true;
    }
    if (m_addr.IsIPv6()) {
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(out);
        struct in6_addr a;
        if (!m_addr.GetIn6Addr(&a)) return false;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a;
        sin6->sin6_port = htons(m_port);
        *out_len = sizeof(*sin6);
        return true;
    }
    return false;
}

std::string Service::ToString() const { return ToStringIPPort(); }

std::string Service::ToStringIPPort() const {
    if (m_addr.IsIPv6())
        return "[" + m_addr.ToString() + "]:" + std::to_string(m_port);
    return m_addr.ToString() + ":" + std::to_string(m_port);
}

// ---- host/port parsing, lookups -----------------------------------------

void SplitHostPort(const std::string& in, uint16_t default_port, std::string& host_out, uint16_t& port_out) {
    port_out = default_port;
    if (!in.empty() && in.front() == '[') {
        auto close = in.find(']');
        if (close != std::string::npos) {
            host_out = in.substr(1, close - 1);
            if (close + 1 < in.size() && in[close + 1] == ':')
                port_out = static_cast<uint16_t>(std::strtoul(in.c_str() + close + 2, nullptr, 10));
            return;
        }
    }
    auto first_colon = in.find(':');
    auto last_colon = in.rfind(':');
    if (first_colon != std::string::npos && first_colon == last_colon) {
        host_out = in.substr(0, first_colon);
        port_out = static_cast<uint16_t>(std::strtoul(in.c_str() + first_colon + 1, nullptr, 10));
        return;
    }
    host_out = in;  // bare IPv6, or no port given
}

bool LookupHost(const std::string& name, std::vector<NetAddr>& out, unsigned max_solutions, bool allow_lookup) {
    out.clear();
    if (name.empty()) return false;

    if (auto special = TryParseOnionOrI2P(name)) {
        out.push_back(*special);
        return true;
    }

    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = allow_lookup ? AI_ADDRCONFIG : AI_NUMERICHOST;

    struct addrinfo* res = nullptr;
    if (getaddrinfo(name.c_str(), nullptr, &hints, &res) != 0) return false;

    for (auto* p = res; p && (max_solutions == 0 || out.size() < max_solutions); p = p->ai_next) {
        if (p->ai_family == AF_INET)
            out.emplace_back(reinterpret_cast<struct sockaddr_in*>(p->ai_addr)->sin_addr);
        else if (p->ai_family == AF_INET6)
            out.emplace_back(reinterpret_cast<struct sockaddr_in6*>(p->ai_addr)->sin6_addr);
    }
    freeaddrinfo(res);
    return !out.empty();
}

bool Lookup(const std::string& name, Service& out, uint16_t port_default, bool allow_lookup) {
    std::string host;
    uint16_t port = port_default;
    SplitHostPort(name, port_default, host, port);
    std::vector<NetAddr> addrs;
    if (!LookupHost(host, addrs, 1, allow_lookup)) return false;
    out = Service(addrs[0], port);
    return true;
}

// ---- sockets --------------------------------------------------------------

void Socket::Close() {
    if (m_fd >= 0) ::close(m_fd);
    m_fd = -1;
}

Socket ConnectSocketDirect(const Service& addr) {
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (!addr.GetSockAddr(&ss, &len)) return Socket();

    int fd = socket(reinterpret_cast<struct sockaddr*>(&ss)->sa_family, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return Socket();
    Socket sock(fd);

    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    if (connect(fd, reinterpret_cast<struct sockaddr*>(&ss), len) < 0 && errno != EINPROGRESS) {
        return Socket();
    }
    return sock;
}

Socket ConnectSocketBlocking(const Service& addr, int timeout_ms) {
    Socket sock = ConnectSocketDirect(addr);
    if (!sock.Valid()) return Socket();

    // POLLOUT is what a successful connect() reports, but a failed one can
    // surface as POLLERR/POLLHUP instead (platform-dependent) - accept any
    // of them and let the SO_ERROR check below sort out which it was, same
    // as the old select()-on-writability approach did implicitly.
    struct pollfd pfd{sock.Get(), POLLOUT, 0};
    if (poll(&pfd, 1, timeout_ms) != 1 || !(pfd.revents & (POLLOUT | POLLERR | POLLHUP))) return Socket();

    int err = 0;
    socklen_t len = sizeof(err);
    if (getsockopt(sock.Get(), SOL_SOCKET, SO_ERROR, &err, &len) < 0 || err != 0) return Socket();

    int flags = fcntl(sock.Get(), F_GETFL, 0);
    fcntl(sock.Get(), F_SETFL, flags & ~O_NONBLOCK);
    return sock;
}

namespace {
bool RecvExact(int fd, void* buf, size_t len, int timeout_ms) {
    size_t got = 0;
    auto* p = static_cast<uint8_t*>(buf);
    while (got < len) {
        struct pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, timeout_ms) <= 0) return false;
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}
bool SendAll(int fd, const void* buf, size_t len) {
    const auto* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
}  // namespace

bool Socks5Handshake(int fd, const Service& dest, int timeout_ms) {
    const std::string host = dest.Addr().ToString();
    if (host.size() > 255) return false;

    const uint8_t greeting[3] = {0x05, 0x01, 0x00};
    if (!SendAll(fd, greeting, sizeof(greeting))) return false;
    uint8_t resp1[2];
    if (!RecvExact(fd, resp1, 2, timeout_ms)) return false;
    if (resp1[0] != 0x05 || resp1[1] != 0x00) return false;

    std::string req;
    req += static_cast<char>(0x05);
    req += static_cast<char>(0x01);  // CONNECT
    req += static_cast<char>(0x00);  // reserved
    req += static_cast<char>(0x03);  // ATYP = domain name (let the proxy resolve it)
    req += static_cast<char>(host.size());
    req += host;
    uint16_t port = dest.GetPort();
    req += static_cast<char>((port >> 8) & 0xFF);
    req += static_cast<char>(port & 0xFF);
    if (!SendAll(fd, req.data(), req.size())) return false;

    uint8_t resp2[4];
    if (!RecvExact(fd, resp2, 4, timeout_ms)) return false;
    if (resp2[0] != 0x05 || resp2[1] != 0x00 || resp2[3] > 0x04 || resp2[3] == 0) return false;

    size_t addr_len = 0;
    switch (resp2[3]) {
        case 0x01: addr_len = 4; break;
        case 0x04: addr_len = 16; break;
        case 0x03: {
            uint8_t n;
            if (!RecvExact(fd, &n, 1, timeout_ms)) return false;
            addr_len = n;
            break;
        }
        default: return false;
    }
    std::vector<uint8_t> skip(addr_len + 2);  // bound address + port
    return RecvExact(fd, skip.data(), skip.size(), timeout_ms);
}

}  // namespace seeder
