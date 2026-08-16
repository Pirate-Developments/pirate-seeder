// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// IP address / (address, port) representation, RFC-range classification,
// and outbound connection helpers (direct or via a SOCKS5 proxy).
//
// Addresses are stored BIP155-style (a network tag plus a variable-length
// raw address) rather than bitcoin-seeder's original fixed 16-byte
// IPv6-mapped representation, since that fixed layout can't hold a modern
// Tor v3 (32-byte) or I2P (32-byte) address at all. This matches how
// TreasureChest's own CNetAddr represents addresses on the wire (see
// src/netaddress.h's BIP155Network), which is what lets this crawler
// actually gossip Tor/I2P peers via `addrv2` instead of only connecting to
// ones it's told about out of band.

#pragma once

#include <cstdint>
#include <netinet/in.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <vector>

namespace seeder {

enum class Network : uint8_t {
    Unroutable = 0,
    IPv4 = 1,
    IPv6 = 2,
    // 3 (TORV2) intentionally omitted: the Tor project removed v2 onion
    // service support in 2021, and TreasureChest's own BIP155Network enum
    // keeps the numeric gap for wire compatibility rather than reusing it.
    Tor = 4,   // BIP155 TORV3: 32-byte ed25519 public key
    I2P = 5,   // BIP155 I2P: 32-byte destination hash
    Max,
};

/** IP/Tor/I2P address, stored as a (network, raw bytes) pair per BIP155. */
class NetAddr {
public:
    NetAddr() = default;
    explicit NetAddr(const struct in_addr& ipv4);
    explicit NetAddr(const struct in6_addr& ipv6);
    // Parses a numeric IP, a "<base32>.onion" / "<base32>.b32.i2p" address,
    // or (if allow_lookup) resolves a hostname.
    explicit NetAddr(const std::string& str, bool allow_lookup = false);
    // Constructs directly from a BIP155 network tag + raw address bytes, as
    // read off the wire in an addrv2 message. Throws std::invalid_argument
    // if `raw.size()` doesn't match what `net` requires.
    NetAddr(Network net, std::vector<uint8_t> raw);

    Network GetNetwork() const { return m_net; }
    const std::vector<uint8_t>& Raw() const { return m_raw; }

    bool IsIPv4() const { return m_net == Network::IPv4; }
    bool IsIPv6() const { return m_net == Network::IPv6; }
    bool IsTor() const { return m_net == Network::Tor; }
    bool IsI2P() const { return m_net == Network::I2P; }

    bool IsRFC1918() const;  // IPv4 private (10/8, 172.16/12, 192.168/16)
    bool IsRFC3927() const;  // IPv4 link-local (169.254/16)
    bool IsRFC3849() const;  // IPv6 documentation (2001:DB8::/32)
    bool IsRFC3964() const;  // IPv6 6to4 (2002::/16)
    bool IsRFC4193() const;  // IPv6 unique-local (FC00::/7)
    bool IsRFC4380() const;  // IPv6 Teredo (2001::/32)
    bool IsRFC4843() const;  // IPv6 ORCHID (2001:10::/28)
    bool IsRFC4862() const;  // IPv6 link-local (FE80::/64)
    bool IsRFC6052() const;  // IPv6 well-known NAT64 prefix (64:FF9B::/96)
    bool IsRFC6145() const;  // IPv6 rfc6145 translated (::FFFF:0:0:0/96)
    bool IsReserved() const;
    bool IsLocal() const;
    bool IsMulticast() const;
    bool IsValid() const;
    bool IsRoutable() const;

    std::string ToString() const;
    // Rough network-origin bucket, so a crawl doesn't get saturated by many
    // addresses that are really the same operator/subnet.
    std::vector<uint8_t> GetGroup() const;

    bool GetInAddr(struct in_addr* out) const;
    bool GetIn6Addr(struct in6_addr* out) const;

    friend bool operator==(const NetAddr& a, const NetAddr& b) {
        return a.m_net == b.m_net && a.m_raw == b.m_raw;
    }
    friend bool operator!=(const NetAddr& a, const NetAddr& b) { return !(a == b); }
    friend bool operator<(const NetAddr& a, const NetAddr& b) {
        if (a.m_net != b.m_net) return a.m_net < b.m_net;
        return a.m_raw < b.m_raw;
    }

private:
    Network m_net = Network::Unroutable;
    std::vector<uint8_t> m_raw;  // 4 (IPv4), 16 (IPv6), or 32 (Tor/I2P) bytes

    uint8_t Byte(int i) const { return i < static_cast<int>(m_raw.size()) ? m_raw[i] : 0; }
};

/** A NetAddr plus a TCP port. */
class Service {
public:
    Service() = default;
    Service(const NetAddr& addr, uint16_t port) : m_addr(addr), m_port(port) {}
    Service(const struct sockaddr_in& addr);
    Service(const struct sockaddr_in6& addr);
    // Parses "host", "host:port", "[ipv6]", or "[ipv6]:port". `host` may
    // also be a .onion/.b32.i2p address or (if allow_lookup) a hostname.
    explicit Service(const std::string& str, uint16_t port_default = 0, bool allow_lookup = false);

    const NetAddr& Addr() const { return m_addr; }
    uint16_t GetPort() const { return m_port; }
    void SetPort(uint16_t port) { m_port = port; }

    bool IsValid() const { return m_addr.IsValid(); }
    Network GetNetwork() const { return m_addr.GetNetwork(); }

    bool GetSockAddr(struct sockaddr_storage* out, socklen_t* out_len) const;

    std::string ToString() const;
    std::string ToStringIPPort() const;

    friend bool operator==(const Service& a, const Service& b) {
        return a.m_addr == b.m_addr && a.m_port == b.m_port;
    }
    friend bool operator<(const Service& a, const Service& b) {
        if (a.m_addr != b.m_addr) return a.m_addr < b.m_addr;
        return a.m_port < b.m_port;
    }

private:
    NetAddr m_addr;
    uint16_t m_port = 0;
};

void SplitHostPort(const std::string& in, uint16_t default_port, std::string& host_out, uint16_t& port_out);

// Per-network outbound SOCKS5 proxy configuration (used for Tor; I2P instead
// goes through the dedicated SAM client in sam.h).
void SetProxy(Network net, const Service& proxy);
std::optional<Service> GetProxy(Network net);

bool LookupHost(const std::string& name, std::vector<NetAddr>& out, unsigned max_solutions = 0, bool allow_lookup = true);
bool Lookup(const std::string& name, Service& out, uint16_t port_default = 0, bool allow_lookup = true);

// RAII wrapper around a POSIX socket fd.
class Socket {
public:
    Socket() = default;
    explicit Socket(int fd) : m_fd(fd) {}
    ~Socket() { Close(); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept : m_fd(other.m_fd) { other.m_fd = -1; }
    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) {
            Close();
            m_fd = other.m_fd;
            other.m_fd = -1;
        }
        return *this;
    }

    int Get() const { return m_fd; }
    bool Valid() const { return m_fd >= 0; }
    int Release() {
        int fd = m_fd;
        m_fd = -1;
        return fd;
    }
    void Close();

private:
    int m_fd = -1;
};

// Opens a non-blocking TCP connection directly to `addr` (must be IPv4 or
// IPv6 - proxy destinations are dialed by the caller via the proxy socket).
// The connect may still be in progress on return; select/poll/libevent for
// writability to find out whether it succeeded.
Socket ConnectSocketDirect(const Service& addr);

// Same, but blocks (via poll()) until the connection succeeds, fails, or
// `timeout_ms` elapses, returning a connected blocking-mode socket or an
// invalid one. For use by the small blocking-dial worker pool (SOCKS5/SAM
// handshakes), not the main event loop. Deliberately poll()-based rather
// than select(): with -t/--threads raised well above its default (up to
// 4000, all opening real sockets), this process's fd numbers routinely run
// past 1024, and select()'s fd_set is a fixed-size bitmap sized for exactly
// that - FD_SET on an fd >= FD_SETSIZE overruns it. poll() has no such limit.
Socket ConnectSocketBlocking(const Service& addr, int timeout_ms);

// Synchronously performs a SOCKS5 CONNECT handshake for `dest` (any network,
// including .onion, since the hostname is sent to the proxy to resolve) over
// an already-connected socket to a SOCKS5 proxy. Blocks up to `timeout_ms`.
bool Socks5Handshake(int fd, const Service& dest, int timeout_ms);

// Blocking send/receive helpers shared by every blocking-worker-pool user
// (SOCKS5, SAM, and the RPC client) - poll()-based, see ConnectSocketBlocking
// above for why not select().
bool SendAll(int fd, const void* data, size_t len);
bool RecvExact(int fd, void* buf, size_t len, int timeout_ms);

}  // namespace seeder
