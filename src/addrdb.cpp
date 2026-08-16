// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.

#include "addrdb.h"

#include "wire.h"

#include <cmath>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <random>

#include "varint.h"

namespace seeder {
namespace {

std::mt19937& Rng() {
    static thread_local std::mt19937 rng(std::random_device{}());
    return rng;
}

int RandInt(int bound) {
    if (bound <= 0) return 0;
    return static_cast<int>(Rng()() % static_cast<unsigned>(bound));
}

constexpr int64_t kMinRetrySeconds = 1000;
const std::array<uint8_t, 4> kDbMagic = {'P', 'S', 'D', 'B'};
constexpr uint8_t kDbFormatVersion = 1;

void WriteService(ByteWriter& w, const Service& s) {
    w.U8(static_cast<uint8_t>(s.GetNetwork()));
    const auto& raw = s.Addr().Raw();
    w.U8(static_cast<uint8_t>(raw.size()));
    w.Raw(raw);
    w.U16LE(s.GetPort());
}

Service ReadService(ByteReader& r) {
    auto net = static_cast<Network>(r.U8());
    uint8_t len = r.U8();
    auto raw = r.Raw(len);
    uint16_t port = r.U16LE();
    if (net == Network::Unroutable || net >= Network::Max) return Service();
    return Service(NetAddr(net, std::move(raw)), port);
}

void WriteStat(ByteWriter& w, const AddrStat& s) {
    // Stored as fixed 32-bit IEEE-754, independent of host endianness/type width.
    uint32_t bits;
    static_assert(sizeof(float) == sizeof(uint32_t));
    std::memcpy(&bits, &s.weight, 4); w.U32LE(bits);
    std::memcpy(&bits, &s.count, 4); w.U32LE(bits);
    std::memcpy(&bits, &s.reliability, 4); w.U32LE(bits);
}

AddrStat ReadStat(ByteReader& r) {
    AddrStat s;
    uint32_t bits;
    bits = r.U32LE(); std::memcpy(&s.weight, &bits, 4);
    bits = r.U32LE(); std::memcpy(&s.count, &bits, 4);
    bits = r.U32LE(); std::memcpy(&s.reliability, &bits, 4);
    return s;
}

}  // namespace

void AddrStat::Update(bool good, double age_seconds, double tau_seconds) {
    double f = std::exp(-age_seconds / tau_seconds);
    reliability = static_cast<float>(reliability * f + (good ? (1.0 - f) : 0.0));
    count = static_cast<float>(count * f + 1);
    weight = static_cast<float>(weight * f + (1.0 - f));
}

AddrReport AddrInfo::GetReport() const {
    AddrReport r;
    r.ip = ip;
    r.client_version = client_version;
    r.client_subversion = client_subversion;
    r.blocks = blocks;
    r.uptime[0] = stat_2h.reliability;
    r.uptime[1] = stat_8h.reliability;
    r.uptime[2] = stat_1d.reliability;
    r.uptime[3] = stat_1w.reliability;
    r.uptime[4] = stat_1m.reliability;
    r.last_success = our_last_success;
    r.services = services;
    r.good = IsGood(ip.GetPort());  // caller-visible port doubles as "was this our expected port"
    return r;
}

bool AddrInfo::IsGood(uint16_t expected_port) const {
    if (ip.GetPort() != expected_port) return false;
    if (!(services & kNodeNetwork)) return false;
    if (!ip.Addr().IsRoutable()) return false;
    if (client_version && client_version < kRequireProtocolVersion) return false;

    if (total <= 3 && success * 2 >= total) return true;

    if (stat_2h.reliability > 0.85 && stat_2h.count > 2) return true;
    if (stat_8h.reliability > 0.70 && stat_8h.count > 4) return true;
    if (stat_1d.reliability > 0.55 && stat_1d.count > 8) return true;
    if (stat_1w.reliability > 0.45 && stat_1w.count > 16) return true;
    if (stat_1m.reliability > 0.35 && stat_1m.count > 32) return true;

    return false;
}

int AddrInfo::GetBanTime(uint16_t expected_port) const {
    if (IsGood(expected_port)) return 0;
    if (client_version && client_version < 31900) return 7 * 86400;
    if (stat_1m.reliability - stat_1m.weight + 1.0 < 0.15 && stat_1m.count > 32) return 30 * 86400;
    if (stat_1w.reliability - stat_1w.weight + 1.0 < 0.10 && stat_1w.count > 16) return 7 * 86400;
    if (stat_1d.reliability - stat_1d.weight + 1.0 < 0.05 && stat_1d.count > 8) return 1 * 86400;
    return 0;
}

int AddrInfo::GetIgnoreTime() const {
    if (stat_1m.reliability - stat_1m.weight + 1.0 < 0.20 && stat_1m.count > 2) return 10 * 86400;
    if (stat_1w.reliability - stat_1w.weight + 1.0 < 0.16 && stat_1w.count > 2) return 3 * 86400;
    if (stat_1d.reliability - stat_1d.weight + 1.0 < 0.12 && stat_1d.count > 2) return 8 * 3600;
    if (stat_8h.reliability - stat_8h.weight + 1.0 < 0.08 && stat_8h.count > 2) return 2 * 3600;
    return 0;
}

void AddrInfo::Update(bool good) {
    int64_t now = time(nullptr);
    if (our_last_try == 0) our_last_try = now - kMinRetrySeconds;
    double age = static_cast<double>(now - our_last_try);
    last_try = now;
    our_last_try = now;
    total++;
    if (good) {
        success++;
        our_last_success = now;
    }
    stat_2h.Update(good, age, 3600 * 2);
    stat_8h.Update(good, age, 3600 * 8);
    stat_1d.Update(good, age, 3600 * 24);
    stat_1w.Update(good, age, 3600 * 24 * 7);
    stat_1m.Update(good, age, 3600 * 24 * 30);
    int ign = GetIgnoreTime();
    if (ign && (ignore_till == 0 || ignore_till < ign + now)) ignore_till = ign + now;
}

// ---- AddrDb ---------------------------------------------------------------

void AddrDb::AddLocked(const DiscoveredAddr& addr, bool force) {
    if (!force && !addr.service.Addr().IsRoutable()) return;

    if (auto ban_it = banned.find(addr.service); ban_it != banned.end()) {
        if (force || (ban_it->second < time(nullptr) && addr.time > ban_it->second))
            banned.erase(ban_it);
        else
            return;
    }

    if (auto it = m_service_to_id.find(addr.service); it != m_service_to_id.end()) {
        AddrInfo& info = m_id_to_info[it->second];
        if (static_cast<int64_t>(addr.time) > info.last_try || info.services != addr.services) {
            info.last_try = addr.time;
            info.services |= addr.services;
        }
        if (force) info.ignore_till = 0;
        return;
    }

    AddrInfo info;
    info.ip = addr.service;
    info.services = addr.services;
    info.last_try = addr.time;
    int id = m_next_id++;
    m_id_to_info[id] = info;
    m_service_to_id[addr.service] = id;
    m_unknown_id.insert(id);
}

void AddrDb::Add(const DiscoveredAddr& addr, bool force) {
    std::unique_lock lock(m_mutex);
    AddLocked(addr, force);
}

void AddrDb::Add(const std::vector<DiscoveredAddr>& addrs, bool force) {
    std::unique_lock lock(m_mutex);
    for (const auto& a : addrs) AddLocked(a, force);
}

bool AddrDb::GetOneLocked(CrawlResult& out, int& wait_hint) {
    int64_t now = time(nullptr);
    size_t total = m_unknown_id.size() + m_our_id.size();
    if (total == 0) {
        wait_hint = 5;
        return false;
    }
    for (;;) {
        int chosen = RandInt(static_cast<int>(total));
        int id;
        if (static_cast<size_t>(chosen) < m_unknown_id.size()) {
            auto it = std::prev(m_unknown_id.end());
            id = *it;
            m_unknown_id.erase(it);
        } else {
            id = m_our_id.front();
            if (now - m_id_to_info[id].our_last_try < kMinRetrySeconds) return false;
            m_our_id.pop_front();
        }
        AddrInfo& info = m_id_to_info[id];
        if (info.ignore_till && info.ignore_till < now) {
            m_our_id.push_back(id);
            info.our_last_try = now;
            continue;
        }
        out.service = info.ip;
        out.our_last_success = info.our_last_success;
        return true;
    }
}

void AddrDb::GetMany(std::vector<CrawlResult>& out, int max, int& wait_hint) {
    std::unique_lock lock(m_mutex);
    while (max-- > 0) {
        CrawlResult r;
        if (!GetOneLocked(r, wait_hint)) return;
        out.push_back(r);
    }
}

void AddrDb::ResultMany(const std::vector<CrawlResult>& results) {
    std::unique_lock lock(m_mutex);
    for (const auto& r : results) {
        auto it = m_service_to_id.find(r.service);
        if (it == m_service_to_id.end()) continue;
        int id = it->second;
        m_unknown_id.erase(id);

        if (r.good) {
            banned.erase(r.service);
            AddrInfo& info = m_id_to_info[id];
            info.client_version = r.client_version;
            info.client_subversion = r.client_subversion;
            info.blocks = r.height;
            info.Update(true);
            if (info.IsGood(m_expected_port)) m_good_id.insert(id);
            m_our_id.push_back(id);
        } else {
            AddrInfo& info = m_id_to_info[id];
            info.Update(false);
            int ban = r.ban_seconds;
            int required = info.GetBanTime(m_expected_port);
            if (required > ban) ban = required;
            if (ban > 0) {
                banned[info.ip] = ban + time(nullptr);
                m_service_to_id.erase(info.ip);
                m_good_id.erase(id);
                m_id_to_info.erase(id);
            } else {
                m_good_id.erase(id);
                m_our_id.push_back(id);
            }
        }
    }
}

void AddrDb::SkipMany(const std::vector<Service>& services) {
    std::unique_lock lock(m_mutex);
    for (const auto& service : services) {
        auto it = m_service_to_id.find(service);
        if (it == m_service_to_id.end()) continue;
        m_our_id.push_back(it->second);
    }
}

void AddrDb::GetIPs(std::set<NetAddr>& out, uint64_t requested_services, int max) {
    std::shared_lock lock(m_mutex);
    if (m_good_id.empty()) {
        int id = -1;
        if (!m_our_id.empty())
            id = m_our_id.front();
        else if (!m_unknown_id.empty())
            id = *m_unknown_id.begin();
        if (id >= 0 && (m_id_to_info[id].services & requested_services) == requested_services)
            out.insert(m_id_to_info[id].ip.Addr());
        return;
    }

    std::vector<int> filtered;
    for (int id : m_good_id)
        if ((m_id_to_info[id].services & requested_services) == requested_services) filtered.push_back(id);
    if (filtered.empty()) return;

    if (max > static_cast<int>(filtered.size()) / 2) max = static_cast<int>(filtered.size()) / 2;
    if (max < 1) max = 1;

    std::set<int> chosen;
    while (static_cast<int>(chosen.size()) < max) chosen.insert(filtered[RandInt(static_cast<int>(filtered.size()))]);
    for (int id : chosen) out.insert(m_id_to_info[id].ip.Addr());
}

void AddrDb::GetStats(AddrDbStats& out) const {
    std::shared_lock lock(m_mutex);
    out.banned = static_cast<int>(banned.size());
    out.avail = static_cast<int>(m_id_to_info.size());
    out.tracked = static_cast<int>(m_our_id.size());
    out.good = static_cast<int>(m_good_id.size());
    out.new_ = static_cast<int>(m_unknown_id.size());
    out.age = m_our_id.empty() ? 0 : static_cast<int>(time(nullptr) - m_id_to_info.at(m_our_id.front()).our_last_try);

    for (const auto& [id, info] : m_id_to_info) {
        AddrDbStats::NetworkCounts* net_counts = nullptr;
        switch (info.ip.GetNetwork()) {
            case Network::IPv4: net_counts = &out.ipv4; break;
            case Network::IPv6: net_counts = &out.ipv6; break;
            case Network::Tor:  net_counts = &out.tor;  break;
            case Network::I2P:  net_counts = &out.i2p;  break;
            default: continue;  // Unroutable entries aren't kept in m_id_to_info anyway
        }
        net_counts->avail++;
        if (m_good_id.count(id)) net_counts->good++;
    }
}

void AddrDb::ResetIgnores() {
    std::unique_lock lock(m_mutex);
    for (auto& [id, info] : m_id_to_info) info.ignore_till = 0;
}

std::vector<AddrReport> AddrDb::GetAll() const {
    std::shared_lock lock(m_mutex);
    std::vector<AddrReport> ret;
    for (int id : m_our_id) {
        const AddrInfo& info = m_id_to_info.at(id);
        if (info.success > 0) ret.push_back(info.GetReport());
    }
    return ret;
}

bool AddrDb::Save(const std::string& path) const {
    std::shared_lock lock(m_mutex);
    ByteWriter w;
    w.Raw(kDbMagic.data(), kDbMagic.size());
    w.U8(kDbFormatVersion);
    w.U32LE(static_cast<uint32_t>(m_our_id.size() + m_unknown_id.size()));
    auto write_info = [&](const AddrInfo& info) {
        WriteService(w, info.ip);
        w.U64LE(info.services);
        w.I64LE(info.last_try);
        w.I64LE(info.our_last_try);
        w.I64LE(info.our_last_success);
        w.I64LE(info.ignore_till);
        WriteStat(w, info.stat_2h);
        WriteStat(w, info.stat_8h);
        WriteStat(w, info.stat_1d);
        WriteStat(w, info.stat_1w);
        WriteStat(w, info.stat_1m);
        w.I32LE(info.total);
        w.I32LE(info.success);
        w.I32LE(info.client_version);
        w.Str(info.client_subversion);
        w.I32LE(info.blocks);
    };
    for (int id : m_our_id) write_info(m_id_to_info.at(id));
    for (int id : m_unknown_id) write_info(m_id_to_info.at(id));

    w.U32LE(static_cast<uint32_t>(banned.size()));
    for (const auto& [service, unban_time] : banned) {
        WriteService(w, service);
        w.I64LE(unban_time);
    }

    std::string tmp_path = path + ".new";
    {
        std::ofstream f(tmp_path, std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f.write(reinterpret_cast<const char*>(w.bytes.data()), static_cast<std::streamsize>(w.bytes.size()));
        if (!f) return false;
    }
    return std::rename(tmp_path.c_str(), path.c_str()) == 0;
}

bool AddrDb::Load(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());

    try {
        ByteReader r(data);
        auto magic = r.Raw(4);
        if (!std::equal(magic.begin(), magic.end(), kDbMagic.begin())) return false;
        if (r.U8() != kDbFormatVersion) return false;

        std::unique_lock lock(m_mutex);
        uint32_t count = r.U32LE();
        for (uint32_t i = 0; i < count; i++) {
            AddrInfo info;
            info.ip = ReadService(r);
            info.services = r.U64LE();
            info.last_try = r.I64LE();
            info.our_last_try = r.I64LE();
            info.our_last_success = r.I64LE();
            info.ignore_till = r.I64LE();
            info.stat_2h = ReadStat(r);
            info.stat_8h = ReadStat(r);
            info.stat_1d = ReadStat(r);
            info.stat_1w = ReadStat(r);
            info.stat_1m = ReadStat(r);
            info.total = r.I32LE();
            info.success = r.I32LE();
            info.client_version = r.I32LE();
            info.client_subversion = r.Str();
            info.blocks = r.I32LE();

            if (info.GetBanTime(m_expected_port)) continue;  // don't resurrect still-banned entries
            int id = m_next_id++;
            m_id_to_info[id] = info;
            m_service_to_id[info.ip] = id;
            if (info.our_last_try) {
                m_our_id.push_back(id);
                if (info.IsGood(m_expected_port)) m_good_id.insert(id);
            } else {
                m_unknown_id.insert(id);
            }
        }

        uint32_t ban_count = r.U32LE();
        for (uint32_t i = 0; i < ban_count; i++) {
            Service s = ReadService(r);
            int64_t unban_time = r.I64LE();
            banned[s] = unban_time;
        }
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

}  // namespace seeder
