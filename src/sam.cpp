// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.

#include "sam.h"

#include <cstdlib>
#include <fcntl.h>
#include <map>
#include <sys/select.h>
#include <unistd.h>

namespace seeder {
namespace {

bool SendLine(int fd, const std::string& line) {
    std::string full = line + "\n";
    size_t sent = 0;
    while (sent < full.size()) {
        ssize_t n = send(fd, full.data() + sent, full.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

std::optional<std::string> RecvLine(int fd, int timeout_ms) {
    std::string line;
    while (line.size() < 4096) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(fd, &set);
        struct timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        if (select(fd + 1, &set, nullptr, nullptr, &tv) != 1) return std::nullopt;
        char c;
        ssize_t n = recv(fd, &c, 1, 0);
        if (n <= 0) return std::nullopt;
        if (c == '\n') return line;
        if (c != '\r') line += c;
    }
    return std::nullopt;  // line too long, something is very wrong
}

// Parses SAM's `KEY=value KEY2="quoted value"` reply format.
std::map<std::string, std::string> ParseReply(const std::string& line) {
    std::map<std::string, std::string> out;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && line[i] == ' ') i++;
        size_t eq = line.find('=', i);
        if (eq == std::string::npos) break;
        std::string key = line.substr(i, eq - i);
        i = eq + 1;
        std::string value;
        if (i < line.size() && line[i] == '"') {
            i++;
            size_t end = line.find('"', i);
            if (end == std::string::npos) end = line.size();
            value = line.substr(i, end - i);
            i = end + 1;
        } else {
            size_t end = line.find(' ', i);
            if (end == std::string::npos) end = line.size();
            value = line.substr(i, end - i);
            i = end;
        }
        out[key] = value;
    }
    return out;
}

bool IsOk(const std::map<std::string, std::string>& reply) {
    auto it = reply.find("RESULT");
    return it != reply.end() && it->second == "OK";
}

}  // namespace

std::optional<SamSession> SamSession::Create(const Service& sam_addr, int timeout_ms) {
    Socket ctrl = ConnectSocketBlocking(sam_addr, timeout_ms);
    if (!ctrl.Valid()) return std::nullopt;

    if (!SendLine(ctrl.Get(), "HELLO VERSION MIN=3.0 MAX=3.3")) return std::nullopt;
    auto hello_reply = RecvLine(ctrl.Get(), timeout_ms);
    if (!hello_reply || !IsOk(ParseReply(*hello_reply))) return std::nullopt;

    std::string session_id = "pirate-seeder-" + std::to_string(getpid());
    std::string cmd = "SESSION CREATE STYLE=STREAM ID=" + session_id + " DESTINATION=TRANSIENT";
    if (!SendLine(ctrl.Get(), cmd)) return std::nullopt;
    auto session_reply = RecvLine(ctrl.Get(), timeout_ms);
    if (!session_reply || !IsOk(ParseReply(*session_reply))) return std::nullopt;

    return SamSession(sam_addr, std::move(session_id), std::move(ctrl));
}

SamSession::~SamSession() = default;
SamSession::SamSession(SamSession&& other) noexcept
    : m_sam_addr(other.m_sam_addr), m_session_id(std::move(other.m_session_id)), m_control(std::move(other.m_control)) {}
SamSession& SamSession::operator=(SamSession&& other) noexcept {
    if (this != &other) {
        m_sam_addr = other.m_sam_addr;
        m_session_id = std::move(other.m_session_id);
        m_control = std::move(other.m_control);
    }
    return *this;
}

std::optional<Socket> SamSession::Connect(const std::string& dest, int timeout_ms) const {
    Socket stream = ConnectSocketBlocking(m_sam_addr, timeout_ms);
    if (!stream.Valid()) return std::nullopt;

    if (!SendLine(stream.Get(), "HELLO VERSION MIN=3.0 MAX=3.3")) return std::nullopt;
    auto hello_reply = RecvLine(stream.Get(), timeout_ms);
    if (!hello_reply || !IsOk(ParseReply(*hello_reply))) return std::nullopt;

    std::string cmd = "STREAM CONNECT ID=" + m_session_id + " DESTINATION=" + dest + " SILENT=false";
    if (!SendLine(stream.Get(), cmd)) return std::nullopt;
    // I2P tunnel building is slow; the STATUS line can take a while to arrive.
    auto status = RecvLine(stream.Get(), timeout_ms);
    if (!status || !IsOk(ParseReply(*status))) return std::nullopt;

    return stream;
}

}  // namespace seeder
