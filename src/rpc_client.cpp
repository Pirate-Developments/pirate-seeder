// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.

#include "rpc_client.h"

#include <algorithm>
#include <cctype>
#include <openssl/evp.h>

#include "json.h"

namespace seeder {
namespace {

std::string Base64Encode(const std::string& in) {
    std::string out(4 * ((in.size() + 2) / 3) + 1, '\0');
    int len = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                               reinterpret_cast<const unsigned char*>(in.data()), static_cast<int>(in.size()));
    out.resize(static_cast<size_t>(len));
    return out;
}

std::string ToLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
    return s;
}

// Reads one CRLF-terminated line, bounded so a misbehaving/malicious HTTP
// server can't force unbounded buffering. Strips the trailing CRLF/LF.
std::optional<std::string> RecvLineCrlf(int fd, int timeout_ms, size_t max_len) {
    std::string line;
    while (line.size() < max_len) {
        char c;
        if (!RecvExact(fd, &c, 1, timeout_ms)) return std::nullopt;
        if (c == '\n') {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return line;
        }
        line += c;
    }
    return std::nullopt;
}

}  // namespace

std::optional<NetworkInfo> QueryNetworkInfo(const RpcCredentials& creds, int timeout_ms) {
    Socket sock = ConnectSocketBlocking(creds.addr, timeout_ms);
    if (!sock.Valid()) return std::nullopt;

    std::string body = R"({"method":"getnetworkinfo","params":[],"id":"pirate-seeder"})";
    std::string auth = Base64Encode(creds.user + ":" + creds.password);

    std::string request = "POST / HTTP/1.1\r\n";
    request += "Host: " + creds.addr.ToStringIPPort() + "\r\n";
    request += "Authorization: Basic " + auth + "\r\n";
    request += "Content-Type: application/json\r\n";
    request += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    request += "Connection: close\r\n\r\n";
    request += body;

    if (!SendAll(sock.Get(), request.data(), request.size())) return std::nullopt;

    // Status line, e.g. "HTTP/1.1 200 OK".
    auto status_line = RecvLineCrlf(sock.Get(), timeout_ms, 256);
    if (!status_line) return std::nullopt;
    size_t sp1 = status_line->find(' ');
    if (sp1 == std::string::npos) return std::nullopt;
    if (status_line->compare(sp1 + 1, 3, "200") != 0) return std::nullopt;  // includes 401 Unauthorized

    // Headers, up to a blank line. We only care about Content-Length; cap
    // both the number of headers and each header's length defensively.
    long content_length = -1;
    for (int i = 0; i < 100; i++) {
        auto line = RecvLineCrlf(sock.Get(), timeout_ms, 8192);
        if (!line) return std::nullopt;
        if (line->empty()) break;  // end of headers
        size_t colon = line->find(':');
        if (colon == std::string::npos) continue;
        if (ToLower(line->substr(0, colon)) == "content-length") {
            size_t v_start = colon + 1;
            while (v_start < line->size() && line->at(v_start) == ' ') v_start++;
            try {
                content_length = std::stol(line->substr(v_start));
            } catch (const std::exception&) {
                return std::nullopt;
            }
        }
    }
    if (content_length < 0 || content_length > 4 * 1024 * 1024) return std::nullopt;

    std::string response_body(static_cast<size_t>(content_length), '\0');
    if (!RecvExact(sock.Get(), response_body.data(), response_body.size(), timeout_ms)) return std::nullopt;

    JsonValue doc;
    try {
        doc = ParseJson(response_body);
    } catch (const std::exception&) {
        return std::nullopt;
    }
    if (!doc.IsObject() || !doc["error"].IsNull()) return std::nullopt;

    const JsonValue& networks = doc["result"]["networks"];
    if (!networks.IsArray()) return std::nullopt;

    NetworkInfo info;
    for (const auto& net : networks.array_value) {
        const JsonValue& name = net["name"];
        const JsonValue& proxy = net["proxy"];
        if (!name.IsString() || !proxy.IsString() || proxy.string_value.empty()) continue;
        if (name.string_value != "i2p" && name.string_value != "onion") continue;
        // `allow_lookup=false`: a proxy address is always numeric here, and
        // there's no reason to let a malformed/hostile string trigger a DNS
        // lookup from this parser.
        Service svc(proxy.string_value, 0, /*allow_lookup=*/false);
        if (!svc.IsValid()) continue;  // malformed - skip rather than propagate a broken address
        if (name.string_value == "i2p")
            info.i2p_proxy = svc;
        else
            info.onion_proxy = svc;
    }
    return info;
}

}  // namespace seeder
