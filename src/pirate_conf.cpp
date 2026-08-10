// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.

#include "pirate_conf.h"

#include <algorithm>
#include <cctype>
#include <fstream>

namespace seeder {
namespace {

std::string Trim(const std::string& s) {
    auto begin = std::find_if_not(s.begin(), s.end(), [](unsigned char c) { return std::isspace(c); });
    auto end = std::find_if_not(s.rbegin(), s.rend(), [](unsigned char c) { return std::isspace(c); }).base();
    return begin < end ? std::string(begin, end) : std::string();
}

}  // namespace

PirateConf PirateConf::Load(const std::string& path) {
    PirateConf conf;
    std::ifstream file(path);
    if (!file.is_open()) return conf;

    std::string line;
    while (std::getline(file, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        line = Trim(line);
        if (line.empty()) continue;

        auto eq = line.find('=');
        std::string key = Trim(eq == std::string::npos ? line : line.substr(0, eq));
        std::string value = eq == std::string::npos ? "1" : Trim(line.substr(eq + 1));
        if (!key.empty()) conf.m_values[key] = value;
    }
    conf.m_loaded = true;
    return conf;
}

std::string PirateConf::Get(const std::string& key, const std::string& default_value) const {
    auto it = m_values.find(key);
    return it != m_values.end() ? it->second : default_value;
}

}  // namespace seeder
