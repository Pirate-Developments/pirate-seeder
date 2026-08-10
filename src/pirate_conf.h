// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// Tiny reader for pirated's PIRATE.conf (simple `key=value` lines), used
// only to discover a locally-running node's -i2psam setting so this seeder
// can crawl I2P peers through the same SAM bridge, the same way lightwalletd
// discovers -torcontrol/-i2psam from PIRATE.conf for its own Tor/I2P
// support. Unknown/irrelevant keys are ignored; this is not a general
// bitcoind-conf parser.

#pragma once

#include <map>
#include <string>

namespace seeder {

class PirateConf {
public:
    // Returns nullopt-like empty object if the file can't be read.
    static PirateConf Load(const std::string& path);

    std::string Get(const std::string& key, const std::string& default_value = "") const;
    bool Loaded() const { return m_loaded; }

private:
    std::map<std::string, std::string> m_values;
    bool m_loaded = false;
};

}  // namespace seeder
