// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.
//
// Minimal JSON value parser - just enough to read pirated's own JSON-RPC
// responses (getnetworkinfo, in particular). Not a general-purpose library:
// no writer, no streaming, no numeric precision guarantees beyond `double`.

#pragma once

#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace seeder {

class JsonValue {
public:
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool bool_value = false;
    double number_value = 0;
    std::string string_value;
    std::vector<JsonValue> array_value;
    std::vector<std::pair<std::string, JsonValue>> object_value;

    bool IsObject() const { return type == Type::Object; }
    bool IsArray() const { return type == Type::Array; }
    bool IsString() const { return type == Type::String; }
    bool IsNull() const { return type == Type::Null; }

    // Object member lookup by key. Returns a Null JsonValue (never throws)
    // if this isn't an object or the key is absent - callers check IsNull()/
    // IsString() etc. rather than getting an exception for an absent
    // optional field.
    const JsonValue& operator[](const std::string& key) const;
};

// Parses `text` as a single JSON value. Throws std::runtime_error on any
// malformed input or excessive nesting depth.
JsonValue ParseJson(const std::string& text);

}  // namespace seeder
