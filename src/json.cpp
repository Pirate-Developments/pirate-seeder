// Copyright (c) 2024 The Pirate Chain developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php.

#include "json.h"

#include <cmath>
#include <cstdlib>
#include <cstring>

namespace seeder {
namespace {

// Bounds recursion depth for nested arrays/objects - same defensive posture
// as the DNS name parser's kMaxJumps, even though this reads pirated's own
// (trusted-ish, local loopback) RPC output rather than internet input.
constexpr int kMaxDepth = 64;

class Parser {
public:
    explicit Parser(const std::string& s) : m_s(s) {}

    JsonValue ParseDocument() {
        SkipWhitespace();
        JsonValue v = ParseValue(0);
        SkipWhitespace();
        if (m_pos != m_s.size()) throw std::runtime_error("json: trailing data after value");
        return v;
    }

private:
    const std::string& m_s;
    size_t m_pos = 0;

    char Peek() const {
        if (m_pos >= m_s.size()) throw std::runtime_error("json: unexpected end of input");
        return m_s[m_pos];
    }
    char Take() {
        char c = Peek();
        m_pos++;
        return c;
    }
    void Expect(char c) {
        if (Take() != c) throw std::runtime_error(std::string("json: expected '") + c + "'");
    }
    void SkipWhitespace() {
        while (m_pos < m_s.size() && (m_s[m_pos] == ' ' || m_s[m_pos] == '\t' || m_s[m_pos] == '\n' || m_s[m_pos] == '\r'))
            m_pos++;
    }
    bool TryLiteral(const char* lit) {
        size_t len = std::strlen(lit);
        if (m_s.compare(m_pos, len, lit) == 0) {
            m_pos += len;
            return true;
        }
        return false;
    }

    JsonValue ParseValue(int depth) {
        if (depth > kMaxDepth) throw std::runtime_error("json: nesting too deep");
        SkipWhitespace();
        char c = Peek();
        if (c == '{') return ParseObject(depth);
        if (c == '[') return ParseArray(depth);
        if (c == '"') return ParseString();
        if (c == 't' || c == 'f') return ParseBool();
        if (c == 'n') return ParseNull();
        if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber();
        throw std::runtime_error("json: unexpected character");
    }

    JsonValue ParseObject(int depth) {
        Expect('{');
        JsonValue v;
        v.type = JsonValue::Type::Object;
        SkipWhitespace();
        if (m_pos < m_s.size() && m_s[m_pos] == '}') {
            m_pos++;
            return v;
        }
        for (;;) {
            SkipWhitespace();
            JsonValue key = ParseString();
            SkipWhitespace();
            Expect(':');
            JsonValue val = ParseValue(depth + 1);
            v.object_value.emplace_back(std::move(key.string_value), std::move(val));
            SkipWhitespace();
            char c = Take();
            if (c == ',') continue;
            if (c == '}') break;
            throw std::runtime_error("json: expected ',' or '}' in object");
        }
        return v;
    }

    JsonValue ParseArray(int depth) {
        Expect('[');
        JsonValue v;
        v.type = JsonValue::Type::Array;
        SkipWhitespace();
        if (m_pos < m_s.size() && m_s[m_pos] == ']') {
            m_pos++;
            return v;
        }
        for (;;) {
            v.array_value.push_back(ParseValue(depth + 1));
            SkipWhitespace();
            char c = Take();
            if (c == ',') continue;
            if (c == ']') break;
            throw std::runtime_error("json: expected ',' or ']' in array");
        }
        return v;
    }

    static void AppendUtf8(std::string& out, unsigned int cp) {
        if (cp <= 0x7F) {
            out += static_cast<char>(cp);
        } else if (cp <= 0x7FF) {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }

    unsigned int ParseHex4() {
        unsigned int v = 0;
        for (int i = 0; i < 4; i++) {
            char c = Take();
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<unsigned>(c - 'A' + 10);
            else throw std::runtime_error("json: invalid \\u escape");
        }
        return v;
    }

    JsonValue ParseString() {
        Expect('"');
        JsonValue v;
        v.type = JsonValue::Type::String;
        for (;;) {
            char c = Take();
            if (c == '"') break;
            if (static_cast<unsigned char>(c) < 0x20) throw std::runtime_error("json: control character in string");
            if (c != '\\') {
                v.string_value += c;
                continue;
            }
            char esc = Take();
            switch (esc) {
                case '"': v.string_value += '"'; break;
                case '\\': v.string_value += '\\'; break;
                case '/': v.string_value += '/'; break;
                case 'b': v.string_value += '\b'; break;
                case 'f': v.string_value += '\f'; break;
                case 'n': v.string_value += '\n'; break;
                case 'r': v.string_value += '\r'; break;
                case 't': v.string_value += '\t'; break;
                case 'u': {
                    unsigned int cp = ParseHex4();
                    if (cp >= 0xD800 && cp <= 0xDFFF)
                        throw std::runtime_error("json: surrogate pairs unsupported");
                    AppendUtf8(v.string_value, cp);
                    break;
                }
                default: throw std::runtime_error("json: invalid escape");
            }
        }
        return v;
    }

    JsonValue ParseBool() {
        JsonValue v;
        v.type = JsonValue::Type::Bool;
        if (TryLiteral("true")) { v.bool_value = true; return v; }
        if (TryLiteral("false")) { v.bool_value = false; return v; }
        throw std::runtime_error("json: invalid literal");
    }

    JsonValue ParseNull() {
        if (!TryLiteral("null")) throw std::runtime_error("json: invalid literal");
        return JsonValue();
    }

    JsonValue ParseNumber() {
        size_t start = m_pos;
        if (m_pos < m_s.size() && m_s[m_pos] == '-') m_pos++;
        if (m_pos >= m_s.size() || m_s[m_pos] < '0' || m_s[m_pos] > '9')
            throw std::runtime_error("json: invalid number");
        while (m_pos < m_s.size() && m_s[m_pos] >= '0' && m_s[m_pos] <= '9') m_pos++;
        if (m_pos < m_s.size() && m_s[m_pos] == '.') {
            m_pos++;
            while (m_pos < m_s.size() && m_s[m_pos] >= '0' && m_s[m_pos] <= '9') m_pos++;
        }
        if (m_pos < m_s.size() && (m_s[m_pos] == 'e' || m_s[m_pos] == 'E')) {
            m_pos++;
            if (m_pos < m_s.size() && (m_s[m_pos] == '+' || m_s[m_pos] == '-')) m_pos++;
            while (m_pos < m_s.size() && m_s[m_pos] >= '0' && m_s[m_pos] <= '9') m_pos++;
        }
        JsonValue v;
        v.type = JsonValue::Type::Number;
        v.number_value = std::strtod(m_s.substr(start, m_pos - start).c_str(), nullptr);
        return v;
    }
};

}  // namespace

const JsonValue& JsonValue::operator[](const std::string& key) const {
    static const JsonValue kNull;
    if (type != Type::Object) return kNull;
    for (const auto& [k, v] : object_value)
        if (k == key) return v;
    return kNull;
}

JsonValue ParseJson(const std::string& text) {
    Parser p(text);
    return p.ParseDocument();
}

}  // namespace seeder
