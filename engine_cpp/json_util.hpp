/**
 * json_util.hpp
 * Utilitas ringan C++17 untuk serialisasi JSON aman, konversi heksadesimal,
 * dan ekstraksi nilai key-value JSON request body tanpa ketergantungan library eksternal.
 */
#pragma once

#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <string>
#include <vector>

namespace netpulse {

/* Meng-escape karakter khusus string agar selalu valid di dalam dokumen JSON */
inline std::string jsonEscape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
                break;
        }
    }
    return out;
}

/* Memformat bilangan floating-point ke JSON secara aman (menghindari NaN/Inf dan notasi ilmiah) */
inline std::string formatJsonDouble(double v) {
    if (!std::isfinite(v)) return "0";
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%.6f", v);
    std::string s(buf);
    size_t dot = s.find('.');
    if (dot != std::string::npos) {
        size_t last = s.find_last_not_of('0');
        if (last != std::string::npos && last > dot) s.erase(last + 1);
        else s.erase(dot);
    }
    return s;
}

/* Mengubah vector byte biner menjadi string heksadesimal huruf kecil */
inline std::string bytesToHex(const std::vector<uint8_t> &bytes) {
    static const char hex[] = "0123456789abcdef";
    std::string out;
    out.resize(bytes.size() * 2);
    for (size_t i = 0; i < bytes.size(); ++i) {
        out[i * 2] = hex[(bytes[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[bytes[i] & 0x0F];
    }
    return out;
}

/* Mengurai string heksadesimal (dengan atau tanpa spasi/pemisah) menjadi vector byte biner */
inline std::vector<uint8_t> hexToBytes(const std::string &hexStr) {
    std::vector<uint8_t> out;
    std::string clean;
    clean.reserve(hexStr.size());
    for (char c : hexStr) {
        if (std::isxdigit(static_cast<unsigned char>(c))) clean.push_back(c);
    }
    out.reserve(clean.size() / 2);
    for (size_t i = 0; i + 1 < clean.size(); i += 2) {
        char pair[3] = { clean[i], clean[i + 1], '\0' };
        out.push_back(static_cast<uint8_t>(std::strtoul(pair, nullptr, 16)));
    }
    return out;
}

/* Mencari posisi awal value milik key JSON tingkat atas tanpa tertipu teks di dalam string */
inline size_t findJsonKeyValueStart(const std::string &body, const std::string &key) {
    bool inString = false;
    bool escaped = false;
    int braceDepth = 0;
    size_t keyLen = key.size();

    for (size_t i = 0; i < body.size(); ++i) {
        char c = body[i];
        if (escaped) {
            escaped = false;
            continue;
        }
        if (inString) {
            if (c == '\\') escaped = true;
            else if (c == '"') inString = false;
            continue;
        }
        if (c == '{') {
            braceDepth++;
        } else if (c == '}') {
            if (braceDepth > 0) braceDepth--;
        } else if (c == '"') {
            if (braceDepth == 1 && i + 1 + keyLen < body.size() &&
                body.compare(i + 1, keyLen, key) == 0 &&
                body[i + 1 + keyLen] == '"') {
                size_t after = i + 2 + keyLen;
                while (after < body.size() && std::isspace(static_cast<unsigned char>(body[after]))) after++;
                if (after < body.size() && body[after] == ':') {
                    after++;
                    while (after < body.size() && std::isspace(static_cast<unsigned char>(body[after]))) after++;
                    return after;
                }
            }
            inString = true;
        }
    }
    return std::string::npos;
}

/* Mengambil nilai bertipe string untuk sebuah key JSON, dengan fallback default bila tidak ada */
inline std::string extractJsonString(const std::string &body, const std::string &key, const std::string &defVal = "") {
    size_t pos = findJsonKeyValueStart(body, key);
    if (pos == std::string::npos || pos >= body.size() || body[pos] != '"') return defVal;
    pos++;
    std::string val;
    while (pos < body.size()) {
        char c = body[pos++];
        if (c == '"') break;
        if (c == '\\' && pos < body.size()) {
            char esc = body[pos++];
            switch (esc) {
                case '"': val.push_back('"'); break;
                case '\\': val.push_back('\\'); break;
                case '/': val.push_back('/'); break;
                case 'n': val.push_back('\n'); break;
                case 'r': val.push_back('\r'); break;
                case 't': val.push_back('\t'); break;
                default: val.push_back(esc); break;
            }
        } else {
            val.push_back(c);
        }
    }
    return val;
}

/* Mengambil nilai integer bertanda dari key JSON */
inline int extractJsonInt(const std::string &body, const std::string &key, int defVal = 0) {
    size_t pos = findJsonKeyValueStart(body, key);
    if (pos == std::string::npos) return defVal;
    while (pos < body.size() && body[pos] == '"') pos++;
    if (pos >= body.size()) return defVal;
    char *endPtr = nullptr;
    long long v = std::strtoll(body.c_str() + pos, &endPtr, 10);
    return (endPtr != body.c_str() + pos) ? static_cast<int>(v) : defVal;
}

/* Mengambil nilai uint32_t penuh (penting untuk nomor Sequence/Ack TCP 32-bit > 2^31) */
inline uint32_t extractJsonUint32(const std::string &body, const std::string &key, uint32_t defVal = 0) {
    size_t pos = findJsonKeyValueStart(body, key);
    if (pos == std::string::npos) return defVal;
    while (pos < body.size() && body[pos] == '"') pos++;
    if (pos >= body.size()) return defVal;
    char *endPtr = nullptr;
    unsigned long long v = std::strtoull(body.c_str() + pos, &endPtr, 10);
    return (endPtr != body.c_str() + pos) ? static_cast<uint32_t>(v) : defVal;
}

/* Mengambil nilai boolean (true/false) dari key JSON */
inline bool extractJsonBool(const std::string &body, const std::string &key, bool defVal = false) {
    size_t pos = findJsonKeyValueStart(body, key);
    if (pos == std::string::npos) return defVal;
    if (body.compare(pos, 4, "true") == 0) return true;
    if (body.compare(pos, 5, "false") == 0) return false;
    return defVal;
}

} // namespace netpulse
