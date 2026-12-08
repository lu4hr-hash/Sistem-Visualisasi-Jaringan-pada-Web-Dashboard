/**
 * packet_bridge.cpp
 * Implementasi bridge C11 -> C++17: memanggil parser/dissector C11, mengonversi
 * struktur biner menjadi JSON terstruktur untuk frontend, serta menghitung byte diff hop.
 */
#include "packet_bridge.hpp"
#include "json_util.hpp"
#include <algorithm>
#include <cstdio>
#include <sstream>

namespace netpulse {

/* Membangun DissectedPacket lengkap dari vektor byte mentah dengan memanggil core_c */
DissectedPacket DissectedPacket::fromBytes(
    const std::vector<uint8_t> &bytes,
    uint32_t linkType,
    uint32_t number,
    double timestampSec,
    double timeDelta,
    uint32_t origLen
) {
    DissectedPacket pkt;
    pkt.raw_bytes = bytes;
    np_dissect_frame(
        bytes.empty() ? nullptr : bytes.data(),
        bytes.size(),
        linkType,
        number,
        timestampSec,
        timeDelta,
        origLen ? origLen : static_cast<uint32_t>(bytes.size()),
        &pkt.c_res
    );
    return pkt;
}

static const char *statusToStr(uint8_t s) {
    switch (s) {
        case NP_STATUS_VALID: return "valid";
        case NP_STATUS_INVALID: return "invalid";
        case NP_STATUS_WARN: return "warn";
        default: return "normal";
    }
}

static const char *osiNameFor(uint8_t osi, const char *id) {
    if (std::string(id) == "arp") return "Data Link / ARP";
    if (std::string(id) == "icmp" || std::string(id) == "icmpv6") return "Network (Control)";
    switch (osi) {
        case 2: return "Data Link";
        case 3: return "Network";
        case 4: return "Transport";
        case 7: return "Application";
        default: return "Payload";
    }
}

std::string DissectedPacket::toJson(bool includeHex) const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"number\":" << c_res.number << ",";
    oss << "\"timestamp\":" << formatJsonDouble(c_res.timestamp_sec) << ",";
    oss << "\"timeDelta\":" << formatJsonDouble(c_res.time_delta) << ",";
    oss << "\"length\":" << c_res.orig_len << ",";
    oss << "\"capLength\":" << c_res.cap_len << ",";
    oss << "\"linkType\":" << c_res.link_type << ",";
    oss << "\"srcMac\":\"" << jsonEscape(c_res.src_mac) << "\",";
    oss << "\"dstMac\":\"" << jsonEscape(c_res.dst_mac) << "\",";
    oss << "\"srcIp\":\"" << jsonEscape(c_res.src_ip) << "\",";
    oss << "\"dstIp\":\"" << jsonEscape(c_res.dst_ip) << "\",";

    if (c_res.src_port >= 0) oss << "\"srcPort\":" << c_res.src_port << ",";
    else oss << "\"srcPort\":null,";
    if (c_res.dst_port >= 0) oss << "\"dstPort\":" << c_res.dst_port << ",";
    else oss << "\"dstPort\":null,";
    if (c_res.ttl >= 0) oss << "\"ttl\":" << c_res.ttl << ",";
    else oss << "\"ttl\":null,";

    if (c_res.has_tcp_flags) {
        uint8_t f = c_res.tcp_flags;
        oss << "\"tcpFlags\":{"
            << "\"cwr\":" << ((f & 0x80) ? "true" : "false") << ","
            << "\"ece\":" << ((f & 0x40) ? "true" : "false") << ","
            << "\"urg\":" << ((f & 0x20) ? "true" : "false") << ","
            << "\"ack\":" << ((f & 0x10) ? "true" : "false") << ","
            << "\"psh\":" << ((f & 0x08) ? "true" : "false") << ","
            << "\"rst\":" << ((f & 0x04) ? "true" : "false") << ","
            << "\"syn\":" << ((f & 0x02) ? "true" : "false") << ","
            << "\"fin\":" << ((f & 0x01) ? "true" : "false") << "},";
    } else {
        oss << "\"tcpFlags\":null,";
    }

    oss << "\"protocol\":\"" << jsonEscape(c_res.protocol) << "\",";
    oss << "\"summary\":\"" << jsonEscape(c_res.summary) << "\",";
    oss << "\"checksumStatus\":\"" << statusToStr(c_res.checksum_status) << "\",";

    if (includeHex) {
        oss << "\"rawHex\":\"" << bytesToHex(raw_bytes) << "\",";
    }

    oss << "\"layers\":[";
    for (uint32_t li = 0; li < c_res.layer_count; ++li) {
        const auto &L = c_res.layers[li];
        if (li > 0) oss << ",";
        oss << "{";
        oss << "\"id\":\"" << jsonEscape(L.id) << "\",";
        oss << "\"osiLayer\":" << static_cast<int>(L.osi_layer) << ",";
        oss << "\"osiName\":\"" << osiNameFor(L.osi_layer, L.id) << "\",";
        oss << "\"name\":\"" << jsonEscape(L.name) << "\",";
        oss << "\"summary\":\"" << jsonEscape(L.summary) << "\",";
        oss << "\"byteStart\":" << L.byte_start << ",";
        oss << "\"byteEnd\":" << L.byte_end << ",";
        if (L.schema[0] != '\0') oss << "\"headerBitsSchema\":\"" << jsonEscape(L.schema) << "\",";
        else oss << "\"headerBitsSchema\":null,";

        oss << "\"fields\":[";
        bool firstField = true;
        for (uint32_t fi = 0; fi < c_res.field_count; ++fi) {
            const auto &F = c_res.fields[fi];
            if (static_cast<uint32_t>(F.layer_idx) != li) continue;
            if (!firstField) oss << ",";
            firstField = false;
            oss << "{";
            oss << "\"id\":\"" << jsonEscape(F.id) << "\",";
            oss << "\"name\":\"" << jsonEscape(F.name) << "\",";
            oss << "\"shortName\":\"" << jsonEscape(F.short_name) << "\",";
            oss << "\"display\":\"" << jsonEscape(F.display) << "\",";
            oss << "\"description\":\"" << jsonEscape(F.description) << "\",";
            oss << "\"byteStart\":" << F.byte_start << ",";
            oss << "\"byteEnd\":" << F.byte_end << ",";
            oss << "\"bitOffsetInLayer\":" << F.bit_offset << ",";
            oss << "\"bitLength\":" << F.bit_length << ",";
            oss << "\"status\":\"" << statusToStr(F.status) << "\"";
            oss << "}";
        }
        oss << "]}";
    }
    oss << "],";

    size_t mapLen = std::min<size_t>(raw_bytes.size(), NP_MAX_BYTE_MAP);
    oss << "\"byteLayerMap\":[";
    for (size_t i = 0; i < mapLen; ++i) {
        if (i > 0) oss << ",";
        oss << static_cast<int>(c_res.byte_layer_map[i]);
    }
    oss << "]";
    oss << "}";
    return oss.str();
}

/* Membandingkan frame sebelum & sesudah router hop untuk menandai MAC rewrite, TTL, & Checksum */
HopDiff computeByteDiff(const std::vector<uint8_t> &prevBytes, const std::vector<uint8_t> &curBytes) {
    HopDiff diff;
    size_t n = std::min(prevBytes.size(), curBytes.size());
    bool macChanged = false;
    bool ttlChanged = false;
    bool csChanged = false;
    for (size_t i = 0; i < n; ++i) {
        if (prevBytes[i] != curBytes[i]) {
            diff.changedOffsets.push_back(static_cast<uint32_t>(i));
            if (i < 12) macChanged = true;
            else if (i == 22) ttlChanged = true;
            else if (i == 24 || i == 25) csChanged = true;
        }
    }
    std::vector<std::string> tags;
    if (macChanged) tags.push_back("L2 MAC Rewrite");
    if (ttlChanged && prevBytes.size() > 22 && curBytes.size() > 22) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "TTL %u -> %u", prevBytes[22], curBytes[22]);
        tags.push_back(buf);
    }
    if (csChanged) tags.push_back("IPv4 Checksum Recalc");
    for (size_t k = 0; k < tags.size(); ++k) {
        if (k > 0) diff.summary += " · ";
        diff.summary += tags[k];
    }
    return diff;
}

struct ParseCtx {
    std::vector<DissectedPacket> *out;
};

static void onParsedFrame(
    void *userData,
    uint32_t number,
    double timestampSec,
    double timeDelta,
    uint32_t origLen,
    uint32_t linkType,
    const uint8_t *bytes,
    uint32_t capLen
) {
    auto *ctx = static_cast<ParseCtx *>(userData);
    if (!ctx || !ctx->out) return;
    std::vector<uint8_t> vec(bytes, bytes + capLen);
    ctx->out->push_back(DissectedPacket::fromBytes(vec, linkType, number, timestampSec, timeDelta, origLen));
}

/* Memanggil np_parse_capture_buffer (C11) dan mengumpulkan tiap frame lewat callback onParsedFrame */
bool parseCaptureBytes(
    const uint8_t *buf,
    size_t len,
    std::vector<DissectedPacket> &outPackets,
    std::string &outFormat,
    std::string &outError
) {
    outPackets.clear();
    ParseCtx ctx{ &outPackets };
    char fmt[128] = "";
    char err[256] = "";
    int count = np_parse_capture_buffer(buf, len, onParsedFrame, &ctx, fmt, sizeof(fmt), err, sizeof(err));
    if (count < 0) {
        outError = err[0] ? err : "Gagal membaca file capture";
        return false;
    }
    outFormat = fmt;
    return true;
}

/* Mengekspor kumpulan paket ke format biner .pcap standar Little-Endian */
std::vector<uint8_t> exportPacketsToPcap(const std::vector<DissectedPacket> &packets) {
    size_t total = 24;
    for (const auto &p : packets) total += 16 + p.raw_bytes.size();
    std::vector<uint8_t> out(total);
    uint32_t linkType = packets.empty() ? 1U : packets[0].c_res.link_type;
    size_t pos = np_write_pcap_header(out.data(), linkType);
    for (const auto &p : packets) {
        pos += np_write_pcap_record(
            out.data() + pos,
            p.c_res.timestamp_sec,
            p.c_res.orig_len,
            p.raw_bytes.data(),
            static_cast<uint32_t>(p.raw_bytes.size())
        );
    }
    out.resize(pos);
    return out;
}

} // namespace netpulse
