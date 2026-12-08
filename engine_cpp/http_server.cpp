/**
 * http_server.cpp
 * Server HTTP/1.1 lokal (Winsock2 IPv4/IPv6 dual-stack) + REST API backend C11/C++17.
 * Menyajikan file statis frontend (HTML/CSS/JS/ikon), endpoint simulasi skenario,
 * injeksi paket custom, upload .pcap/.pcapng, serta kontrol sesi Live Capture Npcap.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>

#include "http_server.hpp"
#include "json_util.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_map>

namespace netpulse {

static std::string urlDecode(const std::string &s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') {
            out.push_back(' ');
        } else if (s[i] == '%' && i + 2 < s.size()) {
            char hex[3] = { s[i + 1], s[i + 2], '\0' };
            out.push_back(static_cast<char>(std::strtoul(hex, nullptr, 16)));
            i += 2;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

static std::unordered_map<std::string, std::string> parseQuery(const std::string &q) {
    std::unordered_map<std::string, std::string> map;
    size_t pos = 0;
    while (pos < q.size()) {
        size_t amp = q.find('&', pos);
        if (amp == std::string::npos) amp = q.size();
        std::string pair = q.substr(pos, amp - pos);
        size_t eq = pair.find('=');
        if (eq != std::string::npos) {
            map[urlDecode(pair.substr(0, eq))] = urlDecode(pair.substr(eq + 1));
        } else if (!pair.empty()) {
            map[urlDecode(pair)] = "";
        }
        pos = amp + 1;
    }
    return map;
}

static std::string getMimeType(const std::string &path) {
    size_t dot = path.rfind('.');
    std::string ext = (dot != std::string::npos) ? path.substr(dot) : "";
    for (char &c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (ext == ".html") return "text/html; charset=utf-8";
    if (ext == ".css")  return "text/css; charset=utf-8";
    if (ext == ".js")   return "application/javascript; charset=utf-8";
    if (ext == ".json") return "application/json; charset=utf-8";
    if (ext == ".svg")  return "image/svg+xml";
    if (ext == ".ico")  return "image/x-icon";
    if (ext == ".png")  return "image/png";
    if (ext == ".pcap" || ext == ".pcapng") return "application/octet-stream";
    return "application/octet-stream";
}

static void sendAll(SOCKET sock, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = static_cast<int>(std::min<size_t>(len - sent, 65536));
        int n = send(sock, data + sent, chunk, 0);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
}

static void sendHttpResponse(
    SOCKET sock,
    int status,
    const std::string &contentType,
    const std::string &body,
    bool noStore = true
) {
    const char *statusText = status == 200 ? "OK" :
                             status == 204 ? "No Content" :
                             status == 400 ? "Bad Request" :
                             status == 403 ? "Forbidden" :
                             status == 404 ? "Not Found" : "Internal Server Error";
    std::ostringstream hdr;
    hdr << "HTTP/1.1 " << status << " " << statusText << "\r\n";
    hdr << "Content-Type: " << contentType << "\r\n";
    hdr << "Content-Length: " << body.size() << "\r\n";
    hdr << "Access-Control-Allow-Origin: *\r\n";
    if (noStore) hdr << "Cache-Control: no-store\r\n";
    hdr << "Connection: close\r\n\r\n";
    std::string hStr = hdr.str();
    sendAll(sock, hStr.data(), hStr.size());
    if (!body.empty()) sendAll(sock, body.data(), body.size());
}

HttpServer::HttpServer(std::string rootDir, int port)
    : m_rootDir(std::move(rootDir)), m_port(port) {}

HttpServer::~HttpServer() {
    stop();
}

/* Menghentikan thread capture Npcap secara aman sebelum memulai sesi baru atau shutdown server */
void HttpServer::stopCaptureSession() {
    m_capRunning = false;
    if (m_capThread.joinable()) {
        m_capThread.join();
    }
}

/* Memulai capture langsung dari Npcap pada background thread sesuai interface, filter BPF, durasi, dan batas paket */
void HttpServer::startCaptureSession(const std::string &ifaceParam, const std::string &bpfFilter, int durationSec, int maxCount) {
    stopCaptureSession();

    np_iface_info_t ifaces[NP_MAX_IFACES];
    char errBuf[256] = "";
    int icount = np_list_interfaces(ifaces, NP_MAX_IFACES, errBuf, sizeof(errBuf));

    std::string resolvedDev = ifaceParam;
    std::string resolvedLabel = ifaceParam;
    if (icount > 0) {
        bool isDigits = !ifaceParam.empty() && std::all_of(ifaceParam.begin(), ifaceParam.end(), [](unsigned char c) {
            return std::isdigit(c) != 0;
        });
        if (isDigits) {
            int idx = std::atoi(ifaceParam.c_str());
            if (idx >= 1 && idx <= icount) {
                resolvedDev = ifaces[idx - 1].name;
                resolvedLabel = ifaces[idx - 1].description;
            }
        } else {
            for (int i = 0; i < icount; ++i) {
                if (resolvedDev == ifaces[i].name) {
                    resolvedLabel = ifaces[i].description;
                    break;
                }
            }
        }
    }

    {
        std::lock_guard<std::mutex> lk(m_capMutex);
        m_livePackets.clear();
        m_capError.clear();
        m_capIfaceLabel = resolvedLabel;
    }

    char openErr[256] = "";
    np_live_capture_t *cap = np_capture_open(resolvedDev.c_str(), bpfFilter.c_str(), openErr, sizeof(openErr));
    if (!cap) {
        std::lock_guard<std::mutex> lk(m_capMutex);
        m_capError = openErr[0] ? openErr : "Gagal membuka interface Npcap";
        m_capRunning = false;
        return;
    }

    m_capRunning = true;
    int dur = std::max(2, std::min(180, durationSec));
    int maxCnt = std::max(5, std::min(2000, maxCount));

    m_capThread = std::thread([this, cap, dur, maxCnt]() {
        auto startTime = std::chrono::steady_clock::now();
        double prevTs = 0.0;
        uint32_t seqNum = 1;

        while (m_capRunning) {
            auto now = std::chrono::steady_clock::now();
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - startTime).count();
            if (elapsed >= dur) break;

            const uint8_t *data = nullptr;
            uint32_t capLen = 0, origLen = 0, linkType = 1;
            double ts = 0.0;
            int rc = np_capture_next(cap, &data, &capLen, &origLen, &ts, &linkType);
            if (rc == 1 && data && capLen > 0) {
                double delta = (seqNum == 1) ? 0.0 : std::max(0.0, ts - prevTs);
                prevTs = ts;
                std::vector<uint8_t> vec(data, data + capLen);
                DissectedPacket pkt = DissectedPacket::fromBytes(vec, linkType, seqNum++, ts, delta, origLen);
                std::lock_guard<std::mutex> lk(m_capMutex);
                m_livePackets.push_back(std::move(pkt));
                if (static_cast<int>(m_livePackets.size()) >= maxCnt) break;
            } else if (rc < 0) {
                std::lock_guard<std::mutex> lk(m_capMutex);
                m_capError = "Capture dihentikan oleh driver Npcap.";
                break;
            }
        }

        np_capture_close(cap);
        m_capRunning = false;
    });
}

// Router REST API JSON & biner (/api/health, /api/interfaces, /api/scenario, /api/simulate/*, /api/pcap/*, /api/capture/*)
std::string HttpServer::routeApi(
    const std::string &method,
    const std::string &path,
    const std::string &query,
    const std::string &body,
    int &outStatus,
    std::string &outContentType
) {
    outStatus = 200;
    outContentType = "application/json; charset=utf-8";
    auto qMap = parseQuery(query);

    if (path == "/api/health") {
        np_iface_info_t ifaces[NP_MAX_IFACES];
        char errBuf[256] = "";
        int npOk = np_is_npcap_available();
        int cnt = npOk ? np_list_interfaces(ifaces, NP_MAX_IFACES, errBuf, sizeof(errBuf)) : 0;
        std::ostringstream oss;
        oss << "{\"ok\":true,"
            << "\"engine\":\"NetPulse Hybrid C11 + C++17\","
            << "\"compiler\":\"GCC/G++ (MinGW-w64)\","
            << "\"npcapAvailable\":" << (npOk ? "true" : "false") << ","
            << "\"tsharkAvailable\":" << (npOk ? "true" : "false") << ","
            << "\"tsharkVersion\":\"Native Npcap (wpcap.dll) via C11\","
            << "\"interfacesCount\":" << (cnt > 0 ? cnt : 0) << "}";
        return oss.str();
    }

    if (path == "/api/interfaces") {
        np_iface_info_t ifaces[NP_MAX_IFACES];
        char errBuf[256] = "";
        int cnt = np_list_interfaces(ifaces, NP_MAX_IFACES, errBuf, sizeof(errBuf));
        std::ostringstream oss;
        oss << "{\"interfaces\":[";
        for (int i = 0; i < cnt; ++i) {
            if (i > 0) oss << ",";
            oss << "{\"id\":\"" << ifaces[i].index << "\","
                << "\"name\":\"" << jsonEscape(ifaces[i].name) << "\","
                << "\"label\":\"" << jsonEscape(ifaces[i].description) << "\"}";
        }
        oss << "]";
        if (cnt < 0 && errBuf[0]) oss << ",\"error\":\"" << jsonEscape(errBuf) << "\"";
        oss << "}";
        return oss.str();
    }

    if (path == "/api/scenario") {
        std::string sc = qMap.count("name") ? qMap["name"] : "http_full";
        TopologyGraph topo;
        std::vector<SimEvent> events;
        NetworkSimulator::generateScenario(sc, topo, events);
        return scenarioResultToJson(topo, events, "C11+C++17 Simulasi (" + sc + ")");
    }

    if (path == "/api/simulate/inject" && method == "POST") {
        CustomInjectSpec spec;
        spec.srcId = extractJsonString(body, "srcId", "pc1");
        spec.dstId = extractJsonString(body, "dstId", "web");
        spec.protocol = extractJsonString(body, "protocol", "TCP");
        spec.ttl = extractJsonInt(body, "ttl", 64);
        spec.mtu = extractJsonInt(body, "mtu", 1500);
        spec.srcPort = extractJsonInt(body, "srcPort", 55120);
        spec.dstPort = extractJsonInt(body, "dstPort", 80);
        spec.seq = extractJsonUint32(body, "seq", 1000);
        spec.ack = extractJsonUint32(body, "ack", 0);
        spec.payloadText = extractJsonString(body, "payloadText", "Hello from C/C++ Engine!");
        spec.dnsDomain = extractJsonString(body, "dnsDomain", "custom.netpulse.local");
        uint32_t startNum = static_cast<uint32_t>(extractJsonInt(body, "startNumber", 1));
        double startTs = static_cast<double>(extractJsonInt(body, "startTsMs", 0)) / 1000.0;

        uint8_t flags = 0;
        if (extractJsonBool(body, "syn", false)) flags |= 0x02;
        if (extractJsonBool(body, "ackFlag", false)) flags |= 0x10;
        if (extractJsonBool(body, "psh", false)) flags |= 0x08;
        if (extractJsonBool(body, "fin", false)) flags |= 0x01;
        if (extractJsonBool(body, "rst", false)) flags |= 0x04;
        if (flags == 0 && (spec.protocol == "TCP" || spec.protocol == "HTTP")) flags = 0x02;
        spec.tcpFlags = flags;

        TopologyGraph topo = NetworkSimulator::createDefaultTopology();
        auto events = NetworkSimulator::injectCustomPacket(topo, spec, startNum, startTs);
        return scenarioResultToJson(topo, events, "C11+C++17 Custom Packet");
    }

    if (path == "/api/pcap/upload" && method == "POST") {
        std::vector<DissectedPacket> pkts;
        std::string fmt, err;
        if (!parseCaptureBytes(reinterpret_cast<const uint8_t *>(body.data()), body.size(), pkts, fmt, err)) {
            outStatus = 400;
            return "{\"error\":\"" + jsonEscape(err) + "\"}";
        }
        TopologyGraph topo;
        std::vector<SimEvent> events;
        NetworkSimulator::buildTopologyFromPackets(pkts, topo, events);
        return "{\"format\":\"" + jsonEscape(fmt) + "\",\"count\":" + std::to_string(pkts.size()) +
               ",\"topology\":" + topo.toJson() + ",\"events\":" +
               [&]() {
                   std::ostringstream oss;
                   oss << "[";
                   for (size_t i = 0; i < events.size(); ++i) {
                       if (i > 0) oss << ",";
                       oss << events[i].toJson();
                   }
                   oss << "]";
                   return oss.str();
               }() + "}";
    }

    if (path == "/api/dissect" && method == "POST") {
        std::string hex = extractJsonString(body, "hex", body);
        uint32_t lt = static_cast<uint32_t>(extractJsonInt(body, "linkType", 1));
        auto bytes = hexToBytes(hex);
        if (bytes.empty()) {
            outStatus = 400;
            return "{\"error\":\"Hex frame kosong atau tidak valid.\"}";
        }
        auto pkt = DissectedPacket::fromBytes(bytes, lt, 1, 0.0);
        return pkt.toJson(true);
    }

    if (path == "/api/capture/start" && method == "POST") {
        std::string iface = qMap.count("iface") ? qMap["iface"] : "1";
        std::string filter = qMap.count("filter") ? qMap["filter"] : "";
        int dur = qMap.count("duration") ? std::atoi(qMap["duration"].c_str()) : 12;
        int cnt = qMap.count("count") ? std::atoi(qMap["count"].c_str()) : 80;

        startCaptureSession(iface, filter, dur, cnt);

        std::lock_guard<std::mutex> lk(m_capMutex);
        if (!m_capRunning && !m_capError.empty()) {
            outStatus = 400;
            return "{\"error\":\"" + jsonEscape(m_capError) + "\"}";
        }
        return "{\"started\":true,\"iface\":\"" + jsonEscape(m_capIfaceLabel) + "\"}";
    }

    if (path == "/api/capture/status") {
        std::lock_guard<std::mutex> lk(m_capMutex);
        std::ostringstream oss;
        oss << "{\"running\":" << (m_capRunning ? "true" : "false")
            << ",\"error\":\"" << jsonEscape(m_capError) << "\""
            << ",\"capturedCount\":" << m_livePackets.size()
            << ",\"ifaceLabel\":\"" << jsonEscape(m_capIfaceLabel) << "\"}";
        return oss.str();
    }

    if (path == "/api/capture/poll") {
        std::vector<DissectedPacket> copy;
        bool running = m_capRunning;
        std::string err, lbl;
        {
            std::lock_guard<std::mutex> lk(m_capMutex);
            copy = m_livePackets;
            err = m_capError;
            lbl = m_capIfaceLabel;
        }
        TopologyGraph topo;
        std::vector<SimEvent> events;
        NetworkSimulator::buildTopologyFromPackets(copy, topo, events);
        std::ostringstream oss;
        oss << "{\"running\":" << (running ? "true" : "false")
            << ",\"error\":\"" << jsonEscape(err) << "\""
            << ",\"ifaceLabel\":\"" << jsonEscape(lbl) << "\""
            << ",\"totalCount\":" << copy.size()
            << ",\"topology\":" << topo.toJson()
            << ",\"events\":[";
        for (size_t i = 0; i < events.size(); ++i) {
            if (i > 0) oss << ",";
            oss << events[i].toJson();
        }
        oss << "]}";
        return oss.str();
    }

    if (path == "/api/capture/pcap") {
        std::vector<DissectedPacket> copy;
        {
            std::lock_guard<std::mutex> lk(m_capMutex);
            copy = m_livePackets;
        }
        if (copy.empty()) {
            outStatus = 204;
            outContentType = "application/octet-stream";
            return "";
        }
        auto bin = exportPacketsToPcap(copy);
        outContentType = "application/octet-stream";
        return std::string(reinterpret_cast<const char *>(bin.data()), bin.size());
    }

    if (path == "/api/capture/stop" && method == "POST") {
        stopCaptureSession();
        return "{\"stopped\":true}";
    }

    outStatus = 404;
    return "{\"error\":\"Endpoint tidak ditemukan\"}";
}

/* Menangani 1 koneksi HTTP klien secara terisolasi (termasuk timeout soket, CORS preflight, API, & proteksi path statis) */
void HttpServer::handleClient(uintptr_t sockVal) {
    SOCKET client = static_cast<SOCKET>(sockVal);
    DWORD rcvTimeoutMs = 8000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));
    std::string raw;
    raw.reserve(4096);
    char buf[8192];

    size_t hdrEnd = std::string::npos;
    while (raw.size() < 65536) {
        int n = recv(client, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
        hdrEnd = raw.find("\r\n\r\n");
        if (hdrEnd != std::string::npos) break;
    }
    if (hdrEnd == std::string::npos) {
        closesocket(client);
        return;
    }

    std::string hdrPart = raw.substr(0, hdrEnd);
    std::string body = raw.substr(hdrEnd + 4);

    size_t lineEnd = hdrPart.find("\r\n");
    std::string reqLine = (lineEnd == std::string::npos) ? hdrPart : hdrPart.substr(0, lineEnd);
    std::istringstream rls(reqLine);
    std::string method, target;
    rls >> method >> target;

    /* Read remaining Content-Length bytes if any */
    size_t contentLen = 0;
    std::string lowerHdr = hdrPart;
    for (char &c : lowerHdr) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    size_t clPos = lowerHdr.find("content-length:");
    if (clPos != std::string::npos) {
        contentLen = static_cast<size_t>(std::strtoull(lowerHdr.c_str() + clPos + 15, nullptr, 10));
        if (contentLen > 32U * 1024U * 1024U) contentLen = 32U * 1024U * 1024U;
    }
    while (body.size() < contentLen) {
        int n = recv(client, buf, sizeof(buf), 0);
        if (n <= 0) break;
        body.append(buf, static_cast<size_t>(n));
    }
    if (body.size() > contentLen && contentLen > 0) {
        body.resize(contentLen);
    }

    std::string path = target;
    std::string query;
    size_t qPos = target.find('?');
    if (qPos != std::string::npos) {
        path = target.substr(0, qPos);
        query = target.substr(qPos + 1);
    }

    if (method == "OPTIONS") {
        sendHttpResponse(client, 204, "text/plain", "", true);
        closesocket(client);
        return;
    }

    if (path.rfind("/api/", 0) == 0) {
        int status = 200;
        std::string ctype = "application/json; charset=utf-8";
        std::string resp = routeApi(method, path, query, body, status, ctype);
        sendHttpResponse(client, status, ctype, resp, true);
    } else if (path == "/favicon.ico") {
        static const char kFaviconSvg[] =
            "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 28 28'>"
            "<rect x='2' y='2' width='24' height='24' rx='7' fill='#0b1120' stroke='#38bdf8' stroke-width='2'/>"
            "<circle cx='8.5' cy='14' r='2.5' fill='#fbbf24'/>"
            "<circle cx='19.5' cy='8.5' r='2.5' fill='#34d399'/>"
            "<circle cx='19.5' cy='19.5' r='2.5' fill='#a78bfa'/>"
            "<path d='M10.8 12.8 L17.2 9.6 M10.8 15.2 L17.2 18.4' stroke='#38bdf8' stroke-width='1.8'/>"
            "</svg>";
        sendHttpResponse(client, 200, "image/svg+xml", kFaviconSvg, false);
    } else {
        std::string decodedPath = urlDecode(path);
        std::string rel = (decodedPath == "/" || decodedPath.empty()) ? "index.html" : decodedPath.substr(1);
        if (rel.find("..") != std::string::npos || rel.find('\\') != std::string::npos || rel.find(':') != std::string::npos) {
            sendHttpResponse(client, 403, "text/plain", "403 Forbidden");
        } else {
            std::string fullPath = m_rootDir + "\\" + rel;
            std::replace(fullPath.begin(), fullPath.end(), '/', '\\');
            std::ifstream ifs(fullPath, std::ios::binary);
            if (!ifs.is_open()) {
                sendHttpResponse(client, 404, "text/plain", "404 Not Found: " + rel);
            } else {
                std::ostringstream ss;
                ss << ifs.rdbuf();
                sendHttpResponse(client, 200, getMimeType(fullPath), ss.str(), false);
            }
        }
    }

    closesocket(client);
}

/* Memulai socket listener dual-stack HTTP (:: dan 127.0.0.1) serta loop penerima koneksi */
bool HttpServer::start(bool openBrowser) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "WSAStartup gagal.\n");
        return false;
    }

    /* Try dual-stack IPv6 socket so both ::1 and 127.0.0.1 connect instantly on Windows */
    SOCKET ls = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    bool bound = false;
    if (ls != INVALID_SOCKET) {
        int no = 0;
        setsockopt(ls, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char *>(&no), sizeof(no));
        int yes = 1;
        setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&yes), sizeof(yes));

        sockaddr_in6 addr6;
        std::memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_addr = in6addr_any;
        addr6.sin6_port = htons(static_cast<uint16_t>(m_port));
        if (bind(ls, reinterpret_cast<sockaddr *>(&addr6), sizeof(addr6)) == 0) {
            bound = true;
        } else {
            closesocket(ls);
            ls = INVALID_SOCKET;
        }
    }

    if (!bound) {
        ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls == INVALID_SOCKET) {
            WSACleanup();
            return false;
        }
        int yes = 1;
        setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&yes), sizeof(yes));
        sockaddr_in addr4;
        std::memset(&addr4, 0, sizeof(addr4));
        addr4.sin_family = AF_INET;
        addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr4.sin_port = htons(static_cast<uint16_t>(m_port));
        if (bind(ls, reinterpret_cast<sockaddr *>(&addr4), sizeof(addr4)) != 0) {
            std::fprintf(stderr, "Gagal bind ke port %d (WSA err=%d).\n", m_port, WSAGetLastError());
            closesocket(ls);
            WSACleanup();
            return false;
        }
    }

    if (listen(ls, 64) != 0) {
        closesocket(ls);
        WSACleanup();
        return false;
    }

    m_listenSock = static_cast<uintptr_t>(ls);
    m_running = true;

    std::printf("=============================================================\n");
    std::printf(" NetPulse Studio 2.0 (Hybrid C11 + C++17 Native Server)\n");
    std::printf(" URL       : http://localhost:%d/\n", m_port);
    std::printf(" Npcap API : %s\n", np_is_npcap_available() ? "Aktif (wpcap.dll loaded)" : "Tidak terdeteksi");
    std::printf(" Tekan Ctrl+C untuk berhenti.\n");
    std::printf("=============================================================\n");
    std::fflush(stdout);

    if (openBrowser) {
        std::string url = "http://localhost:" + std::to_string(m_port) + "/";
        ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }

    while (m_running) {
        SOCKET client = accept(ls, nullptr, nullptr);
        if (client == INVALID_SOCKET) {
            if (!m_running) break;
            continue;
        }
        uintptr_t sockHandle = static_cast<uintptr_t>(client);
        std::thread([this, sockHandle]() {
            this->handleClient(sockHandle);
        }).detach();
    }

    WSACleanup();
    return true;
}

void HttpServer::stop() {
    m_running = false;
    stopCaptureSession();
    SOCKET ls = static_cast<SOCKET>(m_listenSock);
    if (ls != INVALID_SOCKET) {
        closesocket(ls);
        m_listenSock = static_cast<uintptr_t>(INVALID_SOCKET);
    }
}

} // namespace netpulse
