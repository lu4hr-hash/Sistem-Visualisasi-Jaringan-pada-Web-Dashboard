/**
 * main.cpp
 * Titik masuk (entry point) aplikasi native NetPulse Studio 2.0.
 * Mendukung mode server web lokal, mode CLI bedah file .pcap/.pcapng (--inspect),
 * serta pengujian mandiri engine C11 + C++17 (--self-test).
 */
#include "../core_c/netpulse_c.h"
#include "http_server.hpp"
#include "packet_bridge.hpp"
#include "simulator.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

using namespace netpulse;

/* Menguji modul C11 (dissector, builder, checksum, PCAP, Npcap) & simulator C++17 secara menyeluruh */
static int runSelfTests() {
    int passed = 0;
    int failed = 0;
    auto check = [&](const char *name, bool cond) {
        if (cond) {
            passed++;
            std::printf("[PASS] %s\n", name);
        } else {
            failed++;
            std::printf("[FAIL] %s\n", name);
        }
    };

    /* 1. C11 Build + Dissect HTTP over TCP */
    np_build_spec_t sp;
    std::memset(&sp, 0, sizeof(sp));
    std::snprintf(sp.protocol, sizeof(sp.protocol), "HTTP");
    np_parse_mac("00:11:22:33:44:55", sp.src_mac);
    np_parse_mac("aa:bb:cc:dd:ee:ff", sp.dst_mac);
    np_parse_ipv4("192.168.1.10", sp.src_ip);
    np_parse_ipv4("203.0.113.80", sp.dst_ip);
    sp.src_port = 54321;
    sp.dst_port = 80;
    sp.ttl = 64;
    sp.seq = 1001;
    sp.ack = 5001;
    sp.tcp_flags = 0x18;
    const char *http = "GET /status HTTP/1.1\r\nHost: netpulse.local\r\n\r\n";
    sp.payload = reinterpret_cast<const uint8_t *>(http);
    sp.payload_len = static_cast<uint32_t>(std::strlen(http));

    uint8_t frame[1024];
    size_t flen = np_build_packet(&sp, frame, sizeof(frame));
    check("C11 np_build_packet HTTP > 54 bytes", flen > 54);

    auto pkt = DissectedPacket::fromBytes(std::vector<uint8_t>(frame, frame + flen));
    check("C11 np_dissect_frame protocol == HTTP", std::string(pkt.c_res.protocol) == "HTTP");
    check("C11 IPv4 + TCP checksum valid", pkt.c_res.checksum_status == NP_STATUS_VALID);
    check("C++ JSON serialization non-empty", pkt.toJson(true).find("\"protocol\":\"HTTP\"") != std::string::npos);

    /* 2. C11 Router Hop Mutation + C++ HopDiff */
    std::vector<uint8_t> hopVec(frame, frame + flen);
    uint8_t sMac[6], dMac[6];
    np_parse_mac("11:22:33:44:55:66", sMac);
    np_parse_mac("77:88:99:aa:bb:cc", dMac);
    int newTtl = np_forward_router_hop(hopVec.data(), hopVec.size(), sMac, dMac);
    auto hopPkt = DissectedPacket::fromBytes(hopVec);
    auto diff = computeByteDiff(std::vector<uint8_t>(frame, frame + flen), hopVec);
    check("Router hop TTL decremented 64 -> 63", newTtl == 63 && hopPkt.c_res.ttl == 63);
    check("Router hop recalculated checksum valid", hopPkt.c_res.checksum_status == NP_STATUS_VALID);
    check("C++ computeByteDiff detects MAC + TTL + Checksum diffs", diff.changedOffsets.size() >= 14 && diff.summary.find("TTL 64 -> 63") != std::string::npos);

    /* 3. C11 PCAP export & re-parse round-trip */
    auto pcapBin = exportPacketsToPcap({ pkt, hopPkt });
    std::vector<DissectedPacket> parsed;
    std::string fmt, err;
    bool ok = parseCaptureBytes(pcapBin.data(), pcapBin.size(), parsed, fmt, err);
    check("C11 PCAP export/parse round-trip", ok && parsed.size() == 2 && std::string(parsed[0].c_res.protocol) == "HTTP");

    /* 4. C++ Simulator all 4 scenarios + TTL drop */
    for (const char *sc : { "http_full", "traceroute", "arp_broadcast", "fragmentation" }) {
        TopologyGraph topo;
        std::vector<SimEvent> evs;
        NetworkSimulator::generateScenario(sc, topo, evs);
        check((std::string("C++ Scenario ") + sc).c_str(), topo.nodes.size() >= 7 && !evs.empty());
    }

    TopologyGraph defTopo = NetworkSimulator::createDefaultTopology();
    CustomInjectSpec inj;
    inj.protocol = "ICMP";
    inj.ttl = 2;
    auto injEvs = NetworkSimulator::injectCustomPacket(defTopo, inj, 1, 0.0);
    check("C++ Custom TTL=2 triggers router drop & ICMP Time Exceeded",
          injEvs.size() == 2 && !injEvs[0].droppedAtId.empty() && std::string(injEvs[1].packet.c_res.protocol) == "ICMP");

    /* 5. Npcap C API availability & interface listing */
    int npAvail = np_is_npcap_available();
    np_iface_info_t ifaces[NP_MAX_IFACES];
    char npErr[256] = "";
    int ifCnt = npAvail ? np_list_interfaces(ifaces, NP_MAX_IFACES, npErr, sizeof(npErr)) : 0;
    std::printf("[INFO] Npcap available=%d, interfaces=%d\n", npAvail, ifCnt);

    std::printf("\nNATIVE C+C++ SELF-TEST SUMMARY: %d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}

/* Menganalisis file .pcap/.pcapng secara langsung di terminal (CLI mode) */
static int inspectPcapCli(const char *filePath) {
    std::ifstream ifs(filePath, std::ios::binary);
    if (!ifs.is_open()) {
        std::fprintf(stderr, "Gagal membuka file: %s\n", filePath);
        return 1;
    }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    std::vector<DissectedPacket> pkts;
    std::string fmt, err;
    if (!parseCaptureBytes(buf.data(), buf.size(), pkts, fmt, err)) {
        std::fprintf(stderr, "Error parsing capture: %s\n", err.c_str());
        return 1;
    }
    std::printf("Format: %s | Total Paket: %zu\n", fmt.c_str(), pkts.size());
    for (const auto &p : pkts) {
        std::printf("#%-4u %8.4fs  %-16s -> %-16s  %-6s  %4uB  %s\n",
                    p.c_res.number, p.c_res.timestamp_sec,
                    p.c_res.src_ip, p.c_res.dst_ip,
                    p.c_res.protocol, p.c_res.orig_len, p.c_res.summary);
    }
    return 0;
}

int main(int argc, char **argv) {
    int port = 8765;
    bool openBrowser = false;
    bool selfTest = false;
    std::string inspectFile;
    std::string rootDir;

    /* Mengambil direktori lokasi netpulse.exe sebagai root default untuk aset web (index.html, css, js) */
    char exePath[MAX_PATH] = "";
    GetModuleFileNameA(nullptr, exePath, MAX_PATH);
    std::string exeStr(exePath);
    size_t slash = exeStr.find_last_of("\\/");
    rootDir = (slash != std::string::npos) ? exeStr.substr(0, slash) : ".";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            std::printf("Penggunaan: netpulse.exe [--port N] [--root DIR] [--open] [--self-test] [--inspect FILE.pcap]\n");
            return 0;
        } else if (arg == "--self-test") {
            selfTest = true;
        } else if (arg == "--open") {
            openBrowser = true;
        } else if (arg == "--port" && i + 1 < argc) {
            port = std::atoi(argv[++i]);
        } else if (arg == "--root" && i + 1 < argc) {
            rootDir = argv[++i];
        } else if (arg == "--inspect" && i + 1 < argc) {
            inspectFile = argv[++i];
        }
    }

    if (selfTest) return runSelfTests();
    if (!inspectFile.empty()) return inspectPcapCli(inspectFile.c_str());

    HttpServer server(rootDir, port);
    if (!server.start(openBrowser)) return 1;
    return 0;
}
