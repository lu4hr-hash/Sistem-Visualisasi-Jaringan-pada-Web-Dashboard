/**
 * simulator.cpp
 * Mesin simulasi topologi & forwarding hop-by-hop berbahasa C++17 yang memanggil
 * dissector & router-mutator C11 di core_c, serta membangun graf komunikasi otomatis
 * dari paket hasil tangkapan file .pcap/.pcapng atau Live Npcap.
 */
#include "simulator.hpp"
#include "json_util.hpp"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <queue>
#include <set>
#include <sstream>
#include <unordered_map>

namespace netpulse {

std::string TopologyGraph::toJson() const {
    std::ostringstream oss;
    oss << "{\"nodes\":[";
    for (size_t i = 0; i < nodes.size(); ++i) {
        const auto &n = nodes[i];
        if (i > 0) oss << ",";
        oss << "{";
        oss << "\"id\":\"" << jsonEscape(n.id) << "\",";
        oss << "\"label\":\"" << jsonEscape(n.label) << "\",";
        oss << "\"type\":\"" << jsonEscape(n.type) << "\",";
        oss << "\"x\":" << n.x << ",\"y\":" << n.y << ",";
        oss << "\"ip\":\"" << jsonEscape(n.ip) << "\",";
        oss << "\"mac\":\"" << jsonEscape(n.mac) << "\",";
        if (!n.subnet.empty()) oss << "\"subnet\":\"" << jsonEscape(n.subnet) << "\",";
        if (!n.gateway.empty()) oss << "\"gateway\":\"" << jsonEscape(n.gateway) << "\",";
        if (n.txCount > 0 || n.rxCount > 0) {
            oss << "\"txCount\":" << n.txCount << ",\"rxCount\":" << n.rxCount << ",\"bytes\":" << n.bytes << ",";
        }

        oss << "\"interfaces\":[";
        for (size_t k = 0; k < n.interfaces.size(); ++k) {
            if (k > 0) oss << ",";
            oss << "{\"name\":\"" << jsonEscape(n.interfaces[k].name)
                << "\",\"ip\":\"" << jsonEscape(n.interfaces[k].ip)
                << "\",\"mac\":\"" << jsonEscape(n.interfaces[k].mac) << "\"}";
        }
        oss << "]";

        if (!n.arpTable.empty()) {
            oss << ",\"arpTable\":[";
            for (size_t k = 0; k < n.arpTable.size(); ++k) {
                if (k > 0) oss << ",";
                oss << "{\"ip\":\"" << jsonEscape(n.arpTable[k].ip)
                    << "\",\"mac\":\"" << jsonEscape(n.arpTable[k].mac)
                    << "\",\"iface\":\"" << jsonEscape(n.arpTable[k].iface)
                    << "\",\"type\":\"" << jsonEscape(n.arpTable[k].type) << "\"}";
            }
            oss << "]";
        }
        if (!n.macTable.empty()) {
            oss << ",\"macTable\":[";
            for (size_t k = 0; k < n.macTable.size(); ++k) {
                if (k > 0) oss << ",";
                oss << "{\"mac\":\"" << jsonEscape(n.macTable[k].mac)
                    << "\",\"port\":\"" << jsonEscape(n.macTable[k].port)
                    << "\",\"vlan\":" << n.macTable[k].vlan << "}";
            }
            oss << "]";
        }
        if (!n.routingTable.empty()) {
            oss << ",\"routingTable\":[";
            for (size_t k = 0; k < n.routingTable.size(); ++k) {
                if (k > 0) oss << ",";
                oss << "{\"dest\":\"" << jsonEscape(n.routingTable[k].dest)
                    << "\",\"nextHop\":\"" << jsonEscape(n.routingTable[k].nextHop)
                    << "\",\"iface\":\"" << jsonEscape(n.routingTable[k].iface) << "\"}";
            }
            oss << "]";
        }
        oss << "}";
    }
    oss << "],\"links\":[";
    for (size_t i = 0; i < links.size(); ++i) {
        const auto &l = links[i];
        if (i > 0) oss << ",";
        oss << "{\"id\":\"" << jsonEscape(l.id)
            << "\",\"a\":\"" << jsonEscape(l.a)
            << "\",\"b\":\"" << jsonEscape(l.b)
            << "\",\"bandwidth\":\"" << jsonEscape(l.bandwidth)
            << "\",\"latency\":\"" << jsonEscape(l.latency)
            << "\",\"label\":\"" << jsonEscape(l.label) << "\"}";
    }
    oss << "]}";
    return oss.str();
}

/* Serialisasi satu event simulasi beserta riwayat hop & perubahan byte-diff */
std::string SimEvent::toJson() const {
    std::ostringstream oss;
    oss << "{";
    oss << "\"id\":\"" << jsonEscape(id) << "\",";
    oss << "\"number\":" << number << ",";
    oss << "\"timestamp\":" << formatJsonDouble(timestamp) << ",";
    oss << "\"srcNodeId\":\"" << jsonEscape(srcNodeId) << "\",";
    oss << "\"dstNodeId\":\"" << jsonEscape(dstNodeId) << "\",";
    oss << "\"phaseLabel\":\"" << jsonEscape(phaseLabel) << "\",";
    oss << "\"explanation\":\"" << jsonEscape(explanation) << "\",";
    if (!droppedAtId.empty()) {
        oss << "\"droppedAt\":{\"id\":\"" << jsonEscape(droppedAtId) << "\",\"label\":\"" << jsonEscape(droppedAtLabel) << "\"},";
    } else {
        oss << "\"droppedAt\":null,";
    }
    oss << "\"packet\":" << packet.toJson(true) << ",";
    oss << "\"hops\":[";
    for (size_t i = 0; i < hops.size(); ++i) {
        const auto &h = hops[i];
        if (i > 0) oss << ",";
        oss << "{";
        oss << "\"from\":\"" << jsonEscape(h.from) << "\",";
        oss << "\"to\":\"" << jsonEscape(h.to) << "\",";
        oss << "\"alsoTo\":[";
        for (size_t j = 0; j < h.alsoTo.size(); ++j) {
            if (j > 0) oss << ",";
            oss << "\"" << jsonEscape(h.alsoTo[j]) << "\"";
        }
        oss << "],";
        oss << "\"status\":\"" << jsonEscape(h.status) << "\",";
        oss << "\"actionTitle\":\"" << jsonEscape(h.actionTitle) << "\",";
        oss << "\"detail\":\"" << jsonEscape(h.detail) << "\",";
        oss << "\"diffSummary\":\"" << jsonEscape(h.diff.summary) << "\",";
        oss << "\"changedBytes\":[";
        for (size_t j = 0; j < h.diff.changedOffsets.size(); ++j) {
            if (j > 0) oss << ",";
            oss << h.diff.changedOffsets[j];
        }
        oss << "],";
        oss << "\"dissected\":" << h.dissected.toJson(true);
        oss << "}";
    }
    oss << "]";
    oss << "}";
    return oss.str();
}

std::string scenarioResultToJson(
    const TopologyGraph &topo,
    const std::vector<SimEvent> &events,
    const std::string &sourceLabel
) {
    std::ostringstream oss;
    oss << "{\"engine\":\"C11+C++17\",\"source\":\"" << jsonEscape(sourceLabel) << "\",";
    oss << "\"topology\":" << topo.toJson() << ",";
    oss << "\"events\":[";
    for (size_t i = 0; i < events.size(); ++i) {
        if (i > 0) oss << ",";
        oss << events[i].toJson();
    }
    oss << "]}";
    return oss.str();
}

/* Membangun topologi lab standar (PC-Client, PC-Admin, Switch-LAN, Router-GW, ISP-Router, DNS, Web) */
TopologyGraph NetworkSimulator::createDefaultTopology() {
    TopologyGraph g;
    g.nodes = {
        {
            "pc1", "PC-Client", "host", "192.168.1.10", "192.168.1.0/24", "00:1a:2b:10:00:10", "192.168.1.1", 110, 185, 0, 0, 0,
            { {"eth0", "192.168.1.10/24", "00:1a:2b:10:00:10"} },
            { {"192.168.1.1", "00:1a:2b:aa:01:01", "eth0", "Dynamic"} },
            {},
            { {"192.168.1.0/24", "On-link", "eth0"}, {"0.0.0.0/0", "192.168.1.1", "eth0"} }
        },
        {
            "pc2", "PC-Admin", "host", "192.168.1.20", "192.168.1.0/24", "00:1a:2b:10:00:20", "192.168.1.1", 110, 385, 0, 0, 0,
            { {"eth0", "192.168.1.20/24", "00:1a:2b:10:00:20"} },
            { {"192.168.1.1", "00:1a:2b:aa:01:01", "eth0", "Dynamic"} },
            {},
            { {"192.168.1.0/24", "On-link", "eth0"}, {"0.0.0.0/0", "192.168.1.1", "eth0"} }
        },
        {
            "sw1", "Switch-LAN", "switch", "L2 Switch", "", "00:1a:2b:55:00:01", "", 310, 285, 0, 0, 0,
            { {"Fa0/1", "-> PC-Client", "Port 1"}, {"Fa0/2", "-> PC-Admin", "Port 2"}, {"Gi0/1", "-> Router-GW", "Port 3"} },
            {},
            { {"00:1a:2b:10:00:10", "Fa0/1 (PC-Client)", 1}, {"00:1a:2b:10:00:20", "Fa0/2 (PC-Admin)", 1}, {"00:1a:2b:aa:01:01", "Gi0/1 (Router-GW)", 1} },
            {}
        },
        {
            "r1", "Router-GW", "router", "192.168.1.1 | 10.0.0.1", "", "00:1a:2b:aa:01:01", "", 515, 285, 0, 0, 0,
            { {"eth0 (LAN)", "192.168.1.1/24", "00:1a:2b:aa:01:01"}, {"wan0 (ISP)", "10.0.0.1/30", "00:1a:2b:aa:01:02"} },
            { {"192.168.1.10", "00:1a:2b:10:00:10", "eth0", "Dynamic"}, {"192.168.1.20", "00:1a:2b:10:00:20", "eth0", "Dynamic"}, {"10.0.0.2", "00:1a:2b:bb:02:01", "wan0", "Dynamic"} },
            {},
            { {"192.168.1.0/24", "Direct", "eth0"}, {"10.0.0.0/30", "Direct", "wan0"}, {"203.0.113.0/24", "10.0.0.2", "wan0"} }
        },
        {
            "r2", "ISP-Router", "router", "10.0.0.2 | 203.0.113.1", "", "00:1a:2b:bb:02:01", "", 720, 285, 0, 0, 0,
            { {"wan0 (Core)", "10.0.0.2/30", "00:1a:2b:bb:02:01"}, {"eth1 (DMZ)", "203.0.113.1/24", "00:1a:2b:bb:02:02"} },
            { {"10.0.0.1", "00:1a:2b:aa:01:02", "wan0", "Dynamic"}, {"203.0.113.53", "00:1a:2b:cc:00:53", "eth1", "Dynamic"}, {"203.0.113.80", "00:1a:2b:cc:00:80", "eth1", "Dynamic"} },
            {},
            { {"10.0.0.0/30", "Direct", "wan0"}, {"203.0.113.0/24", "Direct", "eth1"}, {"192.168.1.0/24", "10.0.0.1", "wan0"} }
        },
        {
            "dns", "DNS-Server", "server", "203.0.113.53", "203.0.113.0/24", "00:1a:2b:cc:00:53", "203.0.113.1", 920, 175, 0, 0, 0,
            { {"eth0", "203.0.113.53/24", "00:1a:2b:cc:00:53"} },
            {}, {},
            { {"203.0.113.0/24", "On-link", "eth0"}, {"0.0.0.0/0", "203.0.113.1", "eth0"} }
        },
        {
            "web", "Web-Server", "server", "203.0.113.80", "203.0.113.0/24", "00:1a:2b:cc:00:80", "203.0.113.1", 920, 395, 0, 0, 0,
            { {"eth0", "203.0.113.80/24", "00:1a:2b:cc:00:80"} },
            {}, {},
            { {"203.0.113.0/24", "On-link", "eth0"}, {"0.0.0.0/0", "203.0.113.1", "eth0"} }
        }
    };
    g.links = {
        { "l1", "pc1", "sw1", "1 Gbps", "0.4 ms", "Fa0/1", 0 },
        { "l2", "pc2", "sw1", "1 Gbps", "0.4 ms", "Fa0/2", 0 },
        { "l3", "sw1", "r1",  "1 Gbps", "0.6 ms", "Gi0/1", 0 },
        { "l4", "r1",  "r2",  "100 Mbps", "12 ms", "WAN", 0 },
        { "l5", "r2",  "dns", "10 Gbps", "1.2 ms", "DMZ-A", 0 },
        { "l6", "r2",  "web", "10 Gbps", "1.2 ms", "DMZ-B", 0 }
    };
    return g;
}

/* Mencari jalur terpendek (BFS) antar dua simpul topologi */
static std::vector<std::string> findShortestPath(const TopologyGraph &topo, const std::string &srcId, const std::string &dstId) {
    std::unordered_map<std::string, std::vector<std::string>> adj;
    for (const auto &l : topo.links) {
        adj[l.a].push_back(l.b);
        adj[l.b].push_back(l.a);
    }
    std::queue<std::vector<std::string>> q;
    std::set<std::string> vis;
    q.push({ srcId });
    vis.insert(srcId);
    while (!q.empty()) {
        auto path = q.front();
        q.pop();
        if (path.back() == dstId) return path;
        for (const auto &nxt : adj[path.back()]) {
            if (vis.find(nxt) == vis.end()) {
                vis.insert(nxt);
                auto np = path;
                np.push_back(nxt);
                q.push(np);
            }
        }
    }
    return { srcId };
}

static std::string macForLink(const DeviceNode *node, const std::string &neighborId) {
    if (!node) return "00:00:00:00:00:00";
    if (node->id == "r1") return (neighborId == "r2") ? "00:1a:2b:aa:01:02" : "00:1a:2b:aa:01:01";
    if (node->id == "r2") return (neighborId == "r1") ? "00:1a:2b:bb:02:01" : "00:1a:2b:bb:02:02";
    return node->mac.empty() ? "00:1a:2b:00:00:01" : node->mac;
}

/* Mensimulasikan perjalanan frame melewati switch L2 dan router L3 (rewrite MAC, TTL--, checksum, drop TTL=0) */
static void routeEventThroughTopology(
    const TopologyGraph &topo,
    const std::string &srcId,
    const std::string &dstId,
    const std::vector<uint8_t> &initialFrame,
    uint32_t pktNum,
    double tsBase,
    bool isBroadcastArp,
    SimEvent &ev
) {
    std::unordered_map<std::string, const DeviceNode *> nodeMap;
    for (const auto &n : topo.nodes) nodeMap[n.id] = &n;

    ev.number = pktNum;
    ev.timestamp = tsBase;
    ev.srcNodeId = srcId;
    ev.dstNodeId = dstId;

    if (isBroadcastArp) {
        auto d0 = DissectedPacket::fromBytes(initialFrame, 1, pktNum, tsBase);
        HopStep h1{ srcId, "sw1", {}, "ok",
            std::string(nodeMap[srcId] ? nodeMap[srcId]->label : srcId) + " mengirim ARP Broadcast",
            "Dst MAC ff:ff:ff:ff:ff:ff dikirim menuju Switch-LAN.", d0, HopDiff{} };
        HopStep h2{ "sw1", "r1", {"pc2"}, "flood",
            "Switch-LAN membanjiri (Flood) ke semua port lain",
            "Broadcast L2 diteruskan ke Router-GW & PC-Admin.", d0, HopDiff{} };
        ev.hops = { h1, h2 };
        ev.packet = d0;
        return;
    }

    auto path = findShortestPath(topo, srcId, dstId);
    std::vector<uint8_t> curBytes = initialFrame;
    std::vector<uint8_t> prevHopBytes = initialFrame;

    for (size_t i = 0; i + 1 < path.size(); ++i) {
        const std::string &uId = path[i];
        const std::string &vId = path[i + 1];
        const DeviceNode *uNode = nodeMap[uId];
        const DeviceNode *vNode = nodeMap[vId];
        if (!uNode || !vNode) continue;

        if (uNode->type != "switch") {
            size_t peerIdx = i + 1;
            while (peerIdx < path.size() && nodeMap[path[peerIdx]] && nodeMap[path[peerIdx]]->type == "switch") {
                peerIdx++;
            }
            const DeviceNode *l2Peer = nodeMap[path[std::min(path.size() - 1, peerIdx)]];
            std::string srcMacStr = macForLink(uNode, vId);
            std::string dstMacStr = macForLink(l2Peer, path[peerIdx > 0 ? peerIdx - 1 : 0]);
            uint8_t sMac[6], dMac[6];
            np_parse_mac(srcMacStr.c_str(), sMac);
            np_parse_mac(dstMacStr.c_str(), dMac);

            if (i == 0 && curBytes.size() >= 12) {
                std::memcpy(curBytes.data(), dMac, 6);
                std::memcpy(curBytes.data() + 6, sMac, 6);
                prevHopBytes = curBytes;
            } else if (uNode->type == "router" && curBytes.size() >= 34) {
                uint8_t curTtl = curBytes[22];
                if (curTtl <= 1) {
                    ev.droppedAtId = uNode->id;
                    ev.droppedAtLabel = uNode->label;
                    std::vector<uint8_t> dropBytes = curBytes;
                    np_forward_router_hop(dropBytes.data(), dropBytes.size(), sMac, dMac);
                    auto dDrop = DissectedPacket::fromBytes(dropBytes, 1, pktNum, tsBase + static_cast<double>(i) * 0.004);
                    HopDiff diff = computeByteDiff(prevHopBytes, dropBytes);
                    ev.hops.push_back({
                        path[i - 1], uId, {}, "drop",
                        uNode->label + " membuang paket (TTL habis -> 0!)",
                        "TTL mencapai 0 di " + uNode->label + ". Paket di-drop & router membalas ICMP Time Exceeded.",
                        dDrop, diff
                    });
                    break;
                }
                np_forward_router_hop(curBytes.data(), curBytes.size(), sMac, dMac);
            }
        }

        auto dHop = DissectedPacket::fromBytes(curBytes, 1, pktNum, tsBase + static_cast<double>(i) * 0.004);
        HopDiff diff = (i == 0) ? HopDiff{} : computeByteDiff(prevHopBytes, curBytes);
        prevHopBytes = curBytes;

        std::string title, detail;
        if (uNode->type == "switch") {
            title = uNode->label + " meneruskan frame L2 ke " + vNode->label;
            detail = "Switch membaca MAC tujuan (" + std::string(dHop.c_res.dst_mac) + ") tanpa mengubah header IP atau TTL.";
        } else if (uNode->type == "router") {
            char buf[256];
            std::snprintf(buf, sizeof(buf),
                "Router menulis ulang MAC (%s -> %s), TTL menjadi %d, dan menghitung ulang IPv4 Checksum.",
                dHop.c_res.src_mac, dHop.c_res.dst_mac, dHop.c_res.ttl);
            title = uNode->label + " merutekan paket ke " + vNode->label;
            detail = buf;
        } else {
            title = uNode->label + " mengenkapsulasi & mengirim frame ke " + vNode->label;
            detail = "Host membungkus paket ke Frame Ethernet menuju MAC " + std::string(dHop.c_res.dst_mac) + ".";
        }
        ev.hops.push_back({ uId, vId, {}, "ok", title, detail, dHop, diff });
    }

    ev.packet = ev.hops.empty()
        ? DissectedPacket::fromBytes(initialFrame, 1, pktNum, tsBase)
        : ev.hops[0].dissected;
}

static std::vector<uint8_t> buildFromSpec(const np_build_spec_t &spec) {
    std::vector<uint8_t> buf(4096);
    size_t n = np_build_packet(&spec, buf.data(), buf.size());
    buf.resize(n);
    return buf;
}

static np_build_spec_t makeBaseSpec(const char *proto, const char *srcIp, const char *dstIp) {
    np_build_spec_t s;
    std::memset(&s, 0, sizeof(s));
    std::snprintf(s.protocol, sizeof(s.protocol), "%s", proto);
    np_parse_ipv4(srcIp, s.src_ip);
    np_parse_ipv4(dstIp, s.dst_ip);
    s.ttl = 64;
    s.window_size = 64240;
    s.mss = 1460;
    s.ip_id = 0x3b91U;
    return s;
}

/* Menghasilkan 4 skenario jaringan edukatif bawaan (http_full, traceroute, arp_broadcast, fragmentation) */
void NetworkSimulator::generateScenario(
    const std::string &scenarioKey,
    TopologyGraph &outTopology,
    std::vector<SimEvent> &outEvents
) {
    outTopology = createDefaultTopology();
    outEvents.clear();
    uint32_t num = 1;
    double ts = 0.0;

    auto addEv = [&](const std::string &srcId, const std::string &dstId, const std::string &phase,
                     const std::string &expl, const np_build_spec_t &spec, double dt = 0.014, bool arpBcast = false) -> SimEvent& {
        SimEvent ev;
        ev.id = "sim-" + std::to_string(num);
        ev.phaseLabel = phase;
        ev.explanation = expl;
        auto raw = buildFromSpec(spec);
        routeEventThroughTopology(outTopology, srcId, dstId, raw, num, ts, arpBcast, ev);
        outEvents.push_back(ev);
        num++;
        ts += dt;
        return outEvents.back();
    };

    if (scenarioKey == "traceroute") {
        auto s1 = makeBaseSpec("ICMP", "192.168.1.10", "203.0.113.80");
        s1.icmp_type = 8; s1.icmp_seq = 1; s1.ttl = 1;
        const char *p1 = "Traceroute-TTL1";
        s1.payload = reinterpret_cast<const uint8_t *>(p1); s1.payload_len = static_cast<uint32_t>(std::strlen(p1));
        auto &ev1 = addEv("pc1", "web", "Traceroute Probe #1 (TTL=1)",
            "PC-Client mengirim ICMP Echo dengan TTL=1. Saat tiba di Router-GW, TTL habis -> paket dibuang!", s1, 0.012);
        if (!ev1.droppedAtId.empty()) {
            auto r1 = makeBaseSpec("ICMP", "192.168.1.1", "192.168.1.10");
            r1.icmp_type = 11; r1.icmp_seq = 1; r1.ttl = 64;
            addEv(ev1.droppedAtId, "pc1", "ICMP Time Exceeded (Hop 1)",
                "Router-GW membalas ICMP Type 11 (Time Exceeded), mengungkap Hop #1.", r1, 0.018);
        }

        auto s2 = makeBaseSpec("ICMP", "192.168.1.10", "203.0.113.80");
        s2.icmp_type = 8; s2.icmp_seq = 2; s2.ttl = 2;
        const char *p2 = "Traceroute-TTL2";
        s2.payload = reinterpret_cast<const uint8_t *>(p2); s2.payload_len = static_cast<uint32_t>(std::strlen(p2));
        auto &ev2 = addEv("pc1", "web", "Traceroute Probe #2 (TTL=2)",
            "PC-Client menaikkan TTL=2. Router-GW meneruskan (TTL->1), namun ISP-Router menjatuhkan karena TTL->0!", s2, 0.015);
        if (!ev2.droppedAtId.empty()) {
            auto r2 = makeBaseSpec("ICMP", "10.0.0.2", "192.168.1.10");
            r2.icmp_type = 11; r2.icmp_seq = 2; r2.ttl = 64;
            addEv(ev2.droppedAtId, "pc1", "ICMP Time Exceeded (Hop 2)",
                "ISP-Router (10.0.0.2) membalas ICMP Type 11, mengungkap Hop #2 jalur WAN.", r2, 0.02);
        }

        auto s3 = makeBaseSpec("ICMP", "192.168.1.10", "203.0.113.80");
        s3.icmp_type = 8; s3.icmp_seq = 3; s3.ttl = 3;
        addEv("pc1", "web", "Traceroute Probe #3 (TTL=3)",
            "Dengan TTL=3, paket lolos melewati kedua router hingga tiba di Web-Server.", s3, 0.018);

        auto s4 = makeBaseSpec("ICMP", "203.0.113.80", "192.168.1.10");
        s4.icmp_type = 0; s4.icmp_seq = 3; s4.ttl = 64;
        addEv("web", "pc1", "ICMP Echo Reply (Target Reached)",
            "Web-Server membalas ICMP Type 0 (Echo Reply), menandai tujuan akhir tercapai.", s4, 0.02);
    } else if (scenarioKey == "arp_broadcast") {
        auto a1 = makeBaseSpec("ARP", "192.168.1.10", "192.168.1.1");
        np_parse_mac("00:1a:2b:10:00:10", a1.src_mac);
        np_parse_mac("ff:ff:ff:ff:ff:ff", a1.dst_mac);
        a1.arp_op = 1;
        addEv("pc1", "r1", "ARP Broadcast Request",
            "PC-Client mengirim Broadcast ff:ff:ff:ff:ff:ff mencari MAC Gateway 192.168.1.1; Switch membanjiri semua port LAN.",
            a1, 0.01, true);

        auto a2 = makeBaseSpec("ARP", "192.168.1.1", "192.168.1.10");
        np_parse_mac("00:1a:2b:aa:01:01", a2.src_mac);
        np_parse_mac("00:1a:2b:10:00:10", a2.dst_mac);
        np_parse_mac("00:1a:2b:10:00:10", a2.target_mac);
        a2.arp_op = 2;
        addEv("r1", "pc1", "ARP Unicast Reply",
            "Router-GW membalas secara Unicast. Switch-LAN mencatat kedua MAC di MAC Address Table.", a2, 0.012);

        auto p1 = makeBaseSpec("ICMP", "192.168.1.10", "192.168.1.20");
        p1.icmp_type = 8; p1.icmp_seq = 1;
        addEv("pc1", "pc2", "LAN Unicast Ping",
            "Komunikasi sesama subnet (192.168.1.10 -> 192.168.1.20) langsung diteruskan Switch tanpa melewati Router.", p1, 0.015);

        auto p2 = makeBaseSpec("ICMP", "192.168.1.20", "192.168.1.10");
        p2.icmp_type = 0; p2.icmp_seq = 1;
        addEv("pc2", "pc1", "LAN Unicast Reply",
            "PC-Admin membalas Echo Reply langsung via Switch-LAN.", p2, 0.015);
    } else if (scenarioKey == "fragmentation") {
        auto u = makeBaseSpec("UDP", "192.168.1.10", "203.0.113.80");
        u.src_port = 52100; u.dst_port = 9000; u.ip_id = 0x55aaU;
        std::string huge;
        for (int i = 0; i < 16; ++i) huge += "NETPULSE_MTU_FRAGMENT_TEST_BLOCK_";
        u.payload = reinterpret_cast<const uint8_t *>(huge.data());
        u.payload_len = static_cast<uint32_t>(huge.size());

        const int maxFrags = 16;
        const size_t perCap = 2048;
        std::vector<uint8_t> flat(maxFrags * perCap);
        size_t lens[16] = {0};
        int fcnt = np_build_fragmented_ipv4(&u, 256, flat.data(), perCap, lens, maxFrags);
        for (int i = 0; i < fcnt; ++i) {
            std::vector<uint8_t> frame(flat.data() + i * perCap, flat.data() + i * perCap + lens[i]);
            SimEvent ev;
            ev.id = "sim-" + std::to_string(num);
            ev.phaseLabel = "IPv4 Fragment " + std::to_string(i + 1) + "/" + std::to_string(fcnt);
            ev.explanation = (i == 0)
                ? "Datagram UDP dipecah karena melebihi MTU 256B. Fragmen #1 membawa header UDP & flag MF=1."
                : "Fragmen lanjutan membawa sisa payload pada Fragment Offset terukur tanpa mengulang header UDP.";
            routeEventThroughTopology(outTopology, "pc1", "web", frame, num, ts, false, ev);
            outEvents.push_back(ev);
            num++;
            ts += 0.01;
        }
    } else {
        /* Default: http_full */
        auto a1 = makeBaseSpec("ARP", "192.168.1.10", "192.168.1.1");
        np_parse_mac("00:1a:2b:10:00:10", a1.src_mac);
        np_parse_mac("ff:ff:ff:ff:ff:ff", a1.dst_mac);
        a1.arp_op = 1;
        addEv("pc1", "r1", "1. ARP Request (Cari MAC Gateway)",
            "PC-Client mencari alamat MAC Gateway 192.168.1.1 menggunakan ARP Broadcast.", a1, 0.008, true);

        auto a2 = makeBaseSpec("ARP", "192.168.1.1", "192.168.1.10");
        np_parse_mac("00:1a:2b:aa:01:01", a2.src_mac);
        np_parse_mac("00:1a:2b:10:00:10", a2.dst_mac);
        np_parse_mac("00:1a:2b:10:00:10", a2.target_mac);
        a2.arp_op = 2;
        addEv("r1", "pc1", "2. ARP Reply (MAC Gateway Ditemukan)",
            "Router-GW membalas secara unicast dengan MAC miliknya (00:1a:2b:aa:01:01).", a2, 0.010);

        auto d1 = makeBaseSpec("DNS", "192.168.1.10", "203.0.113.53");
        d1.src_port = 53420; d1.dst_port = 53;
        std::snprintf(d1.dns_domain, sizeof(d1.dns_domain), "api.netpulse.local");
        d1.dns_tx_id = 0x4a2f; d1.dns_is_response = 0;
        addEv("pc1", "dns", "3. DNS Query (UDP/53)",
            "PC-Client menanyakan IP domain api.netpulse.local ke DNS-Server via UDP port 53.", d1, 0.016);

        auto d2 = makeBaseSpec("DNS", "203.0.113.53", "192.168.1.10");
        d2.src_port = 53; d2.dst_port = 53420;
        std::snprintf(d2.dns_domain, sizeof(d2.dns_domain), "api.netpulse.local");
        d2.dns_tx_id = 0x4a2f; d2.dns_is_response = 1;
        np_parse_ipv4("203.0.113.80", d2.dns_answer_ip);
        addEv("dns", "pc1", "4. DNS Response (A Record)",
            "DNS-Server menjawab bahwa api.netpulse.local mengarah ke 203.0.113.80.", d2, 0.018);

        auto t1 = makeBaseSpec("TCP", "192.168.1.10", "203.0.113.80");
        t1.src_port = 54321; t1.dst_port = 80; t1.seq = 1000; t1.tcp_flags = 0x02; t1.include_mss = 1;
        addEv("pc1", "web", "5. TCP Handshake [SYN]",
            "Langkah 1 TCP 3-Way Handshake: klien mengirim SYN (Seq=1000, MSS=1460).", t1, 0.014);

        auto t2 = makeBaseSpec("TCP", "203.0.113.80", "192.168.1.10");
        t2.src_port = 80; t2.dst_port = 54321; t2.seq = 5000; t2.ack = 1001; t2.tcp_flags = 0x12; t2.include_mss = 1;
        addEv("web", "pc1", "6. TCP Handshake [SYN, ACK]",
            "Langkah 2: Web-Server membalas SYN+ACK (Seq=5000, Ack=1001).", t2, 0.015);

        auto t3 = makeBaseSpec("TCP", "192.168.1.10", "203.0.113.80");
        t3.src_port = 54321; t3.dst_port = 80; t3.seq = 1001; t3.ack = 5001; t3.tcp_flags = 0x10;
        addEv("pc1", "web", "7. TCP Handshake [ACK]",
            "Langkah 3: Klien mengirim ACK (Ack=5001). Koneksi TCP kini ESTABLISHED.", t3, 0.010);

        auto h1 = makeBaseSpec("HTTP", "192.168.1.10", "203.0.113.80");
        h1.src_port = 54321; h1.dst_port = 80; h1.seq = 1001; h1.ack = 5001; h1.tcp_flags = 0x18;
        const char *reqTxt = "GET /api/status HTTP/1.1\r\nHost: api.netpulse.local\r\nUser-Agent: NetPulse/2.0\r\n\r\n";
        h1.payload = reinterpret_cast<const uint8_t *>(reqTxt);
        h1.payload_len = static_cast<uint32_t>(std::strlen(reqTxt));
        addEv("pc1", "web", "8. HTTP GET Request",
            "Klien mengirim HTTP/1.1 GET di atas koneksi TCP dengan flag PSH+ACK.", h1, 0.018);

        auto h2 = makeBaseSpec("HTTP", "203.0.113.80", "192.168.1.10");
        h2.src_port = 80; h2.dst_port = 54321; h2.seq = 5001; h2.ack = 1082; h2.tcp_flags = 0x18;
        const char *respTxt = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"healthy\",\"engine\":\"C11+C++17\"}";
        h2.payload = reinterpret_cast<const uint8_t *>(respTxt);
        h2.payload_len = static_cast<uint32_t>(std::strlen(respTxt));
        addEv("web", "pc1", "9. HTTP 200 OK Response",
            "Web-Server membalas HTTP 200 OK dengan payload JSON.", h2, 0.022);

        auto t4 = makeBaseSpec("TCP", "192.168.1.10", "203.0.113.80");
        t4.src_port = 54321; t4.dst_port = 80; t4.seq = 1082; t4.ack = 5090; t4.tcp_flags = 0x11;
        addEv("pc1", "web", "10. TCP Teardown [FIN, ACK]",
            "Klien menutup sesi TCP secara bersih menggunakan flag FIN+ACK.", t4, 0.012);
    }
}

/* Merakit & menyuntikkan paket kustom dari form Packet Builder beserta respons ICMP Time Exceeded bila TTL habis */
std::vector<SimEvent> NetworkSimulator::injectCustomPacket(
    const TopologyGraph &topology,
    const CustomInjectSpec &spec,
    uint32_t startNumber,
    double startTs
) {
    if (topology.nodes.empty()) return {};
    std::unordered_map<std::string, const DeviceNode *> nodeMap;
    for (const auto &n : topology.nodes) nodeMap[n.id] = &n;
    const DeviceNode *srcNode = nodeMap.count(spec.srcId) ? nodeMap[spec.srcId] : &topology.nodes.front();
    const DeviceNode *dstNode = nodeMap.count(spec.dstId) ? nodeMap[spec.dstId] : &topology.nodes.back();

    std::string srcIpStr = srcNode->ip.substr(0, srcNode->ip.find(' '));
    std::string dstIpStr = dstNode->ip.substr(0, dstNode->ip.find(' '));

    np_build_spec_t bs = makeBaseSpec(spec.protocol.c_str(), srcIpStr.c_str(), dstIpStr.c_str());
    bs.ttl = static_cast<uint8_t>(std::max(1, std::min(255, spec.ttl)));
    bs.src_port = static_cast<uint16_t>(spec.srcPort);
    bs.dst_port = static_cast<uint16_t>(spec.dstPort);
    bs.seq = spec.seq;
    bs.ack = spec.ack;
    bs.tcp_flags = spec.tcpFlags;
    bs.include_mss = (spec.tcpFlags & 0x02) ? 1 : 0;
    bs.icmp_type = 8;
    bs.icmp_seq = static_cast<uint16_t>(startNumber);
    bs.arp_op = 1;
    std::snprintf(bs.dns_domain, sizeof(bs.dns_domain), "%s", spec.dnsDomain.c_str());
    bs.payload = reinterpret_cast<const uint8_t *>(spec.payloadText.data());
    bs.payload_len = static_cast<uint32_t>(spec.payloadText.size());
    np_parse_mac(srcNode->mac.c_str(), bs.src_mac);
    np_parse_mac(dstNode->mac.c_str(), bs.dst_mac);
    if (spec.protocol == "ARP") {
        np_parse_mac("ff:ff:ff:ff:ff:ff", bs.dst_mac);
    }

    const int maxFrags = 16;
    const size_t perCap = 2048;
    std::vector<uint8_t> flat(maxFrags * perCap);
    size_t lens[16] = {0};
    uint16_t mtu = static_cast<uint16_t>(std::max(88, std::min(1500, spec.mtu)));
    int fcnt = np_build_fragmented_ipv4(&bs, mtu, flat.data(), perCap, lens, maxFrags);

    std::vector<SimEvent> out;
    uint32_t num = startNumber;
    double ts = startTs;

    for (int i = 0; i < fcnt; ++i) {
        std::vector<uint8_t> frame(flat.data() + i * perCap, flat.data() + i * perCap + lens[i]);
        SimEvent ev;
        ev.id = "custom-" + std::to_string(num);
        ev.phaseLabel = fcnt > 1
            ? ("Custom " + spec.protocol + " (Frag " + std::to_string(i + 1) + "/" + std::to_string(fcnt) + ")")
            : ("Custom " + spec.protocol + " Injection");
        routeEventThroughTopology(topology, srcNode->id, dstNode->id, frame, num, ts, spec.protocol == "ARP", ev);
        ev.explanation = !ev.droppedAtId.empty()
            ? ("Paket custom TTL=" + std::to_string(bs.ttl) + " dibuang oleh " + ev.droppedAtLabel + " karena TTL mencapai 0.")
            : ("Paket custom dirakit oleh C11 & dirutekan dari " + srcNode->label + " menuju " + dstNode->label + ".");
        out.push_back(ev);
        num++;
        ts += 0.01;

        if (!ev.droppedAtId.empty()) {
            const DeviceNode *dropNode = nodeMap[ev.droppedAtId];
            std::string dropIp = dropNode ? dropNode->ip.substr(0, dropNode->ip.find(' ')) : "192.168.1.1";
            auto errSpec = makeBaseSpec("ICMP", dropIp.c_str(), srcIpStr.c_str());
            errSpec.icmp_type = 11; errSpec.icmp_code = 0; errSpec.icmp_seq = static_cast<uint16_t>(i + 1);
            auto errBytes = buildFromSpec(errSpec);
            SimEvent errEv;
            errEv.id = "custom-" + std::to_string(num);
            errEv.phaseLabel = "ICMP Time Exceeded (dari " + ev.droppedAtLabel + ")";
            errEv.explanation = ev.droppedAtLabel + " memberitahu pengirim bahwa TTL paket telah habis.";
            routeEventThroughTopology(topology, ev.droppedAtId, srcNode->id, errBytes, num, ts, false, errEv);
            out.push_back(errEv);
            num++;
            ts += 0.015;
        }
    }
    return out;
}

static std::string classifyNodeType(const std::string &ip) {
    if (ip.empty() || ip == "Unknown") return "host";
    if (ip == "255.255.255.255" || ip.rfind("224.", 0) == 0 || ip.rfind("239.", 0) == 0) return "switch";
    if (ip.rfind("192.168.", 0) == 0 || ip.rfind("10.", 0) == 0 || ip.rfind("172.", 0) == 0 || ip == "::1") {
        if (ip.size() >= 2 && ip.substr(ip.size() - 2) == ".1") return "router";
        return "host";
    }
    return "server";
}

/* Membangun graf topologi & link otomatis dari kumpulan paket tangkapan nyata (.pcap/.pcapng/Live Npcap) */
void NetworkSimulator::buildTopologyFromPackets(
    const std::vector<DissectedPacket> &packets,
    TopologyGraph &outTopology,
    std::vector<SimEvent> &outEvents
) {
    outTopology = TopologyGraph{};
    outEvents.clear();

    std::unordered_map<std::string, DeviceNode> nodeMap;
    struct LinkAcc { std::string a, b; int count = 0; uint64_t bytes = 0; std::set<std::string> protos; };
    std::map<std::string, LinkAcc> linkMap;

    auto ensureNode = [&](const std::string &ip, const std::string &mac) -> DeviceNode& {
        std::string key = ip.empty() ? "Unknown" : ip;
        if (nodeMap.find(key) == nodeMap.end()) {
            DeviceNode n;
            n.id = key;
            n.label = key;
            n.type = classifyNodeType(key);
            n.ip = key;
            n.mac = (mac.empty() || mac == "-") ? "N/A" : mac;
            n.interfaces.push_back({ "if0", key, n.mac });
            nodeMap[key] = n;
        }
        return nodeMap[key];
    };

    for (const auto &pkt : packets) {
        auto &src = ensureNode(pkt.c_res.src_ip, pkt.c_res.src_mac);
        auto &dst = ensureNode(pkt.c_res.dst_ip, pkt.c_res.dst_mac);
        src.txCount++;
        src.bytes += pkt.c_res.orig_len;
        dst.rxCount++;

        if (src.id != dst.id) {
            std::string a = src.id < dst.id ? src.id : dst.id;
            std::string b = src.id < dst.id ? dst.id : src.id;
            std::string lk = a + "<->" + b;
            auto &acc = linkMap[lk];
            acc.a = a; acc.b = b;
            acc.count++;
            acc.bytes += pkt.c_res.orig_len;
            acc.protos.insert(pkt.c_res.protocol);
        }
    }

    std::vector<DeviceNode> sorted;
    sorted.reserve(nodeMap.size());
    for (auto &kv : nodeMap) sorted.push_back(kv.second);
    std::sort(sorted.begin(), sorted.end(), [](const DeviceNode &a, const DeviceNode &b) {
        return (a.txCount + a.rxCount) > (b.txCount + b.rxCount);
    });
    if (sorted.size() > 14) sorted.resize(14);

    std::set<std::string> activeIds;
    double cx = 510.0, cy = 285.0;
    double rx = sorted.size() <= 2 ? 230.0 : 350.0;
    double ry = sorted.size() <= 2 ? 0.0 : 185.0;
    for (size_t i = 0; i < sorted.size(); ++i) {
        double angle = (static_cast<double>(i) / std::max<size_t>(1, sorted.size())) * 2.0 * 3.14159265 - 1.5707963;
        sorted[i].x = static_cast<int>(std::round(cx + rx * std::cos(angle)));
        sorted[i].y = static_cast<int>(std::round(cy + ry * std::sin(angle)));
        activeIds.insert(sorted[i].id);
    }
    outTopology.nodes = sorted;

    for (const auto &kv : linkMap) {
        const auto &l = kv.second;
        if (activeIds.count(l.a) && activeIds.count(l.b)) {
            std::string protoLbl;
            int cnt = 0;
            for (const auto &pr : l.protos) {
                if (cnt > 0) protoLbl += "/";
                protoLbl += pr;
                if (++cnt >= 3) break;
            }
            char bw[32], lat[32];
            std::snprintf(bw, sizeof(bw), "%d pkt", l.count);
            std::snprintf(lat, sizeof(lat), "%.1f KB", static_cast<double>(l.bytes) / 1024.0);
            outTopology.links.push_back({ kv.first, l.a, l.b, bw, lat, protoLbl, l.count });
        }
    }

    for (const auto &pkt : packets) {
        SimEvent ev;
        ev.id = "cap-" + std::to_string(pkt.c_res.number);
        ev.number = pkt.c_res.number;
        ev.timestamp = pkt.c_res.timestamp_sec;
        ev.srcNodeId = activeIds.count(pkt.c_res.src_ip) ? pkt.c_res.src_ip : "";
        ev.dstNodeId = activeIds.count(pkt.c_res.dst_ip) ? pkt.c_res.dst_ip : "";
        ev.phaseLabel = pkt.c_res.protocol;
        ev.explanation = pkt.c_res.summary;
        ev.packet = pkt;
        if (!ev.srcNodeId.empty() && !ev.dstNodeId.empty() && ev.srcNodeId != ev.dstNodeId) {
            ev.hops.push_back({
                ev.srcNodeId, ev.dstNodeId, {}, "ok",
                ev.srcNodeId + " -> " + ev.dstNodeId + " (" + std::string(pkt.c_res.protocol) + ")",
                pkt.c_res.summary,
                pkt,
                HopDiff{}
            });
        }
        outEvents.push_back(ev);
    }
}

} // namespace netpulse
