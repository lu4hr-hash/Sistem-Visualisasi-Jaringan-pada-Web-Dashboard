/**
 * simulator.hpp
 * Deklarasi model topologi perangkat jaringan, event simulasi hop-by-hop,
 * dan generator skenario/trafik custom untuk NetPulse C++17 Engine.
 */
#pragma once

#include "packet_bridge.hpp"
#include <string>
#include <vector>

namespace netpulse {

struct IfaceEntry { std::string name, ip, mac; };
struct ArpEntry { std::string ip, mac, iface, type; };
struct MacEntry { std::string mac, port; int vlan; };
struct RouteEntry { std::string dest, nextHop, iface; };

/* Entitas simpul perangkat dalam topologi (Host, Switch, Router, Server) beserta tabel L2/L3-nya */
struct DeviceNode {
    std::string id, label, type, ip, subnet, mac, gateway;
    int x = 0, y = 0;
    int txCount = 0, rxCount = 0;
    uint64_t bytes = 0;
    std::vector<IfaceEntry> interfaces;
    std::vector<ArpEntry> arpTable;
    std::vector<MacEntry> macTable;
    std::vector<RouteEntry> routingTable;
};

struct LinkEdge {
    std::string id, a, b, bandwidth, latency, label;
    int count = 0;
};

struct TopologyGraph {
    std::vector<DeviceNode> nodes;
    std::vector<LinkEdge> links;

    std::string toJson() const;
};

struct HopStep {
    std::string from;
    std::string to;
    std::vector<std::string> alsoTo;
    std::string status; // "ok" | "flood" | "drop"
    std::string actionTitle;
    std::string detail;
    DissectedPacket dissected;
    HopDiff diff;
};

struct SimEvent {
    std::string id;
    uint32_t number = 1;
    double timestamp = 0.0;
    std::string srcNodeId;
    std::string dstNodeId;
    std::string phaseLabel;
    std::string explanation;
    std::string droppedAtId;
    std::string droppedAtLabel;
    DissectedPacket packet;
    std::vector<HopStep> hops;

    std::string toJson() const;
};

struct CustomInjectSpec {
    std::string srcId = "pc1";
    std::string dstId = "web";
    std::string protocol = "TCP";
    int ttl = 64;
    int mtu = 1500;
    int srcPort = 55120;
    int dstPort = 80;
    uint32_t seq = 1000;
    uint32_t ack = 0;
    uint8_t tcpFlags = 0x02; // SYN
    std::string payloadText = "Hello from NetPulse C/C++ Engine!";
    std::string dnsDomain = "custom.netpulse.local";
};

/* Mesin simulasi topologi & generator skenario komunikasi paket end-to-end */
class NetworkSimulator {
public:
    static TopologyGraph createDefaultTopology();
    static void generateScenario(
        const std::string &scenarioKey,
        TopologyGraph &outTopology,
        std::vector<SimEvent> &outEvents
    );
    static std::vector<SimEvent> injectCustomPacket(
        const TopologyGraph &topology,
        const CustomInjectSpec &spec,
        uint32_t startNumber,
        double startTs
    );
    static void buildTopologyFromPackets(
        const std::vector<DissectedPacket> &packets,
        TopologyGraph &outTopology,
        std::vector<SimEvent> &outEvents
    );
};

std::string scenarioResultToJson(
    const TopologyGraph &topo,
    const std::vector<SimEvent> &events,
    const std::string &sourceLabel
);

} // namespace netpulse
