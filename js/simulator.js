/**
 * simulator.js — Simulator Topologi Jaringan & Perjalanan Paket Hop-by-Hop (JS Offline Mode)
 * Memodelkan switching Layer 2, routing Layer 3, penulisan ulang MAC, pengurangan TTL,
 * kalkulasi ulang IPv4 Checksum, ARP broadcast flooding, fragmentasi MTU, dan injeksi kustom.
 */
(function (global) {
  'use strict';

  const NetViz = (global.NetViz = global.NetViz || {});

  /* Membuat topologi lab awal berisi 7 perangkat (Host, Switch LAN, Router, ISP Router, DNS/Web Server) */
  function createDefaultTopology() {
    const nodes = [
      {
        id: 'pc1',
        label: 'PC-Client',
        type: 'host',
        x: 110,
        y: 195,
        ip: '192.168.1.10',
        subnet: '192.168.1.0/24',
        mac: '00:1a:2b:10:00:10',
        gateway: '192.168.1.1',
        interfaces: [
          { name: 'eth0', ip: '192.168.1.10/24', mac: '00:1a:2b:10:00:10' }
        ],
        arpTable: [
          { ip: '192.168.1.1', mac: '00:1a:2b:aa:01:01', iface: 'eth0', type: 'Dynamic' }
        ],
        routingTable: [
          { dest: '192.168.1.0/24', nextHop: 'On-link', iface: 'eth0' },
          { dest: '0.0.0.0/0', nextHop: '192.168.1.1', iface: 'eth0' }
        ]
      },
      {
        id: 'pc2',
        label: 'PC-Admin',
        type: 'host',
        x: 110,
        y: 385,
        ip: '192.168.1.20',
        subnet: '192.168.1.0/24',
        mac: '00:1a:2b:10:00:20',
        gateway: '192.168.1.1',
        interfaces: [
          { name: 'eth0', ip: '192.168.1.20/24', mac: '00:1a:2b:10:00:20' }
        ],
        arpTable: [
          { ip: '192.168.1.1', mac: '00:1a:2b:aa:01:01', iface: 'eth0', type: 'Dynamic' }
        ],
        routingTable: [
          { dest: '192.168.1.0/24', nextHop: 'On-link', iface: 'eth0' },
          { dest: '0.0.0.0/0', nextHop: '192.168.1.1', iface: 'eth0' }
        ]
      },
      {
        id: 'sw1',
        label: 'Switch-LAN',
        type: 'switch',
        x: 310,
        y: 290,
        ip: 'L2 Switch',
        mac: '00:1a:2b:55:00:01',
        interfaces: [
          { name: 'Fa0/1', ip: 'Link -> PC-Client', mac: 'Port 1' },
          { name: 'Fa0/2', ip: 'Link -> PC-Admin', mac: 'Port 2' },
          { name: 'Gi0/1', ip: 'Link -> Router-GW', mac: 'Port 3' }
        ],
        macTable: [
          { mac: '00:1a:2b:10:00:10', port: 'Fa0/1 (PC-Client)', vlan: 1 },
          { mac: '00:1a:2b:10:00:20', port: 'Fa0/2 (PC-Admin)', vlan: 1 },
          { mac: '00:1a:2b:aa:01:01', port: 'Gi0/1 (Router-GW)', vlan: 1 }
        ]
      },
      {
        id: 'r1',
        label: 'Router-GW',
        type: 'router',
        x: 515,
        y: 290,
        ip: '192.168.1.1 | 10.0.0.1',
        mac: '00:1a:2b:aa:01:01',
        interfaces: [
          { name: 'eth0 (LAN)', ip: '192.168.1.1/24', mac: '00:1a:2b:aa:01:01' },
          { name: 'wan0 (ISP)', ip: '10.0.0.1/30', mac: '00:1a:2b:aa:01:02' }
        ],
        arpTable: [
          { ip: '192.168.1.10', mac: '00:1a:2b:10:00:10', iface: 'eth0', type: 'Dynamic' },
          { ip: '192.168.1.20', mac: '00:1a:2b:10:00:20', iface: 'eth0', type: 'Dynamic' },
          { ip: '10.0.0.2', mac: '00:1a:2b:bb:02:01', iface: 'wan0', type: 'Dynamic' }
        ],
        routingTable: [
          { dest: '192.168.1.0/24', nextHop: 'Direct', iface: 'eth0' },
          { dest: '10.0.0.0/30', nextHop: 'Direct', iface: 'wan0' },
          { dest: '203.0.113.0/24', nextHop: '10.0.0.2', iface: 'wan0' }
        ]
      },
      {
        id: 'r2',
        label: 'ISP-Router',
        type: 'router',
        x: 720,
        y: 290,
        ip: '10.0.0.2 | 203.0.113.1',
        mac: '00:1a:2b:bb:02:01',
        interfaces: [
          { name: 'wan0 (Core)', ip: '10.0.0.2/30', mac: '00:1a:2b:bb:02:01' },
          { name: 'eth1 (DMZ)', ip: '203.0.113.1/24', mac: '00:1a:2b:bb:02:02' }
        ],
        arpTable: [
          { ip: '10.0.0.1', mac: '00:1a:2b:aa:01:02', iface: 'wan0', type: 'Dynamic' },
          { ip: '203.0.113.53', mac: '00:1a:2b:cc:00:53', iface: 'eth1', type: 'Dynamic' },
          { ip: '203.0.113.80', mac: '00:1a:2b:cc:00:80', iface: 'eth1', type: 'Dynamic' }
        ],
        routingTable: [
          { dest: '10.0.0.0/30', nextHop: 'Direct', iface: 'wan0' },
          { dest: '203.0.113.0/24', nextHop: 'Direct', iface: 'eth1' },
          { dest: '192.168.1.0/24', nextHop: '10.0.0.1', iface: 'wan0' }
        ]
      },
      {
        id: 'dns',
        label: 'DNS-Server',
        type: 'server',
        x: 920,
        y: 175,
        ip: '203.0.113.53',
        subnet: '203.0.113.0/24',
        mac: '00:1a:2b:cc:00:53',
        gateway: '203.0.113.1',
        interfaces: [
          { name: 'eth0', ip: '203.0.113.53/24', mac: '00:1a:2b:cc:00:53' }
        ],
        routingTable: [
          { dest: '203.0.113.0/24', nextHop: 'On-link', iface: 'eth0' },
          { dest: '0.0.0.0/0', nextHop: '203.0.113.1', iface: 'eth0' }
        ]
      },
      {
        id: 'web',
        label: 'Web-Server',
        type: 'server',
        x: 920,
        y: 405,
        ip: '203.0.113.80',
        subnet: '203.0.113.0/24',
        mac: '00:1a:2b:cc:00:80',
        gateway: '203.0.113.1',
        interfaces: [
          { name: 'eth0', ip: '203.0.113.80/24', mac: '00:1a:2b:cc:00:80' }
        ],
        routingTable: [
          { dest: '203.0.113.0/24', nextHop: 'On-link', iface: 'eth0' },
          { dest: '0.0.0.0/0', nextHop: '203.0.113.1', iface: 'eth0' }
        ]
      }
    ];

    const links = [
      { id: 'l1', a: 'pc1', b: 'sw1', bandwidth: '1 Gbps', latency: '0.4 ms', label: 'Fa0/1' },
      { id: 'l2', a: 'pc2', b: 'sw1', bandwidth: '1 Gbps', latency: '0.4 ms', label: 'Fa0/2' },
      { id: 'l3', a: 'sw1', b: 'r1', bandwidth: '1 Gbps', latency: '0.6 ms', label: 'Gi0/1' },
      { id: 'l4', a: 'r1', b: 'r2', bandwidth: '100 Mbps', latency: '12 ms', label: 'WAN' },
      { id: 'l5', a: 'r2', b: 'dns', bandwidth: '10 Gbps', latency: '1.2 ms', label: 'DMZ-A' },
      { id: 'l6', a: 'r2', b: 'web', bandwidth: '10 Gbps', latency: '1.2 ms', label: 'DMZ-B' }
    ];

    return { nodes, links };
  }

  /* Algoritma BFS untuk menemukan rute terpendek antar simpul topologi */
  function findPath(topology, srcId, dstId) {
    const adj = {};
    for (const l of topology.links) {
      adj[l.a] = adj[l.a] || [];
      adj[l.b] = adj[l.b] || [];
      adj[l.a].push(l.b);
      adj[l.b].push(l.a);
    }
    const queue = [[srcId]];
    const visited = new Set([srcId]);
    while (queue.length > 0) {
      const path = queue.shift();
      const tail = path[path.length - 1];
      if (tail === dstId) return path;
      for (const nxt of adj[tail] || []) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push([...path, nxt]);
        }
      }
    }
    return [srcId];
  }

  function getMacForLink(node, neighborId) {
    if (!node) return '00:00:00:00:00:00';
    if (node.id === 'r1') {
      return neighborId === 'r2' ? '00:1a:2b:aa:01:02' : '00:1a:2b:aa:01:01';
    }
    if (node.id === 'r2') {
      return neighborId === 'r1' ? '00:1a:2b:bb:02:01' : '00:1a:2b:bb:02:02';
    }
    return node.mac || '00:1a:2b:00:00:01';
  }

  /**
   * Simulates forwarding a packet hop-by-hop across a topology path, computing real
   * L2 MAC rewrites, TTL decrements, IPv4 checksum updates, and TTL-expired drops!
   */
  function routePacketThroughTopology(topology, srcId, dstId, initialFrameBytes, opts) {
    const P = NetViz.Protocols;
    const path = findPath(topology, srcId, dstId);
    const nodeMap = Object.fromEntries(topology.nodes.map((n) => [n.id, n]));
    const hops = [];
    const tsBase = (opts && opts.timestamp) || 0;
    const pktNum = (opts && opts.number) || 1;
    let currentBytes = new Uint8Array(initialFrameBytes);
    let droppedAt = null;

    if (opts && opts.isBroadcastArp) {
      // Special L2 broadcast path from pc1 -> sw1 -> [pc2, r1]
      const dissected0 = P.dissectFrame(currentBytes, { number: pktNum, timestamp: tsBase });
      hops.push({
        from: srcId,
        to: 'sw1',
        frameBytes: currentBytes,
        dissected: dissected0,
        status: 'ok',
        actionTitle: `${nodeMap[srcId].label} mengirim ARP Broadcast`,
        detail: `Dst MAC ff:ff:ff:ff:ff:ff (Broadcast L2) dikirim menuju Switch-LAN.`
      });
      hops.push({
        from: 'sw1',
        to: 'r1',
        alsoTo: ['pc2'],
        frameBytes: currentBytes,
        dissected: dissected0,
        status: 'flood',
        actionTitle: `Switch-LAN membanjiri (Flood) ke semua port lain`,
        detail: `Karena tujuan ff:ff:ff:ff:ff:ff, Switch meneruskan frame ke Router-GW & PC-Admin. PC-Admin mengabaikan karena IP target bukan miliknya.`
      });
      return { hops, droppedAt: null, finalDissected: dissected0 };
    }

    // Track current active L2 hop endpoints (skipping L2 switch for MAC rewriting)
    let curSrcMac = null;
    let curDstMac = null;
    let prevHopBytes = null;

    const computeHopDiff = (prevB, curB) => {
      if (!prevB || !curB) return { changedBytes: [], diffSummary: '' };
      const changedBytes = [];
      const n = Math.min(prevB.length, curB.length);
      let macCh = false, ttlCh = false, csCh = false;
      for (let k = 0; k < n; k++) {
        if (prevB[k] !== curB[k]) {
          changedBytes.push(k);
          if (k < 12) macCh = true;
          else if (k === 22) ttlCh = true;
          else if (k === 24 || k === 25) csCh = true;
        }
      }
      const tags = [];
      if (macCh) tags.push('L2 MAC Rewrite');
      if (ttlCh) tags.push(`TTL ${prevB[22]} -> ${curB[22]}`);
      if (csCh) tags.push('IPv4 Checksum Recalc');
      return { changedBytes, diffSummary: tags.join(' · ') };
    };

    for (let i = 0; i < path.length - 1; i++) {
      const uId = path[i];
      const vId = path[i + 1];
      const uNode = nodeMap[uId];
      const vNode = nodeMap[vId];

      // Determine next L3 hop node (bypass switch to find L2 peer MAC)
      if (uNode.type !== 'switch') {
        let l2PeerIdx = i + 1;
        while (l2PeerIdx < path.length && nodeMap[path[l2PeerIdx]].type === 'switch') {
          l2PeerIdx++;
        }
        const l2Peer = nodeMap[path[Math.min(path.length - 1, l2PeerIdx)]];
        curSrcMac = getMacForLink(uNode, path[i + 1]);
        curDstMac = getMacForLink(l2Peer, path[l2PeerIdx - 1]);

        if (i === 0) {
          // Ensure initial frame carries proper first-hop MACs
          const copy = new Uint8Array(currentBytes);
          copy.set(P.parseMAC(curDstMac), 0);
          copy.set(P.parseMAC(curSrcMac), 6);
          currentBytes = copy;
        } else if (uNode.type === 'router') {
          // Router processing: decrement TTL & check expiry!
          const curTtl = currentBytes[22];
          if (curTtl <= 1) {
            // Router decrements to 0 -> Drop & emit ICMP Time Exceeded!
            droppedAt = uNode;
            const zeroTtlBytes = P.forwardAtRouterHop(currentBytes, curSrcMac, curDstMac);
            const dropDissected = P.dissectFrame(zeroTtlBytes, { number: pktNum, timestamp: tsBase + i * 0.004 });
            const dropDiff = computeHopDiff(prevHopBytes || currentBytes, zeroTtlBytes);
            hops.push({
              from: path[i - 1],
              to: uId,
              frameBytes: zeroTtlBytes,
              dissected: dropDissected,
              changedBytes: dropDiff.changedBytes,
              diffSummary: dropDiff.diffSummary,
              status: 'drop',
              actionTitle: `${uNode.label} membuang paket (TTL habis -> 0!)`,
              detail: `TTL mencapai 0 saat diproses ${uNode.label}. Paket di-drop agar tidak terjadi routing loop, lalu router membangkitkan ICMP Time Exceeded.`
            });
            break;
          }
          currentBytes = P.forwardAtRouterHop(currentBytes, curSrcMac, curDstMac);
        }
      }

      const dissected = P.dissectFrame(currentBytes, { number: pktNum, timestamp: tsBase + i * 0.004 });
      const hopDiff = prevHopBytes ? computeHopDiff(prevHopBytes, currentBytes) : { changedBytes: [], diffSummary: '' };
      prevHopBytes = currentBytes;
      let title = `${uNode.label} -> ${vNode.label}`;
      let detail = '';
      if (uNode.type === 'switch') {
        title = `${uNode.label} meneruskan frame L2 ke ${vNode.label}`;
        detail = `Switch membaca MAC tujuan (${dissected.dstMac}) di MAC Address Table, meneruskan tanpa mengubah header IP atau TTL (${dissected.ttl ?? '-'}).`;
      } else if (uNode.type === 'router') {
        title = `${uNode.label} merutekan paket ke ${vNode.label}`;
        detail = `Router mengganti L2 Src/Dst MAC (${dissected.srcMac} -> ${dissected.dstMac}), mengurangi TTL menjadi ${dissected.ttl}, dan menghitung ulang IPv4 Checksum.`;
      } else {
        title = `${uNode.label} mengenkapsulasi & mengirim frame ke ${vNode.label}`;
        detail = `Host membungkus data dengan L2 MAC tujuan (${dissected.dstMac}) menuju hop pertama.`;
      }

      hops.push({
        from: uId,
        to: vId,
        frameBytes: currentBytes,
        dissected,
        changedBytes: hopDiff.changedBytes,
        diffSummary: hopDiff.diffSummary,
        status: 'ok',
        actionTitle: title,
        detail
      });
    }

    const lastHop = hops[hops.length - 1];
    return {
      hops,
      droppedAt,
      finalDissected: lastHop ? lastHop.dissected : P.dissectFrame(currentBytes, { number: pktNum, timestamp: tsBase })
    };
  }

  function buildEventEntry(topology, cfg) {
    const P = NetViz.Protocols;
    const rawBytes = P.buildPacket(cfg.spec);
    const routed = routePacketThroughTopology(topology, cfg.srcId, cfg.dstId, rawBytes, {
      number: cfg.number,
      timestamp: cfg.timestamp,
      isBroadcastArp: cfg.isBroadcastArp
    });
    const firstDissected = routed.hops[0]
      ? routed.hops[0].dissected
      : P.dissectFrame(rawBytes, { number: cfg.number, timestamp: cfg.timestamp });

    return {
      id: `sim-${cfg.number}`,
      number: cfg.number,
      timestamp: cfg.timestamp,
      srcNodeId: cfg.srcId,
      dstNodeId: cfg.dstId,
      phaseLabel: cfg.phaseLabel || firstDissected.protocol,
      explanation: cfg.explanation || firstDissected.summary,
      packet: firstDissected,
      hops: routed.hops,
      droppedAt: routed.droppedAt
    };
  }

  // --- Built-In Scenarios ---

  /* Membangun skenario edukatif (http_full, traceroute, arp_broadcast, fragmentation) saat mode offline */
  function generateScenario(scenarioKey, customTopology) {
    const topology = customTopology || createDefaultTopology();
    const events = [];
    let num = 1;
    let t = 0;

    const add = (cfg) => {
      const ev = buildEventEntry(topology, { ...cfg, number: num++, timestamp: t });
      events.push(ev);
      t += cfg.dt !== undefined ? cfg.dt : 0.015;
      return ev;
    };

    if (scenarioKey === 'traceroute') {
      // Hop-by-hop TTL discovery + Final Ping
      const ping1 = add({
        srcId: 'pc1', dstId: 'web', dt: 0.012,
        phaseLabel: 'Traceroute Probe #1 (TTL=1)',
        explanation: 'PC-Client mengirim ICMP Echo Request dengan TTL=1. Saat mencapai Router-GW, TTL berkurang menjadi 0 dan dibuang!',
        spec: {
          protocol: 'ICMP', icmpType: 8, icmpSeq: 1, ttl: 1,
          srcIp: '192.168.1.10', dstIp: '203.0.113.80',
          payloadText: 'Traceroute-Probe-TTL1'
        }
      });
      if (ping1.droppedAt) {
        add({
          srcId: ping1.droppedAt.id, dstId: 'pc1', dt: 0.018,
          phaseLabel: 'ICMP Time Exceeded (Hop 1)',
          explanation: 'Router-GW (192.168.1.1) membalas ICMP Type 11 (Time Exceeded), sehingga pengirim mengetahui IP Hop ke-1.',
          spec: {
            protocol: 'ICMP', icmpType: 11, icmpCode: 0, icmpSeq: 1, ttl: 64,
            srcIp: '192.168.1.1', dstIp: '192.168.1.10',
            payloadText: 'OrigIP:192.168.1.10->203.0.113.80'
          }
        });
      }

      const ping2 = add({
        srcId: 'pc1', dstId: 'web', dt: 0.015,
        phaseLabel: 'Traceroute Probe #2 (TTL=2)',
        explanation: 'PC-Client menaikkan TTL=2. Router-GW meneruskan (TTL->1), namun ISP-Router menurunkannya ke 0 dan membuangnya!',
        spec: {
          protocol: 'ICMP', icmpType: 8, icmpSeq: 2, ttl: 2,
          srcIp: '192.168.1.10', dstIp: '203.0.113.80',
          payloadText: 'Traceroute-Probe-TTL2'
        }
      });
      if (ping2.droppedAt) {
        add({
          srcId: ping2.droppedAt.id, dstId: 'pc1', dt: 0.022,
          phaseLabel: 'ICMP Time Exceeded (Hop 2)',
          explanation: 'ISP-Router (10.0.0.2) membalas ICMP Type 11 (Time Exceeded), mengungkap Hop ke-2 jalur WAN.',
          spec: {
            protocol: 'ICMP', icmpType: 11, icmpCode: 0, icmpSeq: 2, ttl: 64,
            srcIp: '10.0.0.2', dstIp: '192.168.1.10',
            payloadText: 'OrigIP:192.168.1.10->203.0.113.80'
          }
        });
      }

      add({
        srcId: 'pc1', dstId: 'web', dt: 0.018,
        phaseLabel: 'Traceroute Probe #3 (TTL=3)',
        explanation: 'Dengan TTL=3, paket melewati Router-GW (TTL=2) dan ISP-Router (TTL=1) hingga tiba di Web-Server!',
        spec: {
          protocol: 'ICMP', icmpType: 8, icmpSeq: 3, ttl: 3,
          srcIp: '192.168.1.10', dstIp: '203.0.113.80',
          payloadText: 'Traceroute-Probe-TTL3'
        }
      });
      add({
        srcId: 'web', dstId: 'pc1', dt: 0.020,
        phaseLabel: 'ICMP Echo Reply (Target Reached)',
        explanation: 'Web-Server (203.0.113.80) menerima Echo Request dan membalas ICMP Type 0 (Echo Reply), menandai tujuan akhir tercapai.',
        spec: {
          protocol: 'ICMP', icmpType: 0, icmpSeq: 3, ttl: 64,
          srcIp: '203.0.113.80', dstIp: '192.168.1.10',
          payloadText: 'Traceroute-Probe-TTL3'
        }
      });
    } else if (scenarioKey === 'arp_broadcast') {
      add({
        srcId: 'pc1', dstId: 'r1', dt: 0.008,
        isBroadcastArp: true,
        phaseLabel: 'ARP Broadcast Request',
        explanation: 'PC-Client belum tahu MAC address Gateway 192.168.1.1. Ia mengirim Ethernet Broadcast (ff:ff:ff:ff:ff:ff) sehingga Switch membanjiri semua port.',
        spec: {
          protocol: 'ARP', arpOp: 1,
          srcMac: '00:1a:2b:10:00:10', dstMac: 'ff:ff:ff:ff:ff:ff',
          srcIp: '192.168.1.10', dstIp: '192.168.1.1'
        }
      });
      add({
        srcId: 'r1', dstId: 'pc1', dt: 0.012,
        phaseLabel: 'ARP Unicast Reply',
        explanation: 'Router-GW membalas langsung secara Unicast ke MAC PC-Client: "192.168.1.1 berada di 00:1a:2b:aa:01:01". Switch mempelajari kedua MAC di MAC Table.',
        spec: {
          protocol: 'ARP', arpOp: 2,
          srcMac: '00:1a:2b:aa:01:01', dstMac: '00:1a:2b:10:00:10',
          srcIp: '192.168.1.1', dstIp: '192.168.1.10', targetMac: '00:1a:2b:10:00:10'
        }
      });
      add({
        srcId: 'pc1', dstId: 'pc2', dt: 0.015,
        phaseLabel: 'LAN Unicast Ping',
        explanation: 'Komunikasi sesama subnet LAN (192.168.1.10 -> 192.168.1.20) langsung melewati Switch-LAN tanpa menyentuh Router sama sekali!',
        spec: {
          protocol: 'ICMP', icmpType: 8, icmpSeq: 1, ttl: 64,
          srcIp: '192.168.1.10', dstIp: '192.168.1.20',
          payloadText: 'Same-Subnet-L2-Switching'
        }
      });
      add({
        srcId: 'pc2', dstId: 'pc1', dt: 0.015,
        phaseLabel: 'LAN Unicast Reply',
        explanation: 'PC-Admin membalas ICMP Echo Reply langsung via Switch-LAN.',
        spec: {
          protocol: 'ICMP', icmpType: 0, icmpSeq: 1, ttl: 64,
          srcIp: '192.168.1.20', dstIp: '192.168.1.10',
          payloadText: 'Same-Subnet-L2-Switching'
        }
      });
    } else if (scenarioKey === 'fragmentation') {
      const P = NetViz.Protocols;
      const hugePayload = 'NETPULSE_MTU_FRAGMENT_TEST_BLOCK_'.repeat(16); // ~528B
      const fragments = P.buildPacket({
        protocol: 'UDP',
        srcIp: '192.168.1.10', dstIp: '203.0.113.80',
        srcPort: 52100, dstPort: 9000,
        payloadText: hugePayload,
        mtu: 256,
        ipId: 0x55aa,
        ttl: 64,
        returnFragments: true
      });
      fragments.forEach((fragBytes, fIdx) => {
        const routed = routePacketThroughTopology(topology, 'pc1', 'web', fragBytes, {
          number: num,
          timestamp: t
        });
        const firstDissected = routed.hops[0].dissected;
        events.push({
          id: `sim-${num}`,
          number: num,
          timestamp: t,
          srcNodeId: 'pc1',
          dstNodeId: 'web',
          phaseLabel: `IPv4 Fragment ${fIdx + 1}/${fragments.length}`,
          explanation: fIdx === 0
            ? `Datagram UDP (~536B) melebihi MTU 256B, dipecah dengan ID=0x55aa. Fragmen #1 membawa header UDP dan flag MF=1 (More Fragments).`
            : `Fragmen #${fIdx + 1} membawa lanjutan byte pada Fragment Offset masing-masing tanpa mengulang header UDP. ${fIdx === fragments.length - 1 ? 'Flag MF=0 menandai fragmen terakhir.' : 'Flag MF=1.'}`,
          packet: firstDissected,
          hops: routed.hops,
          droppedAt: routed.droppedAt
        });
        num++;
        t += 0.01;
      });
    } else {
      // Default: 'http_full' — ARP + DNS + TCP 3-Way Handshake + HTTP GET/200 + TCP FIN
      add({
        srcId: 'pc1', dstId: 'r1', dt: 0.008,
        isBroadcastArp: true,
        phaseLabel: '1. ARP Request (Cari MAC Gateway)',
        explanation: 'Sebelum paket IP keluar LAN, PC-Client mencari alamat MAC Gateway 192.168.1.1 menggunakan ARP Broadcast.',
        spec: {
          protocol: 'ARP', arpOp: 1,
          srcMac: '00:1a:2b:10:00:10', dstMac: 'ff:ff:ff:ff:ff:ff',
          srcIp: '192.168.1.10', dstIp: '192.168.1.1'
        }
      });
      add({
        srcId: 'r1', dstId: 'pc1', dt: 0.010,
        phaseLabel: '2. ARP Reply (MAC Gateway Ditemukan)',
        explanation: 'Router-GW membalas secara unicast dengan MAC miliknya (00:1a:2b:aa:01:01).',
        spec: {
          protocol: 'ARP', arpOp: 2,
          srcMac: '00:1a:2b:aa:01:01', dstMac: '00:1a:2b:10:00:10',
          srcIp: '192.168.1.1', dstIp: '192.168.1.10', targetMac: '00:1a:2b:10:00:10'
        }
      });
      add({
        srcId: 'pc1', dstId: 'dns', dt: 0.016,
        phaseLabel: '3. DNS Query (UDP/53)',
        explanation: 'PC-Client menanyakan IP domain "api.netpulse.local" ke DNS-Server (203.0.113.53) via UDP port 53.',
        spec: {
          protocol: 'DNS',
          srcIp: '192.168.1.10', dstIp: '203.0.113.53',
          srcPort: 53420, dstPort: 53, ttl: 64,
          dns: { txId: 0x4a2f, domain: 'api.netpulse.local', isResponse: false }
        }
      });
      add({
        srcId: 'dns', dstId: 'pc1', dt: 0.018,
        phaseLabel: '4. DNS Response (A Record)',
        explanation: 'DNS-Server menjawab bahwa "api.netpulse.local" mengarah ke IP 203.0.113.80 (Web-Server).',
        spec: {
          protocol: 'DNS',
          srcIp: '203.0.113.53', dstIp: '192.168.1.10',
          srcPort: 53, dstPort: 53420, ttl: 64,
          dns: { txId: 0x4a2f, domain: 'api.netpulse.local', isResponse: true, answerIp: '203.0.113.80' }
        }
      });
      add({
        srcId: 'pc1', dstId: 'web', dt: 0.014,
        phaseLabel: '5. TCP Handshake [SYN]',
        explanation: 'Langkah 1 TCP 3-Way Handshake: klien mengirim flag SYN dengan Initial Sequence Number (Seq=1000) & opsi MSS=1460.',
        spec: {
          protocol: 'TCP',
          srcIp: '192.168.1.10', dstIp: '203.0.113.80',
          srcPort: 54321, dstPort: 80, ttl: 64,
          seq: 1000, ack: 0, tcpFlags: { syn: true }, includeMss: true
        }
      });
      add({
        srcId: 'web', dstId: 'pc1', dt: 0.015,
        phaseLabel: '6. TCP Handshake [SYN, ACK]',
        explanation: 'Langkah 2: Web-Server merespons dengan SYN+ACK, menetapkan Seq=5000 dan mengonfirmasi Ack=1001.',
        spec: {
          protocol: 'TCP',
          srcIp: '203.0.113.80', dstIp: '192.168.1.10',
          srcPort: 80, dstPort: 54321, ttl: 64,
          seq: 5000, ack: 1001, tcpFlags: { syn: true, ack: true }, includeMss: true
        }
      });
      add({
        srcId: 'pc1', dstId: 'web', dt: 0.010,
        phaseLabel: '7. TCP Handshake [ACK]',
        explanation: 'Langkah 3: Klien mengirim ACK (Ack=5001). Koneksi TCP kini ESTABLISHED!',
        spec: {
          protocol: 'TCP',
          srcIp: '192.168.1.10', dstIp: '203.0.113.80',
          srcPort: 54321, dstPort: 80, ttl: 64,
          seq: 1001, ack: 5001, tcpFlags: { ack: true }, includeMss: false
        }
      });
      add({
        srcId: 'pc1', dstId: 'web', dt: 0.018,
        phaseLabel: '8. HTTP GET Request',
        explanation: 'Klien mengirim payload aplikasi HTTP/1.1 GET /status di atas koneksi TCP (PSH, ACK).',
        spec: {
          protocol: 'HTTP',
          srcIp: '192.168.1.10', dstIp: '203.0.113.80',
          srcPort: 54321, dstPort: 80, ttl: 64,
          seq: 1001, ack: 5001, tcpFlags: { psh: true, ack: true }, includeMss: false,
          httpText: 'GET /api/status HTTP/1.1\r\nHost: api.netpulse.local\r\nUser-Agent: NetPulseBrowser/2.0\r\nAccept: application/json\r\n\r\n'
        }
      });
      add({
        srcId: 'web', dstId: 'pc1', dt: 0.022,
        phaseLabel: '9. HTTP 200 OK Response',
        explanation: 'Web-Server membalas dengan JSON payload HTTP 200 OK beserta Ack yang memperhitungkan panjang byte HTTP GET.',
        spec: {
          protocol: 'HTTP',
          srcIp: '203.0.113.80', dstIp: '192.168.1.10',
          srcPort: 80, dstPort: 54321, ttl: 64,
          seq: 5001, ack: 1106, tcpFlags: { psh: true, ack: true }, includeMss: false,
          httpText: 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{"status":"healthy","latency_ms":14}'
        }
      });
      add({
        srcId: 'pc1', dstId: 'web', dt: 0.012,
        phaseLabel: '10. TCP Teardown [FIN, ACK]',
        explanation: 'Setelah transaksi selesai, klien menutup koneksi secara bersih menggunakan flag FIN+ACK.',
        spec: {
          protocol: 'TCP',
          srcIp: '192.168.1.10', dstIp: '203.0.113.80',
          srcPort: 54321, dstPort: 80, ttl: 64,
          seq: 1106, ack: 5119, tcpFlags: { fin: true, ack: true }, includeMss: false
        }
      });
    }

    return { topology, events };
  }

  /**
   * Injects a custom packet built by the user into the active simulation topology.
   */
  function injectCustomPacket(topology, form, startNumber, startTs) {
    if (!topology || !topology.nodes || !topology.nodes.length) return [];
    const P = NetViz.Protocols;
    const nodeMap = Object.fromEntries(topology.nodes.map((n) => [n.id, n]));
    const srcNode = nodeMap[form.srcId] || topology.nodes[0];
    const dstNode = nodeMap[form.dstId] || topology.nodes[topology.nodes.length - 1];

    const spec = {
      protocol: form.protocol,
      srcIp: srcNode.ip.split(' ')[0],
      dstIp: dstNode.ip.split(' ')[0],
      srcPort: parseInt(form.srcPort, 10) || 55000,
      dstPort: parseInt(form.dstPort, 10) || 80,
      ttl: Math.max(1, Math.min(255, parseInt(form.ttl, 10) || 64)),
      seq: parseInt(form.seq, 10) || 1000,
      ack: parseInt(form.ack, 10) || 0,
      tcpFlags: form.tcpFlags || { syn: true },
      payloadText: form.payloadText || 'Hello Network!',
      httpText: form.httpText,
      dns: { domain: form.dnsDomain || 'custom.netpulse.local', isResponse: false },
      icmpType: 8,
      icmpSeq: startNumber,
      arpOp: 1,
      mtu: Math.max(88, Math.min(1500, parseInt(form.mtu, 10) || 1500)),
      returnFragments: true
    };

    const rawList = P.buildPacket(spec);
    const frames = Array.isArray(rawList) ? rawList : [rawList];
    const newEvents = [];
    let num = startNumber;
    let ts = startTs;

    frames.forEach((frameBytes, idx) => {
      const routed = routePacketThroughTopology(topology, srcNode.id, dstNode.id, frameBytes, {
        number: num,
        timestamp: ts,
        isBroadcastArp: form.protocol === 'ARP'
      });
      const firstDissected = routed.hops[0]
        ? routed.hops[0].dissected
        : P.dissectFrame(frameBytes, { number: num, timestamp: ts });

      newEvents.push({
        id: `custom-${num}-${Date.now()}`,
        number: num,
        timestamp: ts,
        srcNodeId: srcNode.id,
        dstNodeId: dstNode.id,
        phaseLabel: frames.length > 1
          ? `Custom ${form.protocol} (Frag ${idx + 1}/${frames.length})`
          : `Custom ${form.protocol} Injection`,
        explanation: routed.droppedAt
          ? `Paket custom TTL=${spec.ttl} di-drop oleh ${routed.droppedAt.label} karena TTL mencapai 0.`
          : `Paket custom (${firstDissected.bytes.length}B) dikirim dari ${srcNode.label} menuju ${dstNode.label}.`,
        packet: firstDissected,
        hops: routed.hops,
        droppedAt: routed.droppedAt
      });
      num++;
      ts += 0.01;

      if (routed.droppedAt) {
        const dropIp = routed.droppedAt.ip.split(' ')[0];
        const errEv = buildEventEntry(topology, {
          srcId: routed.droppedAt.id,
          dstId: srcNode.id,
          number: num++,
          timestamp: ts,
          phaseLabel: `ICMP Time Exceeded (dari ${routed.droppedAt.label})`,
          explanation: `${routed.droppedAt.label} mengabarkan pengirim bahwa paket dibuang karena TTL=0.`,
          spec: {
            protocol: 'ICMP', icmpType: 11, icmpCode: 0, icmpSeq: idx + 1, ttl: 64,
            srcIp: dropIp, dstIp: spec.srcIp,
            payloadText: `Dropped:${spec.srcIp}->${spec.dstIp}`
          }
        });
        newEvents.push(errEv);
        ts += 0.015;
      }
    });

    return newEvents;
  }

  /**
   * Automatically constructs a dynamic communication graph topology from real captured packets (.pcap/.pcapng/live).
   */
  function buildTopologyFromPackets(packets) {
    const endpointMap = new Map();
    const linkMap = new Map();

    const classifyEndpoint = (ip) => {
      if (!ip || ip === 'Unknown') return 'host';
      if (ip === '255.255.255.255' || ip.endsWith('.255') || ip.startsWith('224.') || ip.startsWith('239.')) return 'switch';
      if (ip.startsWith('192.168.') || ip.startsWith('10.') || /^172\.(1[6-9]|2\d|3[01])\./.test(ip)) {
        if (ip.endsWith('.1') || ip.endsWith('.254')) return 'router';
        return 'host';
      }
      return 'server';
    };

    const ensureNode = (ip, mac) => {
      const key = ip || 'Unknown';
      if (!endpointMap.has(key)) {
        endpointMap.set(key, {
          id: key,
          label: key,
          type: classifyEndpoint(key),
          ip: key,
          mac: mac && mac !== '-' ? mac : 'N/A',
          txCount: 0,
          rxCount: 0,
          bytes: 0,
          interfaces: [{ name: 'if0', ip: key, mac: mac || '-' }]
        });
      }
      return endpointMap.get(key);
    };

    // Limit graph clutter to top endpoints if huge capture
    for (const pkt of packets) {
      const src = ensureNode(pkt.srcIp, pkt.srcMac);
      const dst = ensureNode(pkt.dstIp, pkt.dstMac);
      src.txCount++;
      src.bytes += pkt.length;
      dst.rxCount++;

      const pair = [src.id, dst.id].sort();
      const linkKey = `${pair[0]}<->${pair[1]}`;
      if (!linkMap.has(linkKey)) {
        linkMap.set(linkKey, {
          id: linkKey,
          a: pair[0],
          b: pair[1],
          count: 0,
          bytes: 0,
          protocols: new Set()
        });
      }
      const l = linkMap.get(linkKey);
      l.count++;
      l.bytes += pkt.length;
      l.protocols.add(pkt.protocol);
    }

    // Keep top 14 nodes by traffic so graph remains legible
    const sortedNodes = Array.from(endpointMap.values())
      .sort((a, b) => (b.txCount + b.rxCount) - (a.txCount + a.rxCount))
      .slice(0, 14);
    const activeIds = new Set(sortedNodes.map((n) => n.id));

    // Arrange in crisp ellipse
    const cx = 510;
    const cy = 290;
    const rx = sortedNodes.length <= 2 ? 230 : 350;
    const ry = sortedNodes.length <= 2 ? 0 : 185;
    sortedNodes.forEach((node, idx) => {
      const angle = (idx / Math.max(1, sortedNodes.length)) * Math.PI * 2 - Math.PI / 2;
      node.x = Math.round(cx + rx * Math.cos(angle));
      node.y = Math.round(cy + ry * Math.sin(angle));
    });

    const links = Array.from(linkMap.values())
      .filter((l) => activeIds.has(l.a) && activeIds.has(l.b) && l.a !== l.b)
      .map((l) => ({
        id: l.id,
        a: l.a,
        b: l.b,
        bandwidth: `${l.count} pkt`,
        latency: `${(l.bytes / 1024).toFixed(1)} KB`,
        label: Array.from(l.protocols).slice(0, 3).join('/'),
        count: l.count
      }));

    const events = packets.map((pkt) => ({
      id: `cap-${pkt.number}`,
      number: pkt.number,
      timestamp: pkt.timestamp,
      srcNodeId: activeIds.has(pkt.srcIp) ? pkt.srcIp : null,
      dstNodeId: activeIds.has(pkt.dstIp) ? pkt.dstIp : null,
      phaseLabel: pkt.protocol,
      explanation: pkt.summary,
      packet: pkt,
      hops: (activeIds.has(pkt.srcIp) && activeIds.has(pkt.dstIp) && pkt.srcIp !== pkt.dstIp)
        ? [{
          from: pkt.srcIp,
          to: pkt.dstIp,
          frameBytes: pkt.bytes,
          dissected: pkt,
          status: 'ok',
          actionTitle: `${pkt.srcIp} -> ${pkt.dstIp} (${pkt.protocol})`,
          detail: pkt.summary
        }]
        : [],
      droppedAt: null
    }));

    return { topology: { nodes: sortedNodes, links }, events };
  }

  NetViz.Simulator = {
    createDefaultTopology,
    generateScenario,
    injectCustomPacket,
    buildTopologyFromPackets,
    routePacketThroughTopology
  };
})(window);
