/**
 * pcap-parser.js — NetPulse PCAP & PCAPNG Binary Parser / Exporter
 * Membaca dan mengekspor file tangkapan libpcap (.pcap) maupun pcap-ng (.pcapng)
 * langsung di sisi browser menggunakan ArrayBuffer/DataView tanpa dependensi eksternal.
 */
(function (global) {
  'use strict';

  const NetViz = (global.NetViz = global.NetViz || {});

  function parseHexToBytes(hexStr) {
    const clean = (hexStr || '').replace(/[^0-9a-fA-F]/g, '');
    const len = Math.floor(clean.length / 2);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return out;
  }

  /* Membaca format .pcap klasik (mendukung microsecond/nanosecond & Little/Big Endian) */
  function parseClassicPcap(view, bytes, magicBE) {
    const littleEndian = (magicBE === 0xd4c3b2a1 || magicBE === 0x4d3cb2a1);
    const isNano = (magicBE === 0x4d3cb2a1 || magicBE === 0xa1b23c4d);
    const linkType = view.getUint32(20, littleEndian) & 0x0fffffff;

    const packets = [];
    const warnings = [];
    let offset = 24;
    let firstTs = null;
    let prevTs = null;
    let idx = 1;

    while (offset + 16 <= bytes.length) {
      const tsSec = view.getUint32(offset, littleEndian);
      const tsSub = view.getUint32(offset + 4, littleEndian);
      const inclLen = view.getUint32(offset + 8, littleEndian);
      const origLen = view.getUint32(offset + 12, littleEndian);
      offset += 16;

      if (inclLen > 262144 || offset + inclLen > bytes.length) {
        warnings.push(`Record #${idx} terpotong di offset ${offset} (inclLen=${inclLen}).`);
        break;
      }

      const rawTs = tsSec + tsSub / (isNano ? 1e9 : 1e6);
      if (firstTs === null) firstTs = rawTs;
      const relTs = rawTs - firstTs;
      const delta = prevTs === null ? 0 : Math.max(0, relTs - prevTs);
      prevTs = relTs;

      const frameBytes = bytes.slice(offset, offset + inclLen);
      offset += inclLen;

      const dissected = NetViz.Protocols.dissectFrame(frameBytes, {
        linkType,
        timestamp: relTs,
        timeDelta: delta,
        origLen,
        number: idx++
      });
      packets.push(dissected);
    }

    return {
      format: `PCAP (${littleEndian ? 'Little-Endian' : 'Big-Endian'}, ${isNano ? 'ns' : 'us'})`,
      linkType,
      packets,
      warnings
    };
  }

  /* Membaca format .pcapng modern (Section Header, Interface Description, & Packet Blocks) */
  function parsePcapNg(view, bytes) {
    const packets = [];
    const warnings = [];
    const interfaces = [];
    let littleEndian = true;
    let offset = 0;
    let firstTs = null;
    let prevTs = null;
    let idx = 1;

    while (offset + 12 <= bytes.length) {
      // Peek block type as LE & BE to detect SHB (0x0A0D0D0A is palindromic!)
      const blockTypeLE = view.getUint32(offset, true);
      if (blockTypeLE === 0x0a0d0d0a && offset + 28 <= bytes.length) {
        const bomLE = view.getUint32(offset + 8, true);
        const bomBE = view.getUint32(offset + 8, false);
        if (bomLE === 0x1a2b3c4d) littleEndian = true;
        else if (bomBE === 0x1a2b3c4d) littleEndian = false;
        // Reset per-section interface list per pcapng spec
        interfaces.length = 0;
      }

      const blockType = view.getUint32(offset, littleEndian);
      const blockLen = view.getUint32(offset + 4, littleEndian);

      if (blockLen < 12 || offset + blockLen > bytes.length) {
        warnings.push(`Blok PCAPNG tidak valid/terpotong di offset ${offset} (len=${blockLen}).`);
        break;
      }

      if (blockType === 0x00000001 && blockLen >= 20) {
        // Interface Description Block
        const linkType = view.getUint16(offset + 8, littleEndian);
        const snapLen = view.getUint32(offset + 12, littleEndian);
        let tsUnit = 1e-6; // default microseconds
        let optCur = offset + 16;
        const optEnd = offset + blockLen - 4;
        while (optCur + 4 <= optEnd) {
          const optCode = view.getUint16(optCur, littleEndian);
          const optLen = view.getUint16(optCur + 2, littleEndian);
          optCur += 4;
          if (optCode === 0) break;
          if (optCode === 9 && optLen >= 1 && optCur < optEnd) {
            const val = bytes[optCur];
            tsUnit = (val & 0x80) ? Math.pow(2, -(val & 0x7f)) : Math.pow(10, -val);
          }
          const padded = Math.ceil(optLen / 4) * 4;
          optCur += padded;
        }
        interfaces.push({ linkType, snapLen, tsUnit });
      } else if (blockType === 0x00000006 && blockLen >= 32) {
        // Enhanced Packet Block
        const ifaceId = view.getUint32(offset + 8, littleEndian);
        const tsHigh = view.getUint32(offset + 12, littleEndian);
        const tsLow = view.getUint32(offset + 16, littleEndian);
        const capLen = view.getUint32(offset + 20, littleEndian);
        const origLen = view.getUint32(offset + 24, littleEndian);
        const dataStart = offset + 28;
        if (dataStart + capLen <= offset + blockLen - 4) {
          const iface = interfaces[ifaceId] || { linkType: 1, tsUnit: 1e-6 };
          const ticks = tsHigh * 4294967296 + tsLow;
          const rawTs = ticks * iface.tsUnit;
          if (firstTs === null) firstTs = rawTs;
          const relTs = Math.max(0, rawTs - firstTs);
          const delta = prevTs === null ? 0 : Math.max(0, relTs - prevTs);
          prevTs = relTs;

          const frameBytes = bytes.slice(dataStart, dataStart + capLen);
          packets.push(NetViz.Protocols.dissectFrame(frameBytes, {
            linkType: iface.linkType,
            timestamp: relTs,
            timeDelta: delta,
            origLen,
            number: idx++
          }));
        }
      } else if (blockType === 0x00000003 && blockLen >= 16) {
        // Simple Packet Block (tidak menyimpan timestamp, disintesis +1ms per paket)
        const origLen = view.getUint32(offset + 8, littleEndian);
        const iface = interfaces[0] || { linkType: 1, snapLen: origLen };
        const maxData = blockLen - 16;
        const capLen = Math.min(origLen, iface.snapLen || origLen, maxData);
        const delta = prevTs === null ? 0 : 0.001;
        const relTs = prevTs === null ? 0 : prevTs + delta;
        prevTs = relTs;
        const frameBytes = bytes.slice(offset + 12, offset + 12 + capLen);
        packets.push(NetViz.Protocols.dissectFrame(frameBytes, {
          linkType: iface.linkType,
          timestamp: relTs,
          timeDelta: delta,
          origLen,
          number: idx++
        }));
      } else if (blockType === 0x00000002 && blockLen >= 32) {
        // Obsolete Packet Block
        const ifaceId = view.getUint16(offset + 8, littleEndian);
        const tsHigh = view.getUint32(offset + 12, littleEndian);
        const tsLow = view.getUint32(offset + 16, littleEndian);
        const capLen = view.getUint32(offset + 20, littleEndian);
        const origLen = view.getUint32(offset + 24, littleEndian);
        const dataStart = offset + 28;
        if (dataStart + capLen <= offset + blockLen - 4) {
          const iface = interfaces[ifaceId] || { linkType: 1, tsUnit: 1e-6 };
          const rawTs = (tsHigh * 4294967296 + tsLow) * iface.tsUnit;
          if (firstTs === null) firstTs = rawTs;
          const relTs = Math.max(0, rawTs - firstTs);
          const delta = prevTs === null ? 0 : Math.max(0, relTs - prevTs);
          prevTs = relTs;
          packets.push(NetViz.Protocols.dissectFrame(bytes.slice(dataStart, dataStart + capLen), {
            linkType: iface.linkType,
            timestamp: relTs,
            timeDelta: delta,
            origLen,
            number: idx++
          }));
        }
      }

      offset += blockLen;
    }

    return {
      format: `PCAPNG (${littleEndian ? 'Little-Endian' : 'Big-Endian'}, ${interfaces.length} iface)`,
      linkType: interfaces[0] ? interfaces[0].linkType : 1,
      packets,
      warnings
    };
  }

  /* Deteksi otomatis format (.pcap vs .pcapng) dari 4 byte pertama magic header */
  function parseCapture(buffer, filename) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    if (bytes.length < 24) {
      throw new Error(`File "${filename || 'capture'}" terlalu kecil (${bytes.length} byte) untuk format PCAP/PCAPNG.`);
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const magicBE = view.getUint32(0, false);

    if (magicBE === 0x0a0d0d0a) {
      return parsePcapNg(view, bytes);
    }
    if (
      magicBE === 0xa1b2c3d4 ||
      magicBE === 0xd4c3b2a1 ||
      magicBE === 0xa1b23c4d ||
      magicBE === 0x4d3cb2a1
    ) {
      return parseClassicPcap(view, bytes, magicBE);
    }
    throw new Error(`Magic header tidak dikenali (0x${magicBE.toString(16).padStart(8, '0')}). Gunakan file .pcap atau .pcapng valid.`);
  }

  /* Mengemas daftar paket terbedah menjadi file biner .pcap Little-Endian siap unduh untuk Wireshark */
  function exportPcap(packets) {
    const list = packets || [];
    let totalBytes = 24;
    for (const p of list) {
      totalBytes += 16 + p.bytes.length;
    }
    const out = new Uint8Array(totalBytes);
    const view = new DataView(out.buffer);
    // Standard Little-Endian PCAP header
    view.setUint32(0, 0xa1b2c3d4, true);
    view.setUint16(4, 2, true);
    view.setUint16(6, 4, true);
    view.setInt32(8, 0, true);
    view.setUint32(12, 0, true);
    view.setUint32(16, 65535, true);
    view.setUint32(20, (list[0] && list[0].linkType !== undefined) ? list[0].linkType : 1, true);

    const baseEpoch = Math.floor(Date.now() / 1000);
    let offset = 24;
    for (const p of list) {
      const ts = p.timestamp || 0;
      const sec = baseEpoch + Math.floor(ts);
      const usec = Math.floor((ts - Math.floor(ts)) * 1e6);
      view.setUint32(offset, sec >>> 0, true);
      view.setUint32(offset + 4, usec >>> 0, true);
      view.setUint32(offset + 8, p.bytes.length >>> 0, true);
      view.setUint32(offset + 12, (p.length || p.bytes.length) >>> 0, true);
      offset += 16;
      out.set(p.bytes, offset);
      offset += p.bytes.length;
    }
    return out;
  }

  /**
   * Built-in real binary sample PCAP generator for instant testing in Capture Analysis mode.
   */
  function createSampleCapture(presetKey) {
    const P = NetViz.Protocols;
    const rawFrames = [];

    if (presetKey === 'sample_anomaly') {
      // Sample capture with UDP DNS, TCP SYN scan / RST, ICMP unreachable & normal HTTP
      rawFrames.push({
        ts: 0.000,
        bytes: P.buildPacket({
          protocol: 'ARP', arpOp: 1,
          srcMac: '08:00:27:4e:11:20', dstMac: 'ff:ff:ff:ff:ff:ff',
          srcIp: '10.10.20.15', dstIp: '10.10.20.1'
        })
      });
      rawFrames.push({
        ts: 0.002,
        bytes: P.buildPacket({
          protocol: 'ARP', arpOp: 2,
          srcMac: '52:54:00:12:35:01', dstMac: '08:00:27:4e:11:20',
          srcIp: '10.10.20.1', dstIp: '10.10.20.15', targetMac: '08:00:27:4e:11:20'
        })
      });
      rawFrames.push({
        ts: 0.015,
        bytes: P.buildPacket({
          protocol: 'DNS',
          srcMac: '08:00:27:4e:11:20', dstMac: '52:54:00:12:35:01',
          srcIp: '10.10.20.15', dstIp: '8.8.8.8', srcPort: 53411, dstPort: 53,
          dns: { txId: 0x9b12, domain: 'auth.internal.corp', isResponse: false }
        })
      });
      rawFrames.push({
        ts: 0.042,
        bytes: P.buildPacket({
          protocol: 'DNS',
          srcMac: '52:54:00:12:35:01', dstMac: '08:00:27:4e:11:20',
          srcIp: '8.8.8.8', dstIp: '10.10.20.15', srcPort: 53, dstPort: 53411,
          dns: { txId: 0x9b12, domain: 'auth.internal.corp', isResponse: true, answerIp: '172.16.50.80' }
        })
      });
      // Closed port probe -> RST,ACK
      rawFrames.push({
        ts: 0.055,
        bytes: P.buildPacket({
          protocol: 'TCP',
          srcMac: '08:00:27:4e:11:20', dstMac: '52:54:00:12:35:01',
          srcIp: '10.10.20.15', dstIp: '172.16.50.80', srcPort: 49200, dstPort: 22,
          seq: 88000, ack: 0, tcpFlags: { syn: true }
        })
      });
      rawFrames.push({
        ts: 0.071,
        bytes: P.buildPacket({
          protocol: 'TCP',
          srcMac: '52:54:00:12:35:01', dstMac: '08:00:27:4e:11:20',
          srcIp: '172.16.50.80', dstIp: '10.10.20.15', srcPort: 22, dstPort: 49200,
          seq: 0, ack: 88001, tcpFlags: { rst: true, ack: true }, includeMss: false
        })
      });
      // Open port 8080 handshake + HTTP POST
      rawFrames.push({
        ts: 0.095,
        bytes: P.buildPacket({
          protocol: 'TCP',
          srcMac: '08:00:27:4e:11:20', dstMac: '52:54:00:12:35:01',
          srcIp: '10.10.20.15', dstIp: '172.16.50.80', srcPort: 49201, dstPort: 8080,
          seq: 10000, ack: 0, tcpFlags: { syn: true }
        })
      });
      rawFrames.push({
        ts: 0.114,
        bytes: P.buildPacket({
          protocol: 'TCP',
          srcMac: '52:54:00:12:35:01', dstMac: '08:00:27:4e:11:20',
          srcIp: '172.16.50.80', dstIp: '10.10.20.15', srcPort: 8080, dstPort: 49201,
          seq: 55000, ack: 10001, tcpFlags: { syn: true, ack: true }
        })
      });
      rawFrames.push({
        ts: 0.116,
        bytes: P.buildPacket({
          protocol: 'TCP',
          srcMac: '08:00:27:4e:11:20', dstMac: '52:54:00:12:35:01',
          srcIp: '10.10.20.15', dstIp: '172.16.50.80', srcPort: 49201, dstPort: 8080,
          seq: 10001, ack: 55001, tcpFlags: { ack: true }, includeMss: false
        })
      });
      rawFrames.push({
        ts: 0.120,
        bytes: P.buildPacket({
          protocol: 'HTTP',
          srcMac: '08:00:27:4e:11:20', dstMac: '52:54:00:12:35:01',
          srcIp: '10.10.20.15', dstIp: '172.16.50.80', srcPort: 49201, dstPort: 8080,
          seq: 10001, ack: 55001, tcpFlags: { psh: true, ack: true }, includeMss: false,
          httpText: 'POST /login HTTP/1.1\r\nHost: auth.internal.corp:8080\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{"user":"admin","otp":4912}'
        })
      });
      rawFrames.push({
        ts: 0.148,
        bytes: P.buildPacket({
          protocol: 'HTTP',
          srcMac: '52:54:00:12:35:01', dstMac: '08:00:27:4e:11:20',
          srcIp: '172.16.50.80', dstIp: '10.10.20.15', srcPort: 8080, dstPort: 49201,
          seq: 55001, ack: 10144, tcpFlags: { psh: true, ack: true }, includeMss: false,
          httpText: 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nServer: Envoy\r\n\r\n{"status":"authenticated"}'
        })
      });
    } else {
      // Sample Fragmented IPv4 + ICMP Ping + Multi-host traffic
      const bigPayload = 'DATA_STREAM_BLOCK_'.repeat(32); // 576 bytes -> fragmented at MTU 300!
      const frags = P.buildPacket({
        protocol: 'UDP',
        srcMac: 'aa:bb:cc:10:00:01', dstMac: 'aa:bb:cc:10:00:fe',
        srcIp: '192.168.10.25', dstIp: '198.51.100.42',
        srcPort: 50010, dstPort: 9000,
        payloadText: bigPayload,
        mtu: 300,
        ipId: 0x7711,
        returnFragments: true
      });
      frags.forEach((f, idx) => {
        rawFrames.push({ ts: idx * 0.004, bytes: f });
      });
      rawFrames.push({
        ts: 0.025,
        bytes: P.buildPacket({
          protocol: 'ICMP', icmpType: 8, icmpSeq: 1,
          srcMac: 'aa:bb:cc:10:00:01', dstMac: 'aa:bb:cc:10:00:fe',
          srcIp: '192.168.10.25', dstIp: '198.51.100.42', ttl: 64
        })
      });
      rawFrames.push({
        ts: 0.044,
        bytes: P.buildPacket({
          protocol: 'ICMP', icmpType: 0, icmpSeq: 1,
          srcMac: 'aa:bb:cc:10:00:fe', dstMac: 'aa:bb:cc:10:00:01',
          srcIp: '198.51.100.42', dstIp: '192.168.10.25', ttl: 55
        })
      });
    }

    const dissected = rawFrames.map((item, idx) =>
      P.dissectFrame(item.bytes, {
        linkType: 1,
        timestamp: item.ts,
        timeDelta: idx === 0 ? 0 : item.ts - rawFrames[idx - 1].ts,
        number: idx + 1
      })
    );
    const pcapBytes = exportPcap(dissected);
    return parseCapture(pcapBytes, `${presetKey || 'sample'}.pcap`);
  }

  NetViz.PcapParser = {
    parseCapture,
    exportPcap,
    parseHexToBytes,
    createSampleCapture
  };
})(window);
