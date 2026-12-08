/**
 * protocols.js — NetPulse Protocol Engine (Mode Fallback Browser)
 * Encoder paket biner standar RFC, kalkulator checksum RFC 1071, dan pembedah (dissector)
 * multi-lapisan L2-L7 dalam JavaScript murni sebagai fallback saat server native C11/C++17
 * tidak aktif (mis. dibuka langsung via file://). Mendukung Ethernet II, 802.1Q VLAN, ARP,
 * IPv4 (termasuk fragmentasi MTU), IPv6, ICMP/ICMPv6, TCP, UDP, DNS, HTTP/1.x, DHCP, dan TLS.
 */
(function (global) {
  'use strict';

  const NetViz = (global.NetViz = global.NetViz || {});

  const WELL_KNOWN_PORTS = {
    20: 'FTP-Data',
    21: 'FTP',
    22: 'SSH',
    23: 'Telnet',
    25: 'SMTP',
    53: 'DNS',
    67: 'DHCP-Server',
    68: 'DHCP-Client',
    69: 'TFTP',
    80: 'HTTP',
    110: 'POP3',
    123: 'NTP',
    143: 'IMAP',
    161: 'SNMP',
    443: 'HTTPS/TLS',
    445: 'SMB',
    587: 'SMTP-Submission',
    993: 'IMAPS',
    1883: 'MQTT',
    3306: 'MySQL',
    3389: 'RDP',
    5353: 'mDNS',
    5432: 'PostgreSQL',
    6379: 'Redis',
    8000: 'HTTP-Alt',
    8080: 'HTTP-Proxy',
    8443: 'HTTPS-Alt'
  };

  const IP_PROTOCOLS = {
    1: 'ICMP',
    2: 'IGMP',
    6: 'TCP',
    17: 'UDP',
    41: 'IPv6-Encap',
    47: 'GRE',
    50: 'ESP',
    51: 'AH',
    58: 'ICMPv6',
    89: 'OSPF',
    132: 'SCTP'
  };

  const ETHERTYPES = {
    0x0800: 'IPv4',
    0x0806: 'ARP',
    0x8100: '802.1Q VLAN',
    0x86dd: 'IPv6',
    0x88cc: 'LLDP',
    0x88e5: 'MACsec'
  };

  const DNS_TYPES = {
    1: 'A',
    2: 'NS',
    5: 'CNAME',
    6: 'SOA',
    12: 'PTR',
    15: 'MX',
    16: 'TXT',
    28: 'AAAA',
    33: 'SRV',
    65: 'HTTPS',
    255: 'ANY'
  };

  // --- Utilitas Pembaca & Penulis Integer Biner Big-Endian (Network Byte Order) ---

  function u16BE(bytes, off) {
    return ((bytes[off] << 8) | bytes[off + 1]) >>> 0;
  }

  function u32BE(bytes, off) {
    return (((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0);
  }

  function writeU16BE(buf, off, val) {
    buf[off] = (val >>> 8) & 0xff;
    buf[off + 1] = val & 0xff;
  }

  function writeU32BE(buf, off, val) {
    buf[off] = (val >>> 24) & 0xff;
    buf[off + 1] = (val >>> 16) & 0xff;
    buf[off + 2] = (val >>> 8) & 0xff;
    buf[off + 3] = val & 0xff;
  }

  function toHex(num, pad) {
    return '0x' + (num >>> 0).toString(16).padStart(pad || 2, '0');
  }

  function toBin(num, pad) {
    return (num >>> 0).toString(2).padStart(pad || 8, '0');
  }

  function formatMAC(bytes, off) {
    const parts = [];
    for (let i = 0; i < 6; i++) {
      parts.push(bytes[off + i].toString(16).padStart(2, '0'));
    }
    return parts.join(':');
  }

  function parseMAC(str) {
    const clean = (str || '00:00:00:00:00:00').trim().replace(/-/g, ':').split(':');
    const out = new Uint8Array(6);
    for (let i = 0; i < 6; i++) {
      out[i] = parseInt(clean[i] || '0', 16) & 0xff;
    }
    return out;
  }

  function formatIPv4(bytes, off) {
    return `${bytes[off]}.${bytes[off + 1]}.${bytes[off + 2]}.${bytes[off + 3]}`;
  }

  function parseIPv4(str) {
    const parts = (str || '0.0.0.0').trim().split('.');
    const out = new Uint8Array(4);
    for (let i = 0; i < 4; i++) {
      out[i] = Math.max(0, Math.min(255, parseInt(parts[i] || '0', 10) || 0));
    }
    return out;
  }

  function formatIPv6(bytes, off) {
    const groups = [];
    for (let i = 0; i < 8; i++) {
      groups.push(u16BE(bytes, off + i * 2).toString(16));
    }
    // RFC 5952 longest zero run compression
    let bestStart = -1;
    let bestLen = 0;
    let curStart = -1;
    let curLen = 0;
    for (let i = 0; i < 8; i++) {
      if (groups[i] === '0') {
        if (curStart === -1) curStart = i;
        curLen++;
        if (curLen > bestLen) {
          bestStart = curStart;
          bestLen = curLen;
        }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }
    if (bestLen < 2) return groups.join(':');
    const left = groups.slice(0, bestStart).join(':');
    const right = groups.slice(bestStart + bestLen).join(':');
    return `${left}::${right}`;
  }

  function asciiPreview(bytes, start, end) {
    let out = '';
    const limit = Math.min(end, start + 120);
    for (let i = start; i < limit; i++) {
      const b = bytes[i];
      if (b >= 32 && b <= 126) out += String.fromCharCode(b);
      else if (b === 10 || b === 13 || b === 9) out += ' ';
      else out += '.';
    }
    if (end - start > 120) out += '...';
    return out;
  }

  function decodeUtf8Safe(bytes, start, end) {
    try {
      const slice = bytes.subarray(start, end);
      return new TextDecoder('utf-8', { fatal: false }).decode(slice);
    } catch (e) {
      return asciiPreview(bytes, start, end);
    }
  }

  // --- Kalkulator Checksum Standar Internet (RFC 1071 One's Complement + Pseudo-Header) ---

  function onesComplementSum(bytes, start, end, initialSum) {
    let sum = initialSum || 0;
    for (let i = start; i < end - 1; i += 2) {
      sum += (bytes[i] << 8) | bytes[i + 1];
    }
    if ((end - start) % 2 === 1) {
      sum += bytes[end - 1] << 8;
    }
    while (sum >>> 16) {
      sum = (sum & 0xffff) + (sum >>> 16);
    }
    return (~sum) & 0xffff;
  }

  function computeIPv4Checksum(bytes, ipStart, ihlBytes) {
    const copy = new Uint8Array(bytes.subarray(ipStart, ipStart + ihlBytes));
    copy[10] = 0;
    copy[11] = 0;
    return onesComplementSum(copy, 0, copy.length, 0);
  }

  function computeICMPChecksum(bytes, start, end) {
    const copy = new Uint8Array(bytes.subarray(start, end));
    if (copy.length >= 4) {
      copy[2] = 0;
      copy[3] = 0;
    }
    return onesComplementSum(copy, 0, copy.length, 0);
  }

  function computeIPv4PseudoChecksum(srcIpBytes, dstIpBytes, protoNum, segBytes, checksumFieldOffset) {
    let sum = 0;
    sum += (srcIpBytes[0] << 8) | srcIpBytes[1];
    sum += (srcIpBytes[2] << 8) | srcIpBytes[3];
    sum += (dstIpBytes[0] << 8) | dstIpBytes[1];
    sum += (dstIpBytes[2] << 8) | dstIpBytes[3];
    sum += protoNum & 0xff;
    sum += segBytes.length & 0xffff;

    const copy = new Uint8Array(segBytes);
    if (checksumFieldOffset >= 0 && checksumFieldOffset + 1 < copy.length) {
      copy[checksumFieldOffset] = 0;
      copy[checksumFieldOffset + 1] = 0;
    }
    return onesComplementSum(copy, 0, copy.length, sum);
  }

  // --- Field Builder Helper ---

  function mkField(opts) {
    return {
      id: opts.id,
      name: opts.name,
      shortName: opts.shortName || opts.name,
      value: opts.value,
      display: opts.display !== undefined ? String(opts.display) : String(opts.value),
      description: opts.description || '',
      byteStart: opts.byteStart,
      byteEnd: opts.byteEnd,
      bitOffsetInLayer: opts.bitOffsetInLayer !== undefined ? opts.bitOffsetInLayer : 0,
      bitLength: opts.bitLength !== undefined ? opts.bitLength : Math.max(1, (opts.byteEnd - opts.byteStart) * 8),
      status: opts.status || 'normal'
    };
  }

  // --- DNS Name Decoder ---

  function readDnsName(bytes, dnsStart, offset, maxEnd, depth) {
    if ((depth || 0) > 10) return { name: '<loop>', nextOffset: offset + 1 };
    const labels = [];
    let cur = offset;
    let jumped = false;
    let nextAfterJump = offset;
    let safety = 0;

    while (cur < maxEnd && safety < 64) {
      safety++;
      const len = bytes[cur];
      if (len === 0) {
        if (!jumped) nextAfterJump = cur + 1;
        break;
      }
      if ((len & 0xc0) === 0xc0) {
        if (cur + 1 >= maxEnd) break;
        const ptr = ((len & 0x3f) << 8) | bytes[cur + 1];
        if (!jumped) nextAfterJump = cur + 2;
        jumped = true;
        const target = dnsStart + ptr;
        if (target >= maxEnd || target === cur) break;
        const sub = readDnsName(bytes, dnsStart, target, maxEnd, (depth || 0) + 1);
        if (sub.name && sub.name !== '.') labels.push(sub.name);
        break;
      }
      const endLabel = Math.min(maxEnd, cur + 1 + len);
      labels.push(decodeUtf8Safe(bytes, cur + 1, endLabel));
      cur = endLabel;
      if (!jumped) nextAfterJump = cur;
    }
    return { name: labels.length ? labels.join('.') : '.', nextOffset: nextAfterJump };
  }

  function encodeDnsName(domain) {
    const clean = (domain || 'example.com').replace(/\.$/, '');
    const parts = clean.split('.').filter(Boolean);
    const out = [];
    for (const part of parts) {
      const encoded = new TextEncoder().encode(part);
      out.push(Math.min(63, encoded.length));
      for (let i = 0; i < Math.min(63, encoded.length); i++) {
        out.push(encoded[i]);
      }
    }
    out.push(0);
    return new Uint8Array(out);
  }

  // --- Pembedah Lapisan Protokol L7 -> L4 -> L3 -> L2 ---

  function dissectDNS(bytes, start, end) {
    if (end - start < 12) return null;
    const txId = u16BE(bytes, start);
    const flags = u16BE(bytes, start + 2);
    const qr = (flags >>> 15) & 1;
    const opcode = (flags >>> 11) & 0x0f;
    const aa = (flags >>> 10) & 1;
    const tc = (flags >>> 9) & 1;
    const rd = (flags >>> 8) & 1;
    const ra = (flags >>> 7) & 1;
    const rcode = flags & 0x0f;

    const qdCount = u16BE(bytes, start + 4);
    const anCount = u16BE(bytes, start + 6);
    const nsCount = u16BE(bytes, start + 8);
    const arCount = u16BE(bytes, start + 10);

    const fields = [
      mkField({
        id: 'dns.id', name: 'Transaction ID', shortName: 'TxID',
        value: txId, display: toHex(txId, 4),
        description: 'ID transaksi 16-bit untuk mencocokkan permintaan DNS dan balasannya.',
        byteStart: start, byteEnd: start + 2, bitOffsetInLayer: 0, bitLength: 16
      }),
      mkField({
        id: 'dns.flags', name: 'Flags', shortName: 'Flags',
        value: flags,
        display: `${toHex(flags, 4)} (${qr ? 'Response' : 'Query'}, RD=${rd}, RA=${ra}, RCODE=${rcode})`,
        description: 'Bit kontrol DNS: QR (Query/Response), Opcode, Authoritative, Truncated, Recursion Desired/Available, Response Code.',
        byteStart: start + 2, byteEnd: start + 4, bitOffsetInLayer: 16, bitLength: 16
      }),
      mkField({
        id: 'dns.qdcount', name: 'Questions', shortName: 'QDCOUNT',
        value: qdCount, display: qdCount,
        description: 'Jumlah record pertanyaan di bagian Question.',
        byteStart: start + 4, byteEnd: start + 6, bitOffsetInLayer: 32, bitLength: 16
      }),
      mkField({
        id: 'dns.ancount', name: 'Answer RRs', shortName: 'ANCOUNT',
        value: anCount, display: anCount,
        description: 'Jumlah Resource Record jawaban pada respons DNS.',
        byteStart: start + 6, byteEnd: start + 8, bitOffsetInLayer: 48, bitLength: 16
      }),
      mkField({
        id: 'dns.nscount', name: 'Authority RRs', shortName: 'NSCOUNT',
        value: nsCount, display: nsCount,
        description: 'Jumlah record Name Server otoritatif.',
        byteStart: start + 8, byteEnd: start + 10, bitOffsetInLayer: 64, bitLength: 16
      }),
      mkField({
        id: 'dns.arcount', name: 'Additional RRs', shortName: 'ARCOUNT',
        value: arCount, display: arCount,
        description: 'Jumlah record tambahan (seperti EDNS0 OPT atau glue record).',
        byteStart: start + 10, byteEnd: start + 12, bitOffsetInLayer: 80, bitLength: 16
      })
    ];

    let cur = start + 12;
    let firstQName = '';
    let firstQType = 'A';
    const answers = [];

    for (let q = 0; q < Math.min(qdCount, 4) && cur < end; q++) {
      const qStart = cur;
      const decoded = readDnsName(bytes, start, cur, end);
      cur = decoded.nextOffset;
      if (cur + 4 > end) break;
      const qtype = u16BE(bytes, cur);
      const qclass = u16BE(bytes, cur + 2);
      const qtypeName = DNS_TYPES[qtype] || `TYPE${qtype}`;
      if (q === 0) {
        firstQName = decoded.name;
        firstQType = qtypeName;
      }
      fields.push(mkField({
        id: `dns.q${q}`, name: `Question #${q + 1}`, shortName: `Q: ${decoded.name}`,
        value: decoded.name,
        display: `${decoded.name} (${qtypeName}, Class=${qclass === 1 ? 'IN' : qclass})`,
        description: 'Domain yang ditanyakan beserta tipe record (A=IPv4, AAAA=IPv6, CNAME, MX, dll).',
        byteStart: qStart, byteEnd: cur + 4,
        bitOffsetInLayer: (qStart - start) * 8,
        bitLength: (cur + 4 - qStart) * 8
      }));
      cur += 4;
    }

    for (let a = 0; a < Math.min(anCount, 6) && cur < end; a++) {
      const aStart = cur;
      const decoded = readDnsName(bytes, start, cur, end);
      cur = decoded.nextOffset;
      if (cur + 10 > end) break;
      const rtype = u16BE(bytes, cur);
      const rclass = u16BE(bytes, cur + 2);
      const ttl = u32BE(bytes, cur + 4);
      const rdlen = u16BE(bytes, cur + 8);
      const rdataStart = cur + 10;
      const rdataEnd = Math.min(end, rdataStart + rdlen);
      let rdataStr = `${rdlen} bytes`;
      if (rtype === 1 && rdlen === 4 && rdataEnd <= end) {
        rdataStr = formatIPv4(bytes, rdataStart);
      } else if (rtype === 28 && rdlen === 16 && rdataEnd <= end) {
        rdataStr = formatIPv6(bytes, rdataStart);
      } else if ((rtype === 5 || rtype === 2 || rtype === 12) && rdataEnd <= end) {
        rdataStr = readDnsName(bytes, start, rdataStart, end).name;
      }
      const rtypeName = DNS_TYPES[rtype] || `TYPE${rtype}`;
      answers.push(`${rtypeName} ${rdataStr}`);
      fields.push(mkField({
        id: `dns.a${a}`, name: `Answer #${a + 1}`, shortName: `A: ${rdataStr}`,
        value: rdataStr,
        display: `${decoded.name} -> ${rtypeName} ${rdataStr} (TTL=${ttl}s)`,
        description: `Resource Record jawaban DNS (Class=${rclass}, TTL=${ttl} detik).`,
        byteStart: aStart, byteEnd: rdataEnd,
        bitOffsetInLayer: (aStart - start) * 8,
        bitLength: (rdataEnd - aStart) * 8
      }));
      cur = rdataEnd;
    }

    const rcodeText = rcode === 0 ? 'NoError' : rcode === 3 ? 'NXDOMAIN' : `RCODE=${rcode}`;
    const summary = qr
      ? `Standard query response ${toHex(txId, 4)} ${firstQType} ${firstQName} -> ${answers.join(', ') || rcodeText}`
      : `Standard query ${toHex(txId, 4)} ${firstQType} ${firstQName}`;

    return {
      protocol: 'DNS',
      layer: {
        id: 'dns',
        osiLayer: 7,
        osiName: 'Application',
        name: 'Domain Name System (DNS)',
        summary,
        byteStart: start,
        byteEnd: end,
        headerBitsSchema: 'dns',
        fields
      },
      summary
    };
  }

  function dissectHTTP(bytes, start, end) {
    const text = decodeUtf8Safe(bytes, start, end);
    const lines = text.split(/\r?\n/);
    const firstLine = (lines[0] || '').trim();
    const isReq = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+\S+\s+HTTP\/\d/i.test(firstLine);
    const isResp = /^HTTP\/\d\.\d\s+\d{3}/i.test(firstLine);
    if (!isReq && !isResp) return null;

    const blankIdx = text.indexOf('\r\n\r\n');
    const headerSplit = blankIdx >= 0 ? blankIdx : text.indexOf('\n\n');
    const headerEndOffset = headerSplit >= 0 ? Math.min(end, start + headerSplit) : end;

    const fields = [
      mkField({
        id: 'http.startline',
        name: isReq ? 'Request Line' : 'Status Line',
        shortName: firstLine.slice(0, 28),
        value: firstLine,
        display: firstLine,
        description: isReq
          ? 'Baris permintaan HTTP berisi Method, URI Path, dan versi protokol HTTP.'
          : 'Baris status respons HTTP berisi versi HTTP, Status Code, dan Reason Phrase.',
        byteStart: start,
        byteEnd: Math.min(end, start + lines[0].length),
        bitOffsetInLayer: 0,
        bitLength: Math.min(end - start, lines[0].length) * 8
      })
    ];

    let offsetAcc = start + lines[0].length + 2;
    for (let i = 1; i < lines.length; i++) {
      const line = lines[i];
      if (!line.trim()) break;
      const colon = line.indexOf(':');
      const hName = colon > 0 ? line.slice(0, colon).trim() : `Header ${i}`;
      const hVal = colon > 0 ? line.slice(colon + 1).trim() : line;
      const bStart = Math.min(end, offsetAcc);
      const bEnd = Math.min(end, offsetAcc + line.length);
      fields.push(mkField({
        id: `http.hdr.${i}`,
        name: hName,
        shortName: hName,
        value: hVal,
        display: `${hName}: ${hVal}`,
        description: `Header HTTP (${hName}).`,
        byteStart: bStart,
        byteEnd: Math.max(bStart + 1, bEnd),
        bitOffsetInLayer: (bStart - start) * 8,
        bitLength: Math.max(8, (bEnd - bStart) * 8)
      }));
      offsetAcc += line.length + 2;
    }

    if (headerSplit >= 0 && headerEndOffset + 4 < end) {
      const bodyStart = headerEndOffset + (blankIdx >= 0 ? 4 : 2);
      const bodyText = decodeUtf8Safe(bytes, bodyStart, end).trim();
      if (bodyText.length > 0) {
        fields.push(mkField({
          id: 'http.body',
          name: 'Message Body',
          shortName: 'Body',
          value: bodyText,
          display: `${bodyText.slice(0, 96)}${bodyText.length > 96 ? '...' : ''} (${end - bodyStart} B)`,
          description: 'Payload/isi badan pesan HTTP.',
          byteStart: bodyStart,
          byteEnd: end,
          bitOffsetInLayer: (bodyStart - start) * 8,
          bitLength: (end - bodyStart) * 8
        }));
      }
    }

    return {
      protocol: 'HTTP',
      layer: {
        id: 'http',
        osiLayer: 7,
        osiName: 'Application',
        name: 'Hypertext Transfer Protocol (HTTP/1.x)',
        summary: firstLine,
        byteStart: start,
        byteEnd: end,
        headerBitsSchema: null,
        fields
      },
      summary: firstLine
    };
  }

  function dissectTLS(bytes, start, end) {
    if (end - start < 5) return null;
    const ctype = bytes[start];
    const ver = u16BE(bytes, start + 1);
    const recLen = u16BE(bytes, start + 3);
    if (ctype < 20 || ctype > 23 || ver < 0x0300 || ver > 0x0304) return null;

    const ctypeNames = {
      20: 'Change Cipher Spec',
      21: 'Alert',
      22: 'Handshake',
      23: 'Application Data'
    };
    const verNames = {
      0x0300: 'SSL 3.0',
      0x0301: 'TLS 1.0',
      0x0302: 'TLS 1.1',
      0x0303: 'TLS 1.2',
      0x0304: 'TLS 1.3'
    };

    let hsTypeStr = ctypeNames[ctype];
    if (ctype === 22 && end - start >= 6) {
      const hsType = bytes[start + 5];
      const hsNames = {
        1: 'Client Hello',
        2: 'Server Hello',
        11: 'Certificate',
        12: 'Server Key Exchange',
        14: 'Server Hello Done',
        16: 'Client Key Exchange',
        20: 'Finished'
      };
      hsTypeStr = hsNames[hsType] || `Handshake(${hsType})`;
    }

    const verLabel = verNames[ver] || toHex(ver, 4);
    const fields = [
      mkField({
        id: 'tls.ctype', name: 'Content Type', shortName: 'Type',
        value: ctype, display: `${ctypeNames[ctype]} (${ctype})`,
        description: 'Tipe record TLS (22=Handshake, 23=Application Data terenkripsi).',
        byteStart: start, byteEnd: start + 1, bitOffsetInLayer: 0, bitLength: 8
      }),
      mkField({
        id: 'tls.version', name: 'Record Version', shortName: 'Version',
        value: ver, display: `${verLabel} (${toHex(ver, 4)})`,
        description: 'Versi protokol record TLS.',
        byteStart: start + 1, byteEnd: start + 3, bitOffsetInLayer: 8, bitLength: 16
      }),
      mkField({
        id: 'tls.length', name: 'Record Length', shortName: 'Length',
        value: recLen, display: `${recLen} bytes`,
        description: 'Panjang fragmen record TLS dalam byte.',
        byteStart: start + 3, byteEnd: start + 5, bitOffsetInLayer: 24, bitLength: 16
      })
    ];

    if (end > start + 5) {
      fields.push(mkField({
        id: 'tls.frag', name: 'TLS Fragment / Encrypted Payload', shortName: hsTypeStr,
        value: `${end - (start + 5)} bytes`,
        display: `${hsTypeStr} (${end - (start + 5)} bytes)`,
        description: 'Data handshake TLS atau ciphertext Application Data.',
        byteStart: start + 5, byteEnd: end,
        bitOffsetInLayer: 40, bitLength: (end - (start + 5)) * 8
      }));
    }

    const summary = `${verLabel} ${hsTypeStr} (Len=${recLen})`;
    return {
      protocol: 'TLS',
      layer: {
        id: 'tls',
        osiLayer: 7,
        osiName: 'Application',
        name: `Transport Layer Security (${verLabel})`,
        summary,
        byteStart: start,
        byteEnd: end,
        headerBitsSchema: null,
        fields
      },
      summary
    };
  }

  function dissectDHCP(bytes, start, end) {
    if (end - start < 240) return null;
    const magic = u32BE(bytes, start + 236);
    if (magic !== 0x63825363) return null;
    const op = bytes[start];
    const xid = u32BE(bytes, start + 4);
    const yiaddr = formatIPv4(bytes, start + 16);
    const chaddr = formatMAC(bytes, start + 28);
    let msgType = op === 1 ? 'Request' : 'Reply';
    const dhcpTypes = { 1: 'Discover', 2: 'Offer', 3: 'Request', 4: 'Decline', 5: 'ACK', 6: 'NAK', 7: 'Release' };

    let cur = start + 240;
    while (cur < end) {
      const opt = bytes[cur];
      if (opt === 255) break;
      if (opt === 0) { cur++; continue; }
      if (cur + 1 >= end) break;
      const optLen = bytes[cur + 1];
      if (opt === 53 && optLen >= 1 && cur + 2 < end) {
        msgType = dhcpTypes[bytes[cur + 2]] || msgType;
      }
      cur += 2 + optLen;
    }

    const fields = [
      mkField({
        id: 'dhcp.op', name: 'Message Type (OP)', shortName: 'OP',
        value: op, display: op === 1 ? 'Boot Request (1)' : 'Boot Reply (2)',
        description: 'Arah pesan BOOTP/DHCP.', byteStart: start, byteEnd: start + 1, bitOffsetInLayer: 0, bitLength: 8
      }),
      mkField({
        id: 'dhcp.xid', name: 'Transaction ID', shortName: 'XID',
        value: xid, display: toHex(xid, 8),
        description: 'ID acak sesi DHCP.', byteStart: start + 4, byteEnd: start + 8, bitOffsetInLayer: 32, bitLength: 32
      }),
      mkField({
        id: 'dhcp.yiaddr', name: 'Your (Client) IP', shortName: 'YIADDR',
        value: yiaddr, display: yiaddr,
        description: 'Alamat IP yang ditawarkan/diberikan server DHCP.', byteStart: start + 16, byteEnd: start + 20, bitOffsetInLayer: 128, bitLength: 32
      }),
      mkField({
        id: 'dhcp.chaddr', name: 'Client MAC Address', shortName: 'CHADDR',
        value: chaddr, display: chaddr,
        description: 'Alamat hardware klien.', byteStart: start + 28, byteEnd: start + 34, bitOffsetInLayer: 224, bitLength: 48
      })
    ];

    const summary = `DHCP ${msgType} - Transaction ID ${toHex(xid, 8)}${yiaddr !== '0.0.0.0' ? ` (IP: ${yiaddr})` : ''}`;
    return {
      protocol: 'DHCP',
      layer: {
        id: 'dhcp',
        osiLayer: 7,
        osiName: 'Application',
        name: 'Dynamic Host Configuration Protocol (DHCP)',
        summary,
        byteStart: start,
        byteEnd: end,
        headerBitsSchema: null,
        fields
      },
      summary
    };
  }

  function dissectAppPayload(bytes, start, end, srcPort, dstPort) {
    if (start >= end) return null;
    if (srcPort === 53 || dstPort === 53 || srcPort === 5353 || dstPort === 5353) {
      const dns = dissectDNS(bytes, start, end);
      if (dns) return dns;
    }
    if ((srcPort === 67 || srcPort === 68) && (dstPort === 67 || dstPort === 68)) {
      const dhcp = dissectDHCP(bytes, start, end);
      if (dhcp) return dhcp;
    }
    const http = dissectHTTP(bytes, start, end);
    if (http) return http;
    const tls = dissectTLS(bytes, start, end);
    if (tls) return tls;

    const preview = asciiPreview(bytes, start, end);
    const len = end - start;
    return {
      protocol: WELL_KNOWN_PORTS[dstPort] || WELL_KNOWN_PORTS[srcPort] || null,
      layer: {
        id: 'payload',
        osiLayer: 7,
        osiName: 'Application',
        name: `Application Data (${len} bytes)`,
        summary: `Payload (${len} bytes): ${preview.slice(0, 64)}`,
        byteStart: start,
        byteEnd: end,
        headerBitsSchema: null,
        fields: [
          mkField({
            id: 'app.data',
            name: 'Payload Bytes',
            shortName: 'Data',
            value: preview,
            display: `${len} bytes — "${preview.slice(0, 72)}"`,
            description: 'Data aplikasi mentah yang dibawa oleh segmen/datagram layer transport.',
            byteStart: start,
            byteEnd: end,
            bitOffsetInLayer: 0,
            bitLength: len * 8
          })
        ]
      },
      summary: null
    };
  }

  function dissectTCP(bytes, start, end, ipCtx) {
    if (end - start < 20) return null;
    const srcPort = u16BE(bytes, start);
    const dstPort = u16BE(bytes, start + 2);
    const seq = u32BE(bytes, start + 4);
    const ack = u32BE(bytes, start + 8);
    const offFlags = u16BE(bytes, start + 12);
    const dataOffsetWords = (offFlags >>> 12) & 0x0f;
    const headerLen = Math.max(20, dataOffsetWords * 4);
    const actualHeaderEnd = Math.min(end, start + headerLen);
    const reserved = (offFlags >>> 8) & 0x0f;
    const flagByte = offFlags & 0xff;
    const flags = {
      cwr: !!(flagByte & 0x80),
      ece: !!(flagByte & 0x40),
      urg: !!(flagByte & 0x20),
      ack: !!(flagByte & 0x10),
      psh: !!(flagByte & 0x08),
      rst: !!(flagByte & 0x04),
      syn: !!(flagByte & 0x02),
      fin: !!(flagByte & 0x01)
    };
    const activeFlags = Object.entries(flags).filter(([, v]) => v).map(([k]) => k.toUpperCase());
    const flagStr = activeFlags.length ? activeFlags.join(', ') : 'NONE';
    const windowSize = u16BE(bytes, start + 14);
    const checksum = u16BE(bytes, start + 16);
    const urgentPtr = u16BE(bytes, start + 18);

    let checksumStatus = 'normal';
    let checksumNote = toHex(checksum, 4);
    if (ipCtx && ipCtx.version === 4 && !ipCtx.isFragment) {
      const expected = computeIPv4PseudoChecksum(ipCtx.srcBytes, ipCtx.dstBytes, 6, bytes.subarray(start, end), 16);
      if (checksum === expected) {
        checksumStatus = 'valid';
        checksumNote = `${toHex(checksum, 4)} [Valid]`;
      } else {
        checksumStatus = 'invalid';
        checksumNote = `${toHex(checksum, 4)} [Expected ${toHex(expected, 4)} — mungkin checksum offload]`;
      }
    }

    const fields = [
      mkField({
        id: 'tcp.srcport', name: 'Source Port', shortName: 'Src Port',
        value: srcPort, display: `${srcPort}${WELL_KNOWN_PORTS[srcPort] ? ` (${WELL_KNOWN_PORTS[srcPort]})` : ''}`,
        description: 'Port TCP pengirim (sering berupa port ephemeral klien atau port layanan server).',
        byteStart: start, byteEnd: start + 2, bitOffsetInLayer: 0, bitLength: 16
      }),
      mkField({
        id: 'tcp.dstport', name: 'Destination Port', shortName: 'Dst Port',
        value: dstPort, display: `${dstPort}${WELL_KNOWN_PORTS[dstPort] ? ` (${WELL_KNOWN_PORTS[dstPort]})` : ''}`,
        description: 'Port TCP tujuan untuk demultiplexing ke aplikasi target (mis. 80 HTTP, 443 HTTPS).',
        byteStart: start + 2, byteEnd: start + 4, bitOffsetInLayer: 16, bitLength: 16
      }),
      mkField({
        id: 'tcp.seq', name: 'Sequence Number', shortName: 'Seq Num',
        value: seq, display: `${seq} (${toHex(seq, 8)})`,
        description: 'Nomor urut byte pertama data dalam segmen ini (atau ISN saat SYN=1).',
        byteStart: start + 4, byteEnd: start + 8, bitOffsetInLayer: 32, bitLength: 32
      }),
      mkField({
        id: 'tcp.ack', name: 'Acknowledgment Number', shortName: 'Ack Num',
        value: ack, display: `${ack} (${toHex(ack, 8)})`,
        description: 'Nomor sequence berikutnya yang diharapkan penerima bila flag ACK aktif.',
        byteStart: start + 8, byteEnd: start + 12, bitOffsetInLayer: 64, bitLength: 32
      }),
      mkField({
        id: 'tcp.doff', name: 'Data Offset (Header Len)', shortName: 'DataOff',
        value: dataOffsetWords, display: `${dataOffsetWords} (${headerLen} bytes)`,
        description: 'Panjang header TCP dalam kelipatan 32-bit word (minimum 5 = 20 byte).',
        byteStart: start + 12, byteEnd: start + 13, bitOffsetInLayer: 96, bitLength: 4
      }),
      mkField({
        id: 'tcp.reserved', name: 'Reserved', shortName: 'Res',
        value: reserved, display: toBin(reserved, 4),
        description: 'Bit cadangan (4 bit, biasanya 0000).',
        byteStart: start + 12, byteEnd: start + 13, bitOffsetInLayer: 100, bitLength: 4
      }),
      mkField({
        id: 'tcp.flags', name: 'Control Flags', shortName: `Flags [${flagStr}]`,
        value: flagByte, display: `${toHex(flagByte, 2)} (${toBin(flagByte, 8)}) [${flagStr}]`,
        description: '8 bit kontrol TCP: CWR, ECE, URG, ACK, PSH, RST, SYN, FIN untuk manajemen koneksi.',
        byteStart: start + 13, byteEnd: start + 14, bitOffsetInLayer: 104, bitLength: 8
      }),
      mkField({
        id: 'tcp.window', name: 'Window Size', shortName: 'Window',
        value: windowSize, display: `${windowSize} bytes`,
        description: 'Ukuran buffer terima pengirim (Flow Control / Sliding Window).',
        byteStart: start + 14, byteEnd: start + 16, bitOffsetInLayer: 112, bitLength: 16
      }),
      mkField({
        id: 'tcp.checksum', name: 'Checksum', shortName: 'Checksum',
        value: checksum, display: checksumNote,
        description: 'Checksum 16-bit atas pseudo-header IP + header TCP + payload TCP.',
        byteStart: start + 16, byteEnd: start + 18, bitOffsetInLayer: 128, bitLength: 16,
        status: checksumStatus
      }),
      mkField({
        id: 'tcp.urg', name: 'Urgent Pointer', shortName: 'Urgent',
        value: urgentPtr, display: urgentPtr,
        description: 'Offset positif dari Sequence Number untuk data darurat jika flag URG=1.',
        byteStart: start + 18, byteEnd: start + 20, bitOffsetInLayer: 144, bitLength: 16
      })
    ];

    const optsDesc = [];
    let optCur = start + 20;
    while (optCur < actualHeaderEnd) {
      const kind = bytes[optCur];
      if (kind === 0) break;
      if (kind === 1) { optsDesc.push('NOP'); optCur++; continue; }
      if (optCur + 1 >= actualHeaderEnd) break;
      const len = Math.max(2, bytes[optCur + 1]);
      if (kind === 2 && len === 4 && optCur + 4 <= actualHeaderEnd) {
        optsDesc.push(`MSS=${u16BE(bytes, optCur + 2)}`);
      } else if (kind === 3 && len === 3 && optCur + 3 <= actualHeaderEnd) {
        optsDesc.push(`WS=${bytes[optCur + 2]}`);
      } else if (kind === 4) {
        optsDesc.push('SACK_PERM');
      } else if (kind === 8) {
        optsDesc.push('TS');
      } else {
        optsDesc.push(`Opt(${kind})`);
      }
      optCur += len;
    }

    if (actualHeaderEnd > start + 20) {
      fields.push(mkField({
        id: 'tcp.options', name: 'TCP Options', shortName: 'Options',
        value: optsDesc.join(', '),
        display: optsDesc.join(', ') || `${actualHeaderEnd - (start + 20)} bytes`,
        description: 'Opsi tambahan header TCP seperti Maximum Segment Size (MSS), Window Scale, dan Timestamps.',
        byteStart: start + 20, byteEnd: actualHeaderEnd,
        bitOffsetInLayer: 160, bitLength: (actualHeaderEnd - (start + 20)) * 8
      }));
    }

    const payloadLen = Math.max(0, end - actualHeaderEnd);
    const tcpSummary = `${srcPort} -> ${dstPort} [${flagStr}] Seq=${seq}${flags.ack ? ` Ack=${ack}` : ''} Win=${windowSize} Len=${payloadLen}${optsDesc.length ? ` (${optsDesc.join(' ')})` : ''}`;

    const layers = [{
      id: 'tcp',
      osiLayer: 4,
      osiName: 'Transport',
      name: `Transmission Control Protocol (TCP)`,
      summary: `Src Port: ${srcPort}, Dst Port: ${dstPort}, [${flagStr}], Seq: ${seq}, Len: ${payloadLen}`,
      byteStart: start,
      byteEnd: actualHeaderEnd,
      headerBitsSchema: 'tcp',
      fields
    }];

    let topProto = 'TCP';
    let topSummary = tcpSummary;

    if (payloadLen > 0) {
      const app = dissectAppPayload(bytes, actualHeaderEnd, end, srcPort, dstPort);
      if (app) {
        layers.push(app.layer);
        if (app.protocol) topProto = app.protocol;
        if (app.summary) topSummary = app.summary;
      }
    }

    return {
      layers,
      protocol: topProto,
      summary: topSummary,
      srcPort,
      dstPort,
      tcpFlags: flags,
      checksumStatus
    };
  }

  function dissectUDP(bytes, start, end, ipCtx) {
    if (end - start < 8) return null;
    const srcPort = u16BE(bytes, start);
    const dstPort = u16BE(bytes, start + 2);
    const udpLen = u16BE(bytes, start + 4);
    const checksum = u16BE(bytes, start + 6);
    const hdrEnd = start + 8;
    const payloadEnd = Math.min(end, start + Math.max(8, udpLen));

    let checksumStatus = 'normal';
    let checksumNote = toHex(checksum, 4);
    if (checksum === 0) {
      checksumNote = '0x0000 (Disabled / Optional in IPv4)';
    } else if (ipCtx && ipCtx.version === 4 && !ipCtx.isFragment) {
      const expected = computeIPv4PseudoChecksum(ipCtx.srcBytes, ipCtx.dstBytes, 17, bytes.subarray(start, payloadEnd), 6);
      if (checksum === expected) {
        checksumStatus = 'valid';
        checksumNote = `${toHex(checksum, 4)} [Valid]`;
      } else {
        checksumStatus = 'invalid';
        checksumNote = `${toHex(checksum, 4)} [Expected ${toHex(expected, 4)}]`;
      }
    }

    const payloadLen = Math.max(0, payloadEnd - hdrEnd);
    const fields = [
      mkField({
        id: 'udp.srcport', name: 'Source Port', shortName: 'Src Port',
        value: srcPort, display: `${srcPort}${WELL_KNOWN_PORTS[srcPort] ? ` (${WELL_KNOWN_PORTS[srcPort]})` : ''}`,
        description: 'Port UDP pengirim.', byteStart: start, byteEnd: start + 2, bitOffsetInLayer: 0, bitLength: 16
      }),
      mkField({
        id: 'udp.dstport', name: 'Destination Port', shortName: 'Dst Port',
        value: dstPort, display: `${dstPort}${WELL_KNOWN_PORTS[dstPort] ? ` (${WELL_KNOWN_PORTS[dstPort]})` : ''}`,
        description: 'Port UDP tujuan.', byteStart: start + 2, byteEnd: start + 4, bitOffsetInLayer: 16, bitLength: 16
      }),
      mkField({
        id: 'udp.length', name: 'Length', shortName: 'Length',
        value: udpLen, display: `${udpLen} bytes (8B header + ${Math.max(0, udpLen - 8)}B data)`,
        description: 'Panjang total datagram UDP (header 8 byte + payload).',
        byteStart: start + 4, byteEnd: start + 6, bitOffsetInLayer: 32, bitLength: 16
      }),
      mkField({
        id: 'udp.checksum', name: 'Checksum', shortName: 'Checksum',
        value: checksum, display: checksumNote,
        description: 'Checksum 16-bit verifikasi integritas header & payload UDP.',
        byteStart: start + 6, byteEnd: start + 8, bitOffsetInLayer: 48, bitLength: 16,
        status: checksumStatus
      })
    ];

    const layers = [{
      id: 'udp',
      osiLayer: 4,
      osiName: 'Transport',
      name: 'User Datagram Protocol (UDP)',
      summary: `Src Port: ${srcPort}, Dst Port: ${dstPort}, Length: ${udpLen}`,
      byteStart: start,
      byteEnd: hdrEnd,
      headerBitsSchema: 'udp',
      fields
    }];

    let topProto = 'UDP';
    let topSummary = `${srcPort} -> ${dstPort} Len=${payloadLen}`;

    if (payloadLen > 0) {
      const app = dissectAppPayload(bytes, hdrEnd, payloadEnd, srcPort, dstPort);
      if (app) {
        layers.push(app.layer);
        if (app.protocol) topProto = app.protocol;
        if (app.summary) topSummary = app.summary;
      }
    }

    return {
      layers,
      protocol: topProto,
      summary: topSummary,
      srcPort,
      dstPort,
      checksumStatus
    };
  }

  function dissectICMP(bytes, start, end) {
    if (end - start < 8) return null;
    const type = bytes[start];
    const code = bytes[start + 1];
    const checksum = u16BE(bytes, start + 2);
    const rest1 = u16BE(bytes, start + 4);
    const rest2 = u16BE(bytes, start + 6);
    const expected = computeICMPChecksum(bytes, start, end);
    const status = checksum === expected ? 'valid' : 'invalid';

    const typeNames = {
      0: 'Echo (ping) Reply',
      3: 'Destination Unreachable',
      5: 'Redirect',
      8: 'Echo (ping) Request',
      11: 'Time Exceeded (TTL=0)'
    };
    const typeLabel = typeNames[type] || `Type ${type}`;

    const fields = [
      mkField({
        id: 'icmp.type', name: 'Type', shortName: 'Type',
        value: type, display: `${type} (${typeLabel})`,
        description: 'Tipe pesan kontrol/diagnostik ICMP.',
        byteStart: start, byteEnd: start + 1, bitOffsetInLayer: 0, bitLength: 8
      }),
      mkField({
        id: 'icmp.code', name: 'Code', shortName: 'Code',
        value: code, display: code,
        description: 'Sub-kode detail untuk tipe pesan ICMP tertentu.',
        byteStart: start + 1, byteEnd: start + 2, bitOffsetInLayer: 8, bitLength: 8
      }),
      mkField({
        id: 'icmp.checksum', name: 'Checksum', shortName: 'Checksum',
        value: checksum,
        display: `${toHex(checksum, 4)} [${status === 'valid' ? 'Valid' : `Expected ${toHex(expected, 4)}`}]`,
        description: 'Checksum RFC 1071 seluruh pesan ICMP.',
        byteStart: start + 2, byteEnd: start + 4, bitOffsetInLayer: 16, bitLength: 16,
        status
      }),
      mkField({
        id: 'icmp.ident', name: (type === 0 || type === 8) ? 'Identifier' : 'Unused / Next-Hop MTU',
        shortName: 'Ident',
        value: rest1, display: `${rest1} (${toHex(rest1, 4)})`,
        description: 'ID proses pengirim ping untuk mencocokkan request dan reply.',
        byteStart: start + 4, byteEnd: start + 6, bitOffsetInLayer: 32, bitLength: 16
      }),
      mkField({
        id: 'icmp.seq', name: (type === 0 || type === 8) ? 'Sequence Number' : 'Reserved',
        shortName: 'Seq',
        value: rest2, display: `${rest2} (${toHex(rest2, 4)})`,
        description: 'Nomor urut paket ping.',
        byteStart: start + 6, byteEnd: start + 8, bitOffsetInLayer: 48, bitLength: 16
      })
    ];

    if (end > start + 8) {
      fields.push(mkField({
        id: 'icmp.data', name: 'ICMP Data / Embedded Header', shortName: 'Data',
        value: asciiPreview(bytes, start + 8, end),
        display: `${end - (start + 8)} bytes — "${asciiPreview(bytes, start + 8, end).slice(0, 48)}"`,
        description: 'Data payload ICMP (atau potongan header IP asli pada Time Exceeded).',
        byteStart: start + 8, byteEnd: end,
        bitOffsetInLayer: 64, bitLength: (end - (start + 8)) * 8
      }));
    }

    const summary = (type === 0 || type === 8)
      ? `${typeLabel} id=${toHex(rest1, 4)}, seq=${rest2}`
      : `${typeLabel} (code=${code})`;

    return {
      protocol: 'ICMP',
      layer: {
        id: 'icmp',
        osiLayer: 3,
        osiName: 'Network (Control)',
        name: 'Internet Control Message Protocol (ICMP)',
        summary,
        byteStart: start,
        byteEnd: end,
        headerBitsSchema: 'icmp',
        fields
      },
      summary,
      checksumStatus: status
    };
  }

  function dissectIPv4(bytes, start, end) {
    if (end - start < 20) return null;
    const verIhl = bytes[start];
    const version = (verIhl >>> 4) & 0x0f;
    const ihl = verIhl & 0x0f;
    const headerLen = Math.max(20, ihl * 4);
    const hdrEnd = Math.min(end, start + headerLen);
    const tos = bytes[start + 1];
    const dscp = (tos >>> 2) & 0x3f;
    const ecn = tos & 0x03;
    const totalLen = u16BE(bytes, start + 2);
    const ipEnd = Math.min(end, start + Math.max(headerLen, totalLen));
    const ident = u16BE(bytes, start + 4);
    const flagsFrag = u16BE(bytes, start + 6);
    const flags = (flagsFrag >>> 13) & 0x07;
    const df = (flags >> 1) & 1;
    const mf = flags & 1;
    const fragOffset = (flagsFrag & 0x1fff) * 8;
    const ttl = bytes[start + 8];
    const proto = bytes[start + 9];
    const protoName = IP_PROTOCOLS[proto] || `Proto ${proto}`;
    const checksum = u16BE(bytes, start + 10);
    const expectedChecksum = computeIPv4Checksum(bytes, start, headerLen);
    const csStatus = checksum === expectedChecksum ? 'valid' : 'invalid';
    const srcBytes = bytes.subarray(start + 12, start + 16);
    const dstBytes = bytes.subarray(start + 16, start + 20);
    const srcIp = formatIPv4(bytes, start + 12);
    const dstIp = formatIPv4(bytes, start + 16);

    const fields = [
      mkField({
        id: 'ip.version', name: 'Version', shortName: 'Ver',
        value: version, display: `${version} (IPv4)`,
        description: 'Versi protokol IP (nilai 4 untuk IPv4).',
        byteStart: start, byteEnd: start + 1, bitOffsetInLayer: 0, bitLength: 4
      }),
      mkField({
        id: 'ip.ihl', name: 'Internet Header Length (IHL)', shortName: 'IHL',
        value: ihl, display: `${ihl} (${headerLen} bytes)`,
        description: 'Panjang header IPv4 dalam kelipatan 32-bit word (standar 5 = 20 byte).',
        byteStart: start, byteEnd: start + 1, bitOffsetInLayer: 4, bitLength: 4
      }),
      mkField({
        id: 'ip.dscp', name: 'DSCP / ECN (ToS)', shortName: 'DSCP/ECN',
        value: tos, display: `DSCP=${dscp}, ECN=${ecn} (${toHex(tos, 2)})`,
        description: 'Differentiated Services Code Point (QoS priority) dan Explicit Congestion Notification.',
        byteStart: start + 1, byteEnd: start + 2, bitOffsetInLayer: 8, bitLength: 8
      }),
      mkField({
        id: 'ip.totlen', name: 'Total Length', shortName: 'Total Len',
        value: totalLen, display: `${totalLen} bytes`,
        description: 'Ukuran total paket IPv4 (header + payload), maks 65535 byte.',
        byteStart: start + 2, byteEnd: start + 4, bitOffsetInLayer: 16, bitLength: 16
      }),
      mkField({
        id: 'ip.id', name: 'Identification', shortName: 'ID',
        value: ident, display: `${toHex(ident, 4)} (${ident})`,
        description: 'ID unik datagram untuk menyusun ulang jika terjadi fragmentasi.',
        byteStart: start + 4, byteEnd: start + 6, bitOffsetInLayer: 32, bitLength: 16
      }),
      mkField({
        id: 'ip.flags', name: 'Flags', shortName: 'Flags',
        value: flags, display: `${toBin(flags, 3)} (DF=${df}, MF=${mf})`,
        description: 'Bit kontrol fragmentasi: DF (Don\'t Fragment) dan MF (More Fragments).',
        byteStart: start + 6, byteEnd: start + 7, bitOffsetInLayer: 48, bitLength: 3
      }),
      mkField({
        id: 'ip.fragoff', name: 'Fragment Offset', shortName: 'Frag Off',
        value: fragOffset, display: `${fragOffset} bytes (units=${flagsFrag & 0x1fff})`,
        description: 'Posisi fragmen ini dalam datagram asli (kelipatan 8 byte).',
        byteStart: start + 6, byteEnd: start + 8, bitOffsetInLayer: 51, bitLength: 13
      }),
      mkField({
        id: 'ip.ttl', name: 'Time To Live (TTL)', shortName: 'TTL',
        value: ttl, display: `${ttl} hops`,
        description: 'Batas hop router; dikurangi 1 setiap router. Jika 0, paket dibuang & dikirim ICMP Time Exceeded.',
        byteStart: start + 8, byteEnd: start + 9, bitOffsetInLayer: 64, bitLength: 8,
        status: ttl <= 2 ? 'warn' : 'normal'
      }),
      mkField({
        id: 'ip.proto', name: 'Protocol', shortName: 'Proto',
        value: proto, display: `${protoName} (${proto})`,
        description: 'Protokol Layer 4/kontrol yang dibungkus (1=ICMP, 6=TCP, 17=UDP).',
        byteStart: start + 9, byteEnd: start + 10, bitOffsetInLayer: 72, bitLength: 8
      }),
      mkField({
        id: 'ip.checksum', name: 'Header Checksum', shortName: 'Checksum',
        value: checksum,
        display: `${toHex(checksum, 4)} [${csStatus === 'valid' ? 'Valid' : `Expected ${toHex(expectedChecksum, 4)}`}]`,
        description: 'Checksum 16-bit hanya untuk header IPv4. Dihitung ulang setiap router karena TTL berubah.',
        byteStart: start + 10, byteEnd: start + 12, bitOffsetInLayer: 80, bitLength: 16,
        status: csStatus
      }),
      mkField({
        id: 'ip.src', name: 'Source Address', shortName: 'Source IP',
        value: srcIp, display: srcIp,
        description: 'Alamat IPv4 pengirim paket.',
        byteStart: start + 12, byteEnd: start + 16, bitOffsetInLayer: 96, bitLength: 32
      }),
      mkField({
        id: 'ip.dst', name: 'Destination Address', shortName: 'Dest IP',
        value: dstIp, display: dstIp,
        description: 'Alamat IPv4 tujuan akhir paket.',
        byteStart: start + 16, byteEnd: start + 20, bitOffsetInLayer: 128, bitLength: 32
      })
    ];

    const layers = [{
      id: 'ipv4',
      osiLayer: 3,
      osiName: 'Network',
      name: 'Internet Protocol Version 4 (IPv4)',
      summary: `Src: ${srcIp}, Dst: ${dstIp}, TTL: ${ttl}, Proto: ${protoName}, Len: ${totalLen}`,
      byteStart: start,
      byteEnd: hdrEnd,
      headerBitsSchema: 'ipv4',
      fields
    }];

    const isFragment = fragOffset > 0 || mf === 1;
    let topProto = protoName;
    let topSummary = `IPv4 ${srcIp} -> ${dstIp} (${protoName}, TTL=${ttl}, Len=${totalLen})`;
    let srcPort = null;
    let dstPort = null;
    let tcpFlags = null;
    let csOverall = csStatus;

    if (fragOffset > 0) {
      topSummary = `Fragmented IPv4 (${protoName}) ID=${toHex(ident, 4)} Offset=${fragOffset}${mf ? ' [MF]' : ' [Last]'}`;
      layers.push({
        id: 'payload',
        osiLayer: 4,
        osiName: 'Fragment Payload',
        name: `IPv4 Fragment Data (Offset ${fragOffset})`,
        summary: topSummary,
        byteStart: hdrEnd,
        byteEnd: ipEnd,
        headerBitsSchema: null,
        fields: [mkField({
          id: 'ip.fragdata', name: 'Fragment Payload', shortName: 'Frag Data',
          value: `${ipEnd - hdrEnd} bytes`,
          display: `${ipEnd - hdrEnd} bytes (lanjutan datagram ID=${toHex(ident, 4)})`,
          description: 'Fragmen lanjutan tidak membawa header TCP/UDP lagi; disusun ulang di host tujuan.',
          byteStart: hdrEnd, byteEnd: ipEnd, bitOffsetInLayer: 0, bitLength: (ipEnd - hdrEnd) * 8
        })]
      });
    } else if (hdrEnd < ipEnd) {
      const ipCtx = { version: 4, srcBytes, dstBytes, isFragment };
      if (proto === 6) {
        const res = dissectTCP(bytes, hdrEnd, ipEnd, ipCtx);
        if (res) {
          layers.push(...res.layers);
          topProto = res.protocol;
          topSummary = res.summary + (mf ? ` [IPv4 Fragment MF=1, ID=${toHex(ident, 4)}]` : '');
          srcPort = res.srcPort;
          dstPort = res.dstPort;
          tcpFlags = res.tcpFlags;
          if (res.checksumStatus === 'invalid') csOverall = 'invalid';
        }
      } else if (proto === 17) {
        const res = dissectUDP(bytes, hdrEnd, ipEnd, ipCtx);
        if (res) {
          layers.push(...res.layers);
          topProto = res.protocol;
          topSummary = res.summary + (mf ? ` [IPv4 Fragment MF=1, ID=${toHex(ident, 4)}]` : '');
          srcPort = res.srcPort;
          dstPort = res.dstPort;
          if (res.checksumStatus === 'invalid') csOverall = 'invalid';
        }
      } else if (proto === 1) {
        const res = dissectICMP(bytes, hdrEnd, ipEnd);
        if (res) {
          layers.push(res.layer);
          topProto = res.protocol;
          topSummary = res.summary;
          if (res.checksumStatus === 'invalid') csOverall = 'invalid';
        }
      }
    }

    return {
      layers,
      srcIp,
      dstIp,
      srcPort,
      dstPort,
      ttl,
      tcpFlags,
      protocol: topProto,
      summary: topSummary,
      checksumStatus: csOverall
    };
  }

  function dissectIPv6(bytes, start, end) {
    if (end - start < 40) return null;
    const vtcfl = u32BE(bytes, start);
    const version = (vtcfl >>> 28) & 0x0f;
    const tc = (vtcfl >>> 20) & 0xff;
    const fl = vtcfl & 0xfffff;
    const payloadLen = u16BE(bytes, start + 4);
    const nextHdr = bytes[start + 6];
    const hopLimit = bytes[start + 7];
    const srcIp = formatIPv6(bytes, start + 8);
    const dstIp = formatIPv6(bytes, start + 24);
    const hdrEnd = start + 40;
    const ipEnd = Math.min(end, hdrEnd + payloadLen);
    const nextName = IP_PROTOCOLS[nextHdr] || `Proto ${nextHdr}`;

    const fields = [
      mkField({
        id: 'ipv6.ver', name: 'Version', shortName: 'Ver',
        value: version, display: `${version} (IPv6)`,
        description: 'Versi IP (6).', byteStart: start, byteEnd: start + 1, bitOffsetInLayer: 0, bitLength: 4
      }),
      mkField({
        id: 'ipv6.tc', name: 'Traffic Class', shortName: 'TC',
        value: tc, display: toHex(tc, 2),
        description: 'Prioritas QoS/ECN IPv6.', byteStart: start, byteEnd: start + 2, bitOffsetInLayer: 4, bitLength: 8
      }),
      mkField({
        id: 'ipv6.fl', name: 'Flow Label', shortName: 'Flow Label',
        value: fl, display: toHex(fl, 5),
        description: 'Label aliran 20-bit untuk identifikasi flow QoS.', byteStart: start + 1, byteEnd: start + 4, bitOffsetInLayer: 12, bitLength: 20
      }),
      mkField({
        id: 'ipv6.plen', name: 'Payload Length', shortName: 'Payload Len',
        value: payloadLen, display: `${payloadLen} bytes`,
        description: 'Panjang payload setelah header 40-byte IPv6.', byteStart: start + 4, byteEnd: start + 6, bitOffsetInLayer: 32, bitLength: 16
      }),
      mkField({
        id: 'ipv6.next', name: 'Next Header', shortName: 'Next Hdr',
        value: nextHdr, display: `${nextName} (${nextHdr})`,
        description: 'Protokol header berikutnya (TCP=6, UDP=17, ICMPv6=58).', byteStart: start + 6, byteEnd: start + 7, bitOffsetInLayer: 48, bitLength: 8
      }),
      mkField({
        id: 'ipv6.hop', name: 'Hop Limit', shortName: 'Hop Limit',
        value: hopLimit, display: `${hopLimit} hops`,
        description: 'Setara dengan TTL pada IPv4.', byteStart: start + 7, byteEnd: start + 8, bitOffsetInLayer: 56, bitLength: 8
      }),
      mkField({
        id: 'ipv6.src', name: 'Source Address', shortName: 'Source IPv6',
        value: srcIp, display: srcIp,
        description: 'Alamat IPv6 pengirim 128-bit.', byteStart: start + 8, byteEnd: start + 24, bitOffsetInLayer: 64, bitLength: 128
      }),
      mkField({
        id: 'ipv6.dst', name: 'Destination Address', shortName: 'Dest IPv6',
        value: dstIp, display: dstIp,
        description: 'Alamat IPv6 tujuan 128-bit.', byteStart: start + 24, byteEnd: start + 40, bitOffsetInLayer: 192, bitLength: 128
      })
    ];

    const layers = [{
      id: 'ipv6',
      osiLayer: 3,
      osiName: 'Network',
      name: 'Internet Protocol Version 6 (IPv6)',
      summary: `Src: ${srcIp}, Dst: ${dstIp}, Hop Limit: ${hopLimit}, Next: ${nextName}`,
      byteStart: start,
      byteEnd: hdrEnd,
      headerBitsSchema: null,
      fields
    }];

    let topProto = nextName;
    let topSummary = `IPv6 ${srcIp} -> ${dstIp} (${nextName})`;
    let srcPort = null;
    let dstPort = null;
    let tcpFlags = null;

    if (hdrEnd < ipEnd) {
      if (nextHdr === 6) {
        const res = dissectTCP(bytes, hdrEnd, ipEnd, { version: 6 });
        if (res) {
          layers.push(...res.layers);
          topProto = res.protocol;
          topSummary = res.summary;
          srcPort = res.srcPort;
          dstPort = res.dstPort;
          tcpFlags = res.tcpFlags;
        }
      } else if (nextHdr === 17) {
        const res = dissectUDP(bytes, hdrEnd, ipEnd, { version: 6 });
        if (res) {
          layers.push(...res.layers);
          topProto = res.protocol;
          topSummary = res.summary;
          srcPort = res.srcPort;
          dstPort = res.dstPort;
        }
      } else if (nextHdr === 58) {
        topProto = 'ICMPv6';
        const icmpType = bytes[hdrEnd];
        const icmpV6Names = { 128: 'Echo Request', 129: 'Echo Reply', 133: 'Router Solicitation', 134: 'Router Advertisement', 135: 'Neighbor Solicitation', 136: 'Neighbor Advertisement' };
        topSummary = icmpV6Names[icmpType] || `ICMPv6 Type ${icmpType}`;
        layers.push({
          id: 'icmpv6',
          osiLayer: 3,
          osiName: 'Network (Control)',
          name: 'Internet Control Message Protocol v6 (ICMPv6)',
          summary: topSummary,
          byteStart: hdrEnd,
          byteEnd: ipEnd,
          headerBitsSchema: null,
          fields: [mkField({
            id: 'icmpv6.type', name: 'Type', shortName: 'Type',
            value: icmpType, display: `${icmpType} (${topSummary})`,
            description: 'Tipe pesan ICMPv6.', byteStart: hdrEnd, byteEnd: hdrEnd + 1, bitOffsetInLayer: 0, bitLength: 8
          })]
        });
      }
    }

    return {
      layers,
      srcIp,
      dstIp,
      srcPort,
      dstPort,
      ttl: hopLimit,
      tcpFlags,
      protocol: topProto,
      summary: topSummary,
      checksumStatus: 'valid'
    };
  }

  function dissectARP(bytes, start, end) {
    if (end - start < 28) return null;
    const htype = u16BE(bytes, start);
    const ptype = u16BE(bytes, start + 2);
    const hlen = bytes[start + 4];
    const plen = bytes[start + 5];
    const op = u16BE(bytes, start + 6);
    const sha = formatMAC(bytes, start + 8);
    const spa = formatIPv4(bytes, start + 14);
    const tha = formatMAC(bytes, start + 18);
    const tpa = formatIPv4(bytes, start + 24);

    const opText = op === 1 ? 'Request (Who-has)' : op === 2 ? 'Reply (Is-at)' : `Op ${op}`;
    const summary = op === 1
      ? `Who has ${tpa}? Tell ${spa}`
      : `${spa} is at ${sha}`;

    const fields = [
      mkField({
        id: 'arp.htype', name: 'Hardware Type', shortName: 'HTYPE',
        value: htype, display: `${htype} (${htype === 1 ? 'Ethernet' : 'Other'})`,
        description: 'Tipe media hardware (1 = Ethernet).', byteStart: start, byteEnd: start + 2, bitOffsetInLayer: 0, bitLength: 16
      }),
      mkField({
        id: 'arp.ptype', name: 'Protocol Type', shortName: 'PTYPE',
        value: ptype, display: `${toHex(ptype, 4)} (${ETHERTYPES[ptype] || 'Unknown'})`,
        description: 'Tipe alamat protokol jaringan (0x0800 = IPv4).', byteStart: start + 2, byteEnd: start + 4, bitOffsetInLayer: 16, bitLength: 16
      }),
      mkField({
        id: 'arp.hlen', name: 'Hardware Size', shortName: 'HLEN',
        value: hlen, display: `${hlen} bytes`,
        description: 'Panjang alamat MAC (6 byte).', byteStart: start + 4, byteEnd: start + 5, bitOffsetInLayer: 32, bitLength: 8
      }),
      mkField({
        id: 'arp.plen', name: 'Protocol Size', shortName: 'PLEN',
        value: plen, display: `${plen} bytes`,
        description: 'Panjang alamat IP (4 byte).', byteStart: start + 5, byteEnd: start + 6, bitOffsetInLayer: 40, bitLength: 8
      }),
      mkField({
        id: 'arp.op', name: 'Opcode', shortName: 'Opcode',
        value: op, display: `${op} (${opText})`,
        description: 'Operasi ARP: 1=Request (broadcast tanya MAC), 2=Reply (unicast balas MAC).',
        byteStart: start + 6, byteEnd: start + 8, bitOffsetInLayer: 48, bitLength: 16
      }),
      mkField({
        id: 'arp.sha', name: 'Sender MAC Address', shortName: 'Sender MAC',
        value: sha, display: sha,
        description: 'Alamat MAC pengirim pesan ARP.', byteStart: start + 8, byteEnd: start + 14, bitOffsetInLayer: 64, bitLength: 48
      }),
      mkField({
        id: 'arp.spa', name: 'Sender IP Address', shortName: 'Sender IP',
        value: spa, display: spa,
        description: 'Alamat IP pengirim pesan ARP.', byteStart: start + 14, byteEnd: start + 18, bitOffsetInLayer: 112, bitLength: 32
      }),
      mkField({
        id: 'arp.tha', name: 'Target MAC Address', shortName: 'Target MAC',
        value: tha, display: tha,
        description: 'Alamat MAC target (00:00:00:00:00:00 saat Request awal).', byteStart: start + 18, byteEnd: start + 24, bitOffsetInLayer: 144, bitLength: 48
      }),
      mkField({
        id: 'arp.tpa', name: 'Target IP Address', shortName: 'Target IP',
        value: tpa, display: tpa,
        description: 'Alamat IP target yang dicari alamat MAC-nya.', byteStart: start + 24, byteEnd: start + 28, bitOffsetInLayer: 192, bitLength: 32
      })
    ];

    return {
      protocol: 'ARP',
      srcIp: spa,
      dstIp: tpa,
      summary,
      layer: {
        id: 'arp',
        osiLayer: 2,
        osiName: 'Data Link / ARP',
        name: `Address Resolution Protocol (${opText})`,
        summary,
        byteStart: start,
        byteEnd: Math.min(end, start + 28),
        headerBitsSchema: 'arp',
        fields
      }
    };
  }

  /* Entry point utama diseksi 1 frame biner sesuai linkType Data Link (Ethernet, Loopback, SLL, Raw IP) */
  function dissectFrame(bytesInput, options) {
    const opts = options || {};
    const bytes = bytesInput instanceof Uint8Array ? bytesInput : new Uint8Array(bytesInput);
    const len = bytes.length;
    const linkType = opts.linkType !== undefined ? opts.linkType : 1;

    const layers = [];
    let srcMac = null;
    let dstMac = null;
    let srcIp = null;
    let dstIp = null;
    let srcPort = null;
    let dstPort = null;
    let ttl = null;
    let tcpFlags = null;
    let protocol = 'RAW';
    let summary = `Frame (${len} bytes)`;
    let checksumStatus = 'valid';

    let l3Offset = 0;
    let etherType = null;

    if (linkType === 1 && len >= 14) {
      dstMac = formatMAC(bytes, 0);
      srcMac = formatMAC(bytes, 6);
      etherType = u16BE(bytes, 12);
      l3Offset = 14;

      const isBroadcast = dstMac === 'ff:ff:ff:ff:ff:ff';
      const ethFields = [
        mkField({
          id: 'eth.dst', name: 'Destination MAC', shortName: 'Dst MAC',
          value: dstMac, display: isBroadcast ? `${dstMac} (Broadcast)` : dstMac,
          description: 'Alamat MAC fisik tujuan pada segmen LAN lokal (diperbarui di setiap hop router).',
          byteStart: 0, byteEnd: 6, bitOffsetInLayer: 0, bitLength: 48
        }),
        mkField({
          id: 'eth.src', name: 'Source MAC', shortName: 'Src MAC',
          value: srcMac, display: srcMac,
          description: 'Alamat MAC fisik pengirim pada segmen LAN saat ini.',
          byteStart: 6, byteEnd: 12, bitOffsetInLayer: 48, bitLength: 48
        }),
        mkField({
          id: 'eth.type', name: 'EtherType', shortName: 'Type',
          value: etherType, display: `${toHex(etherType, 4)} (${ETHERTYPES[etherType] || 'Unknown'})`,
          description: 'Menentukan protokol layer di atasnya (0x0800=IPv4, 0x0806=ARP, 0x86DD=IPv6).',
          byteStart: 12, byteEnd: 14, bitOffsetInLayer: 96, bitLength: 16
        })
      ];

      if (etherType === 0x8100 && len >= 18) {
        const tci = u16BE(bytes, 14);
        const vid = tci & 0x0fff;
        etherType = u16BE(bytes, 16);
        l3Offset = 18;
        ethFields.push(mkField({
          id: 'eth.vlan', name: '802.1Q VLAN Tag', shortName: `VLAN ${vid}`,
          value: vid, display: `VID=${vid}, Inner=${toHex(etherType, 4)}`,
          description: 'Tag IEEE 802.1Q VLAN trunking.',
          byteStart: 14, byteEnd: 18, bitOffsetInLayer: 112, bitLength: 32
        }));
      }

      layers.push({
        id: 'eth',
        osiLayer: 2,
        osiName: 'Data Link',
        name: 'Ethernet II Frame Header',
        summary: `Src: ${srcMac}, Dst: ${dstMac}, Type: ${ETHERTYPES[etherType] || toHex(etherType, 4)}`,
        byteStart: 0,
        byteEnd: l3Offset,
        headerBitsSchema: 'ethernet',
        fields: ethFields
      });
    } else if ((linkType === 0 || linkType === 108) && len >= 5) {
      const ipVer = (bytes[4] >>> 4) & 0x0f;
      etherType = ipVer === 6 ? 0x86dd : 0x0800;
      l3Offset = 4;
      layers.push({
        id: 'eth', osiLayer: 2, osiName: 'Data Link',
        name: 'BSD/Loopback Null Encapsulation',
        summary: `Family: ${etherType === 0x0800 ? 'IPv4' : 'IPv6'}`,
        byteStart: 0, byteEnd: 4, headerBitsSchema: null,
        fields: [mkField({
          id: 'null.af', name: 'Address Family', shortName: 'Family',
          value: etherType, display: etherType === 0x0800 ? 'IPv4 (2)' : 'IPv6',
          description: 'Loopback pseudo-header.', byteStart: 0, byteEnd: 4, bitOffsetInLayer: 0, bitLength: 32
        })]
      });
    } else if (linkType === 113 && len >= 16) {
      etherType = u16BE(bytes, 14);
      l3Offset = 16;
      layers.push({
        id: 'eth', osiLayer: 2, osiName: 'Data Link',
        name: 'Linux Cooked Capture (SLL)',
        summary: `Proto: ${ETHERTYPES[etherType] || toHex(etherType, 4)}`,
        byteStart: 0, byteEnd: 16, headerBitsSchema: null,
        fields: [mkField({
          id: 'sll.proto', name: 'Protocol', shortName: 'Proto',
          value: etherType, display: `${toHex(etherType, 4)} (${ETHERTYPES[etherType] || 'Other'})`,
          description: 'Linux SLL pseudo-header.', byteStart: 14, byteEnd: 16, bitOffsetInLayer: 112, bitLength: 16
        })]
      });
    } else if (linkType === 276 && len >= 20) {
      etherType = u16BE(bytes, 0);
      l3Offset = 20;
      layers.push({
        id: 'eth', osiLayer: 2, osiName: 'Data Link',
        name: 'Linux Cooked Capture v2 (SLL2)',
        summary: `Proto: ${ETHERTYPES[etherType] || toHex(etherType, 4)}`,
        byteStart: 0, byteEnd: 20, headerBitsSchema: null,
        fields: [mkField({
          id: 'sll2.proto', name: 'Protocol Type', shortName: 'Proto',
          value: etherType, display: `${toHex(etherType, 4)} (${ETHERTYPES[etherType] || 'Other'})`,
          description: 'Linux SLL2 pseudo-header.', byteStart: 0, byteEnd: 2, bitOffsetInLayer: 0, bitLength: 16
        })]
      });
    } else if (linkType === 101 && len >= 1) {
      const ver = (bytes[0] >>> 4) & 0x0f;
      etherType = ver === 6 ? 0x86dd : 0x0800;
      l3Offset = 0;
    }

    if (etherType === 0x0800) {
      const ip4 = dissectIPv4(bytes, l3Offset, len);
      if (ip4) {
        layers.push(...ip4.layers);
        srcIp = ip4.srcIp;
        dstIp = ip4.dstIp;
        srcPort = ip4.srcPort;
        dstPort = ip4.dstPort;
        ttl = ip4.ttl;
        tcpFlags = ip4.tcpFlags;
        protocol = ip4.protocol;
        summary = ip4.summary;
        checksumStatus = ip4.checksumStatus;
      }
    } else if (etherType === 0x86dd) {
      const ip6 = dissectIPv6(bytes, l3Offset, len);
      if (ip6) {
        layers.push(...ip6.layers);
        srcIp = ip6.srcIp;
        dstIp = ip6.dstIp;
        srcPort = ip6.srcPort;
        dstPort = ip6.dstPort;
        ttl = ip6.ttl;
        tcpFlags = ip6.tcpFlags;
        protocol = ip6.protocol;
        summary = ip6.summary;
      }
    } else if (etherType === 0x0806) {
      const arp = dissectARP(bytes, l3Offset, len);
      if (arp) {
        layers.push(arp.layer);
        srcIp = arp.srcIp;
        dstIp = arp.dstIp;
        protocol = arp.protocol;
        summary = arp.summary;
      }
    } else if (etherType !== null) {
      protocol = ETHERTYPES[etherType] || toHex(etherType, 4);
      summary = `${protocol} Frame (${len} bytes)`;
    }

    const byteLayerMap = new Uint8Array(len);
    for (const layer of layers) {
      const s = Math.max(0, layer.byteStart);
      const e = Math.min(len, layer.byteEnd);
      for (let i = s; i < e; i++) {
        byteLayerMap[i] = layer.osiLayer;
      }
    }

    return {
      number: opts.number || 1,
      timestamp: opts.timestamp || 0,
      timeDelta: opts.timeDelta || 0,
      length: opts.origLen || len,
      capLength: len,
      linkType,
      bytes,
      srcMac: srcMac || '-',
      dstMac: dstMac || '-',
      srcIp: srcIp || srcMac || 'Unknown',
      dstIp: dstIp || dstMac || 'Unknown',
      srcPort,
      dstPort,
      ttl,
      tcpFlags,
      protocol,
      summary,
      checksumStatus,
      layers,
      byteLayerMap,
      meta: opts.meta || null
    };
  }

  // --- Pembangun Frame Paket Biner (Sintesis Header L2-L7 + Opsi Fragmentasi MTU) ---

  function buildDnsPayload(spec) {
    const txId = spec.txId !== undefined ? spec.txId : 0x4a2f;
    const isResp = !!spec.isResponse;
    const qname = encodeDnsName(spec.domain || 'example.com');
    const qtype = spec.qtype || 1;
    const flags = isResp ? 0x8180 : 0x0100;
    const anCount = isResp ? 1 : 0;
    const ansLen = isResp ? (12 + 4) : 0; // compressed pointer 0xc00c + type/class/ttl/rdlen + 4B IP
    const total = 12 + qname.length + 4 + ansLen;
    const buf = new Uint8Array(total);
    writeU16BE(buf, 0, txId);
    writeU16BE(buf, 2, flags);
    writeU16BE(buf, 4, 1);
    writeU16BE(buf, 6, anCount);
    buf.set(qname, 12);
    const qEnd = 12 + qname.length;
    writeU16BE(buf, qEnd, qtype);
    writeU16BE(buf, qEnd + 2, 1); // IN
    if (isResp) {
      const a = qEnd + 4;
      writeU16BE(buf, a, 0xc00c); // pointer to question QNAME
      writeU16BE(buf, a + 2, 1);  // A
      writeU16BE(buf, a + 4, 1);  // IN
      writeU32BE(buf, a + 6, 300);
      writeU16BE(buf, a + 10, 4);
      buf.set(parseIPv4(spec.answerIp || '203.0.113.50'), a + 12);
    }
    return buf;
  }

  function buildPacket(spec) {
    const s = spec || {};
    const srcMacBytes = parseMAC(s.srcMac || '00:1a:2b:3c:4d:01');
    const dstMacBytes = parseMAC(s.dstMac || '00:1a:2b:3c:4d:ff');

    if ((s.protocol || '').toUpperCase() === 'ARP') {
      const frame = new Uint8Array(14 + 28);
      frame.set(dstMacBytes, 0);
      frame.set(srcMacBytes, 6);
      writeU16BE(frame, 12, 0x0806);
      writeU16BE(frame, 14, 1);
      writeU16BE(frame, 16, 0x0800);
      frame[18] = 6;
      frame[19] = 4;
      writeU16BE(frame, 20, s.arpOp || 1);
      frame.set(srcMacBytes, 22);
      frame.set(parseIPv4(s.srcIp || '192.168.1.10'), 28);
      frame.set(parseMAC(s.targetMac || (s.arpOp === 2 ? s.dstMac : '00:00:00:00:00:00')), 32);
      frame.set(parseIPv4(s.dstIp || '192.168.1.1'), 38);
      return frame;
    }

    const srcIpBytes = parseIPv4(s.srcIp || '192.168.1.10');
    const dstIpBytes = parseIPv4(s.dstIp || '203.0.113.50');
    const protoUpper = (s.protocol || 'TCP').toUpperCase();

    let appPayload = new Uint8Array(0);
    if (s.rawPayloadBytes) {
      appPayload = s.rawPayloadBytes;
    } else if (protoUpper === 'DNS') {
      appPayload = buildDnsPayload(s.dns || { domain: s.domain || 'api.netpulse.local', isResponse: s.isDnsResponse, answerIp: s.answerIp });
    } else if (protoUpper === 'HTTP') {
      const text = s.httpText || 'GET /api/status HTTP/1.1\r\nHost: server.netpulse.local\r\nUser-Agent: NetPulse/1.0\r\nAccept: application/json\r\n\r\n';
      appPayload = new TextEncoder().encode(text);
    } else if (s.payloadText) {
      appPayload = new TextEncoder().encode(s.payloadText);
    }

    let l4Proto = 6;
    let l4Bytes = new Uint8Array(0);

    if (protoUpper === 'ICMP') {
      l4Proto = 1;
      const icmpData = s.payloadText ? new TextEncoder().encode(s.payloadText) : new TextEncoder().encode('NetPulsePingPayload0123456789');
      l4Bytes = new Uint8Array(8 + icmpData.length);
      l4Bytes[0] = s.icmpType !== undefined ? s.icmpType : 8;
      l4Bytes[1] = s.icmpCode !== undefined ? s.icmpCode : 0;
      writeU16BE(l4Bytes, 4, s.icmpId !== undefined ? s.icmpId : 0x1042);
      writeU16BE(l4Bytes, 6, s.icmpSeq !== undefined ? s.icmpSeq : 1);
      l4Bytes.set(icmpData, 8);
      writeU16BE(l4Bytes, 2, computeICMPChecksum(l4Bytes, 0, l4Bytes.length));
    } else if (protoUpper === 'UDP' || protoUpper === 'DNS') {
      l4Proto = 17;
      l4Bytes = new Uint8Array(8 + appPayload.length);
      writeU16BE(l4Bytes, 0, s.srcPort !== undefined ? s.srcPort : 51420);
      writeU16BE(l4Bytes, 2, s.dstPort !== undefined ? s.dstPort : (protoUpper === 'DNS' ? 53 : 9000));
      writeU16BE(l4Bytes, 4, l4Bytes.length);
      l4Bytes.set(appPayload, 8);
      writeU16BE(l4Bytes, 6, computeIPv4PseudoChecksum(srcIpBytes, dstIpBytes, 17, l4Bytes, 6));
    } else {
      l4Proto = 6;
      const includeMss = s.includeMss !== undefined ? s.includeMss : !!(s.tcpFlags && s.tcpFlags.syn);
      const tcpHdrLen = includeMss ? 24 : 20;
      l4Bytes = new Uint8Array(tcpHdrLen + appPayload.length);
      writeU16BE(l4Bytes, 0, s.srcPort !== undefined ? s.srcPort : 54321);
      writeU16BE(l4Bytes, 2, s.dstPort !== undefined ? s.dstPort : (protoUpper === 'HTTP' ? 80 : 443));
      writeU32BE(l4Bytes, 4, s.seq !== undefined ? s.seq : 1000);
      writeU32BE(l4Bytes, 8, s.ack !== undefined ? s.ack : 0);
      l4Bytes[12] = ((tcpHdrLen / 4) << 4) & 0xf0;
      const f = s.tcpFlags || { syn: true };
      let fb = 0;
      if (f.cwr) fb |= 0x80;
      if (f.ece) fb |= 0x40;
      if (f.urg) fb |= 0x20;
      if (f.ack) fb |= 0x10;
      if (f.psh) fb |= 0x08;
      if (f.rst) fb |= 0x04;
      if (f.syn) fb |= 0x02;
      if (f.fin) fb |= 0x01;
      l4Bytes[13] = fb;
      writeU16BE(l4Bytes, 14, s.window !== undefined ? s.window : 64240);
      if (includeMss) {
        l4Bytes[20] = 2;
        l4Bytes[21] = 4;
        writeU16BE(l4Bytes, 22, s.mss || 1460);
      }
      l4Bytes.set(appPayload, tcpHdrLen);
      writeU16BE(l4Bytes, 16, computeIPv4PseudoChecksum(srcIpBytes, dstIpBytes, 6, l4Bytes, 16));
    }

    const mtu = s.mtu && s.mtu >= 68 ? s.mtu : 1500;
    const ipPayload = s.l4RawOverride || l4Bytes;
    const maxIpDataPerFrag = Math.max(8, Math.floor((mtu - 20) / 8) * 8);
    const ipId = s.ipId !== undefined ? s.ipId : 0x3b91;
    const ttl = s.ttl !== undefined ? s.ttl : 64;
    const dfBit = s.dontFragment ? 0x4000 : 0x0000;

    if (ipPayload.length <= mtu - 20 || s.dontFragment) {
      const frame = new Uint8Array(14 + 20 + ipPayload.length);
      frame.set(dstMacBytes, 0);
      frame.set(srcMacBytes, 6);
      writeU16BE(frame, 12, 0x0800);
      frame[14] = 0x45;
      frame[15] = 0x00;
      writeU16BE(frame, 16, 20 + ipPayload.length);
      writeU16BE(frame, 18, ipId);
      writeU16BE(frame, 20, dfBit);
      frame[22] = ttl;
      frame[23] = l4Proto;
      frame.set(srcIpBytes, 26);
      frame.set(dstIpBytes, 30);
      frame.set(ipPayload, 34);
      writeU16BE(frame, 24, computeIPv4Checksum(frame, 14, 20));
      return s.returnFragments ? [frame] : frame;
    }

    // Fragmented IPv4 frames
    const fragments = [];
    for (let offset = 0; offset < ipPayload.length; offset += maxIpDataPerFrag) {
      const sliceEnd = Math.min(ipPayload.length, offset + maxIpDataPerFrag);
      const slice = ipPayload.subarray(offset, sliceEnd);
      const mf = sliceEnd < ipPayload.length ? 0x2000 : 0x0000;
      const fragField = mf | ((offset / 8) & 0x1fff);
      const frame = new Uint8Array(14 + 20 + slice.length);
      frame.set(dstMacBytes, 0);
      frame.set(srcMacBytes, 6);
      writeU16BE(frame, 12, 0x0800);
      frame[14] = 0x45;
      frame[15] = 0x00;
      writeU16BE(frame, 16, 20 + slice.length);
      writeU16BE(frame, 18, ipId);
      writeU16BE(frame, 20, fragField);
      frame[22] = ttl;
      frame[23] = l4Proto;
      frame.set(srcIpBytes, 26);
      frame.set(dstIpBytes, 30);
      frame.set(slice, 34);
      writeU16BE(frame, 24, computeIPv4Checksum(frame, 14, 20));
      fragments.push(frame);
    }
    return s.returnFragments ? fragments : fragments[0];
  }

  /**
   * Memodifikasi salinan frame Ethernet+IPv4 layaknya proses penerusan router L3:
   * menimpa L2 Src/Dst MAC dengan MAC segmen baru, mengurangi TTL IPv4 sebanyak 1,
   * lalu menghitung ulang IPv4 Header Checksum!
   */
  function forwardAtRouterHop(frameBytes, newSrcMac, newDstMac) {
    const copy = new Uint8Array(frameBytes);
    if (copy.length >= 34 && u16BE(copy, 12) === 0x0800) {
      copy.set(parseMAC(newDstMac), 0);
      copy.set(parseMAC(newSrcMac), 6);
      const ttl = Math.max(0, copy[22] - 1);
      copy[22] = ttl;
      const ihl = (copy[14] & 0x0f) * 4;
      writeU16BE(copy, 24, computeIPv4Checksum(copy, 14, ihl));
    }
    return copy;
  }

  // Definisi tata letak diagram grid bit 32-bit standar RFC untuk tab Header Bit & Hex Diff
  const BIT_SCHEMAS = {
    ethernet: {
      title: 'Ethernet II Frame Header (14 Bytes / 112 Bits)',
      rows: [
        [
          { fieldId: 'eth.dst', label: 'Destination MAC Address (48 bits)', bits: 32 }
        ],
        [
          { fieldId: 'eth.dst', label: 'Destination MAC (cont. 16b)', bits: 16 },
          { fieldId: 'eth.src', label: 'Source MAC Address (first 16b)', bits: 16 }
        ],
        [
          { fieldId: 'eth.src', label: 'Source MAC Address (cont. 32 bits)', bits: 32 }
        ],
        [
          { fieldId: 'eth.type', label: 'EtherType (16 bits)', bits: 16 },
          { fieldId: null, label: 'Payload (L3 IPv4 / ARP / IPv6 ... up to 1500B)', bits: 16, muted: true }
        ]
      ]
    },
    arp: {
      title: 'ARP Packet Structure (28 Bytes)',
      rows: [
        [
          { fieldId: 'arp.htype', label: 'Hardware Type (16)', bits: 16 },
          { fieldId: 'arp.ptype', label: 'Protocol Type (16)', bits: 16 }
        ],
        [
          { fieldId: 'arp.hlen', label: 'HLEN (8)', bits: 8 },
          { fieldId: 'arp.plen', label: 'PLEN (8)', bits: 8 },
          { fieldId: 'arp.op', label: 'Opcode (16)', bits: 16 }
        ],
        [
          { fieldId: 'arp.sha', label: 'Sender Hardware (MAC) Address (first 32b)', bits: 32 }
        ],
        [
          { fieldId: 'arp.sha', label: 'Sender MAC (16b)', bits: 16 },
          { fieldId: 'arp.spa', label: 'Sender Protocol (IP) (16b)', bits: 16 }
        ],
        [
          { fieldId: 'arp.spa', label: 'Sender IP (16b)', bits: 16 },
          { fieldId: 'arp.tha', label: 'Target Hardware (MAC) (16b)', bits: 16 }
        ],
        [
          { fieldId: 'arp.tha', label: 'Target MAC (cont. 32b)', bits: 32 }
        ],
        [
          { fieldId: 'arp.tpa', label: 'Target Protocol (IP) Address (32 bits)', bits: 32 }
        ]
      ]
    },
    ipv4: {
      title: 'IPv4 Header Diagram (RFC 791 — 20 Bytes Min)',
      rows: [
        [
          { fieldId: 'ip.version', label: 'Ver (4)', bits: 4 },
          { fieldId: 'ip.ihl', label: 'IHL (4)', bits: 4 },
          { fieldId: 'ip.dscp', label: 'DSCP / ECN (8)', bits: 8 },
          { fieldId: 'ip.totlen', label: 'Total Length (16)', bits: 16 }
        ],
        [
          { fieldId: 'ip.id', label: 'Identification (16)', bits: 16 },
          { fieldId: 'ip.flags', label: 'Flg (3)', bits: 3 },
          { fieldId: 'ip.fragoff', label: 'Fragment Offset (13)', bits: 13 }
        ],
        [
          { fieldId: 'ip.ttl', label: 'TTL (8)', bits: 8 },
          { fieldId: 'ip.proto', label: 'Protocol (8)', bits: 8 },
          { fieldId: 'ip.checksum', label: 'Header Checksum (16)', bits: 16 }
        ],
        [
          { fieldId: 'ip.src', label: 'Source IPv4 Address (32 bits)', bits: 32 }
        ],
        [
          { fieldId: 'ip.dst', label: 'Destination IPv4 Address (32 bits)', bits: 32 }
        ]
      ]
    },
    tcp: {
      title: 'TCP Header Diagram (RFC 9293 — 20 Bytes Min)',
      rows: [
        [
          { fieldId: 'tcp.srcport', label: 'Source Port (16)', bits: 16 },
          { fieldId: 'tcp.dstport', label: 'Destination Port (16)', bits: 16 }
        ],
        [
          { fieldId: 'tcp.seq', label: 'Sequence Number (32 bits)', bits: 32 }
        ],
        [
          { fieldId: 'tcp.ack', label: 'Acknowledgment Number (32 bits)', bits: 32 }
        ],
        [
          { fieldId: 'tcp.doff', label: 'Offset (4)', bits: 4 },
          { fieldId: 'tcp.reserved', label: 'Res (4)', bits: 4 },
          { fieldId: 'tcp.flags', label: 'C E U A P R S F (8)', bits: 8 },
          { fieldId: 'tcp.window', label: 'Window Size (16)', bits: 16 }
        ],
        [
          { fieldId: 'tcp.checksum', label: 'Checksum (16)', bits: 16 },
          { fieldId: 'tcp.urg', label: 'Urgent Pointer (16)', bits: 16 }
        ]
      ]
    },
    udp: {
      title: 'UDP Header Diagram (RFC 768 — 8 Bytes Fixed)',
      rows: [
        [
          { fieldId: 'udp.srcport', label: 'Source Port (16)', bits: 16 },
          { fieldId: 'udp.dstport', label: 'Destination Port (16)', bits: 16 }
        ],
        [
          { fieldId: 'udp.length', label: 'Length (16)', bits: 16 },
          { fieldId: 'udp.checksum', label: 'Checksum (16)', bits: 16 }
        ]
      ]
    },
    icmp: {
      title: 'ICMP Header Diagram (RFC 792)',
      rows: [
        [
          { fieldId: 'icmp.type', label: 'Type (8)', bits: 8 },
          { fieldId: 'icmp.code', label: 'Code (8)', bits: 8 },
          { fieldId: 'icmp.checksum', label: 'Checksum (16)', bits: 16 }
        ],
        [
          { fieldId: 'icmp.ident', label: 'Identifier / Unused (16)', bits: 16 },
          { fieldId: 'icmp.seq', label: 'Sequence Number (16)', bits: 16 }
        ]
      ]
    },
    dns: {
      title: 'DNS Header Diagram (RFC 1035 — 12 Bytes Fixed Header)',
      rows: [
        [
          { fieldId: 'dns.id', label: 'Transaction ID (16)', bits: 16 },
          { fieldId: 'dns.flags', label: 'Flags: QR|Opcode|AA|TC|RD|RA|Z|RCODE (16)', bits: 16 }
        ],
        [
          { fieldId: 'dns.qdcount', label: 'QDCOUNT (16)', bits: 16 },
          { fieldId: 'dns.ancount', label: 'ANCOUNT (16)', bits: 16 }
        ],
        [
          { fieldId: 'dns.nscount', label: 'NSCOUNT (16)', bits: 16 },
          { fieldId: 'dns.arcount', label: 'ARCOUNT (16)', bits: 16 }
        ]
      ]
    }
  };

  NetViz.Protocols = {
    WELL_KNOWN_PORTS,
    IP_PROTOCOLS,
    ETHERTYPES,
    BIT_SCHEMAS,
    dissectFrame,
    buildPacket,
    forwardAtRouterHop,
    computeIPv4Checksum,
    computeICMPChecksum,
    computeIPv4PseudoChecksum,
    formatMAC,
    formatIPv4,
    formatIPv6,
    parseMAC,
    parseIPv4,
    toHex,
    toBin
  };
})(window);
