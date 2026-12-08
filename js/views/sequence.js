/**
 * sequence.js — Diagram Sequence Pertukaran Pesan, Analitik Trafik Interaktif, & Evaluator Filter
 * Menangani Panel 2 Tab 4 (Sequence Diagram SVG antar-IP), Panel 2 Tab 5 (Grafik Analitik klik-untuk-filter),
 * serta fungsi matchesFilter() ala display filter Wireshark (`tcp`, `ip == ...`, `port == ...`, `and`, `or`).
 */
(function (global) {
  'use strict';

  const NetViz = (global.NetViz = global.NetViz || {});

  const PROTO_COLORS = {
    HTTP: '#38bdf8',
    TLS: '#22d3ee',
    DNS: '#60a5fa',
    TCP: '#a78bfa',
    UDP: '#818cf8',
    ICMP: '#34d399',
    ICMPv6: '#34d399',
    ARP: '#fbbf24',
    DHCP: '#f472b6'
  };

  function getProtoColor(proto) {
    return PROTO_COLORS[proto] || '#94a3b8';
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  /**
   * Mengevaluasi ekspresi display filter mirip Wireshark terhadap sebuah paket.
   * Mendukung kombinasi `and`/`&&` dan `or`/`||` untuk kata kunci protokol,
   * `ip == ...`, `src == ...`, `dst == ...`, `port == ...`, `ttl <= ...`, `flags.syn`, atau pencarian teks.
   */
  function matchesFilter(pkt, query) {
    const q = (query || '').trim();
    if (!q) return true;

    const evalSingleTerm = (term) => {
      const eqMatch = term.match(/^(ip|src|dst|port|proto|ttl)\s*(==|=|<=|>=|<|>)\s*(.+)$/i);
      if (eqMatch) {
        const field = eqMatch[1].toLowerCase();
        const op = eqMatch[2];
        const val = eqMatch[3].replace(/['"]/g, '').trim().toLowerCase();
        const sIp = (pkt.srcIp || '').toLowerCase();
        const dIp = (pkt.dstIp || '').toLowerCase();

        if (field === 'ip') return sIp === val || dIp === val;
        if (field === 'src') return sIp === val;
        if (field === 'dst') return dIp === val;
        if (field === 'port') {
          const pNum = parseInt(val, 10);
          return !Number.isNaN(pNum) && (pkt.srcPort === pNum || pkt.dstPort === pNum);
        }
        if (field === 'proto') return (pkt.protocol || '').toLowerCase() === val;
        if (field === 'ttl') {
          const targetTtl = parseInt(val, 10);
          if (pkt.ttl === null || pkt.ttl === undefined || Number.isNaN(targetTtl)) return false;
          if (op === '==' || op === '=') return pkt.ttl === targetTtl;
          if (op === '<=') return pkt.ttl <= targetTtl;
          if (op === '>=') return pkt.ttl >= targetTtl;
          if (op === '<') return pkt.ttl < targetTtl;
          if (op === '>') return pkt.ttl > targetTtl;
        }
        return false;
      }

      const lower = term.toLowerCase();
      if (lower.startsWith('flags.') || lower.startsWith('tcp.flags.')) {
        const flagKey = lower.split('.').pop();
        return !!(pkt.tcpFlags && pkt.tcpFlags[flagKey]);
      }

      const hay = `${pkt.protocol || ''} ${pkt.srcIp || ''} ${pkt.dstIp || ''} ${pkt.srcPort || ''} ${pkt.dstPort || ''} ${pkt.summary || ''}`.toLowerCase();
      return hay.includes(lower);
    };

    const orClauses = q.split(/\s+or\s+|\s*\|\|\s*/i).filter((c) => c.trim());
    if (!orClauses.length) return true;

    return orClauses.some((clause) => {
      const andTerms = clause.split(/\s+and\s+|\s*&&\s*/i).filter((t) => t.trim());
      return andTerms.every((t) => evalSingleTerm(t.trim()));
    });
  }

  class SequenceAndStatsView {
    constructor(seqContainer, statsContainer, callbacks) {
      this.seqContainer = seqContainer;
      this.statsContainer = statsContainer;
      this.callbacks = callbacks || {};
      this.events = [];
      this.activeEventId = null;
      this.lastSeqWidth = 0;

      if (typeof ResizeObserver !== 'undefined') {
        if (this.seqContainer) {
          this.seqResizeObs = new ResizeObserver(() => {
            const w = this.seqContainer.clientWidth || 0;
            if (w > 0 && Math.abs(w - this.lastSeqWidth) > 8 && this.events.length) {
              this.renderSequence();
            }
          });
          this.seqResizeObs.observe(this.seqContainer);
        }
        if (this.statsContainer) {
          this.statsResizeObs = new ResizeObserver(() => {
            if ((this.statsContainer.clientWidth || 0) > 0 && this.events.length) {
              this.drawTimelineChart();
            }
          });
          this.statsResizeObs.observe(this.statsContainer);
        }
      }
    }

    /* Menggambar ulang ukuran diagram sequence dan grafik timeline tanpa menduplikasi listener klik */
    redraw() {
      if (this.events.length) {
        this.renderSequence();
        this.drawTimelineChart();
      }
    }

    setData(events, activeEventId) {
      this.events = events || [];
      this.activeEventId = activeEventId || null;
      this.renderSequence();
      this.renderStats();
    }

    setActiveEvent(activeEventId) {
      this.activeEventId = activeEventId;
      if (this.seqContainer) {
        this.seqContainer.querySelectorAll('[data-seq-id]').forEach((el) => {
          el.classList.toggle('active', el.getAttribute('data-seq-id') === activeEventId);
        });
      }
    }

    renderSequence() {
      if (!this.seqContainer) return;
      if (!this.events.length) {
        this.seqContainer.innerHTML = '<div class="empty-state">Tidak ada paket untuk ditampilkan pada Sequence Diagram.</div>';
        return;
      }

      // Cap visible rows for huge captures to keep SVG responsive
      const maxRows = 160;
      const visible = this.events.slice(0, maxRows);
      const endpointList = [];
      const seen = new Set();

      for (const ev of visible) {
        const s = ev.packet.srcIp || 'Unknown';
        const d = ev.packet.dstIp || 'Unknown';
        if (!seen.has(s) && endpointList.length < 10) { seen.add(s); endpointList.push(s); }
        if (!seen.has(d) && endpointList.length < 10) { seen.add(d); endpointList.push(d); }
      }

      const containerW = this.seqContainer.clientWidth || 820;
      this.lastSeqWidth = containerW;
      const availW = Math.max(320, containerW - 28);
      const leftMargin = availW < 560 ? 74 : 96;
      const rightPad = 20;
      const usableW = Math.max(200, availW - leftMargin - rightPad);
      const colCount = Math.max(2, endpointList.length);
      const colWidth = Math.max(availW < 560 ? 105 : 132, usableW / colCount);
      const svgWidth = Math.max(availW, leftMargin + endpointList.length * colWidth + rightPad);
      const headerHeight = 56;
      const rowHeight = 46;
      const svgHeight = headerHeight + visible.length * rowHeight + 24;

      const colX = (ip) => {
        const idx = endpointList.indexOf(ip);
        if (idx >= 0) return leftMargin + idx * colWidth + colWidth / 2;
        return leftMargin + (endpointList.length - 0.5) * colWidth;
      };

      const boxW = Math.min(148, Math.max(106, colWidth - 18));
      const maxHostChars = Math.max(12, Math.floor((boxW - 14) / 7));

      const lifelinesSvg = endpointList.map((ip) => {
        const x = colX(ip);
        const shortIp = ip.length > maxHostChars ? `${ip.slice(0, maxHostChars - 2)}..` : ip;
        return `
          <g class="seq-lifeline">
            <title>${escapeHtml(ip)}</title>
            <rect x="${x - boxW / 2}" y="10" width="${boxW}" height="32" rx="7" fill="var(--bg-elevated)" stroke="var(--border-strong)" />
            <text x="${x}" y="30" text-anchor="middle" class="seq-host-text">${escapeHtml(shortIp)}</text>
            <line x1="${x}" y1="42" x2="${x}" y2="${svgHeight - 10}" stroke="rgba(148,163,184,0.22)" stroke-dasharray="4 4" />
          </g>`;
      }).join('');

      const arrowsSvg = visible.map((ev, rIdx) => {
        const pkt = ev.packet;
        const y = headerHeight + rIdx * rowHeight + 24;
        const x1 = colX(pkt.srcIp);
        const x2 = colX(pkt.dstIp);
        const color = ev.droppedAt ? '#f43f5e' : getProtoColor(pkt.protocol);
        const isActive = ev.id === this.activeEventId;
        const dir = x2 >= x1 ? 1 : -1;
        const endX = x1 === x2 ? x1 + 48 : x2 - dir * 9;
        const midX = x1 === x2 ? x1 + 26 : (x1 + x2) / 2;
        const rawLabel = ev.phaseLabel && ev.phaseLabel !== pkt.protocol
          ? `${ev.phaseLabel}`
          : `${pkt.protocol}: ${pkt.summary}`;
        const spanPx = x1 === x2 ? Math.max(120, colWidth * 0.85) : Math.max(colWidth * 0.9, Math.abs(x2 - x1) - 18);
        const maxLabelChars = Math.max(16, Math.floor(spanPx / 6.7));
        const label = rawLabel.length > maxLabelChars ? `${rawLabel.slice(0, maxLabelChars - 3)}...` : rawLabel;
        const pillW = Math.min(spanPx, label.length * 6.7 + 14);

        const timeTxt = availW < 560
          ? `#${pkt.number} ${(pkt.timestamp || 0).toFixed(2)}s`
          : `#${pkt.number} +${(pkt.timestamp || 0).toFixed(3)}s`;
        return `
          <g class="seq-row ${isActive ? 'active' : ''}" data-seq-id="${escapeHtml(ev.id)}">
            <title>#${pkt.number} ${escapeHtml(pkt.srcIp)} -> ${escapeHtml(pkt.dstIp)} | ${escapeHtml(rawLabel)}</title>
            <rect x="4" y="${y - 20}" width="${svgWidth - 8}" height="${rowHeight - 4}" rx="5" class="seq-row-bg" />
            <text x="8" y="${y + 4}" class="seq-time-text">${timeTxt}</text>
            ${x1 === x2
              ? `<path d="M${x1} ${y - 4} Q${x1 + 52} ${y + 3} ${x1} ${y + 10}" fill="none" stroke="${color}" stroke-width="2" />`
              : `<line x1="${x1}" y1="${y}" x2="${endX}" y2="${y}" stroke="${color}" stroke-width="2.1" />
                 <polygon points="${x2},${y} ${x2 - dir * 9},${y - 4.5} ${x2 - dir * 9},${y + 4.5}" fill="${color}" />`
            }
            ${ev.droppedAt ? `<text x="${x2 + dir * 8}" y="${y + 4}" fill="#f43f5e" font-size="11" font-weight="bold">✕ Drop</text>` : ''}
            <rect x="${midX - pillW / 2}" y="${y - 18}" width="${pillW}" height="15" rx="4" class="seq-label-pill" />
            <text x="${midX}" y="${y - 6}" text-anchor="middle" fill="${color}" class="seq-arrow-label">${escapeHtml(label)}</text>
          </g>`;
      }).join('');

      this.seqContainer.innerHTML = `
        <div class="seq-view-wrap">
          <div class="view-guide-banner compact">
            <div>
              <strong>Cara Membaca Sequence Diagram:</strong>
              Setiap kolom adalah perangkat/IP pengirim &amp; penerima, sedangkan panah ke kanan/kiri menunjukkan urutan komunikasi seiring waktu (atas ke bawah).
              Klik salah satu panah untuk memilih paket, lalu bedah isi atau rute hop-nya.
            </div>
          </div>
          <div class="seq-header-note">
            <span>Menampilkan ${visible.length} dari ${this.events.length} paket · ${endpointList.length} endpoint aktif</span>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button class="tiny-chip" id="btnSeqGotoTopo">🗺️ Lihat Rute di Topologi</button>
              <button class="tiny-chip" id="btnSeqGotoInsp">🔬 Bedah Bit &amp; Hex</button>
            </div>
          </div>
          <div class="seq-scroll-area">
            <svg width="${svgWidth}" height="${svgHeight}" class="seq-svg">
              ${lifelinesSvg}
              ${arrowsSvg}
            </svg>
          </div>
        </div>
      `;

      const gotoTopo = this.seqContainer.querySelector('#btnSeqGotoTopo');
      if (gotoTopo && this.callbacks.onOpenTab) {
        gotoTopo.addEventListener('click', () => this.callbacks.onOpenTab('topology'));
      }
      const gotoInsp = this.seqContainer.querySelector('#btnSeqGotoInsp');
      if (gotoInsp && this.callbacks.onOpenTab) {
        gotoInsp.addEventListener('click', () => this.callbacks.onOpenTab('inspector'));
      }

      this.seqContainer.querySelectorAll('[data-seq-id]').forEach((el) => {
        el.addEventListener('click', () => {
          const id = el.getAttribute('data-seq-id');
          if (this.callbacks.onSelectEvent) this.callbacks.onSelectEvent(id);
        });
      });
    }

    renderStats() {
      if (!this.statsContainer) return;
      if (!this.events.length) {
        this.statsContainer.innerHTML = '<div class="empty-state">Belum ada statistik trafik yang tersedia.</div>';
        return;
      }

      const protoCounts = {};
      const protoBytes = {};
      const talkers = {};
      const flagCounts = { SYN: 0, ACK: 0, PSH: 0, FIN: 0, RST: 0 };
      const sizeBuckets = { '<=64B': 0, '65-128B': 0, '129-512B': 0, '513-1024B': 0, '>1024B': 0 };
      let totalBytes = 0;

      for (const ev of this.events) {
        const p = ev.packet;
        const proto = p.protocol || 'OTHER';
        protoCounts[proto] = (protoCounts[proto] || 0) + 1;
        protoBytes[proto] = (protoBytes[proto] || 0) + p.length;
        totalBytes += p.length;

        const src = p.srcIp || 'Unknown';
        talkers[src] = talkers[src] || { ip: src, pkts: 0, bytes: 0 };
        talkers[src].pkts++;
        talkers[src].bytes += p.length;

        if (p.tcpFlags) {
          if (p.tcpFlags.syn) flagCounts.SYN++;
          if (p.tcpFlags.ack) flagCounts.ACK++;
          if (p.tcpFlags.psh) flagCounts.PSH++;
          if (p.tcpFlags.fin) flagCounts.FIN++;
          if (p.tcpFlags.rst) flagCounts.RST++;
        }

        if (p.length <= 64) sizeBuckets['<=64B']++;
        else if (p.length <= 128) sizeBuckets['65-128B']++;
        else if (p.length <= 512) sizeBuckets['129-512B']++;
        else if (p.length <= 1024) sizeBuckets['513-1024B']++;
        else sizeBuckets['>1024B']++;
      }

      const sortedProtos = Object.entries(protoCounts).sort((a, b) => b[1] - a[1]);
      const sortedTalkers = Object.values(talkers).sort((a, b) => b.bytes - a.bytes).slice(0, 6);
      const maxTalkerBytes = Math.max(1, sortedTalkers[0] ? sortedTalkers[0].bytes : 1);
      const totalPkts = this.events.length;
      const radius = 38;
      const circ = 2 * Math.PI * radius;
      let offsetAcc = 0;
      const donutSlices = sortedProtos.map(([name, cnt]) => {
        const dash = (cnt / totalPkts) * circ;
        const color = getProtoColor(name);
        const circle = `<circle cx="50" cy="50" r="${radius}" fill="none" stroke="${color}" stroke-width="14" stroke-dasharray="${dash} ${circ - dash}" stroke-dashoffset="${-offsetAcc}" transform="rotate(-90 50 50)" style="cursor:pointer;" data-filter-expr="${escapeHtml(name.toLowerCase())}"><title>${escapeHtml(name)}: ${cnt} paket (klik untuk filter)</title></circle>`;
        offsetAcc += dash;
        return circle;
      }).join('');
      const donutSvg = `<svg width="100" height="100" viewBox="0 0 100 100" style="flex-shrink:0;">
        ${donutSlices}
        <text x="50" y="53" text-anchor="middle" fill="var(--text-strong)" font-size="13" font-weight="700" font-family="var(--font-mono)">${totalPkts}</text>
      </svg>`;

      const protoHtml = sortedProtos.map(([name, cnt]) => {
        const pct = ((cnt / totalPkts) * 100).toFixed(1);
        const color = getProtoColor(name);
        return `
          <div class="stat-bar-row stat-clickable" data-filter-expr="${escapeHtml(name.toLowerCase())}" title="Klik untuk memfilter paket ${escapeHtml(name)}">
            <span class="stat-label"><i class="dot" style="background:${color}"></i>${escapeHtml(name)}</span>
            <div class="stat-track"><div class="stat-fill" style="width:${pct}%;background:${color};"></div></div>
            <span class="stat-val mono">${cnt} (${pct}%)</span>
          </div>`;
      }).join('');

      const talkersHtml = sortedTalkers.map((t) => {
        const pct = ((t.bytes / maxTalkerBytes) * 100).toFixed(1);
        return `
          <div class="stat-bar-row stat-clickable" data-filter-expr="ip == ${escapeHtml(t.ip)}" title="Klik untuk memfilter IP ${escapeHtml(t.ip)}">
            <span class="stat-label mono">${escapeHtml(t.ip)}</span>
            <div class="stat-track"><div class="stat-fill" style="width:${pct}%;background:#38bdf8;"></div></div>
            <span class="stat-val mono">${t.pkts} pkt · ${t.bytes} B</span>
          </div>`;
      }).join('');

      const sizeMax = Math.max(1, ...Object.values(sizeBuckets));
      const sizeHtml = Object.entries(sizeBuckets).map(([label, cnt]) => {
        const pct = ((cnt / sizeMax) * 100).toFixed(0);
        return `
          <div class="bucket-col">
            <div class="bucket-bar-wrap"><div class="bucket-bar" style="height:${pct}%"></div></div>
            <div class="bucket-val mono">${cnt}</div>
            <div class="bucket-lbl">${label}</div>
          </div>`;
      }).join('');

      const flagsHtml = Object.entries(flagCounts).map(([f, c]) => `
        <button class="flag-chip clickable" data-filter-expr="flags.${f.toLowerCase()}" title="Klik untuk memfilter paket dengan flag ${f}">
          <span class="flag-name">${f}</span>
          <strong class="mono">${c}</strong>
        </button>
      `).join('');

      this.statsContainer.innerHTML = `
        <div class="view-guide-banner compact">
          <div>
            <strong>Analitik Interaktif:</strong>
            Klik irisan donut, nama <strong>Protokol</strong>, <strong>IP Pengirim</strong>, atau <strong>Flag TCP</strong> di bawah untuk langsung memfilter daftar paket di sebelah kiri!
          </div>
        </div>
        <div class="stats-grid">
          <div class="stat-card">
            <h4>Ringkasan Trafik</h4>
            <div class="kpi-row">
              <div class="kpi-box"><span>Total Paket</span><strong class="mono">${totalPkts}</strong></div>
              <div class="kpi-box"><span>Total Volume</span><strong class="mono">${(totalBytes / 1024).toFixed(2)} KB</strong></div>
              <div class="kpi-box"><span>Rata-rata Ukuran</span><strong class="mono">${Math.round(totalBytes / totalPkts)} B</strong></div>
              <div class="kpi-box"><span>Protokol Unik</span><strong class="mono">${sortedProtos.length}</strong></div>
            </div>
            <h4 style="margin-top:14px;">Distribusi Flag TCP</h4>
            <div class="flag-chip-row">${flagsHtml}</div>
          </div>

          <div class="stat-card">
            <h4>Breakdown Protokol</h4>
            <div class="donut-layout">
              ${donutSvg}
              <div class="stat-bars">${protoHtml}</div>
            </div>
          </div>

          <div class="stat-card">
            <h4>Top Pengirim (Source IP)</h4>
            <div class="stat-bars">${talkersHtml}</div>
          </div>

          <div class="stat-card">
            <h4>Distribusi Ukuran Frame</h4>
            <div class="bucket-chart">${sizeHtml}</div>
          </div>

          <div class="stat-card wide">
            <h4>Timeline Aktivitas Paket (Bytes / Time Bucket)</h4>
            <canvas id="trafficTimelineCanvas" height="100" style="width:100%;"></canvas>
          </div>
        </div>
      `;

      this.statsContainer.querySelectorAll('[data-filter-expr]').forEach((el) => {
        el.addEventListener('click', () => {
          const expr = el.getAttribute('data-filter-expr');
          if (this.callbacks.onApplyFilter) this.callbacks.onApplyFilter(expr);
        });
      });

      this.drawTimelineChart();
    }

    drawTimelineChart() {
      const canvas = this.statsContainer.querySelector('#trafficTimelineCanvas');
      if (!canvas || !this.events.length) return;
      const dpr = window.devicePixelRatio || 1;
      const cssW = canvas.clientWidth || 720;
      const cssH = 100;
      canvas.width = cssW * dpr;
      canvas.height = cssH * dpr;

      const ctx = canvas.getContext('2d');
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, cssW, cssH);

      let minT = Infinity;
      let maxT = -Infinity;
      for (const ev of this.events) {
        const ts = Number(ev.packet.timestamp || 0);
        if (ts < minT) minT = ts;
        if (ts > maxT) maxT = ts;
      }
      if (!Number.isFinite(minT)) minT = 0;
      if (!Number.isFinite(maxT) || maxT <= minT) maxT = minT + 0.001;
      const buckets = 32;
      const vals = new Array(buckets).fill(0);

      for (const ev of this.events) {
        const norm = (ev.packet.timestamp - minT) / (maxT - minT);
        const bIdx = Math.min(buckets - 1, Math.max(0, Math.floor(norm * buckets)));
        vals[bIdx] += ev.packet.length;
      }

      const maxVal = Math.max(1, ...vals);
      const padX = 16;
      const padY = 14;
      const plotW = cssW - padX * 2;
      const plotH = cssH - padY * 2;
      const barW = plotW / buckets;

      vals.forEach((v, i) => {
        const h = (v / maxVal) * plotH;
        const x = padX + i * barW + 2;
        const y = cssH - padY - h;
        ctx.fillStyle = v > 0 ? 'rgba(56, 189, 248, 0.75)' : 'rgba(148, 163, 184, 0.12)';
        ctx.fillRect(x, y, Math.max(3, barW - 4), Math.max(2, h));
      });
    }
  }

  NetViz.SequenceAndStatsView = SequenceAndStatsView;
  NetViz.matchesFilter = matchesFilter;
})(window);
