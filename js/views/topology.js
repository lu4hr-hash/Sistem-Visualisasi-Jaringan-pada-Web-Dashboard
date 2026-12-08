/**
 * topology.js — Visualisasi Topologi Interaktif & Animator Hop-by-Hop (Panel 2 Tab 1)
 * Merender simpul perangkat (PC, Switch, Router, Server) berbasis SVG, mendukung drag-and-drop node,
 * inspeksi tabel Routing/ARP/MAC saat diklik, detil link saat garis diklik, dan animasi kapsul paket.
 */
(function (global) {
  'use strict';

  const NetViz = (global.NetViz = global.NetViz || {});

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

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

  function protoColor(proto) {
    return PROTO_COLORS[proto] || '#94a3b8';
  }

  function svgEl(tag, attrs, children) {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) el.setAttribute(k, String(v));
      }
    }
    if (children) {
      for (const c of children) {
        if (typeof c === 'string') el.appendChild(document.createTextNode(c));
        else if (c) el.appendChild(c);
      }
    }
    return el;
  }

  function nodeIconGroup(node) {
    const g = svgEl('g', { class: 'topo-node-icon' });
    if (node.type === 'router') {
      g.appendChild(svgEl('circle', { r: 24, fill: 'var(--svg-node-fill)', stroke: '#34d399', 'stroke-width': 2.2 }));
      // Router crossed arrows
      g.appendChild(svgEl('path', {
        d: 'M-11 -5 L-3 -5 M-6 -8 L-3 -5 L-6 -2 M11 5 L3 5 M6 2 L3 5 L6 8 M-5 11 L-5 3 M-8 6 L-5 3 L-2 6 M5 -11 L5 -3 M2 -6 L5 -3 L8 -6',
        stroke: '#34d399', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', fill: 'none'
      }));
    } else if (node.type === 'switch') {
      g.appendChild(svgEl('rect', { x: -24, y: -17, width: 48, height: 34, rx: 7, fill: 'var(--svg-node-fill)', stroke: '#fbbf24', 'stroke-width': 2.2 }));
      g.appendChild(svgEl('path', {
        d: 'M-14 -6 L14 -6 M9 -10 L14 -6 L9 -2 M14 6 L-14 6 M-9 2 L-14 6 L-9 10',
        stroke: '#fbbf24', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', fill: 'none'
      }));
    } else if (node.type === 'server') {
      g.appendChild(svgEl('rect', { x: -21, y: -23, width: 42, height: 46, rx: 6, fill: 'var(--svg-node-fill)', stroke: '#38bdf8', 'stroke-width': 2.2 }));
      g.appendChild(svgEl('line', { x1: -13, y1: -10, x2: 13, y2: -10, stroke: '#38bdf8', 'stroke-width': 2 }));
      g.appendChild(svgEl('line', { x1: -13, y1: 0, x2: 13, y2: 0, stroke: '#38bdf8', 'stroke-width': 2 }));
      g.appendChild(svgEl('line', { x1: -13, y1: 10, x2: 13, y2: 10, stroke: '#38bdf8', 'stroke-width': 2 }));
      g.appendChild(svgEl('circle', { cx: 8, cy: -10, r: 1.8, fill: '#34d399' }));
      g.appendChild(svgEl('circle', { cx: 8, cy: 0, r: 1.8, fill: '#34d399' }));
    } else {
      // Host PC
      g.appendChild(svgEl('rect', { x: -22, y: -18, width: 44, height: 30, rx: 5, fill: 'var(--svg-node-fill)', stroke: '#a78bfa', 'stroke-width': 2.2 }));
      g.appendChild(svgEl('rect', { x: -16, y: -12, width: 32, height: 18, rx: 2, fill: 'var(--svg-screen-fill)' }));
      g.appendChild(svgEl('path', { d: 'M-8 12 L8 12 M0 12 L0 18 M-13 18 L13 18', stroke: '#a78bfa', 'stroke-width': 2, 'stroke-linecap': 'round' }));
    }
    return g;
  }

  class TopologyView {
    constructor(container, callbacks) {
      this.container = container;
      this.callbacks = callbacks || {};
      this.topology = { nodes: [], links: [] };
      this.activeEvent = null;
      this.activeHopIdx = 0;
      this.hopProgress = 0;
      this.selectedNodeId = null;
      this.selectedLinkId = null;
      this.showGuide = true;
      this.draggingNode = null;
      this.didDrag = false;
      this.svg = null;
      this.capsuleLayer = null;
      this.linkElements = new Map();
      this.nodeElements = new Map();
      this.initDOM();
    }

    initDOM() {
      this.container.innerHTML = '';
      const wrapper = document.createElement('div');
      wrapper.className = 'topo-canvas-wrap';

      this.svg = svgEl('svg', {
        class: 'topo-svg',
        viewBox: '0 0 1040 520',
        preserveAspectRatio: 'xMidYMid meet'
      });

      const defs = svgEl('defs');
      const pattern = svgEl('pattern', { id: 'topoGrid', width: 28, height: 28, patternUnits: 'userSpaceOnUse' });
      pattern.appendChild(svgEl('circle', { cx: 1.5, cy: 1.5, r: 1.1, fill: 'var(--grid-dot)' }));
      defs.appendChild(pattern);

      const glow = svgEl('filter', { id: 'packetGlow', x: '-40%', y: '-40%', width: '180%', height: '180%' });
      glow.appendChild(svgEl('feGaussianBlur', { stdDeviation: 3.5, result: 'blur' }));
      const merge = svgEl('feMerge');
      merge.appendChild(svgEl('feMergeNode', { in: 'blur' }));
      merge.appendChild(svgEl('feMergeNode', { in: 'SourceGraphic' }));
      glow.appendChild(merge);
      defs.appendChild(glow);

      this.svg.appendChild(defs);
      this.svg.appendChild(svgEl('rect', { width: 1040, height: 520, fill: 'url(#topoGrid)' }));

      this.linksLayer = svgEl('g', { class: 'topo-links-layer' });
      this.nodesLayer = svgEl('g', { class: 'topo-nodes-layer' });
      this.capsuleLayer = svgEl('g', { class: 'topo-capsule-layer' });
      this.svg.appendChild(this.linksLayer);
      this.svg.appendChild(this.nodesLayer);
      this.svg.appendChild(this.capsuleLayer);

      this.topControls = document.createElement('div');
      this.topControls.className = 'topo-top-controls';
      this.topControls.innerHTML = `
        <div class="topo-top-actions">
          <button class="topo-float-btn" id="btnTopoResetPos" title="Kembalikan posisi perangkat ke tata letak awal">↻ Reset Posisi</button>
          <button class="topo-float-btn" id="btnTopoToggleGuide" title="Tampilkan atau sembunyikan panduan singkat">💡 Panduan Topologi</button>
        </div>
        <span class="topo-hint-pill">Seret node untuk ubah tata letak · Klik node/link untuk inspeksi</span>
      `;

      this.guideBanner = document.createElement('div');
      this.guideBanner.className = 'view-guide-banner compact';
      this.guideBanner.innerHTML = `
        <div>
          <strong>Cara Membaca &amp; Interaksi:</strong>
          Klik <strong>perangkat (PC, Switch, Router, Server)</strong> untuk melihat <em>Routing Table, ARP Cache, &amp; MAC Table</em>.
          Seret perangkat untuk mengatur posisi, klik <strong>garis link</strong> untuk detail koneksi, atau tekan <strong>Hop 1..N</strong> di bawah untuk melihat perubahan MAC, TTL, &amp; Checksum di tiap router.
        </div>
        <button class="icon-btn" id="btnCloseTopoGuide" title="Sembunyikan">✕</button>
      `;

      this.hudBar = document.createElement('div');
      this.hudBar.className = 'topo-hud-overlay';

      this.nodeInspector = document.createElement('div');
      this.nodeInspector.className = 'topo-node-drawer hidden';

      wrapper.appendChild(this.topControls);
      wrapper.appendChild(this.guideBanner);
      wrapper.appendChild(this.svg);
      wrapper.appendChild(this.hudBar);
      wrapper.appendChild(this.nodeInspector);
      this.container.appendChild(wrapper);

      this.topControls.querySelector('#btnTopoResetPos').addEventListener('click', () => {
        for (const n of this.topology.nodes) {
          if (n._origX !== undefined) n.x = n._origX;
          if (n._origY !== undefined) n.y = n._origY;
        }
        this.updatePositions();
        this.renderCapsule();
      });
      const toggleGuide = () => {
        this.showGuide = !this.showGuide;
        this.guideBanner.classList.toggle('hidden', !this.showGuide);
      };
      this.topControls.querySelector('#btnTopoToggleGuide').addEventListener('click', toggleGuide);
      this.guideBanner.querySelector('#btnCloseTopoGuide').addEventListener('click', toggleGuide);

      this.bindDragHandlers();
    }

    bindDragHandlers() {
      const toSvgPoint = (evt) => {
        const pt = this.svg.createSVGPoint();
        pt.x = evt.clientX;
        pt.y = evt.clientY;
        const ctm = this.svg.getScreenCTM();
        return ctm ? pt.matrixTransform(ctm.inverse()) : { x: 0, y: 0 };
      };

      this.svg.addEventListener('pointermove', (evt) => {
        if (!this.draggingNode) return;
        const pt = toSvgPoint(evt);
        const nx = Math.max(55, Math.min(985, pt.x - this.draggingNode.dx));
        const ny = Math.max(55, Math.min(465, pt.y - this.draggingNode.dy));
        if (Math.hypot(nx - this.draggingNode.startX, ny - this.draggingNode.startY) > 4) {
          this.didDrag = true;
        }
        this.draggingNode.node.x = nx;
        this.draggingNode.node.y = ny;
        this.updatePositions();
        this.renderCapsule();
      });

      window.addEventListener('pointerup', () => {
        this.draggingNode = null;
      });

      this.svg.addEventListener('click', () => {
        if (this.didDrag) {
          this.didDrag = false;
          return;
        }
        this.selectedNodeId = null;
        this.selectedLinkId = null;
        this.updateNodeSelectionStyles();
        this.renderNodeInspector();
        this.renderHud();
      });
    }

    setTopology(topology) {
      this.topology = topology || { nodes: [], links: [] };
      for (const n of this.topology.nodes) {
        if (n._origX === undefined) n._origX = n.x;
        if (n._origY === undefined) n._origY = n.y;
      }
      this.selectedNodeId = null;
      this.selectedLinkId = null;
      this.renderGraph();
      this.renderNodeInspector();
    }

    setPacketState(eventObj, hopIdx, progress) {
      this.activeEvent = eventObj || null;
      this.activeHopIdx = hopIdx || 0;
      this.hopProgress = progress !== undefined ? progress : 0.5;
      this.updateActiveLinks();
      this.renderCapsule();
      this.renderHud();
    }

    renderGraph() {
      this.linksLayer.innerHTML = '';
      this.nodesLayer.innerHTML = '';
      this.linkElements.clear();
      this.nodeElements.clear();

      const nodeMap = Object.fromEntries(this.topology.nodes.map((n) => [n.id, n]));

      for (const link of this.topology.links) {
        const a = nodeMap[link.a];
        const b = nodeMap[link.b];
        if (!a || !b) continue;

        const g = svgEl('g', { class: 'topo-link-group', style: 'cursor:pointer;' });
        const hitLine = svgEl('line', {
          x1: a.x, y1: a.y, x2: b.x, y2: b.y,
          stroke: 'transparent', 'stroke-width': 14
        });
        const line = svgEl('line', {
          x1: a.x, y1: a.y, x2: b.x, y2: b.y,
          class: 'topo-link-line'
        });
        const midX = (a.x + b.x) / 2;
        const midY = (a.y + b.y) / 2;
        const label = svgEl('text', {
          x: midX, y: midY - 7,
          'text-anchor': 'middle',
          class: 'topo-link-label'
        }, [link.label || link.bandwidth || '']);

        g.appendChild(hitLine);
        g.appendChild(line);
        g.appendChild(label);
        g.addEventListener('click', (evt) => {
          evt.stopPropagation();
          this.selectedLinkId = (this.selectedLinkId === link.id) ? null : link.id;
          this.updateActiveLinks();
          this.renderHud();
        });
        this.linksLayer.appendChild(g);
        this.linkElements.set(link.id, { link, hitLine, line, label, a, b });
      }

      for (const node of this.topology.nodes) {
        const g = svgEl('g', {
          class: 'topo-node-group',
          transform: `translate(${node.x}, ${node.y})`
        });

        g.appendChild(svgEl('circle', {
          r: 31,
          class: 'topo-node-halo'
        }));
        g.appendChild(nodeIconGroup(node));
        g.appendChild(svgEl('text', {
          y: 38,
          'text-anchor': 'middle',
          class: 'topo-node-title'
        }, [node.label]));
        g.appendChild(svgEl('text', {
          y: 52,
          'text-anchor': 'middle',
          class: 'topo-node-sub'
        }, [node.ip || '']));

        g.addEventListener('pointerdown', (evt) => {
          evt.stopPropagation();
          this.didDrag = false;
          const pt = this.svg.createSVGPoint();
          pt.x = evt.clientX;
          pt.y = evt.clientY;
          const ctm = this.svg.getScreenCTM();
          const svgPt = ctm ? pt.matrixTransform(ctm.inverse()) : { x: node.x, y: node.y };
          this.draggingNode = { node, dx: svgPt.x - node.x, dy: svgPt.y - node.y, startX: node.x, startY: node.y };
        });

        g.addEventListener('click', (evt) => {
          evt.stopPropagation();
          if (this.didDrag) {
            this.didDrag = false;
            return;
          }
          this.selectedNodeId = (this.selectedNodeId === node.id) ? null : node.id;
          this.updateNodeSelectionStyles();
          this.renderNodeInspector();
        });

        this.nodesLayer.appendChild(g);
        this.nodeElements.set(node.id, { node, g });
      }

      this.updateActiveLinks();
      this.renderCapsule();
      this.renderHud();
    }

    updatePositions() {
      for (const { hitLine, line, label, a, b } of this.linkElements.values()) {
        if (hitLine) {
          hitLine.setAttribute('x1', a.x); hitLine.setAttribute('y1', a.y);
          hitLine.setAttribute('x2', b.x); hitLine.setAttribute('y2', b.y);
        }
        line.setAttribute('x1', a.x);
        line.setAttribute('y1', a.y);
        line.setAttribute('x2', b.x);
        line.setAttribute('y2', b.y);
        label.setAttribute('x', (a.x + b.x) / 2);
        label.setAttribute('y', (a.y + b.y) / 2 - 7);
      }
      for (const { node, g } of this.nodeElements.values()) {
        g.setAttribute('transform', `translate(${node.x}, ${node.y})`);
      }
    }

    updateNodeSelectionStyles() {
      for (const [id, item] of this.nodeElements.entries()) {
        item.g.classList.toggle('selected', id === this.selectedNodeId);
      }
    }

    /* Menyorot kabel jalur rute paket, hop yang sedang bergerak, dan kabel yang dipilih user */
    updateActiveLinks() {
      const hop = this.activeEvent && this.activeEvent.hops[this.activeHopIdx];
      for (const { link, line } of this.linkElements.values()) {
        const isCurrent = hop && (
          (link.a === hop.from && link.b === hop.to) ||
          (link.b === hop.from && link.a === hop.to) ||
          (hop.alsoTo && hop.alsoTo.some((extra) =>
            (link.a === hop.from && link.b === extra) || (link.b === hop.from && link.a === extra)
          ))
        );
        const isPath = this.activeEvent && this.activeEvent.hops.some((h) =>
          (link.a === h.from && link.b === h.to) || (link.b === h.from && link.a === h.to)
        );
        line.classList.toggle('active-hop', !!isCurrent);
        line.classList.toggle('active-path', !isCurrent && !!isPath);
        line.classList.toggle('selected-link', this.selectedLinkId === link.id);
      }
    }

    renderCapsule() {
      this.capsuleLayer.innerHTML = '';
      if (!this.activeEvent || !this.activeEvent.hops || this.activeEvent.hops.length === 0) return;

      const hop = this.activeEvent.hops[this.activeHopIdx];
      if (!hop) return;
      const nodeMap = Object.fromEntries(this.topology.nodes.map((n) => [n.id, n]));
      const targets = [hop.to, ...(hop.alsoTo || [])];

      const pkt = hop.dissected || this.activeEvent.packet;
      const color = hop.status === 'drop' ? '#f43f5e' : protoColor(pkt.protocol);

      targets.forEach((dstId, idx) => {
        const a = nodeMap[hop.from];
        const b = nodeMap[dstId];
        if (!a || !b) return;

        const t = Math.max(0, Math.min(1, this.hopProgress));
        const x = a.x + (b.x - a.x) * t;
        const y = a.y + (b.y - a.y) * t;

        const g = svgEl('g', { transform: `translate(${x}, ${y})`, style: 'cursor:pointer;' });
        g.addEventListener('click', (evt) => {
          evt.stopPropagation();
          if (this.callbacks.onInspectDiff) this.callbacks.onInspectDiff();
        });

        // Outer glowing packet capsule
        g.appendChild(svgEl('circle', {
          r: 13,
          fill: color,
          'fill-opacity': 0.24,
          stroke: color,
          'stroke-width': 2,
          filter: 'url(#packetGlow)'
        }));
        g.appendChild(svgEl('circle', { r: 5.5, fill: '#f8fafc' }));

        if (hop.status === 'drop' && t > 0.78) {
          g.appendChild(svgEl('text', {
            y: -20, 'text-anchor': 'middle', class: 'topo-drop-badge'
          }, ['✕ TTL=0 DROPPED']));
        } else if (idx === 0) {
          // Label informasi L2/L3 langsung di dekat kapsul; balik ke bawah bila kapsul dekat tepi atas SVG
          const pillWidth = 216;
          const pillY = y < 85 ? 20 : -58;
          const pillG = svgEl('g', { transform: `translate(${-pillWidth / 2}, ${pillY})` });
          pillG.appendChild(svgEl('rect', {
            width: pillWidth, height: 38, rx: 7,
            class: 'topo-pill-rect',
            fill: 'rgba(10, 15, 29, 0.94)',
            stroke: color, 'stroke-width': 1.3
          }));
          pillG.appendChild(svgEl('text', {
            x: 10, y: 15, class: 'topo-pill-title', fill: color
          }, [`#${pkt.number} ${pkt.protocol}  (${pkt.bytes.length}B)${pkt.ttl !== null ? `  TTL=${pkt.ttl}` : ''}`]));
          pillG.appendChild(svgEl('text', {
            x: 10, y: 29, class: 'topo-pill-mac'
          }, [`L2: ${pkt.srcMac.slice(-8)} -> ${pkt.dstMac.slice(-8)}`]));
          g.appendChild(pillG);
        }

        this.capsuleLayer.appendChild(g);
      });
    }

    /* Merender bar penjelasan perjalanan per-hop, stepper Hop prev/next, dan info link di bawah SVG */
    renderHud() {
      const selLink = this.selectedLinkId ? this.topology.links.find((l) => l.id === this.selectedLinkId) : null;
      const linkInfoBanner = selLink
        ? `<div class="topo-hud-detail" style="color:var(--accent);">🔗 Link Terpilih (${escapeHtml(selLink.a.toUpperCase())} ↔ ${escapeHtml(selLink.b.toUpperCase())}): Kapasitas/Volume <strong>${escapeHtml(selLink.bandwidth || '-')}</strong> · Latensi/Ukuran <strong>${escapeHtml(selLink.latency || '-')}</strong> · Label <strong>${escapeHtml(selLink.label || '-')}</strong></div>`
        : '';

      if (!this.activeEvent) {
        this.hudBar.innerHTML = `${linkInfoBanner}<div class="topo-hud-empty">Pilih atau kirim paket untuk melihat perjalanan hop-by-hop di jaringan.</div>`;
        return;
      }
      const hop = this.activeEvent.hops[this.activeHopIdx];
      const totalHops = this.activeEvent.hops.length;
      if (!hop) {
        this.hudBar.innerHTML = `
          ${linkInfoBanner}
          <div class="topo-hud-step">
            <span class="badge-pill">${escapeHtml(this.activeEvent.phaseLabel)}</span>
            <span>${escapeHtml(this.activeEvent.explanation)}</span>
          </div>`;
        return;
      }
      const diffTag = hop.diffSummary
        ? `<span class="badge-pill diff">Δ ${escapeHtml(hop.diffSummary)}</span>`
        : '';
      const diffBtn = (hop.changedBytes && hop.changedBytes.length)
        ? `<button class="hop-chip" id="btnOpenHopDiff">🔬 Lihat ${hop.changedBytes.length} Byte Berubah</button>`
        : '';

      this.hudBar.innerHTML = `
        ${linkInfoBanner}
        <div class="topo-hud-step">
          <div class="topo-hud-top">
            <span class="badge-pill ${hop.status === 'drop' ? 'danger' : ''}">Hop ${this.activeHopIdx + 1}/${totalHops}</span>
            <strong>${escapeHtml(hop.actionTitle)}</strong>
            ${diffTag}
          </div>
          <div class="topo-hud-detail">${escapeHtml(hop.detail)}</div>
        </div>
        ${(totalHops > 1 || diffBtn) ? `
          <div class="topo-hop-pills">
            ${totalHops > 1 ? `<button class="hop-chip" id="btnStepHopPrev" ${this.activeHopIdx <= 0 ? 'disabled' : ''}>◀ Hop</button>` : ''}
            ${this.activeEvent.hops.map((h, i) => `
              <button class="hop-chip ${i === this.activeHopIdx ? 'active' : ''} ${h.status === 'drop' ? 'drop' : ''}" data-hop-idx="${i}">
                Hop ${i + 1}: ${escapeHtml(h.from.toUpperCase())}→${escapeHtml(h.to.toUpperCase())}${h.changedBytes && h.changedBytes.length ? ' Δ' : ''}
              </button>
            `).join('')}
            ${totalHops > 1 ? `<button class="hop-chip" id="btnStepHopNext" ${this.activeHopIdx >= totalHops - 1 ? 'disabled' : ''}>Hop ▶</button>` : ''}
            ${diffBtn}
          </div>
        ` : ''}
      `;

      const prevHopBtn = this.hudBar.querySelector('#btnStepHopPrev');
      if (prevHopBtn && this.callbacks.onSelectHop) {
        prevHopBtn.addEventListener('click', () => {
          if (this.activeHopIdx > 0) this.callbacks.onSelectHop(this.activeHopIdx - 1);
        });
      }
      const nextHopBtn = this.hudBar.querySelector('#btnStepHopNext');
      if (nextHopBtn && this.callbacks.onSelectHop) {
        nextHopBtn.addEventListener('click', () => {
          if (this.activeHopIdx + 1 < totalHops) this.callbacks.onSelectHop(this.activeHopIdx + 1);
        });
      }

      const openDiff = this.hudBar.querySelector('#btnOpenHopDiff');
      if (openDiff && this.callbacks.onInspectDiff) {
        openDiff.addEventListener('click', () => this.callbacks.onInspectDiff());
      }

      this.hudBar.querySelectorAll('[data-hop-idx]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const idx = parseInt(btn.getAttribute('data-hop-idx'), 10);
          if (this.callbacks.onSelectHop) this.callbacks.onSelectHop(idx);
        });
      });
    }

    /* Merender drawer mengambang berisi Interface, MAC Table, Routing Table, & ARP Cache node terpilih */
    renderNodeInspector() {
      const node = this.topology.nodes.find((n) => n.id === this.selectedNodeId);
      if (!node) {
        this.nodeInspector.classList.add('hidden');
        this.nodeInspector.innerHTML = '';
        return;
      }
      this.nodeInspector.classList.remove('hidden');

      let tablesHtml = '';
      if (node.interfaces && node.interfaces.length) {
        tablesHtml += `
          <div class="drawer-section">
            <div class="drawer-sec-title">Interfaces</div>
            <table class="mini-table">
              <thead><tr><th>Iface</th><th>IP</th><th>MAC</th></tr></thead>
              <tbody>
                ${node.interfaces.map((i) => `<tr><td>${escapeHtml(i.name)}</td><td class="mono">${escapeHtml(i.ip)}</td><td class="mono">${escapeHtml(i.mac)}</td></tr>`).join('')}
              </tbody>
            </table>
          </div>`;
      }
      if (node.macTable && node.macTable.length) {
        tablesHtml += `
          <div class="drawer-section">
            <div class="drawer-sec-title">MAC Address Table (L2)</div>
            <table class="mini-table">
              <thead><tr><th>MAC</th><th>Port</th><th>VLAN</th></tr></thead>
              <tbody>
                ${node.macTable.map((m) => `<tr><td class="mono">${escapeHtml(m.mac)}</td><td>${escapeHtml(m.port)}</td><td>${m.vlan}</td></tr>`).join('')}
              </tbody>
            </table>
          </div>`;
      }
      if (node.routingTable && node.routingTable.length) {
        tablesHtml += `
          <div class="drawer-section">
            <div class="drawer-sec-title">Routing Table (L3)</div>
            <table class="mini-table">
              <thead><tr><th>Destination</th><th>Next Hop</th><th>Iface</th></tr></thead>
              <tbody>
                ${node.routingTable.map((r) => `<tr><td class="mono">${escapeHtml(r.dest)}</td><td class="mono">${escapeHtml(r.nextHop)}</td><td>${escapeHtml(r.iface)}</td></tr>`).join('')}
              </tbody>
            </table>
          </div>`;
      }
      if (node.arpTable && node.arpTable.length) {
        tablesHtml += `
          <div class="drawer-section">
            <div class="drawer-sec-title">ARP Cache</div>
            <table class="mini-table">
              <thead><tr><th>IP</th><th>MAC</th><th>Iface</th></tr></thead>
              <tbody>
                ${node.arpTable.map((a) => `<tr><td class="mono">${escapeHtml(a.ip)}</td><td class="mono">${escapeHtml(a.mac)}</td><td>${escapeHtml(a.iface)}</td></tr>`).join('')}
              </tbody>
            </table>
          </div>`;
      }
      if (node.txCount > 0 || node.rxCount > 0) {
        tablesHtml += `
          <div class="drawer-section">
            <div class="drawer-sec-title">Statistik Capture</div>
            <div class="mono" style="font-size:12px;color:var(--text-main);">Tx: ${node.txCount} pkt | Rx: ${node.rxCount} pkt | Total: ${((node.bytes || 0) / 1024).toFixed(2)} KB</div>
          </div>`;
      }

      this.nodeInspector.innerHTML = `
        <div class="drawer-header">
          <div>
            <div class="drawer-title">${escapeHtml(node.label)}</div>
            <div class="drawer-sub">${escapeHtml((node.type || 'host').toUpperCase())} — ${escapeHtml(node.ip)}</div>
          </div>
          <button class="icon-btn" id="closeNodeDrawer" title="Tutup">✕</button>
        </div>
        ${tablesHtml}
      `;
      const closeBtn = this.nodeInspector.querySelector('#closeNodeDrawer');
      if (closeBtn) {
        closeBtn.addEventListener('click', () => {
          this.selectedNodeId = null;
          this.updateNodeSelectionStyles();
          this.renderNodeInspector();
        });
      }
    }
  }

  NetViz.TopologyView = TopologyView;
})(window);
