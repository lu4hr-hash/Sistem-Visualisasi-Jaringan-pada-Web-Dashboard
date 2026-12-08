/**
 * encapsulation.js — Visualisasi Enkapsulasi OSI & Gelombang Sinyal Fisik L1 (Panel 2 Tab 2)
 * Menampilkan bar proporsi byte tiap layer, animasi pembungkusan L7->L1 / L1->L7, kartu interaktif
 * peran protokol, serta kanvas sinyal tegangan fisik IEEE 802.3 Manchester / NRZ-Level per bit.
 */
(function (global) {
  'use strict';

  const NetViz = (global.NetViz = global.NetViz || {});

  /* Warna aksen adaptif via CSS variable --osi-* agar kontras terjaga di mode Dark maupun Light */
  const OSI_COLORS = {
    7: { bg: 'rgba(56, 189, 248, 0.14)', border: 'var(--osi-7)', text: 'var(--osi-7)', label: 'L7 Application (Data)' },
    4: { bg: 'rgba(167, 139, 250, 0.14)', border: 'var(--osi-4)', text: 'var(--osi-4)', label: 'L4 Transport (Segment/Datagram)' },
    3: { bg: 'rgba(52, 211, 153, 0.14)', border: 'var(--osi-3)', text: 'var(--osi-3)', label: 'L3 Network (Packet)' },
    2: { bg: 'rgba(251, 191, 36, 0.14)', border: 'var(--osi-2)', text: 'var(--osi-2)', label: 'L2 Data Link (Frame)' },
    1: { bg: 'rgba(244, 114, 182, 0.14)', border: 'var(--osi-1)', text: 'var(--osi-1)', label: 'L1 Physical (Bit Signal)' }
  };

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  class EncapsulationView {
    constructor(container, callbacks) {
      this.container = container;
      this.callbacks = callbacks || {};
      this.packet = null;
      this.activeLayerIdx = null;
      this.selectedOsi = null;
      this.direction = 'encap'; // 'encap' (Sender L7->L1) | 'decap' (Receiver L1->L7)
      this.encoding = 'manchester'; // 'manchester' | 'nrz'
      this.hoverBitIdx = -1;
      this.waveformBits = [];
      this.animStep = -1;
      this.animTimer = null;

      if (typeof ResizeObserver !== 'undefined' && this.container) {
        this.resizeObs = new ResizeObserver(() => {
          if ((this.container.clientWidth || 0) > 0 && this.packet) {
            this.drawWaveform();
          }
        });
        this.resizeObs.observe(this.container);
      }
    }

    setPacket(packet) {
      this.packet = packet || null;
      this.stopAnimation();
      this.render();
    }

    stopAnimation() {
      if (this.animTimer) {
        clearInterval(this.animTimer);
        this.animTimer = null;
      }
      this.animStep = -1;
    }

    playStepAnimation() {
      if (!this.packet) return;
      this.stopAnimation();
      const totalSteps = 5; // L7, L4, L3, L2, L1
      this.animStep = 0;
      this.render();
      this.animTimer = setInterval(() => {
        this.animStep++;
        if (this.animStep >= totalSteps) {
          this.stopAnimation();
        }
        this.render();
      }, 950);
    }

    render() {
      if (!this.packet) {
        this.container.innerHTML = '<div class="empty-state">Pilih sebuah paket untuk memvisualisasikan enkapsulasi OSI & sinyal Layer 1.</div>';
        return;
      }

      const pkt = this.packet;
      const layers = pkt.layers || [];
      const totalBytes = Math.max(1, pkt.bytes.length);

      // Compute header vs payload efficiency
      const appLayer = layers.find((l) => l.osiLayer === 7);
      const payloadBytes = appLayer ? (appLayer.byteEnd - appLayer.byteStart) : 0;
      const headerBytes = totalBytes - payloadBytes;
      const efficiencyPct = ((payloadBytes / totalBytes) * 100).toFixed(1);
      const mtuPct = Math.min(100, ((totalBytes / 1500) * 100)).toFixed(1);

      // Build Proportional Anatomy Bar segments
      const segmentsHtml = layers.map((layer, idx) => {
        const len = Math.max(1, layer.byteEnd - layer.byteStart);
        const pct = Math.max(4, (len / totalBytes) * 100);
        const style = OSI_COLORS[layer.osiLayer] || OSI_COLORS[7];
        return `
          <button class="anatomy-seg ${this.activeLayerIdx === idx ? 'selected' : ''}"
            data-layer-idx="${idx}"
            style="flex:${pct}; background:${style.bg}; border-color:${style.border}; color:${style.text};"
            title="${escapeHtml(layer.name)} (${len} bytes)">
            <span class="seg-title">L${layer.osiLayer} ${escapeHtml(layer.id.toUpperCase())}</span>
            <span class="seg-bytes">${len}B</span>
          </button>`;
      }).join('');

      // Build Encapsulation / Decapsulation Layer Stack
      const osiOrder = this.direction === 'encap' ? [7, 4, 3, 2, 1] : [1, 2, 3, 4, 7];
      const activeOsiTarget = this.animStep >= 0 ? osiOrder[this.animStep] : null;

      const stackHtml = osiOrder.map((osiNum, stepPos) => {
        const matchingLayers = layers.filter((l) => l.osiLayer === osiNum);
        const style = OSI_COLORS[osiNum];
        const isAnimFocus = activeOsiTarget === osiNum;
        const isVisited = this.animStep >= 0 && stepPos <= this.animStep;

        if (osiNum === 1) {
          const preambleHex = '55 55 55 55 55 55 55 D5';
          const totalBits = (pkt.bytes.length + 8 + 4) * 8; // +8B Preamble/SFD +4B FCS
          return `
            <div class="osi-card clickable ${this.selectedOsi === 1 ? 'osi-selected' : ''} ${isAnimFocus ? 'anim-focus' : ''} ${isVisited ? 'anim-visited' : ''}"
                 data-osi-num="1"
                 style="border-left:4px solid ${style.border};">
              <div class="osi-card-head">
                <span class="osi-badge" style="background:${style.bg};color:${style.text};border-color:${style.border};">L1 Physical</span>
                <strong>Transmisi Bit ke Media Fisik (${totalBits} bits di wire)</strong>
                <span class="mono muted-text">Preamble + SFD + Frame + FCS</span>
              </div>
              <div class="osi-card-body">
                <div class="encap-wrap-visual">
                  <span class="wrap-chip l1">Preamble & SFD: ${preambleHex}</span>
                  <span class="wrap-chip l2">L2 Frame (${pkt.bytes.length}B)</span>
                  <span class="wrap-chip l1">FCS CRC32 (4B)</span>
                </div>
                <div class="waveform-toolbar">
                  <span>Modulasi Sinyal Lapisan Fisik (arahkan kursor ke gelombang untuk membaca bit):</span>
                  <div class="seg-btn-group">
                    <button class="mini-pill ${this.encoding === 'manchester' ? 'active' : ''}" data-enc="manchester">Manchester (IEEE 802.3)</button>
                    <button class="mini-pill ${this.encoding === 'nrz' ? 'active' : ''}" data-enc="nrz">NRZ-Level</button>
                  </div>
                </div>
                <canvas id="l1WaveformCanvas" class="waveform-canvas" height="122"></canvas>
                <div class="wf-hover-bar mono" id="wfHoverInfo">Arahkan kursor pada sinyal di atas untuk melihat nilai bit &amp; transisi tegangannya.</div>
              </div>
            </div>`;
        }

        const layerDescMap = {
          7: 'Data pengguna/aplikasi murni sebelum dibungkus header transport.',
          4: 'Menambahkan Port Sumber/Tujuan, Sequence/Ack atau Length untuk pengiriman end-to-end.',
          3: 'Menambahkan Alamat IP Sumber/Tujuan & TTL untuk routing antar jaringan.',
          2: 'Membungkus menjadi Frame dengan MAC Address hop saat ini dan EtherType.'
        };
        const layerRoleEdu = {
          7: 'L7 Application menghasilkan data yang dimengerti program (mis. HTTP GET atau DNS Query).',
          4: 'L4 Transport memecah data dan menambahkan nomor Port agar OS tahu aplikasi tujuan.',
          3: 'L3 Network menambahkan alamat IP logis & TTL agar router bisa meneruskan lintas jaringan.',
          2: 'L2 Data Link menambahkan MAC Address fisik hop-saat-ini untuk pengiriman di segmen kabel/Wi-Fi lokal.'
        };

        const title = matchingLayers.length
          ? matchingLayers.map((l) => l.name).join(' + ')
          : `Tidak ada header ${style.label} pada paket ini`;

        const summary = matchingLayers.length
          ? matchingLayers.map((l) => l.summary).join(' | ')
          : layerDescMap[osiNum];

        // Visual Russian-doll wrapping blocks
        const wrapChips = [];
        if (osiNum <= 2 && layers.some((l) => l.osiLayer === 2)) wrapChips.push('<span class="wrap-chip l2">Eth Hdr (14B)</span>');
        if (osiNum <= 3 && layers.some((l) => l.osiLayer === 3)) wrapChips.push('<span class="wrap-chip l3">IP / Control Hdr</span>');
        if (osiNum <= 4 && layers.some((l) => l.osiLayer === 4)) wrapChips.push('<span class="wrap-chip l4">TCP/UDP Hdr</span>');
        if (layers.some((l) => l.osiLayer === 7)) wrapChips.push('<span class="wrap-chip l7">App Payload</span>');

        const pduName = osiNum === 7 ? 'Data / Message' : osiNum === 4 ? 'Segment / Datagram' : osiNum === 3 ? 'Packet' : 'Frame';
        const isSelectedOsi = this.selectedOsi === osiNum;

        return `
          <div class="osi-card clickable ${isSelectedOsi ? 'osi-selected' : ''} ${matchingLayers.length ? '' : 'dimmed'} ${isAnimFocus ? 'anim-focus' : ''} ${isVisited ? 'anim-visited' : ''}"
               data-osi-num="${osiNum}"
               style="border-left:4px solid ${style.border};">
            <div class="osi-card-head">
              <span class="osi-badge" style="background:${style.bg};color:${style.text};border-color:${style.border};">L${osiNum} ${pduName}</span>
              <strong>${escapeHtml(title)}</strong>
              <span class="mono muted-text">${matchingLayers.reduce((acc, l) => acc + (l.byteEnd - l.byteStart), 0)} bytes</span>
            </div>
            <div class="osi-card-body">
              <div class="osi-summary">${escapeHtml(summary)}</div>
              <div class="encap-wrap-visual">${wrapChips.join('<span class="wrap-plus">+</span>')}</div>
              ${isSelectedOsi ? `
                <div class="osi-layer-detail-box">
                  <span><strong>Peran Layer ${osiNum}:</strong> ${layerRoleEdu[osiNum]}</span>
                  ${matchingLayers.length ? `<button class="btn-accent-sm" data-inspect-osi="${osiNum}">🔬 Bedah Field Layer ${osiNum} di Hex &amp; Bit</button>` : ''}
                </div>
              ` : ''}
            </div>
          </div>`;
      }).join('');

      this.container.innerHTML = `
        <div class="encap-container">
          <div class="view-guide-banner">
            <div>
              <strong>Cara Memahami Enkapsulasi:</strong>
              Saat mengirim, data dibungkus header bertahap dari <strong>L7 → L1</strong> (<em>Enkapsulasi</em>); saat diterima, tiap header dibuka dari <strong>L1 → L7</strong> (<em>Dekapsulasi</em>).
              Klik segmen bar warna atau salah satu kartu layer di bawah untuk melihat peran protokolnya, atau tekan <strong>▶ Animasikan Lapisan</strong>.
            </div>
          </div>
          <div class="panel-header-row">
            <div>
              <h3>Proporsi Byte & Efisiensi Paket (#${pkt.number} — ${pkt.protocol})</h3>
              <p class="sub-hint">Total Frame: <strong>${totalBytes} B</strong> · Header Overhead: <strong>${headerBytes} B</strong> · Payload Efektif: <strong>${payloadBytes} B (${efficiencyPct}%)</strong> · Utilisasi MTU 1500B: <strong>${mtuPct}%</strong></p>
            </div>
            <div class="encap-controls">
              <div class="seg-btn-group">
                <button class="mini-pill ${this.direction === 'encap' ? 'active' : ''}" data-dir="encap">Enkapsulasi (Pengirim L7→L1)</button>
                <button class="mini-pill ${this.direction === 'decap' ? 'active' : ''}" data-dir="decap">Dekapsulasi (Penerima L1→L7)</button>
              </div>
              <button class="btn-accent-sm" id="btnAnimOsi">${this.animTimer ? '⏹ Hentikan' : '▶ Animasikan Lapisan'}</button>
            </div>
          </div>

          <div class="anatomy-bar">${segmentsHtml}</div>
          <div class="mtu-track">
            <div class="mtu-fill" style="width:${mtuPct}%"></div>
            <span class="mtu-label">MTU Ethernet Standard: ${totalBytes} / 1500 Bytes (${mtuPct}%)</span>
          </div>

          <div class="osi-stack-list">${stackHtml}</div>
        </div>
      `;

      // Bind handlers
      this.container.querySelectorAll('[data-dir]').forEach((btn) => {
        btn.addEventListener('click', () => {
          this.direction = btn.getAttribute('data-dir');
          this.stopAnimation();
          this.render();
        });
      });

      this.container.querySelectorAll('[data-enc]').forEach((btn) => {
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          this.encoding = btn.getAttribute('data-enc');
          this.drawWaveform();
          this.container.querySelectorAll('[data-enc]').forEach((b) =>
            b.classList.toggle('active', b.getAttribute('data-enc') === this.encoding)
          );
        });
      });

      const animBtn = this.container.querySelector('#btnAnimOsi');
      if (animBtn) {
        animBtn.addEventListener('click', () => {
          if (this.animTimer) {
            this.stopAnimation();
            this.render();
          } else {
            this.playStepAnimation();
          }
        });
      }

      this.container.querySelectorAll('[data-layer-idx]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const idx = parseInt(btn.getAttribute('data-layer-idx'), 10);
          this.activeLayerIdx = idx;
          const lyr = layers[idx];
          if (lyr) this.selectedOsi = lyr.osiLayer;
          if (this.callbacks.onSelectLayer) this.callbacks.onSelectLayer(idx);
          this.render();
        });
      });

      this.container.querySelectorAll('[data-osi-num]').forEach((card) => {
        card.addEventListener('click', (e) => {
          if (e.target.closest('button') || e.target.tagName === 'CANVAS') return;
          const osi = parseInt(card.getAttribute('data-osi-num'), 10);
          this.selectedOsi = (this.selectedOsi === osi) ? null : osi;
          this.render();
        });
      });

      this.container.querySelectorAll('[data-inspect-osi]').forEach((btn) => {
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          const osi = parseInt(btn.getAttribute('data-inspect-osi'), 10);
          if (this.callbacks.onInspectOsi) this.callbacks.onInspectOsi(osi);
        });
      });

      const wfCanvas = this.container.querySelector('#l1WaveformCanvas');
      if (wfCanvas) {
        wfCanvas.addEventListener('mousemove', (e) => {
          const rect = wfCanvas.getBoundingClientRect();
          const x = e.clientX - rect.left;
          const padLeft = 46;
          const padRight = 14;
          const plotW = Math.max(1, rect.width - padLeft - padRight);
          const idx = Math.floor(((x - padLeft) / plotW) * this.waveformBits.length);
          if (idx >= 0 && idx < this.waveformBits.length) {
            this.hoverBitIdx = idx;
            this.drawWaveform();
            const info = this.container.querySelector('#wfHoverInfo');
            if (info) {
              const bVal = this.waveformBits[idx];
              const byteIdx = Math.floor(idx / 8);
              const bitInByte = 7 - (idx % 8);
              const srcLabel = byteIdx === 0
                ? 'SFD (0xD5)'
                : (byteIdx - 1 < this.packet.bytes.length
                  ? `Byte Frame #${byteIdx - 1} (0x${this.packet.bytes[byteIdx - 1].toString(16).padStart(2, '0')})`
                  : 'Frame Byte');
              const sigRule = this.encoding === 'manchester'
                ? (bVal === 1 ? 'Manchester: transisi naik (-V → +V)' : 'Manchester: transisi turun (+V → -V)')
                : (bVal === 1 ? 'NRZ-Level: tegangan konstan tinggi (+V)' : 'NRZ-Level: tegangan konstan rendah (-V)');
              info.textContent = `Bit #${idx} (nilai = ${bVal}) · ${srcLabel} bit-${bitInByte} · ${sigRule}`;
            }
          }
        });
        wfCanvas.addEventListener('mouseleave', () => {
          this.hoverBitIdx = -1;
          this.drawWaveform();
          const info = this.container.querySelector('#wfHoverInfo');
          if (info) info.textContent = 'Arahkan kursor pada sinyal di atas untuk melihat nilai bit & transisi tegangannya.';
        });
      }

      this.drawWaveform();
    }

    /* Menggambar gelombang sinyal biner Layer 1 (SFD + 3 byte pertama frame) di Canvas HDPI */
    drawWaveform() {
      const canvas = this.container.querySelector('#l1WaveformCanvas');
      if (!canvas || !this.packet) return;

      const cs = getComputedStyle(this.container);
      const textMain = (cs.getPropertyValue('--text-main') || '#e2e8f0').trim();
      const textMuted = (cs.getPropertyValue('--text-muted') || '#94a3b8').trim();
      const accent = (cs.getPropertyValue('--accent') || '#38bdf8').trim();
      const osi1 = (cs.getPropertyValue('--osi-1') || '#f472b6').trim();

      const dpr = window.devicePixelRatio || 1;
      const cssW = canvas.clientWidth || 760;
      const cssH = 118;
      canvas.width = cssW * dpr;
      canvas.height = cssH * dpr;

      const ctx = canvas.getContext('2d');
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, cssW, cssH);

      // Extract SFD byte (0xD5) + first 3 packet bytes = 32 bits of actual wire bitstream
      const sampleBytes = [0xd5, ...Array.from(this.packet.bytes.slice(0, 3))];
      const bits = [];
      for (const b of sampleBytes) {
        for (let bit = 7; bit >= 0; bit--) {
          bits.push((b >>> bit) & 1);
        }
      }
      this.waveformBits = bits;

      const padLeft = 46;
      const padRight = 14;
      const plotW = cssW - padLeft - padRight;
      const bitW = plotW / bits.length;
      const highY = 34;
      const midY = 64;
      const lowY = 94;

      if (this.hoverBitIdx >= 0 && this.hoverBitIdx < bits.length) {
        ctx.fillStyle = 'rgba(56, 189, 248, 0.16)';
        ctx.fillRect(padLeft + this.hoverBitIdx * bitW, 4, bitW, 102);
      }

      // Reference voltage lines
      ctx.strokeStyle = 'rgba(148,163,184,0.16)';
      ctx.lineWidth = 1;
      [highY, midY, lowY].forEach((y) => {
        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(cssW - padRight, y);
        ctx.stroke();
      });

      ctx.fillStyle = textMuted;
      ctx.font = '10px Consolas, monospace';
      ctx.fillText('+V', 14, highY + 3);
      ctx.fillText(' 0', 14, midY + 3);
      ctx.fillText('-V', 14, lowY + 3);

      // Batas antar bit & byte
      bits.forEach((bit, i) => {
        const x = padLeft + i * bitW;
        ctx.strokeStyle = i % 8 === 0 ? 'rgba(244, 114, 182, 0.35)' : 'rgba(148,163,184,0.12)';
        ctx.beginPath();
        ctx.moveTo(x, 18);
        ctx.lineTo(x, 106);
        ctx.stroke();

        ctx.fillStyle = i < 8 ? osi1 : textMain;
        ctx.font = 'bold 10px Consolas, monospace';
        ctx.textAlign = 'center';
        ctx.fillText(String(bit), x + bitW / 2, 16);
      });

      ctx.textAlign = 'left';
      ctx.fillStyle = textMuted;
      ctx.font = '10px sans-serif';
      ctx.fillText('SFD (0xD5)', padLeft, 114);
      ctx.fillText('Byte 0..2 Frame Header →', padLeft + 8 * bitW + 4, 114);

      // Menggambar garis transisi tegangan sinyal Manchester / NRZ
      ctx.strokeStyle = accent;
      ctx.lineWidth = 2.2;
      ctx.beginPath();

      let lastY = midY;
      bits.forEach((bit, i) => {
        const x0 = padLeft + i * bitW;
        const xMid = x0 + bitW / 2;
        const x1 = x0 + bitW;

        if (this.encoding === 'manchester') {
          // IEEE 802.3 Manchester: 0 -> high-to-low, 1 -> low-to-high
          const firstY = bit === 0 ? highY : lowY;
          const secondY = bit === 0 ? lowY : highY;
          if (i === 0) ctx.moveTo(x0, firstY);
          else if (lastY !== firstY) ctx.lineTo(x0, firstY);
          ctx.lineTo(xMid, firstY);
          ctx.lineTo(xMid, secondY);
          ctx.lineTo(x1, secondY);
          lastY = secondY;
        } else {
          // NRZ-Level: 1 -> +V, 0 -> -V
          const levelY = bit === 1 ? highY : lowY;
          if (i === 0) ctx.moveTo(x0, levelY);
          else if (lastY !== levelY) ctx.lineTo(x0, levelY);
          ctx.lineTo(x1, levelY);
          lastY = levelY;
        }
      });
      ctx.stroke();
    }
  }

  NetViz.EncapsulationView = EncapsulationView;
})(window);
