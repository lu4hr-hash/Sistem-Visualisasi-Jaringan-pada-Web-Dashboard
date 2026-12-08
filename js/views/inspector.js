/**
 * inspector.js — Inspektur Paket Mendalam (Panel 2 Tab 3: Header Bit & Hex Diff)
 * Menyinkronkan 3 representasi secara real-time saat kursor diarahkan atau diklik:
 * 1) Diagram Bit Header standar RFC (baris 32-bit berangka)
 * 2) Protocol Tree berjenjang (bisa dibuka/tutup)
 * 3) Hex / Binary / ASCII Byte Dump berwarna OSI dengan sorotan Mutasi Hop & Pencarian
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

  class InspectorView {
    constructor(container) {
      this.container = container;
      this.packet = null;
      this.changedBytesSet = new Set();
      this.diffSummary = '';
      this.hexSearch = '';
      this.dumpMode = 'hex'; // 'hex' | 'bin'
      this.layoutMode = 'auto'; // 'auto' | 'split' | 'stacked'
      this.selectedField = null;
      this.collapsedLayers = new Set();
      this.allFields = [];
      this.lastBytesPerRow = null;
      this.showGuide = true;

      if (typeof ResizeObserver !== 'undefined' && this.container) {
        this.resizeObs = new ResizeObserver(() => {
          const w = this.container.clientWidth || 0;
          if (!w || !this.packet) return;
          const bpr = this.getBytesPerRow();
          if (this.lastBytesPerRow !== null && this.lastBytesPerRow !== bpr) {
            this.lastBytesPerRow = bpr;
            const scrollEl = this.container.querySelector('.hex-dump-scroll');
            if (scrollEl) {
              scrollEl.innerHTML = this.renderHexDumpSection();
              this.bindHexByteListeners();
              this.highlightRange(this.selectedField);
            }
          } else {
            this.lastBytesPerRow = bpr;
          }
        });
        this.resizeObs.observe(this.container);
      }
    }

    setPacket(packet, changedBytes, diffSummary) {
      this.packet = packet || null;
      this.changedBytesSet = new Set(changedBytes || []);
      this.diffSummary = diffSummary || '';
      this.selectedField = null;
      this.allFields = [];
      if (this.packet && this.packet.layers) {
        for (const layer of this.packet.layers) {
          for (const f of layer.fields) {
            this.allFields.push({ layer, field: f });
          }
        }
        const defaultEntry = this.allFields.find((e) => e.field.id === 'ip.src') || this.allFields[0];
        if (defaultEntry) this.selectedField = defaultEntry.field;
      }
      this.render();
    }

    /* Membuka dan menggulir ke field pertama lapisan OSI tertentu saat user melompat dari panel lain */
    focusOsiLayer(osiNum) {
      if (!this.packet || !this.packet.layers) return;
      const targetLayer = this.packet.layers.find((l) => l.osiLayer === osiNum);
      if (!targetLayer) return;
      this.collapsedLayers.delete(targetLayer.id);
      if (targetLayer.fields && targetLayer.fields.length) {
        this.selectedField = targetLayer.fields[0];
      }
      this.render();
      if (this.selectedField && this.selectedField.id) {
        const firstRow = this.container.querySelector(`[data-field-id="${CSS.escape(this.selectedField.id)}"]`);
        if (firstRow) firstRow.scrollIntoView({ block: 'nearest' });
      }
    }

    findFieldAtByte(byteIdx) {
      let best = null;
      let bestSpan = Infinity;
      for (const entry of this.allFields) {
        const f = entry.field;
        if (byteIdx >= f.byteStart && byteIdx < f.byteEnd) {
          const span = f.byteEnd - f.byteStart;
          if (span <= bestSpan) {
            bestSpan = span;
            best = f;
          }
        }
      }
      return best;
    }

    highlightRange(field) {
      const start = field ? field.byteStart : -1;
      const end = field ? field.byteEnd : -1;
      const fId = field ? field.id : null;

      this.container.querySelectorAll('[data-byte-idx]').forEach((el) => {
        const idx = parseInt(el.getAttribute('data-byte-idx'), 10);
        el.classList.toggle('byte-highlight', idx >= start && idx < end);
      });
      this.container.querySelectorAll('[data-field-id]').forEach((el) => {
        el.classList.toggle('field-highlight', el.getAttribute('data-field-id') === fId);
      });

      const callout = this.container.querySelector('#fieldDetailCallout');
      if (callout) {
        if (!field) {
          callout.innerHTML = '<span class="muted-text">Arahkan kursor atau klik field di Tree, Diagram Bit RFC, atau Hex Dump untuk melihat detail byte & bit.</span>';
        } else {
          const slice = this.packet.bytes.subarray(field.byteStart, Math.min(this.packet.bytes.length, field.byteEnd));
          const hexPreview = Array.from(slice.slice(0, 12)).map((b) => b.toString(16).padStart(2, '0')).join(' ') + (slice.length > 12 ? ' ...' : '');
          const binPreview = slice.length <= 2
            ? Array.from(slice).map((b) => b.toString(2).padStart(8, '0')).join(' ')
            : `${slice[0].toString(2).padStart(8, '0')} ...`;
          let touchesDiff = false;
          for (let b = field.byteStart; b < field.byteEnd; b++) {
            if (this.changedBytesSet.has(b)) { touchesDiff = true; break; }
          }
          callout.innerHTML = `
            <div class="callout-top">
              <strong>${escapeHtml(field.name)}</strong>
              <span class="mono badge-mini">Bytes [${field.byteStart}..${Math.max(field.byteStart, field.byteEnd - 1)}] (${Math.max(1, field.byteEnd - field.byteStart)}B / ${field.bitLength}b)</span>
              <span class="mono badge-mini">Hex: ${escapeHtml(hexPreview)}</span>
              <span class="mono badge-mini">Bin: ${escapeHtml(binPreview)}</span>
              ${touchesDiff ? '<span class="badge-pill diff">⚡ Berubah di Hop Ini</span>' : ''}
            </div>
            <div class="callout-val mono">${escapeHtml(field.display)}</div>
            <div class="callout-desc">${escapeHtml(field.description)}</div>
          `;
        }
      }
    }

    renderBitGridSection() {
      const schemas = NetViz.Protocols.BIT_SCHEMAS;
      const schemaLayers = (this.packet.layers || []).filter((l) => l.headerBitsSchema && schemas[l.headerBitsSchema]);
      if (!schemaLayers.length) {
        return '<div class="muted-text" style="padding:10px;">Tidak ada skema diagram bit standar untuk lapisan paket ini.</div>';
      }

      const rulerNums = [];
      for (let b = 0; b < 32; b++) {
        rulerNums.push(`<div class="bit-tick ${b % 8 === 0 ? 'byte-boundary' : ''}">${b}</div>`);
      }

      return schemaLayers.map((layer) => {
        const schema = schemas[layer.headerBitsSchema];
        const fieldMap = Object.fromEntries(layer.fields.map((f) => [f.id, f]));
        const rowsHtml = schema.rows.map((row) => {
          const cells = row.map((cell) => {
            const f = cell.fieldId ? fieldMap[cell.fieldId] : null;
            const valText = f ? f.display : '';
            const statusClass = f && f.status === 'invalid' ? 'bit-invalid' : f && f.status === 'valid' ? 'bit-valid' : '';
            return `
              <div class="bit-cell osi-bg-${layer.osiLayer} ${cell.muted ? 'muted' : ''} ${statusClass}"
                   style="grid-column: span ${cell.bits};"
                   ${f ? `data-field-id="${escapeHtml(f.id)}"` : ''}
                   title="${escapeHtml(cell.label)}${valText ? ': ' + escapeHtml(valText) : ''}">
                <span class="bit-cell-name">${escapeHtml(cell.label)}</span>
                ${valText ? `<span class="bit-cell-val mono">${escapeHtml(valText)}</span>` : ''}
              </div>`;
          }).join('');
          return `<div class="bit-row">${cells}</div>`;
        }).join('');

        return `
          <div class="bit-schema-card">
            <div class="bit-schema-inner">
              <div class="bit-schema-title">
                <span class="osi-dot osi-${layer.osiLayer}"></span>
                ${escapeHtml(schema.title)}
              </div>
              <div class="bit-ruler">${rulerNums.join('')}</div>
              <div class="bit-grid">${rowsHtml}</div>
            </div>
          </div>`;
      }).join('');
    }

    renderProtocolTreeSection() {
      return (this.packet.layers || []).map((layer) => {
        const isCollapsed = this.collapsedLayers.has(layer.id);
        const fieldsHtml = layer.fields.map((f) => {
          const statusCls = f.status === 'valid' ? 'status-valid' : f.status === 'invalid' ? 'status-invalid' : f.status === 'warn' ? 'status-warn' : '';
          return `
            <div class="tree-field-row ${statusCls}" data-field-id="${escapeHtml(f.id)}">
              <span class="tree-field-name">${escapeHtml(f.name)}</span>
              <span class="tree-field-val mono">${escapeHtml(f.display)}</span>
              <span class="tree-field-range mono">${f.byteStart}..${Math.max(f.byteStart, f.byteEnd - 1)}</span>
            </div>`;
        }).join('');

        return `
          <div class="tree-layer-box">
            <button class="tree-layer-header" data-toggle-layer="${escapeHtml(layer.id)}">
              <span class="tree-caret">${isCollapsed ? '▸' : '▾'}</span>
              <span class="osi-dot osi-${layer.osiLayer}"></span>
              <span class="tree-layer-name">${escapeHtml(layer.name)}</span>
              <span class="tree-layer-summary mono">${escapeHtml(layer.summary)}</span>
            </button>
            <div class="tree-layer-body ${isCollapsed ? 'hidden' : ''}">
              ${fieldsHtml}
            </div>
          </div>`;
      }).join('');
    }

    getBytesPerRow() {
      const containerW = (this.container && this.container.clientWidth) ? this.container.clientWidth : 820;
      const isSideBySide = (this.layoutMode === 'split') || (this.layoutMode === 'auto' && containerW > 720);
      const paneW = isSideBySide ? (containerW * 0.45) : containerW;
      const isNarrow = paneW < 540;
      if (this.dumpMode === 'bin') return isNarrow ? 4 : 8;
      return isNarrow ? 8 : 16;
    }

    renderHexDumpSection() {
      const bytes = this.packet.bytes;
      const map = this.packet.byteLayerMap;
      const perRow = this.getBytesPerRow();
      const half = perRow / 2;
      const rows = [];

      /* Pencarian byte fleksibel: mendukung 1 byte hex ("c0"), barisan hex ("c0 a8" / "c0a8"), maupun teks ASCII */
      const searchQ = (this.hexSearch || '').trim().toLowerCase();
      const searchMatches = new Set();
      if (searchQ) {
        const hexFull = Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
        const hexClean = searchQ.replace(/\s+/g, '');
        if (/^[0-9a-f]{2,}$/i.test(hexClean) && hexClean.length % 2 === 0) {
          const seqBytes = hexClean.length / 2;
          for (let startPos = hexFull.indexOf(hexClean); startPos !== -1; startPos = hexFull.indexOf(hexClean, startPos + 2)) {
            if (startPos % 2 === 0) {
              const bStart = startPos / 2;
              for (let k = 0; k < seqBytes; k++) searchMatches.add(bStart + k);
            }
          }
        }
        const asciiFull = Array.from(bytes).map((b) => (b >= 32 && b <= 126) ? String.fromCharCode(b).toLowerCase() : '.').join('');
        for (let pos = asciiFull.indexOf(searchQ); pos !== -1; pos = asciiFull.indexOf(searchQ, pos + 1)) {
          for (let k = 0; k < searchQ.length; k++) searchMatches.add(pos + k);
        }
      }
      this.lastSearchMatchCount = searchMatches.size;

      // Offset column header ruler
      let hdrCells = '';
      for (let col = 0; col < perRow; col++) {
        if (col === half) hdrCells += '<span class="hex-mid-gap"></span>';
        const lbl = this.dumpMode === 'bin'
          ? `Bit${col.toString().padStart(2, '0')}   `
          : col.toString(16).padStart(2, '0').toUpperCase();
        hdrCells += `<span class="hex-col-hdr">${lbl}</span>`;
      }
      rows.push(`
        <div class="hex-header-row">
          <span class="hex-offset mono">Off</span>
          <div class="hex-bytes-col ${this.dumpMode === 'bin' ? 'bin-mode' : ''}">${hdrCells}</div>
          <div class="hex-ascii-col mono">ASCII</div>
        </div>`);

      for (let rowStart = 0; rowStart < bytes.length; rowStart += perRow) {
        const rowEnd = Math.min(bytes.length, rowStart + perRow);
        const offsetStr = rowStart.toString(16).padStart(4, '0');
        let byteCells = '';
        let asciiCells = '';

        for (let i = rowStart; i < rowStart + perRow; i++) {
          if (i - rowStart === half) {
            byteCells += '<span class="hex-mid-gap"></span>';
          }
          if (i < rowEnd) {
            const b = bytes[i];
            const osi = map[i] || 7;
            const txt = this.dumpMode === 'bin'
              ? b.toString(2).padStart(8, '0')
              : b.toString(16).padStart(2, '0');
            const ch = (b >= 32 && b <= 126) ? escapeHtml(String.fromCharCode(b)) : '.';
            const isDiff = this.changedBytesSet.has(i);
            const isSearch = searchMatches.has(i);
            const cls = `osi-byte-${osi}${isDiff ? ' byte-diff' : ''}${isSearch ? ' byte-search' : ''}`;
            byteCells += `<span class="hex-byte ${cls}" data-byte-idx="${i}">${txt}</span>`;
            asciiCells += `<span class="ascii-char${isDiff ? ' byte-diff' : ''}${isSearch ? ' byte-search' : ''}" data-byte-idx="${i}">${ch}</span>`;
          } else {
            byteCells += `<span class="hex-pad">${this.dumpMode === 'bin' ? '00000000' : '00'}</span>`;
          }
        }

        rows.push(`
          <div class="hex-row">
            <span class="hex-offset mono">${offsetStr}</span>
            <div class="hex-bytes-col ${this.dumpMode === 'bin' ? 'bin-mode' : ''}">${byteCells}</div>
            <div class="hex-ascii-col mono">${asciiCells}</div>
          </div>`);
      }

      return rows.join('');
    }

    bindHexByteListeners() {
      this.container.querySelectorAll('[data-byte-idx]').forEach((el) => {
        const idx = parseInt(el.getAttribute('data-byte-idx'), 10);
        el.addEventListener('mouseenter', () => {
          const f = this.findFieldAtByte(idx);
          if (f) this.highlightRange(f);
        });
        el.addEventListener('click', () => {
          const f = this.findFieldAtByte(idx);
          if (f) {
            this.selectedField = f;
            this.highlightRange(f);
          }
        });
      });
    }

    render() {
      if (!this.packet) {
        this.container.innerHTML = '<div class="empty-state">Pilih sebuah paket untuk membedah struktur header bit-level dan isi byte (Hex/Binary).</div>';
        return;
      }

      const splitCls = this.layoutMode === 'split'
        ? 'layout-split'
        : this.layoutMode === 'stacked'
          ? 'layout-stacked'
          : 'layout-auto';

      this.container.innerHTML = `
        <div class="inspector-layout">
          <div class="view-guide-banner ${this.showGuide ? '' : 'hidden'}" id="inspGuideBanner">
            <div>
              <strong>Cara Memahami Header Bit &amp; Hex:</strong>
              Diagram 32-bit mengikuti standar RFC (4 byte per baris). Klik atau arahkan kursor ke kotak bit, baris <em>Protocol Tree</em>, atau byte di <em>Raw Hex/Binary</em> untuk melihat arti dan posisi byte-nya secara bersamaan. Sorotan <strong>oranye</strong> menunjukkan byte yang dimodifikasi router di hop aktif.
            </div>
            <button class="icon-btn" id="btnCloseInspGuide" title="Sembunyikan panduan">✕</button>
          </div>
          <div class="inspector-top-bar">
            <div class="inspector-callout" id="fieldDetailCallout"></div>
            <div class="inspector-mode-bar">
              <span class="muted-text" style="font-size:11px;">Tata Letak:</span>
              <div class="seg-btn-group">
                <button class="mini-pill ${this.layoutMode === 'auto' ? 'active' : ''}" data-insp-layout="auto" title="Otomatis menyesuaikan lebar panel">Auto</button>
                <button class="mini-pill ${this.layoutMode === 'split' ? 'active' : ''}" data-insp-layout="split" title="Berdampingan kiri-kanan">Split</button>
                <button class="mini-pill ${this.layoutMode === 'stacked' ? 'active' : ''}" data-insp-layout="stacked" title="Tersusun penuh atas-bawah">Susun</button>
              </div>
              <button class="icon-btn" id="btnShowInspGuide" title="Tampilkan panduan">💡</button>
            </div>
          </div>

          <div class="inspector-split ${splitCls}">
            <div class="inspector-left">
              <div class="subpanel-header">
                <h4>Struktur Lapisan Protokol (Protocol Tree)</h4>
                <div style="display:flex;gap:6px;align-items:center;">
                  <button class="tiny-chip" id="btnToggleAllLayers">${this.collapsedLayers.size ? '▾ Buka Semua' : '▸ Tutup Semua'}</button>
                  <span class="mono muted-text">${this.packet.bytes.length} B</span>
                </div>
              </div>
              <div class="protocol-tree-scroll">${this.renderProtocolTreeSection()}</div>

              <div class="subpanel-header" style="margin-top:12px;">
                <h4>Diagram Bit Header RFC (32-bit Ruler)</h4>
                <span class="muted-text" style="font-size:11px;">Klik kotak untuk sorot byte</span>
              </div>
              <div class="bit-schemas-scroll">${this.renderBitGridSection()}</div>
            </div>

            <div class="inspector-right">
              <div class="subpanel-header">
                <h4>Raw Bytes &amp; ASCII (${this.dumpMode === 'hex' ? 'Hex' : 'Binary'})</h4>
                <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                  <input type="text" class="hex-search-input" id="inpHexSearch" value="${escapeHtml(this.hexSearch)}" placeholder="Cari hex (c0) / ASCII..." />
                  <span class="mono muted-text" id="lblHexMatchCount" style="font-size:10.5px;"></span>
                  <div class="seg-btn-group">
                    <button class="mini-pill ${this.dumpMode === 'hex' ? 'active' : ''}" data-dump-mode="hex">HEX</button>
                    <button class="mini-pill ${this.dumpMode === 'bin' ? 'active' : ''}" data-dump-mode="bin">BIN</button>
                  </div>
                </div>
              </div>
              <div class="osi-legend-strip">
                <span><i class="osi-dot osi-2"></i>L2</span>
                <span><i class="osi-dot osi-3"></i>L3</span>
                <span><i class="osi-dot osi-4"></i>L4</span>
                <span><i class="osi-dot osi-7"></i>L7</span>
                ${this.changedBytesSet.size ? `<span><i class="diff-swatch"></i>Mutasi Hop (${this.changedBytesSet.size}B: ${escapeHtml(this.diffSummary)})</span>` : ''}
              </div>
              <div class="hex-dump-scroll">${this.renderHexDumpSection()}</div>
            </div>
          </div>
        </div>
      `;

      const closeGuideBtn = this.container.querySelector('#btnCloseInspGuide');
      if (closeGuideBtn) {
        closeGuideBtn.addEventListener('click', () => {
          this.showGuide = false;
          const b = this.container.querySelector('#inspGuideBanner');
          if (b) b.classList.add('hidden');
        });
      }
      const showGuideBtn = this.container.querySelector('#btnShowInspGuide');
      if (showGuideBtn) {
        showGuideBtn.addEventListener('click', () => {
          this.showGuide = !this.showGuide;
          const b = this.container.querySelector('#inspGuideBanner');
          if (b) b.classList.toggle('hidden', !this.showGuide);
        });
      }
      const toggleAllBtn = this.container.querySelector('#btnToggleAllLayers');
      if (toggleAllBtn) {
        toggleAllBtn.addEventListener('click', () => {
          if (this.collapsedLayers.size > 0) {
            this.collapsedLayers.clear();
          } else {
            for (const l of (this.packet.layers || [])) this.collapsedLayers.add(l.id);
          }
          this.render();
        });
      }

      // Bind layout mode toggle
      this.container.querySelectorAll('[data-insp-layout]').forEach((btn) => {
        btn.addEventListener('click', () => {
          this.layoutMode = btn.getAttribute('data-insp-layout');
          this.render();
        });
      });

      // Bind tree collapse toggles
      this.container.querySelectorAll('[data-toggle-layer]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const id = btn.getAttribute('data-toggle-layer');
          if (this.collapsedLayers.has(id)) this.collapsedLayers.delete(id);
          else this.collapsedLayers.add(id);
          this.render();
        });
      });

      // Bind dump mode toggle & hex search
      this.container.querySelectorAll('[data-dump-mode]').forEach((btn) => {
        btn.addEventListener('click', () => {
          this.dumpMode = btn.getAttribute('data-dump-mode');
          this.render();
        });
      });
      const hexInp = this.container.querySelector('#inpHexSearch');
      const matchLbl = this.container.querySelector('#lblHexMatchCount');
      const updateSearchBadge = () => {
        if (!matchLbl) return;
        matchLbl.textContent = (this.hexSearch || '').trim() ? `${this.lastSearchMatchCount || 0} cocok` : '';
      };
      updateSearchBadge();
      if (hexInp) {
        hexInp.addEventListener('input', (e) => {
          this.hexSearch = e.target.value;
          const scrollEl = this.container.querySelector('.hex-dump-scroll');
          if (scrollEl) {
            scrollEl.innerHTML = this.renderHexDumpSection();
            updateSearchBadge();
            this.bindHexByteListeners();
            this.highlightRange(this.selectedField);
            const firstHit = scrollEl.querySelector('.byte-search');
            if (firstHit) firstHit.scrollIntoView({ block: 'nearest' });
          }
        });
      }

      // Bind field hover/click sync across Tree & Bit-Grid
      this.container.querySelectorAll('[data-field-id]').forEach((el) => {
        const fId = el.getAttribute('data-field-id');
        const entry = this.allFields.find((e) => e.field.id === fId);
        if (!entry) return;
        el.addEventListener('mouseenter', () => {
          this.highlightRange(entry.field);
        });
        el.addEventListener('click', () => {
          this.selectedField = entry.field;
          this.highlightRange(entry.field);
        });
      });

      this.bindHexByteListeners();

      const rightPanel = this.container.querySelector('.inspector-right');
      const leftPanel = this.container.querySelector('.inspector-left');
      [rightPanel, leftPanel].forEach((p) => {
        if (p) {
          p.addEventListener('mouseleave', () => {
            this.highlightRange(this.selectedField);
          });
        }
      });

      this.highlightRange(this.selectedField);
    }
  }

  NetViz.InspectorView = InspectorView;
})(window);
