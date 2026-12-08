/**
 * app.js — Controller Utama NetPulse Studio 2.0
 * Menghubungkan antarmuka 3-panel Cyber-Telemetry dengan server native C11 + C++17 (netpulse.exe)
 * via REST API, sekaligus beralih otomatis ke mesin JavaScript lokal bila dibuka via file://.
 * Mengelola state simulasi, playback animasi hop, filter paket, builder, capture PCAP, & Npcap live.
 */
(function (global) {
  'use strict';

  const NetViz = (global.NetViz = global.NetViz || {});

  /* Pusat state aplikasi agar Panel 1 (daftar), Panel 2 (5 visualisasi), dan Panel 3 (snapshot) tetap sinkron */
  const state = {
    mode: 'simulation',
    activeTab: 'topology',
    scenarioKey: 'http_full',
    nativeEngineOnline: false,
    topology: null,
    events: [],
    filteredEvents: [],
    filterQuery: '',
    activeEventId: null,
    activeHopIdx: 0,
    hopProgress: 0.55,
    isPlaying: false,
    speed: 1,
    rafId: null,
    lastFrameTs: 0,
    theme: 'dark',
    snapshotVisible: true,
    live: {
      npcapAvailable: false,
      capturing: false,
      pollTimer: null
    }
  };

  let topoView, encapView, inspView, seqStatsView;

  function $(id) { return document.getElementById(id); }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  /* Mengonversi hex string dari respons server C11/C++17 menjadi Uint8Array agar cepat diproses UI */
  function hydratePacketFromBackend(pkt) {
    if (!pkt) return pkt;
    if (!(pkt.bytes instanceof Uint8Array)) {
      pkt.bytes = NetViz.PcapParser.parseHexToBytes(pkt.rawHex || '');
    }
    if (!(pkt.byteLayerMap instanceof Uint8Array)) {
      pkt.byteLayerMap = new Uint8Array(pkt.byteLayerMap || []);
    }
    return pkt;
  }

  function hydrateEvents(events) {
    return (events || []).map((ev) => {
      hydratePacketFromBackend(ev.packet);
      if (ev.hops) {
        ev.hops.forEach((h) => hydratePacketFromBackend(h.dissected));
      }
      return ev;
    });
  }

  function getActiveEvent() {
    return state.events.find((e) => e.id === state.activeEventId) || null;
  }

  function getActiveHop() {
    const ev = getActiveEvent();
    return (ev && ev.hops && ev.hops[state.activeHopIdx]) ? ev.hops[state.activeHopIdx] : null;
  }

  function getPacketForCurrentHop() {
    const ev = getActiveEvent();
    if (!ev) return null;
    const hop = getActiveHop();
    return (hop && hop.dissected) ? hop.dissected : ev.packet;
  }

  /* Memperbarui 5 kartu metrik KPI pada telemetry strip sesuai filter dan hop aktif saat ini */
  function updateTelemetryStrip() {
    const list = state.filteredEvents;
    const total = list.length;
    let totalBytes = 0;
    let validCs = 0;
    const protoCounts = {};

    for (const ev of list) {
      const p = ev.packet;
      totalBytes += p.length || 0;
      if (p.checksumStatus !== 'invalid') validCs++;
      const pr = p.protocol || 'OTHER';
      protoCounts[pr] = (protoCounts[pr] || 0) + 1;
    }

    $('kpiTotalPkts').textContent = String(total);
    $('kpiTotalBytes').textContent = totalBytes >= 1024
      ? `${(totalBytes / 1024).toFixed(2)} KB`
      : `${totalBytes} B`;
    $('kpiChecksumRate').textContent = total > 0
      ? `${Math.round((validCs / total) * 100)}% valid`
      : '-';

    const topProto = Object.entries(protoCounts).sort((a, b) => b[1] - a[1])[0];
    $('kpiTopProto').textContent = topProto ? `${topProto[0]} (${topProto[1]})` : '-';

    const hop = getActiveHop();
    if (hop && hop.diffSummary) {
      $('kpiHopDiff').textContent = `Δ ${hop.diffSummary}`;
    } else if (hop) {
      $('kpiHopDiff').textContent = `${hop.from.toUpperCase()} → ${hop.to.toUpperCase()} (L2/L3 Utuh)`;
    } else {
      $('kpiHopDiff').textContent = 'Hop Asal (Belum ada mutasi)';
    }
  }

  /* Merender ulang ringkasan alamat L2-L4, LED matriks TCP Flags (klik untuk arti), & komposisi layer */
  function updateSnapshotSidebar() {
    const body = $('snapshotBody');
    const badge = $('snapPktBadge');
    const pkt = getPacketForCurrentHop();
    const hop = getActiveHop();

    if (!pkt) {
      badge.textContent = '#-';
      body.innerHTML = '<div class="muted-text">Pilih paket untuk melihat ringkasan cepat L2–L7 dan matriks TCP Flags.</div>';
      return;
    }

    badge.textContent = `#${pkt.number} · ${pkt.protocol}`;
    const flagNames = ['CWR', 'ECE', 'URG', 'ACK', 'PSH', 'RST', 'SYN', 'FIN'];
    const flagKeys = ['cwr', 'ece', 'urg', 'ack', 'psh', 'rst', 'syn', 'fin'];
    const flagDescriptions = {
      CWR: 'CWR (Congestion Window Reduced): Pengirim menurunkan laju pengiriman akibat notifikasi kongesti ECE.',
      ECE: 'ECE (ECN-Echo): Memberitahu pengirim bahwa terjadi kongesti jaringan.',
      URG: 'URG (Urgent): Menandakan field Urgent Pointer berisi data prioritas.',
      ACK: 'ACK (Acknowledgment): Mengonfirmasi byte data atau SYN/FIN yang telah diterima.',
      PSH: 'PSH (Push): Meminta OS penerima segera meneruskan data ke aplikasi tanpa menunggu buffer penuh.',
      RST: 'RST (Reset): Memutus koneksi TCP secara paksa (mis. port tertutup atau error koneksi).',
      SYN: 'SYN (Synchronize): Memulai sesi 3-Way Handshake dan menyamakan Sequence Number awal.',
      FIN: 'FIN (Finish): Mengakhiri sesi TCP secara normal/bersih setelah data selesai dikirim.'
    };
    const ledsHtml = pkt.tcpFlags
      ? flagNames.map((n, i) => `<button type="button" class="tcp-led clickable ${pkt.tcpFlags[flagKeys[i]] ? 'on' : ''}" data-snap-flag="${n}" title="Klik untuk penjelasan &amp; filter ${n}">${n}</button>`).join('')
      : '<div class="muted-text" style="grid-column:1/-1;font-size:11px;">Non-TCP (tidak menggunakan TCP flags)</div>';

    const layersList = (pkt.layers || []).map((l) => `
      <div class="snap-kv clickable" data-snap-osi="${l.osiLayer}" title="Klik untuk membedah Layer ${l.osiLayer} di Header Bit &amp; Hex">
        <span>L${l.osiLayer} ${escapeHtml(l.id.toUpperCase())}</span>
        <strong class="mono">${Math.max(0, l.byteEnd - l.byteStart)} B →</strong>
      </div>
    `).join('');

    const diffHtml = (hop && hop.changedBytes && hop.changedBytes.length)
      ? `<div class="snap-diff-box clickable" id="snapDiffBoxBtn" title="Klik untuk membuka Header Bit &amp; Hex Diff">
          <strong>Δ Mutasi di Hop ${state.activeHopIdx + 1}:</strong>
          <div style="margin-top:3px;">${escapeHtml(hop.diffSummary)}</div>
          <div class="mono muted-text" style="margin-top:3px;font-size:10.5px;">Offset berubah: [${hop.changedBytes.slice(0, 14).join(', ')}${hop.changedBytes.length > 14 ? '...' : ''}] · Klik untuk bedah →</div>
         </div>`
      : '';

    body.innerHTML = `
      ${diffHtml}
      <div class="snap-card">
        <div class="snap-card-title">Identitas Alamat (L2 → L4)</div>
        <div class="snap-kv"><span>Src MAC</span><strong class="mono">${escapeHtml(pkt.srcMac)}</strong></div>
        <div class="snap-kv"><span>Dst MAC</span><strong class="mono">${escapeHtml(pkt.dstMac)}</strong></div>
        <div class="snap-kv clickable" data-snap-ip="${escapeHtml(pkt.srcIp)}" title="Klik untuk filter IP ${escapeHtml(pkt.srcIp)}"><span>Src IP</span><strong class="mono">${escapeHtml(pkt.srcIp)}${pkt.srcPort ? ':' + pkt.srcPort : ''}</strong></div>
        <div class="snap-kv clickable" data-snap-ip="${escapeHtml(pkt.dstIp)}" title="Klik untuk filter IP ${escapeHtml(pkt.dstIp)}"><span>Dst IP</span><strong class="mono">${escapeHtml(pkt.dstIp)}${pkt.dstPort ? ':' + pkt.dstPort : ''}</strong></div>
        <div class="snap-kv"><span>TTL / Hop</span><strong class="mono">${pkt.ttl !== null && pkt.ttl !== undefined ? pkt.ttl : '-'}</strong></div>
        <div class="snap-kv"><span>Checksum</span><strong class="mono" style="color:${pkt.checksumStatus === 'invalid' ? 'var(--danger)' : 'var(--success)'};">${escapeHtml(pkt.checksumStatus.toUpperCase())}</strong></div>
      </div>

      <div class="snap-card">
        <div class="snap-card-title">Matriks Bit TCP Flags (klik untuk arti)</div>
        <div class="tcp-led-grid">${ledsHtml}</div>
        <div class="snap-flag-explain hidden" id="snapFlagExplain"></div>
      </div>

      <div class="snap-card">
        <div class="snap-card-title">Komposisi Layer (${pkt.bytes.length} B)</div>
        ${layersList}
      </div>
    `;

    const diffBtn = body.querySelector('#snapDiffBoxBtn');
    if (diffBtn) diffBtn.addEventListener('click', () => switchTab('inspector'));

    body.querySelectorAll('[data-snap-osi]').forEach((el) => {
      el.addEventListener('click', () => {
        const osi = parseInt(el.getAttribute('data-snap-osi'), 10);
        switchTab('inspector');
        inspView.focusOsiLayer(osi);
      });
    });

    body.querySelectorAll('[data-snap-ip]').forEach((el) => {
      el.addEventListener('click', () => {
        const ip = el.getAttribute('data-snap-ip');
        if (ip && ip !== 'Unknown') setDisplayFilter(`ip == ${ip}`);
      });
    });

    body.querySelectorAll('[data-snap-flag]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const fn = btn.getAttribute('data-snap-flag');
        const expBox = body.querySelector('#snapFlagExplain');
        if (expBox) {
          expBox.classList.remove('hidden');
          expBox.innerHTML = `${escapeHtml(flagDescriptions[fn] || fn)} <button type="button" class="tiny-chip" id="btnFilterThisFlag" style="margin-top:4px;">Filter: flags.${fn.toLowerCase()}</button>`;
          const fBtn = expBox.querySelector('#btnFilterThisFlag');
          if (fBtn) fBtn.addEventListener('click', () => setDisplayFilter(`flags.${fn.toLowerCase()}`));
        }
      });
    });
  }

  /* Menerapkan ekspresi filter ke seluruh event, memperbarui tabel, sequence, analitik, & KPI */
  function setDisplayFilter(expr) {
    const q = expr || '';
    state.filterQuery = q;
    $('inpDisplayFilter').value = q;
    document.querySelectorAll('[data-quick-filter]').forEach((b) =>
      b.classList.toggle('active', b.getAttribute('data-quick-filter') === q.toLowerCase())
    );
    applyFilter();
  }

  function applyFilter() {
    state.filteredEvents = state.events.filter((ev) => NetViz.matchesFilter(ev.packet, state.filterQuery));
    renderPacketTable();
    seqStatsView.setData(state.filteredEvents, state.activeEventId);
    updateTelemetryStrip();
  }

  function renderPacketTable() {
    const tbody = $('packetListBody');
    $('lblPacketCount').textContent = String(state.filteredEvents.length);

    if (!state.filteredEvents.length) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--text-muted);">Tidak ada paket yang cocok dengan filter.</td></tr>';
      return;
    }

    const limit = Math.min(state.filteredEvents.length, 400);
    const rows = [];
    for (let i = 0; i < limit; i++) {
      const ev = state.filteredEvents[i];
      const p = ev.packet;
      const isSelected = ev.id === state.activeEventId;
      const route = `${p.srcIp} → ${p.dstIp}`;
      rows.push(`
        <tr data-ev-id="${escapeHtml(ev.id)}" class="${isSelected ? 'selected' : ''} ${ev.droppedAt ? 'dropped-row' : ''}">
          <td class="mono">${p.number}</td>
          <td class="mono">${(p.timestamp || 0).toFixed(3)}</td>
          <td class="pkt-route-cell" title="${escapeHtml(route)}">
            <span class="mono">${escapeHtml(route)}</span>
            <span class="pkt-info-sub">${escapeHtml(ev.phaseLabel !== p.protocol ? ev.phaseLabel : p.summary)}</span>
          </td>
          <td><span class="proto-tag proto-${escapeHtml(p.protocol)}">${escapeHtml(p.protocol)}</span></td>
          <td class="mono">${p.length}</td>
        </tr>
      `);
    }
    tbody.innerHTML = rows.join('');

    tbody.querySelectorAll('tr[data-ev-id]').forEach((tr) => {
      tr.addEventListener('click', () => {
        stopPlayback();
        selectEvent(tr.getAttribute('data-ev-id'), 0, 0.55);
      });
    });
  }

  function syncActiveViews() {
    const ev = getActiveEvent();
    const hop = getActiveHop();
    const pkt = getPacketForCurrentHop();

    topoView.setPacketState(ev, state.activeHopIdx, state.hopProgress);
    encapView.setPacket(pkt);
    inspView.setPacket(pkt, hop ? hop.changedBytes : [], hop ? hop.diffSummary : '');
    seqStatsView.setActiveEvent(ev ? ev.id : null);
    updateTelemetryStrip();
    updateSnapshotSidebar();

    $('packetListBody').querySelectorAll('tr[data-ev-id]').forEach((tr) => {
      tr.classList.toggle('selected', tr.getAttribute('data-ev-id') === state.activeEventId);
    });

    if (ev) {
      $('packetStoryText').textContent = hop
        ? `${ev.explanation} — [${hop.actionTitle}]`
        : ev.explanation;
    } else {
      $('packetStoryText').textContent = 'Pilih paket untuk melihat detail perjalanan dan bedah header.';
    }
  }

  function selectEvent(eventId, hopIdx, progress) {
    state.activeEventId = eventId;
    state.activeHopIdx = hopIdx !== undefined ? hopIdx : 0;
    state.hopProgress = progress !== undefined ? progress : 0.55;
    syncActiveViews();

    const activeRow = $('packetListBody').querySelector(`tr[data-ev-id="${CSS.escape(eventId)}"]`);
    if (activeRow) activeRow.scrollIntoView({ block: 'nearest' });
  }

  // --- Playback ---

  function startPlayback() {
    if (!state.filteredEvents.length) return;
    state.isPlaying = true;
    $('btnPlayPause').textContent = '⏸ Jeda';
    if (!state.activeEventId) {
      state.activeEventId = state.filteredEvents[0].id;
      state.activeHopIdx = 0;
      state.hopProgress = 0;
    } else if (state.hopProgress >= 0.99) {
      state.hopProgress = 0;
    }
    state.lastFrameTs = performance.now();
    const tick = (now) => {
      if (!state.isPlaying) return;
      const dt = Math.min(0.1, (now - state.lastFrameTs) / 1000);
      state.lastFrameTs = now;
      advanceAnimation(dt * state.speed);
      state.rafId = requestAnimationFrame(tick);
    };
    state.rafId = requestAnimationFrame(tick);
  }

  function stopPlayback() {
    state.isPlaying = false;
    $('btnPlayPause').textContent = '▶ Putar';
    if (state.rafId) {
      cancelAnimationFrame(state.rafId);
      state.rafId = null;
    }
  }

  function advanceAnimation(deltaSec) {
    const ev = getActiveEvent();
    if (!ev) { stopPlayback(); return; }
    const hops = ev.hops || [];
    if (!hops.length) {
      stepToAdjacentEvent(1, true);
      return;
    }

    state.hopProgress += deltaSec * 0.95;
    if (state.hopProgress >= 1) {
      if (state.activeHopIdx + 1 < hops.length) {
        state.activeHopIdx++;
        state.hopProgress = 0;
        syncActiveViews();
      } else {
        const moved = stepToAdjacentEvent(1, true);
        if (!moved) {
          state.hopProgress = 1;
          topoView.setPacketState(ev, state.activeHopIdx, 1);
          stopPlayback();
        }
      }
    } else {
      topoView.setPacketState(ev, state.activeHopIdx, state.hopProgress);
    }
  }

  function stepToAdjacentEvent(dir, fromAnim) {
    if (!state.filteredEvents.length) return false;
    const idx = state.filteredEvents.findIndex((e) => e.id === state.activeEventId);
    const nextIdx = idx + dir;
    if (nextIdx < 0 || nextIdx >= state.filteredEvents.length) return false;
    selectEvent(state.filteredEvents[nextIdx].id, 0, fromAnim ? 0 : 0.55);
    return true;
  }

  // --- Backend Detection & Data Loaders ---

  async function detectNativeEngine() {
    const badge = $('engineBadge');
    const txt = $('engineBadgeText');

    if (location.protocol === 'file:') {
      state.nativeEngineOnline = false;
      badge.classList.remove('native');
      txt.textContent = 'JS Offline Mode';
      return false;
    }

    try {
      const res = await fetch('/api/health');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      state.nativeEngineOnline = !!(data.ok && data.engine && data.engine.includes('C11'));
      state.live.npcapAvailable = !!data.npcapAvailable;

      if (state.nativeEngineOnline) {
        badge.classList.add('native');
        txt.textContent = '⚡ C11 + C++17 Native';
      } else {
        badge.classList.remove('native');
        txt.textContent = 'Local Server Mode';
      }
      return state.nativeEngineOnline;
    } catch (e) {
      state.nativeEngineOnline = false;
      badge.classList.remove('native');
      txt.textContent = 'JS Offline Mode';
      return false;
    }
  }

  async function loadSimulationScenario(key) {
    stopPlayback();
    state.scenarioKey = key;
    document.querySelectorAll('[data-scenario]').forEach((b) =>
      b.classList.toggle('active', b.getAttribute('data-scenario') === key)
    );

    if (state.nativeEngineOnline) {
      try {
        const res = await fetch(`/api/scenario?name=${encodeURIComponent(key)}`);
        if (res.ok) {
          const data = await res.json();
          state.topology = data.topology;
          state.events = hydrateEvents(data.events);
          $('lblActiveSource').textContent = `C11+C++17 (${key})`;
          topoView.setTopology(state.topology);
          applyFilter();
          if (state.filteredEvents.length) selectEvent(state.filteredEvents[0].id, 0, 0.5);
          return;
        }
      } catch (e) { /* fallback to JS */ }
    }

    const sim = NetViz.Simulator.generateScenario(key);
    state.topology = sim.topology;
    state.events = sim.events;
    $('lblActiveSource').textContent = `JS (${key})`;
    topoView.setTopology(state.topology);
    applyFilter();
    if (state.filteredEvents.length) selectEvent(state.filteredEvents[0].id, 0, 0.5);
  }

  function applyLoadedTopologyAndEvents(topology, events, sourceLabel, badgeText) {
    stopPlayback();
    state.topology = topology;
    state.events = hydrateEvents(events);
    $('lblActiveSource').textContent = sourceLabel;
    if (badgeText) $('captureFileBadge').textContent = badgeText;

    topoView.setTopology(state.topology);
    applyFilter();
    if (state.filteredEvents.length) selectEvent(state.filteredEvents[0].id, 0, 0.55);
    else syncActiveViews();
  }

  function loadCapturedPacketsLocal(parsedResult, label) {
    const graph = NetViz.Simulator.buildTopologyFromPackets(parsedResult.packets);
    applyLoadedTopologyAndEvents(
      graph.topology,
      graph.events,
      label || parsedResult.format,
      `${label} · ${parsedResult.format} · ${parsedResult.packets.length} pkt`
    );
  }

  /* Mengubah mode utama (simulation / capture / live) sekaligus menghentikan timer live bila meninggalkan mode live */
  async function switchMode(mode, opts) {
    const skipAutoLoad = !!(opts && opts.skipAutoLoad);
    stopPlayback();
    if (mode !== 'live' && state.live.pollTimer) {
      clearInterval(state.live.pollTimer);
      state.live.pollTimer = null;
      if (state.live.capturing) {
        state.live.capturing = false;
        $('btnStartLive').classList.remove('hidden');
        $('btnStopLive').classList.add('hidden');
        if (state.nativeEngineOnline) {
          fetch('/api/capture/stop', { method: 'POST' }).catch(() => {});
        }
      }
    }

    state.mode = mode;
    document.querySelectorAll('.mode-btn').forEach((b) =>
      b.classList.toggle('active', b.getAttribute('data-mode') === mode)
    );
    $('ribbonSimulation').classList.toggle('active', mode === 'simulation');
    $('ribbonCapture').classList.toggle('active', mode === 'capture');
    $('ribbonLive').classList.toggle('active', mode === 'live');

    if (mode === 'simulation') {
      if (!skipAutoLoad) await loadSimulationScenario(state.scenarioKey);
    } else if (mode === 'capture' && $('lblActiveSource').textContent.includes('(')) {
      const sample = NetViz.PcapParser.createSampleCapture('sample_anomaly');
      loadCapturedPacketsLocal(sample, 'sample_auth_scan.pcap');
    } else if (mode === 'live') {
      await refreshLiveInterfaces();
    }
  }

  /* Berpindah antar 5 tab visualisasi pada Panel 2 dan memicu gambar ulang kanvas/diagram */
  function switchTab(tab) {
    const targetTab = tab === 'analytics' ? 'stats' : tab;
    state.activeTab = targetTab;
    document.querySelectorAll('.viz-tab').forEach((b) =>
      b.classList.toggle('active', b.getAttribute('data-tab') === targetTab)
    );
    $('panelTopology').classList.toggle('active', targetTab === 'topology');
    $('panelEncapsulation').classList.toggle('active', targetTab === 'encapsulation');
    $('panelInspector').classList.toggle('active', targetTab === 'inspector');
    $('panelSequence').classList.toggle('active', targetTab === 'sequence');
    $('panelStats').classList.toggle('active', targetTab === 'stats');

    if (targetTab === 'encapsulation') encapView.drawWaveform();
    if (targetTab === 'sequence' || targetTab === 'stats') seqStatsView.redraw();
    if (targetTab === 'inspector') inspView.render();
  }

  // --- Pembangun Paket Custom (Builder Modal) ---

  /* Menyesuaikan kolom port, TCP flags, dan contoh payload saat jenis protokol diganti */
  function syncBuilderFormVisibility() {
    const proto = $('bldProto').value;
    const isArp = proto === 'ARP';
    const isIcmp = proto === 'ICMP';
    const isTcp = proto === 'TCP' || proto === 'HTTP';

    $('bldPortsRow').classList.toggle('hidden', isArp || isIcmp);
    $('bldFlagsRow').classList.toggle('hidden', !isTcp);
    $('bldPayloadWrap').classList.toggle('hidden', isArp);

    if (proto === 'HTTP') {
      $('bldDstPort').value = 80;
      $('bldPayload').value = 'GET /dashboard HTTP/1.1\r\nHost: web.netpulse.local\r\nUser-Agent: NetPulse/2.0\r\n\r\n';
    } else if (proto === 'DNS') {
      $('bldDstPort').value = 53;
      $('bldPayload').value = 'portal.netpulse.local';
    } else if (proto === 'UDP') {
      $('bldDstPort').value = 9000;
      $('bldPayload').value = 'UDP_STREAM_NATIVE_C_PAYLOAD';
    } else if (proto === 'ICMP') {
      $('bldPayload').value = 'NetPulse-ICMP-Echo-Test';
    } else if (proto === 'TCP') {
      $('bldDstPort').value = 443;
      $('bldPayload').value = 'TCP_CUSTOM_SEGMENT_PAYLOAD';
    }
  }

  /* Merakit & menyuntikkan paket custom (menunggu pergantian mode bila berasal dari Live/Capture agar tidak ter-overwrite) */
  async function handleBuilderSubmit(e) {
    e.preventDefault();
    if (state.mode !== 'simulation') {
      await switchMode('simulation');
    }

    const proto = $('bldProto').value;
    const lastEv = state.events[state.events.length - 1];
    const nextNum = lastEv ? lastEv.number + 1 : 1;
    const nextTs = lastEv ? lastEv.timestamp + 0.02 : 0;

    if (state.nativeEngineOnline) {
      try {
        const res = await fetch('/api/simulate/inject', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            srcId: $('bldSrc').value,
            dstId: $('bldDst').value,
            protocol: proto,
            ttl: parseInt($('bldTtl').value, 10) || 64,
            mtu: parseInt($('bldMtu').value, 10) || 1500,
            srcPort: parseInt($('bldSrcPort').value, 10) || 55120,
            dstPort: parseInt($('bldDstPort').value, 10) || 80,
            seq: parseInt($('bldSeq').value, 10) || 1000,
            syn: $('flgSyn').checked,
            ackFlag: $('flgAck').checked,
            psh: $('flgPsh').checked,
            fin: $('flgFin').checked,
            rst: $('flgRst').checked,
            payloadText: $('bldPayload').value,
            dnsDomain: $('bldPayload').value.trim(),
            startNumber: nextNum,
            startTsMs: Math.round(nextTs * 1000)
          })
        });
        if (res.ok) {
          const data = await res.json();
          const hydrated = hydrateEvents(data.events);
          state.events.push(...hydrated);
          applyFilter();
          $('builderModal').classList.add('hidden');
          if (hydrated.length) {
            switchTab('topology');
            selectEvent(hydrated[0].id, 0, 0);
            startPlayback();
          }
          return;
        }
      } catch (err) { /* fallback */ }
    }

    const formSpec = {
      srcId: $('bldSrc').value,
      dstId: $('bldDst').value,
      protocol: proto,
      ttl: $('bldTtl').value,
      mtu: $('bldMtu').value,
      srcPort: $('bldSrcPort').value,
      dstPort: $('bldDstPort').value,
      seq: $('bldSeq').value,
      tcpFlags: {
        syn: $('flgSyn').checked,
        ack: $('flgAck').checked,
        psh: $('flgPsh').checked,
        fin: $('flgFin').checked,
        rst: $('flgRst').checked
      },
      payloadText: $('bldPayload').value,
      httpText: proto === 'HTTP' ? $('bldPayload').value : undefined,
      dnsDomain: proto === 'DNS' ? $('bldPayload').value.trim() : undefined
    };

    const injected = NetViz.Simulator.injectCustomPacket(state.topology, formSpec, nextNum, nextTs);
    state.events.push(...injected);
    applyFilter();
    $('builderModal').classList.add('hidden');
    if (injected.length) {
      switchTab('topology');
      selectEvent(injected[0].id, 0, 0);
      startPlayback();
    }
  }

  // --- Live Npcap Capture ---

  async function refreshLiveInterfaces() {
    const statusEl = $('liveServerStatus');
    const selIface = $('selLiveIface');
    const btnStart = $('btnStartLive');

    if (!state.nativeEngineOnline) {
      statusEl.innerHTML = '<span class="status-dot offline"></span><span>Jalankan <strong>start-server.bat</strong> (<code>netpulse.exe</code>) untuk akses Live Npcap.</span>';
      selIface.disabled = true;
      btnStart.disabled = true;
      return;
    }

    try {
      const res = await fetch('/api/interfaces');
      const data = await res.json();
      const ifaces = data.interfaces || [];
      if (ifaces.length) {
        statusEl.innerHTML = '<span class="status-dot online"></span><span>Npcap Driver Siap (C11 Native wpcap.dll)</span>';
        selIface.innerHTML = ifaces.map((i) => `<option value="${escapeHtml(i.id)}">${escapeHtml(i.id)}. ${escapeHtml(i.label)}</option>`).join('');
        selIface.disabled = false;
        btnStart.disabled = false;
      } else {
        statusEl.innerHTML = `<span class="status-dot offline"></span><span>${escapeHtml(data.error || 'Tidak ada interface terdeteksi')}</span>`;
        selIface.disabled = true;
        btnStart.disabled = true;
      }
    } catch (e) {
      statusEl.innerHTML = '<span class="status-dot offline"></span><span>Gagal memuat daftar interface Npcap.</span>';
    }
  }

  async function startLiveCapture() {
    const iface = $('selLiveIface').value;
    const filter = $('inpLiveFilter').value.trim();
    const duration = parseInt($('inpLiveDuration').value, 10) || 12;
    const count = parseInt($('inpLiveCount').value, 10) || 100;
    if (!iface) return;

    try {
      const params = new URLSearchParams({ iface, filter, duration: String(duration), count: String(count) });
      const res = await fetch(`/api/capture/start?${params.toString()}`, { method: 'POST' });
      const data = await res.json();
      if (!res.ok || data.error) throw new Error(data.error || 'Gagal memulai capture');

      state.live.capturing = true;
      $('btnStartLive').classList.add('hidden');
      $('btnStopLive').classList.remove('hidden');
      $('liveServerStatus').innerHTML = `<span class="status-dot capturing"></span><span>Npcap aktif menangkap paket pada ${escapeHtml(data.iface || iface)}...</span>`;

      if (state.live.pollTimer) clearInterval(state.live.pollTimer);
      state.live.pollTimer = setInterval(pollLiveCapture, 700);
    } catch (err) {
      alert('Gagal memulai Live Npcap: ' + err.message);
    }
  }

  async function pollLiveCapture() {
    try {
      const res = await fetch('/api/capture/poll');
      if (!res.ok) return;
      const data = await res.json();
      if (data.events && data.events.length > 0) {
        const prevId = state.activeEventId;
        state.topology = data.topology;
        state.events = hydrateEvents(data.events);
        $('lblActiveSource').textContent = `Npcap (${data.totalCount} pkt)`;
        topoView.setTopology(state.topology);
        applyFilter();
        if (prevId && state.events.some((e) => e.id === prevId)) {
          selectEvent(prevId, 0, 0.55);
        } else if (state.filteredEvents.length) {
          selectEvent(state.filteredEvents[0].id, 0, 0.55);
        }
      }
      if (!data.running) {
        finishLiveUi(data.error);
      }
    } catch (e) { /* transient */ }
  }

  async function stopLiveCapture() {
    try {
      await fetch('/api/capture/stop', { method: 'POST' });
      await pollLiveCapture();
    } finally {
      finishLiveUi();
    }
  }

  function finishLiveUi(errMsg) {
    state.live.capturing = false;
    if (state.live.pollTimer) {
      clearInterval(state.live.pollTimer);
      state.live.pollTimer = null;
    }
    $('btnStartLive').classList.remove('hidden');
    $('btnStopLive').classList.add('hidden');
    $('liveServerStatus').innerHTML = errMsg
      ? `<span class="status-dot offline"></span><span>Capture berhenti: ${escapeHtml(errMsg)}</span>`
      : `<span class="status-dot online"></span><span>Capture selesai (${state.events.length} paket via C11 Npcap)</span>`;
  }

  // --- File Handling & Theme ---

  function handlePcapFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async () => {
      if (state.nativeEngineOnline) {
        try {
          const res = await fetch('/api/pcap/upload', {
            method: 'POST',
            headers: { 'Content-Type': 'application/octet-stream' },
            body: reader.result
          });
          const data = await res.json();
          if (res.ok && !data.error) {
            applyLoadedTopologyAndEvents(
              data.topology,
              data.events,
              `C11: ${file.name}`,
              `${file.name} · ${data.format} · ${data.count} pkt`
            );
            return;
          }
        } catch (e) { /* fallback */ }
      }
      try {
        const parsed = NetViz.PcapParser.parseCapture(reader.result, file.name);
        loadCapturedPacketsLocal(parsed, file.name);
      } catch (err) {
        alert('Gagal memparsing file capture: ' + err.message);
      }
    };
    reader.readAsArrayBuffer(file);
  }

  function exportCurrentPcap() {
    const list = (state.filteredEvents.length ? state.filteredEvents : state.events).map((e) => e.packet);
    if (!list.length) {
      alert('Tidak ada paket untuk diekspor.');
      return;
    }
    const bytes = NetViz.PcapParser.exportPcap(list);
    const blob = new Blob([bytes], { type: 'application/vnd.tcpdump.pcap' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `netpulse_${state.mode}_${Date.now()}.pcap`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function applyTheme(theme) {
    state.theme = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', state.theme);
    $('btnToggleTheme').textContent = state.theme === 'dark' ? '🌙 Dark' : '☀️ Light';
    try { localStorage.setItem('netpulse_theme', state.theme); } catch (e) { /* ignore */ }
  }

  // --- Bootstrap ---

  async function init() {
    try {
      const savedTheme = localStorage.getItem('netpulse_theme');
      if (savedTheme) applyTheme(savedTheme);
    } catch (e) { /* ignore */ }

    topoView = new NetViz.TopologyView($('panelTopology'), {
      onSelectHop: (hopIdx) => {
        stopPlayback();
        state.activeHopIdx = hopIdx;
        state.hopProgress = 0.55;
        syncActiveViews();
      },
      onInspectDiff: () => {
        switchTab('inspector');
      }
    });
    encapView = new NetViz.EncapsulationView($('panelEncapsulation'), {
      onInspectOsi: (osiNum) => {
        switchTab('inspector');
        inspView.focusOsiLayer(osiNum);
      }
    });
    inspView = new NetViz.InspectorView($('panelInspector'));
    seqStatsView = new NetViz.SequenceAndStatsView($('panelSequence'), $('panelStats'), {
      onSelectEvent: (evId) => {
        stopPlayback();
        selectEvent(evId, 0, 0.55);
      },
      onOpenTab: (tab) => switchTab(tab),
      onApplyFilter: (expr) => setDisplayFilter(expr)
    });

    // Interactive Telemetry KPI Strip
    $('kpiCardPkts').addEventListener('click', () => setDisplayFilter(''));
    $('kpiCardBytes').addEventListener('click', () => switchTab('stats'));
    $('kpiCardChecksum').addEventListener('click', () => switchTab('stats'));
    $('kpiCardProto').addEventListener('click', () => {
      const topTxt = ($('kpiTopProto').textContent || '').split(' ')[0].trim();
      if (topTxt && topTxt !== '-') setDisplayFilter(topTxt.toLowerCase());
    });
    $('kpiCardHopDiff').addEventListener('click', () => switchTab('inspector'));

    $('btnToggleTheme').addEventListener('click', () => {
      applyTheme(state.theme === 'dark' ? 'light' : 'dark');
    });

    if (window.innerWidth <= 1320) {
      state.snapshotVisible = false;
      $('studioGrid').classList.add('no-snapshot');
    }

    $('btnToggleSnapshot').addEventListener('click', () => {
      state.snapshotVisible = !state.snapshotVisible;
      $('studioGrid').classList.toggle('no-snapshot', !state.snapshotVisible);
      if (state.activeTab === 'encapsulation') encapView.drawWaveform();
      if (state.activeTab === 'sequence' || state.activeTab === 'stats') seqStatsView.redraw();
      if (state.activeTab === 'inspector') inspView.render();
    });

    document.querySelectorAll('.mode-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchMode(btn.getAttribute('data-mode')));
    });
    document.querySelectorAll('.viz-tab').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
    });
    document.querySelectorAll('[data-scenario]').forEach((btn) => {
      btn.addEventListener('click', () => loadSimulationScenario(btn.getAttribute('data-scenario')));
    });

    $('btnPlayPause').addEventListener('click', () => {
      if (state.isPlaying) stopPlayback();
      else startPlayback();
    });
    $('btnPrevPkt').addEventListener('click', () => {
      stopPlayback();
      stepToAdjacentEvent(-1, false);
    });
    $('btnNextPkt').addEventListener('click', () => {
      stopPlayback();
      stepToAdjacentEvent(1, false);
    });
    $('selAnimSpeed').addEventListener('change', (e) => {
      state.speed = parseFloat(e.target.value) || 1;
    });

    $('inpDisplayFilter').addEventListener('input', (e) => {
      state.filterQuery = e.target.value;
      applyFilter();
    });
    $('btnClearFilter').addEventListener('click', () => setDisplayFilter(''));
    document.querySelectorAll('[data-quick-filter]').forEach((btn) => {
      btn.addEventListener('click', () => setDisplayFilter(btn.getAttribute('data-quick-filter')));
    });

    document.querySelectorAll('[data-bpf-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        $('inpLiveFilter').value = btn.getAttribute('data-bpf-preset') || '';
      });
    });

    const dropzone = $('pcapDropzone');
    $('btnChoosePcap').addEventListener('click', () => $('pcapFileInput').click());
    $('pcapFileInput').addEventListener('change', (e) => {
      if (e.target.files && e.target.files[0]) handlePcapFile(e.target.files[0]);
      e.target.value = ''; // Reset input agar file dengan nama sama tetap bisa dipilih ulang
    });
    dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('dragover'); });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
      if (e.dataTransfer.files && e.dataTransfer.files[0]) handlePcapFile(e.dataTransfer.files[0]);
    });
    document.querySelectorAll('[data-sample-pcap]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.getAttribute('data-sample-pcap');
        const parsed = NetViz.PcapParser.createSampleCapture(key);
        loadCapturedPacketsLocal(parsed, `${key}.pcap`);
      });
    });

    $('btnStartLive').addEventListener('click', startLiveCapture);
    $('btnStopLive').addEventListener('click', stopLiveCapture);

    $('btnOpenBuilder').addEventListener('click', () => {
      syncBuilderFormVisibility();
      $('builderModal').classList.remove('hidden');
    });
    $('btnCloseBuilder').addEventListener('click', () => $('builderModal').classList.add('hidden'));
    $('builderModal').addEventListener('click', (e) => {
      if (e.target === $('builderModal')) $('builderModal').classList.add('hidden');
    });
    document.querySelectorAll('[data-bld-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const p = btn.getAttribute('data-bld-preset');
        // Reset status TCP flags terlebih dahulu agar tidak membawa sisa centang preset sebelumnya
        ['flgSyn', 'flgAck', 'flgPsh', 'flgFin', 'flgRst'].forEach((id) => { $(id).checked = false; });
        $('bldSrcPort').value = 55120;
        if (p === 'http') {
          $('bldProto').value = 'HTTP'; syncBuilderFormVisibility();
          $('bldSrc').value = 'pc1'; $('bldDst').value = 'web';
          $('bldTtl').value = 64; $('bldMtu').value = 1500;
          $('flgAck').checked = true; $('flgPsh').checked = true;
        } else if (p === 'dns') {
          $('bldProto').value = 'DNS'; syncBuilderFormVisibility();
          $('bldSrc').value = 'pc1'; $('bldDst').value = 'dns';
          $('bldTtl').value = 64; $('bldMtu').value = 1500;
          $('bldPayload').value = 'api.netpulse.local';
        } else if (p === 'ttl_drop') {
          $('bldProto').value = 'ICMP'; syncBuilderFormVisibility();
          $('bldSrc').value = 'pc1'; $('bldDst').value = 'web';
          $('bldTtl').value = 2; $('bldMtu').value = 1500;
          $('bldPayload').value = 'Uji-TTL-Habis-di-ISP-Router';
        } else if (p === 'frag') {
          $('bldProto').value = 'UDP'; syncBuilderFormVisibility();
          $('bldSrc').value = 'pc1'; $('bldDst').value = 'web';
          $('bldTtl').value = 64; $('bldMtu').value = 220;
          $('bldPayload').value = 'FRAGMENT_PAYLOAD_TEST_'.repeat(18);
        }
      });
    });
    $('bldProto').addEventListener('change', syncBuilderFormVisibility);
    $('customPacketForm').addEventListener('submit', handleBuilderSubmit);

    // Learning Guide Modal
    $('btnOpenGuide').addEventListener('click', () => $('guideModal').classList.remove('hidden'));
    $('btnCloseGuide').addEventListener('click', () => $('guideModal').classList.add('hidden'));
    $('guideModal').addEventListener('click', (e) => {
      if (e.target === $('guideModal')) $('guideModal').classList.add('hidden');
    });
    document.querySelectorAll('[data-guide-demo]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const demo = btn.getAttribute('data-guide-demo');
        $('guideModal').classList.add('hidden');
        // Hindari pemuatan skenario ganda bila tombol demo akan langsung memuat traceroute / http_full
        await switchMode('simulation', { skipAutoLoad: demo === 'traceroute' || demo === 'diff' });
        if (demo === 'traceroute') {
          await loadSimulationScenario('traceroute');
          switchTab('topology');
          startPlayback();
        } else if (demo === 'encap') {
          switchTab('encapsulation');
        } else if (demo === 'diff') {
          await loadSimulationScenario('http_full');
          const httpEv = state.events.find((e) => e.number === 8) || state.events[0];
          if (httpEv) {
            const rHop = Math.min(2, Math.max(0, (httpEv.hops || []).length - 1));
            selectEvent(httpEv.id, rHop, 0.55);
          }
          switchTab('inspector');
        }
      });
    });
    document.querySelectorAll('[data-guide-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        $('guideModal').classList.add('hidden');
        setDisplayFilter(btn.getAttribute('data-guide-filter'));
      });
    });

    $('btnExportPcap').addEventListener('click', exportCurrentPcap);

    window.addEventListener('resize', () => {
      if (state.activeTab === 'encapsulation') encapView.drawWaveform();
      if (state.activeTab === 'sequence' || state.activeTab === 'stats') seqStatsView.redraw();
    });

    const urlParams = new URLSearchParams(window.location.search);
    const initScenario = urlParams.get('scenario') || 'http_full';
    await detectNativeEngine();
    await loadSimulationScenario(initScenario);

    const pktNumParam = parseInt(urlParams.get('pkt') || '', 10);
    const hopParam = parseInt(urlParams.get('hop') || '0', 10) || 0;
    if (pktNumParam > 0) {
      const targetEv = state.events.find((e) => e.number === pktNumParam);
      if (targetEv) {
        selectEvent(targetEv.id, Math.max(0, Math.min((targetEv.hops || []).length - 1, hopParam)), 0.55);
      }
    }
    const rawTab = urlParams.get('tab');
    const tabParam = rawTab === 'analytics' ? 'stats' : rawTab;
    if (tabParam && ['topology', 'encapsulation', 'inspector', 'sequence', 'stats'].includes(tabParam)) {
      switchTab(tabParam);
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})(window);
