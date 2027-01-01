/* ==========================================================================
   CEGATAN — app.js
   Router menu + pemuatan tiap view + aksi tulis + modal konfirmasi + toast.
   Navigasi TANPA reload penuh. Polling Live Monitor tiap 5 detik.
   Kontrak API: /api/v1/... respons {"ok","data","error"}.
   TANPA dependensi eksternal. Bahasa antarmuka: Indonesia.
   ========================================================================== */
(function () {
  'use strict';

  var A = window.CegatanApi;
  var C = window.CegatanCharts;
  var viewEl = document.getElementById('view');
  var titleEl = document.getElementById('page-title');
  var svcEl = document.getElementById('svc-status');
  var userEl = document.getElementById('user-name');
  var liveTimer = null;
  var currentMenu = 'ringkasan';
  // Penjaga navigasi: callback async halaman yang sudah ditinggal user
  // TIDAK boleh menimpa halaman aktif. Terbukti: halaman Blacklist
  // lambat (hitung CDB 470 MB); bila user pindah ke Blacklist Custom
  // sebelum /blacklist selesai, callback .then-nya menimpa tampilan
  // Blacklist Custom dengan isi Blacklist. Setiap render yang memuat
  // data async wajib memeriksa stillOn(menuId) di awal callback-nya.
  function stillOn(menuId) { return currentMenu === menuId; }

  var MENUS = [
    { id: 'ringkasan', dot: '#059669', label: 'Ringkasan', section: 'Monitor' },
    { id: 'semua-mesin', dot: '#0284c7', label: 'Semua Mesin', section: 'Monitor' },
    { id: 'live', dot: '#10b981', label: 'Live Monitor', section: 'Monitor' },
    { id: 'stats', dot: '#7c3aed', label: 'Statistik DNS', section: 'Monitor' },
    { id: 'query-log', dot: '#f59e0b', label: 'Log Query', section: 'Monitor' },
    { id: 'acl', dot: '#0ea5e9', label: 'Klien & ACL', section: 'Kelola' },
    { id: 'blacklist', dot: '#f43f5e', label: 'Blacklist', section: 'Kelola' },
    { id: 'blacklist-custom', dot: '#fb7185', label: 'Blacklist Custom', section: 'Kelola' },
    { id: 'whitelist', dot: '#10b981', label: 'Whitelist', section: 'Kelola' },
    { id: 'daftar-kustom', dot: '#8b5cf6', label: 'Daftar Kustom', section: 'Kelola' },
    { id: 'rtbh', dot: '#ea580c', label: 'RTBH', section: 'Kelola' },
    { id: 'metrics', dot: '#ea580c', label: 'Metrik & Prometheus', section: 'Sistem' },
    { id: 'dnstest', dot: '#06b6d4', label: 'Uji DNS', section: 'Sistem' },
    { id: 'logs', dot: '#64748b', label: 'Log & Audit', section: 'Sistem' },
    { id: 'system', dot: '#334155', label: 'Sistem', section: 'Sistem' },
    { id: 'settings', dot: '#475569', label: 'Pengaturan', section: 'Sistem' },
    { id: 'telegram', dot: '#229ed9', label: 'Telegram', section: 'Sistem' },
    { id: 'bot-approval', dot: '#d97706', label: 'Approval Bot', section: 'Sistem' }
  ];

  /* ---------------- Util tampilan ---------------- */
  function stopLive() { if (liveTimer) { clearInterval(liveTimer); liveTimer = null; } if (qpsRangeTimer) { clearInterval(qpsRangeTimer); qpsRangeTimer = null; } }

  function toast(msg, kind) {
    var wrap = document.getElementById('toast-wrap');
    var t = document.createElement('div');
    t.className = 'toast ' + (kind || '');
    t.textContent = msg;
    wrap.appendChild(t);
    setTimeout(function () { t.remove(); }, 4500);
  }

  function showError(err, where) {
    var msg = (err && err.message) ? err.message : 'Terjadi kesalahan.';
    if (where) {
      where.innerHTML = '<div class="alert alert-err">Gagal memuat data: ' + A.esc(msg) + '</div>';
    } else {
      toast(msg, 'err');
    }
  }

  // FP11: kind di-whitelist — pemanggil baru tidak bisa menyuntikkan
  // nama kelas CSS arbitrer lewat parameter kind.
  var BADGE_KINDS = { ok: 1, danger: 1, warn: 1, grey: 1, info: 1 };
  function badge(text, kind) { return '<span class="badge badge-' + (BADGE_KINDS[kind] ? kind : 'grey') + '">' + A.esc(text) + '</span>'; }
  function svcBadge(v) {
    // Nilai status boleh berupa string/boolean ATAU objek
    // {"name":..., "status":...} (kontrak collectors.service_status).
    // Dulu: objek langsung di-String() -> "[object Object]".
    if (v && typeof v === 'object') {
      v = (v.status !== undefined && v.status !== null) ? v.status
        : (v.state !== undefined && v.state !== null) ? v.state
        : (v.up !== undefined && v.up !== null) ? v.up : undefined;
    }
    if (v === true || v === 'up' || v === 'active' || v === 'running' || v === 'established' || v === 'ok') return badge('Aktif', 'ok');
    if (v === false || v === 'down' || v === 'inactive' || v === 'failed' || v === 'stopped') return badge('Mati', 'danger');
    if (v === 'passive' || v === 'waiting') return badge('Menunggu peer', 'warn');
    if (v === undefined || v === null || v === '' || v === 'unavailable' || v === 'unknown') return badge('Tidak diketahui', 'grey');
    return badge(String(v), 'info');
  }
  // Status sesi BGP dari objek bird_status (collectors.bird_status):
  // {status, bgp: [sesi], bgp_established: bool, rtbh_routes}.
  // rtbh_export jalan pasif (menunggu router) -> "Menunggu peer", bukan
  // "Tidak diketahui".
  function bgpBadge(bird) {
    bird = A.asObject(bird);
    if (bird.bgp_established === true) return badge('Aktif', 'ok');
    if (A.asArray(bird.bgp).length) return badge('Menunggu peer', 'warn');
    if (bird.status === 'unavailable') return badge('Tidak diketahui', 'grey');
    return badge('Tidak ada peer', 'grey');
  }
  function bgpStatusText(bird) {
    bird = A.asObject(bird);
    if (bird.bgp_established === true) return 'Terhubung';
    if (A.asArray(bird.bgp).length) return 'Menunggu peer';
    return '—';
  }
  function bgpPeerName(bird) {
    var s = A.asArray(A.asObject(bird).bgp);
    return (s.length && s[0].name) ? s[0].name : '';
  }
  function boolBadge(v, ya, tidak) { return v ? badge(ya || 'Aktif', 'ok') : badge(tidak || 'Nonaktif', 'grey'); }

  // Ikon inline bertema DNS (shield/radar/node), tanpa dependensi eksternal.
  var ICON_SHIELD = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>';
  var ICON_RADAR = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1" fill="currentColor"/><path d="M12 12L19 5"/></svg>';
  var ICON_NODE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5L6 16.5M12 7.5l6 9M7.5 19h9"/></svg>';

  function emptyRow(cols, text) {
    return '<tr><td colspan="' + cols + '" class="empty">' + A.esc(text || 'Belum ada data.') + '</td></tr>';
  }

  /* Modal konfirmasi generik. detail: teks tambahan (mis. dampak). */
  function confirmDlg(opts) {
    return new Promise(function (resolve) {
      var back = document.getElementById('modal-backdrop');
      document.getElementById('modal-title').textContent = opts.title || 'Konfirmasi';
      document.getElementById('modal-body').textContent = opts.body || 'Lanjutkan aksi ini?';
      var det = document.getElementById('modal-detail');
      if (opts.detail) { det.style.display = ''; det.textContent = opts.detail; }
      else { det.style.display = 'none'; det.textContent = ''; }
      var okBtn = document.getElementById('modal-ok');
      okBtn.textContent = opts.okLabel || 'Ya, lanjutkan';
      okBtn.className = 'btn ' + (opts.danger ? 'btn-danger' : 'btn-accent');
      back.classList.add('open');
      function close(val) {
        back.classList.remove('open');
        okBtn.removeEventListener('click', onOk);
        document.getElementById('modal-cancel').removeEventListener('click', onCancel);
        resolve(val);
      }
      function onOk() { close(true); }
      function onCancel() { close(false); }
      okBtn.addEventListener('click', onOk);
      document.getElementById('modal-cancel').addEventListener('click', onCancel);
    });
  }

  function bindForm(formId, handler) {
    var f = document.getElementById(formId);
    if (f) f.addEventListener('submit', function (ev) { ev.preventDefault(); handler(new FormData(f), f); });
  }

  /* ---------------- Status layanan header ---------------- */
  function refreshHeaderStatus() {
    A.get('/summary').then(function (d) {
      var o = A.asObject(d);
      var svc = A.asObject(o.services || o.layanan || {});
      var parts = [];
      [['dnsdist', 'dnsdist'], ['unbound', 'Unbound'], ['bird2', 'BIRD2'], ['bird', 'BIRD2']].forEach(function (pair) {
        var v = svc[pair[0]];
        if (v !== undefined) parts.push('<span title="' + pair[1] + '">' + pair[1] + ' ' + svcBadge(v) + '</span>');
      });
      var bgp = A.asObject(o.bird || o.bgp || o.bgp_session || {});
      if (bgp.status || bgp.bgp || bgp.bgp_established !== undefined) parts.push('<span>BGP ' + bgpBadge(bgp) + '</span>');
      svcEl.innerHTML = parts.join(' ') || '<span class="muted">Status layanan belum tersedia</span>';
    }).catch(function () {
      svcEl.innerHTML = '<span class="muted">Status layanan belum tersedia</span>';
    });
  }

  /* ---------------- 1. Ringkasan ---------------- */
  function renderRingkasan() {
    titleEl.textContent = 'Ringkasan';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat ringkasan…</p></div>';
    A.get('/summary').then(function (d) {
      if (!stillOn('ringkasan')) return;
      var o = A.asObject(d);
      var svc = A.asObject(o.services || o.layanan || {});
      var sync = A.asObject(o.sync || o.sync_terakhir || o.last_sync || {});
      var bgp = A.asObject(o.bird || o.bgp || o.bgp_session || {});
      var bgpPeer = bgpPeerName(bgp);
      var qps = A.pick(o, ['qps', 'queries_per_second']);
      var blocked = A.pick(o, ['blocked_ratio', 'rasio_blokir', 'block_ratio']);
      if (blocked === undefined && o.blocked !== undefined && o.total_queries) {
        blocked = o.total_queries ? (o.blocked / o.total_queries * 100) : 0;
      }
      function svcRow(name, v) {
        return '<tr><td>' + name + '</td><td>' + svcBadge(v) + '</td></tr>';
      }
      var guard = A.asObject(o.guard || {});
      var guardHtml = '';
      if (guard.alert) {
        var msgs = [];
        var refusal = A.asObject(guard.refusal || {});
        if (refusal.domains && refusal.domains.length) {
          msgs.push('Sync ditahan guard (' + A.esc(refusal.script || '-') +
            '): domain kritis ' + A.esc(refusal.domains.join(', ')) +
            ' ada di daftar baru tanpa whitelist — daftar lama tetap dipakai. ' +
            A.esc(refusal.at || ''));
        }
        (Array.isArray(guard.critical) ? guard.critical : []).forEach(function (c) {
          if (c.exposed) msgs.push('Domain kritis ' + A.esc(c.domain) +
            ' ADA di CDB dan TIDAK ter-cover whitelist — layanan ini ikut terblokir. Tambahkan ke Whitelist.');
        });
        guardHtml = '<div class="card incident sev-rose">' +
          '<h2><span class="incident-icon">' + ICON_SHIELD + '</span>Peringatan Guard Domain Kritis</h2>' +
          msgs.map(function (m) { return '<p>' + m + '</p>'; }).join('') + '</div>';
      } else if (Array.isArray(guard.critical) && guard.critical.length) {
        guardHtml = '<div class="card incident sev-mint"><h2><span class="incident-icon">' + ICON_SHIELD + '</span>Guard Domain Kritis</h2>' +
          '<p class="muted">' + guard.critical.map(function (c) {
            return A.esc(c.domain) + ': ' + (c.in_cdb
              ? (c.whitelist_covered ? 'di CDB, ter-cover whitelist (aman)' : 'di CDB, TANPA whitelist')
              : 'tidak di CDB');
          }).join(' · ') + '</p></div>';
      }
      // Kartu insiden dari data nyata: layanan mati / slave tidak merespons.
      var incidents = [];
      [['dnsdist', svc.dnsdist], ['Unbound', svc.unbound]].forEach(function (pair) {
        var v = pair[1];
        if (v && typeof v === 'object') v = (v.status !== undefined ? v.status : v.state);
        if (v === false || v === 'down' || v === 'inactive' || v === 'failed' || v === 'stopped') {
          incidents.push({ sev: 'sev-rose', icon: ICON_RADAR, title: pair[0] + ' tidak aktif',
            body: 'Layanan ' + pair[0] + ' terdeteksi mati. Periksa halaman Sistem / log layanan.' });
        }
      });
      if (A.asObject(o.kominfo_slave || {}).slave_reachable === false) {
        incidents.push({ sev: 'sev-amber', icon: ICON_NODE, title: 'Slave Kominfo tidak merespons',
          body: 'Cek serial terakhir gagal menjangkau slave. Daftar blokir lama tetap dipakai.' });
      }
      var incidentHtml = '';
      if (guard.alert || incidents.length) {
        incidentHtml = '<div class="eyebrow urgent">Perlu ditindak sekarang</div>' +
          incidents.map(function (i) {
            return '<div class="card incident ' + i.sev + '"><h2><span class="incident-icon">' + i.icon +
              '</span>' + A.esc(i.title) + '</h2><p class="muted">' + A.esc(i.body) + '</p></div>';
          }).join('');
      } else {
        incidentHtml = '<div class="card incident sev-mint"><h2><span class="incident-icon">' + ICON_SHIELD +
          '</span>Tidak ada insiden terdeteksi</h2><p class="muted">Guard domain kritis tidak memberi peringatan dan slave Kominfo merespons pada cek terakhir.</p></div>';
      }
      // Aliran query: proporsi lolos vs terblokir dari total nyata.
      var totalQ = Number(A.pick(o, ['total_queries', 'total_query'], 0)) || 0;
      var blockedQ = Number(A.pick(o, ['blocked', 'total_blocked'], 0)) || 0;
      var flowHtml = '';
      if (totalQ > 0) {
        var blkPct = Math.min(100, Math.max(0, blockedQ / totalQ * 100));
        flowHtml = '<div class="card" style="margin-top:16px"><h2>Aliran Query</h2>' +
          '<p class="card-sub">Proporsi query lolos vs terblokir (sejak layanan jalan)</p>' +
          '<div class="flow-bar"><div class="flow-allowed" style="width:' + (100 - blkPct).toFixed(2) + '%"></div>' +
          '<div class="flow-blocked" style="width:' + blkPct.toFixed(2) + '%"></div></div>' +
          '<div class="flow-legend"><span><span class="flow-dot" style="background:#059669"></span>Lolos <b class="num">' +
          A.fmtNum(Math.max(0, totalQ - blockedQ)) + '</b> (' + A.fmtPct(100 - blkPct) + ')</span>' +
          '<span><span class="flow-dot" style="background:#ea580c"></span>Terblokir <b class="num">' +
          A.fmtNum(blockedQ) + '</b> (' + A.fmtPct(blkPct) + ')</span></div></div>';
      }
      viewEl.innerHTML = incidentHtml + guardHtml +
        '<div class="grid grid-4">' +
        statCard('QPS saat ini', A.fmtQps(qps), 'query per detik', '#059669') +
        statCard('Rasio blokir', A.fmtPct(blocked), 'dari total query', '#ea580c') +
        statCard('Total query', A.fmtNum(A.pick(o, ['total_queries', 'total_query'])), 'sejak layanan jalan', '#0284c7') +
        statCard('Terblokir', A.fmtNum(A.pick(o, ['blocked', 'total_blocked'])), 'query diblokir', '#e11d48') +
        '</div>' + flowHtml +
        '<div class="grid grid-2" style="margin-top:16px">' +
        '<div class="card"><h2>Status layanan</h2><div class="table-wrap"><table class="tbl"><tbody>' +
        svcRow('dnsdist', svc.dnsdist) + svcRow('Unbound', svc.unbound) +
        svcRow('BIRD2', A.pick(svc, ['bird2', 'bird'])) + svcRow('Dashboard', svc.dashboard) +
        '</tbody></table></div></div>' +
        '<div class="card"><h2>Sync terakhir</h2><dl class="kv">' +
        '<dt>Sumber</dt><dd>' + A.esc(A.pick(sync, ['source', 'sumber'], 'Feed Kominfo')) + '</dd>' +
        '<dt>Waktu</dt><dd>' + A.esc(A.fmtWIB(A.pick(sync, ['at', 'time', 'waktu', 'waktu_selesai_wib', 'waktu_mulai_wib', 'last_sync']))) + '</dd>' +
        '<dt>Status</dt><dd>' + A.esc(A.pick(sync, ['status', 'hasil'], '—')) + '</dd>' +
        '<dt>Jumlah record</dt><dd class="num">' + A.fmtNum(A.pick(sync, ['records', 'jumlah', 'entries', 'valid'])) + '</dd>' +
        '<dt>Serial</dt><dd class="mono">' + A.esc(A.pick(sync, ['serial'], '—')) + '</dd>' +
        '</dl><p class="muted" style="margin-top:10px">Sync domain dari slave Kominfo dan sync RTBH dari hub Kominfo berjalan sebagai proses terpisah.</p></div>' +
        '</div>' +
        '<div class="card"><h2>Slave Kominfo</h2><dl class="kv">' +
        '<dt>Serial slave</dt><dd class="mono">' + A.esc(A.pick(A.asObject(o.kominfo_slave || {}), ['serial'], '—')) + '</dd>' +
        '<dt>Jumlah record</dt><dd class="num">' + A.fmtNum(A.pick(A.asObject(o.kominfo_slave || {}), ['records'])) + '</dd>' +
        '<dt>Slave merespons</dt><dd>' + (A.asObject(o.kominfo_slave || {}).slave_reachable === false ? '<span class="badge badge-danger">TIDAK</span>' : 'Ya') + '</dd>' +
        '<dt>Cek serial terakhir</dt><dd>' + A.esc(A.fmtWIB(A.pick(A.asObject(o.kominfo_slave || {}), ['serial_checked_at']))) + '</dd>' +
        '<dt>Sync terakhir</dt><dd>' + A.esc(A.fmtWIB(A.pick(A.asObject(o.kominfo_slave || {}), ['last_sync_at']))) + ' (' + A.esc(A.pick(A.asObject(o.kominfo_slave || {}), ['last_sync_status'], '—')) + ')</dd>' +
        '</dl></div>' +
        '<div class="card"><h2>Sesi BGP (RTBH)</h2><dl class="kv">' +
        '<dt>Status</dt><dd>' + bgpBadge(bgp) + '</dd>' +
        '<dt>AS lokal</dt><dd class="num">' + A.esc(A.pick(bgp, ['local_as', 'as'], '—')) + '</dd>' +
        '<dt>Route terpasang</dt><dd class="num">' + A.fmtNum(A.pick(bgp, ['rtbh_routes', 'routes', 'prefix_count', 'jumlah_route'], A.pick(o, ['rtbh_routes']))) + '</dd>' +
        '<dt>Peer</dt><dd>' + A.esc(bgpPeer || '—') + '</dd>' +
        '</dl></div>' +
        '<div class="card" style="margin-top:16px"><h2>Domain Terblokir Terbanyak (Hari Ini)</h2><div id="top-blocked-today"><p class="muted">Memuat…</p></div></div>' +
        '<div class="card" style="margin-top:16px"><h2>Klien Teratas (Hari Ini)</h2><div id="top-clients-today"><p class="muted">Memuat…</p></div></div>';
      // Top 5 domain terblokir hari ini (dengan jumlah) — dari hitungan
      // harian dnstap (/top-blocked), bukan jendela 60 menit.
      var tbBox = document.getElementById('top-blocked-today');
      if (tbBox) {
        A.get('/top-blocked?range=today').then(function (tb) {
          if (!stillOn('ringkasan')) return;
          var rows = A.asArray(tb.domains || []).slice(0, 5);
          if (!rows.length) {
            tbBox.innerHTML = '<div class="empty">' + A.esc(tb.note || 'Belum ada domain terblokir hari ini.') + '</div>';
            return;
          }
          tbBox.innerHTML = rows.map(function (r) {
            var name = A.pick(r, ['domain', 'name'], '—');
            var cnt = Number(A.pick(r, ['count', 'jumlah'], 0)) || 0;
            return '<div style="display:flex;justify-content:space-between;gap:8px;font-size:13px;padding:4px 0;border-bottom:1px solid var(--border)">' +
              '<span class="mono">' + A.esc(name) + '</span><span class="num" style="font-weight:700">' + A.fmtNum(cnt) + '</span></div>';
          }).join('') + '<p class="muted">Total terblokir hari ini: <b class="num">' + A.fmtNum(tb.total) + '</b> — lihat tabel lengkap di Statistik DNS.</p>';
        }).catch(function () {
          if (!stillOn('ringkasan')) return;
          tbBox.innerHTML = '<div class="empty">Tidak dapat memuat data.</div>';
        });
      }
      // Top 5 klien hari ini (total query + terblokir) — dari hitungan
      // harian dnstap (/top-clients), bukan jendela 60 menit.
      var tcBox = document.getElementById('top-clients-today');
      if (tcBox) {
        A.get('/top-clients?range=today').then(function (tc) {
          if (!stillOn('ringkasan')) return;
          var rows = A.asArray(tc.by_total || []).slice(0, 5);
          if (!rows.length) {
            tcBox.innerHTML = '<div class="empty">' + A.esc(tc.note || 'Belum ada data klien hari ini.') + '</div>';
            return;
          }
          tcBox.innerHTML = rows.map(function (r) {
            var name = A.pick(r, ['client', 'ip', 'klien'], '—');
            var tot = Number(A.pick(r, ['total'], 0)) || 0;
            var blk = Number(A.pick(r, ['blocked'], 0)) || 0;
            return '<div style="display:flex;justify-content:space-between;gap:8px;font-size:13px;padding:4px 0;border-bottom:1px solid var(--border)">' +
              '<span class="mono">' + A.esc(name) + '</span><span class="num">' + A.fmtNum(tot) + ' query · <b>' + A.fmtNum(blk) + '</b> terblokir</span></div>';
          }).join('') + '<p class="muted">Total query hari ini: <b class="num">' + A.fmtNum(tc.total) + '</b> — lihat tabel lengkap di Statistik DNS.</p>';
        }).catch(function () {
          if (!stillOn('ringkasan')) return;
          tcBox.innerHTML = '<div class="empty">Tidak dapat memuat data.</div>';
        });
      }
    }).catch(function (err) { showError(err, viewEl); });
  }
  function statCard(label, big, sub, accent) {
    return '<div class="card stat-card" style="--accent:' + (accent || '#059669') + '">' +
      '<div class="stat-label">' + A.esc(label) + '</div>' +
      '<div class="stat-big num">' + A.esc(big) + '</div>' +
      '<div class="stat-sub">' + A.esc(sub || '') + '</div></div>';
  }

  /* ---------------- 2. Live Monitor ---------------- */
  var qpsRange = 'today';
  var qpsRangeTimer = null;
  function renderLive() {
    titleEl.textContent = 'Live Monitor';
    viewEl.innerHTML =
      '<div class="card"><h2>Grafik QPS</h2><p class="card-sub"><span id="qps-range-stats">Memuat…</span></p>' +
      '<div style="margin-bottom:8px">' +
      '<button class="btn btn-sm" data-range="today">Hari ini</button> ' +
      '<button class="btn btn-sm" data-range="48h">48 jam</button> ' +
      '<button class="btn btn-sm" data-range="7d">7 hari</button>' +
      '</div>' +
      '<canvas id="chart-qps" class="chart"></canvas></div>' +
      '<div class="grid grid-3">' +
      '<div class="card"><h2>Kesehatan</h2><div id="live-health"><p class="muted">Memuat…</p></div></div>' +
      '<div class="card"><h2>Rasio</h2><div id="live-ratio"><p class="muted">Memuat…</p></div></div>' +
      '<div class="card"><h2>Latensi upstream</h2><div id="live-latency"><p class="muted">Memuat…</p></div></div>' +
      '</div>' +
      '<div class="grid grid-3" style="margin-top:16px">' +
      '<div class="card"><h2>Domain terblokir terakhir</h2><div id="live-blocked"></div></div>' +
      '<div class="card"><h2>Klien teratas</h2><div id="live-clients"></div></div>' +
      '<div class="card"><h2>Domain teratas</h2><div id="live-domains"></div></div>' +
      '</div>';
    // Tombol rentang: tandai yang aktif + muat ulang grafik.
    var rangeBtns = viewEl.querySelectorAll('[data-range]');
    function markQpsRange() {
      rangeBtns.forEach(function (b) {
        var on = b.getAttribute('data-range') === qpsRange;
        b.className = 'btn btn-sm' + (on ? ' btn-accent' : ' btn-secondary');
      });
    }
    rangeBtns.forEach(function (b) {
      b.addEventListener('click', function () {
        qpsRange = b.getAttribute('data-range');
        markQpsRange();
        loadQpsRange();
      });
    });
    markQpsRange();
    loadQpsRange();
    // Grafik diperbarui tiap 60 detik (data per menit, bukan per detik).
    if (qpsRangeTimer) clearInterval(qpsRangeTimer);
    qpsRangeTimer = setInterval(function () { loadQpsRange(); }, 60000);
    function tick() { loadLive(false); }
    loadLive(true);
    stopLive();
    liveTimer = setInterval(tick, 5000);
  }
  // Grafik QPS per rentang (mampat): data per menit diagregasi backend
  // ke bucket (Hari ini=5 mnt, 48 jam=15 mnt, 7 hari=60 mnt) + tampil
  // kini/rata/puncak. Bila belum ada data, grafik kosong + penjelasan.
  function loadQpsRange() {
    if (!stillOn('live')) return;
    A.get('/qps-history?range=' + encodeURIComponent(qpsRange)).then(function (d) {
      if (!stillOn('live')) return;
      var o = A.asObject(d);
      var pts = o.points || [];
      var labels = pts.map(function (p) { return String(p.ts || '').slice(5); });
      var masuk = pts.map(function (p) { return Number(p.masuk) || 0; });
      var terus = pts.map(function (p) { return Number(p.terus) || 0; });
      var blokir = pts.map(function (p) { return Number(p.blokir) || 0; });
      var cv = document.getElementById('chart-qps');
      if (cv) C.line(cv, [
        { label: 'Masuk', color: '#059669', data: masuk },
        { label: 'Diteruskan', color: '#0284c7', data: terus },
        { label: 'Terblokir', color: '#ea580c', data: blokir }
      ], labels);
      var st = document.getElementById('qps-range-stats');
      if (st) {
        if (!pts.length) {
          st.textContent = 'Belum ada data QPS untuk rentang ini.';
        } else {
          st.innerHTML = 'Masuk: kini <b>' + A.fmtQps(o.kini) + '</b> · rata <b>' + A.fmtQps(o.rata) + '</b> · puncak <b>' + A.fmtQps(o.puncak) + '</b>' +
            ' &nbsp;|&nbsp; Terblokir: kini <b>' + A.fmtQps(o.kini_blokir) + '</b> · rata <b>' + A.fmtQps(o.rata_blokir) + '</b> · puncak <b>' + A.fmtQps(o.puncak_blokir) + '</b>' +
            ' &nbsp;<span class="muted">(' + o.count + ' titik, bucket ' + o.bucket_minutes + ' mnt)</span>';
        }
      }
    }).catch(function () {
      var st = document.getElementById('qps-range-stats');
      if (st) st.textContent = 'Grafik QPS belum tersedia.';
    });
  }
  function loadLive(first) {
    A.get('/live').then(function (d) {
      if (!stillOn('live')) return;
      var o = A.asObject(d);
      // Grafik QPS kini digambar loadQpsRange (per rentang, dari
      // /qps-history) -- loadLive hanya memperbarui kartu-kartu di bawah.
      var health = document.getElementById('live-health');
      if (health) {
        var svc = A.asObject(o.services || {});
        var liveBird = A.asObject(o.bird || o.bgp || {});
        var liveSync = A.asObject(o.last_sync || {});
        var syncTxt = A.pick(liveSync, ['status'], '—');
        var syncAt = A.pick(liveSync, ['waktu_selesai_wib', 'finished_at', 'waktu_mulai_wib', 'started_at']);
        health.innerHTML = '<dl class="kv">' +
          '<dt>dnsdist</dt><dd>' + svcBadge(svc.dnsdist) + '</dd>' +
          '<dt>Unbound</dt><dd>' + svcBadge(svc.unbound) + '</dd>' +
          '<dt>BIRD2</dt><dd>' + svcBadge(A.pick(svc, ['bird2', 'bird'])) + '</dd>' +
          '<dt>Sesi BGP</dt><dd>' + bgpBadge(liveBird) + '</dd>' +
          '<dt>Sync terakhir</dt><dd>' + A.esc(syncTxt) + (syncAt ? ' <span class="muted">(' + A.esc(syncAt) + ')</span>' : '') + '</dd></dl>';
      }
      var ratio = document.getElementById('live-ratio');
      if (ratio) {
        // blocked_ratio kini dikirim backend (fraksi 0-1; fmtPct
        // mengalikan 100). Fallback: hitung dari blocked/total.
        var br = A.pick(o, ['blocked_ratio', 'rasio_blokir']);
        if (br === undefined && o.blocked !== undefined && o.total) {
          br = o.total ? (o.blocked / o.total) : 0;
        }
        ratio.innerHTML = '<div class="stat-big num">' + A.esc(A.fmtPct(br)) + '</div>' +
          '<div class="stat-label">rasio blokir</div>' +
          '<div class="stat-big num" style="margin-top:10px">' + A.esc(A.fmtPct(A.pick(o, ['cache_hit_ratio', 'rasio_cache']))) + '</div>' +
          '<div class="stat-label">cache hit Unbound</div>';
      }
      var lat = document.getElementById('live-latency');
      if (lat) {
        // Backend hanya memberi latency_avg_us (satu angka, mikrodetik)
        // -- tidak ada objek latency {avg,p95,p99}. Rata-rata dikonversi
        // ke ms; p95/p99 JUJUR dinyatakan tidak tersedia (bukan "— ms").
        var latUs = A.pick(o, ['latency_avg_us']);
        var avgMs = (latUs === undefined || latUs === null || isNaN(Number(latUs))) ? '—' : (Number(latUs) / 1000).toFixed(1);
        lat.innerHTML = '<dl class="kv">' +
          '<dt>Rata-rata</dt><dd class="num">' + A.esc(avgMs) + (avgMs === '—' ? '' : ' ms') + '</dd>' +
          '<dt>p95</dt><dd class="num">tidak tersedia</dd>' +
          '<dt>p99</dt><dd class="num">tidak tersedia</dd></dl>' +
          '<p class="muted">p95/p99 tidak tersedia dari statistik dnsdist (hanya rata-rata).</p>';
      }
      var bl = document.getElementById('live-blocked');
      if (bl) {
        // Backend memakai nama top_blocked_domains (bukan recent_blocked).
        var rows = A.asArray(o.recent_blocked || o.top_blocked_domains || o.domain_terblokir_terakhir || []);
        bl.innerHTML = rows.length ? rows.slice(0, 8).map(function (r) {
          var name = typeof r === 'string' ? r : A.pick(r, ['domain', 'name']);
          var t = typeof r === 'object' ? A.fmtTimeOnly(A.pick(r, ['at', 'time', 'waktu'])) : '';
          return '<div style="display:flex;justify-content:space-between;gap:8px;font-size:13px;padding:4px 0;border-bottom:1px solid var(--border)">' +
            '<span class="mono">' + A.esc(name) + '</span><span class="muted">' + A.esc(t) + '</span></div>';
        }).join('') : '<div class="empty">' + A.esc(A.pick(o, ['top_domains_note'], 'Belum ada domain terblokir pada jendela ini.')) + '</div>';
      }
      var cl = document.getElementById('live-clients');
      if (cl) {
        var clRows = A.asArray(o.top_clients || o.klien_teratas || []);
        if (clRows.length) C.topList(cl, normTop(clRows));
        else cl.innerHTML = '<div class="empty">' + A.esc(A.pick(o, ['top_domains_note'], 'Belum ada data.')) + '</div>';
      }
      var dm = document.getElementById('live-domains');
      if (dm) {
        var dmRows = A.asArray(o.top_domains || o.top_blocked_domains || o.domain_teratas || []);
        if (dmRows.length) C.topList(dm, normTop(dmRows));
        else dm.innerHTML = '<div class="empty">' + A.esc(A.pick(o, ['top_domains_note'], 'Belum ada data.')) + '</div>';
      }
    }).catch(function (err) { if (first) showError(err, viewEl); });
  }
  function normTop(rows) {
    return rows.map(function (r) {
      if (typeof r === 'string') return { label: r, value: 1 };
      return { label: A.pick(r, ['label', 'name', 'domain', 'client', 'ip', 'klien'], '—'),
               value: Number(A.pick(r, ['value', 'count', 'queries', 'jumlah'], 0)) || 0 };
    });
  }

  /* ---------------- 3. Statistik DNS ---------------- */
  function renderStats() {
    titleEl.textContent = 'Statistik DNS';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat statistik DNS…</p></div>';
    A.get('/stats/dns').then(function (d) {
      if (!stillOn('stats')) return;
      var o = A.asObject(d);
      var traffic = A.asObject(o.traffic || o.lalu_lintas || {});
      var enforce = A.asObject(o.enforcement || o.penegakan || {});
      var recursion = A.asObject(o.recursion || o.rekursi || {});
      var results = A.asObject(o.results || o.hasil || {});
      var perf = A.asObject(o.performance || o.kinerja || {});
      function kv(obj, pairs) {
        return '<dl class="kv">' + pairs.map(function (p) {
          var v = A.pick(obj, p[1]);
          return '<dt>' + A.esc(p[0]) + '</dt><dd class="num">' + A.esc(p[2] ? p[2](v) : A.fmtNum(v)) + '</dd>';
        }).join('') + '</dl>';
      }
      var rcodes = A.asObject(results.rcodes || results.kode_respons || {});
      var rcodePairs = Object.keys(rcodes).map(function (k) { return { label: k, value: rcodes[k] }; });
      viewEl.innerHTML =
        '<div class="grid grid-2">' +
        '<div class="card"><h2>Lalu lintas</h2>' + kv(traffic, [
          ['Total query', ['total', 'total_queries']], ['QPS', ['qps'], function (v) { return A.fmtQps(v); }],
          ['UDP', ['udp']], ['TCP', ['tcp']], ['DoT', ['dot']],
          ['Query A', ['a']], ['Query AAAA', ['aaaa']], ['Query MX', ['mx']], ['Query TXT', ['txt']]
        ]) + (traffic.note ? '<p class="muted">' + A.esc(traffic.note) + '</p>' : '') + '</div>' +
        '<div class="card"><h2>Penegakan</h2>' + kv(enforce, [
          ['Query terblokir', ['blocked', 'terblokir']], ['Domain terblokir terbanyak', ['top_blocked_domain'], function (v) { return A.esc(v || '—'); }],
          ['Penolakan ACL', ['acl_refused', 'acl_ditolak']], ['Penolakan rate limit', ['rate_limited']]
        ]) + '<p class="muted">Domain terblokir terbanyak (60 menit terakhir) dan penolakan rate limit diisi dari log per query (dnstap) dan statistik dnsdist; bila dnstap belum aktif, tampil "—".</p></div>' +
        '<div class="card"><h2>Rekursi (Unbound)</h2>' + kv(recursion, [
          ['Query rekursif', ['recursive', 'recursed', 'total']], ['Dijawab dari cache', ['cache_hits', 'cache']],
          ['Rasio cache hit', ['cache_hit_ratio'], function (v) { return A.fmtPct(v); }],
          ['Waktu rekursi rata-rata', ['avg_time_ms', 'avg_ms'], function (v) { return (v === undefined || v === null ? '—' : v + ' ms'); }],
          ['Cache kedaluwarsa', ['expired']]
        ]) + '</div>' +
        '<div class="card"><h2>Hasil / kode respons</h2>' +
        (rcodePairs.length ? '<canvas id="chart-rcodes" class="chart"></canvas>' : '<p class="muted">Sebaran kode respons belum tersedia.</p>') +
        kv(results, [['Jawaban kosong', ['empty', 'no_data']], ['Gagal validasi DNSSEC', ['dnssec_fail', 'dnssec_bogus']]]) +
        (rcodePairs.length ? '<p class="muted">Sebaran kode respons dari frontend dnsdist (yang benar-benar diterima klien). Gagal validasi DNSSEC tidak dilaporkan Unbound maupun dnsdist di setup ini.</p>' : '') +
        '</div>' +
        '<div class="card"><h2>Kinerja</h2>' + kv(perf, [
          ['Latensi rata-rata', ['avg_latency_ms', 'avg_ms'], function (v) { return (v === undefined || v === null ? '—' : v + ' ms'); }],
          ['Latensi p95', ['p95_ms'], function (v) { return (v === undefined || v === null ? '—' : v + ' ms'); }],
          ['Antrean dnsdist', ['queue', 'antrean']], ['Koneksi ke Unbound', ['unbound_connections']],
          ['Beban (load 1 mnt)', ['load'], function (v) { return (v === undefined || v === null ? '—' : Number(v).toFixed(2)); }],
          ['Memori', ['memory_bytes', 'memori'], function (v) { return A.fmtBytes(v); }],
          ['Ukuran cache', ['cache_size', 'cache_bytes'], function (v) { return A.fmtBytes(v); }]
        ]) + '<p class="muted">Latensi p95, koneksi ke Unbound, dan ukuran cache tidak tersedia dari statistik saat ini (hanya rata-rata; Unbound ini tidak mengeluarkan statistik memori cache).</p></div>' +
        '<div class="card"><h2>Catatan retensi</h2><p>Agregat disimpan bertingkat: per menit untuk beberapa hari, per jam untuk beberapa minggu, per hari untuk jangka panjang. Log per query (bila diaktifkan) disimpan terpisah dengan retensi pendek dan aksesnya tercatat.</p></div>' +
        '<div class="card"><h2>Domain Terblokir Terbanyak</h2>' +
        '<div style="margin-bottom:8px">' +
        '<button class="btn btn-sm" data-tb-range="today">Hari ini</button> ' +
        '<button class="btn btn-sm" data-tb-range="7d">7 hari</button>' +
        '</div><div id="top-blocked-table"><p class="muted">Memuat…</p></div>' +
        '<p class="muted">Hitungan kumulatif per domain dari log per query (dnstap): berapa kali tiap domain ditanya DAN terblokir — mis. xvideos.com 123, pornhub.com 98. Hari ini = sejak awal hari WIB; 7 hari = dijumlahkan 7 hari terakhir. Bila collector belum menulis hitungan harian, tabel kosong.</p></div>' +
        '<div class="card"><h2>Klien Teratas</h2>' +
        '<div style="margin-bottom:8px">' +
        '<button class="btn btn-sm" data-tc-range="today">Hari ini</button> ' +
        '<button class="btn btn-sm" data-tc-range="7d">7 hari</button>' +
        '</div><div id="top-clients-table"><p class="muted">Memuat…</p></div>' +
        '<p class="muted">Hitungan per IP klien dari log per query (dnstap): total query + yang terblokir, diurutkan total terbanyak. Hari ini = sejak awal hari WIB; 7 hari = dijumlahkan 7 hari terakhir. Bila collector belum menulis hitungan harian, tabel kosong.</p></div>' +
        '</div>';
      var rc = document.getElementById('chart-rcodes');
      if (rc && rcodePairs.length) C.bars(rc, rcodePairs);
      // Tabel domain terblokir terbanyak (hitungan harian, /top-blocked).
      var tbRange = 'today';
      var tbBox = document.getElementById('top-blocked-table');
      function loadTopBlocked() {
        if (!tbBox) return;
        A.get('/top-blocked?range=' + tbRange).then(function (tb) {
          if (!stillOn('stats')) return;
          var rows = A.asArray(tb.domains || []);
          var total = Number(tb.total || 0);
          if (!rows.length) {
            tbBox.innerHTML = '<div class="empty">' + A.esc(tb.note || 'Belum ada domain terblokir pada rentang ini.') + '</div>';
            return;
          }
          tbBox.innerHTML = '<div class="table-wrap"><table class="tbl"><thead><tr><th>#</th><th>Domain</th><th>Jumlah Terblokir</th><th>%</th></tr></thead><tbody>' +
            rows.map(function (r, i) {
              var name = A.pick(r, ['domain', 'name'], '—');
              var cnt = Number(A.pick(r, ['count', 'jumlah'], 0)) || 0;
              var pct = total ? (cnt / total * 100) : 0;
              return '<tr><td class="num">' + (i + 1) + '</td><td class="mono">' + A.esc(name) + '</td><td class="num">' + A.fmtNum(cnt) + '</td><td class="num">' + pct.toFixed(1).replace('.', ',') + ' %</td></tr>';
            }).join('') + '</tbody></table></div>' +
            '<p class="muted">Total terblokir ' + (tbRange === '7d' ? '7 hari terakhir' : 'hari ini') + ': <b class="num">' + A.fmtNum(total) + '</b></p>';
        }).catch(function (err) {
          if (!stillOn('stats')) return;
          tbBox.innerHTML = '<div class="empty">' + A.esc(err.message || 'Gagal memuat.') + '</div>';
        });
      }
      var tbBtns = viewEl.querySelectorAll('[data-tb-range]');
      function markTbRange() {
        tbBtns.forEach(function (b) {
          var on = b.getAttribute('data-tb-range') === tbRange;
          b.className = 'btn btn-sm' + (on ? ' btn-accent' : ' btn-secondary');
        });
      }
      tbBtns.forEach(function (b) {
        b.addEventListener('click', function () {
          tbRange = b.getAttribute('data-tb-range');
          markTbRange();
          loadTopBlocked();
        });
      });
      markTbRange();
      loadTopBlocked();
      // Tabel klien teratas (hitungan harian, /top-clients).
      var tcRange = 'today';
      var tcBox2 = document.getElementById('top-clients-table');
      function loadTopClients() {
        if (!tcBox2) return;
        A.get('/top-clients?range=' + tcRange).then(function (tc) {
          if (!stillOn('stats')) return;
          var rows = A.asArray(tc.by_total || []);
          var total = Number(tc.total || 0);
          if (!rows.length) {
            tcBox2.innerHTML = '<div class="empty">' + A.esc(tc.note || 'Belum ada data klien pada rentang ini.') + '</div>';
            return;
          }
          tcBox2.innerHTML = '<div class="table-wrap"><table class="tbl"><thead><tr><th>#</th><th>Klien</th><th>Total Query</th><th>Terblokir</th><th>% Terblokir</th></tr></thead><tbody>' +
            rows.map(function (r, i) {
              var name = A.pick(r, ['client', 'ip', 'klien'], '—');
              var tot = Number(A.pick(r, ['total'], 0)) || 0;
              var blk = Number(A.pick(r, ['blocked'], 0)) || 0;
              var pct = tot ? (blk / tot * 100) : 0;
              return '<tr><td class="num">' + (i + 1) + '</td><td class="mono">' + A.esc(name) + '</td><td class="num">' + A.fmtNum(tot) + '</td><td class="num">' + A.fmtNum(blk) + '</td><td class="num">' + pct.toFixed(1).replace('.', ',') + ' %</td></tr>';
            }).join('') + '</tbody></table></div>' +
            '<p class="muted">Total query ' + (tcRange === '7d' ? '7 hari terakhir' : 'hari ini') + ': <b class="num">' + A.fmtNum(total) + '</b></p>';
        }).catch(function (err) {
          if (!stillOn('stats')) return;
          tcBox2.innerHTML = '<div class="empty">' + A.esc(err.message || 'Gagal memuat.') + '</div>';
        });
      }
      var tcBtns = viewEl.querySelectorAll('[data-tc-range]');
      function markTcRange() {
        tcBtns.forEach(function (b) {
          var on = b.getAttribute('data-tc-range') === tcRange;
          b.className = 'btn btn-sm' + (on ? ' btn-accent' : ' btn-secondary');
        });
      }
      tcBtns.forEach(function (b) {
        b.addEventListener('click', function () {
          tcRange = b.getAttribute('data-tc-range');
          markTcRange();
          loadTopClients();
        });
      });
      markTcRange();
      loadTopClients();
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* ---------------- 4. Klien & ACL ---------------- */
  function renderAcl() {
    titleEl.textContent = 'Klien & ACL';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat ACL…</p></div>';
    A.get('/acl').then(function (d) {
      if (!stillOn('acl')) return;
      var rows = A.asArray(d);
      var denied = A.asArray(A.asObject(d).recent_denied || []);
      var body = rows.length ? rows.map(function (r) {
        var id = A.pick(r, ['id']);
        var cidr = A.pick(r, ['cidr', 'subnet']);
        // L8: backend membaca field "enabled" (bukan "active") — toggle
        // ACL sebelumnya mengirim field yang salah sehingga status tidak
        // berubah. Nama field tampilan disamakan dengan backend:
        // group_name / note (sebelumnya group / description diabaikan).
        var group = A.pick(r, ['group_name', 'group', 'grup'], '—');
        var desc = A.pick(r, ['note', 'description', 'keterangan'], '—');
        var active = A.pick(r, ['active', 'enabled'], true);
        var last = A.pick(r, ['last_query', 'query_terakhir']);
        return '<tr><td class="mono">' + A.esc(cidr) + '</td><td>' + A.esc(group) + '</td><td>' + A.esc(desc) + '</td>' +
          '<td>' + boolBadge(active) + '</td><td class="num">' + A.fmtNum(A.pick(r, ['queries', 'jumlah_query'])) + '</td>' +
          '<td>' + A.esc(last ? A.fmtAgo(last) : '—') + '</td>' +
          '<td style="white-space:nowrap">' +
          '<button class="btn btn-secondary btn-sm" data-act="edit" data-id="' + A.esc(id) + '">Ubah</button> ' +
          '<button class="btn btn-secondary btn-sm" data-act="toggle" data-id="' + A.esc(id) + '" data-active="' + (active ? '1' : '0') + '">' + (active ? 'Nonaktifkan' : 'Aktifkan') + '</button> ' +
          '<button class="btn btn-danger btn-sm" data-act="del" data-id="' + A.esc(id) + '">Hapus</button></td></tr>';
      }).join('') : emptyRow(7, 'Belum ada subnet di ACL.');
      viewEl.innerHTML =
        '<div class="panel warn"><strong>Kebijakan bawaan:</strong> subnet di luar daftar ini <strong>ditolak</strong>. ' +
        'Menu ini hanya mengatur siapa yang boleh bertanya ke layanan DNS — akses dashboard dan SSH tidak diatur di sini.</div>' +
        '<div class="card"><h2>Subnet yang diizinkan</h2><div class="table-wrap"><table class="tbl"><thead><tr>' +
        '<th>CIDR</th><th>Grup</th><th>Keterangan</th><th>Status</th><th class="num">Query</th><th>Query terakhir</th><th>Aksi</th></tr></thead><tbody>' +
        body + '</tbody></table></div>' +
        '<p class="muted">Kolom Query / Query terakhir tampil “—” karena jumlah query per subnet tidak dilacak (dnsdist tidak memberi statistik per ACL).</p></div>' +
        '<div class="card"><h2>Tambah subnet</h2>' +
        '<form id="form-acl-add"><div class="form-row">' +
        '<div class="field"><label>CIDR</label><input type="text" name="cidr" placeholder="contoh: 192.168.10.0/24" required></div>' +
        '<div class="field"><label>Grup</label><input type="text" name="group" placeholder="pelanggan / internal / manajemen" required></div>' +
        '<div class="field"><label>Keterangan</label><input type="text" name="description" placeholder="keterangan subnet"></div>' +
        '</div><button class="btn" type="submit">Tambah ke ACL</button></form></div>' +
        '<div class="card"><h2>Penolakan terakhir</h2>' +
        (denied.length ? '<div class="table-wrap"><table class="tbl"><thead><tr><th>Waktu</th><th>Alamat sumber</th><th class="num">Percobaan</th></tr></thead><tbody>' +
          denied.map(function (r) {
            return '<tr><td>' + A.esc(A.fmtWIB(A.pick(r, ['at', 'time', 'waktu']))) + '</td><td class="mono">' + A.esc(A.pick(r, ['source', 'ip', 'alamat'])) + '</td><td class="num">' + A.fmtNum(A.pick(r, ['count', 'attempts', 'jumlah'])) + '</td></tr>';
          }).join('') + '</tbody></table></div>'
          : '<div class="empty">Belum ada penolakan tercatat.</div>') + '</div>';
      bindForm('form-acl-add', function (fd) {
        var payload = { cidr: fd.get('cidr'), group_name: fd.get('group'), note: fd.get('description') };
        confirmDlg({ title: 'Tambah subnet ke ACL', body: 'Subnet ini akan diizinkan bertanya ke layanan DNS setelah reload dnsdist.', detail: 'CIDR: ' + payload.cidr + '\nGrup: ' + payload.group })
          .then(function (ok) {
            if (!ok) return;
            A.post('/acl', payload).then(function () { toast('Subnet ditambahkan.', 'ok'); renderAcl(); })
              .catch(function (e) { toast(e.message, 'err'); });
          });
      });
      viewEl.querySelectorAll('button[data-act]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var act = btn.getAttribute('data-act');
          var id = btn.getAttribute('data-id');
          var row = rows.find(function (r) { return String(A.pick(r, ['id'])) === String(id); }) || {};
          if (act === 'del') {
            confirmDlg({ title: 'Hapus subnet dari ACL', body: 'Subnet ini tidak lagi bisa bertanya ke layanan DNS. Klien aktif di subnet tersebut akan langsung ditolak.', detail: 'CIDR: ' + A.pick(row, ['cidr', 'subnet']), danger: true, okLabel: 'Ya, hapus' })
              .then(function (ok) { if (!ok) return; A.del('/acl/' + encodeURIComponent(id)).then(function () { toast('Subnet dihapus.', 'ok'); renderAcl(); }).catch(function (e) { toast(e.message, 'err'); }); });
          } else if (act === 'toggle') {
            var toActive = btn.getAttribute('data-active') !== '1';
            confirmDlg({ title: toActive ? 'Aktifkan subnet' : 'Nonaktifkan subnet', body: toActive ? 'Subnet ini kembali diizinkan bertanya.' : 'Subnet ini ditolak sementara tanpa menghapusnya dari daftar.', detail: 'CIDR: ' + A.pick(row, ['cidr', 'subnet']) })
              .then(function (ok) { if (!ok) return; A.put('/acl/' + encodeURIComponent(id), { enabled: toActive }).then(function () { toast('Status subnet diperbarui.', 'ok'); renderAcl(); }).catch(function (e) { toast(e.message, 'err'); }); });
          } else if (act === 'edit') {
            var cidr = prompt('CIDR subnet:', A.pick(row, ['cidr', 'subnet']) || '');
            if (cidr === null) return;
            var group = prompt('Grup:', A.pick(row, ['group_name', 'group', 'grup']) || '');
            if (group === null) return;
            A.put('/acl/' + encodeURIComponent(id), { cidr: cidr, group_name: group }).then(function () { toast('Subnet diperbarui.', 'ok'); renderAcl(); }).catch(function (e) { toast(e.message, 'err'); });
          }
        });
      });
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* Kartu status sync slave Kominfo (GET /blacklist -> sync_status).
     Alert mencolok bila slave tidak terjangkau atau sync terakhir gagal. */
  function syncStatusCard(sync, canSync) {
    var directNote = sync.direct_ready === false
      ? ' <strong>Sync langsung belum siap:</strong> ' + A.esc(sync.direct_note || 'prasyarat belum terpenuhi') + '.'
      : '';
    var btn = canSync
      ? '<div style="margin-top:12px"><button class="btn btn-accent" id="btn-sync-now">Sync sekarang</button> ' +
        '<button class="btn btn-secondary" id="btn-sync-direct">Sync langsung (tanpa relay)</button> ' +
        '<span class="muted">Sync sekarang menjalankan script relay di host relay (--force) di latar belakang; sync langsung: appliance SSH sendiri ke slave ' + A.esc(sync.slave_host || '10.1.1.34') + ' tanpa host relay. Sync penuh butuh beberapa menit.' + directNote + '</span></div>'
      : '';
    if (sync.available === false) {
      return '<div class="card" style="margin-top:16px"><h2>Status sync slave Kominfo</h2>' +
        '<p class="muted">' + A.esc(sync.note || 'Status sync belum tersedia — relay belum pernah jalan.') + '</p>' + btn + '</div>';
    }
    var reachable = sync.slave_reachable;
    var failed = sync.last_sync_status === 'failed';
    var alerts = '';
    if (reachable === false) {
      alerts += '<div class="alert alert-err"><strong>Slave Kominfo tidak terjangkau.</strong>' +
        ' Host: ' + A.esc(sync.slave_host || '—') +
        '. Sync otomatis tidak bisa jalan sampai koneksi ke slave pulih.</div>';
    }
    if (failed) {
      alerts += '<div class="alert alert-err"><strong>Sync terakhir GAGAL.</strong>' +
        (sync.last_error ? ' ' + A.esc(sync.last_error) : ' Periksa log relay di host relay.') + '</div>';
    }
    var statusTxt = sync.last_sync_status;
    var statusHtml = statusTxt === 'ok' ? badge('Sukses', 'ok')
      : statusTxt === 'failed' ? badge('Gagal', 'danger')
      : statusTxt === 'unchanged' ? badge('Tidak berubah', 'info')
      : A.esc(statusTxt || '—');
    var slaveHtml = reachable === true ? badge('Terjangkau', 'ok')
      : reachable === false ? badge('Tidak terjangkau', 'danger')
      : badge('Tidak diketahui', 'grey');
    return '<div class="card" style="margin-top:16px"><h2>Status sync slave Kominfo</h2>' + alerts +
      '<dl class="kv">' +
      '<dt>Zona</dt><dd class="mono">' + A.esc(sync.zone || 'trustpositifkominfo') + '</dd>' +
      '<dt>Serial zona saat ini</dt><dd class="mono">' + A.esc(sync.serial) + '</dd>' +
      '<dt>Serial terakhir dicek</dt><dd>' + A.esc(A.fmtWIB(sync.serial_checked_at)) + '</dd>' +
      '<dt>Sync terakhir</dt><dd>' + A.esc(A.fmtWIB(sync.last_sync_at)) + '</dd>' +
      '<dt>Status sync terakhir</dt><dd>' + statusHtml + '</dd>' +
      '<dt>Jumlah record</dt><dd class="num">' + A.fmtNum(sync.records) + '</dd>' +
      '<dt>Ukuran CDB</dt><dd class="num">' + A.fmtBytes(sync.cdb_bytes) + '</dd>' +
      '<dt>SHA256 CDB</dt><dd class="mono" style="word-break:break-all">' + A.esc(sync.cdb_sha256 || '—') + '</dd>' +
      '<dt>Slave Kominfo</dt><dd>' + slaveHtml + ' <span class="mono">' + A.esc(sync.slave_host || '') + '</span></dd>' +
      '</dl>' + btn + '</div>';
  }

  /* Badge asal domain dari field lookup.sources backend. */
  function sourceBadges(sources) {
    var list = A.asArray(sources);
    if (!list.length) return '<span class="muted">—</span>';
    return list.map(function (s) {
      if (s === 'kominfo') return badge('Kominfo', 'info');
      if (s === 'unknown') return badge('Asal tidak diketahui', 'grey');
      return badge(String(s), 'warn');
    }).join(' ');
  }

  /* Kartu daftar gabungan (merge): SATU file efektif trustpositif.cdb. */
  function mergeCard(merge) {
    var head = '<div class="card" style="margin-top:16px"><h2>Daftar gabungan (merge) — satu file efektif trustpositif.cdb</h2>' +
      '<p class="card-sub">Sync otomatis dari slave Kominfo dan sumber custom operator digabung oleh merge-blacklist.sh ke <strong>satu file efektif trustpositif.cdb</strong>. Tidak ada lagi file custom terpisah. Mematikan satu sumber hanya mengeluarkan entrinya dari gabungan — sumber lain tidak terganggu.</p>';
    if (!merge || merge.available === false) {
      return head + '<p class="muted">' + A.esc(merge && merge.note ? merge.note : 'Manifest merge belum tersedia — merge-blacklist.sh belum pernah jalan.') + '</p></div>';
    }
    var rows = A.asArray(merge.sources);
    var body = rows.length ? rows.map(function (s) {
      var name = A.pick(s, ['name']);
      return '<tr><td>' + A.esc(name === 'kominfo' ? 'Kominfo' : name) + '</td><td>' + A.esc(A.pick(s, ['kind'], '—')) + '</td>' +
        '<td class="num">' + A.fmtNum(A.pick(s, ['entries'])) + '</td><td>' + boolBadge(A.pick(s, ['enabled'], true)) + '</td></tr>';
    }).join('') : emptyRow(4, 'Belum ada sumber di manifest merge.');
    return head +
      '<div class="table-wrap"><table class="tbl"><thead><tr><th>Sumber</th><th>Jenis</th><th class="num">Entri</th><th>Status</th></tr></thead><tbody>' + body + '</tbody></table></div>' +
      '<dl class="kv" style="margin-top:10px">' +
      '<dt>Total unik</dt><dd class="num">' + A.fmtNum(merge.total_unique) + '</dd>' +
      '<dt>Overlap Kominfo–custom</dt><dd class="num">' + A.fmtNum(merge.overlap_kominfo_custom) + '</dd>' +
      '<dt>Merge terakhir</dt><dd>' + A.esc(A.fmtWIB(merge.merged_at)) + '</dd>' +
      '<dt>Ukuran CDB</dt><dd class="num">' + A.fmtBytes(merge.cdb_bytes) + '</dd>' +
      '<dt>SHA256 CDB</dt><dd class="mono" style="word-break:break-all">' + A.esc(merge.cdb_sha256 || '—') + '</dd>' +
      '<dt>Path CDB</dt><dd class="mono">' + A.esc(merge.cdb_path || '/var/lib/dnsdist/trustpositif.cdb') + '</dd></dl></div>';
  }

  /* Panel "File sumber" blacklist (Fitur 2): metadata per sumber. */
  function sourcesInfoCard(info) {
    var rows = A.asArray(info);
    var body = rows.length ? rows.map(function (s) {
      var name = A.pick(s, ['name']);
      var serial = A.pick(s, ['serial']);
      var sha = A.pick(s, ['sha256']);
      var st = A.pick(s, ['last_status'], 'unknown');
      var stHtml = st === 'ok' ? badge('OK', 'ok') : st === 'failed' ? badge('Gagal', 'danger') : badge('Tidak diketahui', 'grey');
      return '<tr><td>' + A.esc(name === 'kominfo' ? 'Kominfo' : name) + '</td>' +
        '<td>' + A.esc(A.pick(s, ['kind'], '—')) + '</td>' +
        '<td class="mono" style="word-break:break-all">' + A.esc(A.pick(s, ['source_label'], '—')) + '</td>' +
        '<td class="num">' + A.fmtNum(A.pick(s, ['rows'])) + '</td>' +
        '<td>' + (serial === undefined ? '—' : A.esc(String(serial))) + '</td>' +
        '<td>' + A.esc(A.fmtWIB(A.pick(s, ['last_update']))) + '</td>' +
        '<td class="num">' + A.fmtBytes(A.pick(s, ['file_size'])) + '</td>' +
        '<td class="mono" style="word-break:break-all">' + A.esc(!sha || sha === 'unknown' ? '—' : sha) + '</td>' +
        '<td>' + stHtml + '</td></tr>';
    }).join('') : emptyRow(9, 'Info file sumber belum tersedia.');
    return '<div class="card" style="margin-top:16px"><h2>File sumber</h2>' +
      '<p class="card-sub">Metadata file daftar tiap sumber. Angka yang belum tersedia tampil sebagai “—” — bukan karangan.</p>' +
      '<div class="table-wrap"><table class="tbl"><thead><tr><th>Sumber</th><th>Jenis</th><th>Label sumber</th><th class="num">Baris</th><th>Serial</th><th>Update terakhir</th><th class="num">Ukuran file</th><th>SHA256</th><th>Status terakhir</th></tr></thead><tbody>' + body + '</tbody></table></div></div>';
  }

  /* Panel "File sumber" RTBH (Fitur 2): metadata per file lapis. */
  function rtbhFilesCard(info) {
    var rows = A.asArray(info);
    var body = rows.length ? rows.map(function (f) {
      var st = A.pick(f, ['last_status'], 'unknown');
      var stHtml = st === 'ok' ? badge('OK', 'ok') : st === 'failed' ? badge('Gagal', 'danger') : badge('Tidak diketahui', 'grey');
      return '<tr><td>' + A.esc(A.pick(f, ['name'])) + '</td><td>' + A.esc(A.pick(f, ['source_label'], '—')) + '</td>' +
        '<td class="num">' + A.fmtNum(A.pick(f, ['prefixes'])) + '</td>' +
        '<td>' + A.esc(A.fmtWIB(A.pick(f, ['last_update']))) + '</td>' +
        '<td class="num">' + A.fmtBytes(A.pick(f, ['file_size'])) + '</td><td>' + stHtml + '</td></tr>';
    }).join('') : emptyRow(6, 'Info file prefix belum tersedia.');
    return '<div class="card"><h2>File sumber</h2><p class="card-sub">Metadata file prefix tiap lapis RTBH. Angka yang belum tersedia tampil sebagai “—” — bukan karangan.</p>' +
      '<div class="table-wrap"><table class="tbl"><thead><tr><th>File</th><th>Label sumber</th><th class="num">Prefix</th><th>Update terakhir</th><th class="num">Ukuran file</th><th>Status terakhir</th></tr></thead><tbody>' + body + '</tbody></table></div>' +
      '<div style="margin-top:10px"><button class="btn btn-secondary" id="btn-rtbh-refresh">Muat ulang</button> <span class="muted">Memuat ulang panel ini dari server.</span></div></div>';
  }

  /* ---------------- 5. Blacklist ---------------- */
  function renderBlacklist() {
    titleEl.textContent = 'Blacklist';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat status blacklist…</p></div>';
    Promise.all([A.get('/blacklist').catch(function (e) { return { _err: e }; }),
                 A.me().catch(function () { return {}; })])
      .then(function (res) {
        if (!stillOn('blacklist')) return;
        var d = res[0];
        if (d && d._err) { showError(d._err, viewEl); return; }
        var o = A.asObject(d);
        var me = A.asObject(A.asObject(res[1]).user || res[1]);
        var role = A.pick(me, ['role', 'peran']);
        var canSync = role === 'operator' || role === 'admin';
        var main = A.asObject(o.main || {});
        var merge = A.asObject(o.merge || {});
        var sync = A.asObject(o.sync_status || {});
        var history = A.asArray(o.sync_runs || o.sync_history || []);
        var totalRec = A.pick(merge, ['total_unique'], A.pick(main, ['records']));
        viewEl.innerHTML =
          '<div class="grid grid-3">' +
          statCard('Jumlah record CDB', A.fmtNum(totalRec), 'domain terblokir (satu file efektif trustpositif.cdb)') +
          statCard('Serial zona Kominfo', A.esc(A.pick(sync, ['serial'], '—')), 'dari slave Kominfo') +
          statCard('Merge terakhir', A.esc(A.fmtAgo(A.pick(merge, ['merged_at'], A.pick(sync, ['last_sync_at'])))), A.esc(A.fmtWIB(A.pick(merge, ['merged_at'], A.pick(sync, ['last_sync_at']))))) +
          '</div>' +
          syncStatusCard(sync, canSync) +
          mergeCard(merge) +
          sourcesInfoCard(o.sources_info) +
          '<div class="card" style="margin-top:16px"><h2>Cari domain</h2><p class="card-sub">Periksa apakah sebuah domain terblokir dan dari sumber mana.</p>' +
          '<form id="form-bl-search"><div class="form-row"><div class="field"><label>Domain</label>' +
          '<input type="text" name="domain" placeholder="contoh: pornhub.com" required></div></div>' +
          '<button class="btn" type="submit">Periksa</button></form><div id="bl-result" style="margin-top:12px"></div></div>' +
          '<div class="card"><h2>Riwayat sync slave Kominfo</h2>' +
          (history.length ? '<div class="table-wrap"><table class="tbl"><thead><tr><th>Waktu</th><th>Sumber</th><th class="num">Masuk</th><th class="num">Diterima</th><th class="num">Ditolak</th><th>Status</th></tr></thead><tbody>' +
            history.map(function (r) {
              return '<tr><td>' + A.esc(A.fmtWIB(A.pick(r, ['at', 'time', 'waktu']))) + '</td><td>' + A.esc(A.pick(r, ['source', 'sumber'], 'Slave Kominfo')) + '</td>' +
                '<td class="num">' + A.fmtNum(A.pick(r, ['incoming', 'masuk'])) + '</td><td class="num">' + A.fmtNum(A.pick(r, ['accepted', 'diterima'])) + '</td>' +
                '<td class="num">' + A.fmtNum(A.pick(r, ['rejected', 'ditolak'])) + '</td><td>' + A.esc(A.pick(r, ['status', 'hasil'], '—')) + '</td></tr>';
            }).join('') + '</tbody></table></div>' : '<div class="empty">Belum ada riwayat sync.</div>') + '</div>';
        bindForm('form-bl-search', function (fd) {
          var domain = String(fd.get('domain') || '').trim();
          var resEl = document.getElementById('bl-result');
          resEl.innerHTML = '<p class="muted">Memeriksa…</p>';
          // Parameter pencarian backend adalah "q" (GET /blacklist?q=...).
          A.get('/blacklist?q=' + encodeURIComponent(domain)).then(function (r) {
            var o2 = A.asObject(r);
            var lk = A.asObject(o2.lookup || {});
            var blocked = lk.blocked;
            var wl = A.asObject(lk.whitelisted || {});
            if (blocked) {
              resEl.innerHTML = '<div class="alert alert-warn"><strong>' + A.esc(domain) + ' TERBLOKIR</strong><br>Asal: ' + sourceBadges(lk.sources) + '</div>';
            } else if (Object.keys(wl).length) {
              resEl.innerHTML = '<div class="alert alert-ok"><strong>' + A.esc(domain) + ' tidak terblokir</strong><br>Domain ini ada di whitelist — whitelist menang atas blacklist.</div>';
            } else {
              resEl.innerHTML = '<div class="alert alert-ok"><strong>' + A.esc(domain) + ' tidak terblokir</strong></div>';
            }
          }).catch(function (e) { resEl.innerHTML = '<div class="alert alert-err">' + A.esc(e.message) + '</div>'; });
        });
        var syncBtn = document.getElementById('btn-sync-now');
        if (syncBtn) {
          syncBtn.addEventListener('click', function () {
            confirmDlg({ title: 'Sync sekarang', body: 'Jalankan sync manual dari slave Kominfo sekarang? Script relay di host relay dijalankan dengan --force di latar belakang; sync penuh butuh beberapa menit.', okLabel: 'Ya, sync sekarang' })
              .then(function (ok) {
                if (!ok) return;
                syncBtn.disabled = true;
                A.post('/blacklist/sync-now', {}).then(function (r) {
                  toast(A.pick(A.asObject(r), ['message'], 'Sync manual dimulai.'), 'ok');
                  setTimeout(function () { renderBlacklist(); }, 10000);
                }).catch(function (e) { toast(e.message, 'err'); syncBtn.disabled = false; });
              });
          });
        }
        var syncDirectBtn = document.getElementById('btn-sync-direct');
        if (syncDirectBtn) {
          syncDirectBtn.addEventListener('click', function () {
            confirmDlg({ title: 'Sync langsung (tanpa relay)', body: 'Jalankan sync langsung dari slave Kominfo? Appliance SSH ke ' + A.pick(sync, ['slave_host'], '10.1.1.34') + ' dan AXFR via SSH di slave, lalu merge lokal. Jangan dipakai bersamaan dengan relay host yang aktif — keduanya menulis daftar Kominfo yang sama tanpa lock lintas mesin.', okLabel: 'Ya, sync langsung' })
              .then(function (ok) {
                if (!ok) return;
                syncDirectBtn.disabled = true;
                A.post('/blacklist/sync-direct', {}).then(function (r) {
                  toast(A.pick(A.asObject(r), ['message'], 'Sync langsung dimulai.'), 'ok');
                  setTimeout(function () { renderBlacklist(); }, 10000);
                }).catch(function (e) { toast(e.message, 'err'); syncDirectBtn.disabled = false; });
              });
          });
        }
      });
  }

  /* ---------------- 6. Blacklist Custom ---------------- */
  function renderBlacklistCustom() {
    titleEl.textContent = 'Blacklist Custom';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat sumber blacklist custom…</p></div>';
    A.get('/blacklist-custom').then(function (d) {
      if (!stillOn('blacklist-custom')) return;
      var rows = A.asArray(d);
      var body = rows.length ? rows.map(function (r) {
        var id = A.pick(r, ['id']);
        var active = A.pick(r, ['active', 'enabled'], true);
        return '<tr><td>' + A.esc(A.pick(r, ['name', 'nama'])) + '</td><td class="mono" style="word-break:break-all">' + A.esc(A.pick(r, ['url'])) + '</td>' +
          '<td>' + A.esc(A.pick(r, ['format'], '—')) + '</td><td>' + A.esc(A.pick(r, ['schedule', 'jadwal'], '—')) + '</td>' +
          '<td>' + boolBadge(active) + '</td><td>' + A.esc(A.fmtAgo(A.pick(r, ['last_fetch', 'unduh_terakhir']))) + '</td>' +
          '<td style="white-space:nowrap">' +
          '<button class="btn btn-secondary btn-sm" data-act="fetch" data-id="' + A.esc(id) + '">Unduh sekarang</button> ' +
          '<button class="btn btn-secondary btn-sm" data-act="toggle" data-id="' + A.esc(id) + '" data-active="' + (active ? '1' : '0') + '">' + (active ? 'Nonaktifkan' : 'Aktifkan') + '</button> ' +
          '<button class="btn btn-danger btn-sm" data-act="del" data-id="' + A.esc(id) + '">Hapus</button></td></tr>';
      }).join('') : emptyRow(7, 'Belum ada sumber blacklist custom.');
      var report = A.asObject(A.asObject(d).last_parse_report || {});
      viewEl.innerHTML =
        '<div class="panel note">Semua sumber — sync otomatis Kominfo dan sumber custom — digabung ke <strong>satu file efektif trustpositif.cdb</strong>. ' +
        'Sumber custom <strong>menambah</strong> daftar utama, tidak pernah menghapus entri dari sumber Kominfo. ' +
        'Mengaktifkan/menonaktifkan sumber akan me-rebuild CDB gabungan; sumber yang dimatikan tidak mengganggu sumber lain. ' +
        'Whitelist selalu menang atas entri custom yang bertabrakan. <a href="/help-parsing">Lihat panduan format daftar →</a></div>' +
        '<div class="card"><h2>Daftar sumber</h2><div class="table-wrap"><table class="tbl"><thead><tr>' +
        '<th>Nama</th><th>URL</th><th>Format</th><th>Jadwal</th><th>Status</th><th>Unduh terakhir</th><th>Aksi</th></tr></thead><tbody>' +
        body + '</tbody></table></div></div>' +
        '<div class="card"><h2>Tambah sumber</h2>' +
        '<form id="form-bc-add"><div class="form-row">' +
        '<div class="field"><label>Nama sumber</label><input type="text" name="name" required></div>' +
        '<div class="field"><label>URL daftar</label><input type="url" name="url" placeholder="alamat unduhan daftar" required></div>' +
        '</div><div class="form-row">' +
        '<div class="field"><label>Format</label><select name="format"><option value="plain">Daftar domain polos</option><option value="hosts">Format hosts</option><option value="rpz">Format RPZ</option><option value="mixed">Campuran (ala domains_isp)</option><option value="csv">CSV</option></select></div>' +
        '<div class="field"><label>Jadwal unduh</label><select name="schedule"><option value="daily">Harian</option><option value="weekly">Mingguan</option><option value="hourly">Per jam</option><option value="manual">Manual saja</option></select></div>' +
        '</div><button class="btn" type="submit">Tambah sumber</button></form></div>' +
        '<div class="card"><h2>Domain custom langsung (sumber “manual”)</h2>' +
        '<p class="card-sub">Ketik satu domain per baris — langsung masuk daftar custom dan langsung berlaku setelah merge (dnsdist reload otomatis). Tidak menunggu sync Kominfo berikutnya.</p>' +
        '<form id="form-manual-add"><div class="field"><label>Domain (satu per baris)</label>' +
        '<textarea name="text" rows="4" placeholder="contoh:\nspam.example\nphishing.example" required></textarea></div>' +
        '<button class="btn btn-accent" type="submit">Tambah ke blacklist</button></form>' +
        '<div id="manual-add-result" style="margin-top:10px"></div>' +
        '<p class="muted" style="margin-top:10px">Persisten: entri tersimpan di <code class="inline">lists/custom/manual.txt</code> — file daftar yang dibaca merge setiap kali — jadi TIDAK hilang saat sync Kominfo berikutnya membangun ulang CDB.</p>' +
        '<h3 style="margin-top:16px">Domain custom aktif</h3>' +
        '<div class="form-row"><div class="field"><label>Cari domain</label><input type="text" id="manual-q" placeholder="ketik untuk mencari…"></div>' +
        '<div class="field"><label>&nbsp;</label><button class="btn btn-secondary" id="manual-search" type="button">Cari</button></div></div>' +
        '<div id="manual-list"><p class="muted">Memuat…</p></div></div>' +
        '<div class="card"><h2>Laporan parsing terakhir</h2>' +
        (Object.keys(report).length ? '<dl class="kv">' +
          '<dt>Baris masuk</dt><dd class="num">' + A.fmtNum(A.pick(report, ['incoming', 'masuk'])) + '</dd>' +
          '<dt>Diterima sebagai domain</dt><dd class="num">' + A.fmtNum(A.pick(report, ['domains', 'domain'])) + '</dd>' +
          '<dt>Diterima sebagai IP</dt><dd class="num">' + A.fmtNum(A.pick(report, ['ips', 'ip'])) + '</dd>' +
          '<dt>Diterima sebagai prefix</dt><dd class="num">' + A.fmtNum(A.pick(report, ['prefixes', 'prefix'])) + '</dd>' +
          '<dt>Duplikat</dt><dd class="num">' + A.fmtNum(A.pick(report, ['duplicates', 'duplikat'])) + '</dd>' +
          '<dt>Ditolak / karantina</dt><dd class="num">' + A.fmtNum(A.pick(report, ['rejected', 'ditolak'])) + ' / ' + A.fmtNum(A.pick(report, ['quarantined', 'karantina'])) + '</dd>' +
          '<dt>Tertahan whitelist</dt><dd class="num">' + A.fmtNum(A.pick(report, ['whitelist_held', 'tertahan_whitelist'])) + '</dd></dl>'
          : '<div class="empty">Belum ada laporan parsing.</div>') + '</div>';
      bindForm('form-bc-add', function (fd) {
        var payload = { name: fd.get('name'), url: fd.get('url'), format: fd.get('format'), schedule: fd.get('schedule') };
        A.post('/blacklist-custom', payload).then(function () { toast('Sumber ditambahkan.', 'ok'); renderBlacklistCustom(); })
          .catch(function (e) { toast(e.message, 'err'); });
      });
      /* --- Domain custom langsung (sumber "manual") --- */
      var manualState = { q: '', offset: 0, limit: 50, total: 0 };
      function loadManual() {
        var listEl = document.getElementById('manual-list');
        if (!listEl) return;
        listEl.innerHTML = '<p class="muted">Memuat daftar domain…</p>';
        A.get('/blacklist-custom/domains?q=' + encodeURIComponent(manualState.q) +
          '&limit=' + manualState.limit + '&offset=' + manualState.offset).then(function (r) {
          var o2 = A.asObject(r);
          var items = A.asArray(o2.items);
          manualState.total = Number(A.pick(o2, ['total'], items.length)) || 0;
          var rows = items.length ? items.map(function (dom) {
            return '<div style="display:flex;justify-content:space-between;gap:8px;align-items:center;padding:6px 0;border-bottom:1px solid var(--border)">' +
              '<span class="mono">' + A.esc(dom) + '</span>' +
              '<button class="btn btn-danger btn-sm" data-manual-del="' + A.esc(dom) + '">Hapus</button></div>';
          }).join('') : '<div class="empty">Belum ada domain custom langsung.</div>';
          var from = manualState.total === 0 ? 0 : manualState.offset + 1;
          var to = Math.min(manualState.offset + manualState.limit, manualState.total);
          listEl.innerHTML = rows +
            '<div style="display:flex;justify-content:space-between;align-items:center;margin-top:10px">' +
            '<span class="muted">Menampilkan ' + from + '–' + to + ' dari ' + A.fmtNum(manualState.total) + ' domain</span>' +
            '<span><button class="btn btn-secondary btn-sm" id="manual-prev"' + (manualState.offset <= 0 ? ' disabled' : '') + '>Sebelumnya</button> ' +
            '<button class="btn btn-secondary btn-sm" id="manual-next"' + (manualState.offset + manualState.limit >= manualState.total ? ' disabled' : '') + '>Berikutnya</button></span></div>';
          var prev = document.getElementById('manual-prev');
          if (prev) prev.addEventListener('click', function () { manualState.offset = Math.max(0, manualState.offset - manualState.limit); loadManual(); });
          var next = document.getElementById('manual-next');
          if (next) next.addEventListener('click', function () { manualState.offset += manualState.limit; loadManual(); });
          listEl.querySelectorAll('button[data-manual-del]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              var dom = btn.getAttribute('data-manual-del');
              confirmDlg({ title: 'Hapus domain custom', body: 'Domain ini keluar dari blacklist setelah rebuild merge berikutnya.', detail: 'Domain: ' + dom, danger: true, okLabel: 'Ya, hapus' })
                .then(function (ok) {
                  if (!ok) return;
                  A.call('/blacklist-custom/domains', { method: 'DELETE', body: { domains: [dom] } }).then(function (r2) {
                    var rb2 = A.asObject(A.asObject(r2).rebuild || {});
                    toast(rb2.detail || 'Domain dihapus.', 'ok');
                    loadManual();
                  }).catch(function (e) { toast(e.message, 'err'); });
                });
            });
          });
        }).catch(function (err) { listEl.innerHTML = '<div class="alert alert-err">' + A.esc(err.message) + '</div>'; });
      }
      bindForm('form-manual-add', function (fd) {
        var text = String(fd.get('text') || '');
        var out = document.getElementById('manual-add-result');
        out.innerHTML = '<p class="muted">Menambahkan…</p>';
        A.post('/blacklist-custom/domains', { text: text }).then(function (r) {
          var o2 = A.asObject(r);
          var inv = A.asArray(o2.invalid);
          var rb = A.asObject(o2.rebuild || {});
          out.innerHTML = '<div class="alert alert-ok">Ditambahkan: <strong>' + A.fmtNum(o2.added) + '</strong> domain' +
            (o2.skipped_duplicate ? ' · sudah ada: ' + A.fmtNum(o2.skipped_duplicate) : '') +
            (inv.length ? ' · tidak valid: ' + inv.map(function (x) { return A.esc(x); }).join(', ') : '') + '</div>' +
            (rb.detail ? '<p class="muted">' + A.esc(rb.detail) + '</p>' : '');
          toast('Domain custom ditambahkan.', 'ok');
          manualState.offset = 0;
          loadManual();
        }).catch(function (e) { out.innerHTML = '<div class="alert alert-err">' + A.esc(e.message) + '</div>'; });
      });
      var mq = document.getElementById('manual-q');
      var ms = document.getElementById('manual-search');
      if (ms) ms.addEventListener('click', function () { manualState.q = mq ? mq.value.trim() : ''; manualState.offset = 0; loadManual(); });
      if (mq) mq.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); manualState.q = mq.value.trim(); manualState.offset = 0; loadManual(); } });
      loadManual();
      viewEl.querySelectorAll('button[data-act]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var act = btn.getAttribute('data-act');
          var id = btn.getAttribute('data-id');
          var row = rows.find(function (r) { return String(A.pick(r, ['id'])) === String(id); }) || {};
          if (act === 'fetch') {
            A.post('/blacklist-custom/' + encodeURIComponent(id) + '/download', {}).then(function () { toast('Unduhan dimulai.', 'ok'); renderBlacklistCustom(); })
              .catch(function (e) { toast(e.message, 'err'); });
          } else if (act === 'toggle') {
            var toActive = btn.getAttribute('data-active') !== '1';
            confirmDlg({ title: toActive ? 'Aktifkan sumber' : 'Nonaktifkan sumber',
              body: toActive ? 'Sumber ini kembali ikut dalam CDB gabungan setelah rebuild.' : 'Sumber ini keluar dari CDB gabungan setelah rebuild; sumber lain tidak terganggu.',
              detail: 'Sumber: ' + A.pick(row, ['name', 'nama']) + '\nPerubahan akan me-rebuild CDB gabungan (trustpositif.cdb).',
              okLabel: toActive ? 'Ya, aktifkan' : 'Ya, nonaktifkan' })
              .then(function (ok) {
                if (!ok) return;
                // Backend memakai field "enabled" (bukan "active").
                A.put('/blacklist-custom/' + encodeURIComponent(id), { enabled: toActive }).then(function (r) {
                  var rb = A.asObject(A.asObject(r).rebuild || {});
                  toast(rb.detail || 'Status sumber diperbarui.', 'ok');
                  renderBlacklistCustom();
                }).catch(function (e) { toast(e.message, 'err'); });
              });
          } else if (act === 'del') {
            confirmDlg({ title: 'Hapus sumber blacklist custom', body: 'Entri dari sumber ini tidak lagi ikut dalam CDB gabungan setelah rebuild berikutnya.', detail: 'Sumber: ' + A.pick(row, ['name', 'nama']), danger: true, okLabel: 'Ya, hapus' })
              .then(function (ok) { if (!ok) return; A.del('/blacklist-custom/' + encodeURIComponent(id)).then(function () { toast('Sumber dihapus.', 'ok'); renderBlacklistCustom(); }).catch(function (e) { toast(e.message, 'err'); }); });
          }
        });
      });
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* ---------------- 7. Whitelist ---------------- */
  function renderWhitelist() {
    titleEl.textContent = 'Whitelist';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat whitelist…</p></div>';
    A.get('/whitelist').then(function (d) {
      if (!stillOn('whitelist')) return;
      var rows = A.asArray(d);
      var body = rows.length ? rows.map(function (r) {
        var id = A.pick(r, ['id']);
        var active = A.pick(r, ['active', 'enabled'], true);
        return '<tr><td class="mono">' + A.esc(A.pick(r, ['domain'])) + '</td><td>' + A.esc(A.pick(r, ['reason', 'alasan'], '—')) + '</td>' +
          '<td>' + A.esc(A.pick(r, ['expires_at', 'masa_berlaku']) ? A.fmtWIB(A.pick(r, ['expires_at', 'masa_berlaku'])) : 'Tanpa batas') + '</td>' +
          '<td>' + boolBadge(active) + '</td>' +
          '<td><button class="btn btn-danger btn-sm" data-act="del" data-id="' + A.esc(id) + '">Hapus</button></td></tr>';
      }).join('') : emptyRow(5, 'Belum ada pengecualian whitelist.');
      viewEl.innerHTML =
        '<div class="panel note">Whitelist selalu menang: domain di sini tidak diblokir meski ada di daftar Kominfo maupun daftar custom.</div>' +
        '<div class="card"><h2>Pengecualian</h2><div class="table-wrap"><table class="tbl"><thead><tr>' +
        '<th>Domain</th><th>Alasan</th><th>Masa berlaku</th><th>Status</th><th>Aksi</th></tr></thead><tbody>' +
        body + '</tbody></table></div></div>' +
        '<div class="card"><h2>Tambah pengecualian</h2>' +
        '<form id="form-wl-add"><div class="form-row">' +
        '<div class="field"><label>Domain</label><input type="text" name="domain" placeholder="contoh: layanan-sah.example" required></div>' +
        '<div class="field"><label>Alasan</label><input type="text" name="reason" placeholder="alasan pengecualian" required></div>' +
        '<div class="field"><label>Masa berlaku (opsional)</label><input type="datetime-local" name="expires_at"><div class="hint">Kosongkan bila tanpa batas waktu.</div></div>' +
        '</div><button class="btn" type="submit">Tambah ke whitelist</button></form></div>';
      bindForm('form-wl-add', function (fd) {
        var payload = { domain: fd.get('domain'), reason: fd.get('reason') };
        if (fd.get('expires_at')) payload.expires_at = fd.get('expires_at');
        A.post('/whitelist', payload).then(function () { toast('Domain masuk whitelist.', 'ok'); renderWhitelist(); })
          .catch(function (e) { toast(e.message, 'err'); });
      });
      viewEl.querySelectorAll('button[data-act="del"]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var id = btn.getAttribute('data-id');
          var row = rows.find(function (r) { return String(A.pick(r, ['id'])) === String(id); }) || {};
          confirmDlg({ title: 'Hapus dari whitelist', body: 'Domain ini kembali mengikuti daftar blokir seperti biasa.', detail: 'Domain: ' + A.pick(row, ['domain']), danger: true, okLabel: 'Ya, hapus' })
            .then(function (ok) { if (!ok) return; A.del('/whitelist/' + encodeURIComponent(id)).then(function () { toast('Entri whitelist dihapus.', 'ok'); renderWhitelist(); }).catch(function (e) { toast(e.message, 'err'); }); });
        });
      });
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* ---------------- 8. RTBH ---------------- */
  function renderRtbh() {
    titleEl.textContent = 'RTBH';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat RTBH…</p></div>';
    A.get('/rtbh').then(function (d) {
      if (!stillOn('rtbh')) return;
      var o = A.asObject(d);
      var feed = A.asArray(o.feed_kominfo || o.kominfo || o.feed || []);
      var isp = A.asArray(o.domains_isp || o.ips_domains_isp || []);
      var custom = A.asArray(o.custom || []);
      var bird = A.asObject(o.bird || o.bird2 || {});
      var total = A.pick(o, ['total_routes', 'jumlah_route'], feed.length + isp.length + custom.length);
      // Jumlah prefix per lapis dari files_info (untuk catatan jujur di
      // kartu Feed/domains_isp -- angka hardcode 92.690 dulu menyesatkan
      // karena file lapis kominfo di mesin ini kosong / belum di-sync).
      var fiArr = A.asArray(o.files_info || []);
      function fiCount(name) {
        var f = fiArr.filter(function (x) { return A.pick(x, ['name']) === name; })[0];
        return f ? A.pick(f, ['prefixes']) : undefined;
      }
      var kominfoCount = fiCount('kominfo');
      var ispCount = fiCount('domains-isp');
      function groupCard(title, sub, rows, cols, rowFn, note) {
        return '<div class="card"><h2>' + title + '</h2><p class="card-sub">' + sub + '</p>' +
          '<div class="table-wrap"><table class="tbl"><thead><tr>' + cols.map(function (c) { return '<th>' + c + '</th>'; }).join('') + '</tr></thead><tbody>' +
          (rows.length ? rows.slice(0, 100).map(rowFn).join('') : emptyRow(cols.length, 'Belum ada data.')) +
          '</tbody></table></div>' +
          (rows.length > 100 ? '<p class="muted">Menampilkan 100 dari ' + A.fmtNum(rows.length) + ' entri.</p>' : '') +
          (note ? '<p class="muted">' + note + '</p>' : '') + '</div>';
      }
      viewEl.innerHTML =
        '<div class="grid grid-3">' +
        statCard('Route terpasang di BIRD2', A.fmtNum(A.pick(bird, ['rtbh_routes', 'routes', 'installed_routes'], total)), 'route blackhole') +
        statCard('Sesi BGP', bgpStatusText(bird), bgpPeerName(bird)) +
        statCard('Entri custom aktif', A.fmtNum(custom.filter(function (r) { return A.pick(r, ['active', 'enabled'], true); }).length), 'dari ' + A.fmtNum(custom.length) + ' entri custom') +
        '</div>' +
        '<div style="margin-top:16px">' +
        groupCard('Feed Kominfo (read-only)', 'Prefix resmi dari hub Kominfo. Tidak dapat diubah dari dashboard.',
          feed, ['Prefix', 'Community', 'Sync terakhir'], function (r) {
            return '<tr><td class="mono">' + A.esc(A.pick(r, ['prefix'])) + '</td><td class="mono">' + A.esc(A.pick(r, ['community'], '—')) + '</td><td>' + A.esc(A.fmtAgo(A.pick(r, ['synced_at', 'last_sync']))) + '</td></tr>';
          }, 'Jumlah prefix di file lapis kominfo: ' + A.fmtNum(kominfoCount) + (kominfoCount === 0 ? ' — feed Kominfo belum pernah di-sync ke mesin ini (file lapis kosong).' : '.')) +
        groupCard('IP domains_isp (read-only)', 'Alamat IPv4 polos dari file domains_isp Komdigi, masing-masing diperlakukan sebagai /32.',
          isp, ['IP (/32)', 'Asal'], function (r) {
            var ip = typeof r === 'string' ? r : A.pick(r, ['ip', 'prefix']);
            return '<tr><td class="mono">' + A.esc(ip) + '</td><td>domains_isp Komdigi</td></tr>';
          }, 'Jumlah acuan: ' + A.fmtNum(ispCount) + ' alamat IPv4 polos. Tampil sebagai /32 karena sumbernya memang hanya memberi alamat polos, bukan prefix. Daftar per-IP tidak ditampilkan di sini; jumlahnya ada di kartu File sumber di bawah.') +
        groupCard('Custom (dapat ditulis)', 'Prefix blackhole milik operator. Alasan wajib diisi; entri kedaluwarsa otomatis dinonaktifkan.',
          custom, ['Prefix', 'Community', 'Alasan', 'Masa berlaku', 'Status', 'Aksi'], function (r) {
            var id = A.pick(r, ['id']);
            var active = A.pick(r, ['active', 'enabled'], true);
            return '<tr><td class="mono">' + A.esc(A.pick(r, ['prefix'])) + '</td><td class="mono">' + A.esc(A.pick(r, ['community'], '—')) + '</td>' +
              '<td>' + A.esc(A.pick(r, ['reason', 'alasan'], '—')) + '</td>' +
              '<td>' + A.esc(A.pick(r, ['expires_at', 'masa_berlaku']) ? A.fmtWIB(A.pick(r, ['expires_at', 'masa_berlaku'])) : 'Tanpa batas') + '</td>' +
              '<td>' + boolBadge(active) + '</td>' +
              '<td style="white-space:nowrap"><button class="btn btn-secondary btn-sm" data-act="toggle" data-id="' + A.esc(id) + '" data-active="' + (active ? '1' : '0') + '">' + (active ? 'Nonaktifkan' : 'Aktifkan') + '</button> ' +
              '<button class="btn btn-danger btn-sm" data-act="del" data-id="' + A.esc(id) + '">Hapus</button></td></tr>';
          }) +
        '</div>' +
        rtbhFilesCard(A.asArray(o.files_info)) +
        '<div class="card"><h2>Tambah prefix custom</h2><p class="card-sub">Alamat IP polos otomatis menjadi /32. Prefix yang lebih luas dari /24 untuk IPv4 memerlukan persetujuan khusus.</p>' +
        '<form id="form-rtbh-add"><div class="form-row">' +
        '<div class="field"><label>Prefix / IP</label><input type="text" name="prefix" placeholder="contoh: 203.0.113.45 atau 198.51.100.0/24" required></div>' +
        '<div class="field"><label>Community BGP (opsional)</label><input type="text" name="community" placeholder="contoh: 65001:666"></div>' +
        '<div class="field"><label>Masa berlaku (opsional)</label><input type="datetime-local" name="expires_at"></div>' +
        '</div><div class="field"><label>Alasan (wajib)</label><input type="text" name="reason" placeholder="alasan penambahan prefix ini" required></div>' +
        '<button class="btn btn-accent" type="submit">Tambah prefix</button></form></div>' +
        '<div class="card"><h2>Rollback gabungan RTBH</h2><p>Mengembalikan berkas gabungan <code class="inline">kominfo_blackhole.conf</code> ke versi sebelumnya, lalu menjalankan ulang <code class="inline">birdc configure</code>. Riwayat penarikan tetap tersimpan.</p>' +
        '<button class="btn btn-danger" id="btn-rtbh-rollback">Rollback ke versi sebelumnya</button></div>';
      bindForm('form-rtbh-add', function (fd) {
        var payload = { prefix: fd.get('prefix'), reason: fd.get('reason') };
        if (fd.get('community')) payload.community = fd.get('community');
        if (fd.get('expires_at')) payload.expires_at = fd.get('expires_at');
        confirmDlg({ title: 'Tambah prefix blackhole', body: 'Prefix ini akan diumumkan lewat BGP dan lalu lintas ke alamat tersebut akan dibuang (blackhole). Periksa kembali prefixnya sebelum lanjut.', detail: 'Prefix: ' + payload.prefix + '\nAlasan: ' + payload.reason, okLabel: 'Ya, tambahkan' })
          .then(function (ok) { if (!ok) return; A.post('/rtbh', payload).then(function () { toast('Prefix custom ditambahkan.', 'ok'); renderRtbh(); }).catch(function (e) { toast(e.message, 'err'); }); });
      });
      var rb = document.getElementById('btn-rtbh-rollback');
      if (rb) rb.addEventListener('click', function () {
        confirmDlg({ title: 'Rollback gabungan RTBH', body: 'Berkas gabungan kominfo_blackhole.conf dikembalikan ke versi sebelumnya dan BIRD2 dimuat ulang. Aksi ini berdampak luas.', danger: true, okLabel: 'Ya, rollback' })
          .then(function (ok) { if (!ok) return; A.post('/rtbh/rollback', {}).then(function () { toast('Rollback RTBH dijalankan.', 'ok'); renderRtbh(); }).catch(function (e) { toast(e.message, 'err'); }); });
      });
      var rf = document.getElementById('btn-rtbh-refresh');
      if (rf) rf.addEventListener('click', function () { renderRtbh(); });
      viewEl.querySelectorAll('button[data-act]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var act = btn.getAttribute('data-act');
          var id = btn.getAttribute('data-id');
          var row = custom.find(function (r) { return String(A.pick(r, ['id'])) === String(id); }) || {};
          if (act === 'toggle') {
            var toActive = btn.getAttribute('data-active') !== '1';
            // L8: backend membaca field "enabled" (bukan "active").
            A.put('/rtbh/' + encodeURIComponent(id), { enabled: toActive }).then(function () { toast('Status entri diperbarui.', 'ok'); renderRtbh(); }).catch(function (e) { toast(e.message, 'err'); });
          } else if (act === 'del') {
            confirmDlg({ title: 'Hapus prefix custom', body: 'Prefix ini berhenti diumumkan sebagai blackhole. Jejak penghapusan tetap tersimpan di riwayat.', detail: 'Prefix: ' + A.pick(row, ['prefix']), danger: true, okLabel: 'Ya, hapus' })
              .then(function (ok) { if (!ok) return; A.del('/rtbh/' + encodeURIComponent(id)).then(function () { toast('Prefix dihapus.', 'ok'); renderRtbh(); }).catch(function (e) { toast(e.message, 'err'); }); });
          }
        });
      });
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* ---------------- 9. Metrik & Prometheus ---------------- */
  function renderMetrics() {
    titleEl.textContent = 'Metrik & Prometheus';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat status exporter…</p></div>';
    A.get('/metrics-status').then(function (d) {
      if (!stillOn('metrics')) return;
      var o = A.asObject(d);
      var exporters = A.asArray(o.exporters || []);
      var body = exporters.length ? exporters.map(function (r) {
        var name = A.pick(r, ['name', 'nama']);
        var url = A.pick(r, ['url', 'endpoint']);
        return '<tr><td>' + A.esc(name) + '</td><td class="mono">' + A.esc(url || '—') + '</td>' +
          '<td>' + svcBadge(A.pick(r, ['status', 'up'])) + '</td>' +
          '<td>' + A.esc(A.fmtAgo(A.pick(r, ['last_scrape', 'scrape_terakhir']))) + '</td>' +
          '<td><button class="btn btn-secondary btn-sm" data-act="test" data-name="' + A.esc(name) + '" data-url="' + A.esc(url || '') + '">Uji endpoint</button></td></tr>';
      }).join('') : emptyRow(5, 'Belum ada exporter terdaftar. Komponen yang diekspor: dnsdist, Unbound, BIRD2, proses sync, dan mesin (node exporter).');
      viewEl.innerHTML =
        '<div class="panel note">Prometheus eksternal yang melakukan scrape ke appliance, bukan sebaliknya. ' +
        'Endpoint metrik hanya mendengarkan di alamat manajemen / dibatasi ACL ke alamat Prometheus. ' +
        'Nama domain dan alamat klien tidak pernah menjadi label Prometheus.</div>' +
        '<div class="card"><h2>Status exporter</h2><div class="table-wrap"><table class="tbl"><thead><tr>' +
        '<th>Exporter</th><th>Endpoint</th><th>Status</th><th>Scrape terakhir</th><th>Aksi</th></tr></thead><tbody>' +
        body + '</tbody></table></div><div id="metrics-test" style="margin-top:10px"></div></div>' +
        '<div class="card"><h2>Contoh konfigurasi scrape (sisi Prometheus)</h2>' +
        '<pre class="code">scrape_configs:\n  - job_name: cegatan-dnsdist\n    static_configs:\n      - targets: ["&lt;alamat-manajemen&gt;:&lt;port-exporter-dnsdist&gt;"]\n  - job_name: cegatan-unbound\n    static_configs:\n      - targets: ["&lt;alamat-manajemen&gt;:&lt;port-exporter-unbound&gt;"]\n  - job_name: cegatan-bird2\n    static_configs:\n      - targets: ["&lt;alamat-manajemen&gt;:&lt;port-exporter-bird&gt;"]</pre>' +
        '<p class="muted">Ganti &lt;alamat-manajemen&gt; dan &lt;port-exporter-…&gt; dengan alamat dan port yang disepakati. Alert yang disarankan: layanan DNS mati, QPS anjlok ke nol, rasio SERVFAIL naik, sync blacklist lebih tua dari ambang, sesi BGP RTBH putus, dan disk hampir penuh.</p></div>';
      viewEl.querySelectorAll('button[data-act="test"]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var name = btn.getAttribute('data-name');
          var out = document.getElementById('metrics-test');
          out.innerHTML = '<p class="muted">Menguji ' + A.esc(name) + '…</p>';
          A.post('/metrics-status', { action: 'test', exporter: name }).then(function (r) {
            var o2 = A.asObject(r);
            out.innerHTML = '<div class="alert alert-ok">Endpoint ' + A.esc(name) + ' menjawab dengan format yang benar' + (o2.detail ? ': ' + A.esc(o2.detail) : '.') + '</div>';
          }).catch(function (e) { out.innerHTML = '<div class="alert alert-err">Uji ' + A.esc(name) + ' gagal: ' + A.esc(e.message) + '</div>'; });
        });
      });
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* ---------------- 10. Uji DNS ---------------- */
  function renderDnsTest() {
    titleEl.textContent = 'Uji DNS';
    viewEl.innerHTML =
      '<div class="card"><h2>Uji resolusi domain</h2><p class="card-sub">Periksa jawaban resolver untuk sebuah domain sekaligus status blokirnya.</p>' +
      '<form id="form-dns-test"><div class="form-row">' +
      '<div class="field"><label>Domain</label><input type="text" name="domain" placeholder="contoh: google.com" required></div>' +
      '<div class="field"><label>Tipe query</label><select name="type"><option>A</option><option>AAAA</option><option>MX</option><option>TXT</option><option>CNAME</option></select></div>' +
      '</div><button class="btn" type="submit">Uji sekarang</button></form><div id="dns-result" style="margin-top:14px"></div></div>' +
      '<div class="card"><h2>Contoh cepat</h2><p class="muted">Kontrol tetap-terblokir: pornhub.com, sbobet.com. Kontrol tetap-lolos: google.com, detik.com.</p>' +
      '<button class="btn btn-secondary btn-sm" data-quick="pornhub.com">pornhub.com</button> ' +
      '<button class="btn btn-secondary btn-sm" data-quick="sbobet.com">sbobet.com</button> ' +
      '<button class="btn btn-secondary btn-sm" data-quick="google.com">google.com</button> ' +
      '<button class="btn btn-secondary btn-sm" data-quick="detik.com">detik.com</button></div>';
    function runTest(domain, type) {
      var resEl = document.getElementById('dns-result');
      resEl.innerHTML = '<p class="muted">Menguji ' + A.esc(domain) + '…</p>';
      A.post('/dns-test', { domain: domain, type: type || 'A' }).then(function (r) {
        var o = A.asObject(r);
        var blocked = A.pick(o, ['blocked', 'blocked_in_cdb', 'blocked_main', 'terblokir']);
        var answer = A.pick(o, ['answer', 'jawaban']);
        var answers = A.asArray(o.answers || o.jawaban_list || []);
        var source = A.pick(o, ['source', 'sumber']);
        // Alasan keputusan efektif (urutan aturan dnsdist.conf):
        // "whitelist" | "blokir kustom" | "cdb" | "lolos".
        var reason = A.pick(o, ['reason', 'alasan_keputusan']);
        var rcode = A.pick(o, ['rcode', 'kode_respons']);
        var latency = A.pick(o, ['latency_ms', 'waktu_ms']);
        // Tampilkan SEMUA baris jawaban dig (respons dnsdist) -- user
        // harus bisa melihat CNAME sinkhole-nya, bukan hanya status.
        var answerHtml;
        if (answers.length) {
          answerHtml = answers.map(function (a) { return A.esc(a); }).join('<br>');
        } else if (answer !== undefined && answer !== null && answer !== '') {
          answerHtml = A.esc(typeof answer === 'object' ? JSON.stringify(answer) : answer);
        } else {
          answerHtml = '—';
        }
        resEl.innerHTML = '<div class="alert ' + (blocked ? 'alert-warn' : 'alert-ok') + '"><strong>' + A.esc(domain) + ' ' +
          (blocked ? 'TERBLOKIR' : 'tidak terblokir') + '</strong>' + (reason ? ' — alasan: ' + A.esc(reason) : '') + (source ? ' — sumber: ' + A.esc(source) : '') + '</div>' +
          '<dl class="kv"><dt>Jawaban (respons dnsdist)</dt><dd class="mono">' + answerHtml + '</dd>' +
          '<dt>Kode respons</dt><dd>' + A.esc(rcode || '—') + '</dd>' +
          '<dt>Waktu jawab</dt><dd class="num">' + A.esc(latency === undefined || latency === null || latency === '' ? '—' : latency) + ' ms</dd></dl>';
      }).catch(function (e) { resEl.innerHTML = '<div class="alert alert-err">' + A.esc(e.message) + '</div>'; });
    }
    bindForm('form-dns-test', function (fd) { runTest(String(fd.get('domain')).trim(), fd.get('type')); });
    viewEl.querySelectorAll('button[data-quick]').forEach(function (btn) {
      btn.addEventListener('click', function () { runTest(btn.getAttribute('data-quick'), 'A'); });
    });
  }

  /* ---------------- 11. Log & Audit ---------------- */
  function renderLogs() {
    titleEl.textContent = 'Log & Audit';
    viewEl.innerHTML =
      '<div class="card"><div class="tabs" id="log-tabs">' +
      '<button data-tab="service" class="active">Log layanan</button>' +
      '<button data-tab="sync">Log sync</button>' +
      '<button data-tab="audit">Audit log</button></div>' +
      '<div id="log-body"><p class="muted">Memuat log…</p></div></div>';
    function loadTab(tab) {
      var body = document.getElementById('log-body');
      body.innerHTML = '<p class="muted">Memuat log…</p>';
      // Backend membaca param "kind" (bukan "type"): dnsdist (log layanan),
      // sync, audit. Tab "service" = log dnsdist.
      var kind = tab === 'service' ? 'dnsdist' : tab;
      A.get('/logs?kind=' + encodeURIComponent(kind)).then(function (d) {
        // Tab layanan: backend mengembalikan {lines: [...]}, bukan array.
        var rows = tab === 'service' ? A.asArray(A.asObject(d).lines || []) : A.asArray(d);
        if (!rows.length) { body.innerHTML = '<div class="empty">Belum ada log untuk tab ini.</div>'; return; }
        if (tab === 'audit') {
          body.innerHTML = '<div class="table-wrap"><table class="tbl"><thead><tr><th>Waktu (WIB)</th><th>Operator</th><th>Dari IP</th><th>Aksi</th><th>Sebelum</th><th>Sesudah</th></tr></thead><tbody>' +
            rows.map(function (r) {
              return '<tr><td>' + A.esc(A.fmtWIB(A.pick(r, ['at', 'time', 'waktu']))) + '</td><td>' + A.esc(A.pick(r, ['user', 'operator', 'username'], '—')) + '</td>' +
                '<td class="mono">' + A.esc(A.pick(r, ['ip', 'from_ip', 'alamat'], '—')) + '</td><td>' + A.esc(A.pick(r, ['action', 'aksi'], '—')) + '</td>' +
                '<td class="mono">' + A.esc(A.pick(r, ['before', 'sebelum'], '—')) + '</td><td class="mono">' + A.esc(A.pick(r, ['after', 'sesudah'], '—')) + '</td></tr>';
            }).join('') + '</tbody></table></div>' +
            '<p class="muted">Audit log tidak bisa dihapus dari dalam dashboard.</p>';
        } else {
          body.innerHTML = rows.map(function (r) {
            var line = typeof r === 'string' ? r : A.pick(r, ['line', 'message', 'pesan']);
            var t = typeof r === 'object' ? A.fmtWIB(A.pick(r, ['at', 'time', 'waktu'])) : '';
            var lvl = typeof r === 'object' ? A.pick(r, ['level'], '') : '';
            return '<div style="padding:6px 0;border-bottom:1px solid var(--border);font-size:13px">' +
              (t ? '<span class="muted">' + A.esc(t) + '</span> ' : '') +
              (lvl ? badge(String(lvl), String(lvl).toLowerCase().indexOf('err') !== -1 ? 'danger' : 'grey') + ' ' : '') +
              '<span class="mono">' + A.esc(line) + '</span></div>';
          }).join('');
        }
      }).catch(function (err) { showError(err, body); });
    }
    viewEl.querySelectorAll('#log-tabs button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        viewEl.querySelectorAll('#log-tabs button').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        loadTab(btn.getAttribute('data-tab'));
      });
    });
    loadTab('service');
  }

  /* ---------------- 12. Sistem ---------------- */
  function renderSystem() {
    titleEl.textContent = 'Sistem';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat status sistem…</p></div>';
    A.get('/system').then(function (d) {
      if (!stillOn('system')) return;
      var o = A.asObject(d);
      // Backend mengembalikan data mesin di key "system" (bukan
      // "resources") -- dulu dibaca o.resources sehingga res = {} dan
      // kartu Resource mesin menampilkan semua "—".
      var res = A.asObject(o.system || o.resources || o.resource || {});
      // Backend TIDAK menyediakan cpu_pct -- yang ada load average
      // 1/5/15 menit. Jangan tampilkan CPU % palsu; tampilkan load.
      var l1 = A.pick(res, ['load1']), l5 = A.pick(res, ['load5']), l15 = A.pick(res, ['load15']);
      var loadTxt = (l1 === undefined || l1 === null) ? '—' :
        [l1, l5, l15].map(function (v) { return (v === undefined || v === null || isNaN(Number(v))) ? '—' : Number(v).toFixed(2); }).join(' / ');
      // uptime_seconds (angka) -> "3 hari 4 jam"; bila backend suatu
      // saat mengirim string, tampilkan apa adanya.
      var up = A.pick(res, ['uptime_seconds', 'uptime']);
      var upTxt = (up === undefined || up === null || up === '') ? '—' :
        (isNaN(Number(up)) ? String(up) : A.fmtDuration(up));
      var users = A.asArray(o.users || o.pengguna || []);
      // /system mengembalikan services sebagai DICT {dnsdist:{...}, ...}
      // (kontrak collectors.collect_all) — dulu dibaca sebagai array
      // sehingga halaman Sistem selalu menampilkan "belum tersedia".
      var svcObj = A.asObject(o.services || {});
      var svcOrder = [['dnsdist', 'dnsdist'], ['unbound', 'Unbound'], ['bird', 'BIRD2'], ['bird2', 'BIRD2'], ['dashboard', 'Dashboard']];
      var svcRows = '';
      svcOrder.forEach(function (pair) {
        var v = svcObj[pair[0]];
        if (v !== undefined) svcRows += '<tr><td>' + pair[1] + '</td><td>' + svcBadge(v) + '</td><td>' + A.esc(A.pick(A.asObject(v), ['since', 'uptime'], '—')) + '</td></tr>';
      });
      if (!svcRows) {
        // Fallback kontrak lama: services berupa array [{name, status}].
        var services = A.asArray(o.services || []);
        svcRows = services.length ? services.map(function (r) {
          return '<tr><td>' + A.esc(A.pick(r, ['name', 'nama'])) + '</td><td>' + svcBadge(A.pick(r, ['status', 'state'])) + '</td><td>' + A.esc(A.pick(r, ['uptime', 'since'], '—')) + '</td></tr>';
        }).join('') : emptyRow(3, 'Daftar service belum tersedia.');
      }
      var userRows = users.length ? users.map(function (r) {
        return '<tr><td>' + A.esc(A.pick(r, ['username', 'nama'])) + '</td><td>' + A.esc(A.pick(r, ['role', 'peran'], '—')) + '</td><td>' + A.esc(A.fmtAgo(A.pick(r, ['last_login', 'login_terakhir']))) + '</td></tr>';
      }).join('') : emptyRow(3, 'Belum ada pengguna terdaftar.');
      viewEl.innerHTML =
        '<div class="grid grid-2">' +
        '<div class="card"><h2>Status service</h2><div class="table-wrap"><table class="tbl"><thead><tr><th>Service</th><th>Status</th><th>Sejak</th></tr></thead><tbody>' + svcRows + '</tbody></table></div></div>' +
        '<div class="card"><h2>Resource mesin</h2><dl class="kv">' +
        '<dt>Beban (load avg 1/5/15 mnt)</dt><dd class="num">' + A.esc(loadTxt) + '</dd>' +
        '<dt>Memori</dt><dd class="num">' + A.esc(A.fmtBytes(A.pick(res, ['mem_used', 'memory_used', 'memori_pakai']))) + ' / ' + A.esc(A.fmtBytes(A.pick(res, ['mem_total', 'memory_total', 'memori_total']))) + '</dd>' +
        '<dt>Disk</dt><dd class="num">' + A.esc(A.fmtBytes(A.pick(res, ['disk_used', 'disk_pakai']))) + ' / ' + A.esc(A.fmtBytes(A.pick(res, ['disk_total', 'disk_total']))) + '</dd>' +
        '<dt>Uptime</dt><dd>' + A.esc(upTxt) + '</dd>' +
        '<dt>Hostname</dt><dd class="mono">' + A.esc(A.pick(o, ['hostname'], '—')) + '</dd></dl></div>' +
        '</div>' +
        '<div class="card"><h2>Backup konfigurasi</h2><p>Satu berkas berisi konfigurasi dnsdist, Unbound, BIRD2, daftar ACL, daftar custom, dan pengaturan dashboard.</p>' +
        '<button class="btn" id="btn-backup">Unduh backup konfigurasi</button> <span id="backup-msg" class="muted"></span></div>' +
        '<div class="card"><h2>Pengguna dashboard</h2><div class="table-wrap"><table class="tbl"><thead><tr><th>Pengguna</th><th>Peran</th><th>Login terakhir</th></tr></thead><tbody>' + userRows + '</tbody></table></div>' +
        '<p class="muted">Peran: penampil (hanya baca), operator (ubah ACL / whitelist / blacklist custom / RTBH custom), admin (pengguna, retensi, rollback, pengaturan Halaman Labuh).</p></div>';
      var bb = document.getElementById('btn-backup');
      if (bb) bb.addEventListener('click', function () {
        document.getElementById('backup-msg').textContent = 'Menyiapkan backup…';
        // Backend: POST /system/backup MEMBUAT tarball (JSON {file,
        // download_token, ...}), lalu GET /system/backup?file=<nama>
        // &token=<token-sekali-pakai> mengunduhnya (M1).
        A.post('/system/backup', {}).then(function (d) {
          var obj = A.asObject(d);
          var name = A.pick(obj, ['file']);
          var dlToken = A.pick(obj, ['download_token']);
          if (!name) throw new Error('Backup dibuat tapi nama file tidak dikembalikan.');
          if (!dlToken) throw new Error('Backup dibuat tapi token unduh tidak dikembalikan.');
          return window.fetch('/api/v1/system/backup?file=' + encodeURIComponent(name) + '&token=' + encodeURIComponent(dlToken), { credentials: 'same-origin' }).then(function (resp) {
            if (resp.status === 401) { window.location.href = '/login'; return null; }
            if (!resp.ok) throw new Error('Unduh backup gagal (HTTP ' + resp.status + ').');
            return resp.blob();
          });
        }).then(function (blob) {
          if (!blob) return;
          var a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = 'cegatan-backup-' + new Date().toISOString().slice(0, 10) + '.tar.gz';
          a.click();
          setTimeout(function () { URL.revokeObjectURL(a.href); }, 5000);
          document.getElementById('backup-msg').textContent = 'Backup diunduh.';
          toast('Backup konfigurasi diunduh.', 'ok');
        }).catch(function (e) {
          document.getElementById('backup-msg').textContent = '';
          toast(e.message, 'err');
        });
      });
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* ---------------- 13. Pengaturan ---------------- */
  // Halaman Labuh (sinkhole) untuk domain terblokir: CNAME ke domain
  // landing atau IP lokal langsung. Hanya admin yang boleh mengubah;
  // operator/penampil hanya melihat nilai aktif (read-only).
  function renderSettings() {
    titleEl.textContent = 'Pengaturan';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat pengaturan…</p></div>';
    Promise.all([A.get('/settings/sinkhole').catch(function (e) { return { _err: e }; }),
                 A.me().catch(function () { return {}; })])
      .then(function (res) {
        if (!stillOn('settings')) return;
        var d = res[0];
        if (d && d._err) { showError(d._err, viewEl); return; }
        var o = A.asObject(d);
        var me = A.asObject(A.asObject(res[1]).user || res[1]);
        var role = A.pick(me, ['role', 'peran']);
        var isAdmin = role === 'admin';
        var mode = A.pick(o, ['mode'], 'cname');
        var target = A.pick(o, ['target'], 'lamanlabuh.aduankonten.id');
        var applied = o.applied === true;
        var updatedAt = A.pick(o, ['updated_at']);
        var updatedBy = A.pick(o, ['updated_by']);
        var modeTxt = mode === 'ip'
          ? 'IP lokal langsung (A record)'
          : 'CNAME ke domain';
        var appliedHtml = applied
          ? badge('Aktif — sudah diterapkan', 'ok')
          : badge('Belum diterapkan', 'warn');
        var formHtml;
        if (isAdmin) {
          formHtml =
            '<div class="card"><h2>Ubah Halaman Labuh</h2>' +
            '<form id="form-sinkhole">' +
            '<div class="form-row"><div class="field"><label>Mode</label>' +
            '<label style="display:block;font-weight:normal"><input type="radio" name="mode" value="cname"' + (mode === 'cname' ? ' checked' : '') + '> CNAME ke domain</label>' +
            '<label style="display:block;font-weight:normal"><input type="radio" name="mode" value="ip"' + (mode === 'ip' ? ' checked' : '') + '> IP lokal langsung</label>' +
            '</div></div>' +
            '<div class="form-row"><div class="field"><label>Target</label>' +
            '<input type="text" name="target" id="input-sinkhole-target" value="' + A.esc(target) + '" required>' +
            '<p class="muted" id="hint-sinkhole-target"></p></div></div>' +
            '<button class="btn" type="submit">Simpan &amp; terapkan</button> ' +
            '<button class="btn btn-secondary" type="button" id="btn-sinkhole-test">Uji jawaban sekarang</button>' +
            '</form><div id="sinkhole-result" style="margin-top:14px"></div></div>';
        } else {
          formHtml =
            '<div class="card"><h2>Ubah Halaman Labuh</h2>' +
            '<p class="muted">Peran Anda (' + A.esc(role || '—') + ') hanya boleh melihat pengaturan ini. Perubahan Halaman Labuh butuh peran admin.</p></div>';
        }
        viewEl.innerHTML =
          '<div class="card"><h2>Halaman Labuh (sinkhole)</h2>' +
          '<p class="card-sub">Tujuan jawaban untuk domain terblokir. Berlaku untuk SEMUA domain di blacklist (Kominfo + custom).</p>' +
          '<dl class="kv">' +
          '<dt>Mode aktif</dt><dd>' + A.esc(modeTxt) + '</dd>' +
          '<dt>Target aktif</dt><dd class="mono">' + A.esc(target) + '</dd>' +
          '<dt>Status penerapan</dt><dd>' + appliedHtml + '</dd>' +
          '<dt>Terakhir diubah</dt><dd>' + A.esc(updatedAt ? A.fmtWIB(updatedAt) : '—') + (updatedBy ? ' oleh ' + A.esc(updatedBy) : '') + '</dd>' +
          '<dt>File dnsdist</dt><dd class="mono">' + A.esc(A.pick(o, ['file'], '/etc/dnsdist/sinkhole-target')) + '</dd>' +
          '</dl>' +
          '<p class="muted">Mode CNAME: domain terblokir dijawab CNAME ke target — target harus bisa di-resolve Unbound ke IP halaman landing. ' +
          'Mode IP: domain terblokir dijawab langsung A record IP target (untuk landing page di network sendiri; query AAAA dijawab NODATA). ' +
          'Perubahan disimpan ke config lalu dnsdist di-reload dan jawabannya diverifikasi.</p></div>' +
          formHtml;
        if (!isAdmin) return;
        var hintEl = document.getElementById('hint-sinkhole-target');
        var inputEl = document.getElementById('input-sinkhole-target');
        function updateHint() {
          var m = 'cname';
          var radios = viewEl.querySelectorAll('input[name="mode"]');
          radios.forEach(function (r) { if (r.checked) m = r.value; });
          if (m === 'ip') {
            inputEl.placeholder = 'contoh: 10.1.1.10';
            hintEl.textContent = 'IPv4 lokal yang melayani halaman landing Anda. Peringatan ditampilkan (bukan ditolak) bila IP bukan privat.';
          } else {
            inputEl.placeholder = 'contoh: lamanlabuh.aduankonten.id';
            hintEl.textContent = 'Domain halaman landing. Bila domain tidak bisa di-resolve Unbound, disimpan tetap dengan peringatan.';
          }
        }
        viewEl.querySelectorAll('input[name="mode"]').forEach(function (r) {
          r.addEventListener('change', updateHint);
        });
        updateHint();
        bindForm('form-sinkhole', function (fd) {
          var newMode = String(fd.get('mode') || 'cname').trim();
          var newTarget = String(fd.get('target') || '').trim();
          if (!newTarget) { toast('Target wajib diisi.', 'err'); return; }
          var resEl = document.getElementById('sinkhole-result');
          confirmDlg({
            title: 'Ubah Halaman Labuh',
            body: 'Ganti target sinkhole menjadi ' + newTarget + ' (' + (newMode === 'ip' ? 'IP lokal' : 'CNAME') + ')? Semua domain terblokir akan dijawab ke target baru setelah dnsdist di-reload.',
            okLabel: 'Ya, simpan & terapkan'
          }).then(function (ok) {
            if (!ok) return;
            resEl.innerHTML = '<p class="muted">Menyimpan &amp; menerapkan…</p>';
            A.put('/settings/sinkhole', { mode: newMode, target: newTarget }).then(function (r) {
              var o2 = A.asObject(r);
              var warns = A.asArray(o2.warnings || []);
              var html = '<div class="alert ' + (o2.applied ? 'alert-ok' : 'alert-warn') + '"><strong>' +
                (o2.applied ? 'Halaman Labuh berhasil diubah &amp; diterapkan.' : 'Tersimpan, tapi BELUM terverifikasi teraplikasi.') + '</strong><br>' +
                'Target baru: <span class="mono">' + A.esc(A.pick(o2, ['target'], newTarget)) + '</span> (' + A.esc(A.pick(o2, ['mode'], newMode)) + ')<br>' +
                'Reload dnsdist: ' + A.esc(o2.reload_ok ? 'berhasil' : 'GAGAL') +
                (o2.reload_detail ? ' — ' + A.esc(o2.reload_detail) : '') + '<br>' +
                'Verifikasi jawaban: ' + A.esc(o2.verified ? 'cocok' : 'TIDAK cocok') +
                (o2.verify_detail ? ' — ' + A.esc(o2.verify_detail) : '') + '</div>';
              if (warns.length) {
                html += '<div class="alert alert-warn">' + warns.map(function (w) { return A.esc(w); }).join('<br>') + '</div>';
              }
              resEl.innerHTML = html;
              toast(o2.applied ? 'Halaman Labuh diubah.' : 'Tersimpan tapi belum terverifikasi — periksa detail.', o2.applied ? 'ok' : 'err');
              setTimeout(function () { renderSettings(); }, 2500);
            }).catch(function (e) { resEl.innerHTML = '<div class="alert alert-err">' + A.esc(e.message) + '</div>'; });
          });
        });
        var testBtn = document.getElementById('btn-sinkhole-test');
        if (testBtn) testBtn.addEventListener('click', function () {
          var resEl = document.getElementById('sinkhole-result');
          resEl.innerHTML = '<p class="muted">Menguji pornhub.com…</p>';
          A.post('/dns-test', { domain: 'pornhub.com', type: 'A' }).then(function (r) {
            var o2 = A.asObject(r);
            var answers = A.asArray(o2.answers || []);
            resEl.innerHTML = '<div class="alert ' + (o2.blocked ? 'alert-warn' : 'alert-ok') + '"><strong>pornhub.com ' +
              (o2.blocked ? 'TERBLOKIR' : 'tidak terblokir') + '</strong></div>' +
              '<dl class="kv"><dt>Jawaban (respons dnsdist)</dt><dd class="mono">' +
              (answers.length ? answers.map(function (a) { return A.esc(a); }).join('<br>') : '—') + '</dd>' +
              '<dt>Kode respons</dt><dd>' + A.esc(A.pick(o2, ['rcode'], '—')) + '</dd>' +
              '<dt>Waktu jawab</dt><dd class="num">' + A.esc(A.pick(o2, ['latency_ms'], '—')) + ' ms</dd></dl>';
          }).catch(function (e) { resEl.innerHTML = '<div class="alert alert-err">' + A.esc(e.message) + '</div>'; });
        });
      });
  }

  /* ---------------- Fitur 1. Semua Mesin (dashboard gabungan) ---------------- */
  // Hanya bermakna di mesin UTAMA (punya /etc/cegatan/peers.conf); di
  // mesin lain /peers hanya mengembalikan entri lokal. Data di-cache
  // 60 detik di server; peer offline ditandai, bukan gagal total.
  function renderSemuaMesin() {
    titleEl.textContent = 'Semua Mesin';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat status semua mesin…</p></div>';
    A.get('/peers').then(function (d) {
      if (!stillOn('semua-mesin')) return;
      var peers = A.asArray(d.peers || []);
      if (!peers.length) {
        viewEl.innerHTML = '<div class="card"><p class="muted">Belum ada data mesin.</p></div>';
        return;
      }
      function svcRow(name, v) {
        return '<tr><td>' + name + '</td><td>' + svcBadge(v) + '</td></tr>';
      }
      var cards = peers.map(function (p) {
        var svc = A.asObject(p.services || {});
        var online = p.online !== false;
        var link = (!p.local && p.url) ? '<p style="margin-top:10px"><a class="btn btn-secondary btn-sm" href="' + A.esc(p.url) + '" target="_blank" rel="noopener">Buka dashboard mesin</a></p>' : '<p class="muted" style="margin-top:10px">Mesin ini (dashboard yang sedang dibuka).</p>';
        return '<div class="card"><h2>' + A.esc(p.name || p.id || '—') + ' ' + (online ? badge('Online', 'ok') : badge('Offline', 'danger')) + '</h2>' +
          '<dl class="kv">' +
          '<dt>Serial Kominfo</dt><dd class="mono">' + A.esc(p.serial === undefined || p.serial === null ? '—' : p.serial) + '</dd>' +
          '<dt>Record CDB</dt><dd class="num">' + A.fmtNum(p.records) + '</dd>' +
          '<dt>QPS saat ini</dt><dd class="num">' + A.fmtQps(p.qps) + '</dd>' +
          '<dt>Terblokir hari ini</dt><dd class="num">' + A.fmtNum(p.blocked_today) + '</dd>' +
          '<dt>Sync terakhir</dt><dd>' + A.esc(A.fmtWIB(p.last_sync_at)) + ' (' + A.esc(p.last_sync_status || '—') + ')</dd>' +
          (p.error ? '<dt>Keterangan</dt><dd>' + A.esc(p.error) + '</dd>' : '') +
          '</dl>' +
          (online ? '<div class="table-wrap"><table class="tbl"><tbody>' +
            svcRow('dnsdist', svc.dnsdist) + svcRow('Unbound', svc.unbound) +
            svcRow('BIRD2', A.pick(svc, ['bird2', 'bird'])) + svcRow('Dashboard', svc.dashboard) +
            '</tbody></table></div>' : '') +
          link + '</div>';
      }).join('');
      viewEl.innerHTML = '<div class="grid grid-3">' + cards + '</div>' +
        '<p class="muted">Data peer di-poll server-side tiap 60 detik (cache); peer yang tak terjangkau ditandai Offline. Dashboard gabungan ini hanya ada di mesin utama.</p>';
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* ---------------- Fitur 4. Log Query ---------------- */
  function renderQueryLog() {
    titleEl.textContent = 'Log Query';
    viewEl.innerHTML =
      '<div class="card"><h2>Cari query terakhir</h2><p class="card-sub">Log per query dari collector dnstap (maks 50.000 baris terakhir, terbaru dulu). Filter domain = substring; klien = IP persis.</p>' +
      '<form id="form-ql"><div class="form-row">' +
      '<div class="field"><label>Domain (substring)</label><input type="text" name="domain" placeholder="contoh: pornhub"></div>' +
      '<div class="field"><label>Klien (IP persis)</label><input type="text" name="client" placeholder="contoh: 10.0.0.5"></div>' +
      '<div class="field"><label>Status</label><select name="blocked"><option value="">Semua</option><option value="true">Terblokir</option><option value="false">Lolos</option></select></div>' +
      '<div class="field"><label>Limit</label><select name="limit"><option>50</option><option selected>100</option><option>200</option><option>500</option></select></div>' +
      '</div><button class="btn" type="submit">Cari</button></form><div id="ql-result" style="margin-top:14px"><p class="muted">Memuat 100 query terakhir…</p></div></div>';
    function loadQl(qs) {
      var resEl = document.getElementById('ql-result');
      if (!resEl) return;
      resEl.innerHTML = '<p class="muted">Mencari…</p>';
      A.get('/query-log?' + qs).then(function (d) {
        if (!stillOn('query-log')) return;
        var rows = A.asArray(d.items || []);
        if (d.note) {
          resEl.innerHTML = '<div class="empty">' + A.esc(d.note) + '</div>';
          return;
        }
        if (!rows.length) {
          resEl.innerHTML = '<div class="empty">Tidak ada query yang cocok (dipindai ' + A.fmtNum(d.scanned) + ' baris dari ' + A.fmtNum(d.file_lines) + ').</div>';
          return;
        }
        resEl.innerHTML = '<div class="table-wrap"><table class="tbl"><thead><tr><th>Waktu</th><th>Klien</th><th>Domain</th><th>Tipe</th><th>Status</th></tr></thead><tbody>' +
          rows.map(function (r) {
            var blk = A.pick(r, ['blocked']);
            return '<tr><td>' + A.esc(A.fmtWIB(A.pick(r, ['ts']))) + '</td><td class="mono">' + A.esc(A.pick(r, ['client'], '—')) + '</td><td class="mono">' + A.esc(A.pick(r, ['domain'], '—')) + '</td><td>' + A.esc(A.pick(r, ['qtype'], '—')) + '</td><td>' + (blk ? badge('Terblokir', 'danger') : badge('Lolos', 'ok')) + '</td></tr>';
          }).join('') + '</tbody></table></div>' +
          '<p class="muted">Menampilkan ' + rows.length + ' dari ' + A.fmtNum(d.matched) + ' cocok (dipindai ' + A.fmtNum(d.scanned) + ' baris, file ' + A.fmtNum(d.file_lines) + ' baris, ' + A.fmtBytes(d.file_size) + ').</p>';
      }).catch(function (e) {
        if (!stillOn('query-log')) return;
        resEl.innerHTML = '<div class="alert alert-err">' + A.esc(e.message) + '</div>';
      });
    }
    bindForm('form-ql', function (fd) {
      var qs = [];
      var dom = String(fd.get('domain') || '').trim();
      var cli = String(fd.get('client') || '').trim();
      var blk = String(fd.get('blocked') || '').trim();
      var lim = String(fd.get('limit') || '100').trim();
      if (dom) qs.push('domain=' + encodeURIComponent(dom));
      if (cli) qs.push('client=' + encodeURIComponent(cli));
      if (blk) qs.push('blocked=' + encodeURIComponent(blk));
      qs.push('limit=' + encodeURIComponent(lim));
      loadQl(qs.join('&'));
    });
    loadQl('limit=100');
  }

  /* ---------------- Fitur 5. Daftar Kustom ---------------- */
  // Dua tabel dalam satu halaman: whitelist (menang atas semua blokir)
  // dan blokir kustom cepat (custom-block.txt, tanpa rebuild CDB).
  function renderDaftarKustom() {
    titleEl.textContent = 'Daftar Kustom';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat daftar kustom…</p></div>';
    Promise.all([A.get('/whitelist'), A.get('/custom-block')]).then(function (res) {
      if (!stillOn('daftar-kustom')) return;
      var wlRows = A.asArray(res[0]);
      var cb = A.asObject(res[1]);
      var cbRows = A.asArray(cb.items || []);
      var wlBody = wlRows.length ? wlRows.map(function (r) {
        var id = A.pick(r, ['id']);
        return '<tr><td class="mono">' + A.esc(A.pick(r, ['domain'])) + '</td><td>' + A.esc(A.pick(r, ['reason', 'alasan'], '—')) + '</td>' +
          '<td><button class="btn btn-danger btn-sm" data-wl-del="' + A.esc(id) + '">Hapus</button></td></tr>';
      }).join('') : emptyRow(3, 'Belum ada pengecualian whitelist.');
      var cbBody = cbRows.length ? cbRows.map(function (dom) {
        return '<tr><td class="mono">' + A.esc(dom) + '</td>' +
          '<td><button class="btn btn-danger btn-sm" data-cb-del="' + A.esc(dom) + '">Hapus</button></td></tr>';
      }).join('') : emptyRow(2, 'Belum ada domain di blokir kustom.');
      viewEl.innerHTML =
        '<div class="panel note">Whitelist selalu menang atas semua blokir. Blokir kustom cepat memakai file custom-block.txt + SuffixMatchNode dnsdist (dicek SETELAH whitelist, SEBELUM CDB) — berlaku setelah restart dnsdist, TANPA rebuild CDB 10 jt record. Perubahan di sini me-restart dnsdist otomatis.</div>' +
        '<div class="card"><h2>Whitelist (' + wlRows.length + ')</h2><div class="table-wrap"><table class="tbl"><thead><tr><th>Domain</th><th>Alasan</th><th>Aksi</th></tr></thead><tbody>' +
        wlBody + '</tbody></table></div>' +
        '<form id="form-dk-wl" style="margin-top:12px"><div class="form-row">' +
        '<div class="field"><label>Domain</label><input type="text" name="domain" placeholder="contoh: layanan-sah.example" required></div>' +
        '<div class="field"><label>Alasan</label><input type="text" name="reason" placeholder="alasan pengecualian" required></div>' +
        '</div><button class="btn" type="submit">Tambah ke whitelist</button></form>' +
        '<p class="muted">Untuk masa berlaku (expires_at), kelola di menu Whitelist.</p></div>' +
        '<div class="card"><h2>Blokir kustom cepat (' + cbRows.length + ')</h2><div class="table-wrap"><table class="tbl"><thead><tr><th>Domain</th><th>Aksi</th></tr></thead><tbody>' +
        cbBody + '</tbody></table></div>' +
        '<form id="form-dk-cb" style="margin-top:12px"><div class="form-row">' +
        '<div class="field"><label>Domain</label><input type="text" name="domain" placeholder="contoh: situs-judi.example" required></div>' +
        '</div><button class="btn" type="submit">Tambah ke blokir kustom</button></form>' +
        '<p class="muted">File: ' + A.esc(cb.file || '—') + '. Subdomain ikut terblokir (suffix match).</p></div>';
      bindForm('form-dk-wl', function (fd) {
        A.post('/whitelist', { domain: fd.get('domain'), reason: fd.get('reason') })
          .then(function () { toast('Domain masuk whitelist.', 'ok'); renderDaftarKustom(); })
          .catch(function (e) { toast(e.message, 'err'); });
      });
      bindForm('form-dk-cb', function (fd) {
        A.post('/custom-block', { domains: [fd.get('domain')] })
          .then(function (r) {
            var o = A.asObject(r);
            if (o.invalid && o.invalid.length) { toast('Domain tidak valid: ' + o.invalid.join(', '), 'err'); return; }
            if (o.skipped_duplicate) { toast('Domain sudah ada di blokir kustom.', 'warn'); return; }
            toast('Domain masuk blokir kustom.', 'ok'); renderDaftarKustom();
          })
          .catch(function (e) { toast(e.message, 'err'); });
      });
      viewEl.querySelectorAll('button[data-wl-del]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var id = btn.getAttribute('data-wl-del');
          confirmDlg({ title: 'Hapus dari whitelist', body: 'Domain ini kembali mengikuti daftar blokir seperti biasa.', danger: true, okLabel: 'Ya, hapus' })
            .then(function (ok) { if (!ok) return; A.del('/whitelist/' + encodeURIComponent(id)).then(function () { toast('Entri whitelist dihapus.', 'ok'); renderDaftarKustom(); }).catch(function (e) { toast(e.message, 'err'); }); });
        });
      });
      viewEl.querySelectorAll('button[data-cb-del]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var dom = btn.getAttribute('data-cb-del');
          confirmDlg({ title: 'Hapus dari blokir kustom', body: 'Domain ini kembali mengikuti CDB seperti biasa.', detail: 'Domain: ' + dom, danger: true, okLabel: 'Ya, hapus' })
            .then(function (ok) { if (!ok) return; A.del('/custom-block/' + encodeURIComponent(dom)).then(function () { toast('Domain dihapus dari blokir kustom.', 'ok'); renderDaftarKustom(); }).catch(function (e) { toast(e.message, 'err'); }); });
        });
      });
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* ---------------- Interface Bot Telegram ---------------- */
  // Menu Telegram (di tiap mesin): info bot live (getMe), config
  // alert (token termasking — tidak pernah dikirim utuh ke browser),
  // state alert + status timer, ubah config dari UI, kirim pesan uji.
  // Bot Telegram-nya sendiri (daemon telegram-bot.py) merespons
  // /status /top /clients /sync /qps /alerts hanya untuk chat yang
  // dikonfigurasi di sini.
  function renderTelegram() {
    titleEl.textContent = 'Telegram';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat status Telegram…</p></div>';
    A.get('/telegram').then(function (d) {
      if (!stillOn('telegram')) return;
      var o = A.asObject(d);
      var bot = A.asObject(o.bot);
      var cfg = A.asObject(o.config);
      var st = A.asObject(o.alerts_state);
      var timer = A.asObject(o.timer);
      var daemon = A.asObject(o.bot_daemon);
      var labels = A.asObject(o.alert_labels);
      var problems = A.asObject(st.problems);
      var pKeys = Object.keys(problems);
      var html = '';
      if (!cfg.readable) {
        html += '<div class="alert alert-err">File telegram.conf tidak bisa dibaca user dashboard. Perbaiki izin di mesin utama: <span class="mono">chgrp cegatan /etc/cegatan/telegram.conf && chmod 640 /etc/cegatan/telegram.conf</span> lalu muat ulang halaman ini.</div>';
      }
      // Kartu 1: bot.
      var botHtml;
      if (bot && bot.username) {
        botHtml = '<dl class="kv"><dt>Bot</dt><dd>@' + A.esc(bot.username) + ' ' + badge('Terhubung', 'ok') + '</dd>' +
          '<dt>Nama</dt><dd>' + A.esc(bot.first_name || '—') + '</dd>' +
          '<dt>Bot ID</dt><dd class="mono">' + A.esc(bot.id === undefined || bot.id === null ? '—' : bot.id) + '</dd></dl>';
      } else {
        botHtml = '<div class="alert alert-warn">' + A.esc(o.bot_error || 'Bot belum terhubung.') + '</div>';
      }
      html += '<div class="card"><h2>Bot Telegram</h2>' + botHtml +
        '<dl class="kv"><dt>Token</dt><dd>' + (cfg.token_set ? 'Terisi' + (cfg.token_last4 ? ' (…<span class="mono">' + A.esc(cfg.token_last4) + '</span>)' : '') : 'Belum diisi') + '</dd>' +
        '<dt>Chat ID tujuan</dt><dd class="mono">' + A.esc(cfg.chat_id || '—') + '</dd>' +
        '<dt>Daemon bot</dt><dd>' + (daemon.active ? badge('Aktif', 'ok') : (daemon.enabled ? badge('Enabled, tidak aktif', 'warn') : badge('Nonaktif', 'grey'))) + '</dd></dl>' +
        '<p class="muted">Alert dikirim ke chat ini. Bot juga merespons perintah di Telegram (<span class="mono">/status /top /clients /sync /qps /alerts</span>) — hanya chat di atas yang dijawab, chat lain diabaikan. Daemon bot (menu perintah) hanya boleh jalan di SATU mesin per token — di mesin lain biarkan nonaktif, kecuali mesin itu memakai token bot sendiri yang berbeda.</p></div>';
      // Kartu 2: status alert.
      var probHtml;
      if (!pKeys.length) {
        probHtml = '<p>' + badge('Tidak ada masalah aktif', 'ok') + '</p>';
      } else {
        probHtml = '<table class="tbl"><tbody>' + pKeys.map(function (k) {
          var p = A.asObject(problems[k]);
          return '<tr><td><strong>' + A.esc(p.title || k) + '</strong><br><span class="muted">' + A.esc(p.detail || '') + '</span></td><td>' + A.esc(A.fmtAgo(p.since)) + '</td></tr>';
        }).join('') + '</tbody></table>';
      }
      html += '<div class="card"><h2>Status Alert</h2>' + probHtml +
        '<dl class="kv"><dt>Timer alert-check</dt><dd>' + (timer.active ? badge('Aktif', 'ok') : badge('Tidak aktif', 'danger')) + '</dd>' +
        '<dt>Jalan berikut</dt><dd>' + A.esc(A.fmtWIB(timer.next_run)) + '</dd>' +
        '<dt>Jalan terakhir</dt><dd>' + A.esc(A.fmtWIB(timer.last_run)) + '</dd>' +
        '<dt>Serial Kominfo</dt><dd class="mono">' + A.esc(st.serial === undefined || st.serial === null ? '—' : st.serial) + ' (tidak berubah sejak ' + A.esc(A.fmtWIB(st.serial_since)) + ')</dd></dl>' +
        '<p class="muted">Alert hanya dikirim saat transisi (masalah muncul / pulih), bukan tiap 5 menit.</p></div>';
      // Kartu 3: pengaturan + pesan uji.
      var cats = ['sync', 'serial', 'dnstap', 'services', 'peers'];
      var alerts = A.asObject(cfg.alerts);
      var checkHtml = cats.map(function (c) {
        var label = labels[c] || c;
        var on = alerts[c] !== false;
        return '<label style="display:block;font-weight:normal"><input type="checkbox" name="alert_' + c + '"' + (on ? ' checked' : '') + '> ' + A.esc(label) + '</label>';
      }).join('');
      html += '<div class="card"><h2>Pengaturan Alert</h2>' +
        '<form id="form-telegram">' +
        '<div class="form-row"><div class="field"><label>Bot token (kosongkan bila tidak diubah)</label><input type="password" name="bot_token" placeholder="123456789:AAE…" autocomplete="off"></div>' +
        '<div class="field"><label>Chat ID tujuan</label><input type="text" name="chat_id" value="' + A.esc(cfg.chat_id || '') + '" placeholder="contoh: 123456789"></div>' +
        '<div class="field"><label>Serial basi (jam)</label><input type="number" name="serial_stale_hours" min="1" max="168" value="' + A.esc(cfg.serial_stale_hours || 2) + '"></div></div>' +
        '<div class="field"><label>Jenis alert yang aktif</label>' + checkHtml + '</div>' +
        '<p class="muted">Token tidak pernah ditampilkan di sini — yang tersimpan hanya status "terisi". Perubahan langsung berlaku di run timer berikutnya (config dibaca ulang tiap run, tanpa restart).</p>' +
        '<button class="btn" type="submit">Simpan pengaturan</button> ' +
        '<button class="btn btn-secondary" type="button" id="btn-tele-test">Kirim Pesan Uji</button>' +
        '</form><div id="tele-test-result" style="margin-top:14px"></div></div>';
      viewEl.innerHTML = html;
      bindForm('form-telegram', function (fd) {
        var payload = {};
        var tok = String(fd.get('bot_token') || '').trim();
        if (tok) payload.bot_token = tok;
        payload.chat_id = String(fd.get('chat_id') || '').trim();
        var stale = parseInt(String(fd.get('serial_stale_hours') || '2'), 10);
        if (!isNaN(stale)) payload.serial_stale_hours = stale;
        var al = {};
        cats.forEach(function (c) { al[c] = fd.get('alert_' + c) === 'on'; });
        payload.alerts = al;
        A.put('/telegram/config', payload).then(function () {
          toast('Pengaturan Telegram disimpan.', 'ok'); renderTelegram();
        }).catch(function (e) { toast(e.message, 'err'); });
      });
      var testBtn = document.getElementById('btn-tele-test');
      if (testBtn) testBtn.addEventListener('click', function () {
        var resEl = document.getElementById('tele-test-result');
        if (resEl) resEl.innerHTML = '<p class="muted">Mengirim pesan uji…</p>';
        A.post('/telegram/test', {}).then(function (r) {
          if (!stillOn('telegram')) return;
          var ok = r && r.sent === true;
          if (resEl) resEl.innerHTML = '<div class="alert ' + (ok ? 'alert-ok' : 'alert-err') + '">' + A.esc(ok ? 'Pesan uji terkirim ke Telegram.' : ('Gagal kirim: ' + (r.error || r.output || 'tidak diketahui'))) + '</div>';
          if (ok) toast('Pesan uji terkirim.', 'ok');
        }).catch(function (e) {
          if (resEl) resEl.innerHTML = '<div class="alert alert-err">' + A.esc(e.message) + '</div>';
        });
      });
    }).catch(function (err) { showError(err, viewEl); });
  }


  /* ---------------- Approval Bot Telegram pusat ---------------- */
  function renderBotApproval() {
    titleEl.textContent = 'Approval Bot';
    viewEl.innerHTML = '<div class="card"><p class="muted">Memuat daftar user bot…</p></div>';
    A.get('/bot-approval').then(function (d) {
      if (!stillOn('bot-approval')) return;
      var o = A.asObject(d);
      var users = Array.isArray(o.users) ? o.users : [];
      var pend = users.filter(function (u) { return u.status === 'pending'; });
      var rest = users.filter(function (u) { return u.status !== 'pending'; });
      function row(u, actions) {
        return '<tr><td><strong>' + A.esc(u.name || '-') + '</strong><br><span class="muted">@' +
          A.esc(u.username || '-') + ' · ID <span class="mono">' + A.esc(u.id) + '</span></span></td>' +
          '<td>' + badge(u.status, u.status === 'approved' ? 'ok' : (u.status === 'pending' ? 'warn' : 'danger')) + '</td>' +
          '<td>' + (actions ?
            '<button class="btn" data-bot-approve="' + A.esc(u.id) + '">Approve</button> ' +
            '<button class="btn btn-secondary" data-bot-reject="' + A.esc(u.id) + '">Reject</button>' : '') +
          '</td></tr>';
      }
      var html = '<div class="card"><h2>Approval Bot Telegram</h2>' +
        '<p class="muted">User baru yang /start ke bot pusat masuk daftar pending di sini. Approve/reject bisa dari halaman ini atau tombol di Telegram owner. Owner selalu approved.</p>';
      html += '<h3>Pending (' + pend.length + ')</h3>';
      html += pend.length ? '<table class="tbl"><tbody>' + pend.map(function (u) { return row(u, true); }).join('') + '</tbody></table>'
                          : '<p>' + badge('Tidak ada pending', 'ok') + '</p>';
      html += '<h3>User lain (' + rest.length + ')</h3>';
      html += rest.length ? '<table class="tbl"><tbody>' + rest.map(function (u) { return row(u, u.status !== 'approved'); }).join('') + '</tbody></table>'
                          : '<p class="muted">Belum ada user lain.</p>';
      html += '</div>';
      viewEl.innerHTML = html;
      viewEl.querySelectorAll('[data-bot-approve]').forEach(function (b) {
        b.addEventListener('click', function () {
          A.post('/bot-approval/approve', { id: parseInt(b.getAttribute('data-bot-approve'), 10) })
            .then(function () { toast('User di-approve.', 'ok'); renderBotApproval(); })
            .catch(function (e) { toast(e.message, 'err'); });
        });
      });
      viewEl.querySelectorAll('[data-bot-reject]').forEach(function (b) {
        b.addEventListener('click', function () {
          A.post('/bot-approval/reject', { id: parseInt(b.getAttribute('data-bot-reject'), 10) })
            .then(function () { toast('User di-reject.', 'ok'); renderBotApproval(); })
            .catch(function (e) { toast(e.message, 'err'); });
        });
      });
    }).catch(function (err) { showError(err, viewEl); });
  }

  /* ---------------- Router ---------------- */
  var RENDERERS = {
    'ringkasan': renderRingkasan, 'semua-mesin': renderSemuaMesin, 'live': renderLive, 'stats': renderStats,
    'query-log': renderQueryLog,
    'acl': renderAcl, 'blacklist': renderBlacklist, 'blacklist-custom': renderBlacklistCustom,
    'whitelist': renderWhitelist, 'daftar-kustom': renderDaftarKustom, 'rtbh': renderRtbh, 'metrics': renderMetrics,
    'dnstest': renderDnsTest, 'logs': renderLogs, 'system': renderSystem,
    'settings': renderSettings, 'telegram': renderTelegram, 'bot-approval': renderBotApproval
  };

  function navigate(menuId) {
    if (!RENDERERS[menuId]) menuId = 'ringkasan';
    stopLive();
    currentMenu = menuId;
    document.querySelectorAll('.nav button[data-menu]').forEach(function (b) {
      b.classList.toggle('active', b.getAttribute('data-menu') === menuId);
    });
    document.querySelector('.sidebar').classList.remove('open');
    try { history.replaceState(null, '', '#/' + menuId); } catch (e) { /* abaikan */ }
    RENDERERS[menuId]();
  }

  function buildNav() {
    var nav = document.getElementById('nav');
    var html = '';
    var lastSection = '';
    MENUS.forEach(function (m) {
      if (m.section !== lastSection) {
        html += '<div class="nav-section">' + A.esc(m.section) + '</div>';
        lastSection = m.section;
      }
      html += '<button data-menu="' + m.id + '"><span class="nav-dot" style="--dot:' + m.dot + '"></span>' + A.esc(m.label) + '</button>';
    });
    nav.innerHTML = html;
    nav.querySelectorAll('button[data-menu]').forEach(function (b) {
      b.addEventListener('click', function () { navigate(b.getAttribute('data-menu')); });
    });
  }

  function init() {
    buildNav();
    document.getElementById('menu-toggle').addEventListener('click', function () {
      document.querySelector('.sidebar').classList.toggle('open');
    });
    document.getElementById('btn-logout').addEventListener('click', function () { A.logout(); });
    A.me().then(function (d) {
      var o = A.asObject(d);
      // /auth/me mengembalikan {user: {username, role, ...}} -- o.user
      // adalah OBJEK; dulu A.pick(o, [..., 'user']) mengembalikan objek
      // itu sehingga textContent jadi "[object Object]".
      var u = A.asObject(o.user);
      userEl.textContent = A.pick(u, ['username', 'name'], A.pick(o, ['username', 'name'], 'admin'));
    }).catch(function () { userEl.textContent = '—'; });
    refreshHeaderStatus();
    var hash = (location.hash || '').replace('#/', '');
    navigate(RENDERERS[hash] ? hash : 'ringkasan');
    window.addEventListener('hashchange', function () {
      var h = (location.hash || '').replace('#/', '');
      if (RENDERERS[h] && h !== currentMenu) navigate(h);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
