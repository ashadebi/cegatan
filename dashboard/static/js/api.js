/* ==========================================================================
   CEGATAN — api.js
   Wrapper fetch untuk API dashboard. Semua panggilan memakai path relatif
   /api/v1/... dan cookie sesi (credentials: same-origin).
   Respons backend: {"ok": true/false, "data": ..., "error": ...}.
   Bila 401 -> arahkan ke /login. TANPA dependensi eksternal.
   ========================================================================== */
(function (global) {
  'use strict';

  var BASE = '/api/v1';

  /* --- Token CSRF (M1): acak per sesi, dikirim backend saat login dan
     di-rotasi tiap GET /auth/me. Disimpan di memori + sessionStorage
     agar selamat dari reload halaman. --- */
  var csrfToken = null;
  function loadStoredCsrf() {
    try { csrfToken = global.sessionStorage.getItem('cegatan_csrf') || null; }
    catch (e) { csrfToken = null; }
  }
  function storeCsrf(token) {
    csrfToken = token || null;
    try {
      if (token) global.sessionStorage.setItem('cegatan_csrf', token);
      else global.sessionStorage.removeItem('cegatan_csrf');
    } catch (e) { /* penyimpanan tidak tersedia — token tetap di memori */ }
  }
  loadStoredCsrf();

  function isLoginPage() {
    return global.location.pathname.indexOf('/login') !== -1;
  }

  function goLogin() {
    if (!isLoginPage()) {
      global.location.href = '/login';
    }
  }

  /** Panggilan API generik. Mengembalikan data (bagian "data" dari respons),
      atau melempar Error dengan pesan dari "error". */
  function call(path, options) {
    options = options || {};
    var init = {
      method: options.method || 'GET',
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json' }
    };
    if (options.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options.body);
    }
    // M1: kirim token CSRF pada semua aksi tulis.
    if ((init.method === 'POST' || init.method === 'PUT' || init.method === 'DELETE') && csrfToken) {
      init.headers['X-CSRF-Token'] = csrfToken;
    }
    return global.fetch(BASE + path, init).then(function (resp) {
      if (resp.status === 401) {
        goLogin();
        var e401 = new Error('Sesi berakhir, silakan login kembali.');
        e401.status = 401;
        throw e401;
      }
      return resp.json().catch(function () {
        throw new Error('Respons server bukan JSON (HTTP ' + resp.status + ').');
      }).then(function (payload) {
        if (payload && payload.data && payload.data.csrf_token) {
          storeCsrf(payload.data.csrf_token);
        }
        if (!resp.ok || payload.ok === false) {
          var msg = (payload && payload.error) || ('Permintaan gagal (HTTP ' + resp.status + ').');
          // M1: token CSRF basi (mis. tab lain me-rotasi) -> ambil token
          // baru via /auth/me lalu coba sekali lagi.
          if (resp.status === 403 && msg.indexOf('CSRF') !== -1 && !options._csrfRetried) {
            return get('/auth/me').then(function () {
              var retry = { method: options.method || 'GET', _csrfRetried: true };
              if (options.body !== undefined) retry.body = options.body;
              return call(path, retry);
            });
          }
          var err = new Error(msg);
          err.status = resp.status;
          throw err;
        }
        return payload.data !== undefined ? payload.data : payload;
      });
    }).catch(function (err) {
      if (err && err.status === 401) throw err;
      if (err instanceof TypeError) {
        throw new Error('Tidak dapat menghubungi server dashboard. Periksa layanan dashboard.');
      }
      throw err;
    });
  }

  function get(path) { return call(path, { method: 'GET' }); }
  function post(path, body) { return call(path, { method: 'POST', body: body || {} }); }
  function put(path, body) { return call(path, { method: 'PUT', body: body || {} }); }
  function del(path) { return call(path, { method: 'DELETE' }); }

  /* --- Auth --- */
  function login(username, password) {
    return post('/auth/login', { username: username, password: password });
  }
  function logout() {
    return post('/auth/logout', {}).catch(function () { /* abaikan, tetap keluar */ })
      .then(function () { storeCsrf(null); goLogin(); });
  }
  function me() { return get('/auth/me'); }

  /* --- Normalisasi bentuk data --- */
  // Backend boleh mengembalikan array langsung atau {items: [...]}.
  function asArray(data) {
    if (Array.isArray(data)) return data;
    if (data && Array.isArray(data.items)) return data.items;
    if (data && Array.isArray(data.rows)) return data.rows;
    return [];
  }
  function asObject(data) {
    return (data && typeof data === 'object' && !Array.isArray(data)) ? data : {};
  }
  function pick(obj, keys, fallback) {
    for (var i = 0; i < keys.length; i++) {
      if (obj && obj[keys[i]] !== undefined && obj[keys[i]] !== null) return obj[keys[i]];
    }
    return fallback;
  }

  /* --- Format angka / waktu (WIB) --- */
  function fmtNum(n) {
    if (n === undefined || n === null || n === '' || isNaN(Number(n))) return '—';
    return Number(n).toLocaleString('id-ID');
  }
  function fmtInt(n) { return fmtNum(n); }
  function fmtPct(n, digits) {
    // Kontrak: input adalah FRAKSI 0-1 (bukan persen 0-100).
    // Semua rasio backend berupa fraksi: block_ratio (summary),
    // cache_hit_ratio (unbound), blocked_ratio (live). Dulu fungsi ini
    // TIDAK mengalikan 100, sehingga 0.99 tampil "1.0 %" (seharusnya
    // "99.0 %") dan 0.05 tampil "0.1 %" (seharusnya "5.0 %").
    // Penelepon yang punya persen 0-100 (mis. mem_used_pct) TIDAK
    // boleh memakai fmtPct -- tampilkan langsung dengan " %".
    if (n === undefined || n === null || isNaN(Number(n))) return '—';
    return (Number(n) * 100).toFixed(digits === undefined ? 1 : digits) + ' %';
  }
  function fmtQps(n) {
    if (n === undefined || n === null || isNaN(Number(n))) return '—';
    var v = Number(n);
    return v >= 1000 ? (v / 1000).toFixed(2).replace('.', ',') + ' rb/dtk'
                     : v.toFixed(1).replace('.', ',') + ' /dtk';
  }
  function fmtBytes(n) {
    if (n === undefined || n === null || isNaN(Number(n))) return '—';
    var v = Number(n);
    var unit = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (v >= 1024 && i < unit.length - 1) { v /= 1024; i++; }
    return v.toFixed(i === 0 ? 0 : 1).replace('.', ',') + ' ' + unit[i];
  }
  function fmtWIB(value) {
    if (!value) return '—';
    var d = value instanceof Date ? value : new Date(value);
    if (isNaN(d.getTime())) return String(value);
    try {
      return d.toLocaleString('id-ID', {
        timeZone: 'Asia/Jakarta',
        day: '2-digit', month: 'short', year: 'numeric',
        hour: '2-digit', minute: '2-digit', second: '2-digit'
      }) + ' WIB';
    } catch (e) {
      return d.toLocaleString('id-ID');
    }
  }
  function fmtTimeOnly(value) {
    if (!value) return '—';
    var d = value instanceof Date ? value : new Date(value);
    if (isNaN(d.getTime())) return String(value);
    try {
      return d.toLocaleTimeString('id-ID', { timeZone: 'Asia/Jakarta', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch (e) {
      return d.toLocaleTimeString('id-ID');
    }
  }
  function fmtAgo(value) {
    if (!value) return '—';
    var d = new Date(value).getTime();
    if (isNaN(d)) return String(value);
    var s = Math.max(0, Math.floor((Date.now() - d) / 1000));
    if (s < 60) return s + ' dtk lalu';
    if (s < 3600) return Math.floor(s / 60) + ' mnt lalu';
    if (s < 86400) return Math.floor(s / 3600) + ' jam lalu';
    return Math.floor(s / 86400) + ' hari lalu';
  }
  function fmtDuration(sec) {
    // Detik -> "3 hari 4 jam 12 mnt" (untuk uptime_seconds backend).
    if (sec === undefined || sec === null || isNaN(Number(sec))) return '—';
    var s = Math.floor(Number(sec));
    var d = Math.floor(s / 86400); s %= 86400;
    var h = Math.floor(s / 3600); s %= 3600;
    var m = Math.floor(s / 60); s %= 60;
    var parts = [];
    if (d) parts.push(d + ' hari');
    if (h) parts.push(h + ' jam');
    if (m) parts.push(m + ' mnt');
    if (!parts.length) parts.push(s + ' dtk');
    return parts.join(' ');
  }
  function esc(s) {
    return String(s === undefined || s === null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  global.CegatanApi = {
    call: call, get: get, post: post, put: put, del: del,
    login: login, logout: logout, me: me,
    asArray: asArray, asObject: asObject, pick: pick,
    fmtNum: fmtNum, fmtInt: fmtInt, fmtPct: fmtPct, fmtQps: fmtQps,
    fmtBytes: fmtBytes, fmtWIB: fmtWIB, fmtTimeOnly: fmtTimeOnly,
    fmtAgo: fmtAgo, fmtDuration: fmtDuration, esc: esc
  };
})(window);
