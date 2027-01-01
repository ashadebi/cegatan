/* ==========================================================================
   CEGATAN — charts.js
   Grafik ringan TANPA library: <canvas> polos + SVG tidak diperlukan.
   Mendukung grafik garis multi-seri (QPS, latensi) dan grafik batang
   (kode respons, tipe query). Warna mengikuti tema logo.
   TANPA dependensi eksternal.
   ========================================================================== */
(function (global) {
  'use strict';

  var COLORS = ['#059669', '#ea580c', '#0284c7', '#7c3aed', '#e11d48', '#f59e0b'];
  var GRID = 'rgba(110,180,140,0.30)';
  var AXIS = '#4d6355';

  function setupCanvas(canvas, height) {
    var dpr = global.devicePixelRatio || 1;
    var w = canvas.clientWidth || canvas.parentElement.clientWidth || 600;
    var h = height || 220;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    canvas.style.height = h + 'px';
    var ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx: ctx, w: w, h: h };
  }

  function niceMax(values) {
    var m = 0;
    values.forEach(function (v) { if (v > m) m = v; });
    if (m <= 0) return 1;
    var pow = Math.pow(10, Math.floor(Math.log10(m)));
    var n = m / pow;
    var nice = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
    return nice * pow;
  }

  /** Grafik garis multi-seri.
      series: [{label, color?, data: [angka,...]}]
      labels: [label sumbu-x, ...] (opsional) */
  function lineChart(canvas, series, labels, opts) {
    opts = opts || {};
    var padL = 52, padR = 10, padT = 12, padB = 24;
    var s = setupCanvas(canvas, opts.height || 220);
    var ctx = s.ctx, w = s.w, h = s.h;
    var plotW = w - padL - padR, plotH = h - padT - padB;
    var all = [];
    series.forEach(function (sr) { (sr.data || []).forEach(function (v) { all.push(Number(v) || 0); }); });
    var max = niceMax(all);
    var n = 0;
    series.forEach(function (sr) { n = Math.max(n, (sr.data || []).length); });
    if (n < 2) n = 2;

    ctx.clearRect(0, 0, w, h);
    ctx.font = '11px system-ui, sans-serif';
    ctx.fillStyle = AXIS;
    ctx.strokeStyle = GRID;
    ctx.lineWidth = 1;
    // Garis grid + label sumbu-y
    for (var g = 0; g <= 4; g++) {
      var y = padT + plotH - (plotH * g / 4);
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
      var val = max * g / 4;
      ctx.fillText(max >= 1000 ? (val / 1000).toFixed(1) + ' rb' : String(Math.round(val)), 4, y + 4);
    }
    // Label sumbu-x (maks 6 label)
    if (labels && labels.length) {
      ctx.textAlign = 'center';
      var step = Math.max(1, Math.floor(labels.length / 6));
      for (var i = 0; i < labels.length; i += step) {
        var x = padL + plotW * i / (n - 1);
        ctx.fillText(String(labels[i]), x, h - 6);
      }
      ctx.textAlign = 'left';
    }
    // Seri
    series.forEach(function (sr, si) {
      var data = sr.data || [];
      ctx.strokeStyle = sr.color || COLORS[si % COLORS.length];
      ctx.lineWidth = 2;
      ctx.beginPath();
      data.forEach(function (v, i) {
        var x = padL + plotW * i / (n - 1);
        var y = padT + plotH - (plotH * (Number(v) || 0) / max);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();
      // Titik terakhir
      if (data.length) {
        var lx = padL + plotW * (data.length - 1) / (n - 1);
        var ly = padT + plotH - (plotH * (Number(data[data.length - 1]) || 0) / max);
        ctx.fillStyle = sr.color || COLORS[si % COLORS.length];
        ctx.beginPath(); ctx.arc(lx, ly, 3, 0, Math.PI * 2); ctx.fill();
      }
    });
    // Legenda
    var lx0 = padL, ly0 = 2;
    ctx.font = '11px system-ui, sans-serif';
    series.forEach(function (sr, si) {
      var col = sr.color || COLORS[si % COLORS.length];
      ctx.fillStyle = col;
      ctx.fillRect(lx0, ly0 + 2, 10, 3);
      ctx.fillStyle = AXIS;
      var tw = ctx.measureText(sr.label).width;
      ctx.fillText(sr.label, lx0 + 14, ly0 + 8);
      lx0 += 14 + tw + 16;
    });
  }

  /** Grafik batang vertikal. pairs: [{label, value}] */
  function barChart(canvas, pairs, opts) {
    opts = opts || {};
    var padL = 52, padR = 10, padT = 12, padB = 28;
    var s = setupCanvas(canvas, opts.height || 220);
    var ctx = s.ctx, w = s.w, h = s.h;
    var plotW = w - padL - padR, plotH = h - padT - padB;
    var max = niceMax(pairs.map(function (p) { return Number(p.value) || 0; }));
    ctx.clearRect(0, 0, w, h);
    ctx.font = '11px system-ui, sans-serif';
    ctx.fillStyle = AXIS;
    ctx.strokeStyle = GRID;
    for (var g = 0; g <= 4; g++) {
      var y = padT + plotH - (plotH * g / 4);
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
      ctx.fillText(String(Math.round(max * g / 4)), 4, y + 4);
    }
    var slot = plotW / Math.max(1, pairs.length);
    var bw = Math.min(44, slot * 0.6);
    pairs.forEach(function (p, i) {
      var v = Number(p.value) || 0;
      var bh = plotH * v / max;
      var x = padL + slot * i + (slot - bw) / 2;
      var y = padT + plotH - bh;
      ctx.fillStyle = p.color || COLORS[i % COLORS.length];
      ctx.fillRect(x, y, bw, bh);
      ctx.fillStyle = AXIS;
      ctx.textAlign = 'center';
      ctx.fillText(String(p.label), padL + slot * i + slot / 2, h - 10);
      ctx.fillText(String(v), padL + slot * i + slot / 2, y - 4);
      ctx.textAlign = 'left';
    });
  }

  /** Grafik batang horizontal sederhana untuk daftar "teratas". */
  function topList(el, rows, valueKey, labelKey) {
    // rows: [{label, value}], valueKey/labelKey opsional bila bentuk berbeda.
    var max = 0;
    rows.forEach(function (r) { var v = Number(r[valueKey || 'value']) || 0; if (v > max) max = v; });
    if (!rows.length) { el.innerHTML = '<div class="empty">Belum ada data.</div>'; return; }
    if (max <= 0) max = 1;
    var html = rows.map(function (r) {
      // FP6: label di-escape — bila log per query kelak diaktifkan, label
      // (nama domain/IP klien) dikendalikan penyerang lewat query DNS.
      var label = esc(String(r[labelKey || 'label']));
      var v = Number(r[valueKey || 'value']) || 0;
      var pct = Math.round(v / max * 100);
      return '<div style="margin-bottom:8px">' +
        '<div style="display:flex;justify-content:space-between;gap:8px;font-size:13px">' +
        '<span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + label + '</span>' +
        '<span class="num" style="font-weight:700">' + v.toLocaleString('id-ID') + '</span></div>' +
        '<div style="height:6px;background:#e6efe8;border-radius:3px;margin-top:3px">' +
        '<div style="height:6px;width:' + pct + '%;background:#059669;border-radius:3px"></div></div></div>';
    }).join('');
    el.innerHTML = html;
  }

  function esc(s) {
    return String(s === undefined || s === null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  global.CegatanCharts = {
    line: lineChart, bars: barChart, topList: topList, colors: COLORS
  };
})(window);
