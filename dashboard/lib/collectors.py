"""Kolektor statistik Cegatan (defensif: komponen mati -> "unavailable",
bukan crash).

Sumber:
- dnsdist : HTTP GET webserver statistik lokal. Endpoint utama
  /api/v1/servers/localhost/statistics (API key via header X-Api-Key
  bila terisi di config) — ini SATU-SATUNYA endpoint statistik yang
  jalan di dnsdist 1.8.3 (terverifikasi): /jsonstat dan /api/servers
  keduanya 404. Keduanya tetap dicoba sebagai cadangan versi lain.
  Respons /api/v1/... adalah JSON LIST [{name, value}, ...] (bukan
  objek) — dikonversi ke dict sebelum normalisasi. Catatan: endpoint
  yang dipakai dilaporkan di /summary agar bisa diverifikasi di
  mesin target.
- Unbound: `unbound-control stats` (parse key=value).
- BIRD  : `birdc show protocols` + `birdc show route table rtbh4 count`.
- Sistem: /proc (load, memori, uptime) + shutil.disk_usage.
- Sync  : file laporan JSON di sync_runs_dir.
- Agregat per menit disimpan ke tabel stats_minute (snapshot counter).
- QPS per menit disimpan terkompresi ke tabel qps_history (hanya laju
  qps + blocked_qps, 1 baris/menit) dengan retensi 7 hari; baris lebih
  tua di-prune otomatis tiap menit baru (prune_old_stats).
"""

import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
import urllib.error
from datetime import datetime, timedelta

from .auth import now_iso, now_wib

# Retensi riwayat QPS + stats_minute: 7 hari (seminggu). Lebih tua
# dari itu dihapus otomatis tiap menit baru (lihat prune_old_stats).
QPS_RETENTION_DAYS = 7

SINKHOLE = "lamanlabuh.aduankonten.id"


def _run(cmd, timeout=10):
    """Jalankan perintah, kembalikan (rc, stdout, stderr); gagal -> (-1, '', msg)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return -1, "", "perintah tidak ditemukan: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return -1, "", "timeout %ds: %s" % (timeout, " ".join(cmd))
    except OSError as exc:
        return -1, "", str(exc)


# ---------------------------------------------------------------- dnsdist
def dnsdist_stats(config):
    """Kembalikan dict statistik dnsdist atau {'status': 'unavailable', ...}."""
    base = config.get("dnsdist", "stats_url",
                      "http://127.0.0.1:8083/api/v1/servers/localhost/statistics")
    api_key = config.get("dnsdist", "api_key", "")
    # Urutan coba: endpoint yang dikonfigurasi dulu, lalu dua cadangan
    # dari origin yang sama (/jsonstat, /api/servers). Duplikat dibuang.
    origin = base.rstrip("/")
    for suffix in ("/api/v1/servers/localhost/statistics",
                   "/jsonstat", "/api/servers"):
        if origin.endswith(suffix):
            origin = origin[:-len(suffix)]
            break
    candidates = []
    for url in (base,
                origin + "/api/v1/servers/localhost/statistics",
                origin + "/jsonstat",
                origin + "/api/servers"):
        if url not in candidates:
            candidates.append(url)
    last_err = "tidak ada kandidat endpoint"
    for url in candidates:
        req = urllib.request.Request(url)
        if api_key:
            req.add_header("X-Api-Key", api_key)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            return _normalize_dnsdist(data, url)
        except (urllib.error.URLError, urllib.error.HTTPError,
                json.JSONDecodeError, TimeoutError, OSError) as exc:
            last_err = str(exc)
    return {"status": "unavailable", "error": last_err,
            "tried": candidates}


def _num(d, *keys):
    for k in keys:
        if k in d and isinstance(d[k], (int, float)):
            return int(d[k])
    return 0


def _normalize_dnsdist(data, endpoint):
    """Normalisasi statistik dnsdist ke kunci kanonik dashboard.

    Respons /api/v1/servers/localhost/statistics adalah JSON LIST
    [{"name": ..., "value": ...}, ...]; /jsonstat adalah objek.
    Keduanya dikonversi ke dict nama -> nilai dulu."""
    if isinstance(data, list):
        d = {}
        for item in data:
            if (isinstance(item, dict) and "name" in item
                    and "value" in item
                    and isinstance(item["value"], (int, float))):
                d[item["name"]] = item["value"]
        data = d
    if not isinstance(data, dict):
        return {"status": "unavailable", "error": "respons bukan objek JSON",
                "endpoint": endpoint}
    total = _num(data, "queries", "total-queries")
    blocked = _num(data, "rule-drop", "rule-drop-count",
                   "blocked", "drops")
    # dnsdist menghitung blokir lewat rule-drop / acl-drop / jawaban sinkhole
    # tergantung konfigurasi Lua; jumlahkan yang tersedia bila ada.
    # (rule-drop TIDAK dijumlahkan lagi di sini -- sudah dihitung di atas.)
    for key in ("acl-drops", "dyn-blocked"):
        if key in data and isinstance(data[key], (int, float)):
            blocked += int(data[key])
    cache_hits = _num(data, "cache-hits", "cache_hits")
    servfail = _num(data, "servfail-responses", "servfail")
    acl_drops = _num(data, "acl-drops")
    return {
        "status": "ok",
        "endpoint": endpoint,
        "total": total,
        "blocked": blocked,
        "allowed": max(total - blocked, 0),
        "cache_hits": cache_hits,
        "servfail": servfail,
        "acl_drops": acl_drops,
        "latency_avg_us": _num(data, "latency-avg100", "latency_avg100"),
        "tcp_queries": _num(data, "tcp-queries"),
        "tls_queries": _num(data, "tls-queries"),
        "doh_queries": _num(data, "doh-queries"),
        # Untuk halaman Statistik (dnsdist web API tidak punya qtype,
        # tapi punya field ini):
        # - dyn-blocked: blokir dinamis/rate-limit (penolakan rate limit).
        # - empty-queries: query kosong (jawaban kosong).
        # - frontend-noerror/nxdomain/servfail: kode respons yang
        #   benar-benar diterima klien (Unbound tidak melaporkan
        #   servfail/nxdomain di stats ini, jadi pakai frontend dnsdist).
        "dyn_blocked": _num(data, "dyn-blocked"),
        "empty_queries": _num(data, "empty-queries"),
        "frontend_noerror": _num(data, "frontend-noerror"),
        "frontend_nxdomain": _num(data, "frontend-nxdomain"),
        "frontend_servfail": _num(data, "frontend-servfail"),
        "raw": data,
    }


# ---------------------------------------------------------------- Unbound
def unbound_stats(config):
    ctl = config.get("unbound", "control", "unbound-control")
    # PENTING: pakai "stats_noreset", BUKAN "stats". "stats" MERESET
    # counter Unbound setiap kali dibaca (terbukti 5 Des 2026: panggilan
    # ke-2 langsung sesudah panggilan ke-1 mengembalikan 0), sehingga
    # setiap endpoint dashboard (live, stats, summary) yang memanggil
    # collect_all mendapat potongan counter yang berbeda -- angka rekursi
    # dan cache_hit_ratio berfluktuasi / sering 0. "stats_noreset"
    # mengembalikan counter KUMULATIF sejak Unbound jalan (stabil dan
    # konsisten antar endpoint).
    rc, out, err = _run([ctl, "stats_noreset"], timeout=10)
    if rc != 0:
        return {"status": "unavailable", "error": (err or out or "rc=%d" % rc).strip()}
    kv = {}
    for line in out.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            kv[k.strip()] = v.strip()
    total = int(float(kv.get("total.num.queries", 0) or 0))
    cache_hits = int(float(kv.get("total.num.cachehits", 0) or 0))
    recursed = int(float(kv.get("total.num.recursereplies", 0) or 0))
    servfail = int(float(kv.get("total.num.servfail", 0) or 0))
    return {
        "status": "ok",
        "total": total,
        "cache_hits": cache_hits,
        "cache_hit_ratio": (cache_hits / total) if total else 0.0,
        "recursed": recursed,
        "servfail": servfail,
        "num_queries": total,
        "requestlist_avg": kv.get("total.requestlist.avg", ""),
        "requestlist_max": kv.get("total.requestlist.max", ""),
        "recursion_time_avg": kv.get("total.recursion.time.avg", ""),
        "raw": kv,
    }


# ---------------------------------------------------------------- BIRD
_BGP_LINE = re.compile(r"^(\S+)\s+(BGP|Static|Kernel|Device|Direct|OSPF|RIP)\s+.*$")


def bird_status(config):
    ctl = config.get("bird", "control", "birdc")
    rc, out, err = _run([ctl, "show", "protocols"], timeout=10)
    if rc != 0:
        return {"status": "unavailable",
                "error": (err or out or "rc=%d" % rc).strip()}
    sessions = []
    for line in out.splitlines():
        m = _BGP_LINE.match(line.strip())
        if not m:
            continue
        parts = line.split()
        # Format birdc: name proto table state since info
        sessions.append({
            "name": parts[0] if parts else "",
            "proto": parts[1] if len(parts) > 1 else "",
            "state": parts[3] if len(parts) > 3 else "",
            "info": " ".join(parts[5:]) if len(parts) > 5 else "",
        })
    bgp = [s for s in sessions if s["proto"] == "BGP"]
    established = any("Established" in s["state"] or "established" in s["info"].lower()
                      for s in bgp)
    routes = None
    rc2, out2, err2 = _run([ctl, "show", "route", "table", "rtbh4", "count"],
                           timeout=10)
    if rc2 == 0:
        m = re.search(r"(\d+)\s+of\s+(\d+)\s+routes", out2)
        if m:
            routes = int(m.group(1))
        else:
            m2 = re.search(r"(\d+)\s+routes?", out2)
            routes = int(m2.group(1)) if m2 else None
    # AS lokal (kartu Sesi BGP di Ringkasan membaca bird.local_as):
    # dari "Local AS:" di "birdc show protocols all". Bila gagal,
    # None (frontend tampil "—"). Shim birdc sudah mengizinkan
    # "show protocols all" (pola " show protocols " cocok).
    local_as = None
    rc3, out3, _ = _run([ctl, "show", "protocols", "all"], timeout=10)
    if rc3 == 0:
        m3 = re.search(r"Local AS:\s*(\d+)", out3)
        if m3:
            local_as = int(m3.group(1))
    return {
        "status": "ok",
        "sessions": sessions,
        "bgp": bgp,
        "bgp_established": established,
        "rtbh_routes": routes,
        "local_as": local_as,
        "rtbh_count_error": None if routes is not None else (err2 or out2 or "").strip(),
    }


# ---------------------------------------------------------------- Sistem
def system_stats():
    out = {"status": "ok"}
    try:
        with open("/proc/loadavg") as fh:
            parts = fh.read().split()
        out["load1"], out["load5"], out["load15"] = (
            float(parts[0]), float(parts[1]), float(parts[2]))
    except (OSError, ValueError, IndexError):
        out["load1"] = out["load5"] = out["load15"] = None
    try:
        mem = {}
        with open("/proc/meminfo") as fh:
            for line in fh:
                k, _, v = line.partition(":")
                mem[k.strip()] = int(v.split()[0]) * 1024  # kB -> byte
        total = mem.get("MemTotal", 0)
        avail = mem.get("MemAvailable", mem.get("MemFree", 0))
        out["mem_total"] = total
        out["mem_used"] = total - avail if total else 0
        out["mem_used_pct"] = round(100.0 * (total - avail) / total, 1) if total else 0.0
    except (OSError, ValueError):
        out["mem_total"] = out["mem_used"] = None
        out["mem_used_pct"] = None
    try:
        with open("/proc/uptime") as fh:
            out["uptime_seconds"] = int(float(fh.read().split()[0]))
    except (OSError, ValueError, IndexError):
        out["uptime_seconds"] = None
    try:
        usage = shutil.disk_usage("/")
        out["disk_total"] = usage.total
        out["disk_used"] = usage.used
        out["disk_free"] = usage.free
        out["disk_used_pct"] = round(100.0 * usage.used / usage.total, 1) if usage.total else 0.0
    except OSError:
        out["disk_total"] = out["disk_used"] = out["disk_free"] = None
        out["disk_used_pct"] = None
    return out


def service_status(name):
    """Status systemd satu service; bila systemctl tidak ada -> unavailable."""
    # JANGAN pakai "systemctl" polos: PATH proses dashboard menaruh
    # /opt/cegatan/bin di depan, dan shim di sana HANYA mengizinkan
    # "reload dnsdist" -- "is-active" ditolak (stdout kosong, rc=1)
    # sehingga status jadi "" dan frontend menampilkan "Tidak diketahui".
    # /usr/bin/systemctl is-active bersifat read-only dan jalan sebagai
    # user cegatan tanpa sudo (terverifikasi).
    rc, out, err = _run(["/usr/bin/systemctl", "is-active", name], timeout=5)
    if rc == -1:
        return {"name": name, "status": "unavailable", "error": err}
    state = out.strip()
    if not state:
        return {"name": name, "status": "unavailable",
                "error": (err or "systemctl tanpa output").strip()}
    # Waktu service mulai aktif (kolom "Sejak" halaman Sistem).
    since = ""
    rc2, out2, _ = _run(
        ["/usr/bin/systemctl", "show", name, "-p",
         "ActiveEnterTimestamp", "--value"], timeout=5)
    if rc2 == 0:
        since = out2.strip()
    return {"name": name, "status": "active" if state == "active" else state,
            "since": since}


# ---------------------------------------------------------------- Sync runs
def sync_runs(config, limit=20):
    """Baca laporan run JSON terbaru dari sync_runs_dir."""
    d = config.sync_runs_dir()
    runs = []
    try:
        names = sorted(os.listdir(d), reverse=True)
    except OSError:
        return runs
    for name in names:
        if not name.endswith(".json"):
            continue
        path = os.path.join(d, name)
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                data.setdefault("file", name)
                runs.append(data)
        except (OSError, json.JSONDecodeError):
            runs.append({"file": name, "status": "unreadable"})
        if len(runs) >= limit:
            break
    return runs


# ---------------------------------------------------------------- Agregat
def collect_all(config, conn=None):
    """Kumpulkan semua statistik sekaligus (untuk /summary dan /live)."""
    return {
        "ts": now_iso(),
        "dnsdist": dnsdist_stats(config),
        "unbound": unbound_stats(config),
        "bird": bird_status(config),
        "system": system_stats(),
        "services": {
            "dnsdist": service_status("dnsdist"),
            "unbound": service_status("unbound"),
            "bird": service_status("bird"),
            # Dashboard sendiri: collect_all jalan DI proses dashboard,
            # jadi bila fungsi ini terpanggil, dashboard sedang aktif.
            # (Dulu kunci ini tidak ada -> frontend menampilkan
            # "Tidak diketahui" untuk Dashboard.)
            "dashboard": service_status("cegatan-dashboard"),
        },
        "sync_runs": sync_runs(config, limit=5),
    }


def store_minute_aggregate(conn, snapshot):
    """Simpan snapshot counter per menit ke stats_minute (upsert)."""
    minute = now_wib().strftime("%Y-%m-%dT%H:%M")
    dns = snapshot.get("dnsdist") or {}
    unb = snapshot.get("unbound") or {}
    total = int(dns.get("total", 0) or 0) or int(unb.get("total", 0) or 0)
    blocked = int(dns.get("blocked", 0) or 0)
    allowed = int(dns.get("allowed", 0) or 0)
    cache_hits = int(unb.get("cache_hits", 0) or 0) or int(dns.get("cache_hits", 0) or 0)
    recursed = int(unb.get("recursed", 0) or 0)
    servfail = int(unb.get("servfail", 0) or 0) or int(dns.get("servfail", 0) or 0)
    conn.execute(
        "INSERT INTO stats_minute (ts, total, blocked, allowed, cache_hits,"
        " recursed, servfail) VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(ts) DO UPDATE SET total=excluded.total,"
        " blocked=excluded.blocked, allowed=excluded.allowed,"
        " cache_hits=excluded.cache_hits, recursed=excluded.recursed,"
        " servfail=excluded.servfail",
        (minute, total, blocked, allowed, cache_hits, recursed, servfail),
    )
    conn.commit()
    return minute


def store_qps_history(conn, qps, blocked_qps):
    """Simpan QPS per menit (terkompresi) ke qps_history + prune >7 hari.

    Bentuk mampat: 1 baris/menit, hanya (ts, qps, blocked_qps) -- jauh
    lebih kecil dari stats_minute (7 kolom counter kumulatif) dan
    langsung memberi laju tanpa hitung delta. Nilai qps yang disimpan
    adalah angka final yang ditampilkan dashboard (dnstap bila segar,
    fallback stats_minute bila tidak).

    Prune hanya jalan saat menit BARU (bukan tiap panggil) supaya tidak
    membebani tiap refresh Live Monitor (5 detik): cek apakah baris
    menit ini sudah ada sebelum upsert. Tabel dibuat bila belum ada
    (CREATE TABLE IF NOT EXISTS) supaya jalan di DB lama tanpa migrasi
    manual -- schema.sql juga mendefinisikannya untuk instalasi baru."""
    minute = now_wib().strftime("%Y-%m-%dT%H:%M")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS qps_history ("
        " ts TEXT NOT NULL PRIMARY KEY,"
        " qps REAL NOT NULL DEFAULT 0,"
        " blocked_qps REAL NOT NULL DEFAULT 0)"
    )
    exists = conn.execute(
        "SELECT 1 FROM qps_history WHERE ts = ?", (minute,)
    ).fetchone()
    conn.execute(
        "INSERT INTO qps_history (ts, qps, blocked_qps) VALUES (?, ?, ?)"
        " ON CONFLICT(ts) DO UPDATE SET qps=excluded.qps,"
        " blocked_qps=excluded.blocked_qps",
        (minute, float(qps or 0.0), float(blocked_qps or 0.0)),
    )
    if not exists:
        prune_old_stats(conn)
    conn.commit()
    return minute


def prune_old_stats(conn, days=QPS_RETENTION_DAYS):
    """Hapus baris lebih tua dari `days` hari dari qps_history +
    stats_minute (retensi seminggu). ts adalah PRIMARY KEY (terindeks),
    jadi DELETE range ini murah. Gagal di satu tabel (mis. tabel belum
    ada) tidak menggagalkan tabel lain."""
    cutoff = (now_wib() - timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M")
    for table in ("qps_history", "stats_minute"):
        try:
            conn.execute(
                "DELETE FROM %s WHERE ts < ?" % table, (cutoff,))
        except Exception:
            pass
    conn.commit()
    return cutoff


def qps_range_history(conn, range_key):
    """Riwayat QPS teragregasi (mampat) untuk rentang waktu.

    range_key: 'today' (Hari ini), '48h' (48 jam), '7d' (7 hari).
    Data per menit di qps_history diagregasi (dirata-rata) ke bucket
    yang lebih besar supaya grafik tetap ringan -- ini bentuk
    "mampat"-nya: makin panjang rentang, makin besar bucket, makin
    sedikit titik. Bucket: today=5 mnt, 48h=15 mnt, 7d=60 mnt.

    Mengembalikan dict: points (list bucket {ts, masuk, terus, blokir}),
    kini/rata/puncak (total QPS masuk + terblokir), range,
    bucket_minutes, count. Ringkasan dihitung dari data mentah per menit
    (bukan dari bucket) supaya puncak tidak hilang karena perataan."""
    now = now_wib()
    if range_key == "48h":
        start = now - timedelta(hours=48)
        bucket = 15
    elif range_key == "7d":
        start = now - timedelta(days=7)
        bucket = 60
    else:
        range_key = "today"
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        bucket = 5
    start_str = start.strftime("%Y-%m-%dT%H:%M")
    try:
        rows = conn.execute(
            "SELECT ts, qps, blocked_qps FROM qps_history"
            " WHERE ts >= ? ORDER BY ts",
            (start_str,),
        ).fetchall()
    except Exception:
        rows = []
    buckets = {}
    for r in rows:
        try:
            t = datetime.strptime(r["ts"], "%Y-%m-%dT%H:%M")
        except (ValueError, TypeError):
            continue
        floored = t.replace(minute=(t.minute // bucket) * bucket,
                            second=0, microsecond=0)
        key = floored.strftime("%Y-%m-%dT%H:%M")
        b = buckets.get(key)
        if b is None:
            b = buckets[key] = {"qps_sum": 0.0, "blocked_sum": 0.0, "n": 0}
        b["qps_sum"] += float(r["qps"] or 0.0)
        b["blocked_sum"] += float(r["blocked_qps"] or 0.0)
        b["n"] += 1
    points = []
    for key in sorted(buckets):
        b = buckets[key]
        masuk = b["qps_sum"] / b["n"]
        blokir = b["blocked_sum"] / b["n"]
        points.append({
            "ts": key,
            "masuk": round(masuk, 2),
            "terus": round(max(masuk - blokir, 0.0), 2),
            "blokir": round(blokir, 2),
        })
    if rows:
        qps_vals = [float(r["qps"] or 0.0) for r in rows]
        blk_vals = [float(r["blocked_qps"] or 0.0) for r in rows]
        kini, kini_blk = qps_vals[-1], blk_vals[-1]
        rata = sum(qps_vals) / len(qps_vals)
        rata_blk = sum(blk_vals) / len(blk_vals)
        puncak, puncak_blk = max(qps_vals), max(blk_vals)
    else:
        kini = kini_blk = rata = rata_blk = puncak = puncak_blk = 0.0
    return {
        "range": range_key,
        "bucket_minutes": bucket,
        "points": points,
        "count": len(points),
        "kini": round(kini, 2),
        "rata": round(rata, 2),
        "puncak": round(puncak, 2),
        "kini_blokir": round(kini_blk, 2),
        "rata_blokir": round(rata_blk, 2),
        "puncak_blokir": round(puncak_blk, 2),
    }


def minute_history(conn, minutes=60):
    """Riwayat agregat per menit terakhir (untuk grafik QPS)."""
    rows = conn.execute(
        "SELECT ts, total, blocked, allowed, cache_hits, recursed, servfail"
        " FROM stats_minute ORDER BY ts DESC LIMIT ?",
        (int(minutes),),
    ).fetchall()
    return [dict(r) for r in reversed(rows)]


def qps_from_history(history):
    """Hitung QPS dari dua snapshot terakhir (delta counter / delta detik).

    Counter dnsdist me-reset ke 0 tiap restart daemon -- bila snapshot
    terbaru LEBIH KECIL dari sebelumnya (delta negatif), itu reset, bukan
    trafik negatif: pakai nilai terbaru sebagai delta (bukan negatif).
    Bila riwayat kurang dari 2 baris, QPS 0 (belum cukup data)."""
    if len(history) < 2:
        return {"qps": 0.0, "blocked_qps": 0.0}
    a, b = history[-2], history[-1]
    try:
        ta = time.mktime(time.strptime(a["ts"], "%Y-%m-%dT%H:%M"))
        tb = time.mktime(time.strptime(b["ts"], "%Y-%m-%dT%H:%M"))
    except ValueError:
        return {"qps": 0.0, "blocked_qps": 0.0}
    dt = max(tb - ta, 1)
    d_total = b["total"] - a["total"]
    d_blocked = b["blocked"] - a["blocked"]
    # Counter reset (restart dnsdist): delta negatif -> pakai total
    # terbaru sebagai perkiraan trafik sejak restart (bukan negatif).
    if d_total < 0:
        d_total = b["total"]
    if d_blocked < 0:
        d_blocked = b["blocked"]
    return {
        "qps": round(d_total / dt, 2),
        "blocked_qps": round(d_blocked / dt, 2),
    }
