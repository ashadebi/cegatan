"""Endpoint Prometheus /metrics untuk dashboard Cegatan.

Hanya agregat; label HANYA dimensi kecil dan stabil (komponen, protokol,
tipe query, kode respons, sumber). Nama domain dan IP klien TIDAK PERNAH
menjadi label — keduanya kardinalitas tak terbatas.

Akses dibatasi allowlist jaringan manajemen dari config [metrics]
allowlist (CIDR, dipisah koma). Di luar allowlist -> 403.
"""

import ipaddress

from . import collectors


def ip_allowed(remote_ip, allowlist_csv):
    """Cek apakah remote_ip masuk salah satu CIDR di allowlist."""
    if not remote_ip:
        return False
    try:
        ip = ipaddress.ip_address(remote_ip)
    except ValueError:
        return False
    for entry in (allowlist_csv or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if ip.version == net.version and ip in net:
            return True
    return False


def _esc(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def render_metrics(config, conn):
    """Bangun teks Prometheus. Kembalikan (body, http_status)."""
    snap = collectors.collect_all(config, conn)
    dns = snap["dnsdist"] if snap["dnsdist"].get("status") == "ok" else {}
    unb = snap["unbound"] if snap["unbound"].get("status") == "ok" else {}
    bird = snap["bird"] if snap["bird"].get("status") == "ok" else {}
    sysinfo = snap["system"]

    total = int(dns.get("total", 0) or 0)
    blocked = int(dns.get("blocked", 0) or 0)
    allowed = int(dns.get("allowed", 0) or 0)
    cache_hits = int(unb.get("cache_hits", 0) or 0)
    recursed = int(unb.get("recursed", 0) or 0)
    servfail = int(unb.get("servfail", 0) or 0)

    # Umur data sync terakhir (detik sejak finished_at) + jumlah entri CDB.
    sync_age = -1
    runs = snap["sync_runs"]
    if runs:
        try:
            from datetime import datetime
            from .auth import WIB
            finished = runs[0].get("finished_at") or runs[0].get("started_at")
            if finished:
                dt = datetime.fromisoformat(str(finished))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=WIB)
                from .auth import now_wib
                sync_age = max(int((now_wib() - dt).total_seconds()), 0)
        except (ValueError, TypeError):
            sync_age = -1

    cdb_count = _cdb_count(config.get("paths", "cdb_main", ""))
    rtbh_routes = bird.get("rtbh_routes")
    if rtbh_routes is None:
        rtbh_routes = -1

    lines = []
    def gauge(name, help_text, value, labels=None):
        lines.append("# HELP %s %s" % (name, help_text))
        lines.append("# TYPE %s gauge" % name)
        if labels:
            lab = ",".join('%s="%s"' % (k, _esc(v)) for k, v in labels.items())
            lines.append("%s{%s} %s" % (name, lab, value))
        else:
            lines.append("%s %s" % (name, value))

    def counter(name, help_text, value, labels=None):
        lines.append("# HELP %s %s" % (name, help_text))
        lines.append("# TYPE %s counter" % name)
        if labels:
            lab = ",".join('%s="%s"' % (k, _esc(v)) for k, v in labels.items())
            lines.append("%s{%s} %s" % (name, lab, value))
        else:
            lines.append("%s %s" % (name, value))

    counter("cegatan_dns_queries_total", "Total query DNS masuk (dnsdist).",
            total, {"component": "dnsdist"})
    counter("cegatan_dns_blocked_total", "Query terblokir blacklist/ACL.",
            blocked, {"component": "dnsdist"})
    counter("cegatan_dns_allowed_total", "Query diteruskan ke Unbound.",
            allowed, {"component": "dnsdist"})
    counter("cegatan_dns_cache_hits_total", "Jawaban dari cache Unbound.",
            cache_hits, {"component": "unbound"})
    counter("cegatan_dns_recursed_total", "Query rekursif Unbound.",
            recursed, {"component": "unbound"})
    counter("cegatan_dns_servfail_total", "Jawaban SERVFAIL.",
            servfail, {"component": "unbound"})
    gauge("cegatan_dnsdist_up", "1 bila statistik dnsdist bisa dibaca.",
          1 if dns else 0, {"component": "dnsdist"})
    gauge("cegatan_unbound_up", "1 bila statistik Unbound bisa dibaca.",
          1 if unb else 0, {"component": "unbound"})
    gauge("cegatan_bird_up", "1 bila BIRD bisa dibaca.",
          1 if bird else 0, {"component": "bird"})
    gauge("cegatan_bgp_established", "1 bila ada sesi BGP established.",
          1 if bird.get("bgp_established") else 0, {"component": "bird"})
    gauge("cegatan_rtbh_routes", "Jumlah route RTBH terpasang di tabel rtbh4.",
          rtbh_routes, {"component": "bird"})
    gauge("cegatan_cdb_entries", "Jumlah record CDB blacklist utama (-1 bila tak terbaca).",
          cdb_count, {"source": "kominfo"})
    gauge("cegatan_sync_age_seconds", "Umur data sync terakhir dalam detik (-1 bila tak ada).",
          sync_age, {"source": "kominfo"})
    if sysinfo.get("load1") is not None:
        gauge("cegatan_system_load1", "Load rata-rata 1 menit.", sysinfo["load1"])
    if sysinfo.get("mem_used_pct") is not None:
        gauge("cegatan_system_mem_used_pct", "Memori terpakai persen.",
              sysinfo["mem_used_pct"])
    if sysinfo.get("disk_used_pct") is not None:
        gauge("cegatan_system_disk_used_pct", "Disk root terpakai persen.",
              sysinfo["disk_used_pct"])
    return "\n".join(lines) + "\n", 200


def _cdb_count(path):
    """Jumlah record CDB via `cdb -l` (hitung baris). -1 bila tak terbaca."""
    if not path:
        return -1
    import os
    import subprocess
    # Sidecar .count (ditulis script sync) lebih murah bila ada.
    count_file = path + ".count"
    try:
        with open(count_file, encoding="utf-8") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        pass
    try:
        p = subprocess.run(["cdb", "-l", path], capture_output=True,
                           text=True, timeout=30)
        if p.returncode != 0:
            return -1
        return sum(1 for _ in p.stdout.splitlines())
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return -1


def scrape_config_example(config):
    """Contoh potongan scrape config Prometheus (untuk menu Metrik)."""
    host = config.get("server", "listen", "127.0.0.1")
    port = config.getint("server", "port", 8080)
    return (
        "scrape_configs:\n"
        "  - job_name: cegatan-dashboard\n"
        "    static_configs:\n"
        "      - targets: [\"%s:%d\"]\n"
        "    metrics_path: /metrics\n"
        "    # Hanya dari jaringan manajemen (allowlist di cegatan.conf).\n"
        % (host, port)
    )
