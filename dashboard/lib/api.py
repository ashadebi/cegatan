"""Endpoint JSON /api/v1/ dashboard Cegatan.

Semua endpoint butuh login kecuali POST /auth/login. Aksi tulis butuh
peran operator/admin; manajemen pengguna + rollback butuh admin.
Semua respons: {"ok": true/false, "data": ..., "error": ...}.

File yang ditulis dashboard (atomik: temp + os.replace, mode 644):
- /etc/dnsdist/acl.conf            -> addACL("cidr") per baris
- /etc/dnsdist/whitelist.lua       -> newSuffixMatchNode + :add("domain")
- /etc/bird/rtbh-sources/custom.conf -> route ... via 192.0.2.1 { bgp_community.add((AS, VAL)); }
- /etc/cegatan/custom-sources.json -> daftar sumber blacklist custom

Reload/apply: helper di /opt/cegatan/scripts/ bila ada
(reload-dnsdist, rtbh-merge, sync-custom); bila belum ada, fallback
`systemctl restart dnsdist` / `birdc configure` (restart, BUKAN reload:
SIGHUP membunuh dnsdist 1.7.3 --supervised). Lihat API.md.
"""

import configparser
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime, timedelta, timezone

from . import auth, collectors
from .audit import read_audit, write_audit
from .db import row_to_dict

SINKHOLE_DOMAIN = "lamanlabuh.aduankonten.id"
RTBH_NEXTHOP = "192.0.2.1"
DEFAULT_COMMUNITY = "65001:666"

# Blokir kustom cepat (Fitur 5): 1 domain/baris di
# /var/lib/dnsdist/custom-block.txt, dibaca dnsdist.conf sebagai
# SuffixMatchNode SETELAH whitelist dan SEBELUM lookup CDB.
CUSTOM_BLOCK_DEFAULT = "/var/lib/dnsdist/custom-block.txt"
# Token peer (Fitur 1): /etc/cegatan/peer-token (mode 640 root:cegatan —
# HARUS bisa dibaca user cegatan yang menjalankan dashboard; 600
# root-only membuat endpoint peer-status tidak bisa membaca tokennya).
PEER_TOKEN_DEFAULT = "/etc/cegatan/peer-token"
# Daftar peer (Fitur 1, hanya dipakai mesin utama): /etc/cegatan/peers.conf
# (mode 640 root:cegatan — berisi token peer mesin lain).
PEERS_CONF_DEFAULT = "/etc/cegatan/peers.conf"
# Bot Telegram pusat Jivana: token baca status (X-Bot-Token) + config
# API internal bot pusat untuk menu Approval Bot (url + token internal).
BOT_TOKEN_DEFAULT = "/etc/cegatan/bot-token"
BOT_CENTRAL_DEFAULT = "/etc/cegatan/bot-central.conf"
# Cache poll peer (Fitur 1): hasil /api/v1/peers di-cache 60 detik supaya
# tiap buka halaman "Semua Mesin" tidak memanggil peer via HTTP lagi.
PEERS_CACHE_TTL = 60
_PEERS_CACHE = {"ts": 0.0, "data": None}
# Interface bot Telegram (dashboard): telegram.conf berisi bot_token +
# chat_id + serial_stale_hours + on/off per jenis alert. File HARUS bisa
# dibaca user cegatan (mode 640 root:cegatan, seperti peer-token);
# 600 root-only membuat dashboard tidak bisa membaca/menulisnya.
TELEGRAM_CONF_DEFAULT = "/etc/cegatan/telegram.conf"
ALERTS_STATE_DEFAULT = "/var/lib/cegatan/alerts-state.json"
ALERT_CHECK_SCRIPT_DEFAULT = "/opt/cegatan/scripts/alert-check.py"
# Jenis alert (kunci masalah -> kategori): sync_failed/sync_not_running
# -> sync; serial_stale -> serial; dnstap_* -> dnstap; service_* ->
# services; peer_* -> peers. Kunci alert_<kategori> di telegram.conf.
TELEGRAM_ALERT_CATEGORIES = ("sync", "serial", "dnstap", "services", "peers")
TELEGRAM_ALERT_LABELS = {
    "sync": "Sync gagal / tidak jalan",
    "serial": "Serial tidak maju",
    "dnstap": "Log per query (dnstap) putus",
    "services": "Service down",
    "peers": "Peer bermasalah",
}

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_COMMUNITY_RE = re.compile(r"^(\d+):(\d+)$")


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


# ---------------------------------------------------------------- validasi
def validate_cidr(value):
    """Terima CIDR atau IP polos (IP polos -> /32 atau /128)."""
    value = (value or "").strip()
    try:
        if "/" in value:
            return str(ipaddress.ip_network(value, strict=False))
        ip = ipaddress.ip_address(value)
        return str(ipaddress.ip_network(
            "%s/%d" % (value, 32 if ip.version == 4 else 128), strict=False))
    except ValueError:
        raise ApiError(400, "CIDR/IP tidak valid: %r" % value)


def validate_domain(value):
    """Normalisasi domain: lowercase, buang titik akhir, IDN -> punycode."""
    value = (value or "").strip().lower().rstrip(".")
    if not value:
        raise ApiError(400, "domain kosong")
    try:
        value = value.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise ApiError(400, "domain tidak valid: %r" % value)
    if not _DOMAIN_RE.match(value):
        raise ApiError(400, "domain tidak valid: %r" % value)
    return value


def validate_prefix(value):
    """Prefix RTBH: CIDR atau IP polos (otomatis /32 / /128)."""
    return validate_cidr(value)


def validate_community(value):
    """Format 'AS:VALUE', AS 0..4294967295, VALUE 0..65535."""
    value = (value or "").strip()
    m = _COMMUNITY_RE.match(value)
    if not m:
        raise ApiError(400, "community harus format AS:VALUE, mis. 65001:666")
    asn, val = int(m.group(1)), int(m.group(2))
    if asn > 4294967295 or val > 65535:
        raise ApiError(400, "community di luar rentang: %r" % value)
    return "%d:%d" % (asn, val)


def community_to_bird(value):
    asn, val = value.split(":")
    return "(%s, %s)" % (asn, val)


def parse_iso_date(value, field):
    """Terima 'YYYY-MM-DD' atau ISO datetime; kembalikan ISO atau None."""
    if value in (None, ""):
        return None
    value = str(value).strip()
    try:
        if "T" in value:
            return datetime.fromisoformat(value).isoformat(timespec="seconds")
        return datetime.strptime(value, "%Y-%m-%d").isoformat(timespec="seconds")
    except ValueError:
        raise ApiError(400, "%s harus tanggal ISO (YYYY-MM-DD): %r" % (field, value))


def sanitize_comment(value, max_len=200):
    """Satu helper untuk semua field yang masuk ke komentar file
    konfigurasi (Lua/BIRD) — M5/H1: buang \\n/\\r (pemisah baris =
    injeksi baris baru), batasi panjang. Dipakai di _write_acl_file,
    _write_whitelist_file, _write_rtbh_custom_file."""
    s = (value or "").replace("\r", " ").replace("\n", " ")
    if len(s) > max_len:
        s = s[:max_len]
    return s


# Karakter yang diizinkan untuk group/note ACL (H1): tanpa newline,
# tanpa karakter yang bisa menutup string/komentar Lua.
_ACL_TEXT_RE = re.compile(r"^[A-Za-z0-9 _\-/.:]+$")
_ACL_GROUP_MAX = 64
_ACL_NOTE_MAX = 200


def _validate_acl_text(value, field, max_len):
    """Validasi ketat teks ACL: panjang + whitelist karakter (H1)."""
    v = (value or "").strip()
    if len(v) > max_len:
        raise ApiError(400, "%s maks %d karakter" % (field, max_len))
    if v and not _ACL_TEXT_RE.match(v):
        raise ApiError(
            400, "%s hanya boleh huruf, angka, spasi dan _ - / . :" % field)
    return v


def validate_source_url(url):
    """Validasi URL sumber blacklist custom (H3): skema http/https saja,
    panjang maks 2048, port hanya 80/443 (atau default), tanpa kredensial
    di URL, dan host TIDAK boleh resolve ke IP privat/loopback/link-local/
    reserved/multicast/unspecified (anti-SSRF ke layanan internal).

    Catatan: resolve dilakukan saat validasi; serangan DNS-rebinding
    (IP berubah setelah validasi) masih mungkin — pertahanan lapis kedua
    ada di curl sync-custom-blacklist.sh (--proto/--max-redirs)."""
    url = (url or "").strip()
    if not url:
        raise ApiError(400, "url wajib diisi")
    if len(url) > 2048:
        raise ApiError(400, "url maks 2048 karakter")
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        raise ApiError(400, "url tidak valid")
    if parsed.scheme not in ("http", "https"):
        raise ApiError(400, "url harus http(s)://")
    if parsed.username or parsed.password:
        raise ApiError(400, "url tidak boleh mengandung kredensial")
    host = parsed.hostname
    if not host:
        raise ApiError(400, "url harus memakai host")
    try:
        port = parsed.port
    except ValueError:
        raise ApiError(400, "port url tidak valid")
    if port is not None and port not in (80, 443):
        raise ApiError(400, "port url hanya boleh 80/443")
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        raise ApiError(400, "host url tidak bisa di-resolve: %s" % host)
    if not infos:
        raise ApiError(400, "host url tidak bisa di-resolve: %s" % host)
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            raise ApiError(400, "host url resolve ke alamat tidak valid")
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise ApiError(
                400, "host url mengarah ke alamat privat/internal: %s" % host)
    return url


def _log_internal(ref, exc):
    """Tulis detail exception lengkap hanya ke stderr/log server (L1)."""
    try:
        sys.stderr.write(
            "ERROR ref=%s\n%s" % (ref, traceback.format_exc()))
        sys.stderr.flush()
    except Exception:
        pass


# ---------------------------------------------------------------- util file
def atomic_write(path, content, mode=0o644):
    """Tulis atomik (temp di direktori sama + os.replace).
    mode: mode file hasil (default 644; penelepon yang menulis file
    sensitif WAJIB mengisi mode eksplisit, mis. 0o640)."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".cegatan-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return -1, "", "perintah tidak ditemukan: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return -1, "", "timeout %ds" % timeout
    except OSError as exc:
        return -1, "", str(exc)


def reload_dnsdist(config):
    """Reload dnsdist: helper script bila ada, else systemctl restart.
    CATATAN (dibuktikan 5 Des 2026): `systemctl reload dnsdist`
    (SIGHUP) MEMBUNUH dnsdist 1.7.3 --supervised ("killed, signal=HUP"),
    jadi reload dilakukan sebagai restart singkat (~2 dtk). Helper
    scripts/reload-dnsdist melakukan hal yang sama; fallback di sini
    hanya bila helper belum ter-deploy."""
    scripts = config.get("paths", "scripts_dir", "/opt/cegatan/scripts")
    helper = os.path.join(scripts, "reload-dnsdist")
    if os.path.isfile(helper) and os.access(helper, os.X_OK):
        rc, out, err = _run([helper], timeout=60)
        return rc == 0, ("helper reload-dnsdist: " + (out or err or "").strip())
    rc, out, err = _run(["systemctl", "restart", "dnsdist"], timeout=60)
    if rc == -1:
        return False, "systemctl tidak tersedia: %s" % err
    return rc == 0, ("systemctl restart dnsdist rc=%d %s" % (rc, (out + err).strip()))


def rtbh_apply(config):
    """Terapkan RTBH custom: helper rtbh-merge bila ada (bangun gabungan +
    birdc configure), else birdc configure langsung + peringatan."""
    scripts = config.get("paths", "scripts_dir", "/opt/cegatan/scripts")
    helper = os.path.join(scripts, "rtbh-merge")
    if os.path.isfile(helper) and os.access(helper, os.X_OK):
        rc, out, err = _run([helper], timeout=60)
        return rc == 0, ("helper rtbh-merge: " + (out or err or "").strip())
    rc, out, err = _run(["birdc", "configure"], timeout=30)
    detail = ("helper rtbh-merge BELUM tersedia; birdc configure rc=%d %s"
              % (rc, (out + err).strip()))
    return rc == 0, detail


# -------------------------------------------------------------- sinkhole
# Halaman Labuh (sinkhole) untuk domain terblokir — diubah dari dashboard
# (menu Pengaturan; hanya admin).
#
# Sumber kebenaran TUNGGAL: bagian [sinkhole] di cegatan.conf
# (target, mode, updated_at, updated_by). File turunan
# /etc/dnsdist/sinkhole-target (satu baris "cname <domain>" / "ip <ipv4>")
# ditulis dashboard dari nilai config itu dan dibaca dnsdist.conf saat
# load/reload. Config dibaca FRESH dari disk di sini (bukan dari objek
# Config yang dimuat sekali saat startup) agar perubahan yang baru
# disimpan langsung terlihat tanpa restart dashboard.
def _sinkhole_file_path(config):
    return config.get("sinkhole", "file", "/etc/dnsdist/sinkhole-target")


def _validate_sinkhole_value(mode, target):
    """Validasi sepasang mode+target; kembalikan (mode, target) yang
    sudah dinormalisasi, atau None bila tidak valid."""
    mode = (mode or "").strip().lower()
    target = (target or "").strip()
    if mode == "ip":
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            return None
        if ip.version != 4:
            return None
        return ("ip", str(ip))
    if mode == "cname":
        try:
            return ("cname", validate_domain(target))
        except ApiError:
            return None
    return None


def _read_sinkhole_config(config):
    """Baca [sinkhole] dari file config di disk (fresh parse).
    Nilai tidak valid / tidak ada -> fallback default aman
    (cname lamanlabuh.aduankonten.id)."""
    target = config.get("sinkhole", "target", SINKHOLE_DOMAIN)
    mode = config.get("sinkhole", "mode", "cname")
    updated_at = config.get("sinkhole", "updated_at", "")
    updated_by = config.get("sinkhole", "updated_by", "")
    try:
        if os.path.exists(config.path):
            parser = configparser.ConfigParser()
            parser.read(config.path)
            if parser.has_section("sinkhole"):
                target = parser.get("sinkhole", "target",
                                    fallback=target) or target
                mode = parser.get("sinkhole", "mode",
                                  fallback=mode) or mode
                updated_at = parser.get("sinkhole", "updated_at",
                                        fallback=updated_at) or ""
                updated_by = parser.get("sinkhole", "updated_by",
                                        fallback=updated_by) or ""
    except (configparser.Error, OSError):
        pass
    valid = _validate_sinkhole_value(mode, target)
    if valid is None:
        return {"mode": "cname", "target": SINKHOLE_DOMAIN,
                "updated_at": updated_at, "updated_by": updated_by,
                "invalid_stored": True}
    mode, target = valid
    return {"mode": mode, "target": target,
            "updated_at": updated_at, "updated_by": updated_by,
            "invalid_stored": False}


def _read_sinkhole_file(config):
    """Baca file turunan sinkhole-target; kembalikan (mode, target)
    atau None bila file tidak ada / tidak bisa diparse."""
    try:
        with open(_sinkhole_file_path(config),
                   encoding="utf-8") as fh:
            line = (fh.readline() or "").strip()
    except OSError:
        return None
    parts = line.split()
    if len(parts) != 2:
        return None
    return _validate_sinkhole_value(parts[0], parts[1])


def _write_sinkhole_file(config, mode, target):
    """Tulis ulang file turunan dari nilai config (atomik, mode 644 —
    harus bisa dibaca user _dnsdist saat dnsdist load/reload)."""
    atomic_write(_sinkhole_file_path(config), "%s %s\n" % (mode, target),
                 mode=0o644)


def _update_config_values(path, section, values):
    """Edit baris kunci di file INI tanpa merusak komentar/bagian lain.
    Hanya menyentuh kunci yang diminta di dalam section yang diminta;
    kunci yang belum ada ditambahkan di akhir section, section yang
    belum ada ditambahkan di akhir file. Hasil divalidasi dengan
    configparser sebelum ditulis; mode file dipertahankan (cegatan.conf
    660 root:cegatan — berisi secret, jangan jadi 644)."""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError as exc:
        raise ApiError(500, "tidak bisa membaca %s: %s" % (path, exc))
    try:
        mode_file = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        mode_file = 0o660
    pending = dict(values)
    out = []
    in_section = False
    section_seen = False
    section_closed = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_section and pending:
                for key in list(pending):
                    out.append("%s = %s\n" % (key, pending.pop(key)))
                section_closed = True
            in_section = (stripped == "[%s]" % section)
            if in_section:
                section_seen = True
            out.append(line)
            continue
        if in_section and not section_closed:
            m = re.match(r"^([A-Za-z0-9_]+)\s*=", line)
            if m and m.group(1) in pending:
                key = m.group(1)
                out.append("%s = %s\n" % (key, pending.pop(key)))
                continue
        out.append(line)
    if not section_seen:
        out.append("\n[%s]\n" % section)
        for key in list(pending):
            out.append("%s = %s\n" % (key, pending.pop(key)))
    elif pending:
        for key in list(pending):
            out.append("%s = %s\n" % (key, pending.pop(key)))
    text = "".join(out)
    # Validasi: hasil harus bisa diparse dan nilai harus terbaca kembali.
    parser = configparser.ConfigParser()
    try:
        parser.read_string(text)
        for key, want in values.items():
            if parser.get(section, key, fallback=None) != want:
                raise ApiError(500, "validasi config gagal untuk %s.%s"
                               % (section, key))
    except configparser.Error as exc:
        raise ApiError(500, "hasil edit config tidak valid: %s" % exc)
    atomic_write(path, text, mode=mode_file)


def _dig_has_answer(out):
    """True bila output dig punya ANSWER SECTION berisi minimal satu
    baris jawaban (bukan hanya header)."""
    in_answer = False
    for line in (out or "").splitlines():
        if line.startswith(";; ANSWER SECTION:"):
            in_answer = True
            continue
        if line.startswith(";;") and in_answer:
            in_answer = False
        if in_answer and line.strip():
            return True
    return False


def _verify_sinkhole(config, mode, target, retries=1):
    """Verifikasi end-to-end: query pornhub.com (domain yang pasti ada
    di CDB) ke dnsdist dan periksa jawabannya cocok dengan target baru.
    Kembalikan (ok, detail). Satu percobaan ulang bila jawaban belum
    cocok (reload kadang butuh sepersekian detik)."""
    for attempt in range(retries + 1):
        rc, out, err = _run(
            ["dig", "@127.0.0.1", "pornhub.com", "A", "+time=5",
             "+tries=1"], timeout=8)
        answers = []
        in_answer = False
        for line in (out or "").splitlines():
            if line.startswith(";; ANSWER SECTION:"):
                in_answer = True
                continue
            if line.startswith(";;") and in_answer:
                in_answer = False
            if in_answer and line.strip():
                answers.append(line.strip())
        joined = " ".join(answers)
        if mode == "cname":
            ok = any(target in a and "CNAME" in a for a in answers)
            want = "CNAME %s" % target
        else:
            ok = any((" IN A %s" % target) in (" " + a) for a in answers)
            want = "A %s" % target
        detail = ("dig pornhub.com A @127.0.0.1 -> %s"
                  % ("; ".join(answers) if answers else "(tanpa jawaban)"))
        if ok:
            return True, detail
        if attempt < retries:
            time.sleep(1)
    return False, ("jawaban belum cocok dengan target baru (%s): %s"
                   % (want, detail))


def _domain_suffixes(domain):
    """Domain + tiap suffix induknya (berhenti sebelum TLD tunggal).

    dnsdist memblokir via suffix (KeyValueLookupKeySuffix): query
    sub.pornhub.com terblokir oleh kunci pornhub.com di CDB. Jadi
    pencocokan HARUS mencoba tiap suffix, bukan hanya domain penuh."""
    labels = domain.lower().strip().rstrip(".").split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def _cdb_lookup(cdb_path, domain):
    """cdb -q per suffix: 0 = ketemu, 100 = tidak ada, lain = error.

    Mengembalikan (True/False/None, err). True bila domain ATAU salah
    satu suffix induknya ada di CDB."""
    for cand in _domain_suffixes(domain):
        rc, out, err = _run(["cdb", "-q", cdb_path, cand], timeout=15)
        if rc == 0:
            return True, None
        if rc == -1:
            return None, "cdb tidak tersedia: %s" % err
        if rc != 100:
            return None, "cdb -q rc=%d %s" % (rc, err.strip())
    return False, None


def _cdb_count(cdb_path):
    """Jumlah record CDB: sidecar .count dulu, lalu `cdb -l`."""
    if not cdb_path:
        return None
    try:
        with open(cdb_path + ".count", encoding="utf-8") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        pass
    rc, out, err = _run(["cdb", "-l", cdb_path], timeout=60)
    if rc != 0:
        return None
    return sum(1 for _ in out.splitlines())


def _file_info(path):
    try:
        st = os.stat(path)
        return {"path": path, "exists": True, "size": st.st_size,
                "mtime": datetime.fromtimestamp(
                    st.st_mtime, tz=auth.WIB).isoformat(timespec="seconds")}
    except OSError:
        return {"path": path, "exists": False, "size": None, "mtime": None}


SYNC_STATUS_FIELDS = ("source", "zone", "serial", "serial_checked_at",
                      "last_sync_at", "last_sync_status", "last_error",
                      "records", "cdb_sha256", "cdb_bytes",
                      "slave_reachable", "slave_host")


DNSTAP_AGGREGATE_FIELDS = ("ok", "updated_at", "window_minutes",
                            "total_queries", "blocked_queries",
                            "qps", "blocked_qps", "qtypes",
                            "top_blocked_domains", "top_clients",
                            "top_domains", "last_blocked")


def read_dnstap_aggregates(config):
    """Baca agregat log per query dari aggregates.json yang ditulis
    cegatan-dnstap-collector (default /var/lib/cegatan/dnstap/aggregates.json).

    Kembalikan dict dengan available=True + field agregat bila file ada,
    valid, dan segar (updated_at < 5 menit yang lalu); bila file belum ada
    atau basi, available=False + note yang menjelaskan log per query belum
    aktif. File basi diperlakukan sebagai tidak tersedia supaya dashboard
    tidak menampilkan angka usang sebagai data live."""
    path = config.get("paths", "dnstap_aggregates",
                      "/var/lib/cegatan/dnstap/aggregates.json")
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        return {"available": False,
                "note": "log per query belum diaktifkan; aktifkan "
                        "dulu di dnsdist bila daftar ini dibutuhkan"}
    except (OSError, ValueError):
        return {"available": False,
                "note": "agregat log per query tidak bisa dibaca "
                        "(periksa log server)"}
    if not isinstance(raw, dict) or raw.get("ok") is not True:
        return {"available": False,
                "note": "agregat log per query tidak bisa dibaca "
                        "(bukan objek JSON yang valid)"}
    # Kesegaran: updated_at harus < 5 menit lalu (collector menulis tiap
    # 30 detik; bila lebih tua, collector kemungkinan mati).
    fresh = False
    try:
        updated = datetime.fromisoformat(
            str(raw.get("updated_at", "")).replace("Z", "+00:00"))
        if updated.tzinfo is None:
            updated = updated.replace(tzinfo=timezone.utc)
        fresh = (datetime.now(timezone.utc) - updated).total_seconds() < 300
    except (ValueError, TypeError):
        fresh = False
    if not fresh:
        return {"available": False,
                "note": "agregat log per query basi (collector "
                        "kemungkinan tidak jalan) — periksa service "
                        "cegatan-dnstap-collector"}
    out = {"available": True}
    for key in DNSTAP_AGGREGATE_FIELDS:
        if key in raw:
            out[key] = raw[key]
    return out


def _read_daily_blocked_file(path):
    """Baca satu file hitungan harian -> ({domain: count}, date).

    Kembalikan ({}, None) bila file tidak ada / tidak valid."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return {}, None
    if not isinstance(raw, dict):
        return {}, None
    domains = raw.get("domains")
    if not isinstance(domains, dict):
        return {}, None
    out = {}
    for name, count in domains.items():
        try:
            out[str(name)] = int(count)
        except (TypeError, ValueError):
            continue
    date = raw.get("date") if isinstance(raw.get("date"), str) else None
    return out, date


def read_top_blocked(config, range_key):
    """Domain terblokir terbanyak + JUMLAH per domain (hitungan harian).

    Sumber: blocked-daily.json + arsip blocked-YYYY-MM-DD.json di
    direktori yang sama dengan dnstap_aggregates (ditulis
    cegatan-dnstap-collector tiap 30 detik; arsip 7 hari terakhir).
    today = hari ini saja (WIB); 7d = jumlah 7 hari terakhir (hari ini
    + 6 arsip). Mengembalikan {"range", "date", "total", "domains":
    [{"domain", "count", "pct"}], "note"} — domains terurut count desc,
    lalu nama asc (top 20). Bila file harian belum ada (collector versi
    lama / belum ada data), domains kosong + note penjelasan."""
    today = datetime.now(timezone(timedelta(hours=7))).strftime("%Y-%m-%d")
    agg_path = config.get("paths", "dnstap_aggregates",
                          "/var/lib/cegatan/dnstap/aggregates.json")
    base_dir = os.path.dirname(agg_path) or "/var/lib/cegatan/dnstap"
    merged = {}
    files_read = 0
    if range_key == "7d":
        base_date = datetime.now(timezone(timedelta(hours=7))).date()
        for back in range(7):
            day = (base_date - timedelta(days=back)).strftime("%Y-%m-%d")
            if back == 0:
                domains, date = _read_daily_blocked_file(
                    os.path.join(base_dir, "blocked-daily.json"))
                if date != day:
                    domains = {}
            else:
                domains, _d = _read_daily_blocked_file(
                    os.path.join(base_dir, "blocked-%s.json" % day))
            if domains:
                files_read += 1
            for name, count in domains.items():
                merged[name] = merged.get(name, 0) + count
    else:
        domains, date = _read_daily_blocked_file(
            os.path.join(base_dir, "blocked-daily.json"))
        if date == today:
            merged = domains
            files_read = 1
    total = sum(merged.values())
    ranked = sorted(merged.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
    domains_out = [{"domain": name, "count": count,
                    "pct": (round(count / total * 100, 1)
                            if total else 0.0)}
                   for name, count in ranked]
    note = None
    if files_read == 0:
        note = ("belum ada hitungan harian — collector dnstap belum "
                "menulis blocked-daily.json (pastikan "
                "cegatan-dnstap-collector versi terbaru jalan)")
    return {"range": range_key, "date": today, "total": total,
            "domains": domains_out, "note": note}


def _read_daily_clients_file(path):
    """Baca satu file hitungan klien harian -> ({ip: {total, blocked}}, date).

    Kembalikan ({}, None) bila file tidak ada / tidak valid."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return {}, None
    if not isinstance(raw, dict):
        return {}, None
    clients = raw.get("clients")
    if not isinstance(clients, dict):
        return {}, None
    out = {}
    for ip, counts in clients.items():
        if not isinstance(counts, dict):
            continue
        try:
            out[str(ip)] = {"total": int(counts.get("total", 0)),
                            "blocked": int(counts.get("blocked", 0))}
        except (TypeError, ValueError):
            continue
    date = raw.get("date") if isinstance(raw.get("date"), str) else None
    return out, date


def read_top_clients(config, range_key):
    """Klien teratas: query terbanyak + terblokir terbanyak per IP.

    Sumber: clients-daily.json + arsip clients-YYYY-MM-DD.json di
    direktori yang sama dengan dnstap_aggregates (ditulis
    cegatan-dnstap-collector tiap 30 detik; arsip 7 hari terakhir).
    today = hari ini saja (WIB); 7d = jumlah 7 hari terakhir (hari ini
    + 6 arsip). Mengembalikan {"range", "date", "total", "blocked",
    "by_total": [{client, total, blocked, pct}], "by_blocked": [...],
    "note"} — masing-masing top 20 (by_total urut total desc, by_blocked
    urut blocked desc). Bila file harian belum ada, list kosong + note.
    """
    today = datetime.now(timezone(timedelta(hours=7))).strftime("%Y-%m-%d")
    agg_path = config.get("paths", "dnstap_aggregates",
                          "/var/lib/cegatan/dnstap/aggregates.json")
    base_dir = os.path.dirname(agg_path) or "/var/lib/cegatan/dnstap"
    merged = {}
    files_read = 0
    if range_key == "7d":
        base_date = datetime.now(timezone(timedelta(hours=7))).date()
        for back in range(7):
            day = (base_date - timedelta(days=back)).strftime("%Y-%m-%d")
            if back == 0:
                clients, date = _read_daily_clients_file(
                    os.path.join(base_dir, "clients-daily.json"))
                if date != day:
                    clients = {}
            else:
                clients, _d = _read_daily_clients_file(
                    os.path.join(base_dir, "clients-%s.json" % day))
            if clients:
                files_read += 1
            for ip, counts in clients.items():
                cur = merged.get(ip, {"total": 0, "blocked": 0})
                cur["total"] += counts["total"]
                cur["blocked"] += counts["blocked"]
                merged[ip] = cur
    else:
        clients, date = _read_daily_clients_file(
            os.path.join(base_dir, "clients-daily.json"))
        if date == today:
            merged = clients
            files_read = 1
    total = sum(c["total"] for c in merged.values())
    blocked = sum(c["blocked"] for c in merged.values())

    def _row(ip, counts):
        return {"client": ip, "total": counts["total"],
                "blocked": counts["blocked"],
                "pct": (round(counts["total"] / total * 100, 1)
                        if total else 0.0),
                "blocked_pct": (round(counts["blocked"] / blocked * 100, 1)
                                if blocked else 0.0)}

    by_total = [_row(ip, c) for ip, c in
                sorted(merged.items(),
                       key=lambda kv: (-kv[1]["total"], kv[0]))[:20]]
    by_blocked = [_row(ip, c) for ip, c in
                  sorted(merged.items(),
                         key=lambda kv: (-kv[1]["blocked"], kv[0]))[:20]
                  if c["blocked"] > 0]
    note = None
    if files_read == 0:
        note = ("belum ada hitungan klien harian — collector dnstap belum "
                "menulis clients-daily.json (pastikan "
                "cegatan-dnstap-collector versi terbaru jalan)")
    return {"range": range_key, "date": today, "total": total,
            "blocked": blocked, "by_total": by_total,
            "by_blocked": by_blocked, "note": note}


def read_query_log(config, domain="", client="", blocked=None, limit=100):
    """Cari query terakhir di query-log.jsonl (terbaru dulu).

    Filter: domain = substring (case-insensitive) pada domain; client =
    IP persis; blocked = True (hanya terblokir) / False (hanya lolos) /
    None (semua). Dibaca dari AKHIR file ke awal (terbaru dulu) dan
    berhenti segera setelah `limit` cocok — jadi pencarian query terbaru
    tetap cepat walau file 50000 baris. Mengembalikan {"items", "scanned",
    "matched", "file_lines", "file_size", "note"}.
    """
    # Jalur diturunkan dari direktori aggregates.json (sama seperti
    # blocked-daily.json / clients-daily.json): collector menulis
    # query-log.jsonl di direktori yang sama dengan aggregates.json.
    agg_path = config.get("paths", "dnstap_aggregates",
                          "/var/lib/cegatan/dnstap/aggregates.json")
    base_dir = os.path.dirname(agg_path) or "/var/lib/cegatan/dnstap"
    path = os.path.join(base_dir, "query-log.jsonl")
    domain = (domain or "").strip().lower()
    client = (client or "").strip()
    limit = max(1, min(int(limit or 100), 500))
    try:
        st = os.stat(path)
        file_size = st.st_size
    except OSError:
        return {"items": [], "scanned": 0, "matched": 0, "file_lines": 0,
                "file_size": 0,
                "note": "log query belum tersedia — collector dnstap belum "
                        "menulis query-log.jsonl (pastikan "
                        "cegatan-dnstap-collector versi terbaru jalan)"}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return {"items": [], "scanned": 0, "matched": 0, "file_lines": 0,
                "file_size": file_size,
                "note": "log query tidak bisa dibaca (periksa log server)"}
    items = []
    scanned = 0
    for line in reversed(lines):
        if len(items) >= limit:
            break
        scanned += 1
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        if domain and domain not in str(entry.get("domain", "")).lower():
            continue
        if client and str(entry.get("client", "")) != client:
            continue
        if blocked is True and entry.get("blocked") is not True:
            continue
        if blocked is False and entry.get("blocked") is not False:
            continue
        items.append({
            "ts": entry.get("ts", ""),
            "client": entry.get("client", ""),
            "domain": entry.get("domain", ""),
            "qtype": entry.get("qtype", ""),
            "blocked": bool(entry.get("blocked", False)),
        })
    return {"items": items, "scanned": scanned, "matched": len(items),
            "file_lines": len(lines), "file_size": file_size, "note": None}


def _suffix_in_set(domain, domain_set):
    """True bila domain ATAU salah satu suffix induknya ada di set.

    Pencocokan suffix seperti dnsdist/CDB: sub.pornhub.com cocok oleh
    pornhub.com. Label tunggal (TLD) tidak dicek."""
    labels = (domain or "").lower().strip().rstrip(".").split(".")
    for i in range(len(labels) - 1):
        if ".".join(labels[i:]) in domain_set:
            return True
    return False


def _whitelist_domains(config):
    """Domain whitelist EFEKTIF dari whitelist.lua (yang dibaca dnsdist).

    Parse baris whitelist:add("domain") — file ini yang ditulis dashboard
    dari tabel whitelist DB (entri kedaluwarsa tidak ditulis). Bila file
    tidak ada / tidak bisa dibaca -> set kosong."""
    path = config.get("paths", "whitelist", "/etc/dnsdist/whitelist.lua")
    out = set()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = re.search(r'whitelist:add\("([^"]+)"\)', line)
                if m:
                    out.add(m.group(1).lower())
    except OSError:
        pass
    return out


_GUARD_CACHE = {"key": None, "value": None, "at": 0.0}


def guard_status(config):
    """Status guard domain kritis untuk Ringkasan (visibilitas frontend).

    Membaca state penolakan guard (guard-refusal.json, ditulis script
    sync/merge saat daftar baru ditahan) + cakupan domain kritis:
    apakah domain kritis ada di CDB dan apakah ter-cover whitelist.
    Domain kritis di CDB TANPA whitelist = layanan sah ikut terblokir
    (kejadian google.com 22 Des 2026) — UI menampilkan banner.
    Semua baca best-effort: file absen/rusak -> nilai aman, bukan error.
    """
    refusal = None
    refusal_path = config.get("guard", "refusal_file",
                              "/var/lib/cegatan/guard-refusal.json")
    # Cache 30 dtk: /summary dipoll berkala, jangan spawn cdb -q terus.
    _wl_path = config.get("paths", "whitelist", "/etc/dnsdist/whitelist.lua")
    _cdb_path = config.get("paths", "cdb_main",
                           "/var/lib/dnsdist/trustpositif.cdb")
    def _mtime(path):
        try:
            return os.path.getmtime(path)
        except OSError:
            return None
    _key = (_mtime(refusal_path), _mtime(_wl_path), _mtime(_cdb_path),
            config.get("guard", "critical_domains", ""))
    if (_GUARD_CACHE["key"] == _key
            and time.time() - _GUARD_CACHE["at"] < 30):
        return _GUARD_CACHE["value"]
    try:
        with open(refusal_path, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and data.get("domains"):
            refusal = {
                "script": str(data.get("script") or ""),
                "domains": [str(d) for d in data.get("domains") or []],
                "detail": str(data.get("detail") or ""),
                "at": str(data.get("at") or ""),
            }
    except (OSError, ValueError):
        refusal = None
    critical = []
    raw = config.get("guard", "critical_domains", "google.com,detik.com")
    whitelist = _whitelist_domains(config)
    cdb_main = config.get("paths", "cdb_main",
                          "/var/lib/dnsdist/trustpositif.cdb")
    for dom in [d.strip().lower() for d in str(raw).split(",") if d.strip()]:
        in_cdb, _err = _cdb_lookup(cdb_main, dom)
        covered = any(s in whitelist for s in _domain_suffixes(dom))
        critical.append({
            "domain": dom,
            "in_cdb": in_cdb,
            "whitelist_covered": covered,
            "exposed": bool(in_cdb) and not covered,
        })
    result = {"refusal": refusal, "critical": critical,
              "alert": bool(refusal) or any(c["exposed"] for c in critical)}
    _GUARD_CACHE.update(key=_key, value=result, at=time.time())
    return result


def _read_custom_block(config):
    """Baca daftar blokir kustom cepat (1 domain/baris, terurut).

    Kembalikan list domain (sudah lowercase + tervalidasi). File tidak
    ada -> list kosong (bukan error)."""
    path = config.get("paths", "custom_block", CUSTOM_BLOCK_DEFAULT)
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                cand = line.strip().lower().rstrip(".")
                if not cand or cand.startswith("#"):
                    continue
                try:
                    out.append(validate_domain(cand))
                except ApiError:
                    continue
    except OSError:
        return []
    return sorted(set(out))


def _write_custom_block(config, domains):
    """Tulis ulang daftar blokir kustom (atomik, mode 644 — harus bisa
    dibaca user _dnsdist saat dnsdist load)."""
    path = config.get("paths", "custom_block", CUSTOM_BLOCK_DEFAULT)
    lines = [
        "# custom-block.txt -- ditulis dashboard Cegatan (menu Daftar Kustom).",
        "# 1 domain per baris. Dicek dnsdist SETELAH whitelist dan SEBELUM",
        "# lookup CDB (SuffixMatchNode customBlock di dnsdist.conf).",
        "# Berlaku setelah restart dnsdist (dashboard melakukannya tiap",
        "# perubahan). Baris # adalah komentar.",
    ]
    lines.extend(sorted(set(domains)))
    atomic_write(path, "\n".join(lines) + "\n", mode=0o644)


# ------------------------------------------------------------- peer (Fitur 1)
def peer_status_data(config):
    """Ringkasan mesin ini untuk dashboard gabungan (tanpa butuh login).

    Dipakai endpoint /api/v1/peer-status (dijaga token peer) dan entri
    lokal /api/v1/peers. Field: name (hostname), ts, serial, records,
    last_sync_status, last_sync_at, qps, blocked_qps, blocked_today,
    services (status tiap layanan), dnsdist/unbound/bird (status)."""
    snap = collectors.collect_all(config)
    dnstap = read_dnstap_aggregates(config)
    sync = read_sync_status(config)
    tb = read_top_blocked(config, "today")
    qps = blocked_qps = None
    if dnstap.get("available"):
        if isinstance(dnstap.get("qps"), (int, float)):
            qps = float(dnstap["qps"])
        if isinstance(dnstap.get("blocked_qps"), (int, float)):
            blocked_qps = float(dnstap["blocked_qps"])
    services = {}
    for name, s in (snap.get("services") or {}).items():
        if isinstance(s, dict):
            services[name] = s.get("status")
        else:
            services[name] = s
    return {
        "name": socket.gethostname(),
        "ts": snap.get("ts"),
        "online": True,
        "serial": sync.get("serial"),
        "records": sync.get("records"),
        "last_sync_status": sync.get("last_sync_status"),
        "last_sync_at": sync.get("last_sync_at"),
        "serial_checked_at": sync.get("serial_checked_at"),
        "qps": qps,
        "blocked_qps": blocked_qps,
        "blocked_today": tb.get("total"),
        "services": services,
        "dnsdist": (snap.get("dnsdist") or {}).get("status"),
        "unbound": (snap.get("unbound") or {}).get("status"),
        "bird": (snap.get("bird") or {}).get("status"),
    }


def check_peer_token(config, token):
    """Validasi token peer (header X-Peer-Token) terhadap
    /etc/cegatan/peer-token. Kembalikan (True, '') atau (False, alasan)."""
    path = config.get("paths", "peer_token", PEER_TOKEN_DEFAULT)
    try:
        with open(path, encoding="utf-8") as fh:
            stored = fh.read().strip()
    except OSError:
        return False, "peer-token belum dikonfigurasi di mesin ini"
    if not stored:
        return False, "peer-token belum dikonfigurasi di mesin ini"
    if not token or not hmac.compare_digest(token, stored):
        return False, "token peer tidak valid"
    return True, ""



def check_bot_token(config, token):
    """Validasi X-Bot-Token terhadap /etc/cegatan/bot-token."""
    path = config.get("paths", "bot_token", BOT_TOKEN_DEFAULT)
    try:
        with open(path, encoding="utf-8") as fh:
            stored = fh.read().strip()
    except OSError:
        return False, "bot-token belum dikonfigurasi di mesin ini"
    if not stored:
        return False, "bot-token belum dikonfigurasi di mesin ini"
    if not token or not hmac.compare_digest(token, stored):
        return False, "token bot tidak valid"
    return True, ""


def bot_status_data(config, conn):
    """Status DNS untuk bot Telegram pusat: peer-status + ACL + graph QPS."""
    data = peer_status_data(config)
    # Simpan titik QPS supaya graph bot terisi walau dashboard tidak dibuka.
    try:
        if isinstance(data.get("qps"), (int, float)):
            collectors.store_qps_history(
                conn, float(data["qps"]),
                float(data.get("blocked_qps") or 0.0))
    except Exception:
        pass
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM acl WHERE enabled=1").fetchone()
        data["acl_count"] = int(row["n"]) if row else None
    except Exception:
        data["acl_count"] = None
    try:
        hist = collectors.qps_range_history(conn, "today")
        data["qps_points"] = hist.get("points", [])
        data["qps_peak"] = hist.get("puncak")
        data["qps_avg"] = hist.get("rata")
    except Exception:
        data["qps_points"] = []
    return data


def _bot_central(config):
    """Baca /etc/cegatan/bot-central.conf: url + token internal bot pusat."""
    path = config.get("paths", "bot_central", BOT_CENTRAL_DEFAULT)
    parser = configparser.ConfigParser()
    try:
        with open(path, encoding="utf-8") as fh:
            parser.read_file(fh)
    except (OSError, configparser.Error):
        return "", ""
    url = (parser.get("bot", "url", fallback="") or "").strip()
    token = (parser.get("bot", "token", fallback="") or "").strip()
    return url, token


def _bot_central_call(config, method, path, body=None):
    url, token = _bot_central(config)
    if not url or not token:
        raise ApiError(503, "bot pusat belum dikonfigurasi "
                            "(/etc/cegatan/bot-central.conf)")
    req = urllib.request.Request(
        url.rstrip("/") + path,
        data=(json.dumps(body).encode() if body is not None else None),
        method=method,
        headers={"X-Internal-Token": token,
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        raise ApiError(502, "bot pusat tidak terjangkau: %s" % exc)


def _read_peers_conf(config):
    """Baca /etc/cegatan/peers.conf (INI): satu section per peer.

    Format per section: name (label tampilan), url (dashboard peer,
    mis. http://<IP-MANAJEMEN>:8081), token (token peer mesin itu).
    Kembalikan list {id, name, url, token}. File tidak ada -> []."""
    path = config.get("paths", "peers_conf", PEERS_CONF_DEFAULT)
    parser = configparser.ConfigParser()
    try:
        with open(path, encoding="utf-8") as fh:
            parser.read_file(fh)
    except (OSError, configparser.Error):
        return []
    out = []
    for section in parser.sections():
        url = (parser.get(section, "url", fallback="") or "").strip()
        token = (parser.get(section, "token", fallback="") or "").strip()
        name = (parser.get(section, "name", fallback="") or "").strip()
        if not url or not token:
            continue
        out.append({"id": section, "name": name or section,
                    "url": url, "token": token})
    return out


def _poll_peer(peer, timeout=5):
    """GET /api/v1/peer-status ke satu peer (token di header).

    Sukses -> dict peer-status + id/name/url/online=True. Gagal ->
    dict online=False + error (tanpa exception)."""
    url = peer["url"].rstrip("/") + "/api/v1/peer-status"
    req = urllib.request.Request(url)
    req.add_header("X-Peer-Token", peer["token"])
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data, dict):
            raise ValueError("respons peer bukan JSON yang valid")
        data["id"] = peer["id"]
        data["name"] = peer["name"]
        data["url"] = peer["url"]
        data["online"] = True
        data["local"] = False
        return data
    except Exception as exc:  # noqa: BLE001
        return {"id": peer["id"], "name": peer["name"], "url": peer["url"],
                "online": False, "local": False,
                "error": str(exc)[:200]}


def read_sync_status(config):
    """Baca status sync slave Kominfo dari sync-status.json yang ditulis
    relay host (default /var/lib/cegatan/sync-status.json).

    Kembalikan dict dengan available=True + field relay bila file ada dan
    valid; bila file belum ada, available=False + note bahwa relay belum
    pernah jalan."""
    path = config.get("paths", "sync_status",
                      "/var/lib/cegatan/sync-status.json")
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        return {"available": False,
                "note": "status sync belum tersedia — relay belum pernah jalan"}
    except (OSError, ValueError):
        # L1: detail exception hanya ke log server, bukan ke klien.
        return {"available": False,
                "note": "status sync tidak bisa dibaca (periksa log server)"}
    if not isinstance(raw, dict):
        return {"available": False,
                "note": "status sync tidak bisa dibaca (bukan objek JSON)"}
    out = {"available": True}
    for key in SYNC_STATUS_FIELDS:
        if key in raw:
            out[key] = raw[key]
    return out


DIRECT_SYNC_SERVICE = "cegatan-sync-kominfo-manual.service"
DIRECT_SYNC_UNIT = "/etc/systemd/system/cegatan-sync-kominfo-manual.service"
DIRECT_LOG_DEFAULT = "/var/log/cegatan/sync-direct-manual.log"


def _direct_sync_ready(config):
    """Prasyarat sync langsung (tanpa relay) yang BISA dicek dashboard:
    unit service manual ada, dan known_hosts berisi fingerprint slave.
    Dipakai GET /blacklist (field direct_ready / direct_note) dan
    POST /blacklist/sync-direct (gagal cepat 503). JANGAN kirim
    path key ke browser — hanya status + catatan umum.

    CATATAN: slave_ssh_key TIDAK dicek di sini — dashboard jalan sebagai
    user cegatan dan tidak bisa membaca /root/.ssh (mode 600, root-only),
    jadi test -f selalu gagal walau key ada. Validasi key adalah tugas
    script sync-kominfo-axfr.sh (jalan sebagai root di service manual)
    yang akan die dengan pesan jelas di log bila key tidak ditemukan."""
    if not os.path.isfile(DIRECT_SYNC_UNIT):
        return False, "service sync langsung belum terpasang di appliance"
    known_hosts = (config.get("relay", "known_hosts_file",
                              "/etc/cegatan/known_hosts") or "").strip() \
        or "/etc/cegatan/known_hosts"
    if not os.path.isfile(known_hosts):
        return False, "known_hosts belum berisi fingerprint slave"
    return True, "siap — appliance SSH langsung ke slave"


MERGE_LOG_DEFAULT = "/var/log/cegatan/merge-manual.log"
MERGE_TIMEOUT_S = 10


def _lists_dir(config):
    """Direktori daftar per sumber (/var/lib/cegatan/lists): override
    [paths] lists_dir bila ada, else <data_dir>/lists."""
    override = (config.get("paths", "lists_dir", "") or "").strip()
    if override:
        return override
    return os.path.join(config.data_dir(), "lists")


def read_merge_manifest(config):
    """Baca merge-manifest.json yang ditulis merge-blacklist.sh
    (SATU file efektif trustpositif.cdb dari sync Kominfo + sumber custom).

    Kembalikan dict dengan available=True + field manifest bila file ada
    dan valid; bila file belum ada, available=False + note bahwa merge
    belum pernah jalan."""
    path = os.path.join(_lists_dir(config), "merge-manifest.json")
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        return {"available": False,
                "note": "manifest merge belum tersedia — "
                        "merge-blacklist.sh belum pernah jalan"}
    except (OSError, ValueError):
        return {"available": False,
                "note": "manifest merge tidak bisa dibaca "
                        "(periksa log server)"}
    if not isinstance(raw, dict):
        return {"available": False,
                "note": "manifest merge tidak bisa dibaca (bukan objek JSON)"}
    out = {"available": True}
    for key in ("merged_at", "total_unique", "overlap_kominfo_custom",
                "cdb_sha256", "cdb_bytes", "cdb_path"):
        if key in raw:
            out[key] = raw[key]
    sources = raw.get("sources")
    out["sources"] = sources if isinstance(sources, list) else []
    return out


def _grep_exact(path, domain, timeout=MERGE_TIMEOUT_S):
    """True bila domain ada persis satu baris di file (grep -Fx).
    None bila file tidak bisa dibaca / grep tidak ada / timeout."""
    try:
        p = subprocess.run(["grep", "-Fx", "--", domain, path],
                           capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        return None
    return p.returncode == 0


def _grep_suffix(path, domain, timeout=MERGE_TIMEOUT_S):
    """True bila domain ATAU salah satu suffix induknya ada persis satu
    baris di file (lihat _domain_suffixes). False bila tidak ada di
    mana pun; None bila file tidak bisa dibaca."""
    for cand in _domain_suffixes(domain):
        found = _grep_exact(path, cand, timeout=timeout)
        if found is True:
            return True
        if found is None:
            return None
    return False


def _count_lines(path):
    """Jumlah baris file teks; 0 bila file tidak ada / tidak bisa dibaca."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def domain_sources(config, domain):
    """Asal domain terblokir, dilacak lewat file daftar per sumber +
    manifest merge (bukan dari CDB, yang sudah tercampur).

    Daftar kandidat diambil dari manifest bila ada (field `file` per
    sumber; sumber nonaktif dilewati karena tidak ikut CDB efektif);
    bila manifest belum ada, file daftar dipindai apa adanya
    (kominfo-domains.txt + custom/*.txt, nama = nama file tanpa .txt).
    Kembalikan list nama sumber yang mengandung domain itu; ["unknown"]
    bila daftar belum ada atau domain tidak ditemukan di daftar mana pun.
    """
    lists = _lists_dir(config)
    manifest = read_merge_manifest(config)
    candidates = []  # (nama, path)
    if manifest.get("available"):
        for src in manifest.get("sources") or []:
            if not isinstance(src, dict):
                continue
            name = src.get("name")
            rel = src.get("file")
            if not name or not rel:
                continue
            if src.get("enabled") is False:
                continue
            candidates.append((name, os.path.join(lists, rel)))
    else:
        kominfo = os.path.join(lists, "kominfo-domains.txt")
        if os.path.isfile(kominfo):
            candidates.append(("kominfo", kominfo))
        custom_dir = os.path.join(lists, "custom")
        try:
            for fname in sorted(os.listdir(custom_dir)):
                if fname.endswith(".txt"):
                    candidates.append((fname[:-4],
                                       os.path.join(custom_dir, fname)))
        except OSError:
            pass
    if not candidates:
        return ["unknown"]
    # Pencocokan per suffix (bukan exact saja): sub.pornhub.com berasal
    # dari sumber yang berisi pornhub.com, karena dnsdist memblokir
    # via suffix.
    found = [name for name, path in candidates
             if _grep_suffix(path, domain) is True]
    return found if found else ["unknown"]


def _manual_list_path(config):
    """Daftar domain custom input operator: lists/custom/manual.txt
    (satu domain per baris, sorted dedup)."""
    return os.path.join(_lists_dir(config), "custom", "manual.txt")


def _read_manual_domains(config):
    """Baca manual.txt; bila file belum ada, kembalikan list kosong
    (bukan error)."""
    try:
        with open(_manual_list_path(config), encoding="utf-8") as fh:
            return sorted({line.strip().lower() for line in fh if line.strip()})
    except OSError:
        return []


def _write_manual_domains(config, domains):
    atomic_write(_manual_list_path(config),
                 "".join(d + "\n" for d in sorted(set(domains))))


def _iso_mtime(path):
    """mtime file sebagai ISO WIB; None bila file tidak ada."""
    try:
        st = os.stat(path)
        return datetime.fromtimestamp(
            st.st_mtime, tz=auth.WIB).isoformat(timespec="seconds")
    except OSError:
        return None


def _run_report_for_source(config, name, limit=20):
    """Cari info per sumber di laporan run JSON terbaru (sync_runs_dir):
    entri `sources` per nama, atau laporan yang `name`/`source`-nya sama
    dengan sumber itu. Kembalikan dict (bisa kosong) — JANGAN karang
    nilai bila tidak ada."""
    for run in collectors.sync_runs(config, limit=limit):
        if not isinstance(run, dict):
            continue
        for src in run.get("sources") or []:
            if isinstance(src, dict) and src.get("name") == name:
                return src
        if run.get("name") == name or run.get("source") == name:
            return run
    return {}


def build_sources_info(config, conn):
    """Panel info file sumber blacklist: satu entri per sumber
    {name, kind, source_label, rows, last_update, serial (hanya
    Kominfo), file_size, sha256, last_status}.

    Sumber data: merge-manifest.json (jumlah per sumber), sync-status.json
    (serial + status sync Kominfo), file daftar per sumber (ukuran +
    mtime), laporan run JSON (sha256 + status per sumber bila ada),
    DB blacklist_sources (URL + last_status custom). Nilai yang tidak
    tersedia diisi None/"unknown" — bukan karangan."""
    manifest = read_merge_manifest(config)
    lists = _lists_dir(config)
    sync = read_sync_status(config)
    entries = []
    if manifest.get("available"):
        entries = [s for s in (manifest.get("sources") or [])
                   if isinstance(s, dict) and s.get("name")]
    else:
        if os.path.isfile(os.path.join(lists, "kominfo-domains.txt")):
            entries.append({"name": "kominfo", "kind": "kominfo",
                            "file": "kominfo-domains.txt"})
        custom_dir = os.path.join(lists, "custom")
        try:
            for fname in sorted(os.listdir(custom_dir)):
                if fname.endswith(".txt"):
                    entries.append({"name": fname[:-4], "kind": "custom",
                                    "file": "custom/" + fname})
        except OSError:
            pass
    db_rows = {}
    if conn is not None:
        try:
            for r in conn.execute(
                    "SELECT * FROM blacklist_sources").fetchall():
                db_rows[r["name"]] = dict(r)
        except Exception:
            pass
    out = []
    for src in entries:
        name = src["name"]
        kind = src.get("kind") or ("kominfo" if name == "kominfo" else "custom")
        rel = src.get("file") or (
            "kominfo-domains.txt" if name == "kominfo"
            else "custom/%s.txt" % name)
        list_path = os.path.join(lists, rel)
        if kind == "kominfo":
            label = "AXFR slave Kominfo"
        elif name == "manual":
            label = "manual (input operator)"
        elif db_rows.get(name, {}).get("url"):
            label = db_rows[name]["url"]
        else:
            label = "sumber custom"
        info = _file_info(list_path)
        report = _run_report_for_source(config, name)
        status = "unknown"
        if kind == "kominfo" and sync.get("available"):
            status = {"ok": "ok", "failed": "failed"}.get(
                sync.get("last_sync_status"), "unknown")
        elif db_rows.get(name, {}).get("last_status"):
            status = db_rows[name]["last_status"]
        if status == "unknown":
            status = {"ok": "ok", "failed": "failed"}.get(
                report.get("status") or report.get("last_status"), "unknown")
        entry = {
            "name": name,
            "kind": kind,
            "source_label": label,
            "rows": src.get("entries"),
            "last_update": _iso_mtime(list_path)
                           or manifest.get("merged_at"),
            "file_size": info.get("size"),
            "sha256": report.get("sha256") or report.get("file_sha256")
                      or "unknown",
            "last_status": status,
        }
        if kind == "kominfo":
            entry["serial"] = sync.get("serial") if sync.get("available") \
                else None
        out.append(entry)
    return out


def build_rtbh_files_info(config):
    """Panel info file prefix RTBH: satu entri per file lapis
    {name, source_label, prefixes, last_update, file_size, last_status}.
    Jumlah prefix + ukuran/mtime dibaca dari file lapis; status terakhir
    dari laporan run rtbh-merge bila ada, else "unknown"."""
    layers = (
        ("kominfo", "rtbh_kominfo", "hub Kominfo"),
        ("domains-isp", "rtbh_domains_isp", "domains_isp"),
        ("custom", "rtbh_custom", "custom operator"),
        ("merged", "rtbh_merged", "gabungan (rtbh-merge)"),
    )
    rtbh_status = "unknown"
    for run in collectors.sync_runs(config, limit=20):
        if not isinstance(run, dict):
            continue
        hay = "%s %s" % (run.get("file", ""), run.get("name", ""))
        if "rtbh" in hay.lower():
            rtbh_status = {"ok": "ok", "failed": "failed"}.get(
                run.get("status") or run.get("last_status"), "unknown")
            break
    out = []
    for name, key, label in layers:
        path = config.get("paths", key, "")
        info = _file_info(path)
        count = None
        if info["exists"]:
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    count = sum(1 for line in fh
                                if line.strip().startswith("route "))
            except OSError:
                count = None
        out.append({
            "name": name,
            "source_label": label,
            "prefixes": count,
            "last_update": info.get("mtime"),
            "file_size": info.get("size"),
            "last_status": rtbh_status if name == "merged" else "unknown",
        })
    return out


# ---------------------------------------------------------------- API
class API:
    def __init__(self, config, conn):
        self.config = config
        self.conn = conn

    # -- helper otorisasi ---------------------------------------------
    def _need_login(self, user):
        if not user:
            raise ApiError(401, "login dulu")

    def _need_write(self, user):
        self._need_login(user)
        if not auth.can_write(user):
            raise ApiError(403, "peran %s tidak boleh menulis" % user.get("role"))

    def _need_admin(self, user):
        self._need_login(user)
        if not auth.can_admin(user):
            raise ApiError(403, "butuh peran admin")

    # -- auth ----------------------------------------------------------
    def login(self, body, ip):
        username = (body.get("username") or "").strip()
        password = body.get("password") or ""
        # H4: rate-limit — 5 gagal per IP+username dalam 15 menit -> 429.
        if auth.login_blocked(self.conn, ip, username):
            write_audit(self.conn, username, ip, "auth.login-blocked",
                        None, {"username": username})
            raise ApiError(
                429, "terlalu banyak percobaan login gagal; coba lagi "
                     "dalam 15 menit")
        stored = auth.get_user(self.conn, username)
        user = auth.authenticate(self.conn, username, password)
        if not user:
            auth.record_login_failure(self.conn, ip, username)
            # Audit kegagalan TANPA menyimpan password (H4).
            write_audit(self.conn, username, ip, "auth.login-failed",
                        None, {"username": username})
            raise ApiError(401, "username atau password salah")
        auth.record_login_success(self.conn, ip, username)
        # I3: upgrade hash transparan (pbkdf2 / scrypt-n-16384 -> baru).
        try:
            if stored and auth.needs_rehash(stored["password_hash"]):
                self.conn.execute(
                    "UPDATE users SET password_hash = ? WHERE username = ?",
                    (auth.hash_password(password), username))
                self.conn.commit()
        except Exception:
            try:
                self.conn.rollback()
            except Exception:
                pass
        hours = self.config.getint("security", "session_hours", 8)
        token, expires, csrf_token = auth.create_session(
            self.conn, username, ip, hours=hours)
        write_audit(self.conn, username, ip, "auth.login-ok",
                    None, {"username": username})
        return 200, {"user": user, "expires_at": expires,
                     "csrf_token": csrf_token}, token

    def logout(self, user, token, ip=""):
        if user:
            write_audit(self.conn, user["username"], ip, "auth.logout",
                        None, {"username": user["username"]})
        auth.destroy_session(self.conn, token)
        return 200, {"message": "logout berhasil"}, None

    def me(self, user, token=None):
        self._need_login(user)
        # Rotasi token CSRF agar frontend yang dimuat ulang selalu punya
        # token segar (token mentah hanya disimpan hash-nya di DB).
        csrf_token = auth.rotate_csrf_token(self.conn, token) \
            if token else None
        return 200, {"user": {k: v for k, v in user.items()
                              if k != "password_hash"},
                     "csrf_token": csrf_token}, None

    # -- ringkasan / live / statistik ----------------------------------
    def summary(self, user):
        self._need_login(user)
        snap = collectors.collect_all(self.config, self.conn)
        try:
            collectors.store_minute_aggregate(self.conn, snap)
        except Exception:
            pass  # agregat gagal simpan tidak boleh merusak /summary
        history = collectors.minute_history(self.conn, minutes=15)
        qps = collectors.qps_from_history(history)
        # QPS utama dari dnstap (real-time, jendela 60 detik) bila segar;
        # fallback ke stats_minute bila dnstap belum aktif/basi.
        # (Alasan: lihat komentar di live() -- stats_minute saja rapuh.)
        dnstap = read_dnstap_aggregates(self.config)
        if dnstap.get("available") and isinstance(
                dnstap.get("qps"), (int, float)):
            qps = {"qps": float(dnstap["qps"]),
                   "blocked_qps": float(dnstap.get("blocked_qps", 0.0) or 0.0)}
        # Simpan QPS per menit (terkompresi, retensi 7 hari) + prune
        # baris lama. Gagal simpan tidak boleh merusak /summary.
        try:
            collectors.store_qps_history(self.conn, qps["qps"],
                                         qps["blocked_qps"])
        except Exception:
            pass
        dns = snap["dnsdist"] if snap["dnsdist"].get("status") == "ok" else {}
        total = int(dns.get("total", 0) or 0)
        blocked = int(dns.get("blocked", 0) or 0)
        last_sync = snap["sync_runs"][0] if snap["sync_runs"] else None
        # "Jumlah record" di kartu Sync: laporan run "unchanged" (dan
        # laporan lama) tidak membawa field records -- frontend menampilkan
        # "—". Perkaya dari sync-status.json (punya records terakhir)
        # bila laporan run tidak punya angka records/jumlah/entries/valid.
        if isinstance(last_sync, dict):
            _has_records = any(
                isinstance(last_sync.get(k), (int, float))
                for k in ("records", "jumlah", "entries", "valid",
                          "diterima", "jumlah_baru"))
            if not _has_records:
                _sync_status = read_sync_status(self.config)
                _rec = _sync_status.get("records")
                if isinstance(_rec, (int, float)):
                    last_sync = dict(last_sync)
                    last_sync["records"] = int(_rec)
        # "Terblokir" dari dnstap (bukan dnsdist): dnsdist `blocked`
        # (rule-drop) SELALU 0 karena blokir dilakukan via SpoofAction,
        # bukan rule-drop -- jadi kartu "Terblokir" di Ringkasan tampil 0
        # walau query nyata diblokir. dnstap menghitung blokir via lookup
        # CDB (benar). Bila dnstap segar, pakai blocked_queries (jendela
        # 60 menit) + rasio dari jendela yang sama (konsisten).
        block_ratio = round(blocked / total, 4) if total else 0.0
        if dnstap.get("available"):
            dn_blocked = int(dnstap.get("blocked_queries", 0) or 0)
            dn_total = int(dnstap.get("total_queries", 0) or 0)
            blocked = dn_blocked
            block_ratio = (round(dn_blocked / dn_total, 4)
                           if dn_total else 0.0)
        return 200, {
            "ts": snap["ts"],
            "services": snap["services"],
            "dnsdist": snap["dnsdist"],
            "unbound": snap["unbound"],
            "bird": snap["bird"],
            "system": snap["system"],
            "qps": qps["qps"],
            "blocked_qps": qps["blocked_qps"],
            # Total + terblokir di level atas (dulu hanya ada di
            # o.dnsdist.total/blocked, sehingga kartu "Total query" dan
            # "Terblokir" di Ringkasan tampil "—").
            "total_queries": total,
            "blocked": blocked,
            "block_ratio": block_ratio,
            "last_sync": last_sync,
            "dnsdist_endpoint": dns.get("endpoint"),
            "guard": guard_status(self.config),
            "kominfo_slave": read_sync_status(self.config),
        }, None

    def live(self, user):
        self._need_login(user)
        snap = collectors.collect_all(self.config, self.conn)
        dnstap = read_dnstap_aggregates(self.config)
        history = collectors.minute_history(self.conn, minutes=60)
        # Simpan agregat menit ini juga dari /live (dulu hanya /summary
        # yang menyimpan) -- halaman Live Monitor me-refresh tiap 5 detik,
        # jadi ini yang membuat riwayat stats_minute tetap segar dan QPS
        # grafik tidak basi. Gagal simpan tidak boleh merusak /live.
        try:
            collectors.store_minute_aggregate(self.conn, snap)
        except Exception:
            pass
        qps = collectors.qps_from_history(history)
        # QPS UTAMA dari dnstap (real-time, jendela 60 detik, ditulis
        # collector tiap 30 detik, independen dari kunjungan dashboard).
        # Dulu QPS hanya dari stats_minute (dua snapshot terakhir) --
        # rapuh: riwayat jarang (hanya saat Ringkasan dibuka), gap
        # berjam-jam, dan counter dnsdist me-reset tiap restart sehingga
        # delta negatif. Bila dnstap segar + ada angka qps, pakai itu;
        # bila tidak, fallback ke stats_minute.
        if dnstap.get("available") and isinstance(
                dnstap.get("qps"), (int, float)):
            qps = {"qps": float(dnstap["qps"]),
                   "blocked_qps": float(dnstap.get("blocked_qps", 0.0) or 0.0)}
        # Simpan QPS per menit (terkompresi, retensi 7 hari) + prune
        # baris lama. Gagal simpan tidak boleh merusak /live.
        try:
            collectors.store_qps_history(self.conn, qps["qps"],
                                         qps["blocked_qps"])
        except Exception:
            pass
        dns = snap["dnsdist"] if snap["dnsdist"].get("status") == "ok" else {}
        unb = snap["unbound"] if snap["unbound"].get("status") == "ok" else {}
        # "blocked" + rasio dari dnstap bila segar (alasan sama seperti
        # di summary(): dnsdist rule-drop selalu 0 karena blokir via
        # SpoofAction). Jendela 60 menit, konsisten satu sama lain.
        _live_total = int(dns.get("total", 0) or 0)
        _live_blocked = int(dns.get("blocked", 0) or 0)
        _live_ratio = (round(_live_blocked / _live_total, 4)
                       if _live_total else 0.0)
        if dnstap.get("available"):
            _dn_blocked = int(dnstap.get("blocked_queries", 0) or 0)
            _dn_total = int(dnstap.get("total_queries", 0) or 0)
            _live_blocked = _dn_blocked
            _live_ratio = (round(_dn_blocked / _dn_total, 4)
                           if _dn_total else 0.0)
        return 200, {
            "ts": snap["ts"],
            "qps": qps["qps"],
            "blocked_qps": qps["blocked_qps"],
            "total": _live_total,
            "blocked": _live_blocked,
            "allowed": max(_live_total - _live_blocked, 0),
            # Rasio blokir (fraksi 0-1; frontend fmtPct mengalikan 100).
            # Dulu tidak ada -> kartu Rasio di Live Monitor tampil "—".
            "blocked_ratio": _live_ratio,
            "cache_hit_ratio": unb.get("cache_hit_ratio", 0.0),
            "latency_avg_us": dns.get("latency_avg_us"),
            "history": history,
            # Kartu Kesehatan di Live Monitor butuh status layanan + BGP
            # (dulu tidak dikirim -> semua "Tidak diketahui").
            "services": snap["services"],
            "bird": snap["bird"],
            "last_sync": snap["sync_runs"][0] if snap["sync_runs"] else None,
            # Top domain/klien + domain terblokir terakhir dari agregat log
            # per query (dnstap; ditulis cegatan-dnstap-collector). Bila
            # log belum aktif / agregat basi, kembalikan list kosong +
            # penjelasan, bukan data karangan.
            "top_blocked_domains": dnstap.get("top_blocked_domains", []),
            "top_clients": dnstap.get("top_clients", []),
            "top_domains": dnstap.get("top_domains", []),
            "recent_blocked": dnstap.get("last_blocked", []),
            "top_domains_note": (dnstap.get("note") or
                "data {} menit terakhir, diperbarui {}".format(
                    dnstap.get("window_minutes", 60),
                    dnstap.get("updated_at", ""))),
        }, None

    def qps_history_range(self, user, query):
        """Riwayat QPS teragregasi (mampat) per rentang waktu.

        GET /api/v1/qps-history?range=today|48h|7d
        (default today). Data per menit di qps_history diagregasi ke
        bucket (today=5 mnt, 48h=15 mnt, 7d=60 mnt) supaya grafik tetap
        ringan -- makin panjang rentang, makin besar bucket, makin
        sedikit titik. Mengembalikan points + kini/rata/puncak (total
        dan terblokir)."""
        self._need_login(user)
        try:
            range_key = (query.get("range", ["today"])[0] or "today")
        except (AttributeError, TypeError, IndexError):
            range_key = "today"
        range_key = str(range_key).strip().lower()
        if range_key not in ("today", "48h", "7d"):
            range_key = "today"
        try:
            data = collectors.qps_range_history(self.conn, range_key)
        except Exception:
            data = {"range": range_key, "bucket_minutes": 5, "points": [],
                    "count": 0, "kini": 0.0, "rata": 0.0, "puncak": 0.0,
                    "kini_blokir": 0.0, "rata_blokir": 0.0,
                    "puncak_blokir": 0.0}
        return 200, data, None

    def top_blocked(self, user, query):
        """Domain terblokir terbanyak dengan JUMLAH per domain.

        GET /api/v1/top-blocked?range=today|7d (default today).
        today = hitungan hari ini (WIB) dari blocked-daily.json yang
        ditulis cegatan-dnstap-collector; 7d = jumlah 7 file harian
        terakhir (hari ini + 6 arsip). Kembalikan list terurut desc
        (top 20) + total + tanggal. Bila collector belum menulis file
        harian (versi lama / belum ada data), list kosong + note.
        """
        self._need_login(user)
        try:
            range_key = (query.get("range", ["today"])[0] or "today")
        except (AttributeError, TypeError, IndexError):
            range_key = "today"
        range_key = str(range_key).strip().lower()
        if range_key not in ("today", "7d"):
            range_key = "today"
        return 200, read_top_blocked(self.config, range_key), None

    def top_clients(self, user, query):
        """Klien teratas: query terbanyak + terblokir terbanyak per IP.

        GET /api/v1/top-clients?range=today|7d (default today).
        today = hitungan hari ini (WIB) dari clients-daily.json yang
        ditulis cegatan-dnstap-collector; 7d = jumlah 7 file harian
        terakhir. Kembalikan by_total + by_blocked (top 20 masing-masing)
        + total + total terblokir. Bila collector belum menulis file
        harian (versi lama / belum ada data), list kosong + note.
        """
        self._need_login(user)
        try:
            range_key = (query.get("range", ["today"])[0] or "today")
        except (AttributeError, TypeError, IndexError):
            range_key = "today"
        range_key = str(range_key).strip().lower()
        if range_key not in ("today", "7d"):
            range_key = "today"
        return 200, read_top_clients(self.config, range_key), None

    def query_log(self, user, query):
        """Cari query terakhir di query-log.jsonl (terbaru dulu).

        GET /api/v1/query-log?domain=<substring>&client=<ip>
        &blocked=true|false&limit=<1..500> (default 100).
        domain = substring case-insensitive; client = IP persis;
        blocked = true (hanya terblokir) / false (hanya lolos).
        Dibaca dari akhir file dan berhenti setelah `limit` cocok.
        """
        self._need_login(user)
        domain = (query.get("domain", [""])[0] or "")
        client = (query.get("client", [""])[0] or "")
        blocked_raw = (query.get("blocked", [""])[0] or "").strip().lower()
        if blocked_raw in ("true", "1", "ya"):
            blocked = True
        elif blocked_raw in ("false", "0", "tidak"):
            blocked = False
        else:
            blocked = None
        try:
            limit = int(query.get("limit", ["100"])[0] or 100)
        except (ValueError, TypeError):
            raise ApiError(400, "parameter limit harus angka")
        limit = max(1, min(limit, 500))
        return 200, read_query_log(self.config, domain, client, blocked,
                                   limit), None

    def peers(self, user):
        """Semua mesin: entri lokal + peer dari /etc/cegatan/peers.conf.

        GET /api/v1/peers (butuh login). Peer di-poll server-side via
        /api/v1/peer-status (token peer, timeout 5 detik); hasil di-cache
        60 detik (PEERS_CACHE_TTL). Peer yang tak terjangkau -> online
        False + error (bukan gagal total). Bila peers.conf tidak ada,
        hanya entri lokal yang dikembalikan.
        """
        self._need_login(user)
        now = time.monotonic()
        cached = _PEERS_CACHE.get("data")
        if cached is not None and now - _PEERS_CACHE.get("ts", 0) < PEERS_CACHE_TTL:
            return 200, cached, None
        entries = []
        local = peer_status_data(self.config)
        local["id"] = "utama"
        local["name"] = "Mesin ini (utama)"
        local["local"] = True
        local["url"] = "http://%s:%d" % (
            self.config.get("server", "listen", "127.0.0.1"),
            self.config.getint("server", "port", 8080))
        entries.append(local)
        for peer in _read_peers_conf(self.config):
            entries.append(_poll_peer(peer))
        out = {"peers": entries,
               "cached_at": datetime.now(timezone.utc).isoformat()}
        _PEERS_CACHE["ts"] = now
        _PEERS_CACHE["data"] = out
        return 200, out, None

    # -- Telegram (interface bot + alert) ---------------------------
    def _telegram_paths(self):
        """(telegram.conf, alerts-state.json, alert-check.py)."""
        conf = self.config.get("paths", "telegram_conf",
                               TELEGRAM_CONF_DEFAULT)
        state = self.config.get("paths", "alerts_state",
                                ALERTS_STATE_DEFAULT)
        script = self.config.get("paths", "alert_check_script",
                                 ALERT_CHECK_SCRIPT_DEFAULT)
        return conf, state, script

    @staticmethod
    def _read_json_file(path):
        """Baca file JSON -> dict, atau None bila hilang/rusak/bukan dict."""
        try:
            with open(path, encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError):
            return None
        return raw if isinstance(raw, dict) else None

    def _read_telegram_conf(self):
        """Baca telegram.conf -> dict internal (termasuk token utuh).

        Dipakai HANYA server-side (getMe, tulis ulang). JANGAN pernah
        mengembalikan dict ini ke klien — pakai _telegram_config_public().
        File tidak ada / tidak bisa dibaca -> default kosong + flag."""
        path, _, _ = self._telegram_paths()
        out = {"token": "", "chat_id": "", "serial_stale_hours": 2,
               "alerts": {c: True for c in TELEGRAM_ALERT_CATEGORIES},
               "exists": False, "readable": False, "path": path}
        parser = configparser.ConfigParser()
        try:
            with open(path, encoding="utf-8") as fh:
                parser.read_file(fh)
        except FileNotFoundError:
            return out
        except (OSError, configparser.Error):
            out["exists"] = os.path.exists(path)
            return out
        out["exists"] = True
        out["readable"] = True
        out["token"] = (parser.get("telegram", "bot_token",
                                   fallback="") or "").strip()
        out["chat_id"] = (parser.get("telegram", "chat_id",
                                     fallback="") or "").strip()
        try:
            stale = int(parser.get("telegram", "serial_stale_hours",
                                   fallback="2") or 2)
        except ValueError:
            stale = 2
        out["serial_stale_hours"] = max(1, min(stale, 168))
        for cat in TELEGRAM_ALERT_CATEGORIES:
            raw = (parser.get("telegram", "alert_%s" % cat,
                              fallback="1") or "").strip().lower()
            out["alerts"][cat] = raw not in ("0", "false", "tidak", "off",
                                             "mati")
        return out

    def _telegram_config_public(self, raw):
        """Versi aman config untuk dikirim ke frontend: token TIDAK
        pernah utuh — hanya status terisi + 4 karakter terakhir."""
        token = raw.get("token") or ""
        return {
            "token_set": bool(token),
            "token_last4": token[-4:] if len(token) >= 4 else "",
            "chat_id": raw.get("chat_id") or "",
            "serial_stale_hours": raw.get("serial_stale_hours") or 2,
            "alerts": dict(raw.get("alerts") or {}),
            "exists": raw.get("exists", False),
            "readable": raw.get("readable", False),
        }

    def _telegram_bot_info(self, token):
        """GET getMe ke Bot API (server-side, token tidak keluar dari
        server). Kembalikan (info_dict_atau_None, error_atau_None)."""
        url = "https://api.telegram.org/bot%s/getMe" % token
        req = urllib.request.Request(url)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            return None, "Bot API HTTP %d" % exc.code
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return None, "tidak bisa menghubungi Bot API: %s" % str(exc)[:120]
        if not isinstance(data, dict) or data.get("ok") is not True:
            return None, "Bot API menolak token (ok=false)"
        result = data.get("result") or {}
        return {"id": result.get("id"),
                "username": result.get("username"),
                "first_name": result.get("first_name")}, None

    def _alert_timer_status(self):
        """Status timer alert-check via systemctl (read-only, seperti
        collectors.service_status). Kembalikan dict."""
        out = {"available": False, "active": False,
               "next_run": None, "last_run": None}
        rc, stdout, _ = _run(["/usr/bin/systemctl", "is-active",
                              "cegatan-alert-check.timer"], timeout=5)
        if rc != 0:
            return out
        out["available"] = True
        out["active"] = stdout.strip() == "active"
        rc, stdout, _ = _run(
            ["/usr/bin/systemctl", "show", "cegatan-alert-check.timer",
             "-p", "NextElapseUSecRealtime,LastTriggerUSec", "--value"],
            timeout=5)
        if rc == 0:
            lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
            if len(lines) >= 1 and lines[0] not in ("", "n/a"):
                out["next_run"] = lines[0]
            if len(lines) >= 2 and lines[1] not in ("", "n/a"):
                out["last_run"] = lines[1]
        return out

    def _telegram_bot_daemon_status(self):
        """Status daemon bot (cegatan-telegram-bot.service): enabled +
        active. Daemon HANYA boleh jalan di satu mesin per token —
        di mesin lain service dibiarkan DISABLED (file + unit tetap
        ter-deploy supaya fitur lengkap di repo)."""
        out = {"available": False, "enabled": False, "active": False}
        rc, stdout, _ = _run(["/usr/bin/systemctl", "is-enabled",
                              "cegatan-telegram-bot.service"], timeout=5)
        if rc == -1:
            return out
        out["available"] = True
        out["enabled"] = stdout.strip() == "enabled"
        rc, stdout, _ = _run(["/usr/bin/systemctl", "is-active",
                              "cegatan-telegram-bot.service"], timeout=5)
        if rc == 0:
            out["active"] = stdout.strip() == "active"
        return out

    def _read_alerts_state(self):
        """Baca alerts-state.json (ditulis alert-check.py)."""
        _, state_path, _ = self._telegram_paths()
        raw = self._read_json_file(state_path)
        if raw is None:
            return {"problems": {}, "serial": None, "serial_since": None,
                    "available": False}
        problems = raw.get("problems")
        if not isinstance(problems, dict):
            problems = {}
        return {"problems": problems, "serial": raw.get("serial"),
                "serial_since": raw.get("serial_since"),
                "available": True}

    def bot_approval_list(self, user):
        """GET /api/v1/bot-approval: daftar user bot pusat (pending dll)."""
        self._need_login(user)
        data = _bot_central_call(self.config, "GET", "/users")
        return 200, data.get("data", {}), None

    def bot_approval_action(self, user, body, ip, action):
        """POST /api/v1/bot-approval/approve|reject {id}."""
        self._need_write(user)
        uid = body.get("id")
        if not isinstance(uid, int) or uid == 0:
            raise ApiError(400, "id user bot harus angka")
        data = _bot_central_call(self.config, "POST", "/" + action,
                                 {"id": uid})
        try:
            write_audit(self.conn, user["username"], ip,
                        "bot_approval_" + action, None, {"id": uid})
        except Exception:
            pass
        return 200, data.get("data", {}), None

    def telegram_status(self, user):
        """Interface bot Telegram (menu Telegram, di tiap mesin).

        GET /api/v1/telegram (butuh login): info bot live (getMe),
        config (termasking), state alert (masalah aktif), status timer,
        status daemon bot. Token TIDAK PERNAH dikembalikan utuh."""
        self._need_login(user)
        raw = self._read_telegram_conf()
        bot = None
        bot_error = None
        if raw.get("token"):
            bot, bot_error = self._telegram_bot_info(raw["token"])
        elif raw.get("readable"):
            bot_error = "bot token belum diisi di telegram.conf"
        else:
            bot_error = ("telegram.conf tidak bisa dibaca user dashboard "
                         "(perlu mode 640 root:cegatan)")
        return 200, {
            "bot": bot,
            "bot_error": bot_error,
            "config": self._telegram_config_public(raw),
            "alerts_state": self._read_alerts_state(),
            "timer": self._alert_timer_status(),
            "bot_daemon": self._telegram_bot_daemon_status(),
            "alert_labels": dict(TELEGRAM_ALERT_LABELS),
        }, None

    def telegram_config_update(self, user, body, ip):
        """Ubah config bot Telegram (operator). Token baru HANYA
        diganti bila diisi non-kosong; string kosong = pertahankan token
        lama. PUT /api/v1/telegram/config (butuh CSRF + login)."""
        self._need_write(user)
        path, _, _ = self._telegram_paths()
        values = {}
        token = body.get("bot_token")
        if token is not None:
            token = str(token).strip()
            if token:
                if not re.match(r"^[0-9]+:[A-Za-z0-9_-]{20,}$", token):
                    raise ApiError(400, "format bot token tidak valid "
                                        "(harus <id>:<token>)")
                values["bot_token"] = token
        if "chat_id" in body:
            chat_id = str(body.get("chat_id") or "").strip()
            if chat_id and not re.match(r"^-?[0-9]{5,20}$", chat_id):
                raise ApiError(400, "chat_id harus angka (boleh negatif "
                                    "untuk grup)")
            values["chat_id"] = chat_id
        if "serial_stale_hours" in body:
            try:
                stale = int(body.get("serial_stale_hours"))
            except (ValueError, TypeError):
                raise ApiError(400, "serial_stale_hours harus angka")
            if stale < 1 or stale > 168:
                raise ApiError(400, "serial_stale_hours harus 1..168 jam")
            values["serial_stale_hours"] = str(stale)
        alerts = body.get("alerts")
        if isinstance(alerts, dict):
            for cat in TELEGRAM_ALERT_CATEGORIES:
                if cat in alerts:
                    values["alert_%s" % cat] = \
                        "1" if bool(alerts[cat]) else "0"
        if not values:
            raise ApiError(400, "tidak ada perubahan yang dikirim")
        _update_config_values(path, "telegram", values)
        # Audit TANPA nilai secret (token tidak pernah dicatat).
        write_audit(self.conn, user["username"], ip,
                    "telegram.config-update", None,
                    {"chat_id": values.get("chat_id", "-"),
                     "serial_stale_hours": values.get(
                         "serial_stale_hours", "-"),
                     "token_changed": "bot_token" in values,
                     "alerts_changed": sorted(
                         k for k in values if k.startswith("alert_"))})
        return 200, self._telegram_config_public(
            self._read_telegram_conf()), None

    def telegram_test(self, user, body, ip):
        """Kirim pesan uji via alert-check.py --test (operator).

        POST /api/v1/telegram/test (butuh CSRF + login). Script jalan
        sebagai user cegatan; telegram.conf harus bisa dibaca user itu
        (mode 640 root:cegatan)."""
        self._need_write(user)
        _, _, script = self._telegram_paths()
        if not os.path.isfile(script):
            raise ApiError(503, "script alert-check.py tidak ditemukan: %s"
                           % script)
        rc, out, err = _run(["/usr/bin/python3", script, "--test"],
                            timeout=30)
        sent = rc == 0
        write_audit(self.conn, user["username"], ip, "telegram.test", None,
                    {"sent": sent})
        return 200, {"sent": sent,
                     "output": (out or "").strip()[-500:],
                     "error": (err or "").strip()[-500:]}, None

    def stats_dns(self, user, query):
        self._need_login(user)
        # L3: clamp + ValueError eksplisit (minutes negatif -> LIMIT -1).
        try:
            minutes = int(query.get("minutes", ["60"])[0] or 60)
        except (ValueError, TypeError):
            raise ApiError(400, "parameter minutes harus angka")
        minutes = max(1, min(minutes, 1440))
        snap = collectors.collect_all(self.config, self.conn)
        dns = snap["dnsdist"] if snap["dnsdist"].get("status") == "ok" else {}
        unb = snap["unbound"] if snap["unbound"].get("status") == "ok" else {}
        raw = unb.get("raw", {}) if isinstance(unb.get("raw"), dict) else {}
        def _f(key, default=0):
            try:
                return int(float(raw.get(key, default) or 0))
            except (TypeError, ValueError):
                return default
        # Waktu rekursi Unbound dalam DETIK -> konversi ke ms (None bila
        # kuncinya tidak ada, bukan 0 palsu).
        _rt = raw.get("total.recursion.time.avg")
        try:
            avg_time_ms = round(float(_rt) * 1000, 1) if _rt is not None else None
        except (TypeError, ValueError):
            avg_time_ms = None
        # Latensi dnsdist (mikrodetik) -> ms (None bila dnsdist tidak jalan).
        _lat_us = dns.get("latency_avg_us")
        avg_latency_ms = (round(_lat_us / 1000.0, 1)
                          if isinstance(_lat_us, (int, float)) else None)
        # Ukuran cache Unbound (byte) -- hanya bila kuncinya ada di stats.
        _cs = None
        if "mem.cache.rrset" in raw or "mem.cache.message" in raw:
            _cs = _f("mem.cache.rrset") + _f("mem.cache.message")
        _total = int(dns.get("total", 0) or 0)
        _tcp = int(dns.get("tcp_queries", 0) or 0)
        _tls = int(dns.get("tls_queries", 0) or 0)
        _doh = int(dns.get("doh_queries", 0) or 0)
        _qps = collectors.qps_from_history(
            collectors.minute_history(self.conn, minutes=15))
        # Agregat dnstap (segar) untuk field yang TIDAK ada di statistik
        # dnsdist/Unbound: perincian qtype, domain terblokir terbanyak,
        # dan jumlah terblokir yang benar (dnsdist rule-drop selalu 0).
        _dnstap = read_dnstap_aggregates(self.config)
        _dn_ok = bool(_dnstap.get("available"))
        _dn_qtypes = (_dnstap.get("qtypes") if _dn_ok
                      and isinstance(_dnstap.get("qtypes"), dict) else {})
        _dn_top_blocked = (_dnstap.get("top_blocked_domains") if _dn_ok
                           and isinstance(
                               _dnstap.get("top_blocked_domains"), list)
                           else [])
        _dn_blocked = (int(_dnstap.get("blocked_queries", 0) or 0)
                       if _dn_ok else int(dns.get("blocked", 0) or 0))
        _dn_total = (int(_dnstap.get("total_queries", 0) or 0)
                     if _dn_ok else 0)
        return 200, {
            "traffic": {
                "total": _total,
                # QPS dari agregat per menit (dulu tidak ada -> "—").
                "qps": _qps["qps"],
                # UDP = sisa setelah TCP/TLS/DoH (dnsdist tidak memberi
                # hitungan UDP terpisah; UDP adalah transport default).
                "udp": max(_total - _tcp - _tls - _doh, 0),
                "tcp": _tcp,
                "tls": _tls,
                # DoT = TLS (alias agar frontend yang membaca "dot" terisi).
                "dot": _tls,
                "doh": _doh,
                # Perincian qtype dari dnstap (jendela 60 menit). dnsdist
                # web API tidak menyediakan hitungan per qtype, jadi tanpa
                # dnstap field ini tetap kosong ("—").
                "by_query_type": dict(_dn_qtypes),
                "a": int(_dn_qtypes.get("A", 0) or 0),
                "aaaa": int(_dn_qtypes.get("AAAA", 0) or 0),
                "mx": int(_dn_qtypes.get("MX", 0) or 0),
                "txt": int(_dn_qtypes.get("TXT", 0) or 0),
                "note": (None if _dn_qtypes else
                         "perincian per tipe query butuh log per query "
                         "(dnstap) yang aktif; dnsdist web API tidak "
                         "menyediakan hitungan per qtype"),
            },
            "enforcement": {
                "blocked": _dn_blocked,
                "allowed": max(_total - _dn_blocked, 0),
                # Penolakan ACL (acl-drops dnsdist) -- dulu tidak ada.
                "acl_refused": int(dns.get("acl_drops", 0) or 0),
                # Blokir dinamis/rate-limit dnsdist.
                "rate_limited": int(dns.get("dyn_blocked", 0) or 0),
                # Domain terblokir terbanyak (60 menit terakhir, dnstap).
                "top_blocked_domain": (
                    _dn_top_blocked[0].get("domain")
                    if _dn_top_blocked and isinstance(
                        _dn_top_blocked[0], dict) else None),
            },
            "recursion": {
                "recursed": _f("total.num.recursereplies"),
                # Alias: frontend membaca "recursive".
                "recursive": _f("total.num.recursereplies"),
                "cache_hits": _f("total.num.cachehits"),
                "cache_miss": _f("total.num.cachemiss"),
                "cache_hit_ratio": unb.get("cache_hit_ratio", 0.0),
                "prefetch": _f("total.num.prefetch"),
                "expired": _f("total.num.expired"),
                "recursion_time_avg": _rt,
                "avg_time_ms": avg_time_ms,
            },
            "results": {
                # Kode respons dari frontend dnsdist (yang benar-benar
                # diterima klien). Unbound tidak melaporkan servfail/
                # nxdomain di stats ini, jadi angka Unbound selalu 0.
                "servfail": int(dns.get("frontend_servfail", 0) or 0),
                "nxdomain": int(dns.get("frontend_nxdomain", 0) or 0),
                "noerror": int(dns.get("frontend_noerror", 0) or 0),
                "empty": int(dns.get("empty_queries", 0) or 0),
                # Gagal validasi DNSSEC: tidak dilaporkan Unbound maupun
                # dnsdist di setup ini (bogus tidak ada di stats) -- tetap
                # None agar frontend tampil "—" (bukan 0 palsu).
                "dnssec_fail": None,
                "rcodes": {
                    "NOERROR": int(dns.get("frontend_noerror", 0) or 0),
                    "SERVFAIL": int(dns.get("frontend_servfail", 0) or 0),
                    "NXDOMAIN": int(dns.get("frontend_nxdomain", 0) or 0),
                },
            },
            "performance": {
                "latency_avg_us": _lat_us,
                "avg_latency_ms": avg_latency_ms,
                "requestlist_avg": raw.get("total.requestlist.avg"),
                "requestlist_max": raw.get("total.requestlist.max"),
                # Antrean = ukuran rata-rata requestlist Unbound.
                "queue": raw.get("total.requestlist.avg"),
                "load": snap["system"].get("load1"),
                "mem_used_pct": snap["system"].get("mem_used_pct"),
                "memory_bytes": snap["system"].get("mem_used"),
                "cache_size": _cs,
            },
            "history": collectors.minute_history(self.conn, minutes=minutes),
            "dnsdist_status": snap["dnsdist"].get("status"),
            "unbound_status": snap["unbound"].get("status"),
        }, None

    # -- ACL -----------------------------------------------------------
    def _acl_rows(self):
        rows = self.conn.execute(
            "SELECT * FROM acl ORDER BY cidr").fetchall()
        return [dict(r) for r in rows]

    def _write_acl_file(self):
        rows = [r for r in self._acl_rows() if r["enabled"]]
        lines = [
            "-- acl.conf -- ditulis dashboard Cegatan. Jangan edit manual.",
            "-- Kebijakan: subnet di luar daftar ini DITOLAK oleh dnsdist.",
        ]
        for r in rows:
            # H1: group/note sudah divalidasi ketat di create/update, tapi
            # writer tetap memakai sanitize_comment sebagai lapis kedua —
            # komentar Lua tidak boleh mengandung newline.
            comment = " -- %s%s" % (
                sanitize_comment(r["group_name"], _ACL_GROUP_MAX),
                (": " + sanitize_comment(r["note"], _ACL_NOTE_MAX))
                if r["note"] else "")
            lines.append('addACL("%s")%s' % (r["cidr"], comment))
        atomic_write(self.config.get("paths", "dnsdist_acl",
                                     "/etc/dnsdist/acl.conf"),
                     "\n".join(lines) + "\n")

    def acl_list(self, user):
        self._need_login(user)
        return 200, {"items": self._acl_rows(),
                     "policy": "default-deny: subnet di luar daftar ditolak"}, None

    def acl_create(self, user, body, ip):
        self._need_write(user)
        cidr = validate_cidr(body.get("cidr"))
        # H1: whitelist karakter + batas panjang (group 64, note 200).
        group = _validate_acl_text(
            (body.get("group_name") or "pelanggan"), "group_name",
            _ACL_GROUP_MAX) or "pelanggan"
        note = _validate_acl_text(
            body.get("note") or "", "note", _ACL_NOTE_MAX)
        enabled = 1 if body.get("enabled", True) else 0
        now = auth.now_iso()
        try:
            cur = self.conn.execute(
                "INSERT INTO acl (cidr, group_name, note, enabled, created_by,"
                " created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (cidr, group, note, enabled, user["username"], now, now))
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise ApiError(409, "CIDR sudah ada di ACL: %s" % cidr)
        row = dict(self.conn.execute(
            "SELECT * FROM acl WHERE id = ?", (cur.lastrowid,)).fetchone())
        self._write_acl_file()
        ok, detail = reload_dnsdist(self.config)
        write_audit(self.conn, user["username"], ip, "acl.create",
                    None, row)
        return 200, {"item": row, "reload": {"ok": ok, "detail": detail}}, None

    def acl_update(self, user, acl_id, body, ip):
        self._need_write(user)
        old = self.conn.execute(
            "SELECT * FROM acl WHERE id = ?", (acl_id,)).fetchone()
        if not old:
            raise ApiError(404, "entri ACL tidak ditemukan")
        old = dict(old)
        cidr = validate_cidr(body.get("cidr", old["cidr"]))
        # H1: validasi yang sama dengan acl_create.
        group = _validate_acl_text(
            body.get("group_name", old["group_name"]), "group_name",
            _ACL_GROUP_MAX) or "pelanggan"
        note = _validate_acl_text(
            body.get("note", old["note"]), "note", _ACL_NOTE_MAX)
        enabled = 1 if body.get("enabled", old["enabled"]) else 0
        self.conn.execute(
            "UPDATE acl SET cidr=?, group_name=?, note=?, enabled=?,"
            " updated_at=? WHERE id=?",
            (cidr, group, note, enabled, auth.now_iso(), acl_id))
        self.conn.commit()
        row = dict(self.conn.execute(
            "SELECT * FROM acl WHERE id = ?", (acl_id,)).fetchone())
        self._write_acl_file()
        ok, detail = reload_dnsdist(self.config)
        write_audit(self.conn, user["username"], ip, "acl.update", old, row)
        return 200, {"item": row, "reload": {"ok": ok, "detail": detail}}, None

    def acl_delete(self, user, acl_id, ip):
        self._need_write(user)
        old = self.conn.execute(
            "SELECT * FROM acl WHERE id = ?", (acl_id,)).fetchone()
        if not old:
            raise ApiError(404, "entri ACL tidak ditemukan")
        old = dict(old)
        self.conn.execute("DELETE FROM acl WHERE id = ?", (acl_id,))
        self.conn.commit()
        self._write_acl_file()
        ok, detail = reload_dnsdist(self.config)
        write_audit(self.conn, user["username"], ip, "acl.delete", old, None)
        return 200, {"deleted": old, "reload": {"ok": ok, "detail": detail}}, None

    # -- Blacklist (baca + cari) ---------------------------------------
    def blacklist_status(self, user, query):
        self._need_login(user)
        main = self.config.get("paths", "cdb_main", "/var/lib/dnsdist/trustpositif.cdb")
        # SATU file efektif trustpositif.cdb (Kominfo + custom digabung merge).
        # TIDAK ada lagi CDB custom terpisah: info "custom" di bawah diambil dari
        # daftar gabungan custom (lists/custom-domains.txt) + manifest merge.
        custom_list = self.config.get(
            "paths", "custom_domains",
            os.path.join(_lists_dir(self.config), "custom-domains.txt"))
        merge = read_merge_manifest(self.config)
        eff = _read_sinkhole_config(self.config)
        sync_status = read_sync_status(self.config)
        # Sync langsung (tanpa relay): siap/tidak + catatan — digabung ke
        # sync_status agar kartu status sync (yang membaca o.sync_status)
        # bisa menampilkan tombol kedua. Jangan kirim path key ke browser.
        sync_status["direct_ready"], sync_status["direct_note"] = \
            _direct_sync_ready(self.config)
        data = {
            "main": dict(_file_info(main),
                         records=_cdb_count(main),
                         source="Kominfo (slave AXFR) + custom — satu file efektif"),
            "custom": dict(_file_info(custom_list),
                           records=_count_lines(custom_list),
                           source="blacklist custom (gabung di trustpositif.cdb)"),
            # Sinkhole AKTIF saat ini (bukan konstanta lama).
            "sinkhole": eff["target"],
            "sinkhole_mode": eff["mode"],
            "sinkhole_ips": ["139.255.196.196", "182.23.79.195"],
            "sync_runs": collectors.sync_runs(self.config, limit=10),
            "sync_status": sync_status,
            # SATU file efektif trustpositif.cdb: rincian per sumber dari
            # merge-manifest.json (lihat read_merge_manifest).
            "merge": merge,
            # Panel info file sumber (Fitur 2): metadata per sumber.
            "sources_info": build_sources_info(self.config, self.conn),
        }
        q = (query.get("q", [""])[0] or "").strip().lower()
        if q:
            domain = validate_domain(q)
            # Lookup suffix-aware di SATU CDB efektif (lihat _cdb_lookup).
            found_main, err_main = _cdb_lookup(main, domain)
            # Apakah domain (atau suffix induknya) berasal dari daftar
            # custom? Dicek di custom-domains.txt, bukan di CDB kedua.
            found_custom = _grep_suffix(custom_list, domain)
            if found_custom is None:
                found_custom = False
            wl = self.conn.execute(
                "SELECT * FROM whitelist WHERE domain = ?", (domain,)).fetchone()
            blocked = bool(found_main) and wl is None
            # Asal domain: hanya bila terblokir; bila tidak terblokir,
            # sources = []. Bila daftar per sumber belum ada, asal =
            # "unknown" (lihat domain_sources).
            sources = domain_sources(self.config, domain) if blocked else []
            data["lookup"] = {
                "domain": domain,
                "blocked_main": found_main,
                "blocked_custom": found_custom,
                "whitelisted": dict(wl) if wl else None,
                "blocked": blocked,
                "sources": sources,
                "lookup_error": err_main,
            }
        return 200, data, None

    def blacklist_sync_now(self, user, ip):
        """Sync manual dari slave Kominfo: jalankan script relay di host relay
        via SSH, di latar belakang. Sync penuh butuh menit, jadi respons
        HTTP (202) tidak menunggu selesai — progres dipantau lewat kartu
        status sync (sync-status.json) dan log relay.

        Config [relay]: relay_host, relay_port (default 22), relay_user
        (default root), relay_ssh_key, relay_script (default
        /opt/cegatan/scripts/relay-sync-kominfo.sh), relay_log. Bila
        relay_host / relay_ssh_key tidak ada -> 503 dengan pesan jelas.
        Path script relay diambil dari config apa adanya; bila file itu
        tidak ada di host relay, itu urusan operator (terlihat di log relay).
        Timeout SSH untuk memulai koneksi (bukan untuk selesai): 15 detik.
        """
        self._need_write(user)
        relay_host = (self.config.get("relay", "relay_host", "") or "").strip()
        relay_port = self.config.getint("relay", "relay_port", 22)
        relay_user = (self.config.get("relay", "relay_user", "root") or "").strip() or "root"
        relay_key = (self.config.get("relay", "relay_ssh_key", "") or "").strip()
        relay_script = (self.config.get("relay", "relay_script",
                        "/opt/cegatan/scripts/relay-sync-kominfo.sh") or "").strip()
        relay_log = (self.config.get("relay", "relay_log",
                     "/var/log/cegatan/relay-manual.log") or "").strip()
        if not relay_host:
            raise ApiError(
                503, "relay SSH belum dikonfigurasi — isi [relay] relay_host di "
                     "cegatan.conf (lihat README bagian relay host)")
        if not relay_key or not os.path.isfile(relay_key):
            # L1: jangan bocorkan path key ke klien.
            raise ApiError(
                503, "relay SSH belum dikonfigurasi — relay_ssh_key tidak ada "
                     "atau file tidak ditemukan (periksa [relay] di "
                     "cegatan.conf)")
        if not relay_script:
            raise ApiError(
                503, "relay SSH belum dikonfigurasi — relay_script kosong di "
                     "[relay] cegatan.conf")
        try:
            os.makedirs(os.path.dirname(relay_log) or ".", exist_ok=True)
            log_fh = open(relay_log, "a", encoding="utf-8")
        except OSError:
            # L1: jangan bocorkan path log ke klien.
            raise ApiError(503, "tidak bisa menulis log relay "
                                "(periksa [relay] di cegatan.conf)")
        # H8: pin host key host relay -- jangan accept-new (MITM pada koneksi
        # pertama meracuni known_hosts). /etc/cegatan/known_hosts berisi
        # fingerprint host relay yang terverifikasi (diisi saat deploy).
        ssh_cmd = ["ssh", "-i", relay_key, "-p", str(relay_port),
                   "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
                   "-o", "StrictHostKeyChecking=yes",
                   "-o", "UserKnownHostsFile=/etc/cegatan/known_hosts",
                   "%s@%s" % (relay_user, relay_host),
                   "%s --force" % relay_script]
        try:
            log_fh.write("--- sync manual dipicu %s oleh %s (script: %s) ---\n"
                         % (auth.now_iso(), user["username"], relay_script))
            log_fh.flush()
            proc = subprocess.Popen(
                ssh_cmd, stdin=subprocess.DEVNULL,
                stdout=log_fh, stderr=subprocess.STDOUT,
                start_new_session=True, close_fds=True)
        except OSError as exc:
            log_fh.close()
            raise ApiError(503, "gagal menjalankan ssh ke host relay: %s" % exc)
        finally:
            # Anak proses mewarisi fd log; menutup di induk tidak memutus
            # penulisan log oleh ssh.
            try:
                log_fh.close()
            except OSError:
                pass
        write_audit(self.conn, user["username"], ip, "blacklist.sync-now",
                    None, {"relay_host": relay_host, "relay_port": relay_port,
                           "relay_user": relay_user, "script": relay_script,
                           "pid": proc.pid, "log": relay_log})
        return 202, {
            "started": True,
            "message": "Sync manual dari slave Kominfo dimulai di latar "
                       "belakang; sync penuh butuh beberapa menit. Pantau "
                       "kartu status sync atau log %s." % relay_log,
            "relay_host": relay_host,
            "script": relay_script,
            "log": relay_log,
        }, None

    def blacklist_sync_direct(self, user, ip):
        """Sync manual LANGSUNG dari slave Kominfo (tanpa relay host):
        appliance SSH sendiri ke slave, AXFR, parse, merge lokal.
        Sama dengan mode SYNC_LOKAL installer (timer cegatan-sync-kominfo
        tiap 6 jam) tapi dipicu manual on-demand dari dashboard.

        MEKANISME (penting): endpoint ini TIDAK menjalankan script sync
        langsung sebagai anak dashboard. Dashboard jalan sebagai user
        cegatan dengan ProtectSystem=strict — anak prosesnya mewarisi
        mount namespace read-only, sehingga script sync (butuh tulis
        /var/lib/dnsdist + /var/lock/cegatan + /root/.ssh) GAGAL bila
        dijalankan langsung, walau via sudo shim (dibuktikan 6 Des
        2026: "Read-only file system" di /var/lock/cegatan). Sebagai
        gantinya endpoint memicu service systemd oneshot
        cegatan-sync-kominfo-manual.service via `systemctl start`
        (lewat shim /opt/cegatan/bin/systemctl, pola yang sama seperti
        restart dnsdist): service itu jalan DI LUAR sandbox dashboard
        (User=root, ReadWritePaths sendiri) dan menjalankan
        sync-kominfo-axfr.sh --force. JANGAN panggil script sync
        langsung dari dashboard, dan JANGAN longgarkan ReadWritePaths
        dashboard ke /var/lib/dnsdist atau /root/.ssh.

        Config [relay]: slave_host (default 10.1.1.34), slave_ssh_key,
        known_hosts_file (default /etc/cegatan/known_hosts), direct_log
        (default /var/log/cegatan/sync-direct-manual.log — catatan
        pemicu manual; log detail sync ada di
        /var/log/cegatan/sync-kominfo-axfr.log + journal service).
        Prasyarat gagal -> 503 dengan pesan jelas (bukan crash).
        slave_ssh_key TIDAK dicek di sini (dashboard sebagai user
        cegatan tidak bisa membaca /root/.ssh) — validasi key adalah
        tugas script sync (jalan sebagai root di service manual) yang
        akan die dengan pesan jelas di log bila key tidak ditemukan.
        Bila slave_ssh_key kosong: izinkan lanjut (script memakai key
        default SSH root). Sync penuh butuh menit, jadi respons HTTP
        (202) tidak menunggu selesai — progres dipantau lewat kartu
        status sync dan log sync.
        """
        self._need_write(user)
        slave_host = (self.config.get("relay", "slave_host", "10.1.1.34")
                      or "").strip() or "10.1.1.34"
        direct_log = (self.config.get("relay", "direct_log",
                                      DIRECT_LOG_DEFAULT)
                      or "").strip() or DIRECT_LOG_DEFAULT
        ready, note = _direct_sync_ready(self.config)
        if not ready:
            # L1: jangan bocorkan path key/log ke klien.
            raise ApiError(503, "sync langsung belum siap — %s "
                                "(periksa [relay] di cegatan.conf)" % note)
        try:
            os.makedirs(os.path.dirname(direct_log) or ".", exist_ok=True)
            log_fh = open(direct_log, "a", encoding="utf-8")
        except OSError:
            # L1: jangan bocorkan path log ke klien.
            raise ApiError(503, "tidak bisa menulis log sync langsung "
                                "(periksa [relay] di cegatan.conf)")
        try:
            log_fh.write("--- sync langsung manual dipicu %s oleh %s "
                         "(slave: %s, service: %s) ---\n"
                         % (auth.now_iso(), user["username"], slave_host,
                            DIRECT_SYNC_SERVICE))
            log_fh.flush()
            # "systemctl" diselesaikan via PATH service (/opt/cegatan/bin
            # paling depan) ke shim yang memvalidasi perintah lalu sudo.
            # systemctl start kembali segera (service oneshot jalan di
            # latar belakang); Popen di sini hanya untuk memicu start.
            proc = subprocess.Popen(
                ["systemctl", "start", DIRECT_SYNC_SERVICE],
                stdin=subprocess.DEVNULL,
                stdout=log_fh, stderr=subprocess.STDOUT,
                start_new_session=True, close_fds=True)
        except OSError as exc:
            log_fh.close()
            raise ApiError(503, "gagal memicu sync langsung: %s" % exc)
        finally:
            # Anak proses mewarisi fd log; menutup di induk tidak memutus
            # penulisan log oleh systemctl.
            try:
                log_fh.close()
            except OSError:
                pass
        write_audit(self.conn, user["username"], ip, "blacklist.sync-direct",
                    None, {"slave_host": slave_host, "pid": proc.pid,
                           "service": DIRECT_SYNC_SERVICE, "log": direct_log})
        return 202, {
            "started": True,
            "mode": "direct",
            "message": "Sync langsung dari slave Kominfo dimulai di latar "
                       "belakang; sync penuh butuh beberapa menit. Pantau "
                       "kartu status sync atau log "
                       "/var/log/cegatan/sync-kominfo-axfr.log.",
            "slave_host": slave_host,
            "service": DIRECT_SYNC_SERVICE,
            "log": direct_log,
        }, None

    # -- Blacklist custom (sumber) -------------------------------------
    def _sources_rows(self):
        rows = self.conn.execute(
            "SELECT * FROM blacklist_sources ORDER BY name").fetchall()
        return [dict(r) for r in rows]

    def _write_custom_sources_file(self):
        path = self.config.get("paths", "custom_sources",
                               "/etc/cegatan/custom-sources.json")
        sources = self._sources_rows()
        # Sumber khusus "manual" (input domain langsung operator, tanpa
        # URL) tidak tinggal di DB — tapi entrinya WAJIB ada di
        # custom-sources.json supaya merge selalu menyertakan
        # lists/custom/manual.txt. Hanya ditambahkan bila file daftarnya
        # ada.
        if os.path.isfile(_manual_list_path(self.config)):
            sources = sources + [{
                "id": 0, "name": "manual", "url": None,
                "format": "plain", "kind": "manual", "enabled": 1,
                "last_run": None, "last_status": None}]
        atomic_write(path, json.dumps(
            {"sources": sources}, indent=2, ensure_ascii=False) + "\n")

    def sources_list(self, user):
        self._need_login(user)
        return 200, {"items": self._sources_rows()}, None

    def sources_create(self, user, body, ip):
        self._need_write(user)
        name = (body.get("name") or "").strip()
        # L7: batas panjang name 64, url 2048 (url divalidasi penuh di
        # validate_source_url).
        if not name or len(name) > 64:
            raise ApiError(400, "name wajib diisi, maks 64 karakter")
        url = validate_source_url(body.get("url"))
        fmt = (body.get("format") or "plain").strip()
        if fmt not in ("plain", "hosts", "rpz", "mixed", "csv"):
            raise ApiError(400, "format tidak dikenal: %s" % fmt)
        try:
            cur = self.conn.execute(
                "INSERT INTO blacklist_sources (name, url, format, enabled)"
                " VALUES (?, ?, ?, ?)",
                (name, url, fmt, 1 if body.get("enabled", True) else 0))
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise ApiError(409, "sumber sudah ada: %s" % name)
        row = dict(self.conn.execute(
            "SELECT * FROM blacklist_sources WHERE id = ?",
            (cur.lastrowid,)).fetchone())
        self._write_custom_sources_file()
        write_audit(self.conn, user["username"], ip, "blacklist-source.create",
                    None, row)
        return 200, {"item": row}, None

    def _trigger_merge_rebuild(self, user):
        """Picu rebuild CDB gabungan di latar belakang: jalankan
        merge-blacklist.sh (SATU-SATUNYA penulis trustpositif.cdb) tanpa
        memblokir respons; log ke merge-manual.log. Bila script belum
        ada, kembalikan status jelas bahwa merge akan jalan pada sync
        berikutnya."""
        scripts = self.config.get("paths", "scripts_dir", "/opt/cegatan/scripts")
        script = os.path.join(scripts, "merge-blacklist.sh")
        log_path = (self.config.get("paths", "merge_log",
                                    MERGE_LOG_DEFAULT) or MERGE_LOG_DEFAULT)
        if not (os.path.isfile(script) and os.access(script, os.X_OK)):
            return {"triggered": False, "script": script,
                    "detail": "script merge-blacklist.sh belum tersedia di %s"
                              " — CDB gabungan akan di-rebuild pada sync "
                              "berikutnya" % scripts}
        try:
            os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
            log_fh = open(log_path, "a", encoding="utf-8")
        except OSError as exc:
            return {"triggered": False, "script": script, "log": log_path,
                    "detail": "tidak bisa menulis log merge %s: %s"
                              % (log_path, exc)}
        try:
            log_fh.write("--- rebuild merge dipicu %s oleh %s ---\n"
                         % (auth.now_iso(), user["username"]))
            log_fh.flush()
            proc = subprocess.Popen(
                [script], stdin=subprocess.DEVNULL,
                stdout=log_fh, stderr=subprocess.STDOUT,
                start_new_session=True, close_fds=True)
        except OSError as exc:
            log_fh.close()
            return {"triggered": False, "script": script, "log": log_path,
                    "detail": "gagal menjalankan merge-blacklist.sh: %s" % exc}
        finally:
            # Anak proses mewarisi fd log; menutup di induk tidak memutus
            # penulisan log oleh script.
            try:
                log_fh.close()
            except OSError:
                pass
        return {"triggered": True, "script": script, "log": log_path,
                "pid": proc.pid,
                "detail": "rebuild CDB gabungan dimulai di latar belakang; "
                          "pantau log %s" % log_path}

    def sources_update(self, user, src_id, body, ip):
        self._need_write(user)
        old = self.conn.execute(
            "SELECT * FROM blacklist_sources WHERE id = ?", (src_id,)).fetchone()
        if not old:
            raise ApiError(404, "sumber tidak ditemukan")
        old = dict(old)
        name = (body.get("name", old["name"]) or "").strip()
        if not name or len(name) > 64:
            raise ApiError(400, "name wajib diisi, maks 64 karakter")
        # H3: sources_update sebelumnya TANPA validasi URL sama sekali.
        url = validate_source_url(body.get("url", old["url"]))
        fmt = (body.get("format", old["format"]) or "plain").strip()
        if fmt not in ("plain", "hosts", "rpz", "mixed", "csv"):
            raise ApiError(400, "format tidak dikenal: %s" % fmt)
        enabled = 1 if body.get("enabled", old["enabled"]) else 0
        self.conn.execute(
            "UPDATE blacklist_sources SET name=?, url=?, format=?, enabled=?"
            " WHERE id=?", (name, url, fmt, enabled, src_id))
        self.conn.commit()
        row = dict(self.conn.execute(
            "SELECT * FROM blacklist_sources WHERE id = ?", (src_id,)).fetchone())
        self._write_custom_sources_file()
        # Perubahan status aktif/nonaktif mengubah isi CDB gabungan:
        # picu rebuild merge (latar belakang, tidak memblokir respons).
        # Perubahan lain (nama/url/format) tidak memicu rebuild.
        if bool(old["enabled"]) != bool(enabled):
            rebuild = self._trigger_merge_rebuild(user)
        else:
            rebuild = {"triggered": False,
                       "detail": "tidak ada perubahan status aktif — "
                                 "CDB gabungan tidak perlu di-rebuild"}
        write_audit(self.conn, user["username"], ip, "blacklist-source.update",
                    old, dict(row, rebuild=rebuild))
        return 200, {"item": row, "rebuild": rebuild}, None

    def sources_delete(self, user, src_id, ip):
        self._need_write(user)
        old = self.conn.execute(
            "SELECT * FROM blacklist_sources WHERE id = ?", (src_id,)).fetchone()
        if not old:
            raise ApiError(404, "sumber tidak ditemukan")
        old = dict(old)
        self.conn.execute("DELETE FROM blacklist_sources WHERE id = ?", (src_id,))
        self.conn.commit()
        self._write_custom_sources_file()
        write_audit(self.conn, user["username"], ip, "blacklist-source.delete",
                    old, None)
        return 200, {"deleted": old}, None

    def sources_download_now(self, user, src_id, ip):
        """Pemicu unduh sekarang: helper sync-custom bila ada."""
        self._need_write(user)
        row = self.conn.execute(
            "SELECT * FROM blacklist_sources WHERE id = ?", (src_id,)).fetchone()
        if not row:
            raise ApiError(404, "sumber tidak ditemukan")
        row = dict(row)
        # H3: validasi ulang URL tersimpan sebelum memicu unduh — URL yang
        # lolos dulu bisa sudah tidak lolos aturan sekarang (mis. DNS
        # berubah ke IP privat).
        validate_source_url(row["url"])
        scripts = self.config.get("paths", "scripts_dir", "/opt/cegatan/scripts")
        helper = os.path.join(scripts, "sync-custom")
        if not (os.path.isfile(helper) and os.access(helper, os.X_OK)):
            raise ApiError(
                503, "helper sync-custom belum tersedia di %s; unduh manual "
                     "oleh script sync (subagent lain) belum terpasang" % scripts)
        rc, out, err = _run([helper, row["name"]], timeout=300)
        status = "ok" if rc == 0 else "failed"
        self.conn.execute(
            "UPDATE blacklist_sources SET last_run=?, last_status=? WHERE id=?",
            (auth.now_iso(), status, src_id))
        self.conn.commit()
        write_audit(self.conn, user["username"], ip,
                    "blacklist-source.download-now", row,
                    {"name": row["name"], "status": status,
                     "output": (out or err or "").strip()[-2000:]})
        return 200, {"source": row["name"], "status": status,
                     "output": (out or err or "").strip()[-2000:]}, None

    # -- Domain custom langsung (sumber "manual") ----------------------
    # Isian domain langsung operator, TANPA menunggu sync Kominfo.
    # Disimpan di lists/custom/manual.txt (sorted dedup); karena
    # manual.txt adalah file daftar yang dibaca merge setiap kali,
    # entri TIDAK hilang saat sync Kominfo berikutnya membangun ulang
    # CDB — merge selalu menyertakannya selama sumber "manual" aktif.
    def _parse_domains_body(self, body):
        """Terima {"domains": [...]} dan/atau {"text": "..."}; kembalikan
        list string mentah (satu per baris). M6: text maks 64 KB."""
        raw = []
        if isinstance(body.get("domains"), list):
            raw.extend(body["domains"])
        if isinstance(body.get("text"), str):
            if len(body["text"]) > 65536:
                raise ApiError(400, "text maks 64 KB per request")
            raw.extend(body["text"].splitlines())
        return raw

    def custom_domains_list(self, user, query):
        self._need_login(user)
        q = (query.get("q", [""])[0] or "").strip().lower()
        # L3: ValueError int() -> 400 yang jelas, offset di-clamp >= 0.
        try:
            limit = int(query.get("limit", ["100"])[0] or 100)
            offset = int(query.get("offset", ["0"])[0] or 0)
        except (ValueError, TypeError):
            raise ApiError(400, "parameter limit/offset harus angka")
        limit = max(1, min(limit, 500))
        offset = max(0, offset)
        domains = _read_manual_domains(self.config)
        if q:
            domains = [d for d in domains if q in d]
        total = len(domains)
        return 200, {"items": domains[offset:offset + limit],
                     "total": total, "limit": limit,
                     "offset": offset}, None

    def custom_domains_add(self, user, body, ip):
        """Tambah domain ke manual.txt + picu rebuild merge (latar
        belakang) agar langsung berlaku; kembalikan jumlah yang
        ditambah / duplikat / tidak valid."""
        self._need_write(user)
        raw = self._parse_domains_body(body)
        if not raw:
            raise ApiError(
                400, "isi domains (list) atau text (satu domain per baris)")
        # M6: maks 1.000 domain per request.
        if len(raw) > 1000:
            raise ApiError(400, "maks 1.000 domain per request")
        existing = set(_read_manual_domains(self.config))
        added, skipped, invalid = [], [], []
        for item in raw:
            cand = (item or "").strip().lower().rstrip(".")
            if not cand:
                continue
            try:
                dom = validate_domain(cand)
            except ApiError:
                invalid.append(cand)
                continue
            if dom in existing:
                skipped.append(dom)
            else:
                existing.add(dom)
                added.append(dom)
        if added:
            _write_manual_domains(self.config, sorted(existing))
            # Pastikan entri sumber "manual" ada di custom-sources.json.
            self._write_custom_sources_file()
            rebuild = self._trigger_merge_rebuild(user)
        else:
            rebuild = {"triggered": False,
                       "detail": "tidak ada domain baru — CDB gabungan "
                                 "tidak perlu di-rebuild"}
        write_audit(self.conn, user["username"], ip,
                    "blacklist-custom-domain.add", None,
                    {"added": added, "skipped_duplicate": skipped,
                     "invalid": invalid, "rebuild": rebuild})
        return 200, {"added": len(added), "added_domains": added,
                     "skipped_duplicate": len(skipped),
                     "skipped_domains": skipped,
                     "invalid": invalid, "rebuild": rebuild}, None

    def custom_domains_delete(self, user, body, ip):
        """Hapus domain dari manual.txt (un-blacklist) + picu rebuild
        merge bila ada yang terhapus."""
        self._need_write(user)
        raw = self._parse_domains_body(body)
        if not raw:
            raise ApiError(
                400, "isi domains (list) atau text (satu domain per baris)")
        # M6: maks 1.000 domain per request.
        if len(raw) > 1000:
            raise ApiError(400, "maks 1.000 domain per request")
        existing = set(_read_manual_domains(self.config))
        removed, not_found = [], []
        for item in raw:
            cand = (item or "").strip().lower().rstrip(".")
            if not cand:
                continue
            try:
                dom = validate_domain(cand)
            except ApiError:
                not_found.append(cand)
                continue
            if dom in existing:
                existing.discard(dom)
                removed.append(dom)
            else:
                not_found.append(dom)
        if removed:
            _write_manual_domains(self.config, sorted(existing))
            self._write_custom_sources_file()
            rebuild = self._trigger_merge_rebuild(user)
        else:
            rebuild = {"triggered": False,
                       "detail": "tidak ada domain yang terhapus — CDB "
                                 "gabungan tidak perlu di-rebuild"}
        write_audit(self.conn, user["username"], ip,
                    "blacklist-custom-domain.delete", None,
                    {"removed": removed, "not_found": not_found,
                     "rebuild": rebuild})
        return 200, {"removed": len(removed), "removed_domains": removed,
                     "not_found": not_found, "rebuild": rebuild}, None

    # -- Whitelist -------------------------------------------------------
    def _whitelist_rows(self):
        rows = self.conn.execute(
            "SELECT * FROM whitelist ORDER BY domain").fetchall()
        return [dict(r) for r in rows]

    def _write_whitelist_file(self):
        rows = self._whitelist_rows()
        now = auth.now_wib()
        lines = [
            "-- whitelist.lua -- ditulis dashboard Cegatan. Jangan edit manual.",
            "-- Whitelist selalu menang atas blacklist.",
            "whitelist = newSuffixMatchNode()",
        ]
        for r in rows:
            if r["expires_at"]:
                try:
                    exp = datetime.fromisoformat(r["expires_at"])
                    if exp.tzinfo is None:
                        exp = exp.replace(tzinfo=auth.WIB)
                    if exp <= now:
                        continue  # kedaluwarsa: tidak ditulis ke file aktif
                except ValueError:
                    pass
            # M5: reason masuk ke komentar Lua — sanitasi \r juga (kode
            # lama hanya mengganti \n) + batasi panjang.
            lines.append('whitelist:add("%s")  -- %s' % (
                r["domain"], sanitize_comment(r["reason"], 200)))
        atomic_write(self.config.get("paths", "whitelist",
                                     "/etc/dnsdist/whitelist.lua"),
                     "\n".join(lines) + "\n")

    def whitelist_list(self, user):
        self._need_login(user)
        return 200, {"items": self._whitelist_rows()}, None

    def whitelist_create(self, user, body, ip):
        self._need_write(user)
        domain = validate_domain(body.get("domain"))
        reason = (body.get("reason") or "").strip()
        if not reason:
            raise ApiError(400, "reason wajib diisi")
        if len(reason) > 200:
            raise ApiError(400, "reason maks 200 karakter")
        expires = parse_iso_date(body.get("expires_at"), "expires_at")
        now = auth.now_iso()
        try:
            cur = self.conn.execute(
                "INSERT INTO whitelist (domain, reason, expires_at, created_by,"
                " created_at) VALUES (?, ?, ?, ?, ?)",
                (domain, reason, expires, user["username"], now))
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise ApiError(409, "domain sudah ada di whitelist: %s" % domain)
        row = dict(self.conn.execute(
            "SELECT * FROM whitelist WHERE id = ?", (cur.lastrowid,)).fetchone())
        self._write_whitelist_file()
        ok, detail = reload_dnsdist(self.config)
        write_audit(self.conn, user["username"], ip, "whitelist.create", None, row)
        return 200, {"item": row, "reload": {"ok": ok, "detail": detail}}, None

    def whitelist_update(self, user, wl_id, body, ip):
        self._need_write(user)
        old = self.conn.execute(
            "SELECT * FROM whitelist WHERE id = ?", (wl_id,)).fetchone()
        if not old:
            raise ApiError(404, "entri whitelist tidak ditemukan")
        old = dict(old)
        domain = validate_domain(body.get("domain", old["domain"]))
        reason = (body.get("reason", old["reason"]) or "").strip()
        if not reason:
            raise ApiError(400, "reason wajib diisi")
        if len(reason) > 200:
            raise ApiError(400, "reason maks 200 karakter")
        expires = parse_iso_date(body.get("expires_at", old["expires_at"]),
                                 "expires_at")
        self.conn.execute(
            "UPDATE whitelist SET domain=?, reason=?, expires_at=? WHERE id=?",
            (domain, reason, expires, wl_id))
        self.conn.commit()
        row = dict(self.conn.execute(
            "SELECT * FROM whitelist WHERE id = ?", (wl_id,)).fetchone())
        self._write_whitelist_file()
        ok, detail = reload_dnsdist(self.config)
        write_audit(self.conn, user["username"], ip, "whitelist.update", old, row)
        return 200, {"item": row, "reload": {"ok": ok, "detail": detail}}, None

    def whitelist_delete(self, user, wl_id, ip):
        self._need_write(user)
        old = self.conn.execute(
            "SELECT * FROM whitelist WHERE id = ?", (wl_id,)).fetchone()
        if not old:
            raise ApiError(404, "entri whitelist tidak ditemukan")
        old = dict(old)
        self.conn.execute("DELETE FROM whitelist WHERE id = ?", (wl_id,))
        self.conn.commit()
        self._write_whitelist_file()
        ok, detail = reload_dnsdist(self.config)
        write_audit(self.conn, user["username"], ip, "whitelist.delete", old, None)
        return 200, {"deleted": old, "reload": {"ok": ok, "detail": detail}}, None

    # -- Blokir kustom cepat (Fitur 5) ----------------------------------
    # JANGAN pakai merge-blacklist.sh di sini: rebuild CDB 10 jt record
    # terlalu lambat untuk 1 domain. Jalur cepat: file
    # /var/lib/dnsdist/custom-block.txt (1 domain/baris) + SuffixMatchNode
    # customBlock di dnsdist.conf yang dicek SETELAH whitelist dan
    # SEBELUM lookup CDB; perubahan berlaku setelah restart dnsdist
    # (reload_dnsdist di bawah — restart, BUKAN reload SIGHUP).
    def custom_block_list(self, user):
        self._need_login(user)
        domains = _read_custom_block(self.config)
        return 200, {"items": domains, "total": len(domains),
                     "file": self.config.get("paths", "custom_block",
                                            CUSTOM_BLOCK_DEFAULT)}, None

    def custom_block_add(self, user, body, ip):
        """Tambah domain ke blokir kustom cepat + restart dnsdist."""
        self._need_write(user)
        raw = self._parse_domains_body(body)
        if not raw:
            raise ApiError(
                400, "isi domains (list) atau text (satu domain per baris)")
        if len(raw) > 1000:
            raise ApiError(400, "maks 1.000 domain per request")
        existing = set(_read_custom_block(self.config))
        added, skipped, invalid = [], [], []
        for item in raw:
            cand = (item or "").strip().lower().rstrip(".")
            if not cand:
                continue
            try:
                dom = validate_domain(cand)
            except ApiError:
                invalid.append(cand)
                continue
            if dom in existing:
                skipped.append(dom)
            else:
                existing.add(dom)
                added.append(dom)
        if added:
            _write_custom_block(self.config, sorted(existing))
            ok, detail = reload_dnsdist(self.config)
            reload = {"ok": ok, "detail": detail}
        else:
            reload = {"ok": True,
                      "detail": "tidak ada domain baru — dnsdist tidak "
                                "perlu di-restart"}
        write_audit(self.conn, user["username"], ip,
                    "custom-block.add", None,
                    {"added": added, "skipped_duplicate": skipped,
                     "invalid": invalid, "reload": reload})
        return 200, {"added": len(added), "added_domains": added,
                     "skipped_duplicate": len(skipped),
                     "skipped_domains": skipped,
                     "invalid": invalid, "reload": reload}, None

    def custom_block_delete(self, user, domain, ip):
        """Hapus satu domain dari blokir kustom cepat + restart dnsdist."""
        self._need_write(user)
        try:
            dom = validate_domain(domain)
        except ApiError:
            raise ApiError(400, "domain tidak valid: %r" % domain)
        existing = set(_read_custom_block(self.config))
        if dom not in existing:
            raise ApiError(404, "domain tidak ada di blokir kustom: %s" % dom)
        existing.discard(dom)
        _write_custom_block(self.config, sorted(existing))
        ok, detail = reload_dnsdist(self.config)
        write_audit(self.conn, user["username"], ip,
                    "custom-block.delete", {"domain": dom}, None)
        return 200, {"deleted": dom,
                     "reload": {"ok": ok, "detail": detail}}, None

    # -- RTBH ------------------------------------------------------------
    def _rtbh_layer_files(self):
        """Tiga lapis sumber RTBH: hitung baris route per file (read-only)."""
        out = {}
        for key, label in (
                ("rtbh_kominfo", "kominfo"),
                ("rtbh_domains_isp", "domains-isp"),
                ("rtbh_merged", "merged")):
            path = self.config.get("paths", key, "")
            info = _file_info(path)
            count = None
            if info["exists"]:
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        count = sum(1 for line in fh
                                    if line.strip().startswith("route "))
                except OSError:
                    count = None
            out[label] = dict(info, routes=count)
        return out

    def _rtbh_check_prefix(self, prefix):
        """Pagar keamanan prefix custom (blueprint): tidak lebih luas dari
        /24 (IPv4) / /48 (IPv6, L7), tidak memuat IP sinkhole / next-hop /
        loopback."""
        net = ipaddress.ip_network(prefix)
        max_len = self.config.getint("rtbh", "max_prefix_len_v4", 24)
        if net.version == 4 and net.prefixlen < max_len:
            raise ApiError(
                400, "prefix IPv4 tidak boleh lebih luas dari /%d tanpa "
                     "persetujuan khusus: %s" % (max_len, prefix))
        # L7: batas keluasan IPv6 (sebelumnya tidak ada — prefix IPv6
        # seluas apa pun diizinkan).
        max_len_v6 = self.config.getint("rtbh", "max_prefix_len_v6", 48)
        if net.version == 6 and net.prefixlen < max_len_v6:
            raise ApiError(
                400, "prefix IPv6 tidak boleh lebih luas dari /%d tanpa "
                     "persetujuan khusus: %s" % (max_len_v6, prefix))
        sinkholes = [ipaddress.ip_address(x.strip()) for x in
                     self.config.get("rtbh", "sinkhole_ips",
                                     "139.255.196.196,182.23.79.195").split(",")
                     if x.strip()]
        for s in sinkholes:
            if s in net:
                raise ApiError(400, "prefix memuat IP sinkhole Kominfo %s" % s)
        if ipaddress.ip_address(RTBH_NEXTHOP) in net:
            raise ApiError(400, "prefix memuat next-hop RTBH %s" % RTBH_NEXTHOP)
        if net.is_loopback or net.is_link_local or net.is_multicast:
            raise ApiError(400, "prefix tidak boleh loopback/link-local/multicast")
        return net

    def _write_rtbh_custom_file(self):
        rows = self.conn.execute(
            "SELECT * FROM rtbh_custom WHERE enabled = 1 ORDER BY prefix"
        ).fetchall()
        now = auth.now_wib()
        lines = [
            "-- custom.conf -- entri RTBH custom operator. Ditulis dashboard Cegatan.",
            "-- File ini digabung dengan lapis kominfo + domains-isp oleh rtbh-merge.",
        ]
        for r in rows:
            if r["expires_at"]:
                try:
                    exp = datetime.fromisoformat(r["expires_at"])
                    if exp.tzinfo is None:
                        exp = exp.replace(tzinfo=auth.WIB)
                    if exp <= now:
                        continue  # kedaluwarsa: tidak ikut terbit
                except ValueError:
                    pass
            lines.append("route %s via %s {" % (r["prefix"], RTBH_NEXTHOP))
            lines.append("    bgp_community.add(%s);" % community_to_bird(r["community"]))
            # M5: reason + created_by masuk ke komentar BIRD — sanitasi
            # lewat satu helper (created_by = username sudah di-whitelist
            # di create_user, tapi writer tidak boleh percaya begitu saja).
            lines.append("};  -- %s (oleh %s)" % (
                sanitize_comment(r["reason"], 200),
                sanitize_comment(r["created_by"], 64)))
        atomic_write(self.config.get("paths", "rtbh_custom",
                                     "/etc/bird/rtbh-sources/custom.conf"),
                     "\n".join(lines) + "\n")

    def rtbh_list(self, user):
        self._need_login(user)
        rows = self.conn.execute(
            "SELECT * FROM rtbh_custom ORDER BY prefix").fetchall()
        return 200, {
            "layers": self._rtbh_layer_files(),
            "custom": [dict(r) for r in rows],
            "bird": collectors.bird_status(self.config),
            # Panel info file prefix (Fitur 2): metadata per file lapis.
            "files_info": build_rtbh_files_info(self.config),
            "note": "lapis kominfo dan domains-isp read-only; "
                    "custom ditulis dashboard ke rtbh-sources/custom.conf",
        }, None

    def rtbh_create(self, user, body, ip):
        self._need_write(user)
        prefix = validate_prefix(body.get("prefix"))
        self._rtbh_check_prefix(prefix)
        community = validate_community(
            body.get("community") or
            self.config.get("rtbh", "default_community", DEFAULT_COMMUNITY))
        reason = (body.get("reason") or "").strip()
        if not reason:
            raise ApiError(400, "reason WAJIB diisi untuk prefix custom")
        if len(reason) > 200:
            raise ApiError(400, "reason maks 200 karakter")
        expires = parse_iso_date(body.get("expires_at"), "expires_at")
        now = auth.now_iso()
        try:
            cur = self.conn.execute(
                "INSERT INTO rtbh_custom (prefix, community, reason, expires_at,"
                " enabled, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (prefix, community, reason, expires,
                 1 if body.get("enabled", True) else 0, user["username"], now))
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise ApiError(409, "prefix sudah ada di RTBH custom: %s" % prefix)
        row = dict(self.conn.execute(
            "SELECT * FROM rtbh_custom WHERE id = ?", (cur.lastrowid,)).fetchone())
        self._write_rtbh_custom_file()
        ok, detail = rtbh_apply(self.config)
        write_audit(self.conn, user["username"], ip, "rtbh.create", None, row)
        return 200, {"item": row, "apply": {"ok": ok, "detail": detail}}, None

    def rtbh_update(self, user, rt_id, body, ip):
        self._need_write(user)
        old = self.conn.execute(
            "SELECT * FROM rtbh_custom WHERE id = ?", (rt_id,)).fetchone()
        if not old:
            raise ApiError(404, "entri RTBH tidak ditemukan")
        old = dict(old)
        prefix = validate_prefix(body.get("prefix", old["prefix"]))
        self._rtbh_check_prefix(prefix)
        community = validate_community(body.get("community", old["community"]))
        reason = (body.get("reason", old["reason"]) or "").strip()
        if not reason:
            raise ApiError(400, "reason WAJIB diisi untuk prefix custom")
        if len(reason) > 200:
            raise ApiError(400, "reason maks 200 karakter")
        expires = parse_iso_date(body.get("expires_at", old["expires_at"]),
                                 "expires_at")
        enabled = 1 if body.get("enabled", old["enabled"]) else 0
        self.conn.execute(
            "UPDATE rtbh_custom SET prefix=?, community=?, reason=?,"
            " expires_at=?, enabled=? WHERE id=?",
            (prefix, community, reason, expires, enabled, rt_id))
        self.conn.commit()
        row = dict(self.conn.execute(
            "SELECT * FROM rtbh_custom WHERE id = ?", (rt_id,)).fetchone())
        self._write_rtbh_custom_file()
        ok, detail = rtbh_apply(self.config)
        write_audit(self.conn, user["username"], ip, "rtbh.update", old, row)
        return 200, {"item": row, "apply": {"ok": ok, "detail": detail}}, None

    def rtbh_delete(self, user, rt_id, ip):
        self._need_write(user)
        old = self.conn.execute(
            "SELECT * FROM rtbh_custom WHERE id = ?", (rt_id,)).fetchone()
        if not old:
            raise ApiError(404, "entri RTBH tidak ditemukan")
        old = dict(old)
        self.conn.execute("DELETE FROM rtbh_custom WHERE id = ?", (rt_id,))
        self.conn.commit()
        self._write_rtbh_custom_file()
        ok, detail = rtbh_apply(self.config)
        write_audit(self.conn, user["username"], ip, "rtbh.delete", old, None)
        return 200, {"deleted": old, "apply": {"ok": ok, "detail": detail}}, None

    def rtbh_rollback(self, user, ip):
        """Rollback gabungan RTBH ke backup terbaru rtbh-merge (admin).

        rtbh-merge.sh menyimpan backup gabungan lama sebagai
        kominfo_blackhole.conf.bak-YYYYMMDD-HHMMSS tiap kali deploy.
        Rollback: salin backup terbaru kembali (atomik) + birdc configure
        + verifikasi jumlah route terpasang vs berkas. Bila tidak ada
        backup -> 404. Bila birdc configure gagal setelah berkas
        dikembalikan, kesalahan dilaporkan apa adanya (berkas SUDAH
        dikembalikan ke versi backup)."""
        self._need_admin(user)
        merged = self.config.get("paths", "rtbh_merged",
                                 "/etc/bird/kominfo_blackhole.conf")
        table = self.config.get("rtbh", "bird_table", "rtbh4")
        merged_dir = os.path.dirname(merged) or "."
        base = os.path.basename(merged)
        try:
            names = os.listdir(merged_dir)
        except OSError as exc:
            # L1: detail path hanya ke log server.
            _log_internal(secrets.token_hex(4), exc)
            raise ApiError(500, "tidak bisa membaca direktori BIRD; "
                                "periksa log server")
        cands = sorted(n for n in names if n.startswith(base + ".bak-"))
        if not cands:
            raise ApiError(404, "tidak ada backup gabungan RTBH — "
                                "rtbh-merge.sh belum pernah deploy")
        backup = os.path.join(merged_dir, cands[-1])
        tmp = merged + ".rollback.tmp"
        shutil.copyfile(backup, tmp)
        os.chmod(tmp, 0o644)
        os.replace(tmp, merged)
        rc, out, err = _run(["birdc", "configure"], timeout=30)
        if rc != 0:
            # L1: path backup + output birdc hanya ke log server.
            sys.stderr.write(
                "rtbh.rollback birdc gagal: backup=%s out=%s err=%s\n"
                % (backup, out, err))
            raise ApiError(500, "birdc configure gagal setelah rollback "
                                "(berkas sudah dikembalikan; periksa log "
                                "server)")
        expected = 0
        try:
            with open(merged, encoding="utf-8") as fh:
                for line in fh:
                    if line.strip().startswith("route "):
                        expected += 1
        except OSError:
            expected = -1
        installed = -1
        rc2, out2, _err2 = _run(["birdc", "show", "route", "table", table],
                                timeout=30)
        if rc2 == 0:
            installed = sum(
                1 for ln in out2.splitlines()
                if re.match(r"^[0-9a-fA-F][0-9a-fA-F:.]*/[0-9]+\s", ln))
        write_audit(self.conn, user["username"], ip, "rtbh.rollback", None,
                    {"backup": backup, "merged": merged,
                     "expected": expected, "installed": installed,
                     "birdc_ok": rc == 0})
        return 200, {"restored_from": backup, "merged": merged,
                     "expected_routes": expected,
                     "installed_routes": installed,
                     "match": (expected == installed)
                              if installed >= 0 else None,
                     # L1: output mentah birdc tidak dikembalikan ke klien.
                     "birdc": {"ok": rc == 0}}, None

    # -- Metrik / uji DNS / log / sistem ---------------------------------
    def metrics_status(self, user):
        self._need_login(user)
        from . import metrics as metrics_mod
        snap = collectors.collect_all(self.config, self.conn)

        def _st(status):
            # svcBadge frontend: "up" -> Aktif, "down" -> Mati.
            return "up" if status == "ok" else (
                "down" if status == "unavailable" else status)

        exporters = [
            {"name": "dnsdist",
             "url": self.config.get(
                 "dnsdist", "stats_url",
                 "http://127.0.0.1:8083/api/v1/servers/localhost/statistics"),
             "status": _st(snap["dnsdist"].get("status"))},
            {"name": "unbound",
             "url": "unbound-control stats (lokal)",
             "status": _st(snap["unbound"].get("status"))},
            {"name": "bird",
             "url": "birdc show protocols (lokal)",
             "status": _st(snap["bird"].get("status"))},
            {"name": "dashboard",
             "url": "/metrics",
             "status": "up"},
        ]
        return 200, {
            "endpoint": "/metrics",
            "allowlist": self.config.get("metrics", "allowlist", ""),
            "dnsdist": snap["dnsdist"].get("status"),
            "unbound": snap["unbound"].get("status"),
            "bird": snap["bird"].get("status"),
            "exporters": exporters,
            "scrape_config": metrics_mod.scrape_config_example(self.config),
            "note": "label hanya dimensi kecil/stabil; nama domain dan IP "
                    "klien tidak pernah jadi label",
        }, None

    def metrics_test(self, user, body):
        """Uji satu exporter dari sisi server (POST /metrics-status).

        Body: {"action": "test", "exporter": "dnsdist|unbound|bird|dashboard"}.
        Pengujian memakai kolektor yang sama dengan /metrics-status, jadi
        hasilnya konsisten dengan yang ditampilkan di tabel exporter."""
        self._need_login(user)
        name = (body.get("exporter") or "").strip().lower()
        if body.get("action") not in (None, "test"):
            raise ApiError(400, "action tidak dikenal: %s" % body.get("action"))
        if name == "dnsdist":
            snap = collectors.dnsdist_stats(self.config)
            ok = snap.get("status") == "ok"
            detail = (snap.get("endpoint") or "") if ok else snap.get("error", "")
            return 200, {"ok": ok, "exporter": name, "detail": detail}, None
        if name == "unbound":
            snap = collectors.unbound_stats(self.config)
            ok = snap.get("status") == "ok"
            detail = ("total=%s cache_hits=%s"
                      % (snap.get("total", 0), snap.get("cache_hits", 0))
                      if ok else snap.get("error", ""))
            return 200, {"ok": ok, "exporter": name, "detail": detail}, None
        if name == "bird":
            snap = collectors.bird_status(self.config)
            ok = snap.get("status") == "ok"
            detail = ("BGP established=%s, route RTBH=%s"
                      % (snap.get("bgp_established"),
                         snap.get("rtbh_routes"))
                      if ok else snap.get("error", ""))
            return 200, {"ok": ok, "exporter": name, "detail": detail}, None
        if name == "dashboard":
            import urllib.request
            import urllib.error
            port = self.config.getint("server", "port", 8080)
            url = "http://127.0.0.1:%d/metrics" % port
            # L5: bila [metrics] token diisi, /metrics butuh Bearer —
            # kirim token dari config agar uji internal tetap lolos.
            req = urllib.request.Request(url)
            _mtok = (self.config.get("metrics", "token", "") or "").strip()
            if _mtok:
                req.add_header("Authorization", "Bearer " + _mtok)
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    body_txt = resp.read(8192).decode("utf-8", "replace")
                ok = resp.status == 200 and "cegatan" in body_txt
                return 200, {"ok": ok, "exporter": name, "detail": url}, None
            except (urllib.error.URLError, OSError) as exc:
                return 200, {"ok": False, "exporter": name,
                             "detail": str(exc)}, None
        raise ApiError(404, "exporter tidak dikenal: %s" % name)

    def dns_test(self, user, query, body):
        self._need_login(user)
        domain = validate_domain(
            (query.get("domain", [""])[0] or body.get("domain") or ""))
        # Tipe query dari frontend (A/AAAA/MX/TXT/CNAME); dulu diabaikan
        # sehingga selalu A. Divalidasi ketat -- hanya tipe yang dikenal.
        qtype = (query.get("type", [""])[0] or body.get("type") or "A")
        qtype = str(qtype).strip().upper()
        if qtype not in ("A", "AAAA", "MX", "TXT", "CNAME"):
            raise ApiError(400, "tipe query tidak dikenal: %s" % qtype)
        t0 = time.monotonic()
        rc, out, err = _run(
            ["dig", "@127.0.0.1", domain, qtype, "+time=5", "+tries=1"],
            timeout=8)
        latency_ms = round((time.monotonic() - t0) * 1000, 1)
        answers = []
        rcode = ""
        in_answer = False
        for line in out.splitlines():
            m = re.search(r"status:\s*([A-Z]+)", line)
            if m and not rcode:
                rcode = m.group(1)
            if line.startswith(";; ANSWER SECTION:"):
                in_answer = True
                continue
            if line.startswith(";;") and in_answer:
                in_answer = False
            if in_answer and line.strip():
                answers.append(line.strip())
        main = self.config.get("paths", "cdb_main", "/var/lib/dnsdist/trustpositif.cdb")
        custom_list = self.config.get(
            "paths", "custom_domains",
            os.path.join(_lists_dir(self.config), "custom-domains.txt"))
        # Keputusan EFEKTIF mengikuti urutan aturan dnsdist.conf:
        # whitelist (lolos dulu) -> blokir kustom cepat -> lookup CDB.
        # Lookup suffix-aware di SATU CDB efektif (lihat _cdb_lookup);
        # asal custom dicek di custom-domains.txt, bukan CDB kedua.
        whitelisted = _suffix_in_set(
            domain, _whitelist_domains(self.config))
        custom_blocked = _suffix_in_set(
            domain, set(_read_custom_block(self.config)))
        found_main, err_main = _cdb_lookup(main, domain)
        found_custom = _grep_suffix(custom_list, domain)
        if found_custom is None:
            found_custom = False
        if whitelisted:
            reason = "whitelist"
            source = "Whitelist (lolos)"
            blocked = False
        elif custom_blocked:
            reason = "blokir kustom"
            source = "Blokir kustom (cepat)"
            blocked = True
        elif found_main:
            reason = "cdb"
            source = "CDB utama (Kominfo)"
            if found_custom:
                source += " + Blacklist custom"
            blocked = True
        elif found_custom:
            # Ada di custom-domains.txt tapi belum ter-merge ke CDB:
            # belum efektif sampai merge/rebuild jalan.
            reason = "cdb"
            source = "Blacklist custom (belum ter-merge ke CDB)"
            blocked = False
        else:
            reason = "lolos"
            source = ""
            blocked = False
        # Apakah jawaban dig memang mengarah ke sinkhole AKTIF saat ini
        # (bukan konstanta lama): mode cname -> CNAME target; mode ip ->
        # A record IP target.
        eff = _read_sinkhole_config(self.config)
        eff_mode, eff_target = eff["mode"], eff["target"]
        if eff_mode == "ip":
            sinkhole_hit = any((" IN A %s" % eff_target) in (" " + a)
                               for a in answers)
        else:
            sinkhole_hit = any(eff_target in a and "CNAME" in a
                               for a in answers)
        return 200, {
            "domain": domain,
            "type": qtype,
            # Field yang dibaca frontend (dulu tidak ada -> frontend
            # menampilkan "tidak terblokir" + "—" untuk semuanya).
            "blocked": blocked,
            "answer": answers[0] if answers else "",
            "answers": answers,
            "rcode": rcode,
            "latency_ms": latency_ms,
            "source": source,
            # Alasan keputusan efektif (urutan aturan dnsdist):
            # "whitelist" | "blokir kustom" | "cdb" | "lolos".
            "reason": reason,
            "whitelisted": whitelisted,
            "blocked_custom_fast": custom_blocked,
            # Field lama dipertahankan (kompatibilitas + detail).
            "blocked_in_cdb": bool(found_main),
            "blocked_main": found_main,
            "blocked_custom": found_custom,
            "sinkhole_answer": sinkhole_hit,
            "dig_rc": rc,
            "dig_error": err.strip() if rc != 0 else "",
            "lookup_error": err_main,
        }, None

    # -- pengaturan: Halaman Labuh (sinkhole) --------------------------
    def sinkhole_get(self, user):
        """Baca setting Halaman Labuh saat ini (semua peran boleh baca).
        applied: True bila file turunan yang dibaca dnsdist sudah cocok
        dengan nilai config (artinya reload terakhir berhasil)."""
        self._need_login(user)
        cfg = _read_sinkhole_config(self.config)
        filed = _read_sinkhole_file(self.config)
        return 200, {
            "mode": cfg["mode"],
            "target": cfg["target"],
            "updated_at": cfg["updated_at"],
            "updated_by": cfg["updated_by"],
            "invalid_stored": cfg["invalid_stored"],
            "file": _sinkhole_file_path(self.config),
            "file_present": filed is not None,
            "applied": filed == (cfg["mode"], cfg["target"]),
            "default_mode": "cname",
            "default_target": SINKHOLE_DOMAIN,
        }, None

    def sinkhole_update(self, user, body, ip):
        """Ubah Halaman Labuh (HANYA admin). Langkah: validasi -> tulis
        config [sinkhole] -> tulis file turunan -> reload dnsdist ->
        verifikasi via dig -> audit log. Peringatan (domain tidak
        resolve / IP bukan privat) TIDAK memblokir penyimpanan."""
        self._need_admin(user)
        mode = (body.get("mode") or "").strip().lower()
        target = (body.get("target") or "").strip()
        if mode not in ("cname", "ip"):
            raise ApiError(400, "mode harus 'cname' atau 'ip'")
        warnings = []
        if mode == "cname":
            target = validate_domain(target)
            # Cek resolvable via Unbound — peringatan saja, jangan blokir.
            rc, out, err = _run(
                ["dig", "@127.0.0.1", target, "A", "+time=3", "+tries=1"],
                timeout=6)
            if rc != 0 or not _dig_has_answer(out):
                warnings.append(
                    "domain %s tidak bisa di-resolve oleh Unbound saat "
                    "ini; pastikan domain ini mengarah ke halaman "
                    "landing Anda" % target)
        else:
            try:
                ip_obj = ipaddress.ip_address(target)
            except ValueError:
                raise ApiError(400, "IP tidak valid: %r" % target)
            if ip_obj.version != 4:
                raise ApiError(400, "hanya IPv4 yang didukung "
                                    "untuk mode IP")
            target = str(ip_obj)
            if not ip_obj.is_private:
                warnings.append(
                    "IP %s bukan IP privat; pastikan IP ini memang "
                    "milik Anda" % target)
        before = _read_sinkhole_config(self.config)
        now = auth.now_iso()
        username = user.get("username", "")
        # 1. Simpan ke config [sinkhole] (sumber kebenaran tunggal).
        _update_config_values(self.config.path, "sinkhole", {
            "target": target, "mode": mode,
            "updated_at": now, "updated_by": username,
        })
        # 2. Turunkan ke file yang dibaca dnsdist.conf.
        _write_sinkhole_file(self.config, mode, target)
        # 3. Reload dnsdist agar berlaku.
        reload_ok, reload_detail = reload_dnsdist(self.config)
        # 4. Verifikasi jawaban nyata dnsdist (bukan sekadar rc reload).
        verified, verify_detail = _verify_sinkhole(
            self.config, mode, target)
        write_audit(self.conn, username, ip, "settings.sinkhole-update",
                    {"mode": before["mode"], "target": before["target"]},
                    {"mode": mode, "target": target,
                     "reload_ok": reload_ok, "verified": verified})
        return 200, {
            "mode": mode,
            "target": target,
            "updated_at": now,
            "updated_by": username,
            "applied": bool(reload_ok and verified),
            "reload_ok": reload_ok,
            "reload_detail": reload_detail,
            "verified": verified,
            "verify_detail": verify_detail,
            "warnings": warnings,
        }, None

    def logs(self, user, query):
        self._need_login(user)
        kind = (query.get("kind", ["dnsdist"])[0] or "dnsdist").lower()
        # L3: ValueError int() -> 400 yang jelas; offset di-clamp >= 0.
        try:
            n = int(query.get("n", ["100"])[0] or 100)
            offset = int(query.get("offset", ["0"])[0] or 0)
        except (ValueError, TypeError):
            raise ApiError(400, "parameter n/offset harus angka")
        n = max(1, min(n, 500))
        offset = max(0, offset)
        if kind == "audit":
            if not auth.can_write(user):
                raise ApiError(403, "audit log hanya untuk operator/admin")
            return 200, read_audit(
                self.conn,
                username=(query.get("user", [""])[0] or None),
                action=(query.get("action", [""])[0] or None),
                date_from=(query.get("from", [""])[0] or None),
                date_to=(query.get("to", [""])[0] or None),
                limit=n,
                offset=offset), None
        if kind == "sync":
            return 200, {"items": collectors.sync_runs(self.config, limit=n)}, None
        service = {"dnsdist": "dnsdist", "unbound": "unbound",
                   "bird": "bird"}.get(kind, "dnsdist")
        rc, out, err = _run(
            ["journalctl", "-u", service, "-n", str(n), "--no-pager"],
            timeout=15)
        if rc == -1:
            return 200, {"service": service, "available": False,
                         "error": err, "lines": []}, None
        return 200, {"service": service, "available": True,
                     "lines": out.splitlines()}, None

    def system_status(self, user):
        self._need_login(user)
        snap = collectors.collect_all(self.config, self.conn)
        backup_dir = self.config.get("paths", "backup_dir",
                                     "/var/lib/cegatan/backups")
        backups = []
        try:
            for name in sorted(os.listdir(backup_dir), reverse=True):
                if name.endswith(".tar.gz"):
                    backups.append(_file_info(os.path.join(backup_dir, name)))
        except OSError:
            pass
        data = {
            "hostname": socket.gethostname(),
            "services": snap["services"],
            "system": snap["system"],
            "backups": backups,
        }
        if auth.can_admin(user):
            data["users"] = auth.list_users(self.conn)
        return 200, data, None

    def user_create(self, user, body, ip):
        self._need_admin(user)
        username = (body.get("username") or "").strip()
        password = body.get("password") or ""
        role = (body.get("role") or "penampil").strip()
        try:
            auth.create_user(self.conn, username, password, role)
        except ValueError as exc:
            raise ApiError(400, str(exc))
        except Exception:
            self.conn.rollback()
            raise ApiError(409, "username sudah ada: %s" % username)
        write_audit(self.conn, user["username"], ip, "user.create", None,
                    {"username": username, "role": role})
        return 200, {"user": {"username": username, "role": role}}, None

    def user_delete(self, user, username, ip):
        self._need_admin(user)
        if username == user["username"]:
            raise ApiError(400, "tidak bisa menghapus akun sendiri")
        target = auth.get_user(self.conn, username)
        if not target:
            raise ApiError(404, "pengguna tidak ditemukan")
        if target["role"] == "admin":
            admins = [u for u in auth.list_users(self.conn)
                      if u["role"] == "admin"]
            if len(admins) <= 1:
                raise ApiError(400, "admin terakhir tidak boleh dihapus")
        auth.delete_user(self.conn, username)
        write_audit(self.conn, user["username"], ip, "user.delete",
                    {"username": username, "role": target["role"]}, None)
        return 200, {"deleted": username}, None

    def _backup_candidate_paths(self):
        """Daftar file yang BOLEH masuk tarball backup — dan SATU-SATUNYA
        daftar yang boleh dipulihkan backup_rollback (M4)."""
        cfg = self.config
        candidates = [
            cfg.path,
            cfg.get("paths", "dnsdist_acl", ""),
            cfg.get("paths", "whitelist", ""),
            cfg.get("paths", "rtbh_custom", ""),
            cfg.get("paths", "rtbh_kominfo", ""),
            cfg.get("paths", "rtbh_domains_isp", ""),
            cfg.get("paths", "rtbh_merged", ""),
            cfg.get("paths", "custom_sources", ""),
            cfg.get("sinkhole", "file", ""),
            cfg.db_path(),
        ]
        return [os.path.normpath(p) for p in candidates if p]

    def backup_create(self, user, ip):
        self._need_write(user)
        cfg = self.config
        backup_dir = cfg.get("paths", "backup_dir", "/var/lib/cegatan/backups")
        os.makedirs(backup_dir, exist_ok=True)
        stamp = auth.now_wib().strftime("%Y%m%d-%H%M%S")
        name = "cegatan-backup-%s.tar.gz" % stamp
        path = os.path.join(backup_dir, name)
        added = []
        with tarfile.open(path, "w:gz") as tar:
            for src in self._backup_candidate_paths():
                if os.path.isfile(src):
                    arc = src.lstrip("/")
                    tar.add(src, arcname=arc)
                    added.append(src)
        # M1: token unduh sekali pakai (10 menit) untuk GET download —
        # GET tanpa token tidak lagi bisa dipicu lintas-situs.
        dl_token = secrets.token_urlsafe(32)
        dl_hash = hashlib.sha256(dl_token.encode("utf-8")).hexdigest()
        dl_expires = (auth.now_wib()
                      + timedelta(minutes=10)).isoformat(timespec="seconds")
        try:
            self.conn.execute(
                "INSERT INTO backup_tokens (token_hash, file, username,"
                " created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (dl_hash, name, user["username"], auth.now_iso(), dl_expires))
            self.conn.commit()
        except Exception:
            try:
                self.conn.rollback()
            except Exception:
                pass
            dl_token = None
            dl_expires = None
        write_audit(self.conn, user["username"], ip, "system.backup", None,
                    {"file": name, "files": added})
        return 200, {"file": name, "path": path,
                     "size": os.path.getsize(path), "files": added,
                     "download_token": dl_token,
                     "download_expires_at": dl_expires}, None

    def backup_rollback(self, user, body, ip):
        self._need_admin(user)
        name = (body.get("file") or "").strip()
        if not name or "/" in name or ".." in name:
            raise ApiError(400, "nama file backup tidak valid")
        backup_dir = self.config.get("paths", "backup_dir",
                                     "/var/lib/cegatan/backups")
        path = os.path.join(backup_dir, name)
        if not os.path.isfile(path):
            raise ApiError(404, "file backup tidak ditemukan: %s" % name)
        # M4: terapkan allowlist persis seperti komentar kode lama —
        # hanya file yang dikenal (daftar yang sama dengan backup_create).
        allowed_arc = {p.lstrip("/")
                       for p in self._backup_candidate_paths()}
        tmpdir = "/tmp/cegatan-rollback"
        restored, skipped = [], []
        shutil.rmtree(tmpdir, ignore_errors=True)
        os.makedirs(tmpdir, exist_ok=True)
        tmp_real = os.path.realpath(tmpdir)
        try:
            with tarfile.open(path, "r:gz") as tar:
                for member in tar.getmembers():
                    # Tolak symlink/hardlink eksplisit (bukan hanya
                    # non-file): keduanya bisa mengarahkan copyfile ke
                    # luar direktori rollback.
                    if member.issym() or member.islnk():
                        skipped.append(member.name + " (tautan ditolak)")
                        continue
                    if not member.isfile():
                        continue
                    if member.name not in allowed_arc:
                        skipped.append(member.name + " (di luar allowlist)")
                        continue
                    tar.extract(member, path=tmpdir, filter="data")
                    src = os.path.join(tmpdir, member.name)
                    # Verifikasi realpath masih di bawah direktori rollback.
                    real = os.path.realpath(src)
                    if real != tmp_real and not real.startswith(
                            tmp_real + os.sep):
                        skipped.append(member.name + " (escape direktori)")
                        continue
                    dest = "/" + member.name.lstrip("/")
                    os.makedirs(os.path.dirname(dest) or "/", exist_ok=True)
                    shutil.copyfile(src, dest)
                    os.chmod(dest, 0o644)
                    restored.append(dest)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        ok1, d1 = reload_dnsdist(self.config)
        ok2, d2 = rtbh_apply(self.config)
        write_audit(self.conn, user["username"], ip, "system.rollback", None,
                    {"file": name, "restored": restored,
                     "skipped": skipped})
        return 200, {"restored": restored,
                     "skipped": skipped,
                     "reload_dnsdist": {"ok": ok1, "detail": d1},
                     "apply_rtbh": {"ok": ok2, "detail": d2},
                     "note": "bila cegatan.db ikut dipulihkan, restart "
                             "dashboard agar koneksi DB memakai file baru"}, None


# ---------------------------------------------------------------- routing
def dispatch(api, method, segments, query, body, user, token, ip,
             csrf_token=None):
    """Router /api/v1/*. Kembalikan (status, payload, token_baru_atau_None).

    M1: semua POST/PUT/DELETE (kecuali login, yang belum punya sesi)
    wajib membawa header X-CSRF-Token yang cocok dengan hash di sesi."""
    try:
        if segments[:2] == ["auth", "login"] and method == "POST":
            return api.login(body, ip)
        if method in ("POST", "PUT", "DELETE"):
            if not user:
                raise ApiError(401, "login dulu")
            if not auth.validate_csrf(api.conn, token, csrf_token):
                raise ApiError(
                    403, "token CSRF tidak valid atau kedaluwarsa; "
                         "muat ulang halaman lalu coba lagi")
        if segments[:2] == ["auth", "logout"] and method == "POST":
            return api.logout(user, token, ip)
        if segments[:2] == ["auth", "me"] and method == "GET":
            return api.me(user, token)

        if segments == ["summary"] and method == "GET":
            return api.summary(user)
        if segments == ["live"] and method == "GET":
            return api.live(user)
        if segments == ["qps-history"] and method == "GET":
            return api.qps_history_range(user, query)
        if segments == ["top-blocked"] and method == "GET":
            return api.top_blocked(user, query)
        if segments == ["top-clients"] and method == "GET":
            return api.top_clients(user, query)
        if segments == ["query-log"] and method == "GET":
            return api.query_log(user, query)
        if segments == ["peers"] and method == "GET":
            return api.peers(user)
        if segments == ["bot-approval"] and method == "GET":
            return api.bot_approval_list(user)
        if segments == ["bot-approval", "approve"] and method == "POST":
            return api.bot_approval_action(user, body, ip, "approve")
        if segments == ["bot-approval", "reject"] and method == "POST":
            return api.bot_approval_action(user, body, ip, "reject")
        if segments == ["telegram"] and method == "GET":
            return api.telegram_status(user)
        if segments == ["telegram", "config"] and method == "PUT":
            return api.telegram_config_update(user, body, ip)
        if segments == ["telegram", "test"] and method == "POST":
            return api.telegram_test(user, body, ip)
        if segments == ["stats", "dns"] and method == "GET":
            return api.stats_dns(user, query)
        if segments == ["metrics-status"] and method == "GET":
            return api.metrics_status(user)
        if segments == ["metrics-status"] and method == "POST":
            return api.metrics_test(user, body)
        if segments == ["dns-test"] and method in ("GET", "POST"):
            return api.dns_test(user, query, body)
        if segments == ["logs"] and method == "GET":
            return api.logs(user, query)
        if segments == ["settings", "sinkhole"] and method == "GET":
            return api.sinkhole_get(user)
        if segments == ["settings", "sinkhole"] and method == "PUT":
            return api.sinkhole_update(user, body, ip)
        if segments == ["system"] and method == "GET":
            return api.system_status(user)
        if segments == ["system", "backup"] and method == "POST":
            return api.backup_create(user, ip)
        if segments == ["system", "rollback"] and method == "POST":
            return api.backup_rollback(user, body, ip)
        if segments == ["system", "users"] and method == "POST":
            return api.user_create(user, body, ip)
        if len(segments) == 3 and segments[:2] == ["system", "users"] \
                and method == "DELETE":
            return api.user_delete(user, segments[2], ip)

        if segments == ["acl"] and method == "GET":
            return api.acl_list(user)
        if segments == ["acl"] and method == "POST":
            return api.acl_create(user, body, ip)
        if len(segments) == 2 and segments[0] == "acl" and method == "PUT":
            return api.acl_update(user, int(segments[1]), body, ip)
        if len(segments) == 2 and segments[0] == "acl" and method == "DELETE":
            return api.acl_delete(user, int(segments[1]), ip)

        if segments == ["blacklist"] and method == "GET":
            return api.blacklist_status(user, query)
        if segments == ["blacklist", "sync-now"] and method == "POST":
            return api.blacklist_sync_now(user, ip)
        if segments == ["blacklist", "sync-direct"] and method == "POST":
            return api.blacklist_sync_direct(user, ip)

        if segments == ["blacklist-custom"] and method == "GET":
            return api.sources_list(user)
        if segments == ["blacklist-custom"] and method == "POST":
            return api.sources_create(user, body, ip)
        # Domain custom langsung (sumber "manual") — HARUS sebelum rute
        # generik /blacklist-custom/{id} di bawah ("domains" bukan angka).
        if segments == ["blacklist-custom", "domains"] and method == "GET":
            return api.custom_domains_list(user, query)
        if segments == ["blacklist-custom", "domains"] and method == "POST":
            return api.custom_domains_add(user, body, ip)
        if segments == ["blacklist-custom", "domains"] and method == "DELETE":
            return api.custom_domains_delete(user, body, ip)
        if len(segments) == 2 and segments[0] == "blacklist-custom" \
                and method == "PUT":
            return api.sources_update(user, int(segments[1]), body, ip)
        if len(segments) == 2 and segments[0] == "blacklist-custom" \
                and method == "DELETE":
            return api.sources_delete(user, int(segments[1]), ip)
        if len(segments) == 3 and segments[0] == "blacklist-custom" \
                and segments[2] == "download" and method == "POST":
            return api.sources_download_now(user, int(segments[1]), ip)

        if segments == ["whitelist"] and method == "GET":
            return api.whitelist_list(user)
        if segments == ["whitelist"] and method == "POST":
            return api.whitelist_create(user, body, ip)
        if len(segments) == 2 and segments[0] == "whitelist" and method == "PUT":
            return api.whitelist_update(user, int(segments[1]), body, ip)
        if len(segments) == 2 and segments[0] == "whitelist" and method == "DELETE":
            return api.whitelist_delete(user, int(segments[1]), ip)

        # Blokir kustom cepat (Fitur 5): file custom-block.txt, bukan merge CDB.
        if segments == ["custom-block"] and method == "GET":
            return api.custom_block_list(user)
        if segments == ["custom-block"] and method == "POST":
            return api.custom_block_add(user, body, ip)
        if len(segments) == 2 and segments[0] == "custom-block" \
                and method == "DELETE":
            # Domain di path (karakter domain aman di URL: huruf/angka/-/.).
            return api.custom_block_delete(user, segments[1], ip)

        if segments == ["rtbh"] and method == "GET":
            return api.rtbh_list(user)
        if segments == ["rtbh"] and method == "POST":
            return api.rtbh_create(user, body, ip)
        if segments == ["rtbh", "rollback"] and method == "POST":
            return api.rtbh_rollback(user, ip)
        if len(segments) == 2 and segments[0] == "rtbh" and method == "PUT":
            return api.rtbh_update(user, int(segments[1]), body, ip)
        if len(segments) == 2 and segments[0] == "rtbh" and method == "DELETE":
            return api.rtbh_delete(user, int(segments[1]), ip)

        raise ApiError(404, "endpoint tidak dikenal: /api/v1/%s"
                       % "/".join(segments))
    except ApiError:
        raise
    except ValueError:
        raise ApiError(400, "id harus angka")
    except Exception as exc:  # jangan bocorkan traceback ke klien
        # L1: pesan generik + ID korelasi; detail lengkap hanya ke stderr.
        ref = secrets.token_hex(4)
        _log_internal(ref, exc)
        raise ApiError(500, "kesalahan internal, periksa log server "
                            "(ref: %s)" % ref)
