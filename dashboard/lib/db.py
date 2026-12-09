"""Konfigurasi + akses SQLite untuk dashboard Cegatan.

Satu-satunya dependensi: stdlib Python 3 (sqlite3, configparser, os).
Config dibaca dari /etc/cegatan/cegatan.conf (INI). Bila file belum ada,
dipakai default aman: listen localhost saja, data_dir ./data di samping
dashboard/ bila /var/lib/cegatan tidak bisa dibuat.
"""

import configparser
import os
import sqlite3

DEFAULT_CONFIG_PATH = "/etc/cegatan/cegatan.conf"

# Default wajar bila config belum ada (mode sandbox / uji lokal).
DEFAULTS = {
    "server": {
        "listen": "127.0.0.1",
        "port": "8080",
    },
    "paths": {
        "data_dir": "/var/lib/cegatan",
        "dnsdist_acl": "/etc/dnsdist/acl.conf",
        "whitelist": "/etc/dnsdist/whitelist.lua",
        "rtbh_custom": "/etc/bird/rtbh-sources/custom.conf",
        "rtbh_kominfo": "/etc/bird/rtbh-sources/kominfo.conf",
        "rtbh_domains_isp": "/etc/bird/rtbh-sources/domains-isp.conf",
        "rtbh_merged": "/etc/bird/kominfo_blackhole.conf",
        "custom_sources": "/etc/cegatan/custom-sources.json",
        "cdb_main": "/var/lib/dnsdist/trustpositif.cdb",
        "custom_domains": "/var/lib/cegatan/lists/custom-domains.txt",
        # Blokir kustom cepat (Fitur 5): 1 domain/baris, dibaca dnsdist
        # sebagai SuffixMatchNode SETELAH whitelist dan SEBELUM CDB.
        "custom_block": "/var/lib/dnsdist/custom-block.txt",
        # Token peer (Fitur 1): /etc/cegatan/peer-token (mode 640
        # root:cegatan — HARUS bisa dibaca user cegatan).
        "peer_token": "/etc/cegatan/peer-token",
        # Daftar peer (Fitur 1, hanya mesin utama): /etc/cegatan/peers.conf.
        "peers_conf": "/etc/cegatan/peers.conf",
        # Interface bot Telegram (dashboard): telegram.conf berisi
        # bot_token + chat_id + serial_stale_hours + on/off per jenis
        # alert. HARUS mode 640 root:cegatan supaya dashboard (user
        # cegatan) bisa membaca/menulisnya; 600 root-only membuat menu
        # Telegram tidak bisa menampilkan config.
        "telegram_conf": "/etc/cegatan/telegram.conf",
        # State alert (ditulis alert-check.py tiap run, dibaca menu
        # Telegram + bot): masalah aktif + pelacakan serial.
        "alerts_state": "/var/lib/cegatan/alerts-state.json",
        # Script pemeriksa + pengirim alert (dipanggil tombol Pesan Uji).
        "alert_check_script": "/opt/cegatan/scripts/alert-check.py",
        "sync_runs_dir": "/var/lib/cegatan/sync-runs",
        "backup_dir": "/var/lib/cegatan/backups",
        "scripts_dir": "/opt/cegatan/scripts",
        "sync_status": "/var/lib/cegatan/sync-status.json",
    },
    "relay": {
        # Relay sync slave Kominfo di host relay (SSH dari appliance ke host relay).
        # relay_host + relay_ssh_key WAJIB diisi di /etc/cegatan/cegatan.conf
        # agar POST /blacklist/sync-now aktif; bila kosong -> 503.
        # relay_script diambil dari config apa adanya; bila file itu tidak
        # ada di host relay, itu urusan operator (terlihat di relay_log).
        "relay_host": "",
        "relay_port": "22",
        "relay_user": "root",
        "relay_ssh_key": "",
        "relay_script": "/opt/cegatan/scripts/relay-sync-kominfo.sh",
        "relay_log": "/var/log/cegatan/relay-manual.log",
    },
    "dnsdist": {
        # Webserver statistik lokal dnsdist. API key dibaca dari config ini;
        # JANGAN isi nilai nyata di repo — hanya di /etc/cegatan/cegatan.conf
        # pada appliance.
        "stats_url": "http://127.0.0.1:8083/jsonstat",
        "api_key": "",
    },
    "unbound": {
        "control": "unbound-control",
    },
    "bird": {
        "control": "birdc",
    },
    "metrics": {
        # Allowlist jaringan manajemen untuk /metrics (daftar dipisah koma).
        "allowlist": "127.0.0.1/32,::1/128",
        # Token Bearer opsional untuk /metrics (lapis kedua di samping
        # allowlist; kosong = hanya allowlist). Bila diisi, scraper harus
        # mengirim "Authorization: Bearer <token>" ATAU memakai sesi login.
        "token": "",
    },
    "security": {
        "session_hours": "8",
        # Idle timeout sesi (menit): sesi ditolak bila tidak ada aktivitas
        # selama ini (M2). 0 = nonaktif (hanya expiry absolut).
        "session_idle_minutes": "60",
        # https=1: dashboard hanya melayani TLS (butuh tls_cert/tls_key)
        # dan cookie sesi memakai flag Secure. Default 0 = HTTP (jangan
        # aktifkan di produksi tanpa sertifikat yang sah).
        "https": "0",
        "tls_cert": "/etc/cegatan/tls/cert.pem",
        "tls_key": "/etc/cegatan/tls/key.pem",
    },
    "rtbh": {
        # Batas keluasan prefix custom tanpa persetujuan khusus (IPv4).
        "max_prefix_len_v4": "24",
        # Batas keluasan prefix custom IPv6 (L7).
        "max_prefix_len_v6": "48",
        "default_community": "65001:666",
        "sinkhole_ips": "139.255.196.196,182.23.79.195",
    },
    "sinkhole": {
        # Halaman Labuh (sinkhole) untuk domain terblokir — diubah dari
        # dashboard (menu Pengaturan; hanya admin). target/mode adalah
        # nilai yang berlaku; file adalah turunan satu baris yang dibaca
        # dnsdist.conf ("cname <domain>" / "ip <ipv4>").
        "file": "/etc/dnsdist/sinkhole-target",
        "target": "lamanlabuh.aduankonten.id",
        "mode": "cname",
        "updated_at": "",
        "updated_by": "",
    },
}


class Config:
    """Pembungkus configparser dengan default dari DEFAULTS."""

    def __init__(self, path=None):
        self.path = path or DEFAULT_CONFIG_PATH
        self.parser = configparser.ConfigParser()
        for section, values in DEFAULTS.items():
            self.parser[section] = values
        self.exists = os.path.exists(self.path)
        if self.exists:
            self.parser.read(self.path)

    def get(self, section, key, fallback=None):
        return self.parser.get(section, key, fallback=fallback)

    def getint(self, section, key, fallback=0):
        try:
            return self.parser.getint(section, key, fallback=fallback)
        except (ValueError, configparser.Error):
            return fallback

    def data_dir(self):
        """Direktori data; bila /var/lib/cegatan tidak bisa dibuat (mis.
        sandbox tanpa root), pakai ./data di samping dashboard/."""
        wanted = self.get("paths", "data_dir", "/var/lib/cegatan")
        try:
            os.makedirs(wanted, exist_ok=True)
            return wanted
        except OSError:
            here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            local = os.path.join(here, "data")
            os.makedirs(local, exist_ok=True)
            return local

    def db_path(self):
        return os.path.join(self.data_dir(), "cegatan.db")

    def sync_runs_dir(self):
        d = self.get("paths", "sync_runs_dir", "/var/lib/cegatan/sync-runs")
        try:
            os.makedirs(d, exist_ok=True)
            return d
        except OSError:
            return os.path.join(self.data_dir(), "sync-runs")


def _ensure_extra_schema(conn):
    """Migrasi aman untuk DB yang sudah ada (idempotent, best-effort).

    schema.sql hanya menambah tabel/kolom baru bila belum ada; kolom baru
    di tabel lama (sessions.csrf_hash/last_seen_at) harus ditambah lewat
    ALTER TABLE di sini + di connect() agar DB lama tetap bisa dipakai
    tanpa --init-db ulang."""
    try:
        cols = {r[1] for r in conn.execute(
            "PRAGMA table_info(sessions)").fetchall()}
        if cols:
            if "csrf_hash" not in cols:
                conn.execute("ALTER TABLE sessions ADD COLUMN csrf_hash TEXT")
            if "last_seen_at" not in cols:
                conn.execute(
                    "ALTER TABLE sessions ADD COLUMN last_seen_at TEXT")
        # Kolom last_login di users (ditampilkan halaman Sistem; dulu
        # tidak ada kolomnya sehingga "Login terakhir" selalu "—").
        ucols = {r[1] for r in conn.execute(
            "PRAGMA table_info(users)").fetchall()}
        if ucols and "last_login" not in ucols:
            conn.execute("ALTER TABLE users ADD COLUMN last_login TEXT")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS login_attempts ("
            " ip TEXT NOT NULL, username TEXT NOT NULL,"
            " gagal INTEGER NOT NULL DEFAULT 0, terakhir TEXT NOT NULL,"
            " PRIMARY KEY (ip, username))")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS backup_tokens ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " token_hash TEXT NOT NULL UNIQUE, file TEXT NOT NULL,"
            " username TEXT NOT NULL, created_at TEXT NOT NULL,"
            " expires_at TEXT NOT NULL)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_login_att"
                     " ON login_attempts(terakhir)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_bktok_exp"
                     " ON backup_tokens(expires_at)")
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass


def connect(db_path):
    """Koneksi SQLite dengan row factory dict-like + foreign keys on."""
    conn = sqlite3.connect(db_path, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    _ensure_extra_schema(conn)
    return conn


def init_db(db_path, schema_path=None):
    """Buat skema dari schema.sql (idempotent). Kembalikan path DB."""
    if schema_path is None:
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        schema_path = os.path.join(here, "schema.sql")
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    with open(schema_path, "r", encoding="utf-8") as fh:
        schema = fh.read()
    conn = connect(db_path)
    try:
        conn.executescript(schema)
        conn.commit()
    finally:
        conn.close()
    # L6: DB berisi hash password — hanya pemilik yang boleh baca.
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass
    return db_path


def row_to_dict(row):
    if row is None:
        return None
    return dict(row)
