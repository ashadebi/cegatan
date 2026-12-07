-- Skema SQLite dashboard Cegatan (appliance DNS filtering)
-- Dibuat/diterapkan oleh: lib/db.py init_db() dan `app.py --init-db`
-- Semua waktu disimpan sebagai teks ISO-8601 zona Asia/Jakarta (WIB).

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,          -- format: scrypt$<salt-hex>$<hash-hex>
    role          TEXT NOT NULL CHECK (role IN ('penampil','operator','admin')),
    created_at    TEXT NOT NULL,
    last_login    TEXT                     -- ISO WIB login sukses terakhir (diisi record_login_success)
);

CREATE TABLE IF NOT EXISTS sessions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,      -- sha256 dari token cookie (token mentah TIDAK disimpan)
    username   TEXT NOT NULL,
    ip         TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    csrf_hash  TEXT,                      -- sha256 token CSRF (token mentah TIDAK disimpan)
    last_seen_at TEXT                     -- WIB ISO-8601, aktivitas terakhir (idle timeout)
);

-- Upaya login gagal per IP+username (rate-limit H4). Baris dihapus saat
-- login sukses; blokir bila gagal >= 5 dalam 15 menit.
CREATE TABLE IF NOT EXISTS login_attempts (
    ip       TEXT NOT NULL,
    username TEXT NOT NULL,
    gagal    INTEGER NOT NULL DEFAULT 0,
    terakhir TEXT NOT NULL,               -- WIB ISO-8601 upaya gagal terakhir
    PRIMARY KEY (ip, username)
);

-- Token unduh backup sekali pakai (M1): dibuat POST /system/backup,
-- dipakai GET /system/backup?file=...&token=..., lalu dihapus.
CREATE TABLE IF NOT EXISTS backup_tokens (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,      -- sha256 token (token mentah TIDAK disimpan)
    file       TEXT NOT NULL,             -- nama file backup yang boleh diunduh
    username   TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL              -- WIB ISO-8601 (10 menit)
);

CREATE TABLE IF NOT EXISTS acl (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr       TEXT NOT NULL UNIQUE,
    group_name TEXT NOT NULL DEFAULT 'pelanggan',
    note       TEXT NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    domain     TEXT NOT NULL UNIQUE,
    reason     TEXT NOT NULL,
    expires_at TEXT,                      -- NULL = tanpa masa berlaku
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rtbh_custom (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    prefix     TEXT NOT NULL UNIQUE,      -- CIDR; IP polos disimpan sebagai /32 (IPv4) / /128 (IPv6)
    community  TEXT NOT NULL DEFAULT '65001:666',
    reason     TEXT NOT NULL,             -- alasan WAJIB
    expires_at TEXT,                      -- NULL = tanpa masa berlaku
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blacklist_sources (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE,
    url        TEXT NOT NULL,
    format     TEXT NOT NULL DEFAULT 'plain'
               CHECK (format IN ('plain','hosts','rpz','mixed','csv')),
    enabled    INTEGER NOT NULL DEFAULT 1,
    last_run   TEXT,
    last_status TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,            -- WIB ISO-8601
    username    TEXT NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    action      TEXT NOT NULL,            -- mis. acl.create, whitelist.delete, rtbh.update
    before_json TEXT,                     -- JSON nilai sebelum (NULL bila tambah baru)
    after_json  TEXT                      -- JSON nilai sesudah (NULL bila hapus)
);

CREATE TABLE IF NOT EXISTS sync_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    source      TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    status      TEXT NOT NULL DEFAULT 'running',
    lines_in    INTEGER,
    accepted    INTEGER,
    rejected    INTEGER,
    quarantined INTEGER,
    checksum    TEXT,
    raw_json    TEXT                      -- laporan run JSON utuh dari script sync
);

CREATE TABLE IF NOT EXISTS stats_minute (
    ts         TEXT NOT NULL PRIMARY KEY, -- WIB, presisi menit: YYYY-MM-DDTHH:MM
    total      INTEGER NOT NULL DEFAULT 0,
    blocked    INTEGER NOT NULL DEFAULT 0,
    allowed    INTEGER NOT NULL DEFAULT 0,
    cache_hits INTEGER NOT NULL DEFAULT 0,
    recursed   INTEGER NOT NULL DEFAULT 0,
    servfail   INTEGER NOT NULL DEFAULT 0
);

-- Riwayat QPS terkompresi (mampat): 1 baris per menit, hanya laju
-- query (qps + blocked_qps) -- jauh lebih kecil dari stats_minute
-- (7 kolom counter kumulatif). Retensi 7 hari, di-prune otomatis
-- tiap menit baru oleh collectors.store_qps_history().
CREATE TABLE IF NOT EXISTS qps_history (
    ts          TEXT NOT NULL PRIMARY KEY, -- WIB, presisi menit: YYYY-MM-DDTHH:MM
    qps         REAL NOT NULL DEFAULT 0,
    blocked_qps REAL NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_audit_ts   ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(username);
CREATE INDEX IF NOT EXISTS idx_sync_src   ON sync_runs(source, started_at);
CREATE INDEX IF NOT EXISTS idx_sess_exp   ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_login_att  ON login_attempts(terakhir);
CREATE INDEX IF NOT EXISTS idx_bktok_exp  ON backup_tokens(expires_at);
