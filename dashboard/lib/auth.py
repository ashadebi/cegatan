"""Autentikasi dashboard Cegatan: password scrypt + sesi cookie.

- Hash password: hashlib.scrypt (stdlib), salt acak 16 byte per user.
  Format simpanan baru: "scrypt$<n>$<salt-hex>$<hash-hex>" (n=32768, I3).
  Format lama tetap diterima: "scrypt$<salt>$<hash>" (n=16384) dan
  "pbkdf2$<salt>$<hash>" — keduanya di-upgrade transparan ke format baru
  saat login berhasil.
- Sesi: token acak 32 byte; yang disimpan di DB hanya sha256(token).
  Cookie: HttpOnly, SameSite=Lax, Path=/, masa berlaku config
  (default 8 jam) + idle timeout 60 menit (M2). Sesi terikat IP pemohon;
  IP berubah -> sesi ditolak + perubahan dicatat ke audit_log.
- Token CSRF: acak per sesi, yang disimpan hanya sha256-nya di
  sessions.csrf_hash (M1). Token mentah dikirim ke frontend saat login
  dan di-rotasi tiap GET /auth/me.
- Peran: penampil (baca), operator (tulis ACL/whitelist/blacklist/RTBH),
  admin (pengguna, retensi, rollback).
"""

import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo
    WIB = ZoneInfo("Asia/Jakarta")
except Exception:  # pragma: no cover - zoneinfo selalu ada di py3.9+
    WIB = timezone(timedelta(hours=7))

COOKIE_NAME = "cegatan_session"
ROLES = ("penampil", "operator", "admin")
# Peran yang boleh melakukan aksi tulis (operator ke atas).
WRITE_ROLES = ("operator", "admin")

# scrypt baru (I3, rekomendasi OWASP): n=32768, r=8, p=1, dklen=32.
SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
# Format lama yang masih diterima (tanpa n di string simpanan).
SCRYPT_N_LEGACY = 16384

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
PASSWORD_MIN_LEN = 12
PASSWORD_MAX_LEN = 128

# Rate-limit login (H4): maks 5 gagal per IP+username dalam 15 menit,
# lalu tolak 429 selama 15 menit.
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_MINUTES = 15
# Idle timeout sesi (M2, menit); 0 = nonaktif.
SESSION_IDLE_MINUTES = 60
# Maks sesi aktif per user (M2).
MAX_SESSIONS_PER_USER = 3


def now_wib():
    return datetime.now(WIB)


def now_iso():
    return now_wib().isoformat(timespec="seconds")


def _scrypt(password, salt, n):
    # n=32768, r=8 butuh 128*n*r = 32 MiB; limit default OpenSSL (32 MiB)
    # menolaknya — set maxmem eksplisit 64 MiB (I3).
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=SCRYPT_R, p=SCRYPT_P,
        dklen=SCRYPT_DKLEN, maxmem=64 * 1024 * 1024,
    )


def hash_password(password):
    """Hash password baru. Kembalikan string simpanan."""
    salt = os.urandom(16)
    dk = _scrypt(password, salt, SCRYPT_N)
    return "scrypt$%d$%s$%s" % (SCRYPT_N, salt.hex(), dk.hex())


def verify_password(password, stored):
    """Cek password terhadap hash simpanan. Format lama pbkdf2 dan
    scrypt-n-16384 juga diterima (lalu di-upgrade saat login, lihat
    needs_rehash)."""
    try:
        parts = (stored or "").split("$")
        if parts[0] == "scrypt" and len(parts) == 4:
            n = int(parts[1])
            salt = bytes.fromhex(parts[2])
            want = bytes.fromhex(parts[3])
            got = _scrypt(password, salt, n)
            return hmac.compare_digest(got, want)
        if parts[0] == "scrypt" and len(parts) == 3:
            salt = bytes.fromhex(parts[1])
            want = bytes.fromhex(parts[2])
            got = _scrypt(password, salt, SCRYPT_N_LEGACY)
            return hmac.compare_digest(got, want)
        if parts[0] == "pbkdf2" and len(parts) == 3:
            salt = bytes.fromhex(parts[1])
            want = bytes.fromhex(parts[2])
            got = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, 200_000, dklen=32
            )
            return hmac.compare_digest(got, want)
    except (ValueError, TypeError, IndexError):
        return False
    return False


def needs_rehash(stored):
    """True bila hash simpanan masih format lama / parameter lama dan
    harus di-upgrade transparan ke scrypt n=32768 saat login berhasil."""
    try:
        parts = (stored or "").split("$")
        if parts[0] == "pbkdf2":
            return True
        if parts[0] == "scrypt" and len(parts) == 3:
            return True
        if parts[0] == "scrypt" and len(parts) == 4:
            return int(parts[1]) < SCRYPT_N
    except (ValueError, IndexError):
        return True
    return True


def create_user(conn, username, password, role):
    if role not in ROLES:
        raise ValueError("role tidak dikenal: %s" % role)
    # M5: whitelist karakter username — tanpa ini username berisi newline
    # bisa menyisipkan baris ke file konfigurasi (komentar BIRD/Lua).
    if not username or not _USERNAME_RE.match(username):
        raise ValueError(
            "username harus 3-64 karakter: huruf, angka, _ . - saja")
    # H4/L7: password admin/operator/penampil minimal 12, maks 128 karakter.
    if len(password) < PASSWORD_MIN_LEN:
        raise ValueError("password minimal %d karakter" % PASSWORD_MIN_LEN)
    if len(password) > PASSWORD_MAX_LEN:
        raise ValueError("password maks %d karakter" % PASSWORD_MAX_LEN)
    conn.execute(
        "INSERT INTO users (username, password_hash, role, created_at)"
        " VALUES (?, ?, ?, ?)",
        (username, hash_password(password), role, now_iso()),
    )
    conn.commit()


def get_user(conn, username):
    row = conn.execute(
        "SELECT id, username, password_hash, role, created_at FROM users"
        " WHERE username = ?",
        (username,),
    ).fetchone()
    return dict(row) if row else None


def list_users(conn):
    rows = conn.execute(
        "SELECT id, username, role, created_at, last_login FROM users"
        " ORDER BY username"
    ).fetchall()
    return [dict(r) for r in rows]


def delete_user(conn, username):
    cur = conn.execute("DELETE FROM users WHERE username = ?", (username,))
    conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
    conn.commit()
    return cur.rowcount


def authenticate(conn, username, password):
    """Kembalikan dict user (tanpa hash) bila kredensial benar, else None."""
    user = get_user(conn, username)
    if not user:
        # L2: jalankan satu scrypt dummy dengan salt acak agar waktu
        # respons seragam — username yang tidak ada tidak bisa ditebak
        # dari timing.
        _scrypt(password or "dummy", os.urandom(16), SCRYPT_N)
        return None
    if not verify_password(password, user["password_hash"]):
        return None
    user.pop("password_hash", None)
    return user


# ---------------------------------------------------------------- rate-limit
def login_blocked(conn, ip, username):
    """True bila IP+username sudah >= 5 gagal dalam 15 menit terakhir."""
    try:
        row = conn.execute(
            "SELECT gagal, terakhir FROM login_attempts"
            " WHERE ip = ? AND username = ?",
            (ip or "", username or ""),
        ).fetchone()
    except Exception:
        return False
    if not row:
        return False
    if row["gagal"] < LOGIN_MAX_FAILURES:
        return False
    try:
        last = datetime.fromisoformat(row["terakhir"])
    except (ValueError, TypeError):
        return False
    if last.tzinfo is None:
        last = last.replace(tzinfo=WIB)
    if now_wib() - last > timedelta(minutes=LOGIN_WINDOW_MINUTES):
        # Jendela sudah lewat: reset penghitung, izinkan lagi.
        try:
            conn.execute(
                "DELETE FROM login_attempts WHERE ip = ? AND username = ?",
                (ip or "", username or ""))
            conn.commit()
        except Exception:
            pass
        return False
    return True


def record_login_failure(conn, ip, username):
    """Tambah satu kegagalan login untuk IP+username (upsert)."""
    try:
        conn.execute(
            "INSERT INTO login_attempts (ip, username, gagal, terakhir)"
            " VALUES (?, ?, 1, ?)"
            " ON CONFLICT(ip, username) DO UPDATE SET"
            " gagal = gagal + 1, terakhir = excluded.terakhir",
            (ip or "", username or "", now_iso()))
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass


def record_login_success(conn, ip, username):
    """Hapus penghitung gagal + catat waktu login terakhir (halaman Sistem)."""
    try:
        conn.execute(
            "DELETE FROM login_attempts WHERE ip = ? AND username = ?",
            (ip or "", username or ""))
        conn.execute(
            "UPDATE users SET last_login = ? WHERE username = ?",
            (now_iso(), username or ""))
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass


# ---------------------------------------------------------------- sesi + CSRF
def _new_csrf_token():
    return secrets.token_urlsafe(32)


def _csrf_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(conn, username, ip, hours=8):
    """Buat sesi, kembalikan (token-mentah, expires_iso, csrf-mentah).

    Batasi maks 3 sesi aktif per user (M2): sesi terlama dihapus dulu.
    Token CSRF dibuat per sesi; yang disimpan hanya hash-nya."""
    # Hapus sesi terlama bila sudah mencapai batas (sesi baru jadi ke-3).
    try:
        conn.execute(
            "DELETE FROM sessions WHERE username = ? AND token_hash NOT IN"
            " (SELECT token_hash FROM sessions WHERE username = ?"
            "  ORDER BY id DESC LIMIT ?)",
            (username, username, MAX_SESSIONS_PER_USER - 1))
    except Exception:
        pass
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    csrf_token = _new_csrf_token()
    expires = now_wib() + timedelta(hours=hours)
    now = now_iso()
    conn.execute(
        "INSERT INTO sessions (token_hash, username, ip, created_at,"
        " expires_at, csrf_hash, last_seen_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (token_hash, username, ip, now,
         expires.isoformat(timespec="seconds"), _csrf_hash(csrf_token), now),
    )
    conn.commit()
    return token, expires.isoformat(timespec="seconds"), csrf_token


def _session_row(conn, token):
    """Baris sesi untuk token mentah, atau None. Tahan terhadap DB lama
    yang belum punya kolom csrf_hash/last_seen_at (fallback kolom lama)."""
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    try:
        row = conn.execute(
            "SELECT username, ip, expires_at, csrf_hash, last_seen_at"
            " FROM sessions WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
    except Exception:
        row = conn.execute(
            "SELECT username, ip, expires_at FROM sessions"
            " WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
    return row


def validate_session(conn, token, ip=None, idle_minutes=SESSION_IDLE_MINUTES):
    """Kembalikan dict user (tanpa hash) bila token sesi valid, else None.

    Menolak bila: token tidak ada, sesi kedaluwarsa, IP pemohon berubah
    dari IP saat login (M2), atau idle lebih dari idle_minutes.
    Aktivitas yang lolos memperbarui last_seen_at."""
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    row = _session_row(conn, token)
    if not row:
        return None
    try:
        exp = datetime.fromisoformat(row["expires_at"])
    except (ValueError, TypeError, KeyError):
        return None
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=WIB)
    if exp <= now_wib():
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        conn.commit()
        return None
    # M2: ikat sesi ke IP. Perubahan IP dicatat ke audit_log lalu ditolak.
    stored_ip = row["ip"] if "ip" in row.keys() else None
    if ip and stored_ip and ip != stored_ip:
        try:
            conn.execute(
                "INSERT INTO audit_log (ts, username, ip, action,"
                " before_json, after_json) VALUES (?, ?, ?, ?, ?, ?)",
                (now_iso(), row["username"], ip, "auth.session-ip-changed",
                 None,
                 '{"ip_lama": "%s", "ip_baru": "%s"}' % (stored_ip, ip)))
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
        return None
    # M2: idle timeout — tolak bila tidak ada aktivitas > idle_minutes.
    if idle_minutes and idle_minutes > 0:
        try:
            last_seen = row["last_seen_at"]
        except (KeyError, IndexError):
            last_seen = None
        if last_seen:
            try:
                seen = datetime.fromisoformat(last_seen)
                if seen.tzinfo is None:
                    seen = seen.replace(tzinfo=WIB)
                if now_wib() - seen > timedelta(minutes=idle_minutes):
                    conn.execute(
                        "DELETE FROM sessions WHERE token_hash = ?",
                        (token_hash,))
                    conn.commit()
                    return None
            except (ValueError, TypeError):
                pass
    # Perbarui last_seen_at (best-effort; DB lama tanpa kolom tetap jalan).
    try:
        conn.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
            (now_iso(), token_hash))
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
    return get_user(conn, row["username"])


def validate_csrf(conn, session_token, csrf_token):
    """Cek token CSRF terhadap hash yang disimpan di sesi (M1)."""
    if not session_token or not csrf_token:
        return False
    row = _session_row(conn, session_token)
    if not row:
        return False
    try:
        stored = row["csrf_hash"]
    except (KeyError, IndexError):
        return False
    if not stored:
        return False
    return hmac.compare_digest(_csrf_hash(csrf_token), stored)


def rotate_csrf_token(conn, session_token):
    """Buat token CSRF baru untuk sesi ini (dipanggil GET /auth/me agar
    frontend yang dimuat ulang selalu punya token segar). Kembalikan
    token mentah baru, atau None bila sesi tidak ditemukan."""
    if not session_token:
        return None
    token_hash = hashlib.sha256(session_token.encode("utf-8")).hexdigest()
    row = _session_row(conn, session_token)
    if not row:
        return None
    csrf_token = _new_csrf_token()
    try:
        conn.execute(
            "UPDATE sessions SET csrf_hash = ? WHERE token_hash = ?",
            (_csrf_hash(csrf_token), token_hash))
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return None
    return csrf_token


def destroy_session(conn, token):
    if not token:
        return
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
    conn.commit()


def purge_expired_sessions(conn):
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso(),))
    # Token unduh backup yang kedaluwarsa ikut dibersihkan.
    try:
        conn.execute("DELETE FROM backup_tokens WHERE expires_at <= ?",
                     (now_iso(),))
    except Exception:
        pass
    conn.commit()


def has_role(user, *roles):
    """Cek peran: True bila peran user termasuk salah satu roles yang
    diminta. TIDAK ada bypass implisit — admin hanya lolos bila 'admin'
    termasuk roles (atau bila pemanggil memakai WRITE_ROLES/can_admin
    yang memang menyertakan 'admin')."""
    if not user:
        return False
    return user.get("role") in roles


def can_write(user):
    return has_role(user, *WRITE_ROLES)


def can_admin(user):
    return has_role(user, "admin")


def cookie_header(token, expires_iso="", secure=False, hours=8):
    """Header Set-Cookie untuk sesi (HttpOnly, SameSite=Lax).

    Max-Age dihitung dari expires_iso bila diberikan, else dari hours
    (L4 — tidak ada lagi replace rapuh di app.py). Expires ikut dikirim
    agar konsisten. Secure hanya bila secure=True (mengikuti config
    [security] https, H5)."""
    if expires_iso:
        try:
            exp = datetime.fromisoformat(str(expires_iso))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=WIB)
            max_age = max(0, int((exp - now_wib()).total_seconds()))
        except (ValueError, TypeError):
            max_age = int(hours) * 3600
    else:
        max_age = int(hours) * 3600
    parts = [
        "%s=%s" % (COOKIE_NAME, token),
        "HttpOnly",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=%d" % max_age,
    ]
    # Expires (HTTP-date, GMT) agar konsisten dengan Max-Age.
    try:
        from email.utils import formatdate
        parts.append("Expires=%s" % formatdate(
            (now_wib() + timedelta(seconds=max_age)).timestamp(), usegmt=True))
    except Exception:
        pass
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def clear_cookie_header(secure=False):
    parts = ["%s=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0" % COOKIE_NAME]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)
