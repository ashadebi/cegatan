#!/usr/bin/env python3
"""Entrypoint server dashboard Cegatan (appliance DNS filtering).

Python 3 stdlib SAJA (http.server, sqlite3, ...). Satu proses, threaded.

Jalankan:
    python3 app.py [--config /etc/cegatan/cegatan.conf]
    python3 app.py --init-db        # buat skema SQLite, lalu keluar
    python3 app.py --create-admin   # buat/reset user admin (password dari
                                    # stdin via getpass atau env
                                    # CEGATAN_ADMIN_PASSWORD; JANGAN dari argv)
    python3 app.py --check-config   # validasi config + konektivitas
                                    # dnsdist/unbound/bird, lalu keluar

Melayani:
    /               -> dashboard/templates/index.html (fallback halaman
                     bawaan bila template frontend belum ada)
    /static/*       -> dashboard/static/*
    /api/v1/*       -> lib.api (JSON)
    /metrics        -> lib.metrics (Prometheus, allowlist manajemen)
    /health         -> {"ok": true}
"""

import argparse
import getpass
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import ssl
import sys
import traceback
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import api as api_mod          # noqa: E402
from lib import auth, collectors        # noqa: E402
from lib import metrics as metrics_mod  # noqa: E402
from lib.db import Config, connect, init_db  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(HERE, "static")
TEMPLATES_DIR = os.path.join(HERE, "templates")

FALLBACK_INDEX = """<!doctype html>
<html lang="id"><head><meta charset="utf-8">
<title>Cegatan — Dashboard</title></head>
<body>
<h1>Cegatan — Dashboard DNS Filtering</h1>
<p>Backend berjalan. Template frontend (dashboard/templates/index.html)
belum terpasang — subagent frontend akan mengisinya.</p>
<p>API: <code>/api/v1/summary</code> (butuh login), Metrik: <code>/metrics</code>.</p>
</body></html>
"""


def build_config(path):
    return Config(path)


def check_config(config):
    """Validasi config + konektivitas komponen. Kembalikan (ok, laporan)."""
    report = {
        "config_file": config.path,
        "config_exists": config.exists,
        "listen": "%s:%d" % (config.get("server", "listen", "127.0.0.1"),
                             config.getint("server", "port", 8080)),
        "db_path": config.db_path(),
    }
    db_ok = True
    try:
        init_db(config.db_path())
    except Exception as exc:  # noqa: BLE001
        db_ok = False
        report["db_error"] = str(exc)
    report["db_ok"] = db_ok
    snap = collectors.collect_all(config)
    report["dnsdist"] = snap["dnsdist"]
    report["unbound"] = snap["unbound"]
    report["bird"] = snap["bird"]
    report["services"] = snap["services"]
    report["paths"] = {
        k: os.path.exists(config.get("paths", k, "")) for k in
        ("dnsdist_acl", "whitelist", "rtbh_custom", "rtbh_kominfo",
         "rtbh_domains_isp", "rtbh_merged", "cdb_main", "custom_domains",
         "custom_sources")
    }
    ok = db_ok
    return ok, report


def create_admin(config, username, password):
    """Buat/reset user admin. Password TIDAK boleh lewat argv."""
    if not username:
        username = os.environ.get("CEGATAN_ADMIN_USER", "admin")
    if not password:
        password = os.environ.get("CEGATAN_ADMIN_PASSWORD")
    if not password:
        password = getpass.getpass("Password admin baru: ")
        confirm = getpass.getpass("Ulangi password: ")
        if password != confirm:
            print("password tidak sama", file=sys.stderr)
            return 1
    # H4/L7: password admin minimal 12, maks 128 karakter.
    if len(password) < 12 or len(password) > 128:
        print("password admin harus 12-128 karakter", file=sys.stderr)
        return 1
    init_db(config.db_path())
    conn = connect(config.db_path())
    try:
        existing = auth.get_user(conn, username)
        if existing:
            conn.execute(
                "UPDATE users SET password_hash=?, role='admin' WHERE username=?",
                (auth.hash_password(password), username))
            conn.commit()
            print("admin %r direset" % username)
        else:
            try:
                auth.create_user(conn, username, password, "admin")
            except ValueError as exc:
                print("gagal membuat admin: %s" % exc, file=sys.stderr)
                return 1
            print("admin %r dibuat" % username)
    finally:
        conn.close()
    return 0


class Handler(BaseHTTPRequestHandler):
    config = None  # diisi main()
    protocol_version = "HTTP/1.1"
    # Jangan bocorkan versi Python/BaseHTTP di header Server.
    server_version = "Cegatan"
    sys_version = ""

    def send_error(self, code, message=None, explain=None):
        # Error bawaan http.server (mis. method tak dikenal) tetap
        # membawa security headers + body polos tanpa detail versi.
        body = ("error %d\n" % code).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # -- util ---------------------------------------------------------
    def log_message(self, fmt, *args):  # redam log akses bawaan
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send_security_headers(self):
        """M3: security headers di SEMUA respons. CSP ketat; script hanya
        dari 'self' (script login sudah dipindah ke /static/js/login.js,
        tanpa inline script). style-src memakai 'unsafe-inline' karena
        frontend memakai atribut style inline di banyak tempat — risiko
        injeksi gaya jauh lebih kecil daripada injeksi script."""
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; "
            "form-action 'self'")
        if self.config and self.config.getint("security", "https", 0) == 1:
            self.send_header("Strict-Transport-Security",
                             "max-age=31536000")

    def _send_json(self, status, payload, set_cookie=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, status, body, content_type="text/plain; charset=utf-8"):
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self):
        # M6: Content-Length tidak valid -> 400; body > 1 MB -> 413.
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (ValueError, TypeError):
            raise api_mod.ApiError(400, "Content-Length tidak valid")
        if length < 0:
            raise api_mod.ApiError(400, "Content-Length tidak valid")
        if length > 1_048_576:
            raise api_mod.ApiError(413, "body maks 1 MB")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def _session_user(self, conn):
        cookie = SimpleCookie(self.headers.get("Cookie") or "")
        morsel = cookie.get(auth.COOKIE_NAME)
        if not morsel:
            return None, None
        token = morsel.value
        # M2: sesi terikat IP + idle timeout (dari config).
        idle = self.config.getint("security", "session_idle_minutes", 60) \
            if self.config else 60
        return auth.validate_session(
            conn, token, self.client_address[0], idle_minutes=idle), token

    def _origin_allowed(self):
        """M1 (lapis kedua CSRF): tolak bila header Origin ada dan
        host-nya bukan host dashboard. Tanpa Origin (curl/dll) diizinkan
        — CSRF token tetap yang menegakkan untuk browser."""
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        if not origin or not host:
            return True
        try:
            return urlparse(origin).netloc.lower() == host.lower()
        except ValueError:
            return False

    def _serve_file(self, path, content_type=None):
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            self._send_text(404, "tidak ditemukan")
            return
        ctype = content_type or mimetypes.guess_type(path)[0] \
            or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self._send_security_headers()
        # Jangan biarkan browser memakai cache lama untuk file statis/template:
        # logo & CSS baru harus langsung terlihat tanpa hard-refresh.
        self.send_header("Cache-Control", "no-cache, must-revalidate")
        self.end_headers()
        self.wfile.write(data)

    # -- routing ------------------------------------------------------
    def _handle(self, method):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        config = self.config

        if path == "/health":
            self._send_json(200, {"ok": True, "data": {"service": "cegatan-dashboard"}})
            return

        if path == "/metrics":
            allowlist = config.get("metrics", "allowlist", "127.0.0.1/32,::1/128")
            if not metrics_mod.ip_allowed(self.client_address[0], allowlist):
                self._send_text(403, "forbidden: IP di luar allowlist manajemen")
                return
            conn = connect(config.db_path())
            try:
                # L5: lapis kedua di samping allowlist IP — bila [metrics]
                # token diisi, butuh Bearer yang cocok ATAU sesi login.
                metrics_token = (config.get("metrics", "token", "")
                                 or "").strip()
                if metrics_token:
                    authz = self.headers.get("Authorization") or ""
                    bearer_ok = hmac.compare_digest(
                        authz, "Bearer " + metrics_token)
                    user, _tok = self._session_user(conn)
                    if not bearer_ok and not user:
                        self._send_text(
                            401, "butuh token Bearer /metrics atau sesi login")
                        return
                elif (self.client_address[0] not in ("127.0.0.1", "::1")
                        and config.getint("metrics",
                                          "allow_unauthenticated", 0) != 1):
                    # Token kosong bukan berarti terbuka: dari luar
                    # loopback tetap butuh sesi login, kecuali operator
                    # eksplisit mengizinkan scrape tanpa auth.
                    user, _tok = self._session_user(conn)
                    if not user:
                        self._send_text(
                            401, "butuh sesi login (isi token [metrics] "
                                 "untuk scrape Prometheus)")
                        return
                body, status = metrics_mod.render_metrics(config, conn)
            finally:
                conn.close()
            self._send_text(status, body,
                            "text/plain; version=0.0.4; charset=utf-8")
            return

        if path.startswith("/static/"):
            rel = path[len("/static/"):]
            if ".." in rel or rel.startswith("/"):
                self._send_text(400, "path tidak valid")
                return
            self._serve_file(os.path.join(STATIC_DIR, rel))
            return

        if path == "/" or path == "/index.html":
            index = os.path.join(TEMPLATES_DIR, "index.html")
            if os.path.isfile(index):
                self._serve_file(index, "text/html; charset=utf-8")
            else:
                self._send_text(200, FALLBACK_INDEX, "text/html; charset=utf-8")
            return

        if path == "/login":
            login = os.path.join(TEMPLATES_DIR, "login.html")
            if os.path.isfile(login):
                self._serve_file(login, "text/html; charset=utf-8")
            else:
                self._send_text(404, "tidak ditemukan")
            return

        if path == "/help-parsing":
            # I5: template sudah ada tapi tidak pernah tersaji (404).
            help_page = os.path.join(TEMPLATES_DIR, "help-parsing.html")
            if os.path.isfile(help_page):
                self._serve_file(help_page, "text/html; charset=utf-8")
            else:
                self._send_text(404, "tidak ditemukan")
            return

        if path == "/api/v1/bot-status" and method == "GET":
            # Bot Telegram pusat Jivana: status DNS + ACL + graph QPS.
            # Dijaga X-Bot-Token vs /etc/cegatan/bot-token.
            ok, why = api_mod.check_bot_token(
                config, self.headers.get("X-Bot-Token") or "")
            if not ok:
                status = 503 if "belum dikonfigurasi" in why else 403
                self._send_json(status, {"ok": False, "error": why})
                return
            conn = connect(config.db_path())
            try:
                data = api_mod.bot_status_data(config, conn)
            except Exception:  # noqa: BLE001
                ref = secrets.token_hex(4)
                sys.stderr.write("ERROR ref=%s\n%s"
                                 % (ref, traceback.format_exc()))
                self._send_json(500, {"ok": False,
                                      "error": "kesalahan internal (ref: %s)" % ref})
                return
            finally:
                conn.close()
            self._send_json(200, {"ok": True, "data": data})
            return

        if path == "/api/v1/peer-status" and method == "GET":
            # Fitur 1 (dashboard gabungan): ringkasan mesin ini untuk
            # di-poll dashboard utama. Dijaga TOKEN PEER (bukan login
            # admin): header X-Peer-Token vs /etc/cegatan/peer-token.
            # Tanpa token yang cocok -> 403; token belum dikonfigurasi
            # -> 503 (bukan 404, supaya operator tahu penyebabnya).
            ok, why = api_mod.check_peer_token(
                config, self.headers.get("X-Peer-Token") or "")
            if not ok:
                status = 503 if "belum dikonfigurasi" in why else 403
                self._send_json(status, {"ok": False, "error": why})
                return
            try:
                data = api_mod.peer_status_data(config)
            except Exception:  # noqa: BLE001
                ref = secrets.token_hex(4)
                sys.stderr.write("ERROR ref=%s\n%s"
                                 % (ref, traceback.format_exc()))
                self._send_json(500, {"ok": False,
                                      "error": "kesalahan internal, periksa "
                                               "log server (ref: %s)" % ref})
                return
            self._send_json(200, {"ok": True, "data": data})
            return

        if path.startswith("/api/v1/"):
            segments = [s for s in path[len("/api/v1/"):].split("/") if s]
            # M1: cek Origin untuk semua aksi tulis API.
            if method in ("POST", "PUT", "DELETE") \
                    and not self._origin_allowed():
                self._send_json(403, {"ok": False,
                                      "error": "origin tidak diizinkan"})
                return
            try:
                body = self._read_body() \
                    if method in ("POST", "PUT", "DELETE") else {}
            except api_mod.ApiError as exc:
                self._send_json(exc.status, {"ok": False,
                                             "error": exc.message})
                return
            conn = connect(config.db_path())
            try:
                # M2: bersihkan sesi kedaluwarsa di awal tiap request API.
                try:
                    auth.purge_expired_sessions(conn)
                except Exception:
                    pass
                user, token = self._session_user(conn)
                # Unduh tarball backup: GET /api/v1/system/backup?file=<nama>
                # &token=<token-sekali-pakai> (dibuat via POST /system/backup).
                # Responsnya BERKAS, bukan JSON — ditangani di sini.
                if segments == ["system", "backup"] and method == "GET":
                    if not auth.can_write(user):
                        self._send_json(403, {"ok": False,
                                              "error": "butuh peran operator/admin"})
                        return
                    name = (query.get("file", [""])[0] or "").strip()
                    if (not name or "/" in name or ".." in name
                            or not name.endswith(".tar.gz")):
                        self._send_json(400, {"ok": False,
                                              "error": "nama file backup tidak valid"})
                        return
                    # M1: GET yang mengubah/mengirim state butuh token
                    # sekali pakai (bukan hanya cookie SameSite=Lax).
                    dl_token = (query.get("token", [""])[0] or "")
                    dl_hash = hashlib.sha256(
                        dl_token.encode("utf-8")).hexdigest() if dl_token \
                        else ""
                    tok_row = None
                    if dl_hash:
                        tok_row = conn.execute(
                            "SELECT file, expires_at FROM backup_tokens"
                            " WHERE token_hash = ?",
                            (dl_hash,)).fetchone()
                    if not tok_row or tok_row["file"] != name:
                        self._send_json(403, {"ok": False,
                                              "error": "token unduh tidak valid"})
                        return
                    try:
                        exp = datetime.fromisoformat(tok_row["expires_at"])
                    except (ValueError, TypeError):
                        exp = None
                    if exp is not None and exp.tzinfo is None:
                        exp = exp.replace(
                            tzinfo=timezone(timedelta(hours=7)))
                    if exp is None or exp <= datetime.now(exp.tzinfo):
                        self._send_json(403, {"ok": False,
                                              "error": "token unduh kedaluwarsa"})
                        return
                    # Token sekali pakai: hapus sebelum menyajikan berkas.
                    conn.execute(
                        "DELETE FROM backup_tokens WHERE token_hash = ?",
                        (dl_hash,))
                    conn.commit()
                    backup_dir = config.get("paths", "backup_dir",
                                            "/var/lib/cegatan/backups")
                    path = os.path.join(backup_dir, name)
                    if not os.path.isfile(path):
                        self._send_json(404, {"ok": False,
                                              "error": "file backup tidak ditemukan"})
                        return
                    try:
                        with open(path, "rb") as fh:
                            data = fh.read()
                    except OSError:
                        # L1: detail hanya ke log server.
                        traceback.print_exc()
                        self._send_json(500, {"ok": False,
                                              "error": "kesalahan internal, "
                                                       "periksa log server"})
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/gzip")
                    self.send_header("Content-Disposition",
                                     'attachment; filename="%s"' % name)
                    self.send_header("Content-Length", str(len(data)))
                    self._send_security_headers()
                    self.end_headers()
                    self.wfile.write(data)
                    return
                status, data, new_token = api_mod.dispatch(
                    api_mod.API(config, conn), method, segments, query, body,
                    user, token, self.client_address[0],
                    csrf_token=self.headers.get("X-CSRF-Token"))
                cookie = None
                # H5: Secure mengikuti config [security] https.
                secure_cookie = config.getint("security", "https", 0) == 1
                if new_token:
                    hours = config.getint("security", "session_hours", 8)
                    # L4: Max-Age dihitung di dalam cookie_header().
                    cookie = auth.cookie_header(new_token, "",
                                                secure=secure_cookie,
                                                hours=hours)
                if segments[:2] == ["auth", "logout"]:
                    cookie = auth.clear_cookie_header(secure=secure_cookie)
                self._send_json(status, {"ok": True, "data": data},
                                set_cookie=cookie)
            except api_mod.ApiError as exc:
                self._send_json(exc.status, {"ok": False, "error": exc.message})
            except Exception:  # noqa: BLE001
                # L1: pesan generik + ID korelasi; detail ke stderr.
                ref = secrets.token_hex(4)
                sys.stderr.write("ERROR ref=%s\n%s"
                                 % (ref, traceback.format_exc()))
                self._send_json(500, {"ok": False,
                                      "error": "kesalahan internal, periksa "
                                               "log server (ref: %s)" % ref})
            finally:
                conn.close()
            return

        self._send_text(404, "tidak ditemukan")

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_DELETE(self):
        self._handle("DELETE")

    def do_HEAD(self):
        self.send_error(405)

    def do_OPTIONS(self):
        self.send_error(405)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Dashboard backend Cegatan")
    parser.add_argument("--config", default=None,
                        help="path cegatan.conf (default /etc/cegatan/cegatan.conf)")
    parser.add_argument("--host", default=None, help="override listen")
    parser.add_argument("--port", type=int, default=None, help="override port")
    parser.add_argument("--init-db", action="store_true",
                        help="buat skema SQLite lalu keluar")
    parser.add_argument("--create-admin", action="store_true",
                        help="buat/reset user admin lalu keluar")
    parser.add_argument("--admin-user", default=None,
                        help="username admin (default env CEGATAN_ADMIN_USER/admin)")
    parser.add_argument("--check-config", action="store_true",
                        help="validasi config + konektivitas lalu keluar")
    args = parser.parse_args(argv)

    config = build_config(args.config)

    if args.init_db:
        path = init_db(config.db_path())
        print("skema dibuat: %s" % path)
        return 0

    if args.create_admin:
        return create_admin(config, args.admin_user, None)

    if args.check_config:
        ok, report = check_config(config)
        print(json.dumps(report, indent=2, ensure_ascii=False, default=str))
        return 0 if ok else 1

    # Jalankan server.
    init_db(config.db_path())
    host = args.host or config.get("server", "listen", "127.0.0.1")
    port = args.port or config.getint("server", "port", 8080)
    Handler.config = config
    server = ThreadingHTTPServer((host, port), Handler)
    # H5: dukungan TLS — hanya bila [security] https=1 dan sertifikat ada.
    # Default TETAP http (https=0); mengaktifkan TLS adalah keputusan
    # deployment (butuh sertifikat di tls_cert/tls_key).
    use_https = config.getint("security", "https", 0) == 1
    if use_https:
        tls_cert = config.get("security", "tls_cert",
                              "/etc/cegatan/tls/cert.pem")
        tls_key = config.get("security", "tls_key",
                             "/etc/cegatan/tls/key.pem")
        if not (os.path.isfile(tls_cert) and os.path.isfile(tls_key)):
            print("TLS diaktifkan ([security] https=1) tapi tls_cert/tls_key"
                  " tidak ditemukan: %s %s — server tidak dijalankan"
                  % (tls_cert, tls_key), file=sys.stderr)
            return 1
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls_cert, tls_key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print("Cegatan dashboard: %s://%s:%d (config: %s, db: %s)"
          % ("https" if use_https else "http", host, port,
             config.path, config.db_path()), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
