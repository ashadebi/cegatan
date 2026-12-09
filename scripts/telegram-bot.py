#!/usr/bin/env python3
"""telegram-bot.py — Bot Telegram Cegatan (menu interaktif).

Daemon long-polling di mesin UTAMA. Menjawab perintah dari chat yang
dikonfigurasi di /etc/cegatan/telegram.conf dengan data dashboard
(ringkasan 3 mesin, top blokir, top client, sync, QPS, alert).

KEAMANAN: bot HANYA merespons chat_id yang ada di telegram.conf.
Chat lain diabaikan diam-diam (tanpa balasan, tanpa bocoran data).

TIDAK BENTROK dengan alert-check.py: keduanya memakai token yang sama
— alert-check hanya memanggil sendMessage, TIDAK PERNAH memanggil
getUpdates; offset getUpdates dikelola bot ini sendiri (file offset).

Config dibaca ulang tiap 30 detik, jadi perubahan dari UI dashboard
(token/chat_id) langsung berlaku tanpa restart daemon.

CLI:
  telegram-bot.py [--config PATH] [--peers-conf PATH]
                  [--state-dir DIR] [--self-test]
  --self-test: jalankan handler /start /status /top /clients /sync
    /qps /alerts /help dengan data ASLI dari mesin ini, lalu cetak
    balasan yang AKAN dikirim (tanpa memanggil Bot API).
"""

import argparse
import configparser
import json
import os
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime, timedelta, timezone

WIB = timezone(timedelta(hours=7))
DEFAULT_CONFIG = "/etc/cegatan/telegram.conf"
DEFAULT_PEERS_CONF = "/etc/cegatan/peers.conf"
DEFAULT_STATE_DIR = "/var/lib/cegatan"
DEFAULT_SYNC_STATUS = "/var/lib/cegatan/sync-status.json"
DEFAULT_AGGREGATES = "/var/lib/cegatan/dnstap/aggregates.json"
DEFAULT_BLOCKED_DAILY = "/var/lib/cegatan/dnstap/blocked-daily.json"
DEFAULT_CLIENTS_DAILY = "/var/lib/cegatan/dnstap/clients-daily.json"
DEFAULT_ALERTS_STATE = "/var/lib/cegatan/alerts-state.json"
DEFAULT_DB = "/var/lib/cegatan/cegatan.db"
DEFAULT_SERVICES = ("cegatan-dashboard", "dnsdist", "unbound", "bird",
                    "cegatan-dnstap-collector")
POLL_TIMEOUT = 30
CONFIG_RELOAD_SECONDS = 30

# Tombol keyboard (label -> command). Label dikirim Telegram sebagai
# teks pesan biasa, jadi handler mencocokkan keduanya.
KEYBOARD = [
    ["\U0001f4ca Status", "\U0001f6ab Top Blokir"],
    ["\U0001f465 Top Client", "\U0001f504 Sync"],
    ["\U0001f4c8 QPS", "\U0001f514 Alert"],
]
LABEL_COMMAND = {
    "\U0001f4ca Status": "status",
    "\U0001f6ab Top Blokir": "top",
    "\U0001f465 Top Client": "clients",
    "\U0001f504 Sync": "sync",
    "\U0001f4c8 QPS": "qps",
    "\U0001f514 Alert": "alerts",
}


def log(msg):
    now = datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S WIB")
    print("[%s] %s" % (now, msg), flush=True)


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return None
    return raw if isinstance(raw, dict) else None


def _fmt_num(value):
    if value is None:
        return "-"
    try:
        return "{:,}".format(int(value)).replace(",", ".")
    except (TypeError, ValueError):
        return str(value)


def _fmt_qps(value):
    if value is None:
        return "-"
    try:
        return "%.2f" % float(value)
    except (TypeError, ValueError):
        return str(value)


def _fmt_wib(value):
    """ISO datetime -> 'DD-MM-YYYY HH:MM WIB' (atau '-' bila kosong)."""
    if not value:
        return "-"
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=WIB)
    return dt.astimezone(WIB).strftime("%d-%m-%Y %H:%M WIB")


class Bot:
    def __init__(self, config_path, peers_conf_path, state_dir):
        self.config_path = config_path
        self.peers_conf_path = peers_conf_path
        self.state_dir = state_dir
        self.offset_path = os.path.join(state_dir, "telegram-bot-offset.json")
        self.token = ""
        self.chat_id = ""
        self._config_mtime = None
        self._last_config_load = 0.0
        self.load_config(force=True)

    # -- config -------------------------------------------------------
    def load_config(self, force=False):
        now = time.monotonic()
        if not force and now - self._last_config_load < CONFIG_RELOAD_SECONDS:
            return
        self._last_config_load = now
        parser = configparser.ConfigParser()
        try:
            with open(self.config_path, encoding="utf-8") as fh:
                parser.read_file(fh)
        except (OSError, configparser.Error):
            return
        token = (parser.get("telegram", "bot_token", fallback="") or "").strip()
        chat = (parser.get("telegram", "chat_id", fallback="") or "").strip()
        if token != self.token or chat != self.chat_id:
            log("config Telegram dimuat ulang (token %s, chat %s)"
                % ("terisi" if token else "kosong", chat or "-"))
        self.token = token
        self.chat_id = chat

    # -- offset -------------------------------------------------------
    def load_offset(self):
        raw = _read_json(self.offset_path)
        if raw is None:
            return None
        try:
            return int(raw.get("offset"))
        except (TypeError, ValueError):
            return None

    def save_offset(self, offset):
        tmp = self.offset_path + ".tmp"
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"offset": int(offset)}, fh)
                fh.write("\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.offset_path)
        except OSError as exc:
            log("peringatan: offset gagal ditulis: %s" % exc)

    # -- Bot API ------------------------------------------------------
    def api_call(self, method, params, timeout=35):
        """Panggil Bot API. Kembalikan dict result, atau None + log."""
        url = "https://api.telegram.org/bot%s/%s" % (self.token, method)
        data = json.dumps(params).encode("utf-8")
        req = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            log("Bot API %s HTTP %d" % (method, exc.code))
            return None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            log("Bot API %s gagal: %s" % (method, str(exc)[:120]))
            return None
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            log("Bot API %s ok=false" % method)
            return None
        return payload.get("result")

    def send_message(self, chat_id, text):
        params = {"chat_id": chat_id, "text": text,
                  "reply_markup": {"keyboard": KEYBOARD,
                                   "resize_keyboard": True}}
        result = self.api_call("sendMessage", params, timeout=15)
        return result is not None

    def get_updates(self, offset):
        params = {"timeout": POLL_TIMEOUT, "allowed_updates": ["message"]}
        if offset is not None:
            params["offset"] = offset
        return self.api_call("getUpdates", params, timeout=POLL_TIMEOUT + 5)

    # -- data lokal ---------------------------------------------------
    def local_data(self):
        sync = _read_json(DEFAULT_SYNC_STATUS) or {}
        agg = _read_json(DEFAULT_AGGREGATES) or {}
        blocked = _read_json(DEFAULT_BLOCKED_DAILY) or {}
        clients = _read_json(DEFAULT_CLIENTS_DAILY) or {}
        alerts = _read_json(DEFAULT_ALERTS_STATE) or {}
        services = {}
        for name in DEFAULT_SERVICES:
            try:
                proc = subprocess.run(
                    ["/usr/bin/systemctl", "is-active", name],
                    capture_output=True, text=True, timeout=5)
                services[name] = (proc.stdout or "").strip() == "active"
            except (OSError, subprocess.TimeoutExpired):
                services[name] = False
        return {"sync": sync, "agg": agg, "blocked": blocked,
                "clients": clients, "alerts": alerts,
                "services": services,
                "hostname": socket.gethostname()}

    def _read_peers_conf(self):
        parser = configparser.ConfigParser()
        try:
            with open(self.peers_conf_path, encoding="utf-8") as fh:
                parser.read_file(fh)
        except (OSError, configparser.Error):
            return []
        out = []
        for section in parser.sections():
            url = (parser.get(section, "url", fallback="") or "").strip()
            token = (parser.get(section, "token", fallback="") or "").strip()
            name = (parser.get(section, "name", fallback="") or "").strip()
            if url and token:
                out.append({"id": section, "name": name or section,
                            "url": url, "token": token})
        return out

    def peer_data(self):
        """Poll /api/v1/peer-status tiap peer -> list dict (online False
        bila tak terjangkau)."""
        out = []
        for peer in self._read_peers_conf():
            url = peer["url"].rstrip("/") + "/api/v1/peer-status"
            req = urllib.request.Request(url)
            req.add_header("X-Peer-Token", peer["token"])
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    payload = json.loads(
                        resp.read().decode("utf-8", "replace"))
                data = payload.get("data") if isinstance(payload, dict) \
                    else None
                if not isinstance(data, dict):
                    raise ValueError("respons peer bukan JSON")
                data["id"] = peer["id"]
                data["name"] = peer["name"]
                data["online"] = True
                out.append(data)
            except Exception as exc:  # noqa: BLE001
                out.append({"id": peer["id"], "name": peer["name"],
                            "online": False, "error": str(exc)[:100]})
        return out

    def qps_24h(self):
        """Ringkasan QPS 24 jam dari qps_history (SQLite, read-only).
        Kembalikan (avg, max, n) atau (None, None, 0)."""
        cutoff = (datetime.now(WIB) - timedelta(hours=24)).strftime(
            "%Y-%m-%dT%H:%M")
        try:
            conn = sqlite3.connect("file:%s?mode=ro" % DEFAULT_DB, uri=True)
            try:
                row = conn.execute(
                    "SELECT AVG(qps), MAX(qps), COUNT(*) FROM qps_history "
                    "WHERE ts >= ?", (cutoff,)).fetchone()
            finally:
                conn.close()
        except sqlite3.Error:
            return None, None, 0
        if not row or row[2] == 0:
            return None, None, 0
        return row[0], row[1], row[2]

    # -- handler command ----------------------------------------------
    def handle(self, command):
        """Kembalikan teks balasan (Indonesia, ringkas, maks ~20 baris)."""
        data = self.local_data()
        if command == "start":
            return ("Halo, ini bot Cegatan (%s).\n"
                    "Balasan hanya untuk chat yang dikonfigurasi.\n\n"
                    "Pilih menu di bawah atau kirim perintah:\n"
                    "/status — ringkasan 3 mesin\n"
                    "/top — top domain terblokir hari ini\n"
                    "/clients — top client\n"
                    "/sync — status sync Kominfo\n"
                    "/qps — QPS saat ini + 24 jam\n"
                    "/alerts — masalah aktif" % data["hostname"])
        if command == "help":
            return ("Perintah Cegatan:\n"
                    "/status — ringkasan 3 mesin\n"
                    "/top — top 10 domain terblokir hari ini\n"
                    "/clients — top 10 client\n"
                    "/sync — status sync Kominfo\n"
                    "/qps — QPS saat ini + 24 jam\n"
                    "/alerts — masalah aktif\n"
                    "/help — daftar ini")
        if command == "status":
            return self._reply_status(data)
        if command == "top":
            return self._reply_top(data)
        if command == "clients":
            return self._reply_clients(data)
        if command == "sync":
            return self._reply_sync(data)
        if command == "qps":
            return self._reply_qps(data)
        if command == "alerts":
            return self._reply_alerts(data)
        return None

    def _reply_status(self, data):
        sync = data["sync"]
        agg = data["agg"]
        blocked = data["blocked"]
        services = data["services"]
        lines = ["📊 Status Cegatan — %s" % data["hostname"]]
        down = [n for n, ok in services.items() if not ok]
        lines.append("Service: %s" % (
            "semua aktif" if not down else
            "MATI: " + ", ".join(down)))
        lines.append("Serial: %s | Record: %s"
                     % (_fmt_num(sync.get("serial")),
                        _fmt_num(sync.get("records"))))
        lines.append("Sync: %s (%s)"
                     % (sync.get("last_sync_status") or "-",
                        _fmt_wib(sync.get("last_sync_at"))))
        lines.append("QPS: %s | Terblokir: %s"
                     % (_fmt_qps(agg.get("qps")),
                        _fmt_num(blocked.get("total"))))
        for peer in self.peer_data():
            if peer.get("online"):
                lines.append("— %s: online, serial %s, QPS %s, "
                             "blokir hari ini %s"
                             % (peer.get("name"), _fmt_num(peer.get("serial")),
                                _fmt_qps(peer.get("qps")),
                                _fmt_num(peer.get("blocked_today"))))
            else:
                lines.append("— %s: OFFLINE (%s)"
                             % (peer.get("name"),
                                peer.get("error") or "-"))
        return "\n".join(lines)

    def _reply_top(self, data):
        blocked = data["blocked"]
        domains = blocked.get("domains") or {}
        top = sorted(domains.items(), key=lambda kv: -kv[1])[:10]
        lines = ["🚫 Top domain terblokir hari ini (%s)"
                 % (blocked.get("date") or "-")]
        if not top:
            lines.append("Belum ada data (collector belum menulis "
                         "hitungan harian).")
        for i, (domain, count) in enumerate(top, 1):
            lines.append("%d. %s — %s" % (i, domain, _fmt_num(count)))
        lines.append("Total: %s" % _fmt_num(blocked.get("total")))
        return "\n".join(lines)

    def _reply_clients(self, data):
        clients = data["clients"]
        items = clients.get("clients") or {}
        top = sorted(items.items(),
                     key=lambda kv: -kv[1].get("total", 0))[:10]
        lines = ["👥 Top client hari ini (%s)"
                 % (clients.get("date") or "-")]
        if not top:
            lines.append("Belum ada data (collector belum menulis "
                         "hitungan harian).")
        for i, (ip, vals) in enumerate(top, 1):
            lines.append("%d. %s — %s query, %s terblokir"
                         % (i, ip, _fmt_num(vals.get("total")),
                            _fmt_num(vals.get("blocked"))))
        lines.append("Total query hari ini: %s"
                     % _fmt_num(clients.get("total")))
        return "\n".join(lines)

    def _reply_sync(self, data):
        sync = data["sync"]
        lines = ["🔄 Sync Kominfo"]
        lines.append("Serial: %s" % _fmt_num(sync.get("serial")))
        lines.append("Record: %s" % _fmt_num(sync.get("records")))
        lines.append("Status: %s" % (sync.get("last_sync_status") or "-"))
        lines.append("Sync terakhir: %s"
                     % _fmt_wib(sync.get("last_sync_at")))
        lines.append("Cek serial terakhir: %s"
                     % _fmt_wib(sync.get("serial_checked_at")))
        if sync.get("mode"):
            lines.append("Mode: %s (tambah %s, hapus %s)"
                         % (sync.get("mode"),
                            _fmt_num(sync.get("delta_add")),
                            _fmt_num(sync.get("delta_delete"))))
        for peer in self.peer_data():
            if peer.get("online"):
                lines.append("— %s: serial %s (%s)"
                             % (peer.get("name"),
                                _fmt_num(peer.get("serial")),
                                peer.get("last_sync_status") or "-"))
            else:
                lines.append("— %s: OFFLINE" % peer.get("name"))
        return "\n".join(lines)

    def _reply_qps(self, data):
        agg = data["agg"]
        blocked = data["blocked"]
        clients = data["clients"]
        avg, peak, n = self.qps_24h()
        lines = ["📈 QPS — %s" % data["hostname"]]
        lines.append("Saat ini: %s (terblokir %s)"
                     % (_fmt_qps(agg.get("qps")),
                        _fmt_qps(agg.get("blocked_qps"))))
        if avg is not None:
            lines.append("24 jam: rata-rata %s, puncak %s (%s menit data)"
                         % (_fmt_qps(avg), _fmt_qps(peak), _fmt_num(n)))
        else:
            lines.append("24 jam: belum ada data qps_history.")
        lines.append("Terblokir hari ini: %s"
                     % _fmt_num(blocked.get("total")))
        lines.append("Total query hari ini: %s"
                     % _fmt_num(clients.get("total")))
        return "\n".join(lines)

    def _reply_alerts(self, data):
        alerts = data["alerts"]
        problems = alerts.get("problems") or {}
        lines = ["🔔 Alert Cegatan"]
        if not problems:
            lines.append("Tidak ada masalah aktif. ✅")
        for key, prob in sorted(problems.items()):
            title = prob.get("title") if isinstance(prob, dict) else None
            since = prob.get("since") if isinstance(prob, dict) else None
            lines.append("⚠️ %s (sejak %s)"
                         % (title or key, _fmt_wib(since)))
        return "\n".join(lines)

    # -- loop utama ---------------------------------------------------
    def run(self):
        if not self.token or not self.chat_id:
            log("token/chat_id belum diisi di %s — bot menunggu config "
                "(cek lagi tiap 30 detik)" % self.config_path)
        offset = self.load_offset()
        if offset is None:
            # Start pertama: buang antrean update lama supaya tidak
            # membalas perintah basi sekaligus.
            log("offset belum ada — mengambil update tertunda untuk dibuang")
            result = self.get_updates(None)
            if result:
                last = result[-1].get("update_id")
                if isinstance(last, int):
                    offset = last + 1
                    self.save_offset(offset)
                    log("melewati %d update lama" % len(result))
            if offset is None:
                offset = None
        log("bot mulai polling (chat tujuan: %s)"
            % (self.chat_id or "-"))
        while True:
            self.load_config()
            if not self.token or not self.chat_id:
                time.sleep(30)
                continue
            updates = self.get_updates(offset)
            if updates is None:
                time.sleep(5)
                continue
            for update in updates:
                if not isinstance(update, dict):
                    continue
                update_id = update.get("update_id")
                if isinstance(update_id, int):
                    offset = update_id + 1
                message = update.get("message") or {}
                text = (message.get("text") or "").strip()
                chat = (message.get("chat") or {}).get("id")
                if not text or chat is None:
                    continue
                if str(chat) != str(self.chat_id):
                    log("abaikan chat %s (bukan chat tujuan)" % chat)
                    continue
                command = None
                if text.startswith("/"):
                    command = text[1:].split()[0].split("@")[0].lower()
                elif text in LABEL_COMMAND:
                    command = LABEL_COMMAND[text]
                if command is None:
                    continue
                if command not in ("start", "help", "status", "top",
                                   "clients", "sync", "qps", "alerts"):
                    self.send_message(
                        self.chat_id,
                        "Perintah tidak dikenal. Kirim /help untuk daftar.")
                    continue
                reply = self.handle(command)
                if reply:
                    self.send_message(self.chat_id, reply)
            if offset is not None:
                self.save_offset(offset)


def self_test(bot):
    """Jalankan semua handler dengan data asli, cetak balasan yang
    AKAN dikirim (tanpa memanggil Bot API)."""
    if not bot.token or not bot.chat_id:
        print("self-test: token/chat_id belum diisi — tetap lanjut "
              "dengan data lokal (pengiriman tidak diuji)")
    for command in ("start", "help", "status", "top", "clients",
                    "sync", "qps", "alerts"):
        reply = bot.handle(command)
        print("===== /%s =====" % command)
        print(reply if reply else "(tidak ada balasan)")
        print()
    print("self-test selesai (tidak ada pesan dikirim)")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Bot Telegram Cegatan.")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--peers-conf", default=DEFAULT_PEERS_CONF)
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    parser.add_argument("--self-test", action="store_true",
                        help="uji handler dengan data asli, tanpa kirim")
    args = parser.parse_args(argv)
    bot = Bot(args.config, args.peers_conf, args.state_dir)
    if args.self_test:
        self_test(bot)
        return 0
    bot.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
