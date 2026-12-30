#!/usr/bin/env python3
"""alert-check.py — Pemeriksa kondisi Cegatan + pengirim alert Telegram.

Jalan tiap 5 menit via systemd timer (cegatan-alert-check.timer) di mesin
UTAMA (sentral). Hanya Python stdlib (urllib) — tanpa dependensi baru.

Kondisi yang diperiksa (lokal + peer via /api/v1/peer-status):
  (a) sync Kominfo: last_sync_status bukan ok/unchanged -> GAGAL; tidak
      ada cek serial >2 jam (serial_checked_at basi) -> sync tidak jalan;
      serial TIDAK MAJU > serial_stale_hours (default 2 jam) -> serial
      basi (dilacak di state file: serial + serial_since).
  (b) dnstap: aggregates.json hilang / updated_at basi >120 detik
      (collector menulis tiap 30 detik) -> log per query putus.
  (c) service apapun down: dashboard/dnsdist/unbound/bird/dnstap-collector.
  (d) peer offline (peer-status tak terjangkau) / sync peer gagal /
      serial peer tertinggal dari utama + last_sync peer basi >2 jam.
  (f) slave Kominfo langsung: slave_reachable=false di sync-status;
      serial slave (dig SOA mandiri) lebih baru dari terpasang >3 jam
      (sync macet padahal slave punya daftar baru); jumlah record
      turun > records_drop_pct (default 5%) antar serial (daftar
      rusak/kepotong di sisi Kominfo).
  (e) guard domain kritis menahan sync/merge (state
      /var/lib/cegatan/guard-refusal.json, ditulis script sync/merge
      saat domain kritis seperti google.com masuk daftar tanpa
      whitelist; state basi >48 jam diabaikan).

State: /var/lib/cegatan/alerts-state.json — masalah AKTIF + pelacakan
serial. Alert HANYA dikirim saat transisi (masalah muncul / masalah
selesai), tanpa spam berulang tiap 5 menit.

Config: /etc/cegatan/telegram.conf (mode 600, root-only):
  [telegram]
  bot_token = <token bot>
  chat_id = <id chat tujuan>
  serial_stale_hours = 2   (opsional)
  alert_sync = 1           (opsional, 1/0: alert sync gagal / tidak jalan)
  alert_serial = 1         (opsional, 1/0: alert serial tidak maju)
  alert_dnstap = 1         (opsional, 1/0: alert dnstap basi/putus)
  alert_services = 1       (opsional, 1/0: alert service down)
  alert_peers = 1          (opsional, 1/0: alert peer offline/sync)

Jenis alert yang dimatikan (0) tidak diperiksa dan tidak memunculkan
alert — termasuk tidak ada pesan "pulih" palsu saat dimatikan (masalah
kategori itu dikeluarkan dari state secara diam-diam). Config dibaca
ulang tiap run (tidak ada caching), jadi perubahan dari UI dashboard
langsung berlaku di run timer berikutnya tanpa restart.

Bila token/chat_id kosong -> checker tetap jalan (exit 0) tapi hanya
mencatat ke log bahwa alert tidak dikirim (timer tetap hijau).

CLI:
  alert-check.py [--config PATH] [--state PATH] [--test] [--dry-run]
  --test: kirim pesan uji ke chat tujuan (butuh token + chat_id).
  --dry-run: tampilkan masalah yang ditemukan + pesan yang AKAN dikirim,
    tanpa mengirim dan tanpa mengubah state.
"""

import argparse
import configparser
import json
import os
import subprocess
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timedelta, timezone

WIB = timezone(timedelta(hours=7))
DEFAULT_CONFIG = "/etc/cegatan/telegram.conf"
DEFAULT_STATE = "/var/lib/cegatan/alerts-state.json"
DEFAULT_SYNC_STATUS = "/var/lib/cegatan/sync-status.json"
DEFAULT_AGGREGATES = "/var/lib/cegatan/dnstap/aggregates.json"
DEFAULT_PEERS_CONF = "/etc/cegatan/peers.conf"
DEFAULT_GUARD_REFUSAL = "/var/lib/cegatan/guard-refusal.json"
GUARD_REFUSAL_MAX_AGE_HOURS = 48
DEFAULT_SERVICES = ("cegatan-dashboard", "dnsdist", "unbound", "bird",
                    "cegatan-dnstap-collector")
DNSTAP_STALE_SECONDS = 120
SYNC_CHECK_STALE_HOURS = 2


def log(msg):
    now = datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S WIB")
    print("[%s] %s" % (now, msg), flush=True)


def now_iso():
    return datetime.now(WIB).isoformat(timespec="seconds")


def _parse_iso(value):
    """Parse ISO datetime (dengan/tanpa zona) -> datetime aware WIB/UTC."""
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=WIB)
    return dt


def _age_seconds(dt):
    if dt is None:
        return None
    return (datetime.now(timezone.utc) - dt.astimezone(timezone.utc)
            ).total_seconds()


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return None
    return raw if isinstance(raw, dict) else None


def _read_json_list(path):
    return _read_json(path)


ALERT_CATEGORIES = ("sync", "serial", "dnstap", "services", "peers")


def _parse_bool(value, default=True):
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "ya", "on", "aktif"):
        return True
    if text in ("0", "false", "tidak", "off", "mati"):
        return False
    return default


def _problem_category(key):
    """Kategori alert untuk sebuah kunci masalah (untuk on/off per jenis)."""
    if key in ("sync_failed", "sync_not_running", "guard_refusal") \
            or key.startswith("slave_"):
        return "sync"
    if key == "serial_stale":
        return "serial"
    if key.startswith("dnstap_"):
        return "dnstap"
    if key.startswith("service_"):
        return "services"
    if key.startswith("peer_"):
        return "peers"
    return "sync"


def load_telegram_config(path):
    """Kembalikan (bot_token, chat_id, serial_stale_hours, alerts).

    alerts = dict kategori -> bool (default semua True)."""
    parser = configparser.ConfigParser()
    try:
        parser.read(path)
    except (configparser.Error, OSError):
        return "", "", 2, {c: True for c in ALERT_CATEGORIES}, 5.0
    token = (parser.get("telegram", "bot_token", fallback="") or "").strip()
    chat = (parser.get("telegram", "chat_id", fallback="") or "").strip()
    try:
        stale = int(parser.get("telegram", "serial_stale_hours",
                               fallback="2") or 2)
    except ValueError:
        stale = 2
    try:
        drop_pct = float(parser.get("telegram", "records_drop_pct",
                                    fallback="5") or 5)
    except ValueError:
        drop_pct = 5.0
    alerts = {}
    for cat in ALERT_CATEGORIES:
        alerts[cat] = _parse_bool(
            parser.get("telegram", "alert_%s" % cat, fallback="1"), True)
    return token, chat, max(stale, 1), alerts, max(drop_pct, 0.1)


def send_telegram(token, chat_id, text, timeout=15):
    """POST sendMessage ke Bot API. Kembalikan (True, '') atau
    (False, alasan)."""
    url = "https://api.telegram.org/bot%s/sendMessage" % token
    payload = json.dumps({"chat_id": chat_id, "text": text}).encode("utf-8")
    req = urllib.request.Request(url, data=payload,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read().decode("utf-8", "replace")[:200]
        except OSError:
            detail = ""
        return False, "HTTP %d %s" % (exc.code, detail)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, str(exc)
    if not isinstance(data, dict) or data.get("ok") is not True:
        return False, "API ok=false: %s" % str(data)[:200]
    return True, ""


def check_sync(sync_status_path, state, serial_stale_hours):
    """Kembalikan dict masalah sync {key: (judul, detail)}.

    state dipakai untuk melacak serial (serial + serial_since)."""
    problems = {}
    raw = _read_json(sync_status_path)
    if raw is None:
        problems["sync_status_missing"] = (
            "Status sync tidak bisa dibaca",
            "file %s hilang / rusak — sync Kominfo tidak terpantau"
            % sync_status_path)
        return problems
    status = str(raw.get("last_sync_status") or "")
    if status not in ("ok", "unchanged"):
        problems["sync_failed"] = (
            "Sync Kominfo GAGAL",
            "last_sync_status=%s, last_error=%s"
            % (status or "-", raw.get("last_error") or "-"))
    checked = _parse_iso(raw.get("serial_checked_at"))
    age = _age_seconds(checked)
    if age is None:
        problems["sync_not_running"] = (
            "Sync Kominfo tidak jalan",
            "serial_checked_at tidak ada / tidak bisa diparse — timer "
            "sync kemungkinan mati")
    elif age > SYNC_CHECK_STALE_HOURS * 3600:
        problems["sync_not_running"] = (
            "Sync Kominfo tidak jalan",
            "cek serial terakhir %.1f jam lalu (timer sync kemungkinan "
            "mati)" % (age / 3600.0))
    # Serial tidak maju: bandingkan dengan serial yang tersimpan di state.
    serial = raw.get("serial")
    if isinstance(serial, int):
        stored_serial = state.get("serial")
        stored_since = _parse_iso(state.get("serial_since"))
        if stored_serial != serial:
            state["serial"] = serial
            state["serial_since"] = now_iso()
        elif stored_since is not None:
            stale_age = _age_seconds(stored_since)
            if stale_age is not None \
                    and stale_age > serial_stale_hours * 3600:
                problems["serial_stale"] = (
                    "Serial Kominfo tidak maju >%d jam" % serial_stale_hours,
                    "serial %s tidak berubah sejak %s (%.1f jam)"
                    % (serial,
                       stored_since.astimezone(WIB).strftime(
                           "%Y-%m-%d %H:%M WIB"),
                       stale_age / 3600.0))
    return problems


def check_dnstap(aggregates_path):
    """Kembalikan dict masalah dnstap (kosong bila segar)."""
    raw = _read_json(aggregates_path)
    if raw is None or raw.get("ok") is not True:
        return {"dnstap_missing": (
            "Log per query (dnstap) tidak tersedia",
            "file %s hilang / rusak — collector kemungkinan mati"
            % aggregates_path)}
    updated = _parse_iso(raw.get("updated_at"))
    age = _age_seconds(updated)
    if age is None:
        return {"dnstap_stale": (
            "Log per query (dnstap) basi",
            "updated_at tidak bisa diparse — collector kemungkinan mati")}
    if age > DNSTAP_STALE_SECONDS:
        return {"dnstap_stale": (
            "Log per query (dnstap) basi / putus",
            "aggregates.json terakhir diperbarui %.1f menit lalu "
            "(collector menulis tiap 30 detik)" % (age / 60.0))}
    return {}


def check_services(services):
    """Kembalikan dict masalah service (kosong bila semua active)."""
    problems = {}
    for name in services:
        try:
            p = subprocess.run(["systemctl", "is-active", name],
                               capture_output=True, text=True, timeout=5)
            state = (p.stdout or "").strip()
        except (OSError, subprocess.TimeoutExpired):
            state = "unknown"
        if state != "active":
            problems["service_%s" % name] = (
                "Service %s mati" % name,
                "systemctl is-active %s -> %s" % (name, state or "-"))
    return problems


def _read_peers_conf(path):
    """Baca /etc/cegatan/peers.conf -> [{id, name, url, token}]."""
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
        if url and token:
            out.append({"id": section, "name": name or section,
                        "url": url, "token": token})
    return out


def check_peers(peers_conf_path, local_serial):
    """Poll peer-status tiap peer. Kembalikan dict masalah peer."""
    problems = {}
    for peer in _read_peers_conf(peers_conf_path):
        url = peer["url"].rstrip("/") + "/api/v1/peer-status"
        req = urllib.request.Request(url)
        req.add_header("X-Peer-Token", peer["token"])
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
            data = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(data, dict):
                raise ValueError("respons peer bukan JSON yang valid")
        except Exception as exc:  # noqa: BLE001
            problems["peer_%s_offline" % peer["id"]] = (
                "Peer %s offline" % peer["name"],
                "peer-status tak terjangkau: %s" % str(exc)[:150])
            continue
        pstatus = str(data.get("last_sync_status") or "")
        if pstatus and pstatus not in ("ok", "unchanged"):
            problems["peer_%s_sync" % peer["id"]] = (
                "Sync peer %s gagal" % peer["name"],
                "last_sync_status=%s" % pstatus)
        pserial = data.get("serial")
        plast = _parse_iso(data.get("last_sync_at"))
        plast_age = _age_seconds(plast)
        if (isinstance(pserial, int) and isinstance(local_serial, int)
                and pserial < local_serial
                and plast_age is not None
                and plast_age > SYNC_CHECK_STALE_HOURS * 3600):
            problems["peer_%s_serial" % peer["id"]] = (
                "Serial peer %s tertinggal" % peer["name"],
                "serial peer %s < utama %s, sync terakhir %.1f jam lalu"
                % (pserial, local_serial, plast_age / 3600.0))
    return problems


def check_guard_refusal(guard_refusal_path):
    """Kembalikan masalah guard domain kritis (kosong bila tidak ada /
    state basi). State ditulis script sync/merge saat menahan CDB
    berisi domain kritis tanpa whitelist; dihapus script yang sama
    saat sync/merge berikutnya bersih. State >48 jam diabaikan supaya
    sisa state lama tidak memicu alert selamanya."""
    raw = _read_json(guard_refusal_path)
    if raw is None:
        return {}
    at = _parse_iso(raw.get("at"))
    age = _age_seconds(at)
    if age is None or age > GUARD_REFUSAL_MAX_AGE_HOURS * 3600:
        return {}
    domains = str(raw.get("domains") or "-")
    script = str(raw.get("script") or "-")
    since = at.astimezone(WIB).strftime("%Y-%m-%d %H:%M WIB")
    return {"guard_refusal": (
        "Guard domain kritis menahan sync",
        "domain kritis %s ada di daftar tapi tidak ter-cover whitelist "
        "(ditahan %s sejak %s) — CDB baru tidak dipasang. Whitelist "
        "domain itu di dashboard bila memang tidak boleh terblokir"
        % (domains, script, since))}


def _dig_soa_serial(slave_host, zone):
    """Serial SOA zona di slave via dig mandiri. None bila gagal."""
    if not slave_host or not zone:
        return None
    try:
        p = subprocess.run(
            ["dig", "+time=3", "+tries=1", "@" + slave_host, zone,
             "SOA", "+short"],
            capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        return None
    parts = (p.stdout or "").split()
    # Format +short SOA: mname rname serial refresh retry expire minimum
    if len(parts) >= 3:
        try:
            return int(parts[2])
        except ValueError:
            return None
    return None


def check_slave(sync_status_path, state, records_drop_pct=5.0,
                ahead_hours=3):
    """Monitor slave Kominfo: reachable, serial slave vs terpasang,
    delta jumlah record antar serial. State melacak slave_records,
    slave_records_serial, slave_ahead_since, slave_drop_serial."""
    problems = {}
    raw = _read_json(sync_status_path)
    if raw is None:
        return problems  # sync_status_missing sudah dilaporkan check_sync
    if raw.get("slave_reachable") is False:
        problems["slave_unreachable"] = (
            "Slave Kominfo tidak terjangkau",
            "sync terakhir menandai slave %s tidak menjawab — daftar "
            "tidak bisa diperbarui sampai jalur pulih"
            % (raw.get("slave_host") or "-"))
    serial = raw.get("serial")
    records = raw.get("records")
    if isinstance(serial, int) and isinstance(records, int) and records > 0:
        prev_serial = state.get("slave_records_serial")
        prev_records = state.get("slave_records")
        if prev_serial != serial:
            if (isinstance(prev_records, int) and prev_records > 0
                    and records < prev_records * (1 - records_drop_pct / 100.0)):
                state["slave_drop_serial"] = serial
                state["slave_drop_detail"] = (
                    "record turun %d -> %d (%.1f%%) pada serial %s"
                    % (prev_records, records,
                       (prev_records - records) * 100.0 / prev_records,
                       serial))
            elif state.get("slave_drop_serial") not in (None, serial):
                state["slave_drop_serial"] = None
                state["slave_drop_detail"] = None
            state["slave_records_serial"] = serial
            state["slave_records"] = records
        if state.get("slave_drop_serial") == serial:
            problems["slave_records_drop"] = (
                "Jumlah record Kominfo turun drastis",
                str(state.get("slave_drop_detail") or
                    "record %d pada serial %s" % (records, serial))
                + " — periksa daftar di slave sebelum percaya penuh")
    # Serial slave mandiri vs terpasang.
    slave_serial = _dig_soa_serial(str(raw.get("slave_host") or ""),
                                   str(raw.get("zone") or ""))
    if slave_serial is None and raw.get("slave_host"):
        # dig SOA tidak dijawab: hitung kegagalan beruntun (timer 5
        # menit) supaya satu paket hilang tidak memicu alert.
        fails = int(state.get("slave_dig_fails") or 0) + 1
        state["slave_dig_fails"] = fails
        if fails >= 3:
            problems["slave_no_response"] = (
                "Slave Kominfo tidak merespons dig",
                "dig SOA @%s %s gagal %d kali beruntun (~%d menit) — "
                "server slave / jalur ke sana bermasalah"
                % (raw.get("slave_host"), raw.get("zone") or "-",
                   fails, fails * 5))
    else:
        state["slave_dig_fails"] = 0
    if slave_serial is not None and isinstance(serial, int):
        if slave_serial > serial:
            since = _parse_iso(state.get("slave_ahead_since"))
            if since is None or state.get("slave_ahead_serial") != slave_serial:
                state["slave_ahead_since"] = now_iso()
                state["slave_ahead_serial"] = slave_serial
                since = _parse_iso(state["slave_ahead_since"])
            age = _age_seconds(since)
            if age is not None and age > ahead_hours * 3600:
                problems["slave_ahead"] = (
                    "Serial slave lebih baru, sync macet",
                    "slave serial %s > terpasang %s sejak %.1f jam — "
                    "sync tidak memasang daftar baru (cek guard/log sync)"
                    % (slave_serial, serial, age / 3600.0))
        else:
            state["slave_ahead_since"] = None
            state["slave_ahead_serial"] = None
    return problems


def load_state(path):
    raw = _read_json(path)
    if raw is None:
        return {"problems": {}, "serial": None, "serial_since": None}
    if not isinstance(raw.get("problems"), dict):
        raw["problems"] = {}
    return raw


def save_state(path, state):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False)
        fh.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Pemeriksa kondisi Cegatan + alert Telegram.")
    parser.add_argument("--config", default=DEFAULT_CONFIG,
                        help="path telegram.conf (default %(default)s)")
    parser.add_argument("--state", default=DEFAULT_STATE,
                        help="path alerts-state.json (default %(default)s)")
    parser.add_argument("--sync-status", default=DEFAULT_SYNC_STATUS)
    parser.add_argument("--aggregates", default=DEFAULT_AGGREGATES)
    parser.add_argument("--peers-conf", default=DEFAULT_PEERS_CONF)
    parser.add_argument("--guard-refusal", default=DEFAULT_GUARD_REFUSAL)
    parser.add_argument("--services", default=",".join(DEFAULT_SERVICES),
                        help="daftar service dipisah koma")
    parser.add_argument("--test", action="store_true",
                        help="kirim pesan uji lalu keluar")
    parser.add_argument("--dry-run", action="store_true",
                        help="tampilkan yang AKAN dikirim, tanpa mengirim "
                             "dan tanpa mengubah state")
    args = parser.parse_args(argv)

    token, chat_id, serial_stale_hours, alerts, drop_pct = \
        load_telegram_config(
        args.config)
    hostname = os.uname().nodename

    if args.test:
        if not token or not chat_id:
            print("token/chat_id belum diisi di %s — isi dulu sebelum --test"
                  % args.config, file=sys.stderr)
            return 2
        ok, why = send_telegram(
            token, chat_id,
            "✅ [Cegatan %s] Tes alert Telegram berhasil.\n"
            "Pesan ini dikirim oleh alert-check.py --test pada %s."
            % (hostname, now_iso()))
        if ok:
            print("pesan uji terkirim (API ok:true)")
            return 0
        print("gagal kirim pesan uji: %s" % why, file=sys.stderr)
        return 1

    state = load_state(args.state)
    problems = {}
    problems.update(check_sync(args.sync_status, state,
                               serial_stale_hours))
    problems.update(check_dnstap(args.aggregates))
    services = [s.strip() for s in args.services.split(",") if s.strip()]
    problems.update(check_services(services))
    local_serial = state.get("serial")
    problems.update(check_peers(args.peers_conf, local_serial))
    problems.update(check_guard_refusal(args.guard_refusal))
    problems.update(check_slave(args.sync_status, state, drop_pct))

    # On/off per jenis alert: kategori yang dimatikan dikeluarkan dari
    # masalah baru MAUPUN dari masalah lama, supaya mematikan jenis alert
    # tidak memunculkan pesan "pulih" palsu untuk masalah itu.
    problems = {k: v for k, v in problems.items()
                if alerts.get(_problem_category(k), True)}
    old_problems = {k: v for k, v in (state.get("problems") or {}).items()
                    if alerts.get(_problem_category(k), True)}
    new_keys = [k for k in problems if k not in old_problems]
    gone_keys = [k for k in old_problems if k not in problems]

    if args.dry_run:
        print("masalah aktif (%d):" % len(problems))
        for key in sorted(problems):
            title, detail = problems[key]
            print("  - [%s] %s — %s" % (key, title, detail))
        print("baru muncul (%d): %s" % (len(new_keys), new_keys))
        print("selesai (%d): %s" % (len(gone_keys), gone_keys))
        if not token or not chat_id:
            print("token/chat_id belum diisi — pesan TIDAK akan dikirim")
        else:
            for key in new_keys:
                title, detail = problems[key]
                print("AKAN KIRIM (baru): ⚠️ [Cegatan %s] %s\n  %s"
                      % (hostname, title, detail))
            for key in gone_keys:
                title = old_problems[key].get("title", key)
                print("AKAN KIRIM (pulih): ✅ [Cegatan %s] Pulih: %s"
                      % (hostname, title))
        return 0

    if not token or not chat_id:
        log("token/chat_id belum diisi di %s — %d masalah aktif, "
            "alert TIDAK dikirim" % (args.config, len(problems)))
        for key in sorted(problems):
            title, detail = problems[key]
            log("  aktif: [%s] %s — %s" % (key, title, detail))
    else:
        for key in new_keys:
            title, detail = problems[key]
            text = ("⚠️ [Cegatan %s] %s\n%s\nWaktu: %s"
                    % (hostname, title, detail, now_iso()))
            ok, why = send_telegram(token, chat_id, text)
            log("alert baru [%s]: %s" % (
                key, "terkirim" if ok else "GAGAL kirim: %s" % why))
        for key in gone_keys:
            title = old_problems[key].get("title", key)
            text = ("✅ [Cegatan %s] Pulih: %s\nWaktu: %s"
                    % (hostname, title, now_iso()))
            ok, why = send_telegram(token, chat_id, text)
            log("alert pulih [%s]: %s" % (
                key, "terkirim" if ok else "GAGAL kirim: %s" % why))

    state["problems"] = {key: {"title": problems[key][0],
                               "detail": problems[key][1],
                               "since": now_iso()}
                         for key in problems}
    # serial + serial_since sudah diperbarui check_sync di atas.
    try:
        save_state(args.state, state)
    except OSError as exc:
        log("peringatan: state gagal ditulis: %s" % exc)
    log("cek selesai: %d masalah aktif (%d baru, %d pulih)"
        % (len(problems), len(new_keys), len(gone_keys)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
