#!/usr/bin/env python3
"""dnstap-collector.py — Collector log per query Cegatan via dnstap (FrameStream).

Membaca log tiap query/response dari dnsdist lewat socket Unix, mengagregasi,
dan menulis snapshot JSON untuk dashboard (menu Live Monitor / Statistik DNS).

Arsitektur (sesuai konvensi dnstap — DIVERIFIKASI dari dokumentasi dnstap
dan dnstap-receiver: DNS server bertindak sebagai CLIENT, collector
sebagai SERVER/listener):
  * Collector ini adalah server FrameStream: bind + listen pada socket
    Unix (--socket), lalu accept koneksi dari dnsdist.
  * dnsdist adalah client: ia connect ke socket ini (newFrameStreamUnixLogger)
    dan mengirim handshake FrameStream: dnsdist mengirim READY -> collector
    membalas ACCEPT -> dnsdist mengirim START -> data frame (pesan protobuf
    dnstap) mengalir.
  * Socket diberi pemilik _dnsdist + mode 0770 agar hanya dnsdist (dan root)
    yang bisa connect — stream query DNS adalah data sensitif.
  * Bila koneksi putus / dnsdist restart, collector kembali menunggu
    koneksi baru (accept) tanpa crash; snapshot tetap ditulis berkala
    walau sedang tidak ada koneksi, agar file tidak basi.

Hanya Python stdlib (jalan dengan python3 sistem Debian 12). Decoder protobuf
dan parser DNS wire format ditulis sendiri (minimal, cukup untuk dnstap).

Agregasi:
  * Hanya CLIENT_QUERY (type 5) yang diproses — satu per query, ada untuk
    SEMUA query termasuk yang terblokir. CLIENT_RESPONSE (type 6)
    diabaikan (dan query terblokir tidak pernah menghasilkan
    CLIENT_RESPONSE, karena jawaban spoof tidak melewati response action).
  * Blokir dideteksi via lookup CDB trustpositif (suffix match, cache) —
    bukan dari jawaban, karena CLIENT_QUERY tidak membawa jawaban.
  * Hitungan kumulatif domain terblokir per hari (WIB) disimpan
    DailyBlockedCounter ke blocked-daily.json (di direktori yang sama
    dengan aggregates.json) + arsip blocked-YYYY-MM-DD.json 7 hari
    terakhir — untuk endpoint dashboard /api/v1/top-blocked. File
    ditulis tiap kali snapshot ditulis; hitungan bertahan walau
    collector di-restart (file dimuat ulang saat start).
  * Hitungan kumulatif per klien per hari (WIB) disimpan
    DailyClientsCounter ke clients-daily.json + arsip
    clients-YYYY-MM-DD.json 7 hari terakhir — untuk endpoint dashboard
    /api/v1/top-clients. Pola sama seperti hitungan domain terblokir.
  * Ring buffer query terakhir disimpan QueryLog ke query-log.jsonl
    (satu baris JSON per query: ts, client, domain, qtype, blocked;
    maks 50000 baris, baris terlama dibuang) — untuk endpoint dashboard
    /api/v1/query-log.
  * Output JSON ditulis atomik (file .tmp + os.replace) tiap --interval detik
    dan saat SIGTERM/SIGINT.

Skema output (dipakai dashboard api.py live() — JANGAN diubah):
  {"ok": true, "updated_at": "<ISO WIB>", "window_minutes": 60,
   "total_queries": N, "blocked_queries": N,
   "top_blocked_domains": [{"domain": ..., "count": N}],
   "top_clients": [{"client": ..., "count": N}],
   "top_domains": [{"domain": ..., "count": N}],
   "last_blocked": [{"domain": ..., "client": ..., "time": "<ISO WIB>"}]}

Self-test:  python3 scripts/dnstap-collector.py --self-test
"""

import argparse
import json
import os
import signal
import socket
import struct
import sys
import time
from collections import Counter, deque
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------- konstanta
WIB = timezone(timedelta(hours=7))
CONTENT_TYPE = "protobuf:dnstap.Dnstap"

# FrameStream (fstrm) — format KONTROL vs DATA BERBEDA (diverifikasi dari
# fstrm_capture + dokumen Unbound; implementasi awal yang menyamakan
# keduanya SALAH dan menyebabkan "field number 0 tidak sah"):
#   * DATA frame: 4 byte big-endian panjang N + N byte payload protobuf.
#   * CONTROL frame: 4 byte NOL (indikator kontrol) + 4 byte big-endian
#     panjang N (panjang ISI kontrol) + N byte isi kontrol.
#     Isi kontrol: 4 byte tipe kontrol + field TLV (tipe 4 byte +
#     panjang 4 byte + nilai). Field yang dipakai: CONTENT_TYPE (tipe 1).
#   * Tipe kontrol (fstrm): ACCEPT=1, START=2, STOP=3, READY=4, FINISH=5.
#     (BUKAN READY=1 seperti asumsi awal — READY dari dnsdist bernilai 4.)
#   * Jadi pembeda frame: 4 byte pertama == 0 -> kontrol; selain itu ->
#     panjang data frame. Data frame dnstap tidak pernah kosong, jadi
#     panjang 0 tidak ambigu dengan indikator kontrol.
CTRL_INDICATOR = b"\x00\x00\x00\x00"
CTRL_ACCEPT = 1
CTRL_START = 2
CTRL_STOP = 3
CTRL_READY = 4
CTRL_FINISH = 5
CTRL_FIELD_CONTENT_TYPE = 1

# Batas ukuran satu frame (lindungi dari length korup yang menghabiskan RAM).
MAX_FRAME = 16 * 1024 * 1024

# Batas entri unik per Counter dalam satu bucket menit (lindungi memori).
MAX_UNIQUE_PER_BUCKET = 5000

# Tipe pesan dnstap (enum Dnstap.Type / Message.Type).
# Diproses HANYA CLIENT_QUERY (type 5) — alasannya (diverifikasi):
# DnstapLogAction hanya mengirim CLIENT_QUERY; DnstapLogResponseAction
# hanya mengirim CLIENT_RESPONSE untuk jawaban dari Unbound, TIDAK untuk
# jawaban spoof (blokir) — jadi CLIENT_RESPONSE tidak pernah ada untuk
# query terblokir. Karena itu hitung dari CLIENT_QUERY (satu per query,
# ada untuk SEMUA query) dan tentukan blokir via lookup CDB (CdbBlocklist),
# bukan dari jawaban. CLIENT_RESPONSE (type 6) diabaikan agar tidak
# dobel hitung.
TYPE_CLIENT_QUERY = 5
TYPE_CLIENT_RESPONSE = 6

DEFAULT_SINKHOLE = ("cname", "lamanlabuh.aduankonten.id")


# ---------------------------------------------------------------- util umum
def log(msg):
    """Satu baris log ke stdout (masuk journal). Jangan panggil per query."""
    now = datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S WIB")
    print("[%s] %s" % (now, msg), flush=True)


def now_iso():
    """Waktu sekarang format ISO 8601 WIB, mis. 2026-12-06T00:30:00+07:00."""
    return datetime.now(WIB).isoformat(timespec="seconds")


# ---------------------------------------------------------------- protobuf
# Decoder minimal: hanya wire type 0 (varint) dan 2 (length-delimited) yang
# dipakai dnstap; wire type 1 (64-bit) dan 5 (32-bit) dilewati dengan benar.
# Wire type 3/4 (group, sudah deprecated) ditolak — dnstap tidak memakainya.
def read_varint(buf, pos):
    """Baca satu varint dari buf mulai pos. Kembalikan (nilai, pos_baru)."""
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("varint terpotong")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift >= 70:
            raise ValueError("varint terlalu panjang")


def parse_protobuf_fields(buf):
    """Parse pesan protobuf jadi list (field_no, wire_type, nilai).

    Nilai: int untuk wire 0, bytes untuk wire 1/2/5.
    """
    fields = []
    pos = 0
    total = len(buf)
    while pos < total:
        tag, pos = read_varint(buf, pos)
        num = tag >> 3
        wire = tag & 0x07
        if num == 0:
            raise ValueError("field number 0 tidak sah")
        if wire == 0:
            val, pos = read_varint(buf, pos)
            fields.append((num, wire, val))
        elif wire == 2:
            ln, pos = read_varint(buf, pos)
            if ln < 0 or pos + ln > total:
                raise ValueError("length-delimited melampaui buffer")
            fields.append((num, wire, bytes(buf[pos:pos + ln])))
            pos += ln
        elif wire == 1:  # fixed64
            if pos + 8 > total:
                raise ValueError("fixed64 terpotong")
            fields.append((num, wire, bytes(buf[pos:pos + 8])))
            pos += 8
        elif wire == 5:  # fixed32
            if pos + 4 > total:
                raise ValueError("fixed32 terpotong")
            fields.append((num, wire, bytes(buf[pos:pos + 4])))
            pos += 4
        else:
            raise ValueError("wire type %d tidak didukung" % wire)
    return fields


def decode_dnstap(payload):
    """Decode satu pesan dnstap (top-level Dnstap).

    Format top-level (diverifikasi dari byte asli dnsdist 1.7.3):
      field 1 = identity (string, mis. "cegatan"), field 2 = version
      (string, mis. "dnsdist 1.7.3"), field 14 = Message (bytes),
      field 15 = type (varint, 1 = MESSAGE).
    Field 3 (message) diterima juga sebagai fallback untuk kompatibilitas
    dengan producer dnstap lain yang memakai skema lama.

    Kembalikan dict {"type", "query_address", "query_message",
    "response_message"} atau None bila field wajib tidak ada.
    """
    msg_bytes = None
    fallback_bytes = None
    for num, wire, val in parse_protobuf_fields(payload):
        if num == 14 and wire == 2:
            msg_bytes = val
        elif num == 3 and wire == 2:
            fallback_bytes = val
    if msg_bytes is None:
        msg_bytes = fallback_bytes
    if msg_bytes is None:
        return None
    msg = {"type": None, "query_address": None,
           "query_message": None, "response_message": None}
    for num, wire, val in parse_protobuf_fields(msg_bytes):
        if num == 1 and wire == 0:
            msg["type"] = val
        elif num == 4 and wire == 2:
            msg["query_address"] = val
        elif num == 10 and wire == 2:
            msg["query_message"] = val
        elif num == 14 and wire == 2:
            msg["response_message"] = val
    return msg


# ---------------------------------------------------------------- DNS wire
def read_name(msg, offset):
    """Baca satu nama domain dari pesan DNS pada offset.

    Menangani pointer kompresi (0xC0xx) dengan mengikuti pointer (maks 10
    lompatan agar tidak loop). Kembalikan (nama_string, offset_lanjut) —
    offset_lanjut adalah posisi setelah nama di lokasi semula (setelah
    pointer bila ada pointer), agar parsing question/RR tetap jalan.
    """
    labels = []
    next_off = None
    jumps = 0
    while True:
        if offset >= len(msg):
            raise ValueError("nama melampaui akhir pesan")
        ln = msg[offset]
        if ln == 0:
            offset += 1
            if next_off is None:
                next_off = offset
            break
        if ln & 0xC0 == 0xC0:
            if offset + 1 >= len(msg):
                raise ValueError("pointer nama terpotong")
            ptr = ((ln & 0x3F) << 8) | msg[offset + 1]
            if next_off is None:
                next_off = offset + 2
            jumps += 1
            if jumps > 10:
                raise ValueError("terlalu banyak lompatan pointer")
            offset = ptr
            continue
        if ln & 0xC0:
            raise ValueError("label nama tidak valid")
        offset += 1
        if offset + ln > len(msg):
            raise ValueError("label melampaui akhir pesan")
        labels.append(msg[offset:offset + ln])
        offset += ln
    name = b".".join(labels).decode("ascii", "ignore")
    return name, next_off


def normalize_name(name):
    """Lowercase + buang titik akhir. Kembalikan "" bila tidak valid."""
    if not name:
        return ""
    name = name.lower().rstrip(".")
    if not name or len(name) > 253:
        return ""
    if ".." in name or name.startswith(".") or name.endswith("."):
        return ""
    for ch in name:
        if not (ch.isalnum() or ch in "._-"):
            return ""
    return name


def parse_dns_message(data):
    """Parse pesan DNS wire format (query atau response).

    Kembalikan {"qname", "qtype", "rcode", "answers"}; answers berisi
    tuple ("cname", domain) atau ("a", ip). Hanya RR CNAME dan A yang
    diambil — sisanya dilewati. Pesan terpotong -> ValueError (untuk
    question) atau berhenti parsing answer (untuk answer).
    """
    if len(data) < 12:
        raise ValueError("pesan DNS terlalu pendek (< 12 byte)")
    flags, qdcount, ancount = struct.unpack(">HHH", data[2:8])
    rcode = flags & 0x000F
    offset = 12
    qname = ""
    qtype = 0
    for i in range(qdcount):
        name, offset = read_name(data, offset)
        if offset + 4 > len(data):
            raise ValueError("question terpotong")
        qt, _qc = struct.unpack(">HH", data[offset:offset + 4])
        offset += 4
        if i == 0:
            qname, qtype = name, qt
    answers = []
    for _ in range(ancount):
        try:
            _name, offset = read_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            if offset + rdlen > len(data):
                break
            rdata_off = offset
            rdata = data[offset:offset + rdlen]
            offset += rdlen
            if rtype == 5:  # CNAME
                try:
                    cname, _ = read_name(data, rdata_off)
                    cname = normalize_name(cname)
                    if cname:
                        answers.append(("cname", cname))
                except ValueError:
                    pass
            elif rtype == 1 and rdlen == 4:  # A
                answers.append(("a", socket.inet_ntop(socket.AF_INET, rdata)))
        except ValueError:
            break
    return {"qname": normalize_name(qname), "qtype": qtype,
            "rcode": rcode, "answers": answers}


def ip_str(raw):
    """Ubah IP mentah (4 atau 16 byte) jadi string. None bila tidak valid."""
    if raw is None:
        return None
    try:
        if len(raw) == 4:
            return socket.inet_ntop(socket.AF_INET, raw)
        if len(raw) == 16:
            return socket.inet_ntop(socket.AF_INET6, raw)
    except OSError:
        return None
    return None


# ---------------------------------------------------------------- sinkhole
class SinkholeTarget:
    """Target halaman labuh dari /etc/dnsdist/sinkhole-target.

    Satu baris: "cname <domain>" atau "ip <ipv4>". Dibaca ulang tiap 60
    detik agar ikut perubahan dari dashboard. Bila file tidak ada / isi
    tidak valid, nilai terakhir (atau default) tetap dipakai.
    """

    def __init__(self, path, refresh_seconds=60):
        self.path = path
        self.refresh_seconds = refresh_seconds
        self.mode, self.value = DEFAULT_SINKHOLE
        self._last_read = 0.0
        self.refresh(force=True)

    def refresh(self, force=False):
        """Baca ulang file bila sudah waktunya (atau force)."""
        now = time.monotonic()
        if not force and now - self._last_read < self.refresh_seconds:
            return
        self._last_read = now
        try:
            with open(self.path, "r", encoding="ascii", errors="ignore") as fh:
                line = fh.readline().strip()
        except OSError:
            return
        parts = line.split()
        if len(parts) != 2 or parts[0] not in ("cname", "ip"):
            return
        if parts[0] == "cname":
            val = parts[1].lower().rstrip(".")
            if val:
                self.mode, self.value = "cname", val
        else:
            try:
                socket.inet_aton(parts[1])
            except OSError:
                return
            self.mode, self.value = "ip", parts[1]

    def is_blocked(self, answers):
        """True bila jawaban mengandung target sinkhole aktif."""
        if self.mode == "cname":
            return any(k == "cname" and v == self.value for k, v in answers)
        return any(k == "a" and v == self.value for k, v in answers)


# ---------------------------------------------------------------- CDB blocklist
class CdbBlocklist:
    """Cek apakah sebuah domain terblokir via file CDB trustpositif.

    Dipakai karena CLIENT_QUERY (satu-satunya pesan dnstap yang ada untuk
    SEMUA query, termasuk yang terblokir) tidak membawa jawaban — jadi
    blokir tidak bisa dideteksi dari jawaban, melainkan dari apakah
    domain (atau induknya, suffix match seperti dnsdist) ada di CDB.
    Lookup memakai tool `cdb -q` (tinycdb) dengan cache per domain
    (maks 10000 entri, FIFO) agar domain yang berulang tidak memanggil
    subprocess berkali-kali. Cache dibersihkan bila file CDB berubah
    (mtime), karena sync mengganti CDB secara atomik tiap 6 jam.
    """

    def __init__(self, cdb_path, max_cache=10000):
        self.cdb_path = cdb_path
        self.max_cache = max_cache
        self.cache = {}
        self.cache_order = deque(maxlen=max_cache)
        self._cdb_mtime = None
        self._refresh_mtime()

    def _refresh_mtime(self):
        try:
            self._cdb_mtime = os.stat(self.cdb_path).st_mtime
        except OSError:
            self._cdb_mtime = None

    def _cdb_changed(self):
        try:
            mtime = os.stat(self.cdb_path).st_mtime
        except OSError:
            return False
        if self._cdb_mtime is None:
            self._cdb_mtime = mtime
            return False
        if mtime != self._cdb_mtime:
            self._cdb_mtime = mtime
            return True
        return False

    def _lookup_one(self, domain):
        """True bila domain (exact) ada di CDB. Subprocess `cdb -q`."""
        import subprocess
        try:
            result = subprocess.run(
                ["cdb", "-q", self.cdb_path, domain],
                capture_output=True, timeout=5)
            return result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def is_blocked(self, qname):
        """True bila qname atau salah satu induknya ada di CDB.

        Suffix match seperti dnsdist: mis. www.pornhub.com terblokir bila
        pornhub.com ada di CDB. Label tunggal (TLD) tidak dicek.
        """
        if not qname:
            return False
        if self._cdb_changed():
            self.cache.clear()
            self.cache_order.clear()
        if qname in self.cache:
            return self.cache[qname]
        blocked = False
        parts = qname.split(".")
        # Cek qname penuh, lalu induknya, berhenti di label tunggal.
        for i in range(len(parts)):
            suffix = ".".join(parts[i:])
            if "." not in suffix:
                break
            if self._lookup_one(suffix):
                blocked = True
                break
        if len(self.cache) >= self.max_cache:
            oldest = self.cache_order.popleft()
            self.cache.pop(oldest, None)
        self.cache[qname] = blocked
        self.cache_order.append(qname)
        return blocked


# ------------------------------------------------------- daftar suffix file
class SuffixListFile:
    """Daftar domain dari file, suffix match seperti dnsdist.

    Dua format:
      * "lua": whitelist.lua dashboard — baris whitelist:add("domain").
      * "txt": satu domain per baris, komentar diawali # (custom-block.txt).
    File dibaca ulang bila mtime berubah (dashboard menulis ulang saat
    operator mengubah daftar). File tidak ada = daftar kosong.
    Dipakai untuk (a) pengecualian whitelist: domain di CDB yang
    ter-cover whitelist TIDAK dihitung terblokir (dnsdist meloloskannya
    sebelum CDB — tanpa ini statistik blocked menghitung google.com
    sebagai terblokir, kejadian 22-28 Des 2026), dan (b) blokir kustom
    cepat yang tidak masuk CDB.
    """

    def __init__(self, path, kind):
        self.path = path
        self.kind = kind
        self.domains = set()
        self._mtime = None
        self._refresh(force=True)

    def _refresh(self, force=False):
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError:
            if force or self.domains:
                self.domains = set()
            self._mtime = None
            return
        if not force and mtime == self._mtime:
            return
        self._mtime = mtime
        domains = set()
        try:
            with open(self.path, "r", encoding="utf-8",
                      errors="ignore") as fh:
                for line in fh:
                    dom = self._parse_line(line)
                    if dom:
                        domains.add(dom)
        except OSError:
            return
        self.domains = domains

    def _parse_line(self, line):
        line = line.strip()
        if self.kind == "lua":
            marker = 'whitelist:add("'
            start = line.find(marker)
            if start < 0:
                return None
            rest = line[start + len(marker):]
            end = rest.find('"')
            if end <= 0:
                return None
            return rest[:end].lower().rstrip(".") or None
        if not line or line.startswith("#"):
            return None
        return line.split()[0].lower().rstrip(".") or None

    def covers(self, qname):
        """True bila qname atau induknya ada di daftar (suffix match)."""
        if not qname or not self.domains:
            return False
        self._refresh()
        parts = qname.split(".")
        for i in range(len(parts)):
            suffix = ".".join(parts[i:])
            if "." not in suffix:
                break
            if suffix in self.domains:
                return True
        return False


# ---------------------------------------------------------------- agregasi
def top_n(counter, n, key="domain"):
    """Top-N dari Counter: urut count desc, lalu nama asc (deterministik)."""
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
    return [{key: name, "count": count} for name, count in items]


_QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
                15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 43: "DS",
                48: "DNSKEY", 65: "HTTPS"}


def qtype_name(qtype):
    """Nama tipe query DNS dari kode numerik; yang tidak dikenal -> 'other'."""
    return _QTYPE_NAMES.get(int(qtype), "other")


class Aggregator:
    """Agregator event query dalam bucket per menit (memori terbatas).

    Satu bucket per menit: {"domains": Counter, "clients": Counter,
    "blocked": Counter}. Bucket lebih tua dari window+5 menit di-prune
    tiap snapshot. Tiap Counter dibatasi 5000 entri unik — bila penuh,
    entri baru di bucket itu diabaikan (bukan crash).
    """

    def __init__(self, window_minutes, max_recent, blocklist, daily=None,
                 clients=None, query_log=None, whitelist=None,
                 custom_block=None, query_log_sample=1):
        self.window_minutes = window_minutes
        self.max_recent = max_recent
        self.blocklist = blocklist
        # Pengecualian whitelist + blokir kustom cepat (SuffixListFile
        # atau None). Blokir efektif = (CDB atau custom) dan BUKAN
        # ter-cover whitelist — sama seperti urutan aturan dnsdist.
        self.whitelist = whitelist
        self.custom_block = custom_block
        # Sampling log query: catat 1 dari N query ke query-log.jsonl
        # (agregat tetap menghitung semua). 1 = semua dicatat.
        self.query_log_sample = max(1, int(query_log_sample))
        self._query_log_counter = 0
        self.daily = daily  # DailyBlockedCounter (None = hitungan harian mati)
        self.clients = clients  # DailyClientsCounter (None = mati)
        self.query_log = query_log  # QueryLog (None = mati)
        self.buckets = {}
        self.last_blocked = deque(maxlen=max_recent)
        # Bucket per detik untuk QPS real-time (jendela 60 detik).
        # Tiap entri: detik_epoch -> [total, blocked]. Dibatasi 61 detik
        # (60 detik jendela + 1 detik berjalan) agar memori tetap kecil
        # walau trafik tinggi -- tidak menyimpan tiap query satu-satu.
        self.qps_buckets = {}
        self.qps_window_seconds = 60

    def _qps_bucket(self, second):
        bucket = self.qps_buckets.get(second)
        if bucket is None:
            bucket = [0, 0]
            self.qps_buckets[second] = bucket
        return bucket

    @staticmethod
    def _count(counter, key):
        if key in counter:
            counter[key] += 1
        elif len(counter) < MAX_UNIQUE_PER_BUCKET:
            counter[key] = 1
        # Bila penuh: abaikan entri baru di bucket ini.

    def _bucket(self, minute):
        bucket = self.buckets.get(minute)
        if bucket is None:
            bucket = {"domains": Counter(), "clients": Counter(),
                      "blocked": Counter(), "qtypes": Counter()}
            self.buckets[minute] = bucket
        return bucket

    def add(self, client, qname, answers=None, qtype=0):
        """Catat satu query selesai (dari CLIENT_QUERY).

        Blokir ditentukan via lookup CDB/custom-block dikurangi
        pengecualian whitelist (urutan aturan dnsdist), bukan dari
        jawaban — karena CLIENT_QUERY tidak membawa jawaban dan query
        terblokir tidak pernah menghasilkan CLIENT_RESPONSE. Parameter answers
        dipertahankan (opsional) untuk kompatibilitas, tapi tidak dipakai
        untuk menentukan blokir. qtype (numerik DNS) dicatat untuk
        perincian A/AAAA/MX/TXT di halaman Statistik (dnsdist web API
        tidak menyediakan hitungan per qtype).
        """
        minute = int(time.time()) // 60
        bucket = self._bucket(minute)
        self._count(bucket["domains"], qname)
        self._count(bucket["clients"], client)
        if qtype:
            self._count(bucket["qtypes"], qtype_name(qtype))
        # Bucket QPS per detik (jendela 60 detik, real-time).
        second = int(time.time())
        qb = self._qps_bucket(second)
        qb[0] += 1
        blocked = False
        listed = (
            (self.blocklist is not None
             and self.blocklist.is_blocked(qname))
            or (self.custom_block is not None
                and self.custom_block.covers(qname)))
        if listed and not (self.whitelist is not None
                           and self.whitelist.covers(qname)):
            blocked = True
            self._count(bucket["blocked"], qname)
            qb[1] += 1
            if self.daily is not None:
                self.daily.add(qname)
            self.last_blocked.appendleft({
                "domain": qname,
                "client": client,
                "time": now_iso(),
            })
        # Hitungan per-klien harian (SEMUA query) + log query (SEMUA
        # query) — dicatat di sini, bukan hanya untuk yang terblokir.
        if self.clients is not None:
            self.clients.add(client, blocked)
        if self.query_log is not None:
            self._query_log_counter += 1
            if self._query_log_counter % self.query_log_sample == 0:
                self.query_log.add(now_iso(), client, qname,
                                   qtype_name(qtype) if qtype else "other",
                                   blocked)
        return blocked

    def prune(self):
        """Buang bucket lebih tua dari window+5 menit."""
        cutoff = int(time.time()) // 60 - (self.window_minutes + 5)
        for minute in [m for m in self.buckets if m < cutoff]:
            del self.buckets[minute]

    def snapshot(self):
        """Bangun dict JSON sesuai skema dashboard (jendela aktif saja)."""
        self.prune()
        now_min = int(time.time()) // 60
        start = now_min - self.window_minutes + 1
        domains = Counter()
        clients = Counter()
        blocked = Counter()
        qtypes = Counter()
        for minute, bucket in self.buckets.items():
            if minute < start:
                continue
            domains.update(bucket["domains"])
            clients.update(bucket["clients"])
            blocked.update(bucket["blocked"])
            qtypes.update(bucket.get("qtypes", {}))
        # QPS real-time: jumlah query 60 detik terakhir / 60.
        # Bucket per detik di-prune agar tidak tumbuh tanpa batas.
        now_sec = int(time.time())
        qps_start = now_sec - self.qps_window_seconds + 1
        for sec in [s for s in self.qps_buckets if s < qps_start]:
            del self.qps_buckets[sec]
        q_total = sum(v[0] for v in self.qps_buckets.values())
        q_blocked = sum(v[1] for v in self.qps_buckets.values())
        return {
            "ok": True,
            "updated_at": now_iso(),
            "window_minutes": self.window_minutes,
            "total_queries": sum(domains.values()),
            "blocked_queries": sum(blocked.values()),
            "qps": round(q_total / self.qps_window_seconds, 2),
            "blocked_qps": round(q_blocked / self.qps_window_seconds, 2),
            "qtypes": dict(qtypes),
            "top_blocked_domains": top_n(blocked, 10, "domain"),
            "top_clients": top_n(clients, 10, "client"),
            "top_domains": top_n(domains, 10, "domain"),
            "last_blocked": list(self.last_blocked),
        }


# ---------------------------------------------------------------- hitung harian
DAILY_FILE = "blocked-daily.json"
DAILY_ARCHIVE_PREFIX = "blocked-"
DAILY_RETAIN_DAYS = 7
DAILY_MAX_DOMAINS = 20000


class DailyBlockedCounter:
    """Penghitung kumulatif domain TERBLOKIR per hari (WIB).

    Untuk statistik "Domain Terblokir Terbanyak" di dashboard — menjawab
    "xvideos.com berapa banyak, pornhub.com berapa banyak" — yang tidak
    bisa dijawab agregat 60 menit (hilang tiap restart collector).

    File blocked-daily.json di direktori yang sama dengan aggregates.json:
      {"date": "YYYY-MM-DD", "domains": {domain: count}, "total": N}
    Ditulis tiap kali snapshot ditulis (tiap --interval detik). Saat
    start, file hari ini dimuat ulang agar hitungan bertahan walau
    collector di-restart. Bila tanggal berganti (tengah malam WIB),
    hari kemarin diarsipkan ke blocked-YYYY-MM-DD.json (disimpan 7 hari
    terakhir, yang lebih lama dihapus) lalu hitungan hari ini direset.
    """

    def __init__(self, out_dir, retain_days=DAILY_RETAIN_DAYS,
                 now_fn=None):
        self.out_dir = out_dir
        self.retain_days = retain_days
        self._now = now_fn or (lambda: datetime.now(WIB))
        self.date = self._today()
        self.domains = Counter()
        self.total = 0
        self._load()

    def _today(self):
        return self._now().strftime("%Y-%m-%d")

    @property
    def daily_path(self):
        return os.path.join(self.out_dir, DAILY_FILE)

    def _archive_path(self, date_str):
        return os.path.join(self.out_dir,
                            "%s%s.json" % (DAILY_ARCHIVE_PREFIX, date_str))

    def _load(self):
        """Muat file hari ini (bila ada + tanggalnya cocok).

        Bila file berisi tanggal kemarin (collector mati semalam),
        arsipkan dulu lalu reset — jangan campur hitungan dua hari."""
        try:
            with open(self.daily_path, encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        saved_date = raw.get("date")
        domains = raw.get("domains")
        if not isinstance(domains, dict):
            return
        if saved_date == self.date:
            for name, count in domains.items():
                try:
                    self.domains[str(name)] = int(count)
                except (TypeError, ValueError):
                    continue
            self.total = sum(self.domains.values())
        elif isinstance(saved_date, str) and saved_date < self.date:
            self._archive(saved_date, domains)
            self._prune()
        # saved_date di masa depan (jam mundur): abaikan isinya.

    def _archive(self, date_str, domains):
        """Simpan hitungan satu hari ke file arsip (bila ada isinya)."""
        if not domains:
            return
        clean = {}
        for name, count in domains.items():
            try:
                clean[str(name)] = int(count)
            except (TypeError, ValueError):
                continue
        if not clean:
            return
        data = {"date": date_str, "domains": clean,
                "total": sum(clean.values())}
        try:
            os.makedirs(self.out_dir, exist_ok=True)
            tmp = self._archive_path(date_str) + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
                fh.write("\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, self._archive_path(date_str))
        except OSError as exc:
            log("peringatan: arsip harian %s gagal ditulis: %s"
                % (date_str, exc))

    def _prune(self):
        """Hapus arsip harian lebih tua dari retain_days."""
        cutoff = (self._now().date()
                  - timedelta(days=self.retain_days)).strftime("%Y-%m-%d")
        try:
            names = os.listdir(self.out_dir)
        except OSError:
            return
        for name in names:
            if not (name.startswith(DAILY_ARCHIVE_PREFIX)
                    and name.endswith(".json")):
                continue
            date_part = name[len(DAILY_ARCHIVE_PREFIX):-len(".json")]
            if date_part < cutoff:
                try:
                    os.unlink(os.path.join(self.out_dir, name))
                except OSError:
                    pass

    def _rollover_if_needed(self):
        today = self._today()
        if today != self.date:
            self._archive(self.date, dict(self.domains))
            self._prune()
            self.date = today
            self.domains = Counter()
            self.total = 0

    def add(self, domain):
        """Catat satu query terblokir untuk domain ini (hari WIB ini)."""
        if not domain:
            return
        self._rollover_if_needed()
        if domain in self.domains:
            self.domains[domain] += 1
        elif len(self.domains) < DAILY_MAX_DOMAINS:
            self.domains[domain] = 1
        # Bila sudah 20000 domain unik: abaikan domain baru (bukan crash).
        self.total += 1

    def write(self):
        """Tulis blocked-daily.json secara atomik (mode 0644)."""
        self._rollover_if_needed()
        data = {"date": self.date,
                "domains": dict(self.domains),
                "total": self.total}
        try:
            os.makedirs(self.out_dir, exist_ok=True)
            tmp = self.daily_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
                fh.write("\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.daily_path)
        except OSError as exc:
            log("peringatan: hitungan harian gagal ditulis: %s" % exc)
        return data


# ---------------------------------------------------------------- klien harian
CLIENTS_DAILY_FILE = "clients-daily.json"
CLIENTS_ARCHIVE_PREFIX = "clients-"
CLIENTS_RETAIN_DAYS = 7
CLIENTS_MAX_IPS = 20000


class DailyClientsCounter:
    """Penghitung kumulatif query per KLIEN per hari (WIB).

    Untuk statistik "Klien Teratas" di dashboard — menjawab "IP mana yang
    query paling banyak / paling sering kena blokir" — yang tidak bisa
    dijawab agregat 60 menit (hilang tiap restart collector).

    File clients-daily.json di direktori yang sama dengan aggregates.json:
      {"date": "YYYY-MM-DD",
       "clients": {ip: {"total": N, "blocked": M}},
       "total": N, "blocked": M}
    Ditulis tiap kali snapshot ditulis (tiap --interval detik). Saat
    start, file hari ini dimuat ulang agar hitungan bertahan walau
    collector di-restart. Bila tanggal berganti (tengah malam WIB),
    hari kemarin diarsipkan ke clients-YYYY-MM-DD.json (disimpan 7 hari
    terakhir, yang lebih lama dihapus) lalu hitungan hari ini direset.
    """

    def __init__(self, out_dir, retain_days=CLIENTS_RETAIN_DAYS,
                 now_fn=None):
        self.out_dir = out_dir
        self.retain_days = retain_days
        self._now = now_fn or (lambda: datetime.now(WIB))
        self.date = self._today()
        self.clients = {}
        self.total = 0
        self.blocked = 0
        self._load()

    def _today(self):
        return self._now().strftime("%Y-%m-%d")

    @property
    def daily_path(self):
        return os.path.join(self.out_dir, CLIENTS_DAILY_FILE)

    def _archive_path(self, date_str):
        return os.path.join(self.out_dir,
                            "%s%s.json" % (CLIENTS_ARCHIVE_PREFIX, date_str))

    def _load(self):
        """Muat file hari ini (bila ada + tanggalnya cocok).

        Bila file berisi tanggal kemarin (collector mati semalam),
        arsipkan dulu lalu reset — jangan campur hitungan dua hari."""
        try:
            with open(self.daily_path, encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        saved_date = raw.get("date")
        clients = raw.get("clients")
        if not isinstance(clients, dict):
            return
        if saved_date == self.date:
            for ip, counts in clients.items():
                if not isinstance(counts, dict):
                    continue
                try:
                    total = int(counts.get("total", 0))
                    blocked = int(counts.get("blocked", 0))
                except (TypeError, ValueError):
                    continue
                self.clients[str(ip)] = {"total": total, "blocked": blocked}
            self.total = sum(c["total"] for c in self.clients.values())
            self.blocked = sum(c["blocked"] for c in self.clients.values())
        elif isinstance(saved_date, str) and saved_date < self.date:
            self._archive(saved_date, clients)
            self._prune()
        # saved_date di masa depan (jam mundur): abaikan isinya.

    def _archive(self, date_str, clients):
        """Simpan hitungan satu hari ke file arsip (bila ada isinya)."""
        if not clients:
            return
        clean = {}
        for ip, counts in clients.items():
            if not isinstance(counts, dict):
                continue
            try:
                clean[str(ip)] = {
                    "total": int(counts.get("total", 0)),
                    "blocked": int(counts.get("blocked", 0))}
            except (TypeError, ValueError):
                continue
        if not clean:
            return
        data = {"date": date_str, "clients": clean,
                "total": sum(c["total"] for c in clean.values()),
                "blocked": sum(c["blocked"] for c in clean.values())}
        try:
            os.makedirs(self.out_dir, exist_ok=True)
            tmp = self._archive_path(date_str) + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
                fh.write("\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, self._archive_path(date_str))
        except OSError as exc:
            log("peringatan: arsip klien harian %s gagal ditulis: %s"
                % (date_str, exc))

    def _prune(self):
        """Hapus arsip klien harian lebih tua dari retain_days."""
        cutoff = (self._now().date()
                  - timedelta(days=self.retain_days)).strftime("%Y-%m-%d")
        try:
            names = os.listdir(self.out_dir)
        except OSError:
            return
        for name in names:
            if not (name.startswith(CLIENTS_ARCHIVE_PREFIX)
                    and name.endswith(".json")):
                continue
            date_part = name[len(CLIENTS_ARCHIVE_PREFIX):-len(".json")]
            if date_part < cutoff:
                try:
                    os.unlink(os.path.join(self.out_dir, name))
                except OSError:
                    pass

    def _rollover_if_needed(self):
        today = self._today()
        if today != self.date:
            self._archive(self.date, dict(self.clients))
            self._prune()
            self.date = today
            self.clients = {}
            self.total = 0
            self.blocked = 0

    def add(self, client, blocked):
        """Catat satu query dari klien ini (hari WIB ini)."""
        if not client:
            return
        self._rollover_if_needed()
        entry = self.clients.get(client)
        if entry is None:
            if len(self.clients) >= CLIENTS_MAX_IPS:
                # Bila sudah 20000 IP unik: tetap hitung total global,
                # tapi jangan tambah IP baru (bukan crash).
                self.total += 1
                if blocked:
                    self.blocked += 1
                return
            entry = {"total": 0, "blocked": 0}
            self.clients[client] = entry
        entry["total"] += 1
        self.total += 1
        if blocked:
            entry["blocked"] += 1
            self.blocked += 1

    def write(self):
        """Tulis clients-daily.json secara atomik (mode 0644)."""
        self._rollover_if_needed()
        data = {"date": self.date,
                "clients": dict(self.clients),
                "total": self.total,
                "blocked": self.blocked}
        try:
            os.makedirs(self.out_dir, exist_ok=True)
            tmp = self.daily_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
                fh.write("\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.daily_path)
        except OSError as exc:
            log("peringatan: hitungan klien harian gagal ditulis: %s" % exc)
        return data


# ---------------------------------------------------------------- log query
QUERY_LOG_FILE = "query-log.jsonl"
QUERY_LOG_MAX_LINES = 50000
QUERY_LOG_TRIM_MARGIN = 5000


class QueryLog:
    """Ring buffer query terakhir di file JSONL (untuk menu Log Query).

    Satu baris per query:
      {"ts": "<ISO WIB>", "client": "<ip>", "domain": "...",
       "qtype": "A", "blocked": true/false}
    Ditulis append tiap snapshot (bukan per query) agar tidak membebani
    disk. Dibatasi QUERY_LOG_MAX_LINES baris: bila melewati batas +
    margin, file ditulis ulang hanya dengan 50000 baris terakhir.
    Jumlah baris dihitung ulang saat start agar batas tetap berlaku
    melewati restart collector.
    """

    def __init__(self, path, max_lines=QUERY_LOG_MAX_LINES,
                 trim_margin=QUERY_LOG_TRIM_MARGIN):
        self.path = path
        self.max_lines = max_lines
        # Margin di atas batas sebelum trim jalan (hindari tulis ulang
        # tiap flush di produksi); 0 = trim tepat saat melewati batas.
        self.trim_margin = trim_margin
        self.pending = []
        self.count = 0
        self._count_existing()

    def _count_existing(self):
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                self.count = sum(1 for _ in fh)
        except OSError:
            self.count = 0
        if self.count > self.max_lines + self.trim_margin:
            self._trim()

    def add(self, ts, client, domain, qtype, blocked):
        self.pending.append({"ts": ts, "client": client, "domain": domain,
                             "qtype": qtype, "blocked": bool(blocked)})

    def flush(self):
        """Append entri tertunda ke file; kembalikan jumlah baris ditulis."""
        if not self.pending:
            return 0
        try:
            parent = os.path.dirname(self.path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                for entry in self.pending:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            n = len(self.pending)
            self.pending = []
            self.count += n
        except OSError as exc:
            log("peringatan: log query gagal ditulis: %s" % exc)
            self.pending = []
            return 0
        if self.count > self.max_lines + self.trim_margin:
            self._trim()
        return n

    def _trim(self):
        """Tulis ulang file hanya dengan max_lines baris terakhir."""
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
        except OSError:
            return
        keep = lines[-self.max_lines:]
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.writelines(keep)
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.path)
            self.count = len(keep)
        except OSError as exc:
            log("peringatan: trim log query gagal: %s" % exc)


# ---------------------------------------------------------------- FrameStream
class FrameBuffer:
    """Akumulasi byte dari recv dan keluarkan frame lengkap.

    Satu recv bisa berisi setengah frame atau beberapa frame — parsing
    hanya bila frame lengkap tersedia. Dua jenis frame (format berbeda):
      * Kontrol: 4 byte NOL + 4 byte panjang N + N byte isi kontrol.
        Dikembalikan sebagai ("control", isi_kontrol).
      * Data: 4 byte panjang N (bukan nol) + N byte payload protobuf.
        Dikembalikan sebagai ("data", payload).
    """

    def __init__(self):
        self.buf = bytearray()

    def feed(self, data):
        """Tambah byte, kembalikan list (jenis, isi) frame lengkap."""
        self.buf += data
        out = []
        while True:
            if len(self.buf) < 4:
                break
            first4 = bytes(self.buf[:4])
            if first4 == CTRL_INDICATOR:
                # Control frame: butuh 4 byte panjang + isi.
                if len(self.buf) < 8:
                    break
                size = struct.unpack(">I", self.buf[4:8])[0]
                if size > MAX_FRAME:
                    raise ValueError("control frame terlalu besar: %d" % size)
                if len(self.buf) < 8 + size:
                    break
                out.append(("control", bytes(self.buf[8:8 + size])))
                del self.buf[:8 + size]
            else:
                # Data frame: 4 byte pertama = panjang payload.
                size = struct.unpack(">I", self.buf[:4])[0]
                if size > MAX_FRAME:
                    raise ValueError("frame terlalu besar: %d byte" % size)
                if len(self.buf) < 4 + size:
                    break
                out.append(("data", bytes(self.buf[4:4 + size])))
                del self.buf[:4 + size]
        return out


def build_control_frame(ctype, content_type=None):
    """Bangun satu control frame (siap kirim).

    Format: indikator 4 byte NOL + panjang isi 4 byte BE + isi.
    Isi: tipe kontrol 4 byte BE + [field CONTENT_TYPE: tipe 1 (4 byte) +
    panjang (4 byte) + nilai] bila content_type diberikan.
    """
    content = struct.pack(">I", ctype)
    if content_type is not None:
        raw = content_type.encode("ascii")
        content += (struct.pack(">I", CTRL_FIELD_CONTENT_TYPE)
                    + struct.pack(">I", len(raw)) + raw)
    return (CTRL_INDICATOR + struct.pack(">I", len(content)) + content)


def build_data_frame(payload):
    """Bungkus payload protobuf jadi data frame (length-prefixed)."""
    return struct.pack(">I", len(payload)) + payload


def handle_dnstap(payload, agg):
    """Proses satu pesan protobuf dnstap (data frame).

    Hanya CLIENT_QUERY (type 5) yang dihitung — satu per query, ada untuk
    SEMUA query (termasuk yang terblokir). CLIENT_RESPONSE (type 6)
    diabaikan agar tiap query dihitung sekali (dan karena query terblokir
    tidak pernah menghasilkan CLIENT_RESPONSE). qname diambil dari
    question section query_message; client IP dari query_address; blokir
    ditentukan Aggregator via lookup CDB (bukan dari jawaban).
    """
    try:
        ev = decode_dnstap(payload)
    except ValueError as exc:
        log("abaikan frame dnstap rusak: %s" % exc)
        return
    if ev is None or ev.get("type") != TYPE_CLIENT_QUERY:
        return
    client = ip_str(ev.get("query_address"))
    if client is None:
        return
    parsed = None
    query = ev.get("query_message")
    if query:
        try:
            parsed = parse_dns_message(query)
        except ValueError:
            parsed = None
    if parsed is None or not parsed["qname"]:
        # Fallback: response_message (bila ada) — untuk kompatibilitas.
        resp = ev.get("response_message")
        if resp:
            try:
                parsed = parse_dns_message(resp)
            except ValueError:
                parsed = None
    if parsed is None or not parsed["qname"]:
        return
    agg.add(client, parsed["qname"], parsed["answers"],
            parsed.get("qtype") or 0)


def parse_control_content(content):
    """Parse isi control frame -> (tipe_kontrol, {field_type: nilai}).

    Isi: 4 byte tipe + field TLV (tipe 4 byte + panjang 4 byte + nilai).
    Field yang dibaca: CONTENT_TYPE (tipe 1) saja; field lain dilewati.
    """
    if len(content) < 4:
        raise ValueError("isi control frame terlalu pendek")
    ctype = struct.unpack(">I", content[:4])[0]
    fields = {}
    pos = 4
    while pos + 8 <= len(content):
        ftype, flen = struct.unpack(">II", content[pos:pos + 8])
        pos += 8
        if pos + flen > len(content):
            raise ValueError("field control frame melampaui isi")
        fields[ftype] = bytes(content[pos:pos + flen])
        pos += flen
    return ctype, fields


def process_payload(payload, send_fn, agg):
    """Proses satu frame FrameStream.

    payload adalah ("control", isi) atau ("data", protobuf).
    Control: READY -> balas ACCEPT; START/STOP dicatat; FINISH ->
    ConnectionResetError (server selesai, reconnect). Data ->
    handle_dnstap. send_fn(bytes) dipakai untuk membalas ACCEPT.
    """
    kind, data = payload
    if kind == "control":
        try:
            ctype, _fields = parse_control_content(data)
        except ValueError as exc:
            log("control frame rusak, diabaikan: %s" % exc)
            return
        if ctype == CTRL_READY:
            log("dnstap READY diterima, membalas ACCEPT")
            send_fn(build_control_frame(CTRL_ACCEPT, CONTENT_TYPE))
        elif ctype == CTRL_START:
            log("dnstap START diterima, data mengalir")
        elif ctype == CTRL_STOP:
            log("dnstap STOP diterima")
        elif ctype == CTRL_FINISH:
            raise ConnectionResetError("dnstap FINISH diterima dari server")
        else:
            log("control frame tidak dikenal (tipe %d), diabaikan" % ctype)
        return
    handle_dnstap(data, agg)


# ---------------------------------------------------------------- output
def write_snapshot(agg, out_path):
    """Tulis snapshot JSON secara atomik (.tmp + os.replace, mode 0644)."""
    data = agg.snapshot()
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
        fh.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, out_path)
    log("snapshot: total=%d blocked=%d (jendela %dm)"
        % (data["total_queries"], data["blocked_queries"],
           data["window_minutes"]))
    # Hitungan harian ikut ditulis tiap snapshot (bukan hanya saat ada
    # query) agar file selalu segar + rollover tengah malam tetap jalan
    # walau trafik sepi.
    if agg.daily is not None:
        agg.daily.write()
    if agg.clients is not None:
        agg.clients.write()
    if agg.query_log is not None:
        agg.query_log.flush()
    return data


# ---------------------------------------------------------------- sesi
def sleep_interruptible(seconds, shutdown):
    """Tidur yang bisa dibatalkan cepat oleh SIGTERM/SIGINT."""
    end = time.monotonic() + seconds
    while not shutdown["flag"]:
        remaining = end - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.2, remaining))


def run_session(sock, agg, args, shutdown):
    """Satu sesi FrameStream: baca frame sampai putus / shutdown.

    Socket memakai timeout 1 detik agar loop bisa menulis snapshot
    berkala dan merespon shutdown tanpa menunggu data.
    """
    fbuf = FrameBuffer()
    last_write = time.monotonic()
    while not shutdown["flag"]:
        try:
            data = sock.recv(65536)
        except socket.timeout:
            data = None
        if data == b"":
            raise ConnectionResetError("dnsdist menutup koneksi dnstap")
        if data:
            try:
                payloads = fbuf.feed(data)
            except ValueError as exc:
                raise ConnectionResetError("framing rusak: %s" % exc)
            for payload in payloads:
                process_payload(payload, sock.sendall, agg)
        now = time.monotonic()
        if now - last_write >= args.interval:
            write_snapshot(agg, args.out)
            last_write = now


def main(argv=None):
    """Entry point: parse argumen, lalu loop connect -> sesi -> reconnect."""
    parser = argparse.ArgumentParser(
        description="Collector log per query Cegatan via dnstap (FrameStream).")
    parser.add_argument("--socket", default="/run/dnsdist/dnstap.sock",
                        help="path socket Unix dnstap dnsdist")
    parser.add_argument("--out", default="/var/lib/cegatan/dnstap/aggregates.json",
                        help="path file JSON agregat")
    parser.add_argument("--sinkhole-target", default="/etc/dnsdist/sinkhole-target",
                        help="file target halaman labuh (cname <domain>|ip <ipv4>)")
    parser.add_argument("--cdb", default="/var/lib/dnsdist/trustpositif.cdb",
                        help="file CDB blocklist untuk deteksi blokir")
    parser.add_argument("--whitelist", default="/etc/dnsdist/whitelist.lua",
                        help="whitelist.lua dashboard; domain ter-cover "
                             "tidak dihitung terblokir")
    parser.add_argument("--custom-block",
                        default="/var/lib/dnsdist/custom-block.txt",
                        help="blokir kustom cepat (1 domain/baris)")
    parser.add_argument("--query-log-sample", type=int, default=1,
                        help="catat 1 dari N query ke query log "
                             "(agregat tetap semua); naikkan saat QPS tinggi")
    parser.add_argument("--window-minutes", type=int, default=60,
                        help="jendela agregasi top list (menit)")
    parser.add_argument("--interval", type=int, default=30,
                        help="detik antar penulisan snapshot JSON")
    parser.add_argument("--max-recent", type=int, default=50,
                        help="jumlah entri last_blocked yang disimpan")
    parser.add_argument("--self-test", action="store_true",
                        help="jalankan self-test lalu keluar")
    args = parser.parse_args(argv)

    if args.self_test:
        ok = run_self_test()
        print("SELF-TEST OK" if ok else "SELF-TEST GAGAL", flush=True)
        return 0 if ok else 1

    if args.window_minutes < 1 or args.interval < 1 or args.max_recent < 1:
        print("window-minutes, interval, dan max-recent harus >= 1",
              file=sys.stderr)
        return 2

    sinkhole = SinkholeTarget(args.sinkhole_target)
    blocklist = CdbBlocklist(args.cdb)
    # Hitungan harian domain terblokir (persisten, per hari WIB) untuk
    # endpoint dashboard /api/v1/top-blocked: file blocked-daily.json di
    # direktori yang sama dengan aggregates.json.
    daily = DailyBlockedCounter(os.path.dirname(args.out) or ".")
    # Hitungan harian per klien (untuk /api/v1/top-clients) + ring buffer
    # log query (untuk /api/v1/query-log): file clients-daily.json +
    # query-log.jsonl di direktori yang sama.
    clients = DailyClientsCounter(os.path.dirname(args.out) or ".")
    query_log = QueryLog(os.path.join(os.path.dirname(args.out) or ".",
                                      QUERY_LOG_FILE))
    agg = Aggregator(args.window_minutes, args.max_recent, blocklist,
                     daily=daily, clients=clients, query_log=query_log,
                     whitelist=SuffixListFile(args.whitelist, "lua"),
                     custom_block=SuffixListFile(args.custom_block, "txt"),
                     query_log_sample=args.query_log_sample)

    shutdown = {"flag": False}

    def _handler(signum, _frame):
        shutdown["flag"] = True

    signal.signal(signal.SIGTERM, _handler)
    signal.signal(signal.SIGINT, _handler)

    log("dnstap-collector start: socket=%s out=%s window=%dm interval=%ds "
        "max_recent=%d sinkhole=%s %s"
        % (args.socket, args.out, args.window_minutes, args.interval,
           args.max_recent, sinkhole.mode, sinkhole.value))
    # Tulis snapshot awal (list kosong, ok:true) agar dashboard langsung
    # punya file yang valid walau belum ada data.
    try:
        write_snapshot(agg, args.out)
    except OSError as exc:
        log("peringatan: snapshot awal gagal ditulis: %s" % exc)

    # MODE SERVER: bind + listen pada socket Unix. dnsdist (client) akan
    # connect ke socket ini. Direktori parent dibuat bila belum ada.
    parent = os.path.dirname(args.socket)
    if parent:
        try:
            os.makedirs(parent, exist_ok=True)
        except OSError as exc:
            log("gagal membuat direktori socket %s: %s" % (parent, exc))
            return 1
    try:
        os.unlink(args.socket)
    except FileNotFoundError:
        pass
    except OSError as exc:
        log("peringatan: tidak bisa hapus socket lama %s: %s"
            % (args.socket, exc))
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(args.socket)
    except OSError as exc:
        log("gagal bind socket %s: %s" % (args.socket, exc))
        return 1
    # Izin socket: pemilik _dnsdist + mode 0770 — hanya dnsdist (dan root)
    # yang bisa connect. Stream query DNS adalah data sensitif, jangan
    # world-readable. Bila user _dnsdist tidak ada (mis. sandbox test),
    # tetap chmod 0770 dan lanjut (untuk test, bukan produksi).
    try:
        import pwd
        pw = pwd.getpwnam("_dnsdist")
        os.chown(args.socket, pw.pw_uid, pw.pw_gid)
    except (KeyError, OSError, ImportError) as exc:
        log("peringatan: tidak bisa set pemilik socket ke _dnsdist: %s" % exc)
    try:
        os.chmod(args.socket, 0o770)
    except OSError as exc:
        log("peringatan: tidak bisa chmod socket: %s" % exc)
    server.listen(1)
    server.settimeout(1.0)
    log("mendengarkan dnstap di %s (dnsdist connect sebagai client)"
        % args.socket)

    last_write = time.monotonic()
    while not shutdown["flag"]:
        try:
            conn, _addr = server.accept()
        except socket.timeout:
            # Tidak ada koneksi baru — tetap tulis snapshot berkala agar
            # file tidak basi (dashboard menganggap >5 menit sebagai basi).
            now = time.monotonic()
            if now - last_write >= args.interval:
                try:
                    write_snapshot(agg, args.out)
                except OSError as exc:
                    log("peringatan: snapshot gagal ditulis: %s" % exc)
                last_write = now
            continue
        except OSError as exc:
            log("accept gagal: %s" % exc)
            sleep_interruptible(1, shutdown)
            continue
        log("dnsdist terhubung (dnstap)")
        conn.settimeout(1.0)
        try:
            run_session(conn, agg, args, shutdown)
        except (OSError, ValueError) as exc:
            log("koneksi dnstap putus: %s" % exc)
        finally:
            try:
                conn.close()
            except OSError:
                pass
        last_write = time.monotonic()
        if shutdown["flag"]:
            break
        log("menunggu koneksi dnstap berikutnya")

    # Cleanup: tutup listener + hapus socket file.
    try:
        server.close()
    except OSError:
        pass
    try:
        os.unlink(args.socket)
    except OSError:
        pass
    # Tulis snapshot terakhir sebelum keluar (SIGTERM/SIGINT), exit 0.
    try:
        write_snapshot(agg, args.out)
    except OSError as exc:
        log("peringatan: snapshot akhir gagal ditulis: %s" % exc)
    log("dnstap-collector berhenti")
    return 0


# ---------------------------------------------------------------- self-test
# Encoder minimal HANYA untuk self-test (bukan bagian jalur produksi).
def _enc_varint(n):
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _enc_field_varint(num, val):
    return _enc_varint((num << 3) | 0) + _enc_varint(val)


def _enc_field_bytes(num, data):
    return _enc_varint((num << 3) | 2) + _enc_varint(len(data)) + data


def _enc_name(name):
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("ascii")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def _enc_dns_query(qname, qtype=1):
    """Pesan DNS query wire format (header + 1 question)."""
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return header + _enc_name(qname) + struct.pack(">HH", qtype, 1)


def _enc_dns_response(qname, qtype, answers):
    """Pesan DNS response wire format.

    answers: list (rtype, rdata_bytes). Nama answer memakai pointer
    kompresi 0xC00C ke question (menguji parser pointer).
    """
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, len(answers), 0, 0)
    question = _enc_name(qname) + struct.pack(">HH", qtype, 1)
    body = bytearray()
    for rtype, rdata in answers:
        body += b"\xc0\x0c"
        body += struct.pack(">HHIH", rtype, 1, 300, len(rdata))
        body += rdata
    return header + question + bytes(body)


def _enc_dnstap_client_response(client_ip, qname, answers, qtype=1):
    """Satu pesan dnstap CLIENT_RESPONSE (type 6) lengkap.

    Format top-level mengikuti byte asli dnsdist 1.7.3: field 1 = identity
    ("cegatan"), field 2 = version ("dnsdist 1.7.3"), field 14 = Message,
    field 15 = type (1 = MESSAGE).
    """
    query_msg = _enc_dns_query(qname, qtype)
    resp_msg = _enc_dns_response(qname, qtype, answers)
    raw_ip = socket.inet_aton(client_ip)
    message = b""
    message += _enc_field_varint(1, TYPE_CLIENT_RESPONSE)
    message += _enc_field_bytes(4, raw_ip)
    message += _enc_field_bytes(10, query_msg)
    message += _enc_field_bytes(14, resp_msg)
    message += _enc_field_varint(8, 1764980000)
    message += _enc_field_varint(9, 123456789)
    dnstap = b""
    dnstap += _enc_field_bytes(1, b"cegatan")
    dnstap += _enc_field_bytes(2, b"dnsdist 1.7.3")
    dnstap += _enc_field_bytes(14, message)
    dnstap += _enc_field_varint(15, 1)
    return dnstap


def _enc_dnstap_client_query(client_ip, qname):
    """Satu pesan dnstap CLIENT_QUERY (type 5) — harus DIABAIKAN."""
    query_msg = _enc_dns_query(qname, 1)
    message = b""
    message += _enc_field_varint(1, TYPE_CLIENT_QUERY)
    message += _enc_field_bytes(4, socket.inet_aton(client_ip))
    message += _enc_field_bytes(10, query_msg)
    dnstap = b""
    dnstap += _enc_field_bytes(1, b"cegatan")
    dnstap += _enc_field_bytes(2, b"dnsdist 1.7.3")
    dnstap += _enc_field_bytes(14, message)
    dnstap += _enc_field_varint(15, 1)
    return dnstap


class _FakeSocket:
    """Pengganti socket untuk self-test: merekam byte yang dikirim."""

    def __init__(self):
        self.sent = bytearray()

    def sendall(self, data):
        self.sent += data


def run_self_test():
    """Self-test end-to-end parser + agregator dengan data sintetis.

    Skenario: CLIENT_RESPONSE pornhub.com (CNAME lamanlabuh = terblokir)
    dan google.com (A 142.250.1.2 = lolos) dari klien 192.168.1.10, plus
    satu CLIENT_QUERY yang harus diabaikan. Byte stream dipecah di tengah
    frame untuk menguji framing parsial. Assert: total=2, blocked=1,
    top_blocked berisi pornhub.com, top_domains berisi keduanya,
    last_blocked berisi pornhub.com.
    """
    import tempfile

    checks = []

    def check(label, cond):
        checks.append((label, bool(cond)))
        print("  [%s] %s" % ("OK " if cond else "GAGAL", label), flush=True)
        return cond

    print("SELF-TEST dnstap-collector", flush=True)

    # Blocklist palsu untuk test agregasi (bukan CDB asli — agar test
    # mandiri tanpa file CDB). pornhub.com terblokir, google.com tidak.
    # Lookup CDB asli diuji terpisah di bawah (bila binary `cdb` ada).
    class _FakeBlocklist:
        def __init__(self, blocked):
            self.blocked = set(blocked)

        def is_blocked(self, qname):
            parts = qname.split(".")
            for i in range(len(parts)):
                suffix = ".".join(parts[i:])
                if "." not in suffix:
                    break
                if suffix in self.blocked:
                    return True
            return False

    tmpdir = tempfile.mkdtemp(prefix="dnstap-test-")
    blocklist = _FakeBlocklist({"pornhub.com"})
    daily = DailyBlockedCounter(tmpdir)
    clients = DailyClientsCounter(tmpdir)
    qlog = QueryLog(os.path.join(tmpdir, QUERY_LOG_FILE))
    agg = Aggregator(60, 50, blocklist, daily=daily, clients=clients,
                     query_log=qlog)

    # Bangun stream: READY, START, QUERY pornhub (terblokir), QUERY
    # google (lolos), RESPONSE example (type 6, harus DIABAIKAN).
    stream = bytearray()
    stream += build_control_frame(CTRL_READY, CONTENT_TYPE)
    stream += build_control_frame(CTRL_START)
    stream += build_data_frame(_enc_dnstap_client_query(
        "192.168.1.10", "pornhub.com"))
    stream += build_data_frame(_enc_dnstap_client_query(
        "192.168.1.10", "google.com"))
    stream += build_data_frame(_enc_dnstap_client_response(
        "192.168.1.10", "example.com",
        [(1, socket.inet_aton("93.184.216.34"))]))

    # Umpan dalam dua potongan (pecah di tengah frame) untuk uji framing.
    fake = _FakeSocket()
    fbuf = FrameBuffer()
    cut = len(stream) // 2 + 7  # titik potong di tengah sebuah frame
    payloads = fbuf.feed(bytes(stream[:cut])) + fbuf.feed(bytes(stream[cut:]))
    check("frame ter-parse semua (5 payload)", len(payloads) == 5)
    for payload in payloads:
        process_payload(payload, fake.sendall, agg)

    # ACCEPT harus terkirim sebagai balasan READY.
    # Format control frame: indikator 4 byte NOL + panjang isi 4 byte BE +
    # isi (tipe kontrol 4 byte + field CONTENT_TYPE: tipe 1 + panjang +
    # nilai).
    sent = bytes(fake.sent)
    check("ACCEPT terkirim setelah READY", len(sent) >= 4)
    if len(sent) >= 4:
        check("ACCEPT: indikator 4 byte NOL",
              sent[:4] == CTRL_INDICATOR)
        alen = struct.unpack(">I", sent[4:8])[0]
        acontent = sent[8:8 + alen]
        check("ACCEPT: tipe kontrol 1 (ACCEPT)",
              len(acontent) >= 4
              and struct.unpack(">I", acontent[:4])[0] == CTRL_ACCEPT)
        check("ACCEPT: field CONTENT_TYPE = protobuf:dnstap.Dnstap",
              len(acontent) >= 12
              and struct.unpack(">I", acontent[4:8])[0] == CTRL_FIELD_CONTENT_TYPE
              and struct.unpack(">I", acontent[8:12])[0] == len(CONTENT_TYPE)
              and acontent[12:12 + len(CONTENT_TYPE)].decode("ascii") == CONTENT_TYPE)

    # Frame READY ASLI dari dnsdist 1.7.3 (ditangkap 2026-12-06, 42 byte):
    # indikator 4 byte NOL + panjang 34 + isi (tipe READY=4 + field
    # CONTENT_TYPE tipe 1 + panjang 22 + "protobuf:dnstap.Dnstap").
    # Ini mengunci format kontrol fstrm yang benar — implementasi awal
    # yang menyamakan kontrol dengan data frame GAGAL di byte ini
    # ("field number 0 tidak sah").
    real_ready = bytes.fromhex(
        "00000000" "00000022" "00000004" "00000001" "00000016"
        "70726f746f6275663a646e737461702e446e73746170")
    fbuf2 = FrameBuffer()
    fake2 = _FakeSocket()
    agg2 = Aggregator(60, 50, blocklist)
    frames2 = fbuf2.feed(real_ready)
    check("READY asli dnsdist: 1 frame kontrol ter-parse",
          len(frames2) == 1 and frames2[0][0] == "control")
    if frames2 and frames2[0][0] == "control":
        ctype2, fields2 = parse_control_content(frames2[0][1])
        check("READY asli: tipe kontrol 4 (READY)",
              ctype2 == CTRL_READY)
        check("READY asli: field CONTENT_TYPE = protobuf:dnstap.Dnstap",
              fields2.get(CTRL_FIELD_CONTENT_TYPE, b"").decode("ascii") == CONTENT_TYPE)
        process_payload(frames2[0], fake2.sendall, agg2)
        check("READY asli: ACCEPT terkirim sebagai balasan",
              len(bytes(fake2.sent)) == 42
              and bytes(fake2.sent)[:4] == CTRL_INDICATOR)

    # Pesan dnstap ASLI dari dnsdist 1.7.3 (ditangkap 2026-12-06): data
    # frame CLIENT_QUERY (type 5) untuk pornhub.com dari 127.0.0.1.
    # Mengunci format top-level (field 14 = Message) — decoder lama yang
    # membaca field 3 mengembalikan None untuk byte ini.
    real_dnstap = bytes.fromhex(
        "0a076365676174616e"
        "120d646e736469737420312e372e33"
        "7801"
        "7259"
        "08051801100122047f00000130f0a4032a047f0000013835"
        "40f79cd1d8064dc87ed716"
        "5234"
        "04aa0120000100000000000107706f726e68756203636f6d00"
        "0001000100002904d000000000000c000a0008a6b7529392fb8aa3")
    ev = decode_dnstap(real_dnstap)
    check("dnstap asli: ter-decode (bukan None)",
          ev is not None)
    if ev is not None:
        check("dnstap asli: type == 5 (CLIENT_QUERY)",
              ev.get("type") == TYPE_CLIENT_QUERY)
        check("dnstap asli: query_address == 127.0.0.1",
              ip_str(ev.get("query_address")) == "127.0.0.1")
        parsed_real = parse_dns_message(ev.get("query_message") or b"")
        check("dnstap asli: qname == pornhub.com",
              parsed_real["qname"] == "pornhub.com")
        # CLIENT_QUERY kini DIHITUNG (bukan diabaikan): pornhub.com ada di
        # fake blocklist, jadi total +1 dan blocked +1.
        before = agg.snapshot()
        handle_dnstap(real_dnstap, agg)
        after = agg.snapshot()
        check("dnstap asli: CLIENT_QUERY dihitung (total +1, blocked +1)",
              after["total_queries"] == before["total_queries"] + 1
              and after["blocked_queries"] == before["blocked_queries"] + 1)

    # Setelah stream (pornhub QUERY + google QUERY + example RESPONSE
    # diabaikan) + 1 QUERY pornhub asli: total=3, blocked=2.
    snap = agg.snapshot()
    check("total_queries == 3 (2 stream + 1 asli; RESPONSE diabaikan)",
          snap["total_queries"] == 3)
    check("blocked_queries == 2 (pornhub x2)",
          snap["blocked_queries"] == 2)
    top_blocked = [e["domain"] for e in snap["top_blocked_domains"]]
    check("top_blocked_domains berisi pornhub.com",
          top_blocked == ["pornhub.com"])
    top_domains = sorted(e["domain"] for e in snap["top_domains"])
    check("top_domains berisi pornhub.com + google.com",
          top_domains == ["google.com", "pornhub.com"])
    # Pengecualian whitelist + blokir kustom (fix statistik 28 Des 2026):
    # google.com ADA di CDB tapi ter-cover whitelist -> TIDAK terblokir;
    # subdomainnya ikut lolos; domain custom-block terblokir walau tidak
    # di CDB; pornhub tetap terblokir.
    wl_path = os.path.join(tmpdir, "whitelist.lua")
    with open(wl_path, "w", encoding="utf-8") as fh:
        fh.write('whitelist = newSuffixMatchNode()\n'
                 'whitelist:add("google.com")  -- uji\n')
    cb_path = os.path.join(tmpdir, "custom-block.txt")
    with open(cb_path, "w", encoding="utf-8") as fh:
        fh.write("# komentar\ncustom-blocked.example\n")
    agg_wl = Aggregator(
        60, 50, _FakeBlocklist({"pornhub.com", "google.com"}),
        whitelist=SuffixListFile(wl_path, "lua"),
        custom_block=SuffixListFile(cb_path, "txt"))
    check("whitelist: google.com di CDB tapi lolos (tidak blocked)",
          agg_wl.add("192.168.1.10", "google.com") is False)
    check("whitelist: www.google.com ikut lolos (suffix)",
          agg_wl.add("192.168.1.10", "www.google.com") is False)
    check("custom-block: domain kustom terblokir",
          agg_wl.add("192.168.1.10", "sub.custom-blocked.example") is True)
    check("pornhub.com tetap terblokir",
          agg_wl.add("192.168.1.10", "pornhub.com") is True)
    snap_wl = agg_wl.snapshot()
    check("statistik: blocked hanya custom + pornhub (2 dari 4)",
          snap_wl["total_queries"] == 4
          and snap_wl["blocked_queries"] == 2)

    top_clients = snap["top_clients"]
    check("top_clients: 192.168.1.10 count 2 + 127.0.0.1 count 1",
          len(top_clients) == 2
          and top_clients[0]["client"] == "192.168.1.10"
          and top_clients[0]["count"] == 2
          and top_clients[1]["client"] == "127.0.0.1"
          and top_clients[1]["count"] == 1)
    last = snap["last_blocked"]
    check("last_blocked: 2x pornhub.com (newest first, 127.0.0.1 dulu)",
          len(last) == 2 and last[0]["domain"] == "pornhub.com"
          and last[0]["client"] == "127.0.0.1"
          and last[1]["domain"] == "pornhub.com"
          and last[1]["client"] == "192.168.1.10")

    # Output JSON: tulis atomik ke temp, baca balik, cek skema.
    out_path = os.path.join(tmpdir, "aggregates.json")
    write_snapshot(agg, out_path)
    with open(out_path, "r", encoding="utf-8") as fh:
        back = json.load(fh)
    check("JSON round-trip: ok=true, window=60",
          back.get("ok") is True and back.get("window_minutes") == 60)
    check("JSON round-trip: total/blocked konsisten",
          back.get("total_queries") == 3 and back.get("blocked_queries") == 2)

    # Hitungan harian (ditulis write_snapshot bersama aggregates.json):
    # 2 query pornhub terblokir tercatat, google (lolos) tidak.
    check("harian (agg): pornhub 2x tercatat, total 2",
          agg.daily is not None
          and agg.daily.domains.get("pornhub.com") == 2
          and agg.daily.total == 2
          and agg.daily.domains.get("google.com") is None)
    daily_path = os.path.join(tmpdir, "blocked-daily.json")
    check("harian (agg): blocked-daily.json ditulis",
          os.path.isfile(daily_path))
    if os.path.isfile(daily_path):
        with open(daily_path, "r", encoding="utf-8") as fh:
            back_daily = json.load(fh)
        check("harian (agg): tanggal hari ini WIB + pornhub 2 + total 2",
              back_daily.get("date")
              == datetime.now(WIB).strftime("%Y-%m-%d")
              and back_daily.get("domains", {}).get("pornhub.com") == 2
              and back_daily.get("total") == 2)
        # Reload: instance baru memuat hitungan hari ini (bertahan restart).
        daily_reload = DailyBlockedCounter(tmpdir)
        check("harian (agg): reload memuat pornhub 2",
              daily_reload.domains.get("pornhub.com") == 2
              and daily_reload.total == 2)

    # Hitungan per klien harian (agg): 192.168.1.10 total 2 blokir 1,
    # 127.0.0.1 total 1 blokir 1 (3 query: pornhub blokir, google lolos,
    # pornhub blokir).
    check("klien harian (agg): 192.168.1.10 total 2 blokir 1",
          agg.clients is not None
          and agg.clients.clients.get("192.168.1.10") == {"total": 2, "blocked": 1})
    check("klien harian (agg): 127.0.0.1 total 1 blokir 1",
          agg.clients is not None
          and agg.clients.clients.get("127.0.0.1") == {"total": 1, "blocked": 1})
    check("klien harian (agg): total 3 blokir 2",
          agg.clients is not None
          and agg.clients.total == 3 and agg.clients.blocked == 2)
    clients_path = os.path.join(tmpdir, CLIENTS_DAILY_FILE)
    check("klien harian (agg): clients-daily.json ditulis",
          os.path.isfile(clients_path))
    if os.path.isfile(clients_path):
        with open(clients_path, "r", encoding="utf-8") as fh:
            back_clients = json.load(fh)
        check("klien harian (agg): file berisi 192.168.1.10 total 2",
              back_clients.get("clients", {}).get("192.168.1.10", {}).get("total") == 2
              and back_clients.get("total") == 3)
        clients_reload = DailyClientsCounter(tmpdir)
        check("klien harian (agg): reload memuat 192.168.1.10 total 2",
              clients_reload.clients.get("192.168.1.10", {}).get("total") == 2
              and clients_reload.total == 3)

    # Log query (agg): 3 baris (pornhub blokir, google lolos, pornhub blokir).
    qlog_path = os.path.join(tmpdir, QUERY_LOG_FILE)
    check("log query (agg): query-log.jsonl ditulis",
          os.path.isfile(qlog_path))
    if os.path.isfile(qlog_path):
        with open(qlog_path, "r", encoding="utf-8") as fh:
            qlines = [json.loads(line) for line in fh if line.strip()]
        check("log query (agg): 3 baris",
              len(qlines) == 3)
        check("log query (agg): baris 1 pornhub blokir dari 192.168.1.10",
              len(qlines) >= 1 and qlines[0].get("domain") == "pornhub.com"
              and qlines[0].get("blocked") is True
              and qlines[0].get("client") == "192.168.1.10"
              and qlines[0].get("qtype") == "A")
        check("log query (agg): baris 2 google lolos",
              len(qlines) >= 2 and qlines[1].get("domain") == "google.com"
              and qlines[1].get("blocked") is False)
        check("log query (agg): baris 3 pornhub blokir dari 127.0.0.1",
              len(qlines) >= 3 and qlines[2].get("domain") == "pornhub.com"
              and qlines[2].get("client") == "127.0.0.1")

    # Trim log query: batas kecil (5 baris, margin 0) + 8 entri ->
    # tersisa 5 terakhir.
    trim_path = os.path.join(tmpdir, "query-log-trim.jsonl")
    qlog_trim = QueryLog(trim_path, max_lines=5, trim_margin=0)
    for i in range(8):
        qlog_trim.add(now_iso(), "10.0.0.%d" % i, "d%d.example" % i,
                      "A", False)
    qlog_trim.flush()
    with open(trim_path, "r", encoding="utf-8") as fh:
        trim_lines = [json.loads(line) for line in fh if line.strip()]
    check("log query trim: 8 entri -> tersisa 5 baris terakhir",
          len(trim_lines) == 5
          and trim_lines[0].get("domain") == "d3.example"
          and trim_lines[-1].get("domain") == "d7.example")

    # Rollover + arsip + prune + reset, dengan jam yang dikendalikan:
    # hari 1 (7 Des 23:59) -> hari 2 (8 Des 00:01).
    ddir = os.path.join(tmpdir, "daily")
    os.makedirs(ddir, exist_ok=True)
    day1 = datetime(2026, 12, 7, 23, 59, tzinfo=WIB)
    day2 = datetime(2026, 12, 8, 0, 1, tzinfo=WIB)
    now_holder = {"now": day1}
    dc = DailyBlockedCounter(ddir, now_fn=lambda: now_holder["now"])
    dc.add("pornhub.com")
    dc.add("pornhub.com")
    dc.add("xvideos.com")
    check("harian rollover: pornhub 2, xvideos 1, total 3 (hari 1)",
          dc.domains.get("pornhub.com") == 2
          and dc.domains.get("xvideos.com") == 1 and dc.total == 3)
    dc.write()
    with open(os.path.join(ddir, "blocked-daily.json"),
              "r", encoding="utf-8") as fh:
        back_d1 = json.load(fh)
    check("harian rollover: file hari 1 tanggal 2026-12-07 + count benar",
          back_d1.get("date") == "2026-12-07"
          and back_d1.get("domains", {}).get("pornhub.com") == 2
          and back_d1.get("total") == 3)
    # Arsip palsu 8 hari lalu (2026-11-29) untuk uji prune (>7 hari).
    old_date = "2026-11-29"
    with open(os.path.join(ddir, "blocked-%s.json" % old_date),
              "w", encoding="utf-8") as fh:
        json.dump({"date": old_date, "domains": {"a.com": 1},
                   "total": 1}, fh)
    now_holder["now"] = day2
    dc.add("sbobet.com")
    check("harian rollover: arsip 2026-12-07 dibuat saat ganti hari",
          os.path.isfile(os.path.join(ddir, "blocked-2026-12-07.json")))
    arch_path = os.path.join(ddir, "blocked-2026-12-07.json")
    if os.path.isfile(arch_path):
        with open(arch_path, "r", encoding="utf-8") as fh:
            back_arch = json.load(fh)
        check("harian rollover: arsip berisi pornhub 2 + xvideos 1",
              back_arch.get("domains", {}).get("pornhub.com") == 2
              and back_arch.get("domains", {}).get("xvideos.com") == 1
              and back_arch.get("total") == 3)
    check("harian rollover: hari baru reset (sbobet 1, total 1)",
          dc.domains.get("sbobet.com") == 1 and dc.total == 1
          and dc.domains.get("pornhub.com") is None)
    check("harian rollover: arsip >7 hari (2026-11-29) terhapus",
          not os.path.exists(
              os.path.join(ddir, "blocked-2026-11-29.json")))
    dc2 = DailyBlockedCounter(ddir, now_fn=lambda: day2)
    check("harian rollover: reload hari 2 (file masih hari 1) reset kosong",
          dc2.domains.get("sbobet.com") is None and dc2.total == 0)
    # Setelah write() hari 2, reload memuat hitungan hari 2 (jalur normal:
    # di produksi write() jalan tiap 30 detik).
    dc.write()
    dc3 = DailyBlockedCounter(ddir, now_fn=lambda: day2)
    check("harian rollover: reload hari 2 memuat sbobet 1 (setelah write)",
          dc3.domains.get("sbobet.com") == 1 and dc3.total == 1)

    # Rollover klien harian (jam dikendalikan): hari 1 -> hari 2.
    cdir = os.path.join(tmpdir, "clients")
    os.makedirs(cdir, exist_ok=True)
    now_holder2 = {"now": day1}
    cc = DailyClientsCounter(cdir, now_fn=lambda: now_holder2["now"])
    cc.add("192.168.1.10", True)
    cc.add("192.168.1.10", False)
    cc.add("192.168.1.11", False)
    check("klien rollover: hari 1 total 3 blokir 1",
          cc.total == 3 and cc.blocked == 1
          and cc.clients.get("192.168.1.10") == {"total": 2, "blocked": 1})
    cc.write()
    now_holder2["now"] = day2
    cc.add("192.168.1.12", True)
    check("klien rollover: arsip 2026-12-07 dibuat saat ganti hari",
          os.path.isfile(os.path.join(cdir, "clients-2026-12-07.json")))
    arch_cpath = os.path.join(cdir, "clients-2026-12-07.json")
    if os.path.isfile(arch_cpath):
        with open(arch_cpath, "r", encoding="utf-8") as fh:
            back_carch = json.load(fh)
        check("klien rollover: arsip berisi 192.168.1.10 total 2 blokir 1",
              back_carch.get("clients", {}).get("192.168.1.10") == {"total": 2, "blocked": 1}
              and back_carch.get("total") == 3)
    check("klien rollover: hari baru reset (total 1 blokir 1)",
          cc.total == 1 and cc.blocked == 1
          and cc.clients.get("192.168.1.12") == {"total": 1, "blocked": 1}
          and cc.clients.get("192.168.1.10") is None)

    # QPS real-time: 3 query dalam 60 detik terakhir -> qps = 3/60 = 0.05,
    # blocked 2/60 = 0.03. (Ketiga query di atas masuk dalam 60 detik
    # terakhir karena baru saja ditambahkan ke `agg`.)
    snap_qps = agg.snapshot()
    check("QPS: qps == 0.05 (3 query / 60 dtk)",
          snap_qps.get("qps") == 0.05)
    check("QPS: blocked_qps == 0.03 (2 terblokir / 60 dtk)",
          snap_qps.get("blocked_qps") == 0.03)
    check("QPS: bucket per detik dibatasi (<= 61 entri)",
          len(agg.qps_buckets) <= 61)

    # Perincian qtype: ketiga query di atas bertipe A (qtype 1) --
    # 2 stream + 1 asli. (handle_dnstap meneruskan parsed qtype.)
    check("qtypes: A == 3 (2 stream + 1 asli)",
          snap_qps.get("qtypes", {}).get("A") == 3)
    check("qtype_name: 28 -> AAAA, 15 -> MX, 16 -> TXT, 99 -> other",
          qtype_name(28) == "AAAA" and qtype_name(15) == "MX"
          and qtype_name(16) == "TXT" and qtype_name(99) == "other")

    # Parser DNS langsung: pointer kompresi + qname uppercase dinormalisasi.
    resp = _enc_dns_response("Pornhub.COM", 1,
                             [(5, _enc_name("lamanlabuh.aduankonten.id"))])
    parsed = parse_dns_message(resp)
    check("parse DNS: pointer 0xC00C + lowercase qname",
          parsed["qname"] == "pornhub.com"
          and parsed["answers"] == [("cname", "lamanlabuh.aduankonten.id")])

    # Mode sinkhole ip: A == target dianggap terblokir.
    sink_ip_path = os.path.join(tmpdir, "sinkhole-ip")
    with open(sink_ip_path, "w") as fh:
        fh.write("ip 10.1.221.250\n")
    sink_ip = SinkholeTarget(sink_ip_path)
    check("mode ip: A 10.1.221.250 terblokir",
          sink_ip.is_blocked([("a", "10.1.221.250")]) is True)
    check("mode ip: A lain tidak terblokir",
          sink_ip.is_blocked([("a", "142.250.1.2")]) is False)
    check("mode ip: CNAME tidak terblokir (hanya A)",
          sink_ip.is_blocked([("cname", "lamanlabuh.aduankonten.id")]) is False)

    # CdbBlocklist dengan CDB asli (bila binary `cdb` tersedia): bangun
    # CDB kecil berisi pornhub.com, lalu uji exact + suffix + negatif.
    import shutil
    import subprocess
    if shutil.which("cdb"):
        cdb_in = os.path.join(tmpdir, "test-cdb-input.txt")
        cdb_file = os.path.join(tmpdir, "test.cdb")
        with open(cdb_in, "w") as fh:
            # Format input cdb: +<len>,0:<key>-> lalu baris kosong.
            fh.write("+11,0:pornhub.com->\n")
            fh.write("\n")
        built = subprocess.run(
            ["cdb", "-c", cdb_file, cdb_in],
            capture_output=True, timeout=10)
        check("CDB test berhasil dibangun",
              built.returncode == 0 and os.path.exists(cdb_file))
        if built.returncode == 0 and os.path.exists(cdb_file):
            bl = CdbBlocklist(cdb_file)
            check("CDB: pornhub.com terblokir (exact)",
                  bl.is_blocked("pornhub.com") is True)
            check("CDB: www.pornhub.com terblokir (suffix)",
                  bl.is_blocked("www.pornhub.com") is True)
            check("CDB: google.com tidak terblokir",
                  bl.is_blocked("google.com") is False)
            check("CDB: cache — pemanggilan kedua konsisten",
                  bl.is_blocked("pornhub.com") is True
                  and bl.is_blocked("google.com") is False)
    else:
        print("  [SKIP] binary `cdb` tidak ada, uji CdbBlocklist dilewati",
              flush=True)

    failed = [label for label, cond in checks if not cond]
    print("SELF-TEST: %d/%d lolos"
          % (len(checks) - len(failed), len(checks)), flush=True)
    if failed:
        print("SELF-TEST gagal pada: %s" % ", ".join(failed), flush=True)
        return False
    return True


if __name__ == "__main__":
    sys.exit(main())
