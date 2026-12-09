# API Dashboard Cegatan — Backend

Backend: Python 3 **stdlib saja** (`http.server`, `sqlite3`, `hashlib`,
`json`, `urllib`, `subprocess`, `configparser`). Satu proses, threaded.
Tidak ada Flask/FastAPI/pip — installer Debian fresh bisa jalan langsung.

Basis URL: `http://127.0.0.1:8080` (default; lihat `[server]` di config).
Semua respons JSON: `{"ok": true, "data": ...}` atau
`{"ok": false, "error": "..."}`. Semua waktu WIB (Asia/Jakarta, ISO-8601).

## Menjalankan (uji lokal / sandbox)

```bash
cd <path-ke-repo>/dashboard
# 1. Buat config contoh (bila /etc/cegatan/cegatan.conf belum ada):
#    salin contoh di bawah ke /tmp/cegatan-test/cegatan.conf
# 2. Inisialisasi DB + buat admin:
python3 app.py --config /tmp/cegatan-test/cegatan.conf --init-db
CEGATAN_ADMIN_PASSWORD='RahasiaKuat123' \
  python3 app.py --config /tmp/cegatan-test/cegatan.conf --create-admin
# 3. Cek config + konektivitas (dnsdist/unbound/bird "unavailable" di
#    sandbox itu WAJAR):
python3 app.py --config /tmp/cegatan-test/cegatan.conf --check-config
# 4. Jalankan server di port uji:
python3 app.py --config /tmp/cegatan-test/cegatan.conf
# 5. Uji login + ringkasan:
curl -s -c cookies.txt -X POST http://127.0.0.1:18080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"RahasiaKuat123"}'
curl -s -b cookies.txt http://127.0.0.1:18080/api/v1/summary
```

Tanpa `--config`, config dibaca dari `/etc/cegatan/cegatan.conf`. Bila file
itu belum ada, dipakai default aman (listen `127.0.0.1:8080`, DB di
`/var/lib/cegatan/cegatan.db`, atau `./data/cegatan.db` bila direktori
tersebut tidak bisa dibuat). Server TIDAK pernah crash karena direktori
data belum ada — direktori dibuat otomatis.

### Contoh config minimal (`/etc/cegatan/cegatan.conf`)

```ini
[server]
listen = 127.0.0.1
port = 8080

[paths]
data_dir = /var/lib/cegatan
dnsdist_acl = /etc/dnsdist/acl.conf
whitelist = /etc/dnsdist/whitelist.lua
rtbh_custom = /etc/bird/rtbh-sources/custom.conf
rtbh_kominfo = /etc/bird/rtbh-sources/kominfo.conf
rtbh_domains_isp = /etc/bird/rtbh-sources/domains-isp.conf
rtbh_merged = /etc/bird/kominfo_blackhole.conf
custom_sources = /etc/cegatan/custom-sources.json
cdb_main = /var/lib/dnsdist/trustpositif.cdb
# SATU file efektif: tidak ada lagi CDB custom terpisah — entri
# custom digabung ke trustpositif.cdb oleh merge-blacklist.sh.
# Opsional (punya default): direktori file daftar per sumber untuk
# merge + pelacakan asal, dan log rebuild merge manual.
lists_dir = /var/lib/cegatan/lists
merge_log = /var/log/cegatan/merge-manual.log
sync_status = /var/lib/cegatan/sync-status.json
sync_runs_dir = /var/lib/cegatan/sync-runs
backup_dir = /var/lib/cegatan/backups
scripts_dir = /opt/cegatan/scripts

[relay]
# Relay sync slave Kominfo di host relay. relay_host + relay_ssh_key WAJIB
# diisi agar POST /blacklist/sync-now aktif; bila kosong -> 503.
# relay_script diambil dari config apa adanya (default di bawah); bila
# file itu tidak ada di host relay, itu urusan operator (terlihat di relay_log).
# JANGAN isi kredensial nyata di repo — hanya di /etc/cegatan/cegatan.conf.
relay_host =
relay_port = 22
relay_user = root
relay_ssh_key = /etc/cegatan/relay_key
relay_script = /opt/cegatan/scripts/relay-sync-kominfo.sh
relay_log = /var/log/cegatan/relay-manual.log

[dnsdist]
stats_url = http://127.0.0.1:8083/jsonstat
api_key =

[unbound]
control = unbound-control

[bird]
control = birdc

[metrics]
allowlist = 127.0.0.1/32,::1/128
# Token Bearer opsional untuk /metrics (lapis kedua di samping
# allowlist; kosong = hanya allowlist). Bila diisi, scraper harus
# mengirim "Authorization: Bearer <token>" ATAU memakai sesi login.
token =

[security]
session_hours = 8
# Idle timeout sesi (menit, default 60) + maks 3 sesi aktif per user.
session_idle_minutes = 60
# https=1: dashboard hanya melayani TLS (butuh tls_cert/tls_key) dan
# cookie memakai flag Secure. Default 0 = HTTP.
https = 0
tls_cert = /etc/cegatan/tls/cert.pem
tls_key = /etc/cegatan/tls/key.pem

[rtbh]
max_prefix_len_v4 = 24
max_prefix_len_v6 = 48
default_community = 65001:666
sinkhole_ips = 139.255.196.196,182.23.79.195
```

Kredensial/API key TIDAK PERNAH ditulis di repo — hanya di
`/etc/cegatan/cegatan.conf` pada appliance.

## Peran

| Peran | Hak |
|---|---|
| `penampil` | Baca semua menu; tidak boleh menulis; tidak boleh baca audit log |
| `operator` | Semua hak penampil + tulis ACL/whitelist/blacklist-custom/RTBH-custom, backup, baca audit |
| `admin` | Semua hak operator + kelola pengguna dashboard + rollback |

Sesi: cookie `cegatan_session` (HttpOnly, SameSite=Lax, 8 jam). Token
mentah tidak disimpan — yang disimpan sha256(token) di tabel `sessions`.
Sesi terikat IP pemohon dan berakhir bila idle > 60 menit
(`[security] session_idle_minutes`); maks 3 sesi aktif per user.
Password: `hashlib.scrypt` n=32768 (salt acak 16 byte), format
`scrypt$<n>$<salt-hex>$<hash-hex>`; hash lama (pbkdf2 / scrypt n=16384)
tetap diterima lalu di-upgrade transparan saat login berhasil.
Password minimal 12, maks 128 karakter; username `^[A-Za-z0-9_.-]{3,64}$`.
Login di-rate-limit: 5 gagal per IP+username dalam 15 menit -> 429
selama 15 menit; login sukses/gagal dicatat ke audit log
(`auth.login-ok` / `auth.login-failed` / `auth.login-blocked`).

Semua POST/PUT/DELETE (kecuali login) wajib membawa header
`X-CSRF-Token` (token per sesi dari respons login / `GET /auth/me`)
dan lolos cek `Origin`. Unduh backup memakai token sekali pakai
(`download_token` dari `POST /system/backup`, berlaku 10 menit).
File `cegatan.db` dibuat mode 600. Error 500 mengembalikan pesan
generik + ID korelasi (`ref: xxxx`); detail lengkap hanya di stderr
server.

## Endpoint

### Tanpa login

| Method | Path | Keterangan |
|---|---|---|
| GET | `/health` | `{"ok": true}` — liveness |
| GET | `/metrics` | Prometheus (BUKAN /api/v1; dibatasi allowlist `[metrics]`, di luar allowlist → 403) |
| GET | `/api/v1/peer-status` | Ringkasan mesin ini untuk dashboard gabungan (Fitur 1) — dijaga TOKEN PEER via header `X-Peer-Token` (bukan login admin). Token belum dikonfigurasi → 503; token salah → 403. Jawab `{"ok":true,"data":{name, serial, records, last_sync_status, last_sync_at, qps, blocked_today, services, top_blocked_today}}`. Token di `/etc/cegatan/peer-token` (mode 640 root:cegatan) |
| POST | `/api/v1/auth/login` | Body `{"username","password"}` → set cookie sesi + `{"user","expires_at"}` |

### Auth (login)

| Method | Path | Peran | Keterangan |
|---|---|---|---|
| POST | `/api/v1/auth/logout` | login | Hapus sesi + hapus cookie |
| GET | `/api/v1/auth/me` | login | Profil user sesi berjalan |

### Monitoring (baca)

| Method | Path | Peran | Keterangan |
|---|---|---|---|
| GET | `/api/v1/summary` | login | Status layanan (+`since`), QPS, rasio blokir (fraksi), `total_queries`, `blocked`, sync terakhir, sesi BGP (`bird.rtbh_routes`); sekaligus menyimpan agregat menit ini |
| GET | `/api/v1/live` | login | QPS (angka `qps` + `blocked_qps`), blocked/allowed, `blocked_ratio` (fraksi 0-1), cache hit ratio (fraksi), `latency_avg_us` (mikrodetik; p95/p99 tidak tersedia), riwayat 60 menit, services, bird, last_sync. `top_blocked_domains`/`top_clients`/`top_domains`/`recent_blocked` dari agregat dnstap (jendela 60 menit); bila log per query belum aktif, list kosong + penjelasan di `top_domains_note` |
| GET | `/api/v1/top-blocked?range=today\|7d` | login | Domain terblokir terbanyak DENGAN JUMLAH per domain (`domains`: `[{domain, count, pct}]` top 20 terurut desc + `total` + `date` + `range`). `today` = hitungan hari ini (WIB) dari `blocked-daily.json`; `7d` = jumlah 7 hari terakhir (hari ini + 6 arsip `blocked-YYYY-MM-DD.json`). Bila file harian belum ada, list kosong + `note`. Dipakai kartu "Domain Terblokir Terbanyak" di Statistik DNS (tabel + tombol Hari ini / 7 hari) dan top 5 di Ringkasan |
| GET | `/api/v1/top-clients?range=today\|7d` | login | (Fitur 3) Klien teratas: `by_total` + `by_blocked` (masing-masing top 20 `[{client, total, blocked, pct, blocked_pct}]`) + `total` + `blocked` + `date` + `range`. Sumber: `clients-daily.json` (+ arsip `clients-YYYY-MM-DD.json`) yang ditulis collector, pola sama seperti top-blocked. Dipakai kartu "Klien Teratas" di Statistik DNS (tabel + tombol Hari ini / 7 hari) dan top 5 di Ringkasan |
| GET | `/api/v1/query-log?domain=&client=&blocked=&limit=100` | login | (Fitur 4) Cari query terakhir di `query-log.jsonl` (terbaru dulu). `domain` = substring case-insensitive; `client` = IP persis; `blocked` = `true` (hanya terblokir) / `false` (hanya lolos) / kosong (semua); `limit` 1–500 (default 100). Dibaca dari akhir file, berhenti setelah `limit` cocok — pencarian query terbaru tetap cepat walau file 50.000 baris. Jawab `{"items":[{ts,client,domain,qtype,blocked}],"scanned","matched","file_lines","file_size","note"}`. Bila collector belum menulis file, `items` kosong + `note` |
| GET | `/api/v1/peers` | login | (Fitur 1) Semua mesin: entri lokal + peer dari `/etc/cegatan/peers.conf`, di-poll server-side via `/api/v1/peer-status` (timeout 5 detik, cache 60 detik). Peer tak terjangkau → `online: false` + `error` (bukan gagal total). Bila `peers.conf` tidak ada, hanya entri lokal. Dipakai halaman "Semua Mesin" (hanya bermakna di mesin utama) |
| GET | `/api/v1/stats/dns?minutes=60` | login | Lalu lintas (`total`,`qps`,`udp`=total-tcp-tls-doh,`tcp`,`tls`,`dot`=tls,`doh`; per tipe query tidak tersedia — lihat `traffic.note`), penegakan (`blocked`,`allowed`,`acl_refused`), rekursi (`recursive`/`recursed`,`cache_hits`,`cache_hit_ratio` fraksi,`avg_time_ms`,`expired`), hasil (`rcodes`={SERVFAIL,NXDOMAIN}), kinerja (`avg_latency_ms`,`queue`=requestlist.avg,`load`,`memory_bytes`,`cache_size`; p95/`unbound_connections` tidak tersedia) + riwayat agregat |
| GET | `/api/v1/blacklist?q=<domain>` | login | Status SATU file efektif `trustpositif.cdb` (merge Kominfo + custom) + daftar custom (`lists/custom-domains.txt`): ada/tidak, ukuran, mtime, jumlah record; bila `q` diisi: lookup suffix-aware `cdb -q` + cek daftar custom + status whitelist + asal domain (`sources`); plus riwayat sync + field `sync_status` (status sync slave Kominfo dari `sync-status.json`, lihat "Blacklist — status sync slave Kominfo" di bawah) + field `merge` (manifest merge) + field `sources_info` (info file per sumber) |
| GET | `/api/v1/metrics-status` | login | Status exporter (`exporters`: dnsdist/unbound/bird/dashboard, masing-masing `name`/`url`/`status` "up"/"down") + status komponen + contoh scrape config Prometheus |
| POST | `/api/v1/metrics-status` | login | Body `{"action":"test","exporter":"dnsdist\|unbound\|bird\|dashboard"}` → uji exporter dari sisi server, jawab `{"ok","exporter","detail"}` |
| GET/POST | `/api/v1/dns-test` | login | Body/query `{"domain","type":"A"}` → `dig @127.0.0.1 <domain> <type>` (timeout 5 dtk) + cek `cdb -q` + deteksi jawaban sinkhole `lamanlabuh.aduankonten.id` → `{"blocked","answer","answers","rcode","latency_ms","source","reason","whitelisted","blocked_custom_fast","blocked_main","blocked_custom","sinkhole_answer","dig_rc","dig_error"}`. `reason` = alasan keputusan efektif mengikuti urutan aturan dnsdist: `"whitelist"` \| `"blokir kustom"` \| `"cdb"` \| `"lolos"`. `blocked` yang lama (hanya `bool(found_main)`) DIPERBAIKI: kini mengikuti keputusan efektif (whitelist menang; blokir kustom cepat ikut terhitung; domain di custom-domains.txt yang belum ter-merge tampil tidak terblokir dengan `source` "Blacklist custom (belum ter-merge ke CDB)") |
| GET | `/api/v1/logs?kind=dnsdist|unbound|bird|sync|audit&n=100` | login (`audit` → operator/admin) | `journalctl -u <service>` / laporan sync JSON / audit log (filter `user`, `action`, `from`, `to`, `offset`) |

### ACL — Klien dan ACL (tulis)

| Method | Path | Peran | Body |
|---|---|---|---|
| GET | `/api/v1/acl` | login | — |
| POST | `/api/v1/acl` | operator | `{"cidr":"10.1.1.0/24","group_name":"pelanggan","note":"...","enabled":true}` |
| PUT | `/api/v1/acl/{id}` | operator | field yang sama (parsial boleh) |
| DELETE | `/api/v1/acl/{id}` | operator | — |

CIDR divalidasi (`ipaddress`); IP polos otomatis `/32` (IPv4) / `/128`
(IPv6). Setiap perubahan menulis ulang `/etc/dnsdist/acl.conf`,
memanggil reload dnsdist, dan dicatat di audit log. Respons memuat
`reload: {"ok": bool, "detail": "..."}` — bila reload gagal, DB + file
tetap konsisten dan kegagalan dilaporkan apa adanya.

### Blacklist — status sync slave Kominfo + sync manual

| Method | Path | Peran | Body |
|---|---|---|---|
| GET | `/api/v1/blacklist` | login | … + field `sync_status` (di bawah) |
| POST | `/api/v1/blacklist/sync-now` | operator | — (tanpa body) |

**`sync_status`** — isi `sync-status.json` yang ditulis host relay ke
appliance (`[paths] sync_status`, default
`/var/lib/cegatan/sync-status.json`), ditambah `available: true`:

```json
{"available": true, "source": "kominfo-slave", "zone": "trustpositifkominfo",
 "serial": 26120400, "serial_checked_at": "2026-12-04T14:30:00+07:00",
 "last_sync_at": "2026-12-04T07:11:00+07:00", "last_sync_status": "ok",
 "last_error": null, "records": 10341573,
 "cdb_sha256": "…", "cdb_bytes": 469941447,
 "slave_reachable": true, "slave_host": "10.1.1.34"}
```

`last_sync_status`: `ok` | `failed` | `unchanged`. Bila file belum ada
(relay belum pernah jalan) atau tidak bisa dibaca:

```json
{"available": false, "note": "status sync belum tersedia — relay belum pernah jalan"}
```

**POST `/api/v1/blacklist/sync-now`** — sync manual: backend menjalankan
SSH dari appliance ke host relay (`[relay]`: `relay_host`, `relay_port` default
22, `relay_user` default `root`, `relay_ssh_key`, `relay_script` default
`/opt/cegatan/scripts/relay-sync-kominfo.sh`) untuk menjalankan script
relay dengan `--force`, di latar belakang (`setsid`, log ke `[relay]
relay_log`, default `/var/log/cegatan/relay-manual.log`). Respons HTTP
**tidak menunggu sync selesai** (sync penuh butuh menit) — progres
dipantau lewat `sync_status` di atas dan log relay. SSH memakai
`BatchMode=yes` + `ConnectTimeout=15` (timeout untuk *memulai* koneksi,
bukan untuk selesai) + `StrictHostKeyChecking=yes`.

- Bila `[relay] relay_host` kosong, atau `relay_ssh_key` kosong / file
  tidak ditemukan → **503** dengan pesan jelas ("relay SSH belum
  dikonfigurasi — … lihat README bagian relay host"). Bila `ssh` gagal
  dijalankan → 503 juga. Path `relay_script` diambil dari config apa
  adanya; bila file itu tidak ada di host relay, itu urusan operator (error
  terlihat di `relay_log`).
- Sukses → **202** `{"started": true, "message": "…", "relay_host": "…",
  "script": "…", "log": "…"}`. Aksi dicatat di audit log
  (`blacklist.sync-now`).

**POST `/api/v1/blacklist/sync-direct`** — sync manual LANGSUNG (tanpa
relay host): appliance SSH sendiri ke slave Kominfo (`[relay]`:
`slave_host` default `10.1.1.34`, `slave_ssh_key`,
`known_hosts_file` default `/etc/cegatan/known_hosts`), AXFR, parse,
merge lokal. Sama dengan mode `SYNC_LOKAL` installer (timer
`cegatan-sync-kominfo` tiap 6 jam) tapi dipicu manual on-demand.
Endpoint TIDAK menjalankan script sync langsung sebagai anak
dashboard — anak proses dashboard mewarisi mount namespace read-only
(`ProtectSystem=strict`), sehingga script sync (butuh tulis
`/var/lib/dnsdist` + `/var/lock/cegatan` + `/root/.ssh`) GAGAL walau
via sudo shim (dibuktikan 6 Des 2026: `Read-only file system` di
`/var/lock/cegatan`). Sebagai gantinya endpoint memicu service systemd
oneshot `cegatan-sync-kominfo-manual.service` via `systemctl start`
(lewat shim `/opt/cegatan/bin/systemctl`, pola yang sama seperti
restart dnsdist): service itu jalan DI LUAR sandbox dashboard
(`User=root`, `ReadWritePaths` sendiri) dan menjalankan
`sync-kominfo-axfr.sh --force`. Log detail sync ada di
`/var/log/cegatan/sync-kominfo-axfr.log` + journal service; log
`[relay] direct_log` (default
`/var/log/cegatan/sync-direct-manual.log`) hanya mencatat pemicu
manual. Respons HTTP **tidak menunggu sync selesai** (sync penuh
butuh menit) — progres dipantau lewat `sync_status` di atas dan log
sync.

- Prasyarat gagal → **503** dengan pesan jelas: shim belum terpasang
  atau `known_hosts` belum berisi fingerprint slave. `slave_ssh_key`
  TIDAK dicek di API — dashboard jalan sebagai user `cegatan` dan
  tidak bisa membaca `/root/.ssh` (mode 600, root-only), jadi validasi
  key adalah tugas script sync (jalan sebagai root via sudo shim) yang
  akan `die` dengan pesan jelas di log bila key tidak ditemukan. Bila
  `slave_ssh_key` kosong: diizinkan lanjut (script memakai key default
  SSH root). `GET /blacklist` membawa `sync_status.direct_ready` +
  `direct_note` untuk menampilkan kesiapan di kartu status sync —
  JANGAN kirim path key ke browser.
- Sukses → **202** `{"started": true, "mode": "direct", "message":
  "…", "slave_host": "…", "log": "…"}`. Aksi dicatat di audit log
  (`blacklist.sync-direct`).
- **Jangan dipakai bersamaan dengan relay host yang aktif** — keduanya
  menulis daftar Kominfo yang sama tanpa lock lintas mesin.

#### Cara uji (sandbox)

```bash
# 1. Tanpa config [relay] -> harus 503 yang jelas, bukan crash:
curl -s -b cookies.txt -X POST http://127.0.0.1:18080/api/v1/blacklist/sync-now
# {"ok": false, "error": "relay SSH belum dikonfigurasi — isi [relay] relay_host di cegatan.conf (lihat README bagian relay host)"}

# 2. Dengan sync-status.json contoh (tanpa relay):
mkdir -p /tmp/cegatan-test
cat > /tmp/cegatan-test/sync-status.json <<'EOF'
{"source":"kominfo-slave","zone":"trustpositifkominfo","serial":26120400,
 "serial_checked_at":"2026-12-04T14:30:00+07:00","last_sync_at":"2026-12-04T07:11:00+07:00",
 "last_sync_status":"failed","last_error":"AXFR timeout ke slave","records":10341573,
 "cdb_sha256":"00","cdb_bytes":469941447,"slave_reachable":false,"slave_host":"10.1.1.34"}
EOF
#    arahkan [paths] sync_status ke file itu di config uji, lalu:
curl -s -b cookies.txt http://127.0.0.1:18080/api/v1/blacklist | python3 -m json.tool
#    -> field sync_status terisi; di view Blacklist tampil alert merah
#       "Slave Kominfo tidak terjangkau" + "Sync terakhir GAGAL".
```

### Blacklist custom (sumber)

| Method | Path | Peran | Body |
|---|---|---|---|
| GET | `/api/v1/blacklist-custom` | login | — |
| POST | `/api/v1/blacklist-custom` | operator | `{"name","url","format":"plain\|hosts\|rpz\|mixed\|csv","enabled":true}` |
| PUT | `/api/v1/blacklist-custom/{id}` | operator | field yang sama; bila `enabled` berubah, picu rebuild merge (lihat di bawah) |
| DELETE | `/api/v1/blacklist-custom/{id}` | operator | — |
| POST | `/api/v1/blacklist-custom/{id}/download` | operator | Pemicu unduh sekarang via helper `sync-custom` (lihat "Asumsi reload/apply") |
| GET | `/api/v1/blacklist-custom/domains?q=&limit=&offset=` | login | Daftar domain custom aktif dari sumber `manual` (paginasi + pencarian; file belum ada → list kosong) |
| POST | `/api/v1/blacklist-custom/domains` | operator | `{"domains": [...]}` atau `{"text": "a.example\nb.example"}` — tambah domain langsung (lihat "Domain custom langsung") |
| DELETE | `/api/v1/blacklist-custom/domains` | operator | `{"domains": [...]}` — hapus domain dari sumber `manual` (un-blacklist) |

Perubahan sumber menulis ulang `/etc/cegatan/custom-sources.json` dan
dicatat di audit log.

### Blacklist — merge gabungan (SATU file efektif trustpositif.cdb)

Blacklist dnsdist punya 2 metode yang saling melengkapi dan mengarah ke
**SATU file efektif `trustpositif.cdb`** (tidak ada lagi CDB custom
terpisah): (1) otomatis — relay tarik AXFR slave Kominfo, parse, bangun
CDB (serial-triggered); (2) manual — operator isi URL blacklist di
dashboard, dashboard unduh lalu parse dengan aturan yang sama. Keduanya
ditulis sebagai file daftar per sumber di `/var/lib/cegatan/lists/`
(`kominfo-domains.txt`, `custom/<slug>.txt`, gabungan custom aktif
`custom-domains.txt`) lalu digabung oleh `scripts/merge-blacklist.sh`
— SATU-SATUNYA penulis `trustpositif.cdb` — menjadi CDB efektif. IP/CIDR dari
sumber custom TIDAK masuk CDB (inert), disimpan di
`/var/lib/cegatan/custom-ips.txt`. Asal tiap entri dilacak lewat file
daftar per sumber + manifest, supaya bisa diaudit dan satu sumber bisa
dimatikan tanpa mengganggu yang lain.

**Field `merge`** pada `GET /api/v1/blacklist` — isi
`lists/merge-manifest.json` bila ada (ditambah `available: true`):

```json
{"available": true, "merged_at": "2026-12-04T07:12:00+07:00",
 "sources": [{"name": "kominfo", "kind": "kominfo", "enabled": true,
   "entries": 10341573, "file": "kominfo-domains.txt"},
  {"name": "manual", "kind": "manual", "enabled": true,
   "entries": 12, "file": "custom/manual.txt"}],
 "total_unique": 10341585, "overlap_kominfo_custom": 500,
 "cdb_sha256": "…", "cdb_bytes": 469941447,
 "cdb_path": "/var/lib/dnsdist/trustpositif.cdb"}
```

Bila file belum ada (merge belum pernah jalan):

```json
{"available": false, "note": "manifest merge belum tersedia — merge-blacklist.sh belum pernah jalan"}
```

**Pencarian domain (`GET /api/v1/blacklist?q=<domain>`)** — bila domain
TERBLOKIR (`cdb -q` ketemu), field `lookup.sources` berisi nama sumber
yang mengandung domain itu, ditentukan lewat `grep -Fx` (timeout 10
detik per file) pada `kominfo-domains.txt` dan tiap
`custom/<slug>.txt`, dengan panduan manifest (sumber nonaktif dilewati
karena tidak ikut CDB efektif):

```json
{"lookup": {"domain": "spam.example", "blocked": true,
  "blocked_main": true, "blocked_custom": false,
  "whitelisted": null, "sources": ["kominfo", "manual"],
  "lookup_error": null}}
```

Bila domain TIDAK terblokir, `sources` = `[]`. Bila file daftar belum
ada, atau domain terblokir tapi tidak ditemukan di daftar mana pun,
asal = `"unknown"` (`sources: ["unknown"]`).

**PUT `/api/v1/blacklist-custom/{id}` — rebuild saat enable/disable.**
Bila nilai `enabled` berubah, backend menulis ulang
`custom-sources.json` lalu menjalankan `merge-blacklist.sh` di latar
belakang (`subprocess.Popen`, log ke `/var/log/cegatan/merge-manual.log`)
tanpa memblokir respons; perubahan dicatat di audit log. Respons
memuat status pemicu rebuild:

```json
{"item": {"id": 2, "name": "uji-sumber", "enabled": 0, "...": "..."},
 "rebuild": {"triggered": true, "script": "/opt/cegatan/scripts/merge-blacklist.sh",
   "log": "/var/log/cegatan/merge-manual.log", "pid": 1234,
   "detail": "rebuild CDB gabungan dimulai di latar belakang; pantau log …"}}
```

Bila script belum ada, `triggered: false` dengan pesan jelas bahwa CDB
gabungan akan di-rebuild pada sync berikutnya. Bila `enabled` tidak
berubah (hanya nama/url/format), rebuild tidak dipicu
(`triggered: false`, "tidak ada perubahan status aktif …").

### Blacklist — domain custom langsung (sumber "manual")

Form di view Blacklist Custom untuk mengetik satu/beberapa domain yang
LANGSUNG masuk daftar custom dan LANGSUNG berlaku — tidak menunggu sync
Kominfo berikutnya. Domain disimpan di
`/var/lib/cegatan/lists/custom/manual.txt` (satu domain per baris,
sorted dedup) sebagai sumber khusus bernama `manual` (`kind=manual`,
tanpa URL). Backend memastikan entri sumber `manual` ada di
`/etc/cegatan/custom-sources.json` (`kind=manual`, `enabled=true`)
supaya merge selalu menyertakannya, lalu memicu `merge-blacklist.sh`
di latar belakang (log `/var/log/cegatan/merge-manual.log`) agar CDB
efektif dibangun ulang dan di-swap atomik.

**PERSISTEN:** karena `manual.txt` adalah file daftar yang dibaca merge
setiap kali, entri TIDAK hilang saat sync Kominfo berikutnya membangun
ulang CDB.

**POST `/api/v1/blacklist-custom/domains`** — body `{"domains":
["a.example", "b.example"]}` atau `{"text": "a.example\nb.example"}`
(keduanya diterima). Tiap domain divalidasi (lowercase, format domain
valid, panjang wajar); yang tidak valid dilaporkan, bukan digagalkan
semua. Respons:

```json
{"added": 2, "added_domains": ["a.example", "b.example"],
 "skipped_duplicate": 1, "skipped_domains": ["c.example"],
 "invalid": ["bukan domain"], "rebuild": {"triggered": true, "...": "..."}}
```

Bila tidak ada domain baru, rebuild tidak dipicu. Aksi dicatat di audit
log (`blacklist-custom-domain.add`).

**DELETE `/api/v1/blacklist-custom/domains`** — body `{"domains":
["a.example"]}` (un-blacklist): hapus dari `manual.txt` lalu picu
merge lagi bila ada yang terhapus. Respons `{"removed": 1,
"removed_domains": ["a.example"], "not_found": [], "rebuild": {...}}`.
Aksi dicatat di audit log (`blacklist-custom-domain.delete`).

**GET `/api/v1/blacklist-custom/domains?q=&limit=&offset=`** — daftar
domain custom AKTIF dari `manual.txt` dengan pencarian substring (`q`)
+ paginasi (`limit` default 100, maks 500; `offset` default 0).
Respons `{"items": ["a.example"], "total": 1, "limit": 100,
"offset": 0}`. Bila file belum ada, kembalikan list kosong, bukan error.

### Blacklist / RTBH — panel info file sumber

**Field `sources_info`** pada `GET /api/v1/blacklist` — array per
sumber, diambil dari `merge-manifest.json` (jumlah per sumber),
`sync-status.json` (serial + status sync Kominfo), file daftar per
sumber (ukuran + mtime), laporan run JSON di `sync-runs/` (sha256 +
status per sumber bila ada), dan DB `blacklist_sources` (URL +
`last_status` custom). Nilai yang tidak tersedia diisi `null` /
`"unknown"` — bukan karangan:

```json
{"sources_info": [{"name": "kominfo", "kind": "kominfo",
  "source_label": "AXFR slave Kominfo", "rows": 10341573,
  "last_update": "2026-12-04T07:11:00+07:00", "serial": 26120400,
  "file_size": 203401234, "sha256": "…", "last_status": "ok"},
 {"name": "manual", "kind": "manual",
  "source_label": "manual (input operator)", "rows": 12,
  "last_update": "2026-12-04T15:00:00+07:00", "file_size": 210,
  "sha256": "unknown", "last_status": "unknown"}]}
```

`serial` hanya ada pada sumber Kominfo. `source_label` sumber custom
adalah URL-nya.

**Field `files_info`** pada `GET /api/v1/rtbh` — array per file lapis
prefix RTBH, dari laporan run `rtbh-merge` + ukuran/jumlah route file
lapis di `/etc/bird/rtbh-sources/`:

```json
{"files_info": [{"name": "kominfo", "source_label": "hub Kominfo",
  "prefixes": 92690, "last_update": "2026-12-04T08:20:00+07:00",
  "file_size": 12345678, "last_status": "unknown"},
 {"name": "merged", "source_label": "gabungan (rtbh-merge)",
  "prefixes": 92691, "last_update": "2026-12-04T08:20:00+07:00",
  "file_size": 12346000, "last_status": "ok"}]}
```

Bila data belum tersedia, panel dashboard menampilkan "belum tersedia"
— jangan tampilkan angka karangan.

### Whitelist

| Method | Path | Peran | Body |
|---|---|---|---|
| GET | `/api/v1/whitelist` | login | — |
| POST | `/api/v1/whitelist` | operator | `{"domain":"contoh.example","reason":"wajib","expires_at":"2027-01-01"}` |
| PUT | `/api/v1/whitelist/{id}` | operator | field yang sama |
| DELETE | `/api/v1/whitelist/{id}` | operator | — |

Domain dinormalisasi (lowercase, IDN → punycode). `reason` wajib.
Entri kedaluwarsa tetap ada di DB tetapi TIDAK ditulis ke
`whitelist.lua`. Setiap perubahan menulis ulang file + reload dnsdist +
audit.

### Blokir kustom cepat (Fitur 5)

| Method | Path | Peran | Body |
|---|---|---|---|
| GET | `/api/v1/custom-block` | login | — |
| POST | `/api/v1/custom-block` | operator | `{"domains":["situs-judi.example"]}` atau `{"text":"a.example\nb.example"}` (maks 1.000 domain/request) |
| DELETE | `/api/v1/custom-block/{domain}` | operator | — |

Mekanisme (JANGAN pakai `merge-blacklist.sh` di sini — rebuild CDB 10 jt
record terlalu lambat untuk 1 domain):

- File `/var/lib/dnsdist/custom-block.txt` (1 domain/baris, komentar `#`),
  ditulis dashboard secara atomik (mode 644). Direktori
  `/var/lib/dnsdist` butuh group `cegatan` + `g+w` supaya dashboard
  (user `cegatan`) bisa menulis.
- `dnsdist.conf` membaca file itu sebagai `SuffixMatchNode customBlock`
  yang dicek SETELAH whitelist dan SEBELUM lookup CDB; cocok → tag yang
  sama seperti hit CDB (`cegatan_block`) → jawaban sinkhole. Subdomain
  ikut terblokir (suffix match).
- Setiap tambah/hapus memanggil restart dnsdist (bukan reload SIGHUP)
  + audit. Respons memuat `reload: {"ok","detail"}` dan hitungan
  `added` / `skipped_duplicate` / `invalid`.
- Beda dengan `custom-domains.txt`: file itu MASUK CDB lewat merge
  (lambat, terjadwal); `custom-block.txt` TIDAK masuk CDB (cepat,
  langsung). Uji DNS menampilkan alasan efektifnya (`reason`:
  `"blokir kustom"`).

### Dashboard gabungan — Semua Mesin (Fitur 1)

Hanya bermakna di mesin UTAMA (satu-satunya yang punya
`/etc/cegatan/peers.conf`). Lihat tabel "Tanpa login" untuk
`GET /api/v1/peer-status` (token peer) dan tabel "Monitoring" untuk
`GET /api/v1/peers` (login, cache 60 detik, timeout poll 5 detik).

Setup per mesin: generate token acak (`openssl rand -hex 16`) → simpan
di `/etc/cegatan/peer-token` mode **640 root:cegatan** (bukan 600:
dashboard jalan sebagai user `cegatan` dan harus bisa membacanya; 600
membuat endpoint peer-status selalu 503). Di UTAMA, isi
`/etc/cegatan/peers.conf` (mode 640 root:cegatan) dengan satu section
per peer (`name`, `url` dashboard `http://IP:8081`, `token` peer itu).
Token dan peers.conf JANGAN masuk repo/GitHub.

### Alert Telegram (Fitur 2)

Sentral di mesin UTAMA: script `/opt/cegatan/scripts/alert-check.py`
(stdlib saja) + systemd timer tiap 5 menit
(`systemd/cegatan-alert-check.{service,timer}`).

- Config: `/etc/cegatan/telegram.conf` (mode 600, root-only):
  `[telegram] bot_token = … / chat_id = … /
  serial_stale_hours = 2` (opsional).
- On/off per jenis alert (opsional, default 1 = aktif):
  `alert_sync`, `alert_serial`, `alert_dnstap`, `alert_services`,
  `alert_peers`. Jenis yang dimatikan (0) tidak diperiksa dan tidak
  memunculkan alert — termasuk tidak ada pesan "pulih" palsu saat
  dimatikan (masalah kategori itu dikeluarkan dari state diam-diam).
  Config dibaca ulang tiap run, jadi perubahan dari UI langsung
  berlaku di run timer berikutnya tanpa restart.
- Kondisi: (a) sync gagal (`last_sync_status` bukan ok/unchanged) atau
  cek serial basi >2 jam atau serial tidak maju >`serial_stale_hours`;
  (b) `aggregates.json` hilang/basi >120 detik (dnstap putus);
  (c) service apapun down (`cegatan-dashboard`, `dnsdist`, `unbound`,
  `bird`, `cegatan-dnstap-collector`); (d) peer offline / sync peer
  gagal / serial peer tertinggal + sync peer basi >2 jam.
- State: `/var/lib/cegatan/alerts-state.json` — alert HANYA saat
  transisi (masalah muncul → ⚠️; masalah selesai → ✅), tanpa spam.
- CLI: `--test` (kirim pesan uji), `--dry-run` (tampilkan masalah +
  pesan yang AKAN dikirim, tanpa mengirim dan tanpa mengubah state).
  Tanpa token/chat_id, checker tetap jalan (exit 0) tapi hanya mencatat
  ke log.
- CATATAN: serial Kominfo hanya naik beberapa kali sehari (teramati
  26120701→26120703 dalam ~6 jam; serial 26120805 tidak berubah sejak
  2026-12-08 23:05), jadi ambang default 2 jam bisa berisik — naikkan
  `serial_stale_hours` bila alert serial terlalu sering.

### Interface Bot Telegram di Dashboard (menu Telegram)

Menu "Telegram" (bagian Sistem) di dashboard tiap mesin — HANYA
bermakna penuh di mesin yang punya `telegram.conf` (semua mesin
Cegatan setelah instalasi fitur ini; lihat "Alert Telegram" di atas
untuk pengiriman alert per mesin).

| Method | Path | Peran | Body |
|---|---|---|---|
| GET | `/api/v1/telegram` | login | Info bot live (`getMe`: username/nama/ID), config (token TIDAK PERNAH utuh — hanya status "terisi" + 4 karakter terakhir), state alert (masalah aktif), status timer alert-check, status daemon bot. Bila `telegram.conf` tidak bisa dibaca user dashboard, `config.readable=false` + pesan perbaikan izin. |
| PUT | `/api/v1/telegram/config` | operator | `{"bot_token":"<baru, opsional — kosong = pertahankan>","chat_id":"<id-chat-tujuan>","serial_stale_hours":24,"alerts":{"sync":true,"serial":true,"dnstap":true,"services":true,"peers":true}}`. Validasi: token harus `<id>:<token>`; chat_id angka (boleh negatif untuk grup); ambang 1..168 jam. Tulis atomik ke `telegram.conf` (mode file dipertahankan); audit log TANPA nilai token. |
| POST | `/api/v1/telegram/test` | operator | `{}` → jalankan `alert-check.py --test` sebagai user `cegatan`; jawab `{"sent":true/false,"output":"…","error":"…"}`. |

Izin file: `telegram.conf` HARUS mode **640 root:cegatan** (seperti
`peer-token`) supaya dashboard (user `cegatan`) bisa membaca dan
menulisnya dari UI; 600 root-only membuat menu Telegram tidak bisa
menampilkan config. Perbaiki dengan:
`chgrp cegatan /etc/cegatan/telegram.conf && chmod 640 /etc/cegatan/telegram.conf`.

### Bot Telegram — menu perintah (daemon)

Daemon `scripts/telegram-bot.py` + `systemd/cegatan-telegram-bot.service`
(long-polling `getUpdates`, BUKAN webhook — dashboard tidak publik).
**HANYA jalan di SATU mesin per token** (biasanya mesin utama): satu
token tidak boleh di-polling dua daemon (berebut update). Di mesin
lain, file script + unit ikut ter-deploy tapi service DIBIARKAN
DISABLED; aktifkan hanya bila mesin itu memakai token bot SENDIRI
yang berbeda.

- Config: `telegram.conf` yang sama (token + chat tujuan). Daemon
  membaca ulang config tiap 30 detik — perubahan dari UI langsung
  berlaku tanpa restart.
- Keamanan: bot HANYA merespons `chat_id` di config; chat lain
  diabaikan diam-diam (tanpa balasan).
- Offset `getUpdates` disimpan di
  `/var/lib/cegatan/telegram-bot-offset.json` (atomik). Start pertama
  (tanpa file offset) membuang antrean update lama supaya tidak
  membalas perintah basi sekaligus.
- TIDAK BENTROK dengan `alert-check.py`: alert-check hanya memanggil
  `sendMessage`, TIDAK PERNAH memanggil `getUpdates`.
- Command (balasan Indonesia, ringkas, maks ~20 baris) + keyboard:
  `/start` (sapaan + keyboard), `/status` (ringkasan 3 mesin: serial,
  record, QPS, terblokir hari ini, service, sync — lokal + peer-status),
  `/top` (top 10 domain terblokir hari ini), `/clients` (top 10 client),
  `/sync` (detail sync + serial peer), `/qps` (QPS saat ini + rata-rata
  / puncak 24 jam dari `qps_history` + total hari ini), `/alerts`
  (masalah aktif dari `alerts-state.json`), `/help`.
- CLI: `--self-test` (jalankan semua handler dengan data asli, cetak
  balasan yang AKAN dikirim tanpa memanggil Bot API).
- Generik: TIDAK ADA nilai hardcode (token, chat ID, hostname, IP,
  ambang) di kode — semua dari config file, default kosong/nonaktif.

### RTBH

| Method | Path | Peran | Body |
|---|---|---|---|
| GET | `/api/v1/rtbh` | login | Tiga lapis: `kominfo` + `domains-isp` (read-only, jumlah route dari file) + `custom` (DB) + status BIRD + field `files_info` (info file prefix per lapis, lihat "Blacklist / RTBH — panel info file sumber") |
| POST | `/api/v1/rtbh` | operator | `{"prefix":"203.0.113.10","community":"65001:666","reason":"wajib","expires_at":null,"enabled":true}` |
| POST | `/api/v1/rtbh/rollback` | admin | Kembalikan gabungan `kominfo_blackhole.conf` ke backup terbaru rtbh-merge (`*.bak-YYYYMMDD-HHMMSS`) + `birdc configure` + verifikasi jumlah route; jawab `{"restored_from","expected_routes","installed_routes","match"}` |
| PUT | `/api/v1/rtbh/{id}` | operator | field yang sama |
| DELETE | `/api/v1/rtbh/{id}` | operator | — |

- IP polos otomatis `/32` (IPv4) / `/128` (IPv6).
- `reason` WAJIB; `community` format `AS:VALUE` (default `65001:666`).
- Pagar keamanan: IPv4 tidak lebih luas dari `/24` (config
  `rtbh.max_prefix_len_v4`); prefix yang memuat IP sinkhole Kominfo
  (`139.255.196.196`, `182.23.79.195`), next-hop `192.0.2.1`, loopback,
  link-local, atau multicast DITOLAK.
- Entri nonaktif/kedaluwarsa tidak ikut ditulis ke
  `/etc/bird/rtbh-sources/custom.conf`. Setiap perubahan memanggil
  `rtbh-merge` + audit; respons memuat `apply: {"ok","detail"}`.

### Sistem

| Method | Path | Peran | Keterangan |
|---|---|---|---|
| GET | `/api/v1/system` | login | `hostname`, status service (+`since`), resource (`system`: load1/5/15, mem_total/used, uptime_seconds, disk), daftar backup; `users` hanya bila admin |
| POST | `/api/v1/system/users` | admin | `{"username","password","role":"penampil\|operator\|admin"}` (password ≥ 8 karakter) |
| DELETE | `/api/v1/system/users/{username}` | admin | Tidak bisa hapus diri sendiri / admin terakhir |
| POST | `/api/v1/system/backup` | operator | Arsip `tar.gz` (config + ACL + whitelist + RTBH + custom-sources + DB) ke `backup_dir`; jawab JSON `{"file","path","size","files"}` |
| GET | `/api/v1/system/backup?file=<nama>.tar.gz` | operator | UNDUH tarball yang dibuat POST di atas (respons berkas `application/gzip`, bukan JSON; nama file harus polos, tanpa `/` atau `..`) |
| POST | `/api/v1/system/rollback` | admin | Body `{"file":"cegatan-backup-<stamp>.tar.gz"}` — pulihkan file dari arsip, lalu reload dnsdist + apply RTBH. Bila DB ikut dipulihkan, restart dashboard. |

### Pengaturan — Halaman Labuh (sinkhole)

| Method | Path | Peran | Keterangan |
|---|---|---|---|
| GET | `/api/v1/settings/sinkhole` | login | Nilai aktif: `mode` (`cname`/`ip`), `target`, `updated_at`, `updated_by`, `file`, `file_present`, `applied` (True bila file turunan yang dibaca dnsdist sudah cocok dengan config), `default_mode`, `default_target` |
| PUT | `/api/v1/settings/sinkhole` | admin | Body `{"mode":"cname"\|"ip","target":"..."}`. Validasi: CNAME harus domain valid; IP harus IPv4. Peringatan (tidak memblokir): CNAME yang tidak bisa di-resolve Unbound, IP bukan privat. Langkah backend: tulis `[sinkhole]` di cegatan.conf → tulis file turunan → reload dnsdist → verifikasi via `dig pornhub.com A @127.0.0.1`. Respons: nilai baru + `applied`, `reload_ok`, `reload_detail`, `verified`, `verify_detail`, `warnings`. Perubahan dicatat di audit log (`settings.sinkhole-update`, sebelum → sesudah). |

Sumber kebenaran tunggal: bagian `[sinkhole]` di `/etc/cegatan/cegatan.conf`
(`target`, `mode`, `updated_at`, `updated_by`). File turunan
`/etc/dnsdist/sinkhole-target` diturunkan dari nilai itu dan dibaca
`dnsdist.conf` (Lua `readSinkhole()`) saat load/reload; bila file tidak
ada / tidak bisa diparse, dnsdist fallback ke CNAME
`lamanlabuh.aduankonten.id` (perilaku lama). Mode `ip`: domain terblokir
dijawab langsung A record IP target; query AAAA dijawab NODATA (tidak
ada padanan IPv6). `dns-test` (`sinkhole_hit`) dan `blacklist`
(`sinkhole`, `sinkhole_mode`) memakai target AKTIF, bukan konstanta lama.

## Format file yang ditulis dashboard

### `/etc/dnsdist/sinkhole-target`

Satu baris, ditulis dashboard dari `[sinkhole]` di cegatan.conf setiap
perubahan Halaman Labuh (atomik, mode 644 — harus bisa dibaca user
`_dnsdist` saat dnsdist load/reload):

```
cname lamanlabuh.aduankonten.id
```

atau

```
ip 10.1.1.10
```

Jangan edit manual — edit lewat dashboard (menu Pengaturan) agar config
dan file tetap sinkron. Bila file dihapus, dnsdist memakai fallback
CNAME `lamanlabuh.aduankonten.id` sampai setting disimpan ulang.

### `/etc/dnsdist/acl.conf`

```lua
-- acl.conf -- ditulis dashboard Cegatan. Jangan edit manual.
-- Kebijakan: subnet di luar daftar ini DITOLAK oleh dnsdist.
addACL("10.1.1.0/24") -- pelanggan: kantor pusat
addACL("192.168.122.0/24") -- internal: lab
```

Hanya entri `enabled=1` yang ditulis. Asumsi integrasi (subagent
install): `dnsdist.conf` memuat file ini (`dofile` / `include`).

### `/etc/dnsdist/whitelist.lua`

```lua
-- whitelist.lua -- ditulis dashboard Cegatan. Jangan edit manual.
-- Whitelist selalu menang atas blacklist.
whitelist = newSuffixMatchNode()
whitelist:add("contoh-sehat.example")  -- alasan operator
```

Asumsi integrasi: `dnsdist.conf` memuat file ini dan memakai `whitelist`
dalam aturan (mis. bila `whitelist:lookup(qname)` cocok → lewati cek
blacklist). Entri kedaluwarsa tidak ditulis.

### `/var/lib/dnsdist/custom-block.txt` (Fitur 5)

```text
# custom-block.txt -- ditulis dashboard Cegatan (menu Daftar Kustom).
# 1 domain/baris; komentar diawali #. Subdomain ikut terblokir.
contoh-judi.example
situs-porno.example
```

Dibaca `dnsdist.conf` sebagai `SuffixMatchNode customBlock` SETELAH
whitelist dan SEBELUM lookup CDB; cocok → tag `cegatan_block` → jawaban
sinkhole. Perubahan berlaku setelah restart dnsdist (dashboard
me-restart otomatis tiap tambah/hapus). File mode 644 (user `_dnsdist`
harus bisa baca); direktori `/var/lib/dnsdist` group `cegatan` + `g+w`.

### `/etc/bird/rtbh-sources/custom.conf`

```bird
-- custom.conf -- entri RTBH custom operator. Ditulis dashboard Cegatan.
route 203.0.113.10/32 via 192.0.2.1 {
    bgp_community.add((65001, 666));
};  -- alasan operator (oleh admin)
```

Format community BIRD: `65001:666` (dashboard) → `(65001, 666)` (file).
File ini digabung dengan lapis `kominfo.conf` + `domains-isp.conf` oleh
`rtbh-merge` menjadi `/etc/bird/kominfo_blackhole.conf`.

### `/etc/cegatan/custom-sources.json`

```json
{"sources": [{"id": 1, "name": "uji-sumber",
  "url": "https://example.com/list.txt", "format": "plain",
  "enabled": 1, "last_run": null, "last_status": null}]}
```

Sumber khusus `manual` (input domain langsung operator, tanpa URL)
tidak tinggal di DB, tapi entrinya ditambahkan ke file ini (bila
`lists/custom/manual.txt` ada) agar merge selalu menyertakannya:

```json
{"id": 0, "name": "manual", "url": null, "format": "plain",
 "kind": "manual", "enabled": 1, "last_run": null, "last_status": null}
```

### `/var/lib/cegatan/lists/custom/manual.txt`

Satu domain per baris, sorted dedup — ditulis dashboard saat operator
menambah/menghapus domain custom langsung. Dibaca merge setiap kali,
jadi entri tidak hilang saat sync Kominfo berikutnya membangun ulang CDB.

```
phishing.example
spam.example
```

## Asumsi reload/apply (PENTING — butuh keputusan di mesin target)

Helper script milik subagent lain di `/opt/cegatan/scripts/` dipakai bila
ada dan executable; bila belum ada, backend memakai fallback di bawah dan
melaporkannya di field `reload`/`apply` pada respons:

| Aksi | Helper (bila ada) | Fallback bila helper belum ada |
|---|---|---|
| Reload dnsdist (ACL/whitelist) | `reload-dnsdist` | `systemctl restart dnsdist` |
| Reload dnsdist (ganti Halaman Labuh) | `reload-dnsdist` (sama) + verifikasi jawaban via `dig` di API | `systemctl restart dnsdist` + verifikasi via `dig` |
| Terapkan RTBH custom | `rtbh-merge` (bangun `kominfo_blackhole.conf` gabungan + `birdc configure`) | `birdc configure` langsung + peringatan di `detail` bahwa file gabungan belum dibangun ulang |
| Unduh sumber custom sekarang | `sync-custom <nama>` | HTTP 503 dengan pesan "helper belum tersedia" |

`reload-dnsdist` MEMBUTUHKAN sudoers + shim yang mengizinkan
`systemctl restart dnsdist` (dipasang install.sh). Alasannya: dnsdist
1.7.3 dengan `--supervised` MATI bila menerima SIGHUP (dibuktikan
5 Des 2026: `systemctl reload` rc=0 tapi proses "killed, signal=HUP",
DNS mati — terjadi dengan config lama maupun baru). Unit dnsdist bawaan
Debian memang TIDAK punya ExecReload, dan JANGAN ditambahkan (ExecReload
+ SIGHUP = membunuh dnsdist). Karena itu "reload" dilakukan sebagai
restart singkat (~2 detik, dapat diterima di mesin testing); ExecStartPre
(`--check-config`) ikut jalan saat start, jadi config rusak tidak membuat
service start. Bila restart gagal, API melaporkan `reload_ok: false` +
detail, dan setting ditandai belum diterapkan sampai restart + verifikasi
dig berhasil.

## Kolektor statistik — yang dipakai & yang belum terverifikasi

- **dnsdist**: GET `http://127.0.0.1:8083/jsonstat` dengan header
  `X-Api-Key` bila `dnsdist.api_key` terisi. Bila `/jsonstat` tidak
  dikenal versi dnsdist Debian 13, dicoba `/api/servers`. Endpoint yang
  berhasil dipakai dilaporkan di `GET /summary` (`dnsdist_endpoint`).
  **Belum terverifikasi di mesin target** — kunci counter yang dibaca
  (`queries`, `rule-drop`, `cache-hits`, `latency-avg100`, …) diambil
  defensif (`.get` + default 0); bila kunci berbeda, angka jadi 0 dan
  perlu penyesuaian setelah melihat isi `/jsonstat` asli.
- **Unbound**: `unbound-control stats` (parse `key=value`); kunci yang
  dipakai: `total.num.queries`, `total.num.cachehits`,
  `total.num.cachemiss`, `total.num.recursereplies`,
  `total.num.prefetch`, `total.num.expired`, `total.num.servfail`,
  `total.requestlist.avg/max`, `total.recursion.time.avg`.
- **BIRD**: `birdc show protocols` (status sesi BGP) +
  `birdc show route table rtbh4 count` (jumlah route RTBH terpasang).
  Nama tabel diasumsikan `rtbh4` (sesuai blueprint); bila di mesin
  target tabel bernama lain, sesuaikan di `lib/collectors.py`.
- **Sistem**: `/proc/loadavg`, `/proc/meminfo`, `/proc/uptime`,
  `shutil.disk_usage("/")`; service via `systemctl is-active`.
- **Sync**: laporan run JSON di `sync_runs_dir`
  (`<nama>-<timestamp>.json`); dibaca apa adanya, tidak diparse ulang.
- **Top domain / top klien** di `/live` dibaca dari agregat log per query
  (dnstap; file `dnstap_aggregates`, ditulis `cegatan-dnstap-collector` tiap
  30 detik, jendela 60 menit). Bila file belum ada atau basi (>5 menit),
  endpoint mengembalikan list kosong + penjelasan, bukan data karangan.
- **QPS** (`qps` + `blocked_qps` di `/live` dan `/summary`) UTAMA dari
  dnstap: collector menghitung query 60 detik terakhir / 60 (bucket per
  detik, ditulis ke `aggregates.json` tiap 30 detik) -- real-time,
  independen dari kunjungan dashboard. Fallback ke `stats_minute` (delta
  dua snapshot terakhir / delta detik) bila dnstap belum aktif/basi.
  Dulu QPS hanya dari `stats_minute` dan tidak jalan normal: riwayat
  hanya tersimpan saat Ringkasan dibuka (`/live` tidak menyimpan),
  sehingga gap berjam-jam; counter dnsdist me-reset tiap restart daemon
  (delta negatif). Kini `/live` juga menyimpan agregat menit (seperti
  `/summary`), dan `qps_from_history` menangani reset counter (delta
  negatif -> pakai total terbaru, bukan negatif).
  Catatan: `blocked` dari dnsdist selalu 0 (blokir via SpoofAction, bukan
  rule-drop); `blocked_qps` yang benar berasal dari dnstap.
- **Riwayat QPS terkompresi + retensi seminggu** (`qps_history`):
  `/live` dan `/summary` menyimpan QPS final per menit ke tabel
  `qps_history` -- bentuk mampat, hanya 3 kolom (`ts`, `qps`,
  `blocked_qps`), 1 baris/menit, jauh lebih kecil dari `stats_minute`
  (7 kolom counter kumulatif). Retensi 7 hari: baris lebih tua dari 7
  hari dihapus otomatis tiap menit baru (`prune_old_stats`), berlaku
  juga untuk `stats_minute` (dulu tumbuh tanpa batas). Maksimal ~10.080
  baris/minggu bila dashboard terus diakses; bila dashboard jarang
  dibuka, baris lebih sedikit (hanya menit saat endpoint dipanggil).
- **Grafik QPS per rentang** (`GET /api/v1/qps-history?range=today|48h|7d`,
  default `today`): data per menit di `qps_history` diagregasi
  (dirata-rata) ke bucket supaya grafik tetap ringan -- makin panjang
  rentang, makin besar bucket, makin sedikit titik (Hari ini=5 mnt,
  48 jam=15 mnt, 7 hari=60 mnt). Mengembalikan `points` (tiap bucket:
  `ts`, `masuk`, `terus`, `blokir`) + `kini`/`rata`/`puncak` (total dan
  terblokir, dihitung dari data mentah per menit supaya puncak tidak
  hilang karena perataan) + `bucket_minutes` + `count`. Rentang tak
  dikenal kembali ke `today`. Kartu "Grafik QPS" di Live Monitor memakai
  endpoint ini (tombol Hari ini / 48 jam / 7 hari, refresh tiap 60
  detik); grafik live 5-detik yang lama diganti model ini.
- **Domain terblokir terbanyak + jumlah per domain**
  (`GET /api/v1/top-blocked?range=today|7d`, default `today`):
  hitungan kumulatif per domain dari log per query (dnstap) — menjawab
  "xvideos.com berapa banyak, pornhub.com berapa banyak", bukan cuma
  nama domain #1. Sumber: `blocked-daily.json` (ditulis
  `cegatan-dnstap-collector` tiap 30 detik, di direktori yang sama
  dengan `aggregates.json`; bertahan walau collector di-restart) +
  arsip `blocked-YYYY-MM-DD.json` 7 hari terakhir (dibuat tiap tengah
  malam WIB; arsip lebih lama dihapus). `today` = hari ini saja;
  `7d` = jumlah 7 hari terakhir. Mengembalikan `domains` top 20
  (`{domain, count, pct}` — `pct` = persen dari total) + `total` +
  `date` + `range` + `note` (bila file harian belum ada). Kartu
  "Domain Terblokir Terbanyak" di Statistik DNS memakai endpoint ini
  (tabel Domain + Jumlah Terblokir + %, tombol Hari ini / 7 hari);
  Ringkasan menampilkan top 5 hari ini. Catatan: hitungan mulai dari
  collector versi baru dijalankan — hari-hari sebelum deploy tidak
  punya data (bukan 0 palsu, melainkan `note`).
- **"Terblokir" di Ringkasan/Live/Statistik** juga dari dnstap
  (`blocked_queries`, jendela 60 menit) + rasio dari jendela yang sama,
  bukan dari dnsdist rule-drop (selalu 0). `total_queries` tetap total
  kumulatif dnsdist ("sejak layanan jalan").
- **"Jumlah record" di kartu Sync** (`last_sync.records`): laporan run
  sync kini selalu membawa field `records` (sukses = `jumlah_baru`,
  unchanged = nilai terakhir yang dipertahankan, ditahan = `jumlah_baru`);
  bila laporan run lama tidak punya angka itu, backend memperkaya dari
  `sync-status.json` (`records`). Sebelumnya laporan "unchanged" tidak
  membawa jumlah record sehingga frontend tampil "—".
- **Halaman Statistik (`/stats/dns`)**: field yang dulu kosong kini
  diisi dari sumber yang tersedia: perincian qtype (A/AAAA/MX/TXT) dari
  dnstap (`qtypes`, jendela 60 menit) -- dnsdist web API tidak punya
  hitungan per qtype; domain terblokir terbanyak dari dnstap
  (`top_blocked_domains[0]`); penolakan rate limit dari dnsdist
  `dyn-blocked`; jawaban kosong dari dnsdist `empty-queries`; kode
  respons (NOERROR/NXDOMAIN/SERVFAIL) dari frontend dnsdist
  (`frontend-*`) karena Unbound tidak melaporkan servfail/nxdomain di
  stats ini. Yang TETAP kosong (genuinely tidak tersedia): gagal
  validasi DNSSEC (Unbound/dnsdist tidak melaporkan bogus), latensi p95
  (hanya rata-rata), koneksi ke Unbound, ukuran cache (Unbound tidak
  melaporkan `mem.cache.*`).

## /metrics (Prometheus)

`GET /metrics` — teks Prometheus, tanpa login, dibatasi allowlist
`[metrics]` (default hanya localhost). Metrik yang diekspos HANYA agregat:

- `cegatan_dns_queries_total{component="dnsdist"}` (counter)
- `cegatan_dns_blocked_total`, `cegatan_dns_allowed_total`
- `cegatan_dns_cache_hits_total`, `cegatan_dns_recursed_total`,
  `cegatan_dns_servfail_total`
- `cegatan_dnsdist_up`, `cegatan_unbound_up`, `cegatan_bird_up`,
  `cegatan_bgp_established`, `cegatan_rtbh_routes` (gauge; -1 bila tak terbaca)
- `cegatan_cdb_entries{source="kominfo"}`, `cegatan_sync_age_seconds`
- `cegatan_system_load1`, `cegatan_system_mem_used_pct`,
  `cegatan_system_disk_used_pct`

Label HANYA dimensi kecil/stabil (`component`, `source`). **Nama domain
dan IP klien tidak pernah jadi label.** Contoh scrape config tersedia di
`GET /api/v1/metrics-status`.

## Skema DB (`schema.sql`)

Tabel: `users`, `sessions`, `acl`, `whitelist`, `rtbh_custom`,
`blacklist_sources`, `audit_log`, `sync_runs`, `stats_minute`.
Lihat `schema.sql` untuk definisi lengkap. Audit log tidak bisa dihapus
dari dashboard (tidak ada endpoint hapus).

## Halaman & static

- `/` → `dashboard/templates/index.html` (milik subagent frontend; bila
  belum ada, backend menyajikan halaman fallback minimal).
- `/static/*` → `dashboard/static/*` (CSS/JS/logo milik subagent frontend).
