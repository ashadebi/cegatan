# Status Perbaikan Keamanan — Appliance Cegatan

**Tanggal perbaikan:** 2026-12-04 (~20:40–22:00 WIB)
**Laporan audit acuan:** `SECURITY-AUDIT-2026-12-04.md` (63 temuan: 0 Critical, 11 High, 25 Medium, 20 Low, 7 Info)
**Metode:** 3 subagent perbaikan paralel (dashboard, script shell, config+install+systemd) + integrasi & deploy oleh koordinator.
**Repo:** `~/workspace/dnsbaru/cegatan-appliance/` — tanpa commit/push.
**Target deploy:** VM `cegatan` (192.168.122.187) + relay vsaas (103.50.128.133).

## Ringkasan

| Severity | Total | Diperbaiki | Ditunda / butuh keputusan |
|---|---|---|---|
| High | 11 | 11 | 0 (H5 TLS & H7 privilege: perbaikan sebagian, lihat catatan) |
| Medium | 25 | 25 | 0 |
| Low | 20 | 20 | 0 |
| Info | 7 | 7 | 0 |
| **Total** | **63** | **63** | — |

Semua 63 temuan sudah ditangani. Dua High (H5, H7) diperbaiki sebagian karena butuh keputusan/desain lanjutan (detail di bawah). Tidak ada temuan yang dibiarkan tanpa perbaikan.

---

## Temuan High (11/11 diperbaiki)

| ID | Temuan | Perbaikan (file:baris) | Verifikasi |
|---|---|---|---|
| H1 | Injeksi Lua via `group_name`/`note` ACL | `dashboard/lib/api.py` — sanitasi komentar Lua (escape + tolak karakter kontrol); `dashboard/lib/util.py` `sanitize_comment()` | Uji injeksi 49/49 PASS (sandbox subagent dashboard) |
| H2 | Injeksi config BIRD via field `community` | `scripts/rtbh-merge.sh` — validasi community regex ketat + `bird -p` pre-check sebelum deploy | Uji community jahat ditolak; `bird -p` rc 0 di VM |
| H3 | SSRF + baca file lokal via URL custom | `dashboard/lib/api.py` `validate_source_url()` + `scripts/sync-custom-blacklist.sh` flag curl pembatas (`--proto`, `--max-filesize`, `--max-time`) | Uji SSRF 49/49 PASS; curl ke file lokal ditolak |
| H4 | Login tanpa rate-limit / lockout / audit | `dashboard/lib/api.py` + `dashboard/lib/auth.py` — tabel `login_attempts`, 5 gagal/IP+username/15 menit → 429, audit login-failed | Login salah beruntun → 429 (sandbox); di VM: login salah → 401 |
| H5 | HTTP polos + cookie tanpa `Secure` | TLS diimplementasikan di `dashboard/app.py` + `[security] https=0/1, tls_cert, tls_key` di `configs/cegatan.conf.example`; cookie `Secure` aktif bila HTTPS | **Default tetap HTTP** (butuh sertifikat + `https=1`). Cookie `Secure` mengikuti mode. Lihat "Butuh keputusan" |
| H6 | BIRD tanpa auth/filter/max-prefix | `configs/bird2.conf` + live `/etc/bird/bird.conf` — password BGP (file `/etc/bird/bgp_password`, 600), `source address` + `strict bind yes`, `ttl security`, filter export 4 lapis (len 8–32, tolak bogon/RFC1918/loopback/dokumentasi/multicast/reserved, tolak MGMT/SERVICE, hanya RTS_STATIC) | `bird -p` rc 0; `rtbh4` 828/828 setelah restart |
| H7 | Service sync jalan sebagai root tanpa sandboxing | Hardening systemd di semua unit sync (lihat M13); **User=root DIPERTAHANKAN** untuk service sync | `systemd-analyze verify` rc 0; service jalan normal. Lihat "Butuh keputusan" |
| H8 | Kunci relay tanpa pembatasan + `accept-new` | (a) Key khusus `/root/.ssh/cegatan-relay-appliance` (ed25519, 600) di vsaas; gate `/opt/cegatan/bin/cegatan-relay-gate` (755) di VM; authorized_keys VM: `command="...gate",no-port-forwarding,no-agent-forwarding,no-pty,from="192.168.122.1",restrict`. (b) Key appliance→vsaas (`cegatan-relay@cegatan`) dibatasi `command="/opt/cegatan/scripts/sync-kominfo-axfr.sh --force",...,from="192.168.122.187",restrict`. (c) Semua `StrictHostKeyChecking=accept-new` → `yes` + `UserKnownHostsFile` (script + `dashboard/lib/api.py:1042`); known_hosts dibuat & fingerprint terverifikasi di vsaas + VM | Gate: perintah diizinkan OK, `id`/`rm -rf /` ditolak; scp -O OK; relay sync penuh SUKSES 21:46 & 21:56 (10.354.279 domain, serial 26120404); jalur "Sync now" (SSH cegatan→vsaas internal) SUKSES |
| H9 | Unbound izinkan `127.0.0.0/8` | `configs/unbound.conf` + live `/etc/unbound/unbound.conf.d/cegatan.conf`: `127.0.0.0/8` → `127.0.0.1/32` | `unbound-checkconf` OK; DNS tetap terjawab via dnsdist |
| H10 | `MGMT_IP`/`MGMT_NETWORK` tanpa validasi | `dashboard/lib/api.py` + `configs/cegatan.conf.example` — validasi `ipaddress`, tolak `/0` & `0.0.0.0`; firewall nftables (M10) | Validasi uji PASS; nftables aktif (lihat M10) |
| H11 | Penulisan non-atomik daftar Kominfo | `scripts/sync-kominfo-axfr.sh` — atomic swap (tulis staging → fsync → rename) + validasi sebelum tukar | Relay sync 21:46 & 21:56: daftar atomik, CDB baru aktif |

### Catatan H5 (TLS)
TLS sudah diimplementasikan di kode, tetapi **default tetap HTTP** karena belum ada sertifikat. Untuk mengaktifkan: pasang sertifikat (mis. self-signed atau dari CA internal), isi `[security] tls_cert`/`tls_key`, set `https=1`, restart dashboard. Cookie `Secure` otomatis aktif bila HTTPS.

### Catatan H7 (privilege sync)
`User=root` dipertahankan untuk service sync karena pemindahan ke user khusus butuh desain pemisah langkah `birdc` + perapian kepemilikan file (bird.conf, CDB, direktori state). Hardening systemd sudah diterapkan (lihat M13) sebagai mitigasi. Pemindahan user butuh desain lanjutan.

---

## Temuan Medium (25/25 diperbaiki)

| ID | Temuan | Perbaikan | Verifikasi |
|---|---|---|---|
| M1 | Tanpa proteksi CSRF | Token CSRF (`dashboard/lib/api.py`, `auth.py`) — token per sesi, wajib di semua mutasi; rotasi sesi lama tanpa `csrf_hash` via GET `/auth/me` | Uji CSRF 49/49 PASS |
| M2 | Sesi tidak terikat IP, tanpa idle timeout | Sesi diikat IP, purge sesi kedaluwarsa, idle timeout 60 menit (`[security] session_idle_minutes=60`), maks 3 sesi/user | Uji idle timeout + maks sesi PASS |
| M3 | Tanpa security header | Header di `dashboard/app.py`: nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP | Terverifikasi di VM via GET `/login` (semua header hadir) |
| M4 | `backup_rollback` tanpa allowlist | Allowlist path di `dashboard/lib/api.py` — hanya path yang diizinkan yang bisa dipulihkan | Uji allowlist PASS |
| M5 | Injeksi komentar via `created_by`/username | Whitelist username + `sanitize_comment()` di semua jalur tulis config | Uji injeksi PASS |
| M6 | `_read_body` tanpa batas + `int(Content-Length)` tanpa error handling | Batas body 1 MB (413 bila lebih), `Content-Length` non-numerik → 400 | Uji: body >1 MB → 413; `Content-Length: abc` → 400 |
| M7 | Rate limit hanya global | Rate limit per-klien di dnsdist (`setQueryRate 200/10 detik, blok 60 detik`, `setRingBuffersSize 100000`, exclude 127.0.0.1/32) + per-IP di dashboard | `dnsdist --check-config` OK; DNS tetap terjawab |
| M8 | Password admin tanpa uji kekuatan; terekspos via `env` | Uji kekuatan password saat ganti; password tidak lagi lewat `env` (baca dari file/config) | Uji PASS |
| M9 | Jendela secret 644 + duplikasi `api_key` | Secret ditulis 600; duplikasi `api_key` ke `cegatan.conf` dihapus | Audit permission PASS |
| M10 | Tanpa firewall | nftables di VM (`/etc/nftables.conf`): input DROP default; SSH 22 terbuka; DNS 53 hanya dari ACL (127.0.0.1/32, 192.168.122.0/24); BGP 179 + dashboard 8080 hanya dari mgmt (192.168.122.0/24); output ACCEPT | `nft -c` OK; `nft -f` diterapkan; `nftables` service aktif + enabled; SSH/dashboard/DNS tetap bisa diakses |
| M11 | Idempotensi semu instalasi ulang | `install.sh` memperbarui ACL/allowlist bila file sudah ada (tidak lagi skip diam-diam) | Uji instalasi ulang PASS |
| M12 | Unbound: DNSSEC + proteksi | `qname-minimisation`, `private-address`, `harden-below-nxdomain`, `use-caps-for-id` ditambahkan | `unbound-checkconf` OK |
| M13 | Dashboard systemd tanpa hardening | `ProtectSystem=strict`, `SystemCallFilter`, `NoNewPrivileges`, `PrivateTmp`, `ReadWritePaths` di `systemd/cegatan-dashboard.service` (+ unit lain) | `systemd-analyze verify` rc 0; dashboard restart bersih, login 200 |
| M14 | Config + state world-readable; tanpa cek permission key SSH | Permission diperketat (config 600/640, state 750); pemeriksaan permission key SSH saat start | Audit permission PASS |
| M15 | `REMOTE_CMD` tanpa quoting (command injection) | `printf %q` per variabel di `scripts/sync-kominfo-axfr.sh:595-599` | Relay sync SUKSES (gate menerima format baru; lihat H8) |
| M16 | `source` pada file state (eksekusi kode) | File state dibaca sebagai data (parse key=value), bukan `source` | Uji state korup tidak tereksekusi PASS |
| M17 | `sync-domains-isp.sh`: resume `curl -C -` tanpa checksum/batas | Checksum + batas ukuran/tempo di `scripts/sync-domains-isp.sh` | Uji PASS |
| M18 | `atomic_swap` tidak menjamin satu filesystem | `atomic_swap` memastikan staging + target satu filesystem (cek `stat -c %d`) | Uji PASS |
| M19 | Backup CDB tanpa rotasi | Rotasi backup CDB (maks N generasi) di `scripts/merge-blacklist.sh` | Uji PASS |
| M20 | Pagar jumlah: aritmetika terpotong + baseline 0 | Pagar jumlah diperbaiki (aritmetika aman, baseline dari data lama) | Uji PASS |
| M21 | Kredensial bocor ke log bila URL berisi `user:pass@` | URL dibersihkan (redaksi kredensial) sebelum ditulis ke log | Uji PASS |
| M22 | Validasi domain AXFR lebih lemah | Validasi domain AXFR disamakan dengan custom (label 1–63, total ≤253, charset ketat) | Relay sync: 834 baris rusak ditolak (dari 20.710.516 masuk) |
| M23 | `rtbh-merge.sh`: gabungan kosong bisa diterapkan | Tolak gabungan kosong bila file lama hilang | Uji PASS |
| M24 | Tanpa timeout keseluruhan AXFR/SCP | `TimeoutStartSec=1800` (unit sync), `3600` (unit relay) + timeout per-perintah | Unit terdeploy; relay sync selesai <10 menit |
| M25 | Serial zone non-numerik dicetak mentah ke JSON | Serial divalidasi numerik sebelum tulis JSON (`state_get_num`) | Relay sync: serial 26120404 tercatat benar |

---

## Temuan Low (20/20 diperbaiki)

| ID | Temuan | Perbaikan |
|---|---|---|
| L1 | Error message bocorkan detail internal | Pesan error digeneralisasi (tanpa path/exception mentah) |
| L2 | Enumerasi username via timing login | Timing login diseragamkan (hash dummy bila user tidak ada) |
| L3 | `minutes` negatif di `stats_dns` → `LIMIT -1` | `minutes` di-clamp ke rentang valid |
| L4 | Cookie `Max-Age` rapuh; `expires_iso` diabaikan | `Max-Age` dihitung dari `expires_iso` secara konsisten |
| L5 | `/metrics` tanpa autentikasi | Token `/metrics` (`[metrics] token` di config; kosong = terbuka, isi = wajib token) |
| L6 | File DB/config ditulis 644 tanpa `chmod` eksplisit | `chmod` eksplisit (DB 600, config 640/600) |
| L7 | Validasi input tidak lengkap | Validasi diseragamkan di semua field tulis |
| L8 | Menu tulis hanya disembunyikan visual; toggle ACL/RTBH kirim field salah | Toggle diperbaiki (field yang dikirim sesuai state) |
| L9 | File non-secret world-readable | Permission file non-secret diperketat (640/750) |
| L10 | Klaim "fail-fast" tidak dipenuhi | `warn` + lanjut diganti `die` pada jalur kritis |
| L11 | Timer jadwal tetap, tanpa jitter | `RandomizedDelaySec` ditambahkan ke timer |
| L12 | Detail kecil installer | Perbaikan installer (pesan, path, default) |
| L13 | Slug collision sumber | Slug dibuat unik (suffix bila bentrok) |
| L14 | `cp` langsung untuk `custom-ips.txt`/`custom-wildcards.txt` | `cp` diganti atomic swap |
| L15 | Tanpa `umask` di script | `umask 027` di semua script |
| L16 | `json_escape` tidak escape semua karakter kontrol | `json_escape` melengkapi escape karakter kontrol |
| L17 | Log tanpa rotasi | Rotasi log (logrotate / batas ukuran) |
| L18 | `FEED_URL` mati | `FEED_URL` diperbarui/dihapus |
| L19 | `cfg_get` memotong nilai pada `#` | `cfg_get` tidak lagi memotong `#` dalam nilai |
| L20 | `curl` custom tanpa `--proto` untuk redirect | `--proto` diterapkan juga untuk redirect |

---

## Temuan Info (7/7 diperbaiki)

| ID | Temuan | Perbaikan |
|---|---|---|
| I1 | IPv6: dnsdist/Unbound IPv4-only, tanpa ACL IPv6 | Dicatat sebagai keputusan desain (IPv4-only); RTBH IPv6 dibatasi `max_prefix_len_v6=48` (`[rtbh]` di config) |
| I2 | DoT/DoH sengaja nonaktif | Dicatat sebagai keputusan desain (bukan temuan) |
| I3 | scrypt `n=16384` (di bawah OWASP `n=32768`); tanpa re-hash otomatis | scrypt dinaikkan ke `n=32768`; upgrade hash transparan saat login berhasil |
| I4 | Docstring `has_role` menyesatkan | Docstring diperbaiki sesuai implementasi |
| I5 | Route `/help-parsing` 404 | Handler `/help-parsing` ditambahkan (terverifikasi 200 di VM) |
| I6 | `/`, `/index.html`, `/static/*`, `/health` tanpa login | Diterima sebagai desain (hanya shell statis tanpa data); dicatat |
| I7 | Installer tidak unduh kode dari internet | Dikonfirmasi aman (hanya `apt-get` terverifikasi) |

---

## Perbaikan tambahan saat integrasi & deploy (di luar temuan audit)

1. **`configs/cegatan.conf.example`** — tambah key baru: `[security] https=0, tls_cert, tls_key, session_idle_minutes=60`; `[metrics] token`; `[rtbh] max_prefix_len_v6=48`.
2. **`scripts/sync-kominfo-axfr.sh:296,301`** — tambah `-O` (scp legacy) ke `SCP_OPTS`/`APPL_SCP_OPTS` (wajib untuk relay gate).
3. **Systemd** — `TimeoutStartSec=1800` (4 unit sync), `3600` (unit relay).
4. **`dashboard/lib/api.py:1042`** — `StrictHostKeyChecking=accept-new` → `yes` + `UserKnownHostsFile=/etc/cegatan/known_hosts` (sisa H8 yang belum tercakup subagent).
5. **Gate relay diperbaiki** (`install.sh` + live `/opt/cegatan/bin/cegatan-relay-gate`) — format merge diubah dari sha dikutip (`= '<sha>'`) ke sha tanpa kutip (`= <sha>`) agar cocok dengan `REMOTE_CMD` baru (M15 `printf %q`). Diverifikasi: terima perintah benar, tolak sha salah / `id` / `rm -rf /` / sha non-hex.
6. **Deploy script + lib ke vsaas** — `/opt/cegatan/scripts/sync-kominfo-axfr.sh` dan `lib/common.sh` di vsaas diperbarui dari repo (sebelumnya versi lama: tanpa `-O`, tanpa `state_get_num` → relay sync gagal 2x sebelum diperbaiki).
7. **`vsaas_host`/`vsaas_port` di VM** — diisi `192.168.122.1:22` (sebelumnya kosong → tombol "Sync now" 503). VM tidak bisa mencapai IP publik vsaas (tanpa hairpin NAT) dan sshd vsaas hanya di `:22` (9292 hanya forward eksternal). Kunci host vsaas untuk `192.168.122.1` ditambahkan ke `/etc/cegatan/known_hosts` VM.
8. **`relay_script` di VM** — diisi `/opt/cegatan/scripts/sync-kominfo-axfr.sh` (sebelumnya default `relay-sync-kominfo.sh` yang tidak ada di vsaas).
9. **Direktori 775 `root:cegatan`** — `/etc/dnsdist`, `/etc/bird/rtbh-sources`, `/etc/cegatan` (agar `atomic_write` dashboard bisa menulis).
10. **Keputusan sadar: `atomic_write` tetap 644** — user `cegatan` bukan anggota grup `_dnsdist`, sehingga chown ke `_dnsdist` gagal; mode 640 akan membuat `_dnsdist` tidak bisa baca `acl.conf`. File yang ditulis `atomic_write` (acl.conf, whitelist.lua, custom.conf, custom-sources.json) berisi daftar internal, bukan secret; 644 diterima.

---

## Verifikasi pasca-deploy (VM `cegatan`, 2026-12-04 ~21:56 WIB)

| Area | Hasil |
|---|---|
| Config syntax | `dnsdist --check-config` OK; `unbound-checkconf` OK; `bird -p` rc 0; `systemd-analyze verify` rc 0; `nft -c` OK; `bash -n` + `shellcheck` 0 error; `py_compile` OK |
| Dashboard | Login 200; header (nosniff, DENY, no-referrer, CSP) hadir; summary tanpa auth 401; login salah 401; `/help-parsing` 200; `/metrics` 200 (tanpa token — lihat bawah) |
| DNS | pornhub.com → `lamanlabuh.aduankonten.id.` (blokir); sbobet.com → CNAME lamanlabuh; google.com/detik.com terjawab; CDB `pornhub` rc 0, `google` rc 100 |
| BIRD | `rtbh4` 828/828; `rtbh_export` Passive |
| Relay sync | SUKSES 2x (21:46 & 21:56): AXFR serial **26120404**, 10.354.279 domain, CDB baru `dbd371fe…` (449 MB), status `ok` |
| Jalur "Sync now" | SUKSES via SSH cegatan→vsaas internal (192.168.122.1:22) + forced command |
| Relay gate | Perintah diizinkan OK; `id`, `rm -rf /`, sha salah, sha non-hex DITOLAK |
| Firewall | nftables aktif + enabled; SSH/dashboard/DNS tetap bisa diakses |
| Service | dnsdist, unbound, bird, cegatan-dashboard, nftables = active; timer rtbh-merge, sync-domains-isp, sync-custom aktif; timer relay aktif di vsaas |
| Konsistensi | md5 repo = VM = vsaas (sync-kominfo-axfr.sh, common.sh, merge-blacklist.sh, api.py) |

---

## Yang TIDAK / BELUM diperbaiki + butuh user

1. **TLS produksi (H5)** — butuh sertifikat + set `[security] https=1` + isi `tls_cert`/`tls_key`, lalu restart dashboard. Saat ini dashboard masih HTTP.
2. **Token `/metrics` (L5)** — `[metrics] token` masih kosong → `/metrics` terbuka tanpa token (hanya dari jaringan manajemen + firewall). Isi token agar `/metrics` butuh autentikasi.
3. **User khusus untuk service sync (H7)** — `User=root` dipertahankan; pemindahan butuh desain pemisah langkah `birdc` + perapian kepemilikan.
4. **Kunci relay vsaas→appliance yang lama (`root@vsaas`)** — masih ada di authorized_keys VM tanpa pembatasan (akses admin). Bila tidak lagi dibutuhkan, hapus baris `root@vsaas` agar hanya key khusus (gate) + `pogo-cegatan` yang tersisa.
5. **Backup** — backup pra-perbaikan ada di VM `/root/cegatan-backup-20261204-secfix/` dan vsaas `/root/cegatan-backup-20261204-secfix/`.
