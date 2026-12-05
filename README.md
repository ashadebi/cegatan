# Cegatan — Appliance DNS Filtering (dnsdist + Unbound + BIRD2)

Cegatan (dari bahasa Jawa *nyegat* — mencegat) adalah appliance DNS
filtering mandiri untuk ISP: memblokir domain berbahaya/terlarang di
lapisan DNS, mengekspor prefix blackhole (RTBH) ke router via BGP, dan
menyediakan dashboard operator untuk semuanya.

Inti layanan — dibangun dari nol, **tanpa memakai kode/binary zet-dns**:

| Lapisan | Peran |
|---|---|
| **dnsdist** (port 53) | Pintu depan. ACL klien, whitelist, lookup blacklist CDB, spoof CNAME ke sinkhole, rate limit global. |
| **Unbound** (127.0.0.1:5353) | Rekursor di belakang dnsdist. DNSSEC penuh, cache + prefetch. Hanya menerima query dari dnsdist. |
| **BIRD2** (AS 65001, port 179) | Penampung route blackhole statis + sesi BGP pasif ke router. Export hanya tabel RTBH. |
| **Dashboard** (port 8080) | Web UI operator: ringkasan, monitor, ACL, blacklist, whitelist, RTBH, metrik, uji DNS, log/audit, sistem. |
| **Sync** (timer systemd) | Tarik daftar Kominfo (via relay host), unduh domains_isp Komdigi, sync blacklist custom, gabung RTBH. |

## Arsitektur dan alur data

```
Klien (jaringan pelanggan / manajemen)
        │  UDP/TCP 53
        ▼
┌──────────────────────── dnsdist ────────────────────────┐
│ ACL (default-deny, /etc/dnsdist/acl.conf)               │
│  → whitelist (SuffixMatch, /etc/dnsdist/whitelist.lua)  │
│       cocok → teruskan ke recursor (lewati CDB)         │
│  → lookup trustpositif.cdb (SATU file, reload tiap 300 dtk)   │
│       cocok (nama / suffix) → CNAME lamanlabuh...       │
│  → tidak cocok → teruskan ke recursor                   │
└───────────────┬────────────────────────┬────────────────┘
                │                        │
                ▼                        ▼
        Unbound 127.0.0.1:5353   Sinkhole: lamanlabuh.aduankonten.id
        (rekursor, DNSSEC)        → 139.255.196.196, 182.23.79.195
```

Alur blacklist (SATU file efektif — lihat "Blacklist: dua metode + satu file"):

```
Slave Kominfo (10.1.1.34, zone trustpositifkominfo)
        │  AXFR via SSH (hanya relay host yang bisa)
        ▼
relay host (timer tiap 30 menit, serial-triggered)
        │  scp daftar + picu merge DI appliance
        ▼
Appliance: /var/lib/cegatan/lists/kominfo-domains.txt ──┐
Appliance: /var/lib/cegatan/lists/custom-domains.txt ───┼─► merge-blacklist.sh
                                                         │   (dedup, manifest)
                                                         ▼
                                              /var/lib/dnsdist/trustpositif.cdb
                                              (dnsdist baca ulang tiap 300 dtk)
```

Alur RTBH:

```
domains_isp (828 IPv4 → /32) ───────────┐
Entri custom (dashboard, menu RTBH) ────┼─► /etc/bird/rtbh-sources/*.conf
                                         │        │
                                                  ▼
                                   rtbh-merge.sh → /etc/bird/kominfo_blackhole.conf
                                                  │  (birdc configure)
                                                  ▼
                                   BIRD2 tabel rtbh4 → BGP export ke router
                                   (community (65001,666), nexthop 192.0.2.1)
```

## Persyaratan

- Mesin Debian **12 atau 13** fresh (VM/bare metal, 2 vCPU, 4 GB RAM, 40 GB disk).
  **Ubuntu ditolak installer** — layout paket dan nama service berbeda.
- IP manajemen statis + akses internet saat instalasi (apt).
- Akses root.
- Untuk relay: mesin relay host (Debian 12/13) dengan key SSH ke slave Kominfo.

## Instalasi (appliance)

```bash
# Sebagai root, dari root repo cegatan-appliance:
./install.sh
```

Installer menanyakan (Enter = default; semua bisa di-override via env,
lihat header `install.sh`):

| Pertanyaan | Default | Keterangan |
|---|---|---|
| IP manajemen | terdeteksi dari default route | Router-id BIRD + listen dashboard |
| Jaringan manajemen (CIDR) | terdeteksi dari interface | ACL DNS awal + allowlist Prometheus |
| Host slave Kominfo | `10.1.1.34` | Untuk sync langsung (bila diaktifkan) |
| User SSH slave | `root` | |
| URL domains_isp | `https://trustpositif.komdigi.go.id/assets/db/domains_isp` | |
| Username admin dashboard | `admin` | |
| Password admin dashboard | *(ditanya tanpa echo, 2x)* | **Minimal 12 karakter**; ditolak bila sama dengan username/`admin`/`cegatan`. Disalurkan ke `--create-admin` via file sementara mode 600 (bukan env/argv — lihat "Keamanan"). |
| Sync-kominfo langsung? | `tidak` | Default **tidak** — pakai relay host |

Yang dilakukan installer (idempotent — aman dijalankan ulang):

1. Cek root + Debian 12/13; install paket: `dnsdist unbound bird2 python3
   tinycdb dnsutils curl ca-certificates sudo unbound-anchor iproute2
   openssh-client` (+ `prometheus-node-exporter` opsional, gagal = lanjut).
2. Buat user `cegatan` (system, nologin) + masukkan ke grup `systemd-journal`.
3. Buat direktori + deploy config (`/etc/dnsdist/dnsdist.conf`,
   `/etc/unbound/unbound.conf.d/cegatan.conf`, `/etc/bird/bird.conf`
   dengan router-id = IP manajemen, `/etc/cegatan/cegatan.conf` dari
   example bila belum ada). File lama di-backup `*.bak-<timestamp>`.
   Direktori yang ditulis dashboard (`/etc/dnsdist`,
   `/etc/bird/rtbh-sources`, `/etc/cegatan`) dibuat **775
   `root:cegatan`** — dashboard menulis via `atomic_write` (temp file
   di direktori yang sama lalu rename); mode 755 `root` membuat menu
   tulis dashboard gagal diam-diam.
4. Deploy `scripts/` ke `/opt/cegatan/scripts/` (mode 755) + symlink
   `sync-custom` → `sync-custom-blacklist.sh`; deploy `dashboard/` ke
   `/opt/cegatan/dashboard/` (+ `py_compile`).
5. Deploy unit systemd + drop-in BIRD (`192.0.2.1/32` di `lo`, wajib agar
   route RTBH diterima) + drop-in dnsdist (`LimitNOFILE=65535`).
6. Buat file awal: `acl.conf` (127.0.0.1/32 + jaringan manajemen),
   `whitelist.lua` (node kosong), `custom-sources.json` (`[]`),
   `rtbh-sources/{kominfo,domains-isp,custom}.conf` (kosong),
   `kominfo_blackhole.conf` (kosong), `merge-manifest.json` (`{}`).
   Mode awal: `acl.conf`/`whitelist.lua` **640 `cegatan:_dnsdist`**,
   `custom-sources.json` **640 `cegatan:cegatan`**, lapis RTBH +
   `kominfo_blackhole.conf` + `merge-manifest.json` **640
   `root:cegatan`** (atau `cegatan:cegatan` untuk `custom.conf`).
   CDB tetap **644** (dibutuhkan `_dnsdist`), `root.key` tetap 664.
   Catatan: dashboard menulis ulang file-file itu via `atomic_write`
   yang memaksa mode 644 — mode 640 di sini adalah keadaan awal yang
   benar; perbaikan `atomic_write` ada di sisi dashboard.
7. Generate secret dnsdist (`api.key`, `webserver.key`, `console.key`,
   mode 640 `root:_dnsdist`, dari `/dev/urandom`, **tidak pernah dicetak**)
   + tulis `api_key` ke `[dnsdist]` di `cegatan.conf`. Temp file secret
   dibuat dengan `umask 077` lalu `chmod 640` **sebelum** `mv` — secret
   tidak pernah terlihat mode 644 walau sesaat.
8. Buat CDB placeholder kosong (mode **644**) agar dnsdist bisa start
   sebelum sync pertama.
9. `unbound-control-setup` (bila kunci belum ada) + `unbound-anchor`
   (bila `root.key` belum ada) + perbaiki kepemilikan `root.key`
   (`root:unbound`, 664 — pernah gagal *Permission denied* saat 660).
   Kunci **kontrol** Unbound (`unbound_control.key`/`.pem`) ditegakkan
   **600 `root:root`**; kunci server tidak diubah (dibaca daemon).
10. Buat key relay appliance → relay host (`/etc/cegatan/relay_ssh_key`,
    ed25519, 600, milik `cegatan`); pubkey dicetak di akhir instalasi.
    Pasang juga gate paksa relay (`/opt/cegatan/bin/cegatan-relay-gate`,
    755) untuk key relay host → appliance (lihat "Prasyarat SSH").
11. Generate **password BGP** acak (base64 24 byte dari `/dev/urandom`,
    simpan di `/etc/bird/bgp_password`, **600 `root:root`**) +
    substitusikan ke `bird.conf` sebagai `password "..."`; tulis
    `/etc/bird/rtbh-guard.conf` (644) berisi `MGMT_NETWORKS` +
    `SERVICE_IPS` dari jawaban instalasi. Router **harus** memakai
    password yang sama + `ttl security` aktif. Nilai password hanya
    ada di file itu — jangan catat di README/tiket.
12. Pasang shim (`/opt/cegatan/bin/{birdc,unbound-control,systemctl}` —
    hanya meneruskan perintah yang diizinkan) + sudoers
    `/etc/sudoers.d/cegatan-dashboard` (validasi `visudo -c`).
13. Validasi config (`dnsdist --check-config` **sebagai `_dnsdist**`,
    `unbound-checkconf`, `bird -p`); gagal = instalasi gagal.
    Installer **menolak melanjutkan** bila placeholder
    `__BGP_PASSWORD__` masih tersisa di `bird.conf`.
14. Validasi config dashboard (`app.py --check-config`) — **gagal =
    instalasi gagal** (dashboard adalah penentu; dulu hanya peringatan).
    Buat/reset user admin (password via file sementara 600, bukan
    env/argv). Output pemeriksaan: `/var/lib/cegatan/check-config.json`.
15. Pasang **firewall nftables** (default-aktif; skip via env
    `CEGATAN_FIREWALL=tidak`): input default DROP; 53 hanya dari ACL,
    179 + 8080 hanya dari jaringan manajemen, SSH 22 terbuka, output
    tidak difilter. Aturan di `/etc/nftables.conf` (ditulis ulang dari
    ACL tiap install). Bila kernel tidak mendukung nft, langkah ini
    hanya memberi peringatan keras — firewall eksternal harus menutup
    celahnya. Bila operator menambah subnet ke ACL via dashboard,
    tambahkan juga ke set `dns_clients`
    (`nft add element inet cegatan dns_clients { <CIDR> }`).
16. Enable + start `unbound`, `bird`, `dnsdist`, `cegatan-dashboard` +
    timer (`sync-domains-isp`, `rtbh-merge`, `sync-custom`; timer
    `sync-kominfo` hanya bila sync lokal dipilih) + smoke test DNS +
    **uji validasi DNSSEC** (`dnssec-failed.org` harus SERVFAIL bila
    `google.com` NOERROR; NOERROR = instalasi gagal) + cetak socket
    yang listen (`ss -tulpn`).
17. Cetak langkah post-install (URL dashboard, relay, prasyarat SSH, uji).

**Fail-fast vs lanjut-dengan-peringatan.** Langkah kritis menggagalkan
instalasi (`die`): validasi config (dnsdist/Unbound/BIRD/dashboard),
password BGP placeholder tersisa, validasi DNSSEC gagal, service tidak
aktif setelah start. Langkah opsional hanya memberi peringatan keras
dan lanjut: `prometheus-node-exporter` gagal pasang, firewall nftables
gagal diterapkan, uji DNSSEC tidak konklusif (timeout).

Setelah instalasi: buka `http://<IP-MANAJEMEN>:8080`, login dengan user
admin yang dibuat saat instalasi.

> **Catatan port 53 / systemd-resolved.** dnsdist mengikat `0.0.0.0:53`.
> Bila `systemd-resolved` (stub `127.0.0.53:53`) masih jalan, start dnsdist
> bisa gagal. Installer hanya memperingatkan (host butuh DNS saat
> install). Bila gagal, matikan stub setelah instalasi selesai:
>
> ```bash
> systemctl disable --now systemd-resolved
> printf 'nameserver 8.8.8.8\nnameserver 1.1.1.1\n' > /etc/resolv.conf
> systemctl restart dnsdist
> ```

## Konfigurasi pasca-instalasi

Semua di `/etc/cegatan/cegatan.conf` (mode 640 `root:cegatan`; contoh
lengkap + komentar: `configs/cegatan.conf.example`). Setelah mengubah
config, restart dashboard (`systemctl restart cegatan-dashboard`) atau
reload layanan terkait.

| Yang diatur | Di mana | Keterangan |
|---|---|---|
| Akses slave Kominfo | `[relay]` `slave_host`/`slave_user`/`slave_ssh_key` | Host default `10.1.1.34`, zone `trustpositifkominfo`. Key kosong = key SSH default. |
| URL domains_isp | `[domains_isp]` `url` | Default URL Komdigi di atas. |
| Password admin dashboard | Dashboard menu Sistem, atau jalankan ulang `install.sh` (reset password) | Jangan tulis password di file config. |
| Jaringan manajemen | `[metrics]` `allowlist`, `[rtbh]` `mgmt_networks`, ACL DNS | Jaringan pelanggan **tidak boleh** ada di allowlist Prometheus. |
| IP yang dilindungi RTBH | `[rtbh]` `service_ips`, `sinkhole_ips` | IP layanan sendiri + IP sinkhole tidak boleh masuk RTBH. |

## Sinkronisasi otomatis slave Kominfo (relay host)

### Kenapa perlu relay

Zone `trustpositifkominfo` hidup di mesin slave Kominfo (`10.1.1.34`,
BIND 9.8.4-rpz2, serial 26120400 per 2026-12-04). Appliance/VM **tidak
ada di allow-transfer** zone itu — `dig AXFR` langsung dari appliance
**ditolak** slave. Satu-satunya jalan: relay host, yang sudah punya key SSH ke
slave. Relay host yang menarik zone, lalu mendorong hasilnya ke
appliance.

```
slave Kominfo 10.1.1.34 (BIND, zone trustpositifkominfo)
        │  SSH (root) + dig AXFR @127.0.0.1 DI slave
        ▼
relay host (timer cegatan-relay-kominfo, tiap 30 menit)
  1. cek serial SOA → bila sama: berhenti (unchanged, tanpa AXFR)
  2. bila berubah/--force: AXFR → parse → kominfo-domains.txt
  3. tulis status JSON (lokal + dorong ke appliance)
        │  scp daftar + ssh picu merge DI appliance
        ▼
appliance: merge-blacklist.sh → SATU trustpositif.cdb → dnsdist (reload 300 dtk)
```

### Memasang relay (di relay host)

```bash
# Sebagai root DI RELAY HOST, dari root repo cegatan-appliance:
./install-relay.sh
```

Installer relay menanyakan slave (default `10.1.1.34`, user `root`, zone
`trustpositifkominfo`, key default `~/.ssh/id_rsa` bila ada) dan
appliance tujuan (host **wajib diisi**, user `root`, port `22`, key
default **key khusus relay** `~/.ssh/cegatan-relay-appliance` yang
dibuat installer ini — bukan `~/.ssh/id_rsa` umum). Nilai host/user
divalidasi (zone hanya `[A-Za-z0-9.-]`, tolak awalan `-` dan karakter
shell), mode private key ditolak bila lebih longgar dari 600, dan host
key slave + appliance **dipin** via `ssh-keyscan` + konfirmasi
fingerprint (bukan `StrictHostKeyChecking=accept-new`). Lalu:

1. Install paket relay saja (`dnsutils tinycdb curl ca-certificates
   python3 openssh-client`) — **tanpa** dnsdist/unbound/bird2.
2. Verifikasi SSH relay host → slave (dig SOA di slave) dan relay host → appliance
   (tulis direktori state). Gagal = instalasi berhenti dengan instruksi.
3. Deploy script relay + `lib/common.sh` ke `/opt/cegatan/scripts/`.
4. Tulis `/etc/cegatan/cegatan.conf` (relay host) bagian `[general]`, `[kominfo]`,
   `[relay]` (backup dulu bila ada) — mode **640 `root:root`**;
   `/var/lib/cegatan` di relay host mode **750**.
5. Deploy `cegatan-relay-kominfo.service` + `.timer` ke
   `/etc/systemd/system` **apa adanya** (salin; tidak ada token
   `@...@` yang disubstitusi — unit membaca semua parameter dari
   `/etc/cegatan/cegatan.conf`).
6. Enable timer + jalankan relay sekali untuk verifikasi ujung-ke-ujung
   (AXFR pertama ~1,7 GB + parse — bisa beberapa menit; bila serial belum
   berubah, jalan ini cepat karena hanya cek serial).

### Prasyarat SSH tiga arah (langkah demi langkah)

**(a) relay host → slave Kominfo** — relay host sudah punya `~/.ssh/id_rsa`
(RSA 4096). Verifikasi dari relay host:

```bash
ssh root@10.1.1.34
# atau, bila ada alias host di ~/.ssh/config: ssh kominfo-slave
# lalu, di slave: dig +tcp +short SOA trustpositifkominfo @127.0.0.1
```

Bila belum ada akses: pasang pubkey relay host ke slave
(`cat ~/.ssh/id_rsa.pub` di relay host → tempel ke
`~/.ssh/authorized_keys` di slave, user `root`). Perhatian: slave
memakai OpenSSH 6.0p1 (Debian 7) yang butuh ssh-rsa SHA1 — blok `Host
kominfo-slave` di `~/.ssh/config` relay host sudah mengaturnya; jangan
hapus blok itu.

**(b) relay host → VM appliance** (untuk dorong daftar + picu merge):

Key yang dipakai adalah key **khusus relay** yang dibuat
`install-relay.sh` (`~/.ssh/cegatan-relay-appliance`, ed25519, 600)
— **bukan** `~/.ssh/id_rsa` umum relay host. Daftarkan pubkey-nya DI
APPLIANCE dengan `command=` paksa ke gate relay (gate terpasang
`install.sh` di `/opt/cegatan/bin/cegatan-relay-gate`):

```bash
# Di relay host, tampilkan pubkey relay khusus:
cat ~/.ssh/cegatan-relay-appliance.pub
# Di appliance (root), tambahkan ke ~/.ssh/authorized_keys:
echo 'command="/opt/cegatan/bin/cegatan-relay-gate",no-port-forwarding,no-agent-forwarding,no-pty,from="<IP-RELAY>",restrict <ISI-PUBKEY-DI-ATAS>' >> ~/.ssh/authorized_keys
```

Ganti `<IP-RELAY>` dengan IP relay host. Gate hanya mengizinkan 5 perintah
yang dipakai `sync-kominfo-axfr.sh` (scp daftar, scp status, mkdir,
merge dengan validasi sha256) — key ini **bukan** shell root ke
appliance; perintah lain ditolak. **Penting:** gate hanya bekerja
dengan scp mode **legacy** — script relay harus memakai `scp -O`
(scp modern/SFTP tidak membawa `SSH_ORIGINAL_COMMAND` sehingga gate
menolaknya).

Verifikasi dari relay host: `ssh -i ~/.ssh/cegatan-relay-appliance
root@<IP-APPLIANCE> 'mkdir -p /var/lib/cegatan && test -w
/var/lib/cegatan'` harus sukses tanpa password (BatchMode).

**(c) appliance → relay host** (tombol "Sync sekarang" manual dari dashboard;
key sudah dibuat `install.sh` di appliance):

```bash
# Di appliance, tampilkan pubkey (juga dicetak di akhir install.sh):
cat /etc/cegatan/relay_ssh_key.pub
# Di relay host (root), tambahkan ke authorized_keys dengan command= paksa
# (key ini HANYA boleh memicu sync, bukan shell root ke relay host):
echo 'command="/opt/cegatan/scripts/sync-kominfo-axfr.sh --force",no-port-forwarding,no-agent-forwarding,no-pty,from="<IP-APPLIANCE>",restrict <ISI-PUBKEY-DI-ATAS>' >> ~/.ssh/authorized_keys
```

`command=` di atas **harus sama persis** dengan yang dikirim tombol sync
dashboard: `"<relay_script> --force"` (lihat `[relay] relay_script` di
`cegatan.conf`; nilai bawaan dashboard adalah
`relay-sync-kominfo.sh` — pastikan file itu ada di relay host atau set
`relay_script` ke `sync-kominfo-axfr.sh`).

Path key tercatat di `cegatan.conf` bagian `[relay]` `relay_ssh_key`
(`/etc/cegatan/relay_ssh_key`).

### Verifikasi relay

```bash
# Di relay host:
# Cek serial + apakah sync akan jalan (tanpa AXFR, tanpa ubah apa pun):
/opt/cegatan/scripts/sync-kominfo-axfr.sh --check-only
# Paksa sync penuh (abaikan serial):
/opt/cegatan/scripts/sync-kominfo-axfr.sh --force
# Status terakhir (JSON) -- format:
# {"source":"kominfo-slave","zone":"trustpositifkominfo","serial":26120400,
#  "serial_checked_at":"...","last_sync_at":"...","last_sync_status":"ok|failed|unchanged",
#  "last_error":null,"records":10341573,"slave_reachable":true,"slave_host":"10.1.1.34"}
cat /var/lib/cegatan/sync-status.json
# Log jalan terakhir:
journalctl -u cegatan-relay-kominfo.service -n 50
systemctl list-timers cegatan-relay-kominfo.timer

# Di appliance (pastikan dorongan sampai + merge jalan):
ls -l /var/lib/cegatan/lists/kominfo-domains.txt
cat /var/lib/cegatan/lists/merge-manifest.json
cat /var/lib/cegatan/sync-status.json
dig @127.0.0.1 pornhub.com +short   # harus: lamanlabuh.aduankonten.id.
```

### Ketahanan

- Bila relay gagal (slave mati, SSH putus, AXFR rusak, pagar jumlah
  menahan), daftar lama di appliance **tetap dipakai** — dnsdist terus
  membaca CDB yang sama; tidak ada kekosongan blacklist.
- Sync yang membuat jumlah domain turun >20% **ditahan** (exit 2, bukan
  error) dan menunggu — file `.held` + status `failed`/`unchanged`
  tercatat; timer berikutnya mencoba lagi.
- Status terakhir selalu terlihat di dashboard (menu Blacklist) dari
  `sync-status.json` + `merge-manifest.json`.

### Troubleshooting relay

| Gejala | Periksa |
|---|---|
| `slave_reachable: false` | `ssh root@10.1.1.34` manual dari relay host; key + blok Host di `~/.ssh/config` relay host; slave hidup? |
| Serial tidak berubah tapi file tidak datang | Itu normal: serial sama = tidak ada AXFR (unchanged). Paksa dengan `--force` untuk uji. |
| Status `failed`, `last_error` terisi | Baca pesannya; `journalctl -u cegatan-relay-kominfo.service -n 100`; cek pagar jumlah (`.held`). |
| Daftar sampai di appliance tapi CDB tidak berubah | `merge-blacklist.sh` ada di appliance? (`ls /opt/cegatan/scripts/`). Bila belum ada, relay TIDAK punya fallback dorong CDB (dihapus saat integrasi — satu-satunya penulis `trustpositif.cdb` adalah merge): pasang merge lalu jalankan ulang relay. Bila merge ada, baca log merge di appliance (`journalctl -u cegatan-rtbh-merge` / `/var/log/cegatan/`) — kemungkinan pagar jumlah menahan (exit 2). |
| `systemctl start` relay gagal di push | SSH relay host → appliance (b) di atas; `authorized_keys` appliance; port SSH appliance. |

### Opsi masa depan: mode push/NOTIFY dari slave (BELUM diimplementasikan)

Saat ini relay **polling serial tiap 30 menit** — slave tidak memberi tahu
bila zone berubah. Opsi masa depan: slave mengirim NOTIFY (atau hook
pasca-update zone) ke relay host, lalu relay host langsung menjalankan sync tanpa
menunggu timer. Opsi ini **belum diimplementasikan** dan butuh akses
konfigurasi BIND di slave (bukan wewenang appliance). Sampai ada keputusan
itu, polling serial tetap mekanismenya.

> **Jangan aktifkan relay dan sync-kominfo lokal bersamaan.** Timer
> `cegatan-sync-kominfo` di appliance harus NONAKTIF bila relay dipakai
> (keduanya menulis daftar Kominfo yang sama tanpa lock lintas mesin).
> `install.sh` menanyakan ini (default: tidak aktif).

## Blacklist: dua metode + satu file

Hanya ada **SATU** file blacklist efektif: `/var/lib/dnsdist/trustpositif.cdb`.
Semua sumber digabung (dedup) oleh `merge-blacklist.sh` menjadi file itu;
dnsdist hanya membaca file itu (satu lookup CDB, reload tiap 300 detik).
Tidak ada lagi CDB custom terpisah.

### Metode 1 — otomatis (relay host, Kominfo)

relay host tarik AXFR slave Kominfo (serial-triggered) → parse → daftar
Kominfo (`/var/lib/cegatan/lists/kominfo-domains.txt`) → dorong ke
appliance → merge. Lihat bagian relay di atas.

### Metode 2 — manual (operator, blacklist custom)

Operator isi URL blacklist di dashboard (menu **Blacklist custom**):
tombol manual + opsi jadwal → unduh → parse dengan aturan yang sama
seperti Kominfo (lowercase, ASCII saja, buang wildcard/IP, dedup, sort
`LC_ALL=C`) → daftar custom (`/var/lib/cegatan/lists/custom-domains.txt`)
→ merge. Satu sumber bisa dimatikan (`enabled=false` di
`custom-sources.json`) lalu merge ulang tanpa mengganggu sumber lain.

### Jejak audit per sumber

```
 /var/lib/cegatan/lists/
    kominfo-domains.txt        daftar Kominfo (Metode 1)
    custom-domains.txt         gabungan sumber custom AKTIF (Metode 2)
    custom/<slug>.txt          satu file per sumber custom
    merge-manifest.json        jejak merge: jumlah per sumber, dedup,
                               sha256 CDB, waktu merge
```

Dashboard (menu Blacklist) membaca `merge-manifest.json` untuk menampilkan
asal tiap entri. Mematikan satu sumber (`enabled=false`) lalu merge ulang
menghapus entri sumber itu dari CDB tanpa menyentuh sumber lain.

### IP/CIDR dari sumber custom TIDAK masuk CDB

Entri IP/CIDR hasil parse sumber custom **inert untuk dnsdist** (CDB hanya
berisi domain) — disimpan di `/var/lib/cegatan/custom-ips.txt` sebagai
opsi RTBH (menu RTBH, lapis custom). Jangan heran bila IP custom tidak
memblokir domain apa pun: itu by design; IP diblokir di lapisan routing,
bukan DNS.

## RTBH dan BIRD2

- BIRD2 local AS **65001**, community blackhole `(65001, 666)`, nexthop
  blackhole `192.0.2.1` (alamat ini **harus** ada di `lo` — dipasang
  installer sekali jalan + drop-in `bird.service`; tanpa ini, route statis
  ditolak diam-diam dan tabel `rtbh4` kosong).
- Sesi BGP **pasif** (`rtbh_export`), `neighbor range 0.0.0.0/0 as 65001`
  — BIRD 2 **mewajibkan** `as` pada `neighbor range` (tidak ada wildcard);
  diasumsikan router peer ber-AS 65001 (iBGP). **Bila router memakai AS
  lain, ubah angka `as` di `/etc/bird/bird.conf`.**
- **Autentikasi BGP (H6):** sesi memakai `password` MD5 (RFC 2385).
  Password dibuat `install.sh` (acak, `/etc/bird/bgp_password`, **600
  `root:root`**) dan disubstitusikan ke `bird.conf`. Router **harus**
  memakai password yang sama — tanpa itu sesi tidak akan established.
  Nilai password tidak pernah ditulis di README/tiket. Mengaktifkan
  password aman saat instalasi karena saat itu belum ada peer BGP
  (sesi pasif menunggu router).
- **GTSM (`ttl security`, RFC 5082):** paket BGP dengan TTL < 255
  ditolak — wajib aktif juga di sisi router. Hanya benar bila router
  terhubung **langsung** (satu hop); bila router multi-hop, hapus
  baris `ttl security` dan set `multihop N` sebagai gantinya.
- **Listen terbatas:** BIRD 2 tidak punya `listen bgp` (itu opsi BIRD 1).
  Socket BGP dibatasi via `source address <IP-MANAJEMEN>` +
  `strict bind yes` di dalam `protocol bgp`; lapis kedua: firewall
  nftables hanya mengizinkan TCP 179 dari jaringan manajemen.
- **Filter export (H6):** filter menolak `0.0.0.0/0`, prefix len <8
  atau >32, bogon/RFC1918/loopback/link-local/dokumentasi
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)/multicast/reserved,
  serta prefix yang tercakup `MGMT_NETWORKS`/`SERVICE_IPS` (definisi
  di `/etc/bird/rtbh-guard.conf`, dibuat installer; bila file itu
  hilang, `bird -p` gagal — fail-closed). Hanya route static dari
  tabel `rtbh4` yang boleh keluar.
- Import ditolak semua; export hanya route dari tabel `rtbh4`.
- Protokol static `kominfo_blackhole` mengisi `rtbh4` dari
  `/etc/bird/kominfo_blackhole.conf` (hasil `rtbh-merge.sh`).
- Tiga lapis sumber RTBH digabung `rtbh-merge.sh` (timer tiap 6 jam,
  offset :30, + otomatis setelah sync-domains-isp): feed Kominfo, 828 IP
  `domains_isp` (→ /32), entri custom dashboard. Penurunan >20% ditahan.
- Reload: `birdc configure` (atau `systemctl reload bird`).
- Cek: `birdc show protocols`, `birdc show route table rtbh4 count`.

## Cara pakai menu dashboard

Rujukan lengkap: blueprint `blueprint-dashboard-cegatan.md`. Ringkasnya
(read-first: mayoritas menu hanya monitoring; aksi tulis tercatat di audit
log):

| Menu | Isi / aksi |
|---|---|
| Ringkasan | Status layanan, QPS, rasio blokir, status sync terakhir, status sesi BGP. |
| Live monitor | Grafik real-time, daftar query dan klien teratas. |
| Statistik DNS | Rekursif, terblokir, cache, kode respons, tipe query, DNSSEC. |
| Klien dan ACL | **Tulis.** Subnet/grup yang boleh memakai DNS (menulis `/etc/dnsdist/acl.conf`, lalu reload dnsdist). |
| Blacklist | Status CDB, pencarian domain (apakah terblokir + sumbernya), riwayat sync slave Kominfo. |
| Blacklist custom | **Tulis.** Sumber daftar sendiri (URL + jadwal + tombol manual), hasil parsing. |
| Whitelist | **Tulis.** Pengecualian domain (masa berlaku + alasan); whitelist menang atas CDB. |
| RTBH | Prefix resmi + lokal, status BIRD2 dan sesi BGP. Entri custom: **tulis**. |
| Metrik dan Prometheus | Status exporter, contoh konfigurasi scrape, tombol uji endpoint. |
| Uji DNS | Alat uji resolusi + uji apakah domain terblokir. |
| Log dan audit | Log layanan, log sync, jejak aksi operator. |
| Sistem | Layanan, sumber daya mesin, backup konfigurasi, pengguna dashboard. |

## Layout file

```
~/workspace/dnsbaru/cegatan-appliance/      (repo ini)
  install.sh                                installer appliance (Debian 12/13)
  install-relay.sh                          installer relay (dijalankan DI RELAY HOST)
  README.md                                 dokumen ini
  configs/
    dnsdist.conf                            Lua dnsdist (satu lookup CDB)
    unbound.conf                            fragment Unbound (cegatan.conf)
    bird2.conf                              BIRD2 (router-id placeholder 192.0.2.254)
    cegatan.conf.example                    contoh INI dashboard + sync
  systemd/
    cegatan-dashboard.service
    cegatan-sync-kominfo.service/.timer     tiap 6 jam (NONAKTIF bila pakai relay)
    cegatan-sync-domains-isp.service/.timer harian 03:30
    cegatan-rtbh-merge.service/.timer       tiap 6 jam (:30) + setelah sync-domains-isp
    cegatan-sync-custom.service/.timer      harian 05:00
    cegatan-relay-kominfo.service/.timer    tiap 30 menit (DIPASANG DI RELAY HOST)
  scripts/          (milik subagent sync -- JANGAN edit di sini)
  dashboard/        (milik subagent dashboard -- JANGAN edit di sini)

Di appliance setelah instalasi:
  /etc/dnsdist/dnsdist.conf                 config dnsdist
  /etc/dnsdist/acl.conf                     ACL (ditulis dashboard)
  /etc/dnsdist/whitelist.lua                whitelist (ditulis dashboard)
  /etc/dnsdist/{api,webserver,console}.key  secret dnsdist (640 root:_dnsdist)
  /etc/unbound/unbound.conf.d/cegatan.conf  fragment Unbound
  /etc/unbound/unbound_control.key          kunci kontrol (600 root:root)
  /var/lib/unbound/root.key                 trust anchor DNSSEC (664 root:unbound)
  /etc/bird/bird.conf                       config BIRD2
  /etc/bird/bgp_password                    password BGP (600 root:root)
  /etc/bird/rtbh-guard.conf                 MGMT_NETWORKS + SERVICE_IPS (dibuat installer)
  /etc/bird/kominfo_blackhole.conf          hasil gabungan RTBH (dibaca BIRD2)
  /etc/bird/rtbh-sources/{kominfo,domains-isp,custom}.conf
  /etc/cegatan/cegatan.conf                 config utama (640 root:cegatan)
  /etc/cegatan/custom-sources.json          sumber blacklist custom (ditulis dashboard)
  /etc/cegatan/relay_ssh_key                key appliance -> relay host (600 cegatan)
  /opt/cegatan/bin/cegatan-relay-gate       gate paksa key relay host -> appliance
  /etc/nftables.conf                        firewall host (ditulis install.sh)
  /var/lib/dnsdist/trustpositif.cdb               SATU blacklist efektif (644)
  /var/lib/cegatan/lists/                   daftar per sumber + merge-manifest.json
  /var/lib/cegatan/sync-status.json         status sync Kominfo terakhir (dari relay)
  /var/lib/cegatan/kominfo.zone             file zona terakhir (bila sync lokal)
  /opt/cegatan/scripts/                     script sync + merge (755)
  /opt/cegatan/dashboard/                   aplikasi dashboard
  /opt/cegatan/bin/                         shim birdc/unbound-control/systemctl
  /etc/sudoers.d/cegatan-dashboard          sudoers dashboard (visudo-validated)
  /var/log/cegatan/                         log script sync

Di relay host setelah install-relay.sh:
  /opt/cegatan/scripts/sync-kominfo-axfr.sh script relay (755)
  /etc/cegatan/cegatan.conf                 config relay ([general]/[kominfo]/[relay], 640 root:root)
  ~/.ssh/cegatan-relay-appliance        key khusus relay host -> appliance (600)
  ~/.ssh/cegatan-relay-known-hosts      host key slave + appliance yang dipin
  /var/lib/cegatan/lists/kominfo-domains.txt  daftar staging (di-push)
  /var/lib/cegatan/kominfo-serial          serial SOA terakhir yang di-sync
  /var/lib/cegatan/sync-status.json         status JSON terakhir
  /var/lib/cegatan/trustpositif.cdb              staging (hanya fallback darurat)
```

## Operasional harian

```bash
# Status semua layanan + timer:
systemctl status dnsdist unbound bird cegatan-dashboard
systemctl list-timers 'cegatan-*'

# Uji DNS:
dig @127.0.0.1 google.com +short          # forward (harus terjawab)
dig @127.0.0.1 pornhub.com +short         # CNAME lamanlabuh.aduankonten.id.
dig @127.0.0.1 www.pornhub.com +short     # CNAME juga (suffix match)

# Statistik dnsdist (API key dari /etc/dnsdist/api.key):
curl -s -H "X-Api-Key: $(cat /etc/dnsdist/api.key)" \
  http://127.0.0.1:8083/api/v1/servers/localhost/statistics | head -c 400

# RTBH:
birdc show protocols
birdc show route table rtbh4 count
birdc show route table rtbh4 | head

# Jalankan sync sekali manual:
systemctl start cegatan-sync-domains-isp
systemctl start cegatan-rtbh-merge
systemctl start cegatan-sync-custom
# Relay (di relay host):
systemctl start cegatan-relay-kominfo.service

# Log:
journalctl -u dnsdist -u unbound -u bird -u cegatan-dashboard -f
journalctl -u cegatan-sync-kominfo -u cegatan-sync-domains-isp -u cegatan-rtbh-merge -n 50
```

## Troubleshooting

| Gejala | Penyebab umum + perbaikan |
|---|---|
| dnsdist tidak membaca CDB / blacklist tidak jalan | (1) Mode file: CDB **harus 644** (`chmod 644 /var/lib/dnsdist/trustpositif.cdb`); (2) direktori `/var/lib/dnsdist` **harus 755** (traversal `_dnsdist`) — bila 750/700, refresh 300 detik gagal diam-diam dan blacklist jadi basi; (3) `ls -l /var/lib/dnsdist/trustpositif.cdb` + `runuser -u _dnsdist -- cdb -q /var/lib/dnsdist/trustpositif.cdb pornhub.com` (harap rc=0). |
| dnsdist gagal start, port 53 dipakai | `ss -lunp \| grep ':53'` — bila systemd-resolved, lihat catatan di "Instalasi". |
| dnsdist --check-config gagal sebagai `_dnsdist` tapi lolos sebagai root | Periksa mode `acl.conf`/`whitelist.lua` (harus **640**, milik `cegatan:_dnsdist`) dan `/var/lib/dnsdist` (755). Periksa juga direktori `/etc/dnsdist` (775 `root:cegatan` — dashboard menulis temp file di sana). |
| BIRD: tabel `rtbh4` kosong padahal file gabungan berisi route | Nexthop `192.0.2.1` tidak on-link: `ip address show dev lo \| grep 192.0.2.1` — bila kosong, `ip address add 192.0.2.1/32 dev lo` + periksa drop-in `/etc/systemd/system/bird.service.d/cegatan.conf`, lalu `systemctl restart bird`. |
| BIRD: belum ada peer / sesi BGP tidak established | Normal bila router belum dikonfigurasi mengarah ke appliance (AS 65001, port 179). Periksa `birdc show protocols`; pastikan firewall membuka TCP 179 dari router; pastikan angka `as` di `neighbor range` = AS router (default 65001). **Bila router sudah dikonfigurasi tapi sesi tetap tidak naik: periksa password BGP** — router harus memakai password yang sama dengan `/etc/bird/bgp_password` (600, root-only) + `ttl security` aktif di kedua sisi (bila router multi-hop, hapus `ttl security` dan set `multihop N`). |
| `bird -p` gagal: `rtbh-guard.conf` tidak ada | File itu dibuat `install.sh` dari jawaban MGMT_NETWORK/MGMT_IP. Bila terhapus, buat ulang isinya (`define MGMT_NETWORKS = [ <CIDR> ];` + `define SERVICE_IPS = [ <IP>/32 ];`) lalu `bird -p` ulang. |
| `birdc configure` gagal setelah merge RTBH | Periksa isi `/etc/bird/kominfo_blackhole.conf` — format community yang ditulis script/dashboard (lihat "Temuan validasi" di bawah) bisa membuat parse BIRD gagal. |
| Sync gagal / ditahan | `journalctl -u <nama-service> -n 100`; cek file `.held` di `/var/lib/cegatan` (pagar jumlah: penurunan >20%); cek `sync-status.json` (`last_error`). |
| Dashboard tidak bisa membaca statistik dnsdist | Endpoint statistik dnsdist 1.8.3 adalah `/api/v1/servers/localhost/statistics` (bukan `/jsonstat` — 404). Lihat "Temuan validasi". |
| Dashboard: tombol sync / reload tidak jalan | Periksa shim + sudoers: `sudo -l -U cegatan`, `visudo -cf /etc/sudoers.d/cegatan-dashboard`, `ls -l /opt/cegatan/bin/`. Jangan set `NoNewPrivileges=yes` di unit dashboard (merusak sudo). |
| Unbound gagal start, `root.key: Permission denied` | `chown root:unbound /var/lib/unbound/root.key && chmod 664 /var/lib/unbound/root.key`; pastikan paket `unbound-anchor` terpasang. |
| CDB lama tetap dipakai setelah sync | Itu by design bila sync gagal/ditahan. Bila sync sukses tapi CDB tidak berubah, periksa `merge-manifest.json` (waktu merge terakhir) dan `journalctl -u cegatan-sync-kominfo`. |
| Domain terblokir padahal ada di whitelist | Whitelist menang atas CDB **hanya untuk nama yang cocok persis/suffix di node whitelist**. Periksa `/etc/dnsdist/whitelist.lua` (menu Whitelist) — entri kedaluwarsa tidak aktif. |

## Temuan validasi (sandbox Ubuntu 24.04, 2026-12-04)

Hasil ini diperoleh dari pengujian nyata di sandbox (dnsdist 1.8.3,
unbound 1.19.2, bird 2.14). Debian 13 memakai versi lebih baru (dnsdist
1.9.x, unbound 1.22.x, bird 2.16.x) — validasi ulang on-target tetap
diperlukan.

**Lolos:**
- `unbound-checkconf` fragment + daemon jalan di 127.0.0.1:5353.
- `bird -p` + runtime BGP end-to-end (speaker simulasi): route masuk
  `rtbh4`, peer menerima UPDATE dengan nexthop `192.0.2.1`, community
  `(65001,666)`, AS_PATH kosong, lalu End-of-RIB.
- `dnsdist --check-config` + uji fungsional (TCP): `pornhub.com`,
  `www.pornhub.com`, `sub.pornhub.com` → CNAME `lamanlabuh.aduankonten.id`;
  domain whitelist (`contoh-lolos.example`, juga ada di CDB) → diteruskan
  ke Unbound dan dijawab (A `192.0.2.99` dari local-data uji) — bukti
  whitelist menang atas CDB; `google.com` → diteruskan (bukan CNAME).
- Webserver dnsdist: tanpa/wrong key → 401; endpoint statistik
  `/api/v1/servers/localhost/statistics` → HTTP 200 JSON list.
- SIGHUP reload dnsdist: jalan, blokir tetap aktif sesudahnya.
- `runuser -u _dnsdist -- dnsdist --check-config`: lolos (setelah
  perbaikan mode acl/whitelist/CDB/dir).
- `systemd-analyze verify` unit: tidak ada error sintaks unit (hanya
  peringatan unit host lain + script yang belum ter-deploy di sandbox).
- `python3 -m py_compile` dashboard: lolos. `configparser` membaca
  `cegatan.conf.example`: 13+ section.
- `bash -n` + `shellcheck` (warning-level) kedua installer: lolos.
- `setACL({})` sebelum `dofile acl.conf`: ACL kini hanya `127.0.0.1/32`
  (+ jaringan manajemen) — tanpa ini, ACL bawaan dnsdist (semua jaringan
  privat) tetap lolos dan default-deny gagal diam-diam.

**Batasan sandbox (bukan cacat config):** UDP loopback diblokir sandbox
(`Operation not permitted`) — semua uji DNS di atas lewat TCP; `google.com`
tidak bisa ter-resolve penuh (tidak ada egress DNS ke root); backend
Unbound sempat "down" di mata dnsdist karena health-check UDP terblokir
(diatasi di uji dengan backend TCP-only + local-data — config repo tetap
UDP, yang benar untuk produksi).

**Temuan yang mengubah config (sudah diterapkan):**
- dnsdist: hanya SATU `setLocal("0.0.0.0:53")` (dua setLocal double-bind);
  `setACL({})` sebelum `dofile` (lihat di atas); pola lookup CDB via tag
  (`KeyValueStoreLookupRule` + `KeyValueLookupKeySuffix(0, false)` +
  `SetTagAction` — `KeyValueStoreLookupAction` 2-arg tidak ada);
  `MaxQPSAction` tidak ada di 1.8.3 → katup global `QPSAction(10000)`;
  secret via `hashPassword(readSecret(...))`.
- BIRD 2.14: bentuk community yang BENAR adalah
  `bgp_community.add((65001, 666));` — `bgp_community = [(...)];` dan
  `bgp_community = (...);` **keduanya GAGAL parse**. `neighbor range`
  wajib pakai `as`. Protokol static wajib punya channel `ipv4 {...}`.
  Nexthop statis harus on-link (trik `192.0.2.1/32` di `lo`).
- Unbound: `unbound-anchor` paket terpisah; `root.key` harus
  `root:unbound` 664.

**Kesenjangan lintas-subagent — SUDAH DIPERBAIKI saat integrasi (4 Des 2026):**

- `rtbh-merge.sh` + `sync-domains-isp.sh` + dashboard `api.py` kini menulis
  `bgp_community.add((65001, 666));` — bentuk yang lolos `bird -p` di
  BIRD 2.14 (diuji empiris: `= [(...)]` dan `= (...)` keduanya GAGAL parse).
  Parser rtbh-merge tetap menerima bentuk lama saat MEMBACA (toleran).
- Dashboard `collectors.py` kini mencoba
  `/api/v1/servers/localhost/statistics` dulu (satu-satunya endpoint yang
  jalan di dnsdist 1.8.3), lalu `/jsonstat`, lalu `/api/servers`; parser
  menangani respons JSON **list** `[{name, value}]`. Bonus: hitungan
  `rule-drop` tidak lagi dobel.
- Dashboard `_cdb_lookup` kini pencocokan **suffix** (`cdb -q` per suffix
  induk), sesuai cara dnsdist memblokir; pelacakan asal domain
  (`domain_sources`) juga suffix-aware. `GET /blacklist` dan `POST /dns-test`
  kini memakai SATU CDB efektif + `custom-domains.txt` (tidak ada lagi
  `bl_custom.cdb` / `cdb_custom` di mana pun).
- Helper sync-custom kini menerima argumen `[nama-sumber]` (mode satu
  sumber): hanya sumber itu yang diunduh ulang; daftar sumber lain yang
  sudah ada tetap dipakai saat gabungan dibangun. Nama tidak ditemukan
  → exit 1. Symlink `sync-custom` di installer kini memanggil mode ini.
- Tombol "Sync sekarang" untuk Kominfo SUDAH ada di dashboard sejak patch
  relay-status (`POST /api/v1/blacklist/sync-now`, kartu status sync di
  menu Blacklist) — item ini ternyata sudah selesai, bukan kesenjangan.
- Unit relay `cegatan-relay-kominfo.service` TIDAK lagi punya
  `ExecStartPost` (push + merge kini dilakukan script relay itu sendiri)
  dan fallback dorong CDB langsung DIHAPUS — satu-satunya penulis
  `trustpositif.cdb` adalah `merge-blacklist.sh` di appliance. Kunci config mati
  (`list_staging_file`, `cdb_staging_file`, `cdb_file` relay) juga dihapus
  dari `cegatan.conf.example` + `install-relay.sh`; `main_domains_file`
  di `[custom]` diperbaiki ke `lists/kominfo-domains.txt`.

**Verifikasi perbaikan keamanan (audit 4 Des 2026, sandbox yang sama):**

- `bird -p` (bird 2.14) pada `bird2.conf` dengan placeholder
  diganti + `rtbh-guard.conf` dummy: **lolos** — termasuk `password`,
  `ttl security`, `source address` + `strict bind yes`, dan filter
  export 4 lapis (len <8/>32, bogon/RFC1918/dokumentasi, MGMT_NETWORKS,
  SERVICE_IPS). `listen bgp` **tidak ada** di BIRD 2 (itu opsi BIRD 1).
- `dnsdist --check-config` (1.8.3) pada `dnsdist.conf` dengan
  ACL/whitelist/CDB/secret dummy: **lolos** — termasuk dynamic blocks
  M7 (`dynBlockRulesGroup` + `setQueryRate(200, 10, ..., 60)` +
  `excludeRange 127.0.0.1/32` + `setRingBuffersSize(100000)`).
  `newDynBlockRulesGroup` **tidak ada** (nama benar `dynBlockRulesGroup`).
- `unbound-checkconf` (1.19.2) pada `unbound.conf`: **lolos, no errors**
  — termasuk `qname-minimisation`, `private-address` (RFC1918 +
  loopback + `::1`), `harden-below-nxdomain`, `use-caps-for-id`,
  `access-control: 127.0.0.1/32 allow`.
- `systemd-analyze verify` (systemd 255) pada 11 unit yang diubah
  (dashboard + 5 sync/relay + 5 timer): **exit 0, tanpa peringatan**
  (di verify-root dengan stub unit/script).
- `bash -n` + `shellcheck -S error` (0.10.0) pada `install.sh` dan
  `install-relay.sh`: **lolos**.
- Gate relay (`/opt/cegatan/bin/cegatan-relay-gate`) diuji langsung
  dengan `SSH_ORIGINAL_COMMAND` palsu: REMOTE_CMD merge valid → jalan
  (file pindah + merge dieksekusi); sha salah → ditolak; perintah
  sembarang (`id; cat /etc/shadow`) → ditolak; perintah kosong (SFTP)
  → ditolak; injeksi via token sha → ditolak; `mkdir -p` → jalan;
  `scp -t` legacy → file diterima.
- **Belum terverifikasi di sandbox ini:** sintaks ruleset nftables
  (`nft -c` butuh socket netlink — sandbox memblokirnya, sama seperti
  UDP loopback di atas). Sintaks ditulis mengikuti `nft(8)` standar;
  installer memverifikasi sendiri saat instalasi (`nft -c` + `nft -f`,
  gagal = peringatan keras + lanjut tanpa firewall host). Verifikasi
  di VM target: `nft -c -f /etc/nftables.conf` + `nft list ruleset`.
- **Belum terverifikasi di sandbox ini:** runtime unit dashboard yang
  diperkeras (`SystemCallFilter=@system-service` + `ProtectSystem=strict`)
  terhadap dashboard nyata — verifikasi di VM target: start service,
  buka dashboard, coba menu tulis (ACL/whitelist/RTBH custom).

## Keputusan yang masih terbuka

(Dari blueprint + temuan instalasi; perlu keputusan operator/parent.)

- Alamat/port tiap exporter metrik dan alamat Prometheus eksternal.
- Ambang pagar jumlah sync (saat ini 20% untuk Kominfo/domains_isp/RTBH/
  merge; 50% growth domains_isp; 100% growth custom) — apakah 20% sudah
  tepat untuk semua sumber?
- Retensi log per query (aktif sejak awal atau hanya saat investigasi?).
- DoT/DoH: **sengaja nonaktif** — keputusan blueprint, bukan kelalaian.
  DoT/DoH adalah opsi terpisah di menu Sistem (nonaktif bawaan); bila
  diaktifkan nanti, ACL + `setLocal` + `access-control` Unbound harus
  ditambahkan bersamaan (jangan aktifkan salah satunya saja).
- **IPv4-only.** Semua ACL, `setLocal`, `access-control`, dan firewall
  nftables ditulis untuk IPv4. Bila IPv6 diaktifkan nanti, keempatnya
  harus ditambahkan bersamaan — mengaktifkan IPv6 di satu lapis saja
  (mis. hanya `setLocal` IPv6) membuka jalur yang tidak ter-ACL.
- **Installer tidak mengunduh kode dari internet.** Satu-satunya yang
  diunduh saat instalasi adalah paket Debian via `apt-get` terverifikasi
  (+ data `domains_isp` dari URL Komdigi). Tidak ada `curl | sh`,
  tidak ada tarball dari URL acak.
- Rate limit per klien **sudah aktif** (audit keamanan 4 Des 2026):
  dynamic blocks dnsdist — satu IP sumber yang melebihi **200
  query/detik selama 10 detik diblokir 60 detik** (drop); ring buffer
  100.000 entri; `127.0.0.1/32` dikecualikan. Ambang 200 qps konservatif
  (klien sah, termasuk NAT pelanggan ukuran sedang, jauh di bawah ini).
  Bila ada NAT sangat besar di ACL yang sah melebihi 200 qps, naikkan
  angka `setQueryRate` di `configs/dnsdist.conf` setelah mengukur QPS
  normal per IP sumber (`showDynBlocks` di konsol dnsdist untuk melihat
  blok yang aktif).
- Apakah `domains_isp-domains.txt` juga menjadi input merge (input ketiga
  blacklist)? Saat ini `domains_isp` adalah jalur terpisah (domain tidak
  masuk CDB; 828 IP-nya masuk RTBH). Parent mendefinisikan dua metode.
- Peer BGP diasumsikan AS 65001 (iBGP). Bila router memakai AS lain, ubah
  `neighbor range ... as ...` di `bird2.conf`.
- Kanal notifikasi keluar (bila sync gagal / pagar menahan) + penerima.
- Mode push/NOTIFY dari slave (lihat bagian relay) — belum
  diimplementasikan, tetap polling serial.

## Keamanan

- Jangan pernah menulis kredensial/password/API key nyata di repo atau di
  `cegatan.conf.example` — hanya placeholder `<...>`. Secret dibuat
  installer dari `/dev/urandom` dan tidak dicetak.
- **`cegatan.conf` setara kredensial API dnsdist.** File ini berisi
  `api_key` dnsdist (mode 640 `root:cegatan`) — siapa pun yang bisa
  membaca file ini bisa memanggil API dnsdist (statistik + kontrol
  tertentu). Perlakukan seperti password; jangan salin ke mesin lain
  tanpa alasan.
- **Password admin dashboard minimal 12 karakter** (ditolak bila sama
  dengan username/`admin`/`cegatan`, case-insensitive). Password
  disalurkan ke `--create-admin` via file sementara mode 600 yang
  dihapus setelah dipakai — tidak pernah lewat argv (`ps`) atau env
  yang bertahan.
- **Password BGP** ada di `/etc/bird/bgp_password` (600 `root:root`).
  Router harus memakai password yang sama + `ttl security` aktif.
  Jangan catat nilainya di README/tiket/chat.
- **Firewall nftables** aktif bawaan (`/etc/nftables.conf`): input
  default DROP; DNS 53 hanya dari ACL, BGP 179 + dashboard 8080 hanya
  dari jaringan manajemen, SSH 22 terbuka. Bila subnet baru ditambah
  ke ACL via dashboard, tambahkan juga ke set `dns_clients`
  (`nft add element inet cegatan dns_clients { <CIDR> }`) — kalau tidak,
  firewall akan menolak query dari subnet itu meski ACL mengizinkan.
  relay host **tidak** dipasangi firewall oleh installer relay (host bersama
  dengan layanan lain — aturan host berisiko memblokir layanan lain).
- **Rate limit per klien (M7):** dynamic blocks — 200 qps selama 10
  detik → blok 60 detik; ring buffer 100.000; `127.0.0.1/32`
  dikecualikan. Katup global `QPSAction(10000)` tetap aktif sebagai
  pelindung Unbound dari banjir total.
- **Unbound hanya menerima 127.0.0.1/32** (H9). Batas yang diketahui:
  proses lokal masih bisa query `127.0.0.1` langsung dan melewati ACL +
  blacklist dnsdist — itu by design (loopback), bukan celah jarak jauh.
  Jangan beri user lain akses shell ke appliance tanpa alasan.
- **Fail-fast vs lanjut-dengan-peringatan** (lihat "Instalasi" langkah
  17): validasi config + DNSSEC + service gagal = instalasi gagal;
  node-exporter + firewall + uji DNSSEC tidak konklusif = peringatan
  keras dan lanjut.
- **Hardening systemd (H7/M13):** unit sync jalan sebagai root dengan
  sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`,
  `CapabilityBoundingSet` minimal — **bukan** kosong, karena bounding
  set kosong terbukti memecahkan tulis ke direktori milik user lain);
  dashboard jalan sebagai `cegatan` dengan `ProtectSystem=strict` +
  `SystemCallFilter=@system-service`. Jangan set `NoNewPrivileges=yes`
  di unit dashboard (merusak sudo/shim).
- Dashboard jalan sebagai user `cegatan` (bukan root); perintah root hanya
  lewat shim + sudoers yang divalidasi `visudo`.
- Jangan membuka port dashboard (8080) atau dnsdist webserver (8083) ke
  jaringan pelanggan — hanya jaringan manajemen.
- File CDB dan `root.key` punya mode yang sudah ditentukan (lihat
  "Instalasi" langkah 8–9) — jangan ubah sembarangan.
- Key relay (`/etc/cegatan/relay_ssh_key`) dan pubkey relay host adalah
  kredensial SSH: perlakukan seperti password bila dibagikan.
  Key relay host → appliance adalah key **khusus**
  (`~/.ssh/cegatan-relay-appliance`) yang didaftarkan dengan
  `command=` paksa ke gate relay — key itu bukan shell root ke
  appliance. Key appliance → relay host juga dibatasi `command=` paksa
  (hanya `--force` sync). **Kedua key harus didaftarkan dengan
  `command=` seperti di "Prasyarat SSH" — mendaftarkan pubkey tanpa
  `command=` memberi shell root penuh ke mesin lawan.**
  Gate relay hanya bekerja dengan **scp mode legacy (`scp -O`)**.
