# Panduan Instalasi Cegatan — Detail

Dokumen ini menjelaskan instalasi appliance DNS filtering **Cegatan**
(dnsdist + Unbound + BIRD2 + dashboard) secara detail: persyaratan,
dependensi, langkah instalasi, instalasi relay, verifikasi, dan catatan
untuk Linux di luar Debian.

Untuk gambaran arsitektur, alur data, dan operasional harian, baca
`README.md` di root repo. Untuk konversi AXFR Kominfo menjadi CDB
dnsdist, baca `docs/AXFR-TO-CDB.md`. Untuk parsing `domains_isp`
Komdigi, baca `docs/DOMAINS-ISP.md`.

---

## 1. Persyaratan

### 1.1 Mesin appliance

| Item | Nilai |
|---|---|
| OS | **Debian 12 (bookworm) atau 13 (trixie), fresh install** |
| CPU | 2 vCPU (minimum) |
| RAM | 4 GB (minimum) |
| Disk | 40 GB (minimum) |
| Jaringan | IP manajemen **statis**; akses internet saat instalasi (apt) |
| Akses | root |

### 1.2 Mesin relay (opsional, tapi direkomendasikan)

Relay adalah mesin perantara yang menarik zone Kominfo dari slave
(`10.1.1.34`) lalu mendorong daftarnya ke appliance. Dibutuhkan karena
appliance **tidak ada di allow-transfer** zone `trustpositifkominfo` —
`dig AXFR` langsung dari appliance ditolak slave.

| Item | Nilai |
|---|---|
| OS | Debian 12/13 (mesin yang sama boleh dipakai untuk layanan lain) |
| Akses | root; key SSH ke slave Kominfo (`~/.ssh/id_rsa` atau key lain) |
| Paket | hanya `dnsutils tinycdb curl ca-certificates python3 openssh-client` |

Tanpa relay, opsi sync langsung dari appliance tetap ada (installer
menanyakan), tapi hanya berfungsi bila appliance diizinkan AXFR oleh
slave — yang secara default **tidak**.

---

## 2. Dependensi

### 2.1 Appliance (`install.sh`)

Diinstal via `apt-get` (Debian 12/13). Satu-satunya yang diunduh saat
instalasi adalah paket Debian terverifikasi (+ data `domains_isp` dari
URL Komdigi). Tidak ada `curl | sh`, tidak ada tarball dari URL acak.

```bash
apt-get install -y dnsdist unbound bird2 python3 tinycdb dnsutils curl \
    ca-certificates sudo unbound-anchor iproute2 openssh-client
# Opsional (gagal = lanjut, hanya peringatan):
apt-get install -y prometheus-node-exporter
```

| Paket | Peran |
|---|---|
| `dnsdist` | Pintu depan DNS (port 53): ACL, whitelist, lookup CDB, spoof CNAME, rate limit |
| `unbound` | Rekursor di belakang dnsdist (`127.0.0.1:5353`), DNSSEC + cache |
| `bird2` | Penampung route blackhole RTBH + sesi BGP pasif ke router (AS 65001, port 179) |
| `python3` | Dashboard (stdlib saja, tanpa pip/venv) + helper validasi installer |
| `tinycdb` | Tool `cdb` — membangun dan menguji file blacklist `trustpositif.cdb` |
| `dnsutils` | `dig` — uji DNS dan AXFR |
| `curl` | Unduh `domains_isp` + blacklist custom |
| `ca-certificates` | Verifikasi TLS saat unduh |
| `sudo` | Dashboard (user `cegatan`) menjalankan shim root yang diizinkan |
| `unbound-anchor` | Trust anchor DNSSEC (`root.key`) |
| `iproute2` | `ip address` (nexthop RTBH `192.0.2.1/32` di `lo`) + `ss` |
| `openssh-client` | SSH relay (relay host ↔ slave, appliance ↔ relay host) |
| `prometheus-node-exporter` | (opsional) metrik host untuk Prometheus |

Versi yang terverifikasi berjalan (Debian 13, 4 Des 2026): dnsdist
1.9.x, Unbound 1.22.x, BIRD 2.16.x. Di sandbox Ubuntu 24.04
(dnsdist 1.8.3, Unbound 1.19.2, BIRD 2.14) config yang sama lolos
validasi — lihat "Temuan validasi" di `README.md`.

### 2.2 Relay (`install-relay.sh`, dijalankan DI RELAY HOST)

```bash
apt-get install -y dnsutils tinycdb curl ca-certificates python3 openssh-client
```

Tanpa dnsdist/unbound/bird2 — relay hanya menarik AXFR, parse, dan
mendorong daftar ke appliance.

---

## 3. Instalasi appliance

```bash
# Sebagai root, dari root repo cegatan-appliance:
./install.sh
```

Installer **idempotent** — aman dijalankan ulang (file lama di-backup
`*.bak-<timestamp>`, config yang sudah ada tidak ditimpa sembarangan).

### 3.1 Pertanyaan installer

Tekan Enter untuk memakai default. Semua bisa di-override via
environment variable — lihat header `install.sh`.

| Pertanyaan | Default | Keterangan |
|---|---|---|
| IP manajemen | terdeteksi dari default route | Router-id BIRD + listen dashboard |
| Jaringan manajemen (CIDR) | terdeteksi dari interface | ACL DNS awal + allowlist Prometheus |
| Host slave Kominfo | `10.1.1.34` | Untuk sync langsung (bila diaktifkan) |
| User SSH slave | `root` | |
| URL domains_isp | `https://trustpositif.komdigi.go.id/assets/db/domains_isp` | |
| Username admin dashboard | `admin` | |
| Password admin dashboard | *(ditanya tanpa echo, 2x)* | **Minimal 12 karakter**; ditolak bila sama dengan username/`admin`/`cegatan`. Disalurkan ke `--create-admin` via file sementara mode 600 (bukan env/argv) |
| Sync-kominfo langsung? | `tidak` | Default **tidak** — pakai relay host |

### 3.2 Yang dilakukan installer (ringkas)

1. Cek root + Debian 12/13; install paket (lihat §2.1).
2. Buat user `cegatan` (system, nologin) + masukkan ke grup `systemd-journal`.
3. Buat direktori + deploy config (`/etc/dnsdist/dnsdist.conf`,
   `/etc/unbound/unbound.conf.d/cegatan.conf`, `/etc/bird/bird.conf`
   dengan router-id = IP manajemen, `/etc/cegatan/cegatan.conf` dari
   example bila belum ada).
4. Deploy `scripts/` ke `/opt/cegatan/scripts/` (mode 755) + symlink
   `sync-custom` → `sync-custom-blacklist.sh`; deploy `dashboard/` ke
   `/opt/cegatan/dashboard/` (+ `py_compile`).
5. Deploy unit systemd + drop-in BIRD (`192.0.2.1/32` di `lo`, wajib
   agar route RTBH diterima) + drop-in dnsdist (`LimitNOFILE=65535`).
6. Buat file awal: `acl.conf`, `whitelist.lua`, `custom-sources.json`,
   lapis RTBH, `kominfo_blackhole.conf`, `merge-manifest.json`.
   **Mode awal penting:** `acl.conf`/`whitelist.lua` **640
   `cegatan:_dnsdist`**; CDB tetap **644** (dibutuhkan `_dnsdist`).
7. Generate secret dnsdist (`api.key`, `webserver.key`, `console.key`,
   mode 640 `root:_dnsdist`, dari `/dev/urandom`, **tidak pernah dicetak**).
8. Buat CDB placeholder kosong (mode **644**) agar dnsdist bisa start
   sebelum sync pertama.
9. `unbound-control-setup` + `unbound-anchor` + perbaiki kepemilikan
   `root.key` (`root:unbound`, 664).
10. Buat key relay appliance → relay host (`/etc/cegatan/relay_ssh_key`,
    ed25519, 600) + gate paksa relay
    (`/opt/cegatan/bin/cegatan-relay-gate`, 755).
11. Generate **password BGP** acak (base64 24 byte, simpan di
    `/etc/bird/bgp_password`, **600 `root:root`**) + tulis
    `/etc/bird/rtbh-guard.conf` (644) berisi `MGMT_NETWORKS` +
    `SERVICE_IPS`. Router **harus** memakai password yang sama +
    `ttl security` aktif.
12. Pasang shim (`/opt/cegatan/bin/{birdc,unbound-control,systemctl}`) +
    sudoers `/etc/sudoers.d/cegatan-dashboard` (validasi `visudo -c`).
13. Validasi config (`dnsdist --check-config` **sebagai `_dnsdist**`,
    `unbound-checkconf`, `bird -p`); gagal = instalasi gagal.
    Installer **menolak melanjutkan** bila placeholder
    `__BGP_PASSWORD__` masih tersisa di `bird.conf`.
14. Validasi config dashboard (`app.py --check-config`) + buat/reset
    user admin. Output: `/var/lib/cegatan/check-config.json`.
15. Pasang **firewall nftables** (default-aktif; skip via env
    `CEGATAN_FIREWALL=tidak`): input default DROP; 53 hanya dari ACL,
    179 + 8080 hanya dari jaringan manajemen, SSH 22 terbuka.
16. Enable + start `unbound`, `bird`, `dnsdist`, `cegatan-dashboard` +
    timer (`sync-domains-isp`, `rtbh-merge`, `sync-custom`; timer
    `sync-kominfo` hanya bila sync lokal dipilih) + smoke test DNS +
    **uji validasi DNSSEC** (`dnssec-failed.org` harus SERVFAIL bila
    `google.com` NOERROR) + cetak socket yang listen (`ss -tulpn`).
17. Cetak langkah post-install (URL dashboard, relay, prasyarat SSH, uji).

**Fail-fast vs lanjut-dengan-peringatan.** Langkah kritis menggagalkan
instalasi (`die`): validasi config, password BGP placeholder tersisa,
validasi DNSSEC gagal, service tidak aktif setelah start. Langkah
opsional hanya memberi peringatan keras dan lanjut:
`prometheus-node-exporter` gagal pasang, firewall nftables gagal
diterapkan, uji DNSSEC tidak konklusif (timeout).

### 3.3 Setelah instalasi

Buka `http://<IP-MANAJEMEN>:8080`, login dengan user admin yang dibuat
saat instalasi.

Verifikasi cepat:

```bash
systemctl status dnsdist unbound bird cegatan-dashboard
systemctl list-timers 'cegatan-*'

dig @127.0.0.1 google.com +short          # forward (harus terjawab)
dig @127.0.0.1 pornhub.com +short         # CNAME lamanlabuh.aduankonten.id.
dig @127.0.0.1 www.pornhub.com +short     # CNAME juga (suffix match)

birdc show protocols
birdc show route table rtbh4 count
```

### 3.4 Catatan port 53 / systemd-resolved

dnsdist mengikat `0.0.0.0:53`. Bila `systemd-resolved` (stub
`127.0.0.53:53`) masih jalan, start dnsdist bisa gagal. Installer hanya
memperingatkan (host butuh DNS saat install). Bila gagal, matikan stub
setelah instalasi selesai:

```bash
systemctl disable --now systemd-resolved
printf 'nameserver 8.8.8.8\nnameserver 1.1.1.1\n' > /etc/resolv.conf
systemctl restart dnsdist
```

---

## 4. Instalasi relay (di relay host)

```bash
# Sebagai root DI RELAY HOST, dari root repo cegatan-appliance:
./install-relay.sh
```

Installer relay menanyakan slave (default `10.1.1.34`, user `root`, zone
`trustpositifkominfo`, key default `~/.ssh/id_rsa` bila ada) dan
appliance tujuan (host **wajib diisi**, user `root`, port `22`, key
default **key khusus relay** `~/.ssh/cegatan-relay-appliance` yang
dibuat installer ini — bukan `~/.ssh/id_rsa` umum). Nilai host/user
divalidasi, mode private key ditolak bila lebih longgar dari 600, dan
host key slave + appliance **dipin** via `ssh-keyscan` + konfirmasi
fingerprint (bukan `StrictHostKeyChecking=accept-new`).

Yang dilakukan installer relay:

1. Install paket relay saja (lihat §2.2) — **tanpa** dnsdist/unbound/bird2.
2. Verifikasi SSH relay host → slave (dig SOA di slave) dan relay host → appliance.
   Gagal = instalasi berhenti dengan instruksi.
3. Deploy script relay + `lib/common.sh` ke `/opt/cegatan/scripts/`.
4. Tulis `/etc/cegatan/cegatan.conf` (relay host) bagian `[general]`,
   `[kominfo]`, `[relay]` (backup dulu bila ada) — mode **640 `root:root`**;
   `/var/lib/cegatan` di relay host mode **750**.
5. Deploy `cegatan-relay-kominfo.service` + `.timer` ke
   `/etc/systemd/system` **apa adanya** (salin; tidak ada token
   `@...@` yang disubstitusi — unit membaca semua parameter dari
   `/etc/cegatan/cegatan.conf`).
6. Enable timer + jalankan relay sekali untuk verifikasi ujung-ke-ujung
   (AXFR pertama ~1,7 GB + parse — bisa beberapa menit; bila serial
   belum berubah, jalan ini cepat karena hanya cek serial).

### 4.1 Prasyarat SSH tiga arah

**(a) relay host → slave Kominfo** — relay host sudah punya `~/.ssh/id_rsa`
(RSA 4096). Verifikasi dari relay host:

```bash
ssh root@10.1.1.34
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
APPLIANCE dengan `command=` paksa ke gate relay:

```bash
# Di relay host, tampilkan pubkey relay khusus:
cat ~/.ssh/cegatan-relay-appliance.pub
# Di appliance (root), tambahkan ke ~/.ssh/authorized_keys:
echo 'command="/opt/cegatan/bin/cegatan-relay-gate",no-port-forwarding,no-agent-forwarding,no-pty,from="<IP-RELAY>",restrict <ISI-PUBKEY-DI-ATAS>' >> ~/.ssh/authorized_keys
```

Ganti `<IP-RELAY>` dengan IP relay host. Gate hanya mengizinkan perintah
yang dipakai `sync-kominfo-axfr.sh` — key ini **bukan** shell root ke
appliance; perintah lain ditolak. **Penting:** gate hanya bekerja
dengan scp mode **legacy** — script relay harus memakai `scp -O`.

**(c) appliance → relay host** (tombol "Sync sekarang" manual dari dashboard):

```bash
# Di appliance, tampilkan pubkey (juga dicetak di akhir install.sh):
cat /etc/cegatan/relay_ssh_key.pub
# Di relay host (root), tambahkan ke authorized_keys dengan command= paksa:
echo 'command="/opt/cegatan/scripts/sync-kominfo-axfr.sh --force",no-port-forwarding,no-agent-forwarding,no-pty,from="<IP-APPLIANCE>",restrict <ISI-PUBKEY-DI-ATAS>' >> ~/.ssh/authorized_keys
```

`command=` di atas **harus sama persis** dengan yang dikirim tombol sync
dashboard: `"<relay_script> --force"` (lihat `[relay] relay_script` di
`cegatan.conf`).

### 4.2 Verifikasi relay

```bash
# Di relay host:
# Cek serial + apakah sync akan jalan (tanpa AXFR, tanpa ubah apa pun):
/opt/cegatan/scripts/sync-kominfo-axfr.sh --check-only
# Paksa sync penuh (abaikan serial):
/opt/cegatan/scripts/sync-kominfo-axfr.sh --force
# Status terakhir (JSON):
cat /var/lib/cegatan/sync-status.json
# Log jalan terakhir:
journalctl -u cegatan-relay-kominfo.service -n 50
systemctl list-timers cegatan-relay-kominfo.timer

# Di appliance (pastikan dorongan sampai + merge jalan):
ls -l /var/lib/cegatan/lists/kominfo-domains.txt
cat /var/lib/cegatan/lists/merge-manifest.json
dig @127.0.0.1 pornhub.com +short   # harus: lamanlabuh.aduankonten.id.
```

> **Jangan aktifkan relay dan sync-kominfo lokal bersamaan.** Timer
> `cegatan-sync-kominfo` di appliance harus NONAKTIF bila relay dipakai
> (keduanya menulis daftar Kominfo yang sama tanpa lock lintas mesin).

### 4.3 Sync langsung dari appliance (tanpa relay host)

Bila tidak ada host relay, atau relay sedang mati, appliance bisa sync
langsung ke slave Kominfo — sama seperti mode `SYNC_LOKAL=ya` installer
(timer `cegatan-sync-kominfo` tiap 6 jam), tapi dipicu manual on-demand
dari dashboard.

**Cara pakai:** menu **Blacklist** → kartu *Status sync slave Kominfo* →
tombol **"Sync langsung (tanpa relay)"**. Dialog peringatan akan muncul:
jangan dipakai bersamaan dengan relay host yang aktif — keduanya menulis
daftar Kominfo yang sama tanpa lock lintas mesin. Endpoint:
`POST /blacklist/sync-direct` (202, jalan di latar belakang; sync penuh
butuh beberapa menit; progres dipantau lewat kartu status sync dan log
`/var/log/cegatan/sync-direct-manual.log`).

**Prasyarat SSH (sama seperti timer lokal):**

- Appliance bisa SSH ke slave (`ssh root@10.1.1.34` atau alias
  `kominfo-slave` berhasil). Slave OpenSSH 6.0p1 (Debian 7) hanya
  mendukung tanda tangan `ssh-rsa` — butuh blok `Host kominfo-slave` di
  `/root/.ssh/config` appliance (lihat §4.1).
- `/etc/cegatan/known_hosts` berisi fingerprint slave yang terverifikasi
  (`StrictHostKeyChecking=yes`, jangan kembalikan ke `accept-new`).
- Appliance bisa SSH ke dirinya sendiri (`ssh root@<IP-MANAJEMEN> true`)
  — langkah merge script melakukan `scp` + `ssh` ke host appliance
  sendiri. Bila gagal, sync akan gagal di langkah merge SETELAH AXFR +
  parse selesai (CDB lama tetap aman, tapi membingungkan).
- Bila tombol menampilkan "Sync langsung belum siap", periksa catatan
  di bawah tombol (shim belum terpasang / known_hosts kosong / key
  tidak ditemukan).

**Cara kerja (keamanan):** dashboard jalan sebagai user `cegatan`
(`ProtectSystem=strict`, `ProtectHome=yes`). Endpoint TIDAK menjalankan
script sync langsung sebagai anak dashboard — anak proses dashboard
mewarisi mount namespace read-only, sehingga script sync (butuh tulis
`/var/lib/dnsdist` + `/var/lock/cegatan` + `/root/.ssh`) GAGAL walau
via sudo shim (dibuktikan 6 Des 2026: `Read-only file system` di
`/var/lock/cegatan`). Sebagai gantinya endpoint memicu service systemd
oneshot `cegatan-sync-kominfo-manual.service` via `systemctl start`
(lewat shim `/opt/cegatan/bin/systemctl`, pola yang sama seperti restart
dnsdist): service itu jalan DI LUAR sandbox dashboard (`User=root`,
`ReadWritePaths` sendiri) dan menjalankan `sync-kominfo-axfr.sh
--force`. Sudoers hanya mengizinkan `systemctl start
cegatan-sync-kominfo-manual.service`
(`/etc/sudoers.d/cegatan-dashboard`). Log detail sync ada di
`/var/log/cegatan/sync-kominfo-axfr.log` + journal service
(`journalctl -u cegatan-sync-kominfo-manual.service`); log
`/var/log/cegatan/sync-direct-manual.log` hanya mencatat siapa memicu
sync manual dan kapan.

---

## 5. Linux selain Debian — bisakah?

**Jawaban singkat: komponennya bisa, installernya tidak.**

`install.sh` dan `install-relay.sh` **hanya mendukung Debian 12/13**
dan sengaja menolak Ubuntu (layout paket dan nama service berbeda).
Untuk distribusi lain, instalasi harus dilakukan **manual** dengan
memetakan tiap dependensi di §2 ke padanan distro tersebut. Yang perlu
diperhatikan saat porting manual:

| Aspek | Debian (yang diasumsikan repo ini) | Yang berubah di distro lain |
|---|---|---|
| Nama paket | `dnsdist unbound bird2 python3 tinycdb dnsutils curl ca-certificates sudo unbound-anchor iproute2 openssh-client` | Nama paket berbeda (mis. RHEL/Fedora: `dnsdist`, `unbound`, `bird`, `python3`, `tinycdb` mungkin tidak ada di repo bawaan — bangun dari source atau cari COPR; `dnsutils` → `bind-utils`; `iproute2` → `iproute`) |
| User dnsdist | `_dnsdist` (dibuat paket) | Nama user berbeda (mis. `dnsdist`); sesuaikan kepemilikan `acl.conf`/`whitelist.lua` (640 `cegatan:<user-dnsdist>`) dan mode CDB (644) |
| Lokasi config | `/etc/dnsdist/`, `/etc/unbound/unbound.conf.d/`, `/etc/bird/`, `/etc/cegatan/`, `/var/lib/dnsdist/`, `/var/lib/cegatan/` | Umumnya sama di systemd-based distro; periksa apakah Unbound memakai `unbound.conf.d/` atau `unbound.conf` tunggal |
| Unit systemd | `dnsdist.service`, `unbound.service`, `bird.service`, unit `cegatan-*` | Nama unit bisa berbeda (mis. `bird.service` vs `bird2.service`); sesuaikan `systemctl enable/start` dan nama di `shim` |
| `unbound-anchor` | Paket terpisah | Di sebagian distro sudah menyatu dengan `unbound`; pastikan `root.key` ada dan `root:unbound` 664 |
| `nftables` | `/etc/nftables.conf`, service `nftables` | Bila distro memakai firewalld/iptables, tulis ulang aturan §3.2 langkah 15 secara manual (53 dari ACL, 179 + 8080 hanya jaringan manajemen) |
| `systemd-resolved` | Stub `127.0.0.53:53` | Bila distro tidak memakai resolved, langkah §3.4 tidak diperlukan |
| Python | `python3` stdlib saja (tanpa pip) | Sama di semua distro — dashboard tidak butuh modul pihak ketiga |
| `tinycdb` / `cdb` | Paket `tinycdb`, binary `/usr/bin/cdb` | Bila tidak ada paketnya, bangun `tinycdb` dari source (https://www.corpit.ru/mjt/tinycdb.html) atau pakai `cdb` dari paket `cdb` (periksa opsi CLI-nya — format input `+len,0:key->` sama) |

**Yang tidak berubah lintas distro** (karena ini konfigurasi aplikasi,
bukan OS): isi `dnsdist.conf` (Lua), `unbound.conf` (fragment),
`bird2.conf`, skema dashboard + SQLite, format CDB `+len,0:domain->`,
aturan parse AXFR/domains_isp, dan format route RTBH
`route <prefix> via 192.0.2.1 { bgp_community.add((65001, 666)); };`.

**Rekomendasi:** bila target bukan Debian, jalankan dulu di Debian
12/13 (VM) sebagai referensi yang sudah terverifikasi, lalu porting
manual per tabel di atas dan validasi dengan perintah di §3.3 +
`dnsdist --check-config`, `unbound-checkconf`, `bird -p`.

---

## 6. Konfigurasi pasca-instalasi

Semua di `/etc/cegatan/cegatan.conf` (mode 640 `root:cegatan`; contoh
lengkap + komentar: `configs/cegatan.conf.example`). Setelah mengubah
config, restart dashboard (`systemctl restart cegatan-dashboard`) atau
reload layanan terkait.

| Yang diatur | Di mana | Keterangan |
|---|---|---|
| Akses slave Kominfo | `[relay]` `slave_host`/`slave_user`/`slave_ssh_key` | Host default `10.1.1.34`, zone `trustpositifkominfo` |
| URL domains_isp | `[domains_isp]` `url` | Default URL Komdigi |
| Password admin dashboard | Dashboard menu Sistem, atau jalankan ulang `install.sh` | Jangan tulis password di file config |
| Jaringan manajemen | `[metrics]` `allowlist`, `[rtbh]` `mgmt_networks`, ACL DNS | Jaringan pelanggan **tidak boleh** ada di allowlist Prometheus |
| IP yang dilindungi RTBH | `[rtbh]` `service_ips`, `sinkhole_ips` | IP layanan sendiri + IP sinkhole tidak boleh masuk RTBH |

---

## 7. Troubleshooting instalasi

| Gejala | Penyebab umum + perbaikan |
|---|---|
| `install.sh` menolak: "OS tidak didukung" | Bukan Debian 12/13 (mis. Ubuntu). Lihat §5 untuk porting manual. |
| dnsdist gagal start, port 53 dipakai | `ss -lunp \| grep ':53'` — bila systemd-resolved, lihat §3.4. |
| dnsdist tidak membaca CDB / blacklist tidak jalan | (1) CDB **harus 644**; (2) direktori `/var/lib/dnsdist` **harus 755** (traversal `_dnsdist`); (3) uji `runuser -u _dnsdist -- cdb -q /var/lib/dnsdist/trustpositif.cdb pornhub.com` (harap rc=0). |
| `dnsdist --check-config` gagal sebagai `_dnsdist` tapi lolos sebagai root | Periksa mode `acl.conf`/`whitelist.lua` (640 `cegatan:_dnsdist`) dan `/var/lib/dnsdist` (755). |
| BIRD: tabel `rtbh4` kosong | Nexthop `192.0.2.1` tidak on-link: `ip address show dev lo \| grep 192.0.2.1` — bila kosong, `ip address add 192.0.2.1/32 dev lo` + periksa drop-in bird, lalu `systemctl restart bird`. |
| BIRD: sesi BGP tidak established | Normal bila router belum dikonfigurasi (AS 65001, port 179). Bila router sudah dikonfigurasi tapi tetap tidak naik: periksa password BGP (`/etc/bird/bgp_password`, 600, root-only) + `ttl security` aktif di kedua sisi (bila router multi-hop, hapus `ttl security`, set `multihop N`). |
| `bird -p` gagal: `rtbh-guard.conf` tidak ada | File itu dibuat `install.sh` dari jawaban MGMT_NETWORK/MGMT_IP. Buat ulang isinya (`define MGMT_NETWORKS = [ <CIDR> ];` + `define SERVICE_IPS = [ <IP>/32 ];`) lalu `bird -p` ulang. |
| Unbound gagal start, `root.key: Permission denied` | `chown root:unbound /var/lib/unbound/root.key && chmod 664 /var/lib/unbound/root.key`; pastikan `unbound-anchor` terpasang. |
| Dashboard tidak bisa membaca statistik dnsdist | Endpoint statistik dnsdist 1.8.3+ adalah `/api/v1/servers/localhost/statistics` (bukan `/jsonstat` — 404). |
