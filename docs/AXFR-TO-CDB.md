# AXFR Kominfo → CDB dnsdist

Dokumen ini menjelaskan cara mengubah hasil AXFR zone
`trustpositifkominfo` (disebut juga file `trustpositifkominfo.db` /
`kominfo-axfr-*.zone`) menjadi file CDB (`trustpositif.cdb`) yang dibaca
dnsdist sebagai blacklist. Ini adalah **jalur manual** (satu kali jalan,
di mesin yang punya akses ke slave). Jalur otomatis yang dipakai
appliance sehari-hari adalah relay host + `merge-blacklist.sh`
(lihat `README.md` bagian relay) — tapi logika parse-nya **sama persis**
dengan yang dijelaskan di sini.

> **Jangan tertukar dengan tool zet-dns.** zet-dns memakai binary custom
> `blcreate` (input daftar domain polos via stdin). Cegatan memakai tool
> **`cdb` dari paket `tinycdb`** (`/usr/bin/cdb`) dengan format input
> `+<len>,0:<domain>->`. Keduanya menghasilkan CDB, tapi format input
> dan tool-nya berbeda — jangan campur.

---

## 1. Sumber data

| Item | Nilai |
|---|---|
| Zone | `trustpositifkominfo` (RPZ, BIND 9.8.4-rpz2) |
| Slave | `10.1.1.34` (hostname `<HOSTNAME-SLAVE>`, Debian 7 Wheezy, root) |
| Master hidup | `182.23.79.202`, `139.255.196.202` (master `27.54.116.66` MATI) |
| Target CNAME | tunggal: `lamanlabuh.aduankonten.id` |
| Snapshot 4 Des 2026 | serial SOA **26120400**, **20.683.149 record** AXFR, file zone ~1,7 GB |

**AXFR hanya bisa dari slave sendiri.** Slave tidak mengizinkan
transfer ke sembarang host — `dig AXFR` langsung dari appliance/VM
**ditolak**. Yang bisa AXFR:

- DI slave: `dig AXFR @127.0.0.1` (BIND hanya melayani transfer ke
  localhost), atau
- Via relay host: relay host sudah punya key SSH ke slave (`~/.ssh/id_rsa`),
  jadi AXFR dijalankan DI slave lewat SSH, lalu hasilnya ditarik ke relay host.

Perintah AXFR (dijalankan di slave, atau via `ssh root@10.1.1.34`):

```bash
# Cek serial dulu (tanpa AXFR penuh):
dig +tcp +short SOA trustpositifkominfo @127.0.0.1

# AXFR penuh ke file:
dig +tcp AXFR trustpositifkominfo @127.0.0.1 > kominfo-axfr-20261204.zone
```

Di relay host, hasil AXFR disimpan di `~/kominfo/`:

```
~/kominfo/
  kominfo-axfr-20261204.zone   # 1,7 GB, hasil AXFR
  kominfo-domains.txt          # daftar domain bersih (hasil parse)
  kominfo-cdb-input.txt        # format +len,0:domain-> (input cdb -c)
  trustpositif.cdb.new               # CDB baru (siap deploy)
  domains_isp                  # file domains_isp Komdigi (lihat DOMAINS-ISP.md)
  domains_isp-ips.txt          # 828 IPv4 dari domains_isp
```

---

## 2. Aturan parse (AXFR → daftar domain)

Aturan ini yang menentukan isi CDB. Diterapkan oleh
`build-kominfo-cdb.sh` (manual, di relay host) dan oleh
`sync-kominfo-axfr.sh` (relay otomatis) — **identik**.

1. **Ambil hanya record CNAME.** Baris tanpa token `CNAME` dibuang
   (SOA, NS, A, dan lain-lain bukan blacklist domain).
2. **Buang owner yang berupa IP.** Owner berbentuk
   `<ipv4>.trustpositifkominfo.` (mis. `1.2.3.4.trustpositifkominfo.`)
   dibuang — itu entri IP, bukan domain.
3. **Buang wildcard.** Owner berawalan `*.` dibuang.
4. **Strip suffix `.trustpositifkominfo.`** dari owner yang tersisa.
   Contoh: `pornhub.com.trustpositifkominfo.` → `pornhub.com`.
5. **Lowercase ASCII saja.** `tr 'A-Z' 'a-z'`; non-ASCII dibuang oleh
   filter berikutnya (bukan domain valid).
6. **Dedup + sort** dengan `LC_ALL=C` (`sort -u`).

**Yang SENGAJA tidak diikutkan: 828 kunci IP di CDB lama.** CDB lama
berisi 828 entri IPv4. Entri IP itu **inert untuk dnsdist** (lookup CDB
dnsdist hanya mencocokkan nama domain) — jadi tidak digabung ke CDB
baru. 828 IP itu dipakai terpisah sebagai sumber RTBH (lihat
`docs/DOMAINS-ISP.md` dan `README.md` bagian RTBH).

**Hasil verifikasi 4 Des 2026** (AXFR serial 26120400 vs CDB lama):

| | Jumlah |
|---|---|
| Record AXFR | 20.683.149 |
| Domain unik hasil parse (CDB baru) | 10.354.618 |
| Domain di CDB lama | 10.342.398 |
| Irisan (ada di keduanya) | 10.341.549 |
| Hanya di CDB baru | 849 (828 IP + 21 domain) |
| Hanya di CDB lama | 24 |

Catatan: angka 10.354.618 adalah hasil sync relay terakhir
(serial 26120404); snapshot awal serial 26120400 menghasilkan
10.341.549 + 849 = 10.342.398 domain unik sebelum dedup final
(angka pastinya tercatat di `kominfo-domains.txt` tiap run).

---

## 3. Format CDB (tinycdb)

Tool yang dipakai adalah **`cdb` dari paket `tinycdb`** (versi 0.81-2
di Debian; binary `/usr/bin/cdb`). Ini **bukan** `cdb` dari paket lain
dan **bukan** `blcreate` zet-dns.

### 3.1 Format input (`kominfo-cdb-input.txt`)

Satu baris per domain, format native tinycdb:

```
+<panjang-domain>,0:<domain>->
```

Contoh (domain `pornhub.com` = 11 karakter):

```
+11,0:pornhub.com->
```

Dibuat dengan `awk`:

```bash
awk '{ printf "+%d,0:%s->\n", length($0), $0 }' kominfo-domains.txt \
  > kominfo-cdb-input.txt
```

### 3.2 Baris kosong di akhir — WAJIB

**File input WAJIB diakhiri satu baris kosong.** Tanpa itu, `cdb -c`
gagal dengan error `bad format`. Ini sudah diperbaiki di repo (pernah
jadi bug saat instalasi pertama di VM).

```bash
printf "\n" >> kominfo-cdb-input.txt
```

### 3.3 Membangun CDB

```bash
rm -f trustpositif.cdb.new
cdb -c trustpositif.cdb.new kominfo-cdb-input.txt
```

### 3.4 Perintah `cdb` yang berguna

```bash
cdb -s trustpositif.cdb.new            # statistik (jumlah record, ukuran)
cdb -l trustpositif.cdb.new            # daftar semua key (hati-hati: ~10 juta baris)
cdb -l trustpositif.cdb.new | wc -l    # hitung key

cdb -q trustpositif.cdb.new pornhub.com   # exit 0 = ketemu (terblokir)
cdb -q trustpositif.cdb.new google.com    # exit 100 = tidak ketemu (lolos)
```

---

## 4. Script lengkap (jalur manual, di relay host)

File: `build-kominfo-cdb.sh` (dijalankan DI relay host, di `~/kominfo`).
Salin script ini ke relay host bila belum ada, lalu jalankan sebagai root.

```bash
#!/bin/bash
# Parse AXFR RPZ Kominfo -> file CDB format Cegatan (trustpositif.cdb).
# Dijalankan DI relay host, di ~/kominfo.
# Input : kominfo-axfr-20261204.zone (AXFR segar dari slave 10.1.1.34)
# Output: trustpositif.cdb.new (siap gantikan trustpositif.cdb di VM, SETELAH backup)
#         kominfo-domains.txt (daftar domain, audit)
#         kominfo-cdb-input.txt (format +len,0:domain-> untuk `cdb -c`)
set -e
export LC_ALL=C
D=~/kominfo
cd "$D"
AXFR=kominfo-axfr-20261204.zone

# 1. AXFR -> daftar domain bersih
awk '
  /^[[:space:]]*;/ { next }
  NF==0 { next }
  {
    owner=$1
    cname_pos=0
    for (i=1; i<=NF; i++) if ($i=="CNAME") { cname_pos=i; break }
    if (cname_pos==0) next
    if (owner ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.trustpositifkominfo\.$/) next
    if (owner ~ /^\*\./) next
    sub(/\.trustpositifkominfo\.$/, "", owner)
    print owner
  }' "$AXFR" | tr 'A-Z' 'a-z' | sort -u > kominfo-domains.txt

# 2. Format CDB: +len-byte,0:domain->
#    (tinycdb native format WAJIB diakhiri baris kosong — tanpa itu: "bad format")
awk '{ printf "+%d,0:%s->\n", length($0), $0 }' kominfo-domains.txt > kominfo-cdb-input.txt
printf "\n" >> kominfo-cdb-input.txt

# 3. Bangun CDB baru
rm -f trustpositif.cdb.new
cdb -c trustpositif.cdb.new kominfo-cdb-input.txt

# 4. Verifikasi
echo "== HASIL =="
echo -n "domain unik : "; wc -l < kominfo-domains.txt
ls -lh trustpositif.cdb.new
cdb -s trustpositif.cdb.new
echo -n "keys di CDB baru (cdb -l) : "; cdb -l trustpositif.cdb.new | wc -l
echo "== UJI LOOKUP (harus ketemu: pornhub.com, sbobet.com) =="
cdb -q trustpositif.cdb.new pornhub.com; echo "pornhub exit:$?"
cdb -q trustpositif.cdb.new sbobet.com; echo "sbobet exit:$?"
echo "== UJI LOOKUP (harus TIDAK ketemu: google.com, detik.com) =="
cdb -q trustpositif.cdb.new google.com; echo "google exit:$?"
cdb -q trustpositif.cdb.new detik.com; echo "detik exit:$?"
```

Jalankan:

```bash
chmod +x build-kominfo-cdb.sh
./build-kominfo-cdb.sh
```

Hasil yang diharapkan (angka dapat berubah mengikuti serial zone):

```
domain unik : 10354618
trustpositif.cdb.new  (sekitar 449 MB)
pornhub exit:0
sbobet exit:0
google exit:100
detik exit:100
```

---

## 5. Deploy CDB baru ke appliance/VM

### 5.1 Backup dulu

```bash
# Di VM/appliance (root):
cp -a /var/lib/dnsdist/trustpositif.cdb /var/lib/dnsdist/trustpositif.cdb.bak-YYYYMMDD
```

### 5.2 Salin + mode file — KRITIS

```bash
# Salin CDB baru dari relay host ke VM, lalu:
chmod 644 /var/lib/dnsdist/trustpositif.cdb
```

**Mode HARUS 644.** Mode 640 membuat user `_dnsdist` tidak bisa
membaca CDB (pernah terjadi saat instalasi pertama — blacklist
tampak "tidak jalan" padahal file-nya ada). Direktori
`/var/lib/dnsdist` juga **harus 755** (traversal `_dnsdist`).

Verifikasi sebagai user `_dnsdist`:

```bash
runuser -u _dnsdist -- cdb -q /var/lib/dnsdist/trustpositif.cdb pornhub.com
echo "exit:$?"   # harus 0
```

### 5.3 Reload dnsdist

Tidak perlu restart. dnsdist membaca CDB via
`newCDBKVStore("/var/lib/dnsdist/trustpositif.cdb", 300)` — memeriksa
perubahan tiap **300 detik** dan memuat ulang otomatis.

Verifikasi lewat DNS:

```bash
dig @127.0.0.1 pornhub.com +short
# harus: lamanlabuh.aduankonten.id.
dig @127.0.0.1 google.com +short
# harus: terjawab (bukan CNAME sinkhole)
```

### 5.4 Jalur otomatis (yang dipakai appliance)

Di appliance, langkah manual di atas **tidak** dilakukan langsung.
Alurnya:

```
slave Kominfo → relay host (AXFR, serial-triggered, tiap 30 mnt)
  → parse (aturan yang sama, §2)
  → kominfo-domains.txt didorong ke appliance (scp -O + gate)
  → merge-blacklist.sh DI appliance menggabung daftar Kominfo +
    daftar custom → SATU trustpositif.cdb (atomic swap, mode 644)
  → dnsdist reload otomatis tiap 300 detik
```

`merge-blacklist.sh` adalah **satu-satunya penulis** `trustpositif.cdb` di
appliance. Jangan menulis CDB langsung ke `/var/lib/dnsdist/` dari
proses lain — merge akan menimpa dan manifest (`merge-manifest.json`)
jadi tidak konsisten.

---

## 6. Cara dnsdist memakai CDB

Dari `configs/dnsdist.conf`:

```lua
local cdb_main = newCDBKVStore("/var/lib/dnsdist/trustpositif.cdb", 300)
```

- Lookup memakai pencocokan **suffix**: `pornhub.com` di CDB berarti
  `pornhub.com`, `www.pornhub.com`, dan `sub.pornhub.com` semuanya
  terblokir.
- Bila cocok (nama/suffix), dnsdist menjawab dengan
  `SpoofCNAME("lamanlabuh.aduankonten.id")` — klien diarahkan ke
  halaman sinkhole Kominfo.
- Whitelist (SuffixMatch, `/etc/dnsdist/whitelist.lua`) diperiksa
  **sebelum** CDB — domain yang di-whitelist lolos meski ada di CDB.
- ACL (`/etc/dnsdist/acl.conf`, default-deny) diperiksa sebelum
  semuanya — klien di luar ACL tidak dilayani sama sekali.

---

## 7. Troubleshooting

| Gejala | Penyebab + perbaikan |
|---|---|
| `cdb -c` gagal: `bad format` | File input tidak diakhiri baris kosong. Tambah `printf "\n" >> kominfo-cdb-input.txt` lalu ulangi `cdb -c`. |
| `cdb -q` ketemu sebagai root tapi tidak sebagai `_dnsdist` | Mode CDB bukan 644, atau `/var/lib/dnsdist` bukan 755. Perbaiki mode (lihat §5.2). |
| Domain terblokir tidak berubah setelah deploy CDB baru | dnsdist reload tiap 300 detik — tunggu hingga 5 menit. Bila tetap: periksa `merge-manifest.json` (waktu merge terakhir) dan pastikan file yang diganti benar `/var/lib/dnsdist/trustpositif.cdb`. |
| Jumlah domain hasil parse jauh lebih kecil dari 10 juta | Periksa serial zone (apakah AXFR-nya lengkap?) dan apakah aturan parse berubah. Bandingkan dengan `wc -l kominfo-domains.txt` run sebelumnya; penurunan >20% ditahan oleh pagar sync relay. |
| AXFR ditolak dari appliance/VM | Normal — appliance tidak ada di allow-transfer. Pakai relay host (lihat `README.md` bagian relay) atau jalankan AXFR di slave. |
| `dig AXFR` dari relay host langsung gagal | AXFR harus dijalankan DI slave (`@127.0.0.1`) — relay host hanya SSH ke slave lalu menjalankan dig di sana. |
