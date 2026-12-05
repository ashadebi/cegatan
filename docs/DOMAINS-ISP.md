# Parsing `domains_isp` Komdigi

Dokumen ini menjelaskan file `domains_isp` milik Komdigi
(trustpositif.komdigi.go.id): isinya, cara mengunduh, aturan parsing,
dan bagaimana hasilnya dipakai appliance Cegatan (RTBH + cross-check).
Jalur otomatis yang dipakai appliance adalah
`scripts/sync-domains-isp.sh` (timer harian 03:30) — logika parse di
sini **sama persis** dengan script itu.

---

## 1. Sumber data

| Item | Nilai |
|---|---|
| URL | `https://trustpositif.komdigi.go.id/assets/db/domains_isp` |
| Format | teks polos, satu entri per baris (domain, IPv4, atau CIDR) |
| Ukuran (4 Des 2026) | 232.095.008 byte (~222 MB) |
| Jumlah baris (4 Des 2026) | **10.342.398** |
| IPv4 polos | **828** — IDENTIK dengan 828 IP di CDB lama |
| CIDR | **0** |
| Baris rusak | **16** (contoh: `ttn.situs.live:29780`, `slotb?t.com`) |

### 1.1 Catatan jangkauan unduhan

Unduhan langsung dari `trustpositif.komdigi.go.id` **pernah GAGAL dari
sandbox** (empty reply, 4 Des 2026) tapi **BERHASIL dari relay host**
(IP Indonesia, HTTP 200). Bila script ini berjalan DI APPLIANCE dan
host itu tidak terjangkau dari appliance, JANGAN ubah alur utama:
jalankan script ini DI RELAY HOST, lalu dorong hasilnya
(`domains-isp-domains.txt` + `/etc/bird/rtbh-sources/domains-isp.conf`
+ state) ke appliance dan picu `rtbh-merge.sh` di sana.

Tidak ada checksum yang dipublikasikan sumber, jadi integritas dijamin
parse + pagar jumlah (lihat §4) — itu risiko residual yang diterima
operator.

---

## 2. Mengunduh

Unduh **penuh** (tanpa resume) ke berkas sementara. Resume (`-C -`)
dihapus karena server yang mengganti isi file antar run membuat resume
menggabungkan ekor lama + kepala baru.

```bash
URL="https://trustpositif.komdigi.go.id/assets/db/domains_isp"
curl -fL --proto =https --max-time 900 --max-filesize 1000000000 \
     --retry 3 --retry-delay 10 --connect-timeout 30 \
     -o domains_isp.download "$URL"
```

Batas eksplisit: `--max-time 900` (15 menit), `--max-filesize 1 GB`,
`--proto =https` (hanya HTTPS, tanpa redirect ke protokol lain).

Verifikasi ukuran minimum (default script: 100 MB):

```bash
SIZE="$(stat -c%s domains_isp.download)"
[ "$SIZE" -ge 100000000 ] || echo "PERINGATAN: file kemungkinan terpotong ($SIZE byte)"
sha256sum domains_isp.download
```

---

## 3. Aturan parse

Parse dilakukan **satu pass** (awk), tiap baris diklasifikasikan ke
salah satu dari empat kategori. Urutan pengecekan penting: IPv4 dulu,
lalu CIDR, lalu domain, sisanya rusak.

### 3.1 IPv4 polos → prefix RTBH /32

Baris adalah IPv4 valid bila:

- terdiri dari 4 oktet dipisah titik;
- tiap oktet hanya angka, nilai 0–255;
- tanpa leading zero (mis. `01.2.3.4` tidak valid).

Contoh valid: `203.0.113.10`. Hasil: prefix `203.0.113.10/32` untuk
RTBH (lihat §5).

### 3.2 CIDR → prefix RTBH apa adanya

Baris mengandung `/` dan lolos validasi CIDR:

- bagian IP valid (IPv4 seperti §3.1, atau IPv6);
- prefix numerik, 0–32 untuk IPv4, 0–128 untuk IPv6.

Contoh: `203.0.113.0/24`, `2001:db8::/32`. Pada snapshot 4 Des 2026
jumlah CIDR = **0**, tapi parser tetap menanganinya.

### 3.3 Domain → daftar cross-check

Baris adalah domain bila:

- hanya karakter ASCII `[a-z0-9._-]` (setelah lowercase);
- mengandung titik;
- tanpa titik di awal/akhir dan tanpa titik ganda (`..`).

Contoh valid: `pornhub.com`, `www.sbobet.com`.
Contoh rusak: `ttn.situs.live:29780` (ada `:`), `slotb?t.com` (ada `?`).

Domain hasil parse **tidak masuk CDB blacklist** (lihat §5) — disimpan
di `domains-isp-domains.txt` untuk cross-check terhadap AXFR Kominfo.

### 3.4 Baris rusak

Baris kosong bukan data dan bukan rusak (dilewati diam-diam). Baris
yang tidak masuk ketiga kategori di atas dihitung sebagai rusak;
maksimal 200 sampel disimpan untuk laporan.

### 3.5 Script awk (inti logika)

Diambil dari `scripts/sync-domains-isp.sh` (variabel `ip_out`,
`cidr_out`, `dom_out`, `rusak_out` adalah file keluaran):

```awk
function valid_ipv4(ip,    n, a, i) {
  n = split(ip, a, ".")
  if (n != 4) return 0
  for (i = 1; i <= 4; i++) {
    if (a[i] !~ /^[0-9]+$/) return 0
    if (a[i] + 0 < 0 || a[i] + 0 > 255) return 0
    if (length(a[i]) > 1 && substr(a[i], 1, 1) == "0") return 0
  }
  return 1
}
function valid_cidr(c,    n, ip, pfx, max) {
  n = split(c, a, "/")
  if (n != 2) return 0
  ip = a[1]; pfx = a[2]
  if (pfx !~ /^[0-9]+$/) return 0
  if (ip ~ /:/) { max = 128 } else { max = 32; if (!valid_ipv4(ip)) return 0 }
  if (pfx + 0 < 0 || pfx + 0 > max) return 0
  return 1
}
{
  line = $0
  sub(/\r$/, "", line)          # buang CR bila ada
  if (line == "") next          # baris kosong: bukan data, bukan rusak
  total++
  low = tolower(line)
  if (valid_ipv4(low)) { print low > ip_out; nip++; next }
  if (index(low, "/") && valid_cidr(low)) { print low > cidr_out; ncidr++; next }
  if (low ~ /^[a-z0-9._-]+$/ && index(low, ".") > 0 \
      && low !~ /(^\.|\.$|\.\.)/) { print low > dom_out; ndom++; next }
  nrusak++
  if (nrusak <= 200) print line > rusak_out
}
END {
  printf "N_TOTAL=%d\nN_DOMAIN=%d\nN_IP=%d\nN_CIDR=%d\nN_RUSAK=%d\n", total, ndom, nip, ncidr, nrusak
}
```

Setelah parse, ketiga kategori di-`sort -u` (dedup) lalu dihitung.
Perhatian: `awk` hanya membuat file keluaran bila ada baris yang
cocok — bila suatu kategori kosong (nyata: 0 CIDR), file-nya tidak
pernah dibuat dan `sort -u` gagal ("No such file or directory").
Script membuat ketiganya dulu dengan `touch` agar kategori kosong
tetap valid.

---

## 4. Pagar jumlah (guard)

Sebelum hasil parse dipakai, jumlah IP dibandingkan dengan run
sebelumnya. Bila melewati ambang, run **DITAHAN** (exit 2, bukan error)
— berkas RTBH TIDAK ditulis, `rtbh-merge` TIDAK dipicu, dan timer
berikutnya mencoba lagi.

| Pagar | Ambang default | Arti |
|---|---|---|
| Penurunan IP | >20% | Jumlah IP turun >20% vs run sebelumnya |
| Pertumbuhan IP | >50% | Jumlah IP membengkak >50% vs run sebelumnya |
| Lantai absolut | <100 IP | Di bawah 100 hampir pasti file sumber rusak/kosong |

Acuan normal: **828 IP**. State tersimpan di
`/var/lib/cegatan/state-domains-isp` (`LAST_IP_COUNT`, `LAST_SHA256`).

---

## 5. Bagaimana hasilnya dipakai

### 5.1 IP/CIDR → RTBH (BIRD)

IPv4 polos diubah menjadi prefix `/32`, digabung dengan CIDR, dedup,
lalu ditulis sebagai route BIRD ke
`/etc/bird/rtbh-sources/domains-isp.conf` — SATU format route dengan
yang dipakai `rtbh-merge.sh` dan `bird2.conf`:

```
route 203.0.113.10/32 via 192.0.2.1 { bgp_community.add((65001, 666)); };
```

Lalu `rtbh-merge.sh` dipicu (bila ada perubahan) untuk menggabung
ketiga lapis RTBH (feed Kominfo, domains_isp, custom) menjadi
`/etc/bird/kominfo_blackhole.conf`, dan `birdc configure` memuatnya
ke tabel `rtbh4` untuk export BGP ke router.

### 5.2 Domain → cross-check (BUKAN CDB)

Domain dari `domains_isp` **TIDAK digabung ke `trustpositif.cdb`**. Alasannya:

- Domain `domains_isp` sudah tercakup AXFR Kominfo — selisih hanya
  24 domain baru pasca-snapshot + artefak rusak di CDB lama
  (lihat `docs/AXFR-TO-CDB.md` §2).
- Model appliance adalah SATU file CDB efektif yang ditulis
  `merge-blacklist.sh` dari daftar Kominfo + custom; `domains_isp`
  adalah jalur terpisah.

Domain disimpan di `/var/lib/cegatan/domains-isp-domains.txt` untuk
cross-check dan laporan. Keputusan apakah `domains_isp-domains.txt`
juga menjadi input merge (input ketiga blacklist) masih **terbuka**
(lihat `README.md` bagian "Keputusan yang masih terbuka").

### 5.3 File yang dihasilkan

| File | Isi |
|---|---|
| `/var/lib/cegatan/domains_isp` | File unduhan mentah (diganti atomik setelah parse lolos) |
| `/var/lib/cegatan/domains-isp-domains.txt` | Domain unik hasil parse (cross-check) |
| `/etc/bird/rtbh-sources/domains-isp.conf` | Prefix RTBH lapis domains-isp |
| `/var/lib/cegatan/state-domains-isp` | State pagar (`LAST_IP_COUNT`, `LAST_SHA256`) |
| `/var/lib/cegatan/sync-runs/sync-domains-isp-*.json` | Laporan run (JSON) |

---

## 6. Menjalankan manual

```bash
# Di appliance (atau di relay host bila host tidak terjangkau dari appliance):
systemctl start cegatan-sync-domains-isp

# Atau langsung script-nya:
/opt/cegatan/scripts/sync-domains-isp.sh
echo "exit:$?"   # 0 sukses, 1 gagal, 2 DITAHAN pagar jumlah

# Lihat laporan run terakhir:
ls -t /var/lib/cegatan/sync-runs/sync-domains-isp-*.json | head -1 | xargs cat
journalctl -u cegatan-sync-domains-isp -n 50
```

Timer otomatis: harian 03:30 (`cegatan-sync-domains-isp.timer`).

---

## 7. Troubleshooting

| Gejala | Penyebab + perbaikan |
|---|---|
| Unduh gagal (empty reply / timeout) | Host `trustpositif.komdigi.go.id` tidak terjangkau dari mesin ini. Coba dari relay host (IP Indonesia) — bila berhasil, jalankan script di relay host lalu dorong hasilnya ke appliance (lihat §1.1). |
| File unduhan <100 MB | File kemungkinan terpotong — script menolaknya (`die`). Coba unduh ulang; periksa `--max-time` bila koneksi lambat. |
| Run DITAHAN (exit 2) | Pagar jumlah (§4) menahan — baca `alasan` di laporan JSON. Bila sumber memang berubah drastis (mis. Komdigi membersihkan daftar), periksa manual lalu reset state (`LAST_IP_COUNT`) bila yakin. |
| `sort: No such file or directory` (cidrs.tmp) | Kategori kosong (0 CIDR) dan file belum dibuat — bug ini sudah diperbaiki di repo (script `touch` ketiga file dulu). Pastikan script di mesin adalah versi terbaru dari repo. |
| Jumlah IP jauh dari 828 | Bandingkan dengan `state-domains-isp` dan laporan run sebelumnya. Bila sumber berubah, itu bisa benar — tapi pagar akan menahan bila perubahannya >20%/50%. |
