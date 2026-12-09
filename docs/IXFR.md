# Sync IXFR incremental — slave BIND -> cegatan-appliance

Dokumen ini menjelaskan alur sync incremental (IXFR) yang dipakai
`scripts/sync-kominfo-axfr.sh` sejak 7 Des 2026. Sebelumnya script selalu
melakukan AXFR penuh (~1,7 GB zone, ~20 juta record) tiap 6 jam. Kini
jalur utama adalah IXFR dari serial terakhir — hanya selisih domain
sejak serial itu — dengan fallback otomatis ke AXFR penuh.

Lihat juga: `docs/AXFR-TO-CDB.md` (konversi AXFR -> CDB, format zone,
aturan parse, verifikasi CDB).

## 1. Alur singkat

```
timer 6 jam / tombol dashboard (POST /blacklist/sync-direct)
  -> cegatan-sync-kominfo.service / cegatan-sync-kominfo-manual.service
  -> sync-kominfo-axfr.sh [--force] [--full] [--check-only]
     1. cek serial SOA di slave (dig @slave, fallback SSH)
        serial sama + tanpa --force -> unchanged, exit 0
     2. coba IXFR dari SERIAL_LAST (bila ada + tanpa --full)
        dig IXFR=<SERIAL_LAST> di slave -> file delta -> scp ke relay
        parse scripts/ixfr-parse.awk -> del/add + state
        validasi + pagar delta -> terapkan ke daftar lokal
        (backup daftar dulu; comm + sort -m + uniq)
        -> DOMAINS_NEW, MODE=ixfr
        bila IXFR gagal / slave balas AXFR / serial terlalu tua /
        delta tidak masuk akal -> fallback AXFR penuh (MODE=axfr-fallback)
        bila delta kosong + serial sama -> unchanged, exit 0
     3. (hanya jalur AXFR) parse zone penuh -> daftar domain bersih
     4. pagar: lantai 1.000.000 domain, Jaccard >= 50%,
        penurunan > 20% -> TAHAN (exit 2, kecuali --force)
     5. dorong daftar ke appliance (scp staging) + picu
        merge-blacklist.sh di appliance -> CDB baru (verifikasi
        cdb -q pornhub/sbobet ada, google/detik tidak ada)
     6. simpan state (kominfo-serial, sync-status.json) + laporan run JSON
```

`--full` memaksa AXFR penuh (lewati percobaan IXFR). Berguna bila
daftar lokal dicurigai rusak dan ingin dibangun ulang dari nol.
`--force` tetap berarti lewati cek serial, tetapi dengan IXFR akan
memakai IXFR dari serial terakhir (fallback AXFR bila perlu); bila
serial tidak berubah, hasilnya unchanged (lebih baik daripada
re-sync penuh yang redundan).

Daftar lokal `/var/lib/cegatan/lists/kominfo-domains.txt` adalah
source of truth; di-backup (`kominfo-domains.txt.bak-<stamp>`,
rotasi maks 2) sebelum delta diterapkan. File zone penuh
`/var/lib/cegatan/kominfo.zone` HANYA ditimpa oleh jalur AXFR;
jalur IXFR tidak menimpanya (snapshot zone penuh terakhir tetap
dari sync AXFR sebelumnya).

## 2. Format respons IXFR (teramati, BIND 9.8.4, dig 9.8.4)

IXFR dikembalikan `dig` sebagai text zone, TANPA marker seksi eksplisit.
Seksi dibedakan dari posisi record SOA di dalam file:

```
SOA pembuka (serial saat ini)
  per perubahan serial (paling lama dulu):
    SOA (serial lama)
    [record yang DIHAPUS pada perubahan ini]
    SOA (serial baru)
    [record yang DITAMBAH pada perubahan ini]
SOA penutup (serial saat ini)
```

Aturan parser (`scripts/ixfr-parse.awk`, state machine):

- Record antara SOA-lama dan SOA-baru = DELETE.
- Record antara SOA-baru dan SOA berikut = ADD.
- SOA penutup tidak bisa dibedakan dari SOA-lama perubahan berikut
  hanya dari serialnya (serial penutup == serial-baru terakhir ==
  serial saat ini). Parser menanganinya dengan aturan "tentatif":
  SOA di seksi ADD dianggap SOA-lama berikut; bila file berakhir
  setelahnya tanpa record, tidak ada record yang salah alokasi.
- `S_OLD` = SOA-lama PERTAMA (tidak ditimpa); `S_NEW` = SOA-baru
  TERAKHIR. Rantai serial divalidasi: `S_OLD` harus == serial yang
  diminta (`SERIAL_LAST`).

Contoh nyata (7 Des 2026, IXFR 26120700 -> 26120701, 354.625 byte,
3.796 baris, 4 record SOA):

```
; <<>> DiG 9.8.4-rpz2+rl005.12-P1 <<>> +tcp +time=60 +tries=1 IXFR=26120700 trustpositifkominfo @127.0.0.1
;; global options: +cmd
trustpositifkominfo.  900  IN  SOA  localhost. aduankonten.mail.kominfo.go.id. 26120701 120 60 2592000 900   <- pembuka
trustpositifkominfo.  900  IN  SOA  ... 26120700 ...                                                  <- lama
trustpositifkominfo.  900  IN  SOA  ... 26120701 ...                                                  <- baru
bila2cuci.ai.          900  IN  CNAME  lamanlabuh.aduankonten.id.                                     <- ADD
*.bila2cuci.ai.        900  IN  CNAME  lamanlabuh.aduankonten.id.                                     <- ADD (wildcard)
... (3.784 record CNAME ADD, 0 DELETE)
trustpositifkominfo.  900  IN  SOA  ... 26120701 ...                                                  <- penutup
;; Query time: 0 msec
;; XFR size: 3788 records (messages 6, bytes 90899)
```

Hasil parse contoh di atas: `STATUS=ixfr`, `S_OPEN=26120701`,
`S_OLD=26120700`, `S_NEW=26120701`, `N_SOA=4`, `N_DEL_RAW=0`,
`N_ADD_RAW=3784`, `N_ADD_OK=1892` (setengahnya wildcard yang dibuang
saat ekstraksi — pasangan apex + wildcard), `N_ADD_WILD=1892`.

IXFR kosong (serial sama, 7 Des 2026, IXFR=26120701 saat serial
26120701): 374 byte, hanya 1 record SOA + header/footer dig,
`;; XFR size: 1 records`. Parser: `STATUS=empty`.

## 3. Jendela journal slave (temuan empiris)

- IXFR 1 serial ke belakang (26120700 -> 26120701): BERHASIL.
- IXFR 2 serial ke belakang (26120699): FALLBACK ke AXFR penuh
  (file tumbuh > 69 MB dalam 5 detik — dibunuh).
- IXFR 6 serial ke belakang (26120695): FALLBACK ke AXFR penuh
  (> 75 MB dalam 5 detik — dibunuh).
- KESIMPULAN: jendela journal slave = PERSIS 1 perubahan serial.

File journal `/etc/bind/slave/trustpositifkominfo.db.jnl` ~1,5 GB,
tetapi tidak ada `max-journal-size` di `/etc/bind/named.conf*`
(default BIND 9.8 berlaku). Alasan jendela hanya 1 perubahan belum
ditentukan; ukuran journal tidak menjelaskannya.

Implikasi operasional: dengan timer 6 jam, IXFR berhasil bila serial
maju tepat 1 bump, fallback ke AXFR bila 2+ bump. Zone berubah
~1-3x sehari; jendela 6 jam biasanya mencakup 0-1 bump, kadang 2-3.
Fallback bersifat graceful (sama seperti sync lama — tidak ada
risiko data basi). Mempersingkat timer ke 1 jam akan menaikkan hit
rate IXFR (opsi lanjutan, belum diputuskan).

Deteksi fallback: parser mengembalikan `STATUS=axfr` bila respons
ternyata AXFR penuh (diawali SOA + record zone, tanpa pola
SOA-lama/SOA-baru berpasangan). Script lalu memakai file unduhan
sebagai zone penuh dan masuk ke jalur parse AXFR yang sudah ada
(tanpa unduh ulang).

## 4. Parser (`scripts/ixfr-parse.awk`)

State machine: `START -> EXPECT_OLD -> DELETE -> ADD`, dengan aturan
tentatif next-old untuk SOA penutup (lihat §2).

Ekstraksi/validasi domain SAMA seperti parse AXFR (lihat
`docs/AXFR-TO-CDB.md`): hanya record CNAME; buang owner IP; buang
wildcard; strip suffix `.trustpositifkominfo.`; lowercase; validasi
domain ketat (charset `[a-z0-9._-]`, wajib ada titik, tiap label
1-63 karakter, total <= 253).

Keluaran (argumen `-v del_out= -v add_out= -v state_out=`):

- `del_out`: daftar domain yang di-delete (satu per baris, terurut).
- `add_out`: daftar domain yang di-add (satu per baris, terurut).
- `state_out`: pasangan `KUNCI=nilai`:
  - `STATUS=ixfr|empty|axfr|malformed`
  - `S_OPEN` = serial SOA pembuka (serial saat ini)
  - `S_OLD` = serial SOA-lama pertama
  - `S_NEW` = serial SOA-baru terakhir
  - `N_SOA`, `N_DEL_RAW`/`N_ADD_RAW`, `N_DEL_OK`/`N_ADD_OK`,
    `N_DEL_IP`/`N_DEL_WILD`/`N_DEL_BAD`,
    `N_ADD_IP`/`N_ADD_WILD`/`N_ADD_BAD`

Catatan: awk tidak membuat file `del_out`/`add_out` bila 0 record —
pemanggil harus `touch` file dulu (script melakukan `: > file`).

Unit test: `scripts/test-ixfr-parse.sh` — 8 kasus sintetis
(1 perubahan add-only; 2 perubahan add+delete; empty; fallback AXFR;
malformed; delete-only; reject IP/wildcard/rusak/duplikat; rantai
serial). Hasil: 33/33 PASS.

## 5. Pagar (safety)

Pagar yang sudah ada tetap berlaku pada hasil akhir (baik IXFR
maupun AXFR), TANPA perubahan:

- Lantai absolut 1.000.000 domain.
- Kemiripan isi Jaccard vs daftar lama, ambang 50%.
- Penurunan > 20% vs CDB lama -> TAHAN (exit 2, kecuali `--force`).
- Verifikasi CDB baru (`cdb -q` pornhub/sbobet ada, google/detik
  tidak ada) sebelum pasang (di `merge-blacklist.sh`).

Pagar KHUSUS IXFR (di `ixfr_attempt`, sebelum delta diterapkan):

- Delete > 50% daftar lama ATAU add > 100% daftar lama ->
  delta dianggap corrupt -> fallback AXFR (bukan tahan langsung).
- Delta kosong (0 add + 0 delete) tapi serial berubah ->
  jangan percaya -> fallback AXFR.
- `S_OLD` != serial yang diminta -> fallback AXFR.
- `S_OPEN` tidak numerik -> fallback AXFR.

Bila fallback AXFR juga menghasilkan sesuatu yang aneh, pagar
yang sudah ada (lantai/Jaccard/drop) akan menahannya seperti biasa.

## 6. Field baru di status + laporan

`sync-status.json` dan laporan run JSON mendapat 3 field tambahan
(nama field lama tidak berubah):

- `mode`: `"ixfr"` | `"axfr"` | `"axfr-fallback"` | `null`
  (null = belum ada transfer, mis. unchanged/gagal sebelum fetch).
- `delta_add`: jumlah domain yang di-add (IXFR) — 0 untuk AXFR.
- `delta_delete`: jumlah domain yang di-delete (IXFR) — 0 untuk AXFR.

## 7. Cara uji manual

```bash
# 1. Unit test parser (di repo, tanpa sentuh mesin):
bash scripts/test-ixfr-parse.sh

# 2. Cek serial + IXFR langsung dari slave (via mesin utama):
ssh -p <port-ssh-appliance> root@<IP-appliance> \
  'ssh -o PubkeyAcceptedKeyTypes=+ssh-rsa root@<IP-slave> \
   "dig +tcp +time=60 +tries=1 IXFR=<serial-terakhir> trustpositifkominfo @127.0.0.1" | head -20'

# 3. Sync IXFR nyata (di mesin utama):
/opt/cegatan/scripts/sync-kominfo-axfr.sh
#    --check-only : hanya banding serial, tanpa ubah apa pun
#    --force     : lewati cek serial (IXFR dari serial terakhir)
#    --full      : paksa AXFR penuh (lewati IXFR)

# 4. Verifikasi hasil:
cat /var/lib/cegatan/sync-status.json   # mode, delta_add/delta_delete, serial, records
cat /var/lib/cegatan/kominfo-serial
sha256sum /var/lib/dnsdist/trustpositif.cdb
dig +short pornhub.com @127.0.0.1       # harus 10.1.1.182 (sinkhole)
dig +short google.com @127.0.0.1        # harus IP asli (lolos)
```

## 8. Hasil uji live (7 Des 2026, mesin utama)

| Uji | Hasil |
|---|---|
| Unit test parser | 33/33 PASS |
| IXFR kosong (`--force`, serial sama 26120701) | status=empty, unchanged, exit 0, 34 dtk |
| IXFR delta 26120700 -> 26120701 (rewind serial state, terkontrol) | status=ixfr, add=1892, delete=0, total 10.373.382 (tetap), serial 26120701, exit 0, 1 m 24 dtk |
| CDB setelah IXFR delta | sha256 IDENTIK dengan CDB hasil AXFR sebelumnya (`979aeec31a...`) — delta-apply reproduksi hasil AXFR byte-for-byte |
| Pagar | Jaccard 100%, penurunan 0%, cdb -q pornhub/sbobet rc=0, google/detik rc=100 |
| Tombol dashboard (POST /api/v1/blacklist/sync-direct) | HTTP 202, service manual selesai success, status unchanged |
| dig setelah sync | pornhub/sbobet -> 10.1.1.182 (terblokir), google -> IP asli (lolos) |
| Service | dashboard, dnsdist, unbound, bird semua active |

Durasi: IXFR delta (1 m 24 dtk, didominasi merge + rebuild CDB)
vs AXFR penuh sebelumnya (~4-5 menit, didominasi unduh 1,7 GB +
parse 20 juta record). Penghematan utama ada di transfer + parse,
bukan di rebuild CDB (CDB file statis — rebuild tetap perlu, tapi
dari daftar lokal).

## 9. Batasan / risiko residual

- Format seksi DELETE live belum teramati (hanya uji sintetis);
  parser menangani delete per RFC 1995 (RR lengkap antara SOA lama
  dan SOA baru). Bila format delete slave ternyata berbeda, pagar
  delta + pagar Jaccard/drop akan menangkap hasilnya (fallback AXFR
  atau tahan).
- Jendela journal = 1 serial (empiris). Bila serial maju 2+ bump
  dalam satu jendela 6 jam, sync jatuh ke AXFR penuh (graceful,
  sama seperti sebelumnya — hanya lebih lambat).
- CDB rebuild tetap penuh tiap sync (file statis). Penghematan IXFR
  ada di transfer + parse, bukan di rebuild.
- Timer masih 6 jam. Opsi mempersingkat ke 1 jam untuk menaikkan
  hit rate IXFR belum diputuskan (perlu keputusan user).
