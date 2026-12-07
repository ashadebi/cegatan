# Landing page (Halaman Labuh)

Halaman labuh yang ditampilkan saat sebuah domain diblokir
(`SITUS DIBLOKIR` / `WEBSITE BLOCKED`).

## Asal

Diambil dari server halaman labuh (HTTP, 7 Des 2026) dan digabung
menjadi **satu file** `index.html` — CSS Bootstrap, JavaScript
Bootstrap, dan kedua logo (Komdigi + TurboNet) sudah di-inline
(data URI base64), sehingga file ini berdiri sendiri tanpa
aset eksternal.

## Catatan

- Gambar latar peta Indonesia (`124-...-peta-indonesia-vector-png.png`)
  **tidak ada** di server asal (HTTP 404), jadi referensinya dibiarkan
  apa adanya — sama seperti halaman aslinya.
- Tautan `CHECK DATABASE TRUSTPOSITIF` dan `PENGAJUAN NORMALISASI`
  mengarah ke `trustpositif.komdigi.go.id` (tetap eksternal).
- File ini adalah salinan halaman labuh untuk arsip/referensi.
  Halaman yang benar-benar disajikan ke pengguna ditentukan oleh
  target sinkhole di dnsdist (`/etc/dnsdist/sinkhole-target`).
