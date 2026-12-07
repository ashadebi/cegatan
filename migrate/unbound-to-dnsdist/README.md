# Migrasi Unbound-full → dnsdist + Unbound (<HOSTNAME-MESIN>)

Migrasi metode filtering DNS di mesin **<HOSTNAME-MESIN>**
(`<IP-PUBLIK-MESIN>:<PORT-SSH>`) dari Unbound custom (zetdns fork) yang menjadi
satu-satunya resolver di port 53, menjadi arsitektur Cegatan:
**dnsdist di depan (port 53) + Unbound di belakang (127.0.0.1:5353)**.

## Kenapa migrasi

| Aspek | Sebelum (Unbound-full) | Sesudah (dnsdist + Unbound) |
|---|---|---|
| Port 53 | Unbound custom (`dnstrust-unbound.service`) | dnsdist |
| Filter blacklist | `filter-database: /etc/unbound/db/blacklist.db` (tmpfs) | CDB dnsdist (`/var/lib/dnsdist/trustpositif.cdb`) |
| Status filter | **MATI** — tmpfs `/etc/unbound/db` kosong, updater rusak ±49 hari, `num.blacklist=0` | **HIDUP** — CDB 9.886.811 domain, reload otomatis tiap 300 dtk |
| Unbound | Port 53, `access-control 0.0.0.0/0 allow_setrd` | `127.0.0.1:5353`, hanya dnsdist yang boleh bertanya |
| BIRD / RTBH | Aktif (103.656 prefix) | **TIDAK disentuh** |
| Layanan lain (nginx, apache2, Docker) | — | **TIDAK diganggu** |

## PERUBAHAN PERILAKU — baca dulu

**Setelah migrasi, domain terblokir AKAN diblokir.** Saat ini
pornhub.com / sbobet.com LOLOS karena filter mati. Setelah migrasi,
keduanya dijawab sinkhole `10.1.1.230` (Halaman Labuh). Ini memang
tujuan migrasi — tapi pastikan operator / pengguna sudah siap, karena
ini perubahan perilaku yang terlihat.

Verifikasi perilaku setelah migrasi (`migrate.sh` melakukannya otomatis):
- `dig pornhub.com` / `dig sbobet.com` → jawab `10.1.1.230` (TERBLOKIR)
- `dig google.com` / `dig detik.com` → jawab IP asli (lolos)
- `dig @127.0.0.1 -p 5353 pornhub.com` → jawab IP asli (Unbound
  TIDAK memblokir — bukti filter hanya ada di dnsdist)

## Temuan kunci (hasil investigasi 7 Des 2026)

1. **CDB lama TIDAK bisa dipakai langsung oleh dnsdist.**
   `/var/lib/dnstrust/blacklist.db` (447 MB, 9.886.811 record) memakai
   kunci format **wire** (label length-prefixed). Dibuktikan:
   `cdb -q blacklist.db pornhub.com` → exit 100 (tidak ketemu).
   dnsdist butuh kunci **teks** (`pornhub.com`). Karena itu CDB migrasi
   **dibangun ulang dari `trust.txt`** (plaintext, 9.886.811 domain,
   terverifikasi: pornhub=1, sbobet=1, google=0, wildcard=0,
   huruf-besar=0) dengan pola yang sama seperti `build-kominfo-cdb.sh`.
2. **dnsdist BELUM terpasang** di mesin ini. `tinycdb` (`cdb`)
   sudah terpasang (0.78+b1). `migrate.sh` menginstal dnsdist via apt
   (Debian 12 → dnsdist 1.7.3; semua fitur yang dipakai di sini
   tersedia di 1.7.3).
3. **Unbound adalah build Debian** (`/usr/sbin/unbound`, bukan
   `/usr/local/sbin/unbound`) — drop-in `legacy-binary.conf` yang
   mengaturnya **JANGAN dihapus**. Unit `dnstrust-unbound.service`
   menjalankan `unbound -d -c /etc/unbound/unbound.conf`.
4. **Whitelist 64 domain** dari `whitelist.conf` dibawa ke dnsdist
   (`whitelist.lua`, dibuat `migrate.sh` dari file live — bukan
   hardcode). Whitelist selalu menang atas blacklist.
5. **Sinkhole target `10.1.1.230`** dari `lamanlabuh.conf`
   (`blacklist. 60 IN A 10.1.1.230`). dnsdist memakai `SpoofAction`
   ke IP ini (mode `ip`).
6. **Yang dipertahankan di Unbound:** forward-zone `.` →
   `10.1.1.182` / `1.1.1.1` / `8.8.8.8` / `9.9.9.9`, forward-zone
   `turbo.net.id` + `crm.turbo.net.id` → `1.1.1.1` / `9.9.9.9`,
   `local-zone "blacklist."`, dan seluruh blok `auth-zone`.
   Yang dimatikan: `filter-database` (diganti CDB dnsdist).
   `refuse-any.conf` tetap berlaku (Unbound tetap menegakkannya
   untuk query yang sampai ke Unbound). RPZ SafeSearch TIDAK aktif
   (`safesearch.conf` tidak di-include `unbound.conf`) — tidak diubah.
7. **BIRD:** router-id `10.1.1.230`, AS 133809, `ebgp_RTBH1/2`
   Established, `ibgp_anycast` saat ini `start` / `Socket: Connection
   refused` (sudah begitu sebelum migrasi — BUKAN akibat migrasi,
   dan BUKAN bagian dari tugas ini). **BIRD tidak disentuh sama sekali.**

## ACL dnsdist (perlu konfirmasi operator)

Unbound saat ini `access-control 0.0.0.0/0 allow_setrd` (terbuka).
`migrate.sh` menulis ACL default-deny dari jaringan mesin ini:

- `127.0.0.1/32` (localhost)
- `10.1.216.248/30` (subnet eth0 mesin)
- `10.0.0.0/8` (ruang ISP — anycast `10.1.1.230` melayani pelanggan ISP)
- `172.16.0.0/12`, `192.168.0.0/16` (privat, termasuk Docker)

**Yang belum diputuskan:** apakah ada klien DNS dari internet publik
(melalui NAT `<IP-PUBLIK-MESIN>`) yang harus tetap bisa bertanya. Bila ada,
tambahkan prefix pelanggan / `0.0.0.0/0` ke `/etc/dnsdist/acl.conf`
SETELAH migrasi (dengan catatan: resolver terbuka = risiko amplifikasi
DNS). Lihat bagian "Hal yang belum diputuskan" di bawah.

## Isi direktori

| File | Peran |
|---|---|
| `README.md` | Dokumen ini |
| `migrate.sh` | Script migrasi (idempotent, fail-fast). **JANGAN dijalankan tanpa membaca README ini.** |
| `rollback.sh` | Kembalikan ke kondisi semula (Unbound port 53, filter tetap mati seperti sebelum migrasi). |
| `dnsdist.conf` | Template dnsdist untuk mesin ini (adaptasi `configs/dnsdist.conf` Cegatan). |
| `unbound-5353.conf` | Referensi config Unbound hasil adaptasi (port 5353). `migrate.sh` TIDAK menimpa file live dengan file ini — ia mengedit live via `sed` supaya `cookie-secret` dan baris lain tetap utuh. File ini untuk review. |

## Cara menjalankan migrasi

```bash
# 1. Pastikan backup ada (sudah dibuat 7 Des 2026):
ls /root/cegatan-mig-backup-20261207/BACKUP-MANIFEST.txt

# 2. Salin direktori ini ke mesin (atau jalankan dari repo):
scp -r migrate/unbound-to-dnsdist root@<IP-PUBLIK-MESIN>:/root/ -P <PORT-SSH>

# 3. Jalankan (sebagai root, di mesin):
bash /root/unbound-to-dnsdist/migrate.sh
```

Script bersifat idempotent: bila dijalankan dua kali, langkah yang
sudah selesai dilewati (dicek dari kondisi live). Setiap file yang
ditimpanya di-backup dulu ke `<file>.pre-migrate` (dan backup penuh
tetap ada di `/root/cegatan-mig-backup-20261207/`).

Urutan restart (penting): Unbound dipindah dulu ke 5353 dan
diverifikasi, BARU dnsdist mengambil port 53. Jadi tidak ada momen
port 53 kosong maupun berebut.

## Rollback

```bash
bash /root/unbound-to-dnsdist/rollback.sh
```

Mengembalikan `unbound.conf` dari `.pre-migrate` (atau dari backup
penuh bila `.pre-migrate` tidak ada), menghentikan dnsdist, dan
me-restart `dnstrust-unbound.service` di port 53. Setelah rollback,
filter kembali MATI seperti sebelum migrasi (perilaku semula).

## Hal yang belum diputuskan / butuh konfirmasi user

1. **Identitas upstream `10.1.1.182`** — forward-zone `.` di
   `parent.conf` mencantumkannya sebagai forwarder pertama. Mesin ini
   juga memakainya sebagai target sinkhole lama? (Di mesin Cegatan
   utama, `10.1.1.182` adalah target sinkhole aktif.) Apakah
   `10.1.1.182` di sini upstream resolver, sinkhole, atau keduanya?
   Bila ia adalah sinkhole, forward ke sana untuk domain lolos akan
   salah. Perlu konfirmasi sebelum migrasi.
2. **ACL publik** — apakah klien internet publik (via NAT
   `<IP-PUBLIK-MESIN>`) harus tetap bisa bertanya? Lihat bagian ACL.
3. **Sinkhole `10.1.1.230` dipertahankan?** — target saat ini dari
   `lamanlabuh.conf`. Bila halaman labuh sudah pindah / tidak ada,
   ganti target di `/etc/dnsdist/sinkhole-target` setelah migrasi.
4. **BIRD `ibgp_anycast` tidak Established** (`Socket: Connection
   refused`) — sudah begitu sebelum migrasi; bukan bagian tugas ini,
   tapi perlu ditindaklanjuti terpisah bila anycast dibutuhkan.
5. **Updater blacklist** (`update-blacklist.sh.disabled`, `zync`) —
   rusak / dinonaktifkan. Setelah migrasi, CDB tidak diperbarui
   otomatis kecuali operator memasang mekanisme sync (mis. timer
   seperti `cegatan-sync-kominfo` di mesin utama, atau rebuild
   periodik dari `trust.txt` terbaru). Bukan bagian migrasi ini.
