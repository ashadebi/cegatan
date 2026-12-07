# Migrasi Unbound-full → dnsdist + Unbound (<HOSTNAME-MESIN>)

Migrasi metode filtering DNS di mesin **<HOSTNAME-MESIN>**
(`<IP-PUBLIK-MESIN>:<PORT-SSH>`) dari Unbound yang menjadi
satu-satunya resolver di port 53, menjadi arsitektur Cegatan:
**dnsdist di depan (port 53) + Unbound di belakang (127.0.0.1:5353)**.

## Isi direktori

| File | Peran |
|---|---|
| `README.md` | Dokumen ini |
| `migrate.sh` | Script migrasi (idempotent, fail-fast). **JANGAN dijalankan tanpa membaca README ini.** |
| `rollback.sh` | Kembalikan ke kondisi semula (Unbound port 53). |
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

**Default repo:** unit Unbound standar (`unbound.service`) dan sumber
CDB `/var/lib/cegatan/trust.txt`. Mesin yang memakai unit/path custom
cukup menimpa lewat environment:

```bash
UNBOUND_UNIT=<unit-custom> TRUST_TXT=<path-trust.txt-custom> bash /root/unbound-to-dnsdist/migrate.sh
```

Urutan restart (penting): Unbound dipindah dulu ke 5353 dan
diverifikasi, BARU dnsdist mengambil port 53. Jadi tidak ada momen
port 53 kosong maupun berebut.

## Rollback

```bash
bash /root/unbound-to-dnsdist/rollback.sh
```

Mengembalikan `unbound.conf` dari `.pre-migrate` (atau dari backup
penuh bila `.pre-migrate` tidak ada), menghentikan dnsdist, dan
me-restart service Unbound di port 53.
