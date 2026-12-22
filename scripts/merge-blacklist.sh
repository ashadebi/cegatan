#!/usr/bin/env bash
# merge-blacklist.sh — gabung daftar domain per sumber jadi SATU trustpositif.cdb efektif.
#
# Script ini adalah SATU-SATUNYA penulis /var/lib/dnsdist/trustpositif.cdb.
# Dijalankan DI APPLIANCE (tempat dnsdist berada), dipicu oleh
# sync-kominfo-axfr.sh (relay, setelah dorong kominfo-domains.txt),
# sync-custom-blacklist.sh (setelah tulis custom-domains.txt), atau
# dashboard (tombol rebuild / perubahan entri manual).
#
# MASUKAN (daftar domain per sumber, satu domain per baris, sorted
# LC_ALL=C, dedup, lowercase ASCII):
#   /var/lib/cegatan/lists/kominfo-domains.txt — dari AXFR Kominfo.
#   /var/lib/cegatan/lists/custom/<slug>.txt   — satu file per sumber
#     custom; slug = nama sumber di-lowercase, karakter selain
#     [a-z0-9_-] diganti '_'. Termasuk sumber kind=manual (tanpa URL)
#     yang daftarnya ditulis dashboard langsung ke custom/manual.txt.
#   /var/lib/cegatan/lists/custom-domains.txt  — gabungan sumber custom
#     yang AKTIF saja; DIBANGUN ULANG oleh script ini dari
#     /etc/cegatan/custom-sources.json + file per sumber, supaya
#     mematikan satu sumber (enabled=false) lalu merge ulang langsung
#     mengeluarkan sumber itu TANPA mengganggu sumber lain.
#
# Pelacakan asal: asal tiap entri = file daftar per sumber + manifest
# /var/lib/cegatan/lists/merge-manifest.json (jumlah per sumber +
# overlap Kominfo vs custom + sha256/ukuran CDB). Format manifest PERSIS:
#   {"merged_at":"2026-12-04T15:00:00+07:00",
#    "sources":[{"name":"kominfo","kind":"kominfo","enabled":true,
#                "entries":10341573,"file":"kominfo-domains.txt"},
#               {"name":"<nama-custom>","kind":"custom","enabled":true,
#                "entries":1234,"file":"custom/<slug>.txt"}],
#    "total_unique":10342000,"overlap_kominfo_custom":500,
#    "cdb_sha256":"...","cdb_bytes":469941447,
#    "cdb_path":"/var/lib/dnsdist/trustpositif.cdb"}
# Hanya sumber enabled yang masuk manifest (sumber nonaktif tidak ikut
# CDB efektif). Bila custom-sources.json tidak ada / tidak bisa dibaca,
# custom-domains.txt dipakai apa adanya dan manifest mencatat satu
# sumber agregat "custom" (file "custom-domains.txt").
#
# PROSEDUR CDB (sama seperti build lama yang terverifikasi, 4 Des 2026):
# format "+<len>,0:<domain>->" (len = angka desimal ASCII, format
# tinycdb); file input WAJIB diakhiri baris kosong; bangun dengan
# `cdb -c`; verifikasi cdb -q pornhub/sbobet ketemu (exit 0) + google/
# detik tidak (exit 100) — masing-masing hanya dicek bila hasilnya
# memang diharapkan dari daftar gabungan (pornhub/sbobet diharapkan ada
# bila ada di daftar; google/detik diharapkan tidak ada bila tidak ada
# di daftar); guard penurunan >20% vs CDB lama -> TAHAN (exit 2);
# swap atomik + chmod 644 (KRITIS: dnsdist jalan sebagai _dnsdist;
# file 640 pernah membuat store kosong dan blokir mati total, 4 Des
# 2026 13:22). dnsdist reload CDB otomatis max 300 detik.
#
# Kunci config (default dalam kurung):
#   [paths] lists_dir     /var/lib/cegatan/lists
#   [paths] cdb_main      /var/lib/dnsdist/trustpositif.cdb
#   [paths] manifest      /var/lib/cegatan/lists/merge-manifest.json
#   [paths] custom_sources /etc/cegatan/custom-sources.json
#   [merge] drop_threshold_pct 20
#   [guard] critical_domains google.com,detik.com (domain yang tidak
#           boleh masuk CDB tanpa whitelist; pelanggaran -> DITAHAN
#           exit 2 + state penolakan untuk alert, --force melewati)
#
# Opsi: --dry-run (hitung + tampilkan tanpa mengubah apa pun),
#        --force (lewati pagar jumlah, tetap dicatat di laporan).
# Laporan run JSON di /var/lib/cegatan/sync-runs/.
# Kode keluar: 0 sukses, 1 gagal, 2 DITAHAN pagar jumlah.

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

NAME="merge-blacklist"
DRY_RUN=false
FORCE=false
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        --force)   FORCE=true; shift ;;
        *) echo "opsi tidak dikenal: $1 (pakai --dry-run, --force)" >&2; exit 1 ;;
    esac
done

common_init "$NAME"
if [ "$DRY_RUN" = false ]; then
    acquire_lock "$NAME"
fi

need_cmd sort comm wc sha256sum python3

LISTS_DIR="$(cfg_get paths lists_dir /var/lib/cegatan/lists)"
CDB_FILE="$(cfg_get paths cdb_main /var/lib/dnsdist/trustpositif.cdb)"
MANIFEST_FILE="$(cfg_get paths manifest "$LISTS_DIR/merge-manifest.json")"
SOURCES_JSON="$(cfg_get paths custom_sources /etc/cegatan/custom-sources.json)"
DROP_THR="$(cfg_get merge drop_threshold_pct 20)"

KOMINFO_FILE="$LISTS_DIR/kominfo-domains.txt"
CUSTOM_FILE="$LISTS_DIR/custom-domains.txt"
CUSTOM_DIR="$LISTS_DIR/custom"

TMPDIR_WORK="$(mktemp -d "$WORK_DIR/.merge-tmp.XXXXXX")"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

START_WIB="$(now_wib)"
STATUS="gagal"
HELD_REASON=""
MERGED_AT=""
N_KOMINFO=0 N_CUSTOM=0 N_TOTAL=0 N_OVERLAP=0
N_LAMA=0 DROP_PCT=0
SHA_NEW="unknown"
SOURCES_FRAG=""

iso_wib() { TZ="$CEGATAN_TZ" date '+%Y-%m-%dT%H:%M:%S+07:00'; }

mkdir -p "$LISTS_DIR" "$CUSTOM_DIR" "$(dirname "$CDB_FILE")"

# --- 1. Daftar Kominfo (wajib ada) ---
if [ ! -s "$KOMINFO_FILE" ]; then
    die "daftar Kominfo tidak ada/kosong: $KOMINFO_FILE (jalankan sync-kominfo-axfr.sh dulu)"
fi
sort -u "$KOMINFO_FILE" -o "$TMPDIR_WORK/kominfo.sorted"
N_KOMINFO="$(wc -l < "$TMPDIR_WORK/kominfo.sorted")"
log "kominfo: $N_KOMINFO domain unik ($KOMINFO_FILE)"

# --- 2. Daftar custom aktif -> bangun ulang custom-domains.txt ---
# Baca custom-sources.json (format: array polos ATAU {"sources": [...]},
# seperti yang ditulis dashboard). Keluaran TSV: nama<TAB>kind<TAB>slug.
SOURCES_TSV="$TMPDIR_WORK/sources.tsv"
: > "$SOURCES_TSV"
SOURCES_OK=false
if [ -f "$SOURCES_JSON" ]; then
    if python3 - "$SOURCES_JSON" > "$SOURCES_TSV" <<'PYEOF' 2>"$TMPDIR_WORK/sources.err"; then
import json, re, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"ERROR: tidak bisa membaca {sys.argv[1]}: {e}", file=sys.stderr)
    sys.exit(1)
if isinstance(data, dict):
    data = data.get("sources", [])
if not isinstance(data, list):
    print("ERROR: custom-sources.json harus berisi array atau {\"sources\": [...]}", file=sys.stderr)
    sys.exit(1)
# (L13) Deteksi tabrakan slug: dua nama berbeda bisa menjadi slug sama
# (mis. "A B" dan "A_B" -> "a_b"). Beri sufiks -2, -3, ... secara
# deterministik mengikuti urutan JSON — HARUS sama dengan logika di
# sync-custom-blacklist.sh supaya kedua script menulis/membaca file
# per sumber yang sama.
seen_slugs = {}
for s in data:
    if not isinstance(s, dict):
        continue
    name = str(s.get("name", "")).strip()
    if not name:
        continue
    if not s.get("enabled", True):
        continue
    url = str(s.get("url", "") or "").strip()
    kind = str(s.get("kind", "") or "").strip().lower()
    if not kind:
        kind = "manual" if not url else "custom"
    slug = re.sub(r'[^a-z0-9_-]', '_', name.lower())
    if slug in seen_slugs:
        seen_slugs[slug] += 1
        slug = "%s-%d" % (slug, seen_slugs[slug])
    else:
        seen_slugs[slug] = 1
    # Pemisah \x1f (bukan tab): tab adalah IFS-whitespace di bash sehingga
    # field kosong (mis. url kosong pada sumber manual) akan bergeser
    # saat dibaca `read` — \x1f bukan whitespace, field kosong aman.
    print("\x1f".join([name, kind, slug]))
PYEOF
        SOURCES_OK=true
    else
        log "PERINGATAN: custom-sources.json tidak bisa dibaca — pakai custom-domains.txt apa adanya: $(cat "$TMPDIR_WORK/sources.err" | tr '\n' ' ')"
    fi
else
    log "catatan: $SOURCES_JSON tidak ada — pakai custom-domains.txt apa adanya"
fi

COMBINED_CUSTOM="$TMPDIR_WORK/custom.combined"
: > "$COMBINED_CUSTOM"
N_CUSTOM_SOURCES=0
if [ "$SOURCES_OK" = true ]; then
    while IFS=$'\x1f' read -r sname skind sslug; do
        [ -z "$sname" ] && continue
        N_CUSTOM_SOURCES=$((N_CUSTOM_SOURCES + 1))
        SRC_FILE="$CUSTOM_DIR/$sslug.txt"
        N_ENTRIES=0
        if [ -f "$SRC_FILE" ]; then
            N_ENTRIES="$(wc -l < "$SRC_FILE")"
            # Normalisasi per sumber (sort -u) sebelum digabung.
            sort -u "$SRC_FILE" >> "$COMBINED_CUSTOM"
        else
            log "PERINGATAN: sumber [$sname] aktif tapi daftar tidak ada: $SRC_FILE (dihitung 0 entri)"
        fi
        if [ -n "$SOURCES_FRAG" ]; then SOURCES_FRAG="$SOURCES_FRAG,"; fi
        SOURCES_FRAG="$SOURCES_FRAG{\"name\":\"$(json_escape "$sname")\",\"kind\":\"$(json_escape "$skind")\",\"enabled\":true,\"entries\":$N_ENTRIES,\"file\":\"custom/$(json_escape "$sslug").txt\"}"
        log "sumber custom [$sname] (kind=$skind): $N_ENTRIES entri"
    done < "$SOURCES_TSV"
    sort -u "$COMBINED_CUSTOM" -o "$COMBINED_CUSTOM"
    # JSON valid -> custom-domains.txt SELALU hasil rebuild dari sumber
    # aktif (termasuk kosong bila semua sumber dimatikan); jangan
    # pertahankan berkas lama, atau sumber yang dimatikan akan bocor
    # kembali ke CDB efektif.
    cp "$COMBINED_CUSTOM" "$TMPDIR_WORK/custom-domains.new"
else
    # Fallback: JSON tidak ada / rusak — custom-domains.txt apa adanya.
    if [ -f "$CUSTOM_FILE" ]; then
        sort -u "$CUSTOM_FILE" -o "$TMPDIR_WORK/custom-domains.new"
    else
        : > "$TMPDIR_WORK/custom-domains.new"
    fi
fi
N_CUSTOM="$(wc -l < "$TMPDIR_WORK/custom-domains.new")"
log "custom aktif: $N_CUSTOM_SOURCES sumber, $N_CUSTOM domain unik"

# --- 3. Gabung Kominfo + custom -> daftar efektif ---
sort -u "$TMPDIR_WORK/kominfo.sorted" "$TMPDIR_WORK/custom-domains.new" -o "$TMPDIR_WORK/merged.sorted"
N_TOTAL="$(wc -l < "$TMPDIR_WORK/merged.sorted")"
N_OVERLAP="$(comm -12 "$TMPDIR_WORK/kominfo.sorted" "$TMPDIR_WORK/custom-domains.new" | wc -l)"
log "gabungan efektif: total_unik=$N_TOTAL overlap_kominfo_custom=$N_OVERLAP (kominfo=$N_KOMINFO custom=$N_CUSTOM)"
if [ "$N_TOTAL" -le 0 ]; then
    die "daftar gabungan kosong — tidak ada yang bisa dibangun"
fi
# (M20) Lantai absolut Kominfo: total gabungan di bawah 1.000.000 hampir
# pasti berarti daftar Kominfo hilang/rusak (acuan normal ~10,3 juta).
# Ditahan (exit 2) seperti pagar persentase, bukan error teknis.
FLOOR_REASON=""
if ! guard_floor "$N_TOTAL" 1000000; then
    FLOOR_REASON="total gabungan $N_TOTAL < lantai absolut 1000000 — daftar Kominfo kemungkinan hilang/rusak, CDB baru TIDAK diterapkan"
fi

# --- 3b. Guard domain kritis ---
# Domain kritis (config [guard] critical_domains, default
# google.com,detik.com) tidak boleh masuk CDB efektif tanpa whitelist.
# Kejadian 22 Des 2026: google.com masuk zona Kominfo serial 26122200
# dan terblokir di mesin utama ~2,4 jam karena merge tidak punya guard
# ini (peer selamat karena sync-from-main menolak CDB-nya). Domain
# kritis yang ter-cover whitelist diteruskan; yang tidak, merge
# DITAHAN (exit 2) + state penolakan untuk alert Telegram.
# --force melewati guard (dicatat); dry-run hanya memperingatkan.
if [ "$FORCE" = true ]; then
    log "mode --force: guard domain kritis dilewati (dicatat di laporan)"
    guard_refusal_clear "$NAME"
else
    set +e
    guard_critical_check list "$TMPDIR_WORK/merged.sorted"
    guard_rc=$?
    set -e
    if [ "$guard_rc" -ne 0 ]; then
        HELD_REASON="guard domain kritis: $GUARD_VIOLATIONS ada di daftar gabungan tapi tidak ter-cover whitelist — CDB baru TIDAK diterapkan. Whitelist domain itu di dashboard, atau jalankan merge --force bila memang disengaja"
        if [ "$DRY_RUN" = true ]; then
            log "DRY-RUN PERINGATAN: $HELD_REASON"
        else
            STATUS="ditahan"
            log "DITAHAN: $HELD_REASON"
            guard_refusal_write "$NAME" "$GUARD_VIOLATIONS" "$HELD_REASON"
            write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "$HELD_REASON")
$(json_kv_num "kominfo" "$N_KOMINFO")
$(json_kv_num "custom" "$N_CUSTOM")
$(json_kv_num "total_unik" "$N_TOTAL")
$(json_kv_num "overlap_kominfo_custom" "$N_OVERLAP")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_bool "force" "$FORCE")
  "exit_code": 2
EOF
)"
            exit "$EXIT_HELD"
        fi
    elif [ "$DRY_RUN" = false ]; then
        guard_refusal_clear "$NAME"
    fi
fi

# --- 4. Pagar jumlah vs CDB lama ---
if [ -f "$CDB_FILE" ]; then
    N_LAMA="$(count_cdb_keys "$CDB_FILE")"
fi
log "jumlah CDB: lama=$N_LAMA baru=$N_TOTAL ambang_tahan=${DROP_THR}%"
if [ "$FORCE" = true ]; then
    log "mode --force: pagar jumlah dilewati (dicatat di laporan)"
    DROP_PCT=0
else
    set +e
    DROP_PCT="$(guard_drop "$N_LAMA" "$N_TOTAL" "$DROP_THR")"
    guard_rc=$?
    set -e
    if [ -n "$FLOOR_REASON" ] || [ "$guard_rc" -ne 0 ]; then
        STATUS="ditahan"
        if [ -n "$FLOOR_REASON" ]; then
            HELD_REASON="$FLOOR_REASON"
        else
            HELD_REASON="penurunan ${DROP_PCT}% (lama $N_LAMA -> baru $N_TOTAL) melebihi ambang ${DROP_THR}% — CDB baru TIDAK diterapkan, butuh persetujuan operator"
        fi
        log "DITAHAN: $HELD_REASON"
        write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "$HELD_REASON")
$(json_kv_num "kominfo" "$N_KOMINFO")
$(json_kv_num "custom" "$N_CUSTOM")
$(json_kv_num "total_unik" "$N_TOTAL")
$(json_kv_num "overlap_kominfo_custom" "$N_OVERLAP")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_bool "force" "$FORCE")
  "exit_code": 2
EOF
)"
        exit "$EXIT_HELD"
    fi
fi

# --- 5. Bangun CDB baru (prosedur terverifikasi) ---
CDB_INPUT_NEW="$TMPDIR_WORK/trustpositif-input.new"
CDB_NEW="$TMPDIR_WORK/trustpositif.cdb.new"
awk '{ printf "+%d,0:%s->\n", length($0), $0 }' "$TMPDIR_WORK/merged.sorted" > "$CDB_INPUT_NEW"
printf "\n" >> "$CDB_INPUT_NEW"
rm -f "$CDB_NEW"
need_cmd cdb
cdb -c "$CDB_NEW" "$CDB_INPUT_NEW" || die "cdb -c gagal membangun CDB baru"
N_CDB_KEYS="$(count_cdb_keys "$CDB_NEW")"
if [ "$N_CDB_KEYS" -ne "$N_TOTAL" ]; then
    die "jumlah key CDB ($N_CDB_KEYS) != jumlah domain gabungan ($N_TOTAL)"
fi
SHA_NEW="$(sha256_file "$CDB_NEW")"
log "CDB baru: $N_CDB_KEYS key, $(file_bytes "$CDB_NEW") byte, sha256=$SHA_NEW"

# --- 6. Verifikasi lookup (set -e dimatikan sementara: exit 100 = tidak ketemu) ---
# Harapan diturunkan dari daftar gabungan: pornhub/sbobet diharapkan ADA
# bila ada di daftar; google/detik diharapkan TIDAK ADA bila tidak ada
# di daftar. Jadi data uji kecil (tanpa pornhub) tetap lolos.
check_expected() {
    local domain="$1" want_present="$2" label="$3"
    local rc=0
    set +e
    cdb -q "$CDB_NEW" "$domain" >/dev/null 2>&1; rc=$?
    set -e
    if [ "$want_present" = true ]; then
        if [ "$rc" -ne 0 ]; then
            die "verifikasi CDB gagal: $label ($domain) seharusnya ADA tapi tidak ketemu (rc=$rc)"
        fi
    else
        if [ "$rc" -ne 100 ]; then
            die "verifikasi CDB gagal: $label ($domain) seharusnya TIDAK ADA tapi ketemu (rc=$rc)"
        fi
    fi
    log "verifikasi cdb -q: $domain rc=$rc (harap $label)"
}
grep -qx 'pornhub.com' "$TMPDIR_WORK/merged.sorted" && WANT_PORN=true || WANT_PORN=false
grep -qx 'sbobet.com' "$TMPDIR_WORK/merged.sorted" && WANT_SBOBET=true || WANT_SBOBET=false
grep -qx 'google.com' "$TMPDIR_WORK/merged.sorted" && WANT_GOOGLE=true || WANT_GOOGLE=false
grep -qx 'detik.com' "$TMPDIR_WORK/merged.sorted" && WANT_DETIK=true || WANT_DETIK=false
check_expected "pornhub.com" "$WANT_PORN" "ada-bila-di-daftar"
check_expected "sbobet.com" "$WANT_SBOBET" "ada-bila-di-daftar"
# google/detik: harapan terbalik — WANT_* di sini artinya "ada di daftar",
# jadi diharapkan TIDAK ADA bila WANT_*=false.
set +e
cdb -q "$CDB_NEW" google.com >/dev/null 2>&1; rc_google=$?
cdb -q "$CDB_NEW" detik.com >/dev/null 2>&1; rc_detik=$?
set -e
if [ "$WANT_GOOGLE" = false ] && [ "$rc_google" -ne 100 ]; then
    die "verifikasi CDB gagal: google.com seharusnya TIDAK ADA tapi ketemu (rc=$rc_google)"
fi
if [ "$WANT_GOOGLE" = true ] && [ "$rc_google" -ne 0 ]; then
    die "verifikasi CDB gagal: google.com ADA di daftar tapi tidak ketemu (rc=$rc_google)"
fi
if [ "$WANT_DETIK" = false ] && [ "$rc_detik" -ne 100 ]; then
    die "verifikasi CDB gagal: detik.com seharusnya TIDAK ADA tapi ketemu (rc=$rc_detik)"
fi
if [ "$WANT_DETIK" = true ] && [ "$rc_detik" -ne 0 ]; then
    die "verifikasi CDB gagal: detik.com ADA di daftar tapi tidak ketemu (rc=$rc_detik)"
fi
log "verifikasi cdb -q: google=$rc_google detik=$rc_detik (harap 100 bila tidak ada di daftar)"

if [ "$DRY_RUN" = true ]; then
    MERGED_AT="$(iso_wib)"
    log "== DRY-RUN: tidak ada yang diubah =="
    log "ringkasan: kominfo=$N_KOMINFO custom=$N_CUSTOM total_unik=$N_TOTAL overlap=$N_OVERLAP sha256_baru=$SHA_NEW"
    log "manifest yang akan ditulis (pratinjau):"
    log "  merged_at=$MERGED_AT cdb_bytes=$(file_bytes "$CDB_NEW") cdb_path=$CDB_FILE"
    STATUS="dry-run"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_num "kominfo" "$N_KOMINFO")
$(json_kv_num "custom" "$N_CUSTOM")
$(json_kv_num "total_unik" "$N_TOTAL")
$(json_kv_num "overlap_kominfo_custom" "$N_OVERLAP")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_str "sha256_baru" "$SHA_NEW")
$(json_kv_bool "force" "$FORCE")
  "exit_code": 0
EOF
)"
    exit "$EXIT_OK"
fi

# --- 7. Deploy: custom-domains.txt -> CDB (atomik, chmod 644) -> manifest ---
atomic_swap "$TMPDIR_WORK/custom-domains.new" "$CUSTOM_FILE"
log "daftar custom efektif ditulis: $CUSTOM_FILE ($N_CUSTOM domain)"
if [ -f "$CDB_FILE" ]; then
    cp -a "$CDB_FILE" "$CDB_FILE.bak-$(stamp_wib)" && log "backup CDB lama disimpan"
    # (M19) Rotasi backup CDB (~470 MB per backup): simpan maks 2 terakhir.
    prune_backups "$CDB_FILE.bak-" 2
fi
atomic_swap "$CDB_NEW" "$CDB_FILE"
chmod 644 "$CDB_FILE"
log "deploy: $CDB_FILE ($N_CDB_KEYS key, sha256=$SHA_NEW, mode $(stat -c %a "$CDB_FILE"))"
log "dnsdist reload CDB otomatis max 300 detik (newCDBKVStore interval 300)"

# Manifest: sumber Kominfo dulu, lalu sumber custom aktif. Bila JSON
# tidak ada/rusak (fallback), sumber custom dicatat sebagai satu agregat.
MERGED_AT="$(iso_wib)"
if [ "$SOURCES_OK" = false ]; then
    SOURCES_FRAG="{\"name\":\"custom\",\"kind\":\"custom\",\"enabled\":true,\"entries\":$N_CUSTOM,\"file\":\"custom-domains.txt\"}"
fi
MANIFEST_CONTENT="$(cat <<EOF
{"merged_at":"$MERGED_AT","sources":[{"name":"kominfo","kind":"kominfo","enabled":true,"entries":$N_KOMINFO,"file":"kominfo-domains.txt"}$([ -n "$SOURCES_FRAG" ] && printf ',%s' "$SOURCES_FRAG")],"total_unique":$N_TOTAL,"overlap_kominfo_custom":$N_OVERLAP,"cdb_sha256":"$SHA_NEW","cdb_bytes":$(file_bytes "$CDB_FILE"),"cdb_path":"$(json_escape "$CDB_FILE")"}
EOF
)"
printf '%s\n' "$MANIFEST_CONTENT" > "$TMPDIR_WORK/merge-manifest.json.new"
python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$TMPDIR_WORK/merge-manifest.json.new" \
    || die "manifest hasil merge bukan JSON valid"
atomic_swap "$TMPDIR_WORK/merge-manifest.json.new" "$MANIFEST_FILE"
log "manifest ditulis: $MANIFEST_FILE"

STATUS="sukses"
write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "merged_at" "$MERGED_AT")
$(json_kv_num "kominfo" "$N_KOMINFO")
$(json_kv_num "custom" "$N_CUSTOM")
$(json_kv_num "sumber_custom_aktif" "$N_CUSTOM_SOURCES")
$(json_kv_num "total_unik" "$N_TOTAL")
$(json_kv_num "overlap_kominfo_custom" "$N_OVERLAP")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_str "sha256_baru" "$SHA_NEW")
$(json_kv_str "cdb_file" "$CDB_FILE")
$(json_kv_str "manifest_file" "$MANIFEST_FILE")
$(json_kv_bool "force" "$FORCE")
  "exit_code": 0
EOF
)"
log "== $NAME selesai: $STATUS ($N_TOTAL domain unik, $N_OVERLAP overlap, $CDB_FILE) =="
exit "$EXIT_OK"
