#!/usr/bin/env bash
# lib/common.sh — fungsi bersama pipeline sync Cegatan.
#
# Cara pakai (di awal tiap script, setelah set -euo pipefail):
#   SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
#   source "$SCRIPT_DIR/lib/common.sh"
#   common_init "sync-kominfo-axfr"     # siapkan LOG_FILE, RUN_DIR, WORK_DIR
#   acquire_lock "sync-kominfo-axfr"    # flock, cegah jalan ganda
#
# Konfigurasi dibaca dari /etc/cegatan/cegatan.conf (format INI sederhana).
# Lokasi config bisa ditimpa lewat variabel lingkungan CEGATAN_CONF.
# Semua kunci config punya default wajar; file config boleh tidak ada.
#
# Kode keluar yang dipakai semua script:
#   0 = sukses (termasuk "tidak ada perubahan" / "tidak ada sumber aktif")
#   1 = gagal (error teknis, validasi gagal, deploy dibatalkan karena error)
#   2 = DITAHAN pagar jumlah (guard): data baru tidak diterapkan, butuh
#       persetujuan operator. Bukan error — systemd timer TIDAK perlu retry
#       agresif untuk kode ini.
#
# Zona waktu: semua timestamp WIB (Asia/Jakarta).
# Penamaan: pakai kata "Kominfo" di mana-mana untuk semua file/field/feed.

CEGATAN_CONF="${CEGATAN_CONF:-/etc/cegatan/cegatan.conf}"
CEGATAN_TZ="Asia/Jakarta"

EXIT_OK=0
EXIT_ERROR=1
EXIT_HELD=2

SCRIPT_NAME="${SCRIPT_NAME:-cegatan}"
LOG_FILE="${LOG_FILE:-}"
RUN_DIR="${RUN_DIR:-/var/lib/cegatan/sync-runs}"
WORK_DIR="${WORK_DIR:-/var/lib/cegatan}"
LOCK_FILE="${LOCK_FILE:-}"
REPORT_FILE="${REPORT_FILE:-}"

# now_wib — timestamp WIB "2026-12-04 15:01:25 WIB"
now_wib() {
    TZ="$CEGATAN_TZ" date '+%Y-%m-%d %H:%M:%S %Z'
}

# stamp_wib — stempel aman untuk nama file "20261204-150125"
stamp_wib() {
    TZ="$CEGATAN_TZ" date '+%Y%m%d-%H%M%S'
}

# log — tulis ke stdout SEKALIGUS ke berkas log (bila LOG_FILE sudah diset)
log() {
    local msg="[$(now_wib)] $*"
    printf '%s\n' "$msg"
    if [ -n "${LOG_FILE:-}" ]; then
        printf '%s\n' "$msg" >> "$LOG_FILE" 2>/dev/null || true
    fi
}

# die — log sebagai FATAL lalu keluar dengan kode 1
die() {
    log "FATAL: $*"
    exit "$EXIT_ERROR"
}

# need_cmd — pastikan perintah ada, kalau tidak ada mati dengan pesan jelas
need_cmd() {
    local c
    for c in "$@"; do
        command -v "$c" >/dev/null 2>&1 || die "perintah tidak ditemukan: $c"
    done
}

# cfg_get <section> <kunci> [default]
# Baca satu nilai dari file INI. Abaikan baris komentar (# atau ;) dan spasi.
# Nilai boleh dikutip "..." atau '...'. Bila file/kunci tidak ada, kembalikan default.
# Komentar (#) hanya dipotong bila berada DI LUAR tanda kutip, supaya nilai
# seperti URL ber-fragment (https://host/x#frag) tidak terpotong (L19).
cfg_get() {
    local section="$1" key="$2" default="${3:-}"
    local file="$CEGATAN_CONF"
    if [ ! -f "$file" ]; then
        printf '%s' "$default"
        return 0
    fi
    awk -v sec="[$section]" -v k="$key" '
        BEGIN { insec = 0; found = 0 }
        /^[[:space:]]*[;#]/ { next }
        /^\[/ { insec = ($0 == sec); next }
        insec {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            if (line ~ ("^" k "[[:space:]]*=")) {
                v = line
                sub(("^" k "[[:space:]]*=[[:space:]]*"), "", v)
                sub(/[[:space:]]+$/, "", v)
                # Nilai ber-quoted: ambil isi kutip apa adanya, JANGAN
                # potong komentar (karakter # di dalam kutip adalah data).
                if (v ~ /^\".*\"[[:space:]]*(#.*)?$/) {
                    sub(/^\"/, "", v); sub(/\"[[:space:]]*(#.*)?$/, "", v)
                } else if (v ~ /^'\''.*'\''[[:space:]]*(#.*)?$/) {
                    sub(/^'\''/, "", v); sub(/'\''[[:space:]]*(#.*)?$/, "", v)
                } else {
                    # Tidak ber-quoted: potong komentar hanya bila # diawali
                    # spasi (tanda komentar), bukan # menempel pada nilai.
                    sub(/[[:space:]]+#.*$/, "", v)
                    sub(/[[:space:]]+$/, "", v)
                }
                print v
                found = 1
                exit
            }
        }
        END { if (!found) exit 1 }
    ' "$file" 2>/dev/null || printf '%s' "$default"
}

# cfg_get_list <section> <kunci> [default] — nilai dipisah koma, dicetak satu per baris
cfg_get_list() {
    local raw
    raw="$(cfg_get "$1" "$2" "${3:-}")"
    [ -z "$raw" ] && return 0
    printf '%s' "$raw" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$'
}

# json_escape — amankan string untuk dimasukkan ke dalam nilai JSON "..."
# Escape SELURUH karakter kontrol (< 0x20): \b \f \n \r \t dan sisanya
# sebagai \u00XX (L16). Pakai python3 bila ada (json.dumps menangani
# semuanya dengan benar); fallback bash hanya untuk karakter umum.
json_escape() {
    local s="$1"
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import json,sys; sys.stdout.write(json.dumps(sys.argv[1], ensure_ascii=True)[1:-1])' "$s"
        return 0
    fi
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\b'/\\b}
    s=${s//$'\f'/\\f}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    s=${s//$'\t'/\\t}
    printf '%s' "$s"
}

# strip_url_creds <url> — hapus kredensial user:pass@ dari URL sebelum
# ditulis ke log/laporan/header file (M21). URL asli tetap dipakai curl.
strip_url_creds() {
    printf '%s' "$1" | sed -E 's#://[^/@]+@#://#'
}

# state_get <file> <kunci> — baca satu nilai "KUNCI=nilai" dari file state
# TANPA men-source-nya (M16: file state adalah data, bukan kode). Ambil
# kemunculan terakhir; lepas kutip tunggal di sekeliling nilai bila ada.
state_get() {
    local file="$1" key="$2" val=""
    [ -f "$file" ] || return 0
    val="$(grep -a "^${key}=" "$file" 2>/dev/null | tail -n 1 | cut -d= -f2-)"
    case "$val" in
        \'*\') val="${val#\'}"; val="${val%\'}";;
    esac
    printf '%s' "$val"
}

# state_get_num <file> <kunci> [default] — state_get + validasi ^[0-9]+$;
# kembalikan default (0) bila tidak ada / tidak numerik.
state_get_num() {
    local v
    v="$(state_get "$1" "$2")"
    case "$v" in
        ''|*[!0-9]*) printf '%s' "${3:-0}" ;;
        *) printf '%s' "$v" ;;
    esac
}

# state_get_sha <file> <kunci> — state_get + validasi sha256 hex;
# kembalikan string kosong bila tidak cocok ^[a-f0-9]{64}$.
state_get_sha() {
    local v
    v="$(state_get "$1" "$2")"
    case "$v" in
        ????????????????????????????????????????????????????????????????)
            case "$v" in
                *[!a-f0-9]*) printf '' ;;
                *) printf '%s' "$v" ;;
            esac
            ;;
        *) printf '' ;;
    esac
}

# prune_backups <prefix-glob> <simpan> — simpan hanya <simpan> berkas
# backup terbaru yang cocok dengan prefix (mis. trustpositif.cdb.bak-),
# hapus sisanya (M19). Tanpa-cocok = diam.
prune_backups() {
    local prefix="$1" keep="${2:-2}"
    # shellcheck disable=SC2086
    ls -t ${prefix}* 2>/dev/null | tail -n "+$((keep + 1))" | xargs -r rm -f
}

# guard_floor <nilai> <lantai> — keluar 0 bila nilai >= lantai, 1 bila di
# bawahnya. Dipakai sebagai lantai absolut sebelum pagar persentase (M20).
guard_floor() {
    local val="$1" floor="$2"
    if [ "$val" -lt "$floor" ] 2>/dev/null; then
        return 1
    fi
    return 0
}

# is_ipv4 <nilai> — keluar 0 bila IPv4 valid (oktet 0-255, tanpa leading-zero).
is_ipv4() {
    local ip="$1" a1 a2 a3 a4
    case "$ip" in
        *[!0-9.]*) return 1 ;;
    esac
    IFS=. read -r a1 a2 a3 a4 extra <<EOF
$ip
EOF
    [ -n "$extra" ] && return 1
    for o in "$a1" "$a2" "$a3" "$a4"; do
        case "$o" in
            ''|*[!0-9]*) return 1 ;;
        esac
        [ "${#o}" -gt 1 ] && [ "${o#0}" != "$o" ] && return 1
        [ "$o" -gt 255 ] 2>/dev/null && return 1
    done
    return 0
}

# is_community_pair <nilai> — keluar 0 bila cocok ^\d+,\d+$ (pasangan
# community BIRD "AS,value", tanpa tanda kurung/spasi).
is_community_pair() {
    case "$1" in
        [0-9]*,[0-9]*)
            case "$1" in
                *[!0-9,]*) return 1 ;;
                *,*,*) return 1 ;;
                *) return 0 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

# sha256_file — cetak sha256 berkas, atau "unknown" bila gagal
sha256_file() {
    local f="$1"
    if [ -f "$f" ]; then
        sha256sum "$f" 2>/dev/null | awk '{print $1}'
    else
        printf 'unknown'
    fi
}

# file_bytes — ukuran berkas dalam byte, atau 0 bila tidak ada
file_bytes() {
    local f="$1"
    if [ -f "$f" ]; then
        stat -c %s "$f" 2>/dev/null || printf '0'
    else
        printf '0'
    fi
}

# atomic_swap <tmp> <tujuan> — tukar berkas secara atomik (rename dalam fs yang sama)
# (M18) Jaminan: berkas tmp HARUS berada di filesystem yang sama dengan
# tujuan (dicek via nomor device; bila berbeda -> die, jangan mv lintas
# fs karena itu salin+hapus, bukan atomik). fsync isi tmp sebelum rename
# agar tahan crash; mode 644 eksplisit (L15) untuk file yang dibaca
# dnsdist/dashboard. Pemanggil WAJIB membuat tmp di direktori tujuan
# (mis. "$dst.tmp.$$") atau di bawah direktori yang sama.
atomic_swap() {
    local tmp="$1" dst="$2"
    local dev_tmp dev_dst dst_dir
    [ -f "$tmp" ] || die "atomic_swap: berkas sementara tidak ada: $tmp"
    chmod 644 "$tmp" 2>/dev/null || true
    # fsync isi berkas sementara sebelum rename (daya tahan crash).
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os,sys; fd=os.open(sys.argv[1], os.O_RDONLY); os.fsync(fd); os.close(fd)' "$tmp" 2>/dev/null || true
    fi
    dev_tmp="$(stat -c %d "$tmp" 2>/dev/null || printf '')"
    if [ -e "$dst" ]; then
        dev_dst="$(stat -c %d "$dst" 2>/dev/null || printf '')"
    else
        dst_dir="$(dirname "$dst")"
        dev_dst="$(stat -c %d "$dst_dir" 2>/dev/null || printf '')"
    fi
    if [ -n "$dev_tmp" ] && [ -n "$dev_dst" ] && [ "$dev_tmp" != "$dev_dst" ]; then
        die "atomic_swap: tmp ($tmp) dan tujuan ($dst) beda filesystem — tolak swap non-atomik"
    fi
    mv -f "$tmp" "$dst"
}

# guard_drop <lama> <baru> [ambang_persen]
# Cetak persen penurunan ke stdout. Keluar 0 bila aman, 1 bila penurunan
# melebihi ambang. Bila tidak ada baseline (lama <= 0) selalu aman.
# Dipakai semua script sebagai pagar jumlah.
# (M20) Keputusan memakai perbandingan eksak (lama-baru)*100 > ambang*lama
# tanpa pembagian integer, supaya penurunan 20,9% tidak lolos ambang 20.
# Angka persen yang dicetak tetap bilangan bulat (hanya untuk laporan).
guard_drop() {
    local old="$1" new="$2" thr="${3:-20}"
    local drop=0
    if [ "$old" -le 0 ]; then
        printf '0'
        return 0
    fi
    if [ "$new" -ge "$old" ]; then
        printf '0'
        return 0
    fi
    drop=$(( (old - new) * 100 / old ))
    printf '%s' "$drop"
    if [ $(( (old - new) * 100 )) -gt $(( thr * old )) ]; then
        return 1
    fi
    return 0
}

# guard_growth <lama> <baru> [ambang_persen]
# Kebalikan guard_drop: tahan bila jumlah MEMBENGKAK melebihi ambang.
# (M20) Sama seperti guard_drop: perbandingan eksak tanpa truncasi.
guard_growth() {
    local old="$1" new="$2" thr="${3:-100}"
    local grow=0
    if [ "$old" -le 0 ]; then
        printf '0'
        return 0
    fi
    if [ "$new" -le "$old" ]; then
        printf '0'
        return 0
    fi
    grow=$(( (new - old) * 100 / old ))
    printf '%s' "$grow"
    if [ $(( (new - old) * 100 )) -gt $(( thr * old )) ]; then
        return 1
    fi
    return 0
}

# count_cdb_keys <file.cdb> — jumlah key di CDB (format `cdb -l`: "+len:key")
count_cdb_keys() {
    local f="$1"
    if [ ! -f "$f" ]; then
        printf '0'
        return 0
    fi
    cdb -l "$f" 2>/dev/null | grep -c '^+' || true
}

# common_init <nama-script> — siapkan direktori log/laporan/kerja + LOG_FILE
# (L15) umask 022 eksplisit supaya file keluaran yang dibaca dnsdist/
# dashboard tidak menjadi tak-terbaca bila umask service diubah.
common_init() {
    local name="$1"
    umask 022
    SCRIPT_NAME="$name"
    LOG_DIR="$(cfg_get general log_dir /var/log/cegatan)"
    RUN_DIR="$(cfg_get general run_dir /var/lib/cegatan/sync-runs)"
    WORK_DIR="$(cfg_get general work_dir /var/lib/cegatan)"
    LOG_FILE="$LOG_DIR/$name.log"
    mkdir -p "$LOG_DIR" "$RUN_DIR" "$WORK_DIR" || die "tidak bisa membuat direktori kerja: $LOG_DIR / $RUN_DIR / $WORK_DIR"
    log "== $name mulai =="
}

# acquire_lock <nama> — flock non-blocking; mati bila ada proses sama yang jalan
acquire_lock() {
    local name="$1"
    local lockdir
    lockdir="$(cfg_get general lock_dir /var/lock/cegatan)"
    mkdir -p "$lockdir" || die "tidak bisa membuat direktori lock: $lockdir"
    LOCK_FILE="$lockdir/$name.lock"
    exec 200>"$LOCK_FILE" || die "tidak bisa membuka lock: $LOCK_FILE"
    if ! flock -n 200; then
        die "lock aktif ($LOCK_FILE): ada proses $name lain yang sedang berjalan"
    fi
    log "lock didapat: $LOCK_FILE"
}

# write_report <nama> <isi-json-tanpa-kurung-kurawal-luar>
# Tulis laporan run ke $RUN_DIR/<nama>-<stempel>.json, set REPORT_FILE.
# (L17) Rotasi laporan: setiap penulisan laporan juga menghapus laporan
# sync-runs yang lebih tua dari 30 hari (best-effort). Tidak ada logrotate
# terpisah — penghapusan dilakukan di sini supaya tidak ada komponen baru
# yang harus dipasang. (L15) Laporan ditulis mode 644 agar bisa dibaca
# dashboard (user cegatan).
write_report() {
    local name="$1" body="$2"
    local f="$RUN_DIR/${name}-$(stamp_wib).json"
    printf '{\n%s\n}\n' "$body" > "$f" || die "tidak bisa menulis laporan: $f"
    chmod 644 "$f" 2>/dev/null || true
    REPORT_FILE="$f"
    find "$RUN_DIR" -maxdepth 1 -name '*.json' -type f -mtime +30 -delete 2>/dev/null || true
    log "laporan run: $f"
}

# json_kv_str <kunci> <nilai> — satu baris JSON "kunci": "nilai",
json_kv_str() {
    printf '  "%s": "%s",' "$1" "$(json_escape "$2")"
}

# json_kv_num <kunci> <angka> — satu baris JSON "kunci": 123,
# (L16/M25) Angka divalidasi ^-?[0-9]+$; bila tidak numerik (mis. "unknown")
# dicetak null supaya JSON tetap valid dan tidak terjadi injeksi field.
json_kv_num() {
    if [[ "$2" =~ ^-?[0-9]+$ ]]; then
        printf '  "%s": %s,' "$1" "$2"
    else
        printf '  "%s": null,' "$1"
    fi
}

# json_kv_bool <kunci> <true|false> — satu baris JSON "kunci": true,
json_kv_bool() {
    printf '  "%s": %s,' "$1" "$2"
}

# --- Guard domain kritis ---
# Domain kritis = domain yang TIDAK BOLEH masuk CDB efektif tanpa
# whitelist. Kejadian 22 Des 2026: google.com masuk zona Kominfo serial
# 26122200; mesin utama memasangnya dan semua layanan Google terblokir
# ~2,4 jam, sedangkan peer selamat karena sync-from-main menolak CDB
# itu. Guard ini menyamakan perlindungan di semua jalur (merge di
# utama, sync-from-main di peer, sync-direct-slave lewat merge):
# domain kritis yang ADA di daftar/CDB tapi ter-cover whitelist
# diteruskan (dicatat di log); yang tidak ter-cover = pelanggaran dan
# pemanggil WAJIB menahan pemasangan (exit 2) + menulis state penolakan
# agar alert-check.py memicu alert Telegram.
# Daftar dari config [guard] critical_domains (pisah koma).

# critical_domains — cetak domain kritis, satu per baris
critical_domains() {
    cfg_get_list guard critical_domains "google.com,detik.com"
}

# whitelist_covers <domain> — keluar 0 bila whitelist efektif
# menutupi domain. Sumber: whitelist.lua yang ditulis dashboard
# (entri kedaluwarsa sudah disaring dashboard, jadi file ini persis
# yang efektif di dnsdist). Cocok bila ada entri persis atau induknya
# (suffix match, sama seperti SuffixMatchNode dnsdist).
whitelist_covers() {
    local domain="$1" wl_file d
    wl_file="$(cfg_get paths whitelist /etc/dnsdist/whitelist.lua)"
    [ -f "$wl_file" ] || return 1
    d="$domain"
    while [ -n "$d" ]; do
        if grep -qF "whitelist:add(\"$d\")" "$wl_file" 2>/dev/null; then
            return 0
        fi
        case "$d" in
            *.*) d="${d#*.}" ;;
            *) d="" ;;
        esac
    done
    return 1
}

# guard_critical_check <cdb|list> <file>
# Mode cdb: cek tiap domain kritis dengan cdb -q terhadap file CDB.
# Mode list: cek grep -qxF terhadap daftar domain satu per baris.
# Pelanggaran dikumpulkan di GUARD_VIOLATIONS (pisah spasi) dan fungsi
# keluar 1; bersih keluar 0. JANGAN tangkap stdout fungsi ini (log
# menulis ke stdout) — pakai GUARD_VIOLATIONS + kode keluar.
GUARD_VIOLATIONS=""
guard_critical_check() {
    local mode="$1" file="$2" domain present
    GUARD_VIOLATIONS=""
    while IFS= read -r domain; do
        [ -n "$domain" ] || continue
        present=false
        if [ "$mode" = "cdb" ]; then
            if cdb -q "$file" "$domain" >/dev/null 2>&1; then
                present=true
            fi
        else
            if grep -qxF "$domain" "$file" 2>/dev/null; then
                present=true
            fi
        fi
        if [ "$present" = true ]; then
            if whitelist_covers "$domain"; then
                log "guard: domain kritis $domain ADA di daftar tapi ter-cover whitelist — diteruskan"
            else
                GUARD_VIOLATIONS="${GUARD_VIOLATIONS:+$GUARD_VIOLATIONS }$domain"
            fi
        fi
    done <<EOF
$(critical_domains)
EOF
    [ -z "$GUARD_VIOLATIONS" ]
}

# guard_refusal_file — path state penolakan guard (dibaca alert-check.py)
guard_refusal_file() {
    cfg_get guard refusal_file /var/lib/cegatan/guard-refusal.json
}

# guard_refusal_write <script> <domain...> [detail]
# Catat penolakan guard supaya alert-check.py memicu alert Telegram —
# penolakan tidak boleh diam (22 Des 2026 peer menolak sync berjam-jam
# tanpa alert khusus). Best-effort: gagal menulis tidak menggagalkan
# pemanggil.
guard_refusal_write() {
    local script="$1" domains="$2" detail="${3:-}"
    local f tmp
    f="$(guard_refusal_file)"
    mkdir -p "$(dirname "$f")" 2>/dev/null || true
    tmp="$f.tmp.$$"
    printf '{"script":"%s","domains":"%s","detail":"%s","at":"%s"}\n' \
        "$(json_escape "$script")" "$(json_escape "$domains")" \
        "$(json_escape "$detail")" "$(TZ="$CEGATAN_TZ" date -Iseconds)" \
        > "$tmp" 2>/dev/null || return 0
    chmod 644 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$f" 2>/dev/null || true
}

# guard_refusal_clear [script]
# Hapus state penolakan. Dengan argumen: hanya bila state itu ditulis
# script tersebut (merge sukses tidak menghapus penolakan sync peer).
# Tanpa argumen: hapus apa pun (jalur yang membuat CDB kembali current,
# mis. sync-direct-slave sukses).
guard_refusal_clear() {
    local f
    f="$(guard_refusal_file)"
    [ -f "$f" ] || return 0
    if [ -n "${1:-}" ]; then
        grep -qF "\"script\":\"$1\"" "$f" 2>/dev/null || return 0
    fi
    rm -f "$f" 2>/dev/null || true
}
