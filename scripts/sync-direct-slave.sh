#!/usr/bin/env bash
# sync-direct-slave.sh — FALLBACK sync zone Kominfo LANGSUNG dari slave BIND.
#
# JALUR DARURAT, BUKAN JALUR NORMAL. Jalur normal tetap sync-from-main.sh
# (tarik CDB jadi dari mesin utama). Script ini HANYA dijalankan bila mesin
# utama tertinggal — dipicu watchdog check-direct-fallback.sh (bila serial
# slave > serial lokal lebih dari behind_hours), atau manual oleh operator
# (--force). TIDAK ADA timer sendiri untuk script ini.
#
# ALUR (di mesin peer, tanpa SSH ke slave — dig langsung):
#   1. Cek serial SOA zone di slave: "dig @$SLAVE_HOST $ZONE SOA +short"
#      (query biasa port 53, TIDAK butuh allow-transfer). Gagal -> exit 1,
#      jangan sentuh apa pun.
#   2. Serial sama + bukan --force -> "unchanged", exit 0.
#   3. Serial beda / --force -> FULL AXFR langsung dari slave
#      ("dig +tcp axfr +time=300 +tries=3", timeout 1800; saran rekan Adi
#      untuk zone 1,4 GB: timeout panjang). Tunggu trailer ";; XFR size:"
#      di file hasil; bila dig berhenti tapi trailer tidak ada -> gagal.
#   4. Parse AXFR -> daftar domain bersih, PERSIS prosedur terverifikasi
#      di sync-kominfo-axfr.sh (mesin utama): hanya record CNAME; buang
#      owner IP; buang wildcard; strip suffix ".trustpositifkominfo.";
#      lowercase; validasi domain ketat; dedup + sort LC_ALL=C.
#   5. Pagar jumlah (domain) vs sync terakhir -> TAHAN (exit 2) bila
#      di bawah lantai 1.000.000, Jaccard <50% vs daftar lama, atau
#      turun >20%. CDB lama TIDAK disentuh.
#   6. Pasang daftar domain (atomik) lalu jalankan merge-blacklist.sh
#      LOKAL (dia yang membangun + memverifikasi + menukar CDB secara
#      atomik), restart dnsdist (sama seperti sync-from-main.sh, supaya
#      CDB langsung efektif; tanpa restart pun dnsdist reload otomatis
#      max 300 detik).
#   7. Simpan artefak: update kominfo-serial (HANYA setelah merge +
#      restart sukses), tulis sync-status.json (source=
#      "kominfo-slave-direct"), laporan run JSON ke sync-runs/,
#      log ke /var/log/cegatan/sync-direct-slave.log.
#   Lock flock: lock sendiri (sync-direct-slave) + lock sync-from-main
#   (mutual exclusion — keduanya menulis sync-status.json + CDB).
#
# FLAG: --force (lewati cek serial, jalankan penuh),
#       --check-only (laporkan serial + apakah sync akan jalan, keluar 0
#       tanpa mengubah apa pun; TIDAK mengambil lock),
#       --shadow (jalankan FULL AXFR + parse + build CDB ke direktori
#       TEMP via merge dengan config temp; JANGAN install ke path live,
#       JANGAN restart dnsdist, JANGAN ubah serial/status; bandingkan
#       sha256 CDB bayangan vs CDB live; --shadow memaksa --force).
#
# KONFIG /etc/cegatan/cegatan.conf:
#   [direct-fallback] slave_host  10.1.1.34 (jangan hardcode di script)
#                     slave_zone  trustpositifkominfo
#   [kominfo] domains_file, zone_file, merge_script, drop_threshold_pct
#   [relay]   serial_state_file, status_file (dipakai bersama
#             sync-from-main.sh — SATU serial + SATU status per mesin)
#   [paths]   cdb_main
#
# TIDAK ADA password/secret di script ini; dig langsung tanpa autentikasi.
#
# Kode keluar: 0 sukses / tidak-berubah / shadow selesai,
#   1 gagal, 2 DITAHAN pagar jumlah.

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

NAME="sync-direct-slave"
FORCE=false
CHECK_ONLY=false
SHADOW=false
while [ $# -gt 0 ]; do
    case "$1" in
        --force)      FORCE=true; shift ;;
        --check-only) CHECK_ONLY=true; shift ;;
        --shadow)     SHADOW=true; shift ;;
        *) echo "opsi tidak dikenal: $1 (pakai --force, --check-only, --shadow)" >&2; exit 1 ;;
    esac
done
# --shadow selalu memaksa sync penuh (supaya pipeline jalan walau serial sama).
[ "$SHADOW" = true ] && FORCE=true

common_init "$NAME"
if [ "$CHECK_ONLY" = false ]; then
    acquire_lock "$NAME"
    # Mutual exclusion dengan sync-from-main.sh: script itu memakai flock
    # sendiri (fd 9) pada berkas lock yang sama — ambil juga lock itu
    # (fd 201) supaya kedua sync tidak menulis status/CDB bersamaan.
    MAIN_LOCK_FILE="/var/lock/cegatan/sync-from-main.lock"
    mkdir -p "$(dirname "$MAIN_LOCK_FILE")" || die "tidak bisa membuat direktori lock: $(dirname "$MAIN_LOCK_FILE")"
    exec 201>"$MAIN_LOCK_FILE" || die "tidak bisa membuka lock sync-from-main: $MAIN_LOCK_FILE"
    if ! flock -n 201; then
        die "sync-from-main sedang berjalan (lock $MAIN_LOCK_FILE) — direct sync dibatalkan"
    fi
    log "lock sync-from-main didapat (mutual exclusion)"
fi

# --- state + default config (diinisialisasi AWAL supaya trap on_exit aman) ---
START_WIB="$(now_wib)"
ZONE="trustpositifkominfo"
SLAVE_HOST="10.1.1.34"
SERIAL_CURRENT=""
SERIAL_CHECKED_AT=""
SLAVE_REACHABLE=false
LAST_SYNC_AT=""
LAST_ERROR=""
RECORDS=""
CDB_SHA=""
CDB_BYTES=""
STATUS_WRITTEN=false
TMPDIR_WORK=""
STATUS_FILE="$WORK_DIR/sync-status.json"
MODE=""
N_ADD=0
N_DELETE=0
ZONE_NEW=""
SHADOW_MATCH=false

iso_wib() { TZ="$CEGATAN_TZ" date '+%Y-%m-%dT%H:%M:%S+07:00'; }

jstr_or_null() { if [ -z "$1" ]; then printf 'null'; else printf '"%s"' "$(json_escape "$1")"; fi; }
jnum_or_null() {
    if [[ "$1" =~ ^[0-9]+$ ]]; then printf '%s' "$1"; else printf 'null'; fi
}
jbool() { if [ "$1" = true ]; then printf 'true'; else printf 'false'; fi; }

# prev_status_field <field> — baca satu field dari status JSON sebelumnya
# (python3 bila ada; bila tidak ada/kosong, kembalikan string kosong).
prev_status_field() {
    local field="$1"
    [ -f "$STATUS_FILE" ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1]))
    v=d.get(sys.argv[2])
    if v is None: print("")
    elif isinstance(v,bool): print("true" if v else "false")
    else: print(v)
except Exception:
    print("")' "$STATUS_FILE" "$field" 2>/dev/null || printf ''
}

# write_status_json <last_sync_status> — tulis status lokal (DI MESIN INI,
# tidak didorong ke mana-mana — script ini jalan di appliance itu sendiri).
# Format field SAMA dengan sync-from-main.sh (dipakai dashboard) + field
# mode/delta_add/delta_delete (pola sync-kominfo-axfr.sh di mesin utama).
write_status_json() {
    local st="$1"
    local content
    content="$(cat <<EOF
{"source": "kominfo-slave-direct", "zone": "$(json_escape "$ZONE")", "serial": $(jnum_or_null "$SERIAL_CURRENT"), "serial_checked_at": $(jstr_or_null "$SERIAL_CHECKED_AT"), "last_sync_at": $(jstr_or_null "$LAST_SYNC_AT"), "last_sync_status": "$(json_escape "$st")", "last_error": $(jstr_or_null "$LAST_ERROR"), "records": $(jnum_or_null "$RECORDS"), "cdb_sha256": $(jstr_or_null "$CDB_SHA"), "cdb_bytes": $(jnum_or_null "$CDB_BYTES"), "slave_reachable": $(jbool "$SLAVE_REACHABLE"), "slave_host": "$(json_escape "$SLAVE_HOST")", "mode": $(jstr_or_null "$MODE"), "delta_add": $(jnum_or_null "$N_ADD"), "delta_delete": $(jnum_or_null "$N_DELETE")}
EOF
)"
    mkdir -p "$(dirname "$STATUS_FILE")"
    printf '%s\n' "$content" > "$STATUS_FILE" || { log "PERINGATAN: tidak bisa menulis status lokal: $STATUS_FILE"; return 1; }
    STATUS_WRITTEN=true
    log "status ditulis: $STATUS_FILE ($st)"
    return 0
}

# fail <pesan> — catat last_error lalu mati (trap on_exit menulis status failed).
fail() {
    LAST_ERROR="$*"
    log "FATAL: $*"
    exit "$EXIT_ERROR"
}

# on_exit — bila keluar non-zero tanpa status tertulis, tulis status failed.
# (Jangan timpa CDB aktif: fungsi ini hanya menulis status, tidak menyentuh CDB.)
# Mode --check-only dan --shadow TIDAK PERNAH menulis status.
on_exit() {
    local rc=$?
    [ -n "$TMPDIR_WORK" ] && rm -rf "$TMPDIR_WORK" 2>/dev/null || true
    if [ "$CHECK_ONLY" = true ]; then
        return 0
    fi
    if [ "$SHADOW" = true ]; then
        return 0
    fi
    if [ "$STATUS_WRITTEN" = false ] && [ "$rc" -ne 0 ]; then
        [ -n "$LAST_ERROR" ] || LAST_ERROR="gagal tanpa pesan jelas (exit $rc)"
        write_status_json "failed" || true
    fi
}
trap on_exit EXIT

need_cmd dig awk sort tr sha256sum timeout grep comm python3 systemctl

# --- baca config ---
SLAVE_HOST="$(cfg_get direct-fallback slave_host 10.1.1.34)"
ZONE="$(cfg_get direct-fallback slave_zone trustpositifkominfo)"
DOMAINS_FILE="$(cfg_get kominfo domains_file /var/lib/cegatan/lists/kominfo-domains.txt)"
ZONE_FILE="$(cfg_get kominfo zone_file /var/lib/cegatan/kominfo.zone)"
MERGE_SCRIPT="$(cfg_get kominfo merge_script /opt/cegatan/scripts/merge-blacklist.sh)"
DROP_THR="$(cfg_get kominfo drop_threshold_pct 20)"
SERIAL_STATE_FILE="$(cfg_get relay serial_state_file "$WORK_DIR/kominfo-serial")"
STATUS_FILE="$(cfg_get relay status_file "$WORK_DIR/sync-status.json")"
CDB_FILE="$(cfg_get paths cdb_main /var/lib/dnsdist/trustpositif.cdb)"

# --- Validasi nilai config yang masuk ke perintah dig (pola sync-kominfo-axfr.sh) ---
validate_host() {  # $1=nilai $2=label
    case "$1" in
        ''|-*|*[!A-Za-z0-9.-]*) die "[direct-fallback] $2 tidak sah (hanya huruf/angka/titik/strip, tanpa awalan '-'): $1" ;;
    esac
}
validate_host "$ZONE" "slave_zone"
validate_host "$SLAVE_HOST" "slave_host"
case "$DROP_THR" in
    ''|*[!0-9]*) die "[direct-fallback] drop_threshold_pct bukan angka: $DROP_THR" ;;
esac

TMPDIR_WORK="$(mktemp -d "$WORK_DIR/.direct-tmp.XXXXXX")"

# Format status JSON (PERSIS field sync-from-main.sh + mode/delta):
# {"source":"kominfo-slave-direct","zone":"trustpositifkominfo","serial":26121001,
#  "serial_checked_at":"...","last_sync_at":"...","last_sync_status":"ok|failed|unchanged",
#  "last_error":null,"records":10399033,"cdb_sha256":"...","cdb_bytes":472651064,
#  "slave_reachable":true,"slave_host":"10.1.1.34","mode":"axfr",
#  "delta_add":0,"delta_delete":0}
# Mode "" (belum ada transfer) -> null; delta null bila tidak ada transfer.

# Muat nilai terakhir dari status sebelumnya (untuk dipertahankan saat
# unchanged/failed, supaya dashboard tidak kehilangan angka sync terakhir).
LAST_SYNC_AT="$(prev_status_field last_sync_at)"
RECORDS="$(prev_status_field records)"
CDB_SHA="$(prev_status_field cdb_sha256)"
CDB_BYTES="$(prev_status_field cdb_bytes)"

# --- 1. Cek serial SOA di slave (query DNS langsung, TANPA SSH) ---
check_serial() {
    local out serial=""
    out="$(dig "@$SLAVE_HOST" "$ZONE" SOA +short +time=10 +tries=2 2>/dev/null || true)"
    serial="$(printf '%s\n' "$out" | awk '{print $3; exit}')"
    if [ -n "$serial" ] && [ "$serial" -eq "$serial" ] 2>/dev/null; then
        SERIAL_CURRENT="$serial"
        SLAVE_REACHABLE=true
        log "serial SOA (query langsung): $SERIAL_CURRENT"
        return 0
    fi
    SLAVE_REACHABLE=false
    return 1
}

SERIAL_CHECKED_AT="$(iso_wib)"
if ! check_serial; then
    LAST_ERROR="slave $SLAVE_HOST tidak terjangkau: query SOA langsung gagal"
    log "FATAL: $LAST_ERROR"
    if [ "$CHECK_ONLY" = true ]; then
        exit "$EXIT_ERROR"
    fi
    # on_exit menulis status failed; serial terakhir tetap dari status lama.
    SERIAL_CURRENT="$(prev_status_field serial)"
    exit "$EXIT_ERROR"
fi

# Serial terakhir yang berhasil di-sync (untuk perbandingan).
SERIAL_LAST=""
[ -f "$SERIAL_STATE_FILE" ] && SERIAL_LAST="$(tr -d '[:space:]' < "$SERIAL_STATE_FILE" 2>/dev/null || true)"
log "serial: saat ini=$SERIAL_CURRENT, terakhir di-sync=${SERIAL_LAST:-<belum-pernah>}"

# --- flag --check-only: laporkan saja, tanpa mengubah apa pun ---
if [ "$CHECK_ONLY" = true ]; then
    if [ "$FORCE" = true ] || [ "$SERIAL_CURRENT" != "$SERIAL_LAST" ]; then
        log "--check-only: serial BERUBAH (atau --force) — direct sync AKAN jalan"
    else
        log "--check-only: serial SAMA ($SERIAL_CURRENT) — direct sync TIDAK akan jalan"
    fi
    exit "$EXIT_OK"
fi

# --- Serial sama dan bukan --force: tidak ada yang di-sync ---
if [ "$FORCE" = false ] && [ -n "$SERIAL_LAST" ] && [ "$SERIAL_CURRENT" = "$SERIAL_LAST" ]; then
    LAST_ERROR=""
    MODE=""
    N_ADD=""
    N_DELETE=""
    write_status_json "unchanged" || true
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "unchanged")
$(json_kv_num "serial" "$SERIAL_CURRENT")
$(json_kv_str "slave_host" "$SLAVE_HOST")
$(json_kv_bool "slave_reachable" "$SLAVE_REACHABLE")
$(json_kv_str "alasan" "serial sama, tidak ada perubahan")
$(json_kv_num "records" "$RECORDS")
  "exit_code": 0
EOF
)"
    log "== $NAME selesai: unchanged (serial $SERIAL_CURRENT) =="
    exit "$EXIT_OK"
fi

[ "$FORCE" = true ] && log "mode --force: cek serial dilewati, jalankan sync penuh"
[ "$SHADOW" = true ] && log "mode --shadow: semua hasil ke direktori temp, TIDAK install / restart / ubah serial+status"

# --- 2. FULL AXFR langsung dari slave (dig lokal, tanpa SSH) ---
MODE="axfr"
N_ADD=0
N_DELETE=0
ZONE_NEW="$TMPDIR_WORK/zone.new"
DOMAINS_NEW="$TMPDIR_WORK/domains.new"
REJECTED_SAMPLE="$TMPDIR_WORK/rejected.sample"
T_AXFR_START="$(date +%s)"
log "AXFR langsung: dig +tcp axfr +time=300 +tries=3 @$SLAVE_HOST $ZONE (timeout 1800 dtk)"
if ! timeout 1800 dig +tcp axfr +time=300 +tries=3 "@$SLAVE_HOST" "$ZONE" > "$ZONE_NEW" 2>"$TMPDIR_WORK/dig-axfr.err"; then
    log "dig axfr gagal: $(head -c 500 "$TMPDIR_WORK/dig-axfr.err" | tr '\n' ' ')"
    fail "AXFR gagal: dig +tcp axfr @$SLAVE_HOST gagal dijalankan"
fi
T_AXFR_END="$(date +%s)"
T_AXFR_SEC=$((T_AXFR_END - T_AXFR_START))
log "dig AXFR selesai dalam ${T_AXFR_SEC} dtk: $(file_bytes "$ZONE_NEW") byte"
# File zone lengkap SELALU diakhiri trailer ";; XFR size: N records" oleh
# dig — bila trailer tidak ada, file tidak lengkap -> gagal cepat.
if ! grep -q "XFR size:" "$ZONE_NEW"; then
    fail "file zone hasil AXFR tidak lengkap (trailer XFR size tidak ada) — AXFR gagal"
fi
if [ ! -s "$ZONE_NEW" ] || ! grep -q "SOA" "$ZONE_NEW"; then
    fail "file zone hasil AXFR kosong atau tidak berisi SOA"
fi
# Sanity: serial di dalam file zone harus sama dengan serial hasil cek.
ZONE_SERIAL="$(awk -v z="$ZONE." '$1==z && $4=="SOA" {print $7; exit}' "$ZONE_NEW")"
if ! [[ "$ZONE_SERIAL" =~ ^[0-9]+$ ]]; then
    fail "serial zone tidak numerik/tidak ditemukan di file zone hasil AXFR (dapat: '${ZONE_SERIAL:-<kosong>}') — zone mungkin korup atau format berubah; sync dibatalkan"
fi
if [ "$ZONE_SERIAL" != "$SERIAL_CURRENT" ]; then
    log "PERINGATAN: serial di file zone ($ZONE_SERIAL) != serial hasil cek ($SERIAL_CURRENT) — lanjut dengan serial file zone"
    SERIAL_CURRENT="$ZONE_SERIAL"
fi
log "zone terunduh: $(file_bytes "$ZONE_NEW") byte, serial $SERIAL_CURRENT"

# --- 3. Parse AXFR -> daftar domain bersih (prosedur terverifikasi, SAMA
# dengan sync-kominfo-axfr.sh di mesin utama — blok awk di bawah disalin
# dari sana, jangan tulis ulang dari nol) ---
N_MASUK=0 N_TERIMA=0 N_TOLAK_IP=0 N_TOLAK_WILDCARD=0 N_TOLAK_RUSAK=0
N_MASUK="$(awk '{ for (i=1;i<=NF;i++) if ($i=="CNAME") { n++; break } } END { print n+0 }' "$ZONE_NEW")"
# (FP12) $ZONE dilewat -v, jangan diinterpolasi ke program awk.
N_TOLAK_IP="$(awk -v zone="$ZONE" '$1 ~ ("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+\\." zone "\\.$") { n++ } END { print n+0 }' "$ZONE_NEW")"
N_TOLAK_WILDCARD="$(awk '$1 ~ /^\*\./ { for (i=1;i<=NF;i++) if ($i=="CNAME") { n++; break } } END { print n+0 }' "$ZONE_NEW")"

awk -v zone="$ZONE" '
  /^[[:space:]]*;/ { next }
  NF==0 { next }
  {
    owner=$1
    cname_pos=0
    for (i=1; i<=NF; i++) if ($i=="CNAME") { cname_pos=i; break }
    if (cname_pos==0) next
    if (owner ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\./) next
    if (owner ~ /^\*\./) next
    sub("\\." zone "\\.$", "", owner)
    print owner
  }' "$ZONE_NEW" | tr 'A-Z' 'a-z' | sort -u > "$TMPDIR_WORK/domains.raw"

# (M22) Validasi domain SAMA ketatnya dengan custom (DOMAIN_RE):
# charset [a-z0-9._-], wajib ada titik, tiap label 1-63 karakter
# [a-z0-9]([a-z0-9-]*[a-z0-9])?, total <=253. Label tunggal ("com"),
# label >63, dan total >253 kini DITOLAK + dicatat.
# Sampel rusak dibatasi 200 baris; jumlah tolak dihitung penuh.
awk '
  function valid_domain(d,    n, lab, i, len) {
    if (length(d) > 253) return 0
    if (d ~ /(^\.|\.$|\.\.)/) return 0
    if (d !~ /^[a-z0-9._-]+$/) return 0
    if (index(d, ".") == 0) return 0
    n = split(d, lab, ".")
    for (i = 1; i <= n; i++) {
      len = length(lab[i])
      if (len < 1 || len > 63) return 0
      if (lab[i] !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) return 0
    }
    return 1
  }
  {
    if (valid_domain($0)) { print $0 > valid_out; nvalid++ }
    else {
      nrej++
      if (nrej <= 200) print $0 > rej_out
    }
  }
  END { printf "N_TERIMA=%d\nN_TOLAK_RUSAK=%d\n", nvalid, nrej }
' valid_out="$DOMAINS_NEW" rej_out="$REJECTED_SAMPLE" "$TMPDIR_WORK/domains.raw" > "$TMPDIR_WORK/validasi.txt"
N_TERIMA="$(state_get_num "$TMPDIR_WORK/validasi.txt" N_TERIMA 0)"
N_TOLAK_RUSAK="$(state_get_num "$TMPDIR_WORK/validasi.txt" N_TOLAK_RUSAK 0)"
log "parse: masuk=$N_MASUK diterima=$N_TERIMA tolak_ip=$N_TOLAK_IP tolak_wildcard=$N_TOLAK_WILDCARD tolak_rusak=$N_TOLAK_RUSAK"
if [ "$N_TERIMA" -le 0 ]; then
    fail "hasil parse kosong — zone mungkin korup atau format berubah"
fi
if [ "$N_TOLAK_RUSAK" -gt 0 ]; then
    log "sampel baris rusak (maks 10):"
    head -10 "$REJECTED_SAMPLE" | while IFS= read -r line; do log "  ditolak: $line"; done
fi

# --- Pagar jumlah domain vs sync terakhir ---
# Baseline: jumlah records sync terakhir (dari status JSON). Tanpa
# baseline, guard dilewati. Pagar CDB-nya ada di merge-blacklist.sh
# (terhadap CDB lama yang sedang aktif).
N_BARU="$N_TERIMA"
SHA_DOMAINS="$(sha256_file "$DOMAINS_NEW")"
N_LAMA=0
if [ -n "$RECORDS" ] && [ "$RECORDS" -gt 0 ] 2>/dev/null; then
    N_LAMA="$RECORDS"
fi
DROP_PCT=0
JACCARD_PCT=""
# (M20) Lantai absolut + kemiripan isi (Jaccard penuh) vs daftar lama.
# Lantai: total di bawah 1.000.000 hampir pasti parse rusak (acuan
# normal ~10,3 juta). Jaccard: irisan/gabungan daftar lama vs baru
# (dihitung penuh dengan comm, bukan sampel). Overlap <50% berarti isi
# zone berubah drastis — tahan. Bila daftar lama belum ada (direct sync
# pertama di peer), Jaccard dilewati.
FLOOR_REASON=""
if ! guard_floor "$N_BARU" 1000000; then
    FLOOR_REASON="jumlah domain baru $N_BARU < lantai absolut 1000000 — hasil parse kemungkinan rusak, daftar TIDAK dipasang"
elif [ -s "$DOMAINS_FILE" ]; then
    sort -u "$DOMAINS_FILE" > "$TMPDIR_WORK/lama.sorted"
    N_LAMA_UNIQ="$(wc -l < "$TMPDIR_WORK/lama.sorted")"
    if [ "$N_LAMA_UNIQ" -gt 0 ]; then
        N_IRISAN="$(comm -12 "$TMPDIR_WORK/lama.sorted" "$DOMAINS_NEW" | wc -l)"
        N_GABUNGAN=$(( N_LAMA_UNIQ + N_BARU - N_IRISAN ))
        if [ "$N_GABUNGAN" -gt 0 ]; then
            JACCARD_PCT=$(( N_IRISAN * 100 / N_GABUNGAN ))
            log "kemiripan isi (Jaccard): ${JACCARD_PCT}% (irisan $N_IRISAN dari gabungan $N_GABUNGAN)"
            if [ "$JACCARD_PCT" -lt 50 ]; then
                FLOOR_REASON="kemiripan isi dengan daftar lama hanya ${JACCARD_PCT}% (< 50%) — isi zone berubah drastis, daftar TIDAK dipasang"
            fi
        fi
    fi
else
    log "daftar domain lama belum ada ($DOMAINS_FILE) — Jaccard dilewati (direct sync pertama)"
fi
log "jumlah domain: lama=$N_LAMA baru=$N_BARU ambang_tahan=${DROP_THR}%"
set +e
DROP_PCT="$(guard_drop "$N_LAMA" "$N_BARU" "$DROP_THR")"
guard_rc=$?
set -e
if [ -n "$FLOOR_REASON" ] || [ "$guard_rc" -ne 0 ]; then
    if [ -n "$FLOOR_REASON" ]; then
        HELD_REASON="$FLOOR_REASON"
    else
        HELD_REASON="penurunan ${DROP_PCT}% (lama $N_LAMA -> baru $N_BARU) melebihi ambang ${DROP_THR}% — daftar TIDAK dipasang, butuh persetujuan operator"
    fi
    log "DITAHAN: $HELD_REASON"
    LAST_ERROR="$HELD_REASON"
    # Simpan artefak hold (rotasi maks 2) — di mode shadow TIDAK disimpan
    # ke path live, hanya dicatat di laporan.
    if [ "$SHADOW" = false ]; then
        if [ -n "$ZONE_NEW" ] && [ -s "$ZONE_NEW" ]; then
            cp "$ZONE_NEW" "$ZONE_FILE.held-$(stamp_wib)" 2>/dev/null || true
        fi
        cp "$DOMAINS_NEW" "$DOMAINS_FILE.held-$(stamp_wib)" 2>/dev/null || true
        prune_backups "$ZONE_FILE.held-" 2
        prune_backups "$DOMAINS_FILE.held-" 2
        write_status_json "failed" || true
    fi
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "ditahan")
$(json_kv_str "alasan" "$HELD_REASON")
$(json_kv_bool "shadow" "$SHADOW")
$(json_kv_num "serial" "$SERIAL_CURRENT")
$(json_kv_str "slave_host" "$SLAVE_HOST")
$(json_kv_num "masuk_cname" "$N_MASUK")
$(json_kv_num "diterima" "$N_TERIMA")
$(json_kv_num "ditolak_ip" "$N_TOLAK_IP")
$(json_kv_num "ditolak_wildcard" "$N_TOLAK_WILDCARD")
$(json_kv_num "ditolak_rusak" "$N_TOLAK_RUSAK")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "jumlah_baru" "$N_BARU")
$(json_kv_num "records" "$N_BARU")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_num "jaccard_persen" "$JACCARD_PCT")
$(json_kv_str "sha256_domain" "$SHA_DOMAINS")
$(json_kv_str "mode" "$MODE")
$(json_kv_num "delta_add" "$N_ADD")
$(json_kv_num "delta_delete" "$N_DELETE")
  "exit_code": 2
EOF
)"
    exit "$EXIT_HELD"
fi

# --- Mode --shadow: build CDB ke direktori temp, bandingkan, selesai ---
# TIDAK install ke path live, TIDAK restart dnsdist, TIDAK ubah serial/status.
if [ "$SHADOW" = true ]; then
    need_cmd cdb
    SHADOW_DIR="$TMPDIR_WORK/shadow"
    mkdir -p "$SHADOW_DIR/log" "$SHADOW_DIR/runs" "$SHADOW_DIR/work" "$SHADOW_DIR/lock" "$SHADOW_DIR/lists/custom"
    cp "$DOMAINS_NEW" "$SHADOW_DIR/lists/kominfo-domains.txt"
    cat > "$SHADOW_DIR/cegatan-shadow.conf" <<EOF
[general]
log_dir = $SHADOW_DIR/log
run_dir = $SHADOW_DIR/runs
work_dir = $SHADOW_DIR/work
lock_dir = $SHADOW_DIR/lock
[paths]
lists_dir = $SHADOW_DIR/lists
cdb_main = $SHADOW_DIR/trustpositif.cdb
manifest = $SHADOW_DIR/lists/merge-manifest.json
custom_sources = /etc/cegatan/custom-sources.json
[merge]
drop_threshold_pct = $DROP_THR
EOF
    log "shadow: jalankan merge dengan config temp (CEGATAN_CONF=$SHADOW_DIR/cegatan-shadow.conf)"
    T_MERGE_START="$(date +%s)"
    if ! CEGATAN_CONF="$SHADOW_DIR/cegatan-shadow.conf" "$MERGE_SCRIPT" >"$TMPDIR_WORK/merge-shadow.log" 2>"$TMPDIR_WORK/merge-shadow.err"; then
        log "shadow merge GAGAL: $(tail -5 "$TMPDIR_WORK/merge-shadow.log" 2>/dev/null | tr '\n' ' ')"
        fail "shadow merge gagal — pipeline belum terbukti"
    fi
    T_MERGE_END="$(date +%s)"
    T_MERGE_SEC=$((T_MERGE_END - T_MERGE_START))
    cat "$TMPDIR_WORK/merge-shadow.log" | while IFS= read -r line; do log "  merge-shadow: $line"; done
    log "shadow merge selesai dalam ${T_MERGE_SEC} dtk"
    SHA_SHADOW="$(sha256_file "$SHADOW_DIR/trustpositif.cdb")"
    BYTES_SHADOW="$(file_bytes "$SHADOW_DIR/trustpositif.cdb")"
    SHA_LIVE="$(sha256_file "$CDB_FILE")"
    BYTES_LIVE="$(file_bytes "$CDB_FILE")"
    N_LIVE_KEYS="$(count_cdb_keys "$CDB_FILE")"
    # Selisih isi vs CDB live (comm penuh, bukan sampel).
    # Format `cdb -l` di sini: "+<len>:<key>" (tanpa koma, tanpa "->",
    # plus SATU baris kosong di akhir) — verified vs parser Python
    # biner CDB. Jangan pakai pola "+len,0:key->" (itu format input
    # `cdb -c`, BUKAN output `cdb -l`).
    cdb -l "$CDB_FILE" 2>/dev/null | sed -e 's/^\+[0-9]*://' | grep -v '^$' | sort -u > "$TMPDIR_WORK/live-domains.txt"
    N_DIFF_LIVE_ONLY="$(comm -23 "$TMPDIR_WORK/live-domains.txt" "$DOMAINS_NEW" | wc -l)"
    N_DIFF_NEW_ONLY="$(comm -13 "$TMPDIR_WORK/live-domains.txt" "$DOMAINS_NEW" | wc -l)"
    log "shadow: CDB bayangan sha256=$SHA_SHADOW ($BYTES_SHADOW byte)"
    log "shadow: CDB live     sha256=$SHA_LIVE ($BYTES_LIVE byte, $N_LIVE_KEYS key)"
    if [ "$SHA_SHADOW" = "$SHA_LIVE" ]; then
        SHADOW_MATCH=true
        log "shadow: sha256 COCOK — pipeline end-to-end terbukti, CDB hasil parse identik dengan CDB live"
    else
        SHADOW_MATCH=false
        log "shadow: sha256 BERBEDA — selisih isi: hanya-di-live=$N_DIFF_LIVE_ONLY hanya-di-baru=$N_DIFF_NEW_ONLY (perlu diselidiki, bukan otomatis gagal)"
    fi
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "shadow")
$(json_kv_bool "shadow" "$SHADOW")
$(json_kv_num "serial" "$SERIAL_CURRENT")
$(json_kv_str "slave_host" "$SLAVE_HOST")
$(json_kv_num "zone_bytes" "$(file_bytes "$ZONE_NEW")")
$(json_kv_num "masuk_cname" "$N_MASUK")
$(json_kv_num "diterima" "$N_TERIMA")
$(json_kv_num "ditolak_ip" "$N_TOLAK_IP")
$(json_kv_num "ditolak_wildcard" "$N_TOLAK_WILDCARD")
$(json_kv_num "ditolak_rusak" "$N_TOLAK_RUSAK")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "jumlah_baru" "$N_BARU")
$(json_kv_num "records" "$N_BARU")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_num "jaccard_persen" "$JACCARD_PCT")
$(json_kv_str "sha256_domain" "$SHA_DOMAINS")
$(json_kv_str "sha256_cdb_shadow" "$SHA_SHADOW")
$(json_kv_str "sha256_cdb_live" "$SHA_LIVE")
$(json_kv_bool "cdb_cocok" "$SHADOW_MATCH")
$(json_kv_num "selisih_hanya_live" "$N_DIFF_LIVE_ONLY")
$(json_kv_num "selisih_hanya_baru" "$N_DIFF_NEW_ONLY")
$(json_kv_num "waktu_axfr_dtk" "$T_AXFR_SEC")
$(json_kv_num "waktu_merge_dtk" "$T_MERGE_SEC")
$(json_kv_str "mode" "$MODE")
  "exit_code": 0
EOF
)"
    log "== $NAME selesai: shadow (CDB bayangan vs live: cocok=$SHADOW_MATCH) =="
    exit "$EXIT_OK"
fi

# --- 4. Pasang daftar domain + jalankan merge lokal + restart dnsdist ---
# (Model SATU file: script ini TIDAK membangun CDB sendiri. Merge di
# mesin ini yang membangun SATU trustpositif.cdb efektif dari daftar ini +
# sumber custom aktif. Bila merge gagal/ditahan, CDB lama tetap dipakai.)
mkdir -p "$(dirname "$DOMAINS_FILE")"
cp "$DOMAINS_NEW" "$DOMAINS_FILE.tmp.$$"
atomic_swap "$DOMAINS_FILE.tmp.$$" "$DOMAINS_FILE"
log "daftar domain efektif diperbarui secara atomik: $DOMAINS_FILE ($N_TERIMA domain)"
log "jalankan merge lokal: $MERGE_SCRIPT"
T_MERGE_START="$(date +%s)"
if ! "$MERGE_SCRIPT" >"$TMPDIR_WORK/merge.log" 2>"$TMPDIR_WORK/merge.err"; then
    MERGE_RC=$?
    log "merge GAGAL (rc=$MERGE_RC): $(tail -5 "$TMPDIR_WORK/merge.log" 2>/dev/null | tr '\n' ' ')"
    cat "$TMPDIR_WORK/merge.log" 2>/dev/null | while IFS= read -r line; do log "  merge: $line"; done
    fail "merge-blacklist.sh gagal (rc=$MERGE_RC) — CDB lama tetap dipakai (daftar domain baru sudah tersimpan di $DOMAINS_FILE)"
fi
T_MERGE_END="$(date +%s)"
cat "$TMPDIR_WORK/merge.log" | while IFS= read -r line; do log "  merge: $line"; done
log "merge selesai dalam $((T_MERGE_END - T_MERGE_START)) dtk — CDB efektif baru sudah aktif"
# Restart dnsdist agar CDB langsung efektif (sama seperti sync-from-main.sh;
# tanpa restart pun dnsdist reload otomatis max 300 detik).
log "restart dnsdist..."
if systemctl restart dnsdist; then
    sleep 2
    systemctl is-active --quiet dnsdist || fail "dnsdist TIDAK aktif setelah restart"
    log "dnsdist aktif setelah restart"
else
    fail "systemctl restart dnsdist gagal"
fi

# --- 5. Simpan artefak + status ok ---
# (H11) Serial state ditulis HANYA setelah merge + restart sukses (bila
# gagal, serial lama tetap sehingga run berikutnya mengulang sync, bukan
# mengira sudah sinkron).
mkdir -p "$(dirname "$ZONE_FILE")" "$(dirname "$DOMAINS_FILE")" "$(dirname "$SERIAL_STATE_FILE")"
if [ -n "$ZONE_NEW" ] && [ -s "$ZONE_NEW" ]; then
    cp "$ZONE_NEW" "$ZONE_FILE.tmp.$$"
    atomic_swap "$ZONE_FILE.tmp.$$" "$ZONE_FILE"
fi
printf '%s\n' "$SERIAL_CURRENT" > "$SERIAL_STATE_FILE.tmp.$$"
atomic_swap "$SERIAL_STATE_FILE.tmp.$$" "$SERIAL_STATE_FILE"
LAST_SYNC_AT="$(iso_wib)"
LAST_ERROR=""
RECORDS="$N_TERIMA"
CDB_SHA="$(sha256_file "$CDB_FILE")"
CDB_BYTES="$(file_bytes "$CDB_FILE")"
write_status_json "ok" || log "PERINGATAN: status gagal ditulis (sync sendiri sukses)"

write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "sukses")
$(json_kv_bool "shadow" "$SHADOW")
$(json_kv_num "serial" "$SERIAL_CURRENT")
$(json_kv_str "slave_host" "$SLAVE_HOST")
$(json_kv_bool "slave_reachable" "$SLAVE_REACHABLE")
$(json_kv_num "zone_bytes" "$(file_bytes "$ZONE_NEW")")
$(json_kv_num "masuk_cname" "$N_MASUK")
$(json_kv_num "diterima" "$N_TERIMA")
$(json_kv_num "ditolak_ip" "$N_TOLAK_IP")
$(json_kv_num "ditolak_wildcard" "$N_TOLAK_WILDCARD")
$(json_kv_num "ditolak_rusak" "$N_TOLAK_RUSAK")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "jumlah_baru" "$N_BARU")
$(json_kv_num "records" "$N_BARU")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_num "jaccard_persen" "$JACCARD_PCT")
$(json_kv_str "sha256_domain" "$SHA_DOMAINS")
$(json_kv_str "sha256_cdb" "$CDB_SHA")
$(json_kv_num "cdb_bytes" "$CDB_BYTES")
$(json_kv_num "waktu_axfr_dtk" "$T_AXFR_SEC")
$(json_kv_str "mode" "$MODE")
$(json_kv_num "delta_add" "$N_ADD")
$(json_kv_num "delta_delete" "$N_DELETE")
  "exit_code": 0
EOF
)"
# CDB kembali current lewat jalur direct: state penolakan guard (dari
# script mana pun, mis. sync-from-main yang menolak CDB berisi domain
# kritis) tidak relevan lagi.
guard_refusal_clear
log "== $NAME selesai: sukses ($N_TERIMA domain, serial $SERIAL_CURRENT, merge lokal + restart dnsdist) =="
exit "$EXIT_OK"
