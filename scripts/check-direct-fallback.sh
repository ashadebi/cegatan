#!/usr/bin/env bash
# check-direct-fallback.sh — watchdog fallback sync langsung dari slave Kominfo.
#
# Dijalankan tiap jam menit :30 oleh cegatan-direct-fallback-watchdog.timer.
# Timer ini HANYA memicu watchdog, BUKAN direct sync. Direct sync TIDAK
# BOLEH punya timer sendiri.
#
# LOGIKA:
#   - Baca serial lokal (sync-status.json) + serial slave (dig SOA @slave).
#   - Bila dig gagal -> keluar 0 diam-diam (tidak ada info lengkap,
#     jangan bertindak).
#   - Bila serial slave <= lokal -> hapus state behind_since bila ada, exit 0.
#   - Bila serial slave > lokal -> catat behind_since (pertama kali
#     terlihat) di /var/lib/cegatan/direct-fallback-state.json. Bila
#     now - behind_since > behind_hours (default 3 jam) -> jalankan
#     sync-direct-slave.sh; bila sukses, hapus behind_since. Bila masih
#     dalam masa tenggang -> exit 0, log "menunggu mesin utama X menit lagi".
#   - Bila direct sync gagal -> state dipertahankan, coba lagi jam berikutnya.
#
# FLAG: --dry-run (hanya laporkan apa yang AKAN dilakukan, tanpa menjalankan
#   direct sync dan tanpa menulis state file).
#
# KONFIG /etc/cegatan/cegatan.conf:
#   [direct-fallback] slave_host  10.1.1.34
#                     slave_zone  trustpositifkominfo
#                     behind_hours 3
#
# Kode keluar: 0 selalu untuk kasus yang tertangani (termasuk direct sync
#   yang gagal — kegagalannya dicatat di log + state dipertahankan untuk
#   retry jam berikutnya); 1 hanya untuk error internal (tidak bisa baca
#   serial lokal / config rusak).

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

NAME="check-direct-fallback"
DRY_RUN=false
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        *) echo "opsi tidak dikenal: $1 (pakai --dry-run)" >&2; exit 1 ;;
    esac
done

common_init "$NAME"
# Lock watchdog sendiri — bila watchdog sebelumnya masih berjalan (mis.
# sedang menjalankan direct sync yang lama), keluar 0 diam-diam, BUKAN
# error: direct sync sudah sedang dikerjakan, tidak perlu ganda.
LOCK_FILE_WD="/var/lock/cegatan/$NAME.lock"
mkdir -p "$(dirname "$LOCK_FILE_WD")" || die "tidak bisa membuat direktori lock: $(dirname "$LOCK_FILE_WD")"
exec 200>"$LOCK_FILE_WD" || die "tidak bisa membuka lock watchdog: $LOCK_FILE_WD"
if ! flock -n 200; then
    log "watchdog sebelumnya masih berjalan — keluar (exit 0)"
    exit "$EXIT_OK"
fi

SLAVE_HOST="$(cfg_get direct-fallback slave_host 10.1.1.34)"
ZONE="$(cfg_get direct-fallback slave_zone trustpositifkominfo)"
BEHIND_HOURS="$(cfg_get direct-fallback behind_hours 3)"
case "$BEHIND_HOURS" in
    ''|*[!0-9]*) BEHIND_HOURS=3 ;;
esac
STATE_FILE="$WORK_DIR/direct-fallback-state.json"
STATUS_FILE="$(cfg_get relay status_file "$WORK_DIR/sync-status.json")"
SERIAL_FILE="$(cfg_get relay serial_state_file "$WORK_DIR/kominfo-serial")"
DIRECT_SCRIPT="$SCRIPT_DIR/sync-direct-slave.sh"

iso_wib() { TZ="$CEGATAN_TZ" date '+%Y-%m-%dT%H:%M:%S+07:00'; }

# --- Serial lokal (sync-status.json; fallback: kominfo-serial) ---
LOCAL_SERIAL=""
if [ -f "$STATUS_FILE" ] && command -v python3 >/dev/null 2>&1; then
    LOCAL_SERIAL="$(python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1]))
    v=d.get("serial")
    print(v if isinstance(v,int) else "")
except Exception:
    print("")' "$STATUS_FILE" 2>/dev/null || true)"
fi
if [ -z "$LOCAL_SERIAL" ] && [ -f "$SERIAL_FILE" ]; then
    LOCAL_SERIAL="$(tr -d '[:space:]' < "$SERIAL_FILE" 2>/dev/null || true)"
fi
if ! [[ "$LOCAL_SERIAL" =~ ^[0-9]+$ ]]; then
    log "tidak bisa membaca serial lokal ($STATUS_FILE / $SERIAL_FILE) — keluar"
    exit "$EXIT_ERROR"
fi

# --- Serial slave (dig SOA langsung; gagal -> keluar 0 diam-diam) ---
SLAVE_SERIAL=""
OUT="$(dig "@$SLAVE_HOST" "$ZONE" SOA +short +time=10 +tries=2 2>/dev/null || true)"
SLAVE_SERIAL="$(printf '%s\n' "$OUT" | awk '{print $3; exit}')"
if ! [[ "$SLAVE_SERIAL" =~ ^[0-9]+$ ]]; then
    log "dig SOA ke slave $SLAVE_HOST gagal — tidak ada info lengkap, keluar diam-diam (exit 0)"
    exit "$EXIT_OK"
fi
log "serial: lokal=$LOCAL_SERIAL slave=$SLAVE_SERIAL"

# --- Slave tidak lebih baru: pulih, hapus state bila ada ---
if [ "$SLAVE_SERIAL" -le "$LOCAL_SERIAL" ]; then
    if [ -f "$STATE_FILE" ]; then
        if [ "$DRY_RUN" = true ]; then
            log "DRY-RUN: akan menghapus state behind_since (slave sudah tidak lebih baru)"
        else
            rm -f "$STATE_FILE"
            log "slave sudah tidak lebih baru — state behind_since dihapus"
        fi
    fi
    log "current: serial lokal sama/lebih baru dari slave — tidak ada aksi"
    exit "$EXIT_OK"
fi

# --- Slave lebih baru: catat behind_since (pertama kali terlihat) ---
NOW_EPOCH="$(date +%s)"
NOW_ISO="$(iso_wib)"
BEHIND_SINCE=""
if [ -f "$STATE_FILE" ] && command -v python3 >/dev/null 2>&1; then
    BEHIND_SINCE="$(python3 -c 'import json,sys
try:
    print(json.load(open(sys.argv[1])).get("behind_since",""))
except Exception:
    print("")' "$STATE_FILE" 2>/dev/null || true)"
fi
if [ -z "$BEHIND_SINCE" ]; then
    BEHIND_SINCE="$NOW_ISO"
    if [ "$DRY_RUN" = true ]; then
        log "DRY-RUN: akan mencatat behind_since=$BEHIND_SINCE (pertama kali terlihat tertinggal)"
    else
        printf '{"behind_since":"%s","slave_serial":%s,"local_serial":%s,"updated_at":"%s"}\n' "$BEHIND_SINCE" "$SLAVE_SERIAL" "$LOCAL_SERIAL" "$NOW_ISO" > "$STATE_FILE.tmp.$$"
        mv "$STATE_FILE.tmp.$$" "$STATE_FILE"
        log "tertinggal pertama kali terlihat — behind_since dicatat: $BEHIND_SINCE"
    fi
fi
BEHIND_EPOCH="$(date -d "$BEHIND_SINCE" +%s 2>/dev/null || echo "$NOW_EPOCH")"
ELAPSED_SEC=$(( NOW_EPOCH - BEHIND_EPOCH ))
[ "$ELAPSED_SEC" -lt 0 ] && ELAPSED_SEC=0
ELAPSED_MIN=$(( ELAPSED_SEC / 60 ))
GRACE_SEC=$(( BEHIND_HOURS * 3600 ))

if [ "$ELAPSED_SEC" -gt "$GRACE_SEC" ]; then
    if [ "$DRY_RUN" = true ]; then
        log "DRY-RUN: AKAN menjalankan sync-direct-slave.sh (tertinggal ${ELAPSED_MIN} menit > ambang ${BEHIND_HOURS} jam; slave=$SLAVE_SERIAL lokal=$LOCAL_SERIAL)"
        exit "$EXIT_OK"
    fi
    log "ambang ${BEHIND_HOURS} jam terlampaui (tertinggal ${ELAPSED_MIN} menit) — jalankan sync-direct-slave.sh"
    set +e
    "$DIRECT_SCRIPT" > "$WORK_DIR/.direct-run.log" 2>&1
    RC=$?
    set -e
    cat "$WORK_DIR/.direct-run.log" 2>/dev/null | while IFS= read -r line; do log "  direct: $line"; done
    rm -f "$WORK_DIR/.direct-run.log"
    if [ "$RC" -eq 0 ]; then
        rm -f "$STATE_FILE"
        log "direct sync SUKSES — state behind_since dihapus"
    else
        log "direct sync GAGAL (rc=$RC) — state behind_since dipertahankan, coba lagi jam berikutnya"
    fi
    exit "$EXIT_OK"
else
    SISA_MIN=$(( (GRACE_SEC - ELAPSED_SEC) / 60 ))
    log "menunggu mesin utama ${SISA_MIN} menit lagi (tertinggal ${ELAPSED_MIN} menit, ambang ${BEHIND_HOURS} jam; slave=$SLAVE_SERIAL lokal=$LOCAL_SERIAL)"
    exit "$EXIT_OK"
fi
