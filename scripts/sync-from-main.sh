#!/bin/bash
# sync-from-main.sh -- Sync CDB Kominfo dari mesin Cegatan utama ke
# mesin peer ini. Dipakai service cegatan-sync-kominfo(.service/.timer)
# dan cegatan-sync-kominfo-manual.service (tombol sync dashboard,
# --force).
#
# KENAPA tarik CDB jadi dari mesin utama (bukan AXFR langsung):
# mesin utama sudah sync dari slave Kominfo (IXFR/AXFR) dan membangun
# CDB terverifikasi sekali untuk semua peer; peer cukup menarik CDB
# jadi via scp dengan key khusus. Jalur darurat bila utama tertinggal
# >3 jam: sync-direct-slave.sh (watchdog), bukan script ini.
#
# Konfigurasi (/etc/cegatan/cegatan.conf):
#   [sync] main_host  host/IP mesin utama (WAJIB diisi)
#          main_port  port SSH mesin utama (default 22)
#          main_user  user SSH (default root)
#          main_key   key SSH khusus sync
#                     (default /root/.ssh/cegatan-main-sync)
#   [guard] critical_domains  domain yang tidak boleh masuk CDB tanpa
#                     whitelist (default google.com,detik.com)
#
# Perilaku:
#   - Bandingkan serial dengan /var/lib/cegatan/kominfo-serial lokal.
#   - Sama (dan tanpa --force) -> "unchanged", exit 0, CDB tidak disentuh.
#   - Beda / --force -> pasang CDB baru (atomik: .new + mv), update
#     serial + sync-status.json + merge-manifest.json, restart dnsdist
#     (agar CDB langsung efektif; tanpa restart pun dnsdist reload
#     otomatis max 300 dtk via newCDBKVStore).
#   - Guard domain kritis: CDB baru berisi domain kritis yang tidak
#     ter-cover whitelist -> DITAHAN (exit 2), CDB lama tetap dipakai,
#     state penolakan ditulis untuk alert Telegram. Domain kritis yang
#     ter-cover whitelist diteruskan. (22 Des 2026: google.com masuk
#     zona Kominfo; guard ini yang menyelamatkan peer.)
#   - Pagar jumlah: tolak bila record CDB baru turun >20% vs CDB lama,
#     kecuali --force (tetap dicatat). --force TIDAK melewati guard
#     domain kritis; jalan keluarnya whitelist domain itu di dashboard.
#   - Lock flock: cegah dua sync bersamaan.
#   - Laporan run JSON: /var/lib/cegatan/sync-runs/sync-from-main-<ts>.json
#   - Log: /var/log/cegatan/sync-from-main.log
#   - Exit 2 = DITAHAN pagar/guard (bukan error teknis).
set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

FORCE=false
[ "${1:-}" = "--force" ] && FORCE=true

MAIN_HOST="$(cfg_get sync main_host "")"
MAIN_PORT="$(cfg_get sync main_port 22)"
MAIN_USER="$(cfg_get sync main_user root)"
SSH_KEY="$(cfg_get sync main_key /root/.ssh/cegatan-main-sync)"
CDB_LOCAL="/var/lib/dnsdist/trustpositif.cdb"
SERIAL_FILE="/var/lib/cegatan/kominfo-serial"
STATUS_FILE="/var/lib/cegatan/sync-status.json"
MANIFEST_FILE="/var/lib/cegatan/lists/merge-manifest.json"
RUNS_DIR="/var/lib/cegatan/sync-runs"
LOCK_FILE="/var/lock/cegatan/sync-from-main.lock"
LOG_FILE="/var/log/cegatan/sync-from-main.log"

START_WIB="$(TZ=Asia/Jakarta date '+%Y-%m-%d %H:%M:%S WIB')"
START_ISO="$(TZ=Asia/Jakarta date -Iseconds)"

# Prefix log khas script ini (menimpa log/die dari common.sh).
log() { echo "[sync-from-main] $*" | tee -a "$LOG_FILE"; }
die() { echo "[sync-from-main] FATAL: $*" | tee -a "$LOG_FILE" >&2; exit 1; }

mkdir -p "$(dirname "$LOG_FILE")" "$RUNS_DIR" "$(dirname "$MANIFEST_FILE")" /var/lock/cegatan
touch "$LOG_FILE"

[ -n "$MAIN_HOST" ] || die "config [sync] main_host belum diisi di $CEGATAN_CONF"

# --- lock (flock): cegah dua sync bersamaan ---
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    die "sync lain sedang berjalan (lock $LOCK_FILE)"
fi

write_run_report() {
    # $1=status $2=serial $3=alasan $4=records $5=exit_code
    local ts end_wib
    ts="$(TZ=Asia/Jakarta date '+%Y%m%d-%H%M%S')"
    end_wib="$(TZ=Asia/Jakarta date '+%Y-%m-%d %H:%M:%S WIB')"
    cat > "$RUNS_DIR/sync-from-main-$ts.json" <<EOF
{
  "waktu_mulai_wib": "$START_WIB",
  "waktu_selesai_wib": "$end_wib",
  "status": "$1",
  "serial": $2,
  "source": "cegatan-main",
  "source_host": "$MAIN_HOST",
  "alasan": "$3",
  "records": $4,
  "exit_code": $5
}
EOF
}

write_status_json() {
    # $1=last_sync_status $2=serial $3=records $4=last_error(null/teks) $5=cdb_sha256 $6=cdb_bytes $7=last_sync_at(iso)
    local st="$1" serial="$2" records="$3" err="$4" sha="$5" bytes="$6" synced_at="$7"
    local now_iso err_json sha_json bytes_json synced_json
    now_iso="$(TZ=Asia/Jakarta date -Iseconds)"
    err_json="null"; [ -n "$err" ] && err_json="\"$(json_escape "$err")\""
    sha_json="null"; [ -n "$sha" ] && sha_json="\"$sha\""
    bytes_json="null"; [ -n "$bytes" ] && bytes_json="$bytes"
    synced_json="null"; [ -n "$synced_at" ] && synced_json="\"$synced_at\""
    cat > "$STATUS_FILE.tmp" <<EOF
{"source": "cegatan-main", "zone": "trustpositifkominfo", "serial": $serial, "serial_checked_at": "$now_iso", "last_sync_at": $synced_json, "last_sync_status": "$st", "last_error": $err_json, "records": $records, "cdb_sha256": $sha_json, "cdb_bytes": $bytes_json, "slave_reachable": true, "slave_host": "$MAIN_HOST"}
EOF
    mv "$STATUS_FILE.tmp" "$STATUS_FILE"
}

write_manifest() {
    # $1=records $2=cdb_sha256 $3=cdb_bytes
    local now_iso
    now_iso="$(TZ=Asia/Jakarta date -Iseconds)"
    cat > "$MANIFEST_FILE.tmp" <<EOF
{"merged_at":"$now_iso","sources":[{"name":"kominfo","kind":"kominfo","enabled":true,"entries":$1,"file":"kominfo-domains.txt"},{"name":"custom","kind":"custom","enabled":true,"entries":0,"file":"custom-domains.txt"}],"total_unique":$1,"overlap_kominfo_custom":0,"cdb_sha256":"$2","cdb_bytes":$3,"cdb_path":"$CDB_LOCAL"}
EOF
    mv "$MANIFEST_FILE.tmp" "$MANIFEST_FILE"
}

read_last_sync_at() {
    if [ -f "$STATUS_FILE" ]; then
        python3 -c "import json;print(json.load(open('$STATUS_FILE')).get('last_sync_at',''))" 2>/dev/null || echo ""
    else
        echo ""
    fi
}

local_records() {
    # Jumlah record CDB lokal (0 bila tidak ada / tidak terbaca).
    local n=""
    if [ -f "$CDB_LOCAL" ]; then
        n="$(cdb -s "$CDB_LOCAL" 2>/dev/null | awk '/number of records/{print $4}')"
    fi
    case "$n" in
        ''|*[!0-9]*) echo 0 ;;
        *) echo "$n" ;;
    esac
}

# --- prasyarat ---
[ -f "$SSH_KEY" ] || die "key sync tidak ada: $SSH_KEY"
command -v scp >/dev/null 2>&1 || die "scp tidak ada"
command -v cdb >/dev/null 2>&1 || die "tool cdb tidak ada"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum tidak ada"

SCP_OPTS=(-i "$SSH_KEY" -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=30 -P "$MAIN_PORT")

log "mulai sync dari mesin utama $MAIN_HOST (force=$FORCE)..."

# --- tarik serial + CDB dari mesin utama ---
TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT
if ! scp "${SCP_OPTS[@]}" "$MAIN_USER@$MAIN_HOST:/var/lib/cegatan/kominfo-serial" "$TMPDIR_WORK/kominfo-serial" >>"$LOG_FILE" 2>&1; then
    die "gagal tarik kominfo-serial dari mesin utama"
fi
if ! scp "${SCP_OPTS[@]}" "$MAIN_USER@$MAIN_HOST:/var/lib/dnsdist/trustpositif.cdb" "$TMPDIR_WORK/trustpositif.cdb" >>"$LOG_FILE" 2>&1; then
    die "gagal tarik trustpositif.cdb dari mesin utama"
fi

SERIAL_REMOTE="$(tr -d ' \n' < "$TMPDIR_WORK/kominfo-serial")"
[ -n "$SERIAL_REMOTE" ] || die "serial remote kosong"
case "$SERIAL_REMOTE" in
    ''|*[!0-9]*) die "serial remote bukan angka: $SERIAL_REMOTE" ;;
esac

RECORDS_NEW="$(cdb -s "$TMPDIR_WORK/trustpositif.cdb" 2>/dev/null | awk '/number of records/{print $4}')"
[ -n "$RECORDS_NEW" ] || die "gagal baca jumlah record CDB baru"
log "remote: serial=$SERIAL_REMOTE records=$RECORDS_NEW"

SERIAL_LOCAL="0"
[ -f "$SERIAL_FILE" ] && SERIAL_LOCAL="$(tr -d ' \n' < "$SERIAL_FILE")"
[ -n "$SERIAL_LOCAL" ] || SERIAL_LOCAL="0"

# Verifikasi CDB baru: pornhub/sbobet WAJIB ada (CDB rusak bila tidak).
cdb -q "$TMPDIR_WORK/trustpositif.cdb" pornhub.com >/dev/null 2>&1 \
    || die "CDB baru TIDAK berisi pornhub.com"
cdb -q "$TMPDIR_WORK/trustpositif.cdb" sbobet.com >/dev/null 2>&1 \
    || die "CDB baru TIDAK berisi sbobet.com"

# Guard domain kritis: domain kritis di CDB baru tanpa whitelist ->
# TAHAN (exit 2), CDB lama tetap dipakai, alert via state penolakan.
set +e
guard_critical_check cdb "$TMPDIR_WORK/trustpositif.cdb"
guard_rc=$?
set -e
if [ "$guard_rc" -ne 0 ]; then
    HELD_REASON="guard domain kritis: $GUARD_VIOLATIONS ada di CDB baru (serial $SERIAL_REMOTE) tapi tidak ter-cover whitelist — CDB baru TIDAK dipasang. Whitelist domain itu di dashboard bila memang tidak boleh terblokir"
    log "DITAHAN: $HELD_REASON"
    guard_refusal_write "sync-from-main" "$GUARD_VIOLATIONS" "$HELD_REASON"
    write_status_json "failed" "$SERIAL_LOCAL" "$(local_records)" "$HELD_REASON" "" "" "$(read_last_sync_at)"
    write_run_report "failed" "$SERIAL_REMOTE" "$HELD_REASON" "$RECORDS_NEW" 2
    exit 2
fi
log "CDB baru terverifikasi (pornhub/sbobet ada, guard domain kritis lolos)"

# --- unchanged? ---
if [ "$SERIAL_REMOTE" = "$SERIAL_LOCAL" ] && [ "$FORCE" = false ]; then
    log "serial sama ($SERIAL_REMOTE) -> unchanged, CDB tidak disentuh"
    REC_LOCAL="$(local_records)"
    [ "$REC_LOCAL" -gt 0 ] || REC_LOCAL="$RECORDS_NEW"
    SHA_LOCAL=""; BYTES_LOCAL=""
    if [ -f "$CDB_LOCAL" ]; then
        SHA_LOCAL="$(sha256sum "$CDB_LOCAL" | awk '{print $1}')"
        BYTES_LOCAL="$(stat -c %s "$CDB_LOCAL")"
    fi
    write_status_json "unchanged" "$SERIAL_REMOTE" "$REC_LOCAL" "" "$SHA_LOCAL" "$BYTES_LOCAL" "$(read_last_sync_at)"
    write_run_report "unchanged" "$SERIAL_REMOTE" "serial sama, tidak ada perubahan" "$REC_LOCAL" 0
    guard_refusal_clear "sync-from-main"
    log "selesai (unchanged)"
    exit 0
fi

# --- CDB berubah / force: pagar penurunan >20% ---
RECORDS_OLD="$(local_records)"
if [ "$RECORDS_OLD" -gt 0 ] && [ "$RECORDS_NEW" -lt "$RECORDS_OLD" ]; then
    DROP_PCT=$(( (RECORDS_OLD - RECORDS_NEW) * 100 / RECORDS_OLD ))
    if [ "$DROP_PCT" -gt 20 ] && [ "$FORCE" = false ]; then
        log "DITAHAN pagar: record turun $DROP_PCT% ($RECORDS_OLD -> $RECORDS_NEW)"
        write_status_json "failed" "$SERIAL_REMOTE" "$RECORDS_OLD" "ditahan pagar: record turun ${DROP_PCT}%" "" "" ""
        write_run_report "failed" "$SERIAL_REMOTE" "ditahan pagar: record turun ${DROP_PCT}%" "$RECORDS_OLD" 2
        exit 2
    fi
    log "record turun $DROP_PCT% (dalam pagar / force)"
fi

# --- pasang CDB baru (atomik) ---
log "pasang CDB baru (serial $SERIAL_LOCAL -> $SERIAL_REMOTE)..."
cp -a "$TMPDIR_WORK/trustpositif.cdb" "$CDB_LOCAL.new"
chmod 644 "$CDB_LOCAL.new"
mv "$CDB_LOCAL.new" "$CDB_LOCAL"
echo "$SERIAL_REMOTE" > "$SERIAL_FILE"
SHA_NEW="$(sha256sum "$CDB_LOCAL" | awk '{print $1}')"
BYTES_NEW="$(stat -c %s "$CDB_LOCAL")"
write_status_json "ok" "$SERIAL_REMOTE" "$RECORDS_NEW" "" "$SHA_NEW" "$BYTES_NEW" "$START_ISO"
write_manifest "$RECORDS_NEW" "$SHA_NEW" "$BYTES_NEW"
log "CDB terpasang: $RECORDS_NEW record, sha256=${SHA_NEW:0:12}..., $BYTES_NEW byte"

# --- restart dnsdist agar CDB langsung efektif ---
log "restart dnsdist..."
if systemctl restart dnsdist; then
    sleep 2
    systemctl is-active --quiet dnsdist || die "dnsdist TIDAK aktif setelah restart"
    log "dnsdist aktif setelah restart"
else
    die "systemctl restart dnsdist gagal"
fi

write_run_report "ok" "$SERIAL_REMOTE" "CDB diperbarui dari mesin utama" "$RECORDS_NEW" 0
guard_refusal_clear "sync-from-main"
log "selesai (ok): serial=$SERIAL_REMOTE records=$RECORDS_NEW"
exit 0
