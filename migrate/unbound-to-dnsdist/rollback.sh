#!/bin/bash
# rollback.sh -- Kembalikan migrasi ke kondisi semula (Unbound-full port 53).
# Mesin: <HOSTNAME-MESIN> (<IP-PUBLIK-MESIN>:<PORT-SSH>)
# JALANKAN SEBAGAI ROOT, DI MESIN. Idempotent + fail-fast.
#
# Yang dilakukan:
#   1. Hentikan dnsdist (lepas port 53).
#   2. Kembalikan /etc/unbound/unbound.conf dari .pre-migrate
#      (atau dari backup penuh /root/cegatan-mig-backup-20261207/).
#   3. Restart service Unbound (kembali port 53).
#   4. Verifikasi dig (google lolos; pornhub kembali LOLOS seperti semula
#      karena filter memang mati sebelum migrasi).
# BIRD / nginx / apache2 / Docker TIDAK disentuh.
set -euo pipefail
export LC_ALL=C

BACKUP_DIR="/root/cegatan-mig-backup-20261207"
UNBOUND_CONF="/etc/unbound/unbound.conf"
# Default umum (repo): unit Unbound standar.
# Mesin custom: UNBOUND_UNIT=<unit-custom> bash rollback.sh
UNBOUND_UNIT="${UNBOUND_UNIT:-unbound.service}"
SINKHOLE_IP="10.1.1.230"

log() { echo "[rollback] $*"; }
die() { echo "[rollback] FATAL: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "jalankan sebagai root"
log "rollback migrasi -> Unbound-full port 53"

# ------------------------------------------------- (1) hentikan dnsdist
log "(1/4) hentikan dnsdist..."
systemctl stop dnsdist 2>/dev/null || true
systemctl disable dnsdist 2>/dev/null || true
sleep 1
if ss -tlnp 2>/dev/null | grep -q "0.0.0.0:53"; then
    die "port 53 masih dipegang setelah stop dnsdist"
fi
log "dnsdist berhenti, port 53 bebas"

# --------------------------------- (2) kembalikan unbound.conf
log "(2/4) kembalikan unbound.conf..."
RESTORED=""
if [ -f "$UNBOUND_CONF.pre-migrate" ]; then
    cp -a "$UNBOUND_CONF.pre-migrate" "$UNBOUND_CONF"
    RESTORED="$UNBOUND_CONF.pre-migrate"
elif [ -f "$BACKUP_DIR/etc-unbound/unbound.conf" ]; then
    cp -a "$BACKUP_DIR/etc-unbound/unbound.conf" "$UNBOUND_CONF"
    RESTORED="$BACKUP_DIR/etc-unbound/unbound.conf"
else
    die "tidak ada sumber restore unbound.conf (.pre-migrate maupun backup penuh)"
fi
log "unbound.conf dipulihkan dari $RESTORED"
# Pastikan kembali port 53.
grep -q "^[[:space:]]*port: 53" "$UNBOUND_CONF" \
    || die "restore GAGAL: unbound.conf bukan port 53"
unbound-checkconf "$UNBOUND_CONF" || die "unbound-checkconf GAGAL setelah restore"

# --------------------------------- (3) restart Unbound di 53
log "(3/4) restart service Unbound..."
systemctl daemon-reload
systemctl restart $UNBOUND_UNIT
sleep 2
systemctl is-active --quiet $UNBOUND_UNIT \
    || die "$UNBOUND_UNIT TIDAK aktif setelah restart"
ss -tlnp 2>/dev/null | grep -q "0.0.0.0:53" \
    || die "Unbound TIDAK mendengarkan 0.0.0.0:53"
log "Unbound kembali di 0.0.0.0:53"

# --------------------------------- (4) verifikasi
log "(4/4) verifikasi..."
ans="$(dig +short google.com @127.0.0.1 2>/dev/null | head -1)"
[ -n "$ans" ] || die "VERIFIKASI GAGAL: google.com tidak menjawab"
[ "$ans" != "$SINKHOLE_IP" ] || die "VERIFIKASI GAGAL: google.com dijawab sinkhole"
log "OK: google.com -> $ans"
ans="$(dig +short pornhub.com @127.0.0.1 2>/dev/null | head -1)"
log "pornhub.com -> ${ans:-<tidak menjawab>} (sebelum migrasi: LOLOS karena filter mati; setelah rollback kembali seperti itu)"
# BIRD tetap jalan (hanya dicek).
systemctl is-active --quiet bird || log "PERINGATAN: bird tidak aktif (tetap tidak disentuh)"
echo ""
log "ROLLBACK SELESAI. Unbound-full port 53 (filter mati seperti semula)."
log "dnsdist berhenti + disable. Untuk migrasi ulang: bash migrate.sh"
