#!/bin/bash
# migrate.sh -- Migrasi Unbound-full -> dnsdist (port 53) + Unbound 127.0.0.1:5353
# Mesin: <HOSTNAME-MESIN> (<IP-PUBLIK-MESIN>:<PORT-SSH>)
# JALANKAN SEBAGAI ROOT, DI MESIN. Idempotent + fail-fast.
# JANGAN jalankan tanpa membaca migrate/unbound-to-dnsdist/README.md dulu.
#
# Urutan: (1) prasyarat (2) install dnsdist (3) bangun CDB dari trust.txt
# (4) tulis config dnsdist (5) pindah Unbound ke 5353 (6) restart berurutan
# (7) verifikasi. BIRD / nginx / apache2 / Docker TIDAK disentuh.
set -euo pipefail
export LC_ALL=C

BACKUP_DIR="/root/cegatan-mig-backup-20261207"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"   # direktori script ini (berisi dnsdist.conf)
UNBOUND_CONF="/etc/unbound/unbound.conf"
WHITELIST_SRC="/etc/unbound/whitelist.conf"
# Default umum (repo): unit Unbound standar + sumber CDB generik.
# Mesin yang memakai unit/path custom (mis. unit hasil patch) cukup
# menimpa lewat environment, mis:
#   UNBOUND_UNIT=<unit-custom> TRUST_TXT=<path-trust.txt-custom> bash migrate.sh
UNBOUND_UNIT="${UNBOUND_UNIT:-unbound.service}"
TRUST_TXT="${TRUST_TXT:-/var/lib/cegatan/trust.txt}"
CDB_DIR="/var/lib/dnsdist"
CDB_FILE="$CDB_DIR/trustpositif.cdb"
DNSDIST_CONF="/etc/dnsdist/dnsdist.conf"
SINKHOLE_IP="10.1.1.230"   # dari lamanlabuh.conf: blacklist. 60 IN A 10.1.1.230

log() { echo "[migrate] $*"; }
die() { echo "[migrate] FATAL: $*" >&2; exit 1; }

# ------------------------------------------------------------------ (0) root
[ "$(id -u)" -eq 0 ] || die "jalankan sebagai root"
log "migrasi Unbound-full -> dnsdist + Unbound 5353 (<HOSTNAME-MESIN>)"

# ------------------------------------------------------- (1) prasyarat
log "(1/7) cek prasyarat..."
[ -d "$BACKUP_DIR" ] || die "backup tidak ada: $BACKUP_DIR (buat dulu, lihat README)"
[ -f "$BACKUP_DIR/BACKUP-MANIFEST.txt" ] || die "BACKUP-MANIFEST.txt tidak ada di $BACKUP_DIR"
[ -f "$SRC_DIR/dnsdist.conf" ] || die "template dnsdist.conf tidak ada di $SRC_DIR"
command -v cdb >/dev/null 2>&1 || die "tool 'cdb' (tinycdb) tidak ada; apt install tinycdb"
command -v dig >/dev/null 2>&1 || die "tool 'dig' tidak ada; apt install dnsutils"
command -v unbound-checkconf >/dev/null 2>&1 || die "unbound-checkconf tidak ada"
[ -f "$TRUST_TXT" ] || die "sumber CDB tidak ada: $TRUST_TXT"
[ -f "$UNBOUND_CONF" ] || die "config Unbound tidak ada: $UNBOUND_CONF"
[ -f "$WHITELIST_SRC" ] || die "whitelist tidak ada: $WHITELIST_SRC"
# Port 53 saat ini harus dipegang Unbound (kondisi pra-migrasi) ATAU sudah dnsdist
# (migrasi sudah jalan sebagian / idempotent re-run).
if ss -tlnp 2>/dev/null | grep -q ":53 "; then
    if ! ss -tlnp 2>/dev/null | grep ":53 " | grep -q "unbound\|dnsdist"; then
        die "port 53 dipegang proses lain (bukan unbound/dnsdist); periksa dulu"
    fi
fi
# BIRD harus tetap jalan (hanya dicek, TIDAK diubah).
systemctl is-active --quiet bird || log "PERINGATAN: service bird tidak aktif (tetap tidak disentuh)"
log "prasyarat OK"

# ------------------------------------------------- (2) install dnsdist
log "(2/7) install dnsdist (bila belum ada)..."
if ! command -v dnsdist >/dev/null 2>&1; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dnsdist
fi
command -v dnsdist >/dev/null 2>&1 || die "dnsdist gagal terpasang"
log "dnsdist: $(dnsdist --version 2>&1 | head -1)"
# Pastikan service dnsdist BERHENTI dulu supaya tidak berebut port 53
# saat Unbound masih di sana (urutan restart diatur di langkah 6).
systemctl stop dnsdist 2>/dev/null || true
systemctl disable dnsdist 2>/dev/null || true   # di-enable lagi setelah verifikasi

# ------------------------------------------- (3) bangun CDB dari trust.txt
log "(3/7) bangun CDB trustpositif.cdb dari trust.txt..."
mkdir -p "$CDB_DIR"
# Hitung domain (sekali, untuk verifikasi akhir).
TRUST_COUNT="$(wc -l < "$TRUST_TXT")"
log "trust.txt: $TRUST_COUNT baris"
# Sudah ada CDB yang cocok jumlahnya? -> lewati rebuild (idempotent).
if [ -f "$CDB_FILE" ]; then
    EXISTING="$(cdb -s "$CDB_FILE" 2>/dev/null | awk '/number of records/{print $4}')"
    if [ "$EXISTING" = "$TRUST_COUNT" ]; then
        log "CDB sudah ada dengan $EXISTING record (= trust.txt) -> lewati rebuild"
    else
        log "CDB lama beda jumlah ($EXISTING vs $TRUST_COUNT) -> rebuild"
        rm -f "$CDB_FILE"
    fi
fi
if [ ! -f "$CDB_FILE" ]; then
    # trust.txt sudah bersih (lowercase, tanpa wildcard, 1 domain/baris;
    # diverifikasi 7 Des 2026). Tetap: lowercase + dedup + sort LC_ALL=C
    # supaya hasil deterministik bila sumber berubah.
    TMPDIR_WORK="$(mktemp -d)"
    trap 'rm -rf "$TMPDIR_WORK"' EXIT
    tr 'A-Z' 'a-z' < "$TRUST_TXT" | sort -u > "$TMPDIR_WORK/domains.txt"
    # Format CDB tinycdb: +len,0:domain-> ; WAJIB diakhiri baris kosong.
    awk '{ printf "+%d,0:%s->\n", length($0), $0 }' "$TMPDIR_WORK/domains.txt" \
        > "$TMPDIR_WORK/cdb-input.txt"
    printf "\n" >> "$TMPDIR_WORK/cdb-input.txt"
    cdb -c "$CDB_FILE.new" "$TMPDIR_WORK/cdb-input.txt"
    mv "$CDB_FILE.new" "$CDB_FILE"
    trap - EXIT
    rm -rf "$TMPDIR_WORK"
    # Verifikasi CDB baru.
    NEW_COUNT="$(cdb -s "$CDB_FILE" | awk '/number of records/{print $4}')"
    log "CDB baru: $NEW_COUNT record"
    cdb -q "$CDB_FILE" pornhub.com >/dev/null || die "CDB baru TIDAK berisi pornhub.com"
    cdb -q "$CDB_FILE" sbobet.com >/dev/null || die "CDB baru TIDAK berisi sbobet.com"
    if cdb -q "$CDB_FILE" google.com >/dev/null 2>&1; then
        die "CDB baru berisi google.com (seharusnya TIDAK)"
    fi
    log "CDB terverifikasi (pornhub/sbobet ketemu, google tidak)"
fi
chmod 644 "$CDB_FILE"
chown root:root "$CDB_FILE" 2>/dev/null || true

# --------------------------------------- (4) tulis config dnsdist
log "(4/7) tulis config dnsdist..."
mkdir -p /etc/dnsdist
# Backup config dnsdist lama bila ada (idempotent: jangan timpa .pre-migrate).
for f in "$DNSDIST_CONF" /etc/dnsdist/acl.conf /etc/dnsdist/whitelist.lua /etc/dnsdist/sinkhole-target; do
    if [ -f "$f" ] && [ ! -f "$f.pre-migrate" ]; then
        cp -a "$f" "$f.pre-migrate"
        log "backup: $f -> $f.pre-migrate"
    fi
done
install -m 644 "$SRC_DIR/dnsdist.conf" "$DNSDIST_CONF"
# ACL: default-deny dari jaringan mesin ini (lihat README bagian ACL).
cat > /etc/dnsdist/acl.conf <<'EOF'
-- ACL migrasi <HOSTNAME-MESIN> (ditulis migrate.sh).
-- Default-deny: hanya jaringan ini yang boleh bertanya.
-- Bila ada klien internet publik via NAT <IP-PUBLIK-MESIN>, tambahkan
-- prefix pelanggan / 0.0.0.0/0 di sini SETELAH migrasi (lihat README).
addACL("127.0.0.1/32")
addACL("10.1.216.248/30")
addACL("10.0.0.0/8")
addACL("172.16.0.0/12")
addACL("192.168.0.0/16")
EOF
# Whitelist: dibuat dari /etc/unbound/whitelist.conf (live), bukan hardcode.
# Format sumber: local-zone: "domain." whitelist
{
    echo "-- whitelist.lua -- dibuat migrate.sh dari /etc/unbound/whitelist.conf"
    echo "-- Whitelist selalu menang atas blacklist."
    echo "whitelist = newSuffixMatchNode()"
    grep -o '"[a-z0-9.-]*\."' "$WHITELIST_SRC" | sed 's/^"//; s/\."$//' | sort -u \
        | while read -r d; do
            [ -n "$d" ] && printf 'whitelist:add("%s")\n' "$d"
        done
} > /etc/dnsdist/whitelist.lua
WL_COUNT="$(grep -c 'whitelist:add' /etc/dnsdist/whitelist.lua)"
log "whitelist.lua: $WL_COUNT domain"
[ "$WL_COUNT" -ge 50 ] || die "whitelist hanya $WL_COUNT domain (harusnya ~64); periksa $WHITELIST_SRC"
# Sinkhole target (IP langsung, dari lamanlabuh.conf).
printf 'ip %s\n' "$SINKHOLE_IP" > /etc/dnsdist/sinkhole-target
chmod 644 /etc/dnsdist/acl.conf /etc/dnsdist/whitelist.lua /etc/dnsdist/sinkhole-target
# Secret webserver/konsol (pola Cegatan): buat bila belum ada, JANGAN timpa.
for k in webserver api console; do
    if [ ! -f "/etc/dnsdist/$k.key" ]; then
        openssl rand -hex 24 > "/etc/dnsdist/$k.key"
        chmod 640 "/etc/dnsdist/$k.key"
        chown root:_dnsdist "/etc/dnsdist/$k.key" 2>/dev/null || chown root:root "/etc/dnsdist/$k.key"
        log "secret dibuat: /etc/dnsdist/$k.key"
    fi
done
# Validasi config dnsdist (TANPA start).
dnsdist --check-config -C "$DNSDIST_CONF" || die "dnsdist --check-config GAGAL"
log "dnsdist.conf valid"

# --------------------------------------- (5) pindah Unbound ke 5353
log "(5/7) pindah Unbound ke 127.0.0.1:5353..."
if grep -q "^[[:space:]]*port: 5353" "$UNBOUND_CONF" && grep -q "127.0.0.1" "$UNBOUND_CONF"; then
    log "Unbound sudah di 5353 -> lewati edit"
else
    # Backup sekali (idempotent).
    [ -f "$UNBOUND_CONF.pre-migrate" ] || cp -a "$UNBOUND_CONF" "$UNBOUND_CONF.pre-migrate"
    # port 53 -> 5353 (hanya baris 'port:' di level server).
    sed -i 's/^[[:space:]]*port: 53[[:space:]]*$/\tport: 5353/' "$UNBOUND_CONF"
    # interface-automatic -> interface eksplisit loopback.
    sed -i 's/^[[:space:]]*interface-automatic: yes[[:space:]]*$/\tinterface: 127.0.0.1/' "$UNBOUND_CONF"
    # ip-transparent tidak perlu untuk loopback-only -> komentari.
    sed -i 's/^[[:space:]]*ip-transparent: yes[[:space:]]*$/\t# ip-transparent: yes  # dimatikan migrasi: loopback-only/' "$UNBOUND_CONF"
    # access-control: hanya dnsdist (127.0.0.1) boleh bertanya.
    sed -i 's/^[[:space:]]*access-control: 0.0.0.0\/0 allow_setrd[[:space:]]*$/\taccess-control: 127.0.0.1\/32 allow\n\taccess-control: 0.0.0.0\/0 refuse/' "$UNBOUND_CONF"
    # IPv6 juga ditutup (do-ip6: no; defense-in-depth).
    sed -i 's/^[[:space:]]*access-control: ::\/0 allow_setrd[[:space:]]*$/\taccess-control: ::\/0 refuse/' "$UNBOUND_CONF"
    # Matikan filter-database (diganti CDB dnsdist). Baris dipertahankan
    # sebagai komentar supaya jejaknya jelas.
    sed -i 's|^[[:space:]]*filter-database: /etc/unbound/db/blacklist.db[[:space:]]*|\t# filter-database: /etc/unbound/db/blacklist.db  # dimatikan migrasi: filter pindah ke CDB dnsdist|' "$UNBOUND_CONF"
    # Verifikasi hasil edit.
    grep -q "^[[:space:]]*port: 5353" "$UNBOUND_CONF" || die "gagal ubah port ke 5353"
    grep -q "^[[:space:]]*interface: 127.0.0.1" "$UNBOUND_CONF" || die "gagal set interface 127.0.0.1"
    grep -q "127.0.0.1/32 allow" "$UNBOUND_CONF" || die "gagal set access-control"
    if grep -q "^[[:space:]]*filter-database:" "$UNBOUND_CONF"; then
        die "filter-database masih aktif"
    fi
    log "unbound.conf diedit (backup: $UNBOUND_CONF.pre-migrate)"
fi
# Unit Unbound: TIDAK perlu diubah isinya (port ada di
# unbound.conf, bukan di unit). Hanya verifikasi + backup.
if [ ! -f /etc/systemd/system/$UNBOUND_UNIT.pre-migrate ]; then
    cp -a /etc/systemd/system/$UNBOUND_UNIT \
        /etc/systemd/system/$UNBOUND_UNIT.pre-migrate
fi
# Bila ada drop-in legacy-binary.conf (mesin custom yang unit dasarnya
# menunjuk path biner yang salah), jangan dihapus — ia yang memperbaiki
# path biner. Di mesin standar drop-in ini tidak ada, itu normal.
[ -f /etc/systemd/system/$UNBOUND_UNIT.d/legacy-binary.conf ] \
    || log "catatan: tidak ada drop-in legacy-binary.conf (normal di mesin standar)"
grep -q "unbound.conf" /etc/systemd/system/$UNBOUND_UNIT \
    || die "unit tidak lagi menunjuk /etc/unbound/unbound.conf"
systemctl daemon-reload
unbound-checkconf "$UNBOUND_CONF" || die "unbound-checkconf GAGAL setelah edit"
log "unbound.conf valid (5353)"

# --------------------------------------- (6) restart berurutan
log "(6/7) restart berurutan: Unbound dulu ke 5353, lalu dnsdist ambil 53..."
# Pastikan dnsdist BERHENTI supaya port 53 bebas saat Unbound restart
# (Unbound lama masih di 53 sampai restart ini).
systemctl stop dnsdist 2>/dev/null || true
systemctl restart $UNBOUND_UNIT
sleep 2
systemctl is-active --quiet $UNBOUND_UNIT \
    || die "$UNBOUND_UNIT TIDAK aktif setelah restart"
# Unbound harus mendengarkan 5353 (dan TIDAK lagi 53).
ss -tlnp 2>/dev/null | grep -q "127.0.0.1:5353" \
    || die "Unbound TIDAK mendengarkan 127.0.0.1:5353"
if ss -tlnp 2>/dev/null | grep ":53 " | grep -q "unbound"; then
    die "Unbound MASIH mendengarkan port 53"
fi
log "Unbound jalan di 127.0.0.1:5353"
# Sekarang dnsdist ambil port 53.
systemctl enable --now dnsdist
sleep 2
systemctl is-active --quiet dnsdist || die "dnsdist TIDAK aktif setelah start"
ss -tlnp 2>/dev/null | grep -q "0.0.0.0:53" \
    || die "dnsdist TIDAK mendengarkan 0.0.0.0:53"
log "dnsdist jalan di 0.0.0.0:53"

# --------------------------------------- (7) verifikasi
log "(7/7) verifikasi perilaku..."
# Terblokir via dnsdist (port 53) -> HARUS jawab sinkhole 10.1.1.230.
for d in pornhub.com sbobet.com; do
    ans="$(dig +short "$d" @127.0.0.1 2>/dev/null | head -1)"
    [ "$ans" = "$SINKHOLE_IP" ] \
        || die "VERIFIKASI GAGAL: $d via dnsdist jawab '$ans' (harusnya $SINKHOLE_IP)"
    log "OK terblokir: $d -> $ans"
done
# Lolos via dnsdist (port 53) -> HARUS jawab IP asli (bukan sinkhole).
for d in google.com detik.com; do
    ans="$(dig +short "$d" @127.0.0.1 2>/dev/null | head -1)"
    [ -n "$ans" ] || die "VERIFIKASI GAGAL: $d via dnsdist tidak menjawab"
    [ "$ans" != "$SINKHOLE_IP" ] \
        || die "VERIFIKASI GAGAL: $d via dnsdist dijawab sinkhole (seharusnya lolos)"
    log "OK lolos: $d -> $ans"
done
# Unbound langsung (5353) TIDAK memblokir -> pornhub HARUS lolos di sini
# (bukti filter hanya ada di dnsdist).
ans="$(dig +short pornhub.com @127.0.0.1 -p 5353 2>/dev/null | head -1)"
[ -n "$ans" ] || die "VERIFIKASI GAGAL: Unbound 5353 tidak menjawab pornhub.com"
[ "$ans" != "$SINKHOLE_IP" ] \
    || die "VERIFIKASI GAGAL: Unbound 5353 ikut memblokir (seharusnya lolos)"
log "OK Unbound 5353 tidak memblokir: pornhub.com -> $ans"
# BIRD tetap jalan (hanya dicek).
systemctl is-active --quiet bird || log "PERINGATAN: bird tidak aktif (tetap tidak disentuh)"
echo ""
log "MIGRASI SELESAI."
log "dnsdist di port 53 (filter CDB $NEW_COUNT record) + Unbound di 127.0.0.1:5353."
log "Rollback bila perlu: bash $SRC_DIR/rollback.sh"
