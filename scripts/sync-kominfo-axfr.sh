#!/usr/bin/env bash
# sync-kominfo-axfr.sh — relay sync zone Kominfo: slave -> host relay -> appliance.
#
# !!! SCRIPT INI BERJALAN DI HOST RELAY, BUKAN DI APPLIANCE !!!
# Dijalankan systemd timer tiap 30 menit (unit dibuat subagent infra).
# Aman non-interaktif: tanpa prompt, log ke stdout/journal + /var/log/cegatan/.
#
# KONTEKS: zone trustpositifkominfo hidup di mesin slave Kominfo (10.1.1.34,
# BIND 9.8.4-rpz2) yang update sendiri via AXFR dari master Kominfo. Appliance
# TIDAK ada di allow-transfer slave, jadi TIDAK BISA AXFR langsung. Host relay
# adalah perantara yang sudah punya key SSH ke slave.
#
# ALUR RELAY (polling serial — TIDAK ada push/NOTIFY dari slave; itu opsi
# masa depan, bukan bagian desain ini):
#   1. Cek serial SOA zone di slave: query DNS langsung dari host relay
#      "dig @<slave> trustpositifkominfo SOA +short" (query biasa port 53,
#      TIDAK butuh allow-transfer). Fallback bila gagal: via SSH ke slave.
#      Bandingkan dengan serial terakhir di serial_state_file
#      (/var/lib/cegatan/kominfo-serial). HANYA bila serial berubah (atau
#      flag --force) lanjut ke langkah 2 — jangan unduh ulang 1,7 GB buta-buta.
#   2. Ambil data — IXFR dulu, AXFR sebagai fallback: ssh ke slave,
#      jalankan "dig +tcp IXFR=<serial-terakhir> @127.0.0.1
#      trustpositifkominfo" DI localhost slave, bawa file delta ke host
#      relay (scp). Parse delta (scripts/ixfr-parse.awk), terapkan ke
#      daftar lokal (hapus yang di-delete, tambah yang baru; daftar lokal
#      di-backup dulu). Bila IXFR gagal / slave membalas AXFR penuh /
#      serial terlalu tua (journal slave hanya ~1 perubahan terakhir) /
#      delta tidak masuk akal — jatuh ke AXFR penuh: "dig +tcp axfr
#      @127.0.0.1 trustpositifkominfo" lalu parse seperti dulu (langkah 3).
#      Opsi --full memaksa AXFR penuh (lewati percobaan IXFR).
#   3. Parse AXFR -> daftar domain bersih DI HOST RELAY (prosedur
#      TERVERIFIKASI, 4 Des 2026): hanya record CNAME; buang owner IP;
#      buang wildcard; strip suffix ".trustpositifkominfo."; lowercase;
#      hanya ASCII (buang baris rusak / IDN / escape, catat jumlahnya);
#      dedup + sort LC_ALL=C; tulis ke kominfo-domains.txt. CDB TIDAK
#      lagi dibangun di host relay (model SATU file: merge-blacklist.sh di
#      appliance adalah SATU-SATUNYA penulis trustpositif.cdb).
#      Acuan terverifikasi: serial 26120400, 20.683.146 record CNAME semuanya
#      ke lamanlabuh.aduankonten.id, 10.341.573 domain apex, NOL entri IP.
#   4. Pagar jumlah (domain) vs sync terakhir -> TAHAN bila turun >20%.
#      Lalu dorong kominfo-domains.txt ke appliance (scp ke staging
#      lists/kominfo-domains.txt.new), lalu picu merge-blacklist.sh DI
#      APPLIANCE via SSH (ssh ke appliance, mv staging -> daftar efektif
#      + jalankan merge). Bila merge gagal / ditahan pagar jumlah, status
#      sync ditandai failed + last_error, CDB lama tetap dipakai
#      (merge tidak pernah menimpa CDB bila gagal — swap hanya setelah
#      CDB baru lolos verifikasi).
#   5. Tulis status JSON ke status_file DI HOST RELAY dan dorong salinannya ke
#      appliance di path yang sama (supaya dashboard bisa baca). Format
#      PERSIS seperti di bawah — nama field dipakai dashboard, jangan diubah.
#   6. Ketahanan: bila slave tidak terjangkau atau sync gagal — JANGAN hapus /
#      timpa CDB aktif (DNS tidak boleh mati); tulis status failed +
#      last_error yang jelas, exit non-zero; timer berikutnya coba lagi.
#
# FLAG: --force (lewati cek serial, jalankan penuh),
#       --check-only (laporkan serial + apakah sync akan jalan, keluar 0
#       tanpa mengubah apa pun),
#       --full (paksa AXFR penuh, lewati percobaan IXFR; berguna bila
#       daftar lokal dicurigai rusak dan ingin dibangun ulang dari nol).
#
# KONFIG /etc/cegatan/cegatan.conf:
#   [relay] (utama untuk alur relay)
#     slave_host       10.1.1.34 (jangan hardcode di script)
#     slave_user       root
#     slave_zone       trustpositifkominfo
#     slave_ssh_key    path key SSH ke slave (kosong = pakai key default ssh)
#     slave_ssh_port   22
#     slave_ssh_target target ssh lengkap, mis. "kominfo-slave" (alias di
#                      ~/.ssh/config; PENTING: slave OpenSSH 6.0p1 butuh
#                      HostKeyAlgorithms +ssh-rsa dkk — blok Host itu sudah
#                      ada di host relay, lihat NOTES.md; kosong = user@slave_host)
#     appliance_host   host/IP appliance (WAJIB diisi installer, tanpa default)
#     appliance_user   root
#     appliance_ssh_key path key SSH ke appliance (kosong = key default)
#     appliance_ssh_port port SSH appliance (default 22; WAJIB diisi bila
#                      sshd appliance hanya listen port non-standar —
#                      mode sync langsung dari appliance memakai self-SSH)
#     appliance_ssh_target target ssh lengkap (kosong = user@appliance_host)
#     known_hosts_file /etc/cegatan/known_hosts (WAJIB ada, berisi
#                      fingerprint host slave/appliance yang terverifikasi
#                      out-of-band; StrictHostKeyChecking=yes — JANGAN
#                      kembalikan ke accept-new; lihat H8)
#     appliance_domains_file /var/lib/cegatan/lists/kominfo-domains.txt
#                          (daftar efektif di appliance; staging = + ".new")
#     serial_state_file /var/lib/cegatan/kominfo-serial
#     status_file       /var/lib/cegatan/sync-status.json
#   [kominfo] (parameter parse + merge, jalan di host relay / dipicu di appliance)
#     zone_file      /var/lib/cegatan/kominfo.zone
#     domains_file   /var/lib/cegatan/lists/kominfo-domains.txt
#     merge_script   /opt/cegatan/scripts/merge-blacklist.sh
#                    (path merge DI APPLIANCE; merge yang membangun CDB)
#     drop_threshold_pct 20
#
# PERUBAHAN DARI VERSI SEBELUMNYA (dicatat untuk subagent lain):
#   - Script pindah dari appliance ke HOST RELAY (relay); mode axfr direct/ssh
#     lama DIHAPUS (direct tidak pernah bisa — host relay tidak ada di
#     allow-transfer; ssh lama mem-pipe stdout dig, sekarang ssh+scp file).
#   - Tambah cek serial SOA dulu (langkah 1) + flag --force / --check-only.
#   - Deploy tidak lagi mv lokal, melainkan scp + ssh ke appliance.
#   - Tambah status JSON /var/lib/cegatan/sync-status.json (format di bawah)
#     yang didorong juga ke appliance; tambah serial_state_file.
#   - Nama laporan run sync-runs/<nama>-<stempel>.json TIDAK berubah.
#   - MODEL SATU FILE (4 Des 2026): CDB TIDAK lagi dibangun di host relay dan
#     TIDAK lagi didorong sebagai CDB. Relay hanya mendorong daftar domain
#     (kominfo-domains.txt) lalu memicu merge-blacklist.sh DI APPLIANCE;
#     merge yang membangun SATU trustpositif.cdb efektif (Kominfo + custom).
#     Field cdb_sha256/cdb_bytes DIHAPUS dari status JSON relay — info CDB
#     kini dibaca dashboard dari merge-manifest.json, bukan dari status
#     relay (keputusan ini dicatat di sini supaya tidak dikira hilang).
#   - TIDAK ADA password di script ini; SSH memakai key.
#
# Kode keluar: 0 sukses / tidak-berubah, 1 gagal, 2 DITAHAN pagar jumlah.

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

NAME="sync-kominfo-axfr"
FORCE=false
CHECK_ONLY=false
FULL=false
while [ $# -gt 0 ]; do
    case "$1" in
        --force)      FORCE=true; shift ;;
        --check-only) CHECK_ONLY=true; shift ;;
        --full)       FULL=true; shift ;;
        *) echo "opsi tidak dikenal: $1 (pakai --force, --check-only, --full)" >&2; exit 1 ;;
    esac
done

common_init "$NAME"
acquire_lock "$NAME"

# --- state + default config (diinisialisasi AWAL supaya trap on_exit aman
# dipakai bahkan bila script mati sebelum baca config) ---
START_WIB="$(now_wib)"
ZONE="trustpositifkominfo"
SLAVE_HOST="10.1.1.34"
APPLIANCE_HOST=""
SERIAL_CURRENT=""
SERIAL_CHECKED_AT=""
SLAVE_REACHABLE=false
LAST_SYNC_AT=""
LAST_SYNC_STATUS=""
LAST_ERROR=""
RECORDS=""
STATUS_WRITTEN=false
TMPDIR_WORK=""
STATUS_FILE="$WORK_DIR/sync-status.json"
# Mode transfer yang dipakai run ini (ditulis ke status JSON + laporan):
#   "" = belum ada transfer (unchanged/gagal sebelum fetch),
#   "ixfr" = delta IXFR berhasil diterapkan,
#   "axfr" = AXFR penuh (sync pertama / --full / tanpa serial terakhir),
#   "axfr-fallback" = IXFR dicoba lalu jatuh ke AXFR penuh.
MODE=""
IXFR_OK=false
N_ADD=0
N_DELETE=0
# ZONE_NEW diisi jalur AXFR (file zone penuh); jalur IXFR tidak punya
# file zone penuh sehingga tetap kosong — pemakaian di bawah dijaga
# dengan [ -n "$ZONE_NEW" ] supaya `set -u` tidak mati.
ZONE_NEW=""

iso_wib() { TZ="$CEGATAN_TZ" date '+%Y-%m-%dT%H:%M:%S+07:00'; }

jstr_or_null() { if [ -z "$1" ]; then printf 'null'; else printf '"%s"' "$(json_escape "$1")"; fi; }
# (M25) Angka divalidasi ^[0-9]+$; bila tidak numerik (mis. "unknown")
# dicetak null supaya JSON status tetap valid.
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

# write_status_json <last_sync_status> — tulis status ke host relay + dorong ke appliance.
# Best-effort untuk dorongan ke appliance (jangan matikan proses bila gagal);
# penulisan lokal wajib berhasil bila dipanggil di luar trap kegagalan.
write_status_json() {
    local st="$1"
    local content
    content="$(cat <<EOF
{"source": "kominfo-slave", "zone": "$(json_escape "$ZONE")", "serial": $(jnum_or_null "$SERIAL_CURRENT"), "serial_checked_at": $(jstr_or_null "$SERIAL_CHECKED_AT"), "last_sync_at": $(jstr_or_null "$LAST_SYNC_AT"), "last_sync_status": "$(json_escape "$st")", "last_error": $(jstr_or_null "$LAST_ERROR"), "records": $(jnum_or_null "$RECORDS"), "slave_reachable": $(jbool "$SLAVE_REACHABLE"), "slave_host": "$(json_escape "$SLAVE_HOST")", "mode": $(jstr_or_null "$MODE"), "delta_add": $(jnum_or_null "$N_ADD"), "delta_delete": $(jnum_or_null "$N_DELETE")}
EOF
)"
    mkdir -p "$(dirname "$STATUS_FILE")"
    printf '%s\n' "$content" > "$STATUS_FILE" || { log "PERINGATAN: tidak bisa menulis status lokal: $STATUS_FILE"; return 1; }
    STATUS_WRITTEN=true
    log "status ditulis: $STATUS_FILE ($st)"
    if [ -n "$APPLIANCE_HOST" ]; then
        if timeout 300 ssh "${APPL_SSH_OPTS[@]}" "$APPLIANCE_TARGET" "mkdir -p /var/lib/cegatan" >/dev/null 2>&1 \
           && timeout 300 scp "${APPL_SCP_OPTS[@]}" "$STATUS_FILE" "$APPLIANCE_TARGET:/var/lib/cegatan/sync-status.json" >/dev/null 2>&1; then
            log "status didorong ke appliance: $APPLIANCE_TARGET:/var/lib/cegatan/sync-status.json"
        else
            log "PERINGATAN: status gagal didorong ke appliance (status lokal tetap tersimpan)"
        fi
    else
        log "PERINGATAN: [relay] appliance_host kosong — status tidak didorong ke appliance"
    fi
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
on_exit() {
    local rc=$?
    [ -n "$TMPDIR_WORK" ] && rm -rf "$TMPDIR_WORK" 2>/dev/null || true
    if [ "$CHECK_ONLY" = true ]; then
        return 0
    fi
    if [ "$STATUS_WRITTEN" = false ] && [ "$rc" -ne 0 ]; then
        [ -n "$LAST_ERROR" ] || LAST_ERROR="gagal tanpa pesan jelas (exit $rc)"
        write_status_json "failed" || true
    fi
}
trap on_exit EXIT

# Relay TIDAK membangun CDB di host relay (model SATU file): perintah `cdb`
# tidak dibutuhkan di sini sama sekali; --check-only dan run unchanged
# harus tetap jalan di mesin tanpa tinycdb.
need_cmd dig awk sort tr sha256sum ssh scp timeout

# --- baca config ---
SLAVE_HOST="$(cfg_get relay slave_host 10.1.1.34)"
SLAVE_USER="$(cfg_get relay slave_user root)"
ZONE="$(cfg_get relay slave_zone trustpositifkominfo)"
SLAVE_SSH_KEY="$(cfg_get relay slave_ssh_key "")"
SLAVE_SSH_PORT="$(cfg_get relay slave_ssh_port 22)"
SSH_TARGET="$(cfg_get relay slave_ssh_target "")"
[ -z "$SSH_TARGET" ] && SSH_TARGET="$SLAVE_USER@$SLAVE_HOST"
APPLIANCE_HOST="$(cfg_get relay appliance_host "")"
APPLIANCE_USER="$(cfg_get relay appliance_user root)"
APPLIANCE_SSH_KEY="$(cfg_get relay appliance_ssh_key "")"
APPLIANCE_SSH_PORT="$(cfg_get relay appliance_ssh_port 22)"
APPLIANCE_TARGET="$(cfg_get relay appliance_ssh_target "")"
[ -z "$APPLIANCE_TARGET" ] && APPLIANCE_TARGET="$APPLIANCE_USER@$APPLIANCE_HOST"
APPLIANCE_DOMAINS="$(cfg_get relay appliance_domains_file /var/lib/cegatan/lists/kominfo-domains.txt)"
APPLIANCE_STAGING="$APPLIANCE_DOMAINS.new"
SERIAL_STATE_FILE="$(cfg_get relay serial_state_file "$WORK_DIR/kominfo-serial")"
STATUS_FILE="$(cfg_get relay status_file "$WORK_DIR/sync-status.json")"
KNOWN_HOSTS="$(cfg_get relay known_hosts_file /etc/cegatan/known_hosts)"

ZONE_FILE="$(cfg_get kominfo zone_file "$WORK_DIR/kominfo.zone")"
DOMAINS_FILE="$(cfg_get kominfo domains_file "$WORK_DIR/lists/kominfo-domains.txt")"
MERGE_SCRIPT="$(cfg_get kominfo merge_script /opt/cegatan/scripts/merge-blacklist.sh)"
DROP_THR="$(cfg_get kominfo drop_threshold_pct 20)"

# --- Validasi nilai config yang masuk ke perintah SSH/remote (H8) ---
# Host/zone hanya boleh huruf/angka/titik/strip; user boleh tambah
# underscore. Tolak awalan '-' agar nilai tidak ditafsir sebagai opsi SSH.
# Target ssh lengkap ("user@host" atau alias ~/.ssh/config) divalidasi
# per komponennya. APPLIANCE_HOST boleh kosong di sini (gagal belakangan
# di langkah 4 bila memang kosong); yang terisi harus valid.
validate_host() {  # $1=nilai $2=label
    case "$1" in
        ''|-*|*[!A-Za-z0-9.-]*) die "[relay] $2 tidak sah (hanya huruf/angka/titik/strip, tanpa awalan '-'): $1" ;;
    esac
}
validate_user() {  # $1=nilai $2=label
    case "$1" in
        ''|-*|*[!A-Za-z0-9._-]*) die "[relay] $2 tidak sah (hanya huruf/angka/titik/strip/underscore, tanpa awalan '-'): $1" ;;
    esac
}
validate_ssh_target() {  # $1=target $2=label
    local t="$1"
    case "$t" in
        ''|-*) die "[relay] $2 tidak sah: $t" ;;
        *@*)
            validate_user "${t%%@*}" "$2 (bagian user)"
            validate_host "${t#*@}" "$2 (bagian host)"
            ;;
        *)
            case "$t" in *[!A-Za-z0-9._-]*) die "[relay] $2 tidak sah (alias ssh hanya huruf/angka/titik/strip/underscore): $t" ;; esac
            ;;
    esac
}
validate_host "$ZONE" "slave_zone"
validate_host "$SLAVE_HOST" "slave_host"
validate_user "$SLAVE_USER" "slave_user"
[ -n "$APPLIANCE_HOST" ] && validate_host "$APPLIANCE_HOST" "appliance_host"
validate_user "$APPLIANCE_USER" "appliance_user"
case "$SLAVE_SSH_PORT" in
    '') ;;
    *[!0-9]*|0) die "[relay] slave_ssh_port bukan angka port sah: $SLAVE_SSH_PORT" ;;
    *) [ "$SLAVE_SSH_PORT" -gt 65535 ] && die "[relay] slave_ssh_port di luar rentang 1-65535: $SLAVE_SSH_PORT" ;;
esac
case "$APPLIANCE_SSH_PORT" in
    '') ;;
    *[!0-9]*|0) die "[relay] appliance_ssh_port bukan angka port sah: $APPLIANCE_SSH_PORT" ;;
    *) [ "$APPLIANCE_SSH_PORT" -gt 65535 ] && die "[relay] appliance_ssh_port di luar rentang 1-65535: $APPLIANCE_SSH_PORT" ;;
esac
validate_ssh_target "$SSH_TARGET" "slave_ssh_target"
# Target appliance "user@" (host kosong) dilewati di sini — langkah 4
# yang gagal dengan pesan "[relay] appliance_host kosong".
case "$APPLIANCE_TARGET" in *@) ;; *) validate_ssh_target "$APPLIANCE_TARGET" "appliance_ssh_target" ;; esac

# (H8) StrictHostKeyChecking=yes + known_hosts berisi fingerprint yang
# diverifikasi out-of-band (diisi installer/subagent config — JANGAN
# kembalikan ke accept-new). File wajib ada: gagal tertutup dengan pesan
# jelas bila belum diisi, supaya MITM koneksi pertama tidak mungkin.
[ -f "$KNOWN_HOSTS" ] || die "[relay] known_hosts tidak ada: $KNOWN_HOSTS — isi dulu dengan fingerprint host slave/appliance yang terverifikasi (mis. ssh-keyscan + cocokkan dengan operator), atau arahkan [relay] known_hosts_file ke berkas known_hosts yang sudah terverifikasi"
# (6 Des 2026) ServerAliveInterval: transfer zone 1,7 GB via scp butuh
# ~11 menit; tanpa keepalive, koneksi panjang rawan diputus NAT/firewall
# di tengah jalan ("Broken pipe", dibuktikan 6 Des 07:41). Keepalive
# tiap 30 detik menjaga koneksi tetap hidup selama transfer.
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=30 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS" -o PubkeyAcceptedKeyTypes=+ssh-rsa -o ServerAliveInterval=30 -o ServerAliveCountMax=10)
[ -n "$SLAVE_SSH_KEY" ] && SSH_OPTS+=(-i "$SLAVE_SSH_KEY")
[ -n "$SLAVE_SSH_PORT" ] && SSH_OPTS+=(-p "$SLAVE_SSH_PORT")
SCP_OPTS=(-O -o BatchMode=yes -o ConnectTimeout=30 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS" -o PubkeyAcceptedKeyTypes=+ssh-rsa -o ServerAliveInterval=30 -o ServerAliveCountMax=10)
[ -n "$SLAVE_SSH_KEY" ] && SCP_OPTS+=(-i "$SLAVE_SSH_KEY")
[ -n "$SLAVE_SSH_PORT" ] && SCP_OPTS+=(-P "$SLAVE_SSH_PORT")
# (5 Des 2026) BUG DIPERBAIKI: appliance_ssh_port TIDAK PERNAH dibaca
# sebelumnya — APPL_*_OPTS selalu tanpa -p/-P sehingga self-SSH ke
# appliance gagal bila sshd appliance bukan di port 22 (mesin baru
# hanya listen port non-standar). Kini dibaca dari [relay]
# appliance_ssh_port.
APPL_SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=30 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS")
[ -n "$APPLIANCE_SSH_KEY" ] && APPL_SSH_OPTS+=(-i "$APPLIANCE_SSH_KEY")
[ -n "$APPLIANCE_SSH_PORT" ] && APPL_SSH_OPTS+=(-p "$APPLIANCE_SSH_PORT")
APPL_SCP_OPTS=(-O -o BatchMode=yes -o ConnectTimeout=30 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS")
[ -n "$APPLIANCE_SSH_KEY" ] && APPL_SCP_OPTS+=(-i "$APPLIANCE_SSH_KEY")
[ -n "$APPLIANCE_SSH_PORT" ] && APPL_SCP_OPTS+=(-P "$APPLIANCE_SSH_PORT")

TMPDIR_WORK="$(mktemp -d "$WORK_DIR/.axfr-tmp.XXXXXX")"
# (cleanup TMPDIR_WORK dilakukan on_exit di bawah — satu trap EXIT saja,
# supaya trap kedua tidak menimpa trap pertama.)

# Format status JSON (PERSIS — dipakai dashboard, jangan ubah nama field):
# {"source":"kominfo-slave","zone":"trustpositifkominfo","serial":26120400,
#  "serial_checked_at":"2026-12-04T14:30:00+07:00",
#  "last_sync_at":"2026-12-04T07:11:00+07:00",
#  "last_sync_status":"ok|failed|unchanged","last_error":null,
#  "records":10341573,
#  "slave_reachable":true,"slave_host":"10.1.1.34"}
# CATATAN MODEL SATU FILE: field cdb_sha256/cdb_bytes SENGAJA DIHAPUS
# (bukan hilang) — relay tidak lagi membangun CDB, jadi tidak punya angka
# itu; info CDB (sha256, ukuran, jumlah per sumber) dibaca dashboard dari
# merge-manifest.json yang ditulis merge-blacklist.sh di appliance.

# Muat nilai terakhir dari status sebelumnya (untuk dipertahankan saat
# unchanged/failed, supaya dashboard tidak kehilangan angka sync terakhir).
LAST_SYNC_AT="$(prev_status_field last_sync_at)"
RECORDS="$(prev_status_field records)"

# ixfr_attempt — coba sync incremental via IXFR dari SERIAL_LAST.
# Prasyarat: SERIAL_LAST tidak kosong, FULL=false, TMPDIR_WORK ada,
#   DOMAINS_FILE (daftar lokal efektif) ada dan tidak kosong.
# Alur:
#   1. dig IXFR=<SERIAL_LAST> di slave -> file remote, tunggu trailer,
#      scp ke relay.
#   2. Parse dengan scripts/ixfr-parse.awk -> del/add + state.
#   3. Validasi: STATUS harus ixfr; S_OLD harus == SERIAL_LAST;
#      S_OPEN harus numerik (jadi SERIAL_CURRENT baru).
#   4. STATUS=empty (serial sama, 0 perubahan) -> kembali 2
#      (pemanggil laporkan unchanged).
#      STATUS=axfr/malformed -> kembali 1 (fallback AXFR).
#   5. Pagar delta: delete >50% daftar lama ATAU add >100% daftar lama
#      -> delta tidak masuk akal, kembali 1 (fallback AXFR).
#   6. Delta kosong (0 add + 0 delete) tapi serial berubah -> kembali 1.
#   7. Backup daftar lokal, terapkan delta (comm + sort -m + uniq)
#      -> DOMAINS_NEW; isi statistik; set IXFR_OK=true, MODE=ixfr.
# Kode kembali: 0 = IXFR sukses (DOMAINS_NEW siap),
#   1 = fallback ke AXFR, 2 = unchanged (delta kosong, serial sama).
# TIDAK memanggil fail/die — semua kegagalan via kode kembali, dan
# TIDAK mengubah DOMAINS_FILE (daftar efektif); hanya menulis DOMAINS_NEW.
ixfr_attempt() {
    local ixfr_remote ixfr_file ixfr_del ixfr_add ixfr_state
    local st s_open s_old trailer_ok
    local n_del_ok n_add_ok n_del_raw n_add_raw
    local n_del_ip n_del_wild n_del_bad n_add_ip n_add_wild n_add_bad
    local n_lama _try
    local awk_script

    awk_script="$SCRIPT_DIR/ixfr-parse.awk"
    [ -f "$awk_script" ] || { log "IXFR: parser tidak ada ($awk_script) — fallback AXFR"; return 1; }
    command -v awk >/dev/null 2>&1 || { log "IXFR: awk tidak ada — fallback AXFR"; return 1; }
    [ -s "$DOMAINS_FILE" ] || { log "IXFR: daftar lokal kosong/tidak ada ($DOMAINS_FILE) — fallback AXFR"; return 1; }

    ixfr_remote="/tmp/kominfo-ixfr-${SERIAL_LAST}.zone"
    ixfr_file="$TMPDIR_WORK/ixfr.zone"
    ixfr_del="$TMPDIR_WORK/ixfr.del"
    ixfr_add="$TMPDIR_WORK/ixfr.add"
    ixfr_state="$TMPDIR_WORK/ixfr.state"
    : > "$ixfr_del"; : > "$ixfr_add"; : > "$ixfr_state"

    log "IXFR: dig IXFR=$SERIAL_LAST di slave $SSH_TARGET"
    if ! timeout 600 ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "dig +tcp +time=60 +tries=1 IXFR=$SERIAL_LAST $ZONE @127.0.0.1 > $ixfr_remote" 2>"$TMPDIR_WORK/ssh-ixfr.err"; then
        log "IXFR: ssh dig gagal: $(head -c 300 "$TMPDIR_WORK/ssh-ixfr.err" | tr '\n' ' ') — fallback AXFR"
        return 1
    fi
    # Tunggu trailer. File IXFR kecil (delta) sehingga dig selesai cepat;
    # poll singkat (maks ~60 dtk) sudah cukup — tidak seperti AXFR 1,7 GB
    # yang butuh poll 20 menit. Bila dig sudah berhenti tapi trailer belum
    # ada -> IXFR gagal, fallback AXFR.
    trailer_ok=false
    for _try in $(seq 1 12); do
        if timeout 60 ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "grep -q 'XFR size:' $ixfr_remote" 2>/dev/null; then
            trailer_ok=true; break
        fi
        if ! timeout 60 ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "pgrep -x dig >/dev/null" 2>/dev/null; then
            log "IXFR: dig di slave berhenti tapi trailer tidak ada — fallback AXFR"
            return 1
        fi
        sleep 5
    done
    [ "$trailer_ok" = true ] || { log "IXFR: trailer tidak ditemukan setelah 60 dtk — fallback AXFR"; return 1; }
    if ! timeout 600 scp "${SCP_OPTS[@]}" "$SSH_TARGET:$ixfr_remote" "$ixfr_file" 2>"$TMPDIR_WORK/scp-ixfr.err"; then
        log "IXFR: scp gagal: $(head -c 300 "$TMPDIR_WORK/scp-ixfr.err" | tr '\n' ' ') — fallback AXFR"
        return 1
    fi
    timeout 300 ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "rm -f $ixfr_remote" >/dev/null 2>&1 || true
    [ -s "$ixfr_file" ] || { log "IXFR: file hasil kosong — fallback AXFR"; return 1; }
    log "IXFR: file terunduh $(file_bytes "$ixfr_file") byte"

    # --- Parse IXFR (state machine + ekstraksi domain, lihat ixfr-parse.awk) ---
    if ! awk -v zone="$ZONE" -v del_out="$ixfr_del" -v add_out="$ixfr_add" \
        -v state_out="$ixfr_state" -f "$awk_script" "$ixfr_file"; then
        log "IXFR: parser awk gagal — fallback AXFR"
        return 1
    fi
    st="$(state_get "$ixfr_state" STATUS)"
    s_open="$(state_get "$ixfr_state" S_OPEN)"
    s_old="$(state_get "$ixfr_state" S_OLD)"
    n_del_ok="$(state_get_num "$ixfr_state" N_DEL_OK 0)"
    n_add_ok="$(state_get_num "$ixfr_state" N_ADD_OK 0)"
    n_del_raw="$(state_get_num "$ixfr_state" N_DEL_RAW 0)"
    n_add_raw="$(state_get_num "$ixfr_state" N_ADD_RAW 0)"
    n_del_ip="$(state_get_num "$ixfr_state" N_DEL_IP 0)"
    n_del_wild="$(state_get_num "$ixfr_state" N_DEL_WILD 0)"
    n_del_bad="$(state_get_num "$ixfr_state" N_DEL_BAD 0)"
    n_add_ip="$(state_get_num "$ixfr_state" N_ADD_IP 0)"
    n_add_wild="$(state_get_num "$ixfr_state" N_ADD_WILD 0)"
    n_add_bad="$(state_get_num "$ixfr_state" N_ADD_BAD 0)"
    log "IXFR: status=$st S_OPEN=$s_open S_OLD=$s_old add_ok=$n_add_ok del_ok=$n_del_ok"

    case "$st" in
        empty)
            log "IXFR: delta kosong (serial sama) — unchanged"
            return 2
            ;;
        axfr)
            log "IXFR: slave membalas AXFR penuh (journal habis?) — fallback AXFR"
            return 1
            ;;
        malformed)
            log "IXFR: respons tidak bisa diparse — fallback AXFR"
            return 1
            ;;
        ixfr) ;;
        *)
            log "IXFR: status parser tidak dikenal ($st) — fallback AXFR"
            return 1
            ;;
    esac
    # Rantai serial: delta harus mulai dari serial yang diminta.
    if [ "$s_old" != "$SERIAL_LAST" ]; then
        log "IXFR: S_OLD ($s_old) != serial yang diminta ($SERIAL_LAST) — fallback AXFR"
        return 1
    fi
    if ! [[ "$s_open" =~ ^[0-9]+$ ]]; then
        log "IXFR: S_OPEN tidak numerik ($s_open) — fallback AXFR"
        return 1
    fi
    # Delta kosong tapi serial berubah: jangan percaya, fallback AXFR.
    if [ "$n_add_ok" -eq 0 ] && [ "$n_del_ok" -eq 0 ]; then
        log "IXFR: delta kosong tapi serial berubah ($SERIAL_LAST -> $s_open) — fallback AXFR"
        return 1
    fi

    # --- Pagar delta (sebelum diterapkan) ---
    n_lama="$(wc -l < "$DOMAINS_FILE")"
    if [ $(( n_del_ok * 2 )) -gt "$n_lama" ] || [ "$n_add_ok" -gt "$n_lama" ]; then
        log "IXFR: delta tidak masuk akal (add=$n_add_ok delete=$n_del_ok vs lama=$n_lama) — fallback AXFR"
        return 1
    fi

    # --- Backup daftar lokal, terapkan delta ---
    cp -a "$DOMAINS_FILE" "$DOMAINS_FILE.bak-$(stamp_wib)" 2>/dev/null || true
    prune_backups "$DOMAINS_FILE.bak-" 2
    DOMAINS_NEW="$TMPDIR_WORK/domains.new"
    sort -u "$ixfr_del" -o "$TMPDIR_WORK/ixfr.del.sorted"
    sort -u "$ixfr_add" -o "$TMPDIR_WORK/ixfr.add.sorted"
    # comm butuh input terurut; daftar lokal ditulis terurut (sort -u),
    # tapi verifikasi dulu — bila tidak terurut, sort ulang.
    if sort -c "$DOMAINS_FILE" 2>/dev/null; then
        cp "$DOMAINS_FILE" "$TMPDIR_WORK/kominfo.sorted"
    else
        log "IXFR: daftar lokal tidak terurut — sort dulu"
        sort -u "$DOMAINS_FILE" -o "$TMPDIR_WORK/kominfo.sorted"
    fi
    comm -23 "$TMPDIR_WORK/kominfo.sorted" "$TMPDIR_WORK/ixfr.del.sorted" > "$TMPDIR_WORK/no_del.txt"
    sort -m "$TMPDIR_WORK/no_del.txt" "$TMPDIR_WORK/ixfr.add.sorted" | uniq > "$DOMAINS_NEW"
    [ -s "$DOMAINS_NEW" ] || { log "IXFR: hasil apply-delta kosong — fallback AXFR"; return 1; }

    # --- Statistik untuk pagar/laporan (nama sama seperti jalur AXFR) ---
    N_ADD="$n_add_ok"
    N_DELETE="$n_del_ok"
    N_TERIMA="$(wc -l < "$DOMAINS_NEW")"
    N_BARU="$N_TERIMA"
    N_MASUK=$(( n_del_raw + n_add_raw ))
    N_TOLAK_IP=$(( n_del_ip + n_add_ip ))
    N_TOLAK_WILDCARD=$(( n_del_wild + n_add_wild ))
    N_TOLAK_RUSAK=$(( n_del_bad + n_add_bad ))
    SHA_DOMAINS="$(sha256_file "$DOMAINS_NEW")"
    if [ "$s_open" != "$SERIAL_CURRENT" ]; then
        log "IXFR: serial IXFR ($s_open) != serial hasil cek ($SERIAL_CURRENT) — pakai serial IXFR"
        SERIAL_CURRENT="$s_open"
    fi
    MODE="ixfr"
    IXFR_OK=true
    log "IXFR: delta diterapkan (add=$N_ADD delete=$N_DELETE, total baru=$N_TERIMA)"
    return 0
}

# --- 1. Cek serial SOA di slave ---
# Query DNS langsung (tanpa allow-transfer); fallback via SSH ke slave.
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
    log "query SOA langsung ke $SLAVE_HOST gagal — fallback via SSH ke slave"
    out="$(timeout 120 ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "dig +short @127.0.0.1 $ZONE SOA" 2>/dev/null || true)"
    serial="$(printf '%s\n' "$out" | awk '{print $3; exit}')"
    if [ -n "$serial" ] && [ "$serial" -eq "$serial" ] 2>/dev/null; then
        SERIAL_CURRENT="$serial"
        SLAVE_REACHABLE=true
        log "serial SOA (via SSH): $SERIAL_CURRENT"
        return 0
    fi
    SLAVE_REACHABLE=false
    return 1
}

SERIAL_CHECKED_AT="$(iso_wib)"
if ! check_serial; then
    LAST_ERROR="slave $SLAVE_HOST tidak terjangkau: query SOA langsung dan via SSH sama-sama gagal"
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
        log "--check-only: serial BERUBAH (atau --force) — sync AKAN jalan"
    else
        log "--check-only: serial SAMA ($SERIAL_CURRENT) — sync TIDAK akan jalan"
    fi
    exit "$EXIT_OK"
fi

# --- Serial sama dan bukan --force: tidak ada yang di-sync ---
if [ "$FORCE" = false ] && [ -n "$SERIAL_LAST" ] && [ "$SERIAL_CURRENT" = "$SERIAL_LAST" ]; then
    LAST_ERROR=""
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

# --- 2. Ambil data: coba IXFR dulu, fallback AXFR penuh ---
# Journal slave hanya menyimpan ~1 perubahan terakhir (terbukti 7 Des
# 2026: IXFR 1 serial ke belakang jalan, 2 serial ke belakang jatuh ke
# AXFR). Karena zone hanya berubah ~1-3x sehari, IXFR dari SERIAL_LAST
# biasanya berhasil; bila gagal/serial terlalu tua, jatuh ke AXFR penuh
# (tidak ada ruginya — jalur AXFR yang sama seperti sebelumnya).
IXFR_OK=false
IXFR_RC=0
if [ -n "$SERIAL_LAST" ] && [ "$FULL" = false ]; then
    log "coba IXFR dari serial $SERIAL_LAST"
    ixfr_attempt || IXFR_RC=$?
    if [ "$IXFR_RC" -eq 2 ]; then
        # Delta kosong + serial sama (terjadi dengan --force): unchanged.
        LAST_ERROR=""
        write_status_json "unchanged" || true
        write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "unchanged")
$(json_kv_num "serial" "$SERIAL_CURRENT")
$(json_kv_str "slave_host" "$SLAVE_HOST")
$(json_kv_bool "slave_reachable" "$SLAVE_REACHABLE")
$(json_kv_str "alasan" "IXFR delta kosong, serial sama")
$(json_kv_num "records" "$RECORDS")
$(json_kv_str "mode" "$MODE")
  "exit_code": 0
EOF
)"
        log "== $NAME selesai: unchanged (IXFR delta kosong, serial $SERIAL_CURRENT) =="
        exit "$EXIT_OK"
    fi
    # IXFR_RC 0 = sukses (IXFR_OK=true, MODE=ixfr); 1 = fallback AXFR.
fi
if [ "$IXFR_OK" = false ]; then
    if [ -n "$SERIAL_LAST" ] && [ "$FULL" = false ]; then
        MODE="axfr-fallback"
    else
        MODE="axfr"
    fi

# --- 2a. AXFR lewat SSH: dig di slave, bawa file zone ke host relay (scp) ---
# (Blok di bawah ini TIDAK di-indent ulang — sengaja, supaya diff minimal
# dan logika AXFR yang sudah terverifikasi tidak berubah satu baris pun.)
ZONE_NEW="$TMPDIR_WORK/zone.new"
DOMAINS_NEW="$TMPDIR_WORK/domains.new"
REJECTED_SAMPLE="$TMPDIR_WORK/rejected.sample"

REMOTE_ZONE="/tmp/kominfo-axfr-${SERIAL_CURRENT}.zone"
log "AXFR via SSH: dig di slave $SSH_TARGET -> $REMOTE_ZONE, lalu scp ke host relay"
# (M24) Timeout keseluruhan 1800 detik untuk AXFR + SCP + merge remote —
# tanpa ini transfer 1,7 GB yang menggantung menahan lock flock dan
# timer berikutnya mati "lock aktif" sampai dibunuh manual. dig AXFR
# dibatasi +time=60 +tries=1.
if ! timeout 1800 ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "dig +tcp axfr +time=60 +tries=1 @127.0.0.1 $ZONE > $REMOTE_ZONE" 2>"$TMPDIR_WORK/ssh-axfr.err"; then
    log "ssh dig axfr gagal: $(head -c 500 "$TMPDIR_WORK/ssh-axfr.err")"
    fail "AXFR gagal: dig +tcp axfr di slave $SLAVE_HOST gagal dijalankan"
fi
# (5 Des 2026) TUNGGU file zone SELESAI ditulis di slave SEBELUM scp.
# Terbukti di sync pertama mesin baru: SSH untuk dig kembali SEBELUM
# dig selesai menulis (dig tetap jalan di slave ~7 menit untuk 1,7 GB),
# sehingga scp mengunduh file yang masih tumbuh lalu gagal "Broken pipe".
# File zone lengkap SELALU diakhiri trailer ";; XFR size: N records"
# oleh dig — poll trailer ini di slave (tiap 15 dtk, maks 20 mnt).
# Bila dig sudah tidak jalan tapi trailer belum ada -> AXFR gagal,
# gagal cepat tanpa menunggu 20 menit.
log "menunggu file zone selesai ditulis di slave (cek trailer XFR size)"
TRAILER_OK=false
for _try in $(seq 1 80); do
    if timeout 60 ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "grep -q 'XFR size:' $REMOTE_ZONE" 2>/dev/null; then
        TRAILER_OK=true
        log "file zone lengkap di slave (trailer XFR size ditemukan)"
        break
    fi
    if ! timeout 60 ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "pgrep -x dig >/dev/null" 2>/dev/null; then
        fail "dig AXFR di slave sudah berhenti tapi file zone tidak lengkap (trailer XFR size tidak ada) — AXFR gagal di slave, cek $REMOTE_ZONE"
    fi
    [ "$_try" -eq 80 ] && fail "file zone di slave tidak lengkap setelah 20 menit menunggu (trailer XFR size tidak ditemukan)"
    sleep 15
done
[ "$TRAILER_OK" = true ] || fail "file zone di slave tidak lengkap (trailer XFR size tidak ditemukan)"
if ! timeout 1800 scp "${SCP_OPTS[@]}" "$SSH_TARGET:$REMOTE_ZONE" "$ZONE_NEW" 2>"$TMPDIR_WORK/scp.err"; then
    log "scp zone gagal: $(head -c 500 "$TMPDIR_WORK/scp.err")"
    fail "AXFR gagal: scp file zone dari slave $SLAVE_HOST gagal"
fi
timeout 300 ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "rm -f $REMOTE_ZONE" >/dev/null 2>&1 || true

if [ ! -s "$ZONE_NEW" ] || ! grep -q "SOA" "$ZONE_NEW"; then
    fail "file zone hasil AXFR kosong atau tidak berisi SOA"
fi
# Sanity: serial di dalam file zone harus sama dengan serial hasil cek.
ZONE_SERIAL="$(awk -v z="$ZONE." '$1==z && $4=="SOA" {print $7; exit}' "$ZONE_NEW")"
# (M25) Serial HARUS numerik — jangan lanjut dengan "unknown": itu
# merusak JSON status dan membuat perbandingan serial selalu "berubah".
if ! [[ "$ZONE_SERIAL" =~ ^[0-9]+$ ]]; then
    fail "serial zone tidak numerik/tidak ditemukan di file zone hasil AXFR (dapat: '${ZONE_SERIAL:-<kosong>}') — zone mungkin korup atau format berubah; sync dibatalkan"
fi
if [ "$ZONE_SERIAL" != "$SERIAL_CURRENT" ]; then
    log "PERINGATAN: serial di file zone ($ZONE_SERIAL) != serial hasil cek ($SERIAL_CURRENT) — lanjut dengan serial file zone"
    SERIAL_CURRENT="$ZONE_SERIAL"
fi
log "zone terunduh: $(file_bytes "$ZONE_NEW") byte, serial $SERIAL_CURRENT"

# --- 3. Parse AXFR -> daftar domain bersih (prosedur terverifikasi) ---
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
# label >63, dan total >253 kini DITOLAK + dicatat (dulu lolos grep).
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

fi
# (Akhir jalur AXFR penuh — bila IXFR sukses, blok di atas dilewati dan
# DOMAINS_NEW + statistik sudah diisi ixfr_attempt.)

# --- Pagar jumlah domain vs sync terakhir ---
# Baseline: jumlah records sync terakhir (dari status JSON). Tanpa
# baseline, guard dilewati. (CDB TIDAK lagi dibangun di host relay, jadi
# tidak ada baseline CDB; pagar CDB-nya ada di merge-blacklist.sh
# di appliance, terhadap CDB lama yang sedang aktif.)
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
# (dihitung penuh dengan comm, bukan sampel — sampel sistematis tiap
# baris ke-N terbukti rapuh: sisipan di awal berkas menggeser semua
# posisi sampel sehingga overlap sampel 0% walau isi 99,9% sama).
# Overlap <50% berarti isi zone berubah drastis (mis. feed diganti) —
# tahan. Bila daftar lama belum ada (sync pertama), Jaccard dilewati.
FLOOR_REASON=""
if ! guard_floor "$N_BARU" 1000000; then
    FLOOR_REASON="jumlah domain baru $N_BARU < lantai absolut 1000000 — hasil parse kemungkinan rusak, daftar TIDAK didorong ke appliance"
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
                FLOOR_REASON="kemiripan isi dengan daftar lama hanya ${JACCARD_PCT}% (< 50%) — isi zone berubah drastis, daftar TIDAK didorong ke appliance"
            fi
        fi
    fi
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
        HELD_REASON="penurunan ${DROP_PCT}% (lama $N_LAMA -> baru $N_BARU) melebihi ambang ${DROP_THR}% — daftar TIDAK didorong ke appliance, butuh persetujuan operator"
    fi
    log "DITAHAN: $HELD_REASON"
    LAST_ERROR="$HELD_REASON"
    # ZONE_NEW hanya ada di jalur AXFR (jalur IXFR tidak punya file zone
    # penuh — kominfo.zone terakhir tetap dari sync AXFR sebelumnya).
    if [ -n "$ZONE_NEW" ] && [ -s "$ZONE_NEW" ]; then
        cp "$ZONE_NEW" "$ZONE_FILE.held-$(stamp_wib)" 2>/dev/null || true
    fi
    cp "$DOMAINS_NEW" "$DOMAINS_FILE.held-$(stamp_wib)" 2>/dev/null || true
    # (M19) Rotasi hold: simpan maksimal 2 hold terakhir (zone 1,7 GB
    # per hold — tanpa rotasi disk penuh dalam hitungan hari).
    prune_backups "$ZONE_FILE.held-" 2
    prune_backups "$DOMAINS_FILE.held-" 2
    write_status_json "failed" || true
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "ditahan")
$(json_kv_str "alasan" "$HELD_REASON")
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

# --- 4. Dorong daftar domain ke appliance + picu merge DI APPLIANCE ---
# (Model SATU file: relay TIDAK membangun/mendorong CDB. Merge di
# appliance yang membangun SATU trustpositif.cdb efektif dari daftar ini +
# sumber custom aktif. Bila merge gagal/ditahan, CDB lama tetap dipakai.)
if [ -z "$APPLIANCE_HOST" ]; then
    fail "[relay] appliance_host kosong — isi di /etc/cegatan/cegatan.conf (installer)"
fi
log "dorong daftar domain ke appliance $APPLIANCE_TARGET (staging $APPLIANCE_STAGING)"
if ! timeout 1800 scp "${APPL_SCP_OPTS[@]}" "$DOMAINS_NEW" "$APPLIANCE_TARGET:$APPLIANCE_STAGING" 2>"$TMPDIR_WORK/scp-appl.err"; then
    log "scp ke appliance gagal: $(head -c 500 "$TMPDIR_WORK/scp-appl.err")"
    fail "dorong daftar gagal: scp ke appliance $APPLIANCE_HOST gagal (CDB aktif di appliance TIDAK disentuh)"
fi
# Di appliance: verifikasi sha256 staging == sha256 host relay, tukar staging
# jadi daftar efektif, lalu jalankan merge (yang membangun + memvalidasi
# + menukar CDB secara atomik). Keluaran merge disimpan untuk laporan.
# (M15) Perintah remote dibangun dengan printf %q per variabel — nilai
# config berisi spasi/metachar tidak bisa lagi dieksekusi sebagai kode
# di shell remote.
Q_DOMAINS="$(printf '%q' "$APPLIANCE_DOMAINS")"
Q_STAGING="$(printf '%q' "$APPLIANCE_STAGING")"
Q_MERGE="$(printf '%q' "$MERGE_SCRIPT")"
Q_SHA="$(printf '%q' "$SHA_DOMAINS")"
REMOTE_CMD="set -e; mkdir -p \"\$(dirname $Q_DOMAINS)\"; test \"\$(sha256sum $Q_STAGING | awk '{print \$1}')\" = $Q_SHA; mv $Q_STAGING $Q_DOMAINS; $Q_MERGE"
log "picu merge di appliance: $APPLIANCE_TARGET $MERGE_SCRIPT"
if ! timeout 1800 ssh "${APPL_SSH_OPTS[@]}" "$APPLIANCE_TARGET" "$REMOTE_CMD" >"$TMPDIR_WORK/merge-appl.log" 2>"$TMPDIR_WORK/ssh-appl.err"; then
    log "merge di appliance GAGAL (rc=$?): $(tail -5 "$TMPDIR_WORK/merge-appl.log" 2>/dev/null | tr '\n' ' ')$(head -c 300 "$TMPDIR_WORK/ssh-appl.err" | tr '\n' ' ')"
    cat "$TMPDIR_WORK/merge-appl.log" 2>/dev/null | while IFS= read -r line; do log "  merge: $line"; done
    fail "merge-blacklist.sh di appliance $APPLIANCE_HOST gagal — CDB lama tetap dipakai (daftar domain baru sudah tersimpan di $APPLIANCE_DOMAINS)"
fi
cat "$TMPDIR_WORK/merge-appl.log" | while IFS= read -r line; do log "  merge: $line"; done
MERGE_HASIL="sukses"
log "merge di appliance selesai — CDB efektif baru sudah aktif (dnsdist reload otomatis max 300 detik)"

# --- 5. Simpan artefak + status ok ---
# (H11) Tulis ke temp di direktori yang sama lalu atomic_swap — daftar
# tidak pernah setengah tertulis. Serial state ditulis HANYA setelah
# kedua swap sukses (bila swap gagal, serial lama tetap sehingga run
# berikutnya mengulang sync, bukan mengira sudah sinkron).
mkdir -p "$(dirname "$ZONE_FILE")" "$(dirname "$DOMAINS_FILE")" "$(dirname "$SERIAL_STATE_FILE")"
# ZONE_NEW hanya ada di jalur AXFR; jalur IXFR tidak menimpa kominfo.zone
# (file zone penuh terakhir tetap dari sync AXFR sebelumnya).
if [ -n "$ZONE_NEW" ] && [ -s "$ZONE_NEW" ]; then
    cp "$ZONE_NEW" "$ZONE_FILE.tmp.$$"
    atomic_swap "$ZONE_FILE.tmp.$$" "$ZONE_FILE"
fi
cp "$DOMAINS_NEW" "$DOMAINS_FILE.tmp.$$"
atomic_swap "$DOMAINS_FILE.tmp.$$" "$DOMAINS_FILE"
log "daftar domain efektif diperbarui secara atomik: $DOMAINS_FILE ($N_TERIMA domain)"
printf '%s\n' "$SERIAL_CURRENT" > "$SERIAL_STATE_FILE.tmp.$$"
atomic_swap "$SERIAL_STATE_FILE.tmp.$$" "$SERIAL_STATE_FILE"
LAST_SYNC_AT="$(iso_wib)"
LAST_ERROR=""
RECORDS="$N_TERIMA"
write_status_json "ok" || log "PERINGATAN: status lokal gagal ditulis (sync sendiri sukses)"

write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "sukses")
$(json_kv_num "serial" "$SERIAL_CURRENT")
$(json_kv_str "slave_host" "$SLAVE_HOST")
$(json_kv_bool "slave_reachable" "$SLAVE_REACHABLE")
$(json_kv_str "appliance_host" "$APPLIANCE_HOST")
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
$(json_kv_str "status_file" "$STATUS_FILE")
$(json_kv_str "merge_appliance" "$MERGE_HASIL")
$(json_kv_str "mode" "$MODE")
$(json_kv_num "delta_add" "$N_ADD")
$(json_kv_num "delta_delete" "$N_DELETE")
  "exit_code": 0
EOF
)"
log "== $NAME selesai: sukses ($N_TERIMA domain, serial $SERIAL_CURRENT, daftar didorong + merge di $APPLIANCE_HOST) =="
exit "$EXIT_OK"
