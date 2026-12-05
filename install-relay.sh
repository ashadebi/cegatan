#!/usr/bin/env bash
# install-relay.sh -- installer relay host untuk sync otomatis slave Kominfo
#
# *** JALANKAN DI HOST RELAY (bukan di appliance). ***
#
# Peran relay: host relay adalah satu-satunya mesin yang punya akses SSH ke
# slave Kominfo (10.1.1.34). Appliance/VM TIDAK ada di allow-transfer
# zone slave, jadi AXFR langsung dari appliance DITOLAK. Relay bekerja:
#   timer tiap 30 menit -> cek serial SOA zone trustpositifkominfo di slave
#   -> bila serial berubah (atau --force), SSH ke slave, AXFR DI slave,
#      tarik file zona ke host relay, parse jadi daftar domain
#   -> dorong daftar ke appliance + picu merge-blacklist.sh DI appliance
#      (SATU trustpositif.cdb efektif; dnsdist reload otomatis tiap 300 detik)
#   -> tulis status JSON (lokal + didorong ke appliance).
#
# Script relay (sync-kominfo-axfr.sh) dibuat subagent sync; installer ini
# HANYA memasang + mengkonfigurasi + memverifikasinya. Bila script itu
# belum ada di repo, installer GAGAL (relay tidak bisa dipasang).
#
# CARA PAKAI (sebagai root, di host relay, dari root repo cegatan-appliance):
#   ./install-relay.sh
#
# IDEMPOTEN: aman dijalankan ulang. Config ditulis ulang dari jawaban
# (backup dulu bila ada); secret tidak dibuat; timer di-enable ulang.
#
# OVERRIDE NON-INTERAKTIF (env):
#   CEGATAN_SLAVE_HOST, CEGATAN_SLAVE_USER, CEGATAN_SLAVE_SSH_KEY,
#   CEGATAN_SLAVE_ZONE, CEGATAN_APPLIANCE_HOST, CEGATAN_APPLIANCE_USER,
#   CEGATAN_APPLIANCE_SSH_PORT, CEGATAN_APPLIANCE_SSH_KEY
#
# KELUAR: 0 sukses; bukan 0 = gagal, pesan error dicetak sebelum keluar.

set -euo pipefail

# ---------------------------------------------------------------- konstanta
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TSTAMP="$(date +%Y%m%d-%H%M%S)"
CEGATAN_CONF="/etc/cegatan/cegatan.conf"
RELAY_SYNC_SCRIPT="sync-kominfo-axfr.sh"
SLAVE_HOST_DEFAULT="10.1.1.34"
SLAVE_ZONE_DEFAULT="trustpositifkominfo"
LISTS_DIR="/var/lib/cegatan/lists"
STATUS_FILE="/var/lib/cegatan/sync-status.json"
SERIAL_FILE="/var/lib/cegatan/kominfo-serial"

# ------------------------------------------------------------------ helper
msg()  { printf '[cegatan-relay] %s\n' "$*"; }
ok()   { printf '[cegatan-relay] OK: %s\n' "$*"; }
warn() { printf '[cegatan-relay] PERINGATAN: %s\n' "$*" >&2; }
die()  { printf '[cegatan-relay] GAGAL: %s\n' "$*" >&2; exit 1; }

backup_file() {
    local f="$1"
    [ -f "$f" ] || return 0
    cp -a "$f" "${f}.bak-${TSTAMP}"
    msg "backup: $f -> ${f}.bak-${TSTAMP}"
}


tanya() {
    local envvar="$1" prompt="$2" def="$3" jawab
    jawab="${!envvar:-}"
    if [ -t 0 ]; then
        printf '[cegatan-relay] %s [%s]: ' "$prompt" "$def" >&2
        read -r jawab_in || jawab_in=""
        [ -n "$jawab_in" ] && jawab="$jawab_in"
    fi
    [ -n "$jawab" ] && printf '%s' "$jawab" && return 0
    printf '%s' "$def"
}

# ------------------------------------------------------------------ cek awal
[ "$(id -u)" = "0" ] || die "jalankan sebagai root di HOST RELAY (sudo ./install-relay.sh)"

if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
else
    die "/etc/os-release tidak ditemukan -- bukan Debian?"
fi
case "${ID:-} ${VERSION_ID:-}" in
    "debian 12"|"debian 13") ok "Debian ${VERSION_ID} terdeteksi (${PRETTY_NAME:-})" ;;
    *) die "OS tidak didukung: ${PRETTY_NAME:-?}. Installer ini hanya untuk Debian 12/13." ;;
esac

# Script relay: utamakan relay-sync-kominfo.sh bila ada, else sync-kominfo-axfr.sh.
if [ -f "$SCRIPT_DIR/scripts/relay-sync-kominfo.sh" ]; then
    RELAY_SYNC_SCRIPT="relay-sync-kominfo.sh"
elif [ -f "$SCRIPT_DIR/scripts/sync-kominfo-axfr.sh" ]; then
    RELAY_SYNC_SCRIPT="sync-kominfo-axfr.sh"
else
    die "script relay tidak ada di repo (scripts/sync-kominfo-axfr.sh maupun scripts/relay-sync-kominfo.sh) -- relay tidak bisa dipasang; minta subagent sync mengirimkannya dulu"
fi
[ -f "$SCRIPT_DIR/scripts/lib/common.sh" ] || die "scripts/lib/common.sh hilang di repo"
[ -f "$SCRIPT_DIR/systemd/cegatan-relay-kominfo.service" ] || die "systemd/cegatan-relay-kominfo.service hilang di repo"
[ -f "$SCRIPT_DIR/systemd/cegatan-relay-kominfo.timer" ] || die "systemd/cegatan-relay-kominfo.timer hilang di repo"

# Default key SSH ke slave: ~/.ssh/id_rsa bila ada (sudah bekerja di
# host relay), else ~/.ssh/kominfo-slave.
if [ -f "$HOME/.ssh/id_rsa" ]; then
    SLAVE_KEY_DEFAULT="$HOME/.ssh/id_rsa"
elif [ -f "$HOME/.ssh/kominfo-slave" ]; then
    SLAVE_KEY_DEFAULT="$HOME/.ssh/kominfo-slave"
else
    SLAVE_KEY_DEFAULT="$HOME/.ssh/id_rsa"
fi

# (H8b) Key KHUSUS relay host -> appliance (bukan ~/.ssh/id_rsa
# umum -- id_rsa dipakai juga untuk akses interaktif host relay; bila key
# relay bocor, yang dicabut hanya key ini, bukan akses host relay).
# Dibuat SEBELUM prompt agar jadi default jawaban APPLIANCE_SSH_KEY.
RELAY_APPLIANCE_KEY="$HOME/.ssh/cegatan-relay-appliance"
if [ ! -f "$RELAY_APPLIANCE_KEY" ]; then
    ssh-keygen -t ed25519 -f "$RELAY_APPLIANCE_KEY" -N "" \
        -C "cegatan-relay-appliance@$(hostname)" >/dev/null \
        || die "ssh-keygen key relay appliance gagal"
    ok "key relay khusus dibuat: $RELAY_APPLIANCE_KEY"
fi
chmod 600 "$RELAY_APPLIANCE_KEY"
chmod 644 "$RELAY_APPLIANCE_KEY.pub"

# (M14) Tolak private key yang lebih longgar dari 600 (400 juga boleh).
cek_mode_key() {
    local k="$1" m
    [ -f "$k" ] || die "key SSH tidak ada: $k (periksa path, atau buat/pasang key dulu)"
    m="$(stat -c %a "$k" 2>/dev/null)" || die "stat $k gagal"
    case "$m" in
        600|400) ;;
        *) die "mode private key $k terlalu longgar: $m (harus 600 atau 400) -- perbaiki: chmod 600 $k" ;;
    esac
}

# Pin host key (ganti StrictHostKeyChecking=accept-new): ambil host key
# via ssh-keyscan, tampilkan fingerprint, minta konfirmasi operator
# (TTY). Non-interaktif: hanya lanjut bila env CEGATAN_TRUST_HOSTKEYS=ya.
# Setelah dipin, SSH memakai StrictHostKeyChecking=yes + UserKnownHostsFile
# khusus relay (~/.ssh/cegatan-relay-known-hosts) agar tidak
# mencampuri known_hosts utama host relay.
RELAY_KNOWN_HOSTS="$HOME/.ssh/cegatan-relay-known-hosts"
pin_hostkey() {
    local host="$1" port="${2:-22}" tmp fp jawab
    touch "$RELAY_KNOWN_HOSTS"
    chmod 644 "$RELAY_KNOWN_HOSTS"
    if ssh-keygen -F "$host" -f "$RELAY_KNOWN_HOSTS" >/dev/null 2>&1; then
        ok "host key $host sudah dipin di $RELAY_KNOWN_HOSTS"
        return 0
    fi
    tmp="$(mktemp /tmp/cegatan-relay-keyscan.XXXXXX)"
    trap 'rm -f "$tmp"' RETURN
    ssh-keyscan -p "$port" -T 10 "$host" >"$tmp" 2>/dev/null \
        || die "ssh-keyscan $host:$port gagal (host tidak terjangkau / SSH mati?)"
    [ -s "$tmp" ] || die "ssh-keyscan $host:$port tidak mengembalikan host key"
    fp="$(ssh-keygen -lf "$tmp" 2>/dev/null || true)"
    warn "host key $host:$port BELUM dipin -- periksa fingerprint-nya:"
    printf '[cegatan-relay] %s\n' "$fp" >&2
    printf '[cegatan-relay] Isi host key yang akan dipin:\n' >&2
    cat "$tmp" >&2
    if [ -t 0 ]; then
        printf '[cegatan-relay] Percaya host key di atas? (ketik YA untuk lanjut): ' >&2
        read -r jawab || jawab=""
        case "$jawab" in
            YA|ya) ;;
            *) die "host key $host TIDAK dipercaya -- instalasi dihentikan" ;;
        esac
    elif [ "${CEGATAN_TRUST_HOSTKEYS:-}" = "ya" ]; then
        warn "non-interaktif: host key $host dipercaya via CEGATAN_TRUST_HOSTKEYS=ya"
    else
        die "host key $host:$port belum dipin dan tidak ada TTY untuk konfirmasi -- jalankan interaktif, atau set CEGATAN_TRUST_HOSTKEYS=ya setelah memeriksa fingerprint via: ssh-keyscan -p $port $host"
    fi
    cat "$tmp" >> "$RELAY_KNOWN_HOSTS"
    rm -f "$tmp"
    trap - RETURN
    ok "host key $host dipin di $RELAY_KNOWN_HOSTS"
}

# ------------------------------------------------------------------- prompt
msg "== Pertanyaan instalasi relay (Enter = pakai default) =="
SLAVE_HOST="$(tanya CEGATAN_SLAVE_HOST "Host slave Kominfo" "$SLAVE_HOST_DEFAULT")"
SLAVE_USER="$(tanya CEGATAN_SLAVE_USER "User SSH slave Kominfo" "root")"
SLAVE_SSH_KEY="$(tanya CEGATAN_SLAVE_SSH_KEY "Key SSH host relay -> slave (path file private key)" "$SLAVE_KEY_DEFAULT")"
SLAVE_ZONE="$(tanya CEGATAN_SLAVE_ZONE "Nama zone Kominfo" "$SLAVE_ZONE_DEFAULT")"
APPLIANCE_HOST="$(tanya CEGATAN_APPLIANCE_HOST "Host appliance (IP/hostname VM Cegatan; WAJIB diisi)" "")"
[ -n "$APPLIANCE_HOST" ] || die "appliance_host wajib diisi (tidak ada default)"
APPLIANCE_USER="$(tanya CEGATAN_APPLIANCE_USER "User SSH host relay -> appliance" "root")"
APPLIANCE_SSH_PORT="$(tanya CEGATAN_APPLIANCE_SSH_PORT "Port SSH appliance" "22")"
APPLIANCE_SSH_KEY="$(tanya CEGATAN_APPLIANCE_SSH_KEY "Key SSH host relay -> appliance (path file private key)" "$RELAY_APPLIANCE_KEY")"
msg "== Instalasi relay dimulai (slave: ${SLAVE_USER}@${SLAVE_HOST}, appliance: ${APPLIANCE_USER}@${APPLIANCE_HOST}:${APPLIANCE_SSH_PORT}) =="

# --------------------------------------------- validasi input SSH/zone (H8c)
# Nilai yang masuk ke perintah SSH/config TIDAK BOLEH mengandung
# karakter shell atau awalan "-" (bisa jadi opsi ssh / perintah).
# SLAVE_ZONE hanya huruf/angka/titik/strip (nama zone DNS).
case "$SLAVE_ZONE" in
    ''|*[!A-Za-z0-9.-]*|-*|*-) die "slave_zone tidak valid: '$SLAVE_ZONE' -- hanya huruf, angka, titik, dan strip (regex ^[A-Za-z0-9.-]+\$), tidak diawali/diakhiri strip" ;;
esac
for v in "$SLAVE_HOST" "$SLAVE_USER" "$APPLIANCE_HOST" "$APPLIANCE_USER"; do
    case "$v" in
        ''|-*) die "nilai host/user tidak boleh kosong atau diawali '-': '$v'" ;;
        *[!A-Za-z0-9._:-]*) die "nilai host/user mengandung karakter terlarang: '$v' -- hanya huruf, angka, titik, underscore, strip, dan titik-dua (IPv6) yang diizinkan" ;;
    esac
done
case "$APPLIANCE_SSH_PORT" in
    ''|*[!0-9]*) die "port SSH appliance harus angka: '$APPLIANCE_SSH_PORT'" ;;
esac
{ [ "$APPLIANCE_SSH_PORT" -ge 1 ] && [ "$APPLIANCE_SSH_PORT" -le 65535 ]; } \
    || die "port SSH appliance di luar 1-65535: '$APPLIANCE_SSH_PORT'"
cek_mode_key "$SLAVE_SSH_KEY"
cek_mode_key "$APPLIANCE_SSH_KEY"

# ------------------------------------------------------------------ paket
# Relay TIDAK butuh dnsdist/unbound/bird2 -- hanya perkakas sync + SSH.
msg "== apt update + install paket (relay) =="
export DEBIAN_FRONTEND=noninteractive
apt-get update || die "apt-get update gagal"
apt-get install -y dnsutils tinycdb curl ca-certificates python3 openssh-client \
    || die "apt-get install gagal"

# ------------------------------------------------------- verifikasi SSH (1)
# (a) host relay -> slave: SSH + dig SOA DI slave (membuktikan akses zone).
# Slave memakai OpenSSH 6.0p1 (Debian 7) -- butuh ssh-rsa SHA1; blok Host
# kominfo-slave di ~/.ssh/config host relay sudah mengaturnya (lihat README).
# (H8) Host key slave DIPIN dulu (ssh-keyscan + konfirmasi fingerprint)
# lalu SSH memakai StrictHostKeyChecking=yes -- accept-new TIDAK dipakai.
msg "== Verifikasi SSH host relay -> slave =="
[ -f "$SLAVE_SSH_KEY" ] || die "key SSH ke slave tidak ada: $SLAVE_SSH_KEY (periksa path, atau buat/pasang key dulu)"
pin_hostkey "$SLAVE_HOST" 22
# (L12) File /tmp memakai mktemp (bukan nama tetap -- rawan symlink).
TMP_SOA="$(mktemp /tmp/cegatan-relay-soa.XXXXXX)"
TMP_SOA_ERR="$(mktemp /tmp/cegatan-relay-soa.err.XXXXXX)"
trap 'rm -f "$TMP_SOA" "$TMP_SOA_ERR"' EXIT
if ! ssh -i "$SLAVE_SSH_KEY" -o BatchMode=yes -o ConnectTimeout=15 \
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$RELAY_KNOWN_HOSTS" \
        "${SLAVE_USER}@${SLAVE_HOST}" \
        "dig +tcp +short SOA ${SLAVE_ZONE} @127.0.0.1" >"$TMP_SOA" 2>"$TMP_SOA_ERR"; then
    cat "$TMP_SOA_ERR" >&2 || true
    die "SSH ke slave gagal atau dig SOA di slave gagal. Periksa: (1) ssh ${SLAVE_USER}@${SLAVE_HOST} manual; (2) pubkey host relay ada di ~/.ssh/authorized_keys di slave; (3) blok Host di ~/.ssh/config host relay (ssh-rsa SHA1 untuk OpenSSH 6.0p1); (4) dig terpasang di slave."
fi
SOA="$(cat "$TMP_SOA")"
[ -n "$SOA" ] || die "dig SOA di slave tidak mengembalikan jawaban (zone ${SLAVE_ZONE} tidak ada di slave?) -- isi $TMP_SOA kosong"
ok "SSH host relay -> slave OK; SOA ${SLAVE_ZONE}: $SOA"

# ------------------------------------------------------- verifikasi SSH (2)
# (b) host relay -> appliance: SSH + tulis ke direktori state (membuktikan
# push daftar + status bisa jalan). Host key appliance juga DIPIN
# (lihat pin_hostkey di atas) -- accept-new TIDAK dipakai.
msg "== Verifikasi SSH host relay -> appliance =="
[ -f "$APPLIANCE_SSH_KEY" ] || die "key SSH ke appliance tidak ada: $APPLIANCE_SSH_KEY (periksa path)"
pin_hostkey "$APPLIANCE_HOST" "$APPLIANCE_SSH_PORT"
TMP_APPL_ERR="$(mktemp /tmp/cegatan-relay-appl.err.XXXXXX)"
trap 'rm -f "$TMP_SOA" "$TMP_SOA_ERR" "$TMP_APPL_ERR"' EXIT
if ! ssh -i "$APPLIANCE_SSH_KEY" -p "$APPLIANCE_SSH_PORT" -o BatchMode=yes \
        -o ConnectTimeout=15 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$RELAY_KNOWN_HOSTS" \
        "${APPLIANCE_USER}@${APPLIANCE_HOST}" \
        "mkdir -p /var/lib/cegatan && test -w /var/lib/cegatan" 2>"$TMP_APPL_ERR"; then
    cat "$TMP_APPL_ERR" >&2 || true
    die "SSH ke appliance gagal. Daftarkan PUBLIC KEY relay KHUSUS di appliance (bukan id_rsa umum): cat ${APPLIANCE_SSH_KEY}.pub di host relay, lalu di appliance tambahkan ke ~/.ssh/authorized_keys dengan command= paksa ke gate relay (lihat akhir output installer ini); atau: ssh-copy-id -i ${APPLIANCE_SSH_KEY} ${APPLIANCE_USER}@${APPLIANCE_HOST} (lalu ganti barisnya dengan command= paksa)."
fi
ok "SSH host relay -> appliance OK"

# -------------------------------------------------------------- direktori
mkdir -p /etc/cegatan /var/lib/cegatan "$LISTS_DIR" /var/lib/cegatan/sync-runs \
    /var/log/cegatan /var/lock/cegatan /opt/cegatan/scripts/lib
# (M14) /var/lib/cegatan di host relay hanya dipakai service relay (root) --
# 750, bukan 755. /var/log + /var/lock tetap 755 (log boleh dibaca).
chmod 750 /var/lib/cegatan "$LISTS_DIR"
ok "direktori state dibuat"

# ---------------------------------------------------------- deploy script
msg "== Deploy script relay =="
cp "$SCRIPT_DIR/scripts/$RELAY_SYNC_SCRIPT" /opt/cegatan/scripts/sync-kominfo-axfr.sh
chmod 755 /opt/cegatan/scripts/sync-kominfo-axfr.sh
cp "$SCRIPT_DIR/scripts/lib/common.sh" /opt/cegatan/scripts/lib/common.sh
chmod 644 /opt/cegatan/scripts/lib/common.sh
# Bila repo membawa nama relay-sync-kominfo.sh, pasang juga dengan nama itu
# (unit memanggil sync-kominfo-axfr.sh; nama ini hanya arsip).
if [ "$RELAY_SYNC_SCRIPT" = "relay-sync-kominfo.sh" ]; then
    cp "$SCRIPT_DIR/scripts/relay-sync-kominfo.sh" /opt/cegatan/scripts/relay-sync-kominfo.sh
    chmod 755 /opt/cegatan/scripts/relay-sync-kominfo.sh
fi
ok "script relay ter-deploy sebagai /opt/cegatan/scripts/sync-kominfo-axfr.sh"

# ------------------------------------------------------------- tulis config
# File ini DIMILIKI install-relay.sh (ditulis ulang tiap jalan dari jawaban
# + default; backup dulu bila ada). Bila file lama punya section di luar
# [general]/[kominfo]/[relay], peringatkan (isinya akan hilang).
msg "== Tulis /etc/cegatan/cegatan.conf (host relay) =="
if [ -f "$CEGATAN_CONF" ]; then
    backup_file "$CEGATAN_CONF"
    if grep -qE '^\[(server|paths|dnsdist|unbound|bird|metrics|security|rtbh|domains_isp|custom|merge)\]' "$CEGATAN_CONF"; then
        warn "$CEGATAN_CONF lama punya section appliance (server/paths/dnsdist/...) -- file ditulis ulang hanya dengan section relay; salinan lama ada di backup .bak-${TSTAMP}"
    fi
fi
cat > "$CEGATAN_CONF" <<EOF
# cegatan.conf -- RELAY HOST (ditulis install-relay.sh; jangan edit manual
# bila tidak perlu -- jalankan install-relay.sh ulang untuk mengubahnya).
# Bagian [kominfo] = parameter sync; [relay] = koneksi + tujuan push.
# (Script relay TIDAK membangun CDB di host relay dan TIDAK mendorong CDB:
# CDB efektif dibangun merge-blacklist.sh DI appliance. Jadi tidak ada
# lagi kunci cdb_file / cdb_staging_file / list_staging_file di sini.)

[general]
log_dir = /var/log/cegatan
run_dir = /var/lib/cegatan/sync-runs
work_dir = /var/lib/cegatan
lock_dir = /var/lock/cegatan

[kominfo]
zone_file = /var/lib/cegatan/kominfo.zone
domains_file = ${LISTS_DIR}/kominfo-domains.txt
merge_script = /opt/cegatan/scripts/merge-blacklist.sh
drop_threshold_pct = 20

[relay]
slave_host = ${SLAVE_HOST}
slave_user = ${SLAVE_USER}
slave_zone = ${SLAVE_ZONE}
slave_ssh_key = ${SLAVE_SSH_KEY}
slave_ssh_port = 22
appliance_host = ${APPLIANCE_HOST}
appliance_user = ${APPLIANCE_USER}
appliance_ssh_port = ${APPLIANCE_SSH_PORT}
appliance_ssh_key = ${APPLIANCE_SSH_KEY}
appliance_domains_file = ${LISTS_DIR}/kominfo-domains.txt
serial_state_file = ${SERIAL_FILE}
status_file = ${STATUS_FILE}
relay_ssh_key = /etc/cegatan/relay_ssh_key
EOF
# (M14) cegatan.conf host relay berisi path key SSH + host internal -- 640
# root:root (bukan 644). Service relay jalan sebagai root, jadi 640 cukup.
chmod 640 "$CEGATAN_CONF"
ok "config relay ditulis (mode 640 root:root)"

# --------------------------------------------------------- deploy unit
msg "== Deploy unit relay (service + timer) =="
# Unit relay tidak punya token @...@ lagi: semua parameter dibaca script
# dari /etc/cegatan/cegatan.conf — salin apa adanya.
cp "$SCRIPT_DIR/systemd/cegatan-relay-kominfo.service" \
    /etc/systemd/system/cegatan-relay-kominfo.service
cp "$SCRIPT_DIR/systemd/cegatan-relay-kominfo.timer" \
    /etc/systemd/system/cegatan-relay-kominfo.timer
chmod 644 /etc/systemd/system/cegatan-relay-kominfo.service \
          /etc/systemd/system/cegatan-relay-kominfo.timer
ok "unit relay ter-deploy"
if command -v systemd-analyze >/dev/null 2>&1; then
    systemd-analyze verify /etc/systemd/system/cegatan-relay-kominfo.service \
        /etc/systemd/system/cegatan-relay-kominfo.timer 2>&1 \
        | grep -v '^$' || true
    msg "(systemd-analyze verify di atas -- abaikan baris soal unit lain; yang penting tidak ada error unit relay)"
fi

# ------------------------------------------------- enable timer + uji jalan
msg "== Enable timer + uji jalan pertama =="
systemctl daemon-reload || die "systemctl daemon-reload gagal"
systemctl enable --now cegatan-relay-kominfo.timer \
    || die "gagal enable/start cegatan-relay-kominfo.timer"
ok "timer relay aktif (tiap 30 menit, menit :00/:30)"
msg "Menjalankan relay sekali sekarang untuk verifikasi ujung-ke-ujung."
msg "(AXFR pertama ~1,7 GB + parse; bila serial belum berubah sejak sync terakhir, jalan ini cepat -- hanya cek serial.)"
if systemctl start cegatan-relay-kominfo.service; then
    ok "relay jalan pertama BERHASIL"
else
    warn "relay jalan pertama GAGAL -- periksa: journalctl -u cegatan-relay-kominfo.service -n 100"
    warn "timer tetap aktif (akan mencoba lagi tiap 30 menit); perbaiki penyebabnya lalu: systemctl start cegatan-relay-kominfo.service"
fi

# ---------------------------------------------------------- post-install
cat <<EOF

======================================================================
  INSTALASI RELAY CEGATAN SELESAI (HOST RELAY)
======================================================================
  Timer   : cegatan-relay-kominfo.timer (tiap 30 menit, :00/:30)
  Script  : /opt/cegatan/scripts/sync-kominfo-axfr.sh
  Config  : ${CEGATAN_CONF}
  Status  : ${STATUS_FILE} (lokal; juga didorong ke appliance)
  Serial  : ${SERIAL_FILE} (serial SOA terakhir yang di-sync)

  KUNCI RELAY (H8b) -- DAFTARKAN DI APPLIANCE (sebagai root, di VM):
    Pubkey relay khusus (bukan id_rsa umum milik host relay):
      cat ${APPLIANCE_SSH_KEY}.pub
    Tambahkan ke ~/.ssh/authorized_keys DI APPLIANCE dengan
    command= paksa ke gate relay (gate terpasang install.sh di
    /opt/cegatan/bin/cegatan-relay-gate) -- key ini lalu HANYA bisa
    scp daftar/status + mkdir + merge, BUKAN shell root ke appliance:
      echo 'command="/opt/cegatan/bin/cegatan-relay-gate",no-port-forwarding,no-agent-forwarding,no-pty,from="<IP-RELAY>",restrict $(cat ${APPLIANCE_SSH_KEY}.pub)' >> ~/.ssh/authorized_keys
    Ganti <IP-RELAY> dengan IP host relay. CATATAN: gate hanya bekerja
    dengan scp mode LEGACY -- sync-kominfo-axfr.sh HARUS memakai
    "scp -O" (scp modern/SFTP tidak membawa SSH_ORIGINAL_COMMAND
    sehingga gate menolaknya; bila script masih memakai scp tanpa -O,
    minta subagent sync memperbaikinya -- lihat README).

  VERIFIKASI:
    # Cek serial + apakah sync akan jalan (tanpa AXFR):
    /opt/cegatan/scripts/sync-kominfo-axfr.sh --check-only
    # Paksa sync penuh (abaikan serial):
    /opt/cegatan/scripts/sync-kominfo-axfr.sh --force
    # Status terakhir (JSON):
    cat ${STATUS_FILE}
    # Log jalan terakhir:
    journalctl -u cegatan-relay-kominfo.service -n 50
    # Di appliance, pastikan daftar Kominfo sampai + merge jalan:
    #   ls -l /var/lib/cegatan/lists/kominfo-domains.txt
    #   cat /var/lib/cegatan/lists/merge-manifest.json
    #   dig @127.0.0.1 pornhub.com +short   # harus CNAME lamanlabuh...

  KETAHANAN: bila relay gagal (slave mati / SSH putus / AXFR rusak),
  daftar lama di appliance TETAP dipakai (dnsdist baca CDB yang sama);
  status "failed" tercatat di ${STATUS_FILE} + terlihat di dashboard.

  JANGAN aktifkan timer sync-kominfo lokal di appliance bersamaan dengan
  relay ini (keduanya menulis daftar Kominfo yang sama tanpa lock lintas
  mesin). Di appliance, timer cegatan-sync-kominfo.timer harus NONAKTIF.

======================================================================
EOF
msg "selesai."
