#!/usr/bin/env bash
# install.sh -- installer appliance DNS filtering "Cegatan" (Debian 12/13)
#
# Menyiapkan mesin Debian fresh menjadi appliance Cegatan:
#   dnsdist (port 53, blacklist CDB) -> Unbound (rekursor 127.0.0.1:5353)
#   + BIRD2 (penampung route blackhole RTBH, export BGP pasif)
#   + dashboard web + sync berkala (Kominfo / domains_isp / custom / RTBH)
#   + manajemen log WAJIB: logrotate, batas journal 1G, prune sync-runs
#     (tanpa ini /var/log/bird.log, /var/log/cegatan/*.log dan journal
#     tumbuh tanpa batas -- lihat configs/logrotate-cegatan)
#   + timezone host WAJIB Asia/Jakarta (WIB, GMT+7) -- aturan tetap user
#     untuk semua server/aplikasi; di-set di awal sebelum service log jalan
#
# CARA PAKAI (sebagai root, dari root repo cegatan-appliance):
#   ./install.sh
#
# IDEMPOTEN: aman dijalankan ulang. File yang sudah ada tidak ditimpa
# tanpa backup (*.bak-<timestamp>); secret yang sudah ada tidak dibuat
# ulang; password admin di-reset ke jawaban terbaru tiap jalan.
#
# OVERRIDE NON-INTERAKTIF (env; dipakai bila stdin bukan TTY atau untuk
# otomatisasi -- nilai env menang atas default, prompt menang atas env
# bila TTY tersedia dan operator mengisi jawaban):
#   CEGATAN_MGMT_IP, CEGATAN_MGMT_NETWORK, CEGATAN_SLAVE_HOST,
#   CEGATAN_SLAVE_USER, CEGATAN_DOMAINS_ISP_URL,
#   CEGATAN_ADMIN_USER, CEGATAN_ADMIN_PASSWORD, CEGATAN_SYNC_LOKAL (ya/tidak)
#   CEGATAN_FIREWALL (ya/tidak; default ya -- pasang firewall nftables)
# (L18) CEGATAN_RTBH_FEED_URL DIHAPUS 2026-12-04: feed RTBH Kominfo tidak
# pernah diunduh (config mati) -- lihat configs/cegatan.conf.example.
#
# JALUR SYNC KOMINFO: jalur UTAMA adalah relay host
# (install-relay.sh) -- lihat README bagian "Sinkronisasi otomatis slave
# Kominfo (relay host)". Timer sync-kominfo lokal di appliance BAWAN
# NONAKTIF; hanya aktifkan bila appliance bisa SSH LANGSUNG ke slave.
# JANGAN aktifkan relay dan sync lokal bersamaan (keduanya menulis
# daftar Kominfo yang sama tanpa lock lintas mesin).
#
# KELUAR: 0 sukses; bukan 0 = gagal, pesan error dicetak sebelum keluar.
# TIDAK ADA secret yang dicetak ke log (kecuali PUBLIC KEY relay).

set -euo pipefail

# ---------------------------------------------------------------- konstanta
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TSTAMP="$(date +%Y%m%d-%H%M%S)"
CEGATAN_CONF="/etc/cegatan/cegatan.conf"
DNSDIST_CONF="/etc/dnsdist/dnsdist.conf"
UNBOUND_FRAG="/etc/unbound/unbound.conf.d/cegatan.conf"
BIRD_CONF="/etc/bird/bird.conf"
DOMAINS_ISP_DEFAULT="https://trustpositif.komdigi.go.id/assets/db/domains_isp"
SLAVE_HOST_DEFAULT="10.1.1.34"

# ------------------------------------------------------------------ helper
msg()  { printf '[cegatan] %s\n' "$*"; }
ok()   { printf '[cegatan] OK: %s\n' "$*"; }
warn() { printf '[cegatan] PERINGATAN: %s\n' "$*" >&2; }
die()  { printf '[cegatan] GAGAL: %s\n' "$*" >&2; exit 1; }

# backup_file <path>: salin file ke <path>.bak-<timestamp> bila ada.
backup_file() {
    local f="$1"
    [ -f "$f" ] || return 0
    cp -a "$f" "${f}.bak-${TSTAMP}"
    msg "backup: $f -> ${f}.bak-${TSTAMP}"
}

# sed_escape <nilai>: amankan nilai agar aman dipakai di sisi ganti sed.
sed_escape() {
    printf '%s' "$1" | sed -e 's/[&|\]/\\&/g'
}

# ganti <file> <kunci> <nilai>: ganti baris "<kunci> = ..." dengan
# "<kunci> = <nilai>" (cocok juga bila nilai lama kosong / tanpa spasi).
# Dipakai untuk nilai INI; pola berjangkar di awal baris.
ganti() {
    local file="$1" kunci="$2" nilai="$3"
    local esc
    esc="$(sed_escape "$nilai")"
    sed -i "s|^${kunci}[[:space:]]*=.*|${kunci} = ${esc}|" "$file"
}

# tanya <var_env> <prompt> <default>: isi variabel dari env, lalu prompt
# bila TTY, lalu default. Hasil dicetak ke stdout (tangkap via $()).
tanya() {
    local envvar="$1" prompt="$2" def="$3" jawab
    jawab="${!envvar:-}"
    if [ -t 0 ]; then
        printf '[cegatan] %s [%s]: ' "$prompt" "$def" >&2
        read -r jawab_in || jawab_in=""
        [ -n "$jawab_in" ] && jawab="$jawab_in"
    fi
    [ -n "$jawab" ] && printf '%s' "$jawab" && return 0
    printf '%s' "$def"
}

# alasan_tolak_pw <pw>: cetak alasan bila password admin ditolak,
# else cetak kosong. (M8) Minimal 12 karakter; tolak password yang
# sama dengan username admin / "admin" / "cegatan" (tanpa peduli
# huruf besar-kecil).
alasan_tolak_pw() {
    local pw="$1" lc admin_lc
    [ "${#pw}" -ge 12 ] || { printf 'kurang dari 12 karakter'; return 0; }
    lc="$(printf '%s' "$pw" | tr '[:upper:]' '[:lower:]')"
    admin_lc="$(printf '%s' "${ADMIN_USER:-admin}" | tr '[:upper:]' '[:lower:]')"
    if [ "$lc" = "$admin_lc" ] || [ "$lc" = "admin" ] || [ "$lc" = "cegatan" ]; then
        printf 'sama dengan username/admin/cegatan'
    fi
}

# tanya_password: baca password admin (tanpa echo, konfirmasi 2x) atau
# dari env CEGATAN_ADMIN_PASSWORD. Gagal bila tidak ada keduanya.
# Password TIDAK PERNAH dicetak; nilai env di-unset setelah dipakai
# (lihat langkah buat/reset admin di bawah).
tanya_password() {
    local pw1 pw2 i alasan
    if [ -n "${CEGATAN_ADMIN_PASSWORD:-}" ]; then
        alasan="$(alasan_tolak_pw "$CEGATAN_ADMIN_PASSWORD")"
        [ -z "$alasan" ] || die "password admin dari env ditolak: $alasan (M8: minimal 12 karakter)"
        printf '%s' "$CEGATAN_ADMIN_PASSWORD"
        return 0
    fi
    [ -t 0 ] || die "password admin tidak bisa dibaca: stdin bukan TTY dan env CEGATAN_ADMIN_PASSWORD tidak diset. Jalankan interaktif atau set env tersebut."
    for i in 1 2 3; do
        printf '[cegatan] Password admin dashboard (min. 12 karakter, tanpa echo): ' >&2
        read -rs pw1 || die "gagal membaca password"
        printf '\n[cegatan] Ulangi password: ' >&2
        read -rs pw2 || die "gagal membaca password"
        printf '\n' >&2
        [ -n "$pw1" ] || { warn "password kosong, ulangi (percobaan $i/3)"; continue; }
        alasan="$(alasan_tolak_pw "$pw1")"
        [ -z "$alasan" ] || { warn "password ditolak: $alasan, ulangi (percobaan $i/3)"; continue; }
        [ "$pw1" = "$pw2" ] || { warn "password tidak sama, ulangi (percobaan $i/3)"; continue; }
        printf '%s' "$pw1"
        return 0
    done
    die "password gagal dikonfirmasi 3x"
}

# validasi_mgmt <ip> <network> (H10): validasi MGMT_IP + MGMT_NETWORK
# dengan modul ipaddress Python. Menolak: bukan IP/CIDR valid,
# prefixlen <16, 0.0.0.0/0, jaringan privat utuh (10.0.0.0/8,
# 172.16.0.0/12, 192.168.0.0/16), loopback, multicast, reserved,
# MGMT_IP 0.0.0.0, dan MGMT_IP di luar MGMT_NETWORK. Mencetak network
# ternormalisasi (host bits dibuang, mis. 10.0.0.5/24 -> 10.0.0.0/24)
# ke stdout. Nilai yang lolos validasi ini aman disisipkan ke acl.conf
# (kode Lua) -- validasi ini juga menutup injeksi Lua via MGMT_NETWORK.
validasi_mgmt() {
    local ip="$1" net="$2" hasil
    hasil="$(python3 - "$ip" "$net" <<'PYEOF'
import ipaddress, sys
ip_s, net_s = sys.argv[1], sys.argv[2]
try:
    ip = ipaddress.ip_address(ip_s)
except ValueError:
    print("MGMT_IP bukan alamat IP valid: %s" % ip_s, file=sys.stderr); sys.exit(1)
if ip.is_loopback or ip.is_multicast or ip.is_reserved or str(ip) == "0.0.0.0":
    print("MGMT_IP tidak boleh loopback/multicast/reserved/0.0.0.0: %s" % ip_s, file=sys.stderr); sys.exit(1)
try:
    net = ipaddress.ip_network(net_s, strict=False)
except ValueError:
    print("MGMT_NETWORK bukan CIDR valid: %s" % net_s, file=sys.stderr); sys.exit(1)
if net.prefixlen < 16:
    print("MGMT_NETWORK prefix terlalu lebar (/%d, minimal /16): %s" % (net.prefixlen, net_s), file=sys.stderr); sys.exit(1)
if str(net) in ("0.0.0.0/0", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
    print("MGMT_NETWORK tidak boleh jaringan privat utuh %s -- persempit ke subnet manajemen yang sebenarnya" % net, file=sys.stderr); sys.exit(1)
if net.is_loopback or net.is_multicast or net.is_reserved:
    print("MGMT_NETWORK tidak boleh loopback/multicast/reserved: %s" % net, file=sys.stderr); sys.exit(1)
if ip not in net:
    print("MGMT_IP %s tidak berada di dalam MGMT_NETWORK %s" % (ip, net), file=sys.stderr); sys.exit(1)
print(net)
PYEOF
)" || die "validasi MGMT_IP/MGMT_NETWORK gagal (lihat pesan di atas)"
    printf '%s' "$hasil"
}

# TIMPA_MGMT: ya = instalasi ulang boleh menimpa nilai manajemen lama
# di cegatan.conf + acl.conf; tidak = file lama dipertahankan.
TIMPA_MGMT="ya"

# LAMA_IP/LAMA_NET: nilai manajemen dari instalasi sebelumnya
# (diisi cek_idempotensi_mgmt; dipakai langkah deploy acl.conf).
LAMA_IP=""
LAMA_NET=""

# cek_idempotensi_mgmt (M11): bila instalasi ulang dengan jawaban
# MGMT_IP/MGMT_NETWORK berbeda dari file lama, tampilkan diff dan
# minta konfirmasi menimpa (backup dibuat dulu oleh langkah deploy).
# Tanpa TTY: file lama DIPERTAHANKAN + peringatan keras (jangan
# menimpa diam-diam -- operator bisa mengira ACL sudah dipersempit
# padahal ACL lama yang lebih lebar tetap berlaku).
cek_idempotensi_mgmt() {
    local berbeda=0 jawab=""
    if [ -f "$CEGATAN_CONF" ]; then
        LAMA_IP="$(grep -E '^listen[[:space:]]*=' "$CEGATAN_CONF" | head -1 | sed 's/^[^=]*=[[:space:]]*//;s/[[:space:]]*$//')"
        LAMA_NET="$(grep -E '^mgmt_networks[[:space:]]*=' "$CEGATAN_CONF" | head -1 | sed 's/^[^=]*=[[:space:]]*//;s/[[:space:]]*$//')"
    fi
    [ -n "$LAMA_IP" ] && [ "$LAMA_IP" != "$MGMT_IP" ] && berbeda=1
    [ -n "$LAMA_NET" ] && [ "$LAMA_NET" != "$MGMT_NETWORK" ] && berbeda=1
    [ "$berbeda" = 0 ] && return 0
    warn "INSTALASI ULANG: jawaban manajemen baru BERBEDA dari file lama:"
    [ -n "$LAMA_IP" ] && warn "  listen lama: $LAMA_IP  -> baru: $MGMT_IP"
    [ -n "$LAMA_NET" ] && warn "  mgmt_networks lama: $LAMA_NET  -> baru: $MGMT_NETWORK"
    [ -f /etc/dnsdist/acl.conf ] && warn "  acl.conf lama: $(grep -oE 'addACL\("[^"]+"\)' /etc/dnsdist/acl.conf | tr '\n' ' ')"
    if [ -t 0 ]; then
        printf '[cegatan] Timpa nilai manajemen lama (cegatan.conf + baris jaringan di acl.conf) dengan nilai baru? Backup dibuat dulu. ketik YA untuk menimpa: ' >&2
        read -r jawab || jawab=""
        if [ "$jawab" = "YA" ]; then
            TIMPA_MGMT="ya"
            msg "nilai manajemen lama akan ditimpa dengan nilai baru (backup dulu)"
        else
            TIMPA_MGMT="tidak"
            warn "file lama DIPERTAHANKAN: ACL/allowlist lama tetap berlaku (nilai baru TIDAK dipakai)"
        fi
    else
        TIMPA_MGMT="tidak"
        warn "PERINGATAN KERAS: tanpa TTY tidak ada konfirmasi -- file lama DIPERTAHANKAN, nilai baru TIDAK dipakai. Jalankan interaktif untuk menimpa."
    fi
}

# ------------------------------------------------------------------ cek awal
[ "$(id -u)" = "0" ] || die "jalankan sebagai root (sudo ./install.sh)"

if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
else
    die "/etc/os-release tidak ditemukan -- bukan Debian?"
fi
case "${ID:-} ${VERSION_ID:-}" in
    "debian 12"|"debian 13") ok "Debian ${VERSION_ID} terdeteksi (${PRETTY_NAME:-})" ;;
    *) die "OS tidak didukung: ${PRETTY_NAME:-?}. Installer ini hanya untuk Debian 12/13 (Ubuntu DITOLAK -- layout paket dan nama service berbeda)." ;;
esac

for d in configs systemd scripts dashboard; do
    [ -d "$SCRIPT_DIR/$d" ] || die "direktori $d tidak ada di $SCRIPT_DIR -- jalankan install.sh dari root repo cegatan-appliance"
done
[ -f "$SCRIPT_DIR/configs/dnsdist.conf" ] || die "configs/dnsdist.conf hilang"
[ -f "$SCRIPT_DIR/configs/unbound.conf" ] || die "configs/unbound.conf hilang"
[ -f "$SCRIPT_DIR/configs/bird2.conf" ] || die "configs/bird2.conf hilang"
[ -f "$SCRIPT_DIR/configs/cegatan.conf.example" ] || die "configs/cegatan.conf.example hilang"
[ -f "$SCRIPT_DIR/dashboard/app.py" ] || die "dashboard/app.py hilang"

# Deteksi IP manajemen dari default route (untuk default prompt).
MGMT_IP_AUTO="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1 || true)"
if [ -z "$MGMT_IP_AUTO" ]; then
    MGMT_IP_AUTO="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
fi
MGMT_NET_AUTO=""
if [ -n "$MGMT_IP_AUTO" ]; then
    MGMT_CIDR="$(ip -o -4 addr show 2>/dev/null | awk -v ip="$MGMT_IP_AUTO" '$4 ~ "^" ip "/" {print $4; exit}' || true)"
    if [ -n "$MGMT_CIDR" ]; then
        MGMT_NET_AUTO="$(python3 -c "import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1], strict=False))" "$MGMT_CIDR" 2>/dev/null || true)"
    fi
fi

# ------------------------------------------------------------------- prompt
msg "== Pertanyaan instalasi (Enter = pakai default) =="
MGMT_IP="$(tanya CEGATAN_MGMT_IP "IP manajemen appliance (dipakai router-id BIRD + listen dashboard)" "${MGMT_IP_AUTO:-}")"
[ -n "$MGMT_IP" ] || die "IP manajemen wajib diisi (tidak terdeteksi otomatis)"
MGMT_NETWORK="$(tanya CEGATAN_MGMT_NETWORK "Jaringan manajemen (CIDR; untuk ACL DNS + allowlist Prometheus)" "${MGMT_NET_AUTO:-}")"
[ -n "$MGMT_NETWORK" ] || die "jaringan manajemen wajib diisi"
SLAVE_HOST="$(tanya CEGATAN_SLAVE_HOST "Host slave Kominfo (IP/hostname; untuk sync langsung, bila ada)" "$SLAVE_HOST_DEFAULT")"
SLAVE_USER="$(tanya CEGATAN_SLAVE_USER "User SSH slave Kominfo" "root")"
DOMAINS_ISP_URL="$(tanya CEGATAN_DOMAINS_ISP_URL "URL file domains_isp Komdigi" "$DOMAINS_ISP_DEFAULT")"
ADMIN_USER="$(tanya CEGATAN_ADMIN_USER "Username admin dashboard" "admin")"
SYNC_LOKAL="$(tanya CEGATAN_SYNC_LOKAL "Aktifkan sync-kominfo LANGSUNG dari appliance ke slave? (ya/tidak; default tidak -- pakai relay host)" "tidak")"
case "$SYNC_LOKAL" in
    ya|Ya|YA|y|Y|yes|YES) SYNC_LOKAL="ya" ;;
    *) SYNC_LOKAL="tidak" ;;
esac
ADMIN_PASSWORD="$(tanya_password)"
# (H10) Validasi jawaban manajemen -- gagal = instalasi berhenti.
MGMT_NETWORK="$(validasi_mgmt "$MGMT_IP" "$MGMT_NETWORK")"
PREFIXLEN="$(python3 -c "import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1]).prefixlen)" "$MGMT_NETWORK")"
msg "Nilai manajemen yang akan dipakai: IP $MGMT_IP, jaringan $MGMT_NETWORK"
if [ "$PREFIXLEN" -lt 24 ]; then
    warn "jaringan manajemen /$PREFIXLEN lebar (lebih dari 256 alamat) -- ACL DNS + allowlist Prometheus akan seluas itu"
    if [ -t 0 ]; then
        printf '[cegatan] Lanjutkan dengan jaringan /%s? ketik YA untuk lanjut: ' "$PREFIXLEN" >&2
        read -r jawab_konf || jawab_konf=""
        [ "$jawab_konf" = "YA" ] || die "instalasi dibatalkan operator (jaringan /$PREFIXLEN tidak dikonfirmasi)"
    else
        die "jaringan manajemen /$PREFIXLEN butuh konfirmasi eksplisit -- jalankan interaktif atau pakai /24 atau lebih sempit"
    fi
fi
# (M11) Instalasi ulang dengan nilai berbeda -> diff + konfirmasi.
cek_idempotensi_mgmt
msg "== Instalasi dimulai (IP manajemen: $MGMT_IP, jaringan: $MGMT_NETWORK) =="

# ------------------------------------------------- cek port 53 sudah dipakai
# dnsdist mengikat 0.0.0.0:53; bila systemd-resolved (127.0.0.53:53) atau
# layanan lain sudah memegang port 53, start dnsdist akan gagal. Installer
# TIDAK mematikan resolved otomatis (host butuh DNS saat install) -- hanya
# memperingatkan; bila start dnsdist gagal, langkah perbaikan dicetak.
if command -v ss >/dev/null 2>&1; then
    if ss -lun 2>/dev/null | grep -qE ':(53)\s'; then
        warn "port 53 sudah terikat sesuatu (periksa: ss -lunp | grep ':53'). Bila itu systemd-resolved, dnsdist kemungkinan gagal start; solusinya ada di langkah post-install."
    fi
fi

# ------------------------------------------------------------- timezone
# WAJIB (aturan tetap user): timezone host Asia/Jakarta (WIB, GMT+7)
# untuk semua server/aplikasi. Harus di awal -- SEBELUM service yang
# menulis log berbasis waktu (dashboard, collector, sync) di-start,
# supaya timestamp log konsisten WIB sejak awal. Idempotent: jalan 2x
# tidak masalah (set ke nilai yang sama = no-op).
msg "== Timezone host -> Asia/Jakarta (WIB) =="
command -v timedatectl >/dev/null 2>&1 \
    || die "timedatectl tidak tersedia -- tidak bisa set timezone Asia/Jakarta, instalasi dihentikan"
timedatectl set-timezone Asia/Jakarta \
    || die "timedatectl set-timezone Asia/Jakarta gagal -- periksa systemd/timedatectl"
[ "$(timedatectl show -p Timezone --value 2>/dev/null)" = "Asia/Jakarta" ] \
    || die "verifikasi timezone gagal -- timedatectl masih bukan Asia/Jakarta"
ok "timezone host: Asia/Jakarta (WIB)"

# ------------------------------------------------------------------ paket
msg "== apt update + install paket =="
export DEBIAN_FRONTEND=noninteractive
apt-get update || die "apt-get update gagal -- periksa koneksi internet dan /etc/apt/sources.list"
apt-get install -y dnsdist unbound bird2 python3 tinycdb dnsutils curl \
    ca-certificates sudo unbound-anchor iproute2 openssh-client logrotate \
    || die "apt-get install gagal"
# prometheus-node-exporter: opsional (metrik mesin); gagal = lanjut.
if ! apt-get install -y prometheus-node-exporter 2>/dev/null; then
    warn "prometheus-node-exporter gagal terpasang (opsional) -- metrik mesin tidak tersedia, instalasi lanjut"
fi

# ------------------------------------------------------------- user + grup
if ! id cegatan >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /var/lib/cegatan \
        --shell /usr/sbin/nologin cegatan \
        || die "gagal membuat user cegatan"
    ok "user cegatan dibuat"
fi
# Dashboard membaca log service via journalctl (tanpa sudo).
usermod -aG systemd-journal cegatan || warn "gagal menambah cegatan ke grup systemd-journal"
# _dnsdist dibuat paket dnsdist; pastikan ada.
id _dnsdist >/dev/null 2>&1 || die "user _dnsdist tidak ada setelah install dnsdist"

# -------------------------------------------------------------- direktori
# Mode penting (terverifikasi di sandbox):
#   /var/lib/dnsdist 755 -- _dnsdist HARUS bisa traversal; bila 750/700,
#     refresh CDB tiap 300 detik gagal diam-diam (blacklist jadi basi).
#   /etc/dnsdist/acl.conf + whitelist.lua 644 milik cegatan -- ditulis
#     dashboard (user cegatan), dibaca _dnsdist saat check-config.
#   /etc/bird/rtbh-sources 755; custom.conf milik cegatan (ditulis
#     dashboard), sumber lain milik root (ditulis script sync sbg root).
mkdir -p /etc/cegatan /var/lib/cegatan /var/lib/cegatan/lists \
    /var/lib/cegatan/lists/custom /var/lib/cegatan/sync-runs \
    /var/lib/cegatan/backups /var/lib/cegatan/custom \
    /var/lib/dnsdist /etc/bird/rtbh-sources /var/log/cegatan \
    /opt/cegatan/scripts /opt/cegatan/dashboard /opt/cegatan/bin \
    /var/lock/cegatan
chmod 755 /var/lib/dnsdist /etc/dnsdist /etc/bird/rtbh-sources
# (M13) Direktori yang ditulis dashboard HARUS bisa ditulisi user
# cegatan: dashboard menulis via atomic_write() yang membuat temp
# file DI DIREKTORI YANG SAMA lalu me-rename. Dengan mode 755 root
# di atas, mkstemp sebagai cegatan GAGAL (EACCES) -- menu tulis
# dashboard (ACL, whitelist, RTBH custom, sumber custom) tidak bisa
# menyimpan. Karena itu ketiga direktori ini 775 root:cegatan: grup
# cegatan bisa membuat temp file; user lain hanya traversal (baca
# file di dalamnya tetap diatur mode file masing-masing, 640).
# Secret dnsdist di /etc/dnsdist (*.key, 640 root:_dnsdist) tetap
# tidak bisa DIBACA cegatan (bukan anggota grup _dnsdist).
chown root:cegatan /etc/dnsdist /etc/bird/rtbh-sources /etc/cegatan
chmod 775 /etc/dnsdist /etc/bird/rtbh-sources /etc/cegatan
chown cegatan:cegatan /var/lib/cegatan /var/lib/cegatan/lists \
    /var/lib/cegatan/lists/custom /var/lib/cegatan/sync-runs \
    /var/lib/cegatan/backups /var/lib/cegatan/custom /var/log/cegatan
chmod 750 /var/lib/cegatan
chmod 755 /var/lib/cegatan/lists /var/lib/cegatan/sync-runs \
    /var/lib/cegatan/backups /var/log/cegatan
ok "direktori dibuat"

# ---------------------------------------------------------- deploy configs
msg "== Deploy config =="
backup_file "$DNSDIST_CONF"
cp "$SCRIPT_DIR/configs/dnsdist.conf" "$DNSDIST_CONF"
chmod 644 "$DNSDIST_CONF"

backup_file "$UNBOUND_FRAG"
mkdir -p /etc/unbound/unbound.conf.d
cp "$SCRIPT_DIR/configs/unbound.conf" "$UNBOUND_FRAG"
chmod 644 "$UNBOUND_FRAG"

# BIRD: router-id + source-address placeholder 192.0.2.254 diganti
# IP manajemen (delimiter "|" agar konsisten dengan ganti() -- L12).
backup_file "$BIRD_CONF"
sed "s|192\.0\.2\.254|$(sed_escape "$MGMT_IP")|g" \
    "$SCRIPT_DIR/configs/bird2.conf" > "$BIRD_CONF"
chmod 640 "$BIRD_CONF"
grep -q "router id $MGMT_IP;" "$BIRD_CONF" \
    || die "substitusi router-id BIRD gagal (placeholder 192.0.2.254 tidak ketemu di bird2.conf)"
grep -q "source address $MGMT_IP;" "$BIRD_CONF" \
    || die "substitusi source-address BIRD gagal (placeholder 192.0.2.254 tidak ketemu di bird2.conf)"
# (H6) Password BGP: dibuat acak sekali (tidak dibuat ulang bila sudah
# ada), tersimpan root-only 600; nilainya disubstitusikan ke bird.conf
# dan TIDAK PERNAH dicetak. bird.conf sendiri 640 root:root agar
# password di dalamnya tidak bisa dibaca user lokal lain (BIRD jalan
# sebagai root, jadi 640 cukup). Router HARUS memakai password yang
# sama -- lihat langkah post-install.
BGP_PW_FILE="/etc/bird/bgp_password"
if [ ! -f "$BGP_PW_FILE" ]; then
    (umask 077; head -c 24 /dev/urandom | base64 -w0 > "$BGP_PW_FILE")
    chmod 600 "$BGP_PW_FILE"
    ok "password BGP dibuat: $BGP_PW_FILE (mode 600 root:root)"
fi
BGP_PW="$(cat "$BGP_PW_FILE")"
[ -n "$BGP_PW" ] || die "$BGP_PW_FILE kosong"
sed -i "s|__BGP_PASSWORD__|$(sed_escape "$BGP_PW")|g" "$BIRD_CONF"
unset BGP_PW
grep -q "__BGP_PASSWORD__" "$BIRD_CONF" \
    && die "substitusi password BGP gagal (placeholder __BGP_PASSWORD__ tersisa di $BIRD_CONF)"
# (H6) Guard prefix BIRD: jaringan/IP yang tidak boleh diekspor BGP,
# ditulis ulang tiap jalan dari jawaban yang sudah divalidasi (H10).
cat > /etc/bird/rtbh-guard.conf <<EOF
# Dibuat install.sh (H6) -- JANGAN edit manual, jalankan install.sh ulang.
# Jaringan/IP yang TIDAK BOLEH diekspor BGP (filter export bird2.conf).
define MGMT_NETWORKS = [ $MGMT_NETWORK ];
define SERVICE_IPS = [ $MGMT_IP/32 ];
EOF
chmod 644 /etc/bird/rtbh-guard.conf
ok "guard prefix BIRD ditulis: $MGMT_NETWORK + $MGMT_IP/32"

# cegatan.conf: salin dari example HANYA bila belum ada; bila sudah ada,
# pertahankan (operator mungkin sudah mengisinya) -- hanya api_key yang
# diisi bila masih kosong (langkah secret di bawah).
# (M11) Bila instalasi ulang dengan jawaban manajemen berbeda DAN
# operator mengonfirmasi penimpaan (TIMPA_MGMT=ya), kunci manajemen
# diperbarui dari jawaban baru (backup dibuat dulu oleh backup_file).
if [ ! -f "$CEGATAN_CONF" ]; then
    cp "$SCRIPT_DIR/configs/cegatan.conf.example" "$CEGATAN_CONF"
    ganti "$CEGATAN_CONF" "listen" "$MGMT_IP"
    ganti "$CEGATAN_CONF" "service_ips" "${MGMT_IP},${MGMT_IP}"
    ganti "$CEGATAN_CONF" "allowlist" "127.0.0.1/32,::1/128,${MGMT_NETWORK}"
    ganti "$CEGATAN_CONF" "mgmt_networks" "$MGMT_NETWORK"
    ganti "$CEGATAN_CONF" "slave_host" "$SLAVE_HOST"
    ganti "$CEGATAN_CONF" "slave_user" "$SLAVE_USER"
    ganti "$CEGATAN_CONF" "appliance_host" "$MGMT_IP"
    [ "$DOMAINS_ISP_URL" != "$DOMAINS_ISP_DEFAULT" ] \
        && ganti "$CEGATAN_CONF" "url" "$DOMAINS_ISP_URL"
    # Perhatian: pola "url" di atas cocok dengan baris "url =" (bagian
    # [domains_isp]) -- di example hanya ada satu baris itu. Verifikasi:
    grep -c "^url = " "$CEGATAN_CONF" | grep -qx 1 \
        || warn "cek manual: baris url di $CEGATAN_CONF tidak tepat satu"
elif [ "$TIMPA_MGMT" = "ya" ]; then
    backup_file "$CEGATAN_CONF"
    ganti "$CEGATAN_CONF" "listen" "$MGMT_IP"
    ganti "$CEGATAN_CONF" "service_ips" "${MGMT_IP},${MGMT_IP}"
    ganti "$CEGATAN_CONF" "allowlist" "127.0.0.1/32,::1/128,${MGMT_NETWORK}"
    ganti "$CEGATAN_CONF" "mgmt_networks" "$MGMT_NETWORK"
    ganti "$CEGATAN_CONF" "slave_host" "$SLAVE_HOST"
    ganti "$CEGATAN_CONF" "slave_user" "$SLAVE_USER"
    ganti "$CEGATAN_CONF" "appliance_host" "$MGMT_IP"
    msg "cegatan.conf diperbarui dari jawaban baru (backup dibuat)"
else
    msg "cegatan.conf sudah ada -- dipertahankan (hanya api_key diisi bila kosong)"
fi
chown root:cegatan "$CEGATAN_CONF"
# Mode 660 (bukan 640): dashboard (user cegatan) HARUS bisa menulis
# bagian [sinkhole] di file ini (menu Pengaturan -> Halaman Labuh).
# Grup cegatan sudah bisa membaca secret di file ini; yang baru hanya
# hak tulis grup untuk user dashboard itu sendiri (bukan others).
chmod 660 "$CEGATAN_CONF"

# ---------------------------------------------------------- deploy scripts
msg "== Deploy scripts sync + merge =="
for s in sync-kominfo-axfr.sh sync-domains-isp.sh rtbh-merge.sh \
         sync-custom-blacklist.sh merge-blacklist.sh reload-dnsdist \
         sync-from-main.sh sync-direct-slave.sh \
         check-direct-fallback.sh alert-check.py dnstap-collector.py; do
    if [ -f "$SCRIPT_DIR/scripts/$s" ]; then
        cp "$SCRIPT_DIR/scripts/$s" "/opt/cegatan/scripts/$s"
        chmod 755 "/opt/cegatan/scripts/$s"
    else
        warn "scripts/$s TIDAK ADA di repo -- tidak ter-deploy"
        [ "$s" = "merge-blacklist.sh" ] && warn "merge-blacklist.sh belum ada: blacklist gabungan (SATU trustpositif.cdb) TIDAK akan jalan sampai script ini ditambahkan + install.sh dijalankan ulang"
    fi
done
cp "$SCRIPT_DIR/scripts/lib/common.sh" /opt/cegatan/scripts/lib/common.sh 2>/dev/null \
    || { mkdir -p /opt/cegatan/scripts/lib; cp "$SCRIPT_DIR/scripts/lib/common.sh" /opt/cegatan/scripts/lib/common.sh; }
chmod 644 /opt/cegatan/scripts/lib/common.sh
# Jembatan nama: dashboard memanggil helper "sync-custom <nama-sumber>";
# script ini menerima argumen nama itu (mode satu sumber) dan symlink
# di bawah adalah nama yang dipanggil dashboard.
ln -sf /opt/cegatan/scripts/sync-custom-blacklist.sh /opt/cegatan/scripts/sync-custom
ok "scripts ter-deploy"

# -------------------------------------------------------- deploy dashboard
msg "== Deploy dashboard =="
cp -a "$SCRIPT_DIR/dashboard/." /opt/cegatan/dashboard/
chown -R root:root /opt/cegatan/dashboard
find /opt/cegatan/dashboard -type d -exec chmod 755 {} +
find /opt/cegatan/dashboard -type f -exec chmod 644 {} +
python3 -m py_compile /opt/cegatan/dashboard/app.py /opt/cegatan/dashboard/lib/*.py \
    || die "py_compile dashboard gagal -- periksa kode dashboard"
ok "dashboard ter-deploy"

# --------------------------------------------------------- deploy systemd
msg "== Deploy unit systemd =="
for u in cegatan-dashboard.service cegatan-sync-kominfo.service \
         cegatan-sync-kominfo.timer cegatan-sync-kominfo-manual.service \
         cegatan-sync-domains-isp.service \
         cegatan-sync-domains-isp.timer cegatan-rtbh-merge.service \
         cegatan-rtbh-merge.timer cegatan-sync-custom.service \
         cegatan-sync-custom.timer cegatan-prune-sync-runs.service \
         cegatan-prune-sync-runs.timer; do
    [ -f "$SCRIPT_DIR/systemd/$u" ] || die "systemd/$u hilang di repo"
    cp "$SCRIPT_DIR/systemd/$u" "/etc/systemd/system/$u"
    chmod 644 "/etc/systemd/system/$u"
done
# Drop-in BIRD: pasang 192.0.2.1/32 di lo sebelum BIRD start.
# Nexthop statis BIRD HARUS on-link: tanpa alamat ini di lo, route RTBH
# via 192.0.2.1 ditolak diam-diam (tabel rtbh4 kosong). "-" di depan
# perintah = abaikan bila alamat sudah ada (idempotent).
mkdir -p /etc/systemd/system/bird.service.d
cat > /etc/systemd/system/bird.service.d/cegatan.conf <<'EOF'
# Cegatan: nexthop blackhole 192.0.2.1 harus on-link (di lo) agar route
# statis RTBH diterima BIRD. Dibuat install.sh; jangan hapus.
[Service]
ExecStartPre=-/usr/sbin/ip address add 192.0.2.1/32 dev lo
EOF
chmod 644 /etc/systemd/system/bird.service.d/cegatan.conf
# Drop-in dnsdist: batas file descriptor (log startup memperingatkan
# kebutuhan >10053 fd, bawaan 4096).
# SENGAJA TANPA ExecReload: dnsdist 1.7.3 dengan --supervised MATI bila
# menerima SIGHUP (dibuktikan 5 Des 2026 di mesin baru: `systemctl
# reload` rc=0 tapi proses "killed, signal=HUP", DNS mati; config lama
# pun sama -- bukan salah config). Karena itu reload dilakukan dengan
# `systemctl restart dnsdist` lewat helper scripts/reload-dnsdist
# (sudoers + shim hanya mengizinkan "restart dnsdist"). JANGAN tambah
# ExecReload ke sini: itu membuat `systemctl reload` membunuh dnsdist.
mkdir -p /etc/systemd/system/dnsdist.service.d
cat > /etc/systemd/system/dnsdist.service.d/cegatan.conf <<'EOF'
# Cegatan: naikkan batas fd (dnsdist memperingatkan kebutuhan >10053).
# JANGAN tambah RuntimeDirectory=dnsdist di sini: systemd menghapus
# isi RuntimeDirectory saat service stop — socket dnstap
# /run/dnsdist/dnstap.sock (dibuat collector, bukan dnsdist) ikut
# terhapus tiap restart dnsdist, dan dnsdist tidak bisa connect lagi.
# Direktori /run/dnsdist dibuat oleh cegatan-dnstap-collector sendiri.
[Service]
LimitNOFILE=65535
EOF
chmod 644 /etc/systemd/system/dnsdist.service.d/cegatan.conf
# Pasang alamat blackhole sekarang (sekali jalan; drop-in menjaga tiap boot).
/usr/sbin/ip address add 192.0.2.1/32 dev lo 2>/dev/null \
    || ip address show dev lo | grep -q '192\.0\.2\.1/32' \
    || warn "gagal memasang 192.0.2.1/32 di lo -- periksa manual (ip address add 192.0.2.1/32 dev lo)"
ok "unit systemd ter-deploy"

# ------------------------------------------- manajemen log (WAJIB, 2026-12-09)
# Logrotate + batas journal + prune sync-runs adalah bagian WAJIB instalasi
# (bukan langkah opsional, bukan flag): tanpa ini /var/log/bird.log,
# /var/log/cegatan/*.log dan journal systemd tumbuh tanpa batas.
#   * logrotate: configs/logrotate-cegatan -> /etc/logrotate.d/cegatan
#   * journal: drop-in SystemMaxUse=1G + restart journald + vacuum awal
#   * prune: timer mingguan cegatan-prune-sync-runs (unit sudah di-deploy
#     di loop systemd di atas; di sini hanya di-enable).
# Idempotent: file yang sudah ada ditimpa dengan isi repo yang sama;
# restart journald aman (tidak me-restart service lain); vacuum hanya
# menghapus journal arsip TERLAMA sampai di bawah 1G.
msg "== Manajemen log (logrotate + batas journal + prune sync-runs) =="
command -v logrotate >/dev/null 2>&1 \
    || die "logrotate tidak terpasang (harus ikut di apt install) -- instalasi dihentikan, JANGAN lanjut tanpa logrotate"
[ -f "$SCRIPT_DIR/configs/logrotate-cegatan" ] \
    || die "configs/logrotate-cegatan hilang di repo"
cp "$SCRIPT_DIR/configs/logrotate-cegatan" /etc/logrotate.d/cegatan
chmod 644 /etc/logrotate.d/cegatan
logrotate -d /etc/logrotate.d/cegatan >/dev/null 2>&1 \
    || die "logrotate -d /etc/logrotate.d/cegatan gagal -- periksa config"
[ -f "$SCRIPT_DIR/configs/journald-cegatan.conf" ] \
    || die "configs/journald-cegatan.conf hilang di repo"
mkdir -p /etc/systemd/journald.conf.d
cp "$SCRIPT_DIR/configs/journald-cegatan.conf" /etc/systemd/journald.conf.d/cegatan.conf
chmod 644 /etc/systemd/journald.conf.d/cegatan.conf
# daemon-reload WAJIB di sini (bukan cuma di akhir installer): unit prune
# baru disalin di loop systemd di atas, dan systemd belum mengenalnya
# sebelum reload -- `enable --now` tanpa reload akan gagal.
systemctl daemon-reload \
    || die "systemctl daemon-reload gagal (manajemen log)"
systemctl restart systemd-journald \
    || die "restart systemd-journald gagal"
journalctl --vacuum-size=1G >/dev/null 2>&1 \
    || warn "journalctl --vacuum-size=1G gagal -- journal tetap di atas 1G, periksa manual"
systemctl enable --now cegatan-prune-sync-runs.timer \
    || die "enable cegatan-prune-sync-runs.timer gagal"
ok "manajemen log terpasang (logrotate + journal max 1G + prune sync-runs mingguan)"

# ----------------------------------------------------------- file-file awal
msg "== File awal (ACL, whitelist, sumber RTBH, manifest) =="
# (L9) Mode file: 640 untuk semua file di bawah ini -- hanya CDB
# (644, dibaca _dnsdist) dan root.key (664, trust anchor publik) yang
# tetap longgar. acl.conf/whitelist.lua: pemilik cegatan (ditulis
# dashboard), grup _dnsdist (dibaca dnsdist saat check-config/reload).
# rtbh-sources + gabungan + manifest: grup cegatan (dibaca dashboard
# untuk panel info); custom.conf + custom-sources.json milik cegatan.
# CATATAN: dashboard atomic_write() saat ini memaksa mode 644 saat
# menulis ulang acl.conf/whitelist.lua/custom.conf -- mode 640 di sini
# adalah keadaan awal yang benar; perbaikan atomic_write milik
# subagent dashboard (lihat laporan perbaikan).
tulis_acl_awal() {
    cat > /etc/dnsdist/acl.conf <<EOF
-- ACL awal (ditulis install.sh; dikelola dashboard, menu Klien dan ACL).
addACL("127.0.0.1/32")
addACL("${MGMT_NETWORK}")
EOF
}
if [ ! -f /etc/dnsdist/acl.conf ]; then
    tulis_acl_awal
elif [ "$TIMPA_MGMT" = "ya" ] && [ -n "$LAMA_NET" ]; then
    # (M11) Ganti HANYA baris jaringan manajemen lama dengan yang baru
    # (pencocokan string persis via Python); entri operator lain
    # (subnet pelanggan) DIPERTAHANKAN -- jangan tulis ulang file.
    backup_file /etc/dnsdist/acl.conf
    python3 - "$LAMA_NET" "$MGMT_NETWORK" /etc/dnsdist/acl.conf <<'PYEOF'
import sys
lama, baru, path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path) as fh:
    isi = fh.read()
lama_baris = 'addACL("%s")' % lama
baru_baris = 'addACL("%s")' % baru
if lama_baris in isi:
    isi = isi.replace(lama_baris, baru_baris, 1)
elif baru_baris not in isi:
    isi = isi.rstrip("\n") + "\n" + baru_baris + "\n"
with open(path, "w") as fh:
    fh.write(isi)
PYEOF
    msg "acl.conf: jaringan manajemen lama diganti dengan $MGMT_NETWORK (entri lain dipertahankan)"
fi
[ -f /etc/dnsdist/whitelist.lua ] || cat > /etc/dnsdist/whitelist.lua <<'EOF'
-- Whitelist awal: node kosong (ditulis install.sh; dikelola dashboard).
-- JANGAN buat node lain di sini: dnsdist.conf memakai global "whitelist".
whitelist = newSuffixMatchNode()
EOF
chown cegatan:_dnsdist /etc/dnsdist/acl.conf /etc/dnsdist/whitelist.lua
chmod 640 /etc/dnsdist/acl.conf /etc/dnsdist/whitelist.lua
[ -f /etc/cegatan/custom-sources.json ] || printf '%s' '[]' > /etc/cegatan/custom-sources.json
chown cegatan:cegatan /etc/cegatan/custom-sources.json
chmod 640 /etc/cegatan/custom-sources.json
for f in kominfo.conf domains-isp.conf; do
    [ -f "/etc/bird/rtbh-sources/$f" ] || : > "/etc/bird/rtbh-sources/$f"
    chown root:cegatan "/etc/bird/rtbh-sources/$f"
    chmod 640 "/etc/bird/rtbh-sources/$f"
done
[ -f /etc/bird/rtbh-sources/custom.conf ] || : > /etc/bird/rtbh-sources/custom.conf
chown cegatan:cegatan /etc/bird/rtbh-sources/custom.conf
chmod 640 /etc/bird/rtbh-sources/custom.conf
[ -f /etc/bird/kominfo_blackhole.conf ] || : > /etc/bird/kominfo_blackhole.conf
chown root:cegatan /etc/bird/kominfo_blackhole.conf
chmod 640 /etc/bird/kominfo_blackhole.conf
[ -f /var/lib/cegatan/lists/merge-manifest.json ] \
    || printf '%s' '{}' > /var/lib/cegatan/lists/merge-manifest.json
chown root:cegatan /var/lib/cegatan/lists/merge-manifest.json
chmod 640 /var/lib/cegatan/lists/merge-manifest.json
ok "file awal siap"

# ------------------------------------------------- secret dnsdist + CDB awal
msg "== Secret dnsdist + CDB awal =="
# Secret dibuat acak dari /dev/urandom, TANPA newline di akhir file, dan
# TIDAK PERNAH dicetak. Tiga file: api.key (API statistik dashboard),
# webserver.key (password web UI), console.key (konsol dnsdist).
# api_key yang sama ditulis ke [dnsdist] api_key di cegatan.conf.
for k in api webserver console; do
    f="/etc/dnsdist/${k}.key"
    if [ ! -f "$f" ]; then
        # (M9) Jendela 644 ditutup: temp file dibuat dengan umask 077
        # (mode 600) lalu di-chmod 640 SEBELUM mv -- secret tidak
        # pernah terlihat mode 644 walau sesaat.
        (umask 077; head -c 24 /dev/urandom | base64 -w0 > "$f.tmp")
        chmod 640 "$f.tmp"
        mv "$f.tmp" "$f"
        chown root:_dnsdist "$f"
        ok "secret dibuat: $f (mode 640 root:_dnsdist)"
    fi
done
API_KEY="$(cat /etc/dnsdist/api.key)"
[ -n "$API_KEY" ] || die "/etc/dnsdist/api.key kosong"
# api_key di cegatan.conf HARUS sama dengan isi /etc/dnsdist/api.key
# (file adalah sumber kebenaran dnsdist; dashboard mengirimkannya sebagai
# header X-Api-Key). ganti() menimpa nilai lama; bila barisnya tidak ada
# sama sekali, sisipkan di bawah [dnsdist].
ganti "$CEGATAN_CONF" "api_key" "$API_KEY"
if ! grep -q "^api_key = " "$CEGATAN_CONF"; then
    sed -i "/^\[dnsdist\]/a api_key = $(sed_escape "$API_KEY")" "$CEGATAN_CONF"
fi
grep -q "^api_key = " "$CEGATAN_CONF" || die "gagal menulis api_key ke $CEGATAN_CONF"
chown root:cegatan "$CEGATAN_CONF"; chmod 640 "$CEGATAN_CONF"
ok "api_key dnsdist ditulis ke $CEGATAN_CONF"
# CDB placeholder kosong agar dnsdist bisa start sebelum sync pertama.
# File HARUS mode 644 (pernah gagal total saat 640: _dnsdist tak bisa baca).
if [ ! -f /var/lib/dnsdist/trustpositif.cdb ]; then
    command -v cdb >/dev/null 2>&1 || die "binary cdb tidak ada (paket tinycdb)"
    # cdb -c butuh input diakhiri baris kosong; stdin benar-benar kosong
    # ditolak ("bad format"). Satu baris kosong = CDB kosong yang valid.
    printf '\n' | cdb -c /var/lib/dnsdist/trustpositif.cdb \
        || die "gagal membuat CDB placeholder kosong"
    chmod 644 /var/lib/dnsdist/trustpositif.cdb
    ok "CDB placeholder kosong dibuat (mode 644)"
fi

# ------------------------------------------------- kunci Unbound + anchor
msg "== Kunci kontrol Unbound + trust anchor DNSSEC =="
if [ ! -f /etc/unbound/unbound_control.key ]; then
    (cd /etc/unbound && unbound-control-setup) \
        || die "unbound-control-setup gagal"
    ok "kunci unbound-control dibuat"
fi
# Kunci KONTROL (dipakai unbound-control via sudo sebagai root) HARUS
# 600 root:root -- klaim README soal mode ini sebelumnya tidak
# dibuktikan installer (audit: "Perlu verifikasi" #4). Kunci SERVER
# (unbound_server.key) JANGAN diubah: dibaca daemon sebagai unbound.
chown root:root /etc/unbound/unbound_control.key /etc/unbound/unbound_control.pem 2>/dev/null \
    || warn "chown unbound_control.key/.pem gagal"
chmod 600 /etc/unbound/unbound_control.key /etc/unbound/unbound_control.pem 2>/dev/null \
    || warn "chmod 600 unbound_control.key/.pem gagal"
if [ ! -f /var/lib/unbound/root.key ]; then
    mkdir -p /var/lib/unbound
    # unbound-anchor adalah paket TERPISAH (wajib diinstall eksplisit).
    unbound-anchor -a /var/lib/unbound/root.key \
        || die "unbound-anchor gagal -- periksa koneksi (butuh unduh anchor)"
    ok "trust anchor dibuat"
fi
# root.key HARUS bisa dibaca user unbound (pernah gagal Permission denied
# saat mode 660 root:root). 664 root:unbound = baca + update anchor.
chown root:unbound /var/lib/unbound/root.key 2>/dev/null \
    || warn "chown root.key gagal"
chmod 664 /var/lib/unbound/root.key 2>/dev/null \
    || warn "chmod root.key gagal"

# ------------------------------------------- kunci relay appliance -> host relay
# Key ini dibuat DI APPLIANCE untuk SSH appliance -> host relay (tombol
# "Sync sekarang" manual dashboard -- fitur mendatang). PUBKEY dicetak di
# akhir instalasi + perintah menambahkannya ke host relay.
if [ ! -f /etc/cegatan/relay_ssh_key ]; then
    ssh-keygen -t ed25519 -f /etc/cegatan/relay_ssh_key -N "" \
        -C "cegatan-relay@$(hostname)" >/dev/null \
        || die "ssh-keygen relay gagal"
    chown cegatan:cegatan /etc/cegatan/relay_ssh_key /etc/cegatan/relay_ssh_key.pub
    chmod 600 /etc/cegatan/relay_ssh_key
    chmod 644 /etc/cegatan/relay_ssh_key.pub
    ok "kunci relay dibuat: /etc/cegatan/relay_ssh_key (path tercatat di [relay] relay_ssh_key)"
fi

# ------------------------------------------- gate paksa relay host -> appliance
# (H8b) Script gate untuk authorized_keys DI APPLIANCE (bukan host relay):
# pubkey relay host didaftarkan dengan
#   command="/opt/cegatan/bin/cegatan-relay-gate",...,restrict
# sehingga key itu HANYA bisa menjalankan perintah yang dipakai
# sync-kominfo-axfr.sh (scp daftar, scp status, mkdir, merge).
# Perintah lain ditolak. scp HARUS mode legacy (scp -O): scp modern
# (SFTP, default OpenSSH 9+) meminta subsystem sftp yang tidak
# membawa SSH_ORIGINAL_COMMAND sehingga gate menolaknya -- relay
# harus memakai "scp -O" (lihat install-relay.sh + README).
# Jalur di gate HARUS sama dengan [relay] appliance_domains_file di
# cegatan.conf (host relay + appliance); bila diubah, perbarui gate ini juga.
cat > /opt/cegatan/bin/cegatan-relay-gate <<'GATEEOF'
#!/bin/sh
# cegatan-relay-gate -- forced command untuk key relay host -> appliance (H8).
# Dipanggil sshd sebagai command= paksa. Hanya 5 perintah yang diizinkan
# (dipakai sync-kominfo-axfr.sh); sisanya DITOLAK. Perintah merge
# divalidasi bentuknya lalu langkahnya dijalankan ulang TANPA eval --
# perintah asli tidak pernah dieksekusi mentah.
DOMAINS_FILE="/var/lib/cegatan/lists/kominfo-domains.txt"
STAGING_FILE="${DOMAINS_FILE}.new"
STATUS_FILE="/var/lib/cegatan/sync-status.json"
MERGE_SCRIPT="/opt/cegatan/scripts/merge-blacklist.sh"

deny() {
    echo "cegatan-relay-gate: perintah tidak diizinkan: ${SSH_ORIGINAL_COMMAND:-<subsystem/kosong>}" >&2
    echo "cegatan-relay-gate: hanya scp daftar/status + mkdir + merge yang diizinkan (scp harus mode legacy: scp -O)" >&2
    exit 1
}

cmd="${SSH_ORIGINAL_COMMAND:-}"
case "$cmd" in
    "scp -t $STAGING_FILE")
        exec /usr/bin/scp -t "$STAGING_FILE"
        ;;
    "scp -t $STATUS_FILE")
        exec /usr/bin/scp -t "$STATUS_FILE"
        ;;
    "mkdir -p /var/lib/cegatan")
        exec /bin/mkdir -p /var/lib/cegatan
        ;;
    "mkdir -p /var/lib/cegatan && test -w /var/lib/cegatan")
        mkdir -p /var/lib/cegatan && test -w /var/lib/cegatan
        exit $?
        ;;
esac

# REMOTE_CMD merge dari sync-kominfo-axfr.sh (bentuk persis, M15 printf %q):
#   set -e; mkdir -p "$(dirname <DOMAINS>)"; test "$(sha256sum <STAGING> | awk '{print $1}')" = <sha64hex>; mv <STAGING> <DOMAINS>; <MERGE_SCRIPT>
#   (sha TIDAK dikutip -- printf %q tidak menambah kutip untuk heksadesimal)
head="set -e; mkdir -p \"\$(dirname $DOMAINS_FILE)\"; test \"\$(sha256sum $STAGING_FILE | awk '{print \$1}')\" = "
tail="; mv $STAGING_FILE $DOMAINS_FILE; $MERGE_SCRIPT"
case "$cmd" in
    "$head"*"$tail") ;;
    *) deny ;;
esac
# Ambil token sha di antara "= " dan "; mv", lalu validasi ketat.
rest="${cmd#*= }"
sha="${rest%%;*}"
case "$sha" in
    *[!0-9a-f]*|'') deny ;;
esac
[ "${#sha}" = 64 ] || deny
[ "$cmd" = "${head}${sha}${tail}" ] || deny
# Jalankan langkahnya (tanpa eval): staging harus ada, sha harus cocok.
mkdir -p "$(dirname "$DOMAINS_FILE")"
[ -f "$STAGING_FILE" ] || { echo "cegatan-relay-gate: staging tidak ada: $STAGING_FILE" >&2; exit 1; }
aktual="$(sha256sum "$STAGING_FILE" | awk '{print $1}')"
[ "$aktual" = "$sha" ] || { echo "cegatan-relay-gate: sha256 staging tidak cocok" >&2; exit 1; }
mv "$STAGING_FILE" "$DOMAINS_FILE"
exec "$MERGE_SCRIPT"
GATEEOF
chmod 755 /opt/cegatan/bin/cegatan-relay-gate
ok "gate relay terpasang: /opt/cegatan/bin/cegatan-relay-gate"

# ------------------------------------------------------- shim + sudoers
# Dashboard jalan sebagai user cegatan dan memanggil birdc / unbound-control
# / systemctl dengan nama polos. Shim di /opt/cegatan/bin (paling depan di
# PATH service) hanya meneruskan perintah yang diizinkan.
#
# PENTING (ditemukan 5 Des 2026): shim birdc/unbound-control DULU memakai
# sudo, tapi sudo TIDAK JALAN dari proses dashboard -- unit dashboard
# memakai ProtectKernelTunables + ProtectHostname + RestrictAddressFamilies
# + SystemCallFilter dan systemd 252 (Debian 12) otomatis menyalakan
# NoNewPrivileges untuk proses itu (dibuktikan dengan bisect: tiga opsi
# pertama masing-masing sendiri membuat NoNewPrivs: 1; SystemCallFilter
# sendiri tidak, tapi + salah satu opsi namespace lain juga membuat 1;
# NoNewPrivileges=no eksplisit tidak bisa menimpa).
# Akibatnya sudo menolak ("no new privileges flag is set"), bird_status +
# unbound_stats selalu "unavailable" dan dashboard menampilkan
# "Tidak diketahui" untuk BIRD2, Sesi BGP, dan statistik Unbound.
# Perbaikan dua lapis:
#   1. Unit dashboard (systemd/cegatan-dashboard.service) TIDAK LAGI
#      memakai keempat opsi di atas -- NoNewPrivileges hilang, sudo jalan
#      lagi (termasuk shim systemctl untuk reload dnsdist).
#   2. Shim birdc/unbound-control tetap dijalankan LANGSUNG (tanpa sudo)
#      -- keduanya read-only -- dan akses diberikan lewat grup + izin
#      file (lihat di bawah). Jadi statistik tetap jalan walau unit
#      dijalankan di systemd yang masih memaksa NoNewPrivileges.
# Shim tetap memvalidasi argumen, jadi perintah di luar daftar ditolak.
msg "== Shim + sudoers dashboard =="
BIRDC_BIN="$(command -v birdc || echo /usr/sbin/birdc)"
UNBOUNDCTL_BIN="$(command -v unbound-control || echo /usr/sbin/unbound-control)"
SYSTEMCTL_BIN="$(command -v systemctl || echo /usr/bin/systemctl)"
SUDO_BIN="$(command -v sudo || echo /usr/bin/sudo)"
cat > /opt/cegatan/bin/birdc <<EOF
#!/bin/sh
# Shim cegatan: hanya perintah BIRD yang dipakai dashboard.
# Dijalankan LANGSUNG tanpa sudo (sudo terblokir NoNewPrivileges di
# proses dashboard); akses socket via grup "bird" (lihat bawah).
case " \$* " in
  *" show protocols "*|*" show route table rtbh4 count "*|*" configure "*)
    exec $BIRDC_BIN "\$@"
    ;;
esac
echo "cegatan-birdc: perintah tidak diizinkan: \$*" >&2
exit 1
EOF
cat > /opt/cegatan/bin/unbound-control <<EOF
#!/bin/sh
# Shim cegatan: hanya statistik Unbound.
# Dijalankan LANGSUNG tanpa sudo (alasan sama seperti birdc); akses
# sertifikat kontrol via grup "unbound" (lihat bawah).
# Izinkan "stats_noreset" (dipakai collectors.unbound_stats -- "stats"
# mereset counter tiap dibaca sehingga angka berfluktuasi) dan "stats"
# (kompatibilitas).
case " \$* " in
  *" stats_noreset "*|*" stats "*)
    exec $UNBOUNDCTL_BIN "\$@"
    ;;
esac
echo "cegatan-unbound-control: perintah tidak diizinkan: \$*" >&2
exit 1
EOF
cat > /opt/cegatan/bin/systemctl <<EOF
#!/bin/sh
# Shim cegatan: hanya restart dnsdist + start sync manual.
# CATATAN (ditemukan 5 Des 2026): "reload dnsdist" SENGAJA TIDAK
# diizinkan -- dnsdist 1.7.3 dengan --supervised MATI bila menerima
# SIGHUP (proses "killed, signal=HUP", DNS mati; dibuktikan dengan
# config lama maupun baru). Reload dilakukan sebagai restart singkat
# (~2 dtk, dapat diterima di mesin testing) lewat helper
# scripts/reload-dnsdist. JANGAN izinkan "reload" di sini.
# "start cegatan-sync-kominfo-manual.service" diizinkan untuk tombol
# "Sync langsung (tanpa relay)" di dashboard: service itu jalan di
# luar sandbox dashboard (User=root, ReadWritePaths sendiri) sehingga
# script sync bisa menulis /var/lib/dnsdist + /var/lock/cegatan +
# /root/.ssh — yang TIDAK BISA bila script dijalankan langsung sebagai
# anak dashboard (mount namespace read-only, dibuktikan 6 Des 2026).
case " \$* " in
  *" restart dnsdist "*|*" start cegatan-sync-kominfo-manual.service "*)
    exec $SUDO_BIN $SYSTEMCTL_BIN "\$@"
    ;;
esac
echo "cegatan-systemctl: perintah tidak diizinkan: \$*" >&2
exit 1
EOF
chmod 755 /opt/cegatan/bin/birdc /opt/cegatan/bin/unbound-control /opt/cegatan/bin/systemctl
cat > /etc/sudoers.d/cegatan-dashboard <<EOF
# Cegatan: izinkan user dashboard menjalankan perintah tertentu sebagai root.
# Dibuat install.sh. JANGAN tambah perintah tanpa meninjau shim di /opt/cegatan/bin.
cegatan ALL=(root) NOPASSWD: $BIRDC_BIN show protocols, $BIRDC_BIN show route table rtbh4 count, $BIRDC_BIN configure, $UNBOUNDCTL_BIN stats, $UNBOUNDCTL_BIN stats_noreset, $SYSTEMCTL_BIN restart dnsdist, $SYSTEMCTL_BIN start cegatan-sync-kominfo-manual.service
EOF
chmod 440 /etc/sudoers.d/cegatan-dashboard
visudo -cf /etc/sudoers.d/cegatan-dashboard >/dev/null \
    || die "validasi sudoers gagal -- periksa /etc/sudoers.d/cegatan-dashboard"
ok "shim + sudoers terpasang (validasi visudo lolos)"

# Akses langsung (tanpa sudo) untuk birdc/unbound-control dari user cegatan.
# Shim di atas menjalankan biner asli langsung, jadi user cegatan butuh:
#   - anggota grup "bird": socket /run/bird/bird.ctl mode 660 bird:bird
#   - anggota grup "unbound": sertifikat kontrol mode 640 root:unbound
# Tanpa ini bird_status + unbound_stats selalu "unavailable".
msg "== Akses grup dashboard ke birdc/unbound-control =="
if getent group bird >/dev/null 2>&1; then
    usermod -a -G bird cegatan && ok "cegatan masuk grup bird"
else
    warn "grup bird tidak ada -- lewati (birdc tetap butuh sudo)"
fi
if getent group unbound >/dev/null 2>&1; then
    usermod -a -G unbound cegatan && ok "cegatan masuk grup unbound"
else
    warn "grup unbound tidak ada -- lewati"
fi
for f in /etc/unbound/unbound_control.key /etc/unbound/unbound_control.pem \
         /etc/unbound/unbound_server.pem; do
    if [ -f "$f" ]; then
        chgrp unbound "$f" 2>/dev/null || true
        chmod 640 "$f" 2>/dev/null || true
    fi
done
ok "izin sertifikat kontrol unbound disesuaikan (640 root:unbound bila ada)"

# -------------------------------------------------------- validasi config
msg "== Validasi config =="
DNSDIST_BIN="$(command -v dnsdist || true)"
if [ -n "$DNSDIST_BIN" ]; then
    # Validasi SEBAGAI _dnsdist: membuktikan secret + acl + whitelist +
    # CDB bisa dibaca user yang menjalankan daemon (pernah gagal di sini
    # saat acl.conf 600 / direktori /var/lib/dnsdist 2770).
    if command -v runuser >/dev/null 2>&1; then
        runuser -u _dnsdist -- "$DNSDIST_BIN" --check-config -C "$DNSDIST_CONF" \
            || die "dnsdist --check-config (sebagai _dnsdist) gagal"
    else
        "$DNSDIST_BIN" --check-config -C "$DNSDIST_CONF" \
            || die "dnsdist --check-config gagal"
    fi
    ok "dnsdist.conf valid"
else
    warn "binary dnsdist tidak ada -- validasi dilewati (instalasi lanjut)"
fi
if command -v unbound-checkconf >/dev/null 2>&1; then
    if [ -f /etc/unbound/unbound.conf ]; then
        unbound-checkconf /etc/unbound/unbound.conf \
            || die "unbound-checkconf (config gabungan) gagal"
    else
        unbound-checkconf "$UNBOUND_FRAG" \
            || die "unbound-checkconf (fragment) gagal"
    fi
    ok "unbound.conf valid"
else
    warn "unbound-checkconf tidak ada -- validasi dilewati"
fi
BIRD_BIN="$(command -v bird || command -v bird2 || true)"
if [ -n "$BIRD_BIN" ]; then
    "$BIRD_BIN" -p -c "$BIRD_CONF" || die "bird -p gagal -- periksa $BIRD_CONF"
    ok "bird.conf valid (parse)"
else
    warn "binary bird/bird2 tidak ada -- validasi dilewati"
fi

# ------------------------------------------------- dashboard: cek + admin
msg "== Dashboard: validasi config + buat/reset admin =="
# (L10) app.py --check-config gagal = instalasi GAGAL: dashboard adalah
# penentu (bila config-nya rusak, instalasi tidak boleh dinyatakan
# sukses lalu lanjut). Output pemeriksaan ditulis ke file tetap di
# /var/lib/cegatan (bukan /tmp -- nama tetap di /tmp rawan symlink).
# (L12) File memakai path tetap di direktori milik cegatan, bukan mktemp.
if ! runuser -u cegatan -- /usr/bin/python3 /opt/cegatan/dashboard/app.py \
        --config "$CEGATAN_CONF" --check-config >/var/lib/cegatan/check-config.json 2>&1; then
    cat /var/lib/cegatan/check-config.json >&2 || true
    die "app.py --check-config gagal (lihat /var/lib/cegatan/check-config.json) -- perbaiki config dashboard sebelum lanjut"
else
    ok "app.py --check-config lolos"
fi
# (M8) Password admin TIDAK BOLEH lewat "env VAR=..." di argv (terlihat
# di ps /proc/<pid>/cmdline). Jalurnya: tulis ke file sementara mode
# 600 milik root, baca isinya ke environment proses runuser TANPA
# menaruh nilai di argv, lalu hapus file (trap menjamin terhapus juga
# bila langkah ini gagal). app.py --create-admin membaca password dari
# env CEGATAN_ADMIN_PASSWORD (bukan argv) -- lihat dashboard/app.py.
ADMIN_PW_FILE="$(mktemp /root/.cegatan-admin-pw.XXXXXX)"
chmod 600 "$ADMIN_PW_FILE"
trap 'rm -f "$ADMIN_PW_FILE"' EXIT
(umask 077; printf '%s' "$ADMIN_PASSWORD" > "$ADMIN_PW_FILE")
CEGATAN_ADMIN_PASSWORD="$(cat "$ADMIN_PW_FILE")" runuser -u cegatan -- \
    /usr/bin/python3 /opt/cegatan/dashboard/app.py --config "$CEGATAN_CONF" \
    --create-admin --admin-user "$ADMIN_USER" \
    || die "gagal membuat/reset user admin dashboard"
rm -f "$ADMIN_PW_FILE"
trap - EXIT
unset ADMIN_PASSWORD CEGATAN_ADMIN_PASSWORD
ok "user admin '$ADMIN_USER' siap"

# ------------------------------------------------------------- firewall nftables
# (M10) Firewall host di dalam VM appliance (default-aktif; skip via
# env CEGATAN_FIREWALL=tidak). Aturan (chain input, default DROP):
#   * established/related + loopback + ICMP lolos.
#   * SSH 22/tcp terbuka -- akses host relay/VM tidak disentuh.
#   * DNS 53 (UDP+TCP) hanya dari set dns_clients -- diisi dari
#     /etc/dnsdist/acl.conf saat ini (127.0.0.1/32 + jaringan
#     manajemen + subnet lain yang sudah ada di ACL). Bila operator
#     menambah subnet pelanggan ke ACL via dashboard, tambahkan juga
#     ke set ini ("nft add element inet cegatan dns_clients { <CIDR> }")
#     atau jalankan install.sh ulang (set ditulis ulang dari ACL).
#   * BGP 179/tcp hanya dari jaringan manajemen (router ada di sana;
#     persempit ke IP router bila sudah diketahui -- ganti set
#     mgmt_nets pada aturan 179 dengan IP router).
#   * Dashboard 8080/tcp hanya dari jaringan manajemen.
#   * Output TIDAK difilter (Unbound butuh egress DNS ke root).
# Bila kernel tidak mendukung nft (mis. container), langkah ini hanya
# warn keras + lanjut -- firewall eksternal harus menutup celahnya.
msg "== Firewall nftables (M10) =="
if [ "${CEGATAN_FIREWALL:-ya}" = "tidak" ]; then
    warn "firewall nftables DILEWATI (CEGATAN_FIREWALL=tidak) -- pastikan firewall eksternal menutup 179/8080 dari jaringan yang tidak berhak"
else
    if ! command -v nft >/dev/null 2>&1; then
        apt-get install -y nftables 2>/dev/null \
            || warn "paket nftables gagal terpasang -- firewall tidak aktif"
    fi
    if command -v nft >/dev/null 2>&1; then
        NFT_CLIENTS="$(grep -oE 'addACL\("[^"]+"\)' /etc/dnsdist/acl.conf 2>/dev/null | sed 's/addACL("//;s/")//' | paste -sd, -)"
        [ -n "$NFT_CLIENTS" ] || NFT_CLIENTS="127.0.0.1/32,${MGMT_NETWORK}"
        cat > /etc/nftables.conf <<EOF
# nftables Cegatan -- dibuat install.sh (M10). JANGAN edit manual;
# jalankan install.sh ulang untuk menulis ulang dari ACL saat ini.
# Set dns_clients mengikuti /etc/dnsdist/acl.conf; bila ACL berubah
# via dashboard, tambahkan CIDR baru ke set ini (lihat install.sh).
# "flush ruleset" di bawah membuat file ini idempotent (tulis ulang =
# ganti seluruh ruleset; appliance ini dedicated, tidak ada ruleset
# lain yang harus dipertahankan).
flush ruleset
table inet cegatan {
    set dns_clients {
        type ipv4_addr
        flags interval
        elements = { $NFT_CLIENTS }
    }
    set mgmt_nets {
        type ipv4_addr
        flags interval
        elements = { $MGMT_NETWORK }
    }
    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        iif "lo" accept
        ip protocol icmp accept
        tcp dport 22 accept
        ip saddr @dns_clients tcp dport 53 accept
        ip saddr @dns_clients udp dport 53 accept
        ip saddr @mgmt_nets tcp dport 179 accept
        ip saddr @mgmt_nets tcp dport 8080 accept
        limit rate 5/minute log prefix "cegatan-drop: " drop
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
    }
    chain output {
        type filter hook output priority filter; policy accept;
    }
}
EOF
        if nft -c -f /etc/nftables.conf && nft -f /etc/nftables.conf; then
            systemctl enable nftables 2>/dev/null \
                || warn "systemctl enable nftables gagal -- aturan aktif sekarang tapi belum tentu persisten saat boot"
            ok "firewall nftables aktif (53 dari ACL, 179/8080 dari $MGMT_NETWORK, SSH 22 terbuka)"
        else
            warn "firewall nftables GAGAL diterapkan (kernel tidak mendukung nft?) -- lanjut TANPA firewall host; pastikan firewall eksternal menutup 179/8080"
        fi
    else
        warn "binary nft tidak ada -- firewall tidak aktif; pastikan firewall eksternal menutup 179/8080"
    fi
fi

# ---------------------------------------------------- enable + start service
msg "== Enable + start service =="
systemctl daemon-reload || die "systemctl daemon-reload gagal"
for svc in unbound bird dnsdist cegatan-dashboard; do
    systemctl enable --now "$svc" || die "gagal enable/start $svc (lihat: systemctl status $svc; journalctl -u $svc)"
done
for t in cegatan-sync-domains-isp.timer cegatan-rtbh-merge.timer cegatan-sync-custom.timer; do
    systemctl enable --now "$t" || die "gagal enable/start $t"
done
if [ "$SYNC_LOKAL" = "ya" ]; then
    systemctl enable --now cegatan-sync-kominfo.timer \
        || die "gagal enable/start cegatan-sync-kominfo.timer"
    warn "sync-kominfo lokal AKTIF -- pastikan relay host TIDAK dipasang (jangan keduanya)"
else
    systemctl disable --now cegatan-sync-kominfo.timer 2>/dev/null || true
    msg "timer sync-kominfo lokal NONAKTIF (jalur relay host)"
fi
for svc in unbound bird dnsdist cegatan-dashboard; do
    systemctl is-active --quiet "$svc" \
        || die "$svc tidak aktif setelah start (lihat: systemctl status $svc)"
done
ok "semua service aktif"

# ------------------------------------------------------------- smoke test
# Tes ringan: dnsdist harus menjawab query (bukan "no servers could be
# reached"). CDB masih kosong sebelum sync pertama, jadi jawaban yang
# diharapkan adalah hasil forward (bukan CNAME sinkhole).
if command -v dig >/dev/null 2>&1; then
    sleep 2
    if dig @127.0.0.1 google.com +time=5 +tries=1 +noall +comments 2>&1 \
            | grep -qE 'status: (NOERROR|SERVFAIL)'; then
        ok "smoke test DNS: dnsdist menjawab query (forward ke Unbound)"
    else
        warn "smoke test DNS belum mendapat jawaban -- periksa: dig @127.0.0.1 google.com ; systemctl status dnsdist unbound"
    fi
    # (M12) Uji validasi DNSSEC benar-benar aktif: dnssec-failed.org
    # adalah zona yang SENGAJA rusak -- resolver yang memvalidasi
    # HARUS menjawab SERVFAIL. Bila menjawab NOERROR, validasi mati
    # dan instalasi GAGAL (fail-closed). Bila tidak ada jawaban sama
    # sekali (timeout -- mis. tidak ada egress), uji tidak konklusif:
    # warn keras + operator wajib memeriksa manual
    # ("dig @127.0.0.1 dnssec-failed.org" harus SERVFAIL).
    # Catatan: SERVFAIL juga bisa berarti Unbound tidak bisa mencapai
    # root (bukan validasi aktif) -- karena itu uji ini hanya
    # dijalankan bila smoke test google.com di atas mendapat jawaban.
    if dig @127.0.0.1 google.com +time=5 +tries=1 +noall +comments 2>&1 \
            | grep -q 'status: NOERROR'; then
        DNSSEC_OUT="$(dig @127.0.0.1 dnssec-failed.org +time=10 +tries=2 +noall +comments 2>&1 || true)"
        if printf '%s' "$DNSSEC_OUT" | grep -q 'status: SERVFAIL'; then
            ok "validasi DNSSEC aktif (dnssec-failed.org ditolak SERVFAIL)"
        elif printf '%s' "$DNSSEC_OUT" | grep -q 'status: NOERROR'; then
            die "validasi DNSSEC TIDAK aktif: dnssec-failed.org terjawab NOERROR -- periksa trust anchor (/var/lib/unbound/root.key) dan config Unbound"
        else
            warn "uji DNSSEC tidak konklusif (tidak ada jawaban/timeout) -- periksa manual: dig @127.0.0.1 dnssec-failed.org harus SERVFAIL"
        fi
    else
        warn "uji DNSSEC dilewati (smoke test google.com tidak NOERROR -- periksa konektivitas Unbound dulu)"
    fi
fi

# (M10) Verifikasi socket yang listen + cetak untuk operator.
# Yang diharapkan: 53 di 0.0.0.0 (ACL dnsdist yang menegakkan siapa
# boleh bertanya, bukan bind), 179 HANYA di IP manajemen (strict
# bind), 8080 HANYA di IP manajemen, 8083/5199/5353/8953 loopback.
if command -v ss >/dev/null 2>&1; then
    msg "socket yang listen (ss -tulpn):"
    ss -tulpn 2>/dev/null | grep -vE '^State' || true
fi

# ---------------------------------------------------------- post-install
cat <<EOF

======================================================================
  INSTALASI CEGATAN SELESAI
======================================================================
  Dashboard : http://${MGMT_IP}:8080  (user admin: ${ADMIN_USER})
  DNS       : ${MGMT_IP}:53  (dnsdist -> Unbound 127.0.0.1:5353)
  RTBH/BGP  : AS 65001, community (65001,666), nexthop 192.0.2.1
              (peer BGP pasif menunggu router; periksa: birdc show protocols)
              Password BGP dibuat installer di /etc/bird/bgp_password (600,
              root-only) -- router HARUS memakai password yang sama +
              ttl security aktif. Jangan catat password di README/tiket.
  Firewall  : nftables aktif (53 hanya dari ACL, 179/8080 hanya dari
              jaringan manajemen, SSH 22 terbuka) -- lihat /etc/nftables.conf
  Config    : ${CEGATAN_CONF}
  Log sync  : journalctl -u cegatan-sync-domains-isp -u cegatan-rtbh-merge

  CATATAN: CDB blacklist masih KOSONG sampai sync pertama jalan.
  Jalankan sekali manual (atau tunggu timer):
    systemctl start cegatan-sync-domains-isp
    # lalu, setelah relay host terpasang: daftar Kominfo datang otomatis.

----------------------------------------------------------------------
  LANGKAH BERIKUTNYA (1): PASANG RELAY HOST (jalur sync Kominfo utama)
----------------------------------------------------------------------
  Appliance/VM TIDAK ada di allow-transfer zone slave Kominfo, jadi AXFR
  langsung dari appliance DITOLAK slave. Sync Kominfo harus lewat relay
  di host relay (host relay sudah punya key SSH ke slave). Di host relay, sebagai root:
    ./install-relay.sh
  (install-relay.sh menanyakan appliance_host dkk; lihat README bagian
  "Sinkronisasi otomatis slave Kominfo (relay host)".)

----------------------------------------------------------------------
  LANGKAH BERIKUTNYA (2): PRASYARAT SSH TIGA ARAH
----------------------------------------------------------------------
  (a) host relay -> slave Kominfo (sudah ada key ~/.ssh/id_rsa di host relay):
      Verifikasi dari host relay:
        ssh root@${SLAVE_HOST}
        # atau, bila ada alias host: ssh kominfo-slave
      Bila belum ada akses: pasang pubkey host relay ke slave
      (~/.ssh/authorized_keys di slave, user ${SLAVE_USER}).

  (b) host relay -> VM appliance (untuk dorong CDB/daftar Kominfo):
      (H8b) JANGAN pakai key umum ~/.ssh/id_rsa milik host relay -- pakai key
      KHUSUS relay yang dibuat install-relay.sh di host relay
      (~/.ssh/cegatan-relay-appliance, pubkey-nya
      ~/.ssh/cegatan-relay-appliance.pub). Daftarkan pubkey itu
      DI VM INI dengan command= paksa ke gate relay (gate terpasang
      installer di /opt/cegatan/bin/cegatan-relay-gate) -- key itu lalu
      HANYA bisa scp daftar/status + mkdir + merge, BUKAN shell root:
        echo 'command="/opt/cegatan/bin/cegatan-relay-gate",no-port-forwarding,no-agent-forwarding,no-pty,from="<IP-RELAY>",restrict $(cat ~/.ssh/cegatan-relay-appliance.pub)' >> ~/.ssh/authorized_keys
      Ganti <IP-RELAY> dengan IP host relay. CATATAN: gate hanya bekerja
      dengan scp mode LEGACY -- relay harus memakai "scp -O"
      (scp modern/SFTP tidak membawa SSH_ORIGINAL_COMMAND sehingga
      gate menolaknya; lihat install-relay.sh + README).

  (c) appliance -> host relay (tombol "Sync sekarang" manual dashboard;
      key sudah dibuat installer di appliance):
      Public key appliance (TAMBAHKAN ke ~/.ssh/authorized_keys di host relay):
        $(cat /etc/cegatan/relay_ssh_key.pub)
      (H8a) Perintah di host relay (sebagai root) -- key ini DIBATASI hanya
      untuk memicu sync (command= paksa + restrict + from=); key ini
      BUKAN shell root ke host relay:
        echo 'command="/opt/cegatan/scripts/sync-kominfo-axfr.sh --force",no-port-forwarding,no-agent-forwarding,no-pty,from="${MGMT_IP}",restrict $(cat /etc/cegatan/relay_ssh_key.pub)' >> ~/.ssh/authorized_keys
      command= di atas HARUS sama persis dengan yang dikirim tombol
      sync dashboard: "<relay_script> --force" (lihat [relay]
      relay_script di cegatan.conf; bila relay_script diset ke nama
      lain, sesuaikan command= ini). Nilai bawaan dashboard adalah
      relay-sync-kominfo.sh -- pastikan file itu ada di host relay atau
      set relay_script ke sync-kominfo-axfr.sh.
      Path key tercatat di ${CEGATAN_CONF} bagian [relay] relay_ssh_key.

----------------------------------------------------------------------
  UJI CEPAT
----------------------------------------------------------------------
  dig @${MGMT_IP} google.com +short        # harus terjawab (forward)
  dig @${MGMT_IP} pornhub.com +short       # CNAME lamanlabuh... setelah sync Kominfo
  birdc show route table rtbh4 count       # jumlah route RTBH
  systemctl list-timers 'cegatan-*'        # jadwal sync
  journalctl -u cegatan-dashboard -f       # log dashboard

  Bila dnsdist gagal start karena port 53 dipakai systemd-resolved:
    systemctl disable --now systemd-resolved
    printf 'nameserver 8.8.8.8\nnameserver 1.1.1.1\n' > /etc/resolv.conf
    systemctl restart dnsdist
  (JANGAN jalankan itu sebelum install selesai -- installer butuh DNS.)

======================================================================
EOF
msg "selesai."
