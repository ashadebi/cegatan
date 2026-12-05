#!/usr/bin/env bash
# sync-domains-isp.sh — unduh file domains_isp Komdigi, pisahkan domain/IP/CIDR.
#
# MODEL SATU FILE: domain dari domains_isp TIDAK digabung ke trustpositif.cdb
# (sudah tercakup AXFR Kominfo — selisih hanya 24 domain baru pasca-
# snapshot + artefak rusak di CDB lama). Script ini TETAP menulis lapis
# RTBH /32 + daftar domain untuk cross-check + laporan seperti semula.
#
# CATATAN JANGKAUAN: unduhan langsung dari trustpositif.komdigi.go.id
# pernah GAGAL dari sandbox (empty reply, 4 Des 2026) tapi BERHASIL dari
# host relay (IP Indonesia, HTTP 200). Bila script ini berjalan DI APPLIANCE
# dan host itu tidak terjangkau dari appliance, JANGAN ubah alur utama:
# jalankan script ini DI HOST RELAY, lalu dorong hasilnya (domains-isp-
# domains.txt + /etc/bird/rtbh-sources/domains-isp.conf + state) ke
# appliance dan picu rtbh-merge.sh di sana.
#
# Sumber: https://trustpositif.komdigi.go.id/assets/db/domains_isp
# Fakta terverifikasi (4 Des 2026, di host relay): ~222 MB, 10.342.398 baris,
# 828 IPv4 polos (IDENTIK dengan 828 IP CDB lama), 0 CIDR, 16 baris rusak
# (contoh: "ttn.situs.live:29780", "slotb?t.com").
#
# Alur:
#   1. Unduh PENUH (tanpa resume) ke berkas sementara di mktemp -d;
#      batas --max-time 900 --max-filesize 1 GB --proto =https (M17/L20).
#      Berkas lama di $DL_FILE baru diganti (atomic_swap) SETELAH parse
#      lolos — resume -C - dihapus karena server yang mengganti isi file
#      antar run membuat resume menggabungkan ekor lama + kepala baru.
#      Tidak ada checksum yang dipublikasikan sumber, jadi integritas
#      dijamin parse + pagar jumlah; itu risiko residual yang diterima
#      operator (dicatat di sini).
#   2. Parse per baris, klasifikasikan:
#      - IPv4 polos (oktet 0-255)        -> prefix /32 untuk RTBH
#      - CIDR (IPv4/IPv6, prefix sah)   -> prefix RTBH apa adanya
#      - domain (ASCII [a-z0-9._-], ada titik, tanpa titik ujung/ganda)
#                                        -> /var/lib/cegatan/domains-isp-domains.txt
#      - sisanya                         -> rusak (dihitung + sampel disimpan)
#   3. Tulis 828 IP (atau berapapun yang ditemukan) sebagai prefix /32 ke
#      /etc/bird/rtbh-sources/domains-isp.conf, SATU format route dengan yang
#      dipakai rtbh-merge.sh dan bird2.conf:
#        route 203.0.113.10/32 via 192.0.2.1 { bgp_community.add((65001, 666)); };
#   4. Pagar jumlah IP: turun >20% atau membengkak >50% vs run sebelumnya
#      -> TAHAN (jangan tulis berkas RTBH, exit 2).
#   5. Bila ada perubahan, picu rtbh-merge.sh (panggil scriptnya).
#
# Kunci config [domains_isp] (default dalam kurung):
#   url            https://trustpositif.komdigi.go.id/assets/db/domains_isp
#   file           /var/lib/cegatan/domains_isp
#   min_size_bytes 100000000 (100 MB)
#   domains_file   /var/lib/cegatan/domains-isp-domains.txt
#   rtbh_file      /etc/bird/rtbh-sources/domains-isp.conf
#   drop_threshold_pct   20
#   growth_threshold_pct 50
#   merge_script   <dir-script-ini>/rtbh-merge.sh
# Kunci config [rtbh]: next_hop (192.0.2.1), community (65001,666).
#
# Laporan run JSON di /var/lib/cegatan/sync-runs/.
# Kode keluar: 0 sukses, 1 gagal, 2 DITAHAN pagar jumlah.

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

NAME="sync-domains-isp"
common_init "$NAME"
acquire_lock "$NAME"

need_cmd curl awk sort grep sha256sum

URL="$(cfg_get domains_isp url https://trustpositif.komdigi.go.id/assets/db/domains_isp)"
DL_FILE="$(cfg_get domains_isp file "$WORK_DIR/domains_isp")"
MIN_SIZE="$(cfg_get domains_isp min_size_bytes 100000000)"
DOMAINS_OUT="$(cfg_get domains_isp domains_file "$WORK_DIR/domains-isp-domains.txt")"
RTBH_FILE="$(cfg_get domains_isp rtbh_file /etc/bird/rtbh-sources/domains-isp.conf)"
DROP_THR="$(cfg_get domains_isp drop_threshold_pct 20)"
GROW_THR="$(cfg_get domains_isp growth_threshold_pct 50)"
MERGE_SCRIPT="$(cfg_get domains_isp merge_script "$SCRIPT_DIR/rtbh-merge.sh")"
NEXT_HOP="$(cfg_get rtbh next_hop 192.0.2.1)"
COMMUNITY_RAW="$(cfg_get rtbh community 65001,666)"
# Nilai config yang disisipkan ke berkas BIRD harus valid (FP11).
is_ipv4 "$NEXT_HOP" || die "[rtbh] next_hop bukan IPv4 valid: $NEXT_HOP"
is_community_pair "$COMMUNITY_RAW" || die "[rtbh] community bukan pasangan 'AS,value': $COMMUNITY_RAW"
COMMUNITY="$(printf '%s' "$COMMUNITY_RAW" | sed 's/,/, /g')"
STATE_FILE="$WORK_DIR/state-domains-isp"

TMPDIR_WORK="$(mktemp -d "$WORK_DIR/.domains-isp-tmp.XXXXXX")"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

START_WIB="$(now_wib)"
STATUS="gagal"
N_TOTAL=0 N_DOMAIN=0 N_IP=0 N_CIDR=0 N_RUSAK=0
N_IP_LAMA=0 DROP_PCT=0 GROW_PCT=0
SHA_DL="unknown" HELD_REASON="" BERUBAH=false
MERGE_HASIL="tidak-dipicu"

mkdir -p "$(dirname "$DL_FILE")" "$(dirname "$RTBH_FILE")" "$(dirname "$DOMAINS_OUT")"

# --- 1. Unduh penuh ke berkas sementara (tanpa resume) ---
# (M17) Unduh ke temp di mktemp -d; berkas persisten $DL_FILE baru diganti
# via atomic_swap SETELAH parse lolos di bawah. Batas eksplisit:
# --max-time 900, --max-filesize 1 GB, --proto =https (L20).
# (M21) URL dicetak ke log hanya setelah kredensial di-strip.
DL_TMP="$TMPDIR_WORK/domains_isp.download"
SAFE_URL="$(strip_url_creds "$URL")"
log "unduh $SAFE_URL -> $DL_TMP (unduh penuh, tanpa resume; batas 900 dtk / 1 GB)"
if ! curl -fL --proto =https --max-time 900 --max-filesize 1000000000 \
        --retry 3 --retry-delay 10 --connect-timeout 30 \
        -o "$DL_TMP" "$URL" 2>"$TMPDIR_WORK/curl.err"; then
    log "curl gagal: $(tail -5 "$TMPDIR_WORK/curl.err")"
    die "unduh domains_isp gagal — bila host tidak terjangkau dari mesin ini, jalankan script ini di host relay lalu dorong hasilnya ke appliance (lihat catatan jangkauan di header)"
fi
SIZE_DL="$(file_bytes "$DL_TMP")"
SHA_DL="$(sha256_file "$DL_TMP")"
log "unduhan: $SIZE_DL byte, sha256=$SHA_DL"
if [ "$SIZE_DL" -lt "$MIN_SIZE" ]; then
    die "ukuran unduhan $SIZE_DL byte < minimum $MIN_SIZE byte — file kemungkinan terpotong"
fi

# --- 2. Parse + klasifikasi (awk, satu pass) ---
# Keluaran: domains.tmp (domain), ips.tmp (IPv4 polos), cidrs.tmp (CIDR),
# rusak.sample (maks 200 sampel baris rusak).
awk '
  function valid_ipv4(ip,    n, a, i) {
    n = split(ip, a, ".")
    if (n != 4) return 0
    for (i = 1; i <= 4; i++) {
      if (a[i] !~ /^[0-9]+$/) return 0
      if (a[i] + 0 < 0 || a[i] + 0 > 255) return 0
      if (length(a[i]) > 1 && substr(a[i], 1, 1) == "0") return 0
    }
    return 1
  }
  function valid_cidr(c,    n, ip, pfx, max) {
    n = split(c, a, "/")
    if (n != 2) return 0
    ip = a[1]; pfx = a[2]
    if (pfx !~ /^[0-9]+$/) return 0
    if (ip ~ /:/) { max = 128 } else { max = 32; if (!valid_ipv4(ip)) return 0 }
    if (pfx + 0 < 0 || pfx + 0 > max) return 0
    return 1
  }
  {
    line = $0
    sub(/\r$/, "", line)          # buang CR bila ada
    if (line == "") next          # baris kosong: bukan data, bukan rusak
    total++
    low = tolower(line)
    if (valid_ipv4(low)) { print low > ip_out; nip++; next }
    if (index(low, "/") && valid_cidr(low)) { print low > cidr_out; ncidr++; next }
    if (low ~ /^[a-z0-9._-]+$/ && index(low, ".") > 0 \
        && low !~ /(^\.|\.$|\.\.)/) { print low > dom_out; ndom++; next }
    nrusak++
    if (nrusak <= 200) print line > rusak_out
  }
  END {
    printf "N_TOTAL=%d\nN_DOMAIN=%d\nN_IP=%d\nN_CIDR=%d\nN_RUSAK=%d\n", total, ndom, nip, ncidr, nrusak
  }
' ip_out="$TMPDIR_WORK/ips.tmp" cidr_out="$TMPDIR_WORK/cidrs.tmp" \
  dom_out="$TMPDIR_WORK/domains.tmp" rusak_out="$TMPDIR_WORK/rusak.sample" \
  "$DL_TMP" > "$TMPDIR_WORK/hitungan.txt"

# awk hanya membuat berkas keluaran bila ada baris yang cocok; bila suatu
# kategori kosong (domains_isp nyata: 0 CIDR), berkasnya tidak pernah
# dibuat dan sort -u di bawah gagal ("No such file or directory").
# Buat ketiganya dulu agar kategori kosong tetap valid.
touch "$TMPDIR_WORK/domains.tmp" "$TMPDIR_WORK/ips.tmp" "$TMPDIR_WORK/cidrs.tmp"

# hitungan.txt hanya berisi baris "NAMA=angka" dari awk (printf %d) —
# dibaca dengan state_get (bukan source) + validasi numerik (M16).
N_TOTAL="$(state_get_num "$TMPDIR_WORK/hitungan.txt" N_TOTAL 0)"
N_RUSAK="$(state_get_num "$TMPDIR_WORK/hitungan.txt" N_RUSAK 0)"
# Hitung domain/IP/CIDR dari berkas unik (dedup dulu — laporan memakai jumlah
# unik, konsisten antar run sehingga pagar jumlah membandingkan angka yang sama).
sort -u "$TMPDIR_WORK/domains.tmp" -o "$TMPDIR_WORK/domains.tmp"
sort -u "$TMPDIR_WORK/ips.tmp" -o "$TMPDIR_WORK/ips.tmp"
sort -u "$TMPDIR_WORK/cidrs.tmp" -o "$TMPDIR_WORK/cidrs.tmp"
N_DOMAIN="$(wc -l < "$TMPDIR_WORK/domains.tmp")"
N_IP="$(wc -l < "$TMPDIR_WORK/ips.tmp")"
N_CIDR="$(wc -l < "$TMPDIR_WORK/cidrs.tmp")"
log "parse: total=$N_TOTAL domain=$N_DOMAIN ip=$N_IP cidr=$N_CIDR rusak=$N_RUSAK"
if [ "$N_TOTAL" -le 0 ]; then
    die "file domains_isp kosong setelah parse"
fi
if [ "$N_RUSAK" -gt 0 ]; then
    log "sampel baris rusak (maks 10):"
    head -10 "$TMPDIR_WORK/rusak.sample" | while IFS= read -r line; do log "  rusak: $line"; done
fi

# --- 3. Pagar jumlah IP vs run sebelumnya ---
# (M16) State dibaca dengan state_get + validasi numerik, bukan source.
N_IP_LAMA="$(state_get_num "$STATE_FILE" LAST_IP_COUNT 0)"
log "jumlah IP: lama=$N_IP_LAMA baru=$N_IP ambang_tahan turun=${DROP_THR}% naik=${GROW_THR}%"
# (M20) Lantai absolut: 828 IP adalah acuan normal; di bawah 100 hampir
# pasti file sumber rusak/kosong — tahan seperti pagar persentase.
FLOOR_REASON=""
if ! guard_floor "$N_IP" 100; then
    FLOOR_REASON="jumlah IP $N_IP < lantai absolut 100 — file sumber kemungkinan rusak/kosong"
fi
set +e
DROP_PCT="$(guard_drop "$N_IP_LAMA" "$N_IP" "$DROP_THR")"; rc_drop=$?
GROW_PCT="$(guard_growth "$N_IP_LAMA" "$N_IP" "$GROW_THR")"; rc_grow=$?
set -e
if [ -n "$FLOOR_REASON" ] || [ "$rc_drop" -ne 0 ] || [ "$rc_grow" -ne 0 ]; then
    if [ -n "$FLOOR_REASON" ]; then
        HELD_REASON="$FLOOR_REASON"
    elif [ "$rc_drop" -ne 0 ]; then
        HELD_REASON="jumlah IP turun ${DROP_PCT}% (lama $N_IP_LAMA -> baru $N_IP) melebihi ambang ${DROP_THR}%"
    else
        HELD_REASON="jumlah IP membengkak ${GROW_PCT}% (lama $N_IP_LAMA -> baru $N_IP) melebihi ambang ${GROW_THR}%"
    fi
    STATUS="ditahan"
    log "DITAHAN: $HELD_REASON — berkas RTBH TIDAK ditulis, rtbh-merge TIDAK dipicu"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "$HELD_REASON")
$(json_kv_str "url" "$SAFE_URL")
$(json_kv_num "ukuran_unduhan_byte" "$SIZE_DL")
$(json_kv_str "sha256_unduhan" "$SHA_DL")
$(json_kv_num "total_baris" "$N_TOTAL")
$(json_kv_num "domain" "$N_DOMAIN")
$(json_kv_num "ip" "$N_IP")
$(json_kv_num "cidr" "$N_CIDR")
$(json_kv_num "rusak" "$N_RUSAK")
$(json_kv_num "ip_lama" "$N_IP_LAMA")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_num "pertumbuhan_persen" "$GROW_PCT")
  "exit_code": 2
EOF
)"
    exit "$EXIT_HELD"
fi

# --- 4. Tulis daftar domain + berkas RTBH lapis domains-isp ---
# (M17) Parse sudah lolos + pagar lolos: baru sekarang ganti berkas
# unduhan persisten dengan hasil unduh baru, secara atomik.
atomic_swap "$DL_TMP" "$DL_FILE"
log "berkas unduhan persisten diperbarui: $DL_FILE ($SIZE_DL byte)"
sort -u "$TMPDIR_WORK/domains.tmp" > "$TMPDIR_WORK/domains.sorted"
N_DOMAIN_UNIQ="$(wc -l < "$TMPDIR_WORK/domains.sorted")"
atomic_swap "$TMPDIR_WORK/domains.sorted" "$DOMAINS_OUT"
log "daftar domain: $DOMAINS_OUT ($N_DOMAIN_UNIQ unik)"

# Gabung IP polos (jadi /32) + CIDR apa adanya, dedup, lalu format route BIRD.
{
    sort -u "$TMPDIR_WORK/ips.tmp" | while IFS= read -r ip; do
        printf '%s/32\n' "$ip"
    done
    sort -u "$TMPDIR_WORK/cidrs.tmp"
} | sort -u > "$TMPDIR_WORK/prefix.sorted"
N_PREFIX="$(wc -l < "$TMPDIR_WORK/prefix.sorted")"

RTBH_NEW="$TMPDIR_WORK/domains-isp.conf.new"
{
    printf '# domains-isp.conf — lapis RTBH dari file domains_isp Komdigi\n'
    printf '# dibuat oleh sync-domains-isp.sh %s — JANGAN edit manual, ditulis ulang tiap sync\n' "$(now_wib)"
    printf '# sumber: %s (sha256 %s)\n' "$SAFE_URL" "$SHA_DL"
    printf '# jumlah: %s IPv4 polos + %s CIDR = %s prefix\n' "$N_IP" "$N_CIDR" "$N_PREFIX"
    while IFS= read -r prefix; do
        printf 'route %s via %s { bgp_community.add((%s)); };\n' "$prefix" "$NEXT_HOP" "$COMMUNITY"
    done < "$TMPDIR_WORK/prefix.sorted"
} > "$RTBH_NEW"

# Berubah atau tidak vs berkas yang sudah ada?
if [ -f "$RTBH_FILE" ] && cmp -s "$RTBH_NEW" "$RTBH_FILE"; then
    log "berkas RTBH tidak berubah — rtbh-merge tidak perlu dipicu"
    BERUBAH=false
else
    BERUBAH=true
    BACKUP_RT="$RTBH_FILE.bak-$(stamp_wib)"
    if [ -f "$RTBH_FILE" ]; then
        cp -a "$RTBH_FILE" "$BACKUP_RT" && log "backup lapis lama: $BACKUP_RT"
        # (M19) Rotasi backup: simpan maksimal 2 backup terakhir.
        prune_backups "$RTBH_FILE.bak-" 2
    fi
    atomic_swap "$RTBH_NEW" "$RTBH_FILE"
    log "berkas RTBH ditulis: $RTBH_FILE ($N_PREFIX prefix)"
fi

# Simpan state untuk pagar run berikutnya (M16): tanggal di-quote,
# ditulis via temp + atomic_swap — tidak pernah di-source.
printf "LAST_IP_COUNT=%s\nLAST_RUN_WIB='%s'\nLAST_SHA256=%s\n" \
    "$N_IP" "$(now_wib)" "$SHA_DL" > "$STATE_FILE.tmp.$$"
atomic_swap "$STATE_FILE.tmp.$$" "$STATE_FILE"

# --- 5. Picu rtbh-merge bila ada perubahan ---
if [ "$BERUBAH" = true ]; then
    if [ -x "$MERGE_SCRIPT" ]; then
        log "memicu rtbh-merge: $MERGE_SCRIPT --trigger sync-domains-isp"
        set +e
        "$MERGE_SCRIPT" --trigger sync-domains-isp >"$TMPDIR_WORK/merge.log" 2>&1
        rc_merge=$?
        set -e
        MERGE_HASIL="exit=$rc_merge"
        cat "$TMPDIR_WORK/merge.log" | while IFS= read -r line; do log "  merge: $line"; done
        if [ "$rc_merge" -ne 0 ]; then
            log "PERINGATAN: rtbh-merge keluar dengan kode $rc_merge (lihat log merge)"
        fi
    else
        MERGE_HASIL="merge_script tidak ditemukan/tidak executable: $MERGE_SCRIPT"
        log "PERINGATAN: $MERGE_HASIL"
    fi
fi

STATUS="sukses"
write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "url" "$SAFE_URL")
$(json_kv_num "ukuran_unduhan_byte" "$SIZE_DL")
$(json_kv_str "sha256_unduhan" "$SHA_DL")
$(json_kv_num "total_baris" "$N_TOTAL")
$(json_kv_num "domain" "$N_DOMAIN")
$(json_kv_num "domain_unik" "$N_DOMAIN_UNIQ")
$(json_kv_num "ip" "$N_IP")
$(json_kv_num "cidr" "$N_CIDR")
$(json_kv_num "rusak" "$N_RUSAK")
$(json_kv_num "prefix_rtbh" "$N_PREFIX")
$(json_kv_num "ip_lama" "$N_IP_LAMA")
$(json_kv_bool "berubah" "$BERUBAH")
$(json_kv_str "rtbh_file" "$RTBH_FILE")
$(json_kv_str "rtbh_merge" "$MERGE_HASIL")
  "exit_code": 0
EOF
)"
log "== $NAME selesai: $STATUS ($N_DOMAIN domain, $N_IP IP, $N_CIDR CIDR, $N_RUSAK rusak) =="
exit "$EXIT_OK"
