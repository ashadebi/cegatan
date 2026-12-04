#!/usr/bin/env bash
# rtbh-merge.sh — gabung tiga lapis prefix RTBH jadi satu berkas efektif BIRD2.
#
# Tiga lapis (asal tiap prefix selalu terlacak):
#   1. kominfo.conf     — feed prefix resmi Kominfo, read-only untuk dashboard.
#                         Diambil dari URL yang dikonfigurasi (boleh kosong /
#                         belum dikonfigurasi; bila kosong, lapis ini kosong).
#                         Acuan feed hub lama: 92.690 prefix. Appliance baru
#                         TIDAK mengambil dari hub dnsbaru.id.
#   2. domains-isp.conf — 828 IPv4 polos dari domains_isp sebagai /32,
#                         ditulis sync-domains-isp.sh.
#   3. custom.conf      — entri custom operator (ditulis dashboard, hanya yang
#                         aktif; nonaktif/kedaluwarsa tidak ditulis ke sini).
#
# Gabungan efektif: /etc/bird/kominfo_blackhole.conf (dibaca BIRD2).
# Parameter BIRD: next-hop 192.0.2.1, community bawaan (65001,666), AS lokal 65001.
# Format route (SAMA di semua lapis dan di bird2.conf):
#   route 203.0.113.10/32 via 192.0.2.1 { bgp_community.add((65001, 666)); };
#
# Format yang diterima per lapis (parser toleran, karena custom.conf ditulis
# dashboard): baris route lengkap seperti di atas, ATAU prefix polos per baris
# ("203.0.113.0/24", opsional diikuti community "(65001,666)" dan komentar
# "# alasan=... operator=..."). Baris kosong dan komentar "#" dilewati.
#
# Alur: baca 3 lapis -> validasi tiap prefix -> dedup antarlapis
# (urutan menang: kominfo > domains-isp > custom, dicatat) -> pagar jumlah
# (turun >20% vs gabungan sebelumnya -> tahan) -> tulis sementara -> validasi
# -> tukar atomik -> `birdc configure` -> verifikasi jumlah route di BIRD
# (birdc show route table <tabel>) vs jumlah di berkas; bila tidak sama,
# tampilkan selisih sebagai peringatan dan rollback ke berkas gabungan
# sebelumnya + birdc configure lagi.
#
# Validasi tiap prefix (yang gagal ditolak + dicatat alasannya + sampel):
#   - format CIDR sah (IPv4/IPv6; IPv6 butuh python3, tanpa itu ditolak
#     dengan alasan jelas);
#   - prefix harus kanonik (host bit harus 0, mis. 203.0.113.4/24 ditolak);
#   - IPv4 tidak boleh lebih luas dari /24, IPv6 tidak boleh lebih luas dari
#     /48, kecuali [rtbh] allow_broad_prefix=true;
#   - tidak boleh memuat IP sinkhole (139.255.196.196, 182.23.79.195) atau
#     IP layanan sendiri (config service_ips);
#   - tidak boleh tumpang tindih dengan jaringan manajemen (config mgmt_networks).
#
# Opsi: --dry-run (tampilkan hasil tanpa mengubah apa pun),
#        --force (lewati pagar jumlah, tetap dicatat di laporan),
#        --trigger <nama> (pemicu, dicatat di laporan; default: manual).
#
# Kunci config [rtbh] (default dalam kurung):
#   sources_dir    /etc/bird/rtbh-sources
#   merged_file    /etc/bird/kominfo_blackhole.conf
#   next_hop       192.0.2.1
#   community      65001,666
#   bird_table     rtbh4 (HARUS sama dengan nama tabel RTBH di bird2.conf)
#   kominfo_feed_url  (kosong = lapis Kominfo belum dikonfigurasi)
#   sinkhole_ips   139.255.196.196,182.23.79.195
#   service_ips    (kosong; isi dengan IP layanan sendiri, dipisah koma)
#   mgmt_networks  192.168.122.0/24 (jaringan manajemen appliance)
#   drop_threshold_pct 20
#   allow_broad_prefix false
#
# Laporan run JSON di /var/lib/cegatan/sync-runs/.
# Kode keluar: 0 sukses, 1 gagal, 2 DITAHAN pagar jumlah.

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

NAME="rtbh-merge"
DRY_RUN=false
FORCE=false
TRIGGER="manual"

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        --force)   FORCE=true; shift ;;
        --trigger) TRIGGER="${2:-manual}"; shift 2 ;;
        --trigger=*) TRIGGER="${1#--trigger=}"; shift ;;
        *) echo "opsi tidak dikenal: $1 (pakai --dry-run, --force, --trigger <nama>)" >&2; exit 1 ;;
    esac
done

common_init "$NAME"
if [ "$DRY_RUN" = false ]; then
    acquire_lock "$NAME"
fi

need_cmd awk sort grep sha256sum

SOURCES_DIR="$(cfg_get rtbh sources_dir /etc/bird/rtbh-sources)"
MERGED_FILE="$(cfg_get rtbh merged_file /etc/bird/kominfo_blackhole.conf)"
NEXT_HOP="$(cfg_get rtbh next_hop 192.0.2.1)"
COMMUNITY="$(cfg_get rtbh community 65001,666)"
BIRD_TABLE="$(cfg_get rtbh bird_table rtbh4)"
BIRD_CONF="$(cfg_get rtbh bird_conf /etc/bird/bird2.conf)"
# Nilai config yang disisipkan ke berkas BIRD harus valid — config
# root-only, tapi validasi ini menutup injeksi BIRD via config (FP11)
# dan typo yang merusak seluruh tabel RTBH.
is_ipv4 "$NEXT_HOP" || die "[rtbh] next_hop bukan IPv4 valid: $NEXT_HOP"
is_community_pair "$COMMUNITY" || die "[rtbh] community bukan pasangan 'AS,value': $COMMUNITY"
case "$BIRD_TABLE" in
    ''|*[!A-Za-z0-9_]*) die "[rtbh] bird_table tidak sah: $BIRD_TABLE" ;;
esac
DROP_THR="$(cfg_get rtbh drop_threshold_pct 20)"
ALLOW_BROAD="$(cfg_get rtbh allow_broad_prefix false)"
FEED_URL="$(cfg_get rtbh kominfo_feed_url "")"

# Daftar IP yang dilindungi: sinkhole + IP layanan sendiri.
PROTECTED_IPS="$(cfg_get rtbh sinkhole_ips 139.255.196.196,182.23.79.195)"
SERVICE_IPS="$(cfg_get rtbh service_ips "")"
if [ -n "$SERVICE_IPS" ]; then
    PROTECTED_IPS="$PROTECTED_IPS,$SERVICE_IPS"
fi
MGMT_NETS="$(cfg_get rtbh mgmt_networks 192.168.122.0/24)"

LAYER_KOMINFO="$SOURCES_DIR/kominfo.conf"
LAYER_DOMAINS="$SOURCES_DIR/domains-isp.conf"
LAYER_CUSTOM="$SOURCES_DIR/custom.conf"

TMPDIR_WORK="$(mktemp -d "$WORK_DIR/.rtbh-tmp.XXXXXX")"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

START_WIB="$(now_wib)"
STATUS="gagal"
N_KOMINFO=0 N_DOMAINS=0 N_CUSTOM=0 N_VALID=0 N_DUP=0 N_TOLAK=0
N_LAMA=0 N_BARU=0 DROP_PCT=0 BIRD_COUNT=-1
HELD_REASON="" MERGED_SHA="unknown"

mkdir -p "$SOURCES_DIR" "$(dirname "$MERGED_FILE")"

# --- 1. Kumpulkan lapis -> TSV mentah: lapis<TAB>prefix<TAB>community ---
# Parser awk: terima baris "route ... ;" lengkap atau prefix polos.
parse_layer() {
    local layer="$1" file="$2"
    [ -f "$file" ] || return 0
    awk -v layer="$layer" '
      /^[[:space:]]*$/ { next }
      /^[[:space:]]*#/ { next }
      {
        line = $0
        sub(/#.*$/, "", line)          # buang komentar akhir baris
        sub(/^[[:space:]]+/, "", line) # buang spasi awal baris
        if (line ~ /^[[:space:]]*$/) next
        prefix = ""; comm = ""
        if (line ~ /^[[:space:]]*route[[:space:]]+/) {
          # baris route lengkap: "route PREFIX via ... { bgp_community.add((A, B)); };"
          # (juga diterima bentuk lama "= [(A, B)]" / "= (A, B)" saat baca;
          # saat MENULIS selalu .add((...)) -- satu-satunya yang lolos
          # bird -p di BIRD 2.14.)
          n = split(line, f, /[[:space:]]+/)
          prefix = f[2]
          # community: ambil pasangan angka PERTAMA "A,B" di dalam {...}.
          # (H2) Sisanya dari baris dibuang — tidak ada lagi penyisipan
          # mentah ke berkas BIRD; validasi ketat terjadi di langkah 2.
          if (match(line, /[0-9]+,[[:space:]]*[0-9]+/)) {
            comm = substr(line, RSTART, RLENGTH)
            gsub(/[[:space:]]/, "", comm)
          }
        } else {
          # prefix polos: "PREFIX" atau "PREFIX (A,B)" / "PREFIX [(A,B)]"
          n = split(line, f, /[[:space:]]+/)
          prefix = f[1]
          if (n >= 2 && f[2] ~ /^[\[(]/) {
            comm = f[2]
            # community boleh mengandung spasi "(A, B)" sehingga terpecah
            # jadi dua field — gabung sampai kurung penutup.
            j = 2
            while (j < n && comm !~ /[)\]]/) { j++; comm = comm f[j] }
            gsub(/[()\[\]]/, "", comm)
          }
        }
        if (prefix == "") next
        # community default diisi belakangan oleh pemanggil bila kosong
        printf "%s\t%s\t%s\n", layer, prefix, comm
      }
    ' "$file"
}

{
    parse_layer "kominfo"    "$LAYER_KOMINFO"
    parse_layer "domains-isp" "$LAYER_DOMAINS"
    parse_layer "custom"     "$LAYER_CUSTOM"
} > "$TMPDIR_WORK/raw.tsv"

N_KOMINFO="$(awk -F'\t' '$1=="kominfo" {n++} END {print n+0}' "$TMPDIR_WORK/raw.tsv")"
N_DOMAINS="$(awk -F'\t' '$1=="domains-isp" {n++} END {print n+0}' "$TMPDIR_WORK/raw.tsv")"
N_CUSTOM="$(awk -F'\t' '$1=="custom" {n++} END {print n+0}' "$TMPDIR_WORK/raw.tsv")"
log "lapis dibaca: kominfo=$N_KOMINFO domains-isp=$N_DOMAINS custom=$N_CUSTOM"
if [ -z "$FEED_URL" ]; then
    log "catatan: [rtbh] kominfo_feed_url kosong — lapis Kominfo belum dikonfigurasi (lapis kosong, bukan error)"
fi
if [ ! -s "$TMPDIR_WORK/raw.tsv" ]; then
    log "PERINGATAN: ketiga lapis kosong — tidak ada prefix untuk digabung"
fi

# --- 2. Validasi tiap prefix ---
# Jalur utama python3 (ipaddress); fallback awk hanya IPv4 bila python3 tak ada.
if command -v python3 >/dev/null 2>&1; then
    PROTECTED_IPS="$PROTECTED_IPS" MGMT_NETS="$MGMT_NETS" ALLOW_BROAD="$ALLOW_BROAD" \
    python3 - "$TMPDIR_WORK/raw.tsv" "$TMPDIR_WORK/valid.tsv" "$TMPDIR_WORK/rejected.tsv" <<'PYEOF'
import os, sys, re, ipaddress
raw_path, valid_path, rej_path = sys.argv[1], sys.argv[2], sys.argv[3]
protected = [ipaddress.ip_address(x) for x in os.environ.get("PROTECTED_IPS", "").split(",") if x.strip()]
mgmt = [ipaddress.ip_network(x) for x in os.environ.get("MGMT_NETS", "").split(",") if x.strip()]
allow_broad = os.environ.get("ALLOW_BROAD", "false").lower() in ("true", "1", "yes")
# (H2) community hanya boleh kosong (pakai default) atau cocok ketat
# ^\(\d+,\s*\d+\)$ atau ^\d+,\d+$ — selain itu baris DITOLAK + dicatat.
# Jangan pernah mengandalkan tr/sed untuk sanitasi community.
COMM_RE = re.compile(r'^\(\d+,\s*\d+\)$|^\d+,\d+$')
with open(raw_path) as fin, open(valid_path, "w") as fout, open(rej_path, "w") as ferr:
    for line in fin:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3:
            continue
        layer, prefix, comm = parts[0], parts[1], parts[2]
        try:
            net = ipaddress.ip_network(prefix, strict=True)
        except ValueError as e:
            ferr.write(f"{layer}\t{prefix}\tCIDR tidak sah: {e}\n")
            continue
        if comm:
            if not COMM_RE.match(comm):
                ferr.write(f"{layer}\t{prefix}\tcommunity tidak sah (ditolak): {comm}\n")
                continue
            # Normalisasi ke bentuk kanonik "AS,value" (tanpa kurung/spasi).
            comm = re.sub(r'[()\s]', '', comm)
        if not allow_broad:
            limit = 24 if net.version == 4 else 48
            if net.prefixlen < limit:
                ferr.write(f"{layer}\t{prefix}\tprefix terlalu luas (/{net.prefixlen}, batas /{limit}) tanpa allow_broad_prefix\n")
                continue
        bad = None
        for ip in protected:
            if ip.version == net.version and ip in net:
                bad = f"memuat IP yang dilindungi: {ip}"
                break
        if bad is None:
            for m in mgmt:
                if m.version == net.version and (net.overlaps(m)):
                    bad = f"tumpang tindih dengan jaringan manajemen: {m}"
                    break
        if bad:
            ferr.write(f"{layer}\t{prefix}\t{bad}\n")
            continue
        fout.write(f"{layer}\t{net}\t{comm}\n")
PYEOF
else
    log "PERINGATAN: python3 tidak ada — validasi fallback awk (IPv4 saja; entri IPv6 ditolak)"
    awk -F'\t' -v prot="$PROTECTED_IPS" -v mgmt="$MGMT_NETS" -v broad="$ALLOW_BROAD" '
      function ip2int(ip,    n, a, i, v) {
        n = split(ip, a, ".")
        if (n != 4) return -1
        v = 0
        for (i = 1; i <= 4; i++) {
          if (a[i] !~ /^[0-9]+$/ || a[i]+0 > 255) return -1
          if (length(a[i]) > 1 && substr(a[i],1,1) == "0") return -1
          v = v * 256 + a[i]
        }
        return v
      }
      BEGIN {
        np = split(prot, pa, ",")
        for (i = 1; i <= np; i++) prot_ip[i] = ip2int(pa[i])
        nm = split(mgmt, ma, ",")
        for (i = 1; i <= nm; i++) {
          split(ma[i], mb, "/")
          mgmt_net[i] = ip2int(mb[1]); mgmt_len[i] = mb[2]+0
          mgmt_bcast[i] = mgmt_net[i] + (2^(32-mgmt_len[i])) - 1
        }
      }
      {
        layer=$1; prefix=$2; comm=$3
        if (prefix ~ /:/) { print layer "\t" prefix "\tIPv6 butuh python3 untuk validasi" > rej; nrej++; next }
        n = split(prefix, pc, "/")
        if (n != 2 || pc[2] !~ /^[0-9]+$/ || pc[2]+0 < 0 || pc[2]+0 > 32) {
          print layer "\t" prefix "\tCIDR tidak sah" > rej; nrej++; next
        }
        ip = ip2int(pc[1]); plen = pc[2]+0
        if (ip < 0) { print layer "\t" prefix "\tIPv4 tidak sah" > rej; nrej++; next }
        hostbits = ip % (2^(32-plen))
        if (plen < 32 && hostbits != 0) {
          print layer "\t" prefix "\tprefix tidak kanonik (host bit tidak 0)" > rej; nrej++; next
        }
        if (broad != "true" && plen < 24) {
          print layer "\t" prefix "\tprefix terlalu luas (/" plen ", batas /24)" > rej; nrej++; next
        }
        bcast = ip + (2^(32-plen)) - 1
        bad = ""
        for (i = 1; i <= np; i++) if (prot_ip[i] >= ip && prot_ip[i] <= bcast) bad = "memuat IP yang dilindungi"
        if (bad == "") for (i = 1; i <= nm; i++)
          if (ip <= mgmt_bcast[i] && bcast >= mgmt_net[i]) bad = "tumpang tindih dengan jaringan manajemen"
        if (bad != "") { print layer "\t" prefix "\t" bad > rej; nrej++; next }
        # (H2) community hanya boleh kosong atau ^\(\d+,\d+\)$ / ^\d+,\d+$;
        # selain itu tolak baris. Normalisasi ke "AS,value" bila lolos.
        if (comm != "" && comm !~ /^(\([0-9]+,[0-9]+\)|[0-9]+,[0-9]+)$/) {
          print layer "\t" prefix "\tcommunity tidak sah (ditolak): " comm > rej; nrej++; next
        }
        gsub(/[()]/, "", comm)
        print layer "\t" prefix "\t" comm > val
      }
    ' rej="$TMPDIR_WORK/rejected.tsv" val="$TMPDIR_WORK/valid.tsv" "$TMPDIR_WORK/raw.tsv"
    touch "$TMPDIR_WORK/valid.tsv" "$TMPDIR_WORK/rejected.tsv"
fi

N_TOLAK="$(wc -l < "$TMPDIR_WORK/rejected.tsv")"
log "validasi: ditolak=$N_TOLAK"
if [ "$N_TOLAK" -gt 0 ]; then
    log "sampel prefix ditolak (maks 10):"
    head -10 "$TMPDIR_WORK/rejected.tsv" | while IFS=$'\t' read -r layer prefix alasan; do
        log "  tolak [$layer] $prefix — $alasan"
    done
fi

# --- 3. Dedup antarlapis (urutan menang: kominfo > domains-isp > custom) ---
# Urutkan valid.tsv berdasarkan urutan lapis, lalu ambil kemunculan pertama tiap prefix.
awk -F'\t' '
  BEGIN { rank["kominfo"]=1; rank["domains-isp"]=2; rank["custom"]=3 }
  { print rank[$1] "\t" $0 }
' "$TMPDIR_WORK/valid.tsv" | sort -t $'\t' -k1,1n -k3,3 | awk -F'\t' '
  {
    layer=$2; prefix=$3; comm=$4
    if (prefix in seen) { dup++; print layer "\t" prefix "\t" seen[prefix] > dupfile; next }
    seen[prefix]=layer
    print layer "\t" prefix "\t" comm
  }
  END { print dup+0 > dupcount }
' dupfile="$TMPDIR_WORK/dups.tsv" dupcount="$TMPDIR_WORK/dupcount.txt" > "$TMPDIR_WORK/merged.tsv"
N_DUP="$(cat "$TMPDIR_WORK/dupcount.txt")"
N_VALID="$(wc -l < "$TMPDIR_WORK/merged.tsv")"
N_BARU="$N_VALID"
log "dedup: valid=$N_VALID duplikat_dibuang=$N_DUP"
# (M23) Lantai absolut: gabungan kosong/terlalu kecil TIDAK BOLEH diterapkan
# — tanpa lantai ini, hilangnya file gabungan lama membuat guard_drop
# (baseline 0 = selalu aman) meloloskan RTBH kosong sebagai "sukses".
[ "$N_VALID" -lt 100 ] && die "gabungan RTBH kosong/terlalu kecil: valid=$N_VALID (< 100) — periksa lapis sumber sebelum melanjutkan"
if [ "$N_DUP" -gt 0 ]; then
    log "sampel duplikat (maks 10, format: lapis-kalah prefix lapis-menang):"
    head -10 "$TMPDIR_WORK/dups.tsv" | while IFS=$'\t' read -r layer prefix menang; do
        log "  duplikat [$layer] $prefix — dimenangkan $menang"
    done
fi

# --- 4. Pagar jumlah vs gabungan sebelumnya ---
if [ -f "$MERGED_FILE" ]; then
    N_LAMA="$(grep -c '^route ' "$MERGED_FILE" || true)"
fi
log "jumlah gabungan: lama=$N_LAMA baru=$N_BARU ambang_tahan=${DROP_THR}%"
if [ "$FORCE" = true ]; then
    log "mode --force: pagar jumlah dilewati (dicatat di laporan)"
    DROP_PCT=0
else
    set +e
    DROP_PCT="$(guard_drop "$N_LAMA" "$N_BARU" "$DROP_THR")"
    guard_rc=$?
    set -e
    if [ "$guard_rc" -ne 0 ]; then
        STATUS="ditahan"
        HELD_REASON="penurunan ${DROP_PCT}% (lama $N_LAMA -> baru $N_BARU) melebihi ambang ${DROP_THR}% — gabungan TIDAK diterapkan, butuh persetujuan operator"
        log "DITAHAN: $HELD_REASON"
        write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "$HELD_REASON")
$(json_kv_str "pemicu" "$TRIGGER")
$(json_kv_num "kominfo" "$N_KOMINFO")
$(json_kv_num "domains_isp" "$N_DOMAINS")
$(json_kv_num "custom" "$N_CUSTOM")
$(json_kv_num "valid" "$N_VALID")
$(json_kv_num "duplikat_dibuang" "$N_DUP")
$(json_kv_num "ditolak" "$N_TOLAK")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "jumlah_baru" "$N_BARU")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
  "exit_code": 2
EOF
)"
        exit "$EXIT_HELD"
    fi
fi

# --- 5. Bangun berkas gabungan sementara ---
MERGED_NEW="$TMPDIR_WORK/kominfo_blackhole.conf.new"
{
    printf '# kominfo_blackhole.conf — gabungan efektif RTBH Cegatan\n'
    printf '# dibuat oleh rtbh-merge.sh %s (pemicu: %s) — JANGAN edit manual\n' "$(now_wib)" "$TRIGGER"
    printf '# lapis: kominfo=%s domains-isp=%s custom=%s | valid=%s duplikat=%s ditolak=%s\n' \
        "$N_KOMINFO" "$N_DOMAINS" "$N_CUSTOM" "$N_VALID" "$N_DUP" "$N_TOLAK"
    printf '# next-hop %s, community bawaan (%s)\n' "$NEXT_HOP" "$COMMUNITY"
    # (H2) community di sini SUDAH divalidasi + dinormalisasi ke "AS,value"
    # pada langkah 2 — penulis hanya memformat, bukan mensanitasi.
    # Bila ada community yang lolos validasi (tidak mungkin normal),
    # tandai lewat flag dan gagalkan deploy di bawah.
    sort -t $'\t' -k2,2 "$TMPDIR_WORK/merged.tsv" | while IFS=$'\t' read -r layer prefix comm; do
        if [ -n "$comm" ]; then
            if [[ "$comm" =~ ^[0-9]+,[0-9]+$ ]]; then
                c="${comm/,/, }"
            else
                printf '%s\n' "$comm" > "$TMPDIR_WORK/bad-comm.flag"
                continue
            fi
        else
            c="$(printf '%s' "$COMMUNITY" | sed 's/,/, /g')"
        fi
        printf 'route %s via %s { bgp_community.add((%s)); };\n' "$prefix" "$NEXT_HOP" "$c"
    done
} > "$MERGED_NEW"
if [ -f "$TMPDIR_WORK/bad-comm.flag" ]; then
    die "community tidak sah lolos validasi (contoh: $(head -1 "$TMPDIR_WORK/bad-comm.flag")) — gabungan TIDAK ditulis"
fi
MERGED_SHA="$(sha256_file "$MERGED_NEW")"
log "berkas gabungan sementara: $N_BARU route, sha256=$MERGED_SHA"

if [ "$DRY_RUN" = true ]; then
    log "== DRY-RUN: tidak ada yang diubah =="
    log "ringkasan: kominfo=$N_KOMINFO domains-isp=$N_DOMAINS custom=$N_CUSTOM valid=$N_BARU duplikat=$N_DUP ditolak=$N_TOLAK"
    log "contoh 5 baris pertama hasil gabungan:"
    grep '^route ' "$MERGED_NEW" | head -5 | while IFS= read -r line; do log "  $line"; done
    STATUS="dry-run"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "pemicu" "$TRIGGER")
$(json_kv_num "kominfo" "$N_KOMINFO")
$(json_kv_num "domains_isp" "$N_DOMAINS")
$(json_kv_num "custom" "$N_CUSTOM")
$(json_kv_num "valid" "$N_VALID")
$(json_kv_num "duplikat_dibuang" "$N_DUP")
$(json_kv_num "ditolak" "$N_TOLAK")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "jumlah_baru" "$N_BARU")
$(json_kv_str "sha256_baru" "$MERGED_SHA")
  "exit_code": 0
EOF
)"
    exit "$EXIT_OK"
fi

# --- 6. Deploy atomik + birdc configure ---
# (H2) Gate sintaks SEBELUM atomic_swap: uji berkas gabungan BARU dengan
# `bird -p` memakai salinan bird2.conf yang include-nya diarahkan ke
# berkas baru. Bila gate gagal -> gabungan TIDAK diterapkan (dulu hanya
# rollback sesudah birdc configure gagal).
if command -v bird >/dev/null 2>&1 && [ -f "$BIRD_CONF" ]; then
    BIRD_CONF_TEST="$TMPDIR_WORK/bird2.conf.test"
    sed "s|$MERGED_FILE|$MERGED_NEW|g" "$BIRD_CONF" > "$BIRD_CONF_TEST"
    if ! grep -qF "$MERGED_NEW" "$BIRD_CONF_TEST"; then
        log "PERINGATAN: $BIRD_CONF tidak meng-include $MERGED_FILE — gate bird -p dilewati (fragmen tidak bisa diuji sendiri)"
    elif ! bird -p -c "$BIRD_CONF_TEST" >"$TMPDIR_WORK/bird-p.log" 2>&1; then
        log "bird -p GAGAL: $(cat "$TMPDIR_WORK/bird-p.log" | tr '\n' ' ')"
        die "gate sintaks bird -p gagal — gabungan TIDAK diterapkan"
    else
        log "gate sintaks bird -p OK ($BIRD_CONF_TEST)"
    fi
else
    log "PERINGATAN: bird atau $BIRD_CONF tidak ada — gate bird -p dilewati"
fi
# Cek birdc SEBELUM menukar berkas, supaya kegagalan di sini tidak
# meninggalkan berkas baru yang belum pernah dikonfigurasi BIRD.
need_cmd birdc
BACKUP_MERGED=""
if [ -f "$MERGED_FILE" ]; then
    BACKUP_MERGED="$MERGED_FILE.bak-$(stamp_wib)"
    cp -a "$MERGED_FILE" "$BACKUP_MERGED" || die "gagal backup gabungan lama"
    # (M19) Rotasi backup: simpan maksimal 2 backup terakhir.
    prune_backups "$MERGED_FILE.bak-" 2
    log "backup gabungan lama: $BACKUP_MERGED"
fi
atomic_swap "$MERGED_NEW" "$MERGED_FILE"
log "gabungan diterapkan: $MERGED_FILE"

if ! birdc configure >"$TMPDIR_WORK/birdc.log" 2>&1; then
    log "birdc configure GAGAL: $(cat "$TMPDIR_WORK/birdc.log")"
    if [ -n "$BACKUP_MERGED" ]; then
        cp -a "$BACKUP_MERGED" "$MERGED_FILE"
        birdc configure >"$TMPDIR_WORK/birdc-rollback.log" 2>&1 || true
        log "rollback: gabungan lama dikembalikan + birdc configure ulang"
    fi
    STATUS="gagal-birdc"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "pemicu" "$TRIGGER")
$(json_kv_str "birdc_error" "$(head -c 1000 "$TMPDIR_WORK/birdc.log" | tr '\n' ' ')")
$(json_kv_num "kominfo" "$N_KOMINFO")
$(json_kv_num "domains_isp" "$N_DOMAINS")
$(json_kv_num "custom" "$N_CUSTOM")
$(json_kv_num "valid" "$N_VALID")
$(json_kv_num "duplikat_dibuang" "$N_DUP")
$(json_kv_num "ditolak" "$N_TOLAK")
$(json_kv_num "jumlah_baru" "$N_BARU")
  "exit_code": 1
EOF
)"
    die "birdc configure gagal — sudah rollback ke gabungan sebelumnya"
fi
log "birdc configure OK"

# --- 7. Verifikasi jumlah route terpasang di BIRD ---
set +e
BIRD_OUT="$(birdc show route table "$BIRD_TABLE" 2>"$TMPDIR_WORK/birdc-show.err")"
bird_rc=$?
set -e
if [ "$bird_rc" -ne 0 ]; then
    log "PERINGATAN: birdc show route table $BIRD_TABLE gagal (rc=$bird_rc): $(head -c 300 "$TMPDIR_WORK/birdc-show.err")"
    log "jumlah route di BIRD TIDAK bisa diverifikasi — gabungan tetap terpasang, tandai unverified"
    BIRD_COUNT=-1
    STATUS="sukses-tanpa-verifikasi"
else
    BIRD_COUNT="$(printf '%s\n' "$BIRD_OUT" | grep -cE '^[0-9a-fA-F][0-9a-fA-F:.]*/[0-9]+[[:space:]]' || true)"
    log "route di BIRD tabel $BIRD_TABLE: $BIRD_COUNT (berkas: $N_BARU)"
    if [ "$BIRD_COUNT" -ne "$N_BARU" ]; then
        SELISIH=$(( BIRD_COUNT - N_BARU ))
        log "PERINGATAN: selisih jumlah route di BIRD vs berkas: $SELISIH (bird=$BIRD_COUNT, berkas=$N_BARU) — ROLLBACK"
        if [ -n "$BACKUP_MERGED" ]; then
            cp -a "$BACKUP_MERGED" "$MERGED_FILE"
            birdc configure >"$TMPDIR_WORK/birdc-rollback2.log" 2>&1 || true
            log "rollback: gabungan lama dikembalikan + birdc configure ulang"
        fi
        STATUS="rollback-selisih"
        write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "pemicu" "$TRIGGER")
$(json_kv_num "kominfo" "$N_KOMINFO")
$(json_kv_num "domains_isp" "$N_DOMAINS")
$(json_kv_num "custom" "$N_CUSTOM")
$(json_kv_num "valid" "$N_VALID")
$(json_kv_num "duplikat_dibuang" "$N_DUP")
$(json_kv_num "ditolak" "$N_TOLAK")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "jumlah_baru" "$N_BARU")
$(json_kv_num "route_bird" "$BIRD_COUNT")
$(json_kv_num "selisih" "$SELISIH")
$(json_kv_str "sha256_baru" "$MERGED_SHA")
  "exit_code": 1
EOF
)"
        die "jumlah route di BIRD ($BIRD_COUNT) != berkas ($N_BARU) — sudah rollback"
    fi
    STATUS="sukses"
fi

write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "pemicu" "$TRIGGER")
$(json_kv_num "kominfo" "$N_KOMINFO")
$(json_kv_num "domains_isp" "$N_DOMAINS")
$(json_kv_num "custom" "$N_CUSTOM")
$(json_kv_num "valid" "$N_VALID")
$(json_kv_num "duplikat_dibuang" "$N_DUP")
$(json_kv_num "ditolak" "$N_TOLAK")
$(json_kv_num "jumlah_lama" "$N_LAMA")
$(json_kv_num "jumlah_baru" "$N_BARU")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_num "route_bird" "$BIRD_COUNT")
$(json_kv_str "sha256_baru" "$MERGED_SHA")
$(json_kv_str "merged_file" "$MERGED_FILE")
$(json_kv_bool "force" "$FORCE")
  "exit_code": 0
EOF
)"
log "== $NAME selesai: $STATUS ($N_BARU prefix, bird=$BIRD_COUNT) =="
exit "$EXIT_OK"
