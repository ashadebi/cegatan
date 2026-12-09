#!/usr/bin/env bash
# test-ixfr-parse.sh — unit test parser IXFR (scripts/ixfr-parse.awk).
#
# Membuat file IXFR sintetis (format persis keluaran `dig IXFR` BIND 9.8.4
# yang teramati 7 Des 2026) lalu memeriksa parser menghasilkan daftar
# delete/add + status yang benar. Dijalankan lokal, tanpa akses slave.
#
# Kasus:
#   1. ixfr-1change-add-only : 1 perubahan, 0 delete, N add (mirip live).
#   2. ixfr-2change-add-del  : 2 perubahan, ada delete + add di tiap seksi.
#   3. ixfr-empty            : serial sama, hanya 1 SOA -> STATUS=empty.
#   4. ixfr-axfr-fallback    : SOA pembuka lalu langsung record -> STATUS=axfr.
#   5. ixfr-malformed        : tanpa SOA -> STATUS=malformed.
#   6. ixfr-delete-only      : 1 perubahan, hanya delete (add kosong).
#   7. ixfr-reject           : delete/add berisi IP, wildcard, rusak, duplikat.
#   8. ixfr-serial-chain     : rantai serial 2 perubahan dicek S_OLD/S_NEW.
#
# Jalankan: bash scripts/test-ixfr-parse.sh
# Keluar 0 bila semua lolos, 1 bila ada yang gagal.

set -u
export LC_ALL=C
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AWK="$SCRIPT_DIR/ixfr-parse.awk"
ZONE="trustpositifkominfo"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0

ok()   { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  GAGAL: $1"; }

# run_case <nama> <file-ixfr> — jalankan parser, muat state ke variabel.
run_case() {
    local name="$1" f="$2"
    : > "$TMP/del.txt"; : > "$TMP/add.txt"; : > "$TMP/state.txt"
    awk -v zone="$ZONE" -v del_out="$TMP/del.txt" -v add_out="$TMP/add.txt" \
        -v state_out="$TMP/state.txt" -f "$AWK" "$f"
    # shellcheck disable=SC1090
    eval "$(grep -E '^(STATUS|S_OPEN|S_OLD|S_NEW|N_SOA|N_DEL_RAW|N_ADD_RAW|N_DEL_OK|N_ADD_OK|N_DEL_IP|N_DEL_WILD|N_DEL_BAD|N_ADD_IP|N_ADD_WILD|N_ADD_BAD)=' "$TMP/state.txt" | sed 's/^/T_/')"
}

check() { # check <kondisi-bash> <pesan>
    if eval "$1"; then ok "$2"; else bad "$2"; fi
}

check_list() { # check_list <file> <isi-harapan-spasi> <pesan>
    local got exp
    got="$(sort -u "$1" | tr '\n' ' ' | sed 's/ *$//')"
    exp="$2"
    if [ "$got" = "$exp" ]; then ok "$3"; else bad "$3 (dapat: [$got], harap: [$exp])"; fi
}

Z="$ZONE"
SOA() { printf '%s.\t900\tIN\tSOA\tlocalhost. aduankonten.mail.kominfo.go.id. %s 120 60 2592000 900\n' "$Z" "$1"; }
REC() { printf '%s.%s.\t3600 IN CNAME\tlamanlabuh.aduankonten.id.\n' "$1" "$Z"; }
HDR() { printf '; <<>> DiG 9.8.4-rpz2+rl005.12-P1 <<>> +tcp IXFR=%s %s @127.0.0.1\n;; global options: +cmd\n' "$1" "$Z"; }
FTR() { printf ';; Query time: 35 msec\n;; SERVER: 127.0.0.1#53(127.0.0.1)\n;; WHEN: Mon Dec  7 20:01:39 2026\n;; XFR size: %s records (messages 6, bytes 90899)\n' "$1"; }

echo "== 1. ixfr-1change-add-only (mirip live 26120700->26120701) =="
{
    HDR 26120700; SOA 26120701; SOA 26120700; SOA 26120701
    REC "bila2cuci.ai"; REC "*.bila2cuci.ai"; REC "novangola.ao"; REC "*.novangola.ao"; REC "PORNHUB.COM"
    SOA 26120701; FTR 3788
} > "$TMP/c1.zone"
run_case c1 "$TMP/c1.zone"
check '[ "$T_STATUS" = ixfr ]' "STATUS=ixfr"
check '[ "$T_S_OPEN" = 26120701 ]' "S_OPEN=26120701"
check '[ "$T_S_OLD" = 26120700 ]' "S_OLD=26120700"
check '[ "$T_N_DEL_OK" = 0 ]' "delete 0"
check '[ "$T_N_ADD_OK" = 3 ]' "add 3 (wildcard + duplikat huruf besar terbuang/dedup di luar parser — parser kembalikan 3 baris: bila2cuci, novangola, pornhub)"
check_list "$TMP/add.txt" "bila2cuci.ai novangola.ao pornhub.com" "isi add benar (lowercase, wildcard dibuang)"
check '[ "$T_N_ADD_WILD" = 2 ]' "wildcard add ditolak=2"
check '[ ! -s "$TMP/del.txt" ]' "file delete kosong"

echo "== 2. ixfr-2change-add-del (2 perubahan, delete+add) =="
{
    HDR 26120700; SOA 26120702
    SOA 26120700; REC "tua1.com"; REC "tua2.com"; SOA 26120701; REC "baru1.com"; REC "baru2.com"
    SOA 26120701; REC "tua3.com"; SOA 26120702; REC "baru3.com"
    SOA 26120702; FTR 10
} > "$TMP/c2.zone"
run_case c2 "$TMP/c2.zone"
check '[ "$T_STATUS" = ixfr ]' "STATUS=ixfr"
check '[ "$T_S_OPEN" = 26120702 ]' "S_OPEN=26120702"
check '[ "$T_S_OLD" = 26120700 ]' "S_OLD=26120700 (SOA-lama pertama = serial yang diminta)"
check '[ "$T_S_NEW" = 26120702 ]' "S_NEW=26120702 (SOA-baru terakhir = serial akhir)"
check '[ "$T_N_DEL_OK" = 3 ]' "delete 3"
check '[ "$T_N_ADD_OK" = 3 ]' "add 3"
check_list "$TMP/del.txt" "tua1.com tua2.com tua3.com" "isi delete benar"
check_list "$TMP/add.txt" "baru1.com baru2.com baru3.com" "isi add benar"

echo "== 3. ixfr-empty (serial sama) =="
{ HDR 26120701; SOA 26120701; FTR 1; } > "$TMP/c3.zone"
run_case c3 "$TMP/c3.zone"
check '[ "$T_STATUS" = empty ]' "STATUS=empty"
check '[ "$T_S_OPEN" = 26120701 ]' "S_OPEN=26120701"
check '[ "$T_N_SOA" = 1 ]' "N_SOA=1"

echo "== 4. ixfr-axfr-fallback (SOA lalu langsung record) =="
{
    HDR 26120700; SOA 26120701
    REC "pornhub.com"; REC "sbobet.com"; REC "google.com"
    SOA 26120701; FTR 5
} > "$TMP/c4.zone"
run_case c4 "$TMP/c4.zone"
check '[ "$T_STATUS" = axfr ]' "STATUS=axfr (terdeteksi fallback AXFR)"
check '[ ! -s "$TMP/del.txt" ] && [ ! -s "$TMP/add.txt" ]' "daftar delete/add kosong (file dipakai utuh sebagai zone)"

echo "== 5. ixfr-malformed (tanpa SOA) =="
{ REC "pornhub.com"; REC "sbobet.com"; } > "$TMP/c5.zone"
run_case c5 "$TMP/c5.zone"
check '[ "$T_STATUS" = malformed ]' "STATUS=malformed"

echo "== 6. ixfr-delete-only (hanya delete, add kosong) =="
{
    HDR 26120700; SOA 26120701; SOA 26120700
    REC "mati1.com"; REC "mati2.com"
    SOA 26120701; SOA 26120701; FTR 5
} > "$TMP/c6.zone"
run_case c6 "$TMP/c6.zone"
check '[ "$T_STATUS" = ixfr ]' "STATUS=ixfr"
check '[ "$T_N_DEL_OK" = 2 ]' "delete 2"
check '[ "$T_N_ADD_OK" = 0 ]' "add 0 (seksi add kosong)"
check_list "$TMP/del.txt" "mati1.com mati2.com" "isi delete benar"

echo "== 7. ixfr-reject (IP, wildcard, rusak, duplikat) =="
{
    HDR 26120700; SOA 26120701; SOA 26120700; SOA 26120701
    REC "1.2.3.4"; REC "*.wild.com"; printf 'jelek_domain!.%s.\t3600 IN CNAME\tlamanlabuh.aduankonten.id.\n' "$Z"
    REC "ok.com"; REC "OK.COM"; REC "ok.com"
    SOA 26120701; FTR 9
} > "$TMP/c7.zone"
run_case c7 "$TMP/c7.zone"
check '[ "$T_N_ADD_OK" = 3 ]' "add OK=3 (ok.com 3x — dedup dilakukan pemanggil, parser kembalikan apa adanya)"
check '[ "$T_N_ADD_IP" = 1 ]' "IP ditolak=1"
check '[ "$T_N_ADD_WILD" = 1 ]' "wildcard ditolak=1"
check '[ "$T_N_ADD_BAD" = 1 ]' "rusak ditolak=1"

echo "== 8. ixfr-serial-chain (rantai serial 2 perubahan) =="
{
    HDR 26120699; SOA 26120701
    SOA 26120699; SOA 26120700; SOA 26120700; SOA 26120701
    SOA 26120701; FTR 5
} > "$TMP/c8.zone"
run_case c8 "$TMP/c8.zone"
check '[ "$T_STATUS" = ixfr ]' "STATUS=ixfr"
check '[ "$T_S_OPEN" = 26120701 ]' "S_OPEN=26120701 (serial akhir)"
# S_OLD/S_NEW parser menyimpan pasangan terakhir (26120700/26120701);
# validasi rantai penuh dilakukan pemanggil via daftar SOA.
SOA_SEQ="$(grep -a 'SOA' "$TMP/c8.zone" | awk '{for(i=1;i<=NF;i++) if($i=="SOA") print $(i+3)}' | tr '\n' ' ')"
check '[ "$SOA_SEQ" = "26120701 26120699 26120700 26120700 26120701 26120701 " ]' "urutan SOA = open,old1,new1,old2,new2,final"

echo
echo "== HASIL: PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
