#!/usr/bin/env awk
# ixfr-parse.awk — parser respons IXFR (dig) -> daftar delete/add + status.
#
# Dipakai sync-kominfo-axfr.sh (mode IXFR). Diuji unit via
# test-ixfr-parse.sh (data sintetis). JANGAN ubah format output tanpa
# mengubah script pemanggil + unit test.
#
# FORMAT INPUT (keluaran `dig +tcp IXFR=<serial> <zone> @127.0.0.1`,
# BIND 9.8.4, teramati 7 Des 2026):
#   ; <<>> DiG ... (komentar, diawali ';')
#   SOA <serial-sekarang>              <- SOA pembuka (serial zone saat ini)
#   SOA <serial-lama>                  <- awal seksi DELETE perubahan ke-1
#   [record yang dihapus]              <- (bisa kosong)
#   SOA <serial-baru>                  <- awal seksi ADD perubahan ke-1
#   [record yang ditambah]             <- (bisa kosong)
#   SOA <serial-lama-2>                <- perubahan ke-2 (bila ada)
#   ... dst ...
#   SOA <serial-sekarang>              <- SOA penutup
#   ;; Query time / SERVER / WHEN / XFR size (komentar)
# Aturan:
#   - Record antara SOA-lama dan SOA-baru = DELETE.
#   - Record antara SOA-baru dan SOA berikut = ADD.
#   - SOA penutup tidak bisa dibedakan dari SOA-lama perubahan berikut
#     hanya dari serialnya (serial penutup == serial-baru terakhir) —
#     parser menanganinya dengan "tentatif": SOA di seksi ADD dianggap
#     SOA-lama berikut; bila file berakhir setelahnya (tanpa record),
#     tidak ada record yang salah alokasi. Aman.
#   - IXFR kosong (serial sama): hanya 1 SOA, 0 record -> STATUS=empty.
#   - Fallback AXFR (journal habis): SOA pembuka lalu LANGSUNG record
#     data (bukan SOA) -> STATUS=axfr (file adalah zone penuh).
#   - Record data di seksi DELETE/ADD diekstrak seperti parse AXFR:
#     hanya CNAME, buang owner IP, buang wildcard, strip suffix zone,
#     lowercase, validasi domain ketat. Yang tidak lolos dicatat.
#
# OUTPUT:
#   del_out : satu domain bersih per baris (yang dihapus)
#   add_out : satu domain bersih per baris (yang ditambah)
#   state_out : baris KUNCI=nilai:
#     STATUS=ixfr|empty|axfr|malformed
#     S_OPEN=<serial SOA pembuka / serial zone saat ini>
#     S_OLD=<serial SOA-lama pertama (yg diminta) atau kosong>
#     S_NEW=<serial SOA-baru terakhir atau kosong>
#     N_SOA=<jumlah record SOA>
#     N_DEL_RAW/N_ADD_RAW=<record data mentah di tiap seksi>
#     N_DEL_OK/N_ADD_OK=<domain bersih lolos validasi>
#     N_DEL_IP/N_ADD_IP, N_DEL_WILD/N_ADD_WILD, N_DEL_BAD/N_ADD_BAD
#
# PEMAKAIAN:
#   awk -v zone="trustpositifkominfo" -v del_out=/tmp/del.txt \
#       -v add_out=/tmp/add.txt -v state_out=/tmp/state.txt \
#       -f ixfr-parse.awk ixfr.zone
# Kode keluar awk selalu 0; status dibaca dari state_out.

BEGIN {
    state = 0          # 0=START, 1=EXPECT_OLD, 2=DELETE, 3=ADD
    # S_OLD = SOA-lama PERTAMA (harus == serial yang diminta);
    # S_NEW = SOA-baru TERAKHIR (harus == S_OPEN). SOA di seksi ADD
    # yang tentatif (kemungkinan SOA-lama berikut / penutup) TIDAK
    # menimpa keduanya — rantai penuh divalidasi pemanggil via daftar SOA.
    s_open = ""; s_old = ""; s_new = ""
    n_soa = 0
    n_del_raw = 0; n_add_raw = 0
    n_del_ok = 0; n_add_ok = 0
    n_del_ip = 0; n_del_wild = 0; n_del_bad = 0
    n_add_ip = 0; n_add_wild = 0; n_add_bad = 0
    status = "ixfr"
}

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

function is_soa(    i) {
    for (i = 1; i <= NF; i++) if ($i == "SOA") return 1
    return 0
}

function soa_serial(    i) {
    for (i = 1; i <= NF; i++) if ($i == "SOA") return $(i+3)
    return ""
}

# extract_domain: kembalikan domain bersih (lowercase), atau:
#   ""     = bukan CNAME / tidak bisa diekstrak (lewati diam-diam)
#   "IP"   = owner berupa IPv4
#   "WILD" = owner wildcard (*.)
function extract_domain(    owner, cname_pos, i) {
    owner = $1
    cname_pos = 0
    for (i = 1; i <= NF; i++) if ($i == "CNAME") { cname_pos = i; break }
    if (cname_pos == 0) return ""
    if (owner ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\./) return "IP"
    if (owner ~ /^\*\./) return "WILD"
    sub("\\." zone "\\.$", "", owner)
    return tolower(owner)
}

/^[[:space:]]*;/ { next }
NF == 0 { next }
{
    if (is_soa()) {
        n_soa++
        if (state == 0) { s_open = soa_serial(); state = 1; next }
        if (state == 1) { if (s_old == "") s_old = soa_serial(); state = 2; next }
        if (state == 2) { s_new = soa_serial(); state = 3; next }
        if (state == 3) { state = 2; next }
        next
    }
    # --- record data ---
    if (state == 0) { status = "malformed"; next }
    if (state == 1) { status = "axfr"; next }
    if (state == 2) {
        n_del_raw++
        d = extract_domain()
        if (d == "") next
        if (d == "IP") { n_del_ip++; next }
        if (d == "WILD") { n_del_wild++; next }
        if (!valid_domain(d)) { n_del_bad++; next }
        print d > del_out; n_del_ok++
        next
    }
    if (state == 3) {
        n_add_raw++
        d = extract_domain()
        if (d == "") next
        if (d == "IP") { n_add_ip++; next }
        if (d == "WILD") { n_add_wild++; next }
        if (!valid_domain(d)) { n_add_bad++; next }
        print d > add_out; n_add_ok++
        next
    }
}
END {
    if (status != "axfr") {
        if (n_soa == 0) {
            status = "malformed"
        } else if (n_soa == 1 && n_del_raw == 0 && n_add_raw == 0) {
            status = "empty"
        } else if (state == 1) {
            status = "malformed"
        }
    }
    printf "STATUS=%s\nS_OPEN=%s\nS_OLD=%s\nS_NEW=%s\nN_SOA=%d\nN_DEL_RAW=%d\nN_ADD_RAW=%d\nN_DEL_OK=%d\nN_ADD_OK=%d\nN_DEL_IP=%d\nN_DEL_WILD=%d\nN_DEL_BAD=%d\nN_ADD_IP=%d\nN_ADD_WILD=%d\nN_ADD_BAD=%d\n", \
        status, s_open, s_old, s_new, n_soa, n_del_raw, n_add_raw, \
        n_del_ok, n_add_ok, n_del_ip, n_del_wild, n_del_bad, \
        n_add_ip, n_add_wild, n_add_bad > state_out
}
