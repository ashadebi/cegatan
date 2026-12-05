#!/usr/bin/env bash
# sync-custom-blacklist.sh — unduh + parse daftar blacklist custom (model SATU file).
#
# Pemakaian: sync-custom-blacklist.sh [nama-sumber]
#   Tanpa argumen: proses semua sumber aktif. Dengan [nama-sumber]: hanya
#   sumber itu yang diunduh/diproses ulang; sumber lain tetap dipakai dari
#   daftarnya yang sudah ada (lihat mode satu sumber di loop utama).
#
# Daftar sumber dibaca dari /etc/cegatan/custom-sources.json (ditulis dashboard):
#   [{"name": "...", "url": "...", "format": "plain|hosts|rpz|domains_isp|csv",
#     "enabled": true, "csv_column": 0, "kind": "custom|manual"}]
#   ATAU {"sources": [...]} (bentuk yang ditulis dashboard — keduanya diterima).
#   kind="manual" = sumber khusus tanpa URL; daftarnya ditulis dashboard
#   langsung ke /var/lib/cegatan/lists/custom/manual.txt (tidak diunduh).
#   Bila kind tidak ada: tanpa URL -> "manual", ada URL -> "custom".
# Bila file tidak ada / kosong / tidak ada sumber aktif -> keluar dengan pesan
# "tidak ada sumber aktif" (exit 0).
#
# FORMAT WHITELIST (yang dibaca script ini — samakan dengan yang ditulis dashboard):
#   1. /etc/cegatan/whitelist.txt — teks polos, satu domain per baris.
#      Baris "#" komentar. Ini format utama yang dipakai dashboard Cegatan.
#   2. /etc/dnsdist/whitelist.lua — berkas Lua dnsdist. Diasumsikan berisi
#      entri berbentuk whitelist:add("contoh.com") atau tabel Lua
#      whitelist = { "contoh.com", "lain.example" }. Script mengambil semua
#      string berpetik yang bentuknya domain. CATATAN: format Lua ini asumsi
#      dari pola umum dnsdist; HARUS dikonfirmasi ke subagent dashboard —
#      bila dashboard menulis format lain, sesuaikan ekstraktor di sini.
#   Whitelist MENANG: entri custom yang bertabrakan dengan whitelist TIDAK
#   diterapkan dan dicatat alasannya (termasuk subdomain dari domain whitelist,
#   dan wildcard yang cakupannya memuat domain whitelist).
#
# Pipeline 9 langkah (sesuai blueprint "Blacklist custom dan cara parsing"):
#   1. Unduh ke berkas sementara; berhenti bila ukuran/checksum sama dengan
#      sebelumnya (sumber dilewati sebagai "tidak-berubah").
#   2. Buang baris kosong/komentar/header/karakter rusak; hitung + simpan sampel.
#   3. Normalisasi: potong skema/path/port, lowercase, buang titik akhir,
#      IDN -> punycode (pakai idn2 bila ada; bila tidak ada, entri IDN dilewati
#      dan dicatat di laporan).
#   4. Pisahkan domain vs IPv4/IPv6 polos vs CIDR vs karantina.
#   5. Wildcard eksplisit (*.domain -> aturan domain+subdomain; basis domain
#      masuk CDB sekaligus dicatat di custom-wildcards.txt untuk pencocokan
#      akhiran oleh dnsdist Lua; ditandai di laporan).
#   6. Dedup dalam sumber; tandai tumpang tindih dengan daftar utama
#      (kominfo-domains.txt) + whitelist (whitelist MENANG).
#   7. Pagar jumlah: menyusut >20% atau membengkak >100% vs run sebelumnya
#      -> tahan + minta persetujuan (exit 2).
#   8. Tulis daftar per sumber ke lists/custom/<slug>.txt (slug = nama
#      sumber di-lowercase, karakter selain [a-z0-9_-] diganti '_') +
#      gabungan sumber custom aktif ke lists/custom-domains.txt; IP/CIDR
#      hasil parse ditulis juga ke /var/lib/cegatan/custom-ips.txt
#      (TIDAK masuk CDB — inert untuk dnsdist, bahan RTBH/dashboard).
#      Lalu panggil merge-blacklist.sh — merge yang membangun SATU
#      trustpositif.cdb efektif (Kominfo + custom). TIDAK ADA lagi CDB custom terpisah.
#   9. Simpan laporan parsing per run (masuk, domain, IP, prefix, duplikat,
#      ditolak, karantina, tertahan whitelist).
#
# Kunci config [custom] (default dalam kurung):
#   sources_json   /etc/cegatan/custom-sources.json
#   whitelist_lua  /etc/dnsdist/whitelist.lua
#   whitelist_txt  /etc/cegatan/whitelist.txt
#   main_domains_file  /var/lib/cegatan/lists/kominfo-domains.txt
#   list_file      /var/lib/cegatan/lists/custom-domains.txt
#   merge_script   <dir-script-ini>/merge-blacklist.sh
#   ips_file       /var/lib/cegatan/custom-ips.txt
#   wildcards_file /var/lib/cegatan/custom-wildcards.txt
#   state_dir      /var/lib/cegatan/custom
#   drop_threshold_pct   20
#   growth_threshold_pct 100
#
# Laporan run JSON di /var/lib/cegatan/sync-runs/ + laporan per sumber di state_dir.
# Kode keluar: 0 sukses, 1 gagal, 2 DITAHAN pagar jumlah.

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

NAME="sync-custom-blacklist"
common_init "$NAME"
acquire_lock "$NAME"

# Argumen opsional: [nama-sumber] — bila diisi, hanya sumber itu yang
# diunduh/diproses ulang (dipakai dashboard: helper "sync-custom <nama>").
# Sumber lain TIDAK disentuh (tidak diunduh, tidak dihapus) dan daftarnya
# yang sudah ada tetap dipakai saat gabungan dibangun, jadi
# custom-domains.txt tidak kehilangan entri sumber lain.
ONLY_SOURCE="${1:-}"
ONLY_SLUG=""
if [ -n "$ONLY_SOURCE" ]; then
    ONLY_SLUG="$(printf '%s' "$ONLY_SOURCE" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9_-' '_')"
    log "mode satu sumber: hanya [$ONLY_SOURCE]"
fi
MATCHED=false

need_cmd curl python3 sha256sum
# Script ini TIDAK membangun CDB apa pun (tidak butuh `cdb`); CDB dibangun
# merge-blacklist.sh yang dipanggil di langkah 8.

SOURCES_JSON="$(cfg_get custom sources_json /etc/cegatan/custom-sources.json)"
WHITELIST_LUA="$(cfg_get custom whitelist_lua /etc/dnsdist/whitelist.lua)"
WHITELIST_TXT="$(cfg_get custom whitelist_txt /etc/cegatan/whitelist.txt)"
MAIN_DOMAINS="$(cfg_get custom main_domains_file "$WORK_DIR/lists/kominfo-domains.txt")"
LIST_FILE="$(cfg_get custom list_file "$WORK_DIR/lists/custom-domains.txt")"
MERGE_SCRIPT="$(cfg_get custom merge_script "$SCRIPT_DIR/merge-blacklist.sh")"
IPS_FILE="$(cfg_get custom ips_file "$WORK_DIR/custom-ips.txt")"
WILDCARDS_FILE="$(cfg_get custom wildcards_file "$WORK_DIR/custom-wildcards.txt")"
STATE_DIR="$(cfg_get custom state_dir "$WORK_DIR/custom")"
# Direktori daftar per sumber = <dir list_file>/custom
# (mis. /var/lib/cegatan/lists/custom).
CUSTOM_DIR="$(dirname "$LIST_FILE")/custom"
DROP_THR="$(cfg_get custom drop_threshold_pct 20)"
GROW_THR="$(cfg_get custom growth_threshold_pct 100)"

TMPDIR_WORK="$(mktemp -d "$WORK_DIR/.custom-tmp.XXXXXX")"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

START_WIB="$(now_wib)"
STATUS="gagal"
HELD_REASON=""
MERGE_HASIL="tidak-dipicu"

mkdir -p "$STATE_DIR" "$CUSTOM_DIR" "$(dirname "$LIST_FILE")" "$(dirname "$IPS_FILE")"
# (M16) Direktori state root-only (0700): file state dibaca sebagai data
# via state_get, tetapi direktori tetap tidak boleh ditulis non-root.
# Dashboard tidak membaca direktori ini (hanya lists/ + custom-ips.txt).
chmod 700 "$STATE_DIR" 2>/dev/null || true

# --- Baca daftar sumber (JSON -> TSV) ---
if [ ! -f "$SOURCES_JSON" ]; then
    log "tidak ada sumber aktif (berkas tidak ada: $SOURCES_JSON)"
    STATUS="tidak-ada-sumber"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "tidak ada sumber aktif")
  "exit_code": 0
EOF
)"
    exit "$EXIT_OK"
fi

python3 - "$SOURCES_JSON" > "$TMPDIR_WORK/sources.tsv" <<'PYEOF'
import json, re, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"ERROR: tidak bisa membaca {sys.argv[1]}: {e}", file=sys.stderr)
    sys.exit(1)
if isinstance(data, dict):
    data = data.get("sources", [])
if not isinstance(data, list):
    print("ERROR: custom-sources.json harus berisi array atau {\"sources\": [...]}", file=sys.stderr)
    sys.exit(1)
# (L13) Slug deterministik mengikuti urutan JSON — SAMA dengan logika di
# merge-blacklist.sh. Hanya sumber enabled yang dihitung tabrakannya
# (merge juga hanya melihat yang enabled); sumber nonaktif mendapat slug
# dasar (tidak dipakai bash karena dilewati).
seen_slugs = {}
for s in data:
    if not isinstance(s, dict):
        continue
    name = str(s.get("name", "")).strip()
    url = str(s.get("url", "") or "").strip()
    fmt = str(s.get("format", "plain")).strip().lower()
    enabled = "1" if s.get("enabled", True) else "0"
    col = str(s.get("csv_column", 0))
    kind = str(s.get("kind", "") or "").strip().lower()
    if not kind:
        kind = "manual" if not url else "custom"
    slug = re.sub(r'[^a-z0-9_-]', '_', name.lower())
    if enabled == "1":
        if slug in seen_slugs:
            seen_slugs[slug] += 1
            new_slug = "%s-%d" % (slug, seen_slugs[slug])
            print(f"PERINGATAN: slug '{slug}' tabrakan untuk sumber '{name}', dipakai '{new_slug}'", file=sys.stderr)
            slug = new_slug
        else:
            seen_slugs[slug] = 1
    # Pemisah \x1f (bukan tab): tab adalah IFS-whitespace di bash sehingga
    # field kosong (url kosong pada sumber manual) akan bergeser saat
    # dibaca `read` — \x1f bukan whitespace, field kosong aman.
    print("\x1f".join([name, url, fmt, enabled, col, kind, slug]))
PYEOF
if [ ! -s "$TMPDIR_WORK/sources.tsv" ]; then
    log "tidak ada sumber aktif (daftar kosong di $SOURCES_JSON)"
    STATUS="tidak-ada-sumber"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "tidak ada sumber aktif")
  "exit_code": 0
EOF
)"
    exit "$EXIT_OK"
fi

# --- Prosesor per sumber (python): normalisasi + klasifikasi + laporan ---
cat > "$TMPDIR_WORK/process_source.py" <<'PYEOF'
import sys, os, re, json, subprocess, ipaddress, argparse

ap = argparse.ArgumentParser()
ap.add_argument("--input", required=True)
ap.add_argument("--format", required=True)
ap.add_argument("--csv-column", type=int, default=0)
ap.add_argument("--out-prefix", required=True)
ap.add_argument("--whitelist-lua", default="")
ap.add_argument("--whitelist-txt", default="")
ap.add_argument("--main-domains", default="")
ap.add_argument("--source-name", default="")
ap.add_argument("--source-url", default="")
a = ap.parse_args()

DOMAIN_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')
HEADER_WORDS = {"domain", "domains", "url", "host", "hostname", "address", "name", "domain_name"}

def load_whitelist():
    wl = set()
    if a.whitelist_txt and os.path.isfile(a.whitelist_txt):
        for line in open(a.whitelist_txt, encoding="utf-8", errors="replace"):
            v = line.strip().lower().rstrip(".")
            if v and not v.startswith("#") and DOMAIN_RE.match(v):
                wl.add(v)
    if a.whitelist_lua and os.path.isfile(a.whitelist_lua):
        text = open(a.whitelist_lua, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r'''["']([A-Za-z0-9._-]+)["']''', text):
            v = m.group(1).lower().rstrip(".")
            if DOMAIN_RE.match(v):
                wl.add(v)
    return wl

def load_main():
    s = set()
    if a.main_domains and os.path.isfile(a.main_domains):
        for line in open(a.main_domains, encoding="utf-8", errors="replace"):
            v = line.strip().lower()
            if v:
                s.add(v)
    return s

WHITELIST = load_whitelist()
MAIN = load_main()

def to_ascii(s):
    """IDN -> punycode via idn2. Kembali (hasil, alasan_gagal|None)."""
    if all(ord(c) < 128 for c in s):
        return s, None
    try:
        p = subprocess.run(["idn2", "--quiet", s], capture_output=True,
                           text=True, timeout=10)
        out = p.stdout.strip()
        if p.returncode == 0 and out and all(ord(c) < 128 for c in out):
            return out, None
        return None, "idn-gagal-konversi"
    except FileNotFoundError:
        return None, "idn-tanpa-idn2"
    except Exception:
        return None, "idn-gagal-konversi"

def normalize(raw, first_data):
    """Kembali (nilai_ternormalisasi, alasan_lewat|None)."""
    s = raw.rstrip("\r\n")
    if s.strip() == "":
        return None, "kosong"
    if s.lstrip().startswith(("#", "//", ";", "$")):
        return None, "komentar/header"
    if any(ord(c) < 32 or ord(c) == 127 for c in s):
        return None, "karakter-rusak"
    if a.format == "rpz" and (raw.startswith((" ", "\t"))):
        return None, "lanjutan-rpz"
    if a.format == "hosts":
        parts = s.split()
        if len(parts) >= 2:
            try:
                ipaddress.ip_address(parts[0])
                s = parts[-1]
            except ValueError:
                pass
        elif len(parts) == 1:
            s = parts[0]
    elif a.format == "rpz":
        parts = s.split()
        if not parts:
            return None, "kosong"
        s = parts[0]
    elif a.format == "csv":
        cols = s.split(",")
        if first_data and len(cols) > a.csv_column and \
                cols[a.csv_column].strip().strip('"').strip("'").lower() in HEADER_WORDS:
            return None, "header-csv"
        if a.csv_column >= len(cols):
            return None, "kolom-kosong"
        s = cols[a.csv_column].strip().strip('"').strip("'")
    if "://" in s:
        s = s.split("://", 1)[1]
    # Jangan potong "/" bila ini CIDR (IP/prefix), bukan path URL.
    is_cidr_like = False
    if "/" in s:
        head, _, tail = s.partition("/")
        if tail.isdigit() and ("." in head or ":" in head):
            try:
                ipaddress.ip_network(s, strict=False)
                is_cidr_like = True
            except ValueError:
                pass
    if not is_cidr_like:
        s = s.split("/")[0].split("?")[0].split("#")[0]
    if s.count(":") == 1:
        host, port = s.rsplit(":", 1)
        if port.isdigit() and host:
            s = host
    s = s.strip().lower().rstrip(".")
    if not s:
        return None, "kosong"
    return s, None

def classify(s):
    if s.startswith("*."):
        base = s[2:]
        if DOMAIN_RE.match(base) and len(base) <= 253:
            return "wildcard", base
        return "karantina", s
    if "/" in s:
        try:
            return "cidr", str(ipaddress.ip_network(s, strict=False))
        except ValueError:
            pass
    try:
        return "ip", str(ipaddress.ip_address(s))
    except ValueError:
        pass
    if DOMAIN_RE.match(s) and len(s) <= 253:
        return "domain", s
    return "karantina", s

def whitelist_hit(kind, value):
    """True bila entri bertabrakan dengan whitelist (whitelist MENANG)."""
    if kind == "domain":
        for w in WHITELIST:
            if value == w or value.endswith("." + w):
                return w
    elif kind == "wildcard":
        for w in WHITELIST:
            if w == value or w.endswith("." + value) or value.endswith("." + w):
                return w
    return None

counts = dict(masuk=0, dilewati=0, domain=0, ip=0, cidr=0, wildcard=0,
              duplikat=0, ditolak=0, karantina=0, tumpang_tindih_utama=0,
              tertahan_whitelist=0, idn_dikonversi=0, idn_dilewati=0)
domains, ips, wildcards = set(), set(), set()
quarantine, held, rejected_sample = [], [], []
seen = set()
first_data = True

with open(a.input, encoding="utf-8", errors="replace") as f:
    for raw in f:
        counts["masuk"] += 1
        val, reason = normalize(raw, first_data)
        first_data = False
        if val is None:
            if reason in ("kosong", "komentar/header", "header-csv", "lanjutan-rpz"):
                counts["dilewati"] += 1
            else:
                counts["ditolak"] += 1
                if len(rejected_sample) < 200:
                    rejected_sample.append(f"{raw.rstrip()!r} || {reason}")
            continue
        val2, idn_reason = to_ascii(val)
        if val2 is None:
            counts["ditolak"] += 1
            counts["idn_dilewati"] += 1
            if len(rejected_sample) < 200:
                rejected_sample.append(f"{val!r} || {idn_reason}")
            continue
        if val2 != val:
            counts["idn_dikonversi"] += 1
        kind, norm = classify(val2)
        key = (kind, norm)
        if key in seen:
            counts["duplikat"] += 1
            continue
        seen.add(key)
        if kind == "karantina":
            counts["karantina"] += 1
            quarantine.append(norm)
            continue
        if kind in ("domain", "wildcard"):
            hit = whitelist_hit(kind, norm)
            if hit:
                counts["tertahan_whitelist"] += 1
                held.append(f"{norm} || whitelist: {hit}")
                continue
            if norm in MAIN:
                counts["tumpang_tindih_utama"] += 1
        if kind == "domain":
            domains.add(norm)
            counts["domain"] += 1
        elif kind == "wildcard":
            wildcards.add(norm)
            domains.add(norm)  # basis wildcard ikut masuk CDB (blokir basisnya)
            counts["wildcard"] += 1
        elif kind == "ip":
            ips.add(norm)
            counts["ip"] += 1
        elif kind == "cidr":
            ips.add(norm)
            counts["cidr"] += 1

p = a.out_prefix
with open(p + ".domains.txt", "w") as f:
    f.write("\n".join(sorted(domains)) + ("\n" if domains else ""))
with open(p + ".ips.txt", "w") as f:
    f.write("\n".join(sorted(ips)) + ("\n" if ips else ""))
with open(p + ".wildcards.txt", "w") as f:
    f.write("\n".join(sorted(wildcards)) + ("\n" if wildcards else ""))
with open(p + ".quarantine.txt", "w") as f:
    f.write("\n".join(sorted(set(quarantine))) + ("\n" if quarantine else ""))
with open(p + ".whitelist-held.txt", "w") as f:
    f.write("\n".join(sorted(set(held))) + ("\n" if held else ""))
with open(p + ".rejected.sample", "w") as f:
    f.write("\n".join(rejected_sample) + ("\n" if rejected_sample else ""))

report = {"name": a.source_name, "url": re.sub(r'://[^@]+@', '://', a.source_url),
          "format": a.format, "status": "ok", **counts}
with open(p + ".report.json", "w") as f:
    json.dump(report, f, indent=2)
print(json.dumps(counts))
PYEOF

# --- Proses tiap sumber aktif ---
COMBINED_DOMAINS="$TMPDIR_WORK/combined-domains.txt"
COMBINED_IPS="$TMPDIR_WORK/combined-ips.txt"
COMBINED_WILDCARDS="$TMPDIR_WORK/combined-wildcards.txt"
: > "$COMBINED_DOMAINS"; : > "$COMBINED_IPS"; : > "$COMBINED_WILDCARDS"
SOURCES_REPORTS="$TMPDIR_WORK/source-reports"
mkdir -p "$SOURCES_REPORTS"
N_Sumber=0 N_Aktif=0 N_TidakBerubah=0 N_Gagal=0
MANUAL_INCLUDED=false

# publish_source_file <slug> <file-domains> — salin daftar domain satu
# sumber ke lists/custom/<slug>.txt secara atomik (agar merge yang
# membacanya tidak pernah melihat berkas setengah tertulis).
publish_source_file() {
    local slug="$1" src="$2"
    [ -f "$src" ] || return 0
    cp "$src" "$CUSTOM_DIR/.$slug.txt.tmp" && mv -f "$CUSTOM_DIR/.$slug.txt.tmp" "$CUSTOM_DIR/$slug.txt"
}

while IFS=$'\x1f' read -r sname surl sfmt senabled scol skind sslug; do
    [ -z "$sname" ] && continue
    N_Sumber=$((N_Sumber + 1))
    # Slug dari generator TSV (sudah didedup, L13 — SAMA dengan slugify
    # di merge-blacklist.sh). Fallback ke slugify lama bila kosong.
    if [ -n "$sslug" ]; then
        safe="$sslug"
    else
        safe="$(printf '%s' "$sname" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9_-' '_')"
    fi
    # Mode satu sumber: sumber lain tidak diproses ulang -- tapi daftarnya
    # yang sudah ada tetap dipakai agar gabungan tidak kehilangan entrinya.
    if [ -n "$ONLY_SOURCE" ]; then
        if [ "$sname" = "$ONLY_SOURCE" ] || [ "$safe" = "$ONLY_SLUG" ]; then
            MATCHED=true
        else
            if [ "$senabled" != "1" ]; then
                log "sumber [$sname] nonaktif — dilewati (mode satu sumber, file tidak dihapus)"
                continue
            fi
            N_Aktif=$((N_Aktif + 1))
            N_TidakBerubah=$((N_TidakBerubah + 1))
            if [ "$skind" = "manual" ] || [ -z "$surl" ]; then
                if [ "$safe" = "manual" ]; then MANUAL_INCLUDED=true; fi
                if [ -f "$CUSTOM_DIR/$safe.txt" ]; then
                    log "sumber [$sname] (manual): dipakai dari daftar lama ($CUSTOM_DIR/$safe.txt)"
                    sort -u "$CUSTOM_DIR/$safe.txt" >> "$COMBINED_DOMAINS"
                fi
            else
                if [ -f "$CUSTOM_DIR/$safe.txt" ]; then
                    log "sumber [$sname]: dipakai dari daftar lama ($CUSTOM_DIR/$safe.txt)"
                    cat "$CUSTOM_DIR/$safe.txt" >> "$COMBINED_DOMAINS"
                else
                    log "sumber [$sname]: belum ada daftar lama — 0 entri"
                fi
                [ -f "$STATE_DIR/$safe.ips.txt" ] && cat "$STATE_DIR/$safe.ips.txt" >> "$COMBINED_IPS"
                [ -f "$STATE_DIR/$safe.wildcards.txt" ] && cat "$STATE_DIR/$safe.wildcards.txt" >> "$COMBINED_WILDCARDS"
            fi
            continue
        fi
    fi
    if [ "$senabled" != "1" ]; then
        log "sumber [$sname] nonaktif — dilewati"
        # Bersihkan daftar turunan sumber URL yang dimatikan supaya tidak
        # tertinggal sebagai umpan bila dibaca langsung; daftar manual
        # TIDAK dihapus (milik dashboard, tetap tersimpan untuk nanti).
        if [ "$skind" != "manual" ] && [ -f "$CUSTOM_DIR/$safe.txt" ]; then
            rm -f "$CUSTOM_DIR/$safe.txt" && log "daftar lama sumber nonaktif dihapus: $CUSTOM_DIR/$safe.txt"
        fi
        continue
    fi
    # Sumber manual (kind=manual, tanpa URL): TIDAK diunduh — daftarnya
    # ditulis dashboard langsung ke lists/custom/<slug>.txt. Sertakan
    # bila ada; bila belum ada, catat peringatan (0 entri).
    if [ "$skind" = "manual" ] || [ -z "$surl" ]; then
        N_Aktif=$((N_Aktif + 1))
        MANUAL_FILE="$CUSTOM_DIR/$safe.txt"
        if [ "$safe" = "manual" ]; then MANUAL_INCLUDED=true; fi
        if [ -f "$MANUAL_FILE" ]; then
            N_MANUAL="$(wc -l < "$MANUAL_FILE")"
            log "sumber [$sname] (manual): $N_MANUAL domain dari $MANUAL_FILE (tidak diunduh)"
            sort -u "$MANUAL_FILE" >> "$COMBINED_DOMAINS"
            python3 -c 'import json,sys; json.dump({"name":sys.argv[1],"url":"","format":"manual","status":"manual","masuk":int(sys.argv[2]),"dilewati":0,"domain":int(sys.argv[2]),"ip":0,"cidr":0,"wildcard":0,"duplikat":0,"ditolak":0,"karantina":0,"tumpang_tindih_utama":0,"tertahan_whitelist":0,"idn_dikonversi":0,"idn_dilewati":0}, open(sys.argv[3],"w"), indent=2)' \
                "$sname" "$N_MANUAL" "$SOURCES_REPORTS/$safe.report.json"
        else
            log "PERINGATAN: sumber [$sname] (manual) aktif tapi daftar belum ada: $MANUAL_FILE (0 entri)"
            python3 -c 'import json,sys; json.dump({"name":sys.argv[1],"url":"","format":"manual","status":"manual-tanpa-file","masuk":0,"dilewati":0,"domain":0,"ip":0,"cidr":0,"wildcard":0,"duplikat":0,"ditolak":0,"karantina":0,"tumpang_tindih_utama":0,"tertahan_whitelist":0,"idn_dikonversi":0,"idn_dilewati":0}, open(sys.argv[2],"w"), indent=2)' \
                "$sname" "$SOURCES_REPORTS/$safe.report.json"
        fi
        continue
    fi
    case "$sfmt" in
        plain|hosts|rpz|domains_isp|csv) ;;
        *) log "sumber [$sname] format tidak dikenal: $sfmt — dilewati"; continue ;;
    esac
    N_Aktif=$((N_Aktif + 1))
    OUT_PREFIX="$STATE_DIR/$safe"
    DL_TMP="$TMPDIR_WORK/$safe.download"
    STATE_F="$STATE_DIR/$safe.state"

    # Langkah 1: unduh ke berkas sementara.
    # (H3) Batasi curl: hanya http(s), redirect maks 5 dan hanya ke
    # http(s), ukuran maks 500 MB — tanpa ini URL file:///internal bisa
    # dibaca dan redirect tak terbatas bisa diikuti sebagai root.
    # (M21) URL dicetak ke log hanya setelah kredensial di-strip; curl
    # tetap memakai URL asli ($surl) supaya autentikasi tetap jalan.
    SAFE_URL="$(strip_url_creds "$surl")"
    log "sumber [$sname] ($sfmt): unduh $SAFE_URL"
    set +e
    curl -fL --proto =https,http --proto-redir =https,http --max-redirs 5 \
        --max-filesize 500000000 --connect-timeout 30 --max-time 600 \
        -o "$DL_TMP" "$surl" 2>"$TMPDIR_WORK/$safe.curl.err"
    rc_curl=$?
    set -e
    if [ "$rc_curl" -ne 0 ] || [ ! -s "$DL_TMP" ]; then
        log "sumber [$sname] GAGAL unduh (curl rc=$rc_curl): $(tail -3 "$TMPDIR_WORK/$safe.curl.err" | tr '\n' ' ')"
        N_Gagal=$((N_Gagal + 1))
        python3 -c 'import json,sys; json.dump({"name":sys.argv[1],"url":sys.argv[2],"format":sys.argv[3],"status":"gagal-unduh","masuk":0,"dilewati":0,"domain":0,"ip":0,"cidr":0,"wildcard":0,"duplikat":0,"ditolak":0,"karantina":0,"tumpang_tindih_utama":0,"tertahan_whitelist":0,"idn_dikonversi":0,"idn_dilewati":0}, open(sys.argv[4],"w"), indent=2)' \
            "$sname" "$SAFE_URL" "$sfmt" "$SOURCES_REPORTS/$safe.report.json"
        continue
    fi
    DL_SHA="$(sha256_file "$DL_TMP")"
    DL_SIZE="$(file_bytes "$DL_TMP")"

    # Berhenti bila ukuran/checksum sama dengan sebelumnya.
    # (M16) State dibaca dengan state_get + validasi sha hex, bukan source.
    PREV_SHA="$(state_get_sha "$STATE_F" DOWNLOAD_SHA256)"
    if [ -n "$PREV_SHA" ] && [ "$PREV_SHA" = "$DL_SHA" ] && [ -f "$OUT_PREFIX.domains.txt" ]; then
        log "sumber [$sname] tidak berubah (sha256 sama) — pakai hasil parse sebelumnya"
        N_TidakBerubah=$((N_TidakBerubah + 1))
        cp "$OUT_PREFIX.report.json" "$SOURCES_REPORTS/$safe.report.json" 2>/dev/null || true
        publish_source_file "$safe" "$OUT_PREFIX.domains.txt"
        cat "$OUT_PREFIX.domains.txt" >> "$COMBINED_DOMAINS"
        cat "$OUT_PREFIX.ips.txt" >> "$COMBINED_IPS"
        cat "$OUT_PREFIX.wildcards.txt" >> "$COMBINED_WILDCARDS"
        continue
    fi

    # Langkah 2-6: parse dengan prosesor python.
    log "sumber [$sname]: parse ($DL_SIZE byte, sha256=$DL_SHA)"
    set +e
    python3 "$TMPDIR_WORK/process_source.py" \
        --input "$DL_TMP" --format "$sfmt" --csv-column "$scol" \
        --out-prefix "$OUT_PREFIX" \
        --whitelist-lua "$WHITELIST_LUA" --whitelist-txt "$WHITELIST_TXT" \
        --main-domains "$MAIN_DOMAINS" \
        --source-name "$sname" --source-url "$surl" >"$TMPDIR_WORK/$safe.parse.log" 2>&1
    rc_parse=$?
    set -e
    if [ "$rc_parse" -ne 0 ]; then
        log "sumber [$sname] GAGAL parse: $(cat "$TMPDIR_WORK/$safe.parse.log")"
        N_Gagal=$((N_Gagal + 1))
        continue
    fi
    log "sumber [$sname] parse: $(cat "$TMPDIR_WORK/$safe.parse.log")"
    cp "$OUT_PREFIX.report.json" "$SOURCES_REPORTS/$safe.report.json"
    publish_source_file "$safe" "$OUT_PREFIX.domains.txt"
    # (M16) Tanggal di-quote; tulis via temp + atomic_swap.
    printf "DOWNLOAD_SHA256=%s\nDOWNLOAD_SIZE=%s\nLAST_RUN_WIB='%s'\n" \
        "$DL_SHA" "$DL_SIZE" "$(now_wib)" > "$STATE_F.tmp.$$"
    atomic_swap "$STATE_F.tmp.$$" "$STATE_F"
    cat "$OUT_PREFIX.domains.txt" >> "$COMBINED_DOMAINS"
    cat "$OUT_PREFIX.ips.txt" >> "$COMBINED_IPS"
    cat "$OUT_PREFIX.wildcards.txt" >> "$COMBINED_WILDCARDS"
done < "$TMPDIR_WORK/sources.tsv"

# Mode satu sumber: bila nama yang diminta tidak ada di daftar sumber,
# itu kesalahan (dashboard sudah memastikan sumber ada di DB, tapi
# custom-sources.json mungkin belum memuatnya) -> exit 1.
if [ -n "$ONLY_SOURCE" ] && [ "$MATCHED" = false ]; then
    log "sumber [$ONLY_SOURCE] tidak ditemukan di $SOURCES_JSON"
    STATUS="sumber-tidak-ditemukan"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "sumber [$ONLY_SOURCE] tidak ditemukan")
  "exit_code": 1
EOF
)"
    exit "$EXIT_ERROR"
fi

# Pengaman: bila lists/custom/manual.txt ada tapi tidak ada entri manual
# di custom-sources.json yang memprosesnya (mis. dashboard menulis
# daftar dulu sebelum sumbernya terdaftar), tetap sertakan — daftar
# manual tidak boleh hilang diam-diam.
if [ "$MANUAL_INCLUDED" = false ] && [ -f "$CUSTOM_DIR/manual.txt" ]; then
    N_MANUAL_FB="$(wc -l < "$CUSTOM_DIR/manual.txt")"
    log "manual.txt ada tanpa entri sumber manual — disertakan ($N_MANUAL_FB domain)"
    sort -u "$CUSTOM_DIR/manual.txt" >> "$COMBINED_DOMAINS"
    N_Aktif=$((N_Aktif + 1))
    N_Sumber=$((N_Sumber + 1))
    python3 -c 'import json,sys; json.dump({"name":"manual","url":"","format":"manual","status":"manual","masuk":int(sys.argv[1]),"dilewati":0,"domain":int(sys.argv[1]),"ip":0,"cidr":0,"wildcard":0,"duplikat":0,"ditolak":0,"karantina":0,"tumpang_tindih_utama":0,"tertahan_whitelist":0,"idn_dikonversi":0,"idn_dilewati":0}, open(sys.argv[2],"w"), indent=2)' \
        "$N_MANUAL_FB" "$SOURCES_REPORTS/manual.report.json"
fi

if [ "$N_Aktif" -eq 0 ]; then
    log "tidak ada sumber aktif"
    STATUS="tidak-ada-sumber"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "tidak ada sumber aktif")
  "exit_code": 0
EOF
)"
    exit "$EXIT_OK"
fi

# --- Gabungkan semua sumber aktif (dedup global) ---
sort -u "$COMBINED_DOMAINS" -o "$COMBINED_DOMAINS"
sort -u "$COMBINED_IPS" -o "$COMBINED_IPS"
sort -u "$COMBINED_WILDCARDS" -o "$COMBINED_WILDCARDS"
N_DOMAINS="$(wc -l < "$COMBINED_DOMAINS")"
N_IPS="$(wc -l < "$COMBINED_IPS")"
N_WILDCARDS="$(wc -l < "$COMBINED_WILDCARDS")"
N_TOTAL=$((N_DOMAINS + N_IPS))
log "gabungan: domain=$N_DOMAINS (wildcard $N_WILDCARDS) ip/cidr=$N_IPS total=$N_TOTAL (sumber aktif=$N_Aktif, tidak-berubah=$N_TidakBerubah, gagal=$N_Gagal)"

# --- Langkah 7: pagar jumlah vs run sebelumnya ---
COMBINED_STATE="$STATE_DIR/combined.state"
# (M16) State dibaca dengan state_get + validasi numerik, bukan source.
N_TOTAL_LAMA="$(state_get_num "$COMBINED_STATE" LAST_TOTAL 0)"
DROP_PCT=0; GROW_PCT=0
set +e
DROP_PCT="$(guard_drop "$N_TOTAL_LAMA" "$N_TOTAL" "$DROP_THR")"; rc_drop=$?
GROW_PCT="$(guard_growth "$N_TOTAL_LAMA" "$N_TOTAL" "$GROW_THR")"; rc_grow=$?
set -e
if [ "$rc_drop" -ne 0 ] || [ "$rc_grow" -ne 0 ]; then
    if [ "$rc_drop" -ne 0 ]; then
        HELD_REASON="total custom turun ${DROP_PCT}% (lama $N_TOTAL_LAMA -> baru $N_TOTAL) melebihi ambang ${DROP_THR}%"
    else
        HELD_REASON="total custom membengkak ${GROW_PCT}% (lama $N_TOTAL_LAMA -> baru $N_TOTAL) melebihi ambang ${GROW_THR}%"
    fi
    STATUS="ditahan"
    log "DITAHAN: $HELD_REASON — daftar custom TIDAK ditulis, merge TIDAK dipicu"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "$HELD_REASON")
$(json_kv_num "sumber_aktif" "$N_Aktif")
$(json_kv_num "domain_baru" "$N_DOMAINS")
$(json_kv_num "ip_cidr_baru" "$N_IPS")
$(json_kv_num "total_lama" "$N_TOTAL_LAMA")
$(json_kv_num "total_baru" "$N_TOTAL")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_num "pertumbuhan_persen" "$GROW_PCT")
  "exit_code": 2
EOF
)"
    exit "$EXIT_HELD"
fi

# --- Langkah 8: tulis daftar custom aktif + IP/CIDR, lalu panggil merge ---
# (Model SATU file: script ini TIDAK membangun CDB apa pun. merge-
# blacklist.sh yang membangun SATU trustpositif.cdb efektif dari
# kominfo-domains.txt + custom-domains.txt. Validasi cdb -q, pagar
# jumlah CDB, swap atomik + chmod 644 semuanya dikerjakan merge.)
LIST_NEW="$TMPDIR_WORK/custom-domains.new"
cp "$COMBINED_DOMAINS" "$LIST_NEW"
atomic_swap "$LIST_NEW" "$LIST_FILE"
log "daftar custom efektif ditulis: $LIST_FILE ($N_DOMAINS domain)"

# IP/CIDR + wildcard untuk dashboard/RTBH (TIDAK masuk CDB).
# (L14) Tulis via temp + atomic_swap seperti custom-domains.txt —
# sebelumnya cp langsung, konsumen bisa membaca setengah file.
cp "$COMBINED_IPS" "$IPS_FILE.tmp.$$"
atomic_swap "$IPS_FILE.tmp.$$" "$IPS_FILE"
cp "$COMBINED_WILDCARDS" "$WILDCARDS_FILE.tmp.$$"
atomic_swap "$WILDCARDS_FILE.tmp.$$" "$WILDCARDS_FILE"
# (M16) Tanggal di-quote; tulis via temp + atomic_swap.
printf "LAST_TOTAL=%s\nLAST_RUN_WIB='%s'\nLAST_DOMAINS=%s\nLAST_IPS=%s\n" \
    "$N_TOTAL" "$(now_wib)" "$N_DOMAINS" "$N_IPS" > "$COMBINED_STATE.tmp.$$"
atomic_swap "$COMBINED_STATE.tmp.$$" "$COMBINED_STATE"

# Panggil merge (SATU-SATUNYA penulis trustpositif.cdb). Bila merge gagal atau
# ditahan pagar jumlahnya, CDB lama tetap dipakai — laporkan apa adanya.
log "picu merge: $MERGE_SCRIPT"
set +e
"$MERGE_SCRIPT" >"$TMPDIR_WORK/merge.log" 2>&1
MERGE_RC=$?
set -e
cat "$TMPDIR_WORK/merge.log" | while IFS= read -r line; do log "  merge: $line"; done
if [ "$MERGE_RC" -eq 2 ]; then
    STATUS="ditahan"
    HELD_REASON="merge-blacklist.sh menahan CDB baru (pagar jumlah di merge) — daftar custom sudah ditulis, CDB lama tetap dipakai"
    log "DITAHAN: $HELD_REASON"
    MERGE_HASIL="ditahan (exit 2)"
    write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_str "alasan" "$HELD_REASON")
$(json_kv_num "sumber_aktif" "$N_Aktif")
$(json_kv_num "domain" "$N_DOMAINS")
$(json_kv_num "wildcard" "$N_WILDCARDS")
$(json_kv_num "ip_cidr" "$N_IPS")
$(json_kv_num "total" "$N_TOTAL")
$(json_kv_str "list_file" "$LIST_FILE")
$(json_kv_str "merge" "$MERGE_HASIL")
  "exit_code": 2
EOF
)"
    exit "$EXIT_HELD"
elif [ "$MERGE_RC" -ne 0 ]; then
    MERGE_HASIL="gagal (exit $MERGE_RC)"
    die "merge-blacklist.sh gagal (exit $MERGE_RC) — daftar custom sudah ditulis, CDB lama tetap dipakai"
fi
MERGE_HASIL="sukses"
log "merge selesai — CDB efektif baru sudah aktif (dnsdist reload otomatis max 300 detik)"

STATUS="sukses"
# Rakit array "sources" dari laporan per sumber (JSON valid dari python).
SOURCES_JSON_ARR=""
for rf in "$SOURCES_REPORTS"/*.report.json; do
    [ -f "$rf" ] || continue
    if [ -n "$SOURCES_JSON_ARR" ]; then SOURCES_JSON_ARR="$SOURCES_JSON_ARR,"; fi
    SOURCES_JSON_ARR="$SOURCES_JSON_ARR$(cat "$rf" | tr -d '\n')"
done

write_report "$NAME" "$(cat <<EOF
$(json_kv_str "waktu_mulai_wib" "$START_WIB")
$(json_kv_str "waktu_selesai_wib" "$(now_wib)")
$(json_kv_str "status" "$STATUS")
$(json_kv_num "sumber_total" "$N_Sumber")
$(json_kv_num "sumber_aktif" "$N_Aktif")
$(json_kv_num "sumber_tidak_berubah" "$N_TidakBerubah")
$(json_kv_num "sumber_gagal" "$N_Gagal")
$(json_kv_num "domain" "$N_DOMAINS")
$(json_kv_num "wildcard" "$N_WILDCARDS")
$(json_kv_num "ip_cidr" "$N_IPS")
$(json_kv_num "total" "$N_TOTAL")
$(json_kv_num "total_lama" "$N_TOTAL_LAMA")
$(json_kv_num "penurunan_persen" "$DROP_PCT")
$(json_kv_num "pertumbuhan_persen" "$GROW_PCT")
$(json_kv_str "list_file" "$LIST_FILE")
$(json_kv_str "ips_file" "$IPS_FILE")
$(json_kv_str "wildcards_file" "$WILDCARDS_FILE")
$(json_kv_str "merge" "$MERGE_HASIL")
  "sources": [$SOURCES_JSON_ARR],
  "exit_code": 0
EOF
)"
log "== $NAME selesai: $STATUS ($N_DOMAINS domain, $N_WILDCARDS wildcard, $N_IPS IP/CIDR; merge: $MERGE_HASIL) =="
exit "$EXIT_OK"
