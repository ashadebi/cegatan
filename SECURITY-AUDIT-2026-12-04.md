# Audit Keamanan — Appliance Cegatan (DNS Filtering)

- **Tanggal:** 2026-12-04
- **Kode yang diaudit:** `~/workspace/dnsbaru/cegatan-appliance/` (43 file, ~9.400 baris, kondisi terbaru termasuk perbaikan: route GET `/login`, logo transparan, focus input login orange, 4 bug install)
- **Metode:** Read-only. Tiga auditor paralel membaca kode asli (dashboard Python, script shell, config+install+systemd). Setiap temuan diverifikasi dari baris kode. Tidak ada file diubah, tidak ada kode dijalankan.
- **Catatan:** Temuan yang sama dari dua auditor digabung jadi satu (ditandai "gabungan"). Jumlah di bawah adalah temuan UNIK setelah deduplikasi.

## Ringkasan Eksekutif

| Severity | Jumlah |
|---|---|
| Critical | **0** |
| High | **11** |
| Medium | **25** |
| Low | **20** |
| Info | **7** |
| **Total unik** | **63** |

**Tidak ada Critical.** Tidak ditemukan RCE tanpa autentikasi, auth bypass, SQL injection, atau open resolver publik.

**Yang paling kritis (High, 11):** tiga jalur injeksi konfigurasi/kode (Lua via komentar ACL, BIRD via field `community`, dan SSRF via URL custom), login tanpa rate-limit di atas HTTP polos, BIRD tanpa autentikasi/filter prefix, semua service sync jalan sebagai root tanpa sandboxing sambil mengolah data tak tepercaya, kunci relay SSH tanpa pembatasan, Unbound mengizinkan `127.0.0.0/8` (bypass blacklist lokal), input `MGMT_IP`/`MGMT_NETWORK` tanpa validasi, dan penulisan `kominfo-domains.txt` non-atomik.

**Penilaian umum:** Fondasi keamanan sudah bagus di banyak tempat — SQL terparameterisasi penuh, otorisasi peran benar di semua endpoint tulis, ACL dnsdist default-deny, BIRD `import none`, secret dnsdist acak 192-bit, shim+sudoers sempit, fail-fast, temp dir `mktemp -d` 0700, dan pagar jumlah + rollback di semua jalur sync. Kelemahan utama terkonsentrasi pada: (a) data yang ditulis dashboard/script lalu dieksekusi sebagai kode oleh komponen lain (Lua/BIRD), (b) tidak ada pertahanan terhadap serangan online ke login (rate-limit, TLS), dan (c) privilege berlebihan (root + tanpa sandboxing) di jalur yang mengolah data dari internet.

---

## Temuan High (11)

### H1 — Injeksi kode Lua ke `acl.conf` via `group_name`/`note` (operator → eksekusi kode di dnsdist)
- **Lokasi:** `dashboard/lib/api.py:710-719` (`_write_acl_file`), diisi dari `api.py:732-733` (`acl_create`) dan `761-762` (`acl_update`)
- **Bukti:**
  ```python
  # api.py:717-719
  comment = " -- %s%s" % (r["group_name"],
                          (": " + r["note"]) if r["note"] else "")
  lines.append('addACL("%s")%s' % (r["cidr"], comment))
  # api.py:732-733 — tanpa sanitasi newline/panjang:
  group = (body.get("group_name") or "pelanggan").strip() or "pelanggan"
  note = (body.get("note") or "").strip()
  ```
  `cidr` divalidasi (`validate_cidr`), tetapi `group_name`/`note` hanya `.strip()`. Komentar Lua `-- ...` berakhir di newline, jadi `note = "\n os.execute('...')"` menjadi baris kode Lua baru di `/etc/dnsdist/acl.conf`, lalu dieksekusi saat `reload_dnsdist()` (`api.py:747`, `771`, `785`).
- **Dampak:** Akun `operator` (yang seharusnya hanya mengelola ACL) naik hak menjadi eksekusi kode sewenang-wenang dalam konteks proses dnsdist. Ini eskalasi hak.
- **Rekomendasi:** Di `acl_create`/`acl_update`, tolak/ganti `\n`, `\r`, batasi panjang (`group` maks 64, `note` maks 200, regex `^[A-Za-z0-9 _\-/.:]+$`). Lebih kuat: jangan sisipkan `note`/`group` ke file Lua sama sekali, atau tulis dengan `note.replace("\n"," ").replace("\r"," ")` dan uji dengan input `\nprint(1)`.

### H2 — Injeksi konfigurasi BIRD lewat field `community` yang tidak divalidasi
- **Lokasi:** `scripts/rtbh-merge.sh:146-158` (ekstraksi), `:359-365` (penulisan)
- **Bukti:**
  ```bash
  # ekstraksi: hanya spasi yang dibuang, lalu gsub(/[()\[\]]/, "", comm)
  comm = f[2]; gsub(/[()\[\]]/, "", comm)
  # penulisan:
  c="$(printf '%s' "$comm" | tr -d '[]() ' | sed 's/,/, /g')"
  printf 'route %s via %s { bgp_community.add((%s)); };\n' "$prefix" "$NEXT_HOP" "$c"
  ```
  `tr -d '[]() '` tidak menghapus `;`, `{`, `}`, `,`, `/`, huruf. Token seperti `(65001,666));};route 0.0.0.0/0 via 192.0.2.1 { bgp_community.add((65001,666` akan lolos dan, setelah disisipkan ke `bgp_community.add((%s))`, menutup blok route lalu membuka baris `route` baru. `prefix` sendiri aman (divalidasi `ipaddress.ip_network(strict=True)`, `rtbh-merge.sh:200-224`), jadi vektornya murni `community`.
- **Dampak:** Siapa pun yang bisa menulis `custom.conf` / `kominfo.conf` / `domains-isp.conf` (dashboard menulis `custom.conf`) dengan community arbitrer bisa menyisipkan route BIRD arbitrer — mis. blackhole `0.0.0.0/0` — yang lalu diterapkan via `birdc configure` sebagai root (`rtbh-merge.sh:407,415`). Validasi sintaks `bird -p` tidak ada sebelum `birdc configure` (hanya rollback sesudah gagal).
- **Rekomendasi:** Validasi ketat di parser Python (`rtbh-merge.sh:200`): terima `comm` hanya bila cocok `^\(\d+,\s*\d+\)$` atau `^\d+,\d+$` (atau kosong → pakai default); selain itu tolak baris + catat. Jangan mengandalkan `tr`/`sed`. Tambah `bird -p -c <file-baru>` sebelum `atomic_swap` sebagai gate sintaks.

### H3 — SSRF dan baca file lokal via URL sumber blacklist custom (gabungan Dashboard M4 + Shell H1 + Dashboard M7)
- **Lokasi:** `dashboard/lib/api.py:952-961` (`sources_create`), `1026-1055` (`sources_update` — tidak ada validasi URL sama sekali), `1076-1093` (`sources_download_now`); `scripts/sync-custom-blacklist.sh:512-514`
- **Bukti:**
  ```python
  # api.py:952-961 — hanya cek skema http(s):
  if not (url.startswith("http://") or url.startswith("https://")): ...
  ```
  ```bash
  # sync-custom-blacklist.sh:514
  curl -fL --connect-timeout 30 --max-time 600 -o "$DL_TMP" "$surl"
  ```
  `$surl` berasal dari `custom-sources.json` (ditulis dashboard, tanpa validasi skema/host). Tidak ada `--proto`, `--max-filesize`, `--max-redirs`, atau allowlist host.
- **Dampak:** Script jalan sebagai root. URL `file:///etc/passwd`, `http://127.0.0.1:<port-dashboard/admin>`, `http://169.254.169.254/...`, atau `http://<host-internal>/...` akan diikuti (`-L`, redirect tak terbatas). `file://` dibaca curl sebagai file lokal; HTTP internal bisa memicu endpoint GET internal. URL `https://host-besar/...` tanpa batas ukuran = disk-fill.
- **Rekomendasi:** Di `sources_create`/`sources_update`, ekstrak validasi ke satu fungsi `validate_source_url()`: parse dengan `urllib.parse`, tolak host yang resolve ke IP privat/loopback/link-local/reserved (`ipaddress.ip_address(...).is_private/is_loopback/is_link_local/is_reserved`), tolak port non-80/443, batasi redirect maks 3 dan hanya ke host yang lolos validasi yang sama, timeout eksplisit. Di shell: tambah `curl --proto =https,http --proto-redir =https,http --max-redirs 5 --max-filesize 500000000`. Log URL setelah menghapus kredensial (lihat M17).

### H4 — Login tanpa rate-limit / lockout / audit kegagalan — brute-force online tidak dihambat
- **Lokasi:** `dashboard/lib/api.py:580-588` (`login` → `auth.authenticate` → `auth.create_session`); `dashboard/lib/auth.py:107-116` (`authenticate`); tidak ada satupun kemunculan `rate|lockout|attempt|throttle` di `lib/`/`app.py` (grep kosong).
- **Bukti:** `login()` langsung memanggil `authenticate()` tanpa pencatatan, tanpa penghitung gagal, tanpa delay. `write_audit()` tidak pernah dipanggil untuk login sukses/gagal maupun logout (`api.py:590-592`).
- **Dampak:** Password hanya wajib ≥8 karakter tanpa kompleksitas (`auth.py:74`), scrypt `n=16384` (~puluhan ms per percobaan) tidak cukup melambatkan serangan online bila password lemah. Ditambah H5 (HTTP polos), kredensial juga bisa disadap pasif.
- **Rekomendasi:** Tambah tabel `login_attempts(ip, username, gagal, terakhir)`; setelah 5 gagal per IP+username dalam 15 menit, tolak 429 selama 15 menit + catat ke `audit_log` (aksi `auth.login-failed`, tanpa menyimpan password). Tambah kebijakan password minimal 12 karakter untuk admin, dan pertimbangkan CAPTCHA/delay eksponensial. Jangan hanya mengandalkan scrypt.

### H5 — HTTP polos + cookie sesi tanpa `Secure`, tanpa TLS di kode
- **Lokasi:** `dashboard/app.py:279` `cookie = auth.cookie_header(new_token, "", secure=False)`; `dashboard/lib/auth.py:185-199` (`cookie_header(token, expires_iso, secure=False)` — `Secure` hanya ditambahkan bila `secure=True`, dan `clear_cookie_header()` juga tanpa `Secure`); `app.py:311+` memakai `ThreadingHTTPServer` polos, tidak ada `ssl.SSLContext` di seluruh kode.
- **Bukti:** Cookie `cegatan_session` (`HttpOnly; SameSite=Lax; Path=/; Max-Age=...`) dikirim lewat HTTP teks-jelas di jaringan manajemen, karena dashboard di-bind ke IP manajemen (bukan 127.0.0.1).
- **Dampak:** Siapa pun di segmen jaringan manajemen (atau yang bisa MITM) dapat mencuri cookie sesi 8 jam dan memakai ulang dari IP mana pun (lihat M2: sesi tidak terikat IP), serta mencuri password saat login.
- **Rekomendasi:** Sediakan TLS (reverse proxy / `ssl.wrap_socket` dengan sertifikat internal) dan ubah `app.py:279` menjadi `secure=True` bila skema HTTPS, atau jadikan `Secure` mengikuti config `[security] https=1`. Jangan jalankan dashboard produksi di HTTP polos. Minimal: bind tetap ke IP manajemen + firewall yang hanya mengizinkan host manajemen, dan dokumentasikan itu sebagai kontrol kompensasi.

### H6 — BIRD: `neighbor range 0.0.0.0/0`, tanpa MD5/TTL-security, tanpa max-prefix, tanpa filter prefix di BIRD
- **Lokasi:** `configs/bird2.conf:88-96`
- **Bukti:**
  ```
  neighbor range 0.0.0.0/0 as 65001;
  passive on;
  ipv4 { table rtbh4; import none;
    export filter { if source = RTS_STATIC then accept; reject; }; };
  ```
  Tidak ada baris `password`, `ttl security`, `import limit`/`export limit`, `listen bgp`, atau filter panjang/bogon di seluruh file (grep `password|ttl|limit|max` = nihil, kecuali komentar).
- **Dampak:** Siapa pun yang dapat mencapai TCP 179 (tidak ada firewall di installer, lihat M14) dan mengaku AS 65001 bisa menjadi peer BGP dan menerima semua route RTBH (pengungkapan daftar blokir). `import none` mencegah injeksi route dari peer — itu bagus — tetapi sisi export hanya memeriksa `source = RTS_STATIC`. Prefix apa pun yang masuk `rtbh4` via file (`/etc/bird/kominfo_blackhole.conf`, ditulis `rtbh-merge.sh`/dashboard) langsung diekspor, termasuk `0.0.0.0/0`, `/8`, jaringan manajemen, atau IP layanan sendiri. Perlindungan `mgmt_networks`, `service_ips`, `max_prefix_len_v4 = 24`, `allow_broad_prefix = false` hanya ada di `configs/cegatan.conf.example:106-120` — ditegakkan oleh script/dashboard, **bukan oleh BIRD**. Satu kegagalan guard di sana = router mem-blackhole trafik sah.
- **Rekomendasi:** Tambah di `protocol bgp rtbh_export`: `password "<secret-acak-dari-/dev/urandom, dibuat install.sh, mode 640>"`; `ttl security` (atau `multihop` + `ttl` bila peer tidak langsung); `import limit 0` eksplisit; filter export yang menolak `0.0.0.0/0`, prefix len <8 atau >32, RFC1918/loopback/dokumentasi kecuali yang memang diniatkan, dan menolak prefix yang tercakup `mgmt_networks`/`service_ips` (baca dari file allowlist yang hanya bisa ditulis root, bukan `custom.conf` milik `cegatan`). Batasi listen: `listen bgp address <MGMT_IP>;` dan kunci 179 di firewall hanya dari IP router.

### H7 — Semua service sync jalan sebagai `root`, tanpa sandboxing apa pun, sambil mengunduh/parse data tak tepercaya
- **Lokasi:** `systemd/cegatan-sync-domains-isp.service:16`, `cegatan-sync-custom.service:21`, `cegatan-sync-kominfo.service:19`, `cegatan-rtbh-merge.service:17`, `cegatan-relay-kominfo.service:37` — semuanya `User=root`, dan grep `PrivateTmp|ProtectSystem|NoNewPrivileges|CapabilityBoundingSet|ProtectHome|ReadWritePaths` di kelima file = nihil (hanya dashboard yang punya `PrivateTmp=yes`).
- **Dampak:** `sync-domains-isp` mengunduh file ~222 MB dari internet, `sync-custom` mengunduh URL yang diisi operator di dashboard, `sync-kominfo`/relay mem-parse zone AXFR ~10 juta record — semuanya sebagai root. Bug parser, redirect berbahaya, atau feed jahat = kompromi root appliance/vsaas langsung, tanpa lapisan penahan.
- **Rekomendasi:** Buat user khusus `cegatan-sync` (atau pakai user `cegatan` yang sudah ada) untuk service sync; beri kepemilikan tulis hanya pada direktori yang dibutuhkan (`/var/lib/cegatan/lists`, `/etc/bird/rtbh-sources/kominfo.conf` dsb. via `ReadWritePaths=`); tambah `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `CapabilityBoundingSet=` (kosong). `rtbh-merge` yang butuh `birdc configure` dipisah: sync tulis file staging sebagai non-root, lalu service kecil berhak-istimewa yang hanya menjalankan `birdc configure` setelah `bird -p` lolos.

### H8 — Kunci relay tanpa passphrase, milik akun service, memberi root di vsaas tanpa pembatasan (gabungan Config H3 + M3 + Shell H4)
- **Lokasi:** `install.sh:435-441`, `631`; `install-relay.sh:135-138`, `151-153`; `scripts/sync-kominfo-axfr.sh:235-243`, `:280`, `:347`, `:351`, `:355`, `:460`, `:469`
- **Bukti:**
  ```bash
  # install.sh:435-441
  ssh-keygen -t ed25519 -f /etc/cegatan/relay_ssh_key -N "" -C "cegatan-relay@$(hostname)"
  chown cegatan:cegatan /etc/cegatan/relay_ssh_key ...; chmod 600 ...
  ```
  Instruksi post-install `install.sh:631` + `README.md` bagian (c): `echo '<pubkey>' >> /root/.ssh/authorized_keys` di vsaas — tanpa `command=`, `from=`, atau `restrict`. Kunci yang sama juga dipakai jalur sebaliknya: `install-relay.sh` memakai ulang `/root/.ssh/id_rsa` umum vsaas untuk **kedua** arah (slave dan appliance, default `slave_user=root`, `appliance_user=root`). Semua koneksi relay memakai `-o StrictHostKeyChecking=accept-new`.
- **Dampak:** Kompromi dashboard (user `cegatan` bisa membaca private key ini — memang diniatkan untuk tombol "Sync sekarang") = SSH langsung sebagai root ke vsaas, perintah apa pun, bukan hanya sync. Sebaliknya, kompromi vsaas = root di appliance via key umum yang sama. Satu key, dua trust boundary, tanpa pembatasan. `accept-new` menerima host key baru apa pun pada koneksi pertama: MITM pada koneksi pertama meracuni `known_hosts`.
- **Rekomendasi:** Di vsaas, daftarkan pubkey relay dengan `command="/opt/cegatan/scripts/sync-kominfo-axfr.sh --trigger",no-port-forwarding,no-agent-forwarding,no-pty,from="<IP-appliance>",restrict` di `authorized_keys` (sesuaikan dengan perintah yang memang dibutuhkan tombol sync; jangan `command` kosong). Buat key khusus relay vsaas→appliance (bukan `/root/.ssh/id_rsa` umum) dengan `command=` yang hanya mengizinkan `scp` daftar + menjalankan `merge-blacklist.sh`. Ganti `accept-new` dengan `StrictHostKeyChecking=yes` + `UserKnownHostsFile` yang diisi fingerprint yang diverifikasi out-of-band sebelum instalasi (tampilkan fingerprint dan minta konfirmasi). Validasi `SLAVE_ZONE` dengan regex `^[A-Za-z0-9.-]+$` dan tolak karakter lain (injeksi shell jarak jauh via `install-relay.sh:135-138`, di mana `${SLAVE_ZONE}` diinterpolasi tanpa quoting ke perintah remote sebagai root). Terapkan hal yang sama untuk `SLAVE_HOST`/`SLAVE_USER`/`APPLIANCE_HOST` (tolak awalan `-` agar tidak ditafsir opsi SSH). Pertimbangkan passphrase via `ssh-agent`/systemd credential bila operasional mengizinkan; bila tidak, dokumentasikan bahwa key ini setara password root vsaas.

### H9 — Unbound mengizinkan `127.0.0.0/8` — proses lokal apa pun bisa bypass ACL + blacklist dnsdist
- **Lokasi:** `configs/unbound.conf:16,25-26`
  ```
  interface: 127.0.0.1
  access-control: 127.0.0.0/8 allow
  access-control: 0.0.0.0/0 refuse
  ```
- **Dampak:** Bukan open resolver jarak jauh (interface hanya loopback — bagus), tetapi **setiap proses lokal** (termasuk user `cegatan`/dashboard yang terkompromi, atau service lain di VM) bisa query `127.0.0.1:5353` langsung dan mendapat jawaban rekursif penuh tanpa melewati ACL dnsdist dan tanpa CDB blacklist. Blacklist hanya ditegakkan di dnsdist, bukan di Unbound.
- **Rekomendasi:** Persempit ke `access-control: 127.0.0.1/32 allow` (hanya dnsdist yang butuh; tidak ada klien lain yang sah). Bila memungkinkan, jalankan Unbound pada socket Unix atau batasi dengan `interface: 127.0.0.1@5353` + firewall lokal; dan catat di README bahwa bypass lokal adalah batas yang diketahui, bukan celah jarak jauh.

### H10 — `MGMT_IP`/`MGMT_NETWORK` tanpa validasi apa pun; nilai `0.0.0.0/0` atau jaringan pelanggan diterima diam-diam
- **Lokasi:** `install.sh:149-152` — hanya `[ -n "$MGMT_IP" ] || die` dan `[ -n "$MGMT_NETWORK" ] || die`. Tidak ada pemeriksaan format IP/CIDR, penolakan `/0`, atau penolakan prefix terlalu lebar di mana pun (grep `ipaddress|valid|CIDR` hanya menemukan auto-deteksi `install.sh:140-143` untuk nilai default, bukan validasi jawaban operator). Nilai itu lalu dipakai di tiga tempat sensitif: `install.sh:341-342` `addACL("127.0.0.1/32")` + `addACL("${MGMT_NETWORK}")`; `install.sh:248-251` `listen` dashboard = `MGMT_IP`, `allowlist` Prometheus = `127.0.0.1/32,::1/128,${MGMT_NETWORK}`; `install.sh:237-240` `router id` BIRD.
- **Dampak:** Operator (atau env `CEGATAN_MGMT_NETWORK=0.0.0.0/0` pada instalasi non-interaktif) tanpa sengaja membuat dnsdist open resolver untuk seluruh internet, membuka dashboard ke semua interface bila `MGMT_IP=0.0.0.0`, dan membuka `/metrics` ke jaringan pelanggan. Auto-deteksi dari default route (`install.sh:135-143`) juga bisa mengambil interface pelanggan bila itu yang jadi default route.
- **Rekomendasi:** Validasi dengan `python3 -c "ipaddress.ip_network(...)"` dan tolak: bukan CIDR valid, prefixlen <16 (atau <20 — tetapkan ambang dan dokumentasikan), `0.0.0.0/0`, `10.0.0.0/8`/`172.16.0.0/12`/`192.168.0.0/16` utuh bila bukan itu maksudnya, dan IP loopback/multicast. Validasi `MGMT_IP` dengan `ipaddress.ip_address()` + tolak `0.0.0.0`. Tampilkan nilai yang akan dipakai dan minta konfirmasi eksplisit bila prefixlen <24. Bonus: `MGMT_NETWORK` yang disisipkan ke `acl.conf` adalah kode Lua — escape/validasi CIDR ini juga menutup injeksi Lua (lihat H1).

### H11 — Penulisan non-atomik file efektif di `sync-kominfo-axfr.sh` (daftar bisa setengah jadi lalu dipakai merge)
- **Lokasi:** `scripts/sync-kominfo-axfr.sh:479-482`
  ```bash
  cp "$ZONE_NEW" "$ZONE_FILE"
  cp "$DOMAINS_NEW" "$DOMAINS_FILE"
  printf '%s\n' "$SERIAL_CURRENT" > "$SERIAL_STATE_FILE"
  ```
  Berbeda dengan `merge-blacklist.sh` yang memakai `atomic_swap` + verifikasi sebelum swap, di sini `cp` menimpa file efektif di tempat. Bila proses mati/crash/disk penuh di tengah `cp` (~10,3 juta baris), `kominfo-domains.txt` tertinggal terpotong.
- **Dampak:** Merge berikutnya membaca daftar terpotong sebagai kebenaran. Pagar jumlah hanya menahan bila susut >20% (`common.sh:154-171`); susut <20% (mis. 2 juta domain hilang) lolos diam-diam dan CDB baru yang lebih kecil diterapkan — blokir melemah tanpa alarm. `SERIAL_STATE_FILE` juga ditulis langsung (`>`), sehingga serial baru tercatat walau daftar belum tentu utuh.
- **Rekomendasi:** Tulis ke `$DOMAINS_FILE.tmp.$$` di direktori yang sama lalu `atomic_swap` (fungsi sudah ada di `common.sh:144-148`); tulis serial state hanya setelah swap sukses; atau pindahkan langkah ini sebelum pemicu merge dan biarkan merge yang memvalidasi jumlah key CDB vs jumlah baris (sudah ada di `merge-blacklist.sh:257`).

---

## Temuan Medium (25)

### M1 — Tidak ada proteksi CSRF (hanya mengandalkan `SameSite=Lax`)
- **Lokasi:** `dashboard/lib/auth.py:185-197` (cookie hanya `SameSite=Lax`, tanpa token CSRF); tidak ada pengecekan `Origin`/`Referer` di `app.py`/`lib/api.py` (grep kosong); semua aksi tulis adalah POST/PUT/DELETE dengan cookie (`static/js/api.js:26-33`, `credentials: 'same-origin'`).
- **Dampak:** `SameSite=Lax` di browser modern memang memblokir cookie pada POST lintas-situs, sehingga risiko praktis saat ini terbatas. Tetapi: (a) tidak ada pertahanan lapis kedua bila browser lama/tidak patuh, (b) GET yang mengubah state — `GET /api/v1/system/backup?file=...` (`app.py:240-271`, butuh `can_write`) dan efek samping `GET /summary` yang menulis agregat (`lib/api.py:summary`) — dapat dipicu navigasi top-level lintas-situs karena Lax **mengirim** cookie pada GET top-level.
- **Rekomendasi:** Tambah token CSRF acak per sesi (simpan hash-nya di tabel `sessions`, kirim via header `X-CSRF-Token` dari `api.js`, validasi di `dispatch()` untuk semua POST/PUT/DELETE) + tolak request bila `Origin` ada dan tidak sama dengan host dashboard. Ubah unduh backup menjadi POST atau minta token sekali pakai di query.

### M2 — Sesi tidak terikat IP, tidak ada rotasi/revokasi massal, tidak ada idle timeout; `purge_expired_sessions` tidak pernah dipanggil
- **Lokasi:** `dashboard/lib/auth.py:118-130` (`create_session` menyimpan `ip`, tetapi `lib/auth.py:132-155` `validate_session` tidak pernah membandingkan IP tersimpan dengan IP pemohon); `lib/auth.py:164-166` (`purge_expired_sessions` didefinisikan, grep menunjukkan tidak ada pemanggil di mana pun); sesi baru tidak mencabut sesi lama pengguna yang sama; tidak ada `last_seen`/idle timeout — padahal `templates/login.html` mengklaim "Sesi berakhir otomatis bila tidak aktif" (tidak benar: expiry absolut 8 jam dari `create_session`, `lib/auth.py:121-129`).
- **Dampak:** Cookie curian (H5) berlaku 8 jam penuh dari IP mana pun; sesi kedaluwarsa menumpuk di DB; tidak ada "logout semua perangkat" setelah pergantian password/reset admin.
- **Rekomendasi:** Di `validate_session`, tolak bila IP berubah subnet/berubah sama sekali (atau minimal catat perubahan IP ke audit log); di `login()`, hapus sesi lama pengguna yang sama atau batasi maks 3 sesi aktif; panggil `purge_expired_sessions()` di awal tiap request atau via cron per jam; tambah kolom `last_seen_at` dan tolak bila idle >60 menit; hapus klaim idle-timeout di `login.html` sampai benar-benar diterapkan.

### M3 — Tidak ada security header sama sekali (clickjacking, MIME-sniffing, tanpa CSP)
- **Lokasi:** `dashboard/app.py:130-144` (`_send_json`, `_send_text`), `167-181` (`_serve_file`), `262-271` (unduh backup) — tidak satu pun memanggil `send_header` untuk `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Referrer-Policy`, atau `Strict-Transport-Security` (grep kosong).
- **Dampak:** Dashboard bisa di-`iframe` oleh situs lain (clickjacking pada tombol berbahaya seperti RTBH rollback / hapus ACL), dan MIME-sniffing pada file statis. Risiko diperparah oleh M1.
- **Rekomendasi:** Tambah helper `_send_security_headers()` yang dipanggil di semua respons: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, dan CSP ketat `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'` (frontend tidak memakai inline `eval`/CDN — hanya inline `<script>` kecil di `login.html`, jadi CSP perlu `script-src 'self' 'unsafe-inline'` atau pindahkan script login ke file `.js` agar bisa tanpa `unsafe-inline`).

### M4 — `backup_rollback` (admin) memulihkan file apa pun dari tarball ke path absolut — komentar klaim allowlist, kode tidak menerapkannya
- **Lokasi:** `dashboard/lib/api.py:1768-1800` (`backup_rollback`)
- **Bukti:**
  ```python
  # api.py:1781-1793 — komentar: "Hanya pulihkan file yang dikenal; tolak path absolut/escape."
  for member in tar.getmembers():
      if not member.isfile(): continue
      dest = "/" + member.name.lstrip("/")
      if ".." in member.name: continue
      tar.extract(member, path="/tmp/cegatan-rollback", filter="data")
      src = os.path.join("/tmp/cegatan-rollback", member.name)
      shutil.copyfile(src, dest); os.chmod(dest, 0o644)
  ```
  Tidak ada daftar file yang diizinkan; `member.name` apa pun (mis. `etc/shadow`, `etc/cron.d/x`) disalin ke `/<nama>` dengan mode 644. `filter="data"` hanya melindungi tahap `extract`, bukan tahap `copyfile`.
- **Dampak:** Terbatas karena butuh peran `admin` (`_need_admin`) **dan** tarball berbahaya sudah ada di `backup_dir` (dashboard sendiri hanya membuat tarball berisi file yang dikenal, `lib/api.py:1740-1760`). Jadi bukan kerentanan langsung via dashboard, melainkan kegagalan defense-in-depth: bila ada jalur lain yang bisa menaruh file ke `backup_dir`, ini menjadi overwrite file sistem sewenang-wenang.
- **Rekomendasi:** Terapkan allowlist persis seperti komentar: `ALLOWED = {konfigurasi, acl, whitelist, rtbh_*, custom-sources.json, cegatan.db}` (daftar yang sama dengan `backup_create`), tolak member di luar daftar; tolak juga member symlink/hardlink secara eksplisit; verifikasi `os.path.realpath(src)` masih di bawah `/tmp/cegatan-rollback` sebelum `copyfile`.

### M5 — Injeksi baris-komentar di file konfigurasi lain (varian H1, lewat `created_by`/username)
- **Lokasi:** `dashboard/lib/api.py:1358-1381` (`_write_rtbh_custom_file`: `"};  -- %s (oleh %s)" % (reason, r["created_by"])`) — `reason` sudah `.replace("\n"," ")` tetapi `created_by` (= `username`) tidak disanitasi; `dashboard/lib/auth.py:69-75` (`create_user` hanya cek panjang username 3–64, tanpa whitelist karakter, tanpa larangan `\n`/`\r`).
- **Dampak:** Admin yang membuat user dengan username mengandung newline dapat menyisipkan baris ke `custom.conf` BIRD saat user itu membuat entri RTBH. Prasyaratnya admin itu sendiri yang membuat username jahat, jadi dampak praktis rendah, tetapi pola yang sama berisiko bila username kelak datang dari sumber lain.
- **Rekomendasi:** Di `create_user`, validasi `username` dengan regex `^[A-Za-z0-9_.-]{3,64}$`; di `_write_rtbh_custom_file` dan `_write_whitelist_file` (`lib/api.py:1244`, hanya mengganti `\n` — tambahkan juga `\r`), sanitasi semua field yang masuk ke komentar file konfigurasi dengan satu helper `sanitize_comment()`.

### M6 — `_read_body` tanpa batas ukuran + `int(Content-Length)` tanpa penanganan error
- **Lokasi:** `dashboard/app.py:148-156` (`length = int(self.headers.get("Content-Length") or 0)` tanpa `try`, lalu `self.rfile.read(length)` tanpa batas maksimum).
- **Dampak:** (a) Header `Content-Length: abc` melempar `ValueError` yang tidak tertangkap di `_handle` (pemanggilan `_read_body` di `app.py:233` berada di luar blok `try` API) — thread handler mati, koneksi putus tanpa respons. (b) Body raksasa (mis. `custom_domains_add` menerima list/text tak terbatas, `lib/api.py:1137+`) dapat menghabiskan memori/disk (`manual.txt` tumbuh tanpa batas).
- **Rekomendasi:** Bungkus `int(...)` dengan `try/except ValueError → 400`; tolak `Content-Length > 1_048_576` (1 MB, cukup untuk semua payload dashboard) dengan 413; batasi `custom_domains_add` maks 1.000 domain per request dan `text` maks 64 KB.

### M7 — Rate limit hanya global, tanpa per-klien: satu klien sah bisa menghabiskan 10.000 QPS
- **Lokasi:** `configs/dnsdist.conf:114-121` — komentar mengakui `MaxQPSAction` tidak ada; yang aktif `addAction(AllRule(), QPSAction(10000))`. Tidak ada `newDynBlockRulesGroup`/`setQueryRate` (komentar menyebut sengaja belum diaktifkan karena NAT).
- **Dampak:** Satu IP di ACL (mis. NAT pelanggan besar, atau host terkompromi di jaringan manajemen) bisa membanjiri Unbound dan men-starve klien lain; tidak ada pemblokiran dinamis per klien.
- **Rekomendasi:** Aktifkan dynamic blocks dengan ambang konservatif per klien (mis. `setQueryRate(200, 10, ...)` + blok 60 detik) setelah mengukur QPS normal per IP sumber; atau terapkan QPS per subnet di depan NAT. Dokumentasikan ambang di README, jangan hanya "keputusan terbuka".

### M8 — Password admin tanpa uji kekuatan; password terekspos via `env` di process list
- **Lokasi:** `install.sh:90-108` `tanya_password()` — hanya menolak kosong dan meminta konfirmasi 2×; tidak ada panjang minimum/kompleksitas. `install.sh:545-548`: `runuser -u cegatan -- env CEGATAN_ADMIN_PASSWORD="$ADMIN_PASSWORD" /usr/bin/python3 ... --create-admin ...` — argumen `env VAR=nilai` terlihat di `ps`/`/proc/<pid>/cmdline` selama proses berjalan. `unset ADMIN_PASSWORD` di `install.sh:549` sudah benar, tetapi jendela eksposur tetap ada.
- **Dampak:** Password `123456`/`admin` diterima. Pengguna lokal yang memantau proses saat instalasi ulang (yang me-reset password tiap jalan — didokumentasikan di header `install.sh`) bisa menangkap password admin dashboard.
- **Rekomendasi:** Tambah panjang minimum 12 karakter (tolak password <12 + tolak yang sama dengan username/`admin`/`cegatan`). Ganti `env VAR=...` dengan file sementara mode 600 yang dibaca `--create-admin`, atau `runuser -u cegatan -- env -i ...` dengan password disalurkan via stdin/file descriptor, lalu hapus file itu.

### M9 — Jendela secret 644 + duplikasi `api_key` ke `cegatan.conf`
- **Lokasi:** `install.sh:378-381` — `head -c 24 /dev/urandom | base64 -w0 > "$f.tmp"` lalu `mv`, `chown root:_dnsdist`, `chmod 640` **setelah** `mv`. Dengan umask default 022, `$f.tmp` (dan hasil `mv`) bermode 644 sampai `chmod` berjalan — secret bisa dibaca user lokal lain dalam jendela itu. Lalu `install.sh:386-396`: `API_KEY="$(cat /etc/dnsdist/api.key)"` ditulis ke `cegatan.conf` (`root:cegatan`, 640) agar dashboard bisa mengirim `X-Api-Key`.
- **Dampak:** Eksposur sesaat + perluasan permukaan: kompromi dashboard (user `cegatan`) = akses API dnsdist penuh (bukan hanya statistik — lihat "Perlu verifikasi" soal cakupan apiKey).
- **Rekomendasi:** Buat file tmp dengan `umask 077`/`install -m 640` atau `chmod 640 "$f.tmp"` **sebelum** `mv`; atau tulis langsung dengan `(umask 077; head ... > "$f")` lalu `chmod 640`. Pertimbangkan api key terpisah read-only untuk statistik bila dnsdist mendukungnya; bila tidak, dokumentasikan bahwa `cegatan.conf` setara kredensial API dnsdist.

### M10 — Tidak ada firewall apa pun yang dipasang installer
- **Lokasi:** grep `nft|iptables|ufw|firewall` di `install.sh`, `install-relay.sh`, `configs/*`, `systemd/*` = nihil (satu-satunya penyebutan firewall adalah `README.md:504`, yang menyuruh operator "pastikan firewall membuka TCP 179 dari router").
- **Dampak:** Paparan 53 (disengaja), 179 (BIRD, semua interface — lihat H6), 8080 (dashboard, bind `MGMT_IP` — lihat H10), 8083/5199/5353/8953 (loopback — aman) sepenuhnya bergantung pada firewall eksternal yang tidak diverifikasi installer.
- **Rekomendasi:** Tambah langkah installer (opsional tapi default-aktif, bisa di-skip via env): aturan `nftables` — izinkan 53 dari ACL saja, 179 hanya dari IP router, 8080 hanya dari `MGMT_NETWORK`, tolak sisanya; verifikasi dengan `ss -tulpn` di akhir instalasi dan cetak hasilnya.

### M11 — Idempotensi semu: instalasi ulang tidak memperbarui ACL/allowlist bila file sudah ada
- **Lokasi:** `install.sh:339-342` `[ -f /etc/dnsdist/acl.conf ] || cat > ...`; `install.sh:244-266` `cegatan.conf` hanya disalin dari example bila belum ada ("dipertahankan"), hanya `api_key` yang ditimpa. File `whitelist.lua`, `custom-sources.json`, `rtbh-sources/*.conf`, `kominfo_blackhole.conf` memakai pola `[ -f ... ] ||` yang sama.
- **Dampak:** Operator yang menjalankan ulang installer dengan `MGMT_NETWORK` yang lebih sempit akan mengira ACL sudah dipersempit, padahal ACL lama (lebih lebar) tetap berlaku. Ini cacat keamanan operasional, bukan sekadar ketidaknyamanan.
- **Rekomendasi:** Pada instalasi ulang, bila jawaban `MGMT_NETWORK`/`MGMT_IP` berbeda dari yang tertulis di `acl.conf`/`cegatan.conf`, cetak diff dan minta konfirmasi untuk menimpa (dengan backup), atau setidaknya cetak peringatan keras bahwa file lama dipertahankan dan tunjukkan nilai lamanya.

### M12 — Unbound: DNSSEC bergantung pada file luar yang tak disebut di fragment; proteksi lain absen
- **Lokasi:** `configs/unbound.conf:36-41` — komentar: validasi DNSSEC disediakan file bawaan Debian `root-auto-trust-anchor-file.conf`, "JANGAN tulis ulang di sini". Fragment sendiri tidak mengandung `auto-trust-anchor-file`, `trust-anchor-file`, atau opsi `val-*` apa pun. Juga absen: `qname-minimisation`, `private-address`/`private-domain` (anti DNS-rebinding), `harden-below-nxdomain`, `harden-referral-path`, `use-caps-for-id`, `deny-any`, `ratelimit`.
- **Dampak:** Bila config utama Debian tidak memuat file anchor itu (atau operator menonaktifkannya), validasi DNSSEC mati diam-diam sementara `harden-dnssec-stripped: yes` (`unbound.conf:35`) memberi kesan aman. Tanpa `private-address`, jawaban yang mengarah ke IP privat (rebinding) tidak ditolak.
- **Rekomendasi:** Tambah pemeriksaan eksplisit di `install.sh` setelah instalasi: `unbound-checkconf` + uji `dig @127.0.0.1 . DNSKEY`/`dig @127.0.0.1 dnssec-failed.org` dan gagalkan instalasi bila validasi tidak aktif. Tambah `qname-minimisation: yes`, `private-address: 10.0.0.0/8` (+ `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `::1`), `harden-below-nxdomain: yes`, `use-caps-for-id: yes` setelah uji regresi.

### M13 — Dashboard systemd: hanya `PrivateTmp`, tanpa hardening lain; `NoNewPrivileges` sengaja dilarang
- **Lokasi:** `systemd/cegatan-dashboard.service:21-29` — `User=cegatan`, `Group=cegatan`, `PrivateTmp=yes`, tanpa `ProtectSystem`/`ProtectHome`/`CapabilityBoundingSet`/`ReadWritePaths`. Komentar `:9-11` menjelaskan alasannya: sudo butuh setuid, dashboard menulis `/etc/dnsdist/*` jadi `/etc` tidak bisa dikunci.
- **Dampak:** Kompromi dashboard = tulis ke `acl.conf` (bypass blacklist via ACL/whitelist), `custom.conf` RTBH (lalu `birdc configure` via sudo — lihat H6), dan baca `cegatan.conf`/`relay_ssh_key`.
- **Rekomendasi:** Alasan penolakan `NoNewPrivileges` benar untuk sudo, tetapi hardening lain tetap bisa: `ProtectSystem=strict` + `ReadWritePaths=/etc/dnsdist /etc/bird/rtbh-sources/custom.conf /etc/cegatan /var/lib/cegatan /var/log/cegatan`, `ProtectHome=yes`, `ProtectKernelTunables=yes`, `ProtectHostname=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `SystemCallFilter=@system-service` (uji dulu). Ini membatasi kerusakan tanpa merusak sudo/shim.

### M14 — Relay: config + direktori state world-readable; tidak ada pemeriksaan permission key SSH
- **Lokasi:** `install-relay.sh:226` `chmod 644 "$CEGATAN_CONF"` (berisi host/user/path key slave + appliance); `install-relay.sh:163` `chmod 755 /var/lib/cegatan "$LISTS_DIR"`; `install-relay.sh:134,150` hanya memeriksa `[ -f "$KEY" ]`, tidak memeriksa mode key (mis. private key 644 akan ditolak SSH — gagal tertutup, tetapi installer tidak memberi pesan yang jelas; sebaliknya, key dengan mode longgar di tempat lain tidak terdeteksi).
- **Dampak:** Pengungkapan topologi (host slave, appliance, path key) ke semua user lokal vsaas. Risiko rendah bila vsaas hanya diakses root, tetapi tidak ada alasan config relay perlu dibaca semua orang.
- **Rekomendasi:** `chmod 640 root:root` (atau 600) untuk `/etc/cegatan/cegatan.conf` di vsaas; `chmod 750` untuk `/var/lib/cegatan` di vsaas; tambah pemeriksaan `stat -c %a` key dan tolak bila private key lebih longgar dari 600 dengan pesan yang jelas.

### M15 — `REMOTE_CMD` dirakit dari nilai config tanpa quoting (command injection bila config berisi metakarakter)
- **Lokasi:** `scripts/sync-kominfo-axfr.sh:467`
  ```bash
  REMOTE_CMD="set -e; mkdir -p \"\$(dirname $APPLIANCE_DOMAINS)\"; test \"\$(sha256sum $APPLIANCE_STAGING | awk '{print \$1}')\" = '$SHA_DOMAINS'; mv $APPLIANCE_STAGING $APPLIANCE_DOMAINS; $MERGE_SCRIPT"
  ```
  `$APPLIANCE_DOMAINS`, `$APPLIANCE_STAGING`, `$MERGE_SCRIPT` disisipkan tanpa quote ke string yang dieksekusi shell remote sebagai root. Nilai berisi spasi/`;`/`$()`/backtick akan dieksekusi. `$SHA_DOMAINS` aman (hex sha256).
- **Dampak:** Terbatas karena sumbernya `/etc/cegatan/cegatan.conf` (root-only) — penyerang yang bisa menulis config sudah root di vsaas. Ini defense-in-depth, bukan vektor eksternal. Risiko praktisnya: typo/spasi di config (mis. path berisi spasi) merusak sync secara misterius.
- **Rekomendasi:** Bangun remote command dengan `printf %q` per variabel, atau hindari shell remote sama sekali: kirim script kecil via `scp` lalu `ssh ... bash /tmp/script.sh`. Minimal: `REMOTE_CMD=$(printf 'set -e; ... mv %q %q; %q' "$APPLIANCE_STAGING" "$APPLIANCE_DOMAINS" "$MERGE_SCRIPT")`.

### M16 — `source` pada file state yang ditulis script sendiri (pola eksekusi kode)
- **Lokasi:** `scripts/sync-custom-blacklist.sh:530` (`source "$STATE_F"`), `:629` (`source "$COMBINED_STATE"`), `scripts/sync-domains-isp.sh:177` (`source "$STATE_FILE"`); penulis state: `sync-custom-blacklist.sh:562-563`, `:676-677`; `sync-domains-isp.sh:254-255`
  ```bash
  printf 'DOWNLOAD_SHA256=%s\nDOWNLOAD_SIZE=%s\nLAST_RUN_WIB=%s\n' "$DL_SHA" "$DL_SIZE" "$(now_wib)" > "$STATE_F"
  # ... lalu di run berikutnya:
  source "$STATE_F" 2>/dev/null || true
  ```
  Nilai `LAST_RUN_WIB` ditulis **tanpa quote** (`LAST_RUN_WIB=2026-12-04 15:01:25 WIB`): saat di-`source`, bash mengeksekusi `15:01:25` sebagai perintah (gagal, ditelan `|| true`). Saat ini isinya aman (sha hex, angka, tanggal), jadi belum eksploitatif — tetapi pola `source` pada file data berarti siapa pun yang bisa menulis file state (bila direktori state bisa ditulis dashboard/user non-root — belum terverifikasi) mendapat eksekusi kode sebagai root.
- **Rekomendasi:** Jangan `source` file state; baca dengan `grep '^DOWNLOAD_SHA256=' … | cut -d= -f2` dan validasi `^[a-f0-9]{64}$` / `^[0-9]+$`. Quote nilai tanggal (`LAST_RUN_WIB='...'`) bila format dipertahankan. Verifikasi kepemilikan/permission direktori `$STATE_DIR` (`/var/lib/cegatan/custom`) dan `$WORK_DIR` — harus root-only (0700/0755 root).

### M17 — `sync-domains-isp.sh`: resume `curl -C -` ke file persisten tanpa checksum + tanpa batas atas/tempo
- **Lokasi:** `scripts/sync-domains-isp.sh:91-101`
  ```bash
  curl -fL -C - --retry 3 --retry-delay 10 --connect-timeout 30 -o "$DL_FILE" "$URL"
  if [ "$SIZE_DL" -lt "$MIN_SIZE" ]; then die "..." ; fi   # hanya batas bawah 100 MB
  ```
  Tidak ada `--max-time`, `--max-filesize`, `--proto`, ETag/`If-Modified-Since`, atau checksum yang diharapkan. `DL_FILE` persisten di `$WORK_DIR/domains_isp`.
- **Dampak:** (a) Bila server mengganti isi file di antara run, resume dari offset lama menggabungkan ekor file lama + kepala file baru → file korup yang tetap lolos cek ukuran minimum, lalu di-parse (dedup menyamarkan sebagian). (b) Server jahat/terkompromi bisa menyajikan file multi-GB → disk-fill; tidak ada batas atas. (c) Tidak ada verifikasi integritas: pergantian 828 IP menjadi 828 IP lain (mis. DNS publik) lolos pagar jumlah (hanya hitung, lihat M20).
- **Rekomendasi:** Unduh ke file temp di `mktemp -d` lalu `atomic_swap` setelah parse lolos (seperti pola merge); tambah `--max-time 900 --max-filesize 1000000000 --proto =https`; hapus file lama sebelum unduh penuh (jangan resume) atau simpan ETag/Last-Modified dan validasi; bila sumber tidak mempublikasikan checksum, catat ini sebagai risiko residual yang diterima operator.

### M18 — `atomic_swap` mengklaim atomik tetapi tidak menjamin satu filesystem
- **Lokasi:** `scripts/lib/common.sh:143-148`
  ```bash
  atomic_swap() { local tmp="$1" dst="$2"; [ -f "$tmp" ] || die "..."; mv -f "$tmp" "$dst"; }
  ```
  `TMPDIR_WORK` selalu di bawah `$WORK_DIR` (`/var/lib/cegatan`), sedangkan tujuan bisa di filesystem lain: CDB `/var/lib/dnsdist/bl_isp.cdb` (`merge-blacklist.sh:342`), gabungan BIRD `/etc/bird/kominfo_blackhole.conf` (`rtbh-merge.sh:407`). `mv` lintas filesystem = salin + hapus, bukan rename atomik; pembaca (dnsdist reload 300 detik, BIRD) bisa melihat file tujuan setengah tersalin.
- **Dampak:** Di VM saat ini kemungkinan satu filesystem root sehingga rename benar-benar atomik — **perlu verifikasi** (`findmnt /var/lib/cegatan /var/lib/dnsdist /etc/bird`). Bila berbeda mount, jendela baca-parsial nyata untuk CDB ~470 MB.
- **Rekomendasi:** Buat file temp di direktori yang sama dengan tujuan (`mktemp "$(dirname "$dst")/.tmp.XXXXXX"`), atau di `atomic_swap` cek `stat -c %d` tmp vs dst dan `die` bila berbeda device. Tambah `fsync` sebelum rename untuk daya tahan crash.

### M19 — Backup CDB ~470 MB tanpa rotasi (disk-fill pelan)
- **Lokasi:** `scripts/merge-blacklist.sh:340`; pola sama (file kecil, risiko rendah) `scripts/rtbh-merge.sh:403`, `scripts/sync-domains-isp.sh:247-248`, `scripts/sync-kominfo-axfr.sh:427-428`
- **Bukti:** `cp -a "$CDB_FILE" "$CDB_FILE.bak-$(stamp_wib)"` pada tiap merge sukses; tidak ada pencarian/penghapusan `.bak-*` di repo script mana pun.
- **Dampak:** Tiap merge sukses menambah ~470 MB. Sync harian/bulanan → disk penuh → semua sync gagal / CDB tidak bisa ditulis.
- **Rekomendasi:** Simpan maksimal 2 backup terakhir: setelah `cp -a`, jalankan `ls -t "$CDB_FILE".bak-* | tail -n +3 | xargs -r rm -f` (atau simpan satu symlink `bl_isp.cdb.bak` yang ditimpa). Sama untuk `.held-*` di `sync-kominfo-axfr.sh:427-428` (zone 1,7 GB per hold).

### M20 — Pagar jumlah: aritmetika integer terpotong + hanya hitung + baseline 0 = bypass
- **Lokasi:** `scripts/lib/common.sh:154-171` (`guard_drop`), `:175-` (`guard_growth`); pemakaian `merge-blacklist.sh:223`, `sync-kominfo-axfr.sh:420`, `sync-custom-blacklist.sh:634-635`, `sync-domains-isp.sh:182-183`, `scripts/rtbh-merge.sh:322`
  ```bash
  drop=$(( (old - new) * 100 / old ))   # pembagian integer: 20,9% -> 20, lolos ambang 20
  if [ "$old" -le 0 ]; then printf '0'; return 0; fi   # tanpa baseline = selalu aman
  ```
- **Dampak:** (a) Penurunan 20,0–20,99% lolos ambang 20% (off-by-one sistematis). (b) Pagar hanya membandingkan jumlah, bukan isi: feed yang mengganti 90% domain dengan domain lain pada jumlah sama lolos penuh. (c) Bila baseline 0 (CDB lama hilang/korup sehingga `count_cdb_keys` = 0, `merge-blacklist.sh:215`; atau file gabungan lama hilang, `rtbh-merge.sh:314`), pagar nonaktif dan data kosong/baru langsung diterapkan — lihat M23.
- **Rekomendasi:** Hitung dengan presisi desimal (`awk`/`python3`: `drop > thr` tanpa truncasi) atau bandingkan `(old-new)*100 > thr*old`. Tambah lantai absolut (mis. tolak bila `N_TOTAL < 1.000.000` untuk Kominfo, `N_IP < 100` untuk domains-isp) dan, untuk Kominfo, cek kemiripan isi (mis. overlap Jaccard sampel vs daftar lama <50% → tahan).

### M21 — Kredensial bisa bocor ke log bila URL mengandung `user:pass@`
- **Lokasi:** `scripts/sync-custom-blacklist.sh:512` (`log "... unduh $surl"`), `:409` (laporan per sumber `"url": a.source_url`), `scripts/sync-domains-isp.sh:91,199-201` (URL di log + laporan + header file RTBH `:236`)
- **Bukti:** URL dicetak mentah ke stdout/journal (`/var/log/cegatan/*.log` via `common.sh:53`), laporan `sync-runs/*.json`, dan komentar file BIRD. Saat ini tidak ada bukti URL berkredensial dipakai, tetapi tidak ada sanitasi.
- **Rekomendasi:** Sebelum log, strip kredensial: `safe_url="$(printf '%s' "$surl" | sed -E 's#://[^@]+@#://#')"`, dan jangan tulis URL mentah ke laporan/header file. (Catatan: tidak ditemukan password/token lain di log — SSH hanya path key, bukan isinya.)

### M22 — Validasi domain AXFR lebih lemah daripada custom (label tunggal/panjang lolos)
- **Lokasi:** `scripts/sync-kominfo-axfr.sh:375-394`
  ```bash
  awk -v zone="$ZONE" '... sub("\\." zone "\\.$", "", owner); print owner'
  grep -v '^[a-z0-9._-]*$' ... > "$REJECTED_SAMPLE"
  grep -E '(^\.|\.$|\.\.)' ... >> "$REJECTED_SAMPLE"
  ```
  Pola `^[a-z0-9._-]*$` mengizinkan string kosong, label tunggal tanpa titik (`com`), label >63 karakter, total >253 karakter, label diawali/diakhiri `-`/`_`. Bandingkan `sync-custom-blacklist.sh:199` (`DOMAIN_RE` ketat: label 1–63, minimal satu titik, total ≤253).
- **Dampak:** Entri aneh dari zone (mis. owner `com.trustpositifkominfo.` → `com` setelah strip) masuk CDB dan berpotensi memblokir terlalu luas, tergantung semantik lookup dnsdist (suffix vs exact — perlu verifikasi di konfigurasi dnsdist, bukan di script ini). Risiko rendah karena sumbernya zone tepercaya, tetapi inkonsistensi validasi antar jalur.
- **Rekomendasi:** Terapkan filter yang sama dengan custom: tolak bila tidak cocok `DOMAIN_RE` (atau di awk: wajib ada titik, tiap label 1–63, total ≤253) sebelum `sort -u`.

### M23 — `rtbh-merge.sh`: gabungan kosong bisa diterapkan bila file lama hilang
- **Lokasi:** `scripts/rtbh-merge.sh:172-176` (peringatan saja bila ketiga lapis kosong), `:314`, `:322`
- **Bukti:** Tidak ada `die` bila `N_VALID == 0`. Bila `$MERGED_FILE` tidak ada, `N_LAMA` tetap 0 → `guard_drop` mengembalikan aman (lihat M20c) → file gabungan 0 route di-swap (`:407`), `birdc configure` sukses, verifikasi jumlah `BIRD_COUNT (0) == N_BARU (0)` lolos (`:449-470`) → RTBH kosong diterapkan sebagai "sukses".
- **Dampak:** Penghapusan/korupsi file gabungan lama yang tidak disengaja mengubah kegagalan menjadi "sukses" dengan RTBH mati total. Skenario normal terlindungi (file lama 92.690/828 route → pagar menahan), tetapi jalur first-boot/pemulihan tidak.
- **Rekomendasi:** Tambah lantai absolut setelah dedup: `[ "$N_VALID" -lt 100 ] && die "gabungan RTBH kosong/terlalu kecil"` (atau ambang sesuai ekspektasi 828+), sebelum pagar.

### M24 — Tanpa timeout keseluruhan untuk AXFR/SCP (gantungan memblokir sync berikutnya)
- **Lokasi:** `scripts/sync-kominfo-axfr.sh:347` (`dig +tcp axfr` tanpa `+time`), `:351`, `:460` (scp), `:469` (ssh merge); hanya `ConnectTimeout=30` (`:235-243`, hanya fase koneksi)
- **Dampak:** AXFR 1,7 GB yang menggantung menahan lock `flock` (`common.sh`, `acquire_lock`) — timer berikutnya mati dengan "lock aktif" sampai proses digantung dibunuh manual. `dig` SOA sudah benar memakai `+time=10 +tries=2` (`:270`-an).
- **Rekomendasi:** Bungkus dengan `timeout 1800 ssh …` / `timeout 1800 scp …`, dan `dig +tcp axfr +time=60 +tries=1`. Pastikan systemd unit punya `TimeoutStartSec=` sebagai jaring pengaman kedua.

### M25 — Serial zone `unknown`/non-numerik dicetak mentah ke JSON (status bisa rusak)
- **Lokasi:** `scripts/sync-kominfo-axfr.sh:361-365`, `:138`, `:165`
  ```bash
  ZONE_SERIAL="$(awk -v z="$ZONE." '$1==z && $4=="SOA" {print $7; exit}' "$ZONE_NEW")"
  [ -n "$ZONE_SERIAL" ] || ZONE_SERIAL="unknown"
  if [ "$ZONE_SERIAL" != "$SERIAL_CURRENT" ]; then SERIAL_CURRENT="$ZONE_SERIAL"; fi
  # jnum_or_null:
  jnum_or_null() { if [ -z "$1" ]; then printf 'null'; else printf '%s' "$1"; fi; }
  # dipakai tanpa quote:
  {"source": ..., "serial": $(jnum_or_null "$SERIAL_CURRENT"), ...}
  ```
  Bila SOA tidak ditemukan di file zone (format berubah/korup), serial menjadi string `unknown` → JSON `"serial": unknown` (invalid; dashboard gagal parse). Token `$7` dari zone juga bisa berisi karakter JSON (`123,"x":1` sebagai satu token tanpa spasi) → injeksi field JSON. `RECORDS` dari `prev_status_field` (`:300`, via Python `print(v)`) punya jalur mentah yang sama.
- **Dampak:** Status gagal dibaca dashboard; serial state berikutnya berisi `unknown` sehingga perbandingan serial selalu "berubah" → sync penuh tiap 30 menit (beban + risiko). Bukan eksekusi kode.
- **Rekomendasi:** Validasi serial setelah ambil dari zone seperti di `check_serial` (`[ "$serial" -eq "$serial" ] 2>/dev/null`): bila tidak numerik, `fail` dengan pesan jelas, jangan lanjut dengan `SERIAL_CURRENT="unknown"`. Buat `jnum_or_null` memvalidasi `^[0-9]+$`, selain itu cetak `null`.

---

## Temuan Low (20)

### L1 — Error message membocorkan detail internal (path, pesan exception mentah)
- **Lokasi:** `dashboard/app.py:290-291` (`"kesalahan internal: %s" % exc`); `dashboard/lib/api.py:1906` (`dispatch` membungkus semua `Exception` menjadi `ApiError(500, "kesalahan internal: %s" % exc)`); contoh konkret: `app.py:262` (backup: `"tidak bisa membaca backup: %s" % exc`), `lib/api.py:846+` (sync-now membocorkan path `relay_ssh_key` dan `relay_log` di pesan 503), `lib/api.py:1470+` (`rtbh_rollback` membocorkan path backup dan output `birdc`).
- **Dampak:** Pengungkapan path absolut, nama file internal, dan pesan SQLite/OS yang membantu pemetaan sistem. Bukan kebocoran kredensial (tidak ada password/token yang tercetak — diverifikasi).
- **Rekomendasi:** Kembalikan pesan generik ke klien (`"kesalahan internal, periksa log server"` + ID korelasi acak), tulis detail exception lengkap hanya ke `stderr`/log server. Terapkan untuk `dispatch()` dan handler `app.py`.

### L2 — Enumerasi username via timing login
- **Lokasi:** `dashboard/lib/auth.py:107-116` — bila user tidak ada, `authenticate()` langsung `return None` tanpa scrypt; bila user ada, menjalankan `hashlib.scrypt` (~puluhan ms). Pesan error-nya sudah sama (`"username atau password salah"`), tetapi waktunya berbeda.
- **Rekomendasi:** Bila user tidak ditemukan, tetap jalankan satu scrypt dummy dengan salt acak sebelum `return None`, agar waktu respons seragam.

### L3 — Parameter `minutes` negatif di `stats_dns` → `LIMIT -1` (riwayat tak terbatas)
- **Lokasi:** `dashboard/lib/api.py:653-655` (`minutes = int(query.get("minutes", ["60"])[0] or 60)` tanpa clamp/validasi; `minutes` negatif diteruskan ke `collectors.minute_history`, `lib/collectors.py:332`, `LIMIT ?` — di SQLite `LIMIT -1` berarti tanpa batas).
- **Dampak:** Rendah — hanya pengguna terautentikasi, hanya membaca agregat milik sendiri; tetapi pola yang sama (parameter `int()` tanpa clamp) muncul di `logs()` (`lib/api.py:1654+`, `n` sudah di-clamp 1–500 — bagus — tetapi `offset` tidak di-clamp).
- **Rekomendasi:** `minutes = max(1, min(minutes, 1440))`; clamp `offset >= 0` di semua endpoint; tangkap `ValueError` dari `int()` secara eksplisit dengan pesan 400 yang jelas.

### L4 — Cookie `Max-Age` dihitung dengan cara rapuh; parameter `expires_iso` diabaikan
- **Lokasi:** `dashboard/lib/auth.py:185-197` (`cookie_header` mengabaikan `expires_iso` dan meng-hardcode `Max-Age=28800`); `dashboard/app.py:277-282` menambalnya dengan `cookie.replace("Max-Age=%d" % (8*3600), "Max-Age=%d" % (hours*3600))`.
- **Dampak:** Fungsional, bukan keamanan langsung — tetapi bila `session_hours` diubah atau format cookie berubah, `replace` gagal diam-diam dan cookie kembali ke 8 jam. Tambahkan juga `Expires` agar konsisten.
- **Rekomendasi:** Hitung `Max-Age` dari parameter `hours`/`expires_iso` di dalam `cookie_header()` dan hapus logika `replace` di `app.py`.

### L5 — `/metrics` tanpa autentikasi, hanya allowlist IP
- **Lokasi:** `dashboard/app.py:193-204` (`/metrics` hanya dicek `metrics_mod.ip_allowed(client_ip, allowlist)`); default allowlist `127.0.0.1/32,::1/128` (`lib/db.py`, `[metrics]`), tetapi di produksi allowlist tentu diperlebar ke jaringan manajemen.
- **Dampak:** Bila allowlist salah konfigurasi (mis. `0.0.0.0/0`), siapa pun dapat membaca metrik agregat (QPS, jumlah blokir, status BGP, umur sync). Isi metriknya sendiri sudah aman (tanpa label domain/IP klien, `lib/metrics.py`).
- **Rekomendasi:** Tambahkan autentikasi (token Bearer dari config atau wajibkan sesi login) sebagai lapis kedua di samping allowlist; audit berkala isi `[metrics] allowlist` di `cegatan.conf`.

### L6 — File DB dan file konfigurasi ditulis mode 644 tanpa `chmod` eksplisit
- **Lokasi:** `dashboard/lib/db.py:126-131` (`connect()`/`init_db()` tidak mengatur mode file `cegatan.db` — bergantung umask, umumnya 644, berisi hash password scrypt); `dashboard/lib/api.py:116-124` (`atomic_write` sengaja `chmod 0o644` — tepat untuk file konfigurasi dnsdist/BIRD, tetapi DB tidak mendapat perlakuan setara).
- **Dampak:** Pengguna lokal non-root di appliance dapat membaca hash password dan mencoba crack offline. Perlu verifikasi permission aktual di VM.
- **Rekomendasi:** Setelah `init_db()`, `os.chmod(db_path, 0o600)`; pastikan `cegatan.conf` (berisi `api_key` dnsdist dan path `relay_ssh_key`) juga 600 dan dimiliki root.

### L7 — Validasi input tidak lengkap / tidak konsisten di beberapa field
- `group_name`/`note` ACL, `reason` whitelist/RTBH, `name`/`url` sumber: tanpa batas panjang (DoS penyimpanan/file membengkak; lihat H1/M5).
- `custom_domains_add` (`lib/api.py:1137+`): tanpa batas jumlah domain per request (lihat M6).
- `user_create` (`lib/api.py:1707+` → `lib/auth.py:69-75`): password tanpa batas maksimum dan tanpa kompleksitas; username tanpa whitelist karakter (lihat M5).
- `rtbh_create`/`rtbh_update`: pagar prefix sudah bagus (`_rtbh_check_prefix`, `lib/api.py:1360+` — maks /24 IPv4, tolak sinkhole/next-hop/loopback/link-local/multicast), tetapi tidak ada batas untuk IPv6 (prefix IPv6 seluas apa pun diizinkan — `max_prefix_len_v4` hanya untuk v4).
- **Rekomendasi:** Tambah batas panjang di semua field teks (mis. `group` 64, `note`/`reason` 200, `name` 64, `url` 2048), batas maksimum password 128 karakter, dan `max_prefix_len_v6` (mis. /48) di config.

### L8 — Frontend: menu tulis hanya disembunyikan secara visual; toggle ACL/RTBH mengirim field yang salah
- **Lokasi:** `dashboard/static/js/app.js` — tombol tulis ditampilkan berdasarkan `role` yang dibaca dari `/auth/me` (mis. `renderBlacklist`, `canSync = role === 'operator' || role === 'admin'`), tetapi ini hanya UX; penegakan nyata ada di backend (sudah benar). Terpisah: toggle ACL mengirim `{active: ...}` (handler `toggle` ACL/RTBH) sedangkan backend membaca `enabled` (`lib/api.py:761`, `1444`) — toggle dari UI kemungkinan tidak berfungsi (fallback ke nilai lama). Bukan kerentanan, tetapi bug fungsional yang perlu diperbaiki agar operator tidak mengira subnet sudah dinonaktifkan padahal belum.
- **Rekomendasi:** Samakan nama field (`enabled`) di frontend, dan jangan jadikan penyembunyian tombol sebagai satu-satunya kontrol (sudah benar di backend — pertahankan).

### L9 — File non-secret world-readable (pengungkapan info, bukan kebocoran kredensial)
- **Lokasi:** `install.sh:350,353,356,360,362,366` — `acl.conf`, `whitelist.lua`, `custom-sources.json`, `rtbh-sources/*.conf`, `kominfo_blackhole.conf`, `merge-manifest.json` = 644; `install.sh:406` CDB = 644; `install.sh:428` `root.key` = 664. Isinya: jaringan yang diizinkan, daftar RTBH, daftar blokir — informasi internal, bukan secret. Lihat "False positive" untuk alasan 644 pada CDB/`root.key` dibenarkan.
- **Rekomendasi:** Pertahankan 644 hanya bila memang dibutuhkan `_dnsdist` (CDB) atau keterbacaan dashboard; untuk `acl.conf`/`rtbh-sources`, pertimbangkan 640 `root:_dnsdist`/`root:cegatan` bila tidak ada pembaca lain yang membutuhkan 644.

### L10 — Klaim "fail-fast" tidak sepenuhnya dipenuhi (banyak `warn` + lanjut)
- **Lokasi:** `install.sh:185-187` (node-exporter gagal = lanjut), `install.sh:426-429` (`chown`/`chmod root.key` gagal = `warn`), `install.sh:538-543` (`app.py --check-config` gagal = `warn` + lanjut), `install-relay.sh:250-258` (relay jalan pertama gagal = `warn`, timer tetap aktif). `set -euo pipefail` ada di kedua installer — bagus — tetapi pengecualian di atas disengaja untuk langkah opsional.
- **Rekomendasi:** Bedakan di README antara "fail-fast untuk langkah kritis" vs "lanjut dengan peringatan untuk opsional", dan buat `app.py --check-config` gagal = `die` bila dashboard adalah penentu.

### L11 — Timer dengan jadwal tetap dan mudah ditebak; tidak ada jitter kecuali 2 timer
- **Lokasi:** `systemd/cegatan-sync-domains-isp.timer:12` `05:00`/`03:30` tanpa `RandomizedDelaySec`; `systemd/cegatan-rtbh-merge.timer:11` `00,06,12,18:30` tanpa jitter. Hanya `cegatan-relay-kominfo.timer` (`RandomizedDelaySec=60`) dan `cegatan-sync-kominfo.timer` (`RandomizedDelaySec=300`) yang punya jitter.
- **Dampak:** Rendah — hanya prediktabilitas waktu sync (berguna untuk penyerang yang ingin menebak jendela blacklist basi).
- **Rekomendasi:** Tambah `RandomizedDelaySec=300` pada semua timer sync.

### L12 — Detail kecil installer
- `install.sh:237-240` — `sed "s/192\.0\.2\.254/$(sed_escape "$MGMT_IP")/g"`: `sed_escape` (`install.sh:70-73`) meng-escape `&`, `|`, `\`, tetapi delimiter `sed` adalah `/`, sehingga `/` di input tidak di-escape. Praktis tidak tereksploitasi bila `MGMT_IP` sudah divalidasi (lihat H10), tetapi ganti delimiter ke `|` agar konsisten dengan `ganti()`.
- `install.sh:61-68` `ganti()` memakai pola `^${kunci}[[:space:]]*=.*` — kunci tidak di-escape, tetapi semua kunci adalah literal tetap dari installer, jadi aman saat ini; komentar di `install.sh:258-264` soal ambiguitas baris `url` sudah ditangani dengan verifikasi `grep -c "^url = " ... | grep -qx 1` + `warn`.
- Placeholder `router id 192.0.2.254` di `configs/bird2.conf:60` — installer menggantinya dan `die` bila `grep` gagal (`install.sh:240-241`), jadi risiko tertinggal di produksi rendah; tetap pertahankan pemeriksaan itu.
- File `/tmp/cegatan-relay-soa.txt`, `/tmp/cegatan-relay-soa.err`, `/tmp/cegatan-relay-appl.err` (`install-relay.sh:138,142,153`) dan `/tmp/cegatan-check-config.json` (`install.sh:541`) memakai nama tetap di `/tmp` yang world-writable — risiko symlink attack oleh user lokal (kontennya hanya serial SOA/status, bukan secret). Rekomendasi: pakai `mktemp` atau direktori `/var/lib/cegatan` yang sudah ada.

### L13 — Slug collision: dua nama sumber berbeda bisa menjadi slug sama
- **Lokasi:** `scripts/merge-blacklist.sh:153` Python `re.sub(r'[^a-z0-9_-]','_',…)`; `scripts/sync-custom-blacklist.sh:440` `tr -c 'a-z0-9_-' '_'` — mis. `A B` dan `A_B` → `a_b`, file kedua menimpa pertama tanpa peringatan.
- **Rekomendasi:** Deteksi duplikat slug saat baca JSON, tolak/gabung dengan sufiks.

### L14 — `sync-custom-blacklist.sh:674-675`: `cp` langsung untuk `custom-ips.txt`/`custom-wildcards.txt`
- Bukan `atomic_swap` seperti `custom-domains.txt` di `:670`. File-file ini inert bagi dnsdist (tidak masuk CDB), tetapi konsumen RTBH/dashboard bisa membaca setengah file.
- **Rekomendasi:** Tulis via temp + `atomic_swap` seperti daftar domain.

### L15 — Tidak ada `umask` di script mana pun
- **Lokasi:** Permission file keluaran bergantung pada umask systemd (biasanya 022 → 644, aman). Hanya CDB yang di-`chmod 644` eksplisit (`merge-blacklist.sh:343`). Bila umask service diubah ke 077, `custom-domains.txt`/manifest bisa tak terbaca dashboard.
- **Rekomendasi:** Tambah `umask 022` di `common_init` dan `chmod 644` eksplisit untuk file yang dibaca dnsdist/dashboard.

### L16 — `json_escape` tidak meng-escape semua karakter kontrol
- **Lokasi:** `scripts/lib/common.sh:113-` (hanya `\`, `"`, `\n`, `\r`, `\t`); `json_kv_num` (`:242`-an) mencetak angka mentah tanpa validasi. Lihat juga M25 untuk kasus nyatanya (serial non-numerik).
- **Rekomendasi:** Escape seluruh karakter kontrol (`\b`, `\f`, dan `\u00XX` untuk < 0x20) dan validasi angka dengan `^[0-9]+$` sebelum mencetak.

### L17 — Log tanpa rotasi
- **Lokasi:** `scripts/lib/common.sh:53` append ke `$LOG_FILE` tanpa batas; `write_report` menulis file baru per run tanpa pembersihan.
- **Rekomendasi:** `logrotate` atau hapus laporan >30 hari.

### L18 — `FEED_URL` mati
- **Lokasi:** `scripts/rtbh-merge.sh:99,178` membaca `kominfo_feed_url` tetapi tidak pernah dipakai mengunduh — lapis Kominfo selalu kosong (sesuai catatan: feed dibiarkan kosong). Bukan vuln, tetapi operator bisa salah mengira feed aktif.
- **Rekomendasi:** Hapus config mati atau implementasikan unduhnya.

### L19 — `cfg_get` memotong nilai pada `#`
- **Lokasi:** `scripts/lib/common.sh` (`sub(/[[:space:]]+#.*$/, "", v)`): URL dengan fragment `#` terpotong diam-diam.
- **Rekomendasi:** Hanya strip komentar bila `#` di luar quote.

### L20 — `curl` custom tanpa `--proto` juga berlaku untuk redirect (catatan)
- Sudah tercakup H3; di `sync-domains-isp.sh:92` URL dari config root-only sehingga risikonya Low di sana (tetap tambah `--proto =https`).

---

## Temuan Info (7)

- **I1 — IPv6:** dnsdist hanya `setLocal("0.0.0.0:53")` (`configs/dnsdist.conf:45`), Unbound `do-ip6: no` (`configs/unbound.conf:19`), tidak ada ACL IPv6. Konsisten untuk deployment IPv4-only; bila IPv6 diaktifkan nanti, ACL + `setLocal` + `access-control` harus ditambahkan bersamaan.
- **I2 — DoT/DoH sengaja nonaktif** (`configs/dnsdist.conf:22-24`, komentar keputusan blueprint). Bukan temuan — hanya dicatat agar tidak dianggap kelalaian.
- **I3 — scrypt `n=16384, r=8, p=1, dklen=32`, salt 16 byte** (`dashboard/lib/auth.py:37-45`): masih dalam rentang yang dapat diterima, tetapi di bawah rekomendasi OWASP terbaru (`n=32768`). Format lama `pbkdf2` 200.000 iterasi masih diterima (`lib/auth.py:60-68`) tanpa re-hash otomatis saat login sukses — password lama bertahan di format lama selamanya. Naikkan ke `n=32768` dan tambah upgrade hash transparan pada login berhasil.
- **I4 — Docstring `has_role` menyesatkan** (`dashboard/lib/auth.py:169-175`): dokumen mengklaim "admin selalu lolos", tetapi implementasinya hanya `user.get("role") in roles`. Tidak ada bypass yang terverifikasi karena semua pemanggil memakai `WRITE_ROLES`/`can_admin` dengan benar — perbaiki docstring agar tidak menyesatkan audit berikutnya.
- **I5 — Route `/help-parsing` tidak ada di server:** `dashboard/static/js/app.js:606` menautkan `<a href="/help-parsing">`, tetapi `dashboard/app.py` tidak punya handler untuk path itu (hanya `/`, `/login`, `/static/*`, `/api/v1/*`, `/metrics`, `/health`) — template `templates/help-parsing.html` tidak pernah tersaji (404). Bukan keamanan, perlu perbaikan routing.
- **I6 — `/`, `/index.html`, `/static/*`, `/health` dapat diakses tanpa login** (`dashboard/app.py:190`, `207-228`): yang disajikan hanya shell frontend statis tanpa data — tidak ada kebocoran data, tetapi struktur menu terekspos ke siapa pun di jaringan manajemen.
- **I7 — `install.sh` tidak mengunduh kode dari internet** (tidak ada `curl|bash`/`wget ... | sh`); paket hanya via `apt-get` Debian yang terverifikasi tanda tangan (`install.sh:180-183`). Unduhan feed (domains_isp/custom/RTBH) terjadi di script sync — bukan installer.

---

## Hal yang SUDAH Aman (terverifikasi dari kode)

### Dashboard
| Kontrol | Bukti |
|---|---|
| SQL injection — aman | Semua query memakai parameter `?`: `lib/auth.py:76-102, 123-165`, `lib/api.py` (seluruh `INSERT/UPDATE/DELETE/SELECT`, mis. `api.py:737-740`, `828`, `964`), `lib/audit.py:36-53` (klausa `WHERE` dibangun dari string hardcoded, nilai lewat `params`), `lib/collectors.py:317-336`. Tidak ada f-string/`%`-formatting/format SQL di mana pun (grep kosong). |
| Command injection langsung — aman | Semua `subprocess` memakai bentuk list tanpa `shell=True`: `lib/api.py:135` (`_run`), `305` (`grep -Fx -- domain path`), `897-899` (ssh), `1006` (merge script); `lib/collectors.py:38`; `lib/metrics.py:148` (`cdb -l`). Input user yang diteruskan sebagai argumen (`domain` ke `dig`/`cdb`/`grep`, `lib/api.py:1614+`) sudah divalidasi `validate_domain()` dan dipisah argumen, bukan shell. |
| Otorisasi peran — benar di semua endpoint tulis | Pola `_need_write` (operator/admin) / `_need_admin` ditegakkan di `dispatch()` (`lib/api.py:1807-1906`) untuk: ACL create/update/delete, whitelist, RTBH create/update/delete, sumber custom create/update/delete/download, domain custom add/delete, `blacklist/sync-now`, `system/backup`, `system/users` + `user_delete`, `system/rollback`, `rtbh/rollback`. `logs?kind=audit` dibatasi `can_write` (`lib/api.py:1654+`), daftar user di `system_status` hanya untuk admin (`lib/api.py:1683+`), penghapusan akun sendiri dan penghapusan admin terakhir dicegah (`lib/api.py:1716+`). `logout` tidak butuh login — benar. Tidak ditemukan endpoint tulis yang lupa cek peran. |
| Token sesi — entropi dan penyimpanan bagus | `secrets.token_urlsafe(32)` (`lib/auth.py:120`), yang disimpan hanya `sha256(token)` (`lib/auth.py:121`, `schema.sql` — komentar "token mentah TIDAK disimpan"), token mentah tidak pernah masuk log/DB. Expiry 8 jam divalidasi dan sesi kedaluwarsa dihapus saat validasi (`lib/auth.py:132-155`). |
| Cookie — sebagian bagus | `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age` diset (`lib/auth.py:185-199`); logout menghapus cookie (`Max-Age=0`). Yang kurang hanya `Secure` (H5). |
| XSS server-side — aman; client-side sebagian besar aman | Server tidak me-render data pengguna ke HTML (template statis; `FALLBACK_INDEX` statis). `static/js/api.js:155-159` menyediakan `esc()` (`&<>"'`), dan hampir semua `innerHTML` di `static/js/app.js` memakai `A.esc()` untuk nama sumber, domain custom, URL, `last_error`, `slave_host`, alasan, dan pesan error (`app.js:50, 559-565, 602, 755, 933, 974`). `templates/login.html:39` memakai `textContent` untuk pesan error. Tidak ada `eval`/`document.write`/`insertAdjacentHTML` (grep kosong). |
| Path traversal — aman untuk jalur yang diperiksa | `/static/` menolak `..` dan awalan `/` (`app.py:207-212`); unduh backup menolak `/`, `..`, dan mewajibkan akhiran `.tar.gz` (`app.py:248-251`); `backup_rollback` menolak `..` (`lib/api.py:1785`) dan memakai `filter="data"` saat extract (`lib/api.py:1787-1788`). Validasi domain/CIDR/community ketat (`lib/api.py:44-100`, regex domain, `ipaddress`). |
| Validasi input inti — kuat | `validate_domain` (lowercase, IDNA/punycode, regex ketat), `validate_cidr`/`validate_prefix` (via `ipaddress`), `validate_community` (rentang AS/value), `parse_iso_date`, pagar RTBH (`_rtbh_check_prefix`), `custom_domains_list` meng-clamp `limit` 1–500 (`lib/api.py:1137+`), `logs` meng-clamp `n` 1–500. |
| Secret handling — tidak ada kebocoran yang ditemukan | Tidak ada password/token/api-key yang di-log atau dikembalikan di respons; `me()` dan `login()` membuang `password_hash` dari output (`lib/api.py:594-597`, `lib/auth.py:107-116`); `create_admin` memakai `getpass`/env, bukan argv (`app.py:92-101`); `api_key` dnsdist hanya dibaca dari config dan dikirim sebagai header ke localhost (`lib/collectors.py:53-73`); tidak ada hardcoded secret di repo (grep `password|token|api_key|secret` — hanya definisi dan komentar peringatan "JANGAN isi nilai nyata di repo", `lib/db.py:55`). |
| Audit log — ada dan tidak bisa dihapus dari dashboard | Semua aksi tulis memanggil `write_audit()` (`lib/api.py`, ~25 panggilan); tidak ada endpoint hapus audit (`lib/audit.py` docstring + `dispatch()`). |
| Penulisan file atomik | `atomic_write()` memakai `mkstemp` + `os.replace` + mode 644 (`lib/api.py:116-124`). |
| Metrik Prometheus tanpa label domain/IP klien | `lib/metrics.py` — metrik hanya agregat (QPS, jumlah blokir, status BGP, umur sync); klaim README soal ini **terbukti**. |

### Script Shell
| Kontrol | Bukti |
|---|---|
| Fail-fast di semua script | `set -euo pipefail` di `sync-kominfo-axfr.sh:97`, `merge-blacklist.sh:63`, `sync-custom-blacklist.sh:73`, `sync-domains-isp.sh:53`, `rtbh-merge.sh:63`. Pola pagar benar: `set +e; DROP_PCT="$(guard_drop …)"; guard_rc=$?; set -e` (mis. `merge-blacklist.sh:221-226`). |
| Tidak ada `eval`, `sudo`, `su`, atau shell tersembunyi | `grep` seluruh repo: nol kemunculan. `subprocess.run(["idn2", "--quiet", s], …)` di `sync-custom-blacklist.sh:234` memakai bentuk list (tanpa `shell=True`). |
| Temp dir aman | `mktemp -d "$WORK_DIR/.<nama>-tmp.XXXXXX"` di semua script (`sync-kominfo-axfr.sh:246`, `merge-blacklist.sh:98`, `sync-custom-blacklist.sh:116`, `sync-domains-isp.sh:78`, `rtbh-merge.sh:113`) → 0700, nama acak, dibersihkan via `trap … EXIT`. |
| Lock anti-jalan-ganda | `acquire_lock` (`lib/common.sh`, `flock -n` fd 200) di semua script; `--dry-run` sengaja melewati lock di merge/rtbh. |
| CDB dibangun aman | Input `awk '{ printf "+%d,0:%s->\n", length($0), $0 }'` + baris kosong akhir (`merge-blacklist.sh:252-253`); verifikasi jumlah key (`:257`, `count_cdb_keys` di `common.sh:195`) dan `cdb -q` untuk pornhub/sbobet/google/detik (`:268-309`); swap atomik + `chmod 644` (`:342-343`). |
| Pagar jumlah di semua jalur + rollback nyata | Guard drop di relay (`sync-kominfo-axfr.sh:420`), merge CDB (`merge-blacklist.sh:223`), custom drop+growth (`sync-custom-blacklist.sh:634-635`), domains-isp drop+growth (`sync-domains-isp.sh:182-183`), RTBH (`rtbh-merge.sh:322`); rollback BIRD ganda — `birdc configure` gagal (`rtbh-merge.sh:410-425`) dan selisih jumlah route (`:449-470`, `cp -a` backup + configure ulang). CDB lama tidak pernah ditimpa bila merge gagal/ditahan. |
| Validasi RTBH ketat | `ipaddress.ip_network(strict=True)` menolak prefix non-kanonik; batas keluasan /24 (v4) / /48 (v6) tanpa `allow_broad_prefix`; penolakan IP sinkhole/layanan (`139.255.196.196`, `182.23.79.195`) dan overlap jaringan manajemen (`rtbh-merge.sh:200-224` + fallback awk `:240-275`). |
| Parser custom ketat | `DOMAIN_RE` (`sync-custom-blacklist.sh:199`: label 1–63, minimal satu titik, total ≤253), klasifikasi domain/IP/CIDR/karantina via `ipaddress`, whitelist menang termasuk subdomain/wildcard (`:321-`), header/komentar/karakter kontrol ditolak, IDN hanya via `idn2` dan gagal → dilewati. |
| Verifikasi sha256 staging sebelum merge | `REMOTE_CMD` membandingkan `sha256sum` staging vs sha vsaas sebelum `mv` (`sync-kominfo-axfr.sh:467`) — transfer korup/terpotong tertangkap di sisi appliance. |
| Download domains-isp | `curl -fL` (gagal pada HTTP error), `--retry 3`, `--connect-timeout 30`, cek ukuran minimum 100 MB (`sync-domains-isp.sh:92-101`); validasi IPv4 oktet 0–255 + larangan leading-zero dan CIDR prefix sah (`:108-130`); kategori kosong ditangani `touch` sebelum `sort` (`:148-150`). |
| Tidak ada secret di script | Tidak ada password/token; SSH memakai key + `BatchMode=yes` (tanpa prompt interaktif). `need_cmd` gagal cepat bila tool hilang. |
| Slug aman dari traversal | Slugifikasi `[a-z0-9_-]` di merge (`merge-blacklist.sh:153`) dan custom (`sync-custom-blacklist.sh:440`) — nama sumber `../../etc/passwd` menjadi `.._.._etc_passwd`, tidak bisa keluar dari `custom/`. |

### Config + Install + Systemd
| Kontrol | Bukti |
|---|---|
| ACL dnsdist default-deny | `configs/dnsdist.conf:66-67` `setACL({})` sebelum `dofile("/etc/dnsdist/acl.conf")` — komentar menjelaskan ACL bawaan dnsdist (semua privat) sengaja dikosongkan; tanpa ini default-deny gagal diam-diam. ACL awal hanya `127.0.0.1/32` + jaringan manajemen (`install.sh:341-342`). |
| Webserver + console dnsdist hanya loopback, secret di-hash | `configs/dnsdist.conf:136-142` `webserver("127.0.0.1:8083")`, `acl = "127.0.0.1/32"`, `password/apiKey = hashPassword(readSecret(...))`; `148` `controlSocket("127.0.0.1:5199")` + `setKey(...)`. |
| Unbound bukan open resolver jarak jauh | `configs/unbound.conf:16` `interface: 127.0.0.1`, `port: 5353`; `25-26` `127.0.0.0/8 allow`, `0.0.0.0/0 refuse`; `29-30` `hide-identity/version: yes`; `34-35` `harden-glue/dnssec-stripped: yes`. |
| BIRD `import none` | `configs/bird2.conf:92` `import none` — peer tidak bisa menyuntikkan route apa pun; export hanya dari `rtbh4` (`93-96`). |
| Secret dnsdist acak, entropi cukup, tidak dicetak | `install.sh:378` `head -c 24 /dev/urandom \| base64 -w0` (= 192 bit, tiga secret independen `api`/`webserver`/`console`); tidak ada `echo`/`msg` yang mencetak isinya; post-install hanya mencetak pubkey. |
| `cegatan.conf` 640 `root:cegatan` | `install.sh:265-266,396` `chown root:cegatan`, `chmod 640`. |
| Kunci relay 600, kunci dnsdist 640 `root:_dnsdist` | `install.sh:380-381,440-441`. |
| Shim + sudoers sempit, divalidasi | `install.sh:460-497` — shim hanya meneruskan `birdc show protocols|show route table rtbh4 count|configure`, `unbound-control stats`, `systemctl reload dnsdist`; sudoers `cegatan ALL=(root) NOPASSWD:` hanya untuk 5 perintah itu, `chmod 440`, `visudo -cf` dan `die` bila gagal. |
| Validasi config sebagai user service, bukan root | `install.sh:505-513` `runuser -u _dnsdist -- dnsdist --check-config`; `unbound-checkconf` + `bird -p` juga dijalankan dan menggagalkan instalasi bila gagal. |
| Dashboard bukan root | `systemd/cegatan-dashboard.service:21-22` `User=cegatan`, `Group=cegatan`, `PrivateTmp=yes`. |
| Password admin tanpa echo, konfirmasi 2×, lalu `unset` | `install.sh:90-108,549`. |
| Installer menolak OS lain + memeriksa prasyarat | `install.sh:120-134` hanya Debian 12/13, Ubuntu ditolak; memeriksa keberadaan `configs/`/`systemd/`/`scripts/`/`dashboard/` sebelum bekerja. |
| `cegatan.conf.example` tanpa secret nyata | Semua nilai sensitif berupa placeholder `<IP-MANAJEMEN>`, `<JARINGAN-MANAJEMEN>`, `<IP-APPLIANCE>` atau kosong (`api_key =` di `configs/cegatan.conf.example:80`, `kominfo_feed_url =` kosong, `slave_ssh_key =` kosong). Tidak ada password default. |

---

## False Positive / Perlu Verifikasi

### False positive (bukan temuan setelah diverifikasi)
- **FP1 — `setLocal("0.0.0.0:53")` terlihat seperti open resolver.** Bukan: ACL default-deny (`dnsdist.conf:66`) yang menentukan siapa boleh bertanya, bukan bind address. Yang rapuh adalah **isi** ACL (H10), bukan bind-nya.
- **FP2 — CDB mode 644 dan `/var/lib/dnsdist` 755 terlihat longgar.** Dibenarkan: `_dnsdist` harus bisa membaca CDB (`install.sh:404-406`, komentar "pernah gagal total saat 640"), dan traversal direktori dibutuhkan untuk refresh 300 detik. Isi CDB adalah daftar blokir publik, bukan secret.
- **FP3 — `root.key` 664 world-readable terlihat seperti kebocoran kunci.** Bukan secret: itu trust anchor DNSSEC publik. Yang patut dipertanyakan adalah apakah validasi DNSSEC benar-benar aktif (M12), bukan modenya.
- **FP4 — Sudo NOPASSWD untuk `cegatan` terlihat seperti eskalasi root.** Dibatasi oleh shim + sudoers argumen-eksak + `visudo`; `birdc configure` memang diniatkan. Rantai yang tersisa adalah via file yang bisa ditulis dashboard (`custom.conf` → RTBH, lihat H6/M13), bukan via sudo itu sendiri.
- **FP5 — `head -c 24 /dev/urandom | base64` terlihat pendek.** 24 byte = 192 bit, cukup untuk API key/password dnsdist. Kelemahannya adalah jendela 644 sesaat (M9), bukan entropi.
- **FP6 — `charts.js:144-161` (`topList`): label tidak di-escape saat `innerHTML`.** Saat ini **tidak tereksploitasi**: backend mengembalikan `top_blocked_domains: []` dan `top_clients: []` secara eksplisit (`lib/api.py:640-650`, "log per query belum diaktifkan"). Bila kelak log per query diaktifkan, label (nama domain/IP klien — dikendalikan penyerang lewat query DNS) yang dirender tanpa `A.esc()` menjadi stored XSS. Perbaiki sekarang juga dengan `A.esc(label)` di `topList` agar aman sejak awal.
- **FP7 — SSH sync-now (`lib/api.py:846-911`): `"%s --force" % relay_script` disisipkan ke perintah remote SSH.** Ini **bukan** input pengguna dashboard — `relay_script`/`relay_host`/`relay_key` berasal dari `cegatan.conf` (file milik admin/root). Selama config hanya bisa ditulis root, ini bukan kerentanan dashboard.
- **FP8 — `domain_sources()` (`lib/api.py:340-400`): `rel = src.get("file")` dari `merge-manifest.json` di-`join` ke direktori daftar lalu di-`grep`.** Bila manifest berisi `../`, bisa membaca file di luar direktori daftar. Manifest ditulis oleh `merge-blacklist.sh` (tepercaya, bukan input pengguna dashboard), jadi ini bukan temuan langsung — perlu verifikasi script merge menulis `file` yang aman (tanpa `..`/absolut).
- **FP9 — SSRF di `collectors.dnsdist_stats` (`lib/collectors.py:71-75`, `urlopen` ke `stats_url`) dan `metrics_test` (`lib/api.py:1600-1609`, `urlopen` ke `http://127.0.0.1:<port>/metrics`).** Keduanya memakai URL dari config / hardcoded localhost, bukan input pengguna — aman. Yang belum terverifikasi adalah helper eksternal `sync-custom` (H3).
- **FP10 — `_serve_file` dan URL-encoding (`%2e%2e%2f`).** `urlparse(self.path)` tidak men-decode `%2e`, dan `os.path.join` dengan string literal `%2e%2e` tidak melakukan traversal — pemeriksaan `".." in rel` di `app.py:210` memadai untuk bentuk ini. Perlu uji live (bukan dari kode) untuk bentuk `;`, `%2f`, dan symlink di dalam `static/`.
- **FP11 — `badge()` di `static/js/app.js:60` menyisipkan `kind` tanpa escape.** Semua pemanggil yang diperiksa memakai `kind` hardcoded (`ok/danger/warn/grey/info`) — aman saat ini; jadikan `kind` whitelist agar tidak menjadi celah bila pemanggil baru ditambahkan.
- **FP12 — `awk` interpolasi `$ZONE` (`sync-kominfo-axfr.sh:371,375`).** `ZONE` disisipkan ke program awk dan ke pola `sub()`. Ini injeksi awk bila `ZONE` berisi `'`/regex, tetapi `ZONE` dari config root-only dan nilai nyata `trustpositifkominfo` polos — bukan vektor eksternal. Tetap perbaiki dengan `-v zone="$ZONE"` yang sudah dipakai di `:361` agar konsisten.
- **FP13 — `grep -v -F -x -f "$REJECTED_SAMPLE"` (`sync-kominfo-axfr.sh:394`).** Aman (`-F` fixed-string, `-x` whole-line); file sampel kosong → tidak ada yang cocok. Bukan injeksi.
- **FP14 — Duplikasi logika google/detik (`merge-blacklist.sh:294-309`).** Terlihat redundan dengan `check_expected`, tetapi logikanya benar di kedua arah (ada → rc 0, tidak ada → rc 100). Bukan bug.

### Perlu verifikasi (bukan dari kode repo saja — cek di VM / live)
1. **Permission file aktual di VM** (mode `cegatan.db`, `cegatan.conf`, direktori `backups/`, user yang menjalankan `dashboard`/`dnsdist`) — audit ini hanya membaca kode repo (L6).
2. **Dashboard benar-benar bind ke `listen`?** `cegatan.conf.example:29` `listen = <IP-MANAJEMEN>` dan klaim "BUKAN 0.0.0.0" — dashboard auditor memverifikasi dari `app.py` bahwa bind mengikuti config (bukan 0.0.0.0 hardcode); tetap konfirmasi dengan `ss -tlnp | grep 8080` di VM.
3. **Cakupan `apiKey` dnsdist** — apakah `X-Api-Key` hanya untuk statistik atau memberi akses API penuh (termasuk reload/konfigurasi)? Menentukan seberapa parah duplikasi api key ke `cegatan.conf` (M9).
4. **Mode kunci `unbound-control` setelah `unbound-control-setup`** (`install.sh:412-414` tidak mengatur `chmod`/`chown` apa pun) — README mengklaim 600 `root:root`, tetapi itu tidak dibuktikan installer. Perlu `stat` di VM.
5. **Default `qname-minimisation` di Unbound Debian 13 (1.22.x)** — fragment tidak mengaturnya; jangan asumsikan default distro = `yes` sebelum memeriksa `unbound-checkconf -o qname-minimisation` di target.
6. **Apakah BIRD benar-benar listen `0.0.0.0:179`** — tidak ada direktif `listen bgp` di `bird2.conf`; ini default BIRD, tetapi perlu `ss -tlnp | grep 179` di VM untuk konfirmasi, plus apakah ada firewall host/Proxmox di luar installer yang menutupnya.
7. **Blok `Host kominfo-slave` ssh-rsa SHA1 di `/root/.ssh/config` vsaas** (disebut `README.md` + `install-relay.sh:132-133`) — file itu tidak ada di repo; perlu verifikasi bahwa pengaturan legacy itu dibatasi hanya untuk host slave, bukan global.
8. **`source` state (M16):** eksploitasi butuh kemampuan menulis `$STATE_DIR`/`$WORK_DIR`. Bila direktori itu root-only, temuan turun ke Low. Cek: `ls -ld /var/lib/cegatan /var/lib/cegatan/custom /var/lib/cegatan/lists/custom` + user yang menjalankan dashboard.
9. **Symlink pada path tulis langsung (H11/L14):** `cp` ke `$DOMAINS_FILE`, `$IPS_FILE`, `.$slug.txt.tmp` mengikuti symlink bila target sudah berupa symlink. Berbahaya hanya bila direktori tujuan bisa ditulis user non-root (dashboard). Bila `lists/` root-only, risiko minimal. Cek kepemilikan direktori + apakah dashboard berjalan sebagai user berbeda.
10. **`atomic_swap` lintas filesystem (M18):** di VM Cegatan kemungkinan satu filesystem; cek `findmnt /var/lib/cegatan /var/lib/dnsdist /etc/bird`. Bila sama, turun ke Info.
11. **Injeksi BIRD via `NEXT_HOP`/`COMMUNITY` config:** `rtbh-merge.sh:365` dan `sync-domains-isp.sh:237` menyisipkan nilai config mentah ke file BIRD. Config root-only → Low; tetapi bila dashboard bisa mengubah `[rtbh] next_hop/community`, naik ke High seperti H2. Cek siapa yang bisa menulis `/etc/cegatan/cegatan.conf`.
12. **Hitung `BIRD_COUNT` (`rtbh-merge.sh:449`):** regex `^[0-9a-fA-F][0-9a-fA-F:.]*/[0-9]+[[:space:]]` mengasumsikan format `birdc show route table rtbh4` dan tabel yang hanya berisi route gabungan. Bila tabel berisi route lain (mis. statik tambahan), tiap merge akan rollback palsu. Verifikasi dengan output `birdc` live — bukan dari kode saja.
13. **Semantik lookup dnsdist (M22):** dampak label tunggal di CDB tergantung apakah dnsdist melakukan pencocokan suffix atau exact. Perlu cek `dnsdist.conf` (`newCDBKVStore`/aturan suffix) sebelum memutuskan severity M22.
14. **Perilaku `source` saat `LAST_RUN_WIB` gagal (M16):** penalaran (perintah `15:01:25` gagal, `source` lanjut ke baris berikut) didasarkan pada semantik bash, bukan eksekusi — tidak dijalankan sesuai instruksi audit. Verifikasi satu baris di shell terisolasi bila diperlukan, tanpa menjalankan script audit.

---

## Klaim README vs Kode

| Klaim README | Status |
|---|---|
| "ACL (default-deny)" | **Terbukti, dengan caveat** — `setACL({})` benar; tetapi isi ACL bergantung pada input tanpa validasi (H10) dan auto-deteksi interface. |
| "Secret dibuat installer dari `/dev/urandom` dan tidak dicetak" | **Terbukti untuk secret dnsdist** (`install.sh:378`); **tidak berlaku untuk password admin** (dipilih operator, tanpa uji kekuatan — M8) dan **kunci relay tanpa passphrase** (H8). |
| "Dashboard jalan sebagai user `cegatan` (bukan root); perintah root hanya lewat shim + sudoers yang divalidasi `visudo`" | **Terbukti** (`systemd/cegatan-dashboard.service:21`, `install.sh:488-497`). |
| "Jangan membuka port dashboard (8080) atau dnsdist webserver (8083) ke jaringan pelanggan" | **8083 terbukti** loopback-only; **8080 hanya terbukti bila `MGMT_IP` benar** (H10) dan tidak ada firewall yang menegakkannya (M10). |
| "Import ditolak semua; export hanya route dari tabel `rtbh4`" | **Terbukti secara literal** (`bird2.conf:92-96`); **menyesatkan sebagai perlindungan prefix** — tidak ada filter panjang/bogon/mgmt di BIRD (H6). |
| "Fail-fast" (implisit di `set -euo pipefail` + `die`) | **Tidak sepenuhnya** — banyak langkah `warn` + lanjut (L10). |
| "Domain/IP klien tidak jadi label Prometheus" | **Terbukti** — `dashboard/lib/metrics.py` hanya mengeluarkan metrik agregat, tanpa label domain/IP klien. |
| "Token `@APPLIANCE_*@` disubstitusi; bila token tersisa, instalasi gagal" (README langkah 5 relay) | **Tidak benar / usang** — `install-relay.sh` hanya `cp` unit apa adanya, tidak ada substitusi maupun pemeriksaan token; komentar unit sendiri berkata "TIDAK lagi punya token". Dokumen menyesatkan operator. |
| Layout: "`/etc/unbound/unbound_control.key` (600 root:root)" | **Tidak terbukti** — installer tidak mengatur mode file itu (lihat "Perlu verifikasi" #4). |
| "Sync turun >20% ditahan" | **Terbukti ada, dengan caveat** — pagar `guard_drop` ada di semua jalur sync; tetapi aritmetika integer terpotong (20,9% lolos ambang 20) dan hanya membandingkan jumlah, bukan isi (M20). |

---

## Saran Prioritas Perbaikan

### 1 — Segera (sebelum ekspos lebih luas)
1. **H1** — Sanitasi komentar file Lua (`group_name`/`note` ACL): whitelist karakter + batasi panjang, atau jangan sisipkan ke file Lua.
2. **H2** — Validasi `community` BIRD dengan regex ketat + `bird -p` pre-check sebelum `atomic_swap`.
3. **H3** — Validasi URL sumber custom (skema/host privat/redirect) di dashboard **dan** `--proto`/`--max-filesize`/`--max-redirs` di curl.
4. **H4** — Rate-limit login (5 gagal per IP+username / 15 menit → 429) + audit `auth.login-failed`.
5. **H5** — TLS untuk dashboard + cookie `Secure`.
6. **H10 + M10** — Validasi `MGMT_IP`/`MGMT_NETWORK` (tolak `/0`, prefix terlalu lebar, `0.0.0.0`) + firewall `nftables` default di installer.
7. **H6** — Autentikasi BGP (password) + filter prefix di BIRD + `listen bgp` ke IP manajemen.

### 2 — Berikutnya
8. **H8** — `command=`/`from=`/`restrict` pada `authorized_keys` relay + key khusus (bukan `id_rsa` umum) + pin host key (`StrictHostKeyChecking=yes`).
9. **H9** — Persempit Unbound ke `access-control: 127.0.0.1/32 allow`.
10. **H11** — Atomic swap untuk `kominfo-domains.txt` + tulis serial state setelah swap sukses.
11. **M1 + M3** — Token CSRF + cek `Origin`, dan security headers di semua respons dashboard.
12. **M2** — Ikat sesi ke IP, panggil `purge_expired_sessions`, hapus klaim idle-timeout yang tidak benar.
13. **M4** — Allowlist file di `backup_rollback` (sesuai komentar kode sendiri).
14. **M5** — Whitelist karakter username + helper `sanitize_comment()` untuk semua field yang masuk ke file konfigurasi.

### 3 — Hygiene / hardening lanjutan
15. **H7** — Turunkan privilege service sync (user khusus + `ProtectSystem`/`NoNewPrivileges`/`PrivateTmp`/`CapabilityBoundingSet`); pisah `rtbh-merge` yang butuh `birdc configure`.
16. **M7–M9, M13–M14** — QPS per-klien, password minimal 12 + salurkan via file (bukan `env`), secret 644 → `umask 077` sebelum `mv`, idempotensi (diff + konfirmasi saat instalasi ulang), hardening Unbound (DNSSEC test, `qname-minimisation`, `private-address`), hardening systemd dashboard, permission config relay 640.
17. **M15–M25** — `printf %q` untuk `REMOTE_CMD`, ganti `source` file state dengan parse + validasi, hapus resume curl / unduh ke temp + batas atas, `atomic_swap` satu filesystem + `fsync`, rotasi backup CDB, pagar desimal + lantai absolut, strip kredensial dari URL di log, samakan validasi domain AXFR dengan custom, lantai absolut RTBH, timeout AXFR/SCP, validasi serial numerik.
18. **L1–L20 + I1–I7** — Pesan error generik, scrypt dummy untuk timing login, clamp parameter, `Max-Age` dari parameter, autentikasi `/metrics`, `chmod 600` DB, batas panjang field, samakan field toggle `enabled`, rotasi log, hapus config mati, `RandomizedDelaySec` semua timer, dan perbaikan dokumentasi (token relay usang, klaim idle-timeout, docstring `has_role`, route `/help-parsing`).

---

## Catatan Audit

- Audit ini read-only: tidak ada file yang diubah, tidak ada kode yang dijalankan. Semua temuan berasal dari pembacaan kode di `~/workspace/dnsbaru/cegatan-appliance/` per 2026-12-04 (termasuk perbaikan terbaru: route GET `/login`, logo transparan + crop, focus input login orange).
- Severity dinilai dari dampak bila tereksploitasi dalam deployment yang dimaksud (VM appliance di jaringan manajemen, dashboard di IP manajemen, sync sebagai root). Temuan yang butuh akses root/config untuk dieksploitasi tetap dicatat (defense-in-depth), bukan diabaikan.
- Verifikasi live yang belum dilakukan (bukan dari kode): permission file aktual di VM, `ss -tlnp` (bind 8080/179), `findmnt` (satu filesystem), output `birdc` live, dan uji traversal `%2f`/`;` — lihat daftar "Perlu verifikasi".
