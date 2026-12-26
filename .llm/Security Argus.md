# Security Fix & Risk Register — Argus Auth

Dec 26, 2026 · @Suberlin Sinaga

## 0. Document Control

| Atribut | Nilai |
| --- | --- |
| Dokumen | Security Fix & Risk Register — modul `auth` Argus dan adapter-nya di Iris |
| Versi | 0.4 |
| Status | Keputusan R1–R13 disetujui 26 Desember 2026 |
| Owner | Suberlin Sinaga |
| Referensi | TDD Argus v0.1, `README.md` bagian `auth` |
| Kode acuan | Argus `41502ad` dan Iris `c3e33c6`, ditambah perubahan yang belum di-commit per 26 Desember 2026 |

**Riwayat revisi**

| Versi | Tanggal | Perubahan | Oleh |
| --- | --- | --- | --- |
| 0.4 | 26 Desember 2026 | R1–R13 diputuskan. MFA opsional, konfirmasi password, dan offboarding ditambahkan. Tutorial kewajiban aplikasi pindah ke README | Claude, untuk Suberlin Sinaga |
| 0.3 | 26 Desember 2026 | `chrono` diganti `jiff` di Argus dan Iris (E9). R9 dan hasil verifikasi diperbarui | Claude, untuk Suberlin Sinaga |
| 0.2 | 26 Desember 2026 | R2 ditutup dengan `verify_token_strict`. R4 ditambah ban per IP | Claude, untuk Suberlin Sinaga |
| 0.1 | 26 Desember 2026 | Draft awal dari seluruh putaran review keamanan | Claude, untuk Suberlin Sinaga |

---

## 1. Ringkasan

Modul `auth` direview beberapa putaran pada 25–26 Desember 2026. Semua celah berlevel Critical dan High yang dilaporkan sudah ditutup dan dijaga oleh tes.

**Yang paling serius dan sudah ditutup:**
- Akun bisa diambil alih lewat penautan email SSO.
- Sesi bisa selamat dari logout dan pencabutan.
- User nonaktif bisa memperpanjang sesinya terus.
- Batas memori Argon2 bisa ditembus tanpa punya akun.

**Risiko terbuka terbesar:** MFA sudah tersedia (TOTP dan passkey), tetapi opsional. Untuk user yang tidak mengaktifkannya, password yang bocor masih cukup untuk masuk ke akun. Konfirmasi password saat withdraw juga tidak menahannya, karena password yang diminta sama.

**Keputusan:** seluruh risiko di Bagian 4 sudah diputuskan oleh Suberlin Sinaga pada 26 Desember 2026.

Sebagian perlindungan hanya bekerja kalau aplikasi pemakai menjalankan bagiannya. Daftarnya ada di Bagian 5.

---

## 2. Ruang Lingkup

| Termasuk | Tidak termasuk |
| --- | --- |
| Modul `auth` Argus: password, JWT, refresh token, SSO, email token | Aplikasi yang memakai Argus |
| Adapter Iris: user, token, identitas SSO, rate limiter, koneksi Postgres | Modul `logs` dan `schedulers` |
| Dependency kedua repo | Infrastruktur, penyimpanan secret, dan layanan email |

Review dilakukan dengan membaca kode, menulis PoC, dan memakai AI. Ini **bukan** pentest independen atau sertifikasi kepatuhan. Saat dokumen ini ditulis, belum ada aplikasi yang memakai modul `auth`.

---

## 3. Masalah yang Ditemukan dan Perbaikannya

Tingkat keparahan mengikuti laporan review. Tanda "—" berarti laporannya tidak memberi tingkat, atau masalahnya ditemukan saat perbaikan.

### 3.1 Pengambilalihan akun dan SSO

| ID | Masalah | Tingkat | Perbaikan |
| --- | --- | --- | --- |
| A1 | SSO menautkan akun hanya dari email. Penyerang yang lebih dulu mendaftar dengan email korban tetap memegang password akun itu setelah korban login lewat Google. Email yang belum diverifikasi IdP juga diterima. | Critical | Identitas disimpan sebagai `(issuer, sub)`. `email_verified` wajib `true`. Penautan menghapus password lama dan mencabut semua sesi. |
| A2 | Semua akun Google otomatis dibuatkan user aktif. | High | `auto_provision` mati secara default, dan mewajibkan `allowed_domains`. |
| A3 | Akun Google pribadi beralamat `@corp.id`, misalnya milik mantan karyawan, bisa tertaut ke akun perusahaan. | Medium | Klaim `hd` dicek. Akun Google hanya ditautkan lewat email jika `hd` cocok atau terdaftar di `allowed_domains`, atau alamatnya `@gmail.com`. Berlaku juga saat `allowed_domains` kosong. |
| A4 | Orang lain bisa mendaftar dengan email korban sehingga korban terkunci (squatting). Tanpa SSO, korban yang mengeklik tautan verifikasi justru mengaktifkan password penyerang. | Medium | Pembuka tautan menetapkan password sendiri di `verify_email`. Lewat SSO, akun diambil alih pemilik email dan dilaporkan sebagai `Reclaimed`. |
| A5 | `state` diserahkan ke aplikasi, tanpa PKCE. | Medium | `state` wajib dan dicek Argus, ditambah PKCE S256. |
| A6 | Key IdP hanya diambil saat startup, sehingga SSO gagal setelah IdP merotasi key. | Medium | JWKS diperbarui berkala dan saat key tidak dikenal, dengan jeda minimum. |
| A7 | Issuer dan redirect HTTP diterima, sehingga metadata IdP bisa dipalsukan di jaringan. | Medium | Wajib HTTPS, kecuali loopback. Request ke IdP dibatasi 10 detik. |

### 3.2 Sesi dan token

| ID | Masalah | Tingkat | Perbaikan |
| --- | --- | --- | --- |
| B1 | User nonaktif tetap bisa refresh tanpa batas. | High | Status dicek di setiap refresh, dan sesinya dicabut. |
| B2 | Rotasi refresh token tidak atomik: 10 dari 10 request paralel berhasil. Pemakaian ulang token curian tidak terdeteksi. | High | Token dikonsumsi secara atomik. Token lama yang dipakai lagi mencabut seluruh sesi dan dicatat di log. |
| B3 | Sesi selamat dari logout dan pencabutan yang berjalan bersamaan dengan refresh. Di Postgres 166–198 dari 200 sesi selamat, tergantung skenario. | High | Pencabutan sesi ditandai permanen, dan token dari sesi yang dicabut ditolak saat dikonsumsi maupun setelah disimpan. |
| B4 | Login yang berpacu dengan penonaktifan akun menghasilkan sesi yang hidup lagi setelah akun diaktifkan kembali. Tanpa kunci baris, 137 dari 200 sesi selamat. | — | Iris mengunci baris user saat menyimpan sesi, dan Argus membaca ulang user setelahnya. |
| B5 | Refresh token disimpan sebagai teks asli. | Medium | Hanya hash SHA-256 yang disimpan. |
| B6 | Sesi bisa diperpanjang selamanya. | Medium | `session_max_lifetime` membatasi umur sesi dan tidak bergeser saat refresh. |
| B7 | Penonaktifan lalu pengaktifan ulang akun menghidupkan sesi lama. | Low | Penonaktifan dan penghapusan akun mencabut semua sesi di transaksi yang sama. |
| B8 | Token kedaluwarsa tidak pernah dibersihkan. | Low | `purge_expired()` di Iris, yang harus dijadwalkan aplikasi. |
| B9 | Access token tetap diterima untuk perintah berisiko tinggi setelah sesi dicabut. | — | `verify_token_strict` mengecek sesi dan user langsung ke database. `confirm_action` juga meminta password, ditambah MFA bila aktif (R2). |

### 3.3 Password dan beban server

| ID | Masalah | Tingkat | Perbaikan |
| --- | --- | --- | --- |
| C1 | Password kosong dan lemah diterima. Panjang dihitung dalam byte. | Medium | Minimal 15 karakter, bisa diatur 8–64. Pola lemah dan ±10.000 password umum ditolak. Cek kebocoran tersedia lewat `HibpChecker`. |
| C2 | Batas Argon2 ditembus dengan memutus koneksi: memori naik dari 83 MiB ke 1.453 MiB. | High | Izin dipegang sampai hash selesai. Antrean dibatasi 10 detik, lalu 503. |
| C3 | Tidak ada pembatasan percobaan login. | Medium | Per akun: 10 percobaan per 15 menit, dan 100 per tahun tanpa login sukses. Per IP lewat `throttle_client`, dengan ban bertingkat untuk yang terus mencoba. |
| C4 | Tidak ada reset password, padahal login SSO pertama menghapus password. | — | Token reset 30 menit, sekali pakai, dan mencabut semua sesi. |
| C5 | User tidak bisa mengganti password atau email. | — | Password saat ini wajib dibuktikan ulang. Email baru harus dikonfirmasi. |
| C6 | Hash dengan parameter lama tidak pernah diperbarui. | Low | Diperbarui otomatis saat login sukses. |
| C7 | Password adalah satu-satunya faktor. | — | TOTP dan passkey opsional, dengan kode pemulihan (R1). |

### 3.4 Kebocoran informasi

| ID | Masalah | Tingkat | Perbaikan |
| --- | --- | --- | --- |
| D1 | Email terdaftar bisa ditebak dari waktu login (±15 ms dibanding ±85 ns) dan dari kode 403 untuk akun nonaktif. | Medium | Email tak dikenal tetap melewati verifikasi palsu. Status akun hanya terlihat setelah password benar. |
| D2 | Email terdaftar bisa ditebak lewat registrasi, atau dengan mendaftar lalu login. | Medium | Registrasi tidak pernah error untuk email yang sudah ada. Login akun belum terverifikasi dijawab 401. |
| D3 | Saat antrean Argon2 penuh, email terdaftar dijawab 503 dan yang lain 401. | Low | Keduanya 503. |
| D4 | Waktu kirim ulang verifikasi berbeda (±0,9 ms dibanding ±0,1 ms). | Low | Token ditandatangani di semua jalur. |
| D5 | Email akun yang sudah dihapus menghasilkan 501 dan tidak bisa didaftarkan lagi. | Low | Email hanya unik di antara akun yang belum dihapus. Identitas SSO dilepas saat akun dihapus. |
| D6 | Log debug memuat hash password dan rahasia sesi SSO. | Medium | Nilai sensitif disamarkan di Argus dan Iris. |
| D7 | Email korban bisa dibanjiri lewat endpoint verifikasi. | Low | Maksimal 1 email per menit dan 5 per hari ke satu alamat. |

### 3.5 JWT, dependency, dan operasional

| ID | Masalah | Tingkat | Perbaikan |
| --- | --- | --- | --- |
| E1 | Audience kosong, TTL 10 tahun, RSA 1024 bit, dan pasangan key yang salah diterima. | — | Semuanya ditolak saat startup. Access token maksimal 1 jam. |
| E2 | Token satu jenis berpotensi diterima sebagai jenis lain. | Low | Audience dan `typ` berbeda per jenis token. Audience aplikasi tidak boleh memuat `#`. |
| E3 | Satu key RSA statis: mengganti key mematikan semua token. | Low | `kid` otomatis dan `previous_keys` untuk masa transisi. Mendukung ES256, EdDSA, PS256, dan RS256. |
| E4 | `cargo audit` Argus melaporkan 11 advisory, dan `jsonwebtoken` terdampak CVE-2026-25537 serta GHSA-698m-q5wh-jf73. | Medium | Dependency diperbarui, dengan `jsonwebtoken` di 12.0. Sisanya ada di R9. |
| E5 | Koneksi Postgres bisa berjalan tanpa verifikasi TLS. | Medium | Default `verify-full` untuk host jaringan. |
| E6 | CI belum ada, lalu action-nya belum dikunci ke SHA. | Low | Tes dan audit di CI, action dikunci ke SHA, izin hanya `contents: read`. |
| E7 | Private key berisiko masuk ke repo. | Low | `*.pem`, `*.key`, dan `.env*` diabaikan git. Key tes dibuat saat tes berjalan. |
| E8 | Kejadian keamanan tidak dicatat. | — | Log di target `argus::security`, tanpa email atau token. |
| E9 | `chrono` (RUSTSEC-2026-0543) dan `chrono-tz` (RUSTSEC-2026-0555) tidak lagi dirawat. | — | Argus dan Iris pindah ke `jiff`, pengganti yang disarankan pengelola `chrono`. `chrono-tz` hilang sepenuhnya, sedangkan `chrono` masih terbawa `openidconnect` (R9). |

---

## 4. Keputusan dan Risiko yang Masih Terbuka

| ID | Risiko | Tingkat | Keputusan |
| --- | --- | --- | --- |
| R1 | MFA tersedia, tetapi tidak diwajibkan | Sedang | Diterima, opsional |
| R2 | Access token tetap berlaku setelah sesi dicabut | Rendah | Selalu konfirmasi password untuk perintah sensitif |
| R3 | User yang dinonaktifkan di Google tetap punya sesi Argus | Sedang | `offboard_user` saat orangnya keluar |
| R4 | Penyerang bisa mengunci login password seseorang | Sedang | Dibiarkan terbuka |
| R5 | MFA di Google tidak bisa diperiksa Argus | Sedang | Dibiarkan terbuka, atur di Workspace |
| R6 | Data buatan pendaftar palsu tidak dibersihkan otomatis | Sedang | Tanggung jawab aplikasi |
| R7 | Cek password bocor harus diaktifkan sendiri | Sedang | Wajibkan di aplikasi |
| R8 | Key penandatangan yang bocor | Sedang | Diterima, siapkan prosedur |
| R9 | Advisory dependency yang belum bisa ditutup | Rendah | Diterima, pantau |
| R10 | Token bisa dipakai siapa pun yang memegangnya | Rendah | Diterima |
| R11 | Refresh ganda secara paralel membuat user logout | Rendah | Diterima |
| R12 | Belum ada pepper dan `zeroize` | Rendah | Diterima, dikerjakan bila diperlukan |
| R13 | Akun yang dihapus bisa didaftarkan lagi | Rendah | Diterima |

### R1. MFA tersedia, tetapi tidak diwajibkan

- **Keputusan (26 Desember 2026):** TOTP dan passkey disediakan, bukan kewajiban. Reset password lewat email tidak boleh mematikan MFA.
- **Cara kerja:**
  - Setelah user mendaftarkan satu faktor, semua jalur login memintanya: password, SSO, dan login setelah reset.
  - User mendapat 10 kode pemulihan sekali pakai untuk perangkat yang hilang.
  - Menambah atau menghapus faktor butuh password dan faktor yang sudah ada.
  - Hanya akun dengan email terverifikasi yang bisa mendaftar, supaya pendaftar palsu tidak bisa mengunci pemilik email.
  - Secret TOTP dienkripsi di database, dan setiap kode hanya berlaku sekali.
- **Sisa implikasi:**
  - User tanpa MFA tetap bisa diambil alih dengan password yang bocor. ASVS L2 dan AAL2 hanya bisa dikejar untuk user yang MFA-nya diwajibkan aplikasi.
  - TOTP tidak menahan phishing: user bisa mengetikkan kodenya di situs palsu. Passkey menahannya.
  - User yang kehilangan perangkat dan kode pemulihan hanya bisa dibantu admin lewat `reset_mfa`. Admin yang tertipu menjadi celahnya.
  - Jika `MFA_KEY` bocor bersama isi database, secret TOTP terbaca. Jika hilang, semua TOTP harus didaftarkan ulang.
- **Mitigasi:** ajak user memakai passkey. Wajibkan MFA untuk admin di aplikasi dengan mengecek `mfa_status`. Pastikan identitas orangnya lewat tatap muka atau video call sebelum `reset_mfa`.

### R2. Access token tetap berlaku setelah sesi dicabut

- **Keputusan (26 Desember 2026):** perintah sensitif seperti withdraw selalu meminta password lagi, lewat `confirm_action`. Bila user memakai MFA, faktor keduanya juga diminta.
- **Cara kerja:** `confirm_action` memeriksa sesi dan user langsung ke database, lalu password, lalu MFA. Bukti MFA terikat ke satu sesi dan hanya berlaku untuk satu perintah. Jika database bermasalah, perintah ditolak.
- **Sisa implikasi:**
  - Endpoint yang memakai `verify_token` masih menerima token lama, paling lama 1 jam ditambah toleransi 30 detik.
  - Akun SSO tanpa password harus membuat password dulu sebelum bisa withdraw.
  - Untuk user tanpa MFA, pencuri yang memegang password tetap lolos konfirmasi.
- **Mitigasi:** pakai `access_token_ttl` 5–15 menit. Panggil `confirm_action` di request yang sama dengan perintahnya. Untuk perintah berisiko yang tidak butuh konfirmasi, seperti deposit, pakai `verify_token_strict`.

### R3. User yang dinonaktifkan di Google tetap punya sesi Argus

- **Keputusan (26 Desember 2026):** disediakan satu fungsi, `offboard_user`, untuk mematikan semua akses orang yang keluar.
- **Cara kerja:** akun dinonaktifkan, password dihapus, semua sesi dicabut, dan semua faktor MFA dihapus. Token reset dan challenge MFA yang beredar ikut mati. Fungsi ini aman diulang.
- **Yang sengaja disimpan:** baris user, audit, dan identitas SSO. Identitas itulah yang membuat akun Google-nya tetap ditolak. Jika dihapus, `auto_provision` bisa membuatkannya akun baru.
- **Sisa implikasi:**
  - Argus hanya menghubungi Google saat login, jadi mematikan akun di Google saja tidak cukup. Tanpa offboarding, sesinya hidup sampai `session_max_lifetime` habis.
  - API key, webhook, dan keanggotaan tim tidak dikenal Argus.
- **Mitigasi:** masukkan `offboard_user` ke prosedur HR, dan hapus data aplikasi di endpoint yang sama. Untuk aplikasi internal, pakai `session_max_lifetime` 1 hari.

### R4. Penyerang bisa mengunci login password seseorang

- **Alasan:** pembatasan per akun diperlukan untuk menahan tebak password. Efek sampingnya, percobaan gagal milik penyerang ikut dihitung.
- **Implikasi:** korban tidak bisa login dengan password selama terkunci. Penyerang juga bisa menghabiskan jatah 5 email per hari, sehingga permintaan reset dari korban sendiri tidak mengirim email baru.
- **Mitigasi:**
  - `throttle_client` membatasi satu IP ke 100 percobaan per 15 menit. IP yang terus mencoba di-ban pada percobaan ke-300: 1 hari, lalu 7 hari, lalu permanen.
  - Korban tetap bisa masuk lewat SSO.
  - Email reset yang dipicu penyerang tetap sampai ke korban dan bisa dipakai selama 30 menit.
  - Pasang alert untuk `login_throttled` dan `client_banned` di log.
- **Kenapa ban tidak langsung permanen:** satu IP bisa dipakai banyak orang (kantor, operator seluler), dan IP rumahan berganti pemilik. Ban permanen sejak awal akan mengenai user yang tidak bersalah. Lama ban bisa diubah lewat `ClientBan`, dan ban dibuka dengan `unban_client`.
- **Sisa risiko:** mengunci satu akun hanya butuh 10 percobaan, jauh di bawah batas ban. Ban menghentikan penyerang yang gigih dari satu IP, bukan yang pelan atau memakai banyak IP.

### R5. MFA di Google tidak bisa diperiksa Argus

- **Alasan:** Google tidak mengirim klaim `amr` atau `acr`. Argus menolak `required_amr` untuk Google saat startup, supaya tidak memberi rasa aman palsu.
- **Implikasi:** Argus tidak bisa membedakan login Google dengan atau tanpa MFA.
- **Mitigasi:** wajibkan 2-Step Verification di admin Workspace. Untuk IdP yang mengirim `amr`, pakai `with_required_amr`.

### R6. Data buatan pendaftar palsu tidak dibersihkan otomatis

- **Alasan:** Argus hanya mengenal akun, password, dan sesi. Profil, role, dan API key milik aplikasi.
- **Implikasi:** setelah pemilik email mengambil alih akun, nama dan data buatan pendaftar lama bisa tertinggal. API key lama bisa tetap memberi akses.
- **Mitigasi:**
  - Set `require_verified_email = true`, sehingga pendaftar palsu tidak pernah bisa login dan membuat data.
  - Saat `outcome` bernilai `Reclaimed`, hapus data aplikasi milik `user_id` itu dan kabari pemilik email.
  - Jika `require_verified_email = false`, lakukan hal yang sama setelah `verify_email` dan `reset_password`.

### R7. Cek password bocor harus diaktifkan sendiri

- **Alasan:** pengecekan menghubungi layanan luar, jadi aplikasi yang harus memilihnya. Yang dikirim hanya 5 karakter awal hash.
- **Implikasi:** tanpa `HibpChecker`, hanya daftar ±10.000 password umum yang dicek. Jika aktif dan layanannya mati, password baru ditolak sementara dengan 503.
- **Mitigasi:** aktifkan di semua aplikasi. Pakai `with_fail_open(true)` hanya jika registrasi harus tetap jalan saat layanan mati.

### R8. Key penandatangan yang bocor

- **Alasan:** penyimpanan key di luar kendali Argus, dan rotasi dilakukan lewat konfigurasi.
- **Implikasi:** pemegang key bisa membuat access token untuk user mana pun sampai key diganti di semua instance.
- **Mitigasi:**
  - Simpan key di secret manager, dan pakai key berbeda untuk setiap aplikasi.
  - Jika bocor, pasang key baru dan **jangan** masukkan key lama ke `previous_keys`. User mendapat access token baru lewat refresh, tanpa login ulang.

### R9. Advisory dependency yang belum bisa ditutup

- **`rsa` (RUSTSEC-2023-0071):** dibawa oleh `openidconnect` versi terbaru. Celahnya menyangkut operasi private key, sedangkan di sini crate itu hanya memverifikasi tanda tangan IdP. CI mengabaikan advisory ini secara eksplisit.
- **`chrono` (RUSTSEC-2026-0543):** tidak lagi dirawat, tetapi bukan celah yang diketahui. Kode Argus dan Iris sudah tidak memakainya, dan fitur `log` serta `scheduler` bebas darinya. Fitur `auth` masih membawanya lewat `openidconnect` 4.1.0 dan `oauth2` 5.0.0. Keduanya versi terbaru, dan `chrono` di sana tidak bisa dimatikan.
- **Implikasi:** Dependabot akan tetap menandainya, dan celah baru di `chrono` mungkin tidak diperbaiki.
- **Mitigasi:** `cargo audit` di CI menangkap advisory kerentanan baru. Hapus pengecualian `rsa` begitu `openidconnect` memperbaruinya, dan perbarui `openidconnect` begitu versinya tanpa `chrono` tersedia.

### R10. Token bisa dipakai siapa pun yang memegangnya

- **Alasan:** pengikatan token ke klien (DPoP atau mTLS) harus dipasang di lapisan HTTP dan di klien. Standar RFC 9700 menyarankannya, bukan mewajibkan. Untuk koneksi ke Google, autentikasi klien hanya mendukung client secret.
- **Implikasi:** token yang dicuri lewat XSS atau log bisa dipakai dari perangkat lain.
- **Mitigasi:** simpan refresh token di cookie `HttpOnly`, `Secure`, dan `SameSite`. Pakai TTL pendek. Refresh token curian yang dipakai ulang mencabut seluruh sesi.

### R11. Refresh ganda secara paralel membuat user logout

- **Alasan:** Argus tidak bisa membedakan klien yang mengirim dua kali dari pencuri token, jadi memilih yang aman.
- **Implikasi:** dua tab yang melakukan refresh bersamaan bisa membuat user harus login ulang.
- **Mitigasi:** klien harus menjalankan satu refresh dalam satu waktu dan membagikan hasilnya antar tab.

### R12. Belum ada pepper dan `zeroize`

- **Alasan:** pepper opsional dan hanya berguna jika disimpan terpisah dari database. `zeroize` hanya membantu saat penyerang sudah bisa membaca memori proses.
- **Implikasi:** jika database bocor, hash bisa diserang secara offline. Argon2id memperlambatnya, dan password 15 karakter mempersulitnya.
- **Mitigasi:** enkripsi database dan backup, batasi aksesnya, dan matikan core dump di produksi.

### R13. Akun yang dihapus bisa didaftarkan lagi

- **Alasan:** mengunci email selamanya merugikan pemilik sah dan membocorkan bahwa akun itu pernah ada.
- **Implikasi:** menghapus akun tidak memblokir orangnya. Akun barunya punya id baru dan tidak mewarisi data lama.
- **Mitigasi:** pakai `offboard_user` atau `is_active = false` untuk memblokir seseorang, bukan menghapus akunnya.

---

## 5. Kewajiban Aplikasi Pemakai

Argus tidak menangani HTTP dan tidak mengirim email, jadi sebagian perlindungan baru bekerja jika aplikasi menjalankannya. Daftar lengkap dan tutorialnya ada di `README.md`, bagian **Kewajiban Aplikasi Pemakai**.

Kewajiban yang menutup risiko di Bagian 4:

| Risiko | Langkah di README |
| --- | --- |
| R1 | 4 dan 5: tangani `MfaRequired`, sediakan pendaftaran MFA |
| R2 | 6: `confirm_action` sebelum perintah sensitif |
| R3 | 8: endpoint offboarding |
| R4 | 2, 8, dan 11: `throttle_client`, `unban_client`, alert |
| R5 | 7: wajibkan 2-Step Verification di Workspace |
| R6 | 7: hapus data aplikasi saat `Reclaimed` |
| R7 | 1: aktifkan `HibpChecker` |
| R8 | 1: key di secret manager, berbeda per aplikasi |
| R10 | 4: refresh token di cookie `HttpOnly` |
| R11 | 4: satu refresh dalam satu waktu |

---

## 6. Verifikasi

| Pemeriksaan | Hasil per 26 Desember 2026 |
| --- | --- |
| Tes Argus | 107 lolos, termasuk SSO terhadap IdP palsu lokal dan passkey dengan authenticator lunak |
| Tes Iris | 41 lolos, dengan skenario auth di Postgres 16 dan SQLite |
| Refresh berpacu dengan logout, pencabutan, dan reuse | 0 dari 100 sesi selamat di setiap skenario, kedua database |
| Login berpacu dengan penonaktifan | 0 dari 200 sesi selamat, kedua database |
| Kode TOTP dan kode pemulihan dipakai 8 kali paralel | Tepat satu diterima, kedua database |
| Pencabutan 12 pengaman MFA dan offboarding satu per satu | Tes gagal di ke-12 percobaan |
| Tutorial README | Dikompilasi, lalu dijalankan dan diuji lewat HTTP dengan SQLite |
| `HibpChecker` | Diuji ke API aslinya |
| Perpindahan ke `jiff` | 2.671 ekspresi cron menghasilkan jadwal yang sama dengan pustaka lama. Waktu tersimpan dan terurut benar di kedua database |
| `cargo audit` Argus dan Iris | Hanya advisory di R9 |

Untuk perbaikan utama, pengamannya juga dicabut sementara di kode untuk memastikan tesnya gagal.

**Belum diverifikasi:** workflow CI di GitHub, login dengan Google asli, passkey di browser dan perangkat asli, kode JavaScript di README, dan pemakaian di aplikasi nyata.

---

## 7. Langkah Berikutnya

1. Commit dan push perubahan terakhir di Argus, dan pastikan CI hijau. Kode Iris (`c1c9b87`) sudah di-commit dan bergantung pada perubahan Argus ini.
2. Buat ulang database Iris yang sudah ada, karena file migrasi lama ditulis ulang.
3. Tetapkan domain passkey (`rp_id`) sebelum user pertama mendaftar. Domain ini tidak bisa diganti tanpa mematikan semua passkey.
4. Jalankan tutorial di README pada aplikasi pertama yang memakai `auth`, dan coba passkey di perangkat asli.
5. Lakukan pentest independen sebelum aplikasi dibuka untuk publik.

Tinjau dokumen ini saat ada advisory baru, atau sebelum aplikasi baru memakai `auth`.
