# Security Fix & Risk Register — Argus Auth

Dec 27, 2026 · @Suberlin Sinaga

## 0. Document Control

| Atribut | Nilai |
| --- | --- |
| Dokumen | Security Fix & Risk Register — modul `auth` Argus dan adapter-nya di Iris |
| Versi | 0.16 |
| Status | Keputusan R1–R13 disetujui 26 Desember 2026, dan R14–R19 pada 27 Desember 2026. R20–R27 dicatat pada tanggal yang sama. Keputusan R4 diganti, dan R8 dikoreksi |
| Owner | Suberlin Sinaga |
| Referensi | TDD Argus v0.1, `README.md` bagian `auth` |
| Kode acuan | v0.9: Argus `5091c11` dan Iris `7471dcc`. Perbaikan v0.10–v0.16 ada sesudahnya, di kedua repo |

**Riwayat revisi**

| Versi | Tanggal | Perubahan | Oleh |
| --- | --- | --- | --- |
| 0.16 | 27 Desember 2026 | A19, B34, C32, C33, E20, E21, dan R27 ditambahkan. R7 dan R11 diperbarui | Claude, untuk Suberlin Sinaga |
| 0.15 | 27 Desember 2026 | A17, A18, B32, B33, C28–C31, E19, dan R23–R26 ditambahkan. Keputusan R4 diganti. R8 dikoreksi. R2, R5, dan R21 diperbarui | Claude, untuk Suberlin Sinaga |
| 0.14 | 27 Desember 2026 | B26 diperbaiki lagi: satu sesi masih bisa selamat dari `reset_mfa`. Ditemukan oleh CI | Claude, untuk Suberlin Sinaga |
| 0.13 | 27 Desember 2026 | A16, B28–B31, E17, E18, dan R20–R22 ditambahkan. B20, B24, dan R15 diperbarui. R19 diterima | Claude, untuk Suberlin Sinaga |
| 0.12 | 27 Desember 2026 | A14, A15, B25–B27, C27, D10, dan R19 ditambahkan. D7, D9, E1, dan R4 diperbarui | Claude, untuk Suberlin Sinaga |
| 0.11 | 27 Desember 2026 | A13, B23, B24, C25, C26, D9, dan R18 ditambahkan. R1 dan R4 dikoreksi. R14–R18 disetujui | Claude, untuk Suberlin Sinaga |
| 0.10 | 27 Desember 2026 | A11, A12, B19–B22, C19–C24, D8, E13–E16, R16, dan R17 ditambahkan. A6 dan R4 diperbarui | Claude, untuk Suberlin Sinaga |
| 0.9 | 27 Desember 2026 | A10, B16, B17, B18, C15, C16, C17, C18, R14, dan R15 ditambahkan. Tes kontrak storage dan fitur `auth` opsional di Iris dicatat. Masa berlaku token dan sesi diperpendek | Claude, untuk Suberlin Sinaga |
| 0.8 | 26 Desember 2026 | A8, A9, B13, B14, B15, C13, dan C14 ditambahkan. B12, D7, dan R3 diperbarui | Claude, untuk Suberlin Sinaga |
| 0.7 | 26 Desember 2026 | B12 dan C12 ditambahkan. C3, C10, dan R4 diperbarui | Claude, untuk Suberlin Sinaga |
| 0.6 | 26 Desember 2026 | C10, C11, E11, dan E12 ditambahkan. Rujukan langkah README memakai nama. Cara memeriksa klaim Iris ditambahkan | Claude, untuk Suberlin Sinaga |
| 0.5 | 26 Desember 2026 | Review atas v0.4: B10, B11, C8, C9, dan E10 ditambahkan. R1, R2, R4, dan R6 dikoreksi. MFA wajib untuk admin | Claude, untuk Suberlin Sinaga |
| 0.4 | 26 Desember 2026 | R1–R13 diputuskan. MFA opsional, konfirmasi password, dan offboarding ditambahkan. Tutorial kewajiban aplikasi pindah ke README | Claude, untuk Suberlin Sinaga |
| 0.3 | 26 Desember 2026 | `chrono` diganti `jiff` di Argus dan Iris (E9). R9 dan hasil verifikasi diperbarui | Claude, untuk Suberlin Sinaga |
| 0.2 | 26 Desember 2026 | R2 ditutup dengan `verify_token_strict`. R4 ditambah ban per IP | Claude, untuk Suberlin Sinaga |
| 0.1 | 26 Desember 2026 | Draft awal dari seluruh putaran review keamanan | Claude, untuk Suberlin Sinaga |

---

## 1. Ringkasan

Modul `auth` direview beberapa putaran pada 25–27 Desember 2026. Semua celah berlevel Critical dan High yang dilaporkan sudah ditutup dan dijaga oleh tes.

**Yang paling serius dan sudah ditutup:**
- Akun bisa diambil alih lewat penautan email SSO.
- Sesi bisa selamat dari logout dan pencabutan.
- User nonaktif bisa memperpanjang sesinya terus.
- Batas memori Argon2 bisa ditembus tanpa punya akun.

**Risiko terbuka terbesar:** MFA sudah tersedia (TOTP dan passkey), tetapi opsional. Untuk user yang tidak mengaktifkannya, password yang bocor masih cukup untuk masuk ke akun. Konfirmasi password saat withdraw juga tidak menahannya, karena password yang diminta sama.

**Keputusan:** R1–R13 di Bagian 4 sudah diputuskan oleh Suberlin Sinaga pada 26 Desember 2026. R14–R19 diterima pada 27 Desember 2026. R20–R22 dicatat tanpa perbaikan.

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
| A6 | Key IdP hanya diambil saat startup, sehingga SSO gagal setelah IdP merotasi key. | Medium | JWKS diperbarui berkala dan saat key tidak dikenal, dengan jeda minimum. Lihat juga A11. |
| A7 | Issuer dan redirect HTTP diterima, sehingga metadata IdP bisa dipalsukan di jaringan. | Medium | Wajib HTTPS, kecuali loopback. Request ke IdP dibatasi 10 detik. |
| A8 | Ganti email selesai cukup dengan mengeklik tautannya, dan identitas SSO lama tetap tertaut. Penyerang bisa mengirim tautan dari akunnya ke korban, lalu masuk lewat Google lamanya ke akun yang kemudian dipakai korban. | High | Konfirmasi butuh access token dari sesi yang memintanya. Semua identitas SSO dilepas di transaksi yang sama. |
| A9 | Huruf Unicode yang mirip, seperti U+212A (tanda kelvin), menyatu dengan `k`. Token untuk `mike@` bisa terkirim ke alamat lain yang dikuasai penyerang. | Low | Email harus ASCII. `normalize_email` tersedia untuk aplikasi, dan README mengirim ke hasilnya. |
| A10 | Login SSO yang berpacu dengan ganti email tetap mendapat sesi lewat identitas yang sudah dilepas. Pada akun yang belum tertaut, identitas pemegang email lama bahkan bisa tertaut permanen. | Low | Email ikut dibandingkan setelah sesi disimpan dan di challenge MFA. `link_identity` bersyarat pada email, dan identitas dibaca bersama usernya dalam satu query. |
| A11 | Alamat token, JWKS, dan otorisasi dari metadata IdP tidak dicek HTTPS. Setelah satu jam, satu kegagalan mengambil metadata mematikan SSO walau yang lama masih sah, dan setiap request mengambilnya sendiri-sendiri. | Low | Ketiga alamat wajib HTTPS, kecuali loopback. Hanya satu pengambilan berjalan, dan metadata lama dipakai sampai 24 jam bila IdP tidak bisa dihubungi. |
| A12 | Dengan `require_hosted_domain = false`, `auto_provision` membuatkan akun untuk akun Google pribadi beralamat `@corp.id`. Nama dari IdP juga disimpan tanpa diperiksa. | Low | Pemeriksaan A3 berlaku juga saat membuat akun. Karakter kontrol di nama dibuang dan panjangnya dibatasi 200. |
| A13 | `=?utf-8?q?evil=40attacker.test=3e=20?=@corp.id` diterima sebagai email `corp.id`. Pustaka yang mendekode encoded-word (terbukti di `mail` Ruby) bisa mengirim token ke alamat penyerang. `lettre` tidak terdampak. | Low | `=?` ditolak di bagian sebelum `@`. |
| A14 | Login SSO pertama menautkan identitas, menghapus password, dan mengakhiri semua sesi sebelum MFA dibuktikan. Orang yang menguasai email bisa merusak akun ber-MFA tanpa pernah berhasil masuk. | Low | Penautan disimpan di challenge terenkripsi, dan baru dijalankan `complete_mfa` setelah faktornya terbukti. |
| A15 | `a@10.0.0.5`, `a@169.254.169.254`, dan `-f@corp.id` diterima sebagai email. Server email bisa diarahkan ke jaringan internal, dan `-f` bisa terbaca sebagai opsi `sendmail`. | Low | Label domain terakhir harus huruf semua atau punycode. Awalan `-` ditolak. |
| A16 | Metadata IdP hanya diperbarui di callback. Bila alamat login IdP pindah, user terus diarahkan ke alamat lama. `jwks_refresh_cooldown` juga tidak dibatasi: 0 berarti pengambilan terus-menerus, dan di atas 24 jam SSO bisa mati sampai jedanya lewat. | Low | `oidc_authorization_url` ikut memperbarui metadata, sehingga kini `async`. Jeda di luar 1 detik sampai 1 jam ditolak saat startup. |
| A17 | Aplikasi wajib SSO tidak bisa memakai withdraw. `confirm_action` menolak akun tanpa password dan mengarahkannya ke reset, sedangkan reset justru membuka login password yang dilarang. | Medium | `sso_only` menutup semua jalur password. `Reauth::Sso` membuktikan user lagi di IdP: terikat ke sesi, 5 menit, sekali pakai. Tanpa bukti login baru, MFA Argus wajib (R5). |
| A18 | Alamat yang didaftarkan orang lain tanpa verifikasi tidak bisa dipakai untuk ganti email. Siapa pun bisa memblokir sebuah alamat, dan akun seperti itu tidak pernah dihapus. | Low | Akun aktif yang belum terverifikasi dihapus di transaksi yang sama saat alamatnya dibuktikan orang lain. Akun nonaktif tetap memblokir. `purge_unverified` di Iris menghapus sisanya secara berkala. |
| A19 | `required_amr` hanya berlaku untuk login SSO. Dengan `sso_only = false`, user bisa membuat password lewat reset lalu login tanpa MFA IdP, dan tidak ada peringatan. | Medium | Peringatan saat startup dan di README. Jalurnya baru tertutup dengan `sso_only: true`. |

### 3.2 Sesi dan token

| ID | Masalah | Tingkat | Perbaikan |
| --- | --- | --- | --- |
| B1 | User nonaktif tetap bisa refresh tanpa batas. | High | Status dicek di setiap refresh, dan sesinya dicabut. |
| B2 | Rotasi refresh token tidak atomik: 10 dari 10 request paralel berhasil. Pemakaian ulang token curian tidak terdeteksi. | High | Token dikonsumsi secara atomik. Token lama yang dipakai lagi mencabut seluruh sesi dan dicatat di log. |
| B3 | Sesi selamat dari logout dan pencabutan yang berjalan bersamaan dengan refresh. Di Postgres 166–198 dari 200 sesi selamat, tergantung skenario. | High | Pencabutan sesi ditandai permanen, dan token dari sesi yang dicabut ditolak saat dikonsumsi maupun setelah disimpan. |
| B4 | Login yang berpacu dengan penonaktifan akun menghasilkan sesi yang hidup lagi setelah akun diaktifkan kembali. Tanpa kunci baris, 137 dari 200 sesi selamat. | — | Iris mengunci baris user saat menyimpan sesi, dan Argus membaca ulang user setelahnya. |
| B5 | Refresh token disimpan sebagai teks asli. | Medium | Hanya hash SHA-256 yang disimpan. |
| B6 | Sesi bisa diperpanjang selamanya. | Medium | `session_max_lifetime` membatasi umur sesi dan tidak bergeser saat refresh. Default 24 jam, maksimal 30 hari. |
| B7 | Penonaktifan lalu pengaktifan ulang akun menghidupkan sesi lama. | Low | Penonaktifan dan penghapusan akun mencabut semua sesi di transaksi yang sama. |
| B8 | Token kedaluwarsa tidak pernah dibersihkan. | Low | `purge_expired()` di Iris, yang harus dijadwalkan aplikasi. |
| B9 | Access token tetap diterima untuk perintah berisiko tinggi setelah sesi dicabut. | — | `verify_token_strict` mengecek sesi dan user langsung ke database. `confirm_action` juga meminta password, ditambah MFA bila aktif (R2). |
| B10 | Ganti password dan ganti email hanya meminta password, tanpa mengecek sesi dan MFA. Pemegang password dan access token curian mendapat sesi baru walau MFA aktif. | Medium | Keduanya memakai pemeriksaan yang sama dengan `confirm_action`: sesi, password, dan MFA. |
| B11 | Mengaktifkan MFA tidak mencabut sesi lama, sehingga pencuri yang sudah masuk tetap bisa refresh. | Low | Faktor pertama mencabut semua sesi. Perangkat yang mendaftar mendapat sesi baru, dan login yang berpacu dengannya dibatalkan. |
| B12 | Permintaan ganti email tetap berlaku setelah sesi yang memintanya dicabut. Pencuri yang sudah dikeluarkan masih bisa memindahkan akun ke alamatnya dalam 30 menit. | Medium | Token ganti email terikat ke sesi (lihat juga A8). Logout, pencabutan sesi, dan pengaktifan MFA mematikannya. |
| B13 | Password atau email diganti dulu, lalu sesi dicabut di langkah terpisah. Jika database gagal atau klien putus di antaranya, sesi pencuri tetap hidup dan token reset sudah hangus. Penautan SSO punya masalah yang sama. | Medium | Pencabutan sesi berada di transaksi yang sama dengan perubahannya, dan menjadi kontrak `UserRepository`. |
| B14 | Pendaftaran MFA yang dimulai sebelum pemilik mendaftarkan faktor pertamanya bisa selesai sesudahnya tanpa bukti MFA. Kode pemulihan pemilik juga bisa tertimpa. | Low | Pendaftaran tanpa bukti MFA hanya sah selama belum ada faktor. Sesi dan faktor lain dicek lagi setelah penyimpanan. |
| B15 | Ganti email yang berpacu dengan reset password tetap tersimpan. | Low | `change_email` juga bersyarat pada hash password. |
| B16 | Refresh token berlaku lintas aplikasi. Dengan database bersama, sesi dari aplikasi tanpa MFA bisa ditukar di aplikasi yang mewajibkannya. | High | Audience ikut di-hash bersama token, sehingga aplikasi lain tidak mengenalinya. Skema database tetap (R14). |
| B17 | Menghapus faktor MFA tidak mencabut sesi, sehingga pencuri yang masuk dengan faktor itu tetap bisa refresh. | Low | `remove_mfa_factor` mencabut semua sesi dan mengembalikan sesi baru untuk perangkat ini. |
| B18 | Klien yang terputus saat mendaftarkan faktor pertama meninggalkan MFA aktif tanpa kode pemulihan, dan sesi lama tetap hidup. | Low | Rangkaian penyimpanannya berjalan di task terpisah sampai selesai. Sisanya di R15. |
| B19 | Kode saat menyelesaikan pendaftaran TOTP bisa ditebak tanpa batas, dan token pendaftarannya bisa dipakai dari sesi lain. Pencuri token bisa memasang faktornya sendiri tanpa password. | Medium | Tebakan dihitung bersama konfirmasi MFA (10 per 15 menit). Token TOTP dan passkey terikat ke sesi yang memulainya. Sisanya di R10. |
| B20 | Sesi hanya dicek di awal konfirmasi. Jika dicabut saat Argon2 mengantre, perintahnya tetap jalan, dan `change_password` serta `remove_mfa_factor` bahkan memberi sesi baru. | Medium | Sesi dicek lagi setelah password dan MFA, dan sekali lagi setelah hash password baru selesai. Sisanya di R20. |
| B21 | Mengganti kode pemulihan tidak mencabut sesi, sehingga pencuri yang masuk dengan kode bocor tetap di dalam. | Medium | Semua sesi dicabut setelah kode baru tersimpan. Perangkat ini mendapat sesi baru. |
| B22 | `verify_token_strict` tidak memeriksa bahwa sesi itu milik user di token, dan email di token bisa sudah lama. | Low | Pemilik sesi menjadi parameter wajib `is_family_active`, dan email dibandingkan dengan database. |
| B23 | Faktor MFA pertama hanya butuh password. Pencuri password bisa memasang TOTP miliknya, sehingga pemilik tetap terkunci setelah reset password. Syarat "admin wajib MFA" juga terpenuhi oleh faktor pencuri. | High | Faktor pertama butuh token dari email user, yang terikat ke sesi pemintanya. README meminta MFA admin didaftarkan sebelum hak adminnya diberikan. |
| B24 | Ganti email hanya butuh password bagi user tanpa MFA. Pencuri password bisa memindahkan akun ke alamatnya, sekaligus melewati perbaikan B23. | High | Butuh token yang sama dari alamat lama. Pengecualian: email yang belum terverifikasi. Pengecualian ini aman hanya selama `require_verified_email = true` (default). Bila dimatikan, pencuri password bisa memindahkan akun itu ke alamatnya, memasang MFA, dan mengunci pemiliknya. |
| B25 | Token reset dari email lama tetap berhasil bila ganti email commit saat Argon2 berjalan (20 dari 20 percobaan). Pemegang email lama menetapkan password akun. | Low | `UserRepository::reset_password` juga bersyarat pada email, di statement yang sama. |
| B26 | Pendaftaran faktor yang berpacu dengan `reset_mfa` admin menyisakan faktor pencuri, atau satu sesi yang hidup. | Low | `reset_mfa` menghapus faktor dan mencabut sesi, lalu mengulang keduanya. Pendaftaran memastikan sesi dan faktornya masih ada. |
| B27 | Login dengan faktor atau kode pemulihan yang dicabut saat login berjalan tetap mendapat sesi. | Low | Faktor yang dipakai dicek lagi setelah sesi disimpan. Berlaku juga untuk sesi baru dari ganti password, ganti kode pemulihan, dan hapus faktor. |
| B28 | Faktor MFA pertama yang tersimpan saat konfirmasi berjalan tidak terlihat oleh `regenerate_recovery_codes` dan `remove_mfa_factor`. Pemegang password dan sesi bisa mengganti kode pemulihan pemilik tanpa bukti MFA. | Low–Medium | Ditolak sebelum ada yang ditulis, bila user punya faktor yang belum dibuktikan. |
| B29 | Token bukti email bisa dipakai berkali-kali selama 30 menit untuk aksi apa pun. Satu tautan yang bocor cukup untuk memindahkan email sekaligus memasang MFA, bila password dan sesinya juga dikuasai. | Low–Medium | Sekali pakai. Aksi berikutnya butuh email baru, paling banyak 3 per 30 menit. |
| B30 | Kode pemulihan baru disimpan sebelum sesi dicabut. Bila pencabutan gagal, kode lama mati, kode baru hilang, dan sesi pencuri tetap hidup. | Low | Sesi dicabut sebelum dan sesudah kode disimpan. Bila pencabutan pertama gagal, kode lama tetap utuh. Sisanya di R15. |
| B31 | Kontrak storage tidak menguji penautan SSO ke akun nonaktif, sesi yang disimpan ke family milik user lain, dan token yang disimpan dua kali. Iris belum menolak dua yang pertama. | Low | Ketiganya diuji di `argus::auth::testing`, dan Iris menolaknya. Family yang belum pernah disimpan tidak perlu ditandai saat dicabut, karena Argus tidak pernah melakukannya. |
| B32 | Setiap login atau konfirmasi MFA yang berhasil mengosongkan hitungan TOTP. Penebak yang tahu password mendapat 100 kode sehari: peluang tembusnya sekitar 10% setahun, dan sekitar 65% untuk user yang konfirmasi 10 kali sehari. Penebak yang pelan tidak pernah memicu `mfa_throttled`, dan pemilik tidak diberi tahu. | High | Hitungan dipisah untuk login, perangkat, dan sesi. Total 100 kegagalan setahun di login tidak dihapus oleh keberhasilan pemilik, sehingga peluangnya sekitar 0,03% setahun. Event `mfa_guessing` setiap 10 kegagalan, dan `on_alert` memberi tahu user bila password benar tetapi MFA gagal dari perangkat tak dikenal. |
| B33 | Private key JWT juga menandatangani tautan reset. Bila bocor, penyerang bisa memasang password permanen di akun tanpa password. | Medium | Token email, konfirmasi SSO, dan penanda perangkat memakai `internal_key` terpisah (HS256). Sisanya di R8. |
| B34 | Syarat MFA untuk withdraw lewat Google bisa dilewati. Orang di laptop dengan sesi Google terbuka biasanya juga bisa membuka Gmail korban: ia mengambil bukti email, mendaftarkan TOTP miliknya, lalu withdraw. Untuk aplikasi dengan `sso_only = false` ia bahkan cukup mereset password. | Medium | `security_hold` bernilai `true` selama 24 jam sejak faktor MFA pertama, atau sejak reset password, ganti email, dan penautan SSO pada akun tanpa MFA. Email pemberitahuan memuat tautan pembatalan (`cancel_first_mfa`). Aplikasi harus memeriksanya sebelum withdraw. Sisanya di R27. |

### 3.3 Password dan beban server

| ID | Masalah | Tingkat | Perbaikan |
| --- | --- | --- | --- |
| C1 | Password kosong dan lemah diterima. Panjang dihitung dalam byte. | Medium | Minimal 15 karakter, bisa diatur 8–64. Pola lemah dan ±10.000 password umum ditolak. Cek kebocoran tersedia lewat `HibpChecker`. |
| C2 | Batas Argon2 ditembus dengan memutus koneksi: memori naik dari 83 MiB ke 1.453 MiB. | High | Izin dipegang sampai hash selesai. Antrean dibatasi 10 detik, lalu 503. |
| C3 | Tidak ada pembatasan percobaan login. | Medium | Per akun: jeda bertahap setelah setiap 10 kegagalan (C28). Per IP lewat `throttle_client`, dengan ban bertingkat untuk yang terus mencoba. |
| C4 | Tidak ada reset password, padahal login SSO pertama menghapus password. | — | Token reset 30 menit, sekali pakai, dan mencabut semua sesi. |
| C5 | User tidak bisa mengganti password atau email. | — | Password saat ini wajib dibuktikan ulang. Email baru harus dikonfirmasi. |
| C6 | Hash dengan parameter lama tidak pernah diperbarui. | Low | Diperbarui otomatis saat login sukses. |
| C7 | Password adalah satu-satunya faktor. | — | TOTP dan passkey opsional, dengan kode pemulihan (R1). |
| C8 | Login dan konfirmasi ulang memakai hitungan yang sama. 10 tebakan login dari luar memblokir withdraw milik user yang sedang login, dan 100 tebakan memblokirnya sampai setahun. | Medium | Hitungan konfirmasi terpisah per user, untuk password maupun TOTP. Hanya pemegang sesi yang bisa menghabiskannya. |
| C9 | Kunci TOTP tidak terbuka oleh reset password, dan bisa bertahan setahun. | Low | Reset password membukanya, paling banyak 3 kali setahun (R4). |
| C10 | Pembaruan hash saat login bisa menurunkan parameter Argon2 yang sengaja dibuat lebih kuat, misalnya pada akun impor. Sebaliknya, hash bermemori kecil dengan banyak iterasi dianggap cukup kuat. | Low | Hash diperbarui jika memorinya di bawah 7 MiB, biaya totalnya di bawah bawaan, atau algoritmanya lama. Memori dan biaya total tidak pernah turun saat login. Password baru tetap memakai parameter bawaan. |
| C11 | Batas 10 faktor MFA bisa terlewati jika baris kode pemulihan tidak ada, atau jika beberapa pendaftaran dimulai bersamaan. | Low | Kode pemulihan tidak ikut dihitung, dan batas dicek lagi saat pendaftaran selesai. |
| C12 | Setiap login dengan email acak meninggalkan satu baris hitungan berumur setahun, sehingga tabel rate limit bisa membengkak. | Low | Login hanya meninggalkan baris berumur sehari. Baris berumur 7 hari dibuat hanya untuk akun yang sudah ditahan. |
| C13 | Batas email dilewati dengan `korban+1@`, `korban+2@`, dan seterusnya, karena setiap akun baru selalu dikirimi token. | Low | Batas dihitung per kotak masuk tanpa `+tag` (dan tanpa titik untuk Gmail), termasuk untuk akun baru. |
| C14 | IPv6 dalam kurung siku tanpa port, seperti `[2001:db8::1]`, tidak dikenali sebagai IP, sehingga batas per /64 terlewati. | Low | Kurung siku dilepas sebelum IP dibaca. |
| C15 | Ban IP dihindari dengan memutus koneksi tepat di request ke-300, karena syaratnya sama persis dengan angka itu. | Low | Syaratnya mencapai atau melewati batas. Ban dijatuhkan lebih dulu secara atomik, dan pencatatan pelanggarannya tidak bisa diputus klien. |
| C16 | `x1<korban@corp.id>` diterima sebagai email. Pustaka email mengirimnya ke `korban@corp.id`, sehingga batas per kotak masuk terlewati. | Low | Daftar karakter yang diizinkan. Tanda kurung, kutip, koma, `%`, `!`, dan titik di ujung atau ganda ditolak. |
| C17 | `HibpChecker` menganggap password aman saat layanannya membalas redirect, HTML, atau isi kosong. | Low | Hanya status 200 dengan daftar hash yang valid diterima; selain itu 503. Alamat mirror wajib HTTPS, kecuali loopback. |
| C18 | Contoh `client_ip` di README tidak mengenali proxy pada listener `[::]`. Semua user dihitung sebagai IP proxy, sehingga satu penyerang membuat semuanya ter-ban. | Medium | Alamat disamakan dengan `to_canonical()` sebelum dibandingkan. |
| C19 | Parameter Argon2 di hash tersimpan tidak dibatasi. Satu baris dengan iterasi raksasa menahan izin Argon2 selamanya. | Low | Maksimal 256 MiB, 16 lane, dan memori × iterasi 2 GiB. Di atas itu dianggap hash rusak. |
| C20 | `RateLimits` tidak divalidasi. Jendela nol membuat batas tidak pernah tercapai. | Low | Nilai nol, jendela di bawah 1 detik, urutan jendela yang salah, dan lama ban nol ditolak saat startup. |
| C21 | Limiter di memori memindai semua key di setiap request saat penuh. | Low | Sepersepuluh isinya dibuang sekaligus. Dokumentasinya menegaskan hanya untuk pengembangan dan tes, karena banjir key tetap bisa mengusir hitungan. |
| C22 | Respons `HibpChecker` tidak dibatasi ukurannya, dan baris ganda berjumlah 0 bisa menutupi password yang bocor. | Low | Maksimal 1 MiB, dan jumlah terbesar yang dipakai. |
| C23 | Password baru boleh sama dengan yang lama, sehingga reset setelah kebocoran tidak mengubah apa pun. | Low | Ditolak dengan 400 di ganti dan reset password. Pengecekan di reset dibatasi supaya tidak menjadi alat menebak password. |
| C24 | Registrasi dan login berbagi antrean Argon2, sehingga banjir pendaftaran membuat login ikut 503. | Low | Registrasi memakai paling banyak setengah izin (`max_concurrent_password_ops`, minimal 2 supaya berlaku). |
| C25 | Reset password berbagi jatah email dengan registrasi dan kirim ulang verifikasi. Penyerang mengunci login password sampai setahun, lalu menghabiskan jatahnya setiap hari, sehingga pemilik tidak pernah mendapat email reset. | High | Jatah terpisah, 3 per 30 menit per akun. Jendelanya tidak boleh melebihi masa berlaku token, jadi selama jatah habis selalu ada email yang masih berlaku. `korban+1@` tidak ikut memakai jatah korban. |
| C26 | Password boleh sama dengan email akunnya. | Low | Password yang memuat email, bagian sebelum `@`, atau nama lengkap ditolak (minimal 4 huruf). |
| C27 | Orang luar bisa memblokir verifikasi email siapa pun. Permintaan untuk `korban+N@` menghabiskan jatah korban tanpa satu email pun terkirim: 149 request per hari membuat 432 percobaan korban menghasilkan 0 email. C25 belum mencakup akun yang belum terverifikasi. | Medium | Alamat tanpa tag punya jatah sendiri, 2 per masa berlaku token (kini default 1 jam). Hanya email yang dikirim yang dihitung. Sisanya di R19. |
| C28 | Orang luar bisa mengunci login password seseorang sampai setahun, cukup dengan 2,5 jam tebakan. Satu IP bisa menahan sekitar 10 akun terus-menerus tanpa kena ban. | High | Kunci diganti dengan jeda 15 menit, 1 jam, lalu 4 jam. Perangkat yang pernah login punya jatah sendiri (`device_token`), sehingga tidak tertahan. Reset password membuka jeda dan memberi penanda perangkat. Sisanya di R4. |
| C29 | Batas IPv6 dihitung per /64, sedangkan satu /48 berisi 65.536 blok. Sekitar 1.000 identitas cukup untuk menghabiskan kapasitas Argon2 mesin uji. | Medium | Ditambah batas 300 per /56 dan 1.000 per /48 dalam 15 menit, serta batas global 3.000 login per menit per proses. Seperempat izin Argon2 hanya untuk perangkat yang dikenal, konfirmasi, dan tautan email. |
| C30 | Konfirmasi withdraw yang berhasil mengosongkan hitungan login, sehingga penebak dari luar mendapat jatah baru setiap kali pemilik beraktivitas. | Low | Hanya login dari perangkat tak dikenal, verifikasi email, atau reset yang mengosongkannya. |
| C31 | Tanpa `HibpChecker`, `bismillah123456`, `Jakarta20262026`, dan `passwordadmin123` diterima. | Low | Password yang seluruhnya tersusun dari kata umum (Inggris dan Indonesia), angka, dan simbol ditolak, termasuk bentuk `p4ssw0rd`. Sisanya di R21. |
| C32 | User yang sudah login bisa melumpuhkan semua operasi password. Konfirmasi yang berhasil mengosongkan hitungannya sendiri, dan login dari perangkat yang dikenal tidak dibatasi. Keduanya memakai kapasitas yang dicadangkan. Dengan 10 akun penyerang, login dan withdraw korban butuh sekitar 1,9 detik. | Medium | Hanya satu operasi Argon2 berjalan per user, juga bila kliennya memutus koneksi. Konfirmasi yang berhasil ikut dihitung, 30 per 15 menit. Contoh README memakai `throttle_client` di semua endpoint konfirmasi. Dengan 150 akun penyerang, korban menunggu paling lama 0,13 detik. |
| C33 | Satu tautan verifikasi, atau tautan reset untuk akun tanpa password, bisa dikirim berkali-kali secara paralel dan menjalankan Argon2 setiap kalinya. | Low | Dihitung per user, 10 per 15 menit. |

### 3.4 Kebocoran informasi

| ID | Masalah | Tingkat | Perbaikan |
| --- | --- | --- | --- |
| D1 | Email terdaftar bisa ditebak dari waktu login (±15 ms dibanding ±85 ns) dan dari kode 403 untuk akun nonaktif. | Medium | Email tak dikenal tetap melewati verifikasi palsu. Status akun hanya terlihat setelah password benar. |
| D2 | Email terdaftar bisa ditebak lewat registrasi, atau dengan mendaftar lalu login. | Medium | Registrasi tidak pernah error untuk email yang sudah ada. Login akun belum terverifikasi dijawab 401. |
| D3 | Saat antrean Argon2 penuh, email terdaftar dijawab 503 dan yang lain 401. | Low | Keduanya 503. |
| D4 | Waktu kirim ulang verifikasi berbeda (±0,9 ms dibanding ±0,1 ms). | Low | Token ditandatangani di semua jalur. |
| D5 | Email akun yang sudah dihapus menghasilkan 501 dan tidak bisa didaftarkan lagi. | Low | Email hanya unik di antara akun yang belum dihapus. Identitas SSO dilepas saat akun dihapus. |
| D6 | Log debug memuat hash password dan rahasia sesi SSO. | Medium | Nilai sensitif disamarkan di Argus dan Iris. |
| D7 | Email korban bisa dibanjiri lewat endpoint verifikasi. | Low | Email verifikasi maksimal 2 per jam ke alamat tanpa tag, dan 5 per hari untuk semua aliasnya bersama-sama (C13, C27). |
| D8 | Key limiter dan penanda di log adalah SHA-256 biasa dari email dan IP, sehingga pemegang datanya bisa mencocokkan daftar email. | Low | `RateLimits::with_key` memakai HMAC. Opsional di kode, wajib di tutorial README. |
| D9 | Akun dengan hash impor yang berat dijawab lebih lambat (105 ms) daripada email tak terdaftar (16 ms). | Low | `with_failed_login_time` memberi waktu minimum untuk semua login yang dijawab 401 atau 429. Mati secara bawaan, karena hanya perlu bila mengimpor hash. |
| D10 | Login sukses mengosongkan hitungan, sehingga penebak melihat 401 kembali setelah 429 dan tahu bahwa akunnya ada dan pemiliknya baru masuk. | Low | Jawabannya diambil dari hitungan kegagalan yang tidak pernah dikosongkan. Hitungan yang mengunci tetap terpisah, dan Argon2 berjalan juga saat terkunci supaya waktunya sama. |

### 3.5 JWT, dependency, dan operasional

| ID | Masalah | Tingkat | Perbaikan |
| --- | --- | --- | --- |
| E1 | Audience kosong, TTL 10 tahun, RSA 1024 bit, dan pasangan key yang salah diterima. | — | Semuanya ditolak saat startup. Batas masa berlaku: access token 1 jam, refresh token 7 hari (default 24 jam), sesi 30 hari (default 24 jam), dan token verifikasi email 1 jam (juga default-nya). |
| E2 | Token satu jenis berpotensi diterima sebagai jenis lain. | Low | Audience dan `typ` berbeda per jenis token. Audience aplikasi tidak boleh memuat `#`. |
| E3 | Satu key RSA statis: mengganti key mematikan semua token. | Low | `kid` otomatis dan `previous_keys` untuk masa transisi. Mendukung ES256, EdDSA, PS256, dan RS256. |
| E4 | `cargo audit` Argus melaporkan 11 advisory, dan `jsonwebtoken` terdampak CVE-2026-25537 serta GHSA-698m-q5wh-jf73. | Medium | Dependency diperbarui, dengan `jsonwebtoken` di 12.0. Sisanya ada di R9. |
| E5 | Koneksi Postgres bisa berjalan tanpa verifikasi TLS. | Medium | Default `verify-full` untuk host jaringan. |
| E6 | CI belum ada, lalu action-nya belum dikunci ke SHA. | Low | Khusus Argus; Iris belum punya workflow. Tes dan audit di CI, action dikunci ke SHA, izin hanya `contents: read`. |
| E7 | Private key berisiko masuk ke repo. | Low | `*.pem`, `*.key`, dan `.env*` diabaikan git. Key tes dibuat saat tes berjalan. |
| E8 | Kejadian keamanan tidak dicatat. | — | Log di target `argus::security`, tanpa email atau token. |
| E9 | `chrono` (RUSTSEC-2026-0543) dan `chrono-tz` (RUSTSEC-2026-0555) tidak lagi dirawat. | — | Argus dan Iris pindah ke `jiff`, pengganti yang disarankan pengelola `chrono`. `chrono-tz` hilang sepenuhnya, sedangkan `chrono` masih terbawa `openidconnect` (R9). |
| E10 | Log `sso_login_succeeded` ditulis sebelum MFA selesai. | Low | Ditulis hanya jika sesi terbit. Selama menunggu MFA tercatat `sso_identity_verified`, lalu `login_succeeded` setelah selesai. |
| E11 | `kid` dihitung dari teks PEM. Key yang sama dalam format PEM lain mendapat `kid` berbeda, sehingga token lama ditolak setelah rotasi. | Low | `kid` memakai JWK thumbprint (RFC 7638), yang dihitung dari key-nya. |
| E12 | User handle passkey adalah hash biasa dari audience dan id user, sehingga id bisa ditebak dari handle. | Low | Memakai HMAC dengan key turunan `MFA_KEY`. Nilainya sengaja tetap sama untuk satu user, supaya perangkat mengenali akunnya. |
| E13 | Konfigurasi longgar: audience dan issuer boleh memuat baris baru atau spasi di ujung, masa berlaku di bawah 1 detik, domain kosong di `allowed_domains`, serta client id dan secret kosong. | Low | Semuanya ditolak saat startup. `min_length` di bawah 15 dicatat sebagai peringatan. |
| E14 | `login_throttled` dan `mfa_throttled` ditulis di setiap percobaan, sehingga penyerang bisa membanjiri log. | Low | Ditulis sekali per akun setiap jeda atau jendela 15 menit. |
| E15 | `MFA_KEY` tidak bisa dirotasi tanpa mematikan semua TOTP. | Low | `with_previous_key`. Secret dienkripsi ulang saat dipakai. Urutannya ada di README, Langkah 1. |
| E16 | Key RSA yang sama tidak bisa dipindah dari RS256 ke PS256 lewat `previous_keys`, karena `kid`-nya sama. | Low | Key dicari dari `kid` dan algoritma. Algoritmanya tetap harus terdaftar. |
| E17 | Contoh `unban` di README hanya memeriksa token admin. Dengan token curian, penyerang bisa terus membuka ban IP-nya. | Low–Medium | Contohnya memakai `confirm_admin`, seperti perintah admin lain. |
| E18 | Contoh README tidak mengirim pemberitahuan yang diwajibkannya sendiri. Rotasi `RATE_LIMIT_KEY`, kirim ulang verifikasi, dan endpoint SSO tidak dijelaskan. Audit di CI hanya berjalan saat ada push. | Low | Semuanya dilengkapi, dan audit berjalan setiap hari. Klaim bahwa passkey dan kode pemulihan bertahan setelah rotasi `MFA_KEY` kini diuji. |
| E19 | Contoh konfigurasi di README tidak bisa dikompilasi (koma sebelum `.with_key`). | Low | Diperbaiki, dan blok itu kini ikut dikompilasi saat tutorial diperiksa. |
| E20 | Makro `log_*_with_ids!` panic bila id lebih pendek dari 8 byte atau terpotong di tengah huruf non-ASCII. Bila id berasal dari header klien, satu request bisa menggagalkan prosesnya. | Low | Id pendek ditulis utuh, dan pemotongannya per karakter. Cara memanggilnya tidak berubah. |
| E21 | Tanpa `HibpChecker`, `081234567890123`, `17081945-17081945`, dan `liverpool1234567` diterima tanpa peringatan. | Low | Peringatan saat startup. Password-nya sendiri tetap diterima: daftar kata tidak akan pernah lengkap (R7). |

---

## 4. Keputusan dan Risiko yang Masih Terbuka

| ID | Risiko | Tingkat | Keputusan |
| --- | --- | --- | --- |
| R1 | MFA tersedia, tetapi tidak diwajibkan | Sedang | Opsional untuk user, wajib untuk admin |
| R2 | Access token tetap berlaku setelah sesi dicabut | Rendah | Selalu konfirmasi password untuk perintah sensitif, ganti password, dan ganti email |
| R3 | User yang dinonaktifkan di Google tetap punya sesi Argus | Sedang | `offboard_user` saat orangnya keluar |
| R4 | Penyerang bisa menunda login password di perangkat baru | Rendah | Jeda bertahap dan jatah per perangkat |
| R5 | MFA dan login ulang di Google tidak bisa dipaksakan | Sedang | Atur di Workspace, dan MFA Argus wajib untuk konfirmasi |
| R6 | Data buatan pendaftar palsu tidak dibersihkan otomatis | Sedang | Tanggung jawab aplikasi |
| R7 | Cek password bocor harus diaktifkan sendiri | Sedang | Wajibkan di aplikasi |
| R8 | Key yang bocor | Sedang | Diterima, key dipisah dan prosedurnya tersedia |
| R9 | Advisory dependency yang belum bisa ditutup | Rendah | Diterima, pantau |
| R10 | Token bisa dipakai siapa pun yang memegangnya | Rendah | Diterima |
| R11 | Refresh ganda secara paralel membuat user logout | Rendah | Diterima |
| R12 | Belum ada pepper dan `zeroize` | Rendah | Diterima, dikerjakan bila diperlukan |
| R13 | Akun yang dihapus bisa didaftarkan lagi | Rendah | Diterima |
| R14 | Aplikasi di database yang sama berbagi akun dan MFA | Sedang | Diterima, dengan konfigurasi MFA yang sama |
| R15 | Proses yang mati di tengah pendaftaran MFA | Rendah | Diterima |
| R16 | Banyak user di balik satu IP bisa terkena batas dan ban | Rendah | Diterima, batas disesuaikan aplikasi |
| R17 | Sesi tidak bisa dilihat atau dicabut satu per satu | Rendah | Diterima, dikerjakan bila diperlukan |
| R18 | User tanpa MFA yang kehilangan emailnya tidak bisa mengganti email sendiri | Rendah | Diterima, dibantu admin |
| R19 | Alamat bertanda `+tag` dan Gmail bertitik masih bisa diblokir verifikasinya | Rendah | Diterima |
| R20 | Sesi baru bisa terbit tepat setelah semua sesi dicabut | Rendah | Dicatat, tidak diperbaiki |
| R21 | Password yang memuat sebagian nama, email, atau kata umum diterima | Rendah | Dicatat, tidak diperbaiki |
| R22 | Hash impor yang berat bisa menghabiskan memori | Rendah | Dicatat, tidak diperbaiki |
| R23 | Penanda perangkat bisa dikumpulkan | Rendah | Dicatat, tidak diperbaiki |
| R24 | Banyak pelanggan IPv6 bisa berbagi satu /48 | Rendah | Dicatat, batas disesuaikan aplikasi |
| R25 | Batas global login bisa dihabiskan penyerang | Rendah | Dicatat, tidak diperbaiki |
| R26 | Akun yang dihapus otomatis tetap menyimpan emailnya | Rendah | Dicatat, masa simpan ditentukan perusahaan |
| R27 | Pemegang kotak masuk tetap bisa withdraw setelah masa tahan | Sedang | Dicatat, dikurangi dengan pemberitahuan dan tautan pembatalan |

### R1. MFA tersedia, tetapi tidak diwajibkan

- **Keputusan (26 Desember 2026):** TOTP dan passkey disediakan, bukan kewajiban. Reset password lewat email tidak boleh mematikan MFA. Untuk admin, tutorial README mewajibkannya sejak awal, sesuai saran review v0.5.
- **Cara kerja:**
  - Setelah user mendaftarkan satu faktor, semua jalur login memintanya: password, SSO, dan login setelah reset. Ganti password, yang juga memberi sesi baru, ikut memintanya (B10).
  - User mendapat 10 kode pemulihan sekali pakai untuk perangkat yang hilang.
  - Faktor pertama butuh password dan token dari email user (B23). Menambah atau menghapus faktor sesudahnya butuh password dan faktor yang sudah ada.
  - User yang login password-nya sempat ditahan karena ditebak diarahkan mendaftarkan MFA lewat `recommend_mfa` di hasil reset password.
  - Hanya akun dengan email terverifikasi yang bisa mendaftar, supaya pendaftar palsu tidak bisa mengunci pemilik email.
  - Secret TOTP dienkripsi di database, dan setiap kode hanya berlaku sekali.
- **Sisa implikasi:**
  - User tanpa MFA tetap bisa diambil alih dengan password yang bocor. ASVS L2 dan AAL2 hanya bisa dikejar untuk user yang MFA-nya diwajibkan aplikasi.
  - Orang yang menguasai password **dan** email tetap bisa memasang faktor pertamanya sendiri.
  - TOTP tidak menahan phishing: user bisa mengetikkan kodenya di situs palsu. Passkey menahannya.
  - User yang kehilangan perangkat dan kode pemulihan hanya bisa dibantu admin lewat `reset_mfa`. Admin yang tertipu menjadi celahnya.
  - Jika `MFA_KEY` bocor bersama isi database, secret TOTP terbaca. Jika hilang, semua TOTP harus didaftarkan ulang.
- **Mitigasi:** ajak user memakai passkey. Pemeriksaan admin ada di aplikasi, lewat `mfa_status` (README, Langkah 8: Endpoint admin). Pastikan identitas orangnya lewat tatap muka atau video call sebelum `reset_mfa`.

### R2. Access token tetap berlaku setelah sesi dicabut

- **Keputusan (26 Desember 2026):** perintah sensitif seperti withdraw selalu meminta password lagi, lewat `confirm_action`. Bila user memakai MFA, faktor keduanya juga diminta. `change_password`, `request_email_change`, dan pengelolaan MFA meminta bukti yang sama.
- **Cara kerja:** `confirm_action` memeriksa sesi dan user langsung ke database, lalu password, lalu MFA. Bukti MFA terikat ke satu sesi dan hanya berlaku untuk satu perintah. Jika database bermasalah, perintah ditolak.
- **Sisa implikasi:**
  - Endpoint yang memakai `verify_token` masih menerima token lama, paling lama 1 jam ditambah toleransi 30 detik.
  - Akun SSO tanpa password melakukan konfirmasi di IdP. Dengan Google, ia harus punya MFA Argus (R5).
  - Untuk user tanpa MFA, pencuri yang memegang password tetap lolos konfirmasi.
- **Mitigasi:** pakai `access_token_ttl` 5–15 menit. Panggil `confirm_action` di request yang sama dengan perintahnya. Untuk perintah berisiko yang tidak butuh konfirmasi, seperti deposit, pakai `verify_token_strict`.

### R3. User yang dinonaktifkan di Google tetap punya sesi Argus

- **Keputusan (26 Desember 2026):** disediakan satu fungsi, `offboard_user`, untuk mematikan semua akses orang yang keluar.
- **Cara kerja:** akun dinonaktifkan, password dihapus, semua sesi dicabut, dan semua faktor MFA dihapus. Token reset dan challenge MFA yang beredar ikut mati. Fungsi ini aman diulang.
- **Yang sengaja disimpan:** baris user, audit, dan identitas SSO. Identitas itulah yang membuat akun Google-nya tetap ditolak. Jika dihapus, `auto_provision` bisa membuatkannya akun baru.
- **Sisa implikasi:**
  - Argus hanya menghubungi Google saat login, jadi mematikan akun di Google saja tidak cukup. Tanpa offboarding, sesinya hidup sampai `session_max_lifetime` habis.
  - API key, webhook, dan keanggotaan tim tidak dikenal Argus.
  - Ganti email melepas identitas SSO (A8). Orang yang mengganti emailnya sebelum di-offboard bisa mendapat akun baru lewat `auto_provision`, selama akun Google-nya masih aktif.
- **Mitigasi:** matikan akun Google-nya lebih dulu, lalu masukkan `offboard_user` ke prosedur HR, dan hapus data aplikasi di endpoint yang sama. Untuk aplikasi internal, pertahankan `session_max_lifetime` di default 24 jam.

### R4. Penyerang bisa menunda login password di perangkat baru

- **Keputusan (27 Desember 2026):** kunci setahun yang semula diterima diganti dengan jeda bertahap dan jatah per perangkat (C28). Penerimaan risiko yang lama tidak berlaku lagi, karena tidak pantas untuk aplikasi yang punya withdraw.
- **Cara kerja:**

  | Hitungan | Siapa yang bisa menghabiskannya | Yang tertahan | Pembuka |
  | --- | --- | --- | --- |
  | Login dari perangkat tak dikenal | Siapa pun yang tahu emailnya | Login password dari perangkat tak dikenal | Jedanya lewat (15 menit, 1 jam, lalu 4 jam), atau reset password |
  | Login per perangkat | Pemegang perangkat itu | Perangkat itu saja | Jedanya lewat, atau login tanpa penanda perangkat |
  | TOTP saat login | Yang tahu password-nya | TOTP dari perangkat yang belum pernah menyelesaikan MFA | Passkey, kode pemulihan, atau reset password |
  | Konfirmasi password | Pemegang sesi yang masih hidup | Withdraw, ganti password dan email, kelola MFA | Reset password, atau login ulang yang berhasil |

- **Sisa implikasi:**
  - User di perangkat baru masih bisa tertahan paling lama 4 jam per jeda, berulang selama serangannya berlangsung. Reset password membukanya, dan memberi penanda perangkat sehingga ia tidak tertahan lagi. Akun SSO tidak terdampak.
  - Penebak yang tidak berhenti mendapat sekitar 60 tebakan sehari per akun, atau sekitar 22.000 setahun. Ini di atas batas 100 kegagalan berturut-turut di NIST SP 800-63B-4. Diterima karena batas keras itulah yang dipakai untuk mengunci pemiliknya, password minimal 15 karakter, dan password umum ditolak.
  - Setelah pemilik login atau reset, password salah tetap dijawab 429 sampai jedanya lewat (D10). Password yang benar diterima.
- **Mitigasi:**
  - Simpan `device_token` setahun dan kirim di setiap login (README, Langkah 4).
  - CAPTCHA tidak disediakan Argus. Pasang di aplikasi bila serangannya nyata.
  - `throttle_client` membatasi satu IP ke 100 percobaan per 15 menit, dan mem-ban pada percobaan ke-300: 1 hari, 7 hari, lalu permanen. Ban tidak langsung permanen karena satu IP bisa dipakai banyak orang, dan IP rumahan berganti pemilik.
  - Reset password membuka kunci TOTP paling banyak 3 kali setahun, supaya penguasa email tidak bisa mereset berulang kali untuk menebak TOTP.
  - Pasang alert untuk `login_throttled` dan `client_banned`.
- **Konsekuensi C25:** kotak masuk korban bisa menerima sampai 144 email reset per hari. Turunkan dengan `email_recovery.max`.

### R5. MFA dan login ulang di Google tidak bisa dipaksakan

- **Alasan:** secara bawaan Google tidak mengirim klaim `amr`, `acr`, atau `auth_time`. Google juga menyatakan tidak mendukung permintaan login ulang: `prompt=login` tidak ada, dan `max_age` tidak didokumentasikan. `auth_time` tersedia hanya bila "Session age claims" diaktifkan di Google Auth Platform dan aplikasinya sudah diverifikasi Google.
- **Implikasi:** Argus tidak bisa membedakan login Google dengan atau tanpa MFA. Siapa pun yang memegang perangkat dengan sesi Google terbuka bisa menyelesaikan konfirmasi di Google dengan satu klik.
- **Cara kerja:** konfirmasi lewat Google tanpa `auth_time` yang baru hanya diterima `confirm_action` bersama faktor MFA Argus. Tanpa itu dijawab 403. `required_amr` untuk Google ditolak saat startup.
- **Mitigasi:** wajibkan 2-Step Verification di admin Workspace, dan arahkan user SSO mendaftarkan MFA Argus sebelum withdraw (README, Langkah 7). Untuk IdP yang mengirim `amr`, pakai `with_required_amr`.

### R6. Data buatan pendaftar palsu tidak dibersihkan otomatis

- **Alasan:** Argus hanya mengenal akun, password, dan sesi. Profil, role, dan API key milik aplikasi.
- **Implikasi:** setelah pemilik email mengambil alih akun, nama dan data buatan pendaftar lama bisa tertinggal. API key lama bisa tetap memberi akses. `Reclaimed` hanya dilaporkan **sekali**: jika pembersihannya gagal, login berikutnya bernilai `Existing`.
- **Mitigasi:**
  - Set `require_verified_email = true`, sehingga pendaftar palsu tidak pernah bisa login dan membuat data.
  - Saat `outcome` bernilai `Reclaimed`, catat dulu di database bahwa data `user_id` itu harus dihapus, baru hapus datanya. Periksa catatan itu di setiap login SSO, dan jangan berikan sesi sebelum pembersihannya berhasil (README, Langkah 7: SSO). Kabari pemilik email.
  - Jika pencatatannya sendiri gagal, jejaknya tinggal event `sso_account_reclaimed` di log. Cocokkan event itu dengan pembersihan yang selesai.
  - Jika `require_verified_email = false`, lakukan hal yang sama setelah `verify_email` dan `reset_password`.

### R7. Cek password bocor harus diaktifkan sendiri

- **Alasan:** pengecekan menghubungi layanan luar, jadi aplikasi yang harus memilihnya. Yang dikirim hanya 5 karakter awal hash.
- **Implikasi:** tanpa `HibpChecker`, hanya daftar ±10.000 password umum dan kata umum yang dicek. Nomor telepon, tanggal, dan nama klub bola lolos (E21). Argus mencatat peringatan saat startup. Jika aktif dan layanannya mati, password baru ditolak sementara dengan 503.
- **Mitigasi:** aktifkan di semua aplikasi. Pakai `with_fail_open(true)` hanya jika registrasi harus tetap jalan saat layanan mati.

### R8. Key yang bocor

- **Koreksi (27 Desember 2026):** versi sebelumnya menulis bahwa dampaknya berakhir setelah key diganti. Itu keliru untuk akun tanpa password: dengan key JWT, penyerang bisa membuat tautan reset, dan password yang ia pasang tetap berlaku sesudahnya.
- **Private key JWT:** kini hanya menandatangani access token (B33). Pemegangnya bisa membuat access token untuk user mana pun sampai key diganti di semua instance. `verify_token_strict` dan `confirm_action` tetap menolaknya tanpa id sesi yang hidup.
- **`internal_key`:** menandatangani tautan email, konfirmasi SSO, dan penanda perangkat. Pemegangnya bisa memasang password di akun SSO tanpa password, dan itu **tetap berlaku setelah key diganti**. Untuk akun yang punya password, ia juga butuh hash password itu dari database. Akun ber-MFA masih tertahan faktor keduanya.
- **Mitigasi:**
  - Simpan kedua key di secret manager sebagai dua entri dengan hak akses terpisah, dan pakai key berbeda untuk setiap aplikasi.
  - Jika key JWT bocor, pasang yang baru dan **jangan** masukkan yang lama ke `previous_keys`. User mendapat access token baru lewat refresh.
  - Jika `internal_key` bocor, ganti, lalu cari event `password_reset` yang tidak didahului `password_reset_requested`. Kosongkan password dan cabut sesi akun-akun itu (README, Langkah 1).

### R9. Advisory dependency yang belum bisa ditutup

- **`rsa` (RUSTSEC-2023-0071):** dibawa oleh `openidconnect` versi terbaru. Celahnya menyangkut operasi private key, sedangkan di sini crate itu hanya memverifikasi tanda tangan IdP. CI mengabaikan advisory ini secara eksplisit.
- **`chrono` (RUSTSEC-2026-0543):** tidak lagi dirawat, tetapi bukan celah yang diketahui. Kode Argus dan Iris sudah tidak memakainya, dan fitur `log` serta `scheduler` bebas darinya. Fitur `auth` masih membawanya lewat `openidconnect` 4.1.0 dan `oauth2` 5.0.0. Keduanya versi terbaru, dan `chrono` di sana tidak bisa dimatikan.
- **Implikasi:** Dependabot akan tetap menandainya, dan celah baru di `chrono` mungkin tidak diperbaiki.
- **Mitigasi:** `cargo audit` di CI menangkap advisory kerentanan baru. Hapus pengecualian `rsa` begitu `openidconnect` memperbaruinya, dan perbarui `openidconnect` begitu versinya tanpa `chrono` tersedia.

### R10. Token bisa dipakai siapa pun yang memegangnya

- **Alasan:** pengikatan token ke klien (DPoP atau mTLS) harus dipasang di lapisan HTTP dan di klien. Standar RFC 9700 menyarankannya, bukan mewajibkan. Untuk koneksi ke Google, autentikasi klien hanya mendukung client secret.
- **Implikasi:** token yang dicuri lewat XSS atau log bisa dipakai dari perangkat lain.
- **Pendaftaran MFA:** pencuri yang memegang access token **dan** token pendaftaran dari sesi yang sama (misalnya lewat XSS) masih bisa menyelesaikan pendaftaran passkey dengan perangkatnya sendiri. Token pendaftaran hanya terbit setelah password dibuktikan, dan pemilik akun diberi tahu lewat email.
- **Mitigasi:** simpan refresh token di cookie `HttpOnly`, `Secure`, dan `SameSite`. Pakai TTL pendek. Refresh token curian yang dipakai ulang mencabut seluruh sesi.

### R11. Refresh ganda secara paralel membuat user logout

- **Alasan:** Argus tidak bisa membedakan klien yang mengirim dua kali dari pencuri token, jadi memilih yang aman.
- **Implikasi:** dua tab yang melakukan refresh bersamaan bisa membuat user harus login ulang.
- **Respons yang hilang:** bila koneksi putus setelah server memproses refresh, klien tidak pernah menerima token barunya. Percobaan ulang memakai token lama yang sudah terpakai, sehingga dijawab 401 dan sesinya dicabut. Tidak ada data yang bocor; user hanya harus login lagi. Masa tenggang beberapa detik akan menutupnya, tetapi memberi pencuri token jendela yang sama dan mengubah kontrak `TokenStore`.
- **Mitigasi:** klien harus menjalankan satu refresh dalam satu waktu dan membagikan hasilnya antar tab.

### R12. Belum ada pepper dan `zeroize`

- **Alasan:** pepper opsional dan hanya berguna jika disimpan terpisah dari database. `zeroize` hanya membantu saat penyerang sudah bisa membaca memori proses.
- **Implikasi:** jika database bocor, hash bisa diserang secara offline. Argon2id memperlambatnya, dan password 15 karakter mempersulitnya.
- **Mitigasi:** enkripsi database dan backup, batasi aksesnya, dan matikan core dump di produksi.

### R13. Akun yang dihapus bisa didaftarkan lagi

- **Alasan:** mengunci email selamanya merugikan pemilik sah dan membocorkan bahwa akun itu pernah ada.
- **Implikasi:** menghapus akun tidak memblokir orangnya. Akun barunya punya id baru dan tidak mewarisi data lama.
- **Mitigasi:** pakai `offboard_user` atau `is_active = false` untuk memblokir seseorang, bukan menghapus akunnya.

### R14. Aplikasi di database yang sama berbagi akun dan MFA

- **Keputusan (27 Desember 2026):** diterima.
- **Alasan:** satu orang memakai satu akun di beberapa aplikasi internal. Yang dibagi adalah user, password, identitas SSO, dan faktor MFA. Sesi tidak dibagi (B16).
- **Implikasi:**
  - Keamanan akun mengikuti aplikasi yang paling longgar. Di aplikasi dengan `mfa: None`, password dan email user ber-MFA bisa diganti hanya dengan password. Login di aplikasi lain tetap meminta MFA.
  - `MFA_KEY` dan domain passkey harus sama. Dengan `MFA_KEY` berbeda, TOTP dari aplikasi lain tidak terbaca.
  - Mencabut semua sesi atau meng-offboard user berlaku untuk semua aplikasi. Ini memang diinginkan.
  - Mengganti `audience` mengakhiri semua sesi aplikasi itu.
  - Menyalakan `mfa` di aplikasi yang sudah berjalan tidak mengakhiri sesi lama milik user yang sudah punya faktor.
- **Mitigasi:** isi `mfa` di semua aplikasi, dengan `MFA_KEY`, `RATE_LIMIT_KEY`, dan domain yang sama (README, Langkah 1: Konfigurasi). Panggil `revoke_all_sessions` setelah menyalakan `mfa`. Aplikasi yang perlu terpisah penuh memakai database sendiri.

### R15. Proses yang mati di tengah pendaftaran MFA

- **Keputusan (27 Desember 2026):** diterima.
- **Alasan:** faktor, kode pemulihan, dan sesi berada di storage yang boleh terpisah, jadi tidak bisa ditulis dalam satu transaksi. Klien yang terputus sudah ditangani (B18), tetapi server yang mati atau database yang gagal di sela-selanya tidak.
- **Implikasi:** MFA bisa aktif tanpa kode pemulihan, dan sesi lama tetap hidup sampai habis masanya. Faktornya sendiri tetap bekerja.
- **Ganti kode pemulihan:** bila langkah terakhirnya gagal (B30), kode lama sudah mati dan kode baru tidak sampai ke user. Ia login dengan faktornya, lalu mengulang.
- **Mitigasi:** tampilkan peringatan bila `mfa_status` melaporkan `recovery_codes_left` 0, lalu arahkan ke `regenerate_recovery_codes`. Matikan server secara bertahap (graceful shutdown).

### R16. Banyak user di balik satu IP bisa terkena batas dan ban

- **Keputusan (27 Desember 2026):** diterima.
- **Alasan:** `throttle_client` menghitung semua panggilan, termasuk yang berhasil. Jika login sukses mengosongkan hitungan, penyerang cukup menyelipkan akunnya sendiri di antara tebakan ke banyak akun.
- **Implikasi:** kantor atau jaringan seluler di balik satu IP bisa mendapat 429 setelah 100 panggilan per 15 menit, dan ban satu hari pada panggilan ke-300. Penyerang di jaringan yang sama bisa memicunya dengan sengaja.
- **Mitigasi:** naikkan `client.max` dan `ClientBan::after` sesuai jumlah user per IP, atau isi `client_ban: None`. Batas per akun tetap bekerja. Buka ban dengan `unban_client`.

### R17. Sesi tidak bisa dilihat atau dicabut satu per satu

- **Keputusan (27 Desember 2026):** diterima.
- **Alasan:** Argus hanya menyediakan `logout` untuk sesi sendiri dan `revoke_all_sessions` untuk semuanya. Daftar perangkat butuh data yang belum disimpan, seperti nama perangkat dan waktu terakhir dipakai.
- **Implikasi:** user yang kehilangan satu perangkat harus mengeluarkan semua perangkatnya.
- **Mitigasi:** sediakan tombol "keluarkan semua perangkat" lewat `revoke_all_sessions`.

### R18. User tanpa MFA yang kehilangan emailnya tidak bisa mengganti email sendiri

- **Keputusan (27 Desember 2026):** diterima.
- **Alasan:** ganti email butuh bukti dari alamat lama (B24). Argus tidak bisa membedakan user yang kehilangan emailnya dari pencuri password.
- **Implikasi:** user itu harus dibantu admin, atau memakai MFA sejak awal.
- **Mitigasi:** ajak user mendaftarkan MFA. Dengan MFA, ganti email tidak butuh alamat lama.

### R19. Alamat bertanda `+tag` dan Gmail bertitik masih bisa diblokir verifikasinya

- **Keputusan (27 Desember 2026):** diterima.
- **Alasan:** semua alias tiba di satu kotak masuk. Jika tiap alias punya jatah sendiri, akun palsu `korban+N@` membanjirinya. Jika berbagi, penyerang bisa menghabiskannya. Yang dipilih adalah berbagi, 5 per hari.
- **Implikasi:** user yang mendaftar sebagai `nama+app@` atau `nama.depan@gmail.com` bisa diblokir. Berbeda dari C27, setiap jatah yang terpakai kini mengirim email ke korban, jadi serangannya terlihat.
- **Mitigasi:** login lewat Google, daftar dengan alamat tanpa tag, atau naikkan `email_daily.max`.
- **Jumlah email terburuk ke satu alamat:** 48 verifikasi per hari, ditambah 144 reset untuk akun yang ada (`email_recovery`), 5 alias, dan 5 ganti email. Turunkan dengan `email_verification_max`, `email_recovery.max`, atau CAPTCHA.
- **Beberapa akun di satu kotak masuk:** angka 144 berlaku per akun terverifikasi. Penyerang tidak bisa menambahnya, karena memverifikasi alias butuh tautan dari kotak masuk korban.

### R20. Sesi baru bisa terbit tepat setelah semua sesi dicabut

- **Status:** dicatat 27 Desember 2026, tidak diperbaiki.
- **Alasan:** ganti password, pendaftaran faktor pertama, ganti kode pemulihan, dan hapus faktor mencabut semua sesi lalu membuat sesi baru untuk perangkat pemintanya. `revoke_all_sessions` yang selesai di antara pengecekan sesi terakhir dan pembuatan sesi itu tidak terlihat. Menutupnya butuh penanda pencabutan per user di database, yang mengubah trait dan skema Iris.
- **Implikasi:** satu sesi bisa selamat dari pencabutan. Jedanya beberapa query database, dan pelakunya harus memegang password, sesi, dan bukti MFA yang sah saat itu juga. `offboard_user` tidak terdampak, karena status akun dicek lagi setelah sesi disimpan.
- **Mitigasi:** saat menangani akun yang dibobol, reset password dulu, lalu panggil `revoke_all_sessions` sekali lagi beberapa detik kemudian.

### R21. Password yang memuat sebagian nama, email, atau kata umum diterima

- **Status:** dicatat 27 Desember 2026, tidak diperbaiki.
- **Alasan:** C26 hanya menolak nama dan email yang utuh, dan C31 hanya menolak password yang **seluruhnya** tersusun dari kata umum, angka, dan simbol. Menolak setiap potongannya juga menolak kalimat sandi yang kuat.
- **Implikasi:** `berlin` atau `sinaga` boleh ada di password milik Berlin Sinaga, begitu juga `b3rl1n`. Daftar kata umumnya pendek, jadi kata di luar daftar lolos bila `HibpChecker` tidak dipakai.
- **Mitigasi:** panjang minimal 15 karakter dan `HibpChecker` (R7), ditambah jeda login.

### R22. Hash impor yang berat bisa menghabiskan memori

- **Status:** dicatat 27 Desember 2026, tidak diperbaiki.
- **Alasan:** hash lama boleh memakai sampai 256 MiB dan 8 putaran, sekitar 54 kali biaya default. Batas yang lebih rendah menolak hash impor yang sah.
- **Implikasi:** bila hash seperti itu diimpor, login bersamaan ke akun-akunnya bisa memperlambat server atau menghabiskan memorinya. Penyerang tidak bisa memasukkan hash sendiri. Hash itu diperbarui ke biaya default setelah login sukses pertama (C6).
- **Mitigasi:** sebelum mengimpor hash berat, sediakan 256 MiB × `max_concurrent_password_ops`, yaitu 1 GiB dengan nilai bawaan, atau turunkan nilainya.

### R23. Penanda perangkat bisa dikumpulkan

- **Status:** dicatat 27 Desember 2026, tidak diperbaiki.
- **Alasan:** setiap login yang berhasil memberi penanda baru, dan Argus tidak menyimpan daftarnya. Orang yang sempat tahu password bisa login berkali-kali untuk mengumpulkannya, lalu memakai jatah tebakan masing-masing setelah password diganti.
- **Implikasi:** tebakannya tetap harus menemukan password baru yang minimal 15 karakter. Penanda dari login tanpa MFA atau dari reset password tidak memberi jatah TOTP. Perangkat tertaut yang dicuri berada di luar cakupan risiko aplikasi.
- **Mitigasi:** `login_throttled` dengan `scope` `login-device` menandainya. Mengganti `internal_key` membuat semua penanda tidak berlaku.

### R24. Banyak pelanggan IPv6 bisa berbagi satu /48

- **Status:** dicatat 27 Desember 2026, tidak diperbaiki.
- **Alasan:** batas /56 dan /48 (C29) menganggap satu blok dikuasai satu pihak. Sebagian operator membagi satu blok untuk banyak pelanggan.
- **Implikasi:** user di blok yang sama bisa mendapat 429 saat ramai. Tidak pernah berujung ban.
- **Mitigasi:** naikkan `client_v6_56` dan `client_v6_48`, dan pantau `client_throttled` dengan `scope` `client-56` atau `client-48`.

### R25. Batas global login bisa dihabiskan penyerang

- **Status:** dicatat 27 Desember 2026, tidak diperbaiki.
- **Alasan:** banyak IP berbeda tidak bisa dibedakan dari banyak user. Batasnya dihitung per proses, supaya tidak ada satu baris database yang diperbarui setiap login.
- **Implikasi:** selama serangan besar, login dari perangkat baru dan registrasi bisa dijawab 503. Perangkat yang dikenal, konfirmasi withdraw, reset password, dan SSO tetap berjalan.
- **Mitigasi:** perlindungan DDoS atau CAPTCHA di depan aplikasi, dan alert untuk `public_logins_limited`.

### R26. Akun yang dihapus otomatis tetap menyimpan emailnya

- **Status:** dicatat 27 Desember 2026, tidak diperbaiki.
- **Alasan:** `purge_unverified` dan pengambilalihan alamat (A18) memakai soft delete yang sama dengan penghapusan akun biasa, supaya audit tetap utuh.
- **Implikasi:** alamat email orang yang tidak pernah mendaftar bisa tertinggal di tabel `users`.
- **Mitigasi:** tetapkan masa simpan, lalu hapus atau anonimkan baris yang `deleted_at`-nya sudah lewat, sesuai kebijakan data pribadi perusahaan.

### R27. Pemegang kotak masuk tetap bisa withdraw setelah masa tahan

- **Status:** dicatat 27 Desember 2026.
- **Alasan:** bagi akun tanpa MFA, menguasai kotak masuk berarti menguasai akunnya. `security_hold` (B34) hanya memberi waktu, dan pencurinya bisa menghapus email pemberitahuan. Penandanya disimpan di rate limiter, sehingga hilang bila `RATE_LIMIT_KEY` diganti.
- **Implikasi:** pemilik yang tidak membaca pemberitahuan dalam 24 jam tetap bisa kehilangan dana. User yang wajar juga menunggu 24 jam setelah mereset password atau mendaftarkan MFA. Akun yang sudah memakai MFA tidak terdampak.
- **Mitigasi:** kirim pemberitahuan lewat jalur kedua (push atau SMS), naikkan `security_hold` sampai 72 jam untuk nilai besar, dan ajak user memakai MFA sejak awal. Aplikasi yang lupa memeriksa `security_hold` tidak terlindungi.

### Perilaku yang memang disengaja

- `mfa_challenge` tidak dibatasi: pemanggilnya sudah login, dan yang dibatasi adalah jawabannya.
- `ended_session_rejected` ditulis di setiap percobaan: hanya token bertanda tangan sah yang memicunya, paling lama sampai token itu kedaluwarsa.
- `HibpChecker` tidak mewajibkan jumlah baris minimum, karena mirror sendiri boleh berisi lebih sedikit. Panggilannya dari registrasi dibatasi `throttle_client`.

---

## 5. Kewajiban Aplikasi Pemakai

Argus tidak menangani HTTP dan tidak mengirim email, jadi sebagian perlindungan baru bekerja jika aplikasi menjalankannya. Daftar lengkap dan tutorialnya ada di `README.md`, bagian **Kewajiban Aplikasi Pemakai**.

Kewajiban yang menutup risiko di Bagian 4. Nomornya adalah nomor **Langkah** di tutorial, bukan nomor baris di tabel kewajiban README:

| Risiko | Bagian README | Yang dilakukan |
| --- | --- | --- |
| R1 | Langkah 4 (Login, refresh, dan MFA); Langkah 5 (Pendaftaran MFA); Langkah 8 (Endpoint admin) | Tangani `MfaRequired`, sediakan pendaftaran MFA, wajibkan untuk admin |
| R2 | Langkah 6 (Perintah sensitif); Langkah 8 (Endpoint admin) | `confirm_action` sebelum perintah sensitif, termasuk perintah admin |
| R3 | Langkah 8 (Endpoint admin) | Endpoint offboarding |
| R4 | Langkah 1 (Konfigurasi, `on_alert`); Langkah 2 (IP klien dan error); Langkah 3 (Registrasi dan reset password); Langkah 8 (Endpoint admin); Langkah 11 (Log dan alert) | `throttle_client`, cookie `device_token`, pesan 429 dengan tautan reset, `recommend_mfa`, `unban_client`, alert |
| R5 | Langkah 7 (SSO) | Wajibkan 2-Step Verification di Workspace, dan MFA Argus untuk withdraw |
| R6 | Langkah 7 (SSO) | Hapus data aplikasi saat `Reclaimed`, ulangi sampai berhasil |
| R7 | Langkah 1 (Konfigurasi) | Aktifkan `HibpChecker` |
| R8 | Langkah 1 (Konfigurasi) | Key JWT dan `INTERNAL_KEY` di secret manager, terpisah dan berbeda per aplikasi; prosedur bila bocor |
| R10 | Langkah 4 (Login, refresh, dan MFA) | Refresh token di cookie `HttpOnly` |
| R11 | Langkah 4 (Login, refresh, dan MFA) | Satu refresh dalam satu waktu |
| R14 | Langkah 1 (Konfigurasi) | `mfa`, `MFA_KEY`, `RATE_LIMIT_KEY`, dan domain passkey sama di aplikasi dengan database bersama |
| R16 | Langkah 2 (IP klien dan error) | Sesuaikan batas per IP |
| R27 | Langkah 5 (Pendaftaran MFA); Langkah 6 (Perintah sensitif) | `security_hold` sebelum withdraw, dan tautan pembatalan di email |

---

## 6. Verifikasi

| Pemeriksaan | Hasil per 27 Desember 2026 |
| --- | --- |
| Tes Argus | 212 lolos, juga dalam mode release satu thread seperti di CI, termasuk SSO terhadap IdP palsu lokal dan passkey dengan authenticator lunak |
| Tes Iris | 48 lolos dengan fitur `auth`, di Postgres 16 dan SQLite. 24 lolos tanpa fitur itu |
| Kontrak storage (`argus::auth::testing`) | Lolos di Iris pada kedua database. Storage tiruan dengan 49 pelanggaran berbeda semuanya tertangkap |
| Refresh berpacu dengan logout, pencabutan, dan reuse | 0 dari 100 sesi selamat di setiap skenario, kedua database |
| Login berpacu dengan penonaktifan | 0 dari 200 sesi selamat, kedua database |
| Kode TOTP dan kode pemulihan dipakai 8 kali paralel | Tepat satu diterima, kedua database |
| Pencabutan 194 pengaman (MFA, sesi, email, SSO, offboarding, rate limit, `kid`, hash, dan query Iris) | Tes terkait gagal untuk semuanya. 27 dari v0.10 dan 14 dari v0.11 dicabut dalam beberapa kelompok, sedangkan 14 dari v0.12, 9 dari v0.13, 1 dari v0.14, 45 dari v0.15, dan 20 dari v0.16 satu per satu |
| Tutorial README | Dikompilasi ulang untuk v0.16, termasuk blok konfigurasinya. `client_ip` diuji lewat HTTP di listener `[::]`. Alur lain diuji lewat HTTP di v0.5 dan v0.8. Alur SSO, konfirmasi lewat IdP, cookie perangkat, kirim ulang verifikasi, dan `notify` hanya dikompilasi |
| `HibpChecker` | Diuji ke API aslinya |
| Perpindahan ke `jiff` | 2.671 ekspresi cron menghasilkan jadwal yang sama dengan pustaka lama. Waktu tersimpan dan terurut benar di kedua database |
| `cargo audit` Argus dan Iris | Hanya advisory di R9 |

Untuk perbaikan utama, pengamannya juga dicabut sementara di kode untuk memastikan tesnya gagal.

**Klaim tentang Iris tidak bisa diperiksa dari repo Argus.** Tesnya ada di repo Iris, di `src/contract_tests.rs`, `src/hardening_tests.rs`, dan `src/auth_race_tests.rs`. Jalankan `cargo test --features auth` di sana dengan `DATABASE_URL` mengarah ke Postgres kosong; tes SQLite tidak butuh pengaturan. Iris belum punya CI, jadi hasilnya baru dari komputer pengembang.

**Belum diverifikasi:** workflow CI di GitHub, login dengan Google asli, passkey di browser dan perangkat asli, kode JavaScript di README, dan pemakaian di aplikasi nyata.

---

## 7. Langkah Berikutnya

1. Commit dan push perbaikan v0.16 di Argus, dan pastikan CI Argus hijau. Tambahkan workflow CI untuk Iris.
2. Buat ulang database Iris yang sudah ada, karena file migrasi lama ditulis ulang.
3. Tetapkan domain passkey (`rp_id`) sebelum user pertama mendaftar. Domain ini tidak bisa diganti tanpa mematikan semua passkey.
4. Jalankan tutorial di README pada aplikasi pertama yang memakai `auth`, dan coba passkey di perangkat asli.
5. Lakukan pentest independen sebelum aplikasi dibuka untuk publik.

Tinjau dokumen ini saat ada advisory baru, atau sebelum aplikasi baru memakai `auth`.
