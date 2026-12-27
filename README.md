# Argus

A lightweight Rust library for error handling, structured logging, background scheduling, and authentication — built for internal Rust services.

Named after [Argus Panoptes](https://en.wikipedia.org/wiki/Argus_Panoptes) — the all-seeing giant of Greek mythology — Argus keeps watch over your recurring tasks so you don't have to.

---

## Overview

Argus is a modular library. Enable only the features you need.

**Features:**

| Feature | Description |
|---|---|
| *(always on)* | `ArgusErr` — structured error enum with HTTP-like codes |
| `log` | Structured logging macros backed by `tracing` |
| `scheduler` | Cron-based background workers via `Supervisor` + `Worker` trait |
| `auth` | Authentication framework — email/password, OIDC SSO (Google), signed JWT, optional MFA (TOTP, passkey), rate limiting |

---

## Project Structure

```
src/
├── lib.rs              # Crate root — re-exports all modules
├── errors/             # ArgusErr enum and error helpers
├── logs/               # start_tracing(), log_* macros  (feature: log)
├── schedulers/         # Supervisor + Worker trait       (feature: scheduler)
└── auth/               # ArgusAuth, traits, models       (feature: auth)
```


---

## Getting Started

Add Argus to your `Cargo.toml`:

```toml
[dependencies]
argus = { path = "path/to/argus", features = ["scheduler"] }
async-trait = "0.1"
tokio = { version = "1", features = ["full"] }
```

### Define a Worker

Implement the `Worker` trait on any `Clone`-able struct. `get_schedule` returns a cron expression with seconds,
evaluated in **UTC**: `sec min hour day month weekday [year]`. Weekdays are `1` (Sunday) to `7` (Saturday), or `Sun`..`Sat`.
Shorthands such as `@hourly` and `@daily` work too. A 5-field crontab expression is rejected by `activate_worker`.

```rust
use argus::{errors::error::ArgusErr, schedulers::scheduler::{Supervisor, Worker}};

#[derive(Clone)]
struct CleanupWorker {
    target_dir: String,
}

#[async_trait::async_trait]
impl Worker for CleanupWorker {
    async fn execute(&self) -> Result<(), ArgusErr> {
        println!("Cleaning up {}", self.target_dir);
        Ok(())
    }

    fn get_schedule(&self) -> Box<str> {
        "0 0 * * * *".into() // every hour
    }
}
```

### Register and Start

```rust
#[tokio::main]
async fn main() -> Result<(), ArgusErr> {
    let mut supervisor = Supervisor::new();

    // fails here if the cron expression is invalid
    supervisor.activate_worker(CleanupWorker {
        target_dir: "/tmp/cache".into(),
    })?;

    supervisor.start().await // blocks; runs workers indefinitely
}
```

Multiple workers can be registered before calling `start`:

```rust
let mut supervisor = Supervisor::new();
supervisor.activate_worker(CleanupWorker { target_dir: "/tmp/cache".into() })?;
supervisor.activate_worker(ReportWorker { recipient: "ops@example.com".into() })?;
supervisor.start().await?;
```

---

## Modules

### `errors` *(always on)*

Custom error enum for the Argus ecosystem.

```rust
use argus::errors::error::ArgusErr;

let err = ArgusErr::operation("read config", io_error);
println!("{}", err.error_code()); // 501
```

| Variant | Code | Meaning |
|---|---|---|
| `Operation` | 501 | General operation failure with optional source |
| `IOError` | 500 | Wraps `std::io::Error` |
| `UNAUTHENTICATED` | 401 | Missing or invalid credentials |
| `FORBIDDEN` | 403 | Insufficient privilege |
| `BADREQUEST` | 400 | Invalid input |
| `NOTFOUND` | 404 | Resource not found |
| `TOOMANYREQUESTS` | 429 | Rate limit reached |
| `UNAVAILABLE` | 503 | Temporarily overloaded, retry later |

### `logs` *(feature: `log`)*

Thin wrappers around `tracing` with a local timestamp (`HH:MM:SS.mmm`, formatted with `jiff`).

```rust
use argus::{log_error, log_info, log_info_with_ids, log_warn, logs::log::start_tracing};

start_tracing("my_app=info"); // RUST_LOG overrides this

log_info!("server started on port {}", 8080);
log_warn!("retrying in {}s", delay);
log_error!("job failed: {}", err);

// with a request ID prefix (uses first 8 chars, or all of a shorter ID)
log_info_with_ids!(request_id, "processing item {}", id);
```

Available macros: `log_info!`, `log_warn!`, `log_debug!`, `log_error!`,
`log_info_with_ids!`, `log_warning_with_ids!`, `log_debug_with_ids!`, `log_error_with_ids!`

### `schedulers` *(feature: `scheduler`)*

Cron-based background workers backed by [apalis-cron](https://github.com/apalis-dev/apalis), with cron expressions parsed by `jiff-cron`.

| Item | Description |
|---|---|
| `Supervisor` | Owns the scheduler; activates and starts workers |
| `Worker` | Trait your jobs implement — `execute()` + `get_schedule()` |

### `auth` *(feature: `auth`)*

A complete authentication framework designed to be adopted by any internal service. It is database-agnostic — you bring your own storage by implementing two traits.

**Supported authentication methods:**

| Method | Description |
|---|---|
| Email + password | Argon2id password hashing, full register/login flow |
| Google SSO | OpenID Connect via `openidconnect` crate, standard authorization code flow |
| JWT | Access tokens signed with ES256, EdDSA, PS256, or RS256, with key rotation |
| MFA (optional) | TOTP and passkeys as a second factor, with one-time recovery codes. Users opt in; once enrolled, every login asks for it |
| Refresh token rotation | Opaque refresh tokens stored in DB, automatically rotated on each use |

**Add to `Cargo.toml`:**

```toml
argus = { path = "path/to/argus", features = ["auth"] }
async-trait = "0.1"
jiff = "1.1" # `jiff::Timestamp` dipakai di trait `TokenStore`
tokio = { version = "1", features = ["full"] }
```

**Implement the two storage traits** (atau pakai `IrisUserRepository` / `IrisTokenStore` dari Iris):

```rust
use argus::auth::{UserRepository, TokenStore, AuthUser, StoredToken};
use argus::errors::error::ArgusErr;
use async_trait::async_trait;
use jiff::Timestamp;

// WAJIB: link_identity, claim_unverified_with_identity, verify_email_with_password, reset_password,
// change_password, change_email, dan offboard mencabut semua sesi user di transaksi yang SAMA.
// Kalau terpisah, gagal di tengah jalan membuat password berganti tetapi sesi pencuri tetap hidup.
#[async_trait]
impl UserRepository for MyUserRepo {
    async fn find_by_id(&self, id: i64) -> Result<Option<AuthUser>, ArgusErr> { todo!() }
    async fn find_by_email(&self, email: &str) -> Result<Option<AuthUser>, ArgusErr> { todo!() }
    // Registrasi password: email_verified HARUS false.
    // Dengan soft delete: UNIQUE hanya untuk baris yang belum dihapus, sejalan dengan find_by_email.
    async fn create(&self, email: &str, fullname: &str, password_hash: &str) -> Result<AuthUser, ArgusErr> { todo!() }
    // SSO: identitas disimpan sebagai (issuer, subject), bukan email. Baca identitas dan user dalam SATU query (JOIN).
    async fn find_by_identity(&self, issuer: &str, subject: &str) -> Result<Option<AuthUser>, ArgusErr> { todo!() }
    // User baru + identitas dalam SATU transaksi; email_verified = true, password_hash kosong.
    async fn create_with_identity(&self, email: &str, fullname: &str, issuer: &str, subject: &str) -> Result<AuthUser, ArgusErr> { todo!() }
    // Wajib UNIQUE(issuer, subject) dan UNIQUE(user_id, issuer).
    // Error bila email akun bukan lagi expected_email.
    // Dalam transaksi yang SAMA, kosongkan password_hash (anti pre-hijacking) dan cabut semua sesi.
    async fn link_identity(&self, user_id: i64, expected_email: &str, issuer: &str, subject: &str) -> Result<(), ArgusErr> { todo!() }
    // Ambil alih akun yang emailnya BELUM terverifikasi, dalam satu transaksi dan hanya jika masih
    // belum terverifikasi: kosongkan password_hash, set email_verified, tautkan identitas.
    async fn claim_unverified_with_identity(&self, user_id: i64, issuer: &str, subject: &str) -> Result<(), ArgusErr> { todo!() }
    // Atomik: UPDATE users SET password_hash = $2, email_verified = true
    //   WHERE id = $1 AND NOT email_verified AND is_active. true = ada baris yang berubah.
    async fn verify_email_with_password(&self, user_id: i64, password_hash: &str) -> Result<bool, ArgusErr> { todo!() }
    // Atomik: UPDATE users SET password_hash = $4, email_verified = true
    //   WHERE id = $1 AND email = $2 AND password_hash = $3 AND is_active. true = ada baris yang berubah.
    // Tanpa syarat email, tautan reset di kotak masuk lama bisa menang atas ganti email.
    async fn reset_password(&self, user_id: i64, expected_email: &str, expected_hash: &str, new_hash: &str) -> Result<bool, ArgusErr> { todo!() }
    // Sama seperti reset_password, tetapi tanpa syarat email dan email_verified tidak berubah.
    async fn change_password(&self, user_id: i64, expected_hash: &str, new_hash: &str) -> Result<bool, ArgusErr> { todo!() }
    // Rehash password yang SAMA saat login: bersyarat seperti di atas, tetapi sesi JANGAN dicabut.
    async fn replace_password_hash(&self, user_id: i64, expected_hash: &str, new_hash: &str) -> Result<bool, ArgusErr> { todo!() }
    // Atomik: UPDATE users SET email = $4, email_verified = true
    //   WHERE id = $1 AND email = $2 AND password_hash = $3 AND is_active.
    // Di transaksi yang sama hapus semua identitas SSO user: itu milik pemegang email lama. Sebelum UPDATE,
    // hapus juga akun lain yang memegang $4 bila aktif dan belum terverifikasi; batalkan bila UPDATE-nya 0 baris.
    async fn change_email(&self, user_id: i64, expected_email: &str, expected_hash: &str, new_email: &str) -> Result<bool, ArgusErr> { todo!() }
    // Satu transaksi: is_active = false, password_hash kosong, sesi dan faktor MFA dihapus.
    // Baris user dan identitas SSO JANGAN dihapus. true = user ada.
    async fn offboard(&self, user_id: i64) -> Result<bool, ArgusErr> { todo!() }
}

#[async_trait]
impl TokenStore for MyTokenStore {
    // `token` adalah hash SHA-256 refresh token, bukan token mentah.
    // Membuat family (satu sesi login) bila belum ada, dengan batas umur absolut `family_expires_at`.
    async fn store(&self, user_id: i64, family_id: &str, family_expires_at: Timestamp, token: &str, expires_at: Timestamp) -> Result<(), ArgusErr> { todo!() }
    // Mengembalikan token apa pun statusnya; `revoked` juga TRUE bila family-nya dicabut.
    async fn find(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> { todo!() }
    // WAJIB atomik: UPDATE ... SET revoked_at = now() WHERE token = $1 AND revoked_at IS NULL
    //   AND family_id IN (SELECT id FROM refresh_families WHERE revoked_at IS NULL) RETURNING ...
    // Token milik family yang sudah dicabut TIDAK boleh dikonsumsi (tutup race refresh vs logout).
    async fn consume(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> { todo!() }
    // WAJIB persisten: catat tombstone family, bukan hanya menandai token yang ada.
    async fn revoke_family(&self, family_id: &str) -> Result<(), ArgusErr> { todo!() }
    async fn revoke_all_for_user(&self, user_id: i64) -> Result<(), ArgusErr> { todo!() }
    async fn is_family_revoked(&self, family_id: &str) -> Result<bool, ArgusErr> { todo!() }
    // true hanya jika family dikenal, MILIK `user_id`, belum dicabut, dan belum kedaluwarsa. Baca dari primary, bukan replica/cache.
    async fn is_family_active(&self, family_id: &str, user_id: i64) -> Result<bool, ArgusErr> { todo!() }
}
```

**Uji storage Anda** dengan fitur `testing`. Aturan di atas tidak bisa dipaksakan compiler, jadi setiap storage wajib lolos tes ini terhadap database yang sama jenisnya dengan produksi:

```toml
[dev-dependencies]
argus = { path = "path/to/argus", features = ["testing"] }
```

```rust
use argus::auth::testing;

#[tokio::test]
async fn kontrak_argus() {
    // database sekali pakai: tes ini menulis data dan tidak menghapusnya
    let (users, tokens, mfa) = (Arc::new(my_users()), Arc::new(my_tokens()), Arc::new(my_mfa()));
    testing::user_repository(users.clone(), tokens.clone()).await;
    testing::token_store(users.clone(), tokens).await;
    testing::mfa_store(users.clone(), mfa.clone()).await;
    testing::offboard_removes_mfa(users, mfa).await; // lewati bila MFA di database lain
    testing::rate_limiter(Arc::new(my_limiter())).await;
}
```

Pelanggaran menjadi panic yang menyebut aturannya. Tes ini tidak bisa membuktikan bahwa perubahan dan pencabutan sesi berada di satu transaksi; periksa itu lewat review.

**Initialize and use:**

```rust
use argus::auth::*;
use std::sync::Arc;
use std::time::Duration;

let config = AuthConfig {
    jwt: JwtConfig {
        algorithm: JwtAlgorithm::ES256, // atau EdDSA, PS256, RS256
        private_key_pem: std::fs::read_to_string("private.pem")?, // PKCS#8
        public_key_pem: std::fs::read_to_string("public.pem")?,
        previous_keys: vec![], // public key lama selama rotasi
        internal_key, // 32 byte base64, terpisah dari private key: tautan email, konfirmasi SSO, penanda perangkat
        access_token_ttl: Duration::from_secs(900),    // default 15 menit, maks. 1 jam
        refresh_token_ttl: Duration::from_secs(86400), // default 24 jam, maks. 7 hari, per token
        session_max_lifetime: Duration::from_secs(86400), // umur ABSOLUT sesi: default 24 jam, maks. 30 hari
        audience: "my-app".into(), // token dari app lain ditolak; tidak boleh memuat '#'
        issuer: "argus".into(),
    },
    oidc: None, // atau Some(OidcConfig::google(client_id, client_secret, redirect_uri))
    mfa: None,  // atau Some(MfaConfig::new(..)?.with_passkeys(..)?), lihat Kewajiban Aplikasi Pemakai
    password: PasswordPolicy::default() // min. 15 karakter + daftar password umum
        .with_breach_checker(HibpChecker::new()?), // cek password bocor (k-anonymity)
    rate_limits: RateLimits::new(Arc::new(iris.rate_limiter())) // RateLimits::in_memory() hanya untuk pengembangan dan tes
        .with_key(&rate_limit_key)?, // email dan IP disamarkan dengan HMAC
    max_concurrent_password_ops: 4, // batas hash/verify Argon2 paralel (1..=64); seperempatnya untuk perangkat yang dikenal
    max_public_password_ops_per_minute: 3_000, // login dan registrasi dari perangkat tak dikenal, per proses; di atasnya 503
    sso_only: false, // true: semua jalur password dijawab 403, konfirmasi lewat IdP
    on_alert: None,  // hook untuk memberi tahu user, lihat Langkah 9
    require_verified_email: true,   // login/refresh butuh email terverifikasi (login 401, refresh 403 bila belum)
    email_verification_ttl: Duration::from_secs(3600), // default dan maks. 1 jam
};
// Singkatnya, dengan nilai default: AuthConfig::new(JwtConfig::new(alg, private, public, internal_key, aud, iss), limits)

let auth = ArgusAuth::new(config, my_user_repo, my_token_store).await?;

// Awal setiap endpoint tanpa login: batasi per IP (429)
auth.throttle_client(&client_ip).await?; // 429 dibatasi, 403 di-ban
// auth.unban_client(&client_ip).await?; // endpoint admin

// Registrasi: respons HTTP HARUS identik untuk semua hasil (anti-enumerasi)
match auth.register("user@example.com", "correct-horse-battery", "Alice").await? {
    Registration::Created { email, verification_token }
    | Registration::AwaitingVerification { email, verification_token } => { /* kirim tautan berisi verification_token ke `email` */ }
    Registration::AlreadyRegistered { email } => { /* kirim email "seseorang mencoba mendaftar dengan alamat ini" */ }
    Registration::EmailThrottled { .. } => { /* jangan kirim apa pun */ }
}
// Halaman tautan meminta password: hanya pembuka tautan yang terbukti pemilik email
auth.verify_email(&token_dari_tautan, "correct-horse-battery").await?; // sekali pakai; 401 bila invalid/kedaluwarsa/terpakai
let resend = auth.request_email_verification(email).await?; // Some(token) hanya untuk akun aktif yang belum terverifikasi
// Lupa password (juga untuk akun yang password-nya terhapus oleh login SSO pertama)
if let Some(token) = auth.request_password_reset(email).await? { /* kirim tautan ke `email` di background */ }
// Respons HTTP sama untuk Some dan None: "jika email terdaftar, tautan sudah dikirim"
auth.reset_password(&token_dari_tautan, "new-correct-horse").await?; // cabut semua sesi; 401 bila invalid/kedaluwarsa/terpakai; hasilnya memuat `device_token` dan `recommend_mfa`
let tokens = match auth.login("user@example.com", "correct-horse-battery", device_token).await? { // 401 juga bila email belum terverifikasi
    LoginOutcome::Success(tokens) => tokens,
    LoginOutcome::MfaRequired(challenge) => { /* kirim `challenge` ke klien, terima MfaProof */ auth.complete_mfa(&proof).await? }
};
// Simpan tokens.device_token (Some setelah login) setahun di cookie HttpOnly, dan kirim lagi ke `login`
let claims = auth.verify_token(&tokens.access_token)?;  // 401 jika tidak valid
let claims = auth.verify_token_strict(&tokens.access_token).await?; // deposit/admin: cek sesi & user langsung ke database
let claims = auth.confirm_action(&tokens.access_token, "password-saat-ini", Some(&proof)).await?; // withdraw: password lagi + MFA bila aktif
let tokens = auth.refresh(&tokens.refresh_token).await?; // rotasi
let proof = auth.request_email_proof(&tokens.access_token, "password-saat-ini").await?; // user TANPA MFA: kirim proof.token ke proof.email; sekali pakai
let tokens = auth.change_password(&tokens.access_token, "password-saat-ini", "new-correct-horse", Some(&proof)).await?; // password + MFA bila aktif; sesi lain dicabut
if let Some(token) = auth.request_email_change(&tokens.access_token, "password-saat-ini", "baru@example.com", Some(&proof)).await? { /* kirim ke alamat BARU */ } // bukti MFA, atau bukti dari email lama
let changed = auth.confirm_email_change(&tokens.access_token, &token_dari_tautan).await?; // sesi yang sama dengan pemintanya; SSO dilepas; beri tahu changed.old_email; hapus data changed.released_user_id
auth.logout(&tokens.refresh_token).await?;               // cabut seluruh sesi (family)
auth.revoke_all_sessions(user_id).await?;                // cabut semua sesi user
auth.offboard_user(user_id).await?;                      // orang keluar: akun mati; password, sesi, dan MFA dihapus
```

**Google SSO flow** (state, nonce, dan PKCE S256 ditangani Argus):

```rust
// 1. Mulai: simpan `session` di cookie bertanda tangan / session server-side
let (url, session) = auth.oidc_authorization_url().await?;

// 2. Callback: `code` dan `state` dari query string
let login = auth.oidc_callback(&code, &state, &session, device_token).await?;
if login.outcome == SsoOutcome::Reclaimed {
    // WAJIB: akun ini mungkin dibuat squatter. Hapus data aplikasi milik login.user_id
    // yang dibuat sebelum ini (profil, API key, webhook, ...) dan beri tahu pemilik email.
    // Hanya dilaporkan sekali: catat pekerjaannya dulu, lihat Langkah 7 di bawah.
}
let outcome = login.login; // Success atau MfaRequired, sama seperti `login`

// Konfirmasi withdraw untuk akun tanpa password: user membuktikan dirinya lagi di IdP
let (url, reauth) = auth.oidc_reauth_url(&access_token).await?; // simpan `reauth` seperti `session`
let proof = Reauth::Sso(auth.oidc_reauth_finish(&access_token, &code, &state, &reauth).await?); // 5 menit, sekali pakai
let claims = auth.confirm_action(&access_token, &proof, Some(&mfa)).await?; // Google: MFA Argus wajib, kalau tidak 403
```

Kebijakan akun SSO:
- email wajib `email_verified = true` di IdP; untuk Google, claim `hd` (hosted domain) wajib ada dan termasuk `allowed_domains` (`require_hosted_domain`, default aktif; akun Gmail pribadi dengan email berdomain perusahaan ditolak); issuer dan redirect URI wajib `https` (HTTP hanya untuk loopback);
- identitas disimpan sebagai `(issuer, sub)`; email hanya dipakai untuk menautkan **sekali** ke akun lokal yang emailnya sudah terverifikasi;
- akun lokal hasil registrasi password (email belum terverifikasi) **diambil alih** oleh pemilik email yang terbukti lewat IdP: password lama dihapus dan semua sesi lamanya dicabut. Ini mencegah squatting (orang lain mendaftar dengan email Anda lalu mengunci Anda). Argus tidak bisa membersihkan **data aplikasi** buatan squatter; `SsoOutcome::Reclaimed` memberi tahu kapan konsumen wajib membersihkannya dan mengabari pemilik email;
- untuk Google, pencocokan ke akun lokal lewat email hanya dilakukan bila Google berwenang atas alamat itu: `hd` sama dengan domain email (atau terdaftar di `allowed_domains`), atau alamatnya `@gmail.com`. Berlaku juga saat `allowed_domains` kosong. Akun Google pribadi beralamat `@corp.id` ditolak (403), jadi mantan karyawan tidak bisa mengambil alih akun;
- menautkan identitas ke akun terverifikasi juga **menghapus password lama dan mencabut semua sesi**, supaya penyerang yang mendaftar lebih dulu tidak tetap punya akses. Bila akunnya memakai MFA, semua itu baru terjadi setelah `complete_mfa` berhasil, walau `outcome` sudah bernilai `Linked`;
- akun baru **tidak** dibuat otomatis secara default. Aktifkan dengan `OidcConfig::google(..).with_allowed_domains(vec!["corp.id".into()]).with_auto_provision(true)` — auto-provisioning mewajibkan daftar domain;
- `SsoLogin::auth_context` memuat `acr`, `amr`, dan `auth_time` bila IdP mengirimnya. `with_required_amr(vec!["mfa".into()])` menolak login SSO tanpa MFA. Tanpa `sso_only: true` syarat ini bisa dilewati dengan login password, juga oleh akun SSO yang membuat password lewat reset; Argus mencatat peringatan saat startup. Secara bawaan Google tidak mengirim `amr`, jadi opsi ini ditolak saat startup untuk Google; wajibkan 2-Step Verification di admin Workspace;
- gerbang `email_verified` dan `allowed_domains` dicek sebelum login lewat identitas yang sudah tertaut: user yang email IdP-nya berubah domain atau jadi tidak terverifikasi akan ditolak (fail-closed).

**Keamanan bawaan:**
- Password minimal 15 **karakter** (`PasswordPolicy::min_length`, 8–64; maks. 1024 byte). Pola lemah, ±10.000 password paling umum, gabungan kata umum (Inggris dan Indonesia) dengan angka seperti `bismillah123456`, dan password yang memuat email atau nama lengkap pemiliknya ditolak. Cek kebocoran lewat `HibpChecker` (hanya 5 karakter awal hash SHA-1 yang dikirim) atau implementasi `BreachedPasswordChecker` sendiri; bila layanannya mati, password baru ditolak sementara (503) kecuali `with_fail_open(true)`.
- **Rate limiting bawaan** (`RateLimits`). Jawabannya sama untuk email terdaftar maupun tidak:

  | Yang dibatasi | Batas |
  |---|---|
  | Login dari perangkat tak dikenal, per akun | setiap 10 kegagalan ada jeda: 15 menit, 1 jam, lalu 4 jam (sekitar 60 tebakan sehari) |
  | Login dari perangkat yang pernah berhasil login, per perangkat | sama, dengan hitungan sendiri |
  | Konfirmasi password dan percobaan reset, per user | 10 per 15 menit, 100 per tahun |
  | Semua konfirmasi password per user, juga yang berhasil, dan login per perangkat yang dikenal | 30 per 15 menit; konfirmasi lalu 429, login turun ke jalur perangkat tak dikenal |
  | Kode TOTP di login, per user | 10 per 15 menit, 100 **kegagalan** per tahun; login pemilik tidak menghapusnya |
  | Kode TOTP dari perangkat yang pernah menyelesaikan MFA, atau di konfirmasi, per perangkat atau sesi | sama, dengan hitungan sendiri |
  | `throttle_client` | 100 per 15 menit per IPv4 atau /64; IPv6 juga 300 per /56 dan 1.000 per /48 |
  | Login dan registrasi dari perangkat tak dikenal, seluruhnya | 3.000 per menit per proses, lalu 503 |
  | Email verifikasi, alamat tanpa `+tag` | 2 per masa berlaku token |
  | Email ke semua alias satu kotak masuk (`a+1@`, atau Gmail bertitik) | 1 per menit, 5 per hari |
  | Email reset dan bukti pemilik | 3 per 30 menit per akun, terpisah dari yang lain |

- **Perangkat yang dikenal.** Setiap login memberi `TokenPair::device_token`. Kirim lagi ke `login` dan `oidc_callback`: orang luar yang menebak password akun itu tidak bisa menahan perangkat ini, dan serangan ke server tidak menghabiskan kapasitasnya. Token ini bukan kredensial: password dan MFA tetap diminta. Dari perangkat baru, login yang sedang ditebak orang lain bisa tertahan sampai 4 jam; reset password membukanya dan langsung memberi `device_token`.
- **Satu operasi Argon2 berjalan per user** di kapasitas yang dicadangkan, jadi satu akun tidak bisa memenuhinya sendirian. Permintaan berikutnya dari akun yang sama mengantre, paling lama 10 detik.
- **Masa tahan withdraw** (`security_hold`): `true` selama 24 jam (`RateLimits::security_hold`) sejak faktor MFA pertama didaftarkan, atau sejak password direset, email diganti, dan SSO ditautkan pada akun tanpa MFA. Aplikasi yang memeriksanya, lihat Langkah 6.
- Selama jeda, password salah tetap dijawab 429 walau pemilik akun sudah login atau reset, supaya penebak tidak tahu. Reset password juga membuka kunci TOTP di login, paling banyak 3 kali setahun. **Ban per IP** (`client_ban`): percobaan ke-300 dalam 15 menit mem-ban IP selama 1 hari, lalu 7 hari, lalu permanen; buka dengan `unban_client`. Batas /56 dan /48 tidak pernah mem-ban. Ambil IP dari proxy tepercaya, bukan `X-Forwarded-For` mentah. `in_memory()` hilang saat restart, tidak dibagi antar instance, dan hitungannya bisa diusir dengan membanjiri key: untuk produksi pakai `IrisRateLimiter`. Dengan `with_key`, email dan IP di tabel limiter dan di log disamarkan dengan HMAC, bukan SHA-256 biasa.
- **Log keamanan** di target tracing `argus::security` (login sukses/gagal, throttle, reuse token, reset, ganti password/email, SSO), hanya dengan id user. Penyimpanan dan alert di sisi aplikasi.
- Password baru tidak boleh sama dengan yang lama (400), di `change_password` maupun `reset_password`.
- **Mengimpor hash yang lebih berat dari bawaan** membuat akun itu terjawab lebih lambat daripada email tak terdaftar. Isi `PasswordPolicy::with_failed_login_time` dengan nilai di atas waktu verifikasi hash terberat, misalnya 500 ms: semua login yang dijawab 401 atau 429 lalu memakan waktu minimal itu.
- Hash impor boleh lebih kuat dari bawaan sampai memori 256 MiB, 16 lane, dan memori × iterasi 2 GiB. Di atas itu hash dianggap rusak (401), supaya satu baris tidak bisa menahan server.
- Hash dengan parameter Argon2 lama diperbarui otomatis saat login sukses. Hash bermemori di bawah 7 MiB selalu diperbarui. Memori dan biaya totalnya tidak pernah diturunkan.
- Argon2id dijalankan di `spawn_blocking` dengan batas konkurensi yang tetap berlaku walau request dibatalkan (permit dipegang closure), dan batas tunggu antrian 10 detik yang menghasilkan `503 UNAVAILABLE`; login tidak membocorkan keberadaan/status akun tanpa password yang benar; hash rusak di storage = 401.
- **Verifikasi email** dengan token JWT bertanda tangan (tanpa tabel tambahan, audience khusus sehingga tidak tertukar dengan access token, tanpa leeway). `register` tidak pernah error untuk email yang sudah ada, dan `login` menjawab 401 untuk akun yang belum terverifikasi, sehingga daftar-lalu-login tidak membocorkan email mana yang terdaftar. Syaratnya: `require_verified_email = true`, respons HTTP identik untuk semua varian `Registration`, dan pengiriman email dilakukan di background. Dengan `require_verified_email = false`, enumerasi lewat daftar-lalu-login **tidak bisa dicegah**. Sisa selisih waktu di dalam `register` hanya satu INSERT.
- **Squatting tanpa SSO:** pemilik email cukup mendaftar lagi (atau minta kirim ulang), lalu menetapkan password-nya sendiri di `verify_email`. Password pendaftar pertama tertimpa dan sesinya dicabut. Nama (`fullname`) dari pendaftar pertama tetap tersimpan, dan bila `require_verified_email = false` data aplikasi buatannya juga, jadi bersihkan setelah `verify_email`. Argus tidak mengirim email; konsumen yang mengirim `verification_token`. Untuk user lama (`email_verified = false`), set terverifikasi sebelum mengaktifkan `require_verified_email`.
- **Reset password** dengan token JWT berlaku 30 menit (audience khusus, tanpa tabel tambahan). Token terikat ke password saat itu, jadi mati begitu password berubah: sekali pakai, dan token lain yang beredar ikut mati. Reset mencabut semua sesi, menandai email terverifikasi, dan membiarkan identitas SSO tertaut. Kirim email pemberitahuan setelah reset berhasil. Untuk aplikasi yang mewajibkan SSO pakai `sso_only`: login password, registrasi, reset, dan ganti email ditutup oleh Argus sendiri.
- Email dinormalisasi (trim + lowercase) dan divalidasi bentuknya, dan harus ASCII (domain internasional dalam punycode), karena huruf Unicode yang mirip bisa menyatu dengan alamat orang lain. Alamat IP (`a@10.0.0.5`) dan awalan `-` ditolak. Kirim token ke hasil `normalize_email`, bukan ke input mentah; nama maks. 200 karakter tanpa karakter kontrol.
- Refresh token disimpan sebagai hash SHA-256, dikonsumsi atomik, dan **pemakaian ulang token lama mencabut seluruh sesi** (family). Klien yang mengirim refresh ganda paralel akan kehilangan sesinya.
- Sesi punya **umur absolut** (`session_max_lifetime`) yang tidak bergeser saat rotasi.
- Logout/revoke yang berjalan bersamaan dengan refresh tidak bisa kalah: `consume` menolak family yang dicabut, dan Argus memeriksa tombstone lagi setelah `consume` dan setelah `store()`. Pemakaian ulang token dicatat (`tracing::warn!` dengan `user_id`).
- **Retensi:** baris token dan family yang sudah dipakai/dicabut harus disimpan minimal sampai `family_expires_at`; deteksi reuse bergantung padanya. Purge hanya family yang sudah lewat `family_expires_at`.
- `refresh()` menolak user nonaktif dan mencabut semua sesinya. Setelah menyimpan sesi, Argus membaca ulang user: login yang berbalapan dengan deaktivasi atau ganti password dibatalkan.
- `ArgusAuth::new` menolak audience/issuer yang kosong, berspasi di ujung, atau memuat karakter kontrol, TTL di luar batas, `RateLimits` yang tidak masuk akal (nilai nol, jendela panjang yang lebih pendek dari jendela pendeknya), RSA < 2048 bit, dan pasangan key yang tidak cocok.
- JWT ditandatangani ES256, EdDSA, PS256, atau RS256, dengan `kid` (thumbprint key menurut RFC 7638, tidak bergantung pada format PEM) dan `typ` eksplisit (`at+jwt`). **Rotasi key:** pasang key baru, pindahkan public key lama ke `previous_keys`, hapus setelah token terpanjang kedaluwarsa. Bila key bocor, hapus langsung: refresh token tetap berlaku, jadi user mendapat access token baru tanpa login ulang. Token email, konfirmasi SSO, dan penanda perangkat memakai `internal_key` yang terpisah, jadi private key JWT yang bocor tidak cukup untuk membuat tautan reset.
- JWT memuat `iss`, `aud`, `jti`; leeway 30 detik. Access token stateless: tetap valid sampai `exp` setelah logout — TTL maksimal 1 jam, atau `verify_token_strict` untuk perintah berisiko tinggi: ditolak seketika setelah logout, pencabutan, atau penonaktifan, dan gagal tertutup bila database bermasalah. Token curian dari sesi yang masih aktif tetap lolos, jadi untuk withdraw pakai `confirm_action`.
- `Debug` untuk `AuthUser`, `StoredToken`, dan `OidcSession` menyamarkan hash/token/rahasia sehingga aman dari `tracing::debug!(?x)`.
- **Batas email verifikasi tidak bisa dipakai memblokir pemiliknya.** Hanya email yang benar-benar dikirim yang dihitung, dan jendelanya sama dengan masa berlaku token: selama batasnya tercapai, tautan yang masih berlaku sudah ada di kotak masuk. Untuk mengurangi email, turunkan `email_verification_max` atau pasang CAPTCHA di halaman registrasi; memendekkan `email_verification_ttl` justru menambahnya.
- Saat batas email tercapai, fungsi mengembalikan `None`/`EmailThrottled`: lewati pengiriman tanpa mengubah respons HTTP, agar tidak menjadi oracle enumerasi.
- **MFA opsional** (`AuthConfig::mfa`): TOTP dan passkey, dengan 10 kode pemulihan sekali pakai. Setelah user mendaftar, semua jalur login memintanya, termasuk SSO. Reset password lewat email **tidak** mematikan MFA; hanya user sendiri (dengan password dan MFA) atau admin (`reset_mfa`) yang bisa. Secret TOTP dienkripsi AES-256-GCM, kode TOTP tidak bisa dipakai dua kali, dan tebakan dibatasi 10 per 15 menit dan 100 kegagalan per tahun. Hanya akun dengan email terverifikasi yang bisa mendaftar, dan faktor pertama harus dikonfirmasi lewat email (`request_email_proof`).
- **Belum ada:** login passkey tanpa password, access token yang terikat ke klien (DPoP/mTLS), pepper, `zeroize` untuk secret di memori. OWASP ASVS L2 dan NIST AAL2 menuntut MFA, jadi hanya bisa dikejar untuk user yang MFA-nya diwajibkan oleh aplikasi.
- Jangan commit key; `*.pem`, `*.key`, dan `.env*` sudah ada di `.gitignore`.

If you are using [Iris](https://github.com/saians07/iris) as your database layer, it ships with `IrisUserRepository`, `IrisTokenStore`, `IrisMfaStore`, and `IrisRateLimiter` that implement these traits out of the box. Enable them with `iris = { path = "path/to/iris", features = ["auth"] }`.

---

## Kewajiban Aplikasi Pemakai (`auth`)

Argus tidak menangani HTTP dan tidak mengirim email. Perlindungan di bawah ini **baru bekerja jika aplikasi menjalankannya**. Alasan di balik tiap kewajiban ada di `.llm/Security Argus.md`.

| # | Kewajiban | Langkah |
|---|---|---|
| 1 | `require_verified_email` tetap `true`, `HibpChecker` aktif, `access_token_ttl` 5–15 menit | [1](#langkah-1-konfigurasi) |
| 2 | `IrisRateLimiter`, bukan hitungan di memori | [1](#langkah-1-konfigurasi) |
| 3 | `RATE_LIMIT_KEY` lewat `with_key`. `audience`, key JWT, dan `INTERNAL_KEY` berbeda untuk setiap aplikasi, disimpan di secret manager. Untuk `MFA_KEY` dan `RATE_LIMIT_KEY`, lihat catatan database bersama | [1](#langkah-1-konfigurasi) |
| 4 | TLS ke database tetap `verify-full` | [1](#langkah-1-konfigurasi) |
| 5 | IP klien diambil dari proxy tepercaya, lalu `throttle_client` di setiap endpoint tanpa login (kecuali refresh dan logout) dan setiap endpoint yang meminta konfirmasi | [2](#langkah-2-ip-klien-dan-error) |
| 6 | Respons HTTP identik untuk register dan lupa password, email dikirim di background | [3](#langkah-3-registrasi-dan-reset-password) |
| 7 | Tangani `MfaRequired`, simpan refresh token dan `device_token` di cookie `HttpOnly`, dan kirim `device_token` di setiap login | [4](#langkah-4-login-refresh-dan-mfa) |
| 8 | Hanya satu refresh berjalan dalam satu waktu di sisi klien | [4](#langkah-4-login-refresh-dan-mfa) |
| 9 | Sediakan TOTP dan passkey (opsional bagi user), dan arahkan user ke sana bila `recommend_mfa` | [5](#langkah-5-pendaftaran-mfa) |
| 10 | `confirm_action` untuk withdraw dan perintah sensitif lain, termasuk perintah admin, lalu `security_hold` sebelum withdraw | [6](#langkah-6-perintah-sensitif) |
| 11 | Bersihkan data aplikasi saat `SsoOutcome::Reclaimed`, dan ulangi sampai berhasil | [7](#langkah-7-sso) |
| 12 | `offboard_user` untuk orang yang keluar, `unban_client` dan `reset_mfa` untuk admin | [8](#langkah-8-endpoint-admin) |
| 13 | Beri tahu pemilik akun saat password, email, atau MFA berubah, sertakan tautan pembatalan untuk faktor MFA pertama, dan lewat `on_alert` saat password-nya benar tetapi MFA-nya gagal | [9](#langkah-9-pemberitahuan-ke-user) |
| 14 | Jadwalkan `purge_expired()` dan `purge_unverified()` | [10](#langkah-10-pembersihan-terjadwal) |
| 15 | Simpan log `argus::security` dan pasang alert | [11](#langkah-11-log-dan-alert) |
| 16 | Wajibkan MFA untuk admin, dan daftarkan sebelum hak adminnya diberikan | [8](#langkah-8-endpoint-admin) |

Contoh memakai axum 0.8 dan Iris. Fungsi berikut milik aplikasi Anda:

- `deliver` (kirim email), `is_admin`, `run_withdraw`, dan `delete_app_data`;
- `notify_with_link(user_id, subject, body)`: seperti `notify`, dengan isi tambahan;
- `notify(user_id, subject)`: kirim pemberitahuan keamanan ke email user itu di background, lengkap dengan cara melapor bila bukan dia pelakunya (langkah 9);
- `save_sso(session)` dan `take_sso(state)`: simpan `OidcSession` di server paling lama 10 menit dengan `csrf_state` sebagai kuncinya, lalu ambil sekaligus hapus;
- `save_reauth(reauth)` dan `take_reauth(state)`: sama, untuk `OidcReauth`;
- `cancel_pending_withdrawals(user_id)`: batalkan withdraw user itu yang belum diproses;
- `mark_cleanup(user_id)`: simpan penanda "data user ini harus dihapus" di database aplikasi;
- `run_pending_cleanup(user_id)`: bila penandanya ada, hapus data user dan penandanya dalam satu transaksi. Bila tidak ada, tidak melakukan apa-apa.

### Langkah 1: Konfigurasi

Buat key sekali untuk setiap aplikasi, lalu simpan di secret manager:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out private.pem  # key JWT
openssl pkey -in private.pem -pubout -out public.pem
openssl rand -base64 32                                                          # INTERNAL_KEY
openssl rand -base64 32                                                          # MFA_KEY
openssl rand -base64 32                                                          # RATE_LIMIT_KEY
```

```rust
use std::{net::{IpAddr, SocketAddr}, sync::Arc, time::Duration};

use argus::{auth::*, errors::error::ArgusErr, schedulers::scheduler::{Supervisor, Worker}};
use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, Request, State},
    middleware::{Next, from_fn_with_state},
    http::{HeaderMap, HeaderName, StatusCode, header},
    response::{AppendHeaders, IntoResponse, Response},
    routing::post,
};
use iris::{Iris, auth::{IrisTokenStore, IrisUserRepository}, core::enums::Backend};

type Auth = ArgusAuth<IrisUserRepository, IrisTokenStore>;

#[derive(Clone)]
struct App {
    auth: Arc<Auth>,
    /// Alamat reverse proxy Anda, atau `None` bila aplikasi diakses langsung.
    proxy: Option<IpAddr>,
}

fn secret(name: &str) -> Result<String, ArgusErr> {
    std::env::var(name).map_err(|e| ArgusErr::operation(format!("{name} belum diisi"), e))
}

async fn build_auth(iris: &Iris) -> Result<Auth, ArgusErr> {
    let jwt = JwtConfig::new(
        JwtAlgorithm::ES256,
        secret("JWT_PRIVATE_KEY")?,
        secret("JWT_PUBLIC_KEY")?,
        secret("INTERNAL_KEY")?,
        "nama-aplikasi", // audience, unik per aplikasi
        "nama-perusahaan",
    );
    let limits = RateLimits::new(Arc::new(iris.rate_limiter())).with_key(&secret("RATE_LIMIT_KEY")?)?;
    let config = AuthConfig {
        oidc: None, // lihat langkah 7
        mfa: Some(
            MfaConfig::new(Arc::new(iris.mfa_store()), "Nama Aplikasi", &secret("MFA_KEY")?)?
                // domain ini tidak boleh diubah setelah ada user yang memakai passkey
                .with_passkeys("corp.id", &["https://app.corp.id"])?,
        ),
        password: PasswordPolicy::default().with_breach_checker(HibpChecker::new()?),
        on_alert: Some(Arc::new(|alert| {
            if let SecurityAlert::MfaFailed { user_id } = alert {
                notify(user_id, "Password Anda benar, tetapi verifikasi MFA gagal. Bukan Anda? Segera ganti password");
            }
        })),
        ..AuthConfig::new(jwt, limits)
    };
    ArgusAuth::new(config, iris.user_repository(), iris.token_store()).await
}
```

Nilai yang tidak ditulis memakai default. `ArgusAuth::new` menolak nilai di atas maksimum:

| Masa berlaku | Default | Maksimum |
|---|---|---|
| `access_token_ttl` | 15 menit | 1 jam |
| `refresh_token_ttl` | 24 jam | 7 hari |
| `session_max_lifetime` | 24 jam | 30 hari |
| `email_verification_ttl` | 1 jam | 1 jam |

Sesi berakhir 24 jam setelah login walau user terus aktif, lalu ia harus login lagi. Refresh token tidak pernah melewati umur sesi, jadi untuk sesi yang lebih panjang naikkan `session_max_lifetime` juga.

**Jangan matikan `require_verified_email`.** Akun yang belum terverifikasi bisa mengganti email tanpa bukti dari alamat lama. Bila akun seperti itu boleh login, pencuri password bisa memindahkannya ke alamatnya sendiri, memasang MFA miliknya, lalu mengunci pemiliknya.

Fitur yang dipakai: `argus` dengan `auth` dan `scheduler`, `iris` dengan `auth`.

**Beberapa aplikasi di satu database** berbagi user, password, dan faktor MFA, tetapi tidak berbagi sesi: refresh token hanya berlaku di aplikasi dengan `audience` yang menerbitkannya. Karena itu:

- `audience` dan key JWT tetap berbeda per aplikasi. Mengganti `audience` mengakhiri semua sesi aplikasi itu.
- `MFA_KEY` dan domain passkey harus **sama** di semua aplikasi itu. Dengan `MFA_KEY` berbeda, TOTP dari aplikasi lain tidak bisa dibaca. Aplikasi dengan database sendiri tetap memakai `MFA_KEY` sendiri.
- `RATE_LIMIT_KEY` juga harus **sama**. Bila berbeda, setiap aplikasi menghitung sendiri dan jatah tebakan penyerang berlipat.
- Isi `mfa` di semua aplikasi. Aplikasi dengan `mfa: None` mengizinkan user ber-MFA mengganti password dan email hanya dengan password.

**Menyalakan `mfa` di aplikasi yang sudah berjalan** tidak mengakhiri sesi lama. Bila user-nya sudah punya faktor dari aplikasi lain, sesi itu tetap hidup tanpa MFA sampai habis. Panggil `revoke_all_sessions` untuk mereka, atau ganti `audience` untuk mengakhiri semua sesi aplikasi itu.

**Merotasi `MFA_KEY`** dilakukan bertahap di semua instance dan aplikasi yang berbagi database, karena yang belum mengenal key baru tidak bisa membaca data yang sudah dienkripsi ulang:

1. Pasang key baru sebagai key tambahan: `MfaConfig::new(store, issuer, &lama)?.with_previous_key(&baru)?`.
2. Setelah semua instance memakainya, tukar: `MfaConfig::new(store, issuer, &baru)?.with_previous_key(&lama)?`. Secret TOTP dienkripsi ulang saat user memakainya.
3. Lepas key lama setelah masa transisi. TOTP yang tidak pernah dipakai selama itu harus didaftarkan ulang; passkey dan kode pemulihan tidak terpengaruh.

**Bila private key JWT bocor**, ganti pasangan key-nya dan jangan masukkan yang lama ke `previous_keys`. Pencurinya hanya bisa membuat access token, dan itu berakhir begitu key diganti.

**Bila `INTERNAL_KEY` bocor**, ganti juga, tetapi itu tidak cukup. Pencurinya bisa membuat tautan reset untuk akun yang tidak punya password (akun SSO), dan password yang ia pasang tetap berlaku setelah key diganti. Periksa event `password_reset` yang tidak didahului `password_reset_requested`, lalu kosongkan password dan cabut sesi akun-akun itu. Akun ber-MFA masih tertahan faktor keduanya. Mengganti `INTERNAL_KEY` mematikan semua tautan email yang beredar dan membuat semua perangkat tidak dikenal sampai login berikutnya.

**Merotasi `RATE_LIMIT_KEY`** mengosongkan semua hitungan: jeda login, jatah email, masa tahan withdraw (`security_hold`), dan ban IP, termasuk yang permanen. Tautan bukti email dan challenge MFA yang sudah dipakai juga bisa dipakai lagi sampai kedaluwarsa. Tidak ada masa transisi, jadi ganti hanya bila key-nya bocor, serentak di semua instance dan aplikasi yang berbagi database. Lakukan di luar masa serangan, lalu pantau `login_throttled`.

Untuk database, biarkan `database_ssl_mode` kosong: Iris memakai `verify-full` untuk host jaringan. Jika CA-nya privat, isi `database_ssl_root_cert`.

### Langkah 2: IP klien dan error

`X-Forwarded-For` bisa diisi siapa saja. Pakai hanya bila koneksinya datang dari proxy Anda, dan ambil nilai **terakhir**, yaitu yang ditambahkan proxy itu sendiri. Bila ada dua lapis proxy (misalnya CDN lalu nginx), atur lapis terdekat agar meneruskan IP asli.

```rust
fn client_ip(app: &App, peer: SocketAddr, headers: &HeaderMap) -> String {
    let forwarded = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|v| v.trim().parse::<IpAddr>().ok());
    // Listener di `[::]` melihat 10.0.0.1 sebagai ::ffff:10.0.0.1. Tanpa to_canonical proxy tidak
    // dikenali, semua user dihitung sebagai IP proxy, dan satu penyerang membuat semuanya ter-ban.
    let peer = peer.ip().to_canonical();
    match (app.proxy, forwarded) {
        (Some(proxy), Some(ip)) if peer == proxy.to_canonical() => ip.to_string(),
        _ => peer.to_string(),
    }
}

/// Untuk semua route yang meminta konfirmasi password: Argon2-nya memakai kapasitas server.
async fn throttle(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, request.headers())).await?;
    Ok(next.run(request).await)
}

struct ApiError(ArgusErr);

impl From<ArgusErr> for ApiError {
    fn from(e: ArgusErr) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self.0.error_code() {
            code @ (400 | 401 | 403 | 404 | 429 | 503) => StatusCode::from_u16(code as u16).unwrap(),
            _ => {
                tracing::error!(error = ?self.0, "auth error"); // detail hanya ke log, tidak ke klien
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        status.into_response()
    }
}

fn bearer(headers: &HeaderMap) -> Result<&str, ApiError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(ApiError(ArgusErr::UNAUTHENTICATED))
}
```

`throttle_client` menghitung **semua** panggilan, termasuk yang berhasil, karena Argus tidak bisa membedakan 300 user sah dari 300 akun bocor yang dicoba satu per satu. Satu kantor di balik satu IP bisa mencapai batasnya. Bila itu terjadi pada user Anda, naikkan `limits.client.max` dan `ClientBan::after` (untuk IPv6 juga `client_v6_56` dan `client_v6_48`; operator seluler bisa menaruh banyak pelanggan di satu /48), atau matikan ban dengan `limits.client_ban = None`; batas per akun tetap bekerja.

### Langkah 3: Registrasi dan reset password

Respons, status, dan waktunya harus sama, terdaftar atau tidak. Karena itu email dikirim di background, dan hasil `register` hanya memengaruhi isi email.

```rust
fn send_in_background(to: String, subject: &'static str, body: String) {
    tokio::spawn(async move {
        if let Err(e) = deliver(&to, subject, &body).await {
            tracing::error!(error = %e, "email gagal dikirim");
        }
    });
}

#[derive(serde::Deserialize)]
struct RegisterBody { email: String, password: String, name: String }

async fn register(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<RegisterBody>,
) -> Result<&'static str, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    match app.auth.register(&b.email, &b.password, &b.name).await? {
        Registration::Created { email, verification_token }
        | Registration::AwaitingVerification { email, verification_token } => {
            send_in_background(email, "Verifikasi email", format!("Berlaku 1 jam. Abaikan bila Anda tidak mendaftar: https://app.corp.id/verify#{verification_token}"));
        }
        Registration::AlreadyRegistered { email } => {
            send_in_background(email, "Anda sudah punya akun", "Seseorang mencoba mendaftar dengan email ini.".into());
        }
        Registration::EmailThrottled { .. } => {}
    }
    Ok("Periksa email Anda.") // selalu sama
}

#[derive(serde::Deserialize)]
struct ForgotBody { email: String }

async fn forgot_password(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<ForgotBody>,
) -> Result<&'static str, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    let email = normalize_email(&b.email)?; // kirim ke alamat ini, jangan ke input mentah
    if let Some(token) = app.auth.request_password_reset(&email).await? {
        send_in_background(email, "Reset password", format!("https://app.corp.id/reset#{token}"));
    }
    Ok("Jika email terdaftar, tautan sudah dikirim.") // selalu sama
}

/// Kirim ulang tautan verifikasi. Paling banyak 2 email per jam untuk satu alamat.
async fn resend_verification(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<ForgotBody>,
) -> Result<&'static str, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    let email = normalize_email(&b.email)?;
    if let Some(token) = app.auth.request_email_verification(&email).await? {
        send_in_background(email, "Verifikasi email", format!("Berlaku 1 jam. Abaikan bila Anda tidak mendaftar: https://app.corp.id/verify#{token}"));
    }
    Ok("Jika akun menunggu verifikasi, tautan sudah dikirim.") // selalu sama
}

#[derive(serde::Deserialize)]
struct TokenPassword { token: String, password: String }

/// Halaman tautan verifikasi WAJIB meminta password: hanya pembuka tautan yang terbukti pemilik email.
async fn verify_email(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<TokenPassword>,
) -> Result<StatusCode, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    app.auth.verify_email(&b.token, &b.password).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// MFA tetap aktif setelah reset: login berikutnya tetap meminta faktor kedua. Cookie perangkat dipasang
/// supaya user bisa langsung login walau password-nya terus ditebak orang lain.
async fn reset_password(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<TokenPassword>,
) -> Result<Response, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    let done = app.auth.reset_password(&b.token, &b.password).await?;
    notify(done.user_id, "Password akun direset");
    let body = Json(serde_json::json!({ "recommend_mfa": done.recommend_mfa }));
    Ok(([(header::SET_COOKIE, device_cookie(&done.device_token))], body).into_response())
}
```

**Akun yang terus ditebak.** Perangkat yang pernah login tidak terpengaruh. Di perangkat baru, password yang benar pun dijawab 429 selama jedanya berjalan (15 menit, 1 jam, lalu 4 jam). Penebak yang tidak berhenti bisa membuat jeda itu terus berulang. Jalan keluarnya:

1. Saat login menjawab 429, tampilkan "Password salah atau terlalu banyak percobaan. Periksa lagi, coba beberapa saat lagi, atau reset password" beserta tautannya. Password salah bisa dijawab 429 walau akunnya tidak ditahan. Pesannya harus sama untuk semua email.
2. Reset password lewat email membuka jedanya dan membuat perangkat itu dikenal. User yang sudah memakai MFA tetap harus membuktikannya di login berikutnya.
3. Bila `recommend_mfa` bernilai `true`, akun itu belum memakai MFA. Setelah login, arahkan ke pendaftaran MFA (langkah 5), yang diverifikasi dengan token dari email aslinya.

Untuk menahan penebaknya lebih awal, pasang CAPTCHA di halaman login dan registrasi. Argus tidak menyediakannya.

Token ditaruh setelah `#` supaya tidak ikut terkirim ke server dan tidak tercatat di access log.

### Langkah 4: Login, refresh, dan MFA

`MfaRequired` berarti user **belum login**. Kirim challenge ke klien, lalu tunggu jawabannya di `/login/mfa`.

```rust
#[derive(serde::Deserialize)]
struct LoginBody { email: String, password: String }

const REFRESH_COOKIE: &str = "__Secure-refresh";

fn refresh_cookie(value: &str, max_age: u32) -> String {
    format!("{REFRESH_COOKIE}={value}; HttpOnly; Secure; SameSite=Strict; Path=/auth; Max-Age={max_age}")
}

const DEVICE_COOKIE: &str = "__Secure-device";

/// Disimpan setahun, juga setelah logout: dengan ini orang lain yang menebak password tidak bisa menahan
/// perangkat user. Bukan pengganti password atau MFA.
fn device_cookie(value: &str) -> String {
    format!("{DEVICE_COOKIE}={value}; HttpOnly; Secure; SameSite=Strict; Path=/auth; Max-Age=31536000")
}

/// `device_token` kosong setelah refresh: cookie perangkat yang lama dibiarkan.
fn session_cookies(t: &TokenPair) -> AppendHeaders<Vec<(HeaderName, String)>> {
    let device = t.device_token.as_deref().map(device_cookie);
    let cookies = [Some(refresh_cookie(&t.refresh_token, 604_800)), device];
    AppendHeaders(cookies.into_iter().flatten().map(|c| (header::SET_COOKIE, c)).collect())
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    cookies.split("; ").find_map(|c| c.strip_prefix(name)?.strip_prefix('='))
}

/// Access token di body (simpan di memori, bukan localStorage), refresh token di cookie.
fn session_response(t: TokenPair) -> Response {
    let body = Json(serde_json::json!({ "access_token": t.access_token, "expires_in": t.expires_in }));
    (session_cookies(&t), body).into_response()
}

fn login_response(outcome: LoginOutcome) -> Response {
    match outcome {
        LoginOutcome::Success(tokens) => session_response(tokens),
        LoginOutcome::MfaRequired(challenge) => Json(serde_json::json!({ "mfa_required": challenge })).into_response(),
    }
}

/// Untuk 401 tampilkan "email/password salah atau email belum diverifikasi".
async fn login(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<LoginBody>,
) -> Result<Response, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    Ok(login_response(app.auth.login(&b.email, &b.password, cookie(&headers, DEVICE_COOKIE)).await?))
}

/// Body salah satu dari:
///   {"token": "...", "method": "totp", "code": "123456"}
///   {"token": "...", "method": "recovery_code", "code": "abcd-efgh-jkmn-pqrs"}
///   {"token": "...", "method": "passkey", "credential": {...}}
async fn login_mfa(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(proof): Json<MfaProof>,
) -> Result<Response, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    Ok(session_response(app.auth.complete_mfa(&proof).await?))
}

async fn refresh(State(app): State<App>, headers: HeaderMap) -> Result<Response, ApiError> {
    let token = cookie(&headers, REFRESH_COOKIE).ok_or(ApiError(ArgusErr::UNAUTHENTICATED))?;
    Ok(session_response(app.auth.refresh(token).await?))
}

/// Menghapus cookie saja tidak cukup: sesinya harus dicabut di server.
async fn logout(State(app): State<App>, headers: HeaderMap) -> Result<Response, ApiError> {
    if let Some(token) = cookie(&headers, REFRESH_COOKIE) {
        app.auth.logout(token).await?;
    }
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, refresh_cookie("", 0))]).into_response())
}
```

Refresh dan logout tidak memakai `throttle_client`. Token-nya acak dan tidak bisa ditebak, sedangkan satu kantor di balik satu IP bisa melakukan banyak refresh.

Bila respons refresh hilang di jalan (sinyal putus), klien mengulang dengan token yang sudah terpakai. Argus tidak bisa membedakannya dari token curian, jadi sesinya diakhiri. Arahkan user ke halaman login saat refresh menjawab 401.

Di browser, dua tab yang melakukan refresh bersamaan akan mencabut sesinya, karena terlihat seperti token curian. Kunci agar hanya satu yang berjalan, lalu bagikan hasilnya:

```js
const channel = new BroadcastChannel("auth");
let accessToken = null, expiresAt = 0;
channel.onmessage = (e) => ({ accessToken, expiresAt } = e.data);

async function getAccessToken() {
  if (Date.now() < expiresAt - 30_000) return accessToken;
  return navigator.locks.request("auth-refresh", async () => {
    await new Promise((r) => setTimeout(r)); // terima dulu hasil dari tab lain
    if (Date.now() < expiresAt - 30_000) return accessToken;
    const r = await fetch("/auth/refresh", { method: "POST" });
    if (!r.ok) throw new Error("perlu login ulang");
    const body = await r.json();
    accessToken = body.access_token;
    expiresAt = Date.now() + body.expires_in * 1000;
    channel.postMessage({ accessToken, expiresAt });
    return accessToken;
  });
}
```

### Langkah 5: Pendaftaran MFA

MFA adalah pilihan user. Yang sudah mendaftar selalu diminta di setiap login, termasuk lewat SSO. Pendaftaran meminta password dan email terverifikasi, ditambah satu bukti di `mfa`:

- **Faktor pertama:** token yang dikirim ke email user. Panggil `/mfa/email-proof`, lalu halaman tautannya mengirim `{"token": "...", "method": "email"}`. Tanpa ini, pencuri password bisa memasang MFA miliknya dan mengunci pemilik akun.
- **Faktor berikutnya:** bukti dari faktor yang sudah ada, lewat `/mfa/challenge`.

Faktor pertama **mencabut semua sesi lama**, supaya pencuri yang sudah masuk ikut keluar. Perangkat yang mendaftar mendapat sesi pengganti di `MfaEnrolled::session`. Bila tidak dipasang, user harus login ulang.

```rust
#[derive(serde::Deserialize)]
struct ConfirmBody {
    /// `"password": "..."`, atau `"sso": "..."` untuk akun tanpa password (langkah 7).
    #[serde(flatten)]
    reauth: Reauth,
    mfa: Option<MfaProof>,
}

/// Panggil lebih dulu di setiap halaman yang butuh konfirmasi. `null` = user tidak memakai MFA.
async fn mfa_challenge(State(app): State<App>, headers: HeaderMap) -> Result<Json<Option<MfaChallenge>>, ApiError> {
    Ok(Json(app.auth.mfa_challenge(bearer(&headers)?).await?))
}

/// Untuk user TANPA MFA, sebelum mendaftarkan faktor pertama atau mengganti email. Token hanya boleh
/// keluar lewat email, dan hanya berlaku di sesi ini: buka tautannya di browser yang sama.
/// Satu tautan untuk satu perubahan: yang berikutnya butuh email baru, paling banyak 3 per 30 menit.
async fn email_proof(State(app): State<App>, headers: HeaderMap, Json(b): Json<ConfirmBody>) -> Result<&'static str, ApiError> {
    let proof = app.auth.request_email_proof(bearer(&headers)?, &b.reauth).await?;
    let body = format!("Bukan Anda yang meminta? Password Anda sudah diketahui orang lain: segera ganti. https://app.corp.id/confirm#{}", proof.token);
    send_in_background(proof.email, "Konfirmasi perubahan keamanan akun", body);
    Ok("Periksa email Anda.")
}

/// Tampilkan `otpauth_url` sebagai QR code yang dibuat di browser, bukan lewat layanan QR luar.
async fn totp_begin(State(app): State<App>, headers: HeaderMap, Json(b): Json<ConfirmBody>) -> Result<Json<TotpEnrollment>, ApiError> {
    Ok(Json(app.auth.begin_totp_enrollment(bearer(&headers)?, &b.reauth, b.mfa.as_ref()).await?))
}

#[derive(serde::Deserialize)]
struct TotpFinish { token: String, code: String, name: String }

/// `recovery_codes` dan sesi baru terisi hanya untuk faktor pertama. Tampilkan kodenya sekali dan
/// minta user menyimpannya. Klien mengganti access token-nya bila `access_token` ada di body.
fn enrolled_response(done: MfaEnrolled) -> Response {
    let mut body = serde_json::json!({ "factor_id": done.factor_id, "recovery_codes": done.recovery_codes });
    let Some(t) = done.session else { return Json(body).into_response() };
    body["access_token"] = t.access_token.clone().into();
    body["expires_in"] = t.expires_in.into();
    (session_cookies(&t), Json(body)).into_response()
}

/// Faktor pertama bisa dipasang siapa pun yang memegang kotak masuk user. Tautannya membatalkannya.
fn notify_enrolled(user_id: i64, subject: &'static str, done: &MfaEnrolled) {
    match &done.cancel_token {
        Some(t) => notify_with_link(user_id, subject, format!("Bukan Anda? Batalkan: https://app.corp.id/mfa/cancel#{t}")),
        None => notify(user_id, subject),
    }
}

/// Tanpa login: sesi pemiliknya sudah dicabut saat faktor itu dipasang. Halaman tautannya harus meminta
/// satu klik lagi, supaya pemindai email yang membuka tautan tidak membatalkannya.
async fn cancel_mfa(State(app): State<App>, Json(token): Json<String>) -> Result<&'static str, ApiError> {
    let user = app.auth.cancel_first_mfa(&token).await?;
    cancel_pending_withdrawals(user).await?;
    notify(user, "MFA dibatalkan dan semua perangkat dikeluarkan");
    Ok("Dibatalkan. Segera ganti password email dan password akun Anda, lalu hubungi kami.")
}

async fn totp_finish(State(app): State<App>, headers: HeaderMap, Json(b): Json<TotpFinish>) -> Result<Response, ApiError> {
    let user = app.auth.verify_token(bearer(&headers)?)?.sub;
    let done = app.auth.finish_totp_enrollment(bearer(&headers)?, &b.token, &b.code, &b.name).await?;
    notify_enrolled(user, "Aplikasi autentikator ditambahkan", &done);
    Ok(enrolled_response(done))
}

async fn passkey_begin(State(app): State<App>, headers: HeaderMap, Json(b): Json<ConfirmBody>) -> Result<Json<PasskeyEnrollment>, ApiError> {
    Ok(Json(app.auth.begin_passkey_enrollment(bearer(&headers)?, &b.reauth, b.mfa.as_ref()).await?))
}

#[derive(serde::Deserialize)]
struct PasskeyFinish { token: String, credential: serde_json::Value, name: String }

async fn passkey_finish(State(app): State<App>, headers: HeaderMap, Json(b): Json<PasskeyFinish>) -> Result<Response, ApiError> {
    let user = app.auth.verify_token(bearer(&headers)?)?.sub;
    let done = app.auth.finish_passkey_enrollment(bearer(&headers)?, &b.token, &b.credential, &b.name).await?;
    notify_enrolled(user, "Passkey ditambahkan", &done);
    Ok(enrolled_response(done))
}

/// Kode lama mati dan semua sesi dicabut, karena kodenya mungkin sudah dipakai orang lain.
/// Bila gagal di tengah jalan, user harus login lagi, dan kode barunya bisa hilang: minta ia mengulang.
async fn recovery_codes(State(app): State<App>, headers: HeaderMap, Json(b): Json<ConfirmBody>) -> Result<Response, ApiError> {
    let user = app.auth.verify_token(bearer(&headers)?)?.sub;
    let new = app.auth.regenerate_recovery_codes(bearer(&headers)?, &b.reauth, b.mfa.as_ref()).await?;
    notify(user, "Kode pemulihan diganti");
    let t = new.session;
    let body = serde_json::json!({ "recovery_codes": new.recovery_codes, "access_token": t.access_token, "expires_in": t.expires_in });
    Ok((session_cookies(&t), Json(body)).into_response())
}
```

Token pendaftaran hanya bisa diselesaikan dari sesi yang memulainya. Kode TOTP yang salah di `/mfa/totp/finish` ikut dihitung (429 setelah 10 kali).

Sisi browser untuk passkey:

```js
// mendaftar: `options` dari /mfa/passkey/begin
const created = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey),
});
// kirim { token, credential: created.toJSON(), name: "Laptop kantor" }

// login atau konfirmasi: `challenge.passkey_options`
const got = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(challenge.passkey_options.publicKey),
});
// kirim { token: challenge.token, method: "passkey", credential: got.toJSON() }
```

Tersedia juga `mfa_status` dan `remove_mfa_factor`. `remove_mfa_factor` mencabut semua sesi dan mengembalikan `TokenPair` baru untuk perangkat ini: kirim lewat `session_response` dan panggil `notify`, seperti `change_password`. Untuk mewajibkan MFA bagi peran tertentu, tolak aksesnya selama `mfa_status(user_id).factors` kosong, seperti untuk admin di langkah 8.

### Langkah 6: Perintah sensitif

Withdraw, ganti rekening tujuan, dan pembuatan API key selalu meminta password lagi (atau konfirmasi di IdP untuk akun SSO), ditambah MFA bila user memakainya. Panggil `confirm_action` di request yang **sama** dengan perintahnya, tepat sebelum dijalankan.

```rust
#[derive(serde::Deserialize)]
struct WithdrawBody { amount: String, destination: String, confirm: ConfirmBody }

async fn withdraw(State(app): State<App>, headers: HeaderMap, Json(b): Json<WithdrawBody>) -> Result<StatusCode, ApiError> {
    let claims = app
        .auth
        .confirm_action(bearer(&headers)?, &b.confirm.reauth, b.confirm.mfa.as_ref())
        .await?; // Err apa pun = perintah TIDAK dijalankan
    if app.auth.security_hold(claims.sub).await? {
        // Tampilkan "withdraw ditahan sampai 24 jam setelah perubahan keamanan akun".
        return Ok(StatusCode::LOCKED);
    }
    run_withdraw(claims.sub, &b.amount, &b.destination).await?;
    Ok(StatusCode::NO_CONTENT)
}
```

Ganti password dan email sudah meminta password dan MFA, jadi tidak perlu `confirm_action` lagi. Untuk ganti email, user tanpa MFA mengisi `mfa` dengan bukti dari alamat **lama** (`/mfa/email-proof`):

```rust
#[derive(serde::Deserialize)]
struct ChangePasswordBody { password: String, new_password: String, mfa: Option<MfaProof> }

/// Semua sesi dicabut; perangkat ini mendapat sesi baru.
async fn change_password(State(app): State<App>, headers: HeaderMap, Json(b): Json<ChangePasswordBody>) -> Result<Response, ApiError> {
    let user = app.auth.verify_token(bearer(&headers)?)?.sub;
    let tokens = app
        .auth
        .change_password(bearer(&headers)?, &b.password, &b.new_password, b.mfa.as_ref())
        .await?;
    notify(user, "Password akun diganti");
    Ok(session_response(tokens))
}

#[derive(serde::Deserialize)]
struct ChangeEmailBody { new_email: String, confirm: ConfirmBody }

/// Tautan dikirim ke alamat BARU dan hanya berlaku untuk sesi ini: minta user membukanya di browser
/// yang sama tanpa logout. Setelah berganti, tautan SSO lama dilepas.
/// Respons sama walau alamatnya sudah dipakai.
async fn change_email(State(app): State<App>, headers: HeaderMap, Json(b): Json<ChangeEmailBody>) -> Result<&'static str, ApiError> {
    let new_email = normalize_email(&b.new_email)?;
    let token = app
        .auth
        .request_email_change(bearer(&headers)?, &b.confirm.reauth, &new_email, b.confirm.mfa.as_ref())
        .await?;
    if let Some(token) = token {
        send_in_background(new_email, "Konfirmasi email baru", format!("https://app.corp.id/email#{token}"));
    }
    Ok("Periksa kotak masuk alamat baru Anda.")
}
```

- **Jangan lewatkan `security_hold`.** Orang yang memegang laptop dengan email terbuka bisa mereset password, atau mendaftarkan TOTP miliknya di akun Google, lalu lolos `confirm_action`. Masa tahan memberi pemilik waktu membaca pemberitahuan dan membatalkannya. Lamanya diatur lewat `limits.security_hold` (1 jam sampai 7 hari, default 24 jam). Periksa juga sebelum rekening tujuan diganti.
- Pencuri itu juga bisa menghapus pemberitahuannya. Kirim lewat jalur kedua (push atau SMS) bila Anda punya, dan sediakan cara menghubungi admin.
- Jangan menyimpan hasil konfirmasi untuk perintah berikutnya.
- User tanpa MFA yang kehilangan akses ke email lamanya tidak bisa mengganti email sendiri. Admin harus memastikan identitasnya dulu.
- 403 dari `confirm_action` untuk akun SSO berarti ia mengirim password, atau IdP-nya tidak membuktikan login baru dan ia belum memakai MFA. Tampilkan alur di langkah 7, dan arahkan mendaftarkan MFA.
- Satu kode TOTP hanya berlaku sekali. User yang baru login dengan TOTP menunggu kode berikutnya, paling lama 30 detik.
- Untuk perintah berisiko yang tidak butuh konfirmasi, seperti deposit, pakai `verify_token_strict`.

### Langkah 7: SSO

Isi `oidc: Some(google_sso()?)` di langkah 1. Alurnya:

1. Tombol login memanggil `/auth/sso/start`, lalu browser dibuka ke `url` dari responsnya.
2. Google mengembalikan user ke halaman frontend Anda di `/auth/callback`.
3. Halaman itu mengirim `code` dan `state` dari query string ke `/auth/sso/finish`, lalu menghapusnya dari URL dengan `history.replaceState`. Responsnya sama dengan `/auth/login`.

```rust
fn google_sso() -> Result<OidcConfig, ArgusErr> {
    Ok(OidcConfig::google(secret("GOOGLE_CLIENT_ID")?, secret("GOOGLE_CLIENT_SECRET")?, "https://app.corp.id/auth/callback".into())
        .with_allowed_domains(vec!["corp.id".into()]))
}

const SSO_COOKIE: &str = "__Secure-sso";

fn sso_cookie(value: &str, max_age: u32) -> String {
    format!("{SSO_COOKIE}={value}; HttpOnly; Secure; SameSite=Lax; Path=/auth; Max-Age={max_age}")
}

async fn sso_start(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    let (url, session) = app.auth.oidc_authorization_url().await?;
    let cookie = sso_cookie(&session.csrf_state, 600);
    save_sso(session).await?;
    Ok(([(header::SET_COOKIE, cookie)], Json(serde_json::json!({ "url": url }))).into_response())
}

#[derive(serde::Deserialize)]
struct SsoFinish { code: String, state: String }

/// Sesinya dicari lewat cookie, bukan lewat `state` dari body: hanya browser yang memulai login yang
/// boleh menyelesaikannya. Tanpa itu, penyerang bisa membuat korban login ke akun penyerang.
async fn sso_finish(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<SsoFinish>,
) -> Result<Response, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    let started = cookie(&headers, SSO_COOKIE).ok_or(ApiError(ArgusErr::UNAUTHENTICATED))?;
    let session = take_sso(started).await?.ok_or(ApiError(ArgusErr::UNAUTHENTICATED))?;
    let sso = app.auth.oidc_callback(&b.code, &b.state, &session, cookie(&headers, DEVICE_COOKIE)).await?;
    if sso.outcome == SsoOutcome::Reclaimed {
        // Akun ini mungkin dibuat orang lain memakai email korban: semua data buatannya harus dihapus.
        mark_cleanup(sso.user_id).await?;
    }
    // Dipanggil di SETIAP login SSO: pembersihan yang gagal diulang di sini.
    run_pending_cleanup(sso.user_id).await?;
    Ok(login_response(sso.login))
}
```

`Reclaimed` hanya dilaporkan **sekali**; login berikutnya bernilai `Existing`. Karena itu catat dulu lewat `mark_cleanup`, dan jangan berikan sesi sebelum pembersihannya berhasil. Jika `mark_cleanup` sendiri gagal, satu-satunya jejak adalah event `sso_account_reclaimed` di log: cocokkan event itu dengan pembersihan yang selesai.

Argus tidak bisa melihat apakah user memakai MFA di Google. Wajibkan 2-Step Verification di admin Google Workspace.

**Konfirmasi untuk akun tanpa password.** Akun SSO tidak punya password untuk `confirm_action`. Sebagai gantinya user membuktikan dirinya lagi di IdP. `/auth/sso/reauth/start` memberi `url`, lalu `/auth/callback` mengirim `code` dan `state` ke `/auth/sso/reauth/finish`. Responsnya diisikan sebagai `"sso"` di `ConfirmBody`:

```rust
const REAUTH_COOKIE: &str = "__Secure-sso-reauth";

async fn sso_reauth_start(State(app): State<App>, headers: HeaderMap) -> Result<Response, ApiError> {
    let (url, reauth) = app.auth.oidc_reauth_url(bearer(&headers)?).await?;
    let cookie = format!("{REAUTH_COOKIE}={}; HttpOnly; Secure; SameSite=Lax; Path=/auth; Max-Age=600", reauth.csrf_state());
    save_reauth(reauth).await?;
    Ok(([(header::SET_COOKIE, cookie)], Json(serde_json::json!({ "url": url }))).into_response())
}

/// 401 bila user memilih akun Google yang lain.
async fn sso_reauth_finish(State(app): State<App>, headers: HeaderMap, Json(b): Json<SsoFinish>) -> Result<Json<serde_json::Value>, ApiError> {
    let started = cookie(&headers, REAUTH_COOKIE).ok_or(ApiError(ArgusErr::UNAUTHENTICATED))?;
    let reauth = take_reauth(started).await?.ok_or(ApiError(ArgusErr::UNAUTHENTICATED))?;
    let proof = app.auth.oidc_reauth_finish(bearer(&headers)?, &b.code, &b.state, &reauth).await?;
    Ok(Json(serde_json::json!({ "sso": proof }))) // berlaku 5 menit, sekali pakai, hanya untuk sesi ini
}
```

- Perpindahan ke Google memuat ulang halaman, jadi access token di memori hilang. Klien mengambilnya lagi lewat `/auth/refresh` sebelum memanggil `finish`, dan menyimpan isi formulir withdraw-nya di `sessionStorage`.
- **Dengan Google, user harus memakai MFA Argus untuk withdraw.** Google tidak bisa dipaksa meminta login ulang: siapa pun yang memegang laptop dengan sesi Google terbuka cukup mengeklik. Karena itu bukti dari Google hanya diterima bersama TOTP atau passkey, dan tanpa itu `confirm_action` menjawab 403. Kecuali Anda mengaktifkan "Session age claims" di Google Auth Platform dan aplikasinya sudah diverifikasi Google: user yang baru saja login di Google lalu cukup dengan itu.
- IdP lain diminta login ulang (`prompt=login`, `max_age=0`) dan harus mengirim `auth_time` yang baru.
- Akun yang punya password tetap harus memakai password.
- Mendaftarkan faktor MFA pertama butuh dua kali ke IdP: sekali untuk `/mfa/email-proof`, sekali untuk memulai pendaftarannya.

**Aplikasi yang mewajibkan SSO:** isi `sso_only: true`. Registrasi, login password, reset, ganti password, dan ganti email dijawab 403, juga untuk akun yang masih menyimpan password lama, dan semua konfirmasi memakai IdP. Route-nya tidak perlu dipasang.

### Langkah 8: Endpoint admin

```rust
/// Admin tanpa MFA ditolak. Ini lapisan kedua: MFA didaftarkan SEBELUM hak admin diberikan.
async fn require_admin(app: &App, headers: &HeaderMap) -> Result<Claims, ApiError> {
    let claims = app.auth.verify_token_strict(bearer(headers)?).await?;
    if !is_admin(claims.sub).await? || app.auth.mfa_status(claims.sub).await?.factors.is_empty() {
        return Err(ApiError(ArgusErr::FORBIDDEN));
    }
    Ok(claims)
}

/// Untuk perintah yang mengubah akun orang lain: token admin yang dicuri saja tidak cukup.
async fn confirm_admin(app: &App, headers: &HeaderMap, confirm: &ConfirmBody) -> Result<Claims, ApiError> {
    require_admin(app, headers).await?;
    Ok(app.auth.confirm_action(bearer(headers)?, &confirm.reauth, confirm.mfa.as_ref()).await?)
}

/// Karyawan keluar. Aman diulang: bila gagal di tengah jalan, panggil lagi sampai berhasil.
async fn offboard(
    State(app): State<App>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    Json(confirm): Json<ConfirmBody>,
) -> Result<StatusCode, ApiError> {
    let admin = confirm_admin(&app, &headers, &confirm).await?;
    app.auth.offboard_user(user_id).await?; // akun mati, password, sesi, dan MFA dihapus
    delete_app_data(user_id).await?; // API key, webhook, keanggotaan tim
    tracing::info!(admin = admin.sub, user_id, "user offboarded");
    Ok(StatusCode::NO_CONTENT)
}

/// Kehilangan perangkat DAN kode pemulihan. Pastikan identitasnya lewat tatap muka atau video call.
async fn reset_mfa(
    State(app): State<App>,
    headers: HeaderMap,
    Path(user_id): Path<i64>,
    Json(confirm): Json<ConfirmBody>,
) -> Result<StatusCode, ApiError> {
    let admin = confirm_admin(&app, &headers, &confirm).await?;
    app.auth.reset_mfa(user_id).await?;
    tracing::info!(admin = admin.sub, user_id, "mfa reset by admin");
    Ok(StatusCode::NO_CONTENT)
}

/// Ikut meminta konfirmasi: dengan token admin curian saja, penyerang bisa terus membuka ban IP-nya.
async fn unban(
    State(app): State<App>,
    headers: HeaderMap,
    Path(ip): Path<IpAddr>,
    Json(confirm): Json<ConfirmBody>,
) -> Result<StatusCode, ApiError> {
    let admin = confirm_admin(&app, &headers, &confirm).await?;
    app.auth.unban_client(&ip.to_string()).await?;
    tracing::info!(admin = admin.sub, %ip, "client unbanned");
    Ok(StatusCode::NO_CONTENT)
}
```

- **Urutan membuat admin:** minta orangnya mendaftarkan MFA, pastikan `mfa_status(user_id).factors` terisi dan memang miliknya (tanyakan langsung), baru berikan hak admin. Bila urutannya dibalik, orang yang menguasai password dan email calon admin bisa memasang MFA-nya sendiri.
- Cabut hak admin sebelum `reset_mfa` pada akun admin, dan berikan lagi setelah ia mendaftar ulang.
- Menonaktifkan akun di Google **tidak** mengeluarkan orangnya dari aplikasi. Masukkan `offboard` ke prosedur HR.
- Pakai `offboard_user`, bukan `Users::delete`. Akun yang dihapus bisa didaftarkan lagi, dan `auto_provision` akan membuatkannya akun baru.
- Bila orangnya kembali, set `is_active = true`. Password dan MFA dibuat ulang olehnya, sedangkan SSO langsung berfungsi.

### Langkah 9: Pemberitahuan ke user

Email ini adalah satu-satunya tanda bagi pemilik sah bila akunnya sedang diambil alih. Kirim setelah `reset_password`, `change_password`, `finish_totp_enrollment`, `finish_passkey_enrollment`, `regenerate_recovery_codes`, `remove_mfa_factor`, dan `confirm_email_change`. Contoh di langkah 3, 5, dan 6 memanggil `notify`. Untuk ganti email, kirim ke alamat **lama**. Untuk faktor MFA pertama, sertakan tautan pembatalan dari `cancel_token` (langkah 5).

`on_alert` di langkah 1 memberi tahu user bila seseorang memasukkan password yang benar dari perangkat tak dikenal lalu gagal di MFA. Paling banyak sekali sehari per user.

Halaman tautan ganti email harus mengirim access token dari sesi yang memintanya. Tanpa syarat itu, seseorang bisa mengirim tautan dari akunnya sendiri ke orang lain, lalu tetap memegang akses SSO ke akun yang dipakai korban:

```rust
async fn confirm_email_change(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(token): Json<String>,
) -> Result<StatusCode, ApiError> {
    app.auth.throttle_client(&client_ip(&app, peer, &headers)).await?;
    let changed = app.auth.confirm_email_change(bearer(&headers)?, &token).await?;
    send_in_background(changed.old_email, "Email akun diganti", "Bukan Anda? Hubungi kami segera.".into());
    // Alamat barunya tadi dipegang akun yang tidak pernah diverifikasi; akun itu sudah dihapus.
    if let Some(id) = changed.released_user_id {
        delete_app_data(id).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}
```

### Langkah 10: Pembersihan terjadwal

```rust
#[derive(Clone)]
struct PurgeExpired(Arc<Iris>);

#[async_trait::async_trait]
impl Worker for PurgeExpired {
    async fn execute(&self) -> Result<(), ArgusErr> {
        self.0.token_store().purge_expired().await?;
        self.0.rate_limiter().purge_expired().await?;
        // Akun yang emailnya tidak pernah diverifikasi. Hanya bila `require_verified_email` aktif.
        self.0.user_repository().purge_unverified(Duration::from_secs(7 * 86_400)).await?;
        Ok(())
    }

    fn get_schedule(&self) -> Box<str> {
        "0 0 3 * * *".into() // setiap hari 03:00 UTC
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    argus::logs::log::start_tracing("info"); // termasuk target argus::security
    let iris = Arc::new(Iris::connect(Backend::Postgres).await?);
    iris.run_migrations().await?;
    let app = App { auth: Arc::new(build_auth(&iris).await?), proxy: Some("10.0.0.1".parse()?) };

    let mut supervisor = Supervisor::new();
    supervisor.activate_worker(PurgeExpired(iris.clone()))?;
    tokio::spawn(supervisor.start());

    let confirmed = Router::new()
        .route("/auth/password", post(change_password))
        .route("/auth/email", post(change_email))
        .route("/mfa/cancel", post(cancel_mfa))
        .route("/mfa/email-proof", post(email_proof))
        .route("/mfa/totp/begin", post(totp_begin))
        .route("/mfa/totp/finish", post(totp_finish))
        .route("/mfa/passkey/begin", post(passkey_begin))
        .route("/mfa/passkey/finish", post(passkey_finish))
        .route("/mfa/recovery-codes", post(recovery_codes))
        .route("/withdraw", post(withdraw))
        .route("/admin/users/{id}/offboard", post(offboard))
        .route("/admin/users/{id}/reset-mfa", post(reset_mfa))
        .route("/admin/unban/{ip}", post(unban))
        .route_layer(from_fn_with_state(app.clone(), throttle));
    let router = Router::new()
        .merge(confirmed)
        .route("/auth/register", post(register))
        .route("/auth/verify", post(verify_email))
        .route("/auth/verify/resend", post(resend_verification))
        .route("/auth/forgot", post(forgot_password))
        .route("/auth/reset", post(reset_password))
        .route("/auth/login", post(login))
        .route("/auth/login/mfa", post(login_mfa))
        .route("/auth/sso/start", post(sso_start))
        .route("/auth/sso/finish", post(sso_finish))
        .route("/auth/sso/reauth/start", post(sso_reauth_start))
        .route("/auth/sso/reauth/finish", post(sso_reauth_finish))
        .route("/auth/refresh", post(refresh))
        .route("/auth/logout", post(logout))
        .route("/auth/email/confirm", post(confirm_email_change))
        .route("/mfa/challenge", post(mfa_challenge))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    // tanpa `into_make_service_with_connect_info`, IP klien tidak tersedia
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
```

### Langkah 11: Log dan alert

Semua kejadian keamanan ditulis di target `argus::security` dengan id user, tanpa email atau token. `login_throttled` ditulis sekali per jeda dan `mfa_throttled` sekali per jendela 15 menit, bukan per percobaan. Simpan terpisah dari log biasa, dan pasang alert untuk:

| `event` | Artinya |
|---|---|
| `refresh_token_reused` | Refresh token kemungkinan dicuri; sesinya sudah dicabut |
| `login_throttled`, `mfa_throttled` | Password atau kode MFA suatu akun sedang ditebak. `mfa_throttled` berarti password-nya sudah diketahui. `scope` bernilai `reauth` atau `mfa-confirm` berarti penebaknya memegang sesi yang hidup, dan `login-device` berarti perangkat yang pernah login |
| `password_ops_limited` | Satu akun atau perangkat memakai operasi password lebih dari 30 kali dalam 15 menit, walau password-nya benar |
| `mfa_enrollment_cancelled` | Pemilik menekan "bukan saya" setelah faktor MFA pertama dipasang. Anggap akunnya sempat dibobol |
| `mfa_guessing` | Setiap 10 kode TOTP salah, juga bila penebaknya pelan dan tidak pernah kena `mfa_throttled`. Password akun itu sudah diketahui orang lain |
| `mfa_failed` | Password benar tetapi MFA salah. Satu kali biasanya salah ketik; alert bila berulang di satu `user_id` atau muncul di banyak akun |
| `public_logins_limited` | Batas global tercapai: serangan dari banyak IP, atau batasnya terlalu kecil untuk trafik Anda |
| `sso_reauth_wrong_identity` | Konfirmasi memakai akun IdP yang bukan milik user itu |
| `mfa_unlocked_by_reset` | Kunci TOTP dibuka oleh reset password |
| `sso_identity_linked` | Identitas SSO ditautkan setelah MFA; password lamanya dihapus |
| `sso_account_reclaimed` | Akun diambil alih pemilik email. Pastikan data aplikasinya sudah dibersihkan |
| `client_banned` | Satu IP terus menyerang |
| `recovery_code_used`, `mfa_reset`, `mfa_removed` | Perlindungan MFA suatu akun berubah |
| `user_offboarded` | Cocokkan dengan data HR |

Login SSO user ber-MFA tercatat sebagai `sso_identity_verified`, lalu `login_succeeded` setelah MFA selesai. `sso_login_succeeded` hanya untuk login SSO yang langsung mendapat sesi.

---

## Requirements

- Rust edition 2024
- Tokio async runtime

---

## License

[MIT](LICENSE)
