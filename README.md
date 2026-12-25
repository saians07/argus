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
| `auth` | Authentication framework — email/password, Google SSO, JWT RS256 |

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

Implement the `Worker` trait on any `Clone`-able struct. `get_schedule` returns a standard cron expression.

```rust
use argus::schedulers::scheduler::{Supervisor, Worker};
use std::error::Error;

type DynError = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
struct CleanupWorker {
    target_dir: String,
}

#[async_trait::async_trait]
impl Worker for CleanupWorker {
    async fn execute(&self) -> Result<(), DynError> {
        println!("Cleaning up {}", self.target_dir);
        Ok(())
    }

    fn get_schedule(&self) -> String {
        "0 0 * * * *".into() // every hour
    }
}
```

### Register and Start

```rust
#[tokio::main]
async fn main() {
    let mut supervisor = Supervisor::new();

    supervisor.activate_worker(CleanupWorker {
        target_dir: "/tmp/cache".into(),
    });

    supervisor.start().await; // blocks; runs workers indefinitely
}
```

Multiple workers can be registered before calling `start`:

```rust
let mut supervisor = Supervisor::new();
supervisor.activate_worker(CleanupWorker { target_dir: "/tmp/cache".into() });
supervisor.activate_worker(ReportWorker { recipient: "ops@example.com".into() });
supervisor.start().await;
```

---

## Modules

### `errors` *(always on)*

Custom error enum for the Argus ecosystem.

```rust
use argus::errors::ArgusErr;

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

### `logs` *(feature: `log`)*

Thin wrappers around `tracing` with a `chrono`-formatted local timestamp.

```rust
use argus::logs;

logs::start_tracing("my_app=info");

log_info!("server started on port {}", 8080);
log_warn!("retrying in {}s", delay);
log_error!("job failed: {}", err);

// with a request ID prefix (uses first 8 chars)
log_info_with_ids!(request_id, "processing item {}", id);
```

Available macros: `log_info!`, `log_warn!`, `log_debug!`, `log_error!`,
`log_info_with_ids!`, `log_warning_with_ids!`, `log_debug_with_ids!`, `log_error_with_ids!`

### `schedulers` *(feature: `scheduler`)*

Cron-based background workers backed by [apalis-cron](https://github.com/apalis-dev/apalis).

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
| JWT (RS256) | Access tokens signed with RSA private key, verified with public key |
| Refresh token rotation | Opaque refresh tokens stored in DB, automatically rotated on each use |

**Add to `Cargo.toml`:**

```toml
argus = { path = "path/to/argus", features = ["auth"] }
async-trait = "0.1"
tokio = { version = "1", features = ["full"] }
```

**Implement the two storage traits** (atau pakai `IrisUserRepository` / `IrisTokenStore` dari Iris):

```rust
use argus::auth::{UserRepository, TokenStore, AuthUser, StoredToken};
use argus::errors::ArgusErr;
use async_trait::async_trait;
use chrono::{DateTime, Utc};

#[async_trait]
impl UserRepository for MyUserRepo {
    async fn find_by_id(&self, id: i64) -> Result<Option<AuthUser>, ArgusErr> { todo!() }
    async fn find_by_email(&self, email: &str) -> Result<Option<AuthUser>, ArgusErr> { todo!() }
    // Registrasi password: email_verified HARUS false.
    // Dengan soft delete: UNIQUE hanya untuk baris yang belum dihapus, sejalan dengan find_by_email.
    async fn create(&self, email: &str, fullname: &str, password_hash: &str) -> Result<AuthUser, ArgusErr> { todo!() }
    // SSO: identitas disimpan sebagai (issuer, subject), bukan email.
    async fn find_by_identity(&self, issuer: &str, subject: &str) -> Result<Option<AuthUser>, ArgusErr> { todo!() }
    // User baru + identitas dalam SATU transaksi; email_verified = true, password_hash kosong.
    async fn create_with_identity(&self, email: &str, fullname: &str, issuer: &str, subject: &str) -> Result<AuthUser, ArgusErr> { todo!() }
    // Wajib UNIQUE(issuer, subject) dan UNIQUE(user_id, issuer).
    // Dalam transaksi yang SAMA, kosongkan password_hash (anti pre-hijacking). Argus lalu mencabut semua sesi.
    async fn link_identity(&self, user_id: i64, issuer: &str, subject: &str) -> Result<(), ArgusErr> { todo!() }
    // Ambil alih akun yang emailnya BELUM terverifikasi, dalam satu transaksi dan hanya jika masih
    // belum terverifikasi: kosongkan password_hash, set email_verified, tautkan identitas.
    async fn claim_unverified_with_identity(&self, user_id: i64, issuer: &str, subject: &str) -> Result<(), ArgusErr> { todo!() }
    // Atomik: UPDATE users SET password_hash = $2, email_verified = true
    //   WHERE id = $1 AND NOT email_verified AND is_active. true = ada baris yang berubah.
    async fn verify_email_with_password(&self, user_id: i64, password_hash: &str) -> Result<bool, ArgusErr> { todo!() }
}

#[async_trait]
impl TokenStore for MyTokenStore {
    // `token` adalah hash SHA-256 refresh token, bukan token mentah.
    // Membuat family (satu sesi login) bila belum ada, dengan batas umur absolut `family_expires_at`.
    async fn store(&self, user_id: i64, family_id: &str, family_expires_at: DateTime<Utc>, token: &str, expires_at: DateTime<Utc>) -> Result<(), ArgusErr> { todo!() }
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
}
```

**Initialize and use:**

```rust
use argus::auth::{ArgusAuth, AuthConfig, JwtConfig};
use std::time::Duration;

let config = AuthConfig {
    jwt: JwtConfig {
        private_key_pem: std::fs::read_to_string("private.pem")?, // RSA >= 2048 bit
        public_key_pem: std::fs::read_to_string("public.pem")?,
        access_token_ttl: Duration::from_secs(900),     // maks. 1 jam
        refresh_token_ttl: Duration::from_secs(604800), // maks. 90 hari, per token
        session_max_lifetime: Duration::from_secs(2_592_000), // umur ABSOLUT sesi (30 hari), maks. 365 hari
        audience: "my-app".into(), // token dari app lain ditolak; tidak boleh memuat '#'
        issuer: "argus".into(),
    },
    oidc: None, // atau Some(OidcConfig::google(client_id, client_secret, redirect_uri))
    max_concurrent_password_ops: 4, // batas hash/verify Argon2 paralel (1..=64)
    require_verified_email: true,   // login/refresh butuh email terverifikasi (login 401, refresh 403 bila belum)
    email_verification_ttl: Duration::from_secs(86400), // maks. 7 hari
};

let auth = ArgusAuth::new(config, my_user_repo, my_token_store).await?;

// Registrasi: respons HTTP HARUS identik untuk semua hasil (anti-enumerasi)
match auth.register("user@example.com", "correct-horse-battery", "Alice").await? {
    Registration::Created { email, verification_token }
    | Registration::AwaitingVerification { email, verification_token } => { /* kirim tautan berisi verification_token ke `email` */ }
    Registration::AlreadyRegistered { email } => { /* kirim email "seseorang mencoba mendaftar dengan alamat ini" */ }
}
// Halaman tautan meminta password: hanya pembuka tautan yang terbukti pemilik email
auth.verify_email(&token_dari_tautan, "correct-horse-battery").await?; // sekali pakai; 401 bila invalid/kedaluwarsa/terpakai
let resend = auth.request_email_verification(email).await?; // Some(token) hanya untuk akun aktif yang belum terverifikasi
let tokens = auth.login("user@example.com", "correct-horse-battery").await?; // 401 juga bila email belum terverifikasi
let claims = auth.verify_token(&tokens.access_token)?;  // 401 jika tidak valid
let tokens = auth.refresh(&tokens.refresh_token).await?; // rotasi
auth.logout(&tokens.refresh_token).await?;               // cabut seluruh sesi (family)
auth.revoke_all_sessions(user_id).await?;                // cabut semua sesi user
```

**Google SSO flow** (state, nonce, dan PKCE S256 ditangani Argus):

```rust
// 1. Mulai: simpan `session` di cookie bertanda tangan / session server-side
let (url, session) = auth.oidc_authorization_url()?;

// 2. Callback: `code` dan `state` dari query string
let login = auth.oidc_callback(&code, &state, &session).await?;
if login.outcome == SsoOutcome::Reclaimed {
    // WAJIB: akun ini mungkin dibuat squatter. Hapus data aplikasi milik login.user_id
    // yang dibuat sebelum ini (profil, API key, webhook, ...) dan beri tahu pemilik email.
}
let tokens = login.tokens;
```

Kebijakan akun SSO:
- email wajib `email_verified = true` di IdP; untuk Google, claim `hd` (hosted domain) wajib ada dan termasuk `allowed_domains` (`require_hosted_domain`, default aktif; akun Gmail pribadi dengan email berdomain perusahaan ditolak); issuer dan redirect URI wajib `https` (HTTP hanya untuk loopback);
- identitas disimpan sebagai `(issuer, sub)`; email hanya dipakai untuk menautkan **sekali** ke akun lokal yang emailnya sudah terverifikasi;
- akun lokal hasil registrasi password (email belum terverifikasi) **diambil alih** oleh pemilik email yang terbukti lewat IdP: password lama dihapus dan semua sesi lamanya dicabut. Ini mencegah squatting (orang lain mendaftar dengan email Anda lalu mengunci Anda). Argus tidak bisa membersihkan **data aplikasi** buatan squatter; `SsoOutcome::Reclaimed` memberi tahu kapan konsumen wajib membersihkannya dan mengabari pemilik email;
- untuk Google, pencocokan ke akun lokal lewat email hanya dilakukan bila Google berwenang atas alamat itu: `hd` sama dengan domain email (atau terdaftar di `allowed_domains`), atau alamatnya `@gmail.com`. Berlaku juga saat `allowed_domains` kosong. Akun Google pribadi beralamat `@corp.id` ditolak (403), jadi mantan karyawan tidak bisa mengambil alih akun;
- menautkan identitas ke akun terverifikasi juga **menghapus password lama dan mencabut semua sesi**, supaya penyerang yang mendaftar lebih dulu tidak tetap punya akses;
- akun baru **tidak** dibuat otomatis secara default. Aktifkan dengan `OidcConfig::google(..).with_allowed_domains(vec!["corp.id".into()]).with_auto_provision(true)` — auto-provisioning mewajibkan daftar domain;
- gerbang `email_verified` dan `allowed_domains` dicek sebelum login lewat identitas yang sudah tertaut: user yang email IdP-nya berubah domain atau jadi tidak terverifikasi akan ditolak (fail-closed).

**Keamanan bawaan:**
- Password minimal 12 **karakter** (maks. 1024 byte); pola lemah ditolak (<4 karakter unik, deret naik/turun, kata umum + angka/simbol). Tidak ada cek breached-password (HIBP). Argon2id dijalankan di `spawn_blocking` dengan batas konkurensi yang tetap berlaku walau request dibatalkan (permit dipegang closure), dan batas tunggu antrian 10 detik yang menghasilkan `503 UNAVAILABLE`; login tidak membocorkan keberadaan/status akun tanpa password yang benar; hash rusak di storage = 401.
- **Verifikasi email** dengan token JWT bertanda tangan (tanpa tabel tambahan, audience khusus sehingga tidak tertukar dengan access token, tanpa leeway). `register` tidak pernah error untuk email yang sudah ada, dan `login` menjawab 401 untuk akun yang belum terverifikasi, sehingga daftar-lalu-login tidak membocorkan email mana yang terdaftar. Syaratnya: `require_verified_email = true`, respons HTTP identik untuk semua varian `Registration`, dan pengiriman email dilakukan di background. Dengan `require_verified_email = false`, enumerasi lewat daftar-lalu-login **tidak bisa dicegah**. Sisa selisih waktu di dalam `register` hanya satu INSERT.
- **Squatting tanpa SSO:** pemilik email cukup mendaftar lagi (atau minta kirim ulang), lalu menetapkan password-nya sendiri di `verify_email`. Password pendaftar pertama tertimpa dan sesinya dicabut. Nama (`fullname`) dari pendaftar pertama tetap tersimpan, dan bila `require_verified_email = false` data aplikasi buatannya juga, jadi bersihkan setelah `verify_email`. Argus tidak mengirim email; konsumen yang mengirim `verification_token`. Untuk user lama (`email_verified = false`), set terverifikasi sebelum mengaktifkan `require_verified_email`.
- Email dinormalisasi (trim + lowercase) dan divalidasi bentuknya; nama maks. 200 karakter tanpa karakter kontrol.
- Refresh token disimpan sebagai hash SHA-256, dikonsumsi atomik, dan **pemakaian ulang token lama mencabut seluruh sesi** (family). Klien yang mengirim refresh ganda paralel akan kehilangan sesinya.
- Sesi punya **umur absolut** (`session_max_lifetime`) yang tidak bergeser saat rotasi.
- Logout/revoke yang berjalan bersamaan dengan refresh tidak bisa kalah: `consume` menolak family yang dicabut, dan Argus memeriksa tombstone lagi setelah `consume` dan setelah `store()`. Pemakaian ulang token dicatat (`tracing::warn!` dengan `user_id`).
- **Retensi:** baris token dan family yang sudah dipakai/dicabut harus disimpan minimal sampai `family_expires_at`; deteksi reuse bergantung padanya. Purge hanya family yang sudah lewat `family_expires_at`.
- `refresh()` menolak user nonaktif dan mencabut semua sesinya. Setelah menyimpan sesi, Argus membaca ulang user: login yang berbalapan dengan deaktivasi atau ganti password dibatalkan.
- `ArgusAuth::new` menolak audience/issuer kosong, TTL di luar batas, RSA < 2048 bit, dan pasangan key yang tidak cocok.
- JWT memuat `iss`, `aud`, `jti`; leeway 30 detik. Access token stateless: tetap valid sampai `exp` setelah logout — TTL maksimal 1 jam, atau denylist `jti` bila perlu cabut instan.
- `Debug` untuk `AuthUser`, `StoredToken`, dan `OidcSession` menyamarkan hash/token/rahasia sehingga aman dari `tracing::debug!(?x)`.
- **Rate limiting tidak termasuk** — pasang di layer HTTP konsumen (per IP dan per email).
- **Kirim ulang email verifikasi WAJIB dibatasi oleh konsumen.** `register` dan `request_email_verification` tidak punya cooldown: tiap panggilan untuk email yang belum terverifikasi menghasilkan token baru, sehingga tanpa batas siapa pun bisa membanjiri kotak masuk korban lewat server Anda. Batasi **pengiriman** per alamat email (gabungan kedua endpoint, mis. 1 per menit dan 5 per hari) dan per IP. Saat batas tercapai, lewati pengirimannya tanpa mengubah respons HTTP, agar tidak menjadi oracle enumerasi. Token lama tetap berlaku sampai `email_verification_ttl` atau sampai salah satunya dipakai.
- Belum ada: rate limiting, reset password, rotasi key penandatangan JWT (`kid`), rehash otomatis saat parameter Argon2 berubah, `zeroize` untuk secret di memori.
- Jangan commit key; `*.pem`, `*.key`, dan `.env*` sudah ada di `.gitignore`.

If you are using [Iris](https://github.com/saians07/iris) as your database layer, it ships with `IrisUserRepository` and `IrisTokenStore` that implement these traits out of the box.

---

## Requirements

- Rust edition 2024
- Tokio async runtime

---

## License

MIT
