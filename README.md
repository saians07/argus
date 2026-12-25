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
    async fn create(&self, email: &str, fullname: &str, password_hash: &str) -> Result<AuthUser, ArgusErr> { todo!() }
    // SSO: identitas disimpan sebagai (issuer, subject), bukan email.
    async fn find_by_identity(&self, issuer: &str, subject: &str) -> Result<Option<AuthUser>, ArgusErr> { todo!() }
    // User baru + identitas dalam SATU transaksi; email_verified = true, password_hash kosong.
    async fn create_with_identity(&self, email: &str, fullname: &str, issuer: &str, subject: &str) -> Result<AuthUser, ArgusErr> { todo!() }
    // Wajib UNIQUE(issuer, subject) dan UNIQUE(user_id, issuer).
    async fn link_identity(&self, user_id: i64, issuer: &str, subject: &str) -> Result<(), ArgusErr> { todo!() }
}

#[async_trait]
impl TokenStore for MyTokenStore {
    // `token` adalah hash SHA-256 refresh token, bukan token mentah.
    async fn store(&self, user_id: i64, family_id: &str, token: &str, expires_at: DateTime<Utc>) -> Result<(), ArgusErr> { todo!() }
    // Mengembalikan token apa pun statusnya (termasuk yang sudah dicabut).
    async fn find(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> { todo!() }
    // WAJIB atomik: UPDATE ... SET revoked_at = now() WHERE token = $1 AND revoked_at IS NULL RETURNING ...
    async fn consume(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> { todo!() }
    async fn revoke_family(&self, family_id: &str) -> Result<(), ArgusErr> { todo!() }
    async fn revoke_all_for_user(&self, user_id: i64) -> Result<(), ArgusErr> { todo!() }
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
        access_token_ttl: Duration::from_secs(900),     // maks. 24 jam
        refresh_token_ttl: Duration::from_secs(604800), // maks. 90 hari
        audience: "my-app".into(), // token dari app lain ditolak
        issuer: "argus".into(),
    },
    oidc: None, // atau Some(OidcConfig::google(client_id, client_secret, redirect_uri))
    max_concurrent_password_ops: 4, // batas hash/verify Argon2 paralel
};

let auth = ArgusAuth::new(config, my_user_repo, my_token_store).await?;

auth.register("user@example.com", "correct-horse-battery", "Alice").await?; // password min. 12
let tokens = auth.login("user@example.com", "correct-horse-battery").await?;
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
let tokens = auth.oidc_callback(&code, &state, &session).await?;
```

Kebijakan akun SSO:
- email wajib `email_verified = true` di IdP;
- identitas disimpan sebagai `(issuer, sub)`; email hanya dipakai untuk menautkan **sekali** ke akun lokal yang emailnya sudah terverifikasi (akun hasil registrasi password tidak pernah ditautkan otomatis);
- akun baru **tidak** dibuat otomatis secara default. Aktifkan dengan `OidcConfig::google(..).with_allowed_domains(vec!["corp.id".into()]).with_auto_provision(true)` — auto-provisioning mewajibkan daftar domain.

**Keamanan bawaan:**
- Password 12–1024 byte; Argon2id dijalankan di `spawn_blocking` dengan batas konkurensi; login tidak membocorkan keberadaan/status akun tanpa password yang benar.
- Email dinormalisasi (trim + lowercase).
- Refresh token disimpan sebagai hash SHA-256, dikonsumsi atomik, dan **pemakaian ulang token lama mencabut seluruh sesi** (family). Klien yang mengirim refresh ganda paralel akan kehilangan sesinya.
- `refresh()` menolak user nonaktif dan mencabut semua sesinya.
- `ArgusAuth::new` menolak audience/issuer kosong, TTL di luar batas, RSA < 2048 bit, dan pasangan key yang tidak cocok.
- JWT memuat `iss`, `aud`, `jti`. Access token stateless: tetap valid sampai `exp` setelah logout — gunakan TTL pendek atau denylist `jti`.
- **Rate limiting tidak termasuk** — pasang di layer HTTP konsumen (per IP dan per email).
- Jangan commit key; `*.pem` sudah ada di `.gitignore`.

If you are using [Iris](https://github.com/saians07/iris) as your database layer, it ships with `IrisUserRepository` and `IrisTokenStore` that implement these traits out of the box.

---

## Requirements

- Rust edition 2024
- Tokio async runtime

---

## License

MIT
