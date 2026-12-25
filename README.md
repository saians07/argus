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

**Implement the two storage traits:**

```rust
use argus::auth::{UserRepository, TokenStore, AuthUser, StoredToken};
use argus::errors::ArgusErr;
use async_trait::async_trait;
use chrono::{DateTime, Utc};

struct MyUserRepo { /* your DB pool */ }
struct MyTokenStore { /* your DB pool */ }

#[async_trait]
impl UserRepository for MyUserRepo {
    async fn find_by_id(&self, id: i64) -> Result<Option<AuthUser>, ArgusErr> { todo!() }
    async fn find_by_email(&self, email: &str) -> Result<Option<AuthUser>, ArgusErr> { todo!() }
    async fn create(&self, email: &str, fullname: &str, password_hash: &str) -> Result<AuthUser, ArgusErr> { todo!() }
}

#[async_trait]
impl TokenStore for MyTokenStore {
    async fn store(&self, user_id: i64, token: &str, expires_at: DateTime<Utc>) -> Result<(), ArgusErr> { todo!() }
    async fn find(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> { todo!() }
    async fn revoke(&self, token: &str) -> Result<(), ArgusErr> { todo!() }
}
```

**Initialize and use:**

```rust
use argus::auth::{ArgusAuth, AuthConfig, JwtConfig};
use std::time::Duration;

let config = AuthConfig {
    jwt: JwtConfig {
        private_key_pem: std::fs::read_to_string("private.pem").unwrap(),
        public_key_pem: std::fs::read_to_string("public.pem").unwrap(),
        access_token_ttl: Duration::from_secs(900),    // 15 minutes
        refresh_token_ttl: Duration::from_secs(604800), // 7 days
        audience: "my-app".to_string(), // token dari app lain akan ditolak
    },
    oidc: None, // or Some(OidcConfig::google(client_id, client_secret, redirect_uri))
};

let auth = ArgusAuth::new(config, MyUserRepo { .. }, MyTokenStore { .. }).await?;

// Register
auth.register("user@example.com", "password123", "Alice").await?;

// Login — returns TokenPair { access_token, refresh_token, expires_in }
let tokens = auth.login("user@example.com", "password123").await?;

// Verify access token — returns Claims { sub (user_id), email, iat, exp }
let claims = auth.verify_token(&tokens.access_token)?;

// Refresh (rotates the refresh token)
let new_tokens = auth.refresh(&tokens.refresh_token).await?;

// Logout
auth.logout(&tokens.refresh_token).await?;
```

**Google SSO flow:**

```rust
// Step 1 — redirect user to Google
let (url, csrf_state, nonce) = auth.oidc_authorization_url()?;
// store csrf_state and nonce in session, then redirect to `url`

// Step 2 — handle callback
let tokens = auth.oidc_callback(&code, &nonce).await?;
```

If you are using [Iris](https://github.com/saians07/iris) as your database layer, it ships with `IrisUserRepository` and `IrisTokenStore` that implement these traits out of the box.

---

## Requirements

- Rust edition 2024
- Tokio async runtime

---

## License

MIT
