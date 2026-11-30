# Argus

A lightweight Rust library for scheduling and supervising background workers.

Named after [Argus Panoptes](https://en.wikipedia.org/wiki/Argus_Panoptes) — the all-seeing giant of Greek mythology — Argus keeps watch over your recurring tasks so you don't have to.

---

## Overview

Argus provides a simple, async-first API built on top of `tokio-cron-scheduler`. Define a worker, give it a cron schedule, hand it to the `Supervisor`, and let it run.

**Key features:**

- Cron-based job scheduling via `Supervisor` and the `Worker` trait
- Structured error types with HTTP-like error codes (`ArgusErr`)
- Opinionated tracing/logging macros backed by `tracing`

---

## Project Structure

```
src/
├── lib.rs              # Crate root — re-exports all modules
├── schedulers/         # Supervisor + Worker trait
├── errors/             # ArgusErr enum and error helpers
└── logs/               # start_tracing(), log_* macros
```

> **Note:** The codebase is migrating from a Cargo workspace under `crates/` to a single-crate layout under `src/`. The public API remains the same.

---

## Getting Started

Add Argus to your `Cargo.toml`:

```toml
[dependencies]
argus = { path = "path/to/argus" }

# Optional modules
argus = { path = "path/to/argus", features = ["log", "scheduler"] }
```

### Define a Worker

```rust
use argus::schedulers::{Supervisor, Worker};

#[derive(Clone)]
struct HeartbeatWorker;

#[async_trait::async_trait]
impl Worker for HeartbeatWorker {
    async fn execute(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        println!("thump");
        Ok(())
    }

    async fn get_schedule(&self) -> Box<str> {
        "0/5 * * * * *".into() // every 5 seconds
    }
}
```

### Start the Supervisor

```rust
#[tokio::main]
async fn main() {
    let supervisor = Supervisor::new().await;
    supervisor.activate_worker(HeartbeatWorker).await.unwrap();
    supervisor.start().await;

    // keep the runtime alive
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
}
```

---

## Modules

### `schedulers`

The core scheduling module. `Supervisor` wraps a `tokio-cron-scheduler` instance and exposes `activate_worker` to register any type that implements `Worker`.

| Item | Description |
|---|---|
| `Supervisor` | Owns the scheduler; activates and starts workers |
| `Worker` | Trait your jobs implement — `execute()` + `get_schedule()` |

### `errors` *(feature: `errors`)*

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

### `logs` *(feature: `logs`)*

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

---

## Requirements

- Rust edition 2024
- Tokio async runtime

---

## License

MIT
