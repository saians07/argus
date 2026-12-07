# Argus

A lightweight Rust library for scheduling and supervising background workers.

Named after [Argus Panoptes](https://en.wikipedia.org/wiki/Argus_Panoptes) — the all-seeing giant of Greek mythology — Argus keeps watch over your recurring tasks so you don't have to.

---

## Overview

Argus provides a simple, async-first API built on top of [apalis-cron](https://github.com/apalis-dev/apalis). Define a worker, give it a cron schedule, hand it to the `Supervisor`, and let it run.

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

    fn get_schedule(&self) -> Box<str> {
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

### `schedulers`

The core scheduling module. `Supervisor` wraps an apalis `Monitor` and exposes `activate_worker` to register any type that implements `Worker`.

| Item | Description |
|---|---|
| `Supervisor` | Owns the scheduler; activates and starts workers |
| `Worker` | Trait your jobs implement — `execute()` + `get_schedule()` |

### `errors`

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

---

## Requirements

- Rust edition 2024
- Tokio async runtime

---

## License

MIT
