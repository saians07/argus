# Technical Design Document — Argus

Dec 13, 2026 · @Suberlin Sinaga

## 0. Document Control

| Atribut | Nilai |
| --- | --- |
| Dokumen | Technical Design Document (TDD) — Argus |
| Versi | 0.1 |
| Status | Draft |
| Owner | Suberlin Sinaga |
| Referensi | PRD Argus v0.1, BRD Argus v0.2 |

**Riwayat revisi**

| Versi | Tanggal | Perubahan | Oleh |
| --- | --- | --- | --- |
| 0.1 | 13 Desember 2026 | Draft awal berdasarkan MVP yang sudah selesai | Suberlin Sinaga |

---

## 1. Ringkasan Teknis

Argus adalah Rust library (crate) berbentuk single-crate dengan tiga modul: `errors` (selalu aktif), `logs` (opsional), dan `schedulers` (opsional). Dua modul opsional dikontrol melalui Cargo feature flags. MVP sudah selesai dan siap dipakai.

---

## 2. Struktur Crate

```
src/
├── lib.rs                     # Crate root; re-export tracing, deklarasi modul
├── errors/
│   ├── mod.rs                 # Re-export modul error
│   └── error.rs               # Definisi ArgusErr
├── logs/                      # Aktif hanya jika feature "log" dinyalakan
│   ├── mod.rs
│   └── log.rs                 # start_tracing(), log_* macros
└── schedulers/                # Aktif hanya jika feature "scheduler" dinyalakan
    ├── mod.rs
    └── scheduler.rs           # Supervisor, Worker trait
```

### Feature flags

| Flag | Modul yang diaktifkan | Default |
| --- | --- | --- |
| `log` | `src/logs/` | Tidak aktif |
| `scheduler` | `src/schedulers/` | Tidak aktif |

Modul `errors` selalu dikompilasi tanpa memerlukan feature flag.

---

## 3. Modul: `errors`

### 3.1 Tipe Utama

**`ArgusErr`** — enum error standar Argus.

```
ArgusErr
├── Operation { operation: Cow<'static, str>, source: Option<Box<dyn Error + Send + Sync>> }
├── UNAUTHENTICATED
├── FORBIDDEN
├── BADREQUEST
├── NOTFOUND
└── IOError(io::Error)
```

### 3.2 Konstruktor

| Fungsi | Kegunaan |
| --- | --- |
| `ArgusErr::operation(msg, source)` | Membungkus error dengan pesan dan error asal |
| `ArgusErr::operation_ori(msg)` | Membungkus error dengan pesan tanpa error asal |

### 3.3 Kode Error

| Variant | Kode |
| --- | --- |
| `UNAUTHENTICATED` | 401 |
| `BADREQUEST` | 400 |
| `FORBIDDEN` | 403 |
| `NOTFOUND` | 404 |
| `IOError` | 500 |
| `Operation` | 501 |

Kode diakses melalui method `error_code() -> i32`.

### 3.4 Konversi Otomatis

`ArgusErr` mengimplementasikan `From<io::Error>`, sehingga `io::Error` dapat dikonversi dengan operator `?` tanpa wrapping manual.

### 3.5 Trait yang Diimplementasikan

| Trait | Catatan |
| --- | --- |
| `thiserror::Error` | Pesan error diformat oleh `#[error(...)]` |
| `Debug` | Derive |
| `serde::Deserialize` | Untuk kemungkinan deserialisasi dari respons HTTP; variant yang membawa `Box<dyn Error>` di-skip (`#[serde(skip)]`) |

### 3.6 Keputusan Desain

- `Cow<'static, str>` pada field `operation` memungkinkan string literal (`&'static str`) maupun `String` tanpa alokasi tambahan untuk literal.
- Error asal dibungkus dalam `Option` agar `operation_ori` tetap dapat dibuat tanpa error asli.
- `source: Option<Box<dyn Error>>` memastikan error asli tetap dapat ditelusuri melalui `Error::source()`.

---

## 4. Modul: `logs`

### 4.1 Inisialisasi

```
start_tracing(query: &str)
```

Menginisialisasi tracing subscriber global. Jika environment variable `RUST_LOG` sudah diset, nilainya dipakai; jika tidak, `query` digunakan sebagai fallback.

Format query mengikuti sintaks `RUST_LOG`: `target=level,target2=level2` (pemisah koma, bukan `&`).

Fungsi ini aman dipanggil lebih dari sekali — pemanggilan berikutnya diabaikan tanpa error (menggunakan `try_init()`).

### 4.2 Format Log

Setiap baris log berformat:

```
HH:MM:SS.mmm  LEVEL target{thread_id}: pesan
```

| Elemen | Keterangan |
| --- | --- |
| `HH:MM:SS.mmm` | Waktu lokal dengan presisi milidetik |
| `LEVEL` | INFO / WARN / DEBUG / ERROR |
| `target` | Nama modul sumber log |
| `thread_id` | ID thread pemanggil |
| `pesan` | Isi log |

Format menggunakan mode `compact` dari `tracing-subscriber`. Output dikirim ke `test_writer`, yang menulis ke stdout di luar konteks test dan ke buffer tangkapan di dalam test.

### 4.3 Makro

**Tanpa konteks request:**

| Makro | Level |
| --- | --- |
| `log_info!(...)` | INFO |
| `log_warn!(...)` | WARN |
| `log_debug!(...)` | DEBUG |
| `log_error!(...)` | ERROR |

**Dengan konteks request (request ID):**

| Makro | Level |
| --- | --- |
| `log_info_with_ids!(id, ...)` | INFO |
| `log_warning_with_ids!(id, ...)` | WARN |
| `log_debug_with_ids!(id, ...)` | DEBUG |
| `log_error_with_ids!(id, ...)` | ERROR |

Makro `_with_ids` memotong `id` menjadi 8 karakter pertama dan menyertakannya di awal pesan: `[a1b2c3d4] pesan`.

### 4.4 Re-export `tracing`

`tracing` di-re-export dari crate root sebagai `#[doc(hidden)]`. Ini memungkinkan makro `log_info!` merujuk ke `$crate::tracing::info!` sehingga konsumen tidak perlu menambahkan `tracing` sebagai dependency langsung hanya untuk memakai makro Argus.

### 4.5 Keputusan Desain

- `tracing` dipilih karena mendukung level filtering per-target, yang berguna saat banyak sistem memakai Argus secara bersamaan dan hanya ingin menyaring log dari target tertentu.
- `jiff::ZonedDateTime::now()` dipakai untuk timestamp agar jam yang tercetak sesuai timezone mesin, bukan UTC.

---

## 5. Modul: `schedulers`

### 5.1 Komponen Utama

#### `Worker` (trait)

Trait yang diimplementasikan oleh konsumen untuk mendefinisikan sebuah job terjadwal.

```
trait Worker: Clone + Send + Sync + 'static
├── async fn execute(&self) -> Result<(), ArgusErr>   # logika pekerjaan
└── fn get_schedule(&self) -> Box<str>                # ekspresi cron
```

Bound `Clone + Send + Sync + 'static` diperlukan karena instans worker dikirim ke thread berbeda oleh apalis dan di-clone setiap kali job dieksekusi.

#### `Supervisor`

Struct yang memegang daftar worker terdaftar dan menjalankan semuanya.

```
Supervisor
├── new() -> Self
├── activate_worker<T: Worker>(&mut self, worker: T) -> Result<(), ArgusErr>
└── async start(self) -> Result<(), ArgusErr>
```

### 5.2 Alur Kerja Internal

```
activate_worker(worker)
  │
  ├─ Parse ekspresi cron dari worker.get_schedule()
  │    └─ Gagal → ArgusErr::operation("Failed to get schedule", ...)
  │
  ├─ Ambil monitor saat ini (std::mem::take)
  │
  └─ Daftarkan factory ke monitor:
       factory dipanggil ulang setiap kali worker restart
         │
         └─ WorkerBuilder::new(<nama tipe>)
              .backend(CronScheduler::new(schedule).with_timezone(UTC))
              .build(|_tick| worker.clone().execute())

start(self)
  │
  └─ monitor.run().await
       └─ Gagal → ArgusErr::operation("Failed to run the monitoring.", ...)
```

### 5.3 Penamaan Worker

Nama worker yang didaftarkan ke apalis diambil dari `std::any::type_name::<T>()`. Nama ini muncul di log internal apalis. Untuk tipe generic yang kompleks, nama ini bisa panjang.

### 5.4 Lifecycle `Supervisor`

- `Supervisor::new()` — sync, tidak membutuhkan runtime.
- `activate_worker()` — sync, dapat dipanggil berulang kali sebelum `start()`.
- `start()` — async, mengkonsumsi `Supervisor` (consuming `self`). Blocking sampai monitor berhenti atau error.

`Supervisor` tidak dapat dipakai kembali setelah `start()` dipanggil.

### 5.5 Penanganan Kegagalan Job

Jika `execute()` mengembalikan `Err`, error tersebut dicatat oleh apalis secara internal. Kegagalan satu worker tidak menghentikan worker lainnya.

### 5.6 Keputusan Desain

| Keputusan | Alasan |
| --- | --- |
| Memakai `apalis` sebagai backend scheduler | Mendukung retry, durable storage, dan DAG workflow — kapabilitas yang dibutuhkan di luar MVP |
| `start()` bersifat consuming | `Monitor::run()` milik apalis juga consuming; membuat `start()` non-consuming memerlukan wrapper yang tidak perlu |
| `std::mem::take` untuk merotasi monitor | `Monitor::register()` consuming; mengambil ownership dengan `take` dan mengganti field memungkinkan pemanggilan berulang pada `&mut self` |
| Cron diparsing saat `activate_worker()`, bukan saat `start()` | Error format jadwal lebih baik diketahui lebih awal, bukan saat sistem sudah berjalan |

---

## 6. Dependensi Eksternal

| Crate | Versi | Dipakai oleh | Alasan |
| --- | --- | --- | --- |
| `thiserror` | 2.0.21 | `errors` | Derive macro untuk `Error` trait; menghilangkan boilerplate `Display` dan `source()` |
| `serde` | 1.0.229 | `errors` | `Deserialize` pada `ArgusErr` |
| `async-trait` | 0.1.92 | `schedulers` | Async method dalam trait (Rust belum fully stable untuk semua kasus tanpa makro ini) |
| `apalis` | 1.3.0 | `schedulers` | Job queue dan monitor; dipilih karena mendukung retry dan durable storage untuk pertumbuhan ke depan |
| `apalis-cron` | 1.5 | `schedulers` | Backend cron untuk apalis, memakai fitur `jiff` tanpa default features agar tidak menarik `chrono` |
| `jiff-cron` | 0.3 | `schedulers` | Parsing ekspresi cron; versi ini dipakai oleh apalis-cron secara internal |
| `tracing` | 0.1.44 | `logs`, crate root | Structured logging |
| `tracing-subscriber` | 0.3.23 | `logs` | Konfigurasi format dan output log |
| `jiff` | 1.1 | `logs`, `auth` | Timestamp lokal untuk log, dan waktu kedaluwarsa di `auth`. Menggantikan `chrono` yang tidak lagi dirawat |

---

## 7. Keterbatasan yang Diketahui

| ID | Keterbatasan | Dampak |
| --- | --- | --- |
| LIM-01 | Job tidak persisten — tidak bertahan saat proses mati | Jika proses crash atau di-restart, jadwal yang sedang berjalan tidak dilanjutkan. Mitigasi: gunakan storage backend apalis (SQLite/Postgres) di versi mendatang |
| LIM-02 | `get_schedule()` mengembalikan `Box<str>` yang berinteraksi dengan lifetime `async_trait` | Dapat menyebabkan compile error "lifetime parameters do not match" di beberapa versi compiler. Jika terjadi, ganti return type ke `String` |
| LIM-03 | `Supervisor` tidak dapat dipakai kembali setelah `start()` | Jika supervisor perlu di-restart, harus dibuat ulang dari nol |
| LIM-04 | Nama worker diambil dari `type_name`, yang bisa panjang untuk tipe generic | Nama tidak selalu mudah dibaca di log apalis |

---

## 8. Strategi Testing

Sesuai NFR-03 (PRD), setiap fungsi di Argus memiliki test.

| Modul | Pendekatan |
| --- | --- |
| `errors` | Unit test: verifikasi `error_code()`, konversi `From<io::Error>`, pelestarian error asli melalui `source()` |
| `logs` | Unit test: verifikasi `create_query()` memprioritaskan `RUST_LOG`; integrasi: verifikasi output log ke `test_writer` |
| `schedulers` | Integrasi: jalankan worker dengan jadwal cepat (tiap detik), verifikasi `execute()` dipanggil; unit test: verifikasi error parsing jadwal invalid dikembalikan sebagai `ArgusErr` |

Test dijalankan dengan `cargo test --all-features`.

---

## 9. Traceability ke PRD

| Fitur PRD | Implementasi |
| --- | --- |
| F-01 · Error standar | `ArgusErr` di `src/errors/error.rs` |
| F-02 · Penjadwalan job | `Worker` trait + `Supervisor` di `src/schedulers/scheduler.rs` |
| F-03 · Logging standar | `start_tracing()` + makro di `src/logs/log.rs` |
| F-04 · Tanpa boilerplate | Feature flags di `Cargo.toml`; tidak ada langkah inisialisasi wajib selain menambahkan dependency |
