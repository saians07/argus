# Business Requirements Document — Argus

Dec 13, 2026 · @Suberlin Sinaga

## 0. Document Control

| Atribut | Nilai |
| --- | --- |
| Dokumen | Business Requirements Document (BRD) — Argus |
| Versi | 0.2 |
| Status | Draft |
| Owner | Suberlin Sinaga |
| Approver | Suberlin Sinaga |

**Riwayat revisi**

| Versi | Tanggal | Perubahan | Oleh |
| --- | --- | --- | --- |
| 0.2 | 13 Desember 2026 | Semua bagian terisi (Bagian 1–17) | Suberlin Sinaga |
| 0.1 | 13 Desember 2026 | Draft awal: Document Control dan Business Background | Suberlin Sinaga |

## 1. Executive Summary

Argus adalah library Rust yang menangani error, logging, dan scheduler secara standar, sehingga setiap sistem baru menghemat 3–6 hari pengembangan. MVP-nya sudah selesai dan akan dipakai pertama kali oleh Iris, Garuda, dan Swan.

**Masalah.** Setiap sistem baru menghabiskan 3–6 hari untuk merakit error handling, scheduler, dan logging dari crate pihak ketiga. Crate tersebut juga kadang tidak memenuhi kebutuhan custom. Dengan 3–4 sistem baru per tahun, waktu yang terbuang mencapai 9–24 hari per tahun.

**Solusi.** Argus di-embed ke setiap sistem baru dan menyediakan tiga kapabilitas standar: error dibungkus menjadi `ArgusErr`, log berformat teks ke stdout, dan scheduler berbasis cron di atas Tokio. Kebutuhan di luar standar ditambahkan ke Argus, bukan ditulis di masing-masing sistem.

**Dampak.** MVP dibangun dalam sekitar 10 hari kerja dan balik modal setelah dipakai di 2–4 sistem baru. Risiko utamanya adalah breaking change, karena setiap perubahan standar mewajibkan semua sistem pemakai ikut update.

**Berikutnya.** Argus diadopsi di Iris, Garuda, dan Swan. Fase 2 (circuit breaker dan authentication) belum memiliki timeline.

## 2. Business Background & Problem Statement

Argus adalah sidecar SDK berbentuk library yang di-embed ke dalam service, yang menangani urusan teknis berulang (*cross-cutting concerns*) supaya tim pengembang tidak perlu menulis kode template yang sama di setiap sistem baru.

### 2.1 Tentang Argus

Argus disediakan untuk semua sistem yang akan dibangun dan membutuhkan layanannya. Saat ini Argus dibangun untuk penggunaan pribadi. Kapabilitasnya dibagi menjadi dua tahap:

| Kapabilitas | Tahap |
| --- | --- |
| Penanganan custom/specific error | Tahap awal |
| Scheduler | Tahap awal |
| Logging | Tahap awal |
| Circuit breaker | Tahap berikutnya |
| Authentication | Tahap berikutnya |

### 2.2 Problem Statement

Saat ini setiap sistem baru harus menulis ulang kode template untuk error handling, scheduling, dan logging. Akibatnya, waktu pengembang habis untuk hal kecil yang terus berulang, bukan untuk logika bisnis sistem itu sendiri.

### 2.3 Kenapa Sekarang

Tim pengembang sudah merasakan beban harus memikirkan hal-hal sederhana ini di setiap proyek. Pengembangan menjadi lebih sulit dan lebih lambat dari yang seharusnya.

### 2.4 Dampak Jika Tidak Dibangun

Setiap sistem baru menghabiskan 3–6 hari pengembangan hanya untuk menulis ulang error handling, scheduler, dan logging. Dengan 3–4 sistem baru per tahun, total waktu yang terbuang mencapai 9–24 hari pengembangan per tahun. Crate pihak ketiga yang dipakai juga tidak selalu memenuhi kebutuhan custom.

| Baseline | Nilai |
| --- | --- |
| Waktu menulis kode template per sistem | 3–6 hari |
| Sistem baru per tahun | 3–4 sistem |
| Total waktu terbuang per tahun | 9–24 hari |

## 3. Business Objectives & Success Metrics

Dalam 6–12 bulan, Argus harus menghemat 3–6 hari pengembangan per sistem baru dan menjadikan format error, log, serta scheduler seragam di semua sistem.

| ID | Tujuan | KPI | Baseline | Target (6–12 bulan) |
| --- | --- | --- | --- | --- |
| OBJ-01 | Efisiensi pengembangan | Waktu yang dihabiskan untuk error handling, scheduler, dan logging per sistem baru | 3–6 hari | Hemat 3–6 hari per sistem (9–24 hari per tahun) |
| OBJ-02 | Standarisasi format error dan log | Persentase sistem baru yang format error/log-nya sesuai standar Argus | Belum ada standar bersama | 100% sistem baru |
| OBJ-03 | Standarisasi scheduler | Persentase sistem baru yang memakai scheduler Argus | Belum ada standar bersama | 100% sistem baru |

KPI utama yang dipakai untuk menilai keberhasilan adalah konsistensi format log dan error (OBJ-02).

**Open items**

- [ ] Siapa dan bagaimana konsistensi format diukur: review manual, linter, atau pengecekan otomatis di CI?

## 4. Scope

MVP Argus mencakup error handling, scheduler, dan logging (format dan output saja), dan wajib dipakai oleh semua sistem baru.

### 4.1 In Scope

| Kapabilitas | Fase | Batasan |
| --- | --- | --- |
| Penanganan custom/specific error | MVP | Hanya mengubah error asli menjadi format standar `ArgusErr` |
| Scheduler | MVP | Menginisiasi job dan mengeksekusinya sesuai jadwal |
| Logging | MVP | Hanya mengatur format dan output log |
| Circuit breaker | Fase 2 | TBD |
| Authentication | Fase 2 | TBD |

### 4.2 Out of Scope

- Penyimpanan log
- Monitoring

### 4.3 Adopsi

Argus wajib dipakai oleh semua sistem baru yang membutuhkan layanannya. Sistem yang sudah berjalan (legacy) tidak dimigrasikan ke Argus.

## 5. Stakeholders

Saat ini Argus adalah proyek pribadi: Suberlin Sinaga memegang semua peran, dari sponsor sampai pengguna.

| Peran | Stakeholder | Tanggung jawab |
| --- | --- | --- |
| Sponsor & owner | Suberlin Sinaga | Menetapkan arah dan prioritas Argus |
| Approver | Suberlin Sinaga | Menyetujui BRD dan perubahan scope |
| Builder & maintainer | Suberlin Sinaga | Membangun dan memelihara Argus |
| Pengguna | Suberlin Sinaga | Memakai Argus di sistem-sistem yang dibangun |

Matriks RACI tidak diperlukan selama Argus masih untuk penggunaan pribadi. Jika Argus kelak dipakai oleh tim atau pihak lain, bagian ini perlu diperbarui.

## 6. Current State (As-Is)

Saat ini error handling, scheduler, dan logging di setiap sistem baru dirakit dari crate pihak ketiga, dan perakitan ini memakan 3–6 hari per sistem.

| Aspek | Kondisi saat ini |
| --- | --- |
| Cara penanganan | Memakai crate pihak ketiga, dirakit ulang di setiap sistem baru |
| Waktu yang dibutuhkan | 3–6 hari per sistem |
| Masalah konsistensi | Belum pernah ada masalah nyata akibat format yang berbeda |
| Celah utama | Crate pihak ketiga kadang tidak mencakup kebutuhan custom |

## 7. Future State (To-Be)

Dengan Argus, pengembangan sistem baru langsung masuk ke logika inti, tanpa perlu memikirkan penyeragaman error, tampilan log, atau penjadwalan.

### 7.1 Alur pembuatan sistem baru

1. Tambahkan Argus sebagai dependency.
2. Error, logging, dan scheduler langsung memakai standar Argus.
3. Pengembangan langsung fokus ke logika inti sistem.

### 7.2 Perubahan dari As-Is

| Aspek | As-Is | To-Be |
| --- | --- | --- |
| Penanganan error, log, scheduler | Dirakit dari crate pihak ketiga di setiap sistem | Disediakan Argus secara standar |
| Waktu persiapan | 3–6 hari per sistem | Langsung masuk ke logika inti |
| Kebutuhan custom | Kadang tidak tercakup oleh crate pihak ketiga | Ditambahkan ke standar Argus |

### 7.3 Penanganan kebutuhan di luar standar

Jika sebuah sistem membutuhkan perilaku di luar standar, perubahan dilakukan di Argus sehingga standarnya ikut berubah. Sistem tidak meng-extend atau meng-override perilaku Argus secara lokal.

## 8. Business Requirements

MVP Argus terdiri dari empat requirement Must (BR-01 sampai BR-04) dan satu Should (BR-05). Circuit breaker dan authentication masuk ke Fase 2.

| ID | Requirement | Detail | Prioritas | Mendukung |
| --- | --- | --- | --- | --- |
| BR-01 | Argus mengubah error asli menjadi format standar `ArgusErr` | Setiap `ArgusErr` wajib membawa error aslinya | Must | OBJ-01, OBJ-02 |
| BR-02 | Argus menginisiasi dan menjalankan job sesuai jadwal | Jadwal ditulis dalam format cron. Job yang gagal dicatat di log dan dilaporkan sebagai error | Must | OBJ-01, OBJ-03 |
| BR-03 | Argus menstandarkan format dan output log | Setiap log berformat teks biasa, wajib memuat timestamp dan pesan, dan dikirim ke stdout | Must | OBJ-01, OBJ-02 |
| BR-04 | Argus cukup ditambahkan sebagai dependency, tanpa setup boilerplate | Sistem baru langsung bisa fokus ke logika inti | Must | OBJ-01 |
| BR-05 | Kebutuhan custom dapat ditambahkan ke standar Argus | Perubahan dilakukan di Argus, bukan di sistem pemakai | Should | OBJ-02, OBJ-03 |
| BR-06 | Circuit breaker | TBD | Fase 2 | TBD |
| BR-07 | Authentication | TBD | Fase 2 | TBD |

## 9. Business Rules

Standar Argus berlaku tunggal untuk semua sistem pemakai: perubahan dilakukan di Argus, dan setiap sistem wajib mengikutinya.

| ID | Aturan | Terkait |
| --- | --- | --- |
| RULE-01 | Semua sistem baru yang membutuhkan error handling, scheduler, atau logging wajib memakai Argus | Bagian 4.3 |
| RULE-02 | Sistem yang sudah berjalan (legacy) tidak dimigrasikan ke Argus | Bagian 4.3 |
| RULE-03 | Kebutuhan di luar standar ditambahkan ke Argus; sistem pemakai tidak meng-extend atau meng-override perilaku Argus secara lokal | BR-05 |
| RULE-04 | Error asli tidak boleh hilang saat diubah menjadi `ArgusErr` | BR-01 |
| RULE-05 | Perubahan standar Argus boleh berupa breaking change, dan semua sistem yang memakai Argus wajib update ke versi terbaru | BR-05 |

## 10. Data & Reporting Requirements

Tidak berlaku untuk MVP. Argus tidak menyimpan atau menyediakan data apa pun selain log yang dikirim ke stdout. Riwayat eksekusi job dan statistik error dapat dipertimbangkan di fase berikutnya.

## 11. Non-Functional Requirements

Argus tidak boleh menambah latency pada sistem pemakai, dan setiap fungsinya harus tercakup oleh test.

| ID | Kategori | Requirement |
| --- | --- | --- |
| NFR-01 | Performa | Argus tidak boleh menambah latency pada sistem yang memakainya. Pengukuran dan ambang toleransi belum ditetapkan untuk MVP |
| NFR-02 | Runtime | Scheduler hanya berjalan di async runtime Tokio; error handling dan logging dapat dipakai di kode sync maupun async |
| NFR-03 | Kualitas | Setiap fungsi di Argus memiliki test |

## 12. Assumptions, Constraints & Dependencies

Argus hanya dapat dipakai oleh sistem yang dibangun dengan Rust, karena Argus berbentuk library yang di-embed.

### 12.1 Constraints

| ID | Batasan | Dampak bisnis |
| --- | --- | --- |
| CON-01 | Argus dibangun sebagai library Rust yang di-embed ke service | Sistem baru yang ingin memakai Argus harus dibangun dengan Rust |

### 12.2 Assumptions

| ID | Asumsi |
| --- | --- |
| ASM-01 | Semua sistem yang memakai Argus berjalan di container Linux |

### 12.3 Dependencies

| ID | Dependensi | Dampak |
| --- | --- | --- |
| DEP-01 | Argus dibangun di atas library pihak ketiga | Perubahan atau penghentian dukungan library tersebut dapat memaksa Argus ikut berubah |
| DEP-02 | Scheduler membutuhkan async runtime Tokio | Sistem tanpa Tokio tidak dapat memakai scheduler Argus |

## 13. Risks & Mitigation

Risiko utama Argus adalah breaking change: karena semua sistem wajib update (RULE-05), satu perubahan di Argus bisa memaksa perubahan di setiap sistem pemakai.

| ID | Risiko | Dampak | Usulan mitigasi |
| --- | --- | --- | --- |
| RISK-01 | Breaking change di Argus memaksa semua sistem pemakai ikut update | Waktu yang dihemat Argus habis untuk memperbarui sistem-sistem pemakai | Memakai semantic versioning, menggabungkan beberapa breaking change dalam satu rilis, dan menyertakan catatan migrasi di setiap rilis |

Mitigasi di atas masih berupa usulan dan belum diputuskan.

## 14. Cost-Benefit

Jika dibangun secara fokus, MVP Argus balik modal setelah dipakai di 2–4 sistem baru, yaitu sekitar 6–16 bulan.

| Komponen | Nilai | Keterangan |
| --- | --- | --- |
| Biaya: pembangunan MVP (fokus) | 2 minggu (±10 hari kerja) | Diasumsikan 5 hari kerja per minggu |
| Biaya: pembangunan MVP (paralel) | 2 bulan kalender | Dikerjakan sambil membangun library lain |
| Manfaat per sistem baru | 3–6 hari | Waktu menulis kode template yang tidak perlu lagi |
| Manfaat per tahun | 9–24 hari | 3–4 sistem baru per tahun |
| Titik balik modal | 2–4 sistem baru (±6–16 bulan) | 10 hari ÷ 3–6 hari per sistem, dengan laju 3–4 sistem per tahun |

Perhitungan ini belum memasukkan biaya pemeliharaan Argus, termasuk waktu memperbarui sistem pemakai setiap ada breaking change (RISK-01).

## 15. Timeline & Milestones

MVP Argus sudah selesai per 13 Desember 2026. Iris, Garuda, dan Swan akan menjadi sistem pertama yang memakainya.

| Milestone | Status | Target |
| --- | --- | --- |
| MVP: error handling, scheduler, logging | Selesai | — |
| Adopsi pertama: Iris, Garuda, Swan | Berikutnya | Belum ditentukan |
| Fase 2: circuit breaker, authentication | Belum direncanakan | Belum ada timeline |

Ketiga sistem pemakai pertama diperkirakan menghemat 9–18 hari pengembangan. Angka ini mendekati hingga hampir dua kali lipat biaya pembangunan MVP (±10 hari kerja, Bagian 14).

## 16. Acceptance Criteria & Sign-off

MVP Argus dinyatakan selesai jika sistem baru tidak perlu lagi menulis kode sendiri untuk menangani error, log, dan jadwal.

| ID | Kriteria | Terkait |
| --- | --- | --- |
| AC-01 | Sistem baru tidak perlu menulis kode untuk menangani error | BR-01, BR-04 |
| AC-02 | Sistem baru tidak perlu menulis kode untuk menangani log | BR-03, BR-04 |
| AC-03 | Sistem baru tidak perlu menulis kode untuk menangani jadwal | BR-02, BR-04 |

**Sign-off**

| Peran | Nama | Tanggal |
| --- | --- | --- |
| Owner & Approver | Suberlin Sinaga |  |

## 17. Glossary

| Istilah | Arti |
| --- | --- |
| `ArgusErr` | Format error standar Argus; membungkus error asli tanpa menghilangkannya |
| Breaking change | Perubahan pada Argus yang membuat sistem pemakai harus mengubah kodenya |
| Cron | Format penulisan jadwal berulang, misalnya "setiap hari pukul 02.00" |
| Cross-cutting concerns | Kebutuhan teknis yang muncul di hampir setiap sistem, seperti error handling, logging, dan penjadwalan |
| MoSCoW | Skema prioritas: Must, Should, Could, Won't |
| MVP | Minimum Viable Product; versi pertama Argus dengan kapabilitas paling dasar |
| Sidecar SDK | Dalam dokumen ini: library yang di-embed ke service untuk menangani cross-cutting concerns |
| Tokio | Async runtime untuk Rust; dibutuhkan oleh scheduler Argus |
