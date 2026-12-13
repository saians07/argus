# Product Requirements Document — Argus

Dec 13, 2026 · @Suberlin Sinaga

## 0. Document Control

| Atribut | Nilai |
| --- | --- |
| Dokumen | Product Requirements Document (PRD) — Argus |
| Versi | 0.1 |
| Status | Draft |
| Owner | Suberlin Sinaga |
| Approver | Suberlin Sinaga |
| Referensi | BRD Argus v0.2 |

**Riwayat revisi**

| Versi | Tanggal | Perubahan | Oleh |
| --- | --- | --- | --- |
| 0.1 | 13 Desember 2026 | Draft awal | Suberlin Sinaga |

---

## 1. Ringkasan Produk

Argus adalah library yang dapat langsung dipakai oleh sistem baru untuk menangani error, logging, dan penjadwalan tanpa perlu menulis kode persiapan sendiri.

---

## 2. Pengguna

Argus memiliki satu pengguna: **developer** yang membangun sistem baru dan ingin langsung fokus ke logika inti tanpa direpotkan oleh urusan persiapan.

| Atribut | Deskripsi |
| --- | --- |
| Siapa | Developer yang membangun sistem baru |
| Tujuan utama | Memulai pengembangan tanpa menulis kode persiapan untuk error, log, dan jadwal |
| Frustasi saat ini | Harus merakit ulang hal yang sama di setiap sistem baru |

---

## 3. Pernyataan Masalah

Setiap kali memulai sistem baru, developer menghabiskan 3–6 hari untuk menyiapkan error handling, logging, dan scheduler — hal-hal yang bukan bagian dari logika bisnis sistem tersebut.

---

## 4. Tujuan Produk

| ID | Tujuan |
| --- | --- |
| GOAL-01 | Developer tidak perlu menyiapkan error handling, logging, dan scheduler dari nol di setiap sistem baru |
| GOAL-02 | Format error dan log seragam di semua sistem yang memakai Argus |
| GOAL-03 | Argus menjadi satu-satunya tempat untuk memperbaiki atau mengubah standar lintas sistem |

---

## 5. Fitur

### F-01 · Error Standar

Developer tidak perlu mendefinisikan tipe error sendiri. Argus menyediakan format error standar yang dapat langsung dipakai.

**Yang bisa dilakukan developer:**
- Membungkus error apa pun ke dalam format standar Argus
- Membaca kembali error asli yang sudah dibungkus

**Perilaku yang dijamin:**
- Error asli tidak pernah hilang saat dibungkus
- Setiap error standar membawa kode yang menggambarkan kategorinya

**Penerimaan:**

| ID | Kriteria |
| --- | --- |
| AC-F01-1 | Developer dapat membungkus error apapun ke format standar tanpa menulis definisi error sendiri |
| AC-F01-2 | Error asli dapat dibaca kembali setelah dibungkus |
| AC-F01-3 | Setiap error standar memiliki kode kategori |

---

### F-02 · Penjadwalan Job

Developer dapat mendaftarkan pekerjaan berulang dengan menentukan kapan pekerjaan itu dijalankan, tanpa perlu memahami mekanisme penjadwalan di baliknya.

**Yang bisa dilakukan developer:**
- Mendaftarkan satu atau lebih pekerjaan sekaligus
- Menentukan jadwal masing-masing pekerjaan secara independen
- Menjalankan semua pekerjaan yang sudah didaftarkan

**Perilaku yang dijamin:**
- Pekerjaan dijalankan sesuai jadwal yang ditentukan
- Jika sebuah pekerjaan gagal, kegagalannya dicatat dan dilaporkan sebagai error
- Pekerjaan yang gagal tidak menghentikan pekerjaan lainnya

**Penerimaan:**

| ID | Kriteria |
| --- | --- |
| AC-F02-1 | Developer dapat mendaftarkan pekerjaan dan menentukan jadwalnya tanpa menulis logika penjadwalan sendiri |
| AC-F02-2 | Pekerjaan berjalan pada waktu yang sesuai jadwalnya |
| AC-F02-3 | Kegagalan satu pekerjaan tidak menghentikan pekerjaan lainnya |
| AC-F02-4 | Kegagalan pekerjaan tercatat sebagai log dan error |

---

### F-03 · Logging Standar

Developer tidak perlu menyiapkan format log sendiri. Argus menyediakan cara menulis log yang langsung terformat dan terkirim ke output standar.

**Yang bisa dilakukan developer:**
- Menulis log dengan tingkat kepentingan: info, peringatan, debug, dan error
- Menyertakan konteks tambahan (misalnya ID request) di pesan log

**Perilaku yang dijamin:**
- Setiap log otomatis memuat waktu kejadian dan isi pesan
- Log selalu terkirim ke output standar (stdout)
- Format log konsisten di semua sistem yang memakai Argus

**Penerimaan:**

| ID | Kriteria |
| --- | --- |
| AC-F03-1 | Developer dapat menulis log tanpa menyiapkan konfigurasi format sendiri |
| AC-F03-2 | Setiap log memuat waktu kejadian dan isi pesan |
| AC-F03-3 | Log terkirim ke stdout |
| AC-F03-4 | Format log sama di semua sistem yang memakai Argus |

---

### F-04 · Integrasi Tanpa Boilerplate

Developer dapat langsung memakai semua kapabilitas Argus setelah menambahkannya sebagai dependency, tanpa langkah persiapan tambahan.

**Yang bisa dilakukan developer:**
- Langsung memakai error standar, logger, dan scheduler setelah Argus ditambahkan

**Perilaku yang dijamin:**
- Tidak ada kode inisialisasi wajib yang harus ditulis developer sebelum memakai Argus

**Penerimaan:**

| ID | Kriteria |
| --- | --- |
| AC-F04-1 | Developer dapat memakai Argus setelah satu langkah penambahan dependency, tanpa langkah setup tambahan |

---

## 6. Alur Pengguna

### Alur 1 · Memulai Sistem Baru

```
Developer ingin memulai sistem baru
  │
  ▼
Tambahkan Argus sebagai dependency
  │
  ▼
Langsung pakai error standar, logger, dan scheduler
  │
  ▼
Fokus ke logika bisnis sistem
```

### Alur 2 · Menangani Error

```
Terjadi error di dalam sistem
  │
  ▼
Bungkus error ke format standar Argus
  │
  ▼
Error asli tersimpan, tidak hilang
  │
  ▼
Error dapat dibaca kembali kapan pun dibutuhkan
```

### Alur 3 · Mendaftarkan Pekerjaan Terjadwal

```
Developer ingin menjalankan pekerjaan secara berkala
  │
  ▼
Tentukan apa yang dikerjakan dan kapan
  │
  ▼
Daftarkan ke Argus
  │
  ▼
Jalankan semua pekerjaan yang sudah terdaftar
  │
  ├─ Berhasil → selesai, tunggu jadwal berikutnya
  └─ Gagal   → dicatat sebagai log dan error, pekerjaan lain tetap berjalan
```

---

## 7. Di Luar Lingkup (MVP)

| Item | Keterangan |
| --- | --- |
| Penyimpanan log | Argus hanya mengirim log ke stdout; penyimpanan ke file atau sistem eksternal bukan tanggung jawab Argus |
| Monitoring | Tidak ada dasbor atau antarmuka pemantauan |
| Migrasi sistem lama | Sistem yang sudah berjalan tidak dimigrasikan ke Argus |
| Circuit breaker | Fase 2 |
| Authentication | Fase 2 |

---

## 8. Pertanyaan Terbuka

| ID | Pertanyaan | Pemilik | Status |
| --- | --- | --- | --- |
| OQ-01 | Bagaimana konsistensi format error dan log diukur: review manual, linter, atau pengecekan otomatis? | Suberlin Sinaga | **Ditutup** — tidak diukur secara formal |
| OQ-02 | Apa format jadwal yang akan didukung di F-02? Apakah cukup dengan format baku yang sudah umum dipakai? | Suberlin Sinaga | **Ditutup** — memakai format cron yang sudah umum dipakai |

---

## 9. Metrik Keberhasilan

| ID | Metrik | Target |
| --- | --- | --- |
| M-01 | Waktu persiapan error, log, dan scheduler di sistem baru | Hemat 3–6 hari per sistem |
| M-02 | Sistem baru memakai Argus untuk error dan log (tidak ada pengukuran formal terhadap konsistensi format) | Adopsi di semua sistem baru |
| M-03 | Persentase sistem baru yang memakai scheduler Argus | 100% |

---

## 10. Glosarium

| Istilah | Arti |
| --- | --- |
| Boilerplate | Kode persiapan berulang yang harus ditulis sebelum bisa mulai ke logika inti |
| Error standar | Format error seragam yang disediakan Argus; membungkus error asli tanpa menghilangkannya |
| Job / Pekerjaan terjadwal | Sebuah tugas yang dijalankan secara otomatis pada waktu-waktu tertentu |
| Logging | Pencatatan kejadian di dalam sistem agar dapat ditelusuri |
| Output standar (stdout) | Saluran keluaran default sebuah program; biasanya tampil di terminal atau ditangkap oleh sistem operasi |
