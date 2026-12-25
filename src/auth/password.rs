use std::sync::{Arc, OnceLock};

use tokio::{sync::Semaphore, task::spawn_blocking};

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};

use crate::errors::error::ArgusErr;

pub const MIN_PASSWORD_LEN: usize = 12;
// Batas atas mencegah DoS lewat input raksasa ke Argon2.
pub const MAX_PASSWORD_LEN: usize = 1024;
/// Batas tunggu antrian Argon2; lewat ini request ditolak alih-alih menumpuk tanpa batas.
const QUEUE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Validasi password untuk registrasi: panjang (karakter, bukan byte) dalam batas dan bukan
/// password yang jelas lemah. Pengecekan password bocor (mis. HIBP) menjadi tanggung jawab konsumen.
pub fn validate_new(password: &str) -> Result<(), ArgusErr> {
    if password.chars().count() < MIN_PASSWORD_LEN
        || password.len() > MAX_PASSWORD_LEN
        || is_weak(password)
    {
        return Err(ArgusErr::BADREQUEST);
    }
    Ok(())
}

const COMMON_BASES: &[&str] = &[
    "password", "passw0rd", "p@ssword", "p@ssw0rd", "qwerty", "qwertyuiop", "qwertyuiopasdf",
    "asdfghjkl", "zxcvbnm", "iloveyou", "letmein", "welcome", "administrator", "admin",
    "changeme", "trustno1", "football", "baseball", "monkey", "dragon", "masterkey", "abc123",
];

/// Menolak pola yang jelas lemah: karakter sama semua, <4 karakter unik, urutan naik/turun
/// (mis. `123456789012`, `abcdefghijkl`), dan password umum yang hanya ditambah angka/simbol di ujung.
fn is_weak(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    let unique: std::collections::HashSet<char> = chars.iter().copied().collect();
    if unique.len() < 4 {
        return true;
    }
    let step = |a: char, b: char| -> i32 {
        match (a, b) {
            ('9', '0') => 1,
            ('0', '9') => -1,
            _ => b as i32 - a as i32,
        }
    };
    let steps: Vec<i32> = chars.windows(2).map(|w| step(w[0], w[1])).collect();
    if steps.iter().all(|s| *s == 1) || steps.iter().all(|s| *s == -1) {
        return true;
    }
    let lower = password.to_lowercase();
    let base = lower.trim_end_matches(|c: char| c.is_ascii_digit() || "!@#$%^&*._-".contains(c));
    COMMON_BASES.contains(&base)
}

/// Validasi password untuk login: tidak kosong dan tidak melebihi batas atas.
/// Batas minimum sengaja tidak dicek agar akun lama tetap bisa login.
pub fn validate_attempt(password: &str) -> Result<(), ArgusErr> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(ArgusErr::BADREQUEST);
    }
    Ok(())
}

pub fn hash(password: &str) -> Result<String, ArgusErr> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ArgusErr::operation_ori(e.to_string()))
}

pub fn verify(password: &str, hash: &str) -> Result<bool, ArgusErr> {
    if hash.is_empty() {
        verify_dummy(password);
        return Ok(false);
    }
    // Hash rusak di storage diperlakukan sebagai gagal login (bukan 501) agar tidak
    // membedakan akun dan tidak membocorkan detail parser; dicatat tanpa isi hash.
    let Ok(parsed) = PasswordHash::new(hash) else {
        tracing::error!("stored password hash is malformed; treating as failed login");
        verify_dummy(password);
        return Ok(false);
    };
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// Menjalankan verifikasi Argon2 terhadap hash palsu agar waktu respons untuk
/// user tak dikenal / user SSO sama dengan user yang punya password.
pub fn verify_dummy(password: &str) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let hash = DUMMY.get_or_init(|| hash("argus-dummy-password").unwrap_or_default());
    if let Ok(parsed) = PasswordHash::new(hash) {
        let _ = Argon2::default().verify_password(password.as_bytes(), &parsed);
    }
}

/// Argon2 berat (CPU + memori): jalankan di thread blocking dan batasi konkurensinya.
/// Izin semaphore dipindahkan KE DALAM closure blocking: jika request dibatalkan (klien putus)
/// pekerjaan yang sudah berjalan tetap memegang izinnya sampai selesai, sehingga batas
/// konkurensi tidak bisa ditembus dengan membatalkan request.
async fn run_limited<T, F>(limit: &Arc<Semaphore>, work: F) -> Result<T, ArgusErr>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = acquire(limit).await?;
    spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|e| ArgusErr::operation("Password worker task failed", e))
}

pub async fn hash_async(limit: &Arc<Semaphore>, password: String) -> Result<String, ArgusErr> {
    run_limited(limit, move || hash(&password)).await?
}

pub async fn verify_async(
    limit: &Arc<Semaphore>,
    password: String,
    hash: String,
) -> Result<bool, ArgusErr> {
    run_limited(limit, move || verify(&password, &hash)).await?
}

/// Error antrian (503) WAJIB diteruskan: kalau ditelan, saat pool penuh email tak dikenal dijawab
/// 401 sementara email terdaftar dijawab 503.
pub async fn verify_dummy_async(limit: &Arc<Semaphore>, password: String) -> Result<(), ArgusErr> {
    run_limited(limit, move || verify_dummy(&password)).await
}

/// Antrian dibatasi oleh timeout: lewat batas ini request ditolak 503 alih-alih menumpuk.
async fn acquire(limit: &Arc<Semaphore>) -> Result<tokio::sync::OwnedSemaphorePermit, ArgusErr> {
    tokio::time::timeout(QUEUE_TIMEOUT, limit.clone().acquire_owned())
        .await
        .map_err(|_| ArgusErr::UNAVAILABLE)?
        .map_err(|e| ArgusErr::operation("Password worker pool closed", e))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    #[test]
    fn weak_and_short_passwords_are_rejected() {
        for bad in [
            "", "short", "123456789012", "210987654321", "abcdefghijkl", "aaaaaaaaaaaa", "abababababab",
            "password1234", "Password123!", "qwertyuiop12", "😀😀😀", "😀😀😀😀😀😀😀😀😀😀😀😀",
        ] {
            assert!(validate_new(bad).is_err(), "{bad:?} seharusnya ditolak");
        }
        for ok in ["correct-horse-battery", "Tr0ub4dor&3-xkcd", "😀🚀🌈🔥🍀🎲🧩🔑🎸🍉🌙⭐", "kuda-hijau-melompat-92"] {
            assert!(validate_new(ok).is_ok(), "{ok:?} seharusnya diterima");
        }
        assert!(validate_new(&"x1".repeat(600)).is_err(), "di atas 1024 byte");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cancelled_requests_cannot_exceed_the_concurrency_limit() {
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        static PEAK: AtomicUsize = AtomicUsize::new(0);
        let limit = Arc::new(Semaphore::new(1));

        // Gelombang: tiap request datang 15 ms setelah sebelumnya dan dibatalkan 20 ms setelah mulai
        // (klien putus). Bila izin ikut terlepas saat dibatalkan, request berikutnya mengambilnya
        // sementara hash sebelumnya (60 ms) masih berjalan -> konkurensi > 1.
        for _ in 0..10 {
            let limit = limit.clone();
            let task = tokio::spawn(async move {
                let _ = run_limited(&limit, || {
                    let now = RUNNING.fetch_add(1, Ordering::SeqCst) + 1;
                    PEAK.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(60));
                    RUNNING.fetch_sub(1, Ordering::SeqCst);
                })
                .await;
            });
            let abort = task.abort_handle();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                abort.abort();
            });
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        tokio::time::sleep(Duration::from_millis(600)).await;

        assert_eq!(PEAK.load(Ordering::SeqCst), 1, "batas konkurensi 1 tidak boleh terlampaui");
        assert_eq!(RUNNING.load(Ordering::SeqCst), 0);
    }
}
