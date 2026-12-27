use std::{
    collections::HashSet,
    sync::{Arc, OnceLock},
};

use tokio::{sync::Semaphore, task::spawn_blocking};

use argon2::{
    Argon2, Params,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};

use super::config::PasswordPolicy;
use crate::errors::error::ArgusErr;

// Batas atas mencegah DoS lewat input raksasa ke Argon2.
pub const MAX_PASSWORD_LEN: usize = 1024;
/// Batas tunggu antrian Argon2; lewat ini request ditolak alih-alih menumpuk tanpa batas.
const QUEUE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Validasi password baru: panjang (karakter, bukan byte), pola lemah, daftar password umum, lalu
/// data kebocoran bila dikonfigurasi. `email` dan `name` pemilik tidak boleh termuat. Cek jaringan terakhir, supaya hanya kandidat layak yang dicek.
pub async fn validate_new(policy: &PasswordPolicy, password: &str, email: &str, name: &str) -> Result<(), ArgusErr> {
    if password.chars().count() < policy.min_length
        || password.len() > MAX_PASSWORD_LEN
        || is_weak(password)
        || is_common(password)
        || is_personal(password, email, name)
    {
        return Err(ArgusErr::BADREQUEST);
    }
    if let Some(checker) = &policy.breach_checker
        && checker.is_breached(password).await?
    {
        return Err(ArgusErr::BADREQUEST);
    }
    Ok(())
}

/// Memuat email, bagian sebelum `@`, atau nama lengkap pemiliknya. Pemisah dan huruf besar
/// diabaikan. Yang lebih pendek dari 4 huruf dilewati, karena wajar muncul di kalimat apa pun.
fn is_personal(password: &str, email: &str, name: &str) -> bool {
    let squash = |s: &str| s.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect::<String>();
    let password = squash(password);
    let local = email.split(['@', '+']).next().unwrap_or(email);
    [email, local, name].map(squash).iter().any(|p| p.chars().count() >= 4 && password.contains(p.as_str()))
}

/// Lihat `data/README.md` untuk asal daftarnya.
fn is_common(password: &str) -> bool {
    static LIST: OnceLock<HashSet<&'static str>> = OnceLock::new();
    LIST.get_or_init(|| include_str!("data/common_passwords.txt").lines().collect())
        .contains(password.to_lowercase().as_str())
}

/// Memori terkecil yang disarankan OWASP untuk Argon2id. Di bawahnya, iterasi sebanyak apa pun tidak
/// menahan penebakan paralel dengan GPU.
const MIN_MEMORY_KIB: u32 = 7 * 1024;

/// Batas hash yang mau diverifikasi. Hash impor boleh lebih kuat dari bawaan, tetapi parameter
/// raksasa (satu baris rusak atau disusupkan) menahan izin Argon2 selamanya dan mematikan semua
/// login. Biaya total maksimum sekitar 50 kali bawaan.
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_COST: u64 = 2 * 1024 * 1024;
const MAX_LANES: u32 = 16;

fn is_affordable(hash: &PasswordHash) -> bool {
    let Ok(p) = Params::try_from(hash) else { return false };
    p.m_cost() <= MAX_MEMORY_KIB
        && u64::from(p.m_cost()) * u64::from(p.t_cost()) <= MAX_COST
        && p.p_cost() <= MAX_LANES
        && hash.hash.is_some_and(|h| (16..=64).contains(&h.len()))
}

/// Parameter untuk memperbarui hash ini, atau `None` bila tidak perlu: algoritmanya sudah benar,
/// memorinya minimal `MIN_MEMORY_KIB`, dan biayanya (memori x iterasi) minimal sama dengan bawaan.
///
/// Memori dan biaya total tidak pernah turun, sehingga hash impor yang sengaja dibuat lebih kuat
/// tidak dilemahkan. Iterasi boleh turun bila memorinya naik: kalau tidak, hash bermemori kecil
/// dengan banyak iterasi akan menjadi berkali-kali lebih lambat di setiap login.
pub fn upgrade_params(hash: &str) -> Option<Params> {
    let parsed = PasswordHash::new(hash).ok()?;
    let d = Params::default();
    let Ok(p) = Params::try_from(&parsed) else { return Some(d) };
    let cost = |p: &Params| u64::from(p.m_cost()) * u64::from(p.t_cost());
    let current = parsed.algorithm == argon2::ARGON2ID_IDENT && parsed.version == Some(argon2::Version::default().into());
    if current && p.m_cost() >= MIN_MEMORY_KIB && cost(&p) >= cost(&d) {
        return None;
    }
    let memory = p.m_cost().max(d.m_cost());
    let iterations = u32::try_from(cost(&p).div_ceil(u64::from(memory))).ok()?.max(d.t_cost());
    Params::new(memory, iterations, d.p_cost(), None).ok()
}

const COMMON_BASES: &[&str] = &[
    "password", "passwd", "qwerty", "qwertyuiop", "qwertyuiopasdf", "asdfghjkl", "zxcvbnm", "iloveyou",
    "letmein", "welcome", "administrator", "admin", "changeme", "trustno", "football", "baseball",
    "monkey", "dragon", "masterkey", "master", "abc", "abcd", "login", "user", "root", "test", "secret",
    "super", "sunshine", "princess", "hello",
    // Indonesia
    "bismillah", "alhamdulillah", "assalamualaikum", "subhanallah", "allahuakbar", "insyaallah",
    "indonesia", "merdeka", "garuda", "pancasila", "jakarta", "bandung", "surabaya", "semarang",
    "yogyakarta", "jogja", "medan", "makassar", "palembang", "denpasar", "bali", "bogor", "depok",
    "tangerang", "bekasi", "malang", "solo", "padang", "lampung", "pontianak", "balikpapan", "manado",
    "sayang", "cinta", "aku", "kamu", "sandi", "kata", "rahasia", "sukses", "semangat", "keluarga",
    "bahagia", "selamat", "ganteng", "cantik", "persib", "persija", "januari", "februari", "maret", "april",
    "mei", "juni", "juli", "agustus", "september", "oktober", "november", "desember",
];

/// Menolak pola yang jelas lemah: karakter sama semua, <4 karakter unik, urutan naik/turun
/// (mis. `123456789012`, `abcdefghijkl`), dan kata umum yang hanya digabung atau ditambah
/// angka dan simbol.
fn is_weak(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    let unique: HashSet<char> = chars.iter().copied().collect();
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
    // "Jakarta20262026" dan "2026!passwordadmin" hanya sekuat kata-katanya.
    let lower = password.to_lowercase();
    let core = lower.trim_matches(|c: char| !c.is_alphabetic());
    let plain: String = core
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            c => c,
        })
        .filter(|c| c.is_alphabetic())
        .collect();
    is_common_words(&plain)
}

/// Seluruhnya tersusun dari `COMMON_BASES`.
fn is_common_words(text: &str) -> bool {
    let mut reachable = vec![false; text.len() + 1];
    reachable[0] = true;
    for i in 0..text.len() {
        if reachable[i] {
            for word in COMMON_BASES.iter().filter(|w| text.as_bytes()[i..].starts_with(w.as_bytes())) {
                reachable[i + word.len()] = true;
            }
        }
    }
    !text.is_empty() && reachable[text.len()]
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
    hash_with(password, Params::default())
}

fn hash_with(password: &str, params: Params) -> Result<String, ArgusErr> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::new(argon2::Algorithm::default(), argon2::Version::default(), params)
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
    let Some(parsed) = PasswordHash::new(hash).ok().filter(is_affordable) else {
        tracing::error!("stored password hash is malformed or too expensive; treating as failed login");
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
async fn run_limited<T, F>(limits: &[&Arc<Semaphore>], work: F) -> Result<T, ArgusErr>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let mut permits = Vec::with_capacity(limits.len());
    for limit in limits {
        permits.push(acquire(limit).await?);
    }
    spawn_blocking(move || {
        let _permits = permits;
        work()
    })
    .await
    .map_err(|e| ArgusErr::operation("Password worker task failed", e))
}

/// `lane` adalah semua semaphore yang harus dilewati, dari yang paling sempit: yang mengantre di jalur
/// sempit tidak memegang izin bersama. Lihat `ArgusAuth::lane`.
pub async fn hash_async(lane: &[&Arc<Semaphore>], password: String) -> Result<String, ArgusErr> {
    run_limited(lane, move || hash(&password)).await?
}

pub async fn rehash_async(lane: &[&Arc<Semaphore>], password: String, params: Params) -> Result<String, ArgusErr> {
    run_limited(lane, move || hash_with(&password, params)).await?
}

pub async fn verify_async(lane: &[&Arc<Semaphore>], password: String, hash: String) -> Result<bool, ArgusErr> {
    run_limited(lane, move || verify(&password, &hash)).await?
}

/// Error antrian (503) WAJIB diteruskan: kalau ditelan, saat pool penuh email tak dikenal dijawab
/// 401 sementara email terdaftar dijawab 503.
pub async fn verify_dummy_async(lane: &[&Arc<Semaphore>], password: String) -> Result<(), ArgusErr> {
    run_limited(lane, move || verify_dummy(&password)).await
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
    fn hashes_with_absurd_cost_are_treated_as_corrupt() {
        let phc = |m, t, p| {
            let real = hash("a-long-password").unwrap();
            let tail = real.splitn(5, '$').nth(4).unwrap().to_owned();
            format!("$argon2id$v=19$m={m},t={t},p={p}${tail}")
        };
        let affordable = |h: String| PasswordHash::new(&h).ok().is_some_and(|h| is_affordable(&h));
        assert!(affordable(hash("a-long-password").unwrap()));
        assert!(affordable(phc(65536, 3, 4)), "impor RFC 9106");
        for (m, t, p) in [(19456, u32::MAX, 1), (4_000_000, 1, 1), (262_144, 9, 1), (65536, 1, 200)] {
            assert!(!affordable(phc(m, t, p)), "m={m} t={t} p={p}");
        }
        let started = std::time::Instant::now();
        assert!(!verify("a-long-password", &phc(19456, u32::MAX, 1)).unwrap());
        assert!(started.elapsed().as_secs() < 5);
    }

    #[test]
    fn rehash_only_for_outdated_parameters() {
        assert!(upgrade_params(&hash("x").unwrap()).is_none());
        assert!(upgrade_params("").is_none() && upgrade_params("rusak").is_none());
        let salt = SaltString::generate(&mut OsRng);
        let old = |alg, m, t| {
            Argon2::new(alg, argon2::Version::V0x13, Params::new(m, t, 1, None).unwrap())
                .hash_password(b"x", &salt)
                .unwrap()
                .to_string()
        };
        let target = |h: &str| upgrade_params(h).map(|p| (p.m_cost(), p.t_cost()));
        use argon2::Algorithm::{Argon2i, Argon2id};
        assert_eq!(target(&old(Argon2id, 8192, 1)), Some((19456, 2)));
        assert_eq!(target(&old(Argon2i, 19456, 2)), Some((19456, 2)));
        // tidak pernah turun: yang lebih kuat dibiarkan, dan ganti algoritma mempertahankan biayanya
        for (m, t) in [(65536, 3), (47104, 1), (19456, 3)] {
            assert_eq!(target(&old(Argon2id, m, t)), None, "m={m} t={t}");
        }
        assert_eq!(target(&old(Argon2i, 32768, 3)), Some((32768, 3)));
        assert_eq!(target(&old(Argon2id, 8192, 3)), Some((19456, 2)));
        // memori terlalu kecil walau iterasinya banyak: biaya total tetap, tidak berlipat ganda
        assert_eq!(target(&old(Argon2id, 4096, 10)), Some((19456, 3)));
        assert_eq!(target(&old(Argon2id, 1024, 100)), Some((19456, 6)));
        assert_eq!(target(&old(Argon2id, 7168, 6)), None);
        let upgraded = hash_with("x", upgrade_params(&old(Argon2i, 32768, 3)).unwrap()).unwrap();
        assert!(verify("x", &upgraded).unwrap() && upgrade_params(&upgraded).is_none());
    }

    #[tokio::test]
    async fn length_policy_and_common_list() {
        let strict = PasswordPolicy::default();
        assert!(validate_new(&strict, "kuda-hijau-x92", "", "").await.is_err(), "14 karakter");
        assert!(validate_new(&strict, "kuda-hijau-x921", "", "").await.is_ok(), "15 karakter");
        // ada di daftar umum, lolos panjang dan pola
        for common in ["1qaz2wsx3edc4rfv", "1QAZ2wsx3edc4rfv"] {
            assert!(!is_weak(common));
            assert!(validate_new(&strict, common, "", "").await.is_err(), "{common}");
        }
    }

    #[tokio::test]
    async fn weak_and_short_passwords_are_rejected() {
        let policy = PasswordPolicy::default().with_min_length(12);
        for bad in [
            "", "short", "123456789012", "210987654321", "abcdefghijkl", "aaaaaaaaaaaa", "abababababab",
            "password1234", "Password123!", "qwertyuiop12", "bismillah123456", "Jakarta20262026", "passwordadmin123",
            "2026-P@ssw0rd-Admin!", "cintaindonesia2026", "😀😀😀", "😀😀😀😀😀😀😀😀😀😀😀😀",
        ] {
            assert!(validate_new(&policy, bad, "", "").await.is_err(), "{bad:?} seharusnya ditolak");
        }
        for ok in ["correct-horse-battery", "Tr0ub4dor&3-xkcd", "😀🚀🌈🔥🍀🎲🧩🔑🎸🍉🌙⭐", "kuda-hijau-melompat-92"] {
            assert!(validate_new(&policy, ok, "", "").await.is_ok(), "{ok:?} seharusnya diterima");
        }
        assert!(validate_new(&policy, &"x1".repeat(600), "", "").await.is_err(), "di atas 1024 byte");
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
                let _ = run_limited(&[&limit], || {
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
