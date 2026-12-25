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

/// Validasi password untuk registrasi: tidak kosong, panjang dalam batas.
pub fn validate_new(password: &str) -> Result<(), ArgusErr> {
    if password.len() < MIN_PASSWORD_LEN || password.len() > MAX_PASSWORD_LEN {
        return Err(ArgusErr::BADREQUEST);
    }
    Ok(())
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
    let parsed = PasswordHash::new(hash)
        .map_err(|e| ArgusErr::operation_ori(e.to_string()))?;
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

/// Argon2 berat (CPU + memori): jalankan di thread blocking dan batasi konkurensinya
/// agar login massal tidak menghabiskan runtime async maupun memori.
pub async fn hash_async(limit: &Arc<Semaphore>, password: String) -> Result<String, ArgusErr> {
    let _permit = acquire(limit).await?;
    spawn_blocking(move || hash(&password))
        .await
        .map_err(|e| ArgusErr::operation("Password hashing task failed", e))?
}

pub async fn verify_async(
    limit: &Arc<Semaphore>,
    password: String,
    hash: String,
) -> Result<bool, ArgusErr> {
    let _permit = acquire(limit).await?;
    spawn_blocking(move || verify(&password, &hash))
        .await
        .map_err(|e| ArgusErr::operation("Password verification task failed", e))?
}

pub async fn verify_dummy_async(limit: &Arc<Semaphore>, password: String) {
    if let Ok(_permit) = acquire(limit).await {
        let _ = spawn_blocking(move || verify_dummy(&password)).await;
    }
}

async fn acquire(limit: &Arc<Semaphore>) -> Result<tokio::sync::OwnedSemaphorePermit, ArgusErr> {
    limit
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| ArgusErr::operation("Password worker pool closed", e))
}
