use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// User yang sudah terautentikasi — dikembalikan oleh UserRepository.
pub struct AuthUser {
    pub id: i64,
    pub email: String,
    pub fullname: String,
    pub is_active: bool,
    /// Hash password Argon2id. Kosong untuk user SSO.
    pub password_hash: String,
}

/// Pasangan token yang diterbitkan setelah login atau refresh.
pub struct TokenPair {
    /// JWT RS256, short-lived.
    pub access_token: String,
    /// Token opaque random 64 karakter, disimpan di TokenStore.
    pub refresh_token: String,
    /// Masa berlaku access_token dalam detik.
    pub expires_in: u64,
}

/// Data refresh token yang tersimpan di TokenStore.
pub struct StoredToken {
    pub user_id: i64,
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

/// Claims yang dikodekan di dalam JWT access token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// User ID.
    pub sub: i64,
    pub email: String,
    /// Audience — identifier aplikasi yang menerbitkan token.
    pub aud: String,
    /// Unix timestamp saat token diterbitkan.
    pub iat: u64,
    /// Unix timestamp saat token kadaluarsa.
    pub exp: u64,
}

/// Data user yang dikembalikan dari provider OIDC (internal).
pub(super) struct OidcUser {
    pub email: String,
    pub fullname: String,
}
