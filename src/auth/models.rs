use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// User yang sudah terautentikasi — dikembalikan oleh UserRepository.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: i64,
    pub email: String,
    pub fullname: String,
    pub is_active: bool,
    /// Hash password Argon2id. Kosong untuk user SSO.
    pub password_hash: String,
    /// True hanya jika kepemilikan email sudah terbukti (mis. dari IdP atau verifikasi email).
    /// Registrasi email/password selalu menghasilkan `false`.
    pub email_verified: bool,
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
#[derive(Debug, Clone)]
pub struct StoredToken {
    pub user_id: i64,
    /// Identitas sesi; semua token hasil rotasi dari satu login memakai family yang sama.
    pub family_id: String,
    /// Hash SHA-256 dari refresh token.
    pub token: String,
    pub expires_at: DateTime<Utc>,
    /// True jika token sudah dipakai/dicabut. Pemakaian ulang token revoked = indikasi pencurian.
    pub revoked: bool,
}

/// Claims yang dikodekan di dalam JWT access token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// User ID.
    pub sub: i64,
    pub email: String,
    /// Issuer — pihak yang menerbitkan token (`JwtConfig::issuer`).
    pub iss: String,
    /// ID unik token (untuk denylist/audit oleh konsumen).
    pub jti: String,
    /// Audience — identifier aplikasi yang menerbitkan token.
    pub aud: String,
    /// Unix timestamp saat token diterbitkan.
    pub iat: u64,
    /// Unix timestamp saat token kadaluarsa.
    pub exp: u64,
}

/// State satu alur SSO. Konsumen wajib menyimpannya (cookie/session server-side)
/// antara `oidc_authorization_url` dan `oidc_callback`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcSession {
    pub csrf_state: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

/// Identitas terverifikasi dari ID token OIDC (internal).
pub(super) struct OidcUser {
    pub issuer: String,
    /// Klaim `sub` — pengenal stabil di sisi IdP.
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub fullname: String,
}
