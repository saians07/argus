use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// User yang sudah terautentikasi — dikembalikan oleh UserRepository.
#[derive(Clone)]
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

/// Hasil `register`. Konsumen WAJIB memberi respons HTTP yang identik untuk kedua kasus
/// (anti-enumerasi) dan hanya membedakannya lewat email yang dikirim ke alamat tersebut.
#[derive(Clone)]
pub enum Registration {
    /// Akun baru dibuat. Kirim `verification_token` ke `email` (mis. sebagai tautan).
    Created { email: String, verification_token: String },
    /// Email sudah terdaftar. Jangan beri tahu lewat respons HTTP; kirim email
    /// "seseorang mencoba mendaftar dengan alamat ini" ke `email`.
    AlreadyRegistered { email: String },
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Created { email, .. } => f
                .debug_struct("Created")
                .field("email", email)
                .field("verification_token", &"<redacted>")
                .finish(),
            Self::AlreadyRegistered { email } => f.debug_struct("AlreadyRegistered").field("email", email).finish(),
        }
    }
}

/// Data refresh token yang tersimpan di TokenStore.
#[derive(Clone)]
pub struct StoredToken {
    pub user_id: i64,
    /// Identitas sesi; semua token hasil rotasi dari satu login memakai family yang sama.
    pub family_id: String,
    /// Batas umur ABSOLUT sesi (family). Tidak bergeser saat token dirotasi.
    pub family_expires_at: DateTime<Utc>,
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
#[derive(Clone, Serialize, Deserialize)]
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
    /// Klaim `hd` Google Workspace (domain hosted), bila ada. Akun Google pribadi tidak punya.
    pub hosted_domain: Option<String>,
}

// Debug dibuat manual: field sensitif tidak boleh ikut tercetak oleh `{:?}` / `tracing::debug!(?x)`.
impl std::fmt::Debug for AuthUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthUser")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("is_active", &self.is_active)
            .field("email_verified", &self.email_verified)
            .field("password_hash", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for StoredToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredToken")
            .field("user_id", &self.user_id)
            .field("family_expires_at", &self.family_expires_at)
            .field("expires_at", &self.expires_at)
            .field("revoked", &self.revoked)
            .field("token", &"<redacted>")
            .field("family_id", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for OidcSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcSession")
            .field("csrf_state", &"<redacted>")
            .field("nonce", &"<redacted>")
            .field("pkce_verifier", &"<redacted>")
            .finish()
    }
}
