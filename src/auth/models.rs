use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::mfa::LoginOutcome;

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
    /// JWT berumur pendek.
    pub access_token: String,
    /// Token opaque random 64 karakter, disimpan di TokenStore.
    pub refresh_token: String,
    /// Masa berlaku access_token dalam detik.
    pub expires_in: u64,
    /// Terisi setelah login (`None` dari `refresh`). Simpan setahun di cookie `HttpOnly` dan kirimkan
    /// ke `login`: perangkat ini punya jatah percobaan sendiri, jadi tidak ikut tertahan saat orang
    /// lain menebak password akunnya. Bukan kredensial: password dan MFA tetap diminta.
    pub device_token: Option<String>,
}

/// Hasil `oidc_callback`. Berisi token, jadi sengaja tanpa `Debug`/`Serialize`.
pub struct SsoLogin {
    /// `MfaRequired` bila user memakai MFA; perlakukan sama seperti hasil `login`.
    pub login: LoginOutcome,
    pub user_id: i64,
    pub outcome: SsoOutcome,
    pub auth_context: SsoAuthContext,
}

/// Bagaimana user dibuktikan di IdP. Kosong bila IdP tidak melaporkannya (Google tidak).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsoAuthContext {
    pub acr: Option<String>,
    /// Metode autentikasi (RFC 8176), mis. `pwd`, `otp`, `mfa`.
    pub amr: Vec<String>,
    /// Kapan user terakhir benar-benar login di IdP.
    pub auth_time: Option<Timestamp>,
}

/// Hasil `request_email_proof`. Kirim `token` ke `email`, jangan ke respons HTTP.
pub struct EmailProof {
    pub email: String,
    pub token: String,
}

/// Kejadian yang perlu diberitahukan ke user, lihat `AuthConfig::on_alert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityAlert {
    /// Password (atau login SSO) benar, tetapi MFA-nya salah, dari perangkat yang tidak dikenal.
    /// Bila bukan user sendiri, password-nya sudah diketahui orang lain. Paling banyak sekali sehari
    /// per user.
    MfaFailed { user_id: i64 },
}

/// Hasil `reset_password`.
#[derive(Clone)]
pub struct PasswordReset {
    pub user_id: i64,
    /// Simpan seperti `TokenPair::device_token`, supaya user bisa langsung login walau password-nya
    /// terus ditebak orang lain.
    pub device_token: String,
    /// Login password-nya tadi sempat ditahan karena terus ditebak, dan ia belum memakai
    /// MFA. Setelah login, arahkan ke pendaftaran MFA, yang dikonfirmasi lewat email.
    pub recommend_mfa: bool,
}

/// Hasil `confirm_email_change`. Kirim pemberitahuan ke `old_email`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailChanged {
    pub user_id: i64,
    pub old_email: String,
    pub new_email: String,
    /// Akun belum terverifikasi yang tadinya memegang alamat baru dan kini dihapus. Hapus juga data
    /// aplikasinya, bila ada.
    pub released_user_id: Option<i64>,
}

/// Apa yang terjadi pada akun saat login SSO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsoOutcome {
    /// Identitas sudah tertaut sebelumnya; login biasa.
    Existing,
    /// Akun baru dibuat (`auto_provision`).
    Provisioned,
    /// Identitas ditautkan ke akun terverifikasi; password lama dan semua sesi dihapus. Bila `login`
    /// bernilai `MfaRequired`, semua itu baru terjadi setelah `complete_mfa` berhasil.
    Linked,
    /// Akun yang emailnya BELUM terverifikasi diambil alih pemilik email. Pembuatnya bisa orang
    /// lain: konsumen WAJIB membersihkan data aplikasi milik `user_id` yang dibuat sebelum ini
    /// (profil, API key, webhook, undangan, dsb.) dan memberi tahu pemilik email.
    Reclaimed,
}

/// Hasil `register`. Konsumen WAJIB memberi respons HTTP yang identik untuk semua kasus
/// (anti-enumerasi) dan hanya membedakannya lewat email yang dikirim ke alamat tersebut.
#[derive(Clone)]
pub enum Registration {
    /// Akun baru dibuat. Kirim `verification_token` ke `email` (mis. sebagai tautan).
    Created { email: String, verification_token: String },
    /// Akun sudah ada tetapi emailnya belum terverifikasi (pendaftar lama, atau squatter).
    /// Tidak ada data yang diubah; kirim `verification_token` ke `email` seperti `Created`.
    AwaitingVerification { email: String, verification_token: String },
    /// Email sudah terdaftar dan terverifikasi (atau akunnya nonaktif). Jangan beri tahu lewat respons HTTP; kirim email
    /// "seseorang mencoba mendaftar dengan alamat ini" ke `email`.
    AlreadyRegistered { email: String },
    /// Batas email untuk alamat ini tercapai. Jangan kirim apa pun; respons HTTP tetap sama.
    EmailThrottled { email: String },
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Created { email, .. } => f
                .debug_struct("Created")
                .field("email", email)
                .field("verification_token", &"<redacted>")
                .finish(),
            Self::AwaitingVerification { email, .. } => f
                .debug_struct("AwaitingVerification")
                .field("email", email)
                .field("verification_token", &"<redacted>")
                .finish(),
            Self::EmailThrottled { email } => f.debug_struct("EmailThrottled").field("email", email).finish(),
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
    pub family_expires_at: Timestamp,
    /// Hash SHA-256 dari refresh token.
    pub token: String,
    pub expires_at: Timestamp,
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
    /// ID sesi (family refresh token), dipakai `verify_token_strict`. Bukan kredensial.
    pub sid: String,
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

/// State satu konfirmasi ulang di IdP, dari `oidc_reauth_url`. Simpan seperti `OidcSession`.
#[derive(Clone, Serialize, Deserialize)]
pub struct OidcReauth {
    pub(super) session: OidcSession,
    pub(super) sid: String,
    pub(super) started_at: i64,
}

impl OidcReauth {
    /// Untuk mencari state ini lagi saat callback, seperti `OidcSession::csrf_state`.
    pub fn csrf_state(&self) -> &str {
        &self.session.csrf_state
    }
}

/// Bukti pertama untuk perintah sensitif. Sebagai JSON: `{"password": "..."}` atau `{"sso": "..."}`.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reauth {
    Password(String),
    /// Token dari `oidc_reauth_finish`. Untuk akun tanpa password dan aplikasi `sso_only`.
    Sso(String),
}

impl From<&str> for Reauth {
    fn from(password: &str) -> Self {
        Self::Password(password.to_owned())
    }
}

impl From<&String> for Reauth {
    fn from(password: &String) -> Self {
        Self::Password(password.clone())
    }
}

impl From<&Reauth> for Reauth {
    fn from(r: &Reauth) -> Self {
        r.clone()
    }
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
    pub auth_context: SsoAuthContext,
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
