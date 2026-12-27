use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use jiff::Timestamp;
use rand::{Rng, distr::Alphanumeric};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode, jwk::{Jwk, ThumbprintHash}};

use super::{
    config::{JwtAlgorithm, JwtConfig},
    models::Claims,
};
use crate::errors::error::ArgusErr;

pub(super) const MAX_ACCESS_TOKEN_TTL: Duration = Duration::from_secs(60 * 60);
/// `exp` dalam detik bulat: di bawah ini token sudah mati saat diterbitkan.
pub(super) const MIN_TTL: Duration = Duration::from_secs(1);
pub(super) const MAX_SESSION_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);
pub(super) const MAX_EMAIL_VERIFICATION_TTL: Duration = Duration::from_secs(60 * 60);
/// Masa berlaku token reset password: singkat karena token ini setara dengan mengambil alih akun.
pub(super) const PASSWORD_RESET_TTL: Duration = Duration::from_secs(30 * 60);
pub(super) const MAX_REFRESH_TOKEN_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[derive(Clone, Copy)]
pub(super) enum EmailTokenPurpose {
    Verification,
    PasswordReset,
    EmailChange,
    /// Bukti menguasai email akun saat ini, untuk user yang belum punya MFA.
    OwnerProof,
    /// Bukti baru saja login ulang di IdP, untuk akun tanpa password.
    SsoReauth,
    /// Tautan "bukan saya" di email pemberitahuan faktor MFA pertama. `pwf` memuat hash id faktornya.
    CancelMfa,
    /// Penanda perangkat yang pernah berhasil login. Hanya memberi jatah percobaan sendiri.
    Device,
}

/// Masa berlaku penanda perangkat, diperpanjang di setiap login.
pub(super) const DEVICE_TTL: Duration = Duration::from_secs(365 * 24 * 60 * 60);

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct EmailTokenClaims {
    pub sub: i64,
    pub email: String,
    /// Sidik jari kredensial (`password_hash`, dan email lama untuk ganti email) saat token dibuat.
    /// Begitu kredensial berubah, termasuk oleh token itu sendiri, semua token yang beredar mati:
    /// sekali pakai tanpa tabel tambahan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pwf: Option<String>,
    /// Sesi yang meminta ganti email atau bukti pemilik: permintaannya ikut mati begitu sesi itu berakhir.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// `SsoReauth`: IdP membuktikan user baru saja login. `Device`: perangkatnya menyelesaikan login
    /// lengkap, termasuk MFA, bukan hanya reset password.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strong: bool,
    iss: String,
    aud: String,
    pub jti: String,
    iat: u64,
    exp: u64,
}

/// `typ` eksplisit (RFC 8725 §3.11): token satu jenis tidak bisa dipakai sebagai jenis lain.
const ACCESS_TYP: &str = "at+jwt";
const EMAIL_TYP: &str = "argus-email+jwt";

struct VerifyingKey {
    kid: String,
    algorithm: Algorithm,
    key: DecodingKey,
}

impl VerifyingKey {
    fn load(pem: &str, algorithm: JwtAlgorithm) -> Result<Self, ArgusErr> {
        let bytes = pem.as_bytes();
        let key = match algorithm {
            JwtAlgorithm::RS256 | JwtAlgorithm::PS256 => DecodingKey::from_rsa_pem(bytes),
            JwtAlgorithm::ES256 => DecodingKey::from_ec_pem(bytes),
            JwtAlgorithm::EdDSA => DecodingKey::from_ed_pem(bytes),
        }
        .map_err(|e| ArgusErr::operation("Failed to load JWT public key", e))?;
        Ok(Self { kid: key_id(&key)?, algorithm: to_jwt(algorithm), key })
    }
}

fn to_jwt(a: JwtAlgorithm) -> Algorithm {
    match a {
        JwtAlgorithm::RS256 => Algorithm::RS256,
        JwtAlgorithm::PS256 => Algorithm::PS256,
        JwtAlgorithm::ES256 => Algorithm::ES256,
        JwtAlgorithm::EdDSA => Algorithm::EdDSA,
    }
}

/// `kid` = JWK thumbprint (RFC 7638), dihitung dari key-nya, bukan dari teks PEM. Key yang sama
/// dalam format lain (PKCS#1 atau SPKI, dengan komentar) tetap mendapat `kid` yang sama setelah
/// pindah ke `previous_keys`.
fn key_id(key: &DecodingKey) -> Result<String, ArgusErr> {
    Jwk::from_decoding_key(key, None)
        .and_then(|jwk| jwk.thumbprint(ThumbprintHash::SHA256))
        .map_err(|e| ArgusErr::operation("Failed to derive JWT key id", e))
}

pub(super) struct JwtManager {
    encoding_key: EncodingKey,
    /// Untuk semua token selain access token. Terpisah, supaya bocornya private key JWT tidak cukup
    /// untuk membuat tautan reset password.
    internal: (EncodingKey, DecodingKey),
    /// Indeks 0 = pasangan key penandatangan; sisanya key lama.
    verifying_keys: Vec<VerifyingKey>,
    access_token_ttl: Duration,
    audience: String,
    issuer: String,
}

impl JwtManager {
    pub fn new(config: JwtConfig) -> Result<Self, ArgusErr> {
        let JwtConfig { algorithm, private_key_pem, public_key_pem, previous_keys, internal_key, access_token_ttl, audience, issuer, .. } = config;
        let private = private_key_pem.as_bytes();
        let encoding_key = match algorithm {
            JwtAlgorithm::RS256 | JwtAlgorithm::PS256 => EncodingKey::from_rsa_pem(private),
            JwtAlgorithm::ES256 => EncodingKey::from_ec_pem(private),
            JwtAlgorithm::EdDSA => EncodingKey::from_ed_pem(private),
        }
        .map_err(|e| ArgusErr::operation("Failed to load JWT private key", e))?;

        let internal = STANDARD
            .decode(internal_key.trim())
            .ok()
            .filter(|b| b.len() == 32)
            .and_then(|b| Some((EncodingKey::from_secret(&b).ok()?, DecodingKey::from_secret(&b).ok()?)))
            .ok_or_else(|| ArgusErr::operation_ori("JwtConfig.internal_key must be 32 random bytes in base64"))?;

        let mut verifying_keys = vec![VerifyingKey::load(&public_key_pem, algorithm)?];
        for old in &previous_keys {
            let key = VerifyingKey::load(&old.public_key_pem, old.algorithm)?;
            if verifying_keys.iter().any(|k| k.kid == key.kid && k.algorithm == key.algorithm) {
                return Err(ArgusErr::operation_ori("Duplicate JWT key in previous_keys"));
            }
            verifying_keys.push(key);
        }

        // Spasi di ujung hampir pasti salah ketik, dan baris baru dipakai Argus sebagai pemisah.
        for (name, value) in [("audience", &audience), ("issuer", &issuer)] {
            if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
                return Err(ArgusErr::operation_ori(format!(
                    "JWT {name} must not be empty, padded with spaces, or contain control characters"
                )));
            }
        }
        // `#` memisahkan audience token verifikasi. Tanpa larangan ini, app ber-audience
        // "app#email-verification" dan app "app" yang berbagi key + issuer saling menerima token.
        if audience.contains('#') {
            return Err(ArgusErr::operation_ori("JWT audience must not contain '#'"));
        }
        if access_token_ttl < MIN_TTL || access_token_ttl > MAX_ACCESS_TOKEN_TTL {
            return Err(ArgusErr::operation_ori(
                "Access token TTL must be >= 1 second and <= 1 hour",
            ));
        }

        let manager = Self {
            encoding_key,
            internal,
            verifying_keys,
            access_token_ttl,
            audience,
            issuer,
        };

        // Fail-early: key lemah (<2048 bit) gagal di sign, key tidak berpasangan gagal di verify.
        let probe = manager
            .sign(0, "probe@argus.invalid", "probe")
            .map_err(|e| ArgusErr::operation("JWT private key rejected (RSA needs >= 2048 bit)", e))?;
        manager
            .verify(&probe)
            .map_err(|_| ArgusErr::operation_ori("JWT private and public key do not match"))?;

        Ok(manager)
    }

    fn encode<T: serde::Serialize>(&self, typ: &str, claims: &T) -> Result<String, ArgusErr> {
        let current = &self.verifying_keys[0];
        let mut header = Header::new(current.algorithm);
        header.typ = Some(typ.to_owned());
        header.kid = Some(current.kid.clone());
        encode(&header, claims, &self.encoding_key).map_err(|e| ArgusErr::operation("Failed to sign JWT", e))
    }

    /// Algoritmanya harus milik key terdaftar yang ditunjuk `kid`. Satu key RSA boleh terdaftar untuk
    /// dua algoritma, supaya RS256 bisa dipindah ke PS256 lewat `previous_keys`.
    fn decode<T: serde::de::DeserializeOwned>(&self, typ: &str, token: &str, audience: &str, leeway: u64) -> Result<T, ArgusErr> {
        let header = decode_header(token).map_err(|_| ArgusErr::UNAUTHENTICATED)?;
        let kid = header.kid.as_deref().ok_or(ArgusErr::UNAUTHENTICATED)?;
        let key = self.verifying_keys.iter().find(|k| k.kid == kid && k.algorithm == header.alg).ok_or(ArgusErr::UNAUTHENTICATED)?;
        if header.typ.as_deref() != Some(typ) {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        self.validate(key.algorithm, &key.key, token, audience, leeway)
    }

    fn validate<T: serde::de::DeserializeOwned>(&self, algorithm: Algorithm, key: &DecodingKey, token: &str, audience: &str, leeway: u64) -> Result<T, ArgusErr> {
        let mut validation = Validation::new(algorithm);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = leeway;
        validation.set_required_spec_claims(&["exp", "aud", "iss"]);
        validation.set_audience(&[audience]);
        validation.set_issuer(&[&self.issuer]);
        decode::<T>(token, key, &validation)
            .map(|d| d.claims)
            .map_err(|_| ArgusErr::UNAUTHENTICATED)
    }

    pub fn sign(&self, user_id: i64, email: &str, session_id: &str) -> Result<String, ArgusErr> {
        let now = Timestamp::now().as_second() as u64;
        let claims = Claims {
            sub: user_id,
            email: email.to_owned(),
            iss: self.issuer.clone(),
            sid: session_id.to_owned(),
            jti: rand::rng()
                .sample_iter(&Alphanumeric)
                .take(24)
                .map(char::from)
                .collect(),
            aud: self.audience.clone(),
            iat: now,
            exp: now + self.access_token_ttl.as_secs(),
        };
        self.encode(ACCESS_TYP, &claims)
    }

    pub fn verify(&self, token: &str) -> Result<Claims, ArgusErr> {
        self.decode(ACCESS_TYP, token, &self.audience, 30)
    }

    /// Audience khusus per kegunaan, agar token email tidak pernah diterima sebagai access token
    /// (dan sebaliknya), maupun untuk kegunaan email yang lain.
    fn email_token_audience(&self, purpose: EmailTokenPurpose) -> String {
        let suffix = match purpose {
            EmailTokenPurpose::Verification => "email-verification",
            EmailTokenPurpose::PasswordReset => "password-reset",
            EmailTokenPurpose::EmailChange => "email-change",
            EmailTokenPurpose::OwnerProof => "owner-proof",
            EmailTokenPurpose::SsoReauth => "sso-reauth",
            EmailTokenPurpose::CancelMfa => "cancel-mfa",
            EmailTokenPurpose::Device => "device",
        };
        format!("{}#{suffix}", self.audience)
    }

    /// `password_fingerprint` mengikat token ke password saat ini, dan `session_id` ke satu sesi
    /// (lihat `EmailTokenClaims`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_email_token(
        &self,
        purpose: EmailTokenPurpose,
        user_id: i64,
        email: &str,
        password_fingerprint: Option<String>,
        session_id: Option<String>,
        strong: bool,
        ttl: Duration,
    ) -> Result<String, ArgusErr> {
        let now = Timestamp::now().as_second() as u64;
        let claims = EmailTokenClaims {
            sub: user_id,
            email: email.to_owned(),
            pwf: password_fingerprint,
            sid: session_id,
            strong,
            iss: self.issuer.clone(),
            aud: self.email_token_audience(purpose),
            jti: rand::rng().sample_iter(&Alphanumeric).take(24).map(char::from).collect(),
            iat: now,
            exp: now + ttl.as_secs(),
        };
        let mut header = Header::new(Algorithm::HS256);
        header.typ = Some(EMAIL_TYP.to_owned());
        encode(&header, &claims, &self.internal.0).map_err(|e| ArgusErr::operation("Failed to sign token", e))
    }

    /// Tanpa leeway: token email kedaluwarsa tepat waktu.
    pub fn verify_email_token(&self, purpose: EmailTokenPurpose, token: &str) -> Result<EmailTokenClaims, ArgusErr> {
        let header = decode_header(token).map_err(|_| ArgusErr::UNAUTHENTICATED)?;
        if header.typ.as_deref() != Some(EMAIL_TYP) {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        self.validate(Algorithm::HS256, &self.internal.1, token, &self.email_token_audience(purpose), 0)
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn access_token_ttl_secs(&self) -> u64 {
        self.access_token_ttl.as_secs()
    }
}
