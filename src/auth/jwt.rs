use std::time::Duration;

use chrono::Utc;
use rand::{Rng, distr::Alphanumeric};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};

use super::models::Claims;
use crate::errors::error::ArgusErr;

pub(super) const MAX_ACCESS_TOKEN_TTL: Duration = Duration::from_secs(60 * 60);
pub(super) const MAX_SESSION_LIFETIME: Duration = Duration::from_secs(365 * 24 * 60 * 60);
pub(super) const MAX_EMAIL_VERIFICATION_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
pub(super) const MAX_REFRESH_TOKEN_TTL: Duration = Duration::from_secs(90 * 24 * 60 * 60);

#[derive(serde::Serialize, serde::Deserialize)]
struct EmailVerificationClaims {
    sub: i64,
    email: String,
    iss: String,
    aud: String,
    jti: String,
    iat: u64,
    exp: u64,
}

pub(super) struct JwtManager {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    access_token_ttl: Duration,
    audience: String,
    issuer: String,
}

impl JwtManager {
    pub fn new(
        private_key_pem: &str,
        public_key_pem: &str,
        access_token_ttl: Duration,
        audience: String,
        issuer: String,
    ) -> Result<Self, ArgusErr> {
        let encoding_key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
            .map_err(|e| ArgusErr::operation("Failed to load RSA private key", e))?;
        let decoding_key = DecodingKey::from_rsa_pem(public_key_pem.as_bytes())
            .map_err(|e| ArgusErr::operation("Failed to load RSA public key", e))?;

        if audience.trim().is_empty() {
            return Err(ArgusErr::operation_ori("JWT audience must not be empty"));
        }
        // `#` memisahkan audience token verifikasi. Tanpa larangan ini, app ber-audience
        // "app#email-verification" dan app "app" yang berbagi key + issuer saling menerima token.
        if audience.contains('#') {
            return Err(ArgusErr::operation_ori("JWT audience must not contain '#'"));
        }
        if issuer.trim().is_empty() {
            return Err(ArgusErr::operation_ori("JWT issuer must not be empty"));
        }
        if access_token_ttl.is_zero() || access_token_ttl > MAX_ACCESS_TOKEN_TTL {
            return Err(ArgusErr::operation_ori(
                "Access token TTL must be > 0 and <= 1 hour",
            ));
        }

        let manager = Self {
            encoding_key,
            decoding_key,
            access_token_ttl,
            audience,
            issuer,
        };

        // Fail-early: key lemah (<2048 bit) gagal di sign, key tidak berpasangan gagal di verify.
        let probe = manager
            .sign(0, "probe@argus.invalid")
            .map_err(|e| ArgusErr::operation("RSA private key rejected (need >= 2048-bit RSA)", e))?;
        manager
            .verify(&probe)
            .map_err(|_| ArgusErr::operation_ori("JWT private and public key do not match"))?;

        Ok(manager)
    }

    pub fn sign(&self, user_id: i64, email: &str) -> Result<String, ArgusErr> {
        let now = Utc::now().timestamp() as u64;
        let claims = Claims {
            sub: user_id,
            email: email.to_owned(),
            iss: self.issuer.clone(),
            jti: rand::rng()
                .sample_iter(&Alphanumeric)
                .take(24)
                .map(char::from)
                .collect(),
            aud: self.audience.clone(),
            iat: now,
            exp: now + self.access_token_ttl.as_secs(),
        };
        encode(&Header::new(Algorithm::RS256), &claims, &self.encoding_key)
            .map_err(|e| ArgusErr::operation("Failed to sign JWT", e))
    }

    pub fn verify(&self, token: &str) -> Result<Claims, ArgusErr> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 30;
        validation.set_required_spec_claims(&["exp", "aud", "iss"]);
        validation.set_audience(&[&self.audience]);
        validation.set_issuer(&[&self.issuer]);
        decode::<Claims>(token, &self.decoding_key, &validation)
            .map(|data| data.claims)
            .map_err(|_| ArgusErr::UNAUTHENTICATED)
    }

    /// Audience khusus agar token verifikasi tidak pernah diterima sebagai access token (dan sebaliknya).
    fn verification_audience(&self) -> String {
        format!("{}#email-verification", self.audience)
    }

    pub fn sign_email_verification(&self, user_id: i64, email: &str, ttl: Duration) -> Result<String, ArgusErr> {
        let now = Utc::now().timestamp() as u64;
        let claims = EmailVerificationClaims {
            sub: user_id,
            email: email.to_owned(),
            iss: self.issuer.clone(),
            aud: self.verification_audience(),
            jti: rand::rng().sample_iter(&Alphanumeric).take(24).map(char::from).collect(),
            iat: now,
            exp: now + ttl.as_secs(),
        };
        encode(&Header::new(Algorithm::RS256), &claims, &self.encoding_key)
            .map_err(|e| ArgusErr::operation("Failed to sign verification token", e))
    }

    /// Mengembalikan `(user_id, email)`. Tanpa leeway: token verifikasi kedaluwarsa tepat waktu.
    pub fn verify_email_verification(&self, token: &str) -> Result<(i64, String), ArgusErr> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_exp = true;
        validation.leeway = 0;
        validation.set_audience(&[self.verification_audience()]);
        validation.set_issuer(&[&self.issuer]);
        validation.set_required_spec_claims(&["exp", "aud", "iss"]);
        decode::<EmailVerificationClaims>(token, &self.decoding_key, &validation)
            .map(|d| (d.claims.sub, d.claims.email))
            .map_err(|_| ArgusErr::UNAUTHENTICATED)
    }

    pub fn access_token_ttl_secs(&self) -> u64 {
        self.access_token_ttl.as_secs()
    }
}
