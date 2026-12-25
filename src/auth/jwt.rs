use std::time::Duration;

use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};

use super::models::Claims;
use crate::errors::error::ArgusErr;

pub(super) struct JwtManager {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    access_token_ttl: Duration,
    audience: String,
}

impl JwtManager {
    pub fn new(
        private_key_pem: &str,
        public_key_pem: &str,
        access_token_ttl: Duration,
        audience: String,
    ) -> Result<Self, ArgusErr> {
        let encoding_key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
            .map_err(|e| ArgusErr::operation("Failed to load RSA private key", e))?;
        let decoding_key = DecodingKey::from_rsa_pem(public_key_pem.as_bytes())
            .map_err(|e| ArgusErr::operation("Failed to load RSA public key", e))?;
        Ok(Self {
            encoding_key,
            decoding_key,
            access_token_ttl,
            audience,
        })
    }

    pub fn sign(&self, user_id: i64, email: &str) -> Result<String, ArgusErr> {
        let now = Utc::now().timestamp() as u64;
        let claims = Claims {
            sub: user_id,
            email: email.to_owned(),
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
        validation.set_audience(&[&self.audience]);
        decode::<Claims>(token, &self.decoding_key, &validation)
            .map(|data| data.claims)
            .map_err(|e| ArgusErr::operation("Invalid or expired token", e))
    }

    pub fn access_token_ttl_secs(&self) -> u64 {
        self.access_token_ttl.as_secs()
    }
}
