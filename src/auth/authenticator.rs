use chrono::{Duration, Utc};
use rand::Rng;
use rand::distributions::Alphanumeric;

use super::{
    config::AuthConfig,
    jwt::JwtManager,
    models::{Claims, StoredToken, TokenPair},
    oidc::OidcClient,
    password,
    repository::UserRepository,
    store::TokenStore,
};
use crate::errors::error::ArgusErr;

/// Fasad utama autentikasi Argus.
///
/// Generic atas `UserRepository` dan `TokenStore` agar konsumen bebas
/// memilih implementasi database (Iris, Redis, in-memory, dsb).
///
/// # Contoh
/// ```ignore
/// let auth = ArgusAuth::new(config, IrisUserRepo(iris), IrisTokenStore(iris)).await?;
///
/// // Email/password
/// let pair = auth.login("user@example.com", "password123").await?;
///
/// // SSO Google
/// let (url, csrf, nonce) = auth.oidc_authorization_url()?;
/// // Simpan csrf dan nonce ke session, redirect user ke url
///
/// // Callback dari Google
/// let pair = auth.oidc_callback(code, &nonce).await?;
/// ```
pub struct ArgusAuth<U: UserRepository, S: TokenStore> {
    jwt: JwtManager,
    oidc: Option<OidcClient>,
    users: U,
    tokens: S,
    refresh_token_ttl: std::time::Duration,
}

impl<U: UserRepository, S: TokenStore> ArgusAuth<U, S> {
    pub async fn new(config: AuthConfig, users: U, tokens: S) -> Result<Self, ArgusErr> {
        let jwt = JwtManager::new(
            &config.jwt.private_key_pem,
            &config.jwt.public_key_pem,
            config.jwt.access_token_ttl,
            config.jwt.audience,
        )?;

        let oidc = match config.oidc {
            Some(ref oidc_config) => Some(OidcClient::new(oidc_config).await?),
            None => None,
        };

        Ok(Self {
            jwt,
            oidc,
            users,
            tokens,
            refresh_token_ttl: config.jwt.refresh_token_ttl,
        })
    }

    /// Daftarkan user baru dengan email dan password.
    /// Password di-hash Argon2id sebelum disimpan.
    pub async fn register(
        &self,
        email: &str,
        password: &str,
        fullname: &str,
    ) -> Result<(), ArgusErr> {
        let hash = password::hash(password)?;
        self.users.create(email, fullname, &hash).await?;
        Ok(())
    }

    /// Login dengan email dan password. Mengembalikan TokenPair.
    pub async fn login(&self, email: &str, password: &str) -> Result<TokenPair, ArgusErr> {
        let user = self
            .users
            .find_by_email(email)
            .await?
            .ok_or(ArgusErr::UNAUTHENTICATED)?;

        if !user.is_active {
            return Err(ArgusErr::FORBIDDEN);
        }

        if !password::verify(password, &user.password_hash)? {
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        self.issue_tokens(user.id, &user.email).await
    }

    /// Verifikasi JWT access token. Mengembalikan claims jika valid.
    pub fn verify_token(&self, token: &str) -> Result<Claims, ArgusErr> {
        self.jwt.verify(token)
    }

    /// Tukar refresh token lama dengan TokenPair baru (rotation).
    /// Refresh token lama langsung dicabut.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenPair, ArgusErr> {
        let stored: StoredToken = self
            .tokens
            .find(refresh_token)
            .await?
            .ok_or(ArgusErr::UNAUTHENTICATED)?;

        if stored.expires_at < Utc::now() {
            self.tokens.revoke(refresh_token).await?;
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        self.tokens.revoke(refresh_token).await?;

        let user = self
            .users
            .find_by_id(stored.user_id)
            .await?
            .ok_or(ArgusErr::UNAUTHENTICATED)?;

        self.issue_tokens(user.id, &user.email).await
    }

    /// Cabut refresh token (logout).
    pub async fn logout(&self, refresh_token: &str) -> Result<(), ArgusErr> {
        self.tokens.revoke(refresh_token).await
    }

    /// Generate URL untuk memulai alur SSO Google.
    ///
    /// Mengembalikan `(authorization_url, csrf_state, nonce)`.
    /// Konsumen wajib menyimpan `csrf_state` dan `nonce` di session sebelum
    /// meredirect user ke `authorization_url`.
    pub fn oidc_authorization_url(&self) -> Result<(String, String, String), ArgusErr> {
        self.oidc
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))
            .map(|c| c.authorization_url())
    }

    /// Tangani callback dari Google setelah user menyetujui.
    ///
    /// Verifikasi CSRF state adalah tanggung jawab konsumen (bandingkan
    /// `state` dari query param dengan yang disimpan di session).
    /// `nonce` harus sesuai dengan yang dikembalikan oleh `oidc_authorization_url`.
    pub async fn oidc_callback(
        &self,
        code: &str,
        nonce: &str,
    ) -> Result<TokenPair, ArgusErr> {
        let oidc = self
            .oidc
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))?;

        let oidc_user = oidc.exchange_code(code, nonce).await?;

        let user = match self.users.find_by_email(&oidc_user.email).await? {
            Some(u) => u,
            None => {
                self.users
                    .create(&oidc_user.email, &oidc_user.fullname, "")
                    .await?
            }
        };

        if !user.is_active {
            return Err(ArgusErr::FORBIDDEN);
        }

        self.issue_tokens(user.id, &user.email).await
    }

    async fn issue_tokens(&self, user_id: i64, email: &str) -> Result<TokenPair, ArgusErr> {
        let access_token = self.jwt.sign(user_id, email)?;

        let refresh_token: String = rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(64)
            .map(char::from)
            .collect();

        let expires_at = Utc::now()
            + Duration::from_std(self.refresh_token_ttl)
                .map_err(|e| ArgusErr::operation("Invalid refresh token TTL", e))?;

        self.tokens.store(user_id, &refresh_token, expires_at).await?;

        Ok(TokenPair {
            access_token,
            refresh_token,
            expires_in: self.jwt.access_token_ttl_secs(),
        })
    }
}
