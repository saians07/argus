use std::sync::Arc;

use chrono::{Duration, Utc};
use rand::Rng;
use rand::distributions::Alphanumeric;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use super::{
    config::AuthConfig,
    jwt::{JwtManager, MAX_REFRESH_TOKEN_TTL},
    models::{Claims, OidcSession, OidcUser, TokenPair},
    oidc::OidcClient,
    password,
    repository::UserRepository,
    store::TokenStore,
};
use crate::errors::error::ArgusErr;

struct OidcPolicy {
    allowed_domains: Vec<String>,
    auto_provision: bool,
}

/// Fasad utama autentikasi Argus.
///
/// Generic atas `UserRepository` dan `TokenStore` agar konsumen bebas
/// memilih implementasi database (Iris, Redis, in-memory, dsb).
///
/// # Contoh
/// ```ignore
/// let auth = ArgusAuth::new(config, iris.user_repository(), iris.token_store()).await?;
///
/// // Email/password
/// let pair = auth.login("user@example.com", "correct-horse-battery").await?;
///
/// // SSO Google
/// let (url, session) = auth.oidc_authorization_url()?;
/// // Simpan `session` di cookie/session server-side, redirect user ke `url`
///
/// // Callback dari Google: `code` dan `state` dari query string
/// let pair = auth.oidc_callback(&code, &state, &session).await?;
/// ```
pub struct ArgusAuth<U: UserRepository, S: TokenStore> {
    jwt: JwtManager,
    oidc: Option<OidcClient>,
    oidc_policy: Option<OidcPolicy>,
    users: U,
    tokens: S,
    refresh_token_ttl: std::time::Duration,
    password_limit: Arc<Semaphore>,
}

impl<U: UserRepository, S: TokenStore> ArgusAuth<U, S> {
    pub async fn new(config: AuthConfig, users: U, tokens: S) -> Result<Self, ArgusErr> {
        if config.jwt.refresh_token_ttl.is_zero()
            || config.jwt.refresh_token_ttl > MAX_REFRESH_TOKEN_TTL
        {
            return Err(ArgusErr::operation_ori(
                "Refresh token TTL must be > 0 and <= 90 days",
            ));
        }
        if !(1..=256).contains(&config.max_concurrent_password_ops) {
            return Err(ArgusErr::operation_ori(
                "max_concurrent_password_ops must be within 1..=256",
            ));
        }

        let jwt = JwtManager::new(
            &config.jwt.private_key_pem,
            &config.jwt.public_key_pem,
            config.jwt.access_token_ttl,
            config.jwt.audience,
            config.jwt.issuer,
        )?;

        let (oidc, oidc_policy) = match config.oidc {
            Some(ref c) => {
                if c.auto_provision && c.allowed_domains.is_empty() {
                    return Err(ArgusErr::operation_ori(
                        "OIDC auto_provision requires a non-empty allowed_domains list",
                    ));
                }
                let policy = OidcPolicy {
                    allowed_domains: c.allowed_domains.iter().map(|d| d.trim().to_lowercase()).collect(),
                    auto_provision: c.auto_provision,
                };
                (Some(OidcClient::new(c).await?), Some(policy))
            }
            None => (None, None),
        };

        Ok(Self {
            jwt,
            oidc,
            oidc_policy,
            users,
            tokens,
            refresh_token_ttl: config.jwt.refresh_token_ttl,
            password_limit: Arc::new(Semaphore::new(config.max_concurrent_password_ops)),
        })
    }

    /// Daftarkan user baru dengan email dan password (min. 12 karakter).
    /// Email dinormalisasi (trim + lowercase) dan berstatus belum terverifikasi.
    pub async fn register(
        &self,
        email: &str,
        password: &str,
        fullname: &str,
    ) -> Result<(), ArgusErr> {
        let email = normalize_email(email)?;
        password::validate_new(password)?;
        let hash = password::hash_async(&self.password_limit, password.to_owned()).await?;
        self.users.create(&email, fullname, &hash).await?;
        Ok(())
    }

    /// Login dengan email dan password. Mengembalikan TokenPair.
    pub async fn login(&self, email: &str, password: &str) -> Result<TokenPair, ArgusErr> {
        let email = normalize_email(email)?;
        password::validate_attempt(password)?;

        let Some(user) = self.users.find_by_email(&email).await? else {
            password::verify_dummy_async(&self.password_limit, password.to_owned()).await;
            return Err(ArgusErr::UNAUTHENTICATED);
        };

        // Password dicek lebih dulu: status akun hanya terungkap ke pemegang kredensial yang benar.
        let ok = password::verify_async(
            &self.password_limit,
            password.to_owned(),
            user.password_hash.clone(),
        )
        .await?;
        if !ok {
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        if !user.is_active {
            return Err(ArgusErr::FORBIDDEN);
        }

        self.issue_tokens(user.id, &user.email, None).await
    }

    /// Verifikasi JWT access token. Mengembalikan claims jika valid, 401 jika tidak.
    ///
    /// Access token bersifat stateless: tetap valid sampai `exp` walau sesi sudah di-logout.
    /// Gunakan TTL pendek, atau denylist `claims.jti` di sisi konsumen bila perlu cabut instan.
    pub fn verify_token(&self, token: &str) -> Result<Claims, ArgusErr> {
        self.jwt.verify(token)
    }

    /// Tukar refresh token dengan TokenPair baru (rotation).
    ///
    /// Token dikonsumsi secara atomik. Jika token yang sudah dipakai diajukan lagi
    /// (indikasi pencurian), seluruh sesi (family) dicabut. Konsekuensinya, klien yang
    /// mengirim refresh ganda secara paralel akan kehilangan sesinya dan harus login ulang.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenPair, ArgusErr> {
        let hashed = hash_refresh_token(refresh_token);

        let Some(stored) = self.tokens.consume(&hashed).await? else {
            if let Some(old) = self.tokens.find(&hashed).await?
                && old.revoked
            {
                self.tokens.revoke_family(&old.family_id).await?;
            }
            return Err(ArgusErr::UNAUTHENTICATED);
        };

        if stored.expires_at < Utc::now() {
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        let Some(user) = self.users.find_by_id(stored.user_id).await? else {
            self.tokens.revoke_family(&stored.family_id).await?;
            return Err(ArgusErr::UNAUTHENTICATED);
        };

        if !user.is_active {
            self.tokens.revoke_all_for_user(user.id).await?;
            return Err(ArgusErr::FORBIDDEN);
        }

        self.issue_tokens(user.id, &user.email, Some(&stored.family_id))
            .await
    }

    /// Akhiri sesi: seluruh refresh token dalam family yang sama dicabut. Idempoten.
    pub async fn logout(&self, refresh_token: &str) -> Result<(), ArgusErr> {
        if let Some(stored) = self.tokens.find(&hash_refresh_token(refresh_token)).await? {
            self.tokens.revoke_family(&stored.family_id).await?;
        }
        Ok(())
    }

    /// Cabut semua sesi user (mis. setelah ganti password atau user dinonaktifkan).
    pub async fn revoke_all_sessions(&self, user_id: i64) -> Result<(), ArgusErr> {
        self.tokens.revoke_all_for_user(user_id).await
    }

    /// Mulai alur SSO. Mengembalikan `(authorization_url, session)`.
    /// Konsumen wajib menyimpan `session` (cookie bertanda tangan / session server-side)
    /// lalu meredirect user ke `authorization_url`.
    pub fn oidc_authorization_url(&self) -> Result<(String, OidcSession), ArgusErr> {
        self.oidc
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))
            .map(|c| c.authorization_url())
    }

    /// Tangani callback IdP. `state` adalah query param `state` dari callback; dicocokkan
    /// dengan `session.csrf_state`. PKCE dan nonce diverifikasi dari `session`.
    ///
    /// Kebijakan akun:
    /// - email wajib `email_verified = true` di IdP;
    /// - identitas `(issuer, sub)` yang sudah tertaut langsung masuk;
    /// - identitas baru hanya ditautkan ke akun lokal yang emailnya sudah terverifikasi;
    /// - akun baru dibuat hanya jika `auto_provision` aktif (dan domain diizinkan).
    pub async fn oidc_callback(
        &self,
        code: &str,
        state: &str,
        session: &OidcSession,
    ) -> Result<TokenPair, ArgusErr> {
        if !constant_time_eq(state.as_bytes(), session.csrf_state.as_bytes()) {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        let oidc = self
            .oidc
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))?;

        let identity = oidc.exchange_code(code, session).await?;
        self.sso_login(identity).await
    }

    async fn sso_login(&self, identity: OidcUser) -> Result<TokenPair, ArgusErr> {
        let policy = self
            .oidc_policy
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))?;

        if !identity.email_verified {
            return Err(ArgusErr::FORBIDDEN);
        }
        let email = normalize_email(&identity.email)?;
        if !policy.allowed_domains.is_empty() {
            let domain = email.rsplit('@').next().unwrap_or_default();
            if !policy.allowed_domains.iter().any(|d| d == domain) {
                return Err(ArgusErr::FORBIDDEN);
            }
        }

        let user = if let Some(u) = self
            .users
            .find_by_identity(&identity.issuer, &identity.subject)
            .await?
        {
            u
        } else if let Some(u) = self.users.find_by_email(&email).await? {
            // Jangan menautkan ke akun yang emailnya belum terbukti dimiliki (pre-hijacking).
            if !u.email_verified {
                return Err(ArgusErr::FORBIDDEN);
            }
            self.users
                .link_identity(u.id, &identity.issuer, &identity.subject)
                .await?;
            u
        } else if policy.auto_provision {
            self.users
                .create_with_identity(&email, &identity.fullname, &identity.issuer, &identity.subject)
                .await?
        } else {
            return Err(ArgusErr::FORBIDDEN);
        };

        if !user.is_active {
            return Err(ArgusErr::FORBIDDEN);
        }

        self.issue_tokens(user.id, &user.email, None).await
    }

    async fn issue_tokens(
        &self,
        user_id: i64,
        email: &str,
        family_id: Option<&str>,
    ) -> Result<TokenPair, ArgusErr> {
        let access_token = self.jwt.sign(user_id, email)?;

        let refresh_token = random_string(64);
        let family_id = family_id.map(str::to_owned).unwrap_or_else(|| random_string(32));

        let expires_at = Utc::now()
            + Duration::from_std(self.refresh_token_ttl)
                .map_err(|e| ArgusErr::operation("Invalid refresh token TTL", e))?;

        self.tokens
            .store(user_id, &family_id, &hash_refresh_token(&refresh_token), expires_at)
            .await?;

        Ok(TokenPair {
            access_token,
            refresh_token,
            expires_in: self.jwt.access_token_ttl_secs(),
        })
    }
}

fn random_string(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

fn hash_refresh_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Trim + lowercase, dan pastikan bentuknya `local@domain`.
fn normalize_email(email: &str) -> Result<String, ArgusErr> {
    let e = email.trim().to_lowercase();
    match e.split_once('@') {
        Some((l, d)) if !l.is_empty() && !d.is_empty() && !d.contains('@') && e.len() <= 254 => Ok(e),
        _ => Err(ArgusErr::BADREQUEST),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration as StdDuration;

    use chrono::DateTime;

    use super::*;
    use crate::auth::{
        config::JwtConfig,
        models::{AuthUser, StoredToken},
    };

    // Key dibuat saat test berjalan (sekali per proses), bukan disimpan di repo.
    struct Keys {
        a_priv: String,
        a_pub: String,
        b_pub: String,
        weak_priv: String,
        weak_pub: String,
    }

    fn keys() -> &'static Keys {
        use rsa::{
            RsaPrivateKey, RsaPublicKey,
            pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
        };
        static KEYS: std::sync::OnceLock<Keys> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| {
            let gen_pair = |bits: usize| {
                let private = RsaPrivateKey::new(&mut rand::thread_rng(), bits).unwrap();
                let public = RsaPublicKey::from(&private);
                (
                    private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
                    public.to_public_key_pem(LineEnding::LF).unwrap(),
                )
            };
            let (a, b, weak) = std::thread::scope(|s| {
                let a = s.spawn(|| gen_pair(2048));
                let b = s.spawn(|| gen_pair(2048));
                let weak = gen_pair(1024);
                (a.join().unwrap(), b.join().unwrap(), weak)
            });
            Keys { a_priv: a.0, a_pub: a.1, b_pub: b.1, weak_priv: weak.0, weak_pub: weak.1 }
        })
    }
    const PW: &str = "correct-horse-battery";

    #[derive(Default)]
    struct Users {
        users: Mutex<Vec<AuthUser>>,
        identities: Mutex<Vec<(String, String, i64)>>,
    }

    #[async_trait::async_trait]
    impl UserRepository for Users {
        async fn find_by_id(&self, id: i64) -> Result<Option<AuthUser>, ArgusErr> {
            Ok(self.users.lock().unwrap().iter().find(|u| u.id == id).cloned())
        }
        async fn find_by_email(&self, email: &str) -> Result<Option<AuthUser>, ArgusErr> {
            Ok(self.users.lock().unwrap().iter().find(|u| u.email == email).cloned())
        }
        async fn create(&self, email: &str, fullname: &str, hash: &str) -> Result<AuthUser, ArgusErr> {
            self.insert(email, fullname, hash, false)
        }
        async fn find_by_identity(&self, iss: &str, sub: &str) -> Result<Option<AuthUser>, ArgusErr> {
            let uid = self
                .identities
                .lock()
                .unwrap()
                .iter()
                .find(|(i, s, _)| i == iss && s == sub)
                .map(|(_, _, u)| *u);
            Ok(uid.and_then(|id| self.users.lock().unwrap().iter().find(|u| u.id == id).cloned()))
        }
        async fn create_with_identity(&self, email: &str, fullname: &str, iss: &str, sub: &str) -> Result<AuthUser, ArgusErr> {
            let u = self.insert(email, fullname, "", true)?;
            self.identities.lock().unwrap().push((iss.into(), sub.into(), u.id));
            Ok(u)
        }
        async fn link_identity(&self, user_id: i64, iss: &str, sub: &str) -> Result<(), ArgusErr> {
            let mut ids = self.identities.lock().unwrap();
            if ids.iter().any(|(i, s, u)| (i == iss && s == sub) || (i == iss && *u == user_id)) {
                return Err(ArgusErr::BADREQUEST);
            }
            ids.push((iss.into(), sub.into(), user_id));
            Ok(())
        }
    }

    impl Users {
        fn insert(&self, email: &str, fullname: &str, hash: &str, verified: bool) -> Result<AuthUser, ArgusErr> {
            let mut v = self.users.lock().unwrap();
            if v.iter().any(|u| u.email == email) {
                return Err(ArgusErr::BADREQUEST);
            }
            let u = AuthUser {
                id: v.len() as i64 + 1,
                email: email.into(),
                fullname: fullname.into(),
                is_active: true,
                password_hash: hash.into(),
                email_verified: verified,
            };
            v.push(u.clone());
            Ok(u)
        }
    }

    #[derive(Default)]
    struct Tokens(Mutex<HashMap<String, StoredToken>>);

    #[async_trait::async_trait]
    impl TokenStore for Tokens {
        async fn store(&self, user_id: i64, family_id: &str, token: &str, expires_at: DateTime<Utc>) -> Result<(), ArgusErr> {
            self.0.lock().unwrap().insert(
                token.into(),
                StoredToken { user_id, family_id: family_id.into(), token: token.into(), expires_at, revoked: false },
            );
            Ok(())
        }
        async fn find(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> {
            let found = self.0.lock().unwrap().get(token).cloned();
            tokio::task::yield_now().await;
            Ok(found)
        }
        async fn consume(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> {
            let mut m = self.0.lock().unwrap();
            Ok(match m.get_mut(token) {
                Some(t) if !t.revoked => {
                    t.revoked = true;
                    Some(t.clone())
                }
                _ => None,
            })
        }
        async fn revoke_family(&self, family_id: &str) -> Result<(), ArgusErr> {
            self.0.lock().unwrap().values_mut().filter(|t| t.family_id == family_id).for_each(|t| t.revoked = true);
            Ok(())
        }
        async fn revoke_all_for_user(&self, user_id: i64) -> Result<(), ArgusErr> {
            self.0.lock().unwrap().values_mut().filter(|t| t.user_id == user_id).for_each(|t| t.revoked = true);
            Ok(())
        }
    }

    fn config(priv_pem: &str, pub_pem: &str, aud: &str, access: u64) -> AuthConfig {
        AuthConfig {
            jwt: JwtConfig {
                private_key_pem: priv_pem.into(),
                public_key_pem: pub_pem.into(),
                access_token_ttl: StdDuration::from_secs(access),
                refresh_token_ttl: StdDuration::from_secs(3600),
                audience: aud.into(),
                issuer: "argus-test".into(),
            },
            oidc: None,
            max_concurrent_password_ops: 4,
        }
    }

    async fn auth() -> ArgusAuth<Users, Tokens> {
        ArgusAuth::new(config(&keys().a_priv, &keys().a_pub, "app-a", 900), Users::default(), Tokens::default())
            .await
            .unwrap()
    }

    async fn auth_sso(auto_provision: bool, domains: &[&str]) -> ArgusAuth<Users, Tokens> {
        let mut a = auth().await;
        a.oidc_policy = Some(OidcPolicy {
            allowed_domains: domains.iter().map(|d| d.to_string()).collect(),
            auto_provision,
        });
        a
    }

    fn idp(email: &str, verified: bool, sub: &str) -> OidcUser {
        OidcUser {
            issuer: "https://idp.test".into(),
            subject: sub.into(),
            email: email.into(),
            email_verified: verified,
            fullname: "Name".into(),
        }
    }

    fn code(r: Result<impl Sized, ArgusErr>) -> i32 {
        r.err().unwrap().error_code()
    }

    #[tokio::test]
    async fn password_policy_enforced() {
        let a = auth().await;
        assert_eq!(code(a.register("a@x.io", "", "A").await), 400);
        assert_eq!(code(a.register("a@x.io", "short-pw-11", "A").await), 400);
        a.register("a@x.io", PW, "A").await.unwrap();
        assert_eq!(code(a.login("a@x.io", "").await), 400);
    }

    #[tokio::test]
    async fn email_is_normalized() {
        let a = auth().await;
        a.register("  User@X.io ", PW, "A").await.unwrap();
        assert_eq!(code(a.register("user@x.io", PW, "A").await), 400);
        a.login("USER@x.io", PW).await.unwrap();
        assert_eq!(code(a.register("not-an-email", PW, "A").await), 400);
    }

    #[tokio::test]
    async fn inactive_user_cannot_refresh_and_loses_all_sessions() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let p1 = a.login("a@x.io", PW).await.unwrap();
        let p2 = a.login("a@x.io", PW).await.unwrap();
        a.users.users.lock().unwrap()[0].is_active = false;
        assert_eq!(code(a.refresh(&p1.refresh_token).await), 403);
        assert_eq!(code(a.refresh(&p2.refresh_token).await), 401);
    }

    #[tokio::test]
    async fn login_does_not_leak_account_state_without_password() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        a.users.users.lock().unwrap()[0].is_active = false;
        assert_eq!(code(a.login("a@x.io", "wrong-password").await), 401);
        assert_eq!(code(a.login("nobody@x.io", "wrong-password").await), 401);
        assert_eq!(code(a.login("a@x.io", PW).await), 403);
    }

    #[tokio::test]
    async fn refresh_token_not_stored_in_plaintext() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let pair = a.login("a@x.io", PW).await.unwrap();
        let m = a.tokens.0.lock().unwrap();
        assert!(!m.contains_key(&pair.refresh_token));
        assert!(m.contains_key(&hash_refresh_token(&pair.refresh_token)));
    }

    #[tokio::test]
    async fn concurrent_refresh_only_one_succeeds() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let pair = a.login("a@x.io", PW).await.unwrap();
        let rt = pair.refresh_token;
        let (r1, r2, r3) = tokio::join!(a.refresh(&rt), a.refresh(&rt), a.refresh(&rt));
        assert_eq!([r1.is_ok(), r2.is_ok(), r3.is_ok()].iter().filter(|x| **x).count(), 1);
    }

    #[tokio::test]
    async fn reused_token_revokes_whole_family() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let p1 = a.login("a@x.io", PW).await.unwrap();
        let p2 = a.refresh(&p1.refresh_token).await.unwrap();
        // penyerang memakai token lama yang sudah dirotasi
        assert_eq!(code(a.refresh(&p1.refresh_token).await), 401);
        // sesi sah (token terbaru) ikut mati
        assert_eq!(code(a.refresh(&p2.refresh_token).await), 401);
    }

    #[tokio::test]
    async fn logout_revokes_session_and_other_sessions_survive() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let s1 = a.login("a@x.io", PW).await.unwrap();
        let s2 = a.login("a@x.io", PW).await.unwrap();
        a.logout(&s1.refresh_token).await.unwrap();
        assert_eq!(code(a.refresh(&s1.refresh_token).await), 401);
        assert!(a.refresh(&s2.refresh_token).await.is_ok());
    }

    #[tokio::test]
    async fn rejects_bad_config_at_new() {
        let mk = |c| ArgusAuth::<Users, Tokens>::new(c, Users::default(), Tokens::default());
        assert!(mk(config(&keys().a_priv, &keys().a_pub, "", 900)).await.is_err());
        assert!(mk(config(&keys().a_priv, &keys().a_pub, "app", 10 * 365 * 24 * 3600)).await.is_err());
        assert!(mk(config(&keys().a_priv, &keys().a_pub, "app", 0)).await.is_err());
        assert!(mk(config(&keys().weak_priv, &keys().weak_pub, "app", 900)).await.is_err());
        assert!(mk(config(&keys().a_priv, &keys().b_pub, "app", 900)).await.is_err());
        let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
        c.max_concurrent_password_ops = 0;
        assert!(mk(c).await.is_err());
        assert!(mk(config(&keys().a_priv, &keys().a_pub, "app", 900)).await.is_ok());
    }

    #[tokio::test]
    async fn token_from_other_audience_or_issuer_rejected() {
        let a = auth().await;
        let b = ArgusAuth::new(config(&keys().a_priv, &keys().a_pub, "app-b", 900), Users::default(), Tokens::default())
            .await
            .unwrap();
        let mut c = config(&keys().a_priv, &keys().a_pub, "app-a", 900);
        c.jwt.issuer = "someone-else".into();
        let c = ArgusAuth::new(c, Users::default(), Tokens::default()).await.unwrap();
        a.register("a@x.io", PW, "A").await.unwrap();
        let pair = a.login("a@x.io", PW).await.unwrap();
        assert!(a.verify_token(&pair.access_token).is_ok());
        assert_eq!(code(b.verify_token(&pair.access_token)), 401);
        assert_eq!(code(c.verify_token(&pair.access_token)), 401);
        assert_eq!(code(a.verify_token("garbage")), 401);
    }

    #[tokio::test]
    async fn sso_rejects_unverified_idp_email() {
        let a = auth_sso(true, &["corp.id"]).await;
        assert_eq!(code(a.sso_login(idp("boss@corp.id", false, "s1")).await), 403);
    }

    #[tokio::test]
    async fn sso_does_not_link_to_unverified_local_account() {
        let a = auth_sso(true, &["corp.id"]).await;
        a.register("victim@corp.id", PW, "Attacker").await.unwrap();
        assert_eq!(code(a.sso_login(idp("victim@corp.id", true, "victim-sub")).await), 403);
        assert!(a.users.identities.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sso_links_verified_account_and_then_logs_in_by_identity() {
        let a = auth_sso(false, &[]).await;
        a.users.insert("dev@corp.id", "Dev", "", true).unwrap();
        a.sso_login(idp("dev@corp.id", true, "s1")).await.unwrap();
        // email berubah di IdP, identitas (iss, sub) tetap dikenali
        assert!(a.sso_login(idp("dev@corp.id", true, "s1")).await.is_ok());
        // sub lain dengan email sama tidak bisa mengambil alih akun yang sudah tertaut
        assert!(a.sso_login(idp("dev@corp.id", true, "s2")).await.is_err());
    }

    #[tokio::test]
    async fn sso_auto_provision_off_by_default_and_domain_restricted() {
        let off = auth_sso(false, &[]).await;
        assert_eq!(code(off.sso_login(idp("stranger@gmail.com", true, "s1")).await), 403);

        let on = auth_sso(true, &["corp.id"]).await;
        assert_eq!(code(on.sso_login(idp("stranger@gmail.com", true, "s1")).await), 403);
        on.sso_login(idp("new@corp.id", true, "s2")).await.unwrap();
        assert!(on.users.users.lock().unwrap()[0].email_verified);
    }

    #[tokio::test]
    async fn sso_state_mismatch_rejected_before_any_network() {
        let a = auth().await;
        let s = OidcSession { csrf_state: "abc".into(), nonce: "n".into(), pkce_verifier: "v".into() };
        assert_eq!(code(a.oidc_callback("code", "different", &s).await), 401);
    }

    #[tokio::test]
    async fn auto_provision_requires_domain_list() {
        use crate::auth::config::OidcConfig;
        let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
        c.oidc = Some(OidcConfig::google("id".into(), "secret".into(), "https://x/cb".into()).with_auto_provision(true));
        assert!(ArgusAuth::<Users, Tokens>::new(c, Users::default(), Tokens::default()).await.is_err());
    }
}
