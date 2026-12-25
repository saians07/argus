use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use rand::distr::Alphanumeric;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use super::{
    config::{AuthConfig, GOOGLE_ISSUER},
    jwt::{JwtManager, MAX_EMAIL_VERIFICATION_TTL, MAX_REFRESH_TOKEN_TTL, MAX_SESSION_LIFETIME},
    models::{AuthUser, Claims, OidcSession, OidcUser, Registration, SsoLogin, SsoOutcome, TokenPair},
    oidc::OidcClient,
    password,
    repository::UserRepository,
    store::TokenStore,
};
use crate::errors::error::ArgusErr;

struct OidcPolicy {
    allowed_domains: Vec<String>,
    auto_provision: bool,
    require_hosted_domain: bool,
}

impl OidcPolicy {
    /// Apakah IdP berwenang atas email ini, sehingga boleh dipakai mencocokkan akun lokal?
    ///
    /// `email_verified` saja tidak cukup di Google: akun PRIBADI bisa dibuat dengan alamat
    /// `@corp.id` dan tetap terverifikasi setelah pemiliknya keluar dari perusahaan. Google hanya
    /// berwenang atas `@gmail.com` dan domain Workspace (`hd`). `hd` yang terdaftar di
    /// `allowed_domains` diterima untuk domain sekunder Workspace yang sama.
    fn email_is_authoritative(&self, identity: &OidcUser, email: &str) -> bool {
        if !self.require_hosted_domain && identity.issuer != GOOGLE_ISSUER {
            return true;
        }
        let domain = email.rsplit('@').next().unwrap_or_default();
        domain == "gmail.com"
            || identity
                .hosted_domain
                .as_deref()
                .is_some_and(|hd| hd == domain || self.allowed_domains.iter().any(|d| d == hd))
    }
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
/// let login = auth.oidc_callback(&code, &state, &session).await?;
/// ```
pub struct ArgusAuth<U: UserRepository, S: TokenStore> {
    jwt: JwtManager,
    oidc: Option<OidcClient>,
    oidc_policy: Option<OidcPolicy>,
    users: U,
    tokens: S,
    refresh_token_ttl: std::time::Duration,
    session_max_lifetime: std::time::Duration,
    require_verified_email: bool,
    email_verification_ttl: std::time::Duration,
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
        if config.jwt.session_max_lifetime.is_zero()
            || config.jwt.session_max_lifetime > MAX_SESSION_LIFETIME
        {
            return Err(ArgusErr::operation_ori(
                "Session max lifetime must be > 0 and <= 365 days",
            ));
        }
        if config.email_verification_ttl.is_zero() || config.email_verification_ttl > MAX_EMAIL_VERIFICATION_TTL {
            return Err(ArgusErr::operation_ori(
                "Email verification TTL must be > 0 and <= 7 days",
            ));
        }
        if !(1..=64).contains(&config.max_concurrent_password_ops) {
            return Err(ArgusErr::operation_ori(
                "max_concurrent_password_ops must be within 1..=64",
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
                    require_hosted_domain: c.require_hosted_domain,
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
            session_max_lifetime: config.jwt.session_max_lifetime,
            require_verified_email: config.require_verified_email,
            email_verification_ttl: config.email_verification_ttl,
            password_limit: Arc::new(Semaphore::new(config.max_concurrent_password_ops)),
        })
    }

    /// Daftarkan user baru dengan email dan password (min. 12 karakter).
    /// Email dinormalisasi (trim + lowercase) dan berstatus belum terverifikasi.
    ///
    /// Email yang sudah terdaftar BUKAN error: hasilnya `AlreadyRegistered`, atau
    /// `AwaitingVerification` bila belum terverifikasi. Hash dan tanda tangan dikerjakan di semua
    /// jalur, sehingga selisih waktunya tinggal satu INSERT. Konsumen harus memberi respons HTTP
    /// yang identik untuk semua hasil dan membedakannya hanya lewat email yang dikirim.
    ///
    /// Password di sini bersifat sementara: yang berlaku setelah verifikasi adalah password yang
    /// diberikan ke `verify_email`.
    ///
    /// Tidak ada cooldown: tiap panggilan untuk email yang belum terverifikasi menghasilkan token
    /// baru. Konsumen WAJIB membatasi pengiriman email per alamat dan per IP.
    pub async fn register(
        &self,
        email: &str,
        password: &str,
        fullname: &str,
    ) -> Result<Registration, ArgusErr> {
        let email = normalize_email(email)?;
        validate_fullname(fullname)?;
        password::validate_new(password)?;
        // Selalu hash lebih dulu agar waktu respons tidak membocorkan apakah email sudah ada.
        let hash = password::hash_async(&self.password_limit, password.to_owned()).await?;

        if let Some(existing) = self.users.find_by_email(&email).await? {
            return self.existing_registration(existing, email);
        }
        let user = match self.users.create(&email, fullname, &hash).await {
            Ok(u) => u,
            // balapan dengan pendaftar lain: kalah di UNIQUE(email) berarti email sudah ada
            Err(e) => {
                return match self.users.find_by_email(&email).await? {
                    Some(existing) => self.existing_registration(existing, email),
                    None => Err(e),
                };
            }
        };
        let verification_token = self
            .jwt
            .sign_email_verification(user.id, &user.email, self.email_verification_ttl)?;
        Ok(Registration::Created { email, verification_token })
    }

    fn existing_registration(&self, user: AuthUser, email: String) -> Result<Registration, ArgusErr> {
        // Selalu ditandatangani, juga bila hasilnya dibuang, agar waktunya sama di semua jalur.
        let verification_token = self
            .jwt
            .sign_email_verification(user.id, &user.email, self.email_verification_ttl)?;
        Ok(if user.is_active && !user.email_verified {
            Registration::AwaitingVerification { email, verification_token }
        } else {
            Registration::AlreadyRegistered { email }
        })
    }

    /// Buat token verifikasi baru (kirim ulang). Mengembalikan `Some` hanya untuk akun aktif yang
    /// emailnya belum terverifikasi; `None` untuk selainnya. Respons HTTP harus tetap generik.
    /// Tidak ada cooldown: konsumen WAJIB membatasi pengiriman email per alamat dan per IP.
    pub async fn request_email_verification(&self, email: &str) -> Result<Option<String>, ArgusErr> {
        let email = normalize_email(email)?;
        let user = self.users.find_by_email(&email).await?;
        // Selalu ditandatangani, juga bila hasilnya dibuang, agar waktunya sama di semua jalur.
        let token = self.jwt.sign_email_verification(
            user.as_ref().map_or(0, |u| u.id),
            &email,
            self.email_verification_ttl,
        )?;
        // `email` harus persis sama dengan yang tersimpan, karena dicocokkan lagi oleh verify_email
        Ok(user.filter(|u| u.is_active && !u.email_verified).map(|_| token))
    }

    /// Konfirmasi kepemilikan email dari token yang dikirim lewat `register` /
    /// `request_email_verification`, sekaligus menetapkan password akun.
    ///
    /// Password wajib diisi oleh pembuka tautan karena hanya dialah yang terbukti memiliki email:
    /// password saat `register` bisa saja milik orang lain. Password lama tertimpa dan semua sesi
    /// lama dicabut. Token sekali pakai: 401 bila tidak valid, kedaluwarsa, sudah dipakai, akun
    /// nonaktif, atau email akun sudah berubah sejak token diterbitkan.
    pub async fn verify_email(&self, token: &str, password: &str) -> Result<(), ArgusErr> {
        let (user_id, email) = self.jwt.verify_email_verification(token)?;
        let user = self
            .users
            .find_by_id(user_id)
            .await?
            .ok_or(ArgusErr::UNAUTHENTICATED)?;
        if user.email != email || user.email_verified || !user.is_active {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        password::validate_new(password)?;
        let hash = password::hash_async(&self.password_limit, password.to_owned()).await?;
        if !self.users.verify_email_with_password(user_id, &hash).await? {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        self.tokens.revoke_all_for_user(user_id).await
    }

    /// Login dengan email dan password. Mengembalikan TokenPair.
    ///
    /// Dengan `require_verified_email`, akun yang belum terverifikasi dijawab 401, sama seperti
    /// password salah. Kalau dibedakan, penyerang cukup mendaftar lalu login dengan password-nya
    /// sendiri untuk tahu apakah sebuah email sudah terdaftar. Tampilkan pesan gabungan, misalnya
    /// "email/password salah atau email belum diverifikasi", beserta tautan kirim ulang.
    pub async fn login(&self, email: &str, password: &str) -> Result<TokenPair, ArgusErr> {
        let email = normalize_email(email)?;
        password::validate_attempt(password)?;

        let Some(user) = self.users.find_by_email(&email).await? else {
            password::verify_dummy_async(&self.password_limit, password.to_owned()).await?;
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

        if self.require_verified_email && !user.email_verified {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        if !user.is_active {
            return Err(ArgusErr::FORBIDDEN);
        }

        self.issue_tokens(&user, None).await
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
                // Pemakaian ulang token yang sudah dirotasi = indikasi pencurian. Dicatat tanpa
                // rahasia apa pun (hanya id user) agar bisa dipantau/alert.
                tracing::warn!(user_id = old.user_id, "refresh token reuse detected; revoking session family");
                self.tokens.revoke_family(&old.family_id).await?;
            }
            return Err(ArgusErr::UNAUTHENTICATED);
        };

        // Umur absolut sesi: tidak bergeser oleh rotasi, sehingga token curian tidak bisa hidup selamanya.
        // Pertahanan berlapis: pencabutan yang commit sesudah token ini diterbitkan/disimpan tetap
        // menang, walau implementasi `consume` tidak mengecek family (race logout vs refresh).
        if self.tokens.is_family_revoked(&stored.family_id).await? {
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        if stored.expires_at < Utc::now() || stored.family_expires_at < Utc::now() {
            self.tokens.revoke_family(&stored.family_id).await?;
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        let Some(user) = self.users.find_by_id(stored.user_id).await? else {
            self.tokens.revoke_family(&stored.family_id).await?;
            return Err(ArgusErr::UNAUTHENTICATED);
        };

        if !user.is_active || (self.require_verified_email && !user.email_verified) {
            self.tokens.revoke_all_for_user(user.id).await?;
            return Err(ArgusErr::FORBIDDEN);
        }

        self.issue_tokens(
            &user,
            Some((&stored.family_id, stored.family_expires_at)),
        )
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
    /// - identitas baru ditautkan ke akun lokal yang emailnya sudah terverifikasi;
    /// - akun lokal yang emailnya belum terverifikasi diambil alih (`SsoOutcome::Reclaimed`);
    /// - akun baru dibuat hanya jika `auto_provision` aktif (dan domain diizinkan).
    ///
    /// Periksa `outcome`: `Reclaimed` mewajibkan pembersihan data aplikasi di sisi konsumen.
    pub async fn oidc_callback(
        &self,
        code: &str,
        state: &str,
        session: &OidcSession,
    ) -> Result<SsoLogin, ArgusErr> {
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

    async fn sso_login(&self, identity: OidcUser) -> Result<SsoLogin, ArgusErr> {
        let policy = self
            .oidc_policy
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))?;

        if !identity.email_verified {
            return Err(ArgusErr::FORBIDDEN);
        }
        let email = normalize_email(&identity.email)?;
        if policy.require_hosted_domain && !policy.allowed_domains.is_empty() {
            // Akun Google pribadi bisa ber-email @domain-anda; hanya Workspace yang punya `hd`.
            match identity.hosted_domain.as_deref() {
                Some(hd) if policy.allowed_domains.iter().any(|d| d == hd) => {}
                _ => return Err(ArgusErr::FORBIDDEN),
            }
        }
        if !policy.allowed_domains.is_empty() {
            let domain = email.rsplit('@').next().unwrap_or_default();
            if !policy.allowed_domains.iter().any(|d| d == domain) {
                return Err(ArgusErr::FORBIDDEN);
            }
        }

        let (user, outcome) = if let Some(u) = self
            .users
            .find_by_identity(&identity.issuer, &identity.subject)
            .await?
        {
            (u, SsoOutcome::Existing)
        } else if let Some(u) = self.users.find_by_email(&email).await? {
            if !u.is_active || !policy.email_is_authoritative(&identity, &email) {
                return Err(ArgusErr::FORBIDDEN);
            }
            let outcome = if u.email_verified {
                // link_identity juga mengosongkan password (akun jadi SSO-only), jadi sesi lama
                // yang dibuat dengan password itu harus ikut dicabut.
                self.users
                    .link_identity(u.id, &identity.issuer, &identity.subject)
                    .await?;
                self.tokens.revoke_all_for_user(u.id).await?;
                SsoOutcome::Linked
            } else {
                // Akun lokal ini didaftarkan tanpa bukti kepemilikan email (bisa saja squatter).
                // Pemilik sah yang terbukti lewat IdP mengambil alih: password lama dihapus dan
                // semua sesi lama dicabut. Data aplikasi buatan squatter hanya bisa dibersihkan
                // konsumen, karena itu hasilnya dilaporkan lewat `SsoOutcome::Reclaimed`.
                self.users
                    .claim_unverified_with_identity(u.id, &identity.issuer, &identity.subject)
                    .await?;
                self.tokens.revoke_all_for_user(u.id).await?;
                SsoOutcome::Reclaimed
            };
            // keduanya baru saja mengosongkan password di storage
            (AuthUser { password_hash: String::new(), ..u }, outcome)
        } else if policy.auto_provision {
            let u = self
                .users
                .create_with_identity(&email, &identity.fullname, &identity.issuer, &identity.subject)
                .await?;
            (u, SsoOutcome::Provisioned)
        } else {
            return Err(ArgusErr::FORBIDDEN);
        };

        if !user.is_active {
            return Err(ArgusErr::FORBIDDEN);
        }

        let tokens = self.issue_tokens(&user, None).await?;
        Ok(SsoLogin { tokens, user_id: user.id, outcome })
    }

    async fn issue_tokens(
        &self,
        user: &AuthUser,
        family: Option<(&str, DateTime<Utc>)>,
    ) -> Result<TokenPair, ArgusErr> {
        if user.id <= 0 {
            return Err(ArgusErr::operation_ori("Invalid user id from repository"));
        }
        let access_token = self.jwt.sign(user.id, &user.email)?;

        let now = Utc::now();
        let (family_id, family_expires_at) = match family {
            Some((id, exp)) => (id.to_owned(), exp),
            None => (
                random_string(32),
                now + Duration::from_std(self.session_max_lifetime)
                    .map_err(|e| ArgusErr::operation("Invalid session lifetime", e))?,
            ),
        };
        let refresh_token = random_string(64);
        let expires_at = (now
            + Duration::from_std(self.refresh_token_ttl)
                .map_err(|e| ArgusErr::operation("Invalid refresh token TTL", e))?)
        .min(family_expires_at);

        self.tokens
            .store(
                user.id,
                &family_id,
                family_expires_at,
                &hash_refresh_token(&refresh_token),
                expires_at,
            )
            .await?;

        // logout/revoke yang berjalan bersamaan dengan penerbitan ini tidak boleh kalah:
        // pengecekan SETELAH store menutup celah antara consume() dan store().
        if self.tokens.is_family_revoked(&family_id).await? {
            self.tokens.revoke_family(&family_id).await?;
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        // Sesi BARU belum punya family saat deaktivasi / ganti kredensial mencabut "semua sesi",
        // jadi tidak ikut tercabut. Baca ulang user SETELAH store: perubahan yang commit sejak
        // kredensial dicek membatalkan sesi ini.
        let current = self.users.find_by_id(user.id).await?;
        if !current.is_some_and(|c| c.is_active && c.password_hash == user.password_hash) {
            self.tokens.revoke_family(&family_id).await?;
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        Ok(TokenPair {
            access_token,
            refresh_token,
            expires_in: self.jwt.access_token_ttl_secs(),
        })
    }
}

fn random_string(len: usize) -> String {
    rand::rng()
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

/// Trim + lowercase, lalu pastikan bentuknya `local@domain.tld` tanpa spasi/karakter kontrol.
fn normalize_email(email: &str) -> Result<String, ArgusErr> {
    let e = email.trim().to_lowercase();
    let ok = e.len() <= 254
        && !e.chars().any(|c| c.is_control() || c.is_whitespace())
        && matches!(e.split_once('@'), Some((l, d))
            if !l.is_empty()
                && l.len() <= 64
                && !d.contains('@')
                && d.contains('.')
                && !d.starts_with('.')
                && !d.ends_with('.')
                && !d.contains(".."));
    if ok { Ok(e) } else { Err(ArgusErr::BADREQUEST) }
}

fn validate_fullname(name: &str) -> Result<(), ArgusErr> {
    if name.trim().is_empty() || name.chars().count() > 200 || name.chars().any(|c| c.is_control()) {
        return Err(ArgusErr::BADREQUEST);
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
#[path = "../../tests/support/mod.rs"]
mod test_support;

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;
    use std::time::Duration as StdDuration;

    use chrono::DateTime;

    use super::*;
    use crate::auth::{
        config::{JwtConfig, OidcConfig},
        models::{AuthUser, StoredToken},
    };

    struct Keys {
        a_priv: String,
        a_pub: String,
        b_pub: String,
        weak_priv: String,
        weak_pub: String,
    }

    // Di-cache di target/argus-test-keys sehingga hanya run pertama yang membuat key.
    fn keys() -> &'static Keys {
        static KEYS: std::sync::OnceLock<Keys> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| {
            let mut k = super::test_support::load(&[("rsa2048-1", 2048), ("rsa2048-2", 2048), ("rsa1024-1", 1024)])
                .into_iter();
            let (a, b, weak) = (k.next().unwrap(), k.next().unwrap(), k.next().unwrap());
            Keys {
                a_priv: a.private_pem,
                a_pub: a.public_pem,
                b_pub: b.public_pem,
                weak_priv: weak.private_pem,
                weak_pub: weak.public_pem,
            }
        })
    }

    const PW: &str = "correct-horse-battery";

    #[derive(Default)]
    struct Users {
        users: Mutex<Vec<AuthUser>>,
        identities: Mutex<Vec<(String, String, i64)>>,
        /// perubahan yang "commit" tepat sebelum pembacaan ulang setelah store()
        on_find_by_id: Mutex<Option<fn(&mut AuthUser)>>,
    }

    #[async_trait::async_trait]
    impl UserRepository for Users {
        async fn find_by_id(&self, id: i64) -> Result<Option<AuthUser>, ArgusErr> {
            let mut users = self.users.lock().unwrap();
            let user = users.iter_mut().find(|u| u.id == id);
            Ok(user.map(|u| {
                if let Some(f) = self.on_find_by_id.lock().unwrap().take() {
                    f(u);
                }
                u.clone()
            }))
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
            // kontrak: link_identity juga mengosongkan password (SSO-only)
            if let Some(u) = self.users.lock().unwrap().iter_mut().find(|u| u.id == user_id) {
                u.password_hash.clear();
            }
            Ok(())
        }
        async fn verify_email_with_password(&self, user_id: i64, hash: &str) -> Result<bool, ArgusErr> {
            let mut users = self.users.lock().unwrap();
            let Some(u) = users.iter_mut().find(|u| u.id == user_id && u.is_active && !u.email_verified) else {
                return Ok(false);
            };
            u.password_hash = hash.into();
            u.email_verified = true;
            Ok(true)
        }
        async fn claim_unverified_with_identity(&self, user_id: i64, iss: &str, sub: &str) -> Result<(), ArgusErr> {
            let mut users = self.users.lock().unwrap();
            let u = users.iter_mut().find(|u| u.id == user_id).ok_or(ArgusErr::NOTFOUND)?;
            if u.email_verified {
                return Err(ArgusErr::FORBIDDEN);
            }
            u.email_verified = true;
            u.password_hash.clear();
            self.identities.lock().unwrap().push((iss.into(), sub.into(), user_id));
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
    struct Tokens {
        tokens: Mutex<HashMap<String, StoredToken>>,
        tombstones: Mutex<HashSet<String>>,
        /// false = meniru store yang `consume`-nya tidak mengecek family (kontrak dilanggar)
        lax_consume: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl TokenStore for Tokens {
        async fn store(&self, user_id: i64, family_id: &str, family_expires_at: DateTime<Utc>, token: &str, expires_at: DateTime<Utc>) -> Result<(), ArgusErr> {
            // jendela race: logout/revoke dapat menyela di antara consume() dan insert ini
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            self.tokens.lock().unwrap().insert(
                token.into(),
                StoredToken { user_id, family_id: family_id.into(), family_expires_at, token: token.into(), expires_at, revoked: false },
            );
            Ok(())
        }
        async fn find(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> {
            let found = self.tokens.lock().unwrap().get(token).cloned();
            tokio::task::yield_now().await;
            Ok(found)
        }
        async fn consume(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> {
            let mut m = self.tokens.lock().unwrap();
            Ok(match m.get_mut(token) {
                Some(t)
                    if !t.revoked
                        && (self.lax_consume.load(std::sync::atomic::Ordering::SeqCst)
                            || !self.tombstones.lock().unwrap().contains(&t.family_id)) =>
                {
                    t.revoked = true;
                    Some(t.clone())
                }
                _ => None,
            })
        }
        async fn revoke_family(&self, family_id: &str) -> Result<(), ArgusErr> {
            self.tombstones.lock().unwrap().insert(family_id.into());
            self.tokens.lock().unwrap().values_mut().filter(|t| t.family_id == family_id).for_each(|t| t.revoked = true);
            Ok(())
        }
        async fn revoke_all_for_user(&self, user_id: i64) -> Result<(), ArgusErr> {
            let fams: Vec<String> = self.tokens.lock().unwrap().values().filter(|t| t.user_id == user_id).map(|t| t.family_id.clone()).collect();
            for f in fams {
                self.revoke_family(&f).await?;
            }
            Ok(())
        }
        async fn is_family_revoked(&self, family_id: &str) -> Result<bool, ArgusErr> {
            Ok(self.tombstones.lock().unwrap().contains(family_id))
        }
    }

    fn config(priv_pem: &str, pub_pem: &str, aud: &str, access: u64) -> AuthConfig {
        AuthConfig {
            jwt: JwtConfig {
                private_key_pem: priv_pem.into(),
                public_key_pem: pub_pem.into(),
                access_token_ttl: StdDuration::from_secs(access),
                refresh_token_ttl: StdDuration::from_secs(3600),
                session_max_lifetime: StdDuration::from_secs(86400),
                audience: aud.into(),
                issuer: "argus-test".into(),
            },
            oidc: None,
            max_concurrent_password_ops: 4,
            require_verified_email: false,
            email_verification_ttl: StdDuration::from_secs(86400),
        }
    }

    async fn auth_verified() -> ArgusAuth<Users, Tokens> {
        let mut c = config(&keys().a_priv, &keys().a_pub, "app-a", 900);
        c.require_verified_email = true;
        ArgusAuth::new(c, Users::default(), Tokens::default()).await.unwrap()
    }

    fn token_of(r: Registration) -> String {
        match r {
            Registration::Created { verification_token, .. }
            | Registration::AwaitingVerification { verification_token, .. } => verification_token,
            other => panic!("diharapkan Created, dapat {other:?}"),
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
            require_hosted_domain: false,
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
            hosted_domain: None,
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
    async fn email_and_fullname_validation() {
        let a = auth().await;
        a.register("  User@X.io ", PW, "A").await.unwrap();
        assert!(matches!(a.register("user@x.io", PW, "A").await, Ok(Registration::AwaitingVerification { .. })));
        a.login("USER@x.io", PW).await.unwrap();
        for bad in ["not-an-email", "a@localhost", "a b@x.io", "a@x..io", "a@.x.io", "a\n@x.io", "@x.io", "a@b@x.io"] {
            assert_eq!(code(a.register(bad, PW, "A").await), 400, "{bad:?}");
        }
        assert_eq!(code(a.register("b@x.io", PW, "").await), 400);
        assert_eq!(code(a.register("b@x.io", PW, &"n".repeat(201)).await), 400);
        assert_eq!(code(a.register("b@x.io", PW, "Bad\nName").await), 400);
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
    async fn corrupt_stored_hash_is_a_plain_401() {
        let a = auth().await;
        a.users.insert("a@x.io", "A", "this-is-not-a-phc-hash", true).unwrap();
        assert_eq!(code(a.login("a@x.io", PW).await), 401);
    }

    #[tokio::test]
    async fn refresh_token_not_stored_in_plaintext() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let pair = a.login("a@x.io", PW).await.unwrap();
        let m = a.tokens.tokens.lock().unwrap();
        assert!(!m.contains_key(&pair.refresh_token));
        assert!(m.contains_key(&hash_refresh_token(&pair.refresh_token)));
    }

    #[tokio::test]
    async fn concurrent_refresh_never_yields_more_than_one_live_session() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let rt = a.login("a@x.io", PW).await.unwrap().refresh_token;
        let (r1, r2, r3) = tokio::join!(a.refresh(&rt), a.refresh(&rt), a.refresh(&rt));
        let ok = [r1.is_ok(), r2.is_ok(), r3.is_ok()].iter().filter(|x| **x).count();
        let live = a.tokens.tokens.lock().unwrap().values().filter(|t| !t.revoked).count();
        // pemakaian ganda terdeteksi sebagai reuse -> family dicabut (0 hidup); tidak pernah > 1
        assert!(ok <= 1 && live <= 1, "ok={ok} live={live}");
    }

    #[tokio::test]
    async fn reused_token_revokes_whole_family() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let p1 = a.login("a@x.io", PW).await.unwrap();
        let p2 = a.refresh(&p1.refresh_token).await.unwrap();
        assert_eq!(code(a.refresh(&p1.refresh_token).await), 401);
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
    async fn logout_racing_an_inflight_refresh_cannot_leave_a_live_session() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let rt = a.login("a@x.io", PW).await.unwrap().refresh_token;
        let (refreshed, _) = tokio::join!(a.refresh(&rt), a.logout(&rt));
        // token baru boleh gagal diterbitkan, tetapi tidak boleh ada token aktif tersisa di family itu
        assert!(refreshed.is_err());
        assert!(a.tokens.tokens.lock().unwrap().values().all(|t| t.revoked));
    }

    #[tokio::test]
    async fn session_lifetime_is_absolute_across_rotation() {
        let mut c = config(&keys().a_priv, &keys().a_pub, "app-a", 900);
        c.jwt.session_max_lifetime = StdDuration::from_secs(2);
        let a = ArgusAuth::new(c, Users::default(), Tokens::default()).await.unwrap();
        a.register("a@x.io", PW, "A").await.unwrap();
        let p1 = a.login("a@x.io", PW).await.unwrap();
        let p2 = a.refresh(&p1.refresh_token).await.unwrap();
        {
            let m = a.tokens.tokens.lock().unwrap();
            let t1 = &m[&hash_refresh_token(&p1.refresh_token)];
            let t2 = &m[&hash_refresh_token(&p2.refresh_token)];
            assert_eq!(t1.family_expires_at, t2.family_expires_at, "rotasi tidak boleh menggeser batas absolut");
            assert!(t2.expires_at <= t2.family_expires_at, "token tidak boleh hidup melebihi sesi");
        }
        tokio::time::sleep(StdDuration::from_millis(2200)).await;
        assert_eq!(code(a.refresh(&p2.refresh_token).await), 401);
    }

    #[tokio::test]
    async fn rejects_bad_config_at_new() {
        let k = keys();
        let mk = |c| ArgusAuth::<Users, Tokens>::new(c, Users::default(), Tokens::default());
        assert!(mk(config(&k.a_priv, &k.a_pub, "", 900)).await.is_err());
        assert!(mk(config(&k.a_priv, &k.a_pub, "app", 10 * 365 * 24 * 3600)).await.is_err());
        assert!(mk(config(&k.a_priv, &k.a_pub, "app", 2 * 3600)).await.is_err());
        assert!(mk(config(&k.a_priv, &k.a_pub, "app", 0)).await.is_err());
        assert!(mk(config(&k.weak_priv, &k.weak_pub, "app", 900)).await.is_err());
        assert!(mk(config(&k.a_priv, &k.b_pub, "app", 900)).await.is_err());
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.max_concurrent_password_ops = 0;
        assert!(mk(c).await.is_err());
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.max_concurrent_password_ops = 65;
        assert!(mk(c).await.is_err());
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.jwt.session_max_lifetime = StdDuration::ZERO;
        assert!(mk(c).await.is_err());
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.jwt.session_max_lifetime = StdDuration::from_secs(366 * 86400);
        assert!(mk(c).await.is_err());
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.email_verification_ttl = StdDuration::ZERO;
        assert!(mk(c).await.is_err());
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.email_verification_ttl = StdDuration::from_secs(8 * 86400);
        assert!(mk(c).await.is_err());
        assert!(mk(config(&k.a_priv, &k.a_pub, "app", 900)).await.is_ok());
    }

    #[tokio::test]
    async fn oidc_urls_must_be_https_unless_loopback() {
        let mk = |issuer: &str, redirect: &str| {
            let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
            let mut o = OidcConfig::google("id".into(), "secret".into(), redirect.into());
            o.issuer_url = issuer.into();
            c.oidc = Some(o);
            ArgusAuth::<Users, Tokens>::new(c, Users::default(), Tokens::default())
        };
        // ditolak sebelum ada koneksi jaringan
        assert!(mk("http://idp.example.com", "https://app.example.com/cb").await.is_err());
        assert!(mk("https://idp.example.com", "http://app.example.com/cb").await.is_err());
        assert!(mk("ftp://idp.example.com", "https://app.example.com/cb").await.is_err());
    }

    #[tokio::test]
    async fn token_from_other_audience_or_issuer_rejected() {
        let k = keys();
        let a = auth().await;
        let b = ArgusAuth::new(config(&k.a_priv, &k.a_pub, "app-b", 900), Users::default(), Tokens::default())
            .await
            .unwrap();
        let mut c = config(&k.a_priv, &k.a_pub, "app-a", 900);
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
    async fn debug_output_never_contains_secrets() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let user = a.users.find_by_email("a@x.io").await.unwrap().unwrap();
        assert!(user.password_hash.starts_with("$argon2"));
        let dbg = format!("{user:?}");
        assert!(!dbg.contains(&user.password_hash) && !dbg.contains("$argon2"), "{dbg}");

        let s = OidcSession { csrf_state: "CSRF-SECRET".into(), nonce: "NONCE-SECRET".into(), pkce_verifier: "PKCE-SECRET".into() };
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("SECRET"), "{dbg}");

        let pair = a.login("a@x.io", PW).await.unwrap();
        let stored = a.tokens.tokens.lock().unwrap()[&hash_refresh_token(&pair.refresh_token)].clone();
        let dbg = format!("{stored:?}");
        assert!(!dbg.contains(&stored.token) && !dbg.contains(&stored.family_id), "{dbg}");
    }

    #[tokio::test]
    async fn sso_rejects_unverified_idp_email() {
        let a = auth_sso(true, &["corp.id"]).await;
        assert_eq!(code(a.sso_login(idp("boss@corp.id", false, "s1")).await), 403);
    }

    #[tokio::test]
    async fn sso_owner_reclaims_squatted_account_and_squatter_is_locked_out() {
        let a = auth_sso(false, &[]).await;
        a.register("victim@corp.id", "attacker-pw-123", "Squatter").await.unwrap();
        let attacker = a.login("victim@corp.id", "attacker-pw-123").await.unwrap();

        // pemilik email sungguhan (terbukti oleh IdP) mengambil alih
        let owner = a.sso_login(idp("victim@corp.id", true, "victim-sub")).await.unwrap();
        assert!(a.verify_token(&owner.tokens.access_token).is_ok());
        assert_eq!(owner.outcome, SsoOutcome::Reclaimed, "konsumen harus tahu untuk membersihkan data squatter");
        assert_eq!(owner.user_id, 1);

        assert_eq!(code(a.login("victim@corp.id", "attacker-pw-123").await), 401, "password squatter harus mati");
        assert_eq!(code(a.refresh(&attacker.refresh_token).await), 401, "sesi squatter harus dicabut");
        let u = a.users.find_by_email("victim@corp.id").await.unwrap().unwrap();
        assert!(u.email_verified && u.password_hash.is_empty());
        // login SSO berikutnya lewat identitas (iss, sub)
        assert!(a.sso_login(idp("victim@corp.id", true, "victim-sub")).await.is_ok());
        // IdP lain / sub lain tidak bisa mengklaim lagi akun yang sudah terverifikasi
        assert!(a.sso_login(idp("victim@corp.id", true, "someone-else")).await.is_err());
    }

    #[tokio::test]
    async fn sso_inactive_unverified_account_is_not_reclaimed() {
        let a = auth_sso(false, &[]).await;
        a.register("v@corp.id", PW, "V").await.unwrap();
        a.users.users.lock().unwrap()[0].is_active = false;
        assert_eq!(code(a.sso_login(idp("v@corp.id", true, "s")).await), 403);
        assert!(a.users.identities.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sso_links_verified_account_and_then_logs_in_by_identity() {
        let a = auth_sso(false, &[]).await;
        a.users.insert("dev@corp.id", "Dev", "", true).unwrap();
        assert_eq!(a.sso_login(idp("dev@corp.id", true, "s1")).await.unwrap().outcome, SsoOutcome::Linked);
        assert_eq!(a.sso_login(idp("dev@corp.id", true, "s1")).await.unwrap().outcome, SsoOutcome::Existing);
        assert!(a.sso_login(idp("dev@corp.id", true, "s2")).await.is_err());
    }

    #[tokio::test]
    async fn sso_auto_provision_off_by_default_and_domain_restricted() {
        let off = auth_sso(false, &[]).await;
        assert_eq!(code(off.sso_login(idp("stranger@gmail.com", true, "s1")).await), 403);

        let on = auth_sso(true, &["corp.id"]).await;
        assert_eq!(code(on.sso_login(idp("stranger@gmail.com", true, "s1")).await), 403);
        assert_eq!(on.sso_login(idp("new@corp.id", true, "s2")).await.unwrap().outcome, SsoOutcome::Provisioned);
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
        let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
        c.oidc = Some(OidcConfig::google("id".into(), "secret".into(), "https://x.example/cb".into()).with_auto_provision(true));
        assert!(ArgusAuth::<Users, Tokens>::new(c, Users::default(), Tokens::default()).await.is_err());
    }

    #[tokio::test]
    async fn duplicate_register_is_not_an_error_and_creates_nothing() {
        let a = auth().await;
        assert!(matches!(a.register("a@x.io", PW, "A").await, Ok(Registration::Created { .. })));
        assert!(matches!(a.register("a@x.io", PW, "B").await, Ok(Registration::AwaitingVerification { .. })));
        a.users.users.lock().unwrap()[0].email_verified = true;
        assert!(matches!(a.register(" A@X.io ", PW, "B").await, Ok(Registration::AlreadyRegistered { .. })));
        assert_eq!(a.users.users.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unverified_email_cannot_log_in_until_verified() {
        let a = auth_verified().await;
        let token = token_of(a.register("a@x.io", PW, "A").await.unwrap());
        // sama persis dengan password salah: kalau tidak, daftar-lalu-login jadi oracle enumerasi
        assert_eq!(code(a.login("a@x.io", PW).await), 401);
        assert_eq!(code(a.login("a@x.io", "wrong-password").await), 401);
        assert_eq!(code(a.verify_email(&token, "short").await), 400);
        a.verify_email(&token, PW).await.unwrap();
        assert_eq!(code(a.verify_email(&token, "another-password-9x").await), 401, "token sekali pakai");
        assert!(a.login("a@x.io", PW).await.is_ok());
    }

    #[tokio::test]
    async fn verification_and_access_tokens_are_not_interchangeable() {
        let a = auth().await;
        let vt = token_of(a.register("a@x.io", PW, "A").await.unwrap());
        assert_eq!(code(a.verify_token(&vt)), 401, "token verifikasi bukan access token");
        let access = a.login("a@x.io", PW).await.unwrap().access_token;
        assert_eq!(code(a.verify_email(&access, PW).await), 401, "access token bukan token verifikasi");
        assert_eq!(code(a.verify_email("garbage", PW).await), 401);
    }

    #[tokio::test]
    async fn expired_or_stale_verification_token_is_rejected() {
        let mut c = config(&keys().a_priv, &keys().a_pub, "app-a", 900);
        c.email_verification_ttl = StdDuration::from_secs(1);
        let a = ArgusAuth::new(c, Users::default(), Tokens::default()).await.unwrap();
        let token = token_of(a.register("a@x.io", PW, "A").await.unwrap());
        tokio::time::sleep(StdDuration::from_millis(2200)).await; // exp dibandingkan dalam detik bulat
        assert_eq!(code(a.verify_email(&token, PW).await), 401, "kedaluwarsa tanpa leeway");

        let fresh = a.request_email_verification("a@x.io").await.unwrap().unwrap();
        a.users.users.lock().unwrap()[0].email = "changed@x.io".into();
        assert_eq!(code(a.verify_email(&fresh, PW).await), 401, "email berubah sejak token diterbitkan");
    }

    #[tokio::test]
    async fn request_email_verification_only_for_unverified_active_accounts() {
        let a = auth().await;
        assert!(a.request_email_verification("nobody@x.io").await.unwrap().is_none());
        a.register("a@x.io", PW, "A").await.unwrap();
        assert!(a.request_email_verification("a@x.io").await.unwrap().is_some());
        a.users.users.lock().unwrap()[0].is_active = false;
        assert!(a.request_email_verification("a@x.io").await.unwrap().is_none());
        a.users.users.lock().unwrap()[0].is_active = true;
        a.users.users.lock().unwrap()[0].email_verified = true;
        assert!(a.request_email_verification("a@x.io").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn refresh_requires_verified_email_when_enforced() {
        let a = auth_verified().await;
        let t = token_of(a.register("a@x.io", PW, "A").await.unwrap());
        a.verify_email(&t, PW).await.unwrap();
        let pair = a.login("a@x.io", PW).await.unwrap();
        a.users.users.lock().unwrap()[0].email_verified = false;
        assert_eq!(code(a.refresh(&pair.refresh_token).await), 403);
    }

    #[tokio::test]
    async fn squatter_is_harmless_when_verification_is_required() {
        let mut a = auth_verified().await;
        a.oidc_policy = Some(OidcPolicy { allowed_domains: vec![], auto_provision: false, require_hosted_domain: false });
        // penyerang mendaftar dengan email korban: tidak bisa login karena tidak bisa memverifikasi
        a.register("victim@corp.id", "attacker-pw-123", "Squatter").await.unwrap();
        assert_eq!(code(a.login("victim@corp.id", "attacker-pw-123").await), 401);
        assert!(matches!(a.register("victim@corp.id", PW, "Victim").await, Ok(Registration::AwaitingVerification { .. })));
        // korban lewat SSO mengambil alih akun, tanpa bantuan admin
        assert!(a.sso_login(idp("victim@corp.id", true, "victim-sub")).await.is_ok());
        assert_eq!(code(a.login("victim@corp.id", "attacker-pw-123").await), 401);
    }

    #[tokio::test]
    async fn owner_without_sso_evicts_squatter_through_email_verification() {
        for required in [true, false] {
            let mut a = auth_verified().await;
            a.require_verified_email = required;
            const EVIL: &str = "attacker-pw-123";
            a.register("victim@corp.id", EVIL, "Squatter").await.unwrap();
            let attacker = a.login("victim@corp.id", EVIL).await;
            assert_eq!(attacker.is_ok(), !required);

            // pemilik mendaftar seperti biasa, membuka tautan di emailnya, menetapkan password sendiri
            let token = token_of(a.register("victim@corp.id", PW, "Victim").await.unwrap());
            a.verify_email(&token, PW).await.unwrap();

            assert!(a.login("victim@corp.id", PW).await.is_ok());
            assert_eq!(code(a.login("victim@corp.id", EVIL).await), 401, "password squatter harus mati");
            if let Ok(t) = attacker {
                assert_eq!(code(a.refresh(&t.refresh_token).await), 401, "sesi squatter harus dicabut");
            }
        }
    }

    #[tokio::test]
    async fn register_then_login_is_not_an_enumeration_oracle() {
        let a = auth_verified().await;
        a.users.insert("taken@x.io", "T", &password::hash("the-real-owner-pw").unwrap(), true).unwrap();
        for email in ["taken@x.io", "fresh@x.io"] {
            a.register(email, PW, "Probe").await.unwrap();
            assert_eq!(code(a.login(email, PW).await), 401, "{email}");
        }
    }

    #[tokio::test]
    async fn saturated_password_queue_does_not_reveal_accounts() {
        let a = auth().await;
        a.register("known@x.io", PW, "K").await.unwrap();
        let _busy = a.password_limit.acquire_many(4).await.unwrap();
        tokio::time::pause(); // batas tunggu antrian 10 detik terlewati seketika
        for email in ["known@x.io", "unknown@x.io"] {
            assert_eq!(code(a.login(email, PW).await), 503, "{email}");
        }
    }

    #[tokio::test]
    async fn audience_cannot_collide_with_the_verification_audience() {
        for aud in ["app#email-verification", "app#x", "#"] {
            let c = config(&keys().a_priv, &keys().a_pub, aud, 900);
            assert!(ArgusAuth::new(c, Users::default(), Tokens::default()).await.is_err(), "{aud}");
        }
    }

    #[tokio::test]
    async fn login_loses_against_concurrent_deactivation_or_password_change() {
        let changes: [fn(&mut AuthUser); 2] = [|u| u.is_active = false, |u| u.password_hash.clear()];
        for change in changes {
            let a = auth().await;
            a.register("a@x.io", PW, "A").await.unwrap();
            *a.users.on_find_by_id.lock().unwrap() = Some(change);
            assert_eq!(code(a.login("a@x.io", PW).await), 401);
            assert!(a.tokens.tokens.lock().unwrap().values().all(|t| t.revoked), "sesi tidak boleh tersisa");
        }
    }

    #[tokio::test]
    async fn sso_link_wipes_password_and_sessions_so_a_pre_hijacker_cannot_survive() {
        let a = auth_sso(false, &[]).await;
        // penyerang mendaftar dengan email korban
        let token = token_of(a.register("victim@corp.id", "attacker-pw-123", "Squatter").await.unwrap());
        // akun terverifikasi dengan password yang diketahui penyerang (mis. bocor)
        a.verify_email(&token, "attacker-pw-123").await.unwrap();
        let attacker = a.login("victim@corp.id", "attacker-pw-123").await.unwrap();

        // korban lalu login lewat SSO: identitas tertaut ke akun yang sama
        a.sso_login(idp("victim@corp.id", true, "victim-sub")).await.unwrap();

        assert_eq!(code(a.login("victim@corp.id", "attacker-pw-123").await), 401, "password penyerang harus mati");
        assert_eq!(code(a.refresh(&attacker.refresh_token).await), 401, "sesi penyerang harus dicabut");
    }

    #[tokio::test]
    async fn google_personal_account_with_company_email_is_rejected_by_hd() {
        let mut a = auth_sso(true, &["corp.id"]).await;
        a.oidc_policy.as_mut().unwrap().require_hosted_domain = true;
        // akun Google pribadi (mis. mantan karyawan) ber-email @corp.id: tidak punya `hd`
        assert_eq!(code(a.sso_login(idp("ex@corp.id", true, "s1")).await), 403);
        // hd domain lain
        let mut other = idp("ex@corp.id", true, "s2");
        other.hosted_domain = Some("evil.com".into());
        assert_eq!(code(a.sso_login(other).await), 403);
        // Workspace sah
        let mut ok = idp("emp@corp.id", true, "s3");
        ok.hosted_domain = Some("corp.id".into());
        assert!(a.sso_login(ok).await.is_ok());
    }

    #[tokio::test]
    async fn google_email_links_only_when_google_is_authoritative_for_it() {
        // (issuer Google?, flag, allowed_domains, email, hd, boleh ditautkan?)
        let cases: [(bool, bool, &[&str], &str, Option<&str>, bool); 9] = [
            (true, true, &[], "bos@corp.id", None, false), // default google(): akun pribadi mantan karyawan
            (true, false, &[], "bos@corp.id", None, false), // flag dimatikan pun tetap ditolak
            (true, false, &["corp.id"], "bos@corp.id", None, false),
            (true, true, &[], "bos@corp.id", Some("evil.com"), false),
            (true, true, &[], "bos@corp.id", Some("corp.id"), true),
            (true, true, &[], "bos@gmail.com", None, true),
            (true, true, &["corp.id", "corp.co"], "bos@corp.co", Some("corp.id"), true), // domain sekunder
            (false, true, &[], "bos@corp.id", None, false),
            (false, false, &[], "bos@corp.id", None, true), // IdP lain tanpa konsep `hd`
        ];
        for (google, flag, domains, email, hd, allowed) in cases {
            for verified in [true, false] {
                let ctx = format!("google={google} flag={flag} {domains:?} {email} hd={hd:?} verified={verified}");
                let mut a = auth_sso(false, domains).await;
                a.oidc_policy.as_mut().unwrap().require_hosted_domain = flag;
                a.users.insert(email, "Bos", "owner-hash", verified).unwrap();
                let mut id = idp(email, true, "sub");
                id.hosted_domain = hd.map(Into::into);
                if google {
                    id.issuer = GOOGLE_ISSUER.into();
                }
                assert_eq!(a.sso_login(id).await.is_ok(), allowed, "{ctx}");
                let kept = a.users.users.lock().unwrap()[0].password_hash == "owner-hash";
                assert_eq!(kept, !allowed, "password pemilik: {ctx}");
            }
        }
    }

    #[tokio::test]
    async fn resend_verification_takes_similar_time_for_every_email() {
        let a = auth().await;
        a.users.insert("pending@x.io", "P", "h", false).unwrap();
        a.users.insert("done@x.io", "D", "h", true).unwrap();
        // diselang-seling dan diambil minimumnya, supaya beban mesin tidak ikut terukur
        let mut best = [StdDuration::MAX; 3];
        for _ in 0..60 {
            for (i, email) in ["pending@x.io", "done@x.io", "nobody@x.io"].into_iter().enumerate() {
                let start = std::time::Instant::now();
                a.request_email_verification(email).await.unwrap();
                best[i] = best[i].min(start.elapsed());
            }
        }
        println!("TIMING kirim ulang: {best:?}");
        assert!(best[1] * 2 > best[0] && best[2] * 2 > best[0], "{best:?}");
    }

    #[tokio::test]
    async fn revocation_wins_even_if_the_store_consume_ignores_the_family() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let rt = a.login("a@x.io", PW).await.unwrap().refresh_token;
        a.tokens.lax_consume.store(true, std::sync::atomic::Ordering::SeqCst);
        // tombstone family sudah commit, tetapi baris token ini belum ikut ditandai (urutan commit)
        let fam = a.tokens.tokens.lock().unwrap().values().next().unwrap().family_id.clone();
        a.tokens.tombstones.lock().unwrap().insert(fam);
        assert_eq!(code(a.refresh(&rt).await), 401);
        // ditolak SEBELUM menerbitkan: tidak ada token baru yang sempat tersimpan
        assert_eq!(a.tokens.tokens.lock().unwrap().len(), 1);
    }
}
