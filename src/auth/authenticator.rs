use std::{collections::HashMap, sync::{Arc, Weak}};

use jiff::Timestamp;
use rand::Rng;
use rand::distr::Alphanumeric;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tracing::Instrument;

use super::{
    config::{AlertHook, AuthConfig, GOOGLE_ISSUER, PasswordPolicy},
    jwt::{
        DEVICE_TTL, EmailTokenPurpose, JwtManager, MIN_TTL, MAX_EMAIL_VERIFICATION_TTL, MAX_REFRESH_TOKEN_TTL,
        MAX_SESSION_LIFETIME, PASSWORD_RESET_TTL,
    },
    mfa::{CHALLENGE_TTL, Confirmed, LoginOutcome, MfaConfig, MfaProof, MfaResponse, PendingLink},
    models::{AuthUser, Claims, EmailChanged, EmailProof, OidcReauth, OidcSession, OidcUser, PasswordReset, Reauth, Registration, SsoLogin, SsoOutcome, TokenPair},
    oidc::{METADATA_MAX_AGE, OidcClient},
    password,
    rate_limit::{BAN_SCOPE, DELAY_MEMORY, Limit, RateLimits, YEAR, client_identity, wider_networks},
    repository::UserRepository,
    store::TokenStore,
};
use crate::errors::error::ArgusErr;

/// Email yang akan dikirim aplikasi, untuk memilih jatahnya.
#[derive(Clone, Copy, PartialEq)]
enum Mail {
    /// Memuat token verifikasi.
    Verification,
    /// "Seseorang mencoba mendaftar dengan alamat ini."
    Notice,
    /// Tidak ada yang dikirim.
    Unsent,
}

/// Perangkat yang pernah berhasil login ke akun ini.
#[derive(Clone)]
pub(super) struct Device {
    pub id: String,
    /// Loginnya lengkap dengan MFA. Tanpa itu, tokennya bisa didapat dari reset password saja, dan
    /// tidak boleh memberi jatah tebakan TOTP.
    pub mfa: bool,
}

/// Selisih jam yang ditoleransi saat menilai `auth_time` dari IdP.
const CLOCK_SKEW_SECS: i64 = 60;

/// Penanda `security_hold`.
const HOLD: [&str; 2] = ["hold", "hold-spare"];

struct OidcPolicy {
    allowed_domains: Vec<String>,
    auto_provision: bool,
    require_hosted_domain: bool,
    required_amr: Vec<String>,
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
/// // `device`: isi cookie dari `TokenPair::device_token` milik login sebelumnya, bila ada
/// match auth.login("user@example.com", "correct-horse-battery", device).await? {
///     LoginOutcome::Success(pair) => { /* sudah login */ }
///     LoginOutcome::MfaRequired(challenge) => { /* minta faktor kedua, lalu complete_mfa */ }
/// }
///
/// // SSO Google
/// let (url, session) = auth.oidc_authorization_url().await?;
/// // Simpan `session` di cookie/session server-side, redirect user ke `url`
///
/// // Callback dari Google: `code` dan `state` dari query string
/// let login = auth.oidc_callback(&code, &state, &session, device).await?;
/// ```
pub struct ArgusAuth<U: UserRepository, S: TokenStore> {
    pub(super) jwt: JwtManager,
    oidc: Option<OidcClient>,
    oidc_policy: Option<OidcPolicy>,
    // Arc: dipakai juga oleh pekerjaan di `uninterrupted`, yang bisa hidup lebih lama dari request-nya.
    pub(super) users: Arc<U>,
    pub(super) tokens: Arc<S>,
    pub(super) refresh_token_ttl: std::time::Duration,
    pub(super) session_max_lifetime: std::time::Duration,
    pub(super) require_verified_email: bool,
    pub(super) email_verification_ttl: std::time::Duration,
    pub(super) password_limit: Arc<Semaphore>,
    /// Bagian dari `password_limit` yang boleh dipakai perangkat tak dikenal.
    public_limit: Arc<Semaphore>,
    /// Bagian dari `public_limit` yang boleh dipakai registrasi.
    signup_limit: Arc<Semaphore>,
    /// Satu izin per user untuk kapasitas yang dicadangkan, lihat `lane`.
    user_ops: std::sync::Mutex<HashMap<i64, Weak<Semaphore>>>,
    /// Awal menit berjalan, dan jumlah operasi dari perangkat tak dikenal di dalamnya.
    public_ops: std::sync::Mutex<(std::time::Instant, u32)>,
    max_public_ops: u32,
    pub(super) sso_only: bool,
    pub(super) on_alert: Option<AlertHook>,
    pub(super) password_policy: PasswordPolicy,
    pub(super) rate_limits: RateLimits,
    pub(super) mfa: Option<MfaConfig>,
}

impl<U: UserRepository, S: TokenStore> ArgusAuth<U, S> {
    pub async fn new(config: AuthConfig, users: U, tokens: S) -> Result<Self, ArgusErr> {
        if config.jwt.refresh_token_ttl < MIN_TTL
            || config.jwt.refresh_token_ttl > MAX_REFRESH_TOKEN_TTL
        {
            return Err(ArgusErr::operation_ori(
                "Refresh token TTL must be >= 1 second and <= 7 days",
            ));
        }
        if config.jwt.session_max_lifetime < MIN_TTL
            || config.jwt.session_max_lifetime > MAX_SESSION_LIFETIME
        {
            return Err(ArgusErr::operation_ori(
                "Session max lifetime must be >= 1 second and <= 30 days",
            ));
        }
        if config.email_verification_ttl < MIN_TTL || config.email_verification_ttl > MAX_EMAIL_VERIFICATION_TTL {
            return Err(ArgusErr::operation_ori(
                "Email verification TTL must be >= 1 second and <= 1 hour",
            ));
        }
        if !(1..=64).contains(&config.max_concurrent_password_ops) {
            return Err(ArgusErr::operation_ori(
                "max_concurrent_password_ops must be within 1..=64",
            ));
        }

        if config.max_public_password_ops_per_minute == 0 {
            return Err(ArgusErr::operation_ori("max_public_password_ops_per_minute must be > 0"));
        }
        if config.sso_only && config.oidc.is_none() {
            return Err(ArgusErr::operation_ori("sso_only requires oidc"));
        }

        config.rate_limits.validate()?;
        if !(8..=64).contains(&config.password.min_length) {
            return Err(ArgusErr::operation_ori("Password min_length must be within 8..=64"));
        }
        if config.password.failed_login_time > std::time::Duration::from_secs(10) {
            return Err(ArgusErr::operation_ori("failed_login_time must be <= 10 seconds"));
        }
        if config.password.min_length < PasswordPolicy::default().min_length {
            tracing::warn!("password min_length below 15 is only acceptable when the application requires MFA for every user");
        }

        if !config.sso_only && config.password.breach_checker.is_none() {
            tracing::warn!("password breach_checker is not set: only a short built-in word list is checked, so leaked passwords, phone numbers, and dates are accepted. Use HibpChecker");
        }
        if !config.sso_only && config.oidc.as_ref().is_some_and(|o| !o.required_amr.is_empty()) {
            tracing::warn!("OIDC required_amr only covers SSO logins: users can still sign in with a password, or create one through password reset. Set sso_only to close that path");
        }

        let refresh_token_ttl = config.jwt.refresh_token_ttl;
        let session_max_lifetime = config.jwt.session_max_lifetime;
        let jwt = JwtManager::new(config.jwt)?;

        let (oidc, oidc_policy) = match config.oidc {
            Some(ref c) => {
                if let Some(bad) = c.allowed_domains.iter().find(|d| !is_domain(&d.trim().to_ascii_lowercase())) {
                    return Err(ArgusErr::operation_ori(format!("Invalid entry in OIDC allowed_domains: {bad:?}")));
                }
                if c.auto_provision && c.allowed_domains.is_empty() {
                    return Err(ArgusErr::operation_ori(
                        "OIDC auto_provision requires a non-empty allowed_domains list",
                    ));
                }
                if c.issuer_url.trim_end_matches('/') == GOOGLE_ISSUER && !c.required_amr.is_empty() {
                    return Err(ArgusErr::operation_ori(
                        "Google does not send `amr`; enforce 2-Step Verification in Workspace instead",
                    ));
                }
                // Lebih lama dari umur metadata berarti pembaruan berkalanya tidak pernah tepat waktu, dan
                // di atas 24 jam SSO mati sampai jedanya lewat.
                if !(MIN_TTL..=METADATA_MAX_AGE).contains(&c.jwks_refresh_cooldown) {
                    return Err(ArgusErr::operation_ori("OIDC jwks_refresh_cooldown must be >= 1 second and <= 1 hour"));
                }
                let policy = OidcPolicy {
                    allowed_domains: c.allowed_domains.iter().map(|d| d.trim().to_lowercase()).collect(),
                    auto_provision: c.auto_provision,
                    require_hosted_domain: c.require_hosted_domain,
                    required_amr: c.required_amr.clone(),
                };
                (Some(OidcClient::new(c).await?), Some(policy))
            }
            None => (None, None),
        };

        Ok(Self {
            jwt,
            oidc,
            oidc_policy,
            users: Arc::new(users),
            tokens: Arc::new(tokens),
            refresh_token_ttl,
            session_max_lifetime,
            require_verified_email: config.require_verified_email,
            email_verification_ttl: config.email_verification_ttl,
            password_limit: Arc::new(Semaphore::new(config.max_concurrent_password_ops)),
            public_limit: Arc::new(Semaphore::new((config.max_concurrent_password_ops * 3 / 4).max(1))),
            signup_limit: Arc::new(Semaphore::new((config.max_concurrent_password_ops / 2).max(1))),
            user_ops: Default::default(),
            public_ops: std::sync::Mutex::new((std::time::Instant::now(), 0)),
            max_public_ops: config.max_public_password_ops_per_minute,
            sso_only: config.sso_only,
            on_alert: config.on_alert,
            password_policy: config.password,
            rate_limits: config.rate_limits,
            mfa: config.mfa,
        })
    }

    /// 403 untuk semua yang bertumpu pada password, juga bila sebuah akun masih menyimpan hash lama.
    fn require_password_mode(&self) -> Result<(), ArgusErr> {
        if self.sso_only { Err(ArgusErr::FORBIDDEN) } else { Ok(()) }
    }

    /// Jalur Argon2. Perangkat tak dikenal tidak pernah memakai semua izin, jadi banjir login dari luar
    /// tidak menghentikan perangkat yang dikenal, konfirmasi withdraw, dan reset password.
    ///
    /// `owner` = memakai kapasitas yang dicadangkan, atas nama user ini. Hanya satu operasi yang berjalan
    /// per user: tanpa itu satu akun bisa memenuhinya sendirian. Izinnya ikut dipegang sampai Argon2
    /// selesai, jadi memutus koneksi tidak membukanya lebih awal.
    fn lane(&self, owner: Option<i64>) -> Vec<Arc<Semaphore>> {
        let first = match owner {
            Some(id) => self.user_permit(id),
            None => self.public_limit.clone(),
        };
        vec![first, self.password_limit.clone()]
    }

    fn user_permit(&self, user_id: i64) -> Arc<Semaphore> {
        let mut m = self.user_ops.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = m.get(&user_id).and_then(Weak::upgrade) {
            return s;
        }
        if m.len() >= 1_024 {
            m.retain(|_, s| s.strong_count() > 0);
        }
        let s = Arc::new(Semaphore::new(1));
        m.insert(user_id, Arc::downgrade(&s));
        s
    }

    /// Batas global per proses, untuk serangan dari banyak alamat IP. Di memori: satu baris database
    /// yang diperbarui semua login akan menjadi hambatannya sendiri.
    fn public_op(&self) -> Result<(), ArgusErr> {
        let mut ops = self.public_ops.lock().unwrap_or_else(|e| e.into_inner());
        if ops.0.elapsed().as_secs() >= 60 {
            *ops = (std::time::Instant::now(), 0);
        }
        ops.1 = ops.1.saturating_add(1);
        if ops.1 <= self.max_public_ops {
            return Ok(());
        }
        if ops.1 == self.max_public_ops.saturating_add(1) {
            tracing::warn!(target: "argus::security", event = "public_logins_limited", max_per_minute = self.max_public_ops);
        }
        Err(ArgusErr::UNAVAILABLE)
    }

    fn device_token(&self, user_id: i64, mfa: bool) -> Result<String, ArgusErr> {
        self.jwt.sign_email_token(EmailTokenPurpose::Device, user_id, "", None, None, mfa, DEVICE_TTL)
    }

    pub(super) fn known_device(&self, user: &AuthUser, token: Option<&str>) -> Option<Device> {
        let claims = self.jwt.verify_email_token(EmailTokenPurpose::Device, token?).ok()?;
        (claims.sub == user.id).then_some(Device { id: claims.jti, mfa: claims.strong })
    }

    /// Daftarkan user baru dengan email dan password (syaratnya di `PasswordPolicy`).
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
    /// `EmailThrottled` bila batas email untuk alamat ini tercapai: jangan kirim apa pun. Untuk alamat
    /// tanpa `+tag`, tautan yang terkirim sebelumnya masih berlaku selama batas itu tercapai.
    pub async fn register(
        &self,
        email: &str,
        password: &str,
        fullname: &str,
    ) -> Result<Registration, ArgusErr> {
        self.require_password_mode()?;
        let email = normalize_email(email)?;
        validate_fullname(fullname)?;
        password::validate_new(&self.password_policy, password, &email, fullname).await?;
        // Selalu hash lebih dulu agar waktu respons tidak membocorkan apakah email sudah ada.
        self.public_op()?;
        let hash = password::hash_async(&[self.signup_limit.clone(), self.public_limit.clone(), self.password_limit.clone()], password.to_owned()).await?;

        if let Some(existing) = self.users.find_by_email(&email).await? {
            return self.existing_registration(existing, email).await;
        }
        let user = match self.users.create(&email, fullname, &hash).await {
            Ok(u) => u,
            // balapan dengan pendaftar lain: kalah di UNIQUE(email) berarti email sudah ada
            Err(e) => {
                return match self.users.find_by_email(&email).await? {
                    Some(existing) => self.existing_registration(existing, email).await,
                    None => Err(e),
                };
            }
        };
        let may_email = self.may_send_email(&email, Mail::Verification).await?;
        let verification_token = self.sign_verification(user.id, &user.email)?;
        security_event("registered", Some(user.id));
        // Akunnya tetap dibuat; token bisa diminta lagi lewat `request_email_verification`. Tanpa
        // batas di sini, `korban+1@`, `korban+2@`, dst. membanjiri satu kotak masuk.
        Ok(if may_email { Registration::Created { email, verification_token } } else { Registration::EmailThrottled { email } })
    }

    fn sign_verification(&self, user_id: i64, email: &str) -> Result<String, ArgusErr> {
        self.jwt.sign_email_token(
            EmailTokenPurpose::Verification,
            user_id,
            email,
            None,
            None,
            false,
            self.email_verification_ttl,
        )
    }

    async fn existing_registration(&self, user: AuthUser, email: String) -> Result<Registration, ArgusErr> {
        let pending = user.is_active && !user.email_verified;
        let may_email = self.may_send_email(&email, if pending { Mail::Verification } else { Mail::Notice }).await?;
        // Selalu ditandatangani, juga bila hasilnya dibuang, agar waktunya sama di semua jalur.
        let verification_token = self.sign_verification(user.id, &user.email)?;
        Ok(if !may_email {
            Registration::EmailThrottled { email }
        } else if pending {
            Registration::AwaitingVerification { email, verification_token }
        } else {
            Registration::AlreadyRegistered { email }
        })
    }

    /// Buat token verifikasi baru (kirim ulang). Mengembalikan `Some` hanya untuk akun aktif yang
    /// emailnya belum terverifikasi; `None` untuk selainnya. Respons HTTP harus tetap generik.
    /// Juga `None` bila batas email untuk alamat ini tercapai (`RateLimits`).
    pub async fn request_email_verification(&self, email: &str) -> Result<Option<String>, ArgusErr> {
        self.require_password_mode()?;
        let email = normalize_email(email)?;
        let user = self.users.find_by_email(&email).await?.filter(|u| u.is_active && !u.email_verified);
        // Hanya email yang benar-benar dikirim yang memakai jatah: kalau tidak, permintaan untuk
        // `korban+1@` yang tidak terdaftar menghabiskannya tanpa satu email pun tiba.
        let may_email = self.may_send_email(&email, if user.is_some() { Mail::Verification } else { Mail::Unsent }).await?;
        // Selalu ditandatangani, juga bila hasilnya dibuang, agar waktunya sama di semua jalur.
        // Email yang ditanam adalah yang TERSIMPAN (bisa beda huruf besar), karena verify_email
        // mencocokkannya persis.
        let (id, stored_email) = user.as_ref().map_or((0, email.as_str()), |u| (u.id, &u.email));
        let token = self.sign_verification(id, stored_email)?;
        Ok(user.filter(|_| may_email).map(|_| token))
    }

    /// Konfirmasi kepemilikan email dari token yang dikirim lewat `register` /
    /// `request_email_verification`, sekaligus menetapkan password akun.
    ///
    /// Password wajib diisi oleh pembuka tautan karena hanya dialah yang terbukti memiliki email:
    /// password saat `register` bisa saja milik orang lain. Password lama tertimpa dan semua sesi
    /// lama dicabut. Token sekali pakai: 401 bila tidak valid, kedaluwarsa, sudah dipakai, akun
    /// nonaktif, atau email akun sudah berubah sejak token diterbitkan.
    pub async fn verify_email(&self, token: &str, password: &str) -> Result<(), ArgusErr> {
        self.require_password_mode()?;
        let claims = self.jwt.verify_email_token(EmailTokenPurpose::Verification, token)?;
        let user_id = claims.sub;
        let user = self
            .users
            .find_by_id(user_id)
            .await?
            .ok_or(ArgusErr::UNAUTHENTICATED)?;
        if user.email != claims.email || user.email_verified || !user.is_active {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        password::validate_new(&self.password_policy, password, &user.email, &user.fullname).await?;
        // Satu tautan bisa dikirim berkali-kali sekaligus sebelum yang pertama selesai.
        self.check_password_limit("verify", &user_id.to_string()).await?;
        let hash = password::hash_async(&self.lane(Some(user_id)), password.to_owned()).await?;
        if !self.users.verify_email_with_password(user_id, &hash).await? {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        self.tokens.revoke_all_for_user(user_id).await?;
        self.clear_login_attempts("login", &user.email).await?;
        self.clear_password_limits(&user).await?;
        for scope in ["verify", "verify-total"] {
            self.rate_limits.limiter.clear(&self.rate_limits.key(scope, &user_id.to_string())).await?;
        }
        security_event("email_verified", Some(user_id));
        Ok(())
    }

    /// Buat token reset password (berlaku 30 menit) untuk dikirim ke `email`. `Some` hanya untuk
    /// akun aktif, termasuk akun SSO yang belum/tidak lagi punya password dan akun yang emailnya
    /// belum terverifikasi. Respons HTTP harus sama untuk `Some` dan `None`, dan email dikirim di
    /// background.
    /// Juga `None` bila `RateLimits::email_recovery` tercapai. Jatahnya terpisah dari email lain, dan
    /// selama habis, email yang sudah terkirim masih bisa dipakai.
    pub async fn request_password_reset(&self, email: &str) -> Result<Option<String>, ArgusErr> {
        self.require_password_mode()?;
        let email = normalize_email(email)?;
        let user = self.users.find_by_email(&email).await?;
        // Akun terverifikasi dan alamat tanpa tag punya jatah sendiri. Akun `korban+N@` yang belum
        // terverifikasi berbagi satu jatah, supaya akun palsu tidak membanjiri kotak masuknya.
        // Permintaan yang tidak menghasilkan email dihitung terpisah: ia tidak boleh memakai jatah
        // siapa pun, tetapi tetap dihitung supaya waktunya sama.
        let inbox = mailbox(&email);
        let may_email = match user.as_ref().filter(|u| u.is_active) {
            Some(u) if u.email_verified || inbox == email => self.may_send_recovery("user", &u.id.to_string()).await?,
            Some(_) => self.may_send_recovery("mailbox", &inbox).await?,
            None => self.may_send_recovery("unsent", &inbox).await?,
        };
        // Selalu ditandatangani, juga bila hasilnya dibuang, agar waktunya sama di semua jalur.
        let (id, stored_email, hash) = user
            .as_ref()
            .map_or((0, email.as_str(), ""), |u| (u.id, &u.email, &u.password_hash));
        let token = self.jwt.sign_email_token(
            EmailTokenPurpose::PasswordReset,
            id,
            stored_email,
            Some(sha256_hex(hash)),
            None,
            false,
            PASSWORD_RESET_TTL,
        )?;
        security_event("password_reset_requested", user.as_ref().map(|u| u.id));
        Ok(user.filter(|u| may_email && u.is_active).map(|_| token))
    }

    /// Ganti password memakai token dari `request_password_reset`, lalu cabut SEMUA sesi user.
    /// Email ikut ditandai terverifikasi, karena token hanya sampai ke pemilik email. Identitas
    /// SSO tetap tertaut, dan MFA TETAP AKTIF: menguasai email saja tidak cukup untuk masuk.
    /// Kunci karena terlalu banyak kode TOTP salah ikut terbuka, paling banyak 3 kali setahun.
    ///
    /// Token mati begitu password berubah, jadi sekali pakai. 401 bila tidak valid, kedaluwarsa,
    /// sudah dipakai, akun nonaktif, atau email akun sudah berubah. 400 bila password baru tidak
    /// memenuhi syarat atau sama dengan yang lama (token masih bisa dipakai), dan 429 bila terlalu
    /// sering dicoba. Tidak membuat sesi: user login seperti biasa.
    ///
    /// Ini juga jalan keluar bagi akun yang login password-nya ditahan karena terus ditebak: pasang
    /// `PasswordReset::device_token` supaya penebaknya tidak bisa menahannya lagi. Bila
    /// `PasswordReset::recommend_mfa` bernilai `true`, arahkan user mendaftarkan MFA setelah login.
    pub async fn reset_password(&self, token: &str, new_password: &str) -> Result<PasswordReset, ArgusErr> {
        self.require_password_mode()?;
        let claims = self.jwt.verify_email_token(EmailTokenPurpose::PasswordReset, token)?;
        let user = self
            .users
            .find_by_id(claims.sub)
            .await?
            .ok_or(ArgusErr::UNAUTHENTICATED)?;
        if !user.is_active
            || user.email != claims.email
            || claims.pwf != Some(sha256_hex(&user.password_hash))
        {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        password::validate_new(&self.password_policy, new_password, &user.email, &user.fullname).await?;
        // Reset sering dilakukan karena password bocor; mengisinya lagi tidak mengubah apa pun.
        // Dibatasi, karena jawabannya memberi tahu apakah tebakan sama dengan password saat ini.
        self.check_password_limit("reset", &user.id.to_string()).await?;
        if !user.password_hash.is_empty()
            && password::verify_async(&self.lane(Some(user.id)), new_password.to_owned(), user.password_hash.clone()).await?
        {
            return Err(ArgusErr::BADREQUEST);
        }
        self.start_hold_without_mfa(user.id).await?;
        let hash = password::hash_async(&self.lane(Some(user.id)), new_password.to_owned()).await?;
        // Email ikut disyaratkan: ganti email yang commit selama Argon2 di atas berjalan harus menang,
        // karena token ini hanya membuktikan alamat yang lama.
        if !self.users.reset_password(user.id, &user.email, &user.password_hash, &hash).await? {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        self.tokens.revoke_all_for_user(user.id).await?;
        let l = &self.rate_limits;
        let delayed = l.limiter.count(&l.key("login-delays", &user.email)).await? > 0;
        self.clear_login_attempts("login", &user.email).await?;
        self.clear_password_limits(&user).await?;
        self.unlock_mfa_after_reset(user.id).await?;
        security_event("password_reset", Some(user.id));
        let recommend_mfa = delayed && self.can_enroll_first_factor(user.id).await;
        Ok(PasswordReset { user_id: user.id, device_token: self.device_token(user.id, false)?, recommend_mfa })
    }

    /// Ganti password oleh user yang sedang login. Syaratnya sama dengan `confirm_action`: sesi
    /// masih hidup, password saat ini benar, dan bukti MFA (dari `mfa_challenge`) bila user
    /// memakainya. Semua sesi dicabut, lalu satu sesi baru diberikan untuk perangkat ini.
    ///
    /// 401 bila sesi berakhir, password salah, atau bukti MFA salah/tidak ada. 403 bila akun tidak
    /// punya password (SSO: pakai `request_password_reset`). 400 bila password baru tidak memenuhi
    /// syarat atau sama dengan yang lama; bukti MFA belum terpakai. 429 bila terlalu banyak percobaan.
    pub async fn change_password(
        &self,
        access_token: &str,
        current: &str,
        new: &str,
        mfa: Option<&MfaProof>,
    ) -> Result<TokenPair, ArgusErr> {
        self.require_password_mode()?;
        // Sesi dicek dulu supaya token mati tidak memicu panggilan ke layanan cek kebocoran.
        let (_, owner) = self.strict(access_token).await?;
        if new == current {
            return Err(ArgusErr::BADREQUEST);
        }
        password::validate_new(&self.password_policy, new, &owner.email, &owner.fullname).await?;
        let Confirmed { claims, user, used, .. } = self.confirm(access_token, current.into(), mfa).await?;
        let hash = password::hash_async(&self.lane(Some(user.id)), new.to_owned()).await?;
        // Hash di atas bisa lama mengantre. Sesi yang dicabut selama itu tidak boleh berujung sesi baru.
        self.require_live_session(&claims).await?;
        if !self.users.change_password(user.id, &user.password_hash, &hash).await? {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        self.tokens.revoke_all_for_user(user.id).await?;
        security_event("password_changed", Some(user.id));
        let user = AuthUser { password_hash: hash, ..user };
        self.issue_after_confirm(&user, used.as_ref()).await
    }

    /// Buat token bukti pemilik (berlaku 30 menit) untuk dikirim ke `EmailProof::email`, yaitu alamat
    /// akun SAAT INI. User tanpa MFA memerlukannya untuk mendaftarkan faktor pertama dan mengganti
    /// email: tanpa itu, pencuri password bisa memasang MFA atau alamatnya sendiri dan mengunci
    /// pemilik akun. Kirimkan sebagai `MfaProof` dengan `{"token": "...", "method": "email"}`.
    ///
    /// Sekali pakai: setiap ganti email atau pendaftaran yang dimulai butuh token baru. Hanya berlaku di
    /// sesi yang memintanya, jadi halaman tautannya harus dibuka di browser yang
    /// sama. Jangan pernah mengembalikan token ini di respons HTTP.
    ///
    /// 400 bila user sudah memakai MFA (pakai `mfa_challenge`), 401 bila sesi berakhir atau password
    /// salah, 403 bila email belum terverifikasi atau `reauth` tidak cocok dengan akunnya, 429 bila terlalu
    /// sering.
    pub async fn request_email_proof(&self, access_token: &str, reauth: impl Into<Reauth>) -> Result<EmailProof, ArgusErr> {
        let reauth = reauth.into();
        let (_, user) = self.strict(access_token).await?;
        if self.has_mfa(user.id).await? {
            return Err(ArgusErr::BADREQUEST);
        }
        if !user.email_verified {
            return Err(ArgusErr::FORBIDDEN);
        }
        let Confirmed { claims, user, .. } = self.confirm(access_token, reauth, None).await?;
        if !self.may_send_recovery("proof", &user.id.to_string()).await? {
            return Err(ArgusErr::TOOMANYREQUESTS);
        }
        let token = self.jwt.sign_email_token(
            EmailTokenPurpose::OwnerProof,
            user.id,
            &user.email,
            Some(credential_fingerprint(&user)),
            Some(claims.sid),
            false,
            PASSWORD_RESET_TTL,
        )?;
        security_event("email_proof_requested", Some(user.id));
        Ok(EmailProof { email: user.email, token })
    }

    /// Seperti `confirm`, tetapi user tanpa MFA harus membuktikan bahwa ia menguasai emailnya. Untuk
    /// perubahan yang bisa mengunci pemilik akun secara permanen. Email yang belum terverifikasi
    /// tidak membuktikan apa pun, jadi tidak diminta: di sana salah ketik alamat harus bisa diperbaiki.
    pub(super) async fn confirm_owner(&self, access_token: &str, reauth: Reauth, proof: Option<&MfaProof>) -> Result<Confirmed, ArgusErr> {
        let confirmed = self.confirm(access_token, reauth, proof).await?;
        let Confirmed { claims, user, used, .. } = &confirmed;
        if used.is_some() || !user.email_verified {
            return Ok(confirmed);
        }
        let Some(MfaProof { token, response: MfaResponse::Email }) = proof else {
            return Err(ArgusErr::UNAUTHENTICATED);
        };
        let t = self.jwt.verify_email_token(EmailTokenPurpose::OwnerProof, token)?;
        if t.sub != user.id || t.sid.as_ref() != Some(&claims.sid) || t.pwf != Some(credential_fingerprint(user)) {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        // Sekali pakai: satu tautan yang bocor tidak boleh cukup untuk ganti email SEKALIGUS memasang MFA.
        if !self.consume_token(&t.jti, PASSWORD_RESET_TTL).await? {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        Ok(confirmed)
    }

    /// Mulai ganti email. Butuh password, ditambah `proof`: bukti MFA (dari `mfa_challenge`) bila user
    /// memakainya, atau bukti dari email LAMA (`request_email_proof`) bila tidak. Kirim token ke ALAMAT BARU; email belum berubah sampai
    /// `confirm_email_change`. Berlaku 30 menit, dan hanya untuk sesi yang memintanya. Beri tahu
    /// user agar membuka tautannya di browser yang sama.
    ///
    /// `None` bila alamat sudah dipakai atau batas email tercapai. Beri respons yang sama untuk
    /// `Some` dan `None`, misalnya "periksa kotak masuk alamat baru Anda".
    pub async fn request_email_change(
        &self,
        access_token: &str,
        reauth: impl Into<Reauth>,
        new_email: &str,
        proof: Option<&MfaProof>,
    ) -> Result<Option<String>, ArgusErr> {
        self.require_password_mode()?;
        let new_email = normalize_email(new_email)?;
        let Confirmed { claims, user, .. } = self.confirm_owner(access_token, reauth.into(), proof).await?;
        // Akun yang belum terverifikasi tidak membuktikan apa pun. Kalau dianggap memakai alamat ini,
        // siapa pun bisa memblokir ganti email dengan mendaftarkannya lebih dulu.
        let holder = self.users.find_by_email(&new_email).await?;
        let taken = holder.is_some_and(|h| !is_claimable(&h) || h.id == user.id);
        // Terpisah dari verifikasi, supaya registrasi oleh orang luar tidak memblokir ganti email.
        let may_email = self.pooled_email(if taken { "email-unsent" } else { "email-change" }, &mailbox(&new_email)).await?;
        let token = self.jwt.sign_email_token(
            EmailTokenPurpose::EmailChange,
            user.id,
            &new_email,
            Some(credential_fingerprint(&user)),
            Some(claims.sid),
            false,
            PASSWORD_RESET_TTL,
        )?;
        security_event("email_change_requested", Some(user.id));
        Ok((may_email && !taken).then_some(token))
    }

    /// Selesaikan ganti email dengan token dari alamat baru, lalu cabut SEMUA sesi dan lepas semua
    /// identitas SSO. Password dan MFA tetap. Beri tahu `old_email`: itu satu-satunya sinyal bagi
    /// pemilik sah bila akunnya sedang diambil alih.
    ///
    /// `access_token` harus dari sesi yang MEMINTA perubahan ini. Jadi pemilik alamat baru yang
    /// sekadar mengeklik tautan kiriman orang lain tidak memasang alamatnya di akun orang itu.
    ///
    /// 401 bila token tidak valid, kedaluwarsa, sudah dipakai, berasal dari sesi lain, password
    /// sudah berubah, alamat keburu dipakai akun lain, atau sesinya sudah berakhir. 403 bila akun
    /// nonaktif.
    ///
    /// Akun lain yang memegang alamat baru tetapi belum terverifikasi dihapus: pemilik alamatnya baru
    /// saja terbukti. Lihat `EmailChanged::released_user_id`.
    pub async fn confirm_email_change(&self, access_token: &str, token: &str) -> Result<EmailChanged, ArgusErr> {
        self.require_password_mode()?;
        let (session, user) = self.strict(access_token).await?;
        let claims = self.jwt.verify_email_token(EmailTokenPurpose::EmailChange, token)?;
        if claims.sub != user.id || claims.sid.as_ref() != Some(&session.sid) {
            security_event("email_change_from_other_session", Some(user.id));
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        if claims.pwf != Some(credential_fingerprint(&user)) {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        let released = self.users.find_by_email(&claims.email).await?.filter(|h| h.id != user.id && is_claimable(h));
        self.start_hold_without_mfa(user.id).await?;
        match self.users.change_email(user.id, &user.email, &user.password_hash, &claims.email).await {
            Ok(true) => {}
            Ok(false) => return Err(ArgusErr::UNAUTHENTICATED),
            Err(e) => {
                let taken = self.users.find_by_email(&claims.email).await?.is_some();
                return Err(if taken { ArgusErr::UNAUTHENTICATED } else { e });
            }
        }
        self.tokens.revoke_all_for_user(user.id).await?;
        security_event("email_changed", Some(user.id));
        Ok(EmailChanged { user_id: user.id, old_email: user.email, new_email: claims.email, released_user_id: released.map(|h| h.id) })
    }

    pub(super) async fn reauthenticate(&self, user_id: i64, password: &str) -> Result<AuthUser, ArgusErr> {
        password::validate_attempt(password)?;
        let user = self.users.find_by_id(user_id).await?.ok_or(ArgusErr::UNAUTHENTICATED)?;
        // Penghitungnya terpisah dari login: hanya pemegang sesi yang bisa sampai ke sini, jadi
        // orang luar yang menebak password lewat login tidak bisa memblokir perintah pemilik akun.
        self.check_password_limit("reauth", &user_id.to_string()).await?;
        // Hitungan di atas dikosongkan saat berhasil, yang ini tidak.
        if !self.has_password_op("password-ops", &user_id.to_string()).await? {
            return Err(ArgusErr::TOOMANYREQUESTS);
        }
        let ok = password::verify_async(&self.lane(Some(user_id)), password.to_owned(), user.password_hash.clone()).await?;
        if !ok || !user.is_active {
            security_event("reauthentication_failed", Some(user_id));
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        self.clear_password_limits(&user).await?;
        Ok(user)
    }

    /// Batasi percobaan per klien. Panggil di awal endpoint tanpa login (login, register, reset,
    /// callback SSO) dengan alamat IP klien. Argus tidak melihat request HTTP, jadi hanya aplikasi
    /// yang tahu IP sebenarnya di balik proxy.
    ///
    /// 429 bila batas tercapai. Klien yang tetap mencoba akan di-ban sesuai `RateLimits::client_ban`
    /// dan mendapat 403 sampai ban berakhir atau `unban_client` dipanggil.
    ///
    /// PENTING: ambil IP dari proxy yang Anda percaya, bukan dari `X-Forwarded-For` mentah. Header
    /// itu bisa dipalsukan untuk menghindari ban, atau untuk mem-ban IP orang lain. Bila yang
    /// terbaca adalah IP proxy sendiri, satu penyerang bisa membuat semua user ter-ban.
    ///
    /// Melengkapi batas per akun: credential stuffing mencoba banyak akun, masing-masing sekali.
    pub async fn throttle_client(&self, client: &str) -> Result<(), ArgusErr> {
        let l = &self.rate_limits;
        let client = client_identity(client);
        let ban_key = l.key(BAN_SCOPE, &client);
        if l.client_ban.is_some() && l.limiter.count(&ban_key).await? > 0 {
            return Err(ArgusErr::FORBIDDEN);
        }

        let key = l.key("client", &client);
        let hits = l.limiter.hit(&key, l.client.window).await?;
        if hits <= l.client.max {
            // Hanya percobaan yang lolos batas /64 yang dihitung ke bloknya, supaya satu klien tidak
            // bisa menghabiskan jatah tetangganya sendirian.
            for (network, (scope, limit)) in
                wider_networks(&client).into_iter().flatten().zip([("client-56", l.client_v6_56), ("client-48", l.client_v6_48)])
            {
                let hits = l.limiter.hit(&l.key(scope, &network), limit.window).await?;
                if hits > limit.max {
                    if hits == limit.max.saturating_add(1) {
                        tracing::warn!(target: "argus::security", event = "client_throttled", scope, client = %l.pseudonym(&network));
                    }
                    return Err(ArgusErr::TOOMANYREQUESTS);
                }
            }
            return Ok(());
        }
        let client_hash = l.pseudonym(&client);
        if hits == l.client.max + 1 {
            tracing::warn!(target: "argus::security", event = "client_throttled", client = %client_hash);
        }
        // >=, bukan ==: request yang tepat mencapai batas bisa saja diputus kliennya sebelum sampai
        // ke sini. Ban dijatuhkan lebih dulu; hit() atomik, jadi dari banyak request paralel hanya
        // satu yang mendapat 1 dan menambah riwayat pelanggaran.
        if let Some(ban) = &l.client_ban
            && hits >= ban.after
        {
            let (limiter, durations) = (l.limiter.clone(), ban.durations.clone());
            let strike_key = l.key("ban-strike", &client);
            uninterrupted(async move {
                let previous = limiter.count(&strike_key).await? as usize;
                let duration = durations[previous.min(durations.len() - 1)];
                if limiter.hit(&ban_key, duration).await? == 1 {
                    let strike = limiter.hit(&strike_key, YEAR).await?;
                    limiter.clear(&key).await?;
                    tracing::warn!(target: "argus::security", event = "client_banned", client = client_hash, strike, seconds = duration.as_secs());
                }
                Ok(())
            })
            .await?;
        }
        Err(ArgusErr::TOOMANYREQUESTS)
    }

    /// Buka ban dan hapus riwayat pelanggaran klien. Untuk endpoint admin.
    pub async fn unban_client(&self, client: &str) -> Result<(), ArgusErr> {
        let client = client_identity(client);
        for scope in [BAN_SCOPE, "ban-strike", "client"] {
            self.rate_limits.limiter.clear(&self.rate_limits.key(scope, &client)).await?;
        }
        for (network, scope) in wider_networks(&client).into_iter().flatten().zip(["client-56", "client-48"]) {
            self.rate_limits.limiter.clear(&self.rate_limits.key(scope, &network)).await?;
        }
        security_event("client_unbanned", None);
        Ok(())
    }

    /// Dihitung SEBELUM password dicek, supaya percobaan paralel tidak bisa melewati batas, dan
    /// sama untuk email terdaftar maupun tidak.
    async fn check_password_limit(&self, scope: &str, subject: &str) -> Result<(), ArgusErr> {
        let l = &self.rate_limits;
        let hits = l.limiter.hit(&l.key(scope, subject), l.confirm.window).await?;
        if hits <= l.confirm.max && l.allows(l.confirm_total, &l.key(&format!("{scope}-total"), subject)).await? {
            return Ok(());
        }
        // Dicatat hanya sampai batasnya terlewati, supaya penyerang tidak bisa membanjiri log dan alert.
        if hits <= l.confirm.max.saturating_add(1) {
            tracing::warn!(target: "argus::security", event = "login_throttled", scope, account = l.pseudonym(subject));
        }
        Err(ArgusErr::TOOMANYREQUESTS)
    }

    /// Dihitung juga bila password-nya benar, lihat `RateLimits::password_ops`.
    async fn has_password_op(&self, scope: &'static str, subject: &str) -> Result<bool, ArgusErr> {
        let l = &self.rate_limits;
        let hits = l.limiter.hit(&l.key(scope, subject), l.password_ops.window).await?;
        if hits == l.password_ops.max.saturating_add(1) {
            tracing::warn!(target: "argus::security", event = "password_ops_limited", scope, account = l.pseudonym(subject));
        }
        Ok(hits <= l.password_ops.max)
    }

    /// Tahan withdraw untuk sementara? `true` selama `RateLimits::security_hold` (default 24 jam) sejak akun
    /// ini berpindah tangan hanya berbekal kotak masuknya: faktor MFA pertama didaftarkan, atau password
    /// direset, email diganti, dan SSO ditautkan pada akun tanpa MFA.
    ///
    /// Siapa pun yang memegang laptop dengan email terbuka bisa melakukan semua itu lalu lolos
    /// `confirm_action`. Panggil sesudah `confirm_action` dan sebelum withdraw dijalankan, dan jangan
    /// jalankan pada `Err` apa pun. Menyala lagi dari awal setiap kali salah satunya terjadi.
    pub async fn security_hold(&self, user_id: i64) -> Result<bool, ArgusErr> {
        let (l, id) = (&self.rate_limits, user_id.to_string());
        Ok(l.limiter.count(&l.key(HOLD[0], &id)).await? > 0 || l.limiter.count(&l.key(HOLD[1], &id)).await? > 0)
    }

    /// Panggil SEBELUM perubahannya disimpan: bila ini gagal, perubahannya ikut batal.
    pub(super) async fn start_hold(&self, user_id: i64) -> Result<(), ArgusErr> {
        let (l, id) = (&self.rate_limits, user_id.to_string());
        let (limiter, hold) = (l.limiter.clone(), l.security_hold);
        // `hit` tidak memperpanjang jendela, jadi penandanya diganti. Dua penanda, dari belakang: pembaca
        // yang memeriksanya dari depan selalu menemukan salah satunya.
        let keys = [l.key(HOLD[1], &id), l.key(HOLD[0], &id)];
        uninterrupted(async move {
            for key in keys {
                limiter.clear(&key).await?;
                limiter.hit(&key, hold).await?;
            }
            Ok(())
        })
        .await
    }

    /// User ber-MFA tidak perlu ditahan: faktornya tetap diminta saat withdraw.
    async fn start_hold_without_mfa(&self, user_id: i64) -> Result<(), ArgusErr> {
        if self.has_mfa(user_id).await? { Ok(()) } else { self.start_hold(user_id).await }
    }

    /// Boleh mencoba login? Setiap `login.max` kegagalan memulai jeda, makin lama makin panjang.
    ///
    /// Percobaan dihitung per putaran (`round`), yaitu jumlah jeda yang sudah dijatuhkan. Percobaan
    /// paralel yang membaca putaran yang sama berbagi satu hitungan, jadi tidak ada yang menyelinap.
    /// Jeda ditulis SEBELUM putarannya naik: yang membaca putaran baru pasti melihat jedanya.
    ///
    /// Baris yang berumur lebih dari sehari hanya dibuat untuk akun yang sudah ditahan, supaya email
    /// acak tidak memenuhi database.
    async fn login_attempt(&self, scope: &'static str, subject: &str) -> Result<bool, ArgusErr> {
        let l = &self.rate_limits;
        let (delays_key, wait_key) = (l.key(&format!("{scope}-delays"), subject), l.key(&format!("{scope}-wait"), subject));
        let round = l.limiter.count(&delays_key).await?;
        if l.limiter.count(&wait_key).await? > 0 {
            return Ok(false);
        }
        let hits = l.limiter.hit(&l.key(&format!("{scope}-{round}"), subject), l.login.window).await?;
        if hits == l.login.max {
            let limiter = l.limiter.clone();
            let delay = l.login_delays[(round as usize).min(l.login_delays.len() - 1)];
            // Klien yang memutus koneksi tepat di sini tidak boleh menghindari jedanya.
            uninterrupted(async move {
                limiter.hit(&wait_key, delay).await?;
                limiter.hit(&delays_key, DELAY_MEMORY).await
            })
            .await?;
            // "login" selalu ditemani "login-seen"; cukup satu yang dicatat.
            if scope != "login" {
                tracing::warn!(target: "argus::security", event = "login_throttled", scope, account = l.pseudonym(subject), round = round + 1, seconds = delay.as_secs());
            }
        }
        Ok(hits <= l.login.max)
    }

    pub(super) async fn clear_login_attempts(&self, scope: &str, subject: &str) -> Result<(), ArgusErr> {
        let l = &self.rate_limits;
        let delays_key = l.key(&format!("{scope}-delays"), subject);
        for round in 0..=l.limiter.count(&delays_key).await? {
            l.limiter.clear(&l.key(&format!("{scope}-{round}"), subject)).await?;
        }
        l.limiter.clear(&l.key(&format!("{scope}-wait"), subject)).await?;
        l.limiter.clear(&delays_key).await
    }

    /// Password terbukti benar atau baru diganti: hitungan konfirmasi dimulai lagi. Hitungan login tidak
    /// ikut: bila login dari perangkat yang dikenal atau konfirmasi withdraw mengosongkannya, penebak
    /// mendapat jatah baru setiap kali pemiliknya beraktivitas.
    pub(super) async fn clear_password_limits(&self, user: &AuthUser) -> Result<(), ArgusErr> {
        let id = user.id.to_string();
        for scope in ["reauth", "reauth-total", "reset", "reset-total"] {
            self.rate_limits.limiter.clear(&self.rate_limits.key(scope, &id)).await?;
        }
        Ok(())
    }

    /// Boleh mengirim `mail` ke `email`? Panggil tepat sekali di setiap jalur, juga saat tidak ada
    /// yang dikirim, supaya waktunya tidak membedakan alamat terdaftar.
    ///
    /// Alamat tanpa tag punya jatah sendiri. Jendela verifikasinya sama dengan masa berlaku token:
    /// orang lain boleh menghabiskannya, karena selama jatahnya habis tautan yang masih berlaku sudah
    /// ada di kotak masuk pemiliknya. Batas harian tidak punya sifat itu, jadi hanya untuk alias.
    async fn may_send_email(&self, email: &str, mail: Mail) -> Result<bool, ArgusErr> {
        let l = &self.rate_limits;
        let inbox = mailbox(email);
        if inbox != email {
            return self.pooled_email(if mail == Mail::Unsent { "email-unsent" } else { "email" }, &inbox).await;
        }
        let (scope, limit) = match mail {
            Mail::Verification => ("email-verification", Limit::new(l.email_verification_max, self.email_verification_ttl)),
            Mail::Notice => ("email-notice", l.email_daily),
            Mail::Unsent => ("email-unsent", l.email_daily),
        };
        l.allows(limit, &l.key(scope, email)).await
    }

    /// Jatah bersama untuk semua alamat yang tiba di satu kotak masuk.
    async fn pooled_email(&self, scope: &str, inbox: &str) -> Result<bool, ArgusErr> {
        let l = &self.rate_limits;
        Ok(l.allows(l.email, &l.key(scope, inbox)).await?
            && l.allows(l.email_daily, &l.key(&format!("{scope}-daily"), inbox)).await?)
    }

    async fn may_send_recovery(&self, scope: &str, subject: &str) -> Result<bool, ArgusErr> {
        let l = &self.rate_limits;
        l.allows(l.email_recovery, &l.key(&format!("email-recovery-{scope}"), subject)).await
    }

    /// Login dengan email dan password. `MfaRequired` bila user memakai MFA: belum ada sesi sampai
    /// `complete_mfa` berhasil.
    ///
    /// Dengan `require_verified_email`, akun yang belum terverifikasi dijawab 401, sama seperti
    /// password salah. Kalau dibedakan, penyerang cukup mendaftar lalu login dengan password-nya
    /// sendiri untuk tahu apakah sebuah email sudah terdaftar. Tampilkan pesan gabungan, misalnya
    /// "email/password salah atau email belum diverifikasi", beserta tautan kirim ulang.
    ///
    /// `device` adalah `TokenPair::device_token` dari login sebelumnya di perangkat ini. Dengan itu
    /// percobaannya dihitung per perangkat, sehingga orang yang menebak password dari luar tidak bisa
    /// menahan pemiliknya. Token yang salah, kedaluwarsa, atau milik akun lain dianggap tidak ada.
    ///
    /// 429 selama jeda (`RateLimits::login_delays`), untuk email terdaftar maupun tidak. Dari perangkat
    /// tak dikenal password yang benar pun ditolak selama itu; reset password membukanya. Sesudah
    /// dibuka, atau sesudah pemiliknya login, password SALAH masih dijawab 429 sampai jedanya lewat,
    /// supaya penebak tidak tahu bahwa kuncinya terbuka. 503 bila server sedang penuh.
    pub async fn login(&self, email: &str, password: &str, device: Option<&str>) -> Result<LoginOutcome, ArgusErr> {
        self.require_password_mode()?;
        let deadline = tokio::time::Instant::now() + self.password_policy.failed_login_time;
        let result = self.password_login(email, password, device).await;
        if matches!(&result, Err(e) if matches!(e.error_code(), 401 | 429)) {
            tokio::time::sleep_until(deadline).await;
        }
        result
    }

    async fn password_login(&self, email: &str, password: &str, device: Option<&str>) -> Result<LoginOutcome, ArgusErr> {
        let email = normalize_email(email)?;
        password::validate_attempt(password)?;
        let user = self.users.find_by_email(&email).await?;
        if let Some(user) = &user
            && let Some(device) = self.known_device(user, device)
            && self.has_password_op("device-ops", &device.id).await?
        {
            if !self.login_attempt("login-device", &device.id).await? {
                return Err(ArgusErr::TOOMANYREQUESTS);
            }
            let id = device.id.clone();
            let user = self.check_login(Some(user.clone()), password, true).await?;
            self.clear_login_attempts("login-device", &id).await?;
            return self.after_password(user, password, Some(device)).await;
        }

        self.public_op()?;
        // Dua hitungan. "login" menentukan apakah password dicek, dan dikosongkan saat pemilik masuk.
        // "login-seen" hanya mencatat kegagalan dan menentukan jawabannya. Kalau jawabannya diambil
        // dari "login", 429 yang berubah menjadi 401 memberi tahu penebak bahwa akunnya ada dan
        // pemiliknya baru saja masuk.
        let result = if self.login_attempt("login", &email).await? {
            self.check_login(user, password, false).await
        } else {
            // Selama ditahan pun waktunya harus sama dengan password yang benar-benar dicek.
            password::verify_dummy_async(&self.lane(None), password.to_owned()).await?;
            Err(ArgusErr::TOOMANYREQUESTS)
        };
        match result {
            Ok(user) => {
                self.clear_login_attempts("login", &email).await?;
                self.after_password(user, password, None).await
            }
            Err(e) if matches!(e.error_code(), 401 | 429) => {
                Err(if self.login_attempt("login-seen", &email).await? { ArgusErr::UNAUTHENTICATED } else { ArgusErr::TOOMANYREQUESTS })
            }
            Err(e) => Err(e),
        }
    }

    async fn check_login(&self, user: Option<AuthUser>, password: &str, known: bool) -> Result<AuthUser, ArgusErr> {
        let lane = self.lane(user.as_ref().filter(|_| known).map(|u| u.id));
        let Some(user) = user else {
            password::verify_dummy_async(&lane, password.to_owned()).await?;
            security_event("login_failed", None);
            return Err(ArgusErr::UNAUTHENTICATED);
        };

        // Password dicek lebih dulu: status akun hanya terungkap ke pemegang kredensial yang benar.
        let ok = password::verify_async(&lane, password.to_owned(), user.password_hash.clone()).await?;
        if !ok {
            security_event("login_failed", Some(user.id));
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        if self.require_verified_email && !user.email_verified {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        if !user.is_active {
            return Err(ArgusErr::FORBIDDEN);
        }

        Ok(user)
    }

    async fn after_password(&self, mut user: AuthUser, password: &str, device: Option<Device>) -> Result<LoginOutcome, ArgusErr> {
        self.clear_password_limits(&user).await?;
        self.upgrade_hash(&mut user, password, device.is_some()).await;

        let outcome = self.finish_login(&user, device).await?;
        if matches!(outcome, LoginOutcome::Success(_)) {
            security_event("login_succeeded", Some(user.id));
        }
        Ok(outcome)
    }

    /// Password hanya tersedia dalam bentuk asli saat login, jadi di sinilah hash lama
    /// diperbarui. Kegagalan tidak menggagalkan login; dicoba lagi pada login berikutnya.
    async fn upgrade_hash(&self, user: &mut AuthUser, password: &str, known: bool) {
        let Some(params) = password::upgrade_params(&user.password_hash) else { return };
        let result = async {
            let new = password::rehash_async(&self.lane(known.then_some(user.id)), password.to_owned(), params).await?;
            let replaced = self.users.replace_password_hash(user.id, &user.password_hash, &new).await?;
            Ok::<_, ArgusErr>(replaced.then_some(new))
        };
        match result.await {
            Ok(Some(new)) => user.password_hash = new,
            Ok(None) => {}
            Err(e) => tracing::warn!(user_id = user.id, error = %e, "password rehash failed"),
        }
    }

    /// Verifikasi JWT access token. Mengembalikan claims jika valid, 401 jika tidak.
    ///
    /// Access token bersifat stateless: tetap valid sampai `exp` walau sesi sudah di-logout.
    /// Untuk perintah berisiko tinggi (deposit, withdraw, admin) pakai `verify_token_strict`.
    pub fn verify_token(&self, token: &str) -> Result<Claims, ArgusErr> {
        self.jwt.verify(token)
    }

    /// Seperti `verify_token`, lalu memastikan LANGSUNG ke database bahwa sesinya masih hidup dan
    /// usernya masih aktif. Token yang sesinya sudah di-logout, dicabut, atau dinonaktifkan ditolak
    /// saat itu juga. Biayanya dua query; pakai untuk perintah seperti deposit dan withdraw, tepat
    /// sebelum perintahnya dijalankan.
    ///
    /// 401 bila token tidak valid atau sesinya berakhir, 403 bila user nonaktif. Kegagalan database
    /// menjadi error: jangan pernah meneruskan perintah pada `Err` apa pun.
    ///
    /// Ini TIDAK menghentikan token yang dicuri dari sesi yang masih aktif. Untuk withdraw, pakai
    /// `confirm_action`, yang juga meminta password.
    pub async fn verify_token_strict(&self, token: &str) -> Result<Claims, ArgusErr> {
        Ok(self.strict(token).await?.0)
    }

    pub(super) async fn require_live_session(&self, claims: &Claims) -> Result<(), ArgusErr> {
        if self.tokens.is_family_active(&claims.sid, claims.sub).await? {
            return Ok(());
        }
        tracing::warn!(target: "argus::security", event = "ended_session_rejected", user_id = claims.sub);
        Err(ArgusErr::UNAUTHENTICATED)
    }

    pub(super) async fn strict(&self, token: &str) -> Result<(Claims, AuthUser), ArgusErr> {
        let claims = self.jwt.verify(token)?;
        self.require_live_session(&claims).await?;
        let user = self.users.find_by_id(claims.sub).await?.ok_or(ArgusErr::UNAUTHENTICATED)?;
        // `Claims::email` dipakai aplikasi, jadi harus masih benar. Klien cukup refresh.
        if user.email != claims.email {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        if !user.is_active || (self.require_verified_email && !user.email_verified) {
            tracing::warn!(target: "argus::security", event = "inactive_user_rejected", user_id = claims.sub);
            return Err(ArgusErr::FORBIDDEN);
        }
        Ok((claims, user))
    }

    /// Tukar refresh token dengan TokenPair baru (rotation).
    ///
    /// Token dikonsumsi secara atomik. Jika token yang sudah dipakai diajukan lagi
    /// (indikasi pencurian), seluruh sesi (family) dicabut. Konsekuensinya, klien yang
    /// mengirim refresh ganda secara paralel akan kehilangan sesinya dan harus login ulang.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenPair, ArgusErr> {
        let hashed = self.hash_refresh_token(refresh_token);

        let Some(stored) = self.tokens.consume(&hashed).await? else {
            if let Some(old) = self.tokens.find(&hashed).await?
                && old.revoked
            {
                // Pemakaian ulang token yang sudah dirotasi = indikasi pencurian. Dicatat tanpa
                // rahasia apa pun (hanya id user) agar bisa dipantau/alert.
                tracing::warn!(target: "argus::security", event = "refresh_token_reused", user_id = old.user_id, "refresh token reuse detected; revoking session family");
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

        if stored.expires_at < Timestamp::now() || stored.family_expires_at < Timestamp::now() {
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
            false,
        )
        .await
    }

    /// Akhiri sesi: seluruh refresh token dalam family yang sama dicabut. Idempoten.
    pub async fn logout(&self, refresh_token: &str) -> Result<(), ArgusErr> {
        if let Some(stored) = self.tokens.find(&self.hash_refresh_token(refresh_token)).await? {
            self.tokens.revoke_family(&stored.family_id).await?;
            security_event("logged_out", Some(stored.user_id));
        }
        Ok(())
    }

    /// Cabut semua sesi user (mis. setelah ganti password atau user dinonaktifkan).
    pub async fn revoke_all_sessions(&self, user_id: i64) -> Result<(), ArgusErr> {
        self.tokens.revoke_all_for_user(user_id).await?;
        security_event("all_sessions_revoked", Some(user_id));
        Ok(())
    }

    /// Mulai alur SSO. Mengembalikan `(authorization_url, session)`.
    /// Konsumen wajib menyimpan `session` (cookie bertanda tangan / session server-side)
    /// lalu meredirect user ke `authorization_url`.
    ///
    /// Bisa memperbarui metadata IdP lebih dulu, paling lama 10 detik. Error bila metadatanya sudah
    /// lebih dari 24 jam dan IdP tidak bisa dihubungi.
    pub async fn oidc_authorization_url(&self) -> Result<(String, OidcSession), ArgusErr> {
        self.oidc
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))?
            .authorization_url(false)
            .await
    }

    /// Minta user membuktikan dirinya lagi di IdP, untuk perintah sensitif di akun tanpa password.
    /// Simpan `OidcReauth` seperti `OidcSession`, arahkan user ke alamatnya, lalu panggil
    /// `oidc_reauth_finish` di callback.
    pub async fn oidc_reauth_url(&self, access_token: &str) -> Result<(String, OidcReauth), ArgusErr> {
        let (claims, _) = self.strict(access_token).await?;
        let started_at = Timestamp::now().as_second();
        let oidc = self.oidc.as_ref().ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))?;
        let (url, session) = oidc.authorization_url(true).await?;
        Ok((url, OidcReauth { session, sid: claims.sid, started_at }))
    }

    /// Hasilnya diisikan ke `Reauth::Sso`. Berlaku 5 menit, sekali pakai, dan hanya di sesi ini.
    ///
    /// 401 bila akun IdP-nya bukan yang tertaut ke user ini, atau dimulai dari sesi lain.
    ///
    /// Google tidak bisa dipaksa meminta login ulang. Di sana, dan di IdP lain yang tidak melaporkan
    /// `auth_time` baru, buktinya diterima `confirm_action` hanya bila disertai faktor MFA Argus.
    pub async fn oidc_reauth_finish(&self, access_token: &str, code: &str, state: &str, reauth: &OidcReauth) -> Result<String, ArgusErr> {
        let (claims, _) = self.strict(access_token).await?;
        if claims.sid != reauth.sid || !constant_time_eq(state.as_bytes(), reauth.session.csrf_state.as_bytes()) {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        let oidc = self.oidc.as_ref().ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))?;
        let identity = oidc.exchange_code(code, &reauth.session).await?;
        self.sso_reauth(access_token, identity, reauth.started_at).await
    }

    async fn sso_reauth(&self, access_token: &str, identity: OidcUser, started_at: i64) -> Result<String, ArgusErr> {
        self.check_identity(&identity)?;
        let (claims, user) = self.strict(access_token).await?;
        let owner = self.users.find_by_identity(&identity.issuer, &identity.subject).await?;
        if owner.is_none_or(|o| o.id != user.id) {
            security_event("sso_reauth_wrong_identity", Some(user.id));
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        let fresh = identity.auth_context.auth_time.is_some_and(|t| t.as_second() >= started_at - CLOCK_SKEW_SECS);
        self.jwt.sign_email_token(
            EmailTokenPurpose::SsoReauth,
            user.id,
            &user.email,
            Some(credential_fingerprint(&user)),
            Some(claims.sid),
            fresh,
            CHALLENGE_TTL,
        )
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
    /// Untuk akun terverifikasi yang memakai MFA, penautan (`Linked`) baru terjadi di `complete_mfa`:
    /// menguasai email saja tidak boleh menghapus password atau mengakhiri sesi pemiliknya.
    ///
    /// `device` sama seperti di `login`.
    ///
    /// Periksa `outcome`: `Reclaimed` mewajibkan pembersihan data aplikasi di sisi konsumen. Nilai
    /// ini hanya muncul SEKALI, jadi catat pekerjaan pembersihannya secara permanen sebelum
    /// menjalankannya. Event `sso_account_reclaimed` di log menjadi cadangannya.
    pub async fn oidc_callback(
        &self,
        code: &str,
        state: &str,
        session: &OidcSession,
        device: Option<&str>,
    ) -> Result<SsoLogin, ArgusErr> {
        if !constant_time_eq(state.as_bytes(), session.csrf_state.as_bytes()) {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        let oidc = self
            .oidc
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))?;

        let identity = oidc.exchange_code(code, session).await?;
        self.sso_login(identity, device).await
    }

    /// Syarat IdP yang berlaku untuk login dan konfirmasi. Mengembalikan email yang sudah dinormalisasi.
    fn check_identity(&self, identity: &OidcUser) -> Result<(&OidcPolicy, String), ArgusErr> {
        let policy = self
            .oidc_policy
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("OIDC tidak dikonfigurasi"))?;

        if !identity.email_verified {
            return Err(ArgusErr::FORBIDDEN);
        }
        if !policy.required_amr.is_empty()
            && !identity.auth_context.amr.iter().any(|m| policy.required_amr.contains(m))
        {
            security_event("sso_missing_required_amr", None);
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
        Ok((policy, email))
    }

    async fn sso_login(&self, identity: OidcUser, device: Option<&str>) -> Result<SsoLogin, ArgusErr> {
        let (policy, email) = self.check_identity(&identity)?;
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
                let link = PendingLink { issuer: identity.issuer.clone(), subject: identity.subject.clone() };
                if let Some(challenge) = self.login_challenge(&u, Some(link), self.known_device(&u, device)).await? {
                    let outcome = SsoOutcome::Linked;
                    tracing::info!(target: "argus::security", event = "sso_identity_verified", user_id = u.id, outcome = ?outcome);
                    return Ok(SsoLogin {
                        login: LoginOutcome::MfaRequired(challenge),
                        user_id: u.id,
                        outcome,
                        auth_context: identity.auth_context,
                    });
                }
                // link_identity juga mengosongkan password (akun jadi SSO-only), jadi sesi lama
                // yang dibuat dengan password itu harus ikut dicabut.
                self.start_hold(u.id).await?;
                self.users
                    .link_identity(u.id, &u.email, &identity.issuer, &identity.subject)
                    .await?;
                self.tokens.revoke_all_for_user(u.id).await?;
                SsoOutcome::Linked
            } else {
                // Tidak menunggu MFA: faktor hanya bisa didaftarkan setelah email terverifikasi.
                // Akun lokal ini didaftarkan tanpa bukti kepemilikan email (bisa saja squatter).
                // Pemilik sah yang terbukti lewat IdP mengambil alih: password lama dihapus dan
                // semua sesi lama dicabut. Data aplikasi buatan squatter hanya bisa dibersihkan
                // konsumen, karena itu hasilnya dilaporkan lewat `SsoOutcome::Reclaimed`.
                self.users
                    .claim_unverified_with_identity(u.id, &identity.issuer, &identity.subject)
                    .await?;
                self.tokens.revoke_all_for_user(u.id).await?;
                // Dicatat di sini, bukan di akhir: `Reclaimed` hanya dilaporkan sekali, dan hilang
                // bila langkah berikutnya gagal.
                tracing::warn!(target: "argus::security", event = "sso_account_reclaimed", user_id = u.id);
                SsoOutcome::Reclaimed
            };
            // keduanya baru saja mengosongkan password di storage
            (AuthUser { password_hash: String::new(), ..u }, outcome)
        } else if policy.auto_provision {
            // Akun Google pribadi ber-email @domain-anda (mis. mantan karyawan) tidak boleh dibuatkan
            // akun, juga bila `require_hosted_domain` dimatikan.
            if !policy.email_is_authoritative(&identity, &email) {
                return Err(ArgusErr::FORBIDDEN);
            }
            let u = self
                .users
                .create_with_identity(&email, &fullname_from_idp(&identity.fullname, &email), &identity.issuer, &identity.subject)
                .await?;
            (u, SsoOutcome::Provisioned)
        } else {
            return Err(ArgusErr::FORBIDDEN);
        };

        if !user.is_active {
            return Err(ArgusErr::FORBIDDEN);
        }

        let login = self.finish_login(&user, self.known_device(&user, device)).await?;
        // Selama MFA belum selesai belum ada login; `complete_mfa` yang mencatat keberhasilannya.
        let event = match login {
            LoginOutcome::Success(_) => "sso_login_succeeded",
            LoginOutcome::MfaRequired(_) => "sso_identity_verified",
        };
        tracing::info!(target: "argus::security", event, user_id = user.id, outcome = ?outcome);
        Ok(SsoLogin { login, user_id: user.id, outcome, auth_context: identity.auth_context })
    }

    /// Audience ikut di-hash: aplikasi lain yang memakai database yang sama tidak mengenali token
    /// ini. Tanpa itu, sesi dari aplikasi tanpa MFA bisa ditukar di aplikasi yang mewajibkannya.
    fn hash_refresh_token(&self, token: &str) -> String {
        sha256_hex(&format!("{token}\n{}", self.jwt.audience()))
    }

    pub(super) async fn issue_tokens(
        &self,
        user: &AuthUser,
        family: Option<(&str, Timestamp)>,
        with_mfa: bool,
    ) -> Result<TokenPair, ArgusErr> {
        if user.id <= 0 {
            return Err(ArgusErr::operation_ori("Invalid user id from repository"));
        }
        let now = Timestamp::now();
        let (family_id, family_expires_at) = match family {
            Some((id, exp)) => (id.to_owned(), exp),
            None => (
                random_string(32),
                now.checked_add(self.session_max_lifetime)
                    .map_err(|e| ArgusErr::operation("Invalid session lifetime", e))?,
            ),
        };
        let device_token = if family.is_none() { Some(self.device_token(user.id, with_mfa)?) } else { None };
        let access_token = self.jwt.sign(user.id, &user.email, &family_id)?;
        let refresh_token = random_string(64);
        let expires_at = now
            .checked_add(self.refresh_token_ttl)
            .map_err(|e| ArgusErr::operation("Invalid refresh token TTL", e))?
            .min(family_expires_at);

        self.tokens
            .store(
                user.id,
                &family_id,
                family_expires_at,
                &self.hash_refresh_token(&refresh_token),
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
        // kredensial dicek membatalkan sesi ini. Email ikut dibandingkan karena ganti email melepas
        // identitas SSO: login SSO yang sudah lolos sebelum itu tidak boleh mendapat sesi.
        let current = self.users.find_by_id(user.id).await?;
        if !current.is_some_and(|c| c.is_active && c.password_hash == user.password_hash && c.email == user.email) {
            self.tokens.revoke_family(&family_id).await?;
            return Err(ArgusErr::UNAUTHENTICATED);
        }

        Ok(TokenPair {
            access_token,
            refresh_token,
            expires_in: self.jwt.access_token_ttl_secs(),
            device_token,
        })
    }
}

/// Alamat akun ini boleh diambil orang yang membuktikan memilikinya. Akun nonaktif tidak: ia sengaja
/// diblokir.
fn is_claimable(user: &AuthUser) -> bool {
    user.is_active && !user.email_verified
}

/// Jalankan sampai selesai walau klien memutus koneksi (framework HTTP membuang future handler-nya).
/// Untuk rangkaian penulisan yang berbahaya bila berhenti di tengah. Tidak melindungi dari proses
/// yang mati.
pub(super) async fn uninterrupted<T: Send + 'static>(
    work: impl Future<Output = Result<T, ArgusErr>> + Send + 'static,
) -> Result<T, ArgusErr> {
    tokio::spawn(work.in_current_span())
        .await
        .map_err(|e| ArgusErr::operation("Auth task failed", e))?
}

/// Log keamanan di target `argus::security`. Hanya id user: tanpa email, token, atau password.
pub(super) fn security_event(event: &'static str, user_id: Option<i64>) {
    tracing::info!(target: "argus::security", event, user_id);
}

/// Alamat email dan IP di-hash supaya tidak tersimpan mentah di limiter.
pub(super) fn limit_key(scope: &str, subject: &str) -> String {
    format!("{scope}:{}", sha256_hex(&subject.to_lowercase()))
}

/// Terikat ke password dan email saat ini: berubahnya salah satu mematikan token ganti email dan
/// challenge MFA.
pub(super) fn credential_fingerprint(user: &AuthUser) -> String {
    sha256_hex(&format!("{}\n{}", user.password_hash, user.email))
}

pub(super) fn random_string(len: usize) -> String {
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

pub(super) fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Kotak masuk di balik alamat, HANYA untuk kunci limiter: `a+1@x.io` dan `a@x.io` tiba di tempat
/// yang sama. Titik diabaikan untuk Gmail.
fn mailbox(email: &str) -> String {
    let Some((local, domain)) = email.split_once('@') else { return email.to_owned() };
    let base = local.split('+').next().filter(|b| !b.is_empty()).unwrap_or(local);
    match domain {
        "gmail.com" | "googlemail.com" => format!("{}@gmail.com", base.replace('.', "")),
        _ => format!("{base}@{domain}"),
    }
}

/// Bentuk alamat yang dipakai Argus: tanpa spasi di ujung dan huruf kecil. Kirim token ke hasil
/// fungsi ini, bukan ke input mentah. 400 bila bentuknya tidak valid.
///
/// Hanya ASCII (domain internasional ditulis dalam punycode). Huruf seperti U+212A (tanda kelvin)
/// menjadi `k` saat dikecilkan, sehingga dua alamat berbeda akan dianggap satu akun.
///
/// Hanya karakter yang dibaca sama oleh semua pustaka email: `x<korban@corp.id>` akan dikirim ke
/// `korban@corp.id`, `-f@corp.id` dibaca `sendmail` sebagai opsi, dan `=?utf-8?q?..?=@corp.id` (encoded-word) didekode sebagian pustaka menjadi
/// alamat lain, sedangkan `korban%corp.id@relay` dan `relay!korban@..` bisa diteruskan server.
pub fn normalize_email(email: &str) -> Result<String, ArgusErr> {
    let e = email.trim().to_ascii_lowercase();
    let local_char = |c: char| c.is_ascii_alphanumeric() || "_+-'&=~#$*/?^{}".contains(c);
    let ok = e.len() <= 254
        && matches!(e.split_once('@'), Some((l, d))
            if l.len() <= 64
                && !l.contains("=?")
                && !l.starts_with('-')
                && l.split('.').all(|atom| !atom.is_empty() && atom.chars().all(local_char))
                && is_domain(d));
    if ok { Ok(e) } else { Err(ArgusErr::BADREQUEST) }
}

/// Domain ASCII huruf kecil dengan minimal satu titik. Label terakhir harus huruf semua atau
/// punycode, seperti semua TLD: `10.0.0.5` dan `0x7f.1` adalah alamat IP, dan mengirim ke sana
/// menyuruh server email menghubungi jaringan internal.
fn is_domain(d: &str) -> bool {
    d.rsplit_once('.').is_some_and(|(_, tld)| tld.starts_with("xn--") || tld.chars().all(|c| c.is_ascii_lowercase()))
        && d.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

fn validate_fullname(name: &str) -> Result<(), ArgusErr> {
    if name.trim().is_empty() || name.chars().count() > 200 || name.chars().any(|c| c.is_control()) {
        return Err(ArgusErr::BADREQUEST);
    }
    Ok(())
}

/// Nama dari IdP tidak bisa ditolak seperti saat registrasi (user tidak bisa memperbaikinya), jadi
/// dirapikan sampai memenuhi syarat yang sama.
fn fullname_from_idp(name: &str, email: &str) -> String {
    let clean: String = name.chars().filter(|c| !c.is_control()).take(200).collect();
    match clean.trim() {
        "" => email.split('@').next().unwrap_or(email).to_owned(),
        n => n.to_owned(),
    }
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

    use super::*;
    use crate::auth::{
        config::{JwtAlgorithm, JwtConfig, OidcConfig, VerificationKey},
        models::{AuthUser, SsoAuthContext, StoredToken},
        rate_limit::Limit,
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
    const INTERNAL_KEY: &str = "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=";

    #[derive(Default)]
    struct Users {
        users: Mutex<Vec<AuthUser>>,
        identities: Mutex<Vec<(String, String, i64)>>,
        /// perubahan yang "commit" tepat sebelum pembacaan ulang setelah store()
        on_find_by_id: Mutex<Option<fn(&mut AuthUser)>>,
        /// perubahan yang "commit" tepat sebelum change_email
        before_change_email: Mutex<Option<fn(&mut AuthUser)>>,
        /// perubahan yang "commit" tepat sebelum reset_password
        before_reset: Mutex<Option<fn(&mut AuthUser)>>,
        /// perubahan yang "commit" tepat sebelum link_identity
        before_link: Mutex<Option<fn(&mut AuthUser)>>,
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
            Ok(self.users.lock().unwrap().iter().find(|u| u.email.eq_ignore_ascii_case(email)).cloned())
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
        async fn link_identity(&self, user_id: i64, email: &str, iss: &str, sub: &str) -> Result<(), ArgusErr> {
            if let Some(f) = self.before_link.lock().unwrap().take() {
                self.users.lock().unwrap().iter_mut().filter(|u| u.id == user_id).for_each(f);
            }
            if !self.users.lock().unwrap().iter().any(|u| u.id == user_id && u.email == email) {
                return Err(ArgusErr::FORBIDDEN);
            }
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
        async fn reset_password(&self, user_id: i64, email: &str, expected: &str, new: &str) -> Result<bool, ArgusErr> {
            let mut users = self.users.lock().unwrap();
            if let Some(f) = self.before_reset.lock().unwrap().take() {
                users.iter_mut().filter(|u| u.id == user_id).for_each(f);
            }
            let Some(u) = users.iter_mut().find(|u| u.id == user_id && u.is_active && u.email == email && u.password_hash == expected) else {
                return Ok(false);
            };
            u.password_hash = new.into();
            u.email_verified = true;
            Ok(true)
        }
        async fn replace_password_hash(&self, user_id: i64, expected: &str, new: &str) -> Result<bool, ArgusErr> {
            let mut users = self.users.lock().unwrap();
            let Some(u) = users.iter_mut().find(|u| u.id == user_id && u.is_active && u.password_hash == expected) else {
                return Ok(false);
            };
            u.password_hash = new.into();
            Ok(true)
        }
        async fn change_password(&self, user_id: i64, expected: &str, new: &str) -> Result<bool, ArgusErr> {
            self.replace_password_hash(user_id, expected, new).await
        }
        async fn change_email(&self, user_id: i64, expected: &str, hash: &str, new: &str) -> Result<bool, ArgusErr> {
            let mut users = self.users.lock().unwrap();
            if users.iter().any(|u| u.id != user_id && u.email.eq_ignore_ascii_case(new) && !(u.is_active && !u.email_verified)) {
                return Err(ArgusErr::operation_ori("UNIQUE"));
            }
            if let Some(f) = self.before_change_email.lock().unwrap().take() {
                users.iter_mut().filter(|u| u.id == user_id).for_each(f);
            }
            let Some(u) = users.iter_mut().find(|u| u.id == user_id && u.is_active && u.email == expected && u.password_hash == hash) else {
                return Ok(false);
            };
            u.email = new.into();
            u.email_verified = true;
            self.identities.lock().unwrap().retain(|(_, _, id)| *id != user_id);
            users.retain(|u| u.id == user_id || !u.email.eq_ignore_ascii_case(new));
            Ok(true)
        }
        async fn offboard(&self, user_id: i64) -> Result<bool, ArgusErr> {
            let mut users = self.users.lock().unwrap();
            let Some(u) = users.iter_mut().find(|u| u.id == user_id) else { return Ok(false) };
            u.is_active = false;
            u.password_hash.clear();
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
                id: v.last().map_or(1, |u| u.id + 1),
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
        /// cabut family ini setelah lolos `is_family_active` sebanyak n kali
        revoke_on_check: Mutex<Option<(String, u32)>>,
        down: std::sync::atomic::AtomicBool,
        revoke_fails: std::sync::atomic::AtomicBool,
        /// pekerjaan yang "commit" tepat sebelum sesi berikutnya tersimpan
        before_store: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    #[async_trait::async_trait]
    impl TokenStore for Tokens {
        async fn store(&self, user_id: i64, family_id: &str, family_expires_at: Timestamp, token: &str, expires_at: Timestamp) -> Result<(), ArgusErr> {
            // jendela race: logout/revoke dapat menyela di antara consume() dan insert ini
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            if let Some(f) = self.before_store.lock().unwrap().take() {
                f();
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
            if self.revoke_fails.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ArgusErr::operation_ori("database mati"));
            }
            let fams: Vec<String> = self.tokens.lock().unwrap().values().filter(|t| t.user_id == user_id).map(|t| t.family_id.clone()).collect();
            for f in fams {
                self.revoke_family(&f).await?;
            }
            tokio::task::yield_now().await;
            Ok(())
        }
        async fn is_family_active(&self, family_id: &str, user_id: i64) -> Result<bool, ArgusErr> {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ArgusErr::operation_ori("database mati"));
            }
            let due = {
                let mut r = self.revoke_on_check.lock().unwrap();
                match r.as_mut() {
                    Some((_, n)) if *n > 0 => { *n -= 1; None }
                    _ => r.take(),
                }
            };
            if let Some((sid, _)) = due {
                self.revoke_family(&sid).await?;
            }
            let known = self.tokens.lock().unwrap().values().any(|t| t.family_id == family_id && t.user_id == user_id && t.family_expires_at > Timestamp::now());
            Ok(known && !self.tombstones.lock().unwrap().contains(family_id))
        }
        async fn is_family_revoked(&self, family_id: &str) -> Result<bool, ArgusErr> {
            Ok(self.tombstones.lock().unwrap().contains(family_id))
        }
    }

    /// Tanpa cooldown email, supaya tes lain bisa memanggil berulang. Batas bawaan diuji terpisah.
    fn relaxed_limits() -> RateLimits {
        let mut l = RateLimits::in_memory();
        l.email_verification_max = u32::MAX;
        l.email.max = u32::MAX;
        l.email_daily.max = u32::MAX;
        l.email_recovery.max = u32::MAX;
        l
    }

    fn config(priv_pem: &str, pub_pem: &str, aud: &str, access: u64) -> AuthConfig {
        AuthConfig {
            jwt: JwtConfig {
                algorithm: JwtAlgorithm::RS256,
                previous_keys: vec![],
                private_key_pem: priv_pem.into(),
                public_key_pem: pub_pem.into(),
                access_token_ttl: StdDuration::from_secs(access),
                refresh_token_ttl: StdDuration::from_secs(3600),
                session_max_lifetime: StdDuration::from_secs(86400),
                audience: aud.into(),
                issuer: "argus-test".into(),
                internal_key: INTERNAL_KEY.into(),
            },
            oidc: None,
            mfa: None,
            password: PasswordPolicy::default(),
            rate_limits: relaxed_limits(),
            max_concurrent_password_ops: 4,
            max_public_password_ops_per_minute: u32::MAX,
            sso_only: false,
            on_alert: None,
            require_verified_email: false,
            email_verification_ttl: StdDuration::from_secs(600),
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
            required_amr: vec![],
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
            auth_context: SsoAuthContext::default(),
        }
    }

    impl ArgusAuth<Users, Tokens> {
        async fn signin(&self, email: &str, password: &str) -> Result<TokenPair, ArgusErr> {
            self.login(email, password, None).await?.without_mfa()
        }

        /// Seolah-olah user membuka email yang dikirim ke alamat akunnya.
        async fn email_proof(&self, access_token: &str) -> MfaProof {
            let token = self.request_email_proof(access_token, PW).await.unwrap().token;
            MfaProof { token, response: MfaResponse::Email }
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
        assert_eq!(code(a.signin("a@x.io", "").await), 400);
    }

    #[tokio::test]
    async fn email_and_fullname_validation() {
        let a = auth().await;
        a.register("  User@X.io ", PW, "A").await.unwrap();
        assert!(matches!(a.register("user@x.io", PW, "A").await, Ok(Registration::AwaitingVerification { .. })));
        a.signin("USER@x.io", PW).await.unwrap();
        for bad in ["not-an-email", "a@localhost", "a b@x.io", "a@x..io", "a@.x.io", "a\n@x.io", "@x.io", "a@b@x.io", "-f@corp.id", "a@10.0.0.5", "a@169.254.169.254", "a@127.1", "a@0x7f.0x1", "a@corp.c0m"] {
            assert_eq!(code(a.register(bad, PW, "A").await), 400, "{bad:?}");
        }
        for good in ["a-f@corp.id", "a@1.corp.id", "a@x.xn--p1ai"] {
            assert_eq!(normalize_email(good).unwrap(), good);
        }
        assert_eq!(code(a.register("b@x.io", PW, "").await), 400);
        assert_eq!(code(a.register("b@x.io", PW, &"n".repeat(201)).await), 400);
        assert_eq!(code(a.register("b@x.io", PW, "Bad\nName").await), 400);
    }

    #[tokio::test]
    async fn inactive_user_cannot_refresh_and_loses_all_sessions() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let p1 = a.signin("a@x.io", PW).await.unwrap();
        let p2 = a.signin("a@x.io", PW).await.unwrap();
        a.users.users.lock().unwrap()[0].is_active = false;
        assert_eq!(code(a.refresh(&p1.refresh_token).await), 403);
        assert_eq!(code(a.refresh(&p2.refresh_token).await), 401);
    }

    #[tokio::test]
    async fn login_does_not_leak_account_state_without_password() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        a.users.users.lock().unwrap()[0].is_active = false;
        assert_eq!(code(a.signin("a@x.io", "wrong-password").await), 401);
        assert_eq!(code(a.signin("nobody@x.io", "wrong-password").await), 401);
        assert_eq!(code(a.signin("a@x.io", PW).await), 403);
    }

    #[tokio::test]
    async fn corrupt_stored_hash_is_a_plain_401() {
        let a = auth().await;
        a.users.insert("a@x.io", "A", "this-is-not-a-phc-hash", true).unwrap();
        assert_eq!(code(a.signin("a@x.io", PW).await), 401);
    }

    #[tokio::test]
    async fn refresh_token_not_stored_in_plaintext() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let pair = a.signin("a@x.io", PW).await.unwrap();
        let m = a.tokens.tokens.lock().unwrap();
        assert!(!m.contains_key(&pair.refresh_token));
        assert!(m.contains_key(&a.hash_refresh_token(&pair.refresh_token)));
    }

    fn unshare<T>(shared: Arc<T>) -> T {
        Arc::into_inner(shared).unwrap()
    }

    #[tokio::test]
    async fn refresh_token_only_works_in_the_app_that_issued_it() {
        let low = auth().await;
        low.register("a@x.io", PW, "A").await.unwrap();
        let pair = low.signin("a@x.io", PW).await.unwrap();
        // aplikasi lain, database yang sama
        let high = ArgusAuth::new(config(&keys().a_priv, &keys().a_pub, "app-b", 900), unshare(low.users), unshare(low.tokens)).await.unwrap();
        assert_eq!(code(high.refresh(&pair.refresh_token).await), 401);
        high.logout(&pair.refresh_token).await.unwrap();
        let low = ArgusAuth::new(config(&keys().a_priv, &keys().a_pub, "app-a", 900), unshare(high.users), unshare(high.tokens)).await.unwrap();
        assert!(low.refresh(&pair.refresh_token).await.is_ok(), "percobaan di aplikasi lain tidak memengaruhi sesinya");
    }

    #[tokio::test]
    async fn sso_login_racing_an_email_change_gets_no_session() {
        let a = auth_sso(false, &[]).await;
        a.users.insert("old@x.io", "A", "", true).unwrap();
        a.sso_login(idp("old@x.io", true, "s1"), None).await.unwrap();
        *a.users.on_find_by_id.lock().unwrap() = Some(|u| u.email = "new@x.io".into());
        assert_eq!(code(a.sso_login(idp("old@x.io", true, "s1"), None).await), 401);

        // email berganti di antara pencarian akun dan penautan: identitasnya tidak boleh tertaut
        let a = auth_sso(false, &[]).await;
        a.users.insert("old@x.io", "A", "", true).unwrap();
        *a.users.before_link.lock().unwrap() = Some(|u| u.email = "new@x.io".into());
        assert_eq!(code(a.sso_login(idp("old@x.io", true, "s1"), None).await), 403);
        assert!(a.users.identities.lock().unwrap().is_empty());
    }

    /// Limiter yang menyela sesudah menghitung, seperti limiter lewat jaringan.
    struct Remote(crate::auth::MemoryRateLimiter);

    #[async_trait::async_trait]
    impl crate::auth::RateLimiter for Remote {
        async fn hit(&self, key: &str, window: StdDuration) -> Result<u32, ArgusErr> {
            let n = self.0.hit(key, window).await;
            tokio::task::yield_now().await;
            n
        }
        async fn count(&self, key: &str) -> Result<u32, ArgusErr> {
            self.0.count(key).await
        }
        async fn clear(&self, key: &str) -> Result<(), ArgusErr> {
            self.0.clear(key).await
        }
    }

    /// Klien memutus koneksi: future dibuang di titik tunggu ke-`polls`. `false` bila keburu selesai.
    pub(super) async fn disconnect_after<F: Future>(polls: usize, f: F) -> bool {
        use std::task::Poll;
        let (mut f, mut left) = (Box::pin(f), polls);
        std::future::poll_fn(|cx| {
            if left == 0 {
                return Poll::Ready(true);
            }
            left -= 1;
            f.as_mut().poll(cx).map(|_| false)
        })
        .await
    }

    #[tokio::test]
    async fn disconnecting_does_not_avoid_the_ban_or_its_escalation() {
        const IP: &str = "203.0.113.7";
        for polls in 1..6 {
            let mut a = auth().await;
            a.rate_limits.limiter = Arc::new(Remote(Default::default()));
            a.rate_limits.client.max = 3;
            a.rate_limits.client_ban = Some(crate::auth::ClientBan { after: 6, durations: vec![StdDuration::from_secs(60); 2] });
            for _ in 0..5 {
                a.throttle_client(IP).await.ok();
            }
            disconnect_after(polls, a.throttle_client(IP)).await;
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            let _ = a.throttle_client(IP).await;
            assert_eq!(code(a.throttle_client(IP).await), 403, "polls={polls}");
            let strikes = a.rate_limits.limiter.count(&limit_key("ban-strike", IP)).await.unwrap();
            assert_eq!(strikes, 1, "polls={polls}: pelanggaran harus tercatat sekali");
        }
    }

    #[test]
    fn emails_that_mailers_read_differently_are_rejected() {
        for bad in [
            "x1<korban@corp.id>", "<korban@corp.id>", "x,korban@corp.id", "x;korban@corp.id", "\"korban\"@corp.id",
            "(x)korban@corp.id", "korban(x)@corp.id", "x:korban@corp.id", "a\\b@corp.id", "[a]@corp.id", "korban%corp.id@relay.io",
            "relay!korban@corp.id", ".korban@corp.id", "korban.@corp.id", "kor..ban@corp.id", "a@corp.id>", "a@corp_x.id",
            "a@-corp.id", "a@corp-.id", "a@[127.0.0.1]", "a@corp.id,b", "a@corp.id/x",
        ] {
            assert!(normalize_email(bad).is_err(), "{bad:?}");
        }
        for good in ["a.b+tag@corp.id", "o'neil@x.io", "a_b-c=d@sub.x-y.co.id", "1@xn--80ak6aa92e.com", "#tim&co~a@x.io"] {
            assert_eq!(normalize_email(good).unwrap(), good);
        }
    }

    #[tokio::test]
    async fn concurrent_refresh_never_yields_more_than_one_live_session() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let rt = a.signin("a@x.io", PW).await.unwrap().refresh_token;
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
        let p1 = a.signin("a@x.io", PW).await.unwrap();
        let p2 = a.refresh(&p1.refresh_token).await.unwrap();
        assert_eq!(code(a.refresh(&p1.refresh_token).await), 401);
        assert_eq!(code(a.refresh(&p2.refresh_token).await), 401);
    }

    #[tokio::test]
    async fn logout_revokes_session_and_other_sessions_survive() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let s1 = a.signin("a@x.io", PW).await.unwrap();
        let s2 = a.signin("a@x.io", PW).await.unwrap();
        a.logout(&s1.refresh_token).await.unwrap();
        assert_eq!(code(a.refresh(&s1.refresh_token).await), 401);
        assert!(a.refresh(&s2.refresh_token).await.is_ok());
    }

    #[tokio::test]
    async fn logout_racing_an_inflight_refresh_cannot_leave_a_live_session() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let rt = a.signin("a@x.io", PW).await.unwrap().refresh_token;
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
        let p1 = a.signin("a@x.io", PW).await.unwrap();
        let p2 = a.refresh(&p1.refresh_token).await.unwrap();
        {
            let m = a.tokens.tokens.lock().unwrap();
            let t1 = &m[&a.hash_refresh_token(&p1.refresh_token)];
            let t2 = &m[&a.hash_refresh_token(&p2.refresh_token)];
            assert_eq!(t1.family_expires_at, t2.family_expires_at, "rotasi tidak boleh menggeser batas absolut");
            assert!(t2.expires_at <= t2.family_expires_at, "token tidak boleh hidup melebihi sesi");
        }
        tokio::time::sleep(StdDuration::from_millis(2200)).await;
        assert_eq!(code(a.refresh(&p2.refresh_token).await), 401);
    }

    #[tokio::test]
    async fn default_lifetimes_are_short_and_accepted() {
        let k = keys();
        let jwt = JwtConfig::new(JwtAlgorithm::RS256, &k.a_priv, &k.a_pub, INTERNAL_KEY, "app", "argus-test");
        let c = AuthConfig::new(jwt, RateLimits::in_memory());
        assert_eq!(c.jwt.access_token_ttl, StdDuration::from_secs(15 * 60));
        assert_eq!(c.jwt.refresh_token_ttl, StdDuration::from_secs(24 * 3600));
        assert_eq!(c.jwt.session_max_lifetime, StdDuration::from_secs(24 * 3600));
        assert_eq!(c.email_verification_ttl, StdDuration::from_secs(3600));
        assert!(c.require_verified_email);
        assert!(ArgusAuth::<Users, Tokens>::new(c, Users::default(), Tokens::default()).await.is_ok());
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
        c.jwt.session_max_lifetime = StdDuration::from_secs(30 * 86400 + 1);
        assert!(mk(c).await.is_err());
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.email_verification_ttl = StdDuration::ZERO;
        assert!(mk(c).await.is_err());
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.email_verification_ttl = StdDuration::from_secs(3601);
        assert!(mk(c).await.is_err());
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.jwt.refresh_token_ttl = StdDuration::from_secs(7 * 86400 + 1);
        assert!(mk(c).await.is_err());
        // tepat di batas masih diterima
        let mut c = config(&k.a_priv, &k.a_pub, "app", 900);
        c.jwt.session_max_lifetime = StdDuration::from_secs(30 * 86400);
        c.jwt.refresh_token_ttl = StdDuration::from_secs(7 * 86400);
        c.email_verification_ttl = StdDuration::from_secs(3600);
        assert!(mk(c).await.is_ok());
        assert!(mk(config(&k.a_priv, &k.a_pub, "app", 900)).await.is_ok());
    }

    #[tokio::test]
    async fn jwks_cooldown_must_be_sane() {
        for bad in [StdDuration::ZERO, StdDuration::from_secs(3601)] {
            let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
            // issuer yang tidak ada: konfigurasinya harus ditolak sebelum dihubungi
            let mut o = OidcConfig::google("id".into(), "secret".into(), "https://x.example/cb".into()).with_jwks_refresh_cooldown(bad);
            o.issuer_url = "http://127.0.0.1:1".into();
            c.oidc = Some(o);
            let e = ArgusAuth::<Users, Tokens>::new(c, Users::default(), Tokens::default()).await.err().unwrap();
            assert!(format!("{e:?}").contains("jwks_refresh_cooldown"), "{e:?}");
        }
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
        let pair = a.signin("a@x.io", PW).await.unwrap();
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

        let pair = a.signin("a@x.io", PW).await.unwrap();
        let stored = a.tokens.tokens.lock().unwrap()[&a.hash_refresh_token(&pair.refresh_token)].clone();
        let dbg = format!("{stored:?}");
        assert!(!dbg.contains(&stored.token) && !dbg.contains(&stored.family_id), "{dbg}");
    }

    #[tokio::test]
    async fn sso_rejects_unverified_idp_email() {
        let a = auth_sso(true, &["corp.id"]).await;
        assert_eq!(code(a.sso_login(idp("boss@corp.id", false, "s1"), None).await), 403);
    }

    #[tokio::test]
    async fn sso_owner_reclaims_squatted_account_and_squatter_is_locked_out() {
        let a = auth_sso(false, &[]).await;
        a.register("victim@corp.id", "attacker-pw-123", "Squatter").await.unwrap();
        let attacker = a.signin("victim@corp.id", "attacker-pw-123").await.unwrap();

        // pemilik email sungguhan (terbukti oleh IdP) mengambil alih
        let owner = a.sso_login(idp("victim@corp.id", true, "victim-sub"), None).await.unwrap();
        assert!(a.verify_token(&owner.login.without_mfa().unwrap().access_token).is_ok());
        assert_eq!(owner.outcome, SsoOutcome::Reclaimed, "konsumen harus tahu untuk membersihkan data squatter");
        assert_eq!(owner.user_id, 1);

        assert_eq!(code(a.signin("victim@corp.id", "attacker-pw-123").await), 401, "password squatter harus mati");
        assert_eq!(code(a.refresh(&attacker.refresh_token).await), 401, "sesi squatter harus dicabut");
        let u = a.users.find_by_email("victim@corp.id").await.unwrap().unwrap();
        assert!(u.email_verified && u.password_hash.is_empty());
        // login SSO berikutnya lewat identitas (iss, sub)
        assert!(a.sso_login(idp("victim@corp.id", true, "victim-sub"), None).await.is_ok());
        // IdP lain / sub lain tidak bisa mengklaim lagi akun yang sudah terverifikasi
        assert!(a.sso_login(idp("victim@corp.id", true, "someone-else"), None).await.is_err());
    }

    #[tokio::test]
    async fn sso_inactive_unverified_account_is_not_reclaimed() {
        let a = auth_sso(false, &[]).await;
        a.register("v@corp.id", PW, "V").await.unwrap();
        a.users.users.lock().unwrap()[0].is_active = false;
        assert_eq!(code(a.sso_login(idp("v@corp.id", true, "s"), None).await), 403);
        assert!(a.users.identities.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sso_links_verified_account_and_then_logs_in_by_identity() {
        let a = auth_sso(false, &[]).await;
        a.users.insert("dev@corp.id", "Dev", "", true).unwrap();
        assert_eq!(a.sso_login(idp("dev@corp.id", true, "s1"), None).await.unwrap().outcome, SsoOutcome::Linked);
        assert_eq!(a.sso_login(idp("dev@corp.id", true, "s1"), None).await.unwrap().outcome, SsoOutcome::Existing);
        assert!(a.sso_login(idp("dev@corp.id", true, "s2"), None).await.is_err());
    }

    #[tokio::test]
    async fn sso_auto_provision_off_by_default_and_domain_restricted() {
        let off = auth_sso(false, &[]).await;
        assert_eq!(code(off.sso_login(idp("stranger@gmail.com", true, "s1"), None).await), 403);

        let on = auth_sso(true, &["corp.id"]).await;
        assert_eq!(code(on.sso_login(idp("stranger@gmail.com", true, "s1"), None).await), 403);
        assert_eq!(on.sso_login(idp("new@corp.id", true, "s2"), None).await.unwrap().outcome, SsoOutcome::Provisioned);
        assert!(on.users.users.lock().unwrap()[0].email_verified);
    }

    #[tokio::test]
    async fn sso_state_mismatch_rejected_before_any_network() {
        let a = auth().await;
        let s = OidcSession { csrf_state: "abc".into(), nonce: "n".into(), pkce_verifier: "v".into() };
        assert_eq!(code(a.oidc_callback("code", "different", &s, None).await), 401);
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
        assert_eq!(code(a.signin("a@x.io", PW).await), 401);
        assert_eq!(code(a.signin("a@x.io", "wrong-password").await), 401);
        assert_eq!(code(a.verify_email(&token, "short").await), 400);
        a.verify_email(&token, PW).await.unwrap();
        assert_eq!(code(a.verify_email(&token, "another-password-9x").await), 401, "token sekali pakai");
        assert!(a.signin("a@x.io", PW).await.is_ok());
    }

    #[tokio::test]
    async fn verification_and_access_tokens_are_not_interchangeable() {
        let a = auth().await;
        let vt = token_of(a.register("a@x.io", PW, "A").await.unwrap());
        assert_eq!(code(a.verify_token(&vt)), 401, "token verifikasi bukan access token");
        let access = a.signin("a@x.io", PW).await.unwrap().access_token;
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
        let pair = a.signin("a@x.io", PW).await.unwrap();
        a.users.users.lock().unwrap()[0].email_verified = false;
        assert_eq!(code(a.refresh(&pair.refresh_token).await), 403);
    }

    #[tokio::test]
    async fn squatter_is_harmless_when_verification_is_required() {
        let mut a = auth_verified().await;
        a.oidc_policy = Some(OidcPolicy { allowed_domains: vec![], auto_provision: false, require_hosted_domain: false, required_amr: vec![] });
        // penyerang mendaftar dengan email korban: tidak bisa login karena tidak bisa memverifikasi
        a.register("victim@corp.id", "attacker-pw-123", "Squatter").await.unwrap();
        assert_eq!(code(a.signin("victim@corp.id", "attacker-pw-123").await), 401);
        assert!(matches!(a.register("victim@corp.id", PW, "Victim").await, Ok(Registration::AwaitingVerification { .. })));
        // korban lewat SSO mengambil alih akun, tanpa bantuan admin
        assert!(a.sso_login(idp("victim@corp.id", true, "victim-sub"), None).await.is_ok());
        assert_eq!(code(a.signin("victim@corp.id", "attacker-pw-123").await), 401);
    }

    #[tokio::test]
    async fn owner_without_sso_evicts_squatter_through_email_verification() {
        for required in [true, false] {
            let mut a = auth_verified().await;
            a.require_verified_email = required;
            const EVIL: &str = "attacker-pw-123";
            a.register("victim@corp.id", EVIL, "Squatter").await.unwrap();
            let attacker = a.signin("victim@corp.id", EVIL).await;
            assert_eq!(attacker.is_ok(), !required);

            // pemilik mendaftar seperti biasa, membuka tautan di emailnya, menetapkan password sendiri
            let token = token_of(a.register("victim@corp.id", PW, "Victim").await.unwrap());
            a.verify_email(&token, PW).await.unwrap();

            assert!(a.signin("victim@corp.id", PW).await.is_ok());
            assert_eq!(code(a.signin("victim@corp.id", EVIL).await), 401, "password squatter harus mati");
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
            assert_eq!(code(a.signin(email, PW).await), 401, "{email}");
        }
    }

    #[tokio::test]
    async fn saturated_password_queue_does_not_reveal_accounts() {
        let a = auth().await;
        a.register("known@x.io", PW, "K").await.unwrap();
        let _busy = a.password_limit.acquire_many(4).await.unwrap();
        tokio::time::pause(); // batas tunggu antrian 10 detik terlewati seketika
        for email in ["known@x.io", "unknown@x.io"] {
            assert_eq!(code(a.signin(email, PW).await), 503, "{email}");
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
            assert_eq!(code(a.signin("a@x.io", PW).await), 401);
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
        let attacker = a.signin("victim@corp.id", "attacker-pw-123").await.unwrap();

        // korban lalu login lewat SSO: identitas tertaut ke akun yang sama
        a.sso_login(idp("victim@corp.id", true, "victim-sub"), None).await.unwrap();

        assert_eq!(code(a.signin("victim@corp.id", "attacker-pw-123").await), 401, "password penyerang harus mati");
        assert_eq!(code(a.refresh(&attacker.refresh_token).await), 401, "sesi penyerang harus dicabut");
    }

    #[tokio::test]
    async fn google_personal_account_with_company_email_is_rejected_by_hd() {
        let mut a = auth_sso(true, &["corp.id"]).await;
        a.oidc_policy.as_mut().unwrap().require_hosted_domain = true;
        // akun Google pribadi (mis. mantan karyawan) ber-email @corp.id: tidak punya `hd`
        assert_eq!(code(a.sso_login(idp("ex@corp.id", true, "s1"), None).await), 403);
        // hd domain lain
        let mut other = idp("ex@corp.id", true, "s2");
        other.hosted_domain = Some("evil.com".into());
        assert_eq!(code(a.sso_login(other, None).await), 403);
        // Workspace sah
        let mut ok = idp("emp@corp.id", true, "s3");
        ok.hosted_domain = Some("corp.id".into());
        assert!(a.sso_login(ok, None).await.is_ok());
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
                assert_eq!(a.sso_login(id, None).await.is_ok(), allowed, "{ctx}");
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

        let mut best = [StdDuration::MAX; 2];
        for _ in 0..60 {
            for (i, email) in ["done@x.io", "nobody@x.io"].into_iter().enumerate() {
                let start = std::time::Instant::now();
                a.request_password_reset(email).await.unwrap();
                best[i] = best[i].min(start.elapsed());
            }
        }
        println!("TIMING minta reset: {best:?}");
        assert!(best[1] * 2 > best[0], "{best:?}");
    }

    #[tokio::test]
    async fn password_can_be_set_again_after_sso_wiped_it() {
        const NEW: &str = "brand-new-passphrase-7";
        let a = auth_sso(false, &[]).await;
        a.users.insert("dev@corp.id", "Dev", &password::hash(PW).unwrap(), true).unwrap();
        let sso = a.sso_login(idp("dev@corp.id", true, "s1"), None).await.unwrap();
        assert_eq!(sso.outcome, SsoOutcome::Linked);
        assert_eq!(code(a.signin("dev@corp.id", PW).await), 401);

        let token = a.request_password_reset(" Dev@Corp.id ").await.unwrap().unwrap();
        assert_eq!(code(a.reset_password(&token, "short").await), 400);
        a.reset_password(&token, NEW).await.unwrap(); // token tidak hangus oleh password yang ditolak

        assert_eq!(code(a.refresh(&sso.login.without_mfa().unwrap().refresh_token).await), 401, "semua sesi lama dicabut");
        assert!(a.signin("dev@corp.id", NEW).await.is_ok());
        assert_eq!(a.sso_login(idp("dev@corp.id", true, "s1"), None).await.unwrap().outcome, SsoOutcome::Existing);
        assert!(a.signin("dev@corp.id", NEW).await.is_ok(), "SSO berikutnya tidak menghapus password lagi");
    }

    #[tokio::test]
    async fn reset_token_is_single_use_and_dies_with_the_password() {
        let a = auth().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        let t1 = a.request_password_reset("a@x.io").await.unwrap().unwrap();
        let t2 = a.request_password_reset("a@x.io").await.unwrap().unwrap();
        // dua token dipakai bersamaan: hanya satu yang boleh menang
        let (r1, r2) = tokio::join!(
            a.reset_password(&t1, "first-new-passphrase"),
            a.reset_password(&t2, "second-new-passphrase"),
        );
        assert!(r1.is_ok() ^ r2.is_ok());
        for t in [&t1, &t2] {
            assert_eq!(code(a.reset_password(t, "third-new-passphrase").await), 401);
        }
    }

    #[tokio::test]
    async fn reset_request_and_token_respect_account_state() {
        let a = auth_verified().await;
        assert!(a.request_password_reset("nobody@x.io").await.unwrap().is_none());

        // akun buatan squatter: pemilik email me-reset, squatter tersingkir, email terverifikasi
        a.register("v@x.io", "attacker-pw-123", "Squatter").await.unwrap();
        let t = a.request_password_reset("v@x.io").await.unwrap().unwrap();
        a.reset_password(&t, PW).await.unwrap();
        assert!(a.signin("v@x.io", PW).await.is_ok());
        assert_eq!(code(a.signin("v@x.io", "attacker-pw-123").await), 401);

        let t = a.request_password_reset("v@x.io").await.unwrap().unwrap();
        a.users.users.lock().unwrap()[0].email = "changed@x.io".into();
        assert_eq!(code(a.reset_password(&t, PW).await), 401, "email berubah");
        let t = a.request_password_reset("changed@x.io").await.unwrap().unwrap();
        a.users.users.lock().unwrap()[0].is_active = false;
        assert_eq!(code(a.reset_password(&t, PW).await), 401, "nonaktif");
        assert!(a.request_password_reset("changed@x.io").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn reset_token_is_not_interchangeable_with_other_tokens() {
        let a = auth().await;
        let verification = token_of(a.register("a@x.io", PW, "A").await.unwrap());
        let access = a.signin("a@x.io", PW).await.unwrap().access_token;
        let reset = a.request_password_reset("a@x.io").await.unwrap().unwrap();
        for t in [&verification, &access] {
            assert_eq!(code(a.reset_password(t, PW).await), 401);
        }
        assert_eq!(code(a.verify_email(&reset, PW).await), 401);
        assert_eq!(code(a.verify_token(&reset)), 401);
    }

    #[tokio::test]
    async fn email_tokens_work_for_accounts_stored_with_uppercase() {
        let a = auth().await;
        // Iris mencari tanpa membedakan huruf besar dan bisa mengembalikan email lama apa adanya
        a.users.insert("old@x.io", "Old", "h", false).unwrap();
        a.users.users.lock().unwrap()[0].email = "Old@X.io".into();
        let t = a.request_password_reset("old@x.io").await.unwrap().unwrap();
        a.reset_password(&t, PW).await.unwrap();
        a.users.users.lock().unwrap()[0].email_verified = false;
        let t = a.request_email_verification("old@x.io").await.unwrap().unwrap();
        a.verify_email(&t, PW).await.unwrap();
    }

    const NEW_PW: &str = "brand-new-passphrase-7";

    async fn auth_default_limits() -> ArgusAuth<Users, Tokens> {
        let mut a = auth().await;
        a.rate_limits = RateLimits::in_memory();
        a
    }

    #[tokio::test]
    async fn login_is_throttled_per_account_and_reset_unlocks() {
        let a = auth_default_limits().await;
        a.users.insert("known@x.io", "K", &password::hash(PW).unwrap(), true).unwrap();
        for email in ["known@x.io", "unknown@x.io"] {
            // paralel: hitungan diambil sebelum password dicek, jadi tidak ada yang menyelinap
            let tries = (0..14).map(|_| a.signin(email, "wrong-password"));
            let codes: Vec<i32> = join_all(tries).await.into_iter().map(code).collect();
            assert_eq!(codes.iter().filter(|c| **c == 401).count(), 10, "{email}");
            assert_eq!(codes.iter().filter(|c| **c == 429).count(), 4, "{email}");
        }
        assert_eq!(code(a.signin("KNOWN@x.io", PW).await), 429, "huruf besar bukan jalan pintas");
        let t = a.request_password_reset("known@x.io").await.unwrap().unwrap();
        a.reset_password(&t, NEW_PW).await.unwrap();
        assert!(a.signin("known@x.io", NEW_PW).await.is_ok());
    }

    async fn join_all<F: Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
        let mut pending: Vec<_> = futures.map(|f| Box::pin(f)).collect();
        let mut out: Vec<Option<F::Output>> = pending.iter().map(|_| None).collect();
        std::future::poll_fn(|cx| {
            for (f, o) in pending.iter_mut().zip(out.iter_mut()) {
                if o.is_none()
                    && let std::task::Poll::Ready(v) = f.as_mut().poll(cx)
                {
                    *o = Some(v);
                }
            }
            if out.iter().all(Option::is_some) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        })
        .await;
        out.into_iter().map(Option::unwrap).collect()
    }

    /// Lewatkan jeda yang sedang berjalan, tanpa menghapus riwayatnya.
    async fn skip_delay(a: &ArgusAuth<Users, Tokens>, scope: &str, subject: &str) {
        for s in [scope, "login-seen"] {
            a.rate_limits.limiter.clear(&a.rate_limits.key(&format!("{s}-wait"), subject)).await.unwrap();
        }
    }

    #[tokio::test]
    async fn owner_login_reopens_the_account_without_telling_the_guesser() {
        let a = auth_default_limits().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        for round in 0..3 {
            for i in 0..9 {
                let want = if round * 9 + i < 10 { 401 } else { 429 };
                assert_eq!(code(a.signin("a@x.io", "wrong-password").await), want, "{round} {i}");
            }
            a.signin("a@x.io", PW).await.unwrap();
        }
    }

    #[tokio::test]
    async fn guessing_is_slowed_by_growing_delays_and_never_locked_for_good() {
        #[derive(Default)]
        struct Waits(crate::auth::MemoryRateLimiter, Mutex<Vec<u64>>);
        #[async_trait::async_trait]
        impl crate::auth::RateLimiter for Waits {
            async fn hit(&self, key: &str, window: StdDuration) -> Result<u32, ArgusErr> {
                if key.starts_with("login-wait:") {
                    self.1.lock().unwrap().push(window.as_secs() / 60);
                }
                self.0.hit(key, window).await
            }
            async fn count(&self, key: &str) -> Result<u32, ArgusErr> {
                self.0.count(key).await
            }
            async fn clear(&self, key: &str) -> Result<(), ArgusErr> {
                self.0.clear(key).await
            }
        }
        let waits = Arc::new(Waits::default());
        let mut a = auth().await;
        a.rate_limits = RateLimits::new(waits.clone());
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        for round in 0..5 {
            // paralel, juga di putaran berikutnya: tetap 10 percobaan per putaran
            let codes: Vec<i32> = join_all((0..14).map(|_| a.signin("a@x.io", "wrong-password"))).await.into_iter().map(code).collect();
            assert_eq!(codes.iter().filter(|c| **c == 401).count(), 10, "putaran {round}");
            assert_eq!(code(a.signin("a@x.io", PW).await), 429, "putaran {round}");
            skip_delay(&a, "login", "a@x.io").await;
        }
        assert_eq!(*waits.1.lock().unwrap(), [15, 60, 240, 240, 240]);
        assert!(a.signin("a@x.io", PW).await.is_ok(), "begitu jedanya lewat, password benar diterima");
    }

    #[tokio::test]
    async fn a_known_device_is_not_affected_by_outside_guessing() {
        let a = auth_default_limits().await;
        for mail in ["a@x.io", "b@x.io"] {
            a.users.insert(mail, "A", &password::hash(PW).unwrap(), true).unwrap();
        }
        let device = a.signin("a@x.io", PW).await.unwrap().device_token.unwrap();
        let other = a.signin("b@x.io", PW).await.unwrap().device_token.unwrap();
        let attack = async || {
            for _ in 0..12 {
                let _ = a.login("a@x.io", "wrong-password", None).await;
            }
        };
        attack().await;
        let forged = a.jwt.sign(1, "a@x.io", "sid").unwrap();
        let reset = a.request_password_reset("a@x.io").await.unwrap().unwrap();
        for bad in [None, Some(""), Some(other.as_str()), Some(forged.as_str()), Some(reset.as_str())] {
            assert_eq!(code(a.login("a@x.io", PW, bad).await), 429, "{bad:?}");
        }
        for _ in 0..3 {
            let LoginOutcome::Success(t) = a.login("a@x.io", PW, Some(&device)).await.unwrap() else { panic!() };
            assert!(t.device_token.is_some(), "diperpanjang di setiap login");
            assert!(a.refresh(&t.refresh_token).await.unwrap().device_token.is_none());
            // login pemilik dari perangkatnya tidak membuka jalan bagi penebak
            assert_eq!(code(a.login("a@x.io", PW, None).await), 429);
        }

        // perangkatnya sendiri juga dibatasi, dan tidak menahan yang lain
        for i in 0..12 {
            assert_eq!(code(a.login("b@x.io", "wrong-password", Some(&other)).await), if i < 10 { 401 } else { 429 }, "{i}");
        }
        assert_eq!(code(a.login("b@x.io", PW, Some(&other)).await), 429);
        assert!(a.login("b@x.io", PW, None).await.is_ok());
    }

    #[tokio::test]
    async fn reset_gives_a_device_that_outside_guessing_cannot_hold() {
        let a = auth_default_limits().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        let t = a.request_password_reset("a@x.io").await.unwrap().unwrap();
        let device = a.reset_password(&t, NEW_PW).await.unwrap().device_token;
        for _ in 0..12 {
            let _ = a.login("a@x.io", "wrong-password", None).await;
        }
        assert_eq!(code(a.login("a@x.io", NEW_PW, None).await), 429);
        assert!(a.login("a@x.io", NEW_PW, Some(&device)).await.is_ok());
    }

    #[tokio::test]
    async fn public_logins_never_use_the_reserved_lane() {
        let a = auth().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        let t = a.signin("a@x.io", PW).await.unwrap();
        let device = t.device_token.unwrap();
        // banjir login: semua jatah perangkat tak dikenal terpakai
        let _busy = a.public_limit.clone().acquire_many_owned(3).await.unwrap();
        assert_eq!((a.public_limit.available_permits(), a.password_limit.available_permits()), (0, 4));
        let wait = StdDuration::from_millis(50);
        for (mail, pw) in [("a@x.io", PW), ("a@x.io", "wrong-password"), ("nobody@x.io", PW)] {
            assert!(tokio::time::timeout(wait, a.login(mail, pw, None)).await.is_err(), "{mail} {pw}");
        }
        assert!(tokio::time::timeout(wait, a.register("b@x.io", PW, "B")).await.is_err());
        assert_eq!(a.password_limit.available_permits(), 4, "yang mengantre tidak memegang izin bersama");
        assert!(a.login("a@x.io", PW, Some(&device)).await.is_ok());
        assert!(a.confirm_action(&t.access_token, PW, None).await.is_ok());
        let r = a.request_password_reset("a@x.io").await.unwrap().unwrap();
        assert!(a.reset_password(&r, NEW_PW).await.is_ok());
    }

    #[tokio::test]
    async fn one_account_cannot_fill_the_reserved_lane() {
        let a = auth().await;
        for mail in ["evil@x.io", "a@x.io"] {
            a.users.insert(mail, "A", &password::hash(PW).unwrap(), true).unwrap();
        }
        let evil = a.signin("evil@x.io", PW).await.unwrap();
        let owner = a.signin("a@x.io", PW).await.unwrap();
        // satu operasi milik penyerang sedang berjalan; sisanya mengantre tanpa memegang izin bersama
        let _running = a.user_permit(1).acquire_owned().await.unwrap();
        let wait = StdDuration::from_millis(50);
        let reset = a.request_password_reset("evil@x.io").await.unwrap().unwrap();
        assert!(tokio::time::timeout(wait, a.confirm_action(&evil.access_token, PW, None)).await.is_err());
        assert!(tokio::time::timeout(wait, a.login("evil@x.io", PW, evil.device_token.as_deref())).await.is_err());
        assert!(tokio::time::timeout(wait, a.reset_password(&reset, NEW_PW)).await.is_err());
        assert_eq!(a.password_limit.available_permits(), 4);
        assert!(a.confirm_action(&owner.access_token, PW, None).await.is_ok());
    }

    #[tokio::test]
    async fn aborted_requests_still_hold_the_users_permit() {
        let a = Arc::new(auth().await);
        let lane = a.lane(Some(1));
        let _all = a.password_limit.clone().acquire_many_owned(3).await.unwrap();
        // `hash_async` yang dibatalkan memegang izin user sampai pekerjaannya selesai
        let slow = argon2::Params::new(64 * 1024, 8, 1, None).unwrap();
        let job = tokio::spawn({
            let lane = lane.clone();
            async move { password::rehash_async(&lane, PW.into(), slow).await }
        });
        let started = async {
            while a.user_permit(1).available_permits() > 0 || a.password_limit.available_permits() > 0 {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(StdDuration::from_secs(5), started).await.expect("izin user tidak dipegang");
        job.abort();
        let _ = job.await;
        assert_eq!(a.user_permit(1).available_permits(), 0);
    }

    #[tokio::test]
    async fn idle_user_permits_are_forgotten() {
        let a = auth().await;
        for id in 0..5_000 {
            a.user_permit(id);
        }
        assert!(a.user_ops.lock().unwrap().len() <= 1_024);
        let held = a.user_permit(1);
        for id in 10_000..15_000 {
            a.user_permit(id);
        }
        assert!(Arc::ptr_eq(&held, &a.user_permit(1)), "yang sedang dipakai tidak boleh dibuat ulang");
    }

    #[tokio::test]
    async fn successful_confirmations_are_counted() {
        let mut a = auth_default_limits().await;
        a.rate_limits.password_ops.max = 12;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        a.users.insert("b@x.io", "B", &password::hash(PW).unwrap(), true).unwrap();
        let t = a.signin("a@x.io", PW).await.unwrap();
        let other = a.signin("b@x.io", PW).await.unwrap();
        for i in 0..14 {
            let got = a.confirm_action(&t.access_token, PW, None).await.map_or_else(|e| e.error_code(), |_| 200);
            assert_eq!(got, if i < 12 { 200 } else { 429 }, "{i}");
        }
        assert!(a.confirm_action(&other.access_token, PW, None).await.is_ok());

        // Perangkat yang terlalu sering login turun ke jalur umum: tidak ditolak, tetapi tidak lagi
        // memakai kapasitas cadangan.
        for _ in 0..12 {
            a.login("a@x.io", PW, t.device_token.as_deref()).await.unwrap().without_mfa().unwrap();
        }
        let _busy = a.public_limit.clone().acquire_many_owned(3).await.unwrap();
        let wait = StdDuration::from_secs(2);
        let login = a.login("a@x.io", PW, t.device_token.as_deref());
        assert!(!matches!(tokio::time::timeout(wait, login).await, Ok(Ok(_))));
        let login = a.login("b@x.io", PW, other.device_token.as_deref());
        assert!(tokio::time::timeout(wait, login).await.unwrap().is_ok(), "perangkat lain tetap memakai cadangan");
    }

    #[tokio::test]
    async fn one_email_link_cannot_be_used_to_burn_cpu() {
        let mut a = auth().await;
        a.rate_limits.confirm.max = 0; // seolah-olah jatahnya habis
        a.users.insert("new@x.io", "N", "h", false).unwrap();
        a.users.insert("sso@x.io", "S", "", true).unwrap();
        let verify = a.request_email_verification("new@x.io").await.unwrap().unwrap();
        assert_eq!(code(a.verify_email(&verify, PW).await), 429);
        let reset = a.request_password_reset("sso@x.io").await.unwrap().unwrap();
        assert_eq!(code(a.reset_password(&reset, PW).await), 429, "juga untuk akun tanpa password");
    }

    #[tokio::test]
    async fn withdrawals_are_held_after_an_email_only_takeover() {
        let mut a = auth_sso(false, &[]).await;
        a.oidc_policy.as_mut().unwrap().allowed_domains = vec!["corp.id".into()];
        a.oidc_policy.as_mut().unwrap().require_hosted_domain = false;
        for mail in ["reset@corp.id", "link@corp.id", "move@corp.id", "calm@corp.id"] {
            a.users.insert(mail, "A", &password::hash(PW).unwrap(), true).unwrap();
        }
        for id in 1..=4 {
            assert!(!a.security_hold(id).await.unwrap());
        }
        let r = a.request_password_reset("reset@corp.id").await.unwrap().unwrap();
        a.reset_password(&r, NEW_PW).await.unwrap();
        a.sso_login(idp("link@corp.id", true, "l1"), None).await.unwrap();
        a.sso_login(idp("link@corp.id", true, "l1"), None).await.unwrap();
        let t = a.signin("move@corp.id", PW).await.unwrap().access_token;
        let proof = a.email_proof(&t).await;
        let token = a.request_email_change(&t, PW, "moved@corp.id", Some(&proof)).await.unwrap().unwrap();
        a.confirm_email_change(&t, &token).await.unwrap();
        // ganti password memakai password lama, jadi tidak menahan
        let t = a.signin("calm@corp.id", PW).await.unwrap().access_token;
        a.change_password(&t, PW, NEW_PW, None).await.unwrap();
        for (id, held) in [(1, true), (2, true), (3, true), (4, false)] {
            assert_eq!(a.security_hold(id).await.unwrap(), held, "{id}");
        }
    }

    #[tokio::test]
    async fn a_new_hold_starts_from_zero_without_a_gap() {
        let mut a = auth().await;
        a.rate_limits.security_hold = StdDuration::from_millis(300);
        a.start_hold(1).await.unwrap();
        tokio::time::sleep(StdDuration::from_millis(200)).await;
        a.start_hold(1).await.unwrap();
        tokio::time::sleep(StdDuration::from_millis(200)).await;
        assert!(a.security_hold(1).await.unwrap(), "diperpanjang");
        tokio::time::sleep(StdDuration::from_millis(150)).await;
        assert!(!a.security_hold(1).await.unwrap(), "berakhir sendiri");

        use crate::auth::RateLimiter;
        /// Setelah setiap penulisan, pembaca lain harus tetap melihat penandanya.
        struct Watch(crate::auth::MemoryRateLimiter, Mutex<Vec<bool>>);
        impl Watch {
            async fn look(&self) {
                let l = RateLimits::in_memory();
                let held = self.0.count(&l.key(HOLD[0], "1")).await.unwrap() + self.0.count(&l.key(HOLD[1], "1")).await.unwrap() > 0;
                self.1.lock().unwrap().push(held);
            }
        }
        #[async_trait::async_trait]
        impl crate::auth::RateLimiter for Watch {
            async fn hit(&self, key: &str, window: StdDuration) -> Result<u32, ArgusErr> {
                let n = self.0.hit(key, window).await;
                self.look().await;
                n
            }
            async fn count(&self, key: &str) -> Result<u32, ArgusErr> {
                self.0.count(key).await
            }
            async fn clear(&self, key: &str) -> Result<(), ArgusErr> {
                self.0.clear(key).await?;
                self.look().await;
                Ok(())
            }
        }
        let w = Arc::new(Watch(Default::default(), Mutex::default()));
        a.rate_limits = RateLimits::new(w.clone());
        a.start_hold(1).await.unwrap();
        w.1.lock().unwrap().clear();
        a.start_hold(1).await.unwrap();
        assert_eq!(*w.1.lock().unwrap(), [true; 4]);
    }

    #[tokio::test]
    async fn the_global_cap_spares_known_devices() {
        let mut a = auth().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        let t = a.signin("a@x.io", PW).await.unwrap();
        let device = t.device_token.unwrap();
        *a.public_ops.lock().unwrap() = (std::time::Instant::now(), 0);
        a.max_public_ops = 3;
        for i in 0..3 {
            assert_eq!(code(a.login(&format!("r{i}@x.io"), "wrong-password", None).await), 401);
        }
        assert_eq!(code(a.login("a@x.io", PW, None).await), 503);
        assert_eq!(code(a.register("b@x.io", PW, "B").await), 503);
        assert!(a.login("a@x.io", PW, Some(&device)).await.is_ok());
        assert!(a.confirm_action(&t.access_token, PW, None).await.is_ok());
        // menit berikutnya
        a.public_ops.lock().unwrap().0 -= StdDuration::from_secs(60);
        assert!(a.login("a@x.io", PW, None).await.is_ok());
    }

    #[tokio::test]
    async fn ipv6_blocks_share_a_wider_limit() {
        let a = auth_default_limits().await;
        // 64 blok /64 dalam satu /56, masing-masing jauh di bawah batasnya sendiri
        let mut ok = 0;
        for i in 0..400 {
            ok += a.throttle_client(&format!("2001:db8:1:{:x}::1", i % 64)).await.is_ok() as u32;
        }
        assert_eq!(ok, 300);
        assert!(a.throttle_client("2001:db8:1:100::1").await.is_ok(), "/56 sebelahnya");
        assert!(a.throttle_client("192.0.2.1").await.is_ok());
        a.unban_client("2001:db8:1:1::1").await.unwrap();
        assert!(a.throttle_client("2001:db8:1:2::1").await.is_ok());

        // satu identitas per /56 di seluruh /48
        let a = auth_default_limits().await;
        let mut ok = 0;
        for i in 0..1_200u32 {
            ok += a.throttle_client(&format!("2001:db8:2:{:x}::1", ((i % 256) << 8) | (i / 256))).await.is_ok() as u32;
        }
        assert_eq!(ok, 1_000);
        assert!(a.throttle_client("2001:db8:3::1").await.is_ok(), "/48 sebelahnya");

        // satu /64 yang membanjir tidak menghabiskan jatah tetangganya
        let a = auth_default_limits().await;
        for _ in 0..290 {
            let _ = a.throttle_client("2001:db8:4:1::1").await;
        }
        for i in 2..102 {
            assert!(a.throttle_client(&format!("2001:db8:4:{i:x}::1")).await.is_ok(), "{i}");
        }
    }

    #[tokio::test]
    async fn a_leaked_jwt_key_cannot_mint_email_tokens() {
        let a = auth().await;
        a.users.insert("sso@x.io", "A", "", true).unwrap();
        // penyerang punya private key JWT dan semua yang bisa dibaca, tetapi bukan `internal_key`
        let mut c = config(&keys().a_priv, &keys().a_pub, "app-a", 900);
        c.jwt.internal_key = "ERERERERERERERERERERERERERERERERERERERERERE=".into();
        let thief = JwtManager::new(c.jwt).unwrap();
        let sign = |m: &JwtManager, p| m.sign_email_token(p, 1, "sso@x.io", Some(sha256_hex("")), None, true, StdDuration::from_secs(600)).unwrap();
        assert_eq!(code(a.reset_password(&sign(&thief, EmailTokenPurpose::PasswordReset), PW).await), 401);
        assert!(a.known_device(&a.users.find_by_id(1).await.unwrap().unwrap(), Some(&sign(&thief, EmailTokenPurpose::Device))).is_none());
        // dan sebaliknya: token internal bukan access token
        for p in [EmailTokenPurpose::Device, EmailTokenPurpose::SsoReauth, EmailTokenPurpose::PasswordReset] {
            assert_eq!(code(a.verify_token(&sign(&a.jwt, p))), 401);
        }
        // key dari PEM publik tidak bisa dipakai sebagai rahasia HS256
        #[derive(serde::Serialize)]
        struct C { sub: i64, email: String, pwf: String, iss: String, aud: String, jti: String, exp: i64, iat: i64 }
        let claims = C { sub: 1, email: "sso@x.io".into(), pwf: sha256_hex(""), iss: "argus-test".into(), aud: "app-a#password-reset".into(), jti: "x".into(), exp: Timestamp::now().as_second() + 600, iat: Timestamp::now().as_second() };
        let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        h.typ = Some("argus-email+jwt".into());
        let forged = jsonwebtoken::encode(&h, &claims, &jsonwebtoken::EncodingKey::from_secret(keys().a_pub.as_bytes()).unwrap()).unwrap();
        assert_eq!(code(a.reset_password(&forged, PW).await), 401);
        assert!(a.reset_password(&sign(&a.jwt, EmailTokenPurpose::PasswordReset), PW).await.is_ok(), "kontrol");
    }

    #[tokio::test]
    async fn a_weak_internal_key_is_rejected_at_new() {
        for bad in ["", "pendek", "AAAA", "bukan base64!!"] {
            let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
            c.jwt.internal_key = bad.into();
            assert!(ArgusAuth::new(c, Users::default(), Tokens::default()).await.is_err(), "{bad:?}");
        }
        let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
        c.sso_only = true;
        assert!(ArgusAuth::new(c, Users::default(), Tokens::default()).await.is_err(), "sso_only tanpa oidc");
    }

    async fn sso_user(a: &ArgusAuth<Users, Tokens>) -> TokenPair {
        a.users.create_with_identity("s@corp.id", "S", "https://idp.test", "s1").await.unwrap();
        a.sso_login(idp("s@corp.id", true, "s1"), None).await.unwrap().login.without_mfa().unwrap()
    }

    /// `ago` = berapa detik lalu user login di IdP. `None` = IdP tidak melaporkannya.
    async fn sso_proof(a: &ArgusAuth<Users, Tokens>, access: &str, sub: &str, ago: Option<i64>) -> Result<Reauth, ArgusErr> {
        let now = Timestamp::now().as_second();
        let mut id = idp("s@corp.id", true, sub);
        id.auth_context.auth_time = ago.map(|s| Timestamp::from_second(now - s).unwrap());
        a.sso_reauth(access, id, now).await.map(Reauth::Sso)
    }

    #[tokio::test]
    async fn sso_users_confirm_actions_at_their_idp() {
        let mut a = auth_sso(false, &[]).await;
        a.sso_only = true;
        let t = sso_user(&a).await;
        let at = &t.access_token;
        let proof = sso_proof(&a, at, "s1", Some(0)).await.unwrap();
        // terikat ke sesi yang memintanya
        let other = a.sso_login(idp("s@corp.id", true, "s1"), None).await.unwrap().login.without_mfa().unwrap();
        assert_eq!(code(a.confirm_action(&other.access_token, &proof, None).await), 401);
        assert!(a.confirm_action(at, &proof, None).await.is_ok());
        assert_eq!(code(a.confirm_action(at, &proof, None).await), 401, "sekali pakai");
        // akun IdP lain
        a.users.create_with_identity("z@corp.id", "Z", "https://idp.test", "z1").await.unwrap();
        for sub in ["z1", "tidak-dikenal"] {
            assert_eq!(code(sso_proof(&a, at, sub, Some(0)).await), 401);
        }
        // sesi IdP lama tidak membuktikan siapa yang memegang perangkatnya sekarang
        for ago in [None, Some(3600)] {
            let weak = sso_proof(&a, at, "s1", ago).await.unwrap();
            assert_eq!(code(a.confirm_action(at, &weak, None).await), 403, "{ago:?}");
        }
        // token lain dan password bukan pengganti
        for bad in [Reauth::Sso(at.clone()), Reauth::Sso(t.device_token.clone().unwrap())] {
            assert_eq!(code(a.confirm_action(at, bad, None).await), 401);
        }
        assert_eq!(code(a.confirm_action(at, PW, None).await), 403);
    }

    #[tokio::test]
    async fn password_accounts_cannot_confirm_with_sso_alone() {
        let a = auth_sso(false, &[]).await;
        let t = sso_user(&a).await;
        let proof = sso_proof(&a, &t.access_token, "s1", Some(0)).await.unwrap();
        assert!(a.confirm_action(&t.access_token, &proof, None).await.is_ok(), "akun tanpa password");
        a.users.users.lock().unwrap()[0].password_hash = password::hash(PW).unwrap();
        let proof = sso_proof(&a, &t.access_token, "s1", Some(0)).await.unwrap();
        assert_eq!(code(a.confirm_action(&t.access_token, &proof, None).await), 403);
        assert!(a.confirm_action(&t.access_token, PW, None).await.is_ok());
    }

    #[tokio::test]
    async fn sso_only_closes_every_password_path() {
        let mut a = auth_sso(false, &[]).await;
        a.users.insert("old@corp.id", "O", &password::hash(PW).unwrap(), true).unwrap();
        a.users.insert("new@corp.id", "N", &password::hash(PW).unwrap(), false).unwrap();
        let t = a.signin("old@corp.id", PW).await.unwrap();
        let at = &t.access_token;
        let reset = a.request_password_reset("old@corp.id").await.unwrap().unwrap();
        let verify = a.request_email_verification("new@corp.id").await.unwrap().unwrap();
        a.sso_only = true;
        let codes = [
            code(a.register("x@corp.id", PW, "X").await),
            code(a.login("old@corp.id", PW, t.device_token.as_deref()).await),
            code(a.request_email_verification("new@corp.id").await),
            code(a.verify_email(&verify, PW).await),
            code(a.request_password_reset("old@corp.id").await),
            code(a.reset_password(&reset, NEW_PW).await),
            code(a.change_password(at, PW, NEW_PW, None).await),
            code(a.request_email_change(at, PW, "y@corp.id", None).await),
            code(a.confirm_email_change(at, "x").await),
            code(a.confirm_action(at, PW, None).await),
        ];
        assert_eq!(codes, [403; 10]);
    }

    #[tokio::test]
    async fn an_address_held_by_an_unverified_account_can_be_taken_over() {
        let a = auth().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        let change = async |to: &str| {
            let t = a.signin(&a.users.find_by_id(1).await.unwrap().unwrap().email, PW).await.unwrap().access_token;
            let proof = a.email_proof(&t).await;
            let token = a.request_email_change(&t, PW, to, Some(&proof)).await.unwrap();
            (t, token)
        };
        let squatter = a.users.insert("new@x.io", "X", &password::hash("attackers-password-1").unwrap(), false).unwrap();
        let theirs = a.signin("new@x.io", "attackers-password-1").await.unwrap();
        let (t, token) = change("new@x.io").await;
        let done = a.confirm_email_change(&t, &token.expect("akun belum terverifikasi tidak memblokir")).await.unwrap();
        assert_eq!(done.released_user_id, Some(squatter.id));
        assert!(a.users.find_by_id(squatter.id).await.unwrap().is_none());
        assert_eq!(code(a.verify_token_strict(&theirs.access_token).await), 401);
        assert_eq!(a.users.find_by_email("new@x.io").await.unwrap().unwrap().id, 1);

        // terverifikasi atau nonaktif tetap memblokir, juga bila berubah sesudah token diterbitkan
        a.users.insert("taken@x.io", "T", "h", true).unwrap();
        let off = a.users.insert("off@x.io", "T", "h", false).unwrap().id;
        a.users.offboard(off).await.unwrap();
        for held in ["taken@x.io", "off@x.io"] {
            assert!(change(held).await.1.is_none(), "{held}");
        }
        let late = a.users.insert("late@x.io", "L", "h", false).unwrap().id;
        let (t, token) = change("late@x.io").await;
        a.users.users.lock().unwrap().iter_mut().filter(|u| u.id == late).for_each(|u| u.email_verified = true);
        assert_eq!(code(a.confirm_email_change(&t, &token.unwrap()).await), 401);
        assert!(a.users.find_by_id(late).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn random_emails_leave_no_long_lived_counters() {
        #[derive(Default)]
        struct Recorder(crate::auth::MemoryRateLimiter, Mutex<Vec<StdDuration>>);
        #[async_trait::async_trait]
        impl crate::auth::RateLimiter for Recorder {
            async fn hit(&self, key: &str, window: StdDuration) -> Result<u32, ArgusErr> {
                self.1.lock().unwrap().push(window);
                self.0.hit(key, window).await
            }
            async fn count(&self, key: &str) -> Result<u32, ArgusErr> {
                self.0.count(key).await
            }
            async fn clear(&self, key: &str) -> Result<(), ArgusErr> {
                self.0.clear(key).await
            }
        }
        let recorder = Arc::new(Recorder::default());
        let mut a = auth().await;
        a.rate_limits = RateLimits::new(recorder.clone());
        for i in 0..20 {
            assert_eq!(code(a.signin(&format!("r{i}@x.io"), "wrong-password").await), 401);
        }
        let longest = recorder.1.lock().unwrap().iter().max().copied().unwrap();
        assert_eq!(longest, StdDuration::from_secs(86400));
    }

    #[tokio::test]
    async fn emails_to_one_address_are_capped_for_signup_and_verification() {
        let mut a = auth_default_limits().await;
        assert!(matches!(a.register("v@x.io", PW, "V").await.unwrap(), Registration::Created { .. }));
        assert!(matches!(a.register("v@x.io", PW, "V").await.unwrap(), Registration::AwaitingVerification { .. }));
        assert!(matches!(a.register("v@x.io", PW, "V").await.unwrap(), Registration::EmailThrottled { .. }));
        assert!(a.request_email_verification("V@x.io").await.unwrap().is_none());

        // alias: tanpa jeda menit pun, batas harian 5 berlaku untuk semuanya bersama-sama
        a.rate_limits.email.max = u32::MAX;
        let mut sent = 0;
        for i in 0..10 {
            sent += !matches!(a.register(&format!("v+{i}@x.io"), PW, "V").await.unwrap(), Registration::EmailThrottled { .. }) as u32;
        }
        assert_eq!(sent, 5);

        // pemberitahuan "sudah terdaftar" punya jatah sendiri
        a.users.insert("done@x.io", "D", "h", true).unwrap();
        let mut sent = 0;
        for _ in 0..7 {
            sent += matches!(a.register("done@x.io", PW, "V").await.unwrap(), Registration::AlreadyRegistered { .. }) as u32;
        }
        assert_eq!(sent, 5);
    }

    #[tokio::test]
    async fn outsiders_cannot_block_verification() {
        for registered in [false, true] {
            let mut a = auth_default_limits().await;
            a.rate_limits.email.max = u32::MAX;
            if registered {
                a.users.insert("victim@x.io", "V", "h", false).unwrap();
            }
            // alias, terdaftar maupun tidak, dan ganti email dari akun penyerang
            for i in 0..20 {
                assert!(a.request_email_verification(&format!("victim+{i}@x.io")).await.unwrap().is_none());
                assert!(a.request_password_reset(&format!("victim+{i}@x.io")).await.unwrap().is_none());
            }
            for i in 0..7 {
                a.register(&format!("victim+{i}@x.io"), PW, "X").await.unwrap();
                a.request_password_reset(&format!("victim+{i}@x.io")).await.unwrap();
            }
            token_of(a.register("victim@x.io", PW, "V").await.unwrap());
            assert!(a.request_password_reset("victim@x.io").await.unwrap().is_some());
        }
        // korban yang alamatnya sendiri bertanda: permintaan tanpa email tidak memakai jatahnya
        let a = auth_default_limits().await;
        for i in 0..20 {
            assert!(a.request_email_verification(&format!("victim+{i}@x.io")).await.unwrap().is_none());
            assert!(a.request_password_reset(&format!("victim+{i}@x.io")).await.unwrap().is_none());
        }
        token_of(a.register("victim+app@x.io", PW, "V").await.unwrap());
        assert!(a.request_password_reset("victim+app@x.io").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn throttled_victims_can_use_the_link_an_attacker_triggered() {
        let a = auth_default_limits().await;
        a.register("victim@x.io", "attackers-password-1", "X").await.unwrap();
        let link = a.request_email_verification("victim@x.io").await.unwrap().unwrap();
        assert!(matches!(a.register("victim@x.io", PW, "V").await.unwrap(), Registration::EmailThrottled { .. }));
        a.verify_email(&link, PW).await.unwrap();
        assert!(a.signin("victim@x.io", PW).await.is_ok());
    }

    #[tokio::test]
    async fn verification_budget_reopens_when_its_links_expire() {
        #[derive(Default)]
        struct Windows(crate::auth::MemoryRateLimiter, Mutex<Vec<(String, StdDuration)>>);
        #[async_trait::async_trait]
        impl crate::auth::RateLimiter for Windows {
            async fn hit(&self, key: &str, window: StdDuration) -> Result<u32, ArgusErr> {
                self.1.lock().unwrap().push((key.into(), window));
                self.0.hit(key, window).await
            }
            async fn count(&self, key: &str) -> Result<u32, ArgusErr> {
                self.0.count(key).await
            }
            async fn clear(&self, key: &str) -> Result<(), ArgusErr> {
                self.0.clear(key).await
            }
        }
        let seen = Arc::new(Windows::default());
        let mut a = auth().await;
        a.rate_limits = RateLimits::new(seen.clone());
        a.email_verification_ttl = StdDuration::from_secs(1234);
        a.register("v@x.io", PW, "V").await.unwrap();
        // jendela yang lebih panjang dari masa berlaku token membuka kembali celahnya
        assert_eq!(*seen.1.lock().unwrap(), [(limit_key("email-verification", "v@x.io"), a.email_verification_ttl)]);
    }

    #[tokio::test]
    async fn throttling_does_not_reveal_that_the_owner_signed_in_or_reset() {
        let a = auth_default_limits().await;
        a.users.insert("known@x.io", "K", &password::hash(PW).unwrap(), true).unwrap();
        let guess = async |mail: &str, n: usize| {
            let mut got = Vec::new();
            for _ in 0..n {
                got.push(code(a.signin(mail, "wrong-password").await));
            }
            got
        };
        assert_eq!(guess("known@x.io", 9).await, guess("none@x.io", 9).await);
        a.signin("known@x.io", PW).await.unwrap();
        a.signin("known@x.io", PW).await.unwrap();
        assert_eq!(guess("none@x.io", 3).await, [401, 429, 429]);
        assert_eq!(guess("known@x.io", 3).await, [401, 429, 429], "pemilik baru saja masuk");
        assert!(a.signin("known@x.io", PW).await.is_ok(), "pemilik tidak ikut terkunci");

        assert_eq!(guess("known@x.io", 12).await, [429; 12]);
        assert_eq!(code(a.signin("known@x.io", PW).await), 429, "terkunci");
        let t = a.request_password_reset("known@x.io").await.unwrap().unwrap();
        a.reset_password(&t, NEW_PW).await.unwrap();
        assert_eq!(guess("known@x.io", 2).await, [429; 2], "pemilik baru saja reset");
        assert!(a.signin("known@x.io", NEW_PW).await.is_ok());
    }

    #[tokio::test]
    async fn reset_link_in_the_old_inbox_loses_against_an_email_change() {
        let a = auth().await;
        let hash = password::hash(PW).unwrap();
        a.users.insert("old@x.io", "A", &hash, true).unwrap();
        let t = a.request_password_reset("old@x.io").await.unwrap().unwrap();
        // ganti email "commit" selama reset menghitung Argon2
        *a.users.before_reset.lock().unwrap() = Some(|u| u.email = "new@x.io".into());
        assert_eq!(code(a.reset_password(&t, NEW_PW).await), 401);
        assert_eq!(a.users.users.lock().unwrap()[0].password_hash, hash);
    }

    #[tokio::test]
    async fn strict_verification_sees_every_kind_of_revocation_immediately() {
        let a = auth().await;
        let id = a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap().id;
        let first = a.signin("a@x.io", PW).await.unwrap();
        assert_eq!(a.verify_token_strict(&first.access_token).await.unwrap().sub, id);

        // rotasi bukan pencabutan: access token lama dari sesi yang sama masih sah
        let rotated = a.refresh(&first.refresh_token).await.unwrap();
        assert!(a.verify_token_strict(&first.access_token).await.is_ok());

        // logout hanya mematikan sesi itu; verify_token biasa memang belum melihatnya
        let other = a.signin("a@x.io", PW).await.unwrap();
        a.logout(&rotated.refresh_token).await.unwrap();
        assert!(a.verify_token(&rotated.access_token).is_ok());
        for t in [&first, &rotated] {
            assert_eq!(code(a.verify_token_strict(&t.access_token).await), 401);
        }
        assert!(a.verify_token_strict(&other.access_token).await.is_ok());

        // ganti password dan revoke_all mematikan sisanya
        let mine = a.change_password(&other.access_token, PW, NEW_PW, None).await.unwrap();
        assert_eq!(code(a.verify_token_strict(&other.access_token).await), 401);
        assert!(a.verify_token_strict(&mine.access_token).await.is_ok());

        // user nonaktif ditolak walau sesinya belum dicabut
        a.users.users.lock().unwrap()[0].is_active = false;
        assert_eq!(code(a.verify_token_strict(&mine.access_token).await), 403);
        a.users.users.lock().unwrap()[0].is_active = true;

        // gagal tertutup: database mati atau data sesi hilang bukan alasan untuk meloloskan
        a.tokens.down.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(a.verify_token_strict(&mine.access_token).await.is_err());
        a.tokens.down.store(false, std::sync::atomic::Ordering::SeqCst);
        a.tokens.tokens.lock().unwrap().clear();
        assert_eq!(code(a.verify_token_strict(&mine.access_token).await), 401);
        assert_eq!(code(a.verify_token_strict("garbage").await), 401);
    }

    #[tokio::test]
    async fn persistent_clients_are_banned_with_escalation() {
        const IP: &str = "203.0.113.7";
        let mut a = auth_default_limits().await;
        a.rate_limits.client = Limit::new(3, StdDuration::from_secs(900));
        let step = StdDuration::from_millis(150);
        a.rate_limits.client_ban = Some(crate::auth::ClientBan { after: 6, durations: vec![step, crate::auth::PERMANENT_BAN] });

        let burst = join_all((0..6).map(|_| a.throttle_client(IP))).await;
        assert_eq!(burst.iter().filter(|r| r.is_ok()).count(), 3);
        assert_eq!(code(a.throttle_client(IP).await), 403);
        assert_eq!(code(a.throttle_client("::ffff:203.0.113.7").await), 403, "penulisan lain, IP sama");
        assert!(a.throttle_client("203.0.113.8").await.is_ok());

        // ban pertama berakhir sendiri; pelanggaran kedua permanen
        tokio::time::sleep(step * 2).await;
        for i in 0..6 {
            assert_eq!(a.throttle_client(IP).await.is_ok(), i < 3);
        }
        tokio::time::sleep(step * 2).await;
        assert_eq!(code(a.throttle_client(IP).await), 403);

        // unban juga menghapus riwayat: pelanggaran berikutnya kembali ke tingkat pertama
        a.unban_client(IP).await.unwrap();
        for _ in 0..6 {
            a.throttle_client(IP).await.ok();
        }
        assert_eq!(code(a.throttle_client(IP).await), 403);
        tokio::time::sleep(step * 2).await;
        assert!(a.throttle_client(IP).await.is_ok());
    }

    #[tokio::test]
    async fn ban_config_must_make_sense() {
        for (after, durations) in [(100, vec![StdDuration::from_secs(1)]), (300, vec![])] {
            let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
            c.rate_limits.client_ban = Some(crate::auth::ClientBan { after, durations });
            assert!(ArgusAuth::new(c, Users::default(), Tokens::default()).await.is_err());
        }
    }

    #[tokio::test]
    async fn clients_are_throttled_independently() {
        let a = auth_default_limits().await;
        for _ in 0..100 {
            a.throttle_client("203.0.113.7").await.unwrap();
        }
        assert_eq!(code(a.throttle_client("203.0.113.7").await), 429);
        assert!(a.throttle_client("203.0.113.8").await.is_ok());
    }

    #[tokio::test]
    async fn change_password_requires_the_current_one_and_ends_other_sessions() {
        let a = auth().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        let other = a.signin("a@x.io", PW).await.unwrap();
        assert_eq!(code(a.change_password(&other.access_token, "wrong-password", NEW_PW, None).await), 401);
        assert_eq!(code(a.change_password(&other.access_token, PW, "short", None).await), 400);
        assert_eq!(code(a.change_password("bukan-token", PW, NEW_PW, None).await), 401);
        assert!(a.refresh(&other.refresh_token).await.is_ok(), "kegagalan tidak mencabut sesi");

        let other = a.signin("a@x.io", PW).await.unwrap();
        let mine = a.change_password(&other.access_token, PW, NEW_PW, None).await.unwrap();
        assert_eq!(code(a.refresh(&other.refresh_token).await), 401);
        assert!(a.refresh(&mine.refresh_token).await.is_ok());
        assert_eq!(code(a.signin("a@x.io", PW).await), 401);
        assert!(a.signin("a@x.io", NEW_PW).await.is_ok());

        assert_eq!(code(a.change_password(&other.access_token, NEW_PW, PW, None).await), 401, "sesi yang sudah dicabut");
        let last = a.signin("a@x.io", NEW_PW).await.unwrap();
        a.users.users.lock().unwrap()[0].password_hash.clear();
        assert_eq!(code(a.change_password(&last.access_token, NEW_PW, PW, None).await), 403, "akun SSO tidak punya password");
    }

    #[tokio::test]
    async fn change_email_needs_password_and_proof_of_the_new_address() {
        let a = auth().await;
        let id = a.users.insert("old@x.io", "A", &password::hash(PW).unwrap(), true).unwrap().id;
        a.users.insert("taken@x.io", "T", "h", true).unwrap();
        let session = a.signin("old@x.io", PW).await.unwrap();

        assert_eq!(code(a.request_email_change(&session.access_token, "wrong-password", "new@x.io", None).await), 401);
        assert!(a.request_email_change(&session.access_token, PW, "taken@x.io", Some(&a.email_proof(&session.access_token).await)).await.unwrap().is_none());
        let t1 = a.request_email_change(&session.access_token, PW, " New@X.io ", Some(&a.email_proof(&session.access_token).await)).await.unwrap().unwrap();
        let t2 = a.request_email_change(&session.access_token, PW, "other@x.io", Some(&a.email_proof(&session.access_token).await)).await.unwrap().unwrap();
        let reset = a.request_password_reset("old@x.io").await.unwrap().unwrap();
        assert!(a.signin("old@x.io", PW).await.is_ok(), "belum berubah sebelum dikonfirmasi");
        assert_eq!(code(a.confirm_email_change(&session.access_token, &reset).await), 401, "token kegunaan lain");

        let done = a.confirm_email_change(&session.access_token, &t1).await.unwrap();
        assert_eq!(done, EmailChanged { user_id: id, old_email: "old@x.io".into(), new_email: "new@x.io".into(), released_user_id: None });
        assert_eq!(code(a.refresh(&session.refresh_token).await), 401);
        assert!(a.signin("new@x.io", PW).await.is_ok());
        let fresh = a.signin("new@x.io", PW).await.unwrap();
        for at in [&session.access_token, &fresh.access_token] {
            for t in [&t1, &t2] {
                assert_eq!(code(a.confirm_email_change(at, t).await), 401, "token lain ikut mati");
            }
        }
        assert_eq!(code(a.reset_password(&reset, NEW_PW).await), 401, "reset ke alamat lama ikut mati");

        let session = a.signin("new@x.io", PW).await.unwrap();
        // sesi yang memintanya sudah berakhir: permintaannya ikut mati
        let gone = a.signin("new@x.io", PW).await.unwrap();
        let t = a.request_email_change(&gone.access_token, PW, "thief@x.io", Some(&a.email_proof(&gone.access_token).await)).await.unwrap().unwrap();
        assert_eq!(code(a.confirm_email_change(&session.access_token, &t).await), 401, "sesi lain milik user yang sama");
        a.logout(&gone.refresh_token).await.unwrap();
        assert_eq!(code(a.confirm_email_change(&gone.access_token, &t).await), 401);
        // refresh bukan akhir sesi
        let t = a.request_email_change(&session.access_token, PW, "moved@x.io", Some(&a.email_proof(&session.access_token).await)).await.unwrap().unwrap();
        let session = a.refresh(&session.refresh_token).await.unwrap();
        a.confirm_email_change(&session.access_token, &t).await.unwrap();
        assert_eq!(code(a.verify_token_strict(&session.access_token).await), 401);
        let session = a.signin("moved@x.io", PW).await.unwrap();

        // alamat keburu dipakai orang lain setelah token dibuat
        let t = a.request_email_change(&session.access_token, PW, "race@x.io", Some(&a.email_proof(&session.access_token).await)).await.unwrap().unwrap();
        a.users.insert("race@x.io", "R", "h", true).unwrap();
        assert_eq!(code(a.confirm_email_change(&session.access_token, &t).await), 401);
        // ganti password mematikan permintaan ganti email milik penyerang
        let t = a.request_email_change(&session.access_token, PW, "evil@x.io", Some(&a.email_proof(&session.access_token).await)).await.unwrap().unwrap();
        let mine = a.change_password(&session.access_token, PW, NEW_PW, None).await.unwrap();
        for at in [&session.access_token, &mine.access_token] {
            assert_eq!(code(a.confirm_email_change(at, &t).await), 401);
        }
    }

    #[tokio::test]
    async fn clicking_someone_elses_email_change_link_never_adopts_their_account() {
        let a = auth_sso(false, &[]).await;
        a.users.insert("evil@x.io", "E", "", true).unwrap();
        a.sso_login(idp("evil@x.io", true, "g-evil"), None).await.unwrap();
        let r = a.request_password_reset("evil@x.io").await.unwrap().unwrap();
        a.reset_password(&r, PW).await.unwrap();
        let evil = a.signin("evil@x.io", PW).await.unwrap();
        let link = a.request_email_change(&evil.access_token, PW, "victim@x.io", Some(&a.email_proof(&evil.access_token).await)).await.unwrap().unwrap();

        // korban mengeklik tautannya: tanpa sesi, atau dengan sesi akunnya sendiri
        a.users.insert("other@x.io", "V", &password::hash(PW).unwrap(), true).unwrap();
        let victim = a.signin("other@x.io", PW).await.unwrap();
        for at in ["", &victim.access_token] {
            assert_eq!(code(a.confirm_email_change(at, &link).await), 401);
        }
        assert!(a.users.find_by_email("victim@x.io").await.unwrap().is_none());

        // walau pemintanya sendiri yang menyelesaikan, SSO lama tidak lagi membuka akun ini
        a.confirm_email_change(&evil.access_token, &link).await.unwrap();
        assert_eq!(code(a.sso_login(idp("evil@x.io", true, "g-evil"), None).await), 403);
        a.sso_login(idp("victim@x.io", true, "g-victim"), None).await.unwrap();
    }

    #[tokio::test]
    async fn email_change_loses_against_a_concurrent_password_reset() {
        let a = auth().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        let t = a.signin("a@x.io", PW).await.unwrap();
        let link = a.request_email_change(&t.access_token, PW, "thief@x.io", Some(&a.email_proof(&t.access_token).await)).await.unwrap().unwrap();
        // reset "commit" setelah Argus membaca user, sebelum change_email
        *a.users.before_change_email.lock().unwrap() = Some(|u| u.password_hash = "baru".into());
        assert_eq!(code(a.confirm_email_change(&t.access_token, &link).await), 401);
        assert_eq!(a.users.users.lock().unwrap()[0].email, "a@x.io");
    }

    #[tokio::test]
    async fn lookalike_unicode_emails_are_rejected() {
        let a = auth().await;
        a.users.insert("mike@x.io", "M", &password::hash(PW).unwrap(), true).unwrap();
        for bad in ["mi\u{212A}e@x.io", "MI\u{212A}E@X.IO", "mïke@x.io", "mike@\u{212A}x.io"] {
            assert_eq!(code(a.request_password_reset(bad).await), 400, "{bad}");
            assert_eq!(code(a.login(bad, PW, None).await), 400, "{bad}");
        }
        assert_eq!(normalize_email(" MIKE@x.io ").unwrap(), "mike@x.io");
    }

    #[tokio::test]
    async fn plus_tags_share_one_email_budget() {
        let a = auth_default_limits().await;
        let mut sent = 0;
        for i in 0..5 {
            let r = a.register(&format!("victim+{i}@x.io"), PW, "V").await.unwrap();
            sent += !matches!(r, Registration::EmailThrottled { .. }) as u32;
        }
        assert_eq!(sent, 1);
        // hanya untuk hitungan: akunnya tetap terpisah
        assert!(a.users.find_by_email("victim+3@x.io").await.unwrap().is_some());
        assert_eq!(mailbox("v.ictim+a@gmail.com"), mailbox("victim@googlemail.com"));
        assert_eq!(mailbox("+x@x.io"), "+x@x.io");
        assert_ne!(mailbox("a.b@x.io"), mailbox("ab@x.io"));
    }

    #[tokio::test]
    async fn outdated_hash_is_upgraded_on_login() {
        use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version, password_hash::{SaltString, rand_core::OsRng}};
        let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(8192, 1, 1, None).unwrap())
            .hash_password(PW.as_bytes(), &SaltString::generate(&mut OsRng))
            .unwrap()
            .to_string();
        let a = auth().await;
        a.users.insert("a@x.io", "A", &weak, true).unwrap();
        assert_eq!(code(a.signin("a@x.io", "wrong-password").await), 401);
        assert_eq!(a.users.users.lock().unwrap()[0].password_hash, weak);
        a.signin("a@x.io", PW).await.unwrap();
        let upgraded = a.users.users.lock().unwrap()[0].password_hash.clone();
        assert!(password::upgrade_params(&upgraded).is_none());
        a.signin("a@x.io", PW).await.unwrap();
        assert_eq!(a.users.users.lock().unwrap()[0].password_hash, upgraded, "tidak di-hash ulang lagi");
    }

    #[tokio::test]
    async fn breached_passwords_are_rejected_everywhere() {
        struct Breached;
        #[async_trait::async_trait]
        impl crate::auth::BreachedPasswordChecker for Breached {
            async fn is_breached(&self, p: &str) -> Result<bool, ArgusErr> {
                Ok(p == NEW_PW)
            }
        }
        let mut a = auth().await;
        a.password_policy = PasswordPolicy::default().with_breach_checker(Breached);
        assert_eq!(code(a.register("a@x.io", NEW_PW, "A").await), 400);
        let v = token_of(a.register("a@x.io", PW, "A").await.unwrap());
        assert_eq!(code(a.verify_email(&v, NEW_PW).await), 400);
        a.verify_email(&v, PW).await.unwrap();
        let r = a.request_password_reset("a@x.io").await.unwrap().unwrap();
        assert_eq!(code(a.reset_password(&r, NEW_PW).await), 400);
        let t = a.signin("a@x.io", PW).await.unwrap();
        assert_eq!(code(a.change_password(&t.access_token, PW, NEW_PW, None).await), 400);
    }

    #[tokio::test]
    async fn sso_can_require_mfa_reported_by_the_idp() {
        let mut a = auth_sso(true, &["corp.id"]).await;
        a.oidc_policy.as_mut().unwrap().required_amr = vec!["mfa".into(), "hwk".into()];
        let with = |amr: &[&str], sub: &str| {
            let mut i = idp(&format!("{sub}@corp.id"), true, sub);
            i.auth_context.amr = amr.iter().map(|s| s.to_string()).collect();
            i
        };
        assert_eq!(code(a.sso_login(with(&[], "s1"), None).await), 403);
        assert_eq!(code(a.sso_login(with(&["pwd"], "s1"), None).await), 403);
        let ok = a.sso_login(with(&["pwd", "mfa"], "s1"), None).await.unwrap();
        assert_eq!(ok.auth_context.amr, ["pwd", "mfa"]);

        let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
        c.oidc = Some(OidcConfig::google("id".into(), "s".into(), "https://x.example/cb".into()).with_required_amr(vec!["mfa".into()]));
        let e = ArgusAuth::new(c, Users::default(), Tokens::default()).await.err().unwrap();
        assert!(e.to_string().contains("amr"), "{e}");
    }

    /// PEM (private PKCS#8, public SPKI) untuk ES256 dan EdDSA.
    fn modern_keys() -> [(JwtAlgorithm, String, String); 2] {
        use aws_lc_rs::{rand::SystemRandom, signature::*};
        use base64::{Engine, engine::general_purpose::STANDARD};
        let pem = |label: &str, der: &[u8]| format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", STANDARD.encode(der));
        let spki = |prefix: &[u8], key: &[u8]| pem("PUBLIC KEY", &[prefix, key].concat());
        let rng = SystemRandom::new();
        let ec = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let ec_pub = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ec.as_ref()).unwrap();
        let ed = Ed25519KeyPair::generate_pkcs8v1(&rng).unwrap();
        let ed_pub = Ed25519KeyPair::from_pkcs8_maybe_unchecked(ed.as_ref()).unwrap();
        const P256: &[u8] = &[0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00];
        const ED: &[u8] = &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
        [
            (JwtAlgorithm::ES256, pem("PRIVATE KEY", ec.as_ref()), spki(P256, ec_pub.public_key().as_ref())),
            (JwtAlgorithm::EdDSA, pem("PRIVATE KEY", ed.as_ref()), spki(ED, ed_pub.public_key().as_ref())),
        ]
    }

    #[tokio::test]
    async fn signing_key_and_algorithm_can_be_rotated() {
        let token = |a: &ArgusAuth<Users, Tokens>| {
            a.users.insert("a@x.io", "A", "h", true).ok();
            a.jwt.sign(1, "a@x.io", "s").unwrap()
        };
        let old = auth().await; // RS256
        let old_token = token(&old);
        let mut all = vec![(JwtAlgorithm::PS256, keys().a_priv.clone(), keys().a_pub.clone())];
        all.extend(modern_keys());
        for (alg, private, public) in all {
            let build = |previous_keys| {
                let mut c = config(&private, &public, "app-a", 900);
                c.jwt.algorithm = alg;
                c.jwt.previous_keys = previous_keys;
                ArgusAuth::new(c, Users::default(), Tokens::default())
            };
            let only_new = build(vec![]).await.unwrap();
            assert_eq!(code(only_new.verify_token(&old_token)), 401, "{alg:?}: key lama tidak lagi dipercaya");
            assert!(only_new.verify_token(&token(&only_new)).is_ok(), "{alg:?}");
            let rotating = build(vec![VerificationKey { public_key_pem: keys().a_pub.clone(), algorithm: JwtAlgorithm::RS256 }]).await.unwrap();
            assert!(rotating.verify_token(&old_token).is_ok(), "{alg:?}: masa transisi");
            assert!(rotating.verify_token(&token(&rotating)).is_ok());
            assert_eq!(code(old.verify_token(&token(&rotating))), 401);
            let dup = build(vec![VerificationKey { public_key_pem: public.clone(), algorithm: alg }]).await;
            assert!(dup.is_err(), "key yang sama dua kali");
        }
    }

    /// Isi PKCS#1 dari public key RSA, dalam PEM berformat lain dari aslinya (SPKI).
    fn as_pkcs1(spki: &str) -> String {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let body: String = spki.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(body).unwrap();
        // SPKI RSA 2048: header 24 byte (SEQUENCE, AlgorithmIdentifier, BIT STRING) lalu RSAPublicKey
        format!("-----BEGIN RSA PUBLIC KEY-----\n{}\n-----END RSA PUBLIC KEY-----\n", STANDARD.encode(&der[24..]))
    }

    #[tokio::test]
    async fn kid_follows_the_key_not_its_pem_format() {
        let old = auth().await;
        let token = old.jwt.sign(1, "a@x.io", "s").unwrap();
        let (alg, private, public) = modern_keys().into_iter().next().unwrap();
        for old_pub in [as_pkcs1(&keys().a_pub), format!("Key lama, 2026\n{}", keys().a_pub)] {
            let mut c = config(&private, &public, "app-a", 900);
            c.jwt.algorithm = alg;
            c.jwt.previous_keys = vec![VerificationKey { public_key_pem: old_pub, algorithm: JwtAlgorithm::RS256 }];
            let a = ArgusAuth::new(c, Users::default(), Tokens::default()).await.unwrap();
            assert!(a.verify_token(&token).is_ok());
        }
        // key yang sama dalam format lain tetap dikenali sebagai duplikat
        let mut c = config(&keys().a_priv, &keys().a_pub, "app-a", 900);
        c.jwt.previous_keys = vec![VerificationKey { public_key_pem: as_pkcs1(&keys().a_pub), algorithm: JwtAlgorithm::RS256 }];
        assert!(ArgusAuth::new(c, Users::default(), Tokens::default()).await.is_err());
    }

    #[tokio::test]
    async fn tokens_need_our_typ_and_a_known_kid() {
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        let a = auth().await;
        let good = a.jwt.sign(1, "a@x.io", "s").unwrap();
        let claims = a.verify_token(&good).unwrap();
        let header = jsonwebtoken::decode_header(&good).unwrap();
        let key = EncodingKey::from_rsa_pem(keys().a_priv.as_bytes()).unwrap();
        let forge = |typ: Option<&str>, kid: Option<String>, alg| {
            let mut h = Header::new(alg);
            (h.typ, h.kid) = (typ.map(Into::into), kid);
            encode(&h, &claims, &key).unwrap()
        };
        let kid = header.kid.clone();
        assert!(a.verify_token(&forge(Some("at+jwt"), kid.clone(), Algorithm::RS256)).is_ok());
        for bad in [
            forge(Some("JWT"), kid.clone(), Algorithm::RS256),
            forge(None, kid.clone(), Algorithm::RS256),
            forge(Some("argus-email+jwt"), kid.clone(), Algorithm::RS256),
            forge(Some("at+jwt"), None, Algorithm::RS256),
            forge(Some("at+jwt"), Some("unknown".into()), Algorithm::RS256),
            forge(Some("at+jwt"), kid, Algorithm::PS256),
        ] {
            assert_eq!(code(a.verify_token(&bad)), 401);
        }
    }

    #[tokio::test]
    async fn revocation_wins_even_if_the_store_consume_ignores_the_family() {
        let a = auth().await;
        a.register("a@x.io", PW, "A").await.unwrap();
        let rt = a.signin("a@x.io", PW).await.unwrap().refresh_token;
        a.tokens.lax_consume.store(true, std::sync::atomic::Ordering::SeqCst);
        // tombstone family sudah commit, tetapi baris token ini belum ikut ditandai (urutan commit)
        let fam = a.tokens.tokens.lock().unwrap().values().next().unwrap().family_id.clone();
        a.tokens.tombstones.lock().unwrap().insert(fam);
        assert_eq!(code(a.refresh(&rt).await), 401);
        // ditolak SEBELUM menerbitkan: tidak ada token baru yang sempat tersimpan
        assert_eq!(a.tokens.tokens.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn change_password_and_reset_reject_the_current_password() {
        let a = auth().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        let t = a.signin("a@x.io", PW).await.unwrap();
        assert_eq!(code(a.change_password(&t.access_token, PW, PW, None).await), 400);
        let reset = a.request_password_reset("a@x.io").await.unwrap().unwrap();
        assert_eq!(code(a.reset_password(&reset, PW).await), 400);
        assert!(a.refresh(&t.refresh_token).await.is_ok(), "ditolak tanpa efek samping");
        // token yang sama bukan alat menebak password tanpa batas
        for _ in 0..9 {
            assert!(a.reset_password(&reset, PW).await.is_err());
        }
        assert_eq!(code(a.reset_password(&reset, PW).await), 429);
    }

    #[tokio::test]
    async fn session_revoked_while_changing_password_gets_no_new_session() {
        // pencabutan commit saat cek kebocoran (n = 1), verifikasi password (2), dan hash baru (3)
        for n in [1, 2, 3] {
            let a = auth().await;
            a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
            let t = a.signin("a@x.io", PW).await.unwrap();
            let sid = a.verify_token(&t.access_token).unwrap().sid;
            a.tokens.revoke_on_check.lock().unwrap().replace((sid, n));
            assert_eq!(code(a.change_password(&t.access_token, PW, NEW_PW, None).await), 401, "n = {n}");
            assert!(a.signin("a@x.io", PW).await.is_ok(), "password tidak berubah");
        }
    }

    #[tokio::test]
    async fn strict_binds_the_session_to_its_user_and_email() {
        let a = auth().await;
        for mail in ["a@x.io", "b@x.io"] {
            a.users.insert(mail, "A", &password::hash(PW).unwrap(), true).unwrap();
        }
        let t = a.signin("a@x.io", PW).await.unwrap();
        let sid = a.verify_token(&t.access_token).unwrap().sid;
        assert!(a.verify_token_strict(&a.jwt.sign(1, "a@x.io", &sid).unwrap()).await.is_ok());
        assert_eq!(code(a.verify_token_strict(&a.jwt.sign(2, "b@x.io", &sid).unwrap()).await), 401, "sid milik user lain");
        assert_eq!(code(a.verify_token_strict(&a.jwt.sign(1, "old@x.io", &sid).unwrap()).await), 401, "email lama");
    }

    #[tokio::test]
    async fn google_accounts_without_hd_are_never_provisioned() {
        let mut a = auth_sso(true, &["corp.id"]).await;
        a.oidc_policy.as_mut().unwrap().require_hosted_domain = false;
        let google = || OidcUser { issuer: GOOGLE_ISSUER.into(), ..idp("ex@corp.id", true, "s1") };
        assert_eq!(code(a.sso_login(google(), None).await), 403);
        let mut id = google();
        id.hosted_domain = Some("corp.id".into());
        id.fullname = format!("Bu\u{0}di\r\n{}", "x".repeat(500));
        assert!(a.sso_login(id, None).await.is_ok());
        let name = a.users.users.lock().unwrap()[0].fullname.clone();
        assert!(name.starts_with("Budix") && name.chars().count() == 200, "{name}");
        assert_eq!(fullname_from_idp(" \n", "budi@corp.id"), "budi");
    }

    #[tokio::test]
    async fn meaningless_limits_and_values_are_rejected_at_new() {
        const S: StdDuration = StdDuration::from_secs(1);
        let bad: Vec<fn(&mut AuthConfig)> = vec![
            |c| c.rate_limits.login = Limit::new(10, StdDuration::ZERO),
            |c| c.rate_limits.login_delays.clear(),
            |c| c.rate_limits.login_delays = vec![StdDuration::ZERO],
            |c| c.rate_limits.confirm.max = 0,
            |c| c.rate_limits.password_ops.max = 0,
            |c| c.rate_limits.security_hold = StdDuration::from_secs(60),
            |c| c.rate_limits.security_hold = StdDuration::from_secs(8 * 86400),
            |c| c.rate_limits.confirm_total.max = 0,
            |c| c.rate_limits.client_v6_56.max = 0,
            |c| c.rate_limits.client_v6_48.window = StdDuration::ZERO,
            |c| c.max_public_password_ops_per_minute = 0,
            |c| c.rate_limits.email.window = StdDuration::from_secs(90_000),
            |c| c.rate_limits.email_verification_max = 0,
            |c| c.rate_limits.client.max = 0,
            |c| c.rate_limits.client_ban = Some(crate::auth::ClientBan { after: 300, durations: vec![StdDuration::ZERO] }),
            |c| c.jwt.audience = "app\nx".into(),
            |c| c.jwt.audience = " app".into(),
            |c| c.jwt.issuer = "argus ".into(),
            |c| c.jwt.access_token_ttl = S / 2,
            |c| c.jwt.refresh_token_ttl = S / 2,
            |c| c.jwt.session_max_lifetime = S / 2,
            |c| c.email_verification_ttl = S / 2,
        ];
        for (i, change) in bad.into_iter().enumerate() {
            let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
            change(&mut c);
            assert!(ArgusAuth::new(c, Users::default(), Tokens::default()).await.is_err(), "kasus {i}");
        }
        // ditolak sebelum menghubungi IdP
        let google = |id: &str, secret: &str, domain: &str| {
            let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
            let mut o = OidcConfig::google(id.into(), secret.into(), "https://x.example/cb".into()).with_auto_provision(true);
            o.allowed_domains = vec![domain.into()];
            c.oidc = Some(o);
            ArgusAuth::new(c, Users::default(), Tokens::default())
        };
        for (id, secret, domain, want) in
            [("id", "s", " ", "allowed_domains"), ("id", "s", "corp", "allowed_domains"), (" ", "s", "corp.id", "client_id"), ("id", "", "corp.id", "client_id")]
        {
            let e = google(id, secret, domain).await.err().unwrap();
            assert!(format!("{e:?}").contains(want), "{e:?}");
        }
    }

    #[tokio::test]
    async fn limiter_keys_can_be_hidden_behind_a_secret() {
        let seen = |l: &RateLimits| (l.key("login", "A@x.io"), l.pseudonym("a@x.io"));
        let key = |b: u8| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [b; 32]);
        let plain = RateLimits::in_memory();
        let one = RateLimits::in_memory().with_key(&key(1)).unwrap();
        assert_eq!(plain.key("login", "A@x.io"), limit_key("login", "a@x.io"));
        assert_eq!(seen(&one), seen(&RateLimits::in_memory().with_key(&key(1)).unwrap()));
        let (a, b, c) = (seen(&plain), seen(&one), seen(&RateLimits::in_memory().with_key(&key(2)).unwrap()));
        assert!(a.0 != b.0 && b.0 != c.0 && a.1 != b.1 && b.1 != c.1);
        assert!(b.0.starts_with("login:"), "awalan scope dipakai Iris dan make_room: {}", b.0);
        assert!(RateLimits::in_memory().with_key("pendek").is_err());
    }

    #[tokio::test]
    async fn signup_flood_leaves_room_for_logins() {
        let a = Arc::new(auth().await);
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        // jatah registrasi habis: pendaftaran mengantre, login tidak
        let _busy = a.signup_limit.clone().acquire_many_owned(2).await.unwrap();
        assert_eq!((a.signup_limit.available_permits(), a.password_limit.available_permits()), (0, 4));
        let mut signup = Box::pin(a.register("b@x.io", PW, "B"));
        assert!(tokio::time::timeout(StdDuration::from_millis(50), &mut signup).await.is_err());
        assert_eq!(a.password_limit.available_permits(), 4, "yang mengantre tidak memegang izin bersama");
        assert!(a.signin("a@x.io", PW).await.is_ok());
    }

    #[tokio::test]
    async fn an_attacker_cannot_use_up_the_owners_reset_emails() {
        let mut a = auth_default_limits().await;
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        a.rate_limits.login.max = 1;
        // login password sedang ditahan
        let _ = a.login("a@x.io", "wrong-password", None).await;
        let _ = a.login("a@x.io", "wrong-password", None).await;
        assert_eq!(code(a.login("a@x.io", PW, None).await), 429);
        for _ in 0..6 {
            a.register("a@x.io", PW, "X").await.unwrap();
            a.request_email_verification("a@x.io").await.unwrap();
            // alamat bertanda milik penyerang: tidak ada email yang terkirim ke pemilik
            assert!(a.request_password_reset("a+1@x.io").await.unwrap().is_none());
        }
        let token = a.request_password_reset("a@x.io").await.unwrap().expect("pemilik tetap mendapat email");
        for _ in 0..2 {
            assert!(a.request_password_reset("a@x.io").await.unwrap().is_some());
        }
        assert!(a.request_password_reset("a@x.io").await.unwrap().is_none(), "tetap dibatasi");
        // yang pertama masih berlaku, dan membuka kunci
        a.reset_password(&token, NEW_PW).await.unwrap();
        assert!(a.signin("a@x.io", NEW_PW).await.is_ok());
    }

    #[tokio::test]
    async fn fake_tagged_accounts_share_one_reset_budget() {
        let a = auth_default_limits().await;
        let mut sent = 0;
        for i in 0..6 {
            let mail = format!("victim+{i}@x.io");
            a.users.insert(&mail, "V", "h", false).unwrap();
            sent += a.request_password_reset(&mail).await.unwrap().is_some() as u32;
        }
        assert_eq!(sent, 3);
    }

    #[tokio::test]
    async fn recovery_window_cannot_outlive_its_token() {
        let mut c = config(&keys().a_priv, &keys().a_pub, "app", 900);
        c.rate_limits.email_recovery.window = StdDuration::from_secs(1801);
        assert!(ArgusAuth::new(c, Users::default(), Tokens::default()).await.is_err());
    }

    #[test]
    fn encoded_word_emails_are_rejected() {
        for bad in ["=?utf-8?q?evil=40attacker.test=3e=20?=@corp.id", "a=?b@corp.id"] {
            assert_eq!(code(normalize_email(bad)), 400, "{bad}");
        }
        assert!(normalize_email("a=b?c@corp.id").is_ok());
    }

    #[tokio::test]
    async fn passwords_containing_the_owner_are_rejected_everywhere() {
        let a = auth().await;
        let (mail, name) = ("budi.santoso@corp.id", "Santoso Budiman");
        for bad in ["budi.santoso@corp.id", "xx-Budi_Santoso-2026!", "santosobudiman-kuat"] {
            assert_eq!(code(a.register(mail, bad, name).await), 400, "{bad}");
        }
        let v = token_of(a.register(mail, PW, name).await.unwrap());
        assert_eq!(code(a.verify_email(&v, mail).await), 400);
        a.verify_email(&v, PW).await.unwrap();
        let r = a.request_password_reset(mail).await.unwrap().unwrap();
        assert_eq!(code(a.reset_password(&r, mail).await), 400);
        let t = a.signin(mail, PW).await.unwrap();
        assert_eq!(code(a.change_password(&t.access_token, PW, mail, None).await), 400);
        // nama pendek tidak membuat kalimat biasa ditolak
        assert!(a.register("al@x.io", "kalimat-panjang-biasa", "Al").await.is_ok());
    }

    #[tokio::test]
    async fn failed_logins_can_take_a_fixed_time() {
        const FLOOR: StdDuration = StdDuration::from_millis(3000);
        let mut a = auth().await;
        a.password_policy = PasswordPolicy::default().with_failed_login_time(FLOOR);
        a.users.insert("a@x.io", "A", &password::hash(PW).unwrap(), true).unwrap();
        let failed = async |mail: &str| {
            let start = std::time::Instant::now();
            assert_eq!(code(a.login(mail, "wrong-password", None).await), 401);
            start.elapsed()
        };
        let (known, unknown) = tokio::join!(failed("a@x.io"), failed("none@x.io"));
        assert!(known >= FLOOR && unknown >= FLOOR, "{known:?} {unknown:?}");
    }

    mod mfa_tests;
}
