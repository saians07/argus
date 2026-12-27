use std::{sync::Arc, time::Duration};

use super::{breach::BreachedPasswordChecker, mfa::MfaConfig, models::SecurityAlert, rate_limit::RateLimits};

/// Lihat `AuthConfig::on_alert`.
pub type AlertHook = Arc<dyn Fn(SecurityAlert) + Send + Sync>;

pub struct AuthConfig {
    pub jwt: JwtConfig,
    /// Isi jika ingin mengaktifkan SSO Google. Kosongkan untuk menonaktifkan.
    pub oidc: Option<OidcConfig>,
    pub password: PasswordPolicy,
    /// Sediakan TOTP dan passkey sebagai faktor kedua. `None` = tidak tersedia. Mendaftarkannya
    /// tetap pilihan user, tetapi yang sudah mendaftar selalu diminta di setiap login. Mengubahnya
    /// kembali ke `None` mematikan MFA untuk semua user.
    pub mfa: Option<MfaConfig>,
    /// Batas percobaan login dan pengiriman email. Produksi: limiter lewat
    /// database (mis. `IrisRateLimiter`). `RateLimits::in_memory()` hanya untuk pengembangan dan tes.
    pub rate_limits: RateLimits,
    /// Batas operasi hash/verify password Argon2 yang berjalan bersamaan (1..=64).
    /// Argon2 default memakai ~19 MiB per operasi; sesuaikan dengan memori & jumlah core.
    ///
    /// Seperempatnya dicadangkan untuk perangkat yang dikenal, user yang sudah login, dan pemegang
    /// tautan email. Pakai minimal 2: dengan 1 tidak ada yang bisa dicadangkan.
    pub max_concurrent_password_ops: usize,
    /// Batas global login dan registrasi dari perangkat yang tidak dikenal, per menit dan per proses.
    /// Di atasnya dijawab 503. Menahan serangan dari banyak alamat IP sekaligus. Default 3.000.
    pub max_public_password_ops_per_minute: u32,
    /// Semua user wajib masuk lewat SSO. Registrasi, login password, reset password, ganti password,
    /// dan ganti email dijawab 403. Konfirmasi memakai `Reauth::Sso`. Butuh `oidc`.
    pub sso_only: bool,
    /// Dipanggil saat user perlu diberi tahu, misalnya lewat email. Harus cepat: kirim emailnya di
    /// background. Default `None`.
    pub on_alert: Option<AlertHook>,
    /// Wajibkan email terverifikasi untuk login dan refresh (login 401, refresh 403 bila belum).
    /// Rekomendasi: `true`. Pastikan user yang sudah ada punya `email_verified = true` sebelum
    /// mengaktifkannya.
    pub require_verified_email: bool,
    /// Masa berlaku token verifikasi email. Default dan maks. 1 jam. Bila terlewat, minta yang
    /// baru lewat `request_email_verification`. Makin pendek, makin banyak email yang bisa dipicu orang
    /// lain ke satu alamat (`RateLimits::email_verification_max` per masa berlaku).
    pub email_verification_ttl: Duration,
}

impl AuthConfig {
    /// Nilai bawaan: email wajib terverifikasi, token verifikasi 1 jam, 4 operasi password
    /// bersamaan, tanpa SSO dan MFA. Ubah lewat field-nya:
    /// `AuthConfig { mfa: Some(..), ..AuthConfig::new(jwt, limits) }`.
    pub fn new(jwt: JwtConfig, rate_limits: RateLimits) -> Self {
        Self {
            jwt,
            oidc: None,
            password: PasswordPolicy::default(),
            mfa: None,
            rate_limits,
            max_concurrent_password_ops: 4,
            max_public_password_ops_per_minute: 3_000,
            sso_only: false,
            on_alert: None,
            require_verified_email: true,
            email_verification_ttl: Duration::from_secs(60 * 60),
        }
    }
}

/// Syarat password baru. Daftar password umum bawaan selalu dicek.
#[derive(Clone)]
pub struct PasswordPolicy {
    /// Panjang minimum dalam karakter (8..=64). Default 15, batas NIST SP 800-63B-4 untuk password
    /// sebagai satu-satunya faktor. Di bawah itu hanya wajar bila aplikasi MEWAJIBKAN MFA untuk semua
    /// user (`mfa_status`); mengisi `AuthConfig::mfa` saja tidak cukup, karena MFA opsional per user.
    pub min_length: usize,
    /// Pengecekan password bocor, mis. `HibpChecker`. Default `None`.
    pub breach_checker: Option<Arc<dyn BreachedPasswordChecker>>,
    /// Waktu minimum jawaban 401 dan 429 di `login`. Isi bila Anda mengimpor hash yang lebih berat dari
    /// bawaan: tanpa ini akun impor dijawab lebih lambat daripada email yang tidak terdaftar.
    /// Pilih nilai di atas waktu verifikasi hash terberat, termasuk saat server sibuk. Default nol,
    /// maks. 10 detik.
    pub failed_login_time: Duration,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self { min_length: 15, breach_checker: None, failed_login_time: Duration::ZERO }
    }
}

impl PasswordPolicy {
    pub fn with_min_length(mut self, chars: usize) -> Self {
        self.min_length = chars;
        self
    }

    pub fn with_failed_login_time(mut self, time: Duration) -> Self {
        self.failed_login_time = time;
        self
    }

    pub fn with_breach_checker(mut self, checker: impl BreachedPasswordChecker + 'static) -> Self {
        self.breach_checker = Some(Arc::new(checker));
        self
    }
}

/// Algoritma tanda tangan JWT. Semuanya asimetris; format key PEM (private PKCS#8, public SPKI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtAlgorithm {
    /// RSA PKCS#1 v1.5, >= 2048 bit.
    RS256,
    /// RSA-PSS, >= 2048 bit.
    PS256,
    /// ECDSA P-256.
    ES256,
    /// Ed25519.
    EdDSA,
}

/// Public key lama yang masih diterima selama masa rotasi.
#[derive(Debug, Clone)]
pub struct VerificationKey {
    pub public_key_pem: String,
    pub algorithm: JwtAlgorithm,
}

pub struct JwtConfig {
    /// Algoritma key penandatangan. Rekomendasi untuk key baru: `ES256` atau `EdDSA`.
    pub algorithm: JwtAlgorithm,
    /// Private key (PEM), digunakan untuk sign JWT.
    pub private_key_pem: String,
    /// Public key pasangannya (PEM), digunakan untuk verify JWT.
    pub public_key_pem: String,
    /// Key lama yang tokennya masih diterima. Rotasi terjadwal: pasang key baru di atas, pindahkan
    /// public key lama ke sini, hapus setelah token terpanjang kedaluwarsa (paling lama 1 jam). Key BOCOR jangan ditaruh di sini: hapus langsung.
    pub previous_keys: Vec<VerificationKey>,
    /// 32 byte acak dalam base64 (`openssl rand -base64 32`), untuk semua token selain access token:
    /// tautan email, konfirmasi SSO, dan penanda perangkat. Simpan terpisah dari private key: siapa
    /// pun yang memegangnya bisa membuat tautan reset untuk akun tanpa password. Menggantinya mematikan
    /// tautan yang beredar dan membuat semua perangkat tidak dikenal lagi.
    pub internal_key: String,
    /// Masa berlaku access token. Default 15 menit, maks. 1 jam.
    pub access_token_ttl: Duration,
    /// Masa berlaku satu refresh token, dan tidak pernah melewati umur sesinya. Default 24 jam,
    /// maks. 7 hari.
    pub refresh_token_ttl: Duration,
    /// Umur ABSOLUT satu sesi sejak login; tidak ikut bergeser saat refresh token dirotasi.
    /// Setelah ini user harus login ulang. Default 24 jam, maks. 30 hari.
    pub session_max_lifetime: Duration,
    /// Identifier aplikasi — ditanam di klaim `aud` JWT dan divalidasi saat verify.
    /// Contoh: "app-a", "garuda", "swan". Token dari app lain akan ditolak.
    /// Tidak boleh memuat `#`: dicadangkan untuk audience internal token verifikasi email.
    pub audience: String,
    /// Identifier penerbit token, ditanam di klaim `iss` dan divalidasi saat verify.
    pub issuer: String,
}

impl JwtConfig {
    /// Nilai bawaan: access token 15 menit, refresh token 24 jam, sesi 24 jam, tanpa key lama.
    pub fn new(
        algorithm: JwtAlgorithm,
        private_key_pem: impl Into<String>,
        public_key_pem: impl Into<String>,
        internal_key: impl Into<String>,
        audience: impl Into<String>,
        issuer: impl Into<String>,
    ) -> Self {
        Self {
            algorithm,
            private_key_pem: private_key_pem.into(),
            public_key_pem: public_key_pem.into(),
            previous_keys: Vec::new(),
            internal_key: internal_key.into(),
            access_token_ttl: Duration::from_secs(15 * 60),
            refresh_token_ttl: Duration::from_secs(24 * 60 * 60),
            session_max_lifetime: Duration::from_secs(24 * 60 * 60),
            audience: audience.into(),
            issuer: issuer.into(),
        }
    }
}

pub struct OidcConfig {
    pub client_id: String,
    pub client_secret: String,
    /// URL callback yang didaftarkan di Google Cloud Console.
    pub redirect_uri: String,
    /// Issuer URL. Default: Google (`https://accounts.google.com`).
    pub issuer_url: String,
    /// Domain email yang diizinkan (mis. `["corp.id"]`). Kosong = semua domain diizinkan login
    /// untuk akun yang sudah ada, tetapi auto-provisioning mewajibkan daftar ini terisi.
    pub allowed_domains: Vec<String>,
    /// Buat akun otomatis untuk identitas SSO baru. Default `false`.
    pub auto_provision: bool,
    /// Jeda minimum antar refresh JWKS yang dipicu kegagalan verifikasi (rotasi key IdP).
    /// Mencegah penyerang memaksa fetch berulang dengan `kid` palsu. Default 60 detik, 1 detik sampai
    /// 1 jam.
    pub jwks_refresh_cooldown: Duration,
    /// Klaim `hd` membuktikan akun dikelola Workspace domain itu, bukan akun Google pribadi.
    ///
    /// Penautan ke akun lokal lewat email selalu menuntut bukti ini (`hd` cocok, atau alamat
    /// `@gmail.com`), juga saat `allowed_domains` kosong. Untuk issuer Google aturan itu berlaku
    /// walau nilai ini `false`.
    ///
    /// Selain itu, bila `allowed_domains` terisi, wajibkan klaim `hd` (Google Workspace) ada dan termasuk
    /// `allowed_domains`. Tanpa ini akun Google PRIBADI ber-email `@domain-anda` (mis. mantan
    /// karyawan) lolos cek domain email. Default `true` untuk `google()`.
    pub require_hosted_domain: bool,
    /// Login hanya diterima bila klaim `amr` memuat salah satu nilai ini, mis. `["mfa"]`
    /// (RFC 8176). Kosong = tidak dicek. Ditolak saat startup untuk Google, karena Google tidak
    /// mengirim `amr`; wajibkan 2-Step Verification di admin Workspace.
    pub required_amr: Vec<String>,
}

pub(super) const GOOGLE_ISSUER: &str = "https://accounts.google.com";

impl OidcConfig {
    pub fn google(client_id: String, client_secret: String, redirect_uri: String) -> Self {
        Self {
            client_id,
            client_secret,
            redirect_uri,
            issuer_url: GOOGLE_ISSUER.into(),
            allowed_domains: Vec::new(),
            auto_provision: false,
            jwks_refresh_cooldown: Duration::from_secs(60),
            require_hosted_domain: true,
            required_amr: Vec::new(),
        }
    }

    pub fn with_required_amr(mut self, any_of: Vec<String>) -> Self {
        self.required_amr = any_of;
        self
    }

    pub fn with_require_hosted_domain(mut self, required: bool) -> Self {
        self.require_hosted_domain = required;
        self
    }

    pub fn with_jwks_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.jwks_refresh_cooldown = cooldown;
        self
    }

    pub fn with_allowed_domains(mut self, domains: Vec<String>) -> Self {
        self.allowed_domains = domains;
        self
    }

    pub fn with_auto_provision(mut self, enabled: bool) -> Self {
        self.auto_provision = enabled;
        self
    }
}
