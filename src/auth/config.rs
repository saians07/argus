use std::time::Duration;

pub struct AuthConfig {
    pub jwt: JwtConfig,
    /// Isi jika ingin mengaktifkan SSO Google. Kosongkan untuk menonaktifkan.
    pub oidc: Option<OidcConfig>,
    /// Batas operasi hash/verify password Argon2 yang berjalan bersamaan (1..=256).
    /// Argon2 default memakai ~19 MiB per operasi; sesuaikan dengan memori & jumlah core.
    pub max_concurrent_password_ops: usize,
    /// Wajibkan email terverifikasi untuk login dan refresh (403 setelah password benar bila belum).
    /// Rekomendasi: `true`. Pastikan user yang sudah ada punya `email_verified = true` sebelum
    /// mengaktifkannya.
    pub require_verified_email: bool,
    /// Masa berlaku token verifikasi email. Rekomendasi: 24 jam. Maks. 7 hari.
    pub email_verification_ttl: Duration,
}

pub struct JwtConfig {
    /// Private key RSA dalam format PEM, digunakan untuk sign JWT.
    pub private_key_pem: String,
    /// Public key RSA dalam format PEM, digunakan untuk verify JWT.
    pub public_key_pem: String,
    /// Masa berlaku access token. Rekomendasi: 15 menit.
    pub access_token_ttl: Duration,
    /// Masa berlaku refresh token. Rekomendasi: 7 hari.
    pub refresh_token_ttl: Duration,
    /// Umur ABSOLUT satu sesi sejak login; tidak ikut bergeser saat refresh token dirotasi.
    /// Setelah ini user harus login ulang. Rekomendasi: 30 hari. Maks. 365 hari.
    pub session_max_lifetime: Duration,
    /// Identifier aplikasi — ditanam di klaim `aud` JWT dan divalidasi saat verify.
    /// Contoh: "app-a", "garuda", "swan". Token dari app lain akan ditolak.
    pub audience: String,
    /// Identifier penerbit token, ditanam di klaim `iss` dan divalidasi saat verify.
    pub issuer: String,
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
    /// Mencegah penyerang memaksa fetch berulang dengan `kid` palsu. Default 60 detik.
    pub jwks_refresh_cooldown: Duration,
    /// Bila `allowed_domains` terisi, wajibkan klaim `hd` (Google Workspace) ada dan termasuk
    /// `allowed_domains`. Tanpa ini akun Google PRIBADI ber-email `@domain-anda` (mis. mantan
    /// karyawan) lolos cek domain email. Default `true` untuk `google()`.
    pub require_hosted_domain: bool,
}

impl OidcConfig {
    pub fn google(client_id: String, client_secret: String, redirect_uri: String) -> Self {
        Self {
            client_id,
            client_secret,
            redirect_uri,
            issuer_url: "https://accounts.google.com".into(),
            allowed_domains: Vec::new(),
            auto_provision: false,
            jwks_refresh_cooldown: Duration::from_secs(60),
            require_hosted_domain: true,
        }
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
