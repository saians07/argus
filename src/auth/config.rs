use std::time::Duration;

pub struct AuthConfig {
    pub jwt: JwtConfig,
    /// Isi jika ingin mengaktifkan SSO Google. Kosongkan untuk menonaktifkan.
    pub oidc: Option<OidcConfig>,
    /// Batas operasi hash/verify password Argon2 yang berjalan bersamaan (1..=256).
    /// Argon2 default memakai ~19 MiB per operasi; sesuaikan dengan memori & jumlah core.
    pub max_concurrent_password_ops: usize,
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
        }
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
