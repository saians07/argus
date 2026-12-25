use std::time::Duration;

pub struct AuthConfig {
    pub jwt: JwtConfig,
    /// Isi jika ingin mengaktifkan SSO Google. Kosongkan untuk menonaktifkan.
    pub oidc: Option<OidcConfig>,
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
}

pub struct OidcConfig {
    pub client_id: String,
    pub client_secret: String,
    /// URL callback yang didaftarkan di Google Cloud Console.
    pub redirect_uri: String,
    /// Issuer URL. Default: Google (`https://accounts.google.com`).
    pub issuer_url: String,
}

impl OidcConfig {
    pub fn google(client_id: String, client_secret: String, redirect_uri: String) -> Self {
        Self {
            client_id,
            client_secret,
            redirect_uri,
            issuer_url: "https://accounts.google.com".into(),
        }
    }
}
