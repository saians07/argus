use std::{
    sync::RwLock,
    time::{Duration, Instant},
};

use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
    TokenResponse,
    core::{CoreAuthPrompt, CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    reqwest,
    ClaimsVerificationError, SignatureVerificationError,
};

use super::{
    config::{GOOGLE_ISSUER, OidcConfig},
    models::{OidcSession, OidcUser, SsoAuthContext},
};
use crate::errors::error::ArgusErr;

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

pub(super) const METADATA_MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// Setelah ini metadata lama ditolak: key yang sudah dicabut IdP tidak boleh diterima selamanya.
const METADATA_MAX_STALE: Duration = Duration::from_secs(24 * 60 * 60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

struct State {
    client: Client,
    fetched_at: Instant,
}

pub(super) struct OidcClient {
    http: reqwest::Client,
    issuer: IssuerUrl,
    client_id: ClientId,
    client_secret: ClientSecret,
    redirect: RedirectUrl,
    refresh_cooldown: Duration,
    max_age: Duration,
    max_stale: Duration,
    state: RwLock<State>,
    last_attempt: tokio::sync::Mutex<Instant>,
}

impl OidcClient {
    pub async fn new(config: &OidcConfig) -> Result<Self, ArgusErr> {
        if config.client_id.trim().is_empty() || config.client_secret.trim().is_empty() {
            return Err(ArgusErr::operation_ori("OIDC client_id and client_secret must not be empty"));
        }
        let issuer = IssuerUrl::new(config.issuer_url.clone())
            .map_err(|_| ArgusErr::operation_ori("Invalid OIDC issuer URL"))?;
        let redirect = RedirectUrl::new(config.redirect_uri.clone())
            .map_err(|_| ArgusErr::operation_ori("Invalid OIDC redirect URI"))?;
        require_https_or_loopback(issuer.url(), "OIDC issuer URL")?;
        require_https_or_loopback(redirect.url(), "OIDC redirect URI")?;

        // Redirect dimatikan untuk mencegah SSRF; timeout mencegah IdP macet menahan request.
        let http = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            // JWKS diambil di dalam discovery, sebelum alamatnya sempat diperiksa di `discover`.
            .https_only(issuer.url().scheme() == "https")
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|_| ArgusErr::operation_ori("Failed to build OIDC HTTP client"))?;

        let client_id = ClientId::new(config.client_id.clone());
        let client_secret = ClientSecret::new(config.client_secret.clone());

        let client = Self::discover(&http, &issuer, &client_id, &client_secret, &redirect).await?;

        Ok(Self {
            http,
            issuer,
            client_id,
            client_secret,
            redirect,
            refresh_cooldown: config.jwks_refresh_cooldown,
            max_age: METADATA_MAX_AGE,
            max_stale: METADATA_MAX_STALE,
            last_attempt: tokio::sync::Mutex::new(Instant::now()),
            state: RwLock::new(State {
                client,
                fetched_at: Instant::now(),
            }),
        })
    }

    async fn discover(
        http: &reqwest::Client,
        issuer: &IssuerUrl,
        client_id: &ClientId,
        client_secret: &ClientSecret,
        redirect: &RedirectUrl,
    ) -> Result<Client, ArgusErr> {
        let metadata = CoreProviderMetadata::discover_async(issuer.clone(), http)
            .await
            .map_err(|_| ArgusErr::operation_ori("Failed to discover OIDC provider"))?;
        // Client secret dan code dikirim ke alamat dari metadata, bukan hanya ke issuer.
        require_https_or_loopback(metadata.authorization_endpoint().url(), "OIDC authorization endpoint")?;
        require_https_or_loopback(metadata.jwks_uri().url(), "OIDC jwks_uri")?;
        if let Some(url) = metadata.token_endpoint() {
            require_https_or_loopback(url.url(), "OIDC token endpoint")?;
        }

        Ok(CoreClient::from_provider_metadata(
            metadata,
            client_id.clone(),
            Some(client_secret.clone()),
        )
        .set_redirect_uri(redirect.clone()))
    }

    fn client(&self) -> (Client, Instant) {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        (st.client.clone(), st.fetched_at)
    }

    /// Ganti metadata + JWKS yang diambil pada `seen`. `false` bila baru saja dicoba
    /// (`refresh_cooldown`, juga setelah gagal). Hanya satu pengambilan berjalan; yang menunggu
    /// memakai hasilnya.
    async fn refresh(&self, seen: Instant) -> Result<bool, ArgusErr> {
        let mut last_attempt = self.last_attempt.lock().await;
        if self.client().1 != seen {
            return Ok(true);
        }
        if last_attempt.elapsed() < self.refresh_cooldown {
            return Ok(false);
        }
        *last_attempt = Instant::now();
        let client = Self::discover(&self.http, &self.issuer, &self.client_id, &self.client_secret, &self.redirect).await?;
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = State { client, fetched_at: Instant::now() };
        Ok(true)
    }

    /// Metadata yang masih segar. Bila IdP gagal dihubungi, yang lama tetap dipakai sampai
    /// `METADATA_MAX_STALE`: gangguan sesaat di endpoint discovery tidak boleh mematikan SSO.
    async fn fresh_client(&self) -> Result<Client, ArgusErr> {
        let (client, fetched_at) = self.client();
        if fetched_at.elapsed() < self.max_age {
            return Ok(client);
        }
        let refreshed = self.refresh(fetched_at).await;
        let (client, fetched_at) = self.client();
        if fetched_at.elapsed() < self.max_stale {
            if refreshed.is_err() {
                tracing::warn!("OIDC discovery failed; using cached provider metadata");
            }
            return Ok(client);
        }
        Err(refreshed.err().unwrap_or(ArgusErr::UNAVAILABLE))
    }

    /// Mengembalikan `(authorization_url, session)`. Konsumen wajib menyimpan `session`
    /// dan memberikannya kembali saat callback.
    ///
    /// Metadata diperbarui di sini juga: bila alamat login IdP pindah, tidak ada callback yang akan
    /// memicu pembaruannya.
    ///
    /// `reauth` meminta IdP memverifikasi user sekali lagi. Google tidak mendukungnya: di sana user
    /// hanya diminta memilih akun, dan `auth_time` (bila diaktifkan di Google Auth Platform)
    /// menunjukkan kapan ia terakhir login.
    pub async fn authorization_url(&self, reauth: bool) -> Result<(String, OidcSession), ArgusErr> {
        let client = self.fresh_client().await?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("openid".into()))
            .add_scope(Scope::new("email".into()))
            .add_scope(Scope::new("profile".into()))
            .set_pkce_challenge(challenge);
        if reauth && self.issuer.url().as_str().trim_end_matches('/') == GOOGLE_ISSUER {
            request = request
                .add_prompt(CoreAuthPrompt::SelectAccount)
                .add_extra_param("claims", r#"{"id_token":{"auth_time":{"essential":true}}}"#);
        } else if reauth {
            request = request.add_prompt(CoreAuthPrompt::Login).set_max_age(Duration::ZERO);
        }
        let (url, csrf, nonce) = request.url();

        Ok((
            url.to_string(),
            OidcSession {
                csrf_state: csrf.secret().to_owned(),
                nonce: nonce.secret().to_owned(),
                pkce_verifier: verifier.secret().to_owned(),
            },
        ))
    }

    /// Tukar authorization code dengan identitas terverifikasi.
    /// Verifikasi `state` CSRF dilakukan pemanggil.
    pub async fn exchange_code(
        &self,
        code: &str,
        session: &OidcSession,
    ) -> Result<OidcUser, ArgusErr> {
        let token_response = self
            .fresh_client()
            .await?
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|_| ArgusErr::operation_ori("OIDC provider has no token endpoint"))?
            .set_pkce_verifier(PkceCodeVerifier::new(session.pkce_verifier.clone()))
            .request_async(&self.http)
            .await
            .map_err(map_token_error)?;

        let id_token = token_response.id_token().ok_or(ArgusErr::UNAUTHENTICATED)?;
        let nonce = Nonce::new(session.nonce.clone());

        let hd = hosted_domain(&id_token.to_string());
        let (client, seen) = self.client();
        let verified = id_token
            .claims(&client.id_token_verifier(), &nonce)
            .map(|c| extract_user(c, hd.clone()));

        match verified {
            Ok(user) => Ok(user),
            Err(e) if is_key_error(&e) => {
                // Kemungkinan rotasi kunci IdP: ambil JWKS baru lalu coba sekali lagi.
                if !self.refresh(seen).await? {
                    return Err(ArgusErr::UNAUTHENTICATED);
                }
                let (client, _) = self.client();
                id_token
                    .claims(&client.id_token_verifier(), &nonce)
                    .map(|c| extract_user(c, hd.clone()))
                    .map_err(|_| ArgusErr::UNAUTHENTICATED)
            }
            Err(_) => Err(ArgusErr::UNAUTHENTICATED),
        }
    }
}

/// Metadata/JWKS lewat HTTP polos bisa di-MITM (ID token palsu); HTTP hanya untuk loopback.
pub(super) fn require_https_or_loopback(url: &openidconnect::url::Url, what: &str) -> Result<(), ArgusErr> {
    use openidconnect::url::Host;
    let loopback = match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(ArgusErr::operation_ori(format!("{what} must use https (http only for loopback)"))),
    }
}

/// Baca klaim `hd` dari payload JWT. Dipakai HANYA setelah `claims()` memverifikasi tanda tangan;
/// nilainya dibuang bila verifikasi gagal.
fn hosted_domain(jwt: &str) -> Option<String> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let payload = URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1)?).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    v.get("hd")?.as_str().map(str::to_lowercase)
}

fn extract_user(claims: &openidconnect::core::CoreIdTokenClaims, hosted_domain: Option<String>) -> OidcUser {
    let email = claims
        .email()
        .map(|e| e.as_str().to_owned())
        .unwrap_or_default();
    let fullname = claims
        .name()
        .and_then(|n| n.get(None))
        .map(|n| n.as_str().to_owned())
        .unwrap_or_else(|| email.clone());

    OidcUser {
        issuer: claims.issuer().as_str().to_owned(),
        subject: claims.subject().as_str().to_owned(),
        email,
        email_verified: claims.email_verified().unwrap_or(false),
        fullname,
        hosted_domain,
        auth_context: SsoAuthContext {
            acr: claims.auth_context_ref().map(|a| a.as_str().to_owned()),
            amr: claims.auth_method_refs().into_iter().flatten().map(|a| a.as_str().to_owned()).collect(),
            auth_time: claims.auth_time().and_then(|t| jiff::Timestamp::from_second(t.timestamp()).ok()),
        },
    }
}

fn is_key_error(e: &ClaimsVerificationError) -> bool {
    matches!(
        e,
        ClaimsVerificationError::SignatureVerification(
            SignatureVerificationError::NoMatchingKey
                | SignatureVerificationError::CryptoError(_)
                | SignatureVerificationError::InvalidKey(_)
        )
    )
}

fn map_token_error<RE, T>(e: openidconnect::RequestTokenError<RE, T>) -> ArgusErr
where
    RE: std::error::Error + 'static,
    T: openidconnect::ErrorResponse + 'static,
{
    match e {
        // Code salah/kedaluwarsa/dipakai ulang => kegagalan autentikasi, bukan error server.
        openidconnect::RequestTokenError::ServerResponse(_) => ArgusErr::UNAUTHENTICATED,
        _ => ArgusErr::operation_ori("OIDC token request failed"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering::SeqCst},
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    #[derive(Default)]
    struct Idp {
        down: AtomicBool,
        discoveries: AtomicU32,
    }

    /// IdP palsu. `token_endpoint` kosong berarti di server ini juga.
    async fn idp(token_endpoint: &str) -> (Arc<Idp>, OidcConfig) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let token = if token_endpoint.is_empty() { format!("{base}/token") } else { token_endpoint.to_owned() };
        let meta = serde_json::json!({
            "issuer": base, "authorization_endpoint": format!("{base}/auth"), "token_endpoint": token,
            "jwks_uri": format!("{base}/jwks"), "response_types_supported": ["code"],
            "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"],
        })
        .to_string();
        let state = Arc::new(Idp::default());
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                let (s, meta) = (s.clone(), meta.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = c.read(&mut buf).await.unwrap_or(0);
                    let discovery = buf[..n].starts_with(b"GET /.well-known");
                    s.discoveries.fetch_add(discovery.into(), SeqCst);
                    let body = if discovery { meta } else { r#"{"keys":[]}"#.into() };
                    let status = if s.down.load(SeqCst) { "503 Down" } else { "200 OK" };
                    let head = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = c.write_all((head + &body).as_bytes()).await;
                });
            }
        });
        let mut config = OidcConfig::google("id".into(), "secret".into(), "https://app.x.io/cb".into());
        config.issuer_url = base;
        config.jwks_refresh_cooldown = Duration::ZERO;
        (state, config)
    }

    #[tokio::test]
    async fn plaintext_token_endpoint_is_rejected() {
        let (_, good) = idp("").await;
        assert!(OidcClient::new(&good).await.is_ok());
        let (_, bad) = idp("http://idp.example/token").await;
        assert!(OidcClient::new(&bad).await.is_err());
    }

    #[tokio::test]
    async fn an_idp_outage_does_not_kill_sso_until_the_metadata_is_too_old() {
        let (state, config) = idp("").await;
        let mut c = OidcClient::new(&config).await.unwrap();
        c.max_age = Duration::ZERO; // selalu perlu diperbarui
        state.down.store(true, SeqCst);
        assert!(c.fresh_client().await.is_ok());
        c.max_stale = Duration::ZERO;
        assert!(c.fresh_client().await.is_err());
        c.max_stale = METADATA_MAX_STALE;
        state.down.store(false, SeqCst);
        let before = c.client().1;
        assert!(c.fresh_client().await.is_ok() && c.client().1 > before);
    }

    #[tokio::test]
    async fn starting_a_login_also_refreshes_old_metadata() {
        let (state, config) = idp("").await;
        let mut c = OidcClient::new(&config).await.unwrap();
        c.authorization_url(false).await.unwrap();
        assert_eq!(state.discoveries.load(SeqCst), 1, "masih segar");
        c.max_age = Duration::ZERO;
        c.authorization_url(false).await.unwrap();
        assert_eq!(state.discoveries.load(SeqCst), 2);
        state.down.store(true, SeqCst);
        assert!(c.authorization_url(false).await.is_ok(), "gangguan sesaat");
        c.max_stale = Duration::ZERO;
        assert!(c.authorization_url(false).await.is_err(), "terlalu lama");
    }

    #[tokio::test]
    async fn parallel_refreshes_fetch_once() {
        let (state, config) = idp("").await;
        let c = OidcClient::new(&config).await.unwrap();
        let seen = c.client().1;
        let (a, b, d) = tokio::join!(c.refresh(seen), c.refresh(seen), c.refresh(seen));
        assert!(a.unwrap() && b.unwrap() && d.unwrap());
        assert_eq!(state.discoveries.load(SeqCst), 2, "satu saat new, satu untuk ketiganya");
    }
}
