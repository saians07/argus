use std::{
    sync::RwLock,
    time::{Duration, Instant},
};

use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
    TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    reqwest,
    ClaimsVerificationError, SignatureVerificationError,
};

use super::{
    config::OidcConfig,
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

const METADATA_MAX_AGE: Duration = Duration::from_secs(60 * 60);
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
    state: RwLock<State>,
}

impl OidcClient {
    pub async fn new(config: &OidcConfig) -> Result<Self, ArgusErr> {
        let issuer = IssuerUrl::new(config.issuer_url.clone())
            .map_err(|_| ArgusErr::operation_ori("Invalid OIDC issuer URL"))?;
        let redirect = RedirectUrl::new(config.redirect_uri.clone())
            .map_err(|_| ArgusErr::operation_ori("Invalid OIDC redirect URI"))?;
        require_https_or_loopback(issuer.url(), "OIDC issuer URL")?;
        require_https_or_loopback(redirect.url(), "OIDC redirect URI")?;

        // Redirect dimatikan untuk mencegah SSRF; timeout mencegah IdP macet menahan request.
        let http = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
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

        Ok(CoreClient::from_provider_metadata(
            metadata,
            client_id.clone(),
            Some(client_secret.clone()),
        )
        .set_redirect_uri(redirect.clone()))
    }

    fn client(&self) -> Client {
        self.state.read().unwrap_or_else(|e| e.into_inner()).client.clone()
    }

    /// Ambil ulang metadata + JWKS. Dengan `force`, hanya jika refresh terakhir lebih lama dari `refresh_cooldown`.
    async fn refresh(&self, force: bool) -> Result<bool, ArgusErr> {
        {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            let age = st.fetched_at.elapsed();
            let needed = if force {
                age >= self.refresh_cooldown
            } else {
                age >= METADATA_MAX_AGE
            };
            if !needed {
                return Ok(false);
            }
        }
        let fresh = Self::discover(
            &self.http,
            &self.issuer,
            &self.client_id,
            &self.client_secret,
            &self.redirect,
        )
        .await?;
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.client = fresh;
        st.fetched_at = Instant::now();
        Ok(true)
    }

    /// Mengembalikan `(authorization_url, session)`. Konsumen wajib menyimpan `session`
    /// dan memberikannya kembali saat callback.
    pub fn authorization_url(&self) -> (String, OidcSession) {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let client = self.client();
        let (url, csrf, nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("openid".into()))
            .add_scope(Scope::new("email".into()))
            .add_scope(Scope::new("profile".into()))
            .set_pkce_challenge(challenge)
            .url();

        (
            url.to_string(),
            OidcSession {
                csrf_state: csrf.secret().to_owned(),
                nonce: nonce.secret().to_owned(),
                pkce_verifier: verifier.secret().to_owned(),
            },
        )
    }

    /// Tukar authorization code dengan identitas terverifikasi.
    /// Verifikasi `state` CSRF dilakukan pemanggil.
    pub async fn exchange_code(
        &self,
        code: &str,
        session: &OidcSession,
    ) -> Result<OidcUser, ArgusErr> {
        self.refresh(false).await?;

        let token_response = self
            .client()
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|_| ArgusErr::operation_ori("OIDC provider has no token endpoint"))?
            .set_pkce_verifier(PkceCodeVerifier::new(session.pkce_verifier.clone()))
            .request_async(&self.http)
            .await
            .map_err(map_token_error)?;

        let id_token = token_response.id_token().ok_or(ArgusErr::UNAUTHENTICATED)?;
        let nonce = Nonce::new(session.nonce.clone());

        let hd = hosted_domain(&id_token.to_string());
        let client = self.client();
        let verified = id_token
            .claims(&client.id_token_verifier(), &nonce)
            .map(|c| extract_user(c, hd.clone()));

        match verified {
            Ok(user) => Ok(user),
            Err(e) if is_key_error(&e) => {
                // Kemungkinan rotasi kunci IdP: ambil JWKS baru lalu coba sekali lagi.
                if !self.refresh(true).await? {
                    return Err(ArgusErr::UNAUTHENTICATED);
                }
                let client = self.client();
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
