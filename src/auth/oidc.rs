use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, RedirectUrl, Scope,
    TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    reqwest::async_http_client,
};

use super::{config::OidcConfig, models::OidcUser};
use crate::errors::error::ArgusErr;

pub(super) struct OidcClient {
    client: CoreClient,
}

impl OidcClient {
    pub async fn new(config: &OidcConfig) -> Result<Self, ArgusErr> {
        let issuer = IssuerUrl::new(config.issuer_url.clone())
            .map_err(|e| ArgusErr::operation_ori(format!("Invalid OIDC issuer URL: {e}")))?;

        let metadata = CoreProviderMetadata::discover_async(issuer, async_http_client)
            .await
            .map_err(|e| ArgusErr::operation_ori(format!("Failed to discover OIDC provider: {e}")))?;

        let redirect = RedirectUrl::new(config.redirect_uri.clone())
            .map_err(|e| ArgusErr::operation_ori(format!("Invalid redirect URI: {e}")))?;

        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(config.client_id.clone()),
            Some(ClientSecret::new(config.client_secret.clone())),
        )
        .set_redirect_uri(redirect);

        Ok(Self { client })
    }

    /// Mengembalikan `(authorization_url, csrf_state, nonce)`.
    /// Konsumen wajib menyimpan `csrf_state` dan `nonce` di session/cookie
    /// untuk diverifikasi saat callback.
    pub fn authorization_url(&self) -> (String, String, String) {
        let (url, csrf, nonce) = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("email".into()))
            .add_scope(Scope::new("profile".into()))
            .url();

        (
            url.to_string(),
            csrf.secret().to_owned(),
            nonce.secret().to_owned(),
        )
    }

    /// Tukar authorization code dengan data user.
    /// `nonce` harus sesuai dengan yang dikembalikan oleh `authorization_url`.
    pub async fn exchange_code(&self, code: &str, nonce: &str) -> Result<OidcUser, ArgusErr> {
        let token_response = self
            .client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .request_async(async_http_client)
            .await
            .map_err(|e| ArgusErr::operation_ori(format!("Failed to exchange OIDC code: {e}")))?;

        let id_token = token_response
            .id_token()
            .ok_or_else(|| ArgusErr::operation_ori("Missing ID token in OIDC response"))?;

        let claims = id_token
            .claims(&self.client.id_token_verifier(), &Nonce::new(nonce.to_owned()))
            .map_err(|e| ArgusErr::operation_ori(format!("Failed to verify ID token: {e}")))?;

        let email = claims
            .email()
            .map(|e| e.to_string())
            .ok_or_else(|| ArgusErr::operation_ori("Missing email in OIDC claims"))?;

        let fullname = claims
            .name()
            .and_then(|n| n.get(None))
            .map(|n| n.to_string())
            .unwrap_or_else(|| email.clone());

        Ok(OidcUser { email, fullname })
    }
}
