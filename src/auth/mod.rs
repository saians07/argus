pub mod authenticator;
pub mod breach;
pub mod config;
pub mod mfa;
pub mod models;
pub mod rate_limit;
pub mod repository;
pub mod store;
#[cfg(feature = "testing")]
pub mod testing;

mod jwt;
mod oidc;
mod password;

pub use authenticator::{ArgusAuth, normalize_email};
pub use breach::{BreachedPasswordChecker, HibpChecker};
pub use config::{AlertHook, AuthConfig, JwtAlgorithm, JwtConfig, OidcConfig, PasswordPolicy, VerificationKey};
pub use mfa::{
    LoginOutcome, MfaChallenge, MfaConfig, MfaEnrolled, MfaFactor, MfaKind, MfaProof, MfaRecord,
    MfaResponse, MfaStatus, MfaStore, PasskeyEnrollment, RecoveryCodesRenewed, TotpEnrollment,
};
pub use models::{
    AuthUser, Claims, EmailChanged, EmailProof, OidcReauth, OidcSession, PasswordReset, Reauth, Registration, SecurityAlert, SsoAuthContext, SsoLogin, SsoOutcome,
    StoredToken, TokenPair,
};
pub use rate_limit::{ClientBan, Limit, PERMANENT_BAN, MemoryRateLimiter, RateLimiter, RateLimits};
pub use repository::UserRepository;
pub use store::TokenStore;
