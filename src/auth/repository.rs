use super::models::AuthUser;
use crate::errors::error::ArgusErr;

/// Trait yang diimplementasikan oleh konsumen untuk operasi user ke database.
///
/// Contoh implementasi menggunakan Iris:
/// ```ignore
/// use argus::auth::{UserRepository, AuthUser};
///
/// struct IrisUserRepository(iris::Iris);
///
/// #[async_trait::async_trait]
/// impl UserRepository for IrisUserRepository {
///     async fn find_by_email(&self, email: &str) -> Result<Option<AuthUser>, ArgusErr> {
///         let users = self.0.users().await;
///         Ok(users.find_by_email(email).await?.map(|u| AuthUser {
///             id: u.id,
///             email: u.email,
///             fullname: u.fullname,
///             is_active: u.is_active,
///             password_hash: u.password_hash,
///         }))
///     }
///     // ...
/// }
/// ```
#[async_trait::async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_id(&self, id: i64) -> Result<Option<AuthUser>, ArgusErr>;
    async fn find_by_email(&self, email: &str) -> Result<Option<AuthUser>, ArgusErr>;
    /// `password_hash` sudah dalam format Argon2id. Kosong untuk user SSO.
    async fn create(
        &self,
        email: &str,
        fullname: &str,
        password_hash: &str,
    ) -> Result<AuthUser, ArgusErr>;
}
