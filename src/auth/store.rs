use chrono::{DateTime, Utc};

use super::models::StoredToken;
use crate::errors::error::ArgusErr;

/// Trait untuk menyimpan dan mencabut refresh token.
///
/// Implementasikan menggunakan Iris atau storage lain sesuai kebutuhan.
///
/// Contoh implementasi in-memory (hanya untuk development):
/// ```ignore
/// use std::sync::Mutex;
/// use std::collections::HashMap;
/// use argus::auth::{TokenStore, StoredToken};
///
/// struct InMemoryTokenStore(Mutex<HashMap<String, StoredToken>>);
///
/// #[async_trait::async_trait]
/// impl TokenStore for InMemoryTokenStore {
///     async fn store(&self, user_id: i64, token: &str, expires_at: DateTime<Utc>) -> Result<(), ArgusErr> {
///         self.0.lock().unwrap().insert(token.to_string(), StoredToken { user_id, token: token.to_string(), expires_at });
///         Ok(())
///     }
///     // ...
/// }
/// ```
#[async_trait::async_trait]
pub trait TokenStore: Send + Sync {
    async fn store(
        &self,
        user_id: i64,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ArgusErr>;

    async fn find(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr>;

    async fn revoke(&self, token: &str) -> Result<(), ArgusErr>;
}
