use chrono::{DateTime, Utc};

use super::models::StoredToken;
use crate::errors::error::ArgusErr;

/// Trait untuk menyimpan dan mencabut refresh token.
///
/// Nilai `token` yang diterima trait ini adalah hash SHA-256 (hex) dari refresh
/// token, bukan token mentah — storage tidak pernah melihat bearer token asli.
///
/// Implementasikan menggunakan Iris atau storage lain sesuai kebutuhan.
#[async_trait::async_trait]
pub trait TokenStore: Send + Sync {
    async fn store(
        &self,
        user_id: i64,
        family_id: &str,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ArgusErr>;

    /// Cari token apa pun statusnya (aktif maupun sudah dipakai/dicabut).
    async fn find(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr>;

    /// ATOMIK: tandai token terpakai dan kembalikan datanya hanya jika token ada dan
    /// belum dicabut (mis. `UPDATE ... SET revoked_at = now() WHERE token = $1 AND
    /// revoked_at IS NULL RETURNING ...`). Dari N panggilan paralel, tepat satu yang
    /// boleh mendapat `Some`. `refresh()` mengandalkan ini untuk mencegah double-spend.
    async fn consume(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr>;

    /// Cabut seluruh token dalam satu family (satu sesi login).
    async fn revoke_family(&self, family_id: &str) -> Result<(), ArgusErr>;

    /// Cabut seluruh token milik user (semua sesi), mis. saat user dinonaktifkan.
    async fn revoke_all_for_user(&self, user_id: i64) -> Result<(), ArgusErr>;
}
