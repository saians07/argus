use jiff::Timestamp;

use super::models::StoredToken;
use crate::errors::error::ArgusErr;

/// Trait untuk menyimpan dan mencabut refresh token.
///
/// Nilai `token` yang diterima trait ini adalah hash SHA-256 (hex) dari refresh
/// token, bukan token mentah — storage tidak pernah melihat bearer token asli.
///
/// # Kontrak
/// - **Family** = satu sesi login. Dibuat oleh `store()` pertama dan membawa batas umur
///   absolut `family_expires_at` yang tidak berubah selama rotasi.
/// - **Pencabutan family harus persisten** (tombstone), bukan sekadar menandai token yang ada:
///   `is_family_revoked` harus tetap `true` setelah `revoke_family`/`revoke_all_for_user`.
///   Argus memeriksanya SESUDAH `store()` untuk menutup race antara logout dan refresh.
/// - **Retensi**: baris token dan family yang sudah dicabut/dipakai WAJIB disimpan minimal
///   sampai `family_expires_at`; deteksi reuse bergantung padanya. Purge hanya untuk family
///   yang `family_expires_at`-nya sudah lewat.
///
/// Implementasikan menggunakan Iris atau storage lain sesuai kebutuhan, lalu uji dengan
/// `argus::auth::testing::token_store` (fitur `testing`).
#[async_trait::async_trait]
pub trait TokenStore: Send + Sync + 'static {
    /// Simpan token. Membuat family (dengan `family_expires_at`) bila belum ada; bila sudah ada,
    /// `family_expires_at` milik family tidak berubah.
    ///
    /// Error tanpa perubahan bila family itu milik user lain, atau bila `token` sudah ada: menimpanya
    /// menghapus jejak pemakaian ulang.
    async fn store(
        &self,
        user_id: i64,
        family_id: &str,
        family_expires_at: Timestamp,
        token: &str,
        expires_at: Timestamp,
    ) -> Result<(), ArgusErr>;

    /// Cari token apa pun statusnya (aktif maupun sudah dipakai/dicabut). `revoked` wajib bernilai
    /// true juga bila family-nya sudah dicabut.
    async fn find(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr>;

    /// ATOMIK: tandai token terpakai dan kembalikan datanya hanya jika token ada dan
    /// belum dicabut (mis. `UPDATE ... SET revoked_at = now() WHERE token = $1 AND
    /// revoked_at IS NULL RETURNING ...`). Dari N panggilan paralel, tepat satu yang
    /// boleh mendapat `Some`. `refresh()` mengandalkan ini untuk mencegah double-spend.
    ///
    /// Wajib menolak (`None`) token milik family yang sudah dicabut, DALAM statement yang sama
    /// (mis. `AND family_id IN (SELECT id FROM families WHERE revoked_at IS NULL)`). Tanpa ini,
    /// token yang tersimpan tepat saat pencabutan berjalan tetap bisa dipakai setelah pencabutan commit.
    async fn consume(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr>;

    /// Cabut seluruh token dalam satu family dan catat tombstone family. Family yang belum pernah
    /// disimpan boleh diabaikan: Argus baru memberikan id-nya ke klien setelah `store`.
    async fn revoke_family(&self, family_id: &str) -> Result<(), ArgusErr>;

    /// Cabut seluruh family milik user (semua sesi), beserta tombstone-nya.
    async fn revoke_all_for_user(&self, user_id: i64) -> Result<(), ArgusErr>;

    /// True jika family sudah dicabut. Family yang tidak dikenal dianggap belum dicabut.
    async fn is_family_revoked(&self, family_id: &str) -> Result<bool, ArgusErr>;

    /// True hanya jika family DIKENAL, MILIK `user_id`, belum dicabut, dan `family_expires_at` belum lewat. Berbeda
    /// dari `is_family_revoked`, family yang tidak dikenal = `false`, supaya hilangnya data sesi
    /// berarti ditolak. Wajib membaca data terbaru (primary, bukan replica atau cache).
    async fn is_family_active(&self, family_id: &str, user_id: i64) -> Result<bool, ArgusErr>;
}
