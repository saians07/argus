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
///             email_verified: u.email_verified_at.is_some(),
///         }))
///     }
///     // ...
/// }
/// ```
#[async_trait::async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_id(&self, id: i64) -> Result<Option<AuthUser>, ArgusErr>;
    async fn find_by_email(&self, email: &str) -> Result<Option<AuthUser>, ArgusErr>;
    /// Registrasi email/password. `password_hash` berformat Argon2id.
    /// User yang dibuat WAJIB berstatus `email_verified = false`.
    /// Email sudah dinormalisasi (trim + lowercase) oleh Argus; implementasi harus
    /// menjaga keunikan email dan mengembalikan error jika sudah ada.
    ///
    /// Keunikan harus sejalan dengan `find_by_email`: email yang tidak ditemukan harus bisa
    /// didaftarkan. Dengan soft delete, buat unik hanya untuk baris yang belum dihapus; kalau
    /// tidak, `register` menjadi error dan membocorkan akun yang pernah ada. Hal yang sama
    /// berlaku untuk `find_by_identity` dan identitas SSO.
    async fn create(
        &self,
        email: &str,
        fullname: &str,
        password_hash: &str,
    ) -> Result<AuthUser, ArgusErr>;

    /// Cari user berdasarkan identitas SSO `(issuer, subject)`.
    async fn find_by_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<AuthUser>, ArgusErr>;

    /// Buat user baru dari SSO beserta identitasnya dalam SATU transaksi.
    /// `password_hash` kosong dan `email_verified = true` (email sudah dibuktikan IdP).
    async fn create_with_identity(
        &self,
        email: &str,
        fullname: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<AuthUser, ArgusErr>;

    /// Tautkan identitas SSO ke user yang sudah ada. Implementasi wajib menjaga
    /// `UNIQUE(issuer, subject)` dan `UNIQUE(user_id, issuer)`, serta mengembalikan error
    /// jika user sudah punya identitas dari issuer tsb.
    ///
    /// Dalam transaksi yang SAMA wajib mengosongkan `password_hash`: akun menjadi SSO-only.
    /// Tanpa ini, orang yang lebih dulu mendaftar dengan email korban (lalu korban mengeklik
    /// tautan verifikasi yang terkirim ke kotak masuknya) tetap memegang password yang sah.
    async fn link_identity(
        &self,
        user_id: i64,
        issuer: &str,
        subject: &str,
    ) -> Result<(), ArgusErr>;

    /// Ambil alih akun lokal yang emailnya BELUM terverifikasi, setelah pemiliknya terbukti
    /// lewat IdP (email_verified). Dalam SATU transaksi dan hanya jika akun masih belum
    /// terverifikasi: kosongkan `password_hash` (password lama tidak berlaku lagi), set
    /// `email_verified = true`, dan tautkan identitas `(issuer, subject)`.
    /// Wajib mengembalikan error jika akun sudah terverifikasi (mencegah takeover akun sah).
    async fn claim_unverified_with_identity(
        &self,
        user_id: i64,
        issuer: &str,
        subject: &str,
    ) -> Result<(), ArgusErr>;

    /// Selesaikan verifikasi email: set `password_hash` ke nilai baru DAN `email_verified = true`
    /// dalam SATU statement/transaksi, hanya jika akun masih belum terverifikasi dan aktif.
    ///
    /// Password lama wajib tertimpa: ia dibuat oleh pendaftar yang belum tentu pemilik email.
    /// `true` jika baris berubah; `false` jika tidak (sudah terverifikasi, nonaktif, atau tidak
    /// ada), tanpa mengubah apa pun. Inilah yang membuat token verifikasi sekali pakai.
    async fn verify_email_with_password(
        &self,
        user_id: i64,
        password_hash: &str,
    ) -> Result<bool, ArgusErr>;

    /// Reset password: set `password_hash = new_hash` DAN `email_verified = true` dalam SATU
    /// statement/transaksi, hanya jika `password_hash` saat ini masih `expected_hash` (boleh
    /// kosong untuk akun SSO) dan akun aktif. Identitas SSO tidak disentuh.
    /// `true` jika baris berubah. Pembanding `expected_hash` inilah yang membuat dua token reset
    /// yang dipakai bersamaan tidak bisa sama-sama berhasil.
    async fn reset_password(
        &self,
        user_id: i64,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<bool, ArgusErr>;

    /// Seperti `reset_password` (bersyarat pada `expected_hash` dan akun aktif), tetapi status
    /// verifikasi email TIDAK berubah. Dipakai untuk ganti password dan rehash saat login.
    async fn replace_password_hash(
        &self,
        user_id: i64,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<bool, ArgusErr>;

    /// Ganti email dan set `email_verified = true` dalam SATU statement/transaksi, hanya jika email
    /// saat ini masih `expected_email` dan akun aktif. Email baru yang sudah dipakai akun lain
    /// harus menjadi error. `true` jika baris berubah.
    async fn change_email(
        &self,
        user_id: i64,
        expected_email: &str,
        new_email: &str,
    ) -> Result<bool, ArgusErr>;

    /// Orangnya keluar: dalam SATU transaksi set `is_active = false` dan kosongkan `password_hash`,
    /// lalu cabut sesi dan hapus faktor MFA bila berada di database yang sama. Baris user dan
    /// identitas SSO TIDAK dihapus, supaya akun SSO-nya tetap ditolak. Idempoten: `true` selama
    /// user ada.
    async fn offboard(&self, user_id: i64) -> Result<bool, ArgusErr>;
}
