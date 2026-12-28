use super::models::AuthUser;
use crate::errors::error::ArgusErr;

/// Trait yang diimplementasikan oleh konsumen untuk operasi user ke database.
///
/// Uji implementasinya dengan `argus::auth::testing::user_repository` (fitur `testing`).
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
///
/// # Pencabutan sesi
/// `link_identity`, `claim_unverified_with_identity`, `verify_email_with_password`,
/// `reset_password`, `change_password`, `change_email`, dan `offboard` WAJIB mencabut semua sesi
/// user (seperti `TokenStore::revoke_all_for_user`) dalam transaksi yang SAMA dengan perubahannya.
/// Argus memanggil `revoke_all_for_user` lagi sesudahnya, tetapi itu tidak cukup: bila database
/// gagal atau request dibatalkan di antaranya, kredensial sudah berganti sedangkan sesi pencuri
/// tetap hidup, dan tokennya sudah hangus sehingga tidak bisa diulang.
#[async_trait::async_trait]
pub trait UserRepository: Send + Sync + 'static {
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

    /// Cari user berdasarkan identitas SSO `(issuer, subject)`. Keduanya dicocokkan persis, termasuk
    /// huruf besar/kecil: `sub` yang hanya beda huruf adalah orang lain. Hati-hati dengan collation
    /// case-insensitive (bawaan MySQL dan SQL Server); hal yang sama berlaku untuk hash dan token.
    ///
    /// Identitas dan user WAJIB dibaca dalam SATU statement (JOIN). Bila terpisah, ganti email yang
    /// commit di antaranya menghasilkan user beremail baru lewat identitas yang sudah dilepas.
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
    /// jika akun nonaktif, user sudah punya identitas dari issuer tsb, atau email-nya bukan lagi `expected_email`
    /// (dicek di transaksi yang sama: identitas ini hanya membuktikan email tersebut).
    ///
    /// Dalam transaksi yang SAMA wajib mengosongkan `password_hash`: akun menjadi SSO-only.
    /// Tanpa ini, orang yang lebih dulu mendaftar dengan email korban (lalu korban mengeklik
    /// tautan verifikasi yang terkirim ke kotak masuknya) tetap memegang password yang sah.
    /// Semua sesi user juga dicabut di transaksi itu (lihat "Pencabutan sesi" di atas).
    async fn link_identity(
        &self,
        user_id: i64,
        expected_email: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<(), ArgusErr>;

    /// Ambil alih akun lokal yang emailnya BELUM terverifikasi, setelah pemiliknya terbukti
    /// lewat IdP (email_verified). Dalam SATU transaksi dan hanya jika akun masih belum
    /// terverifikasi: kosongkan `password_hash` (password lama tidak berlaku lagi), set
    /// `email_verified = true`, tautkan identitas `(issuer, subject)`, dan cabut semua sesi.
    /// Wajib mengembalikan error jika akun sudah terverifikasi (mencegah takeover akun sah) atau
    /// nonaktif.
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
    /// Semua sesi dicabut di transaksi yang sama.
    async fn verify_email_with_password(
        &self,
        user_id: i64,
        password_hash: &str,
    ) -> Result<bool, ArgusErr>;

    /// Reset password: set `password_hash = new_hash` DAN `email_verified = true` dalam SATU
    /// statement/transaksi, hanya jika email saat ini masih `expected_email`, `password_hash`
    /// masih `expected_hash` (boleh kosong untuk akun SSO), dan akun aktif. Identitas SSO tidak
    /// disentuh. Tanpa syarat email, tautan reset di kotak masuk LAMA tetap menang atas ganti email
    /// yang commit di antaranya.
    /// `true` jika baris berubah. Pembanding `expected_hash` inilah yang membuat dua token reset
    /// yang dipakai bersamaan tidak bisa sama-sama berhasil. Semua sesi dicabut di transaksi yang sama.
    async fn reset_password(
        &self,
        user_id: i64,
        expected_email: &str,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<bool, ArgusErr>;

    /// Seperti `reset_password`, termasuk pencabutan semua sesi, tetapi tanpa syarat email dan status
    /// verifikasinya TIDAK berubah.
    async fn change_password(
        &self,
        user_id: i64,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<bool, ArgusErr>;

    /// Perbarui hash dari password yang SAMA (parameter Argon2 baru) saat login, bersyarat pada
    /// `expected_hash` dan akun aktif. Sesi JANGAN dicabut: password-nya tidak berganti.
    async fn replace_password_hash(
        &self,
        user_id: i64,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<bool, ArgusErr>;

    /// Ganti email dan set `email_verified = true`, hanya jika email saat ini masih
    /// `expected_email`, `password_hash` masih `expected_hash`, dan akun aktif. `true` jika baris berubah.
    ///
    /// Email baru yang dipakai akun lain harus menjadi error, KECUALI akun itu aktif dan belum
    /// terverifikasi: hapus akun itu (seperti menghapus user, sesinya ikut dicabut) dalam transaksi yang
    /// SAMA. Kalau tidak, siapa pun bisa memblokir sebuah alamat dengan mendaftarkannya. Bila penggantian
    /// emailnya batal, akun itu tidak boleh berubah.
    ///
    /// Dalam transaksi yang SAMA hapus semua identitas SSO user dan cabut semua sesinya. Identitas
    /// itu milik pemegang email lama: bila dibiarkan, ia tetap bisa masuk ke akun ini lewat SSO.
    async fn change_email(
        &self,
        user_id: i64,
        expected_email: &str,
        expected_hash: &str,
        new_email: &str,
    ) -> Result<bool, ArgusErr>;

    /// Orangnya keluar: dalam SATU transaksi set `is_active = false` dan kosongkan `password_hash`,
    /// lalu cabut sesi dan hapus faktor MFA bila berada di database yang sama. Baris user dan
    /// identitas SSO TIDAK dihapus, supaya akun SSO-nya tetap ditolak. Idempoten: `true` selama
    /// user ada.
    async fn offboard(&self, user_id: i64) -> Result<bool, ArgusErr>;
}
