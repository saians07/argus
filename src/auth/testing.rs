//! Tes kontrak untuk implementasi `UserRepository`, `TokenStore`, `MfaStore`, dan `RateLimiter`.
//!
//! Keamanan `ArgusAuth` bergantung pada aturan yang tidak bisa dipaksakan oleh compiler, misalnya
//! "ganti password mencabut semua sesi" dan "refresh token hanya bisa dipakai sekali". Setiap storage
//! wajib lolos fungsi-fungsi di sini, dijalankan terhadap database SUNGGUHAN yang dipakai di produksi.
//!
//! Aktifkan hanya untuk tes:
//! ```toml
//! [dev-dependencies]
//! argus = { path = "path/to/argus", features = ["testing"] }
//! ```
//! ```ignore
//! #[tokio::test]
//! async fn kontrak_argus() {
//!     let (users, tokens, mfa) = (Arc::new(my_users()), Arc::new(my_tokens()), Arc::new(my_mfa()));
//!     argus::auth::testing::user_repository(users.clone(), tokens.clone()).await;
//!     argus::auth::testing::token_store(users.clone(), tokens).await;
//!     argus::auth::testing::mfa_store(users.clone(), mfa.clone()).await;
//!     argus::auth::testing::offboard_removes_mfa(users, mfa).await;
//!     argus::auth::testing::rate_limiter(Arc::new(my_limiter())).await;
//! }
//! ```
//!
//! Pelanggaran menjadi panic yang menyebut aturannya. Fungsi-fungsi ini MENULIS data dan tidak
//! menghapusnya, jadi pakai database sekali pakai. Setiap panggilan memakai email dan id acak,
//! sehingga aman dijalankan berulang atau paralel di database yang sama.
//!
//! # Yang tidak bisa dibuktikan di sini
//! - Bahwa perubahan dan pencabutan sesinya berada di SATU transaksi. Yang diuji: metode itu
//!   mencabut sesi sendiri, dan metode yang gagal tidak mengubah apa pun. Kegagalan database di
//!   tengah jalan tetap harus diperiksa lewat review.
//! - Bahwa pembacaan memakai primary, bukan replica atau cache yang tertinggal.
//! - Retensi baris saat purge, karena purge bukan bagian dari trait.

use std::{
    collections::HashSet,
    fmt::Debug,
    future::Future,
    sync::Arc,
    time::Duration,
};

use jiff::{SignedDuration, Timestamp};
use tokio::sync::Barrier;

use super::{
    AuthUser, MfaKind, MfaRecord, MfaStore, PERMANENT_BAN, RateLimiter, TokenStore, UserRepository,
    authenticator::{limit_key, random_string, sha256_hex},
};
use crate::errors::error::ArgusErr;

/// Pemanggil paralel per percobaan.
const CALLERS: usize = 8;
/// Percobaan per uji balapan; satu percobaan saja sering lolos karena kebetulan.
const ROUNDS: usize = 5;

const ISSUER: &str = "https://idp.contract.test";
const OTHER_ISSUER: &str = "https://idp-lain.contract.test";

#[track_caller]
fn ok<T>(what: &str, r: Result<T, ArgusErr>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} mengembalikan error: {e:?}"),
    }
}

#[track_caller]
fn some<T>(what: &str, r: Result<Option<T>, ArgusErr>) -> T {
    ok(what, r).unwrap_or_else(|| panic!("{what} mengembalikan None"))
}

/// Jalankan semuanya bersamaan, dilepas serentak.
async fn race<T, F>(calls: Vec<F>) -> Vec<T>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let start = Arc::new(Barrier::new(calls.len()));
    let tasks: Vec<_> = calls
        .into_iter()
        .map(|call| {
            let start = start.clone();
            tokio::spawn(async move {
                start.wait().await;
                call.await
            })
        })
        .collect();
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.expect("implementasi storage panic"));
    }
    out
}

/// Yang kalah boleh `Ok(false)` atau `Err` (mis. serialization failure), asal pemenangnya tepat satu.
#[track_caller]
fn one_winner<T: Debug>(rule: &str, results: &[Result<T, ArgusErr>], won: impl Fn(&T) -> bool) {
    let winners = results.iter().filter(|r| r.as_ref().is_ok_and(&won)).count();
    assert_eq!(winners, 1, "{rule}: dari {} panggilan paralel harus tepat satu yang berhasil: {results:?}", results.len());
}

struct Ctx {
    users: Arc<dyn UserRepository>,
    tokens: Option<Arc<dyn TokenStore>>,
    tag: String,
}

impl Ctx {
    fn new(users: Arc<dyn UserRepository>, tokens: Option<Arc<dyn TokenStore>>) -> Self {
        Self { users, tokens, tag: random_string(12).to_lowercase() }
    }

    fn tokens(&self) -> &Arc<dyn TokenStore> {
        self.tokens.as_ref().expect("Ctx dibuat dengan TokenStore")
    }

    fn mail(&self, name: &str) -> String {
        format!("{name}-{}@contract.test", self.tag)
    }

    fn subject(&self, name: &str) -> String {
        format!("Sub-{name}-{}", self.tag)
    }

    fn family(&self, name: &str) -> String {
        format!("{name}-{}", self.tag)
    }

    /// Sama seperti yang diterima storage dari Argus: SHA-256 dalam hex.
    fn token(&self, name: &str) -> String {
        sha256_hex(&self.family(name))
    }

    async fn user(&self, name: &str, hash: &str) -> AuthUser {
        ok("create", self.users.create(&self.mail(name), "Nama", hash).await)
    }

    async fn get(&self, id: i64) -> AuthUser {
        some("find_by_id", self.users.find_by_id(id).await)
    }

    async fn identity(&self, issuer: &str, name: &str) -> Option<i64> {
        ok("find_by_identity", self.users.find_by_identity(issuer, &self.subject(name)).await).map(|u| u.id)
    }

    /// Sesi baru: satu family berisi satu token, keduanya bernama `name`.
    async fn session(&self, user_id: i64, name: &str) {
        self.add_token(user_id, name, name).await;
    }

    async fn add_token(&self, user_id: i64, family: &str, token: &str) {
        let now = Timestamp::now();
        let stored = self
            .tokens()
            .store(
                user_id,
                &self.family(family),
                now + SignedDuration::from_hours(30 * 24),
                &self.token(token),
                now + SignedDuration::from_hours(7 * 24),
            )
            .await;
        ok("store", stored);
    }

    async fn assert_alive(&self, name: &str, rule: &str) {
        let (family, t) = (self.family(name), self.tokens());
        let stored = some("find", t.find(&self.token(name)).await);
        assert!(ok("is_family_active", t.is_family_active(&family, stored.user_id).await), "{rule}: is_family_active = false");
        assert!(!ok("is_family_revoked", t.is_family_revoked(&family).await), "{rule}: is_family_revoked = true");
        assert!(!stored.revoked, "{rule}: find().revoked = true");
    }

    async fn assert_revoked(&self, name: &str, rule: &str) {
        let (family, t) = (self.family(name), self.tokens());
        let stored = some("find", t.find(&self.token(name)).await);
        assert!(!ok("is_family_active", t.is_family_active(&family, stored.user_id).await), "{rule}: is_family_active masih true");
        assert!(ok("is_family_revoked", t.is_family_revoked(&family).await), "{rule}: is_family_revoked masih false");
        assert!(stored.revoked, "{rule}: find().revoked masih false");
        let consumed = ok("consume", t.consume(&self.token(name)).await);
        assert!(consumed.is_none(), "{rule}: refresh token-nya masih bisa dipakai");
    }

    async fn assert_password(&self, id: i64, hash: &str, verified: bool, rule: &str) {
        let u = self.get(id).await;
        assert_eq!(u.password_hash, hash, "{rule}: password_hash");
        assert_eq!(u.email_verified, verified, "{rule}: email_verified");
    }
}

/// Bentuk hash yang dikirim Argus (PHC string), beda untuk tiap `name`.
fn phc(name: &str) -> String {
    format!("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$Hash{name}")
}

/// Kontrak [`UserRepository`], termasuk pencabutan sesi yang harus dilakukannya sendiri di `tokens`.
pub async fn user_repository(users: Arc<dyn UserRepository>, tokens: Arc<dyn TokenStore>) {
    let c = Ctx::new(users, Some(tokens));

    // Tidak boleh tersentuh oleh perubahan apa pun pada user lain.
    let bystander = ok(
        "create_with_identity",
        c.users.create_with_identity(&c.mail("bystander"), "B", ISSUER, &c.subject("bystander")).await,
    );
    assert!(ok("reset_password", c.users.reset_password(bystander.id, &bystander.email, "", &phc("B")).await), "reset_password: akun SSO tanpa password (expected_hash kosong) harus bisa membuat password");
    c.session(bystander.id, "bystander").await;

    registration(&c).await;
    sso_accounts(&c).await;
    email_verification(&c).await;
    claiming(&c).await;
    passwords(&c).await;
    email_change(&c).await;
    offboarding(&c).await;
    races(&c).await;

    let rule = "perubahan pada satu user tidak boleh mengenai user lain";
    c.assert_password(bystander.id, &phc("B"), true, rule).await;
    c.assert_alive("bystander", rule).await;
    let b = c.get(bystander.id).await;
    assert!(b.is_active && b.email == c.mail("bystander"), "{rule}");
    assert_eq!(c.identity(ISSUER, "bystander").await, Some(bystander.id), "{rule}: identitas SSO hilang");
}

async fn registration(c: &Ctx) {
    let u = c.user("daftar", &phc("1")).await;
    assert!(u.id > 0, "create: id harus positif");
    assert!(!u.email_verified, "create: email_verified harus false, kepemilikan email belum terbukti");
    assert!(u.is_active, "create: user baru harus aktif");
    assert_eq!((u.email.as_str(), u.fullname.as_str()), (c.mail("daftar").as_str(), "Nama"), "create: data yang dikembalikan");
    c.assert_password(u.id, &phc("1"), false, "create").await;

    let upper = c.mail("daftar").to_uppercase();
    let found = some("find_by_email dengan huruf besar", c.users.find_by_email(&upper).await);
    assert_eq!(found.id, u.id, "find_by_email: huruf besar/kecil tidak boleh dibedakan");
    for mail in [c.mail("daftar"), upper] {
        assert!(c.users.create(&mail, "X", &phc("2")).await.is_err(), "create: email yang sudah dipakai harus error (huruf besar/kecil tidak dibedakan)");
    }
    c.assert_password(u.id, &phc("1"), false, "create yang gagal tidak boleh mengubah akun lama").await;

    assert!(ok("find_by_email", c.users.find_by_email(&c.mail("tidak-ada")).await).is_none(), "find_by_email: email yang tidak ada harus None");
    assert!(ok("find_by_id", c.users.find_by_id(u.id + 1_000_000).await).is_none(), "find_by_id: id yang tidak ada harus None");
}

async fn sso_accounts(c: &Ctx) {
    let mail = c.mail("sso");
    let u = ok("create_with_identity", c.users.create_with_identity(&mail, "S", ISSUER, &c.subject("sso")).await);
    assert!(u.email_verified && u.is_active, "create_with_identity: email_verified dan is_active harus true");
    assert!(u.password_hash.is_empty(), "create_with_identity: password_hash harus kosong");
    assert_eq!(c.identity(ISSUER, "sso").await, Some(u.id), "find_by_identity: identitas baru tidak ditemukan");
    assert_eq!(c.identity(OTHER_ISSUER, "sso").await, None, "find_by_identity: issuer harus ikut dicocokkan");
    let lower = c.subject("sso").to_lowercase();
    let other_case = ok("find_by_identity", c.users.find_by_identity(ISSUER, &lower).await);
    assert!(other_case.is_none(), "find_by_identity: subject harus dicocokkan persis, termasuk huruf besar/kecil");

    let rule = "create_with_identity yang gagal tidak boleh meninggalkan apa pun";
    let dup = c.users.create_with_identity(&c.mail("sso-gagal"), "S", ISSUER, &c.subject("sso")).await;
    assert!(dup.is_err(), "create_with_identity: identitas yang sudah dipakai harus error");
    assert!(ok("find_by_email", c.users.find_by_email(&c.mail("sso-gagal")).await).is_none(), "{rule}: user tertinggal");
    let taken = c.users.create_with_identity(&mail.to_uppercase(), "S", ISSUER, &c.subject("sso-gagal")).await;
    assert!(taken.is_err(), "create_with_identity: email yang sudah dipakai harus error");
    assert_eq!(c.identity(ISSUER, "sso-gagal").await, None, "{rule}: identitas tertinggal");

    // penautan
    let a = c.user("taut", &phc("1")).await;
    c.session(a.id, "taut-1").await;
    let rule = "link_identity yang gagal tidak boleh mengubah apa pun";
    assert!(c.users.link_identity(a.id, &a.email, ISSUER, &c.subject("sso")).await.is_err(), "link_identity: UNIQUE(issuer, subject) dilanggar");
    c.assert_password(a.id, &phc("1"), false, rule).await;
    c.assert_alive("taut-1", rule).await;

    assert!(c.users.link_identity(a.id, &c.mail("lama"), ISSUER, &c.subject("taut")).await.is_err(), "link_identity: expected_email yang tidak cocok harus error");
    c.assert_password(a.id, &phc("1"), false, rule).await;
    c.assert_alive("taut-1", rule).await;

    ok("link_identity", c.users.link_identity(a.id, &a.email, ISSUER, &c.subject("taut")).await);
    assert_eq!(c.identity(ISSUER, "taut").await, Some(a.id), "link_identity: identitas tidak tersimpan");
    assert!(c.get(a.id).await.password_hash.is_empty(), "link_identity harus mengosongkan password_hash");
    c.assert_revoked("taut-1", "link_identity harus mencabut semua sesi").await;

    assert!(ok("reset_password", c.users.reset_password(a.id, &a.email, "", &phc("2")).await), "reset_password: akun SSO-only harus bisa membuat password lagi");
    assert_eq!(c.identity(ISSUER, "taut").await, Some(a.id), "reset_password tidak boleh melepas identitas SSO");
    c.session(a.id, "taut-2").await;
    assert!(c.users.link_identity(a.id, &a.email, ISSUER, &c.subject("taut-lain")).await.is_err(), "link_identity: UNIQUE(user_id, issuer) dilanggar");
    assert_eq!(c.identity(ISSUER, "taut-lain").await, None, "{rule}");
    c.assert_password(a.id, &phc("2"), true, rule).await;
    c.assert_alive("taut-2", rule).await;
    ok("link_identity ke issuer kedua", c.users.link_identity(a.id, &a.email, OTHER_ISSUER, &c.subject("taut")).await);
}

async fn email_verification(c: &Ctx) {
    let u = c.user("verif", &phc("pendaftar")).await;
    c.session(u.id, "verif-1").await;
    assert!(ok("verify_email_with_password", c.users.verify_email_with_password(u.id, &phc("pemilik")).await), "verify_email_with_password harus true untuk akun yang belum terverifikasi");
    c.assert_password(u.id, &phc("pemilik"), true, "verify_email_with_password harus menimpa password dan memverifikasi email").await;
    c.assert_revoked("verif-1", "verify_email_with_password harus mencabut semua sesi").await;

    let rule = "verify_email_with_password pada akun terverifikasi harus false tanpa perubahan";
    c.session(u.id, "verif-2").await;
    assert!(!ok("verify_email_with_password", c.users.verify_email_with_password(u.id, &phc("ulang")).await), "{rule}");
    c.assert_password(u.id, &phc("pemilik"), true, rule).await;
    c.assert_alive("verif-2", rule).await;
    assert!(!ok("verify_email_with_password", c.users.verify_email_with_password(u.id + 1_000_000, &phc("x")).await), "verify_email_with_password: user yang tidak ada harus false");
}

async fn claiming(c: &Ctx) {
    let u = c.user("klaim", &phc("pendaftar")).await;
    c.session(u.id, "klaim-1").await;
    let rule = "claim_unverified_with_identity yang gagal tidak boleh mengubah apa pun";
    assert!(c.users.claim_unverified_with_identity(u.id, ISSUER, &c.subject("bystander")).await.is_err(), "claim_unverified_with_identity: identitas milik user lain harus error");
    c.assert_password(u.id, &phc("pendaftar"), false, rule).await;
    c.assert_alive("klaim-1", rule).await;

    ok("claim_unverified_with_identity", c.users.claim_unverified_with_identity(u.id, ISSUER, &c.subject("klaim")).await);
    c.assert_password(u.id, "", true, "claim_unverified_with_identity harus mengosongkan password dan memverifikasi email").await;
    assert_eq!(c.identity(ISSUER, "klaim").await, Some(u.id), "claim_unverified_with_identity: identitas tidak tersimpan");
    c.assert_revoked("klaim-1", "claim_unverified_with_identity harus mencabut semua sesi").await;

    let v = c.user("klaim-sah", &phc("1")).await;
    assert!(ok("verify_email_with_password", c.users.verify_email_with_password(v.id, &phc("2")).await));
    c.session(v.id, "klaim-2").await;
    assert!(c.users.claim_unverified_with_identity(v.id, ISSUER, &c.subject("klaim-sah")).await.is_err(), "claim_unverified_with_identity: akun yang sudah terverifikasi harus error (takeover)");
    c.assert_password(v.id, &phc("2"), true, rule).await;
    assert_eq!(c.identity(ISSUER, "klaim-sah").await, None, "{rule}");
    c.assert_alive("klaim-2", rule).await;
    assert!(c.users.claim_unverified_with_identity(v.id + 1_000_000, ISSUER, &c.subject("klaim-x")).await.is_err(), "claim_unverified_with_identity: user yang tidak ada harus error");
}

async fn passwords(c: &Ctx) {
    let u = c.user("sandi", &phc("1")).await;
    c.session(u.id, "sandi-1").await;
    // hash Argon2 peka huruf: kolom dengan collation case-insensitive tidak memenuhi syarat
    for wrong in [phc("salah"), String::new(), phc("1").to_uppercase()] {
        let rule = "expected_hash yang tidak cocok harus false tanpa perubahan";
        assert!(!ok("change_password", c.users.change_password(u.id, &wrong, &phc("x")).await), "change_password: {rule}");
        assert!(!ok("reset_password", c.users.reset_password(u.id, &u.email, &wrong, &phc("x")).await), "reset_password: {rule}");
        assert!(!ok("replace_password_hash", c.users.replace_password_hash(u.id, &wrong, &phc("x")).await), "replace_password_hash: {rule}");
        c.assert_password(u.id, &phc("1"), false, rule).await;
        c.assert_alive("sandi-1", rule).await;
    }

    assert!(ok("replace_password_hash", c.users.replace_password_hash(u.id, &phc("1"), &phc("2")).await), "replace_password_hash harus true bila expected_hash cocok");
    c.assert_password(u.id, &phc("2"), false, "replace_password_hash hanya mengganti hash").await;
    c.assert_alive("sandi-1", "replace_password_hash tidak boleh mencabut sesi: password-nya sama").await;

    c.session(u.id, "sandi-2").await;
    assert!(ok("change_password", c.users.change_password(u.id, &phc("2"), &phc("3")).await), "change_password harus true bila expected_hash cocok");
    c.assert_password(u.id, &phc("3"), false, "change_password tidak boleh mengubah email_verified").await;
    c.assert_revoked("sandi-1", "change_password harus mencabut SEMUA sesi").await;
    c.assert_revoked("sandi-2", "change_password harus mencabut SEMUA sesi").await;

    c.session(u.id, "sandi-3").await;
    let rule = "reset_password: expected_email yang tidak cocok harus false tanpa perubahan";
    assert!(!ok("reset_password", c.users.reset_password(u.id, &c.mail("sandi-lama"), &phc("3"), &phc("x")).await), "{rule}");
    c.assert_password(u.id, &phc("3"), false, rule).await;
    c.assert_alive("sandi-3", rule).await;
    assert!(ok("reset_password", c.users.reset_password(u.id, &u.email, &phc("3"), &phc("4")).await), "reset_password harus true bila semua syarat cocok");
    c.assert_password(u.id, &phc("4"), true, "reset_password harus memverifikasi email").await;
    c.assert_revoked("sandi-3", "reset_password harus mencabut semua sesi").await;
}

async fn email_change(c: &Ctx) {
    let u = c.user("email", &phc("1")).await;
    ok("link_identity", c.users.link_identity(u.id, &u.email, ISSUER, &c.subject("email")).await);
    ok("link_identity", c.users.link_identity(u.id, &u.email, OTHER_ISSUER, &c.subject("email")).await);
    assert!(ok("reset_password", c.users.reset_password(u.id, &u.email, "", &phc("2")).await));
    c.session(u.id, "email-1").await;
    let (old, new) = (c.mail("email"), c.mail("email-baru"));

    let rule = "change_email yang ditolak tidak boleh mengubah apa pun";
    assert!(!ok("change_email", c.users.change_email(u.id, &c.mail("bukan"), &phc("2"), &new).await), "change_email: expected_email yang tidak cocok harus false");
    assert!(!ok("change_email", c.users.change_email(u.id, &old, &phc("salah"), &new).await), "change_email: expected_hash yang tidak cocok harus false");
    for taken in [c.mail("bystander"), c.mail("bystander").to_uppercase()] {
        assert!(c.users.change_email(u.id, &old, &phc("2"), &taken).await.is_err(), "change_email: email milik akun lain harus error (huruf besar/kecil tidak dibedakan)");
    }
    assert_eq!(c.get(u.id).await.email, old, "{rule}");
    assert_eq!(c.identity(ISSUER, "email").await, Some(u.id), "{rule}: identitas SSO hilang");
    c.assert_alive("email-1", rule).await;

    assert!(ok("change_email", c.users.change_email(u.id, &old, &phc("2"), &new).await), "change_email harus true bila semua syarat cocok");
    let now = c.get(u.id).await;
    assert_eq!(now.email, new, "change_email: email tidak berganti");
    c.assert_password(u.id, &phc("2"), true, "change_email hanya mengganti email").await;
    for issuer in [ISSUER, OTHER_ISSUER] {
        assert_eq!(c.identity(issuer, "email").await, None, "change_email harus melepas SEMUA identitas SSO: itu milik pemegang email lama");
    }
    c.assert_revoked("email-1", "change_email harus mencabut semua sesi").await;

    assert!(ok("find_by_email", c.users.find_by_email(&old).await).is_none(), "change_email: email lama masih ditemukan");
    let heir = ok("create dengan email yang sudah dilepas", c.users.create(&old, "Baru", &phc("1")).await);
    assert_ne!(heir.id, u.id, "create: email yang sudah dilepas harus menjadi akun baru");

    // akun yang belum terverifikasi: mengganti email berarti alamat barunya sudah terbukti
    let p = c.user("email-pending", &phc("1")).await;
    assert!(ok("change_email", c.users.change_email(p.id, &p.email, &phc("1"), &c.mail("email-terbukti")).await));
    c.assert_password(p.id, &phc("1"), true, "change_email harus memverifikasi email").await;

    // Alamat yang hanya dipegang akun belum terverifikasi tidak boleh terblokir.
    let squatter = c.user("email-diduduki", &phc("9")).await;
    c.session(squatter.id, "penduduk").await;
    let rule = "change_email yang batal tidak boleh menghapus pemegang alamat barunya";
    let (mine, wanted) = (c.mail("email-terbukti"), c.mail("email-diduduki"));
    let refused = c.users.change_email(p.id, &mine, &phc("salah"), &wanted).await;
    assert!(!matches!(refused, Ok(true)), "change_email: expected_hash yang tidak cocok harus false");
    let kept = ok("find_by_id", c.users.find_by_id(squatter.id).await);
    assert!(kept.is_some_and(|u| u.is_active && u.email == wanted && u.password_hash == phc("9")), "{rule}");
    c.assert_alive("penduduk", rule).await;

    let taken = c.users.change_email(p.id, &mine, &phc("1"), &wanted).await;
    assert!(matches!(taken, Ok(true)), "change_email: alamat yang hanya dipegang akun aktif belum terverifikasi harus bisa diambil: {taken:?}");
    assert_eq!(some("find_by_email", c.users.find_by_email(&wanted).await).id, p.id, "change_email: alamat yang diambil alih harus milik akun baru");
    let gone = ok("find_by_id", c.users.find_by_id(squatter.id).await);
    assert!(gone.is_none_or(|u| !u.is_active), "change_email: akun yang alamatnya diambil alih harus terhapus");
    c.assert_revoked("penduduk", "change_email harus mencabut sesi akun yang alamatnya diambil alih").await;

    let off = c.user("email-nonaktif", &phc("9")).await;
    assert!(ok("offboard", c.users.offboard(off.id).await));
    let taken = c.users.change_email(p.id, &wanted, &phc("1"), &c.mail("email-nonaktif")).await;
    assert!(taken.is_err(), "change_email: alamat milik akun nonaktif harus error, juga bila belum terverifikasi");
    assert_eq!(c.get(p.id).await.email, wanted, "change_email yang error tidak boleh mengubah apa pun");
}

async fn offboarding(c: &Ctx) {
    let u = ok("create_with_identity", c.users.create_with_identity(&c.mail("keluar"), "K", ISSUER, &c.subject("keluar")).await);
    assert!(ok("reset_password", c.users.reset_password(u.id, &u.email, "", &phc("1")).await));
    let pending = c.user("keluar-pending", &phc("1")).await;
    c.session(u.id, "keluar").await;

    for id in [u.id, pending.id] {
        for _ in 0..2 {
            assert!(ok("offboard", c.users.offboard(id).await), "offboard harus idempoten: true selama user ada");
        }
        let now = c.get(id).await;
        assert!(!now.is_active, "offboard harus menonaktifkan akun");
        assert!(now.password_hash.is_empty(), "offboard harus mengosongkan password_hash");
    }
    c.assert_revoked("keluar", "offboard harus mencabut semua sesi").await;
    assert!(!ok("offboard", c.users.offboard(u.id + 1_000_000).await), "offboard: user yang tidak ada harus false");

    let rule = "offboard harus menyimpan user dan identitas SSO-nya, supaya orangnya tetap ditolak";
    let by_sso = some("find_by_identity setelah offboard", c.users.find_by_identity(ISSUER, &c.subject("keluar")).await);
    assert!(by_sso.id == u.id && !by_sso.is_active, "{rule}");
    let by_mail = some("find_by_email setelah offboard", c.users.find_by_email(&u.email).await);
    assert!(by_mail.id == u.id && !by_mail.is_active, "{rule}");
    assert!(c.users.create(&u.email, "K", &phc("2")).await.is_err(), "{rule}: email-nya bisa didaftarkan lagi");

    let rule = "akun nonaktif harus ditolak (false) tanpa perubahan";
    assert!(!ok("reset_password", c.users.reset_password(u.id, &u.email, "", &phc("x")).await), "reset_password: {rule}");
    assert!(!ok("change_password", c.users.change_password(u.id, "", &phc("x")).await), "change_password: {rule}");
    assert!(!ok("replace_password_hash", c.users.replace_password_hash(u.id, "", &phc("x")).await), "replace_password_hash: {rule}");
    assert!(!ok("change_email", c.users.change_email(u.id, &u.email, "", &c.mail("keluar-baru")).await), "change_email: {rule}");
    assert!(!ok("verify_email_with_password", c.users.verify_email_with_password(pending.id, &phc("x")).await), "verify_email_with_password: {rule}");
    assert!(c.get(u.id).await.password_hash.is_empty(), "{rule}");

    let rule = "akun nonaktif harus error tanpa perubahan";
    assert!(c.users.link_identity(u.id, &u.email, OTHER_ISSUER, &c.subject("keluar-taut")).await.is_err(), "link_identity: {rule}");
    assert_eq!(c.identity(OTHER_ISSUER, "keluar-taut").await, None, "link_identity: {rule}");
    assert!(c.users.claim_unverified_with_identity(pending.id, ISSUER, &c.subject("keluar-klaim")).await.is_err(), "claim_unverified_with_identity: {rule}");
    assert_eq!(c.identity(ISSUER, "keluar-klaim").await, None, "claim_unverified_with_identity: {rule}");
    assert!(!c.get(pending.id).await.email_verified, "claim_unverified_with_identity: {rule}");
}

/// Aturan "hanya jika" dan UNIQUE harus tetap berlaku saat dipanggil bersamaan.
async fn races(c: &Ctx) {
    for round in 0..ROUNDS {
        let name = |s: &str| format!("balap-{s}-{round}");

        let mail = c.mail(&name("daftar"));
        let calls = (0..CALLERS).map(|_| {
            let (users, mail) = (c.users.clone(), mail.clone());
            async move { users.create(&mail, "R", &phc("1")).await.map(|u| u.id) }
        });
        one_winner("create dengan email yang sama", &race(calls.collect()).await, |_| true);

        let id = c.user(&name("sandi"), &phc("0")).await.id;
        let calls = (1..=CALLERS).map(|i| {
            let users = c.users.clone();
            async move { users.verify_email_with_password(id, &phc(&i.to_string())).await }
        });
        one_winner("verify_email_with_password (token verifikasi sekali pakai)", &race(calls.collect()).await, |v| *v);

        let AuthUser { email, password_hash: hash, .. } = c.get(id).await;
        let calls = (0..CALLERS).map(|i| {
            let (users, email, hash) = (c.users.clone(), email.clone(), hash.clone());
            async move { users.reset_password(id, &email, &hash, &phc(&format!("r{i}"))).await }
        });
        one_winner("reset_password dengan expected_hash yang sama", &race(calls.collect()).await, |v| *v);

        let hash = c.get(id).await.password_hash;
        let calls = (0..CALLERS).map(|i| {
            let (users, hash) = (c.users.clone(), hash.clone());
            async move { users.change_password(id, &hash, &phc(&format!("c{i}"))).await }
        });
        one_winner("change_password dengan expected_hash yang sama", &race(calls.collect()).await, |v| *v);

        let mut ids = Vec::new();
        for i in 0..CALLERS {
            ids.push(c.user(&name(&format!("taut{i}")), &phc("1")).await);
        }
        let subject = c.subject(&name("taut"));
        let calls = ids.iter().map(|u| {
            let (users, u, subject) = (c.users.clone(), u.clone(), subject.clone());
            async move { users.link_identity(u.id, &u.email, ISSUER, &subject).await }
        });
        one_winner("link_identity dengan identitas yang sama", &race(calls.collect()).await, |_| true);
        let winner = c.identity(ISSUER, &name("taut")).await;
        for AuthUser { id, .. } in ids {
            let wiped = c.get(id).await.password_hash.is_empty();
            assert_eq!(wiped, winner == Some(id), "link_identity yang kalah balapan tidak boleh mengosongkan password");
        }

        let id = c.user(&name("klaim"), &phc("1")).await.id;
        let calls = (0..CALLERS).map(|i| {
            let (users, subject) = (c.users.clone(), c.subject(&name(&format!("klaim{i}"))));
            async move { users.claim_unverified_with_identity(id, ISSUER, &subject).await }
        });
        one_winner("claim_unverified_with_identity pada akun yang sama", &race(calls.collect()).await, |_| true);
    }
}

/// Kontrak [`TokenStore`]. `users` dipakai untuk membuat pemilik sesi, karena storage umumnya
/// punya foreign key ke tabel user.
pub async fn token_store(users: Arc<dyn UserRepository>, tokens: Arc<dyn TokenStore>) {
    let c = Ctx::new(users, Some(tokens));
    let t = c.tokens().clone();
    let (uid, other) = (c.user("a", &phc("1")).await.id, c.user("b", &phc("1")).await.id);
    let close = |a: Timestamp, b: Timestamp| a.duration_since(b).abs() <= SignedDuration::from_secs(1);

    // store & find
    let now = Timestamp::now();
    let (exp, fam_exp) = (now + SignedDuration::from_hours(1), now + SignedDuration::from_hours(48));
    ok("store", t.store(uid, &c.family("s"), fam_exp, &c.token("s"), exp).await);
    let s = some("find", t.find(&c.token("s")).await);
    assert_eq!((s.user_id, &s.family_id, &s.token, s.revoked), (uid, &c.family("s"), &c.token("s"), false), "find: data token tidak sama dengan yang disimpan");
    assert!(close(s.expires_at, exp), "find: expires_at berubah: {} menjadi {}", exp, s.expires_at);
    assert!(close(s.family_expires_at, fam_exp), "find: family_expires_at berubah: {} menjadi {}", fam_exp, s.family_expires_at);
    ok("store", t.store(uid, &c.family("s"), fam_exp + SignedDuration::from_hours(48), &c.token("s2"), exp).await);
    for name in ["s", "s2"] {
        let got = some("find", t.find(&c.token(name)).await).family_expires_at;
        assert!(close(got, fam_exp), "store: family_expires_at ditentukan token pertama dan tidak boleh bergeser saat rotasi");
    }
    assert!(ok("find", t.find(&c.token("tidak-ada")).await).is_none(), "find: token yang tidak ada harus None");

    let rule = "store ke family milik user lain harus error tanpa perubahan";
    assert!(t.store(other, &c.family("s"), fam_exp, &c.token("asing"), exp).await.is_err(), "{rule}");
    assert!(ok("find", t.find(&c.token("asing")).await).is_none(), "{rule}");
    assert!(ok("is_family_active", t.is_family_active(&c.family("s"), uid).await), "{rule}");
    let rule = "store dengan token yang sudah ada harus error, bukan menimpa";
    assert!(t.store(other, &c.family("kembar"), fam_exp, &c.token("s"), exp).await.is_err(), "{rule}");
    let kept = some("find", t.find(&c.token("s")).await);
    assert_eq!((kept.user_id, &kept.family_id), (uid, &c.family("s")), "{rule}");

    // family yang tidak dikenal dan yang kedaluwarsa
    let unknown = c.family("tidak-ada");
    assert!(!ok("is_family_revoked", t.is_family_revoked(&unknown).await), "is_family_revoked: family tidak dikenal harus false");
    assert!(!ok("is_family_active", t.is_family_active(&unknown, uid).await), "is_family_active: family tidak dikenal harus false (gagal tertutup)");
    ok("store", t.store(uid, &c.family("lewat"), now - SignedDuration::from_secs(60), &c.token("lewat"), exp).await);
    assert!(!ok("is_family_active", t.is_family_active(&c.family("lewat"), uid).await), "is_family_active: family yang kedaluwarsa harus false");

    // consume sekali pakai
    let used = some("consume", t.consume(&c.token("s")).await);
    assert_eq!((used.user_id, &used.family_id), (uid, &c.family("s")), "consume: data token");
    assert!(close(used.family_expires_at, fam_exp), "consume: family_expires_at");
    assert!(ok("consume", t.consume(&c.token("s")).await).is_none(), "consume: token yang sudah dipakai harus None");
    assert!(ok("consume", t.consume(&c.token("tidak-ada")).await).is_none(), "consume: token yang tidak ada harus None");
    assert!(some("find setelah consume", t.find(&c.token("s")).await).revoked, "find: token yang sudah dipakai harus tetap ada dengan revoked = true (deteksi reuse)");
    assert!(!ok("is_family_active", t.is_family_active(&c.family("s"), other).await), "is_family_active: family milik user lain harus false");
    assert!(ok("is_family_active", t.is_family_active(&c.family("s"), uid).await), "consume tidak boleh mencabut family");
    assert!(!some("find", t.find(&c.token("s2")).await).revoked, "consume tidak boleh mengenai token lain di family");

    // revoke_family
    c.session(uid, "cabut").await;
    c.add_token(uid, "cabut", "cabut-2").await;
    c.session(uid, "tetap").await;
    c.session(other, "lain").await;
    for _ in 0..2 {
        ok("revoke_family", t.revoke_family(&c.family("cabut")).await);
    }
    c.assert_revoked("cabut", "revoke_family").await;
    assert!(some("find", t.find(&c.token("cabut-2")).await).revoked, "revoke_family harus mencabut semua token di family");
    assert!(ok("consume", t.consume(&c.token("cabut-2")).await).is_none(), "revoke_family harus mencabut semua token di family");
    c.assert_alive("tetap", "revoke_family tidak boleh mengenai family lain").await;
    ok("revoke_family untuk family yang tidak ada", t.revoke_family(&unknown).await);

    // Tombstone: token yang tersimpan SETELAH pencabutan tetap mati. Menolaknya juga boleh.
    let _ = t.store(uid, &c.family("cabut"), fam_exp, &c.token("telat"), exp).await;
    let rule = "token yang disimpan setelah family dicabut";
    c.assert_revoked("cabut", rule).await;
    assert!(ok("consume", t.consume(&c.token("telat")).await).is_none(), "{rule} tidak boleh bisa dipakai");
    assert!(ok("find", t.find(&c.token("telat")).await).is_none_or(|s| s.revoked), "{rule}: find().revoked harus true");

    // revoke_all_for_user
    c.session(uid, "tetap-2").await;
    ok("revoke_all_for_user", t.revoke_all_for_user(uid).await);
    c.assert_revoked("tetap", "revoke_all_for_user").await;
    c.assert_revoked("tetap-2", "revoke_all_for_user").await;
    c.assert_alive("lain", "revoke_all_for_user tidak boleh mengenai user lain").await;
    c.session(uid, "sesudah").await;
    c.assert_alive("sesudah", "login baru setelah revoke_all_for_user harus berhasil").await;

    for round in 0..ROUNDS {
        let name = format!("balap-{round}");
        c.session(uid, &name).await;
        let calls = (0..CALLERS).map(|_| {
            let (t, token) = (t.clone(), c.token(&name));
            async move { t.consume(&token).await.map(|s| s.is_some()) }
        });
        one_winner("consume (refresh token sekali pakai)", &race(calls.collect()).await, |won| *won);

        // refresh yang menyimpan token baru sambil berbalapan dengan logout
        let late = format!("telat-{round}");
        let calls = (0..2).map(|i| {
            let (t, family, token) = (t.clone(), c.family(&name), c.token(&late));
            async move {
                match i {
                    0 => t.store(uid, &family, fam_exp, &token, exp).await.map(|_| ()).or(Ok(())),
                    _ => t.revoke_family(&family).await,
                }
            }
        });
        for r in race(calls.collect()).await {
            ok("revoke_family yang berbalapan dengan store", r);
        }
        assert!(ok("consume", t.consume(&c.token(&late)).await).is_none(), "refresh yang berbalapan dengan logout meninggalkan token yang masih bisa dipakai");
    }
}

/// Kontrak [`MfaStore`].
pub async fn mfa_store(users: Arc<dyn UserRepository>, mfa: Arc<dyn MfaStore>) {
    let c = Ctx::new(users, None);
    let (uid, other) = (c.user("a", &phc("1")).await.id, c.user("b", &phc("1")).await.id);
    assert!(ok("list", mfa.list(uid).await).is_empty(), "list: user tanpa faktor harus kosong");

    let kinds = [MfaKind::Totp, MfaKind::Passkey, MfaKind::RecoveryCode];
    for kind in kinds {
        ok("insert", mfa.insert(record(&c, uid, kind.as_str(), kind)).await);
    }
    ok("insert", mfa.insert(record(&c, other, "lain", MfaKind::Totp)).await);

    let rows = ok("list", mfa.list(uid).await);
    assert_eq!(rows.len(), 3, "list harus mengembalikan semua faktor milik user, dan hanya miliknya");
    for kind in kinds {
        let want = record(&c, uid, kind.as_str(), kind);
        let got = rows.iter().find(|r| r.id == want.id).unwrap_or_else(|| panic!("list: faktor {kind:?} hilang"));
        assert!(
            got.user_id == uid && got.kind == kind && got.name == want.name && got.data == want.data,
            "list: faktor {kind:?} harus kembali persis seperti saat disimpan"
        );
        assert!(got.created_at.duration_since(want.created_at).abs() < SignedDuration::from_secs(60), "list: created_at berubah");
    }

    // id unik untuk semua user
    let data = async |user: i64, name: &str| {
        let id = c.family(name);
        ok("list", mfa.list(user).await).into_iter().find(|r| r.id == id).map(|r| r.data)
    };
    let original = record(&c, uid, "totp", MfaKind::Totp);
    for owner in [uid, other] {
        let dup = MfaRecord { user_id: owner, data: "penimpa".into(), ..original.clone() };
        assert!(mfa.insert(dup).await.is_err(), "insert: id yang sudah ada harus error, juga untuk user lain");
    }
    assert_eq!(data(uid, "totp").await.as_ref(), Some(&original.data), "insert yang gagal tidak boleh menimpa data lama");

    // replace_data
    let id = original.id.as_str();
    for wrong in ["salah".to_owned(), original.data.to_uppercase()] {
        assert!(!ok("replace_data", mfa.replace_data(id, &wrong, "x").await), "replace_data: expected yang tidak cocok harus false");
    }
    assert!(!ok("replace_data", mfa.replace_data(&c.family("tidak-ada"), "a", "b").await), "replace_data: id yang tidak ada harus false");
    assert!(ok("replace_data", mfa.replace_data(id, &original.data, "v0").await), "replace_data harus true bila expected cocok");
    assert_eq!(data(uid, "totp").await.as_deref(), Some("v0"), "replace_data: data tidak berganti");
    assert_eq!(data(uid, "passkey").await, Some(record(&c, uid, "passkey", MfaKind::Passkey).data), "replace_data tidak boleh mengenai faktor lain");
    for round in 0..ROUNDS {
        let calls = (0..CALLERS).map(|i| {
            let (mfa, id) = (mfa.clone(), original.id.clone());
            let (old, new) = (format!("v{round}"), if i == 0 { format!("w{round}") } else { format!("x{round}-{i}") });
            async move { mfa.replace_data(&id, &old, &new).await }
        });
        one_winner("replace_data (kode TOTP dan kode pemulihan sekali pakai)", &race(calls.collect()).await, |won| *won);
        let current = data(uid, "totp").await.expect("faktor hilang setelah replace_data");
        assert!(ok("replace_data", mfa.replace_data(id, &current, &format!("v{}", round + 1)).await));
    }

    // remove & remove_all
    assert!(!ok("remove", mfa.remove(other, id).await), "remove: faktor milik user lain harus false");
    assert!(data(uid, "totp").await.is_some(), "remove tidak boleh menghapus faktor milik user lain");
    assert!(ok("remove", mfa.remove(uid, id).await), "remove harus true bila ada yang terhapus");
    assert!(!ok("remove", mfa.remove(uid, id).await), "remove kedua kali harus false");
    assert_eq!(ok("list", mfa.list(uid).await).len(), 2, "remove hanya menghapus satu faktor");
    for _ in 0..2 {
        ok("remove_all", mfa.remove_all(uid).await);
    }
    assert!(ok("list", mfa.list(uid).await).is_empty(), "remove_all harus menghapus semua faktor user");
    assert_eq!(ok("list", mfa.list(other).await).len(), 1, "remove_all tidak boleh mengenai user lain");
}

/// `UserRepository::offboard` menghapus faktor MFA. Hanya berlaku bila user dan MFA berada di
/// database yang sama; bila terpisah, lewati (`ArgusAuth::offboard_user` tetap memanggil `remove_all`).
pub async fn offboard_removes_mfa(users: Arc<dyn UserRepository>, mfa: Arc<dyn MfaStore>) {
    let c = Ctx::new(users, None);
    let (uid, other) = (c.user("a", &phc("1")).await.id, c.user("b", &phc("1")).await.id);
    ok("insert", mfa.insert(record(&c, uid, "keluar", MfaKind::Totp)).await);
    ok("insert", mfa.insert(record(&c, other, "tetap", MfaKind::Totp)).await);
    assert!(ok("offboard", c.users.offboard(uid).await));
    assert!(ok("list", mfa.list(uid).await).is_empty(), "offboard harus menghapus semua faktor MFA");
    assert_eq!(ok("list", mfa.list(other).await).len(), 1, "offboard tidak boleh menghapus faktor MFA user lain");
}

fn record(c: &Ctx, user_id: i64, name: &str, kind: MfaKind) -> MfaRecord {
    MfaRecord {
        id: c.family(name),
        user_id,
        kind,
        name: "HP Budi 📱 'kerja'".into(),
        data: format!(r#"{{"secret":"AbC+/=","name":"{name}","last_step":0}}"#),
        created_at: Timestamp::now(),
    }
}

/// Kontrak [`RateLimiter`]. Butuh sekitar 2,5 detik karena menunggu satu jendela berakhir.
pub async fn rate_limiter(limiter: Arc<dyn RateLimiter>) {
    let tag = random_string(12);
    let key = |scope: &str| limit_key(scope, &tag);
    let hour = Duration::from_secs(3600);
    let count = async |k: &str| ok("count", limiter.count(k).await);
    let hit = async |k: &str, w: Duration| ok("hit", limiter.hit(k, w).await);

    assert_eq!(count(&key("a")).await, 0, "count: key yang tidak ada harus 0");
    assert_eq!((hit(&key("a"), hour).await, hit(&key("a"), hour).await), (1, 2), "hit harus mengembalikan jumlah terbaru, mulai dari 1");
    assert_eq!((count(&key("a")).await, count(&key("a")).await), (2, 2), "count tidak boleh menambah hitungan");
    assert_eq!(hit(&key("b"), hour).await, 1, "hit: tiap key dihitung sendiri");
    ok("clear", limiter.clear(&key("a")).await);
    assert_eq!((count(&key("a")).await, count(&key("b")).await), (0, 1), "clear harus menghapus key itu saja");
    assert_eq!(hit(&key("a"), hour).await, 1, "hit setelah clear mulai lagi dari 1");
    ok("clear untuk key yang tidak ada", limiter.clear(&key("tidak-ada")).await);

    hit(&key("permanen"), PERMANENT_BAN).await;
    assert_eq!(count(&key("permanen")).await, 1, "jendela 100 tahun (PERMANENT_BAN) harus didukung");

    // Jendela dimulai pada hit pertama dan tidak diperpanjang oleh hit berikutnya.
    let window = Duration::from_secs(2);
    hit(&key("jendela"), window).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    hit(&key("jendela"), window).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(count(&key("jendela")).await, 0, "count: jendela sudah lewat (hit berikutnya tidak boleh memperpanjangnya)");
    assert_eq!(hit(&key("jendela"), window).await, 1, "hit: jendela baru harus mulai dari 1");

    for round in 0..ROUNDS {
        let k = key(&format!("balap{round}"));
        let calls = (0..CALLERS).map(|_| {
            let (limiter, k) = (limiter.clone(), k.clone());
            async move { limiter.hit(&k, hour).await }
        });
        let seen: HashSet<u32> = race(calls.collect()).await.into_iter().map(|r| ok("hit", r)).collect();
        assert_eq!(seen, (1..=CALLERS as u32).collect(), "hit harus atomik: pemanggil bersamaan tidak boleh mendapat angka yang sama");
        ok("clear", limiter.clear(&k).await);
    }
    for scope in ["a", "b", "permanen", "jendela"] {
        ok("clear", limiter.clear(&key(scope)).await);
    }
}
