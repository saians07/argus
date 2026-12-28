use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::Url;

use super::*;
use crate::auth::models::SecurityAlert;
use crate::auth::mfa::{MfaChallenge, MfaConfig, MfaKind, MfaProof, MfaRecord, MfaResponse, MfaStore};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const MAIL: &str = "a@x.io";

#[derive(Default)]
struct Factors {
    /// baris yang "commit" tepat sebelum insert berikutnya
    before_insert: Mutex<Option<MfaRecord>>,
    rows: Mutex<Vec<MfaRecord>>,
    /// baris yang "commit" setelah `list` dipanggil sebanyak n kali lagi
    after_lists: Mutex<Option<(u32, Vec<MfaRecord>)>>,
    /// pekerjaan yang "commit" tepat sebelum `remove_all` ke-n
    before_remove_all: Mutex<Option<(u32, Box<dyn FnOnce() + Send>)>>,
    down: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl MfaStore for Factors {
    async fn list(&self, user_id: i64) -> Result<Vec<MfaRecord>, ArgusErr> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ArgusErr::operation_ori("database mati"));
        }
        let rows = self.rows.lock().unwrap().iter().filter(|r| r.user_id == user_id).cloned().collect();
        let mut after = self.after_lists.lock().unwrap().take();
        match &mut after {
            Some((1, new)) => self.rows.lock().unwrap().append(new),
            Some((n, _)) => {
                *n -= 1;
                *self.after_lists.lock().unwrap() = after;
            }
            None => {}
        }
        tokio::task::yield_now().await;
        Ok(rows)
    }
    async fn insert(&self, record: MfaRecord) -> Result<(), ArgusErr> {
        {
            let mut rows = self.rows.lock().unwrap();
            rows.extend(self.before_insert.lock().unwrap().take());
            if rows.iter().any(|r| r.id == record.id) {
                return Err(ArgusErr::operation_ori("UNIQUE"));
            }
            rows.push(record);
        }
        tokio::task::yield_now().await;
        Ok(())
    }
    async fn replace_data(&self, id: &str, expected: &str, new: &str) -> Result<bool, ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        let Some(r) = rows.iter_mut().find(|r| r.id == id && r.data == expected) else { return Ok(false) };
        r.data = new.into();
        Ok(true)
    }
    async fn remove(&self, user_id: i64, id: &str) -> Result<bool, ArgusErr> {
        let removed = {
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|r| r.user_id != user_id || r.id != id);
            rows.len() != before
        };
        tokio::task::yield_now().await;
        Ok(removed)
    }
    async fn remove_all(&self, user_id: i64) -> Result<(), ArgusErr> {
        let hook = self.before_remove_all.lock().unwrap().take();
        match hook {
            Some((1, f)) => f(),
            Some((n, f)) => *self.before_remove_all.lock().unwrap() = Some((n - 1, f)),
            None => {}
        }
        self.rows.lock().unwrap().retain(|r| r.user_id != user_id);
        // jendela race: pendaftaran bisa menyimpan faktornya sebelum sesi dicabut
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        Ok(())
    }
}

type Auth = ArgusAuth<Users, Tokens>;

fn mfa_config(store: Arc<Factors>) -> MfaConfig {
    MfaConfig::new(store, "Argus Test", KEY).unwrap().with_passkeys("x.io", &["https://app.x.io"]).unwrap()
}

/// Satu user terverifikasi yang sudah login.
async fn setup() -> (Auth, Arc<Factors>, TokenPair) {
    let store = Arc::new(Factors::default());
    let mut a = auth_sso(false, &[]).await;
    a.mfa = Some(mfa_config(store.clone()));
    a.register(MAIL, PW, "A").await.unwrap();
    a.users.users.lock().unwrap()[0].email_verified = true;
    let tokens = a.signin(MAIL, PW).await.unwrap();
    (a, store, tokens)
}

/// Seolah-olah 30 detik berlalu: kode saat ini boleh dipakai lagi.
fn next_step(store: &Factors) {
    for r in store.rows.lock().unwrap().iter_mut().filter(|r| r.kind == MfaKind::Totp) {
        let mut v: serde_json::Value = serde_json::from_str(&r.data).unwrap();
        v["last_step"] = 0.into();
        r.data = v.to_string();
    }
}

fn totp_code(secret: &str) -> String {
    totp_rs::Builder::new()
        .with_secret(totp_rs::Secret::try_from_base32(secret).unwrap())
        .build_noncompliant()
        .generate_current()
        .to_string()
}

fn wrong(code: &str) -> String {
    format!("{:06}", (code.parse::<u32>().unwrap() + 500_000) % 1_000_000)
}

fn totp(token: &str, code: &str) -> MfaProof {
    MfaProof { token: token.into(), response: MfaResponse::Totp { code: code.into() } }
}

fn recovery(token: &str, code: &str) -> MfaProof {
    MfaProof { token: token.into(), response: MfaResponse::RecoveryCode { code: code.into() } }
}

/// Mendaftarkan TOTP sebagai faktor pertama; `t` diganti sesi barunya. Mengembalikan secret dan
/// kode pemulihan.
async fn enroll_totp(a: &Auth, store: &Factors, t: &mut TokenPair) -> (String, Vec<String>) {
    let e = a.begin_totp_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
    let done = a.finish_totp_enrollment(&t.access_token, &e.token, &totp_code(&e.secret), "HP").await.unwrap();
    *t = done.session.unwrap();
    next_step(store);
    (e.secret, done.recovery_codes)
}

async fn challenge(a: &Auth) -> MfaChallenge {
    match a.login(MAIL, PW, None).await.unwrap() {
        LoginOutcome::MfaRequired(c) => c,
        LoginOutcome::Success(_) => panic!("MFA dilewati"),
    }
}

struct Device(SoftPasskey);

impl Device {
    fn new() -> Self {
        Self(SoftPasskey::new(true))
    }
    fn create(&mut self, origin: &str, options: &serde_json::Value) -> serde_json::Value {
        let o = serde_json::from_value(options.clone()).unwrap();
        serde_json::to_value(self.0.do_registration(Url::parse(origin).unwrap(), o).unwrap()).unwrap()
    }
    fn get(&mut self, origin: &str, c: &MfaChallenge) -> MfaProof {
        let o = serde_json::from_value(c.passkey_options.clone().unwrap()).unwrap();
        let credential = serde_json::to_value(self.0.do_authentication(Url::parse(origin).unwrap(), o).unwrap()).unwrap();
        MfaProof { token: c.token.clone(), response: MfaResponse::Passkey { credential } }
    }
}

const ORIGIN: &str = "https://app.x.io";

#[tokio::test]
async fn mfa_is_optional_until_the_user_enrolls() {
    let (a, store, t) = setup().await;
    assert!(a.mfa_challenge(&t.access_token).await.unwrap().is_none());
    assert!(a.mfa_status(1).await.unwrap().factors.is_empty());

    let e = a.begin_totp_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
    assert!(e.otpauth_url.starts_with("otpauth://totp/") && e.otpauth_url.contains(&e.secret));
    assert!(a.signin(MAIL, PW).await.is_ok(), "belum aktif sebelum kode dikonfirmasi");
    let good = totp_code(&e.secret);
    assert_eq!(code(a.finish_totp_enrollment(&t.access_token, &e.token, &wrong(&good), "HP").await), 400);
    let done = a.finish_totp_enrollment(&t.access_token, &e.token, &good, "HP").await.unwrap();
    assert_eq!(done.recovery_codes.len(), 10);
    let at = done.session.unwrap().access_token;
    assert_eq!(code(a.finish_totp_enrollment(&at, &e.token, &good, "HP").await), 401, "token pendaftaran sekali pakai");

    // kode yang dipakai mendaftar tidak bisa dipakai login
    let c = challenge(&a).await;
    assert_eq!(c.methods, [MfaKind::Totp, MfaKind::RecoveryCode]);
    assert_eq!(code(a.complete_mfa(&totp(&c.token, &good)).await), 401);
    next_step(&store);
    let pair = a.complete_mfa(&totp(&c.token, &totp_code(&e.secret))).await.unwrap();
    assert!(a.verify_token(&pair.access_token).is_ok() && a.refresh(&pair.refresh_token).await.is_ok());
    let s = a.mfa_status(1).await.unwrap();
    assert_eq!((s.factors.len(), s.factors[0].name.as_str(), s.recovery_codes_left), (1, "HP", 10));
}

#[tokio::test]
async fn secrets_are_not_readable_in_storage() {
    let (a, store, mut t) = setup().await;
    let (secret, codes) = enroll_totp(&a, &store, &mut t).await;
    let raw = totp_rs::Secret::try_from_base32(&secret).unwrap();
    let raw64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw.as_bytes());
    for r in store.rows.lock().unwrap().iter() {
        assert!(!r.data.contains(&secret) && !r.data.contains(&raw64));
        assert!(codes.iter().all(|c| !r.data.contains(c) && !r.data.contains(&c.replace('-', ""))));
        assert!(!format!("{r:?}").contains(&r.data));
    }
    // baris yang dipindah ke user lain di database tidak bisa didekripsi
    let hash = a.users.users.lock().unwrap()[0].password_hash.clone();
    a.users.insert("b@x.io", "B", &hash, true).unwrap();
    store.rows.lock().unwrap().iter_mut().for_each(|r| r.user_id = 2);
    let LoginOutcome::MfaRequired(c) = a.login("b@x.io", PW, None).await.unwrap() else { panic!() };
    assert_eq!(code(a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await), 501);
}

#[tokio::test]
async fn totp_code_and_challenge_are_single_use_even_in_parallel() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let (c1, c2) = (challenge(&a).await, challenge(&a).await);
    let now = totp_code(&secret);
    let (p1, p2, p3) = (totp(&c1.token, &now), totp(&c1.token, &now), totp(&c2.token, &now));
    let (r1, r2, r3) = tokio::join!(a.complete_mfa(&p1), a.complete_mfa(&p2), a.complete_mfa(&p3));
    assert_eq!([r1.is_ok(), r2.is_ok(), r3.is_ok()].iter().filter(|x| **x).count(), 1);
    // challenge yang sudah dipakai mati, walau kodenya baru
    next_step(&store);
    let c = challenge(&a).await;
    a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.unwrap();
    next_step(&store);
    assert_eq!(code(a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await), 401);
}

#[tokio::test]
async fn totp_guessing_is_limited_but_cannot_lock_the_owner_out() {
    let (a, store, mut t) = setup().await;
    let (secret, codes) = enroll_totp(&a, &store, &mut t).await;
    let bad = wrong(&totp_code(&secret));
    let mut got = Vec::new();
    for _ in 0..12 {
        // challenge baru tiap kali: login password yang benar tidak boleh mereset hitungan MFA
        let c = challenge(&a).await;
        got.push(code(a.complete_mfa(&totp(&c.token, &bad)).await));
    }
    assert_eq!(got, [vec![401; 10], vec![429; 2]].concat());
    let c = challenge(&a).await;
    assert_eq!(code(a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await), 429);
    a.complete_mfa(&recovery(&c.token, &codes[0])).await.unwrap();
    let c = challenge(&a).await;
    a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.unwrap();
}

#[tokio::test]
async fn recovery_codes_work_once_and_can_be_regenerated() {
    let (a, store, mut t) = setup().await;
    let (secret, codes) = enroll_totp(&a, &store, &mut t).await;
    let c = challenge(&a).await;
    let typed = codes[3].to_uppercase().replace('-', " ");
    let pair = a.complete_mfa(&recovery(&c.token, &typed)).await.unwrap();
    assert_eq!(a.mfa_status(1).await.unwrap().recovery_codes_left, 9);
    let c = challenge(&a).await;
    assert_eq!(code(a.complete_mfa(&recovery(&c.token, &codes[3])).await), 401);

    let c = a.mfa_challenge(&pair.access_token).await.unwrap().unwrap();
    let new = a.regenerate_recovery_codes(&pair.access_token, PW, Some(&totp(&c.token, &totp_code(&secret)))).await.unwrap();
    let c = challenge(&a).await;
    assert_eq!(code(a.complete_mfa(&recovery(&c.token, &codes[0])).await), 401, "kode lama mati");
    a.complete_mfa(&recovery(&c.token, &new.recovery_codes[0])).await.unwrap();
}

#[tokio::test]
async fn passkey_login_and_its_binding() {
    let (a, store, mut t) = setup().await;
    let mut device = Device::new();
    let e = a.begin_passkey_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
    let cred = device.create(ORIGIN, &e.options);
    let done = a.finish_passkey_enrollment(&t.access_token, &e.token, &cred, "Laptop").await.unwrap();
    assert_eq!(done.recovery_codes.len(), 10);
    t = done.session.unwrap();

    let c = challenge(&a).await;
    assert_eq!(c.methods, [MfaKind::Passkey, MfaKind::RecoveryCode]);
    let c2 = challenge(&a).await;
    let mut crossed = device.get(ORIGIN, &c);
    crossed.token = c2.token.clone();
    assert_eq!(code(a.complete_mfa(&crossed).await), 401, "jawaban untuk challenge lain");
    let proof = device.get(ORIGIN, &c);
    a.complete_mfa(&proof).await.unwrap();
    assert_eq!(code(a.complete_mfa(&proof).await), 401, "replay");

    // origin phishing dan perangkat orang lain ditolak
    let c = challenge(&a).await;
    assert_eq!(code(a.complete_mfa(&device.get("https://evil.x.io", &c)).await), 401);
    let garbage = MfaProof { token: c.token.clone(), response: MfaResponse::Passkey { credential: serde_json::json!({"id": "x"}) } };
    assert_eq!(code(a.complete_mfa(&garbage).await), 401);

    // passkey yang dihapus setelah challenge dibuat tidak berlaku lagi
    let proof = device.get(ORIGIN, &c);
    let row = store.rows.lock().unwrap().iter().position(|r| r.kind == MfaKind::Passkey).unwrap();
    let saved = store.rows.lock().unwrap().remove(row);
    assert_eq!(code(a.complete_mfa(&proof).await), 401);
    store.rows.lock().unwrap().push(saved);

    // passkey yang sama tidak bisa dipasang di akun lain
    let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
    let e = a.begin_passkey_enrollment(&t.access_token, PW, Some(&device.get(ORIGIN, &c))).await.unwrap();
    let cred = Device::new().create(ORIGIN, &e.options);
    let second = a.finish_passkey_enrollment(&t.access_token, &e.token, &cred, "HP").await.unwrap();
    assert!(second.session.is_none() && a.verify_token_strict(&t.access_token).await.is_ok(), "hanya faktor pertama yang mengganti sesi");
    assert_eq!(a.mfa_status(1).await.unwrap().factors.len(), 2);
}

#[tokio::test]
async fn password_reset_and_sso_do_not_bypass_mfa() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let pending = challenge(&a).await;
    let token = a.request_password_reset(MAIL).await.unwrap().unwrap();
    let new_pw = "another-long-password";
    a.reset_password(&token, new_pw).await.unwrap();
    assert_eq!(code(a.complete_mfa(&totp(&pending.token, &totp_code(&secret))).await), 401, "challenge lama mati");
    assert!(matches!(a.login(MAIL, new_pw, None).await.unwrap(), LoginOutcome::MfaRequired(_)));

    let live = |a: &Auth| a.tokens.tokens.lock().unwrap().values().filter(|t| !t.revoked).count();
    assert_eq!(live(&a), 0);
    for expected in [SsoOutcome::Linked, SsoOutcome::Existing] {
        let l = a.sso_login(idp(MAIL, true, "g-1"), None).await.unwrap();
        assert_eq!(l.outcome, expected);
        let LoginOutcome::MfaRequired(c) = l.login else { panic!("SSO melewati MFA") };
        assert_eq!(live(&a), 0, "belum ada sesi sebelum MFA selesai");
        next_step(&store);
        a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.unwrap();
        a.revoke_all_sessions(1).await.unwrap();
    }
}

#[tokio::test]
async fn unverified_accounts_cannot_enroll() {
    let (a, _, t) = setup().await;
    a.users.users.lock().unwrap()[0].email_verified = false;
    assert_eq!(code(a.begin_totp_enrollment(&t.access_token, PW, None).await), 403);
    assert_eq!(code(a.begin_passkey_enrollment(&t.access_token, PW, None).await), 403);
}

#[tokio::test]
async fn sensitive_actions_always_need_the_password_and_mfa_when_enrolled() {
    let (a, store, mut t) = setup().await;
    let at = &t.access_token;
    assert_eq!(a.confirm_action(at, PW, None).await.unwrap().sub, 1);
    assert_eq!(code(a.confirm_action(at, "wrong-password-123", None).await), 401);
    assert_eq!(code(a.confirm_action("bukan-token", PW, None).await), 401);

    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let at = &t.access_token;
    assert_eq!(code(a.confirm_action(at, PW, None).await), 401, "MFA wajib setelah didaftarkan");
    let login = challenge(&a).await;
    assert_eq!(code(a.confirm_action(at, PW, Some(&totp(&login.token, &totp_code(&secret)))).await), 401, "challenge login");
    let c = a.mfa_challenge(at).await.unwrap().unwrap();
    assert_eq!(code(a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await), 401, "challenge konfirmasi untuk login");
    let proof = totp(&c.token, &totp_code(&secret));
    assert_eq!(code(a.confirm_action(at, "wrong-password-123", Some(&proof)).await), 401);
    a.confirm_action(at, PW, Some(&proof)).await.unwrap();
    next_step(&store);
    assert_eq!(code(a.confirm_action(at, PW, Some(&proof)).await), 401, "satu bukti, satu perintah");

    // challenge dari sesi lain milik user yang sama
    next_step(&store); // percobaan di atas ikut menghabiskan kodenya
    let other = a.complete_mfa(&totp(&login.token, &totp_code(&secret))).await.unwrap();
    next_step(&store);
    let c = a.mfa_challenge(&other.access_token).await.unwrap().unwrap();
    assert_eq!(code(a.confirm_action(at, PW, Some(&totp(&c.token, &totp_code(&secret)))).await), 401);

    // sesi yang sudah di-logout, dan akun SSO tanpa password
    a.logout(&other.refresh_token).await.unwrap();
    assert_eq!(code(a.confirm_action(&other.access_token, PW, None).await), 401);
    a.users.users.lock().unwrap()[0].password_hash.clear();
    assert_eq!(code(a.confirm_action(at, PW, None).await), 403);
}

#[tokio::test]
async fn managing_factors_needs_an_existing_factor() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let at = &t.access_token;
    assert_eq!(code(a.begin_totp_enrollment(at, PW, None).await), 401);
    assert_eq!(code(a.begin_passkey_enrollment(at, PW, None).await), 401);
    assert_eq!(code(a.regenerate_recovery_codes(at, PW, None).await), 401);
    let id = a.mfa_status(1).await.unwrap().factors[0].id.clone();
    assert_eq!(code(a.remove_mfa_factor(at, PW, None, &id).await), 401);

    let c = a.mfa_challenge(at).await.unwrap().unwrap();
    let p = totp(&c.token, &totp_code(&secret));
    assert_eq!(code(a.remove_mfa_factor(at, PW, Some(&p), "recovery_1").await), 404);
    next_step(&store);
    let c = a.mfa_challenge(at).await.unwrap().unwrap();
    a.remove_mfa_factor(at, PW, Some(&totp(&c.token, &totp_code(&secret))), &id).await.unwrap();
    assert!(store.rows.lock().unwrap().is_empty(), "kode pemulihan ikut dihapus");
    assert!(a.signin(MAIL, PW).await.is_ok());
}

#[tokio::test]
async fn storage_failure_never_skips_mfa() {
    let (a, store, mut t) = setup().await;
    enroll_totp(&a, &store, &mut t).await;
    store.down.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(a.login(MAIL, PW, None).await.is_err());
    assert!(a.confirm_action(&t.access_token, PW, None).await.is_err());
}

#[tokio::test]
async fn admin_reset_mfa_removes_factors_and_sessions() {
    let (a, store, mut t) = setup().await;
    enroll_totp(&a, &store, &mut t).await;
    a.reset_mfa(1).await.unwrap();
    assert_eq!(code(a.refresh(&t.refresh_token).await), 401);
    assert!(a.signin(MAIL, PW).await.is_ok());
}

#[tokio::test]
async fn offboarding_cuts_every_way_in() {
    let (a, store, _) = setup().await;
    a.sso_login(idp(MAIL, true, "g-1"), None).await.unwrap();
    let reset = a.request_password_reset(MAIL).await.unwrap().unwrap();
    a.reset_password(&reset, PW).await.unwrap();
    let mut t = a.signin(MAIL, PW).await.unwrap();
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let pending = challenge(&a).await;
    let reset = a.request_password_reset(MAIL).await.unwrap().unwrap();

    a.offboard_user(1).await.unwrap();
    a.offboard_user(1).await.unwrap(); // aman diulang
    assert_eq!(code(a.offboard_user(99).await), 404);

    assert!(store.rows.lock().unwrap().is_empty());
    assert_eq!(code(a.verify_token_strict(&t.access_token).await), 401);
    assert_eq!(code(a.refresh(&t.refresh_token).await), 401);
    assert_eq!(code(a.signin(MAIL, PW).await), 401);
    assert_eq!(code(a.complete_mfa(&totp(&pending.token, &totp_code(&secret))).await), 403);
    assert_eq!(code(a.reset_password(&reset, "another-long-password").await), 401);
    assert!(a.request_password_reset(MAIL).await.unwrap().is_none());
    // SSO tetap ditolak walau auto_provision aktif, juga bila email Google-nya berubah
    a.oidc_policy.as_ref().unwrap();
    let mut a = a;
    a.oidc_policy.as_mut().unwrap().auto_provision = true;
    assert_eq!(code(a.sso_login(idp(MAIL, true, "g-1"), None).await), 403);
    assert_eq!(code(a.sso_login(idp("renamed@x.io", true, "g-1"), None).await), 403);
    assert_eq!(a.users.users.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn login_racing_offboarding_leaves_no_session() {
    let (a, _, _) = setup().await;
    *a.users.on_find_by_id.lock().unwrap() = Some(|u| {
        u.is_active = false;
        u.password_hash.clear();
    });
    assert_eq!(code(a.signin(MAIL, PW).await), 401);
}

#[test]
fn bad_configuration_is_rejected() {
    let s = || Arc::new(Factors::default());
    for key in ["", "c2hvcnQ=", "bukan base64!"] {
        assert!(MfaConfig::new(s(), "App", key).is_err(), "{key:?}");
    }
    assert!(MfaConfig::new(s(), "", KEY).is_err());
    let ok = || MfaConfig::new(s(), "App", KEY).unwrap();
    for origins in [&[][..], &["http://app.x.io"], &["https://evil.io"], &["https://evilx.io"], &["https://app.x.io", "https://evil.io"]] {
        assert!(ok().with_passkeys("x.io", origins).is_err(), "{origins:?}");
    }
    assert!(ok().with_passkeys("localhost", &["http://localhost:3000"]).is_ok());
    assert!(ok().with_passkeys("x.io", &["https://x.io", "https://app.x.io"]).is_ok());
}

#[test]
fn proof_parses_from_a_json_request_body() {
    let p: MfaProof = serde_json::from_str(r#"{"token":"t","method":"totp","code":"123456"}"#).unwrap();
    assert!(matches!(p.response, MfaResponse::Totp { code } if code == "123456"));
    let p: MfaProof = serde_json::from_str(r#"{"token":"t","method":"passkey","credential":{"id":"x"}}"#).unwrap();
    assert!(matches!(p.response, MfaResponse::Passkey { .. }));
}

#[tokio::test]
async fn changing_password_or_email_needs_a_live_session_and_mfa() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let at = &t.access_token;
    let new = "another-long-password";
    assert_eq!(code(a.change_password(at, PW, new, None).await), 401);
    assert_eq!(code(a.request_email_change(at, PW, "evil@x.io", None).await), 401);

    let c = a.mfa_challenge(at).await.unwrap().unwrap();
    let p = totp(&c.token, &totp_code(&secret));
    assert!(a.request_email_change(at, PW, "new@x.io", Some(&p)).await.unwrap().is_some());
    next_step(&store);
    let c = a.mfa_challenge(at).await.unwrap().unwrap();
    let p = totp(&c.token, &totp_code(&secret));
    assert_eq!(code(a.change_password(at, PW, "short", Some(&p)).await), 400);
    let mine = a.change_password(at, PW, new, Some(&p)).await.expect("400 tidak menghabiskan bukti MFA");

    // sesi yang sudah dicabut tidak bisa dipakai, walau password dan MFA-nya benar
    assert_eq!(code(a.change_password(at, new, PW, None).await), 401);
    next_step(&store);
    let c = a.mfa_challenge(&mine.access_token).await.unwrap().unwrap();
    a.revoke_all_sessions(1).await.unwrap();
    let p = totp(&c.token, &totp_code(&secret));
    assert_eq!(code(a.change_password(&mine.access_token, new, PW, Some(&p)).await), 401);
    assert_eq!(code(a.request_email_change(&mine.access_token, new, "evil@x.io", Some(&p)).await), 401);
}

#[tokio::test]
async fn first_factor_ends_every_older_session() {
    let (a, store, mut t) = setup().await;
    let thief = a.signin(MAIL, PW).await.unwrap();
    let mut old = a.signin(MAIL, PW).await.unwrap();
    std::mem::swap(&mut old, &mut t); // `t` mendaftar, `old` sesi lain
    let (at, rt) = (t.access_token.clone(), t.refresh_token.clone());
    enroll_totp(&a, &store, &mut t).await;
    assert_eq!(code(a.verify_token_strict(&at).await), 401, "sesi yang dipakai mendaftar juga diganti");
    assert_eq!(code(a.refresh(&rt).await), 401);
    for s in [&thief, &old] {
        assert_eq!(code(a.verify_token_strict(&s.access_token).await), 401);
        assert_eq!(code(a.refresh(&s.refresh_token).await), 401);
    }
    assert!(a.refresh(&t.refresh_token).await.is_ok());
}

#[tokio::test]
async fn sessions_racing_the_first_enrollment_are_dropped() {
    let (a, store, mut t) = setup().await;
    enroll_totp(&a, &store, &mut t).await;
    // login atau ganti password yang mengecek MFA tepat SEBELUM faktor pertama tersimpan
    let user = a.users.users.lock().unwrap()[0].clone();
    let before = a.tokens.tokens.lock().unwrap().values().filter(|t| !t.revoked).count();
    assert_eq!(code(a.issue_without_mfa(&user).await), 401);
    store.down.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(a.issue_without_mfa(&user).await.is_err());
    let families = a.tokens.tokens.lock().unwrap().values().filter(|t| !t.revoked).count();
    assert_eq!(families, before, "tidak ada sesi yang tertinggal");
}

#[tokio::test]
async fn outside_guessing_cannot_block_a_signed_in_owner() {
    let (mut a, store, mut t) = setup().await;
    a.rate_limits = RateLimits::in_memory();
    for _ in 0..11 {
        a.signin(MAIL, "wrong-password").await.err().unwrap();
    }
    assert_eq!(code(a.signin(MAIL, PW).await), 429);
    a.confirm_action(&t.access_token, PW, None).await.unwrap();

    // pemegang password tanpa sesi menghabiskan jatah TOTP di login
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let bad = wrong(&totp_code(&secret));
    a.clear_login_attempts("login", MAIL).await.unwrap(); // jedanya lewat
    let c = challenge(&a).await;
    for _ in 0..11 {
        a.complete_mfa(&totp(&c.token, &bad)).await.err().unwrap();
    }
    assert_eq!(code(a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await), 429);
    let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
    a.confirm_action(&t.access_token, PW, Some(&totp(&c.token, &totp_code(&secret)))).await.unwrap();

    // tebakan lewat konfirmasi tetap dibatasi, dan reset password membukanya
    for i in 0..12 {
        let got = code(a.confirm_action(&t.access_token, "wrong-password", None).await);
        assert_eq!(got, if i < 10 { 401 } else { 429 });
    }
    let r = a.request_password_reset(MAIL).await.unwrap().unwrap();
    a.reset_password(&r, "another-long-password").await.unwrap();
    assert!(a.login(MAIL, "another-long-password", None).await.is_ok());
}

#[tokio::test]
async fn password_reset_unlocks_totp_a_limited_number_of_times() {
    let (mut a, store, mut t) = setup().await;
    a.rate_limits.confirm_total.max = 5;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let bad = wrong(&totp_code(&secret));
    let mut pw = PW.to_string();
    for round in 0..5 {
        let LoginOutcome::MfaRequired(c) = a.login(MAIL, &pw, None).await.unwrap() else { panic!() };
        let tries: usize = if round < 4 { 5 } else { 0 };
        for _ in 0..tries {
            assert_eq!(code(a.complete_mfa(&totp(&c.token, &bad)).await), 401, "putaran {round}");
        }
        assert_eq!(code(a.complete_mfa(&totp(&c.token, &bad)).await), 429, "putaran {round}");
        pw = format!("another-long-password-{round}");
        let r = a.request_password_reset(MAIL).await.unwrap().unwrap();
        a.reset_password(&r, &pw).await.unwrap();
    }
}

/// Mengumpulkan nilai `event` dari log di thread ini.
struct Events(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Events {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct V<'a>(&'a mut Vec<String>);
        impl tracing::field::Visit for V<'_> {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                if f.name() == "event" {
                    self.0.push(format!("{v:?}").trim_matches('"').to_owned());
                }
            }
        }
        event.record(&mut V(&mut self.0.lock().unwrap()));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Dengan hanya satu subscriber, `tracing` menilai log baru memakai subscriber thread yang pertama
/// mencapainya, jadi tes paralel bisa mematikannya untuk kita. Subscriber kedua yang permanen
/// mencegahnya.
fn capture_events() -> (Arc<Mutex<Vec<String>>>, tracing::subscriber::DefaultGuard) {
    static SECOND: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    SECOND.get_or_init(|| tracing::Dispatch::new(Events(Arc::default())));
    let log = Arc::new(Mutex::new(Vec::new()));
    let guard = tracing::subscriber::set_default(Events(log.clone()));
    (log, guard)
}

#[tokio::test]
async fn sso_success_is_logged_only_after_mfa() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let (log, _guard) = capture_events();
    let has = |e: &str| log.lock().unwrap().iter().any(|x| x == e);

    let l = a.sso_login(idp(MAIL, true, "g-1"), None).await.unwrap();
    assert!(has("sso_identity_verified") && !has("sso_login_succeeded") && !has("login_succeeded"));
    let LoginOutcome::MfaRequired(c) = l.login else { panic!() };
    a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.unwrap();
    assert!(has("login_succeeded"));

    a.register("squat@x.io", PW, "S").await.unwrap();
    a.sso_login(idp("squat@x.io", true, "g-2"), None).await.unwrap();
    assert!(has("sso_account_reclaimed") && has("sso_login_succeeded"));
}

#[tokio::test]
async fn at_most_ten_factors_even_with_parallel_enrollments() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let fill = |n: usize| {
        let mut rows = store.rows.lock().unwrap();
        let row = rows.iter().find(|r| r.kind == MfaKind::Totp).unwrap().clone();
        let have = rows.iter().filter(|r| r.kind != MfaKind::RecoveryCode).count();
        rows.extend((have..n).map(|i| MfaRecord { id: format!("x{i}"), ..row.clone() }));
    };
    let count = || store.rows.lock().unwrap().iter().filter(|r| r.kind != MfaKind::RecoveryCode).count();
    let at = &t.access_token;
    let begin = async || {
        next_step(&store);
        let c = a.mfa_challenge(at).await.unwrap().unwrap();
        a.begin_totp_enrollment(at, PW, Some(&totp(&c.token, &totp_code(&secret)))).await
    };
    fill(9);
    let (e1, e2) = (begin().await.unwrap(), begin().await.unwrap());
    a.finish_totp_enrollment(at, &e1.token, &totp_code(&e1.secret), "ke-10").await.unwrap();
    assert_eq!(count(), 10);
    assert_eq!(code(a.finish_totp_enrollment(at, &e2.token, &totp_code(&e2.secret), "ke-11").await), 400);
    // tanpa baris kode pemulihan pun batasnya tetap 10
    store.rows.lock().unwrap().retain(|r| r.kind != MfaKind::RecoveryCode);
    assert_eq!(code(begin().await), 400);
    assert_eq!(count(), 10);
}

#[tokio::test]
async fn passkey_user_handle_is_stable_but_needs_the_key_to_guess() {
    let handle = async |key: &str| {
        let (mut a, store, t) = setup().await;
        a.mfa = Some(MfaConfig::new(store, "App", key).unwrap().with_passkeys("x.io", &[ORIGIN]).unwrap());
        let mut got = Vec::new();
        for _ in 0..2 {
            let e = a.begin_passkey_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
            got.push(e.options["publicKey"]["user"]["id"].as_str().unwrap().to_owned());
        }
        assert_eq!(got[0], got[1]);
        got.remove(0)
    };
    let other = "c2Vjb25kLWtleS1zZWNvbmQta2V5LXNlY29uZC1rZXk=";
    assert_ne!(handle(KEY).await, handle(other).await);
}

#[tokio::test]
async fn enabling_mfa_or_revoking_sessions_kills_a_thiefs_email_change() {
    let (a, store, mut t) = setup().await;
    let thief = a.signin(MAIL, PW).await.unwrap();
    let ask = async |to: &str| a.request_email_change(&thief.access_token, PW, to, Some(&a.email_proof(&thief.access_token).await)).await.unwrap().unwrap();
    let first = ask("thief@x.io").await;
    enroll_totp(&a, &store, &mut t).await;
    for at in [&thief.access_token, &t.access_token] {
        assert_eq!(code(a.confirm_email_change(at, &first).await), 401);
    }
    assert_eq!(a.users.users.lock().unwrap()[0].email, MAIL);
    assert!(a.verify_token_strict(&t.access_token).await.is_ok(), "sesi pemilik tidak ikut mati");

    let (a, _, t) = setup().await;
    let token = a.request_email_change(&t.access_token, PW, "thief@x.io", Some(&a.email_proof(&t.access_token).await)).await.unwrap().unwrap();
    a.revoke_all_sessions(1).await.unwrap();
    assert_eq!(code(a.confirm_email_change(&t.access_token, &token).await), 401);
    // gagal tertutup
    let t = a.signin(MAIL, PW).await.unwrap();
    let token = a.request_email_change(&t.access_token, PW, "new@x.io", Some(&a.email_proof(&t.access_token).await)).await.unwrap().unwrap();
    a.tokens.down.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(a.confirm_email_change(&t.access_token, &token).await.is_err());
    a.tokens.down.store(false, std::sync::atomic::Ordering::SeqCst);
    a.confirm_email_change(&t.access_token, &token).await.unwrap();
}

#[tokio::test]
async fn enrollment_started_without_mfa_cannot_finish_after_the_owner_enrolled() {
    // pencuri dan pemilik sama-sama mulai saat belum ada faktor
    let (a, store, mut t) = setup().await;
    let thief = a.signin(MAIL, PW).await.unwrap();
    let e = a.begin_totp_enrollment(&thief.access_token, PW, Some(&a.email_proof(&thief.access_token).await)).await.unwrap();
    enroll_totp(&a, &store, &mut t).await;
    // sesi pencuri sudah mati; dengan sesi yang hidup pun token pendaftarannya tidak berlaku
    for at in [&thief.access_token, &t.access_token] {
        assert_eq!(code(a.finish_totp_enrollment(at, &e.token, &totp_code(&e.secret), "x").await), 401);
    }
    let owners = store.rows.lock().unwrap().clone();
    assert_eq!(owners.len(), 2, "satu faktor dan kode pemulihannya");

    // faktor pemilik "commit" di antara pengecekan dan insert milik pencuri
    let (a, store, t) = setup().await;
    let e = a.begin_totp_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
    let factor = owners.iter().find(|r| r.kind == MfaKind::Totp).unwrap().clone();
    *store.before_insert.lock().unwrap() = Some(factor.clone());
    assert_eq!(code(a.finish_totp_enrollment(&t.access_token, &e.token, &totp_code(&e.secret), "x").await), 401);
    let left: Vec<String> = store.rows.lock().unwrap().iter().map(|r| r.id.clone()).collect();
    assert_eq!(left, [factor.id], "faktor pencuri dihapus, dan kode pemulihan tidak ditimpa");
}

#[tokio::test]
async fn session_revoked_during_enrollment_leaves_no_factor() {
    let (a, store, t) = setup().await;
    let e = a.begin_totp_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
    let sid = a.verify_token(&t.access_token).unwrap().sid;
    // baca user kedua terjadi setelah insert; saat itu sesinya sudah dicabut
    a.tokens.revoke_on_check.lock().unwrap().replace((sid, 1));
    assert_eq!(code(a.finish_totp_enrollment(&t.access_token, &e.token, &totp_code(&e.secret), "x").await), 401);
    assert!(store.rows.lock().unwrap().is_empty());
}

/// Jalankan `scenario` dengan klien yang terputus di setiap titik tunggu, sampai yang terakhir selesai.
async fn at_every_disconnect<F: Future<Output = bool> + Send + 'static>(scenario: fn(usize) -> F) {
    let mut cut = Vec::new();
    for batch in 0..5 {
        let runs: Vec<_> = (1..=8).map(|i| tokio::spawn(scenario(batch * 8 + i))).collect();
        for r in runs {
            cut.push(r.await.unwrap());
        }
        if cut.contains(&false) {
            assert!(cut.iter().filter(|c| **c).count() > 2, "tidak ada yang terputus");
            return;
        }
    }
    panic!("operasinya tidak pernah selesai");
}

/// Beri kesempatan pekerjaan latar selesai.
async fn settle() {
    tokio::time::sleep(StdDuration::from_millis(50)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnecting_never_leaves_mfa_half_enrolled() {
    at_every_disconnect(|polls| async move {
        let (a, _, t) = setup().await;
        let thief = a.signin(MAIL, PW).await.unwrap();
        let e = a.begin_totp_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
        let now = totp_code(&e.secret);
        let cut = disconnect_after(polls, a.finish_totp_enrollment(&t.access_token, &e.token, &now, "HP")).await;
        settle().await;
        let s = a.mfa_status(1).await.unwrap();
        if !s.factors.is_empty() {
            assert_eq!(s.recovery_codes_left, 10, "polls={polls}");
            assert_eq!(code(a.refresh(&thief.refresh_token).await), 401, "polls={polls}: sesi lama masih hidup");
        }
        cut
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_factor_ends_other_sessions_even_if_the_client_disconnects() {
    at_every_disconnect(|polls| async move {
        let (a, store, mut t) = setup().await;
        let (secret, codes) = enroll_totp(&a, &store, &mut t).await;
        let c = challenge(&a).await;
        let thief = a.complete_mfa(&recovery(&c.token, &codes[0])).await.unwrap();
        let id = a.mfa_status(1).await.unwrap().factors[0].id.clone();
        let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
        let proof = totp(&c.token, &totp_code(&secret));
        let cut = disconnect_after(polls, a.remove_mfa_factor(&t.access_token, PW, Some(&proof), &id)).await;
        settle().await;
        let s = a.mfa_status(1).await.unwrap();
        if s.factors.is_empty() {
            assert_eq!(s.recovery_codes_left, 0, "polls={polls}");
            assert_eq!(code(a.refresh(&thief.refresh_token).await), 401, "polls={polls}: sesi pencuri masih hidup");
        }
        cut
    })
    .await;
}

#[tokio::test]
async fn enrollment_token_is_bound_to_its_session_and_guesses_are_limited() {
    let (a, store, t) = setup().await;
    let e = a.begin_totp_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
    let other = a.signin(MAIL, PW).await.unwrap();
    let good = totp_code(&e.secret);
    assert_eq!(code(a.finish_totp_enrollment(&other.access_token, &e.token, &good, "x").await), 401);
    for _ in 0..10 {
        assert_eq!(code(a.finish_totp_enrollment(&t.access_token, &e.token, &wrong(&good), "x").await), 400);
    }
    assert_eq!(code(a.finish_totp_enrollment(&t.access_token, &e.token, &totp_code(&e.secret), "x").await), 429);
    assert!(store.rows.lock().unwrap().is_empty());
}

#[tokio::test]
async fn passkey_enrollment_is_bound_to_its_session() {
    let (a, _, t) = setup().await;
    let e = a.begin_passkey_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
    let other = a.signin(MAIL, PW).await.unwrap();
    let mut device = Device::new();
    let r = device.create("https://app.x.io", &serde_json::to_value(&e.options).unwrap());
    assert_eq!(code(a.finish_passkey_enrollment(&other.access_token, &e.token, &r, "x").await), 401);
    assert!(a.finish_passkey_enrollment(&t.access_token, &e.token, &r, "x").await.is_ok());
}

#[tokio::test]
async fn regenerating_recovery_codes_ends_other_sessions() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let c = challenge(&a).await;
    let thief = a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.unwrap();
    next_step(&store);
    let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
    let new = a.regenerate_recovery_codes(&t.access_token, PW, Some(&totp(&c.token, &totp_code(&secret)))).await.unwrap();
    assert_eq!(code(a.refresh(&thief.refresh_token).await), 401);
    assert_eq!(code(a.verify_token_strict(&t.access_token).await), 401);
    assert!(a.verify_token_strict(&new.session.access_token).await.is_ok());
    let json = serde_json::to_string(&new).unwrap();
    assert!(!json.contains(&new.session.access_token) && json.contains(&new.recovery_codes[0]));
}

#[tokio::test]
async fn session_revoked_during_confirmation_changes_nothing() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let id = store.rows.lock().unwrap().iter().find(|r| r.kind == MfaKind::Totp).unwrap().id.clone();
    let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
    let sid = a.verify_token(&t.access_token).unwrap().sid;
    a.tokens.revoke_on_check.lock().unwrap().replace((sid, 1));
    assert_eq!(code(a.remove_mfa_factor(&t.access_token, PW, Some(&totp(&c.token, &totp_code(&secret))), &id).await), 401);
    assert!(store.rows.lock().unwrap().iter().any(|r| r.id == id));
}

#[tokio::test]
async fn encryption_key_can_be_rotated() {
    let new_key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [9u8; 32]);
    let (mut a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let only_new = || MfaConfig::new(store.clone(), "Argus Test", &new_key).unwrap();
    let before = store.rows.lock().unwrap().iter().find(|r| r.kind == MfaKind::Totp).unwrap().data.clone();

    a.mfa = Some(only_new());
    let c = challenge(&a).await;
    assert!(a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.is_err(), "key lama belum didaftarkan");

    a.mfa = Some(only_new().with_previous_key(KEY).unwrap());
    let c = challenge(&a).await;
    a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.unwrap();
    let after = store.rows.lock().unwrap().iter().find(|r| r.kind == MfaKind::Totp).unwrap().data.clone();
    assert_ne!(before, after);
    next_step(&store);

    a.mfa = Some(only_new());
    let c = challenge(&a).await;
    assert!(a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.is_ok(), "sudah dienkripsi ulang");
}

#[tokio::test]
async fn throttling_is_logged_once_not_per_attempt() {
    let (a, _, _) = setup().await;
    let (log, _guard) = capture_events();
    for _ in 0..20 {
        a.login(MAIL, "wrong-password-xx", None).await.err().unwrap();
    }
    assert_eq!(log.lock().unwrap().iter().filter(|e| *e == "login_throttled").count(), 1);
}

#[tokio::test]
async fn first_factor_and_email_change_need_the_owners_mailbox() {
    let (a, store, t) = setup().await;
    let at = &t.access_token;
    let other = a.signin(MAIL, PW).await.unwrap();
    let foreign = a.email_proof(&other.access_token).await;
    let reset = a.request_password_reset(MAIL).await.unwrap().unwrap();
    let other_kind = MfaProof { token: reset, response: MfaResponse::Email };
    let not_email = totp(&a.email_proof(at).await.token, "123456");
    for bad in [None, Some(&foreign), Some(&other_kind), Some(&not_email)] {
        assert_eq!(code(a.begin_totp_enrollment(at, PW, bad).await), 401);
        assert_eq!(code(a.begin_passkey_enrollment(at, PW, bad).await), 401);
        assert_eq!(code(a.request_email_change(at, PW, "evil@x.io", bad).await), 401);
    }
    assert!(store.rows.lock().unwrap().is_empty());
    // bukti yang benar, dalam bentuk JSON dari klien
    let json = serde_json::json!({"token": a.email_proof(at).await.token, "method": "email"});
    let proof: MfaProof = serde_json::from_value(json).unwrap();
    assert_eq!(code(a.begin_totp_enrollment(at, "wrong-password-xx", Some(&proof)).await), 401, "password tetap wajib");
    assert!(a.begin_totp_enrollment(at, PW, Some(&proof)).await.is_ok());
    // ganti password mematikan bukti yang beredar, begitu juga berakhirnya sesi
    a.revoke_all_sessions(1).await.unwrap();
    assert_eq!(code(a.begin_totp_enrollment(at, PW, Some(&proof)).await), 401);
}

#[tokio::test]
async fn email_proof_never_replaces_an_enrolled_factor() {
    let (a, store, mut t) = setup().await;
    let early = a.email_proof(&t.access_token).await;
    enroll_totp(&a, &store, &mut t).await;
    let at = &t.access_token;
    assert_eq!(code(a.request_email_proof(at, PW).await), 400);
    assert_eq!(code(a.begin_totp_enrollment(at, PW, Some(&early)).await), 401);
    assert_eq!(code(a.confirm_action(at, PW, Some(&early)).await), 401);
    let c = challenge(&a).await;
    let as_login = MfaProof { token: c.token, response: MfaResponse::Email };
    assert_eq!(code(a.complete_mfa(&as_login).await), 401);
}

#[tokio::test]
async fn email_proof_needs_password_and_is_limited() {
    let (mut a, _, t) = setup().await;
    a.rate_limits.email_recovery = RateLimits::in_memory().email_recovery;
    let at = &t.access_token;
    assert_eq!(code(a.request_email_proof(at, "wrong-password-xx").await), 401);
    for _ in 0..3 {
        assert_eq!(a.request_email_proof(at, PW).await.unwrap().email, MAIL);
    }
    assert_eq!(code(a.request_email_proof(at, PW).await), 429);
    assert!(a.request_password_reset(MAIL).await.unwrap().is_some(), "jatah reset terpisah");
}

#[tokio::test]
async fn reset_after_a_long_lock_recommends_mfa_only_when_missing() {
    let (mut a, store, _) = setup().await;
    a.rate_limits.login.max = 1;
    let reset = async |pw: &str, lock: bool| {
        for _ in 0..if lock { 2 } else { 0 } {
            let _ = a.login(MAIL, "wrong-password-xx", None).await;
        }
        let r = a.request_password_reset(MAIL).await.unwrap().unwrap();
        a.reset_password(&r, pw).await.unwrap().recommend_mfa
    };
    assert!(!reset("another-long-password-1", false).await, "tidak terkunci");
    assert!(reset("another-long-password-2", true).await);
    assert!(!reset("another-long-password-3", false).await, "kuncinya sudah terbuka");
    store.insert(MfaRecord { id: "t".into(), user_id: 1, kind: MfaKind::Totp, name: "x".into(), data: "{}".into(), created_at: Timestamp::now() }).await.unwrap();
    assert!(!reset("another-long-password-4", true).await, "sudah memakai MFA");
}

/// Perubahan faktor yang "commit" tepat sebelum sesi berikutnya tersimpan, jadi pencabutan sesinya
/// sudah lewat.
fn revoke_before_session(a: &Auth, store: &Arc<Factors>, change: fn(&mut Vec<MfaRecord>)) {
    let store = store.clone();
    *a.tokens.before_store.lock().unwrap() = Some(Box::new(move || change(&mut store.rows.lock().unwrap())));
}

fn live_sessions(a: &Auth) -> usize {
    let dead = a.tokens.tombstones.lock().unwrap().clone();
    a.tokens.tokens.lock().unwrap().values().filter(|t| !t.revoked && !dead.contains(&t.family_id)).count()
}

fn drop_factors(rows: &mut Vec<MfaRecord>) {
    rows.clear();
}

/// Faktor lain tetap ada, jadi user masih memakai MFA.
fn swap_factor(rows: &mut Vec<MfaRecord>) {
    rows.iter_mut().filter(|r| r.kind != MfaKind::RecoveryCode).for_each(|r| r.id = "lain".into());
}

fn renew_codes(rows: &mut Vec<MfaRecord>) {
    rows.iter_mut().filter(|r| r.kind == MfaKind::RecoveryCode).for_each(|r| r.data = r#"["baru"]"#.into());
}

#[tokio::test]
async fn login_with_a_factor_revoked_meanwhile_gets_no_session() {
    for change in [drop_factors as fn(&mut Vec<MfaRecord>), swap_factor] {
        let (a, store, mut t) = setup().await;
        let (secret, _) = enroll_totp(&a, &store, &mut t).await;
        a.revoke_all_sessions(1).await.unwrap();
        let c = challenge(&a).await;
        revoke_before_session(&a, &store, change);
        assert_eq!(code(a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await), 401);
        assert_eq!(live_sessions(&a), 0);
    }
    for change in [drop_factors as fn(&mut Vec<MfaRecord>), renew_codes] {
        let (a, store, mut t) = setup().await;
        let (_, codes) = enroll_totp(&a, &store, &mut t).await;
        a.revoke_all_sessions(1).await.unwrap();
        let c = challenge(&a).await;
        revoke_before_session(&a, &store, change);
        assert_eq!(code(a.complete_mfa(&recovery(&c.token, &codes[0])).await), 401);
        assert_eq!(live_sessions(&a), 0);
    }
}

#[tokio::test]
async fn passkey_revoked_meanwhile_gets_no_session() {
    let (a, store, t) = setup().await;
    let mut device = Device::new();
    let e = a.begin_passkey_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
    let cred = device.create(ORIGIN, &e.options);
    a.finish_passkey_enrollment(&t.access_token, &e.token, &cred, "Laptop").await.unwrap();
    a.revoke_all_sessions(1).await.unwrap();
    let c = challenge(&a).await;
    revoke_before_session(&a, &store, swap_factor);
    assert_eq!(code(a.complete_mfa(&device.get(ORIGIN, &c)).await), 401);
    assert_eq!(live_sessions(&a), 0);
}

#[tokio::test]
async fn sessions_after_confirmation_also_need_a_live_factor() {
    // ganti password dan ganti kode pemulihan sama-sama memberi sesi baru
    for renew in [false, true] {
        let (a, store, mut t) = setup().await;
        let (secret, _) = enroll_totp(&a, &store, &mut t).await;
        let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
        let proof = totp(&c.token, &totp_code(&secret));
        revoke_before_session(&a, &store, swap_factor);
        let got = if renew {
            code(a.regenerate_recovery_codes(&t.access_token, PW, Some(&proof)).await)
        } else {
            code(a.change_password(&t.access_token, PW, "another-long-password", Some(&proof)).await)
        };
        assert_eq!((got, live_sessions(&a)), (401, 0), "renew={renew}");
    }
}

#[tokio::test]
async fn a_recovery_code_still_manages_factors() {
    let (a, store, mut t) = setup().await;
    let (_, codes) = enroll_totp(&a, &store, &mut t).await;
    let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
    let renewed = a.regenerate_recovery_codes(&t.access_token, PW, Some(&recovery(&c.token, &codes[0]))).await.unwrap();
    let at = renewed.session.access_token;
    let c = a.mfa_challenge(&at).await.unwrap().unwrap();
    let id = a.mfa_status(1).await.unwrap().factors[0].id.clone();
    let last = a.remove_mfa_factor(&at, PW, Some(&recovery(&c.token, &renewed.recovery_codes[0])), &id).await.unwrap();
    assert!(a.refresh(&last.refresh_token).await.is_ok());
    assert!(store.rows.lock().unwrap().is_empty());
}

#[tokio::test]
async fn admin_reset_mfa_revokes_a_session_issued_between_its_steps() {
    let (a, store, mut t) = setup().await;
    enroll_totp(&a, &store, &mut t).await;
    // pendaftaran lain menerbitkan sesinya setelah pencabutan pertama, sebelum penghapusan kedua
    let tokens = a.tokens.clone();
    let issue = move || {
        let mut all = tokens.tokens.lock().unwrap();
        let mut new = all.values().next().unwrap().clone();
        (new.token, new.family_id, new.revoked) = ("baru".into(), "baru".into(), false);
        all.insert("baru".into(), new);
    };
    *store.before_remove_all.lock().unwrap() = Some((2, Box::new(issue)));
    a.reset_mfa(1).await.unwrap();
    assert!(a.tokens.tokens.lock().unwrap().contains_key("baru"), "jendelanya tidak tercakup");
    assert_eq!(live_sessions(&a), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_reset_mfa_wins_against_an_enrollment_in_progress() {
    // setiap `delay` menggeser reset ke titik tunggu lain di dalam pendaftaran
    let runs: Vec<_> = (0..48)
        .map(|delay| {
            tokio::spawn(async move {
                let (a, store, mut t) = setup().await;
                let first = delay % 2 == 0;
                let proof = if first {
                    a.email_proof(&t.access_token).await
                } else {
                    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
                    let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
                    totp(&c.token, &totp_code(&secret))
                };
                let e = a.begin_totp_enrollment(&t.access_token, PW, Some(&proof)).await.unwrap();
                let now = totp_code(&e.secret);
                let reset = async {
                    for _ in 0..delay / 2 {
                        tokio::task::yield_now().await;
                    }
                    a.reset_mfa(1).await.unwrap();
                };
                let (done, ()) = tokio::join!(a.finish_totp_enrollment(&t.access_token, &e.token, &now, "Pencuri"), reset);
                settle().await;
                let left = a.mfa_status(1).await.unwrap().factors.len();
                (delay, left, live_sessions(&a), done.is_ok())
            })
        })
        .collect();
    let mut finished = 0;
    for r in runs {
        let (delay, left, live, done) = r.await.unwrap();
        assert_eq!((left, live), (0, 0), "delay={delay}");
        finished += done as u32;
    }
    assert!(finished > 0 && finished < 48, "jendela balapannya tidak tercakup: {finished}");
}

#[tokio::test]
async fn sso_changes_nothing_until_mfa_is_proven() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let hash = a.users.users.lock().unwrap()[0].password_hash.clone();
    let start = async || {
        let l = a.sso_login(idp(MAIL, true, "g-1"), None).await.unwrap();
        assert_eq!(l.outcome, SsoOutcome::Linked);
        let LoginOutcome::MfaRequired(c) = l.login else { panic!("MFA dilewati") };
        c
    };
    let (c, second) = (start().await, start().await);
    assert_eq!(code(a.complete_mfa(&totp(&c.token, &wrong(&totp_code(&secret)))).await), 401);
    assert_eq!(a.users.users.lock().unwrap()[0].password_hash, hash, "password tidak terhapus");
    assert!(a.users.identities.lock().unwrap().is_empty(), "identitas belum tertaut");
    assert!(a.verify_token_strict(&t.access_token).await.is_ok(), "sesi pemilik tetap hidup");

    let done = a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.unwrap();
    assert!(a.users.users.lock().unwrap()[0].password_hash.is_empty());
    assert_eq!(a.users.find_by_identity("https://idp.test", "g-1").await.unwrap().unwrap().id, 1);
    assert_eq!(code(a.verify_token_strict(&t.access_token).await), 401, "sesi lama dicabut saat tertaut");
    assert!(a.refresh(&done.refresh_token).await.is_ok());
    // password sudah berganti sejak challenge kedua dibuat
    next_step(&store);
    assert_eq!(code(a.complete_mfa(&totp(&second.token, &totp_code(&secret))).await), 401);
    assert_eq!(a.sso_login(idp(MAIL, true, "g-1"), None).await.unwrap().outcome, SsoOutcome::Existing);
}

#[tokio::test]
async fn pending_sso_links_on_a_passwordless_account_can_both_finish() {
    let (a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    a.users.users.lock().unwrap()[0].password_hash.clear();
    let mut pending = Vec::new();
    for _ in 0..2 {
        let LoginOutcome::MfaRequired(c) = a.sso_login(idp(MAIL, true, "g-1"), None).await.unwrap().login else { panic!() };
        pending.push(c);
    }
    for c in pending {
        next_step(&store);
        a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await.unwrap();
    }
    assert_eq!(a.users.identities.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_first_factor_saved_during_confirmation_is_not_touched_without_proof() {
    for remove in [false, true] {
        let (a, store, t) = setup().await;
        let row = |id: &str, kind, data: &str| MfaRecord { id: id.into(), user_id: 1, kind, name: "x".into(), data: data.into(), created_at: Timestamp::now() };
        let rows = vec![row("totp_owner", MfaKind::Totp, "{}"), row("recovery_1", MfaKind::RecoveryCode, r#"["milik-pemilik"]"#)];
        *store.after_lists.lock().unwrap() = Some((1, rows));
        let got = if remove {
            code(a.remove_mfa_factor(&t.access_token, PW, None, "totp_owner").await)
        } else {
            code(a.regenerate_recovery_codes(&t.access_token, PW, None).await)
        };
        assert_eq!(got, 401, "remove={remove}");
        let rows = store.rows.lock().unwrap();
        assert!(rows.len() == 2 && rows[1].data == r#"["milik-pemilik"]"#, "remove={remove}");
        assert_eq!(live_sessions(&a), 1, "sesi tidak ikut dicabut");
    }
}

#[tokio::test]
async fn failed_revocation_keeps_the_old_recovery_codes() {
    let (a, store, mut t) = setup().await;
    let (secret, codes) = enroll_totp(&a, &store, &mut t).await;
    let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
    let set = |down| a.tokens.revoke_fails.store(down, std::sync::atomic::Ordering::SeqCst);
    set(true);
    assert!(a.regenerate_recovery_codes(&t.access_token, PW, Some(&totp(&c.token, &totp_code(&secret)))).await.is_err());
    set(false);
    let c = challenge(&a).await;
    a.complete_mfa(&recovery(&c.token, &codes[0])).await.unwrap();
}

#[tokio::test]
async fn email_proof_works_once_for_any_purpose() {
    let (a, _, t) = setup().await;
    let at = &t.access_token;
    let proof = a.email_proof(at).await;
    assert!(a.request_email_change(at, PW, "new@x.io", Some(&proof)).await.unwrap().is_some());
    assert_eq!(code(a.request_email_change(at, PW, "other@x.io", Some(&proof)).await), 401);
    assert_eq!(code(a.begin_totp_enrollment(at, PW, Some(&proof)).await), 401);

    let proof = a.email_proof(at).await;
    let (x, y) = tokio::join!(a.begin_totp_enrollment(at, PW, Some(&proof)), a.begin_passkey_enrollment(at, PW, Some(&proof)));
    assert!(x.is_ok() ^ y.is_ok(), "paralel pun hanya satu");
}

#[tokio::test]
async fn passkeys_and_recovery_codes_survive_a_key_change() {
    let (mut a, store, t) = setup().await;
    let mut device = Device::new();
    let e = a.begin_passkey_enrollment(&t.access_token, PW, Some(&a.email_proof(&t.access_token).await)).await.unwrap();
    let cred = device.create(ORIGIN, &e.options);
    let codes = a.finish_passkey_enrollment(&t.access_token, &e.token, &cred, "Laptop").await.unwrap().recovery_codes;
    // key lama langsung dilepas, tanpa masa transisi
    let new_key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [9u8; 32]);
    a.mfa = Some(MfaConfig::new(store, "Argus Test", &new_key).unwrap().with_passkeys("x.io", &[ORIGIN]).unwrap());
    let c = challenge(&a).await;
    a.complete_mfa(&device.get(ORIGIN, &c)).await.unwrap();
    let c = challenge(&a).await;
    a.complete_mfa(&recovery(&c.token, &codes[0])).await.unwrap();
}

#[tokio::test]
async fn owner_activity_gives_a_totp_guesser_no_new_budget() {
    let (mut a, store, mut t) = setup().await;
    a.rate_limits.confirm_total.max = 12;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let mut failed = 0;
    for _ in 0..6 {
        // penebak tetap di bawah batas 15 menit
        let c = challenge(&a).await;
        for _ in 0..4 {
            failed += (code(a.complete_mfa(&totp(&c.token, &wrong(&totp_code(&secret)))).await) == 401) as u32;
        }
        // pemilik login dan mengonfirmasi withdraw
        let c = challenge(&a).await;
        let _ = a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await;
        next_step(&store);
        let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
        a.confirm_action(&t.access_token, PW, Some(&totp(&c.token, &totp_code(&secret)))).await.unwrap();
        next_step(&store);
    }
    assert_eq!(failed, 12, "login dan konfirmasi pemilik tidak boleh mengisi ulang jatah penebak");
}

#[tokio::test]
async fn a_device_that_completed_mfa_keeps_its_own_totp_budget() {
    let (mut a, store, mut t) = setup().await;
    let before_mfa = t.device_token.clone().unwrap();
    a.rate_limits.confirm_total.max = 5;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let device = t.device_token.clone().expect("sesi dari pendaftaran");
    let login = async |device: Option<&str>| {
        let LoginOutcome::MfaRequired(c) = a.login(MAIL, PW, device).await.unwrap() else { panic!("MFA dilewati") };
        c.token
    };
    let c = login(None).await;
    for i in 0..6 {
        assert_eq!(code(a.complete_mfa(&totp(&c, &wrong(&totp_code(&secret)))).await), if i < 5 { 401 } else { 429 });
    }
    // token perangkat dari sebelum MFA, atau dari login password saja, tidak memberi jatah baru
    let c = login(Some(&before_mfa)).await;
    assert_eq!(code(a.complete_mfa(&totp(&c, &totp_code(&secret))).await), 429);

    let c = login(Some(&device)).await;
    assert_eq!(code(a.complete_mfa(&totp(&c, &wrong(&totp_code(&secret)))).await), 401);
    a.complete_mfa(&totp(&c, &totp_code(&secret))).await.unwrap();
    next_step(&store);
    let c = login(Some(&device)).await; // salah ketik sebelum berhasil tidak menumpuk
    for i in 0..6 {
        assert_eq!(code(a.complete_mfa(&totp(&c, &wrong(&totp_code(&secret)))).await), if i < 5 { 401 } else { 429 }, "jatah perangkat juga terbatas");
    }
}

#[tokio::test]
async fn a_reset_does_not_hand_out_a_totp_budget() {
    let (mut a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let r = a.request_password_reset(MAIL).await.unwrap().unwrap();
    let device = a.reset_password(&r, "another-long-password").await.unwrap().device_token;
    a.rate_limits.confirm_total.max = 5;
    // penguasa email mengulang reset untuk mendapat perangkat baru: tetap satu jatah
    for i in 0..6 {
        let LoginOutcome::MfaRequired(c) = a.login(MAIL, "another-long-password", [None, Some(&*device)][i % 2]).await.unwrap() else { panic!() };
        assert_eq!(code(a.complete_mfa(&totp(&c.token, &wrong(&totp_code(&secret)))).await), if i < 5 { 401 } else { 429 }, "{i}");
    }
}

#[tokio::test]
async fn the_owner_is_told_about_failed_mfa_from_unknown_devices() {
    let (mut a, store, mut t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &mut t).await;
    let told = Arc::new(Mutex::new(0));
    let hook = told.clone();
    a.on_alert = Some(Arc::new(move |SecurityAlert::MfaFailed { user_id }| {
        assert_eq!(user_id, 1);
        *hook.lock().unwrap() += 1;
    }));
    let bad = wrong(&totp_code(&secret));
    // perangkat dan sesi milik user sendiri: tidak perlu email
    let LoginOutcome::MfaRequired(c) = a.login(MAIL, PW, t.device_token.as_deref()).await.unwrap() else { panic!() };
    a.complete_mfa(&totp(&c.token, &bad)).await.err().unwrap();
    let c = a.mfa_challenge(&t.access_token).await.unwrap().unwrap();
    a.confirm_action(&t.access_token, PW, Some(&totp(&c.token, &bad))).await.err().unwrap();
    assert_eq!(*told.lock().unwrap(), 0);

    let (events, _guard) = capture_events();
    let c = challenge(&a).await;
    a.complete_mfa(&recovery(&c.token, "salah-salah")).await.err().unwrap();
    for _ in 0..10 {
        a.complete_mfa(&totp(&c.token, &bad)).await.err().unwrap();
    }
    assert_eq!(*told.lock().unwrap(), 1, "sekali sehari, bukan sekali per tebakan");
    let events = events.lock().unwrap();
    assert_eq!(events.iter().filter(|e| *e == "mfa_guessing").count(), 1, "{events:?}");
    assert_eq!(events.iter().filter(|e| *e == "mfa_failed").count(), 11, "{events:?}");
}

#[tokio::test]
async fn a_stale_idp_session_needs_an_argus_factor() {
    let (mut a, store, _) = setup().await;
    a.oidc_policy = Some(OidcPolicy { allowed_domains: vec![], auto_provision: false, require_hosted_domain: false, required_amr: vec![] });
    a.sso_only = true;
    a.users.users.lock().unwrap()[0].password_hash.clear();
    a.users.identities.lock().unwrap().push(("https://idp.test".into(), "s1".into(), 1));
    let mut t = a.sso_login(idp(MAIL, true, "s1"), None).await.unwrap().login.without_mfa().unwrap();
    // Google: tanpa `auth_time`
    let weak = async |at: &str| Reauth::Sso(a.sso_reauth(at, idp(MAIL, true, "s1"), Timestamp::now().as_second()).await.unwrap());

    let at = t.access_token.clone();
    assert_eq!(code(a.confirm_action(&at, weak(&at).await, None).await), 403);
    assert_eq!(code(a.begin_totp_enrollment(&at, weak(&at).await, None).await), 401, "faktor pertama tetap butuh bukti email");
    let proof = a.request_email_proof(&at, weak(&at).await).await.unwrap();
    let proof = MfaProof { token: proof.token, response: MfaResponse::Email };
    let e = a.begin_totp_enrollment(&at, weak(&at).await, Some(&proof)).await.unwrap();
    t = a.finish_totp_enrollment(&at, &e.token, &totp_code(&e.secret), "HP").await.unwrap().session.unwrap();
    next_step(&store);

    let at = &t.access_token;
    let reauth = weak(at).await;
    assert_eq!(code(a.confirm_action(at, &reauth, None).await), 401, "MFA wajib");
    let c = a.mfa_challenge(at).await.unwrap().unwrap();
    assert_eq!(code(a.confirm_action(at, &reauth, Some(&totp(&c.token, &wrong(&totp_code(&e.secret))))).await), 401);
    // salah ketik kode tidak memaksa user kembali ke IdP
    let c = a.mfa_challenge(at).await.unwrap().unwrap();
    assert!(a.confirm_action(at, &reauth, Some(&totp(&c.token, &totp_code(&e.secret)))).await.is_ok());
}

#[tokio::test]
async fn a_first_factor_holds_withdrawals_and_can_be_cancelled_by_mail() {
    let (a, store, t) = setup().await;
    let at = &t.access_token;
    let e = a.begin_totp_enrollment(at, PW, Some(&a.email_proof(at).await)).await.unwrap();
    assert!(!a.security_hold(1).await.unwrap(), "belum ada yang berubah");
    let done = a.finish_totp_enrollment(at, &e.token, &totp_code(&e.secret), "HP pencuri").await.unwrap();
    assert!(a.security_hold(1).await.unwrap());
    assert!(!serde_json::to_string(&done).unwrap().contains("cancel"), "tidak boleh keluar lewat respons HTTP");
    let cancel = done.cancel_token.unwrap();
    let thief = done.session.unwrap();
    next_step(&store);

    // faktor berikutnya dibuktikan dengan faktor yang ada
    let c = a.mfa_challenge(&thief.access_token).await.unwrap().unwrap();
    let e2 = a.begin_totp_enrollment(&thief.access_token, PW, Some(&totp(&c.token, &totp_code(&e.secret)))).await.unwrap();
    let second = a.finish_totp_enrollment(&thief.access_token, &e2.token, &totp_code(&e2.secret), "B").await.unwrap();
    assert!(second.cancel_token.is_none());

    for bad in [thief.device_token.as_deref().unwrap(), &thief.access_token, "x"] {
        assert_eq!(code(a.cancel_first_mfa(bad).await), 401);
    }
    for s in ["hold", "hold-spare"] {
        a.rate_limits.limiter.clear(&a.rate_limits.key(s, "1")).await.unwrap();
    }
    assert_eq!(a.cancel_first_mfa(&cancel).await.unwrap(), 1);
    assert!(a.mfa_status(1).await.unwrap().factors.is_empty());
    assert_eq!(code(a.verify_token_strict(&thief.access_token).await), 401);
    assert!(a.security_hold(1).await.unwrap(), "dimulai lagi");
    assert_eq!(code(a.cancel_first_mfa(&cancel).await), 401, "sekali pakai");

    // tautan lama tidak menghapus faktor yang didaftarkan sesudahnya
    let mut t = a.signin(MAIL, PW).await.unwrap();
    enroll_totp(&a, &store, &mut t).await;
    assert_eq!(code(a.cancel_first_mfa(&cancel).await), 401);
    assert_eq!(a.mfa_status(1).await.unwrap().factors.len(), 1);
}

#[tokio::test]
async fn a_reset_with_mfa_does_not_hold_withdrawals() {
    let (a, store, mut t) = setup().await;
    enroll_totp(&a, &store, &mut t).await;
    for s in ["hold", "hold-spare"] {
        a.rate_limits.limiter.clear(&a.rate_limits.key(s, "1")).await.unwrap();
    }
    let r = a.request_password_reset(MAIL).await.unwrap().unwrap();
    a.reset_password(&r, "another-long-password").await.unwrap();
    assert!(!a.security_hold(1).await.unwrap(), "faktornya tetap diminta saat withdraw");
}

/// Menghitung peringatan; pesannya tidak punya `event`.
struct Warnings(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Warnings {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        *m.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct V<'a>(&'a mut Vec<String>);
        impl tracing::field::Visit for V<'_> {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                if f.name() == "message" {
                    self.0.push(format!("{v:?}"));
                }
            }
        }
        event.record(&mut V(&mut self.0.lock().unwrap()));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn risky_settings_are_reported_at_startup() {
    drop(capture_events()); // subscriber kedua yang permanen, lihat `capture_events`
    let start = async |sso_only: bool, checker: bool| {
        let log = Arc::new(Mutex::new(Vec::new()));
        let guard = tracing::subscriber::set_default(Warnings(log.clone()));
        let mut c = config(&keys().a_priv, &keys().a_pub, "app-a", 900);
        c.sso_only = sso_only;
        if checker {
            c.password = c.password.with_breach_checker(crate::auth::HibpChecker::new().unwrap());
        }
        // issuer yang tidak bisa dihubungi: peringatannya harus sudah tertulis sebelum itu
        let mut o = OidcConfig::google("id".into(), "s".into(), "https://x.example/cb".into()).with_required_amr(vec!["mfa".into()]);
        o.issuer_url = "http://127.0.0.1:1".into();
        c.oidc = Some(o);
        assert!(ArgusAuth::new(c, Users::default(), Tokens::default()).await.is_err());
        drop(guard);
        let log = log.lock().unwrap();
        ["breach_checker", "required_amr"].map(|w| log.iter().any(|m| m.contains(w)))
    };
    assert_eq!(start(false, false).await, [true, true]);
    assert_eq!(start(false, true).await, [false, true]);
    assert_eq!(start(true, false).await, [false, false]);
}
