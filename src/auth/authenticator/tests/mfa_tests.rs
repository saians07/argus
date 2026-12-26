use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::Url;

use super::*;
use crate::auth::mfa::{MfaChallenge, MfaConfig, MfaKind, MfaProof, MfaRecord, MfaResponse, MfaStore};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const MAIL: &str = "a@x.io";

#[derive(Default)]
struct Factors {
    rows: Mutex<Vec<MfaRecord>>,
    down: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl MfaStore for Factors {
    async fn list(&self, user_id: i64) -> Result<Vec<MfaRecord>, ArgusErr> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ArgusErr::operation_ori("database mati"));
        }
        let rows = self.rows.lock().unwrap().iter().filter(|r| r.user_id == user_id).cloned().collect();
        tokio::task::yield_now().await;
        Ok(rows)
    }
    async fn insert(&self, record: MfaRecord) -> Result<(), ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        if rows.iter().any(|r| r.id == record.id) {
            return Err(ArgusErr::operation_ori("UNIQUE"));
        }
        rows.push(record);
        Ok(())
    }
    async fn replace_data(&self, id: &str, expected: &str, new: &str) -> Result<bool, ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        let Some(r) = rows.iter_mut().find(|r| r.id == id && r.data == expected) else { return Ok(false) };
        r.data = new.into();
        Ok(true)
    }
    async fn remove(&self, user_id: i64, id: &str) -> Result<bool, ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|r| r.user_id != user_id || r.id != id);
        Ok(rows.len() != before)
    }
    async fn remove_all(&self, user_id: i64) -> Result<(), ArgusErr> {
        self.rows.lock().unwrap().retain(|r| r.user_id != user_id);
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

/// Mendaftarkan TOTP; mengembalikan secret dan kode pemulihan.
async fn enroll_totp(a: &Auth, store: &Factors, at: &str) -> (String, Vec<String>) {
    let e = a.begin_totp_enrollment(at, PW, None).await.unwrap();
    let done = a.finish_totp_enrollment(at, &e.token, &totp_code(&e.secret), "HP").await.unwrap();
    next_step(store);
    (e.secret, done.recovery_codes)
}

async fn challenge(a: &Auth) -> MfaChallenge {
    match a.login(MAIL, PW).await.unwrap() {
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

    let e = a.begin_totp_enrollment(&t.access_token, PW, None).await.unwrap();
    assert!(e.otpauth_url.starts_with("otpauth://totp/") && e.otpauth_url.contains(&e.secret));
    assert!(a.signin(MAIL, PW).await.is_ok(), "belum aktif sebelum kode dikonfirmasi");
    let good = totp_code(&e.secret);
    assert_eq!(code(a.finish_totp_enrollment(&t.access_token, &e.token, &wrong(&good), "HP").await), 400);
    let done = a.finish_totp_enrollment(&t.access_token, &e.token, &good, "HP").await.unwrap();
    assert_eq!(done.recovery_codes.len(), 10);
    assert_eq!(code(a.finish_totp_enrollment(&t.access_token, &e.token, &good, "HP").await), 401, "token pendaftaran sekali pakai");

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
    let (a, store, t) = setup().await;
    let (secret, codes) = enroll_totp(&a, &store, &t.access_token).await;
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
    let LoginOutcome::MfaRequired(c) = a.login("b@x.io", PW).await.unwrap() else { panic!() };
    assert_eq!(code(a.complete_mfa(&totp(&c.token, &totp_code(&secret))).await), 501);
}

#[tokio::test]
async fn totp_code_and_challenge_are_single_use_even_in_parallel() {
    let (a, store, t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &t.access_token).await;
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
    let (a, store, t) = setup().await;
    let (secret, codes) = enroll_totp(&a, &store, &t.access_token).await;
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
    let (a, store, t) = setup().await;
    let (secret, codes) = enroll_totp(&a, &store, &t.access_token).await;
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
    a.complete_mfa(&recovery(&c.token, &new[0])).await.unwrap();
}

#[tokio::test]
async fn passkey_login_and_its_binding() {
    let (a, store, t) = setup().await;
    let mut device = Device::new();
    let e = a.begin_passkey_enrollment(&t.access_token, PW, None).await.unwrap();
    let cred = device.create(ORIGIN, &e.options);
    let done = a.finish_passkey_enrollment(&t.access_token, &e.token, &cred, "Laptop").await.unwrap();
    assert_eq!(done.recovery_codes.len(), 10);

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
    a.finish_passkey_enrollment(&t.access_token, &e.token, &cred, "HP").await.unwrap();
    assert_eq!(a.mfa_status(1).await.unwrap().factors.len(), 2);
}

#[tokio::test]
async fn password_reset_and_sso_do_not_bypass_mfa() {
    let (a, store, t) = setup().await;
    let (secret, _) = enroll_totp(&a, &store, &t.access_token).await;
    let pending = challenge(&a).await;
    let token = a.request_password_reset(MAIL).await.unwrap().unwrap();
    let new_pw = "another-long-password";
    a.reset_password(&token, new_pw).await.unwrap();
    assert_eq!(code(a.complete_mfa(&totp(&pending.token, &totp_code(&secret))).await), 401, "challenge lama mati");
    assert!(matches!(a.login(MAIL, new_pw).await.unwrap(), LoginOutcome::MfaRequired(_)));

    let live = |a: &Auth| a.tokens.tokens.lock().unwrap().values().filter(|t| !t.revoked).count();
    assert_eq!(live(&a), 0);
    for expected in [SsoOutcome::Linked, SsoOutcome::Existing] {
        let l = a.sso_login(idp(MAIL, true, "g-1")).await.unwrap();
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
    let (a, store, t) = setup().await;
    let at = &t.access_token;
    assert_eq!(a.confirm_action(at, PW, None).await.unwrap().sub, 1);
    assert_eq!(code(a.confirm_action(at, "wrong-password-123", None).await), 401);
    assert_eq!(code(a.confirm_action("bukan-token", PW, None).await), 401);

    let (secret, _) = enroll_totp(&a, &store, at).await;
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
    let (a, store, t) = setup().await;
    let at = &t.access_token;
    let (secret, _) = enroll_totp(&a, &store, at).await;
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
    let (a, store, t) = setup().await;
    enroll_totp(&a, &store, &t.access_token).await;
    store.down.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(a.login(MAIL, PW).await.is_err());
    assert!(a.confirm_action(&t.access_token, PW, None).await.is_err());
}

#[tokio::test]
async fn admin_reset_mfa_removes_factors_and_sessions() {
    let (a, store, t) = setup().await;
    enroll_totp(&a, &store, &t.access_token).await;
    a.reset_mfa(1).await.unwrap();
    assert_eq!(code(a.refresh(&t.refresh_token).await), 401);
    assert!(a.signin(MAIL, PW).await.is_ok());
}

#[tokio::test]
async fn offboarding_cuts_every_way_in() {
    let (a, store, _) = setup().await;
    a.sso_login(idp(MAIL, true, "g-1")).await.unwrap();
    let reset = a.request_password_reset(MAIL).await.unwrap().unwrap();
    a.reset_password(&reset, PW).await.unwrap();
    let t = a.signin(MAIL, PW).await.unwrap();
    let (secret, _) = enroll_totp(&a, &store, &t.access_token).await;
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
    assert_eq!(code(a.sso_login(idp(MAIL, true, "g-1")).await), 403);
    assert_eq!(code(a.sso_login(idp("renamed@x.io", true, "g-1")).await), 403);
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
