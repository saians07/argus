//! Regression test keamanan untuk modul `auth`, dipakai sebagai uji serangan.
//! Setiap test menegaskan perilaku AMAN; test merah berarti celah kembali terbuka.
//!
//! OIDC diuji end-to-end terhadap IdP palsu lokal (HTTP sungguhan), tanpa jaringan eksternal.
//! Key RSA dibuat sekali lalu di-cache di target/ (bukan di repo).
//!
//! Jalankan: cargo test --release --features auth --test auth_security -- --test-threads=1
#![cfg(feature = "auth")]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use argus::{
    auth::*,
    errors::error::ArgusErr,
};
use jiff::Timestamp;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const PW: &str = "correct-horse-battery";

// ── Key RSA (di-cache di target/argus-test-keys, lihat tests/support) ──────

mod support;
use support::Pair;

struct Keys {
    app: Pair,
    idp: Pair,
    idp2: Pair,
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        let mut k = support::load(&[("rsa2048-1", 2048), ("rsa2048-2", 2048), ("rsa2048-3", 2048)]).into_iter();
        Keys { app: k.next().unwrap(), idp: k.next().unwrap(), idp2: k.next().unwrap() }
    })
}

fn pair(name: &str) -> &'static Pair {
    match name {
        "idp" => &keys().idp,
        "idp2" => &keys().idp2,
        _ => &keys().app,
    }
}

// ── Penyimpanan in-memory ───────────────────────────────────────────────────

#[derive(Clone, Default)]
struct Users {
    rows: Arc<Mutex<Vec<AuthUser>>>,
    identities: Arc<Mutex<Vec<(String, String, i64)>>>,
}

impl Users {
    fn insert(&self, email: &str, fullname: &str, hash: &str, verified: bool) -> Result<AuthUser, ArgusErr> {
        let mut v = self.rows.lock().unwrap();
        if v.iter().any(|u| u.email.eq_ignore_ascii_case(email)) {
            return Err(ArgusErr::BADREQUEST); // UNIQUE(lower(email))
        }
        let u = AuthUser {
            id: v.len() as i64 + 1,
            email: email.into(),
            fullname: fullname.into(),
            is_active: true,
            password_hash: hash.into(),
            email_verified: verified,
        };
        v.push(u.clone());
        Ok(u)
    }
    fn set_active(&self, idx: usize, active: bool) {
        self.rows.lock().unwrap()[idx].is_active = active;
    }
    fn len(&self) -> usize {
        self.rows.lock().unwrap().len()
    }
}

#[async_trait::async_trait]
impl UserRepository for Users {
    async fn find_by_id(&self, id: i64) -> Result<Option<AuthUser>, ArgusErr> {
        Ok(self.rows.lock().unwrap().iter().find(|u| u.id == id).cloned())
    }
    async fn find_by_email(&self, e: &str) -> Result<Option<AuthUser>, ArgusErr> {
        Ok(self.rows.lock().unwrap().iter().find(|u| u.email.eq_ignore_ascii_case(e)).cloned())
    }
    async fn create(&self, e: &str, f: &str, h: &str) -> Result<AuthUser, ArgusErr> {
        self.insert(e, f, h, false)
    }
    async fn find_by_identity(&self, iss: &str, sub: &str) -> Result<Option<AuthUser>, ArgusErr> {
        let uid = self.identities.lock().unwrap().iter().find(|(i, s, _)| i == iss && s == sub).map(|x| x.2);
        Ok(uid.and_then(|id| self.rows.lock().unwrap().iter().find(|u| u.id == id).cloned()))
    }
    async fn create_with_identity(&self, e: &str, f: &str, iss: &str, sub: &str) -> Result<AuthUser, ArgusErr> {
        let u = self.insert(e, f, "", true)?;
        self.identities.lock().unwrap().push((iss.into(), sub.into(), u.id));
        Ok(u)
    }
    async fn verify_email_with_password(&self, uid: i64, hash: &str) -> Result<bool, ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        let Some(u) = rows.iter_mut().find(|u| u.id == uid && u.is_active && !u.email_verified) else {
            return Ok(false);
        };
        u.password_hash = hash.into();
        u.email_verified = true;
        Ok(true)
    }
    async fn reset_password(&self, uid: i64, email: &str, expected: &str, new: &str) -> Result<bool, ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        let Some(u) = rows.iter_mut().find(|u| u.id == uid && u.is_active && u.email == email && u.password_hash == expected) else {
            return Ok(false);
        };
        u.password_hash = new.into();
        u.email_verified = true;
        Ok(true)
    }
    async fn replace_password_hash(&self, uid: i64, expected: &str, new: &str) -> Result<bool, ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        let Some(u) = rows.iter_mut().find(|u| u.id == uid && u.is_active && u.password_hash == expected) else {
            return Ok(false);
        };
        u.password_hash = new.into();
        Ok(true)
    }
    async fn change_password(&self, uid: i64, expected: &str, new: &str) -> Result<bool, ArgusErr> {
        self.replace_password_hash(uid, expected, new).await
    }
    async fn change_email(&self, uid: i64, expected: &str, hash: &str, new: &str) -> Result<bool, ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        let Some(u) = rows.iter_mut().find(|u| u.id == uid && u.is_active && u.email == expected && u.password_hash == hash) else {
            return Ok(false);
        };
        self.identities.lock().unwrap().retain(|x| x.2 != uid);
        u.email = new.into();
        u.email_verified = true;
        Ok(true)
    }
    async fn offboard(&self, uid: i64) -> Result<bool, ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        let Some(u) = rows.iter_mut().find(|u| u.id == uid) else { return Ok(false) };
        u.is_active = false;
        u.password_hash.clear();
        Ok(true)
    }
    async fn claim_unverified_with_identity(&self, uid: i64, iss: &str, sub: &str) -> Result<(), ArgusErr> {
        let mut rows = self.rows.lock().unwrap();
        let u = rows.iter_mut().find(|u| u.id == uid).ok_or(ArgusErr::NOTFOUND)?;
        if u.email_verified {
            return Err(ArgusErr::FORBIDDEN);
        }
        u.email_verified = true;
        u.password_hash.clear();
        self.identities.lock().unwrap().push((iss.into(), sub.into(), uid));
        Ok(())
    }
    async fn link_identity(&self, uid: i64, _email: &str, iss: &str, sub: &str) -> Result<(), ArgusErr> {
        let mut ids = self.identities.lock().unwrap();
        if ids.iter().any(|(i, s, u)| (i == iss && s == sub) || (i == iss && *u == uid)) {
            return Err(ArgusErr::BADREQUEST);
        }
        ids.push((iss.into(), sub.into(), uid));
        if let Some(u) = self.rows.lock().unwrap().iter_mut().find(|u| u.id == uid) {
            u.password_hash.clear(); // kontrak: link_identity menjadikan akun SSO-only
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
struct Tokens {
    rows: Arc<Mutex<HashMap<String, StoredToken>>>,
    tombstones: Arc<Mutex<std::collections::HashSet<String>>>,
}

#[async_trait::async_trait]
impl TokenStore for Tokens {
    async fn store(&self, uid: i64, fam: &str, fam_exp: Timestamp, t: &str, exp: Timestamp) -> Result<(), ArgusErr> {
        for _ in 0..3 {
            tokio::task::yield_now().await; // jendela race logout vs refresh
        }
        self.rows.lock().unwrap().insert(
            t.into(),
            StoredToken { user_id: uid, family_id: fam.into(), family_expires_at: fam_exp, token: t.into(), expires_at: exp, revoked: false },
        );
        Ok(())
    }
    async fn find(&self, t: &str) -> Result<Option<StoredToken>, ArgusErr> {
        let r = self.rows.lock().unwrap().get(t).cloned();
        tokio::time::sleep(Duration::from_millis(5)).await; // latensi DB, melebarkan jendela race
        Ok(r)
    }
    async fn consume(&self, t: &str) -> Result<Option<StoredToken>, ArgusErr> {
        let mut m = self.rows.lock().unwrap();
        let tomb = self.tombstones.lock().unwrap();
        Ok(match m.get_mut(t) {
            Some(x) if !x.revoked && !tomb.contains(&x.family_id) => {
                x.revoked = true;
                Some(x.clone())
            }
            _ => None,
        })
    }
    async fn revoke_family(&self, f: &str) -> Result<(), ArgusErr> {
        self.tombstones.lock().unwrap().insert(f.into());
        self.rows.lock().unwrap().values_mut().filter(|t| t.family_id == f).for_each(|t| t.revoked = true);
        Ok(())
    }
    async fn revoke_all_for_user(&self, u: i64) -> Result<(), ArgusErr> {
        let fams: Vec<String> = self.rows.lock().unwrap().values().filter(|t| t.user_id == u).map(|t| t.family_id.clone()).collect();
        for f in fams {
            self.revoke_family(&f).await?;
        }
        Ok(())
    }
    async fn is_family_active(&self, f: &str, u: i64) -> Result<bool, ArgusErr> {
        let known = self.rows.lock().unwrap().values().any(|t| t.family_id == f && t.user_id == u && t.family_expires_at > Timestamp::now());
        Ok(known && !self.tombstones.lock().unwrap().contains(f))
    }
    async fn is_family_revoked(&self, f: &str) -> Result<bool, ArgusErr> {
        Ok(self.tombstones.lock().unwrap().contains(f))
    }
}

fn config(oidc: Option<OidcConfig>) -> AuthConfig {
    AuthConfig {
        jwt: JwtConfig {
            algorithm: JwtAlgorithm::RS256,
            previous_keys: vec![],
            private_key_pem: pair("app").private_pem.clone(),
            public_key_pem: pair("app").public_pem.clone(),
            access_token_ttl: Duration::from_secs(900),
            refresh_token_ttl: Duration::from_secs(604800),
            session_max_lifetime: Duration::from_secs(86400 * 30),
            audience: "app-a".into(),
            issuer: "argus-test".into(),
            internal_key: "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=".into(),
        },
        oidc,
        mfa: None,
        password: PasswordPolicy::default(),
        rate_limits: {
            let mut l = RateLimits::in_memory(); // cooldown email diuji di unit test
            l.email_verification_max = u32::MAX;
            l.email.max = u32::MAX;
            l
        },
        max_concurrent_password_ops: 4,
        max_public_password_ops_per_minute: u32::MAX,
        sso_only: false,
        on_alert: None,
        require_verified_email: false,
        email_verification_ttl: Duration::from_secs(600),
    }
}

#[async_trait::async_trait]
trait SignIn {
    async fn signin(&self, email: &str, password: &str) -> Result<TokenPair, ArgusErr>;
}

#[async_trait::async_trait]
impl SignIn for ArgusAuth<Users, Tokens> {
    async fn signin(&self, email: &str, password: &str) -> Result<TokenPair, ArgusErr> {
        self.login(email, password, None).await?.without_mfa()
    }
}

async fn mk(oidc: Option<OidcConfig>) -> (ArgusAuth<Users, Tokens>, Users, Tokens) {
    let (u, t) = (Users::default(), Tokens::default());
    (ArgusAuth::new(config(oidc), u.clone(), t.clone()).await.unwrap(), u, t)
}

fn code(r: Result<impl Sized, ArgusErr>) -> i32 {
    r.err().expect("diharapkan error").error_code()
}

// ── IdP palsu ───────────────────────────────────────────────────────────────

struct Idp {
    claims: serde_json::Value,
    key: &'static str,
    saw_pkce_verifier: bool,
}

async fn read_request(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await.unwrap();
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf).to_string();
        if let Some(pos) = text.find("\r\n\r\n") {
            let len = text[..pos]
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                .unwrap_or(0);
            if buf.len() >= pos + 4 + len {
                return text;
            }
        }
        if n == 0 {
            return text;
        }
    }
}

/// `nonce` harus sama dengan `OidcSession::nonce` yang dipakai test.
async fn idp(claims: serde_json::Value, nonce: &'static str) -> (OidcConfig, Arc<Mutex<Idp>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iss = format!("http://{}", l.local_addr().unwrap());
    let st = Arc::new(Mutex::new(Idp { claims, key: "idp", saw_pkce_verifier: false }));
    let (s2, i2) = (st.clone(), iss.clone());
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let (st, iss) = (s2.clone(), i2.clone());
            tokio::spawn(async move {
                let r = read_request(&mut s).await;
                let body = if r.contains("/.well-known") {
                    serde_json::json!({"issuer":iss,"authorization_endpoint":format!("{iss}/a"),"token_endpoint":format!("{iss}/t"),"jwks_uri":format!("{iss}/jwks"),"response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]})
                } else if r.contains("/jwks") {
                    let k = st.lock().unwrap().key;
                    serde_json::json!({"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":k,"n":pair(k).jwk_n,"e":"AQAB"}]})
                } else {
                    let (mut c, k) = {
                        let mut g = st.lock().unwrap();
                        g.saw_pkce_verifier |= r.contains("code_verifier=");
                        (g.claims.clone(), g.key)
                    };
                    let now = Timestamp::now().as_second();
                    for (a, v) in [("iss", serde_json::json!(iss)), ("aud", "cid".into()), ("iat", now.into()), ("exp", (now + 300).into()), ("nonce", nonce.into())] {
                        c[a] = v;
                    }
                    let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
                    h.kid = Some(k.into());
                    let t = jsonwebtoken::encode(&h, &c, &jsonwebtoken::EncodingKey::from_rsa_pem(pair(k).private_pem.as_bytes()).unwrap()).unwrap();
                    serde_json::json!({"access_token":"x","token_type":"Bearer","id_token":t})
                }
                .to_string();
                let _ = s
                    .write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
                    .await;
            });
        }
    });
    let cfg = OidcConfig {
        client_id: "cid".into(),
        client_secret: "s".into(),
        redirect_uri: "http://localhost/cb".into(),
        issuer_url: iss,
        allowed_domains: vec![],
        auto_provision: false,
        jwks_refresh_cooldown: Duration::from_secs(60),
        require_hosted_domain: false,
        required_amr: vec![],
    };
    (cfg, st)
}

fn session() -> OidcSession {
    OidcSession { csrf_state: "S".into(), nonce: "N".into(), pkce_verifier: "v".repeat(64) }
}

fn claims(sub: &str, email: &str, verified: bool) -> serde_json::Value {
    serde_json::json!({"sub":sub,"email":email,"email_verified":verified})
}

// ── Account takeover via SSO ────────────────────────────────────────────────

#[tokio::test]
async fn a1_pre_hijack_squatter_is_evicted_by_the_real_owner() {
    let (c, _) = idp(claims("victim", "victim@corp.id", true), "N").await;
    let (a, u, _) = mk(Some(c)).await;
    a.register("victim@corp.id", "attacker-pw-123", "x").await.unwrap();
    let attacker = a.signin("victim@corp.id", "attacker-pw-123").await.unwrap();

    // pemilik email sungguhan (dibuktikan IdP) masuk: akun diambil alih, bukan ditolak (anti-lockout)
    let owner = a.oidc_callback("code", "S", &session(), None).await.unwrap();
    assert!(a.verify_token(&owner.login.without_mfa().unwrap().access_token).is_ok());

    assert_eq!(code(a.signin("victim@corp.id", "attacker-pw-123").await), 401, "password penyerang harus mati");
    assert_eq!(code(a.refresh(&attacker.refresh_token).await), 401, "sesi penyerang harus dicabut");
    assert_eq!(u.identities.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a2_unverified_idp_email_cannot_take_over_account() {
    let (c, _) = idp(claims("attacker", "admin@corp.id", false), "N").await;
    let (a, _, _) = mk(Some(c)).await;
    a.register("admin@corp.id", "strong-owner-pw-1", "Admin").await.unwrap();
    assert_eq!(code(a.oidc_callback("code", "S", &session(), None).await), 403);
}

#[tokio::test]
async fn a3_no_auto_provisioning_by_default_and_domain_enforced() {
    let (c, _) = idp(claims("rnd", "stranger@gmail.com", true), "N").await;
    let (a, u, _) = mk(Some(c)).await;
    assert_eq!(code(a.oidc_callback("code", "S", &session(), None).await), 403);
    assert_eq!(u.len(), 0);

    let (c, _) = idp(claims("rnd", "stranger@gmail.com", true), "N").await;
    let (a, u, _) = mk(Some(c.with_allowed_domains(vec!["corp.id".into()]).with_auto_provision(true))).await;
    assert_eq!(code(a.oidc_callback("code", "S", &session(), None).await), 403);
    assert_eq!(u.len(), 0);

    let mut emp = claims("emp", "emp@corp.id", true);
    emp["auth_time"] = 1_798_267_845.into();
    let (c, _) = idp(emp, "N").await;
    let (a, u, _) = mk(Some(c.with_allowed_domains(vec!["corp.id".into()]).with_auto_provision(true))).await;
    let login = a.oidc_callback("code", "S", &session(), None).await.unwrap();
    assert_eq!(login.auth_context.auth_time, Some(Timestamp::from_second(1_798_267_845).unwrap()));
    assert!(u.rows.lock().unwrap()[0].email_verified);
}

// ── Refresh token ───────────────────────────────────────────────────────────

#[tokio::test]
async fn a4_disabled_user_cannot_refresh() {
    let (a, u, _) = mk(None).await;
    a.register("u@x.io", PW, "u").await.unwrap();
    let t = a.signin("u@x.io", PW).await.unwrap();
    u.set_active(0, false);
    assert_eq!(code(a.signin("u@x.io", PW).await), 403);
    assert_eq!(code(a.refresh(&t.refresh_token).await), 403);
}

#[tokio::test]
async fn a5_concurrent_refresh_never_multiplies_sessions() {
    let (a, _, s) = mk(None).await;
    let a = Arc::new(a);
    a.register("u@x.io", PW, "u").await.unwrap();
    let t = a.signin("u@x.io", PW).await.unwrap().refresh_token;
    let hs: Vec<_> = (0..10)
        .map(|_| {
            let (a, t) = (a.clone(), t.clone());
            tokio::spawn(async move { a.refresh(&t).await.is_ok() })
        })
        .collect();
    let mut ok = 0;
    for h in hs {
        ok += h.await.unwrap() as u32;
    }
    let active = s.rows.lock().unwrap().values().filter(|t| !t.revoked).count();
    println!("RACE sukses {ok}/10, token aktif {active}");
    // pemakaian ganda = reuse: family dicabut. Yang penting tidak pernah lebih dari satu sesi hidup.
    assert!(ok <= 1 && active <= 1);
}

#[tokio::test]
async fn a6_reuse_kills_whole_family() {
    let (a, _, _) = mk(None).await;
    a.register("u@x.io", PW, "u").await.unwrap();
    let stolen = a.signin("u@x.io", PW).await.unwrap().refresh_token;
    let atk = a.refresh(&stolen).await.unwrap();
    assert!(a.refresh(&stolen).await.is_err()); // korban memakai token lama
    assert!(a.refresh(&atk.refresh_token).await.is_err()); // sesi penyerang ikut mati
}

#[tokio::test]
async fn b1_refresh_token_never_reaches_store_in_plaintext() {
    let (a, _, s) = mk(None).await;
    a.register("u@x.io", PW, "u").await.unwrap();
    let t = a.signin("u@x.io", PW).await.unwrap();
    assert!(!s.rows.lock().unwrap().contains_key(&t.refresh_token));
}

// ── Enumerasi, password, normalisasi ────────────────────────────────────────

#[tokio::test]
async fn a7_no_user_enumeration() {
    let (a, u, _) = mk(None).await;
    a.register("ada@x.io", PW, "u").await.unwrap();
    a.register("off@x.io", PW, "u").await.unwrap();
    u.set_active(1, false);

    let mut avg = vec![];
    for e in ["ada@x.io", "none@x.io"] {
        let s = Instant::now();
        for _ in 0..10 {
            assert_eq!(code(a.signin(e, "bad-password").await), 401);
        }
        avg.push(s.elapsed() / 10);
    }
    println!("TIMING ada={:?} tidak_ada={:?}", avg[0], avg[1]);
    // sebelum perbaikan: user tak dikenal ~10x+ lebih cepat. Toleransi longgar agar tidak flaky.
    assert!(avg[1] * 3 > avg[0], "user tak dikenal terlalu cepat dibanding user terdaftar");
    assert_eq!(code(a.signin("off@x.io", "bad-password").await), 401); // nonaktif + password salah
    assert_eq!(code(a.signin("off@x.io", PW).await), 403); // hanya pemegang password benar yang tahu
}

#[tokio::test]
async fn a8_empty_and_weak_passwords_rejected() {
    let (a, _, _) = mk(None).await;
    assert_eq!(code(a.register("u@x.io", "", "u").await), 400);
    assert_eq!(code(a.register("u@x.io", "short", "u").await), 400);
    a.register("u@x.io", PW, "u").await.unwrap();
    assert_eq!(code(a.signin("u@x.io", "").await), 400);
}

#[tokio::test]
async fn b5_register_responses_do_not_reveal_existing_accounts() {
    let (a, _, _) = mk(None).await;
    let first = a.register("ada@x.io", PW, "u").await;
    let again = a.register("ada@x.io", PW, "u").await;
    // keduanya Ok (tidak ada 400 untuk duplikat); hanya varian-nya yang beda, untuk email yang dikirim konsumen
    assert!(matches!(first, Ok(Registration::Created { .. })));
    assert!(matches!(again, Ok(Registration::AwaitingVerification { .. })));

    // waktu proses sebanding: keduanya menjalankan hash Argon2
    let t = Instant::now();
    a.register("new@x.io", PW, "u").await.unwrap();
    let created = t.elapsed();
    let t = Instant::now();
    a.register("new@x.io", PW, "u").await.unwrap();
    let existing = t.elapsed();
    println!("TIMING register baru={created:?} sudah_ada={existing:?}");
    assert!(existing * 3 > created, "pendaftaran duplikat terlalu cepat dibanding pendaftaran baru");
}

#[tokio::test]
async fn a9_invalid_token_is_401() {
    let (a, _, _) = mk(None).await;
    assert_eq!(code(a.verify_token("garbage")), 401);
}

#[tokio::test]
async fn b4_email_case_does_not_create_duplicate_account() {
    let (a, u, _) = mk(None).await;
    a.register("user@x.io", PW, "u").await.unwrap();
    assert!(matches!(a.register("User@X.io", PW, "u").await, Ok(Registration::AwaitingVerification { .. })));
    assert_eq!(u.len(), 1);
    assert!(a.signin("USER@x.io", PW).await.is_ok());
}

// ── OIDC: JWKS, PKCE, state, nonce ──────────────────────────────────────────

#[tokio::test]
async fn b2_jwks_rotation_does_not_break_sso() {
    let (c, st) = idp(claims("v", "v@corp.id", true), "N").await;
    let c = c
        .with_auto_provision(true)
        .with_allowed_domains(vec!["corp.id".into()])
        .with_jwks_refresh_cooldown(Duration::from_secs(1));
    let (a, _, _) = mk(Some(c)).await;
    assert!(a.oidc_callback("code", "S", &session(), None).await.is_ok());
    st.lock().unwrap().key = "idp2"; // IdP merotasi key
    tokio::time::sleep(Duration::from_millis(1100)).await; // lewati jedanya
    assert!(a.oidc_callback("code", "S", &session(), None).await.is_ok(), "harus refresh JWKS lalu berhasil");
}

#[tokio::test]
async fn b2b_forced_jwks_refresh_is_rate_limited() {
    let (c, st) = idp(claims("v", "v@corp.id", true), "N").await;
    let (a, _, _) = mk(Some(c.with_auto_provision(true).with_allowed_domains(vec!["corp.id".into()]))).await;
    assert!(a.oidc_callback("code", "S", &session(), None).await.is_ok());
    st.lock().unwrap().key = "idp2";
    // cooldown default 60 detik: kegagalan verifikasi tidak boleh memicu fetch JWKS tanpa batas
    assert_eq!(code(a.oidc_callback("code", "S", &session(), None).await), 401);
}

#[tokio::test]
async fn b6_google_hd_claim_is_enforced_end_to_end() {
    let corp = |c: OidcConfig| c.with_auto_provision(true).with_allowed_domains(vec!["corp.id".into()]).with_require_hosted_domain(true);

    // akun pribadi ber-email @corp.id: tidak ada klaim hd -> ditolak
    let (c, _) = idp(claims("ex", "ex@corp.id", true), "N").await;
    let (a, u, _) = mk(Some(corp(c))).await;
    assert_eq!(code(a.oidc_callback("code", "S", &session(), None).await), 403);
    assert_eq!(u.len(), 0);

    // hd domain lain -> ditolak
    let mut cl = claims("ex", "ex@corp.id", true);
    cl["hd"] = "evil.com".into();
    let (c, _) = idp(cl, "N").await;
    let (a, _, _) = mk(Some(corp(c))).await;
    assert_eq!(code(a.oidc_callback("code", "S", &session(), None).await), 403);

    // Workspace sah -> diterima
    let mut cl = claims("emp", "emp@corp.id", true);
    cl["hd"] = "CORP.id".into();
    let (c, _) = idp(cl, "N").await;
    let (a, u, _) = mk(Some(corp(c))).await;
    assert!(a.oidc_callback("code", "S", &session(), None).await.is_ok());
    assert_eq!(u.len(), 1);
}

#[tokio::test]
async fn b3_pkce_s256_sent_and_verifier_used() {
    let (c, st) = idp(claims("v", "v@corp.id", true), "N").await;
    let (a, _, _) = mk(Some(c.with_auto_provision(true).with_allowed_domains(vec!["corp.id".into()]))).await;
    let (url, s) = a.oidc_authorization_url().await.unwrap();
    assert!(url.contains("code_challenge="), "{url}");
    assert!(url.contains("code_challenge_method=S256"), "{url}");
    assert!(url.contains(&format!("state={}", s.csrf_state)));
    assert!(!s.pkce_verifier.is_empty() && !s.nonce.is_empty());
    a.oidc_callback("code", "S", &session(), None).await.unwrap();
    assert!(st.lock().unwrap().saw_pkce_verifier, "token request wajib membawa code_verifier");
}

#[tokio::test]
async fn sso_reauthentication_end_to_end() {
    let (c, st) = idp(claims("v", "v@corp.id", true), "N").await;
    let (a, _, _) = mk(Some(c.with_auto_provision(true).with_allowed_domains(vec!["corp.id".into()]))).await;
    let t = a.oidc_callback("code", "S", &session(), None).await.unwrap().login.without_mfa().unwrap();
    let at = &t.access_token;

    let (url, real) = a.oidc_reauth_url(at).await.unwrap();
    assert!(url.contains("prompt=login") && url.contains("max_age=0"), "{url}");
    assert!(url.contains(&format!("state={}", real.csrf_state())));
    assert!(!a.oidc_authorization_url().await.unwrap().0.contains("prompt="), "login biasa tidak dipaksa");

    // IdP palsu memakai nonce tetap
    let mut v = serde_json::to_value(&real).unwrap();
    v["session"] = serde_json::to_value(session()).unwrap();
    let reauth: OidcReauth = serde_json::from_value(v).unwrap();
    assert_eq!(code(a.oidc_reauth_finish(at, "code", "WRONG", &reauth).await), 401);
    let now = Timestamp::now().as_second();
    for (auth_time, want) in [(None, 403), (Some(now - 3600), 403), (Some(now), 200)] {
        let mut c = claims("v", "v@corp.id", true);
        if let Some(t) = auth_time {
            c["auth_time"] = t.into();
        }
        st.lock().unwrap().claims = c;
        let proof = Reauth::Sso(a.oidc_reauth_finish(at, "code", "S", &reauth).await.unwrap());
        assert_eq!(a.confirm_action(at, proof, None).await.map_or_else(|e| e.error_code(), |_| 200), want, "{auth_time:?}");
    }
    // dimulai dari sesi lain
    let other = a.oidc_callback("code", "S", &session(), None).await.unwrap().login.without_mfa().unwrap();
    assert_eq!(code(a.oidc_reauth_finish(&other.access_token, "code", "S", &reauth).await), 401);
}

#[tokio::test]
async fn safe_state_nonce_and_sso_password_login() {
    let (c, _) = idp(claims("v", "v@corp.id", true), "N").await;
    let (a, _, _) = mk(Some(c.with_auto_provision(true).with_allowed_domains(vec!["corp.id".into()]))).await;
    assert_eq!(code(a.oidc_callback("code", "WRONG-STATE", &session(), None).await), 401);
    let bad_nonce = OidcSession { nonce: "WRONG".into(), ..session() };
    assert_eq!(code(a.oidc_callback("code", "S", &bad_nonce, None).await), 401);
    a.oidc_callback("code", "S", &session(), None).await.unwrap();
    assert_eq!(code(a.signin("v@corp.id", "").await), 400);
    assert_eq!(code(a.signin("v@corp.id", PW).await), 401); // user SSO tidak punya password
}

// ── JWT: kontrol yang harus tetap aman ──────────────────────────────────────

#[tokio::test]
async fn safe_jwt_controls() {
    use jsonwebtoken::*;
    let (a, _, _) = mk(None).await;
    let now = Timestamp::now().as_second();
    let ok = serde_json::json!({"sub":1,"email":"e","iss":"argus-test","jti":"j","sid":"s","aud":"app-a","iat":now,"exp":now+600});
    let rs = EncodingKey::from_rsa_pem(pair("app").private_pem.as_bytes()).unwrap();
    a.register("k@x.io", PW, "K").await.unwrap();
    let real = decode_header(&a.signin("k@x.io", PW).await.unwrap().access_token).unwrap();
    let sign = |c: &serde_json::Value, k: &EncodingKey, al| {
        let mut h = Header::new(al);
        (h.typ, h.kid) = (real.typ.clone(), real.kid.clone());
        encode(&h, c, k).unwrap()
    };

    assert!(a.verify_token(&sign(&ok, &rs, Algorithm::RS256)).is_ok());

    let mut w = ok.clone();
    w["aud"] = "app-b".into();
    assert!(a.verify_token(&sign(&w, &rs, Algorithm::RS256)).is_err(), "aud salah");
    let mut w = ok.clone();
    w.as_object_mut().unwrap().remove("aud");
    assert!(a.verify_token(&sign(&w, &rs, Algorithm::RS256)).is_err(), "aud hilang");
    let mut w = ok.clone();
    w["iss"] = "evil".into();
    assert!(a.verify_token(&sign(&w, &rs, Algorithm::RS256)).is_err(), "iss salah");
    let mut w = ok.clone();
    w["exp"] = (now - 120).into();
    assert!(a.verify_token(&sign(&w, &rs, Algorithm::RS256)).is_err(), "kedaluwarsa");

    // alg confusion: HS256 dengan public key sebagai secret
    let hs = EncodingKey::from_secret(pair("app").public_pem.as_bytes()).unwrap();
    assert!(a.verify_token(&sign(&ok, &hs, Algorithm::HS256)).is_err());
    // alg none
    let t = sign(&ok, &rs, Algorithm::RS256);
    let p: Vec<_> = t.split('.').collect();
    assert!(a.verify_token(&format!("eyJhbGciOiJub25lIn0.{}.", p[1])).is_err());
    // tanda tangan dari key lain
    let other = EncodingKey::from_rsa_pem(pair("idp").private_pem.as_bytes()).unwrap();
    assert!(a.verify_token(&sign(&ok, &other, Algorithm::RS256)).is_err());
}
