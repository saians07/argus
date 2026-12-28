//! Faktor kedua opsional (TOTP, passkey, kode pemulihan) dan konfirmasi ulang untuk perintah sensitif.
//!
//! Opsional bagi aplikasi (`AuthConfig::mfa`) dan bagi user. Begitu user mendaftarkan satu faktor,
//! SEMUA jalur login memintanya, termasuk SSO dan login setelah reset password.

use std::{sync::Arc, time::Duration};

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey},
    hmac,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jiff::Timestamp;
use rand::Rng;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};

use super::{
    authenticator::{
        ArgusAuth, Device, credential_fingerprint, random_string, security_event, sha256_hex,
        uninterrupted,
    },
    jwt::EmailTokenPurpose,
    models::{AuthUser, Claims, Reauth, SecurityAlert, TokenPair},
    rate_limit::{DAY, MFA_USED_SCOPE, YEAR},
    repository::UserRepository,
    store::TokenStore,
};
use crate::errors::error::ArgusErr;

/// Waktu untuk menyelesaikan satu langkah MFA.
pub(super) const CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_FACTORS: usize = 10;
const RECOVERY_CODES: usize = 10;
/// Berapa kali setahun reset password boleh membuka kunci TOTP. Tanpa batas ini, orang yang
/// menguasai email bisa mereset berulang kali untuk mendapat jatah tebakan baru.
const MAX_RESET_UNLOCKS: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaKind {
    Totp,
    Passkey,
    RecoveryCode,
}

impl MfaKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Passkey => "passkey",
            Self::RecoveryCode => "recovery_code",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Totp, Self::Passkey, Self::RecoveryCode]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

/// Satu baris di `MfaStore`. `data` buram bagi storage: simpan dan kembalikan apa adanya.
#[derive(Clone)]
pub struct MfaRecord {
    pub id: String,
    pub user_id: i64,
    pub kind: MfaKind,
    pub name: String,
    pub data: String,
    pub created_at: Timestamp,
}

impl std::fmt::Debug for MfaRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("data", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Penyimpanan faktor MFA. Implementasi bawaan: `IrisMfaStore` di Iris. Uji implementasi lain dengan
/// `argus::auth::testing::mfa_store` (fitur `testing`).
#[async_trait::async_trait]
pub trait MfaStore: Send + Sync {
    /// Semua baris milik user. Wajib membaca data terbaru (primary, bukan replica atau cache), dan
    /// kegagalan harus menjadi `Err`: daftar kosong berarti user tidak memakai MFA.
    async fn list(&self, user_id: i64) -> Result<Vec<MfaRecord>, ArgusErr>;
    /// `id` unik untuk semua user; yang sudah ada harus menjadi error, bukan ditimpa.
    async fn insert(&self, record: MfaRecord) -> Result<(), ArgusErr>;
    /// ATOMIK: ganti `data` hanya jika isinya masih `expected`
    /// (`UPDATE ... SET data = $3 WHERE id = $1 AND data = $2`). `true` jika baris berubah.
    /// Inilah yang membuat kode TOTP dan kode pemulihan sekali pakai.
    async fn replace_data(&self, id: &str, expected: &str, new: &str) -> Result<bool, ArgusErr>;
    /// Hapus satu baris milik `user_id`. `true` jika ada yang terhapus.
    async fn remove(&self, user_id: i64, id: &str) -> Result<bool, ArgusErr>;
    async fn remove_all(&self, user_id: i64) -> Result<(), ArgusErr>;
}

/// Konfigurasi MFA untuk `AuthConfig::mfa`.
pub struct MfaConfig {
    store: Arc<dyn MfaStore>,
    issuer: String,
    key: RandomizedNonceKey,
    /// Key lama, hanya untuk membaca.
    previous_keys: Vec<RandomizedNonceKey>,
    /// Diturunkan dari `encryption_key`, khusus untuk user handle passkey.
    handle_key: hmac::Key,
    webauthn: Option<Webauthn>,
}

impl MfaConfig {
    /// `issuer` adalah nama aplikasi yang tampil di authenticator user.
    ///
    /// `encryption_key` adalah 32 byte acak dalam base64 (`openssl rand -base64 32`). Dipakai
    /// mengenkripsi secret TOTP di database dan token challenge. Simpan di secret manager, sama
    /// untuk semua instance. Bila hilang, semua TOTP harus didaftarkan ulang.
    pub fn new(
        store: Arc<dyn MfaStore>,
        issuer: &str,
        encryption_key: &str,
    ) -> Result<Self, ArgusErr> {
        let (key, bytes) = load_key(encryption_key)?;
        if issuer.trim().is_empty() || issuer.contains(':') || issuer.chars().any(char::is_control)
        {
            return Err(ArgusErr::operation_ori(
                "MFA issuer must not be empty or contain ':'",
            ));
        }
        let master = hmac::Key::new(hmac::HMAC_SHA256, &bytes);
        let handle_key = hmac::Key::new(
            hmac::HMAC_SHA256,
            hmac::sign(&master, b"argus-passkey-user-handle").as_ref(),
        );
        Ok(Self {
            store,
            issuer: issuer.trim().to_owned(),
            key,
            previous_keys: Vec::new(),
            handle_key,
            webauthn: None,
        })
    }

    /// Key lama selama masa rotasi `encryption_key`. Secret TOTP dienkripsi ulang dengan key baru
    /// saat user berhasil memakainya. Setelah key lama dilepas, TOTP yang belum pernah dipakai sejak
    /// rotasi harus didaftarkan ulang. Key yang BOCOR segera dilepas, lalu `reset_mfa` user-nya.
    pub fn with_previous_key(mut self, encryption_key: &str) -> Result<Self, ArgusErr> {
        self.previous_keys.push(load_key(encryption_key)?.0);
        Ok(self)
    }

    /// Aktifkan passkey. `rp_id` adalah domain tempat passkey berlaku (mis. `corp.id`, berlaku juga
    /// untuk subdomain yang didaftarkan di `origins`). JANGAN diubah setelah ada user: semua passkey
    /// menjadi tidak berlaku. `origins` adalah alamat halaman web, mis. `https://app.corp.id`.
    pub fn with_passkeys(mut self, rp_id: &str, origins: &[&str]) -> Result<Self, ArgusErr> {
        let urls = origins
            .iter()
            .map(|o| Url::parse(o).map_err(|e| ArgusErr::operation("Invalid passkey origin", e)))
            .collect::<Result<Vec<_>, _>>()?;
        let first = urls
            .first()
            .ok_or_else(|| ArgusErr::operation_ori("Passkey origins must not be empty"))?;
        for u in &urls {
            let host = u.host_str().unwrap_or_default();
            if u.scheme() != "https" && host != "localhost" {
                return Err(ArgusErr::operation_ori(
                    "Passkey origins must use https (http only for localhost)",
                ));
            }
            if host != rp_id && !host.ends_with(&format!(".{rp_id}")) {
                return Err(ArgusErr::operation_ori(
                    "Passkey origins must be rp_id or its subdomain",
                ));
            }
        }
        let invalid = |e| ArgusErr::operation("Invalid passkey configuration", e);
        let mut b = WebauthnBuilder::new(rp_id, first)
            .map_err(invalid)?
            .rp_name(&self.issuer);
        for u in &urls[1..] {
            b = b.append_allowed_origin(u);
        }
        self.webauthn = Some(b.build().map_err(invalid)?);
        Ok(self)
    }

    fn encrypt(&self, aad: &str, plain: &[u8]) -> Result<String, ArgusErr> {
        let mut buf = plain.to_vec();
        let nonce = self
            .key
            .seal_in_place_append_tag(Aad::from(aad.as_bytes()), &mut buf)
            .map_err(|e| ArgusErr::operation("Failed to encrypt MFA data", e))?;
        Ok(URL_SAFE_NO_PAD.encode([nonce.as_ref().as_slice(), &buf].concat()))
    }

    fn decrypt(&self, aad: &str, sealed: &str) -> Option<Vec<u8>> {
        let raw = URL_SAFE_NO_PAD.decode(sealed).ok()?;
        std::iter::once(&self.key)
            .chain(&self.previous_keys)
            .find_map(|key| {
                let mut raw = raw.clone(); // open_in_place merusak isinya bila gagal
                let (nonce, body) = raw.split_at_mut_checked(NONCE_LEN)?;
                let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
                key.open_in_place(nonce, Aad::from(aad.as_bytes()), body)
                    .ok()
                    .map(|p| p.to_vec())
            })
    }

    /// Token buram: terenkripsi, terikat ke satu kegunaan, dan kedaluwarsa. State passkey memuat
    /// daftar credential user, jadi tidak boleh terbaca klien.
    fn seal<T: Serialize>(&self, purpose: &str, body: T) -> Result<String, ArgusErr> {
        let sealed = Sealed {
            jti: random_string(24),
            exp: Timestamp::now().as_second() + CHALLENGE_TTL.as_secs() as i64,
            body,
        };
        self.encrypt(&format!("argus-mfa-token\n{purpose}"), &to_json(&sealed)?)
    }

    fn open<T: DeserializeOwned>(&self, purpose: &str, token: &str) -> Result<Sealed<T>, ArgusErr> {
        self.decrypt(&format!("argus-mfa-token\n{purpose}"), token)
            .and_then(|p| serde_json::from_slice::<Sealed<T>>(&p).ok())
            .filter(|s| s.exp > Timestamp::now().as_second())
            .ok_or(ArgusErr::UNAUTHENTICATED)
    }

    fn totp(&self, secret: Vec<u8>, account: &str) -> Result<Totp, ArgusErr> {
        Builder::new()
            .with_algorithm(Algorithm::SHA1) // satu-satunya yang didukung semua aplikasi authenticator
            .with_digits(6)
            .with_step_duration(30)
            .with_skew(1)
            .with_secret(Secret::from(secret))
            .with_issuer(Some(self.issuer.as_str()))
            // ':' adalah pemisah di URL otpauth dan sah di dalam email berkutip
            .with_account_name(account.replace(':', "_"))
            .build()
            .map_err(|e| ArgusErr::operation("Invalid TOTP parameters", e))
    }

    fn webauthn(&self) -> Result<&Webauthn, ArgusErr> {
        self.webauthn
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("Passkey tidak dikonfigurasi"))
    }
}

fn load_key(encryption_key: &str) -> Result<(RandomizedNonceKey, Vec<u8>), ArgusErr> {
    let bytes = STANDARD
        .decode(encryption_key.trim())
        .ok()
        .filter(|b| b.len() == 32)
        .ok_or_else(|| {
            ArgusErr::operation_ori("MFA encryption_key must be 32 random bytes in base64")
        })?;
    let key = RandomizedNonceKey::new(&AES_256_GCM, &bytes)
        .map_err(|e| ArgusErr::operation("Failed to load MFA encryption_key", e))?;
    Ok((key, bytes))
}

#[derive(Serialize, Deserialize)]
struct Sealed<T> {
    jti: String,
    exp: i64,
    body: T,
}

#[derive(Serialize, Deserialize)]
struct ChallengeBody {
    user_id: i64,
    /// Sidik jari password dan email: perubahan salah satunya mematikan challenge yang beredar,
    /// termasuk yang didapat lewat SSO pemegang email lama.
    pwf: String,
    passkey: Option<PasskeyAuthentication>,
    #[serde(default)]
    link: Option<PendingLink>,
    /// Id perangkat yang pernah menyelesaikan MFA untuk akun ini.
    #[serde(default)]
    device: Option<String>,
}

/// Identitas SSO yang baru ditautkan setelah MFA terbukti.
#[derive(Serialize, Deserialize)]
pub(super) struct PendingLink {
    pub issuer: String,
    pub subject: String,
}

#[derive(Serialize, Deserialize)]
struct EnrollBody<T> {
    pwf: String,
    /// Sesi yang memulai pendaftaran: token curian tidak bisa diselesaikan dari sesi lain.
    sid: String,
    /// Pendaftaran ini dimulai dengan bukti MFA. Tanpa bukti, ia hanya sah selama belum ada faktor.
    with_mfa: bool,
    state: T,
}

#[derive(Serialize, Deserialize)]
struct TotpData {
    /// Terenkripsi, terikat ke `user_id`.
    secret: String,
    /// Langkah waktu terakhir yang diterima: kode yang sama tidak bisa dipakai dua kali.
    last_step: u64,
}

/// Hasil `login`. Tanpa `Debug`/`Serialize` karena memuat token.
#[must_use = "MfaRequired berarti user BELUM login"]
pub enum LoginOutcome {
    Success(TokenPair),
    /// User memakai MFA. Kirim challenge ke klien, lalu panggil `complete_mfa`. Belum ada sesi.
    MfaRequired(MfaChallenge),
}

impl LoginOutcome {
    /// Untuk aplikasi yang tidak memakai MFA (`AuthConfig::mfa = None`). 403 bila ternyata MFA
    /// diminta, jadi tidak pernah meloloskan user yang belum selesai login.
    pub fn without_mfa(self) -> Result<TokenPair, ArgusErr> {
        match self {
            Self::Success(t) => Ok(t),
            Self::MfaRequired(_) => Err(ArgusErr::FORBIDDEN),
        }
    }
}

/// Permintaan faktor kedua. Aman dikirim ke klien sebagai JSON.
#[derive(Clone, Serialize)]
pub struct MfaChallenge {
    /// Kembalikan apa adanya di `MfaProof::token`. Berlaku 5 menit, sekali pakai.
    pub token: String,
    pub methods: Vec<MfaKind>,
    /// Argumen `navigator.credentials.get()`, ada bila user punya passkey.
    pub passkey_options: Option<serde_json::Value>,
    pub expires_in: u64,
}

/// Jawaban atas `MfaChallenge`. Bisa langsung menjadi body JSON request.
#[derive(Clone, Deserialize)]
pub struct MfaProof {
    pub token: String,
    #[serde(flatten)]
    pub response: MfaResponse,
}

#[derive(Clone, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum MfaResponse {
    Totp {
        code: String,
    },
    /// Hasil `navigator.credentials.get()` dalam bentuk JSON.
    Passkey {
        credential: serde_json::Value,
    },
    RecoveryCode {
        code: String,
    },
    /// `MfaProof::token` berasal dari `request_email_proof`. Hanya untuk user TANPA MFA, saat
    /// mendaftarkan faktor pertama atau mengganti email. Sekali pakai, dan tidak pernah menggantikan
    /// faktor MFA.
    Email,
}

/// Data untuk mendaftarkan authenticator. Tampilkan sekali; belum aktif sebelum `finish_totp_enrollment`.
#[derive(Clone, Serialize)]
pub struct TotpEnrollment {
    pub token: String,
    /// Untuk diketik manual.
    pub secret: String,
    /// Jadikan QR code di sisi aplikasi. Jangan kirim ke layanan QR pihak ketiga.
    pub otpauth_url: String,
}

#[derive(Clone, Serialize)]
pub struct PasskeyEnrollment {
    pub token: String,
    /// Argumen `navigator.credentials.create()`.
    pub options: serde_json::Value,
}

#[derive(Serialize)]
pub struct MfaEnrolled {
    pub factor_id: String,
    /// Terisi hanya untuk faktor pertama. Tampilkan SEKALI: Argus hanya menyimpan hash-nya.
    pub recovery_codes: Vec<String>,
    /// Terisi hanya untuk faktor pertama: SEMUA sesi lama dicabut, termasuk sesi yang dipakai
    /// mendaftar, supaya pencuri yang sudah masuk ikut keluar. Pasang sesi ini seperti hasil login.
    /// Tidak ikut diserialisasi agar refresh token tidak terbawa ke body JSON.
    #[serde(skip)]
    pub session: Option<TokenPair>,
    /// Terisi hanya untuk faktor pertama, untuk tautan "bukan saya" di email pemberitahuannya: lihat
    /// `ArgusAuth::cancel_first_mfa`. Berlaku selama `RateLimits::security_hold`. Jangan pernah
    /// dikembalikan di respons HTTP, karena itu tidak ikut diserialisasi.
    #[serde(skip)]
    pub cancel_token: Option<String>,
}

/// Hasil `regenerate_recovery_codes`.
#[derive(Serialize)]
pub struct RecoveryCodesRenewed {
    /// Tampilkan SEKALI: Argus hanya menyimpan hash-nya.
    pub recovery_codes: Vec<String>,
    /// Semua sesi lama dicabut; pasang yang ini seperti hasil login. Tidak ikut diserialisasi.
    #[serde(skip)]
    pub session: TokenPair,
}

struct Enrolling {
    user: AuthUser,
    sid: String,
    records: Vec<MfaRecord>,
    with_mfa: bool,
}

/// Hasil `confirm`. `used` = faktor yang dibuktikan, `None` bila user tidak memakai MFA.
pub(super) struct Confirmed {
    pub claims: Claims,
    pub user: AuthUser,
    pub used: Option<UsedFactor>,
    /// Dibuktikan lewat IdP yang tidak menunjukkan bahwa user baru saja login di sana.
    pub weak: bool,
}

/// Faktor yang baru saja dibuktikan, untuk memastikan ia belum dicabut saat sesinya terbit.
pub(super) enum UsedFactor {
    /// Id TOTP atau passkey.
    Factor(String),
    /// Hash kode pemulihan yang tersisa sesudah dipakai.
    Recovery(Vec<String>),
}

impl UsedFactor {
    fn is_live(&self, records: &[MfaRecord]) -> Result<bool, ArgusErr> {
        Ok(match self {
            Self::Factor(id) => records.iter().any(|r| r.id == *id),
            // Pemakaian kode lain hanya mengurangi daftarnya; kode baru berarti daftarnya diganti.
            Self::Recovery(left) => match recovery_record(records) {
                Some(r) => {
                    has_factor(records)
                        && from_json::<Vec<String>>(&r.data)?
                            .iter()
                            .all(|h| left.contains(h))
                }
                None => false,
            },
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MfaFactor {
    pub id: String,
    pub kind: MfaKind,
    pub name: String,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Serialize)]
pub struct MfaStatus {
    /// Kosong = MFA tidak aktif untuk user ini.
    pub factors: Vec<MfaFactor>,
    pub recovery_codes_left: usize,
}

const LOGIN: &str = "login";

/// Kepada siapa kode TOTP yang salah dihitung. Kegagalan di satu tempat tidak memblokir yang lain, dan
/// keberhasilan di satu tempat tidak memberi jatah baru kepada penebak di tempat lain.
enum Guesser {
    /// Login dari perangkat tak dikenal. Penebaknya tahu password, dan login pemilik tidak boleh
    /// menghapus total kegagalannya.
    Stranger,
    /// Login dari perangkat yang pernah menyelesaikan MFA di akun ini.
    Device(String),
    /// Konfirmasi dan pendaftaran, per sesi.
    Session(String),
}

impl Guesser {
    fn scope(&self, user_id: i64) -> (&'static str, String) {
        match self {
            Self::Stranger => ("mfa", user_id.to_string()),
            Self::Device(id) => ("mfa-device", id.clone()),
            Self::Session(sid) => ("mfa-confirm", sid.clone()),
        }
    }
}

/// Terikat ke satu sesi: challenge konfirmasi tidak bisa dipakai untuk login atau di sesi lain.
fn confirm_purpose(claims: &Claims) -> String {
    format!("confirm\n{}", claims.sid)
}

impl<U: UserRepository, S: TokenStore> ArgusAuth<U, S> {
    fn mfa(&self) -> Result<&MfaConfig, ArgusErr> {
        self.mfa
            .as_ref()
            .ok_or_else(|| ArgusErr::operation_ori("MFA tidak dikonfigurasi"))
    }

    /// Audience ikut mengikat token, seperti `aud` pada JWT.
    fn purpose(&self, purpose: &str) -> String {
        format!("{}\n{purpose}", self.jwt.audience())
    }

    /// Langkah terakhir setiap login: terbitkan sesi, atau minta faktor kedua.
    pub(super) async fn finish_login(
        &self,
        user: &AuthUser,
        device: Option<Device>,
    ) -> Result<LoginOutcome, ArgusErr> {
        if let Some(challenge) = self.login_challenge(user, None, device).await? {
            return Ok(LoginOutcome::MfaRequired(challenge));
        }
        self.issue_without_mfa(user)
            .await
            .map(LoginOutcome::Success)
    }

    /// `None` bila user tidak memakai MFA. `link` ditautkan `complete_mfa` setelah faktornya terbukti.
    pub(super) async fn login_challenge(
        &self,
        user: &AuthUser,
        link: Option<PendingLink>,
        device: Option<Device>,
    ) -> Result<Option<MfaChallenge>, ArgusErr> {
        let challenge = self
            .challenge(user, LOGIN, link, device.filter(|d| d.mfa).map(|d| d.id))
            .await?;
        if challenge.is_some() {
            security_event("mfa_required", Some(user.id));
        }
        Ok(challenge)
    }

    /// Sesi untuk user yang tadi tidak memakai MFA. Dicek lagi SETELAH sesi disimpan: pendaftaran
    /// faktor pertama yang selesai di antaranya sudah mencabut sesi lama, dan sesi ini harus ikut.
    pub(super) async fn issue_without_mfa(&self, user: &AuthUser) -> Result<TokenPair, ArgusErr> {
        self.issue_if(user, false, |records| Ok(!has_factor(records)))
            .await
    }

    /// Terbitkan sesi, lalu batalkan bila faktor MFA user tidak lagi memenuhi `valid`. Pencabutan
    /// faktor mencabut sesi SESUDAH faktornya hilang, jadi sesi yang tersimpan sebelum itu ikut
    /// tercabut, dan yang tersimpan sesudahnya tertangkap di sini.
    ///
    /// `with_mfa`: perangkat ini baru membuktikan faktornya, lihat `Device::mfa`.
    async fn issue_if(
        &self,
        user: &AuthUser,
        with_mfa: bool,
        valid: impl Fn(&[MfaRecord]) -> Result<bool, ArgusErr>,
    ) -> Result<TokenPair, ArgusErr> {
        let tokens = self.issue_tokens(user, None, with_mfa).await?;
        if let Some(m) = &self.mfa {
            let ok = m.store.list(user.id).await.and_then(|r| valid(&r));
            if !matches!(ok, Ok(true)) {
                self.tokens
                    .revoke_family(&self.jwt.verify(&tokens.access_token)?.sid)
                    .await?;
                return Err(ok.err().unwrap_or(ArgusErr::UNAUTHENTICATED));
            }
        }
        Ok(tokens)
    }

    /// Sesi baru sesudah `confirm`.
    pub(super) async fn issue_after_confirm(
        &self,
        user: &AuthUser,
        used: Option<&UsedFactor>,
    ) -> Result<TokenPair, ArgusErr> {
        match used {
            Some(used) => {
                self.issue_if(user, true, |records| used.is_live(records))
                    .await
            }
            None => self.issue_without_mfa(user).await,
        }
    }

    async fn challenge(
        &self,
        user: &AuthUser,
        purpose: &str,
        link: Option<PendingLink>,
        device: Option<String>,
    ) -> Result<Option<MfaChallenge>, ArgusErr> {
        let Some(m) = &self.mfa else { return Ok(None) };
        let records = m.store.list(user.id).await?;
        if !has_factor(&records) {
            return Ok(None);
        }
        let passkeys = passkeys(&records)?;
        let (options, state) = match &m.webauthn {
            Some(w) if !passkeys.is_empty() => {
                let (options, state) = w.start_passkey_authentication(&passkeys).map_err(|e| {
                    ArgusErr::operation("Failed to start passkey authentication", e)
                })?;
                (Some(to_value(&options)?), Some(state))
            }
            _ => (None, None),
        };
        let mut methods = Vec::new();
        if options.is_some() {
            methods.push(MfaKind::Passkey);
        }
        if records.iter().any(|r| r.kind == MfaKind::Totp) {
            methods.push(MfaKind::Totp);
        }
        if recovery_record(&records).is_some_and(|r| r.data != "[]") {
            methods.push(MfaKind::RecoveryCode);
        }
        let body = ChallengeBody {
            user_id: user.id,
            pwf: credential_fingerprint(user),
            passkey: state,
            link,
            device,
        };
        Ok(Some(MfaChallenge {
            token: m.seal(&self.purpose(purpose), body)?,
            methods,
            passkey_options: options,
            expires_in: CHALLENGE_TTL.as_secs(),
        }))
    }

    /// Selesaikan login yang menghasilkan `LoginOutcome::MfaRequired`.
    ///
    /// 401 bila bukti salah, sudah dipakai, atau challenge kedaluwarsa (ulangi dari `login`). Salah
    /// ketik kode boleh dicoba lagi dengan challenge yang sama. 429 bila terlalu banyak kode TOTP
    /// salah; passkey dan kode pemulihan tetap bisa dipakai.
    ///
    /// Untuk login SSO dengan `SsoOutcome::Linked`, di sinilah identitasnya ditautkan: password lama
    /// dihapus dan semua sesi lama dicabut.
    pub async fn complete_mfa(&self, proof: &MfaProof) -> Result<TokenPair, ArgusErr> {
        let mut opened: Sealed<ChallengeBody> =
            self.mfa()?.open(&self.purpose(LOGIN), &proof.token)?;
        let link = opened.body.link.take();
        let guesser = opened
            .body
            .device
            .take()
            .map_or(Guesser::Stranger, Guesser::Device);
        let mut user = self
            .users
            .find_by_id(opened.body.user_id)
            .await?
            .ok_or(ArgusErr::UNAUTHENTICATED)?;
        if !user.is_active || (self.require_verified_email && !user.email_verified) {
            return Err(ArgusErr::FORBIDDEN);
        }
        let used = self
            .check_factor(&user, opened, &proof.response, guesser)
            .await?;
        if let Some(PendingLink { issuer, subject }) = link {
            // Bisa sudah tertaut lewat login lain yang selesai lebih dulu.
            let owner = self.users.find_by_identity(&issuer, &subject).await?;
            if owner.is_none_or(|o| o.id != user.id) {
                self.users
                    .link_identity(user.id, &user.email, &issuer, &subject)
                    .await?;
                self.tokens.revoke_all_for_user(user.id).await?;
                user.password_hash.clear(); // baru saja dikosongkan di storage
                security_event("sso_identity_linked", Some(user.id));
            }
        }
        let tokens = self
            .issue_if(&user, true, |records| used.is_live(records))
            .await?;
        security_event("login_succeeded", Some(user.id));
        Ok(tokens)
    }

    async fn check_factor(
        &self,
        user: &AuthUser,
        opened: Sealed<ChallengeBody>,
        response: &MfaResponse,
        guesser: Guesser,
    ) -> Result<UsedFactor, ArgusErr> {
        let m = self.mfa()?;
        let Sealed { jti, body, .. } = opened;
        if body.user_id != user.id || body.pwf != credential_fingerprint(user) {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        // Dibaca ulang: faktor yang dihapus sejak challenge dibuat tidak boleh dipakai.
        let records = m.store.list(user.id).await?;
        let used = match response {
            MfaResponse::Totp { code } => {
                self.check_mfa_limit(user.id, &guesser).await?;
                check_totp(m, user, &records, code).await?
            }
            // 79 bit acak: tidak bisa ditebak, jadi tidak ikut dibatasi. Dengan begitu penyerang
            // yang menghabiskan jatah TOTP tidak bisa mengunci pemilik akun sepenuhnya.
            MfaResponse::RecoveryCode { code } => use_recovery_code(m, &records, code).await?,
            MfaResponse::Passkey { credential } => match &body.passkey {
                Some(state) => check_passkey(m, &records, credential, state).await?,
                None => None,
            },
            MfaResponse::Email => None,
        };
        let used = match used {
            Some(used) if self.consume_token(&jti, CHALLENGE_TTL).await? => used,
            _ => {
                self.mfa_failed(
                    user.id,
                    &guesser,
                    matches!(response, MfaResponse::Totp { .. }),
                )
                .await?;
                return Err(ArgusErr::UNAUTHENTICATED);
            }
        };
        if matches!(response, MfaResponse::RecoveryCode { .. }) {
            security_event("recovery_code_used", Some(user.id));
        }
        self.clear_mfa_guesses(user.id, &guesser).await?;
        Ok(used)
    }

    /// `hit` atomik, jadi hanya pemakai pertama yang mendapat 1. Limiter dibagi antar instance,
    /// sehingga token tidak perlu tabel sendiri.
    /// `ttl` adalah masa berlaku tokennya; penandanya disimpan dua kali lebih lama.
    pub(super) async fn consume_token(&self, jti: &str, ttl: Duration) -> Result<bool, ArgusErr> {
        let key = self.rate_limits.key(MFA_USED_SCOPE, jti);
        Ok(self.rate_limits.limiter.hit(&key, ttl * 2).await? == 1)
    }

    async fn check_mfa_limit(&self, user_id: i64, guesser: &Guesser) -> Result<(), ArgusErr> {
        let l = &self.rate_limits;
        let (scope, subject) = guesser.scope(user_id);
        let hits = l
            .limiter
            .hit(&l.key(scope, &subject), l.confirm.window)
            .await?;
        if hits <= l.confirm.max
            && l.limiter
                .count(&l.key(&format!("{scope}-total"), &subject))
                .await?
                < l.confirm_total.max
        {
            return Ok(());
        }
        if hits <= l.confirm.max.saturating_add(1) {
            tracing::warn!(target: "argus::security", event = "mfa_throttled", scope, user_id);
        }
        Err(ArgusErr::TOOMANYREQUESTS)
    }

    /// Totalnya hanya memuat kegagalan. Tanpa itu, penebak yang tetap di bawah 10 kode per 15 menit
    /// tidak pernah terlihat, dan setiap login pemilik memberinya jatah baru.
    async fn mfa_failed(
        &self,
        user_id: i64,
        guesser: &Guesser,
        totp: bool,
    ) -> Result<(), ArgusErr> {
        let l = &self.rate_limits;
        let (scope, subject) = guesser.scope(user_id);
        tracing::info!(target: "argus::security", event = "mfa_failed", scope, user_id);
        if totp {
            let failures = l
                .limiter
                .hit(
                    &l.key(&format!("{scope}-total"), &subject),
                    l.confirm_total.window,
                )
                .await?;
            if failures % l.confirm.max == 0 {
                tracing::warn!(target: "argus::security", event = "mfa_guessing", scope, user_id, failures);
            }
        }
        if let (Guesser::Stranger, Some(alert)) = (guesser, &self.on_alert)
            && l.limiter.hit(&l.key("mfa-alert", &subject), DAY).await? == 1
        {
            alert(SecurityAlert::MfaFailed { user_id });
        }
        Ok(())
    }

    /// Faktornya terbukti. Total kegagalan tetap disimpan, kecuali untuk perangkat yang dikenal: di
    /// sana salah ketik setahun penuh akan mengunci pemiliknya.
    async fn clear_mfa_guesses(&self, user_id: i64, guesser: &Guesser) -> Result<(), ArgusErr> {
        let l = &self.rate_limits;
        let (scope, subject) = guesser.scope(user_id);
        l.limiter.clear(&l.key(scope, &subject)).await?;
        if let Guesser::Device(_) = guesser {
            l.limiter
                .clear(&l.key(&format!("{scope}-total"), &subject))
                .await?;
        }
        Ok(())
    }

    /// Untuk admin: semua hitungan milik user, termasuk jatah buka kunci lewat reset password.
    async fn clear_mfa_limit(&self, user_id: i64) -> Result<(), ArgusErr> {
        self.clear_mfa_counters(user_id).await?;
        self.rate_limits
            .limiter
            .clear(&self.rate_limits.key("mfa-unlock", &user_id.to_string()))
            .await
    }

    async fn clear_mfa_counters(&self, user_id: i64) -> Result<(), ArgusErr> {
        let (l, id) = (&self.rate_limits, user_id.to_string());
        l.limiter.clear(&l.key("mfa", &id)).await?;
        l.limiter.clear(&l.key("mfa-total", &id)).await
    }

    /// Orang yang menghabiskan jatah TOTP sudah tahu password lama. Setelah password diganti ia
    /// tidak bisa menebak lagi, jadi kuncinya boleh dibuka untuk pemilik akun. Hitungan per sesi tidak
    /// perlu dibuka: reset mencabut semua sesi.
    pub(super) async fn unlock_mfa_after_reset(&self, user_id: i64) -> Result<(), ArgusErr> {
        let (l, id) = (&self.rate_limits, user_id.to_string());
        let locked = l.limiter.count(&l.key("mfa", &id)).await? >= l.confirm.max
            || l.limiter.count(&l.key("mfa-total", &id)).await? >= l.confirm_total.max;
        if locked && l.limiter.hit(&l.key("mfa-unlock", &id), YEAR).await? <= MAX_RESET_UNLOCKS {
            self.clear_mfa_counters(user_id).await?;
            security_event("mfa_unlocked_by_reset", Some(user_id));
        }
        Ok(())
    }

    /// Challenge untuk `confirm_action` dan pengelolaan MFA. `None` bila user tidak memakai MFA:
    /// cukup minta password.
    pub async fn mfa_challenge(
        &self,
        access_token: &str,
    ) -> Result<Option<MfaChallenge>, ArgusErr> {
        let (claims, user) = self.strict(access_token).await?;
        self.challenge(&user, &confirm_purpose(&claims), None, None)
            .await
    }

    /// Minta user membuktikan dirinya sekali lagi untuk perintah sensitif (withdraw, ganti rekening
    /// tujuan, membuat API key). Panggil di request yang SAMA dengan perintahnya, tepat sebelum
    /// dijalankan, dan jangan simpan hasilnya untuk dipakai nanti.
    ///
    /// `reauth` selalu wajib: password, atau `Reauth::Sso` untuk akun tanpa password dan aplikasi
    /// `sso_only`. Bila user memakai MFA, `mfa` juga wajib (dari `mfa_challenge`).
    /// Sudah mencakup `verify_token_strict`.
    ///
    /// 401 bila sesi berakhir, password salah, atau bukti MFA salah/tidak ada. 403 bila akun
    /// nonaktif, `reauth` bukan jenis yang berlaku untuk akunnya, atau IdP tidak membuktikan user baru
    /// saja login di sana dan ia tidak memakai MFA: arahkan mendaftarkan MFA (selalu begitu di Google). 429 bila terlalu banyak percobaan. Jangan jalankan perintah pada
    /// `Err` apa pun.
    pub async fn confirm_action(
        &self,
        access_token: &str,
        reauth: impl Into<Reauth>,
        mfa: Option<&MfaProof>,
    ) -> Result<Claims, ArgusErr> {
        let Confirmed {
            claims, used, weak, ..
        } = self.confirm(access_token, reauth.into(), mfa).await?;
        if weak && used.is_none() {
            return Err(ArgusErr::FORBIDDEN);
        }
        security_event("action_confirmed", Some(claims.sub));
        Ok(claims)
    }

    pub(super) async fn confirm(
        &self,
        access_token: &str,
        reauth: Reauth,
        mfa: Option<&MfaProof>,
    ) -> Result<Confirmed, ArgusErr> {
        let (claims, user) = self.strict(access_token).await?;
        // Akun yang punya password harus memakainya: sesi Google yang terbuka tidak menggantikannya.
        let by_password = !self.sso_only && !user.password_hash.is_empty();
        let (user, sso) = match reauth {
            Reauth::Password(p) if by_password => (self.reauthenticate(user.id, &p).await?, None),
            Reauth::Sso(token) if !by_password => {
                let t = self
                    .jwt
                    .verify_email_token(EmailTokenPurpose::SsoReauth, &token)?;
                if t.sub != user.id
                    || t.sid.as_ref() != Some(&claims.sid)
                    || t.pwf != Some(credential_fingerprint(&user))
                {
                    return Err(ArgusErr::UNAUTHENTICATED);
                }
                (user, Some(t))
            }
            _ => return Err(ArgusErr::FORBIDDEN),
        };
        let mut used = None;
        if let Some(m) = &self.mfa
            && has_factor(&m.store.list(user.id).await?)
        {
            let proof = mfa.ok_or(ArgusErr::UNAUTHENTICATED)?;
            let opened = m.open(&self.purpose(&confirm_purpose(&claims)), &proof.token)?;
            used = Some(
                self.check_factor(
                    &user,
                    opened,
                    &proof.response,
                    Guesser::Session(claims.sid.clone()),
                )
                .await?,
            );
        }
        // Dihanguskan setelah MFA: salah ketik kode tidak boleh memaksa user kembali ke IdP.
        if let Some(t) = &sso
            && !self.consume_token(&t.jti, CHALLENGE_TTL).await?
        {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        // Argon2 di atas bisa mengantre sampai 10 detik. Pencabutan sesi yang commit selama itu harus
        // menang, supaya "keluarkan semua perangkat" menghentikan juga request yang sudah antre.
        self.require_live_session(&claims).await?;
        Ok(Confirmed {
            claims,
            user,
            used,
            weak: sso.is_some_and(|t| !t.strong),
        })
    }

    pub(super) async fn has_mfa(&self, user_id: i64) -> Result<bool, ArgusErr> {
        match &self.mfa {
            Some(m) => Ok(has_factor(&m.store.list(user_id).await?)),
            None => Ok(false),
        }
    }

    /// Hanya saran untuk halaman, jadi kegagalan storage tidak menggagalkan pemanggilnya.
    pub(super) async fn can_enroll_first_factor(&self, user_id: i64) -> bool {
        self.mfa.is_some() && matches!(self.has_mfa(user_id).await, Ok(false))
    }

    /// Mulai mendaftarkan aplikasi authenticator. Password wajib, ditambah `proof`: untuk faktor
    /// pertama bukti dari email (`request_email_proof`), selanjutnya bukti MFA (`mfa_challenge`).
    /// Tanpa bukti email, pencuri password bisa memasang MFA miliknya dan mengunci pemilik akun.
    /// 401 bila buktinya tidak ada atau salah. 403 bila email belum terverifikasi: tanpa syarat itu pendaftar palsu
    /// bisa memasang MFA-nya sendiri dan mengunci pemilik email.
    pub async fn begin_totp_enrollment(
        &self,
        access_token: &str,
        reauth: impl Into<Reauth>,
        proof: Option<&MfaProof>,
    ) -> Result<TotpEnrollment, ArgusErr> {
        let m = self.mfa()?;
        let Enrolling {
            user,
            sid,
            with_mfa,
            ..
        } = self
            .authorize_enrollment(access_token, reauth.into(), proof)
            .await?;
        let secret: [u8; 20] = rand::rng().random();
        let totp = m.totp(secret.to_vec(), &user.email)?;
        let state = STANDARD.encode(secret);
        Ok(TotpEnrollment {
            token: m.seal(
                &self.purpose(&format!("enroll-totp\n{}", user.id)),
                EnrollBody {
                    pwf: sha256_hex(&user.password_hash),
                    sid,
                    with_mfa,
                    state,
                },
            )?,
            secret: totp.secret().to_base32(),
            otpauth_url: totp
                .to_url()
                .map_err(|e| ArgusErr::operation("Failed to build otpauth URL", e))?,
        })
    }

    /// Aktifkan TOTP setelah user memasukkan kode dari authenticator-nya. 400 bila kodenya salah
    /// (boleh diulang), 401 bila token kedaluwarsa atau dari sesi lain, 429 bila terlalu banyak kode
    /// salah. Beri tahu user lewat email.
    /// Untuk faktor pertama semua sesi lama dicabut: pasang `MfaEnrolled::session`.
    pub async fn finish_totp_enrollment(
        &self,
        access_token: &str,
        token: &str,
        code: &str,
        name: &str,
    ) -> Result<MfaEnrolled, ArgusErr> {
        let m = self.mfa()?;
        let (claims, user) = self.strict(access_token).await?;
        let opened: Sealed<EnrollBody<String>> =
            m.open(&self.purpose(&format!("enroll-totp\n{}", user.id)), token)?;
        let secret = STANDARD
            .decode(&opened.body.state)
            .map_err(|_| ArgusErr::UNAUTHENTICATED)?;
        // Tanpa batas, pemegang token pendaftaran curian bisa menebak 6 digit selama tokennya hidup.
        if opened.body.sid != claims.sid {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        let guesser = Guesser::Session(claims.sid.clone());
        self.check_mfa_limit(user.id, &guesser).await?;
        let Some(last_step) = m
            .totp(secret.clone(), &user.email)?
            .check_current(code.trim())
        else {
            self.mfa_failed(user.id, &guesser, true).await?;
            return Err(ArgusErr::BADREQUEST);
        };
        let data = TotpData {
            secret: m.encrypt(&totp_aad(user.id), &secret)?,
            last_step,
        };
        let id = format!("totp_{}", random_string(24));
        let done = self
            .save_factor(
                &claims,
                &user,
                &opened,
                MfaKind::Totp,
                id,
                name,
                json_string(&data)?,
            )
            .await?;
        self.clear_mfa_guesses(user.id, &guesser).await?;
        Ok(done)
    }

    /// Mulai mendaftarkan passkey. Syaratnya sama dengan `begin_totp_enrollment`.
    pub async fn begin_passkey_enrollment(
        &self,
        access_token: &str,
        reauth: impl Into<Reauth>,
        proof: Option<&MfaProof>,
    ) -> Result<PasskeyEnrollment, ArgusErr> {
        let m = self.mfa()?;
        let w = m.webauthn()?;
        let Enrolling {
            user,
            sid,
            records,
            with_mfa,
        } = self
            .authorize_enrollment(access_token, reauth.into(), proof)
            .await?;
        let existing = passkeys(&records)?
            .iter()
            .map(|p| p.cred_id().clone())
            .collect();
        // Disimpan di perangkat user, dan harus tetap sama untuk satu user agar perangkat mengenali
        // akunnya. HMAC, bukan hash biasa: tanpa key-nya, id user tidak bisa ditebak dari handle.
        let tag = hmac::sign(
            &m.handle_key,
            format!("{}\n{}", self.jwt.audience(), user.id).as_bytes(),
        );
        let handle = Uuid::from_slice(&tag.as_ref()[..16])
            .map_err(|e| ArgusErr::operation("Invalid user handle", e))?;
        let (options, state) = w
            .start_passkey_registration(handle, &user.email, &user.fullname, Some(existing))
            .map_err(|e| ArgusErr::operation("Failed to start passkey registration", e))?;
        Ok(PasskeyEnrollment {
            token: m.seal(
                &self.purpose(&format!("enroll-passkey\n{}", user.id)),
                EnrollBody {
                    pwf: sha256_hex(&user.password_hash),
                    sid,
                    with_mfa,
                    state,
                },
            )?,
            options: to_value(&options)?,
        })
    }

    /// Simpan passkey dari hasil `navigator.credentials.create()`. 400 bila hasilnya tidak valid,
    /// 401 bila token kedaluwarsa. Beri tahu user lewat email.
    /// Untuk faktor pertama semua sesi lama dicabut: pasang `MfaEnrolled::session`.
    pub async fn finish_passkey_enrollment(
        &self,
        access_token: &str,
        token: &str,
        credential: &serde_json::Value,
        name: &str,
    ) -> Result<MfaEnrolled, ArgusErr> {
        let m = self.mfa()?;
        let (claims, user) = self.strict(access_token).await?;
        let opened: Sealed<EnrollBody<PasskeyRegistration>> = m.open(
            &self.purpose(&format!("enroll-passkey\n{}", user.id)),
            token,
        )?;
        let credential = RegisterPublicKeyCredential::deserialize(credential)
            .map_err(|_| ArgusErr::BADREQUEST)?;
        let passkey = m
            .webauthn()?
            .finish_passkey_registration(&credential, &opened.body.state)
            .map_err(|e| {
                tracing::debug!(error = %e, "passkey registration rejected");
                ArgusErr::BADREQUEST
            })?;
        let id = passkey_id(&passkey);
        self.save_factor(
            &claims,
            &user,
            &opened,
            MfaKind::Passkey,
            id,
            name,
            json_string(&passkey)?,
        )
        .await
    }

    async fn authorize_enrollment(
        &self,
        access_token: &str,
        reauth: Reauth,
        proof: Option<&MfaProof>,
    ) -> Result<Enrolling, ArgusErr> {
        let Confirmed {
            claims, user, used, ..
        } = self.confirm_owner(access_token, reauth, proof).await?;
        if !user.email_verified {
            return Err(ArgusErr::FORBIDDEN);
        }
        let records = self.mfa()?.store.list(user.id).await?;
        check_factor_count(&records)?;
        Ok(Enrolling {
            user,
            sid: claims.sid,
            records,
            with_mfa: used.is_some(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn save_factor<T>(
        &self,
        claims: &Claims,
        user: &AuthUser,
        opened: &Sealed<EnrollBody<T>>,
        kind: MfaKind,
        id: String,
        name: &str,
        data: String,
    ) -> Result<MfaEnrolled, ArgusErr> {
        let store = &self.mfa()?.store;
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
            return Err(ArgusErr::BADREQUEST);
        }
        let body = &opened.body;
        if body.sid != claims.sid
            || body.pwf != sha256_hex(&user.password_hash)
            || !self.consume_token(&opened.jti, CHALLENGE_TTL).await?
        {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        let records = store.list(user.id).await?;
        let first = !has_factor(&records);
        if !first && !body.with_mfa {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        // Dicek lagi: beberapa pendaftaran bisa dimulai sebelum satu pun selesai.
        check_factor_count(&records)?;
        // Pemegang kotak masuk bisa memasang faktor ini tanpa tahu password: withdraw ditahan dulu.
        let cancel_token = if first {
            self.start_hold(user.id).await?;
            let factor = Some(sha256_hex(&id));
            Some(self.jwt.sign_email_token(
                EmailTokenPurpose::CancelMfa,
                user.id,
                &user.email,
                factor,
                None,
                false,
                self.rate_limits.security_hold,
            )?)
        } else {
            None
        };
        let record = MfaRecord {
            id: id.clone(),
            user_id: user.id,
            kind,
            name: name.to_owned(),
            data,
            created_at: Timestamp::now(),
        };
        // Berhenti di tengah = MFA aktif tanpa kode pemulihan, dan sesi lama tetap hidup.
        let recovery_codes = uninterrupted({
            let (users, tokens, store) = (self.users.clone(), self.tokens.clone(), store.clone());
            let (user, sid, id) = (user.clone(), claims.sid.clone(), id.clone());
            async move {
                store.insert(record).await?;
                let done =
                    activate_factor(&*users, &*tokens, &*store, &user, &sid, &id, first).await;
                if done.is_err() {
                    store.remove(user.id, &id).await?;
                }
                done
            }
        })
        .await?;
        let session = if first {
            match self
                .issue_if(user, true, |records| Ok(records.iter().any(|r| r.id == id)))
                .await
            {
                Ok(tokens) => Some(tokens),
                Err(e) => {
                    store.remove(user.id, &id).await?;
                    return Err(e);
                }
            }
        } else {
            None
        };
        tracing::info!(target: "argus::security", event = "mfa_enrolled", user_id = user.id, kind = kind.as_str());
        Ok(MfaEnrolled {
            factor_id: id,
            recovery_codes,
            session,
            cancel_token,
        })
    }

    /// Ganti semua kode pemulihan; kode lama langsung mati. 400 bila user tidak memakai MFA.
    ///
    /// Semua sesi dicabut: kode biasanya diganti karena diduga bocor, dan pencurinya mungkin sudah
    /// masuk memakainya. Hasilnya memuat sesi baru untuk perangkat ini.
    pub async fn regenerate_recovery_codes(
        &self,
        access_token: &str,
        reauth: impl Into<Reauth>,
        mfa: Option<&MfaProof>,
    ) -> Result<RecoveryCodesRenewed, ArgusErr> {
        let Confirmed { user, used, .. } = self.confirm(access_token, reauth.into(), mfa).await?;
        let store = &self.mfa()?.store;
        let records = store.list(user.id).await?;
        if !has_factor(&records) {
            return Err(ArgusErr::BADREQUEST);
        }
        require_proven(&records, used.as_ref())?;
        let recovery_codes = uninterrupted({
            let (tokens, store, user_id) = (self.tokens.clone(), store.clone(), user.id);
            async move {
                // Dicabut lebih dulu: bila ini gagal, kode lama masih utuh dan panggilannya bisa
                // diulang. Sekali lagi sesudahnya, untuk login dengan kode lama yang menyela.
                tokens.revoke_all_for_user(user_id).await?;
                let codes = store_recovery_codes(&*store, user_id, &records).await?;
                tokens.revoke_all_for_user(user_id).await?;
                Ok(codes)
            }
        })
        .await?;
        security_event("recovery_codes_regenerated", Some(user.id));
        let renewed = UsedFactor::Recovery(
            recovery_codes
                .iter()
                .map(|c| hash_recovery_code(c))
                .collect(),
        );
        let session = self
            .issue_if(&user, true, |records| {
                Ok(renewed.is_live(records)?
                    && match &used {
                        Some(f @ UsedFactor::Factor(_)) => f.is_live(records)?,
                        // kode yang dipakai baru saja diganti oleh panggilan ini sendiri
                        Some(UsedFactor::Recovery(_)) => true,
                        None => false,
                    })
            })
            .await?;
        Ok(RecoveryCodesRenewed {
            recovery_codes,
            session,
        })
    }

    /// Hapus satu faktor. Menghapus faktor terakhir mematikan MFA dan kode pemulihannya.
    /// 404 bila faktornya bukan milik user ini. Beri tahu user lewat email.
    ///
    /// Semua sesi dicabut, karena faktor sering dihapus justru sesudah dicuri. Hasilnya sesi baru
    /// untuk perangkat ini.
    pub async fn remove_mfa_factor(
        &self,
        access_token: &str,
        reauth: impl Into<Reauth>,
        mfa: Option<&MfaProof>,
        factor_id: &str,
    ) -> Result<TokenPair, ArgusErr> {
        let Confirmed { user, used, .. } = self.confirm(access_token, reauth.into(), mfa).await?;
        let store = &self.mfa()?.store;
        let records = store.list(user.id).await?;
        require_proven(&records, used.as_ref())?;
        let known = records
            .iter()
            .any(|r| r.id == factor_id && r.kind != MfaKind::RecoveryCode);
        if !known {
            return Err(ArgusErr::NOTFOUND);
        }
        uninterrupted({
            let (tokens, store, user_id, factor_id) = (
                self.tokens.clone(),
                store.clone(),
                user.id,
                factor_id.to_owned(),
            );
            async move {
                if !store.remove(user_id, &factor_id).await? {
                    return Err(ArgusErr::NOTFOUND);
                }
                // Sebelum kode pemulihan: bila langkah berikutnya gagal, sesi pencuri sudah mati.
                tokens.revoke_all_for_user(user_id).await?;
                let left = store.list(user_id).await?;
                if !has_factor(&left)
                    && let Some(r) = recovery_record(&left)
                {
                    store.remove(user_id, &r.id).await?;
                }
                Ok(())
            }
        })
        .await?;
        security_event("mfa_removed", Some(user.id));
        // Faktor yang dibuktikan boleh hilang hanya karena panggilan ini sendiri yang menghapusnya.
        self.issue_if(&user, used.is_some(), |records| {
            Ok(!has_factor(records)
                || match &used {
                    Some(UsedFactor::Factor(id)) if id == factor_id => true,
                    Some(f) => f.is_live(records)?,
                    None => false,
                })
        })
        .await
    }

    /// Faktor yang terdaftar, untuk halaman pengaturan. Juga cara aplikasi mewajibkan MFA bagi peran
    /// tertentu: tolak bila `factors` kosong.
    pub async fn mfa_status(&self, user_id: i64) -> Result<MfaStatus, ArgusErr> {
        let records = self.mfa()?.store.list(user_id).await?;
        let recovery_codes_left = match recovery_record(&records) {
            Some(r) => from_json::<Vec<String>>(&r.data)?.len(),
            None => 0,
        };
        let factors = records
            .into_iter()
            .filter(|r| r.kind != MfaKind::RecoveryCode)
            .map(|r| MfaFactor {
                id: r.id,
                kind: r.kind,
                name: r.name,
                created_at: r.created_at,
            })
            .collect();
        Ok(MfaStatus {
            factors,
            recovery_codes_left,
        })
    }

    /// KHUSUS ADMIN: hapus semua faktor user yang kehilangan perangkat dan kode pemulihannya, lalu
    /// cabut semua sesinya. Pastikan identitas orangnya lewat jalur lain (tatap muka, video call).
    /// Reset password lewat email sengaja TIDAK mematikan MFA, jadi jangan panggil ini dari alur itu.
    pub async fn reset_mfa(&self, user_id: i64) -> Result<(), ArgusErr> {
        self.start_hold(user_id).await?;
        uninterrupted({
            let (tokens, store) = (self.tokens.clone(), self.mfa()?.store.clone());
            async move {
                // Pendaftaran yang sedang berjalan mengecek sesinya SETELAH menyimpan faktor. Jadi
                // hapus sekali lagi sesudah sesi dicabut: faktor yang tersimpan sebelum pencabutan
                // terhapus di sini, dan yang sesudahnya dibatalkan oleh pendaftarannya sendiri.
                store.remove_all(user_id).await?;
                tokens.revoke_all_for_user(user_id).await?;
                store.remove_all(user_id).await?;
                // Di antara dua langkah tadi, pendaftaran masih bisa menerbitkan sesi selagi
                // faktornya ada. Sesudah ini tidak lagi: `issue_if` melihat faktornya sudah hilang.
                tokens.revoke_all_for_user(user_id).await
            }
        })
        .await?;
        self.clear_mfa_limit(user_id).await?;
        security_event("mfa_reset", Some(user_id));
        Ok(())
    }

    /// Pemilik akun membuka tautan "bukan saya" dari email pemberitahuan faktor pertama. Semua faktor
    /// dihapus, semua sesi dicabut, dan `security_hold` dimulai lagi. Mengembalikan id user: arahkan ia
    /// mengganti password dan mengamankan emailnya, dan batalkan withdraw yang masih antre.
    ///
    /// Tidak melemahkan MFA: faktor itu sendiri dipasang dengan bukti dari kotak masuk yang sama, dan
    /// tautannya mati bersama masa tahannya. 401 bila tidak valid, kedaluwarsa, faktornya sudah tidak ada,
    /// atau email akun sudah berganti.
    pub async fn cancel_first_mfa(&self, token: &str) -> Result<i64, ArgusErr> {
        let t = self
            .jwt
            .verify_email_token(EmailTokenPurpose::CancelMfa, token)?;
        let user = self
            .users
            .find_by_id(t.sub)
            .await?
            .filter(|u| u.is_active && u.email == t.email)
            .ok_or(ArgusErr::UNAUTHENTICATED)?;
        let records = self.mfa()?.store.list(user.id).await?;
        if !records.iter().any(|r| Some(sha256_hex(&r.id)) == t.pwf) {
            return Err(ArgusErr::UNAUTHENTICATED);
        }
        self.start_hold(user.id).await?;
        self.reset_mfa(user.id).await?;
        security_event("mfa_enrollment_cancelled", Some(user.id));
        Ok(user.id)
    }

    /// Matikan akses orang yang keluar: akun dinonaktifkan, password dihapus, semua sesi dicabut,
    /// dan semua faktor MFA dihapus. Aman diulang; ulangi bila hasilnya `Err`.
    ///
    /// Baris user, audit, dan identitas SSO sengaja DISIMPAN: identitas itulah yang membuat akun
    /// Google-nya tetap ditolak. Bila dihapus, `auto_provision` bisa membuatkannya akun baru.
    ///
    /// Data milik aplikasi (API key, webhook, akses ke tim) tidak dikenal Argus: cabut di fungsi
    /// yang sama. Access token lama masih diterima `verify_token` sampai kedaluwarsa;
    /// `verify_token_strict` langsung menolaknya. 404 bila user tidak ada.
    pub async fn offboard_user(&self, user_id: i64) -> Result<(), ArgusErr> {
        let user = self
            .users
            .find_by_id(user_id)
            .await?
            .ok_or(ArgusErr::NOTFOUND)?;
        // Akun dimatikan lebih dulu: login dan refresh yang sedang berjalan membaca ulang user
        // setelah menyimpan sesinya, jadi tidak bisa lolos.
        if !self.users.offboard(user_id).await? {
            return Err(ArgusErr::NOTFOUND);
        }
        self.tokens.revoke_all_for_user(user_id).await?;
        if let Some(m) = &self.mfa {
            m.store.remove_all(user_id).await?;
        }
        self.clear_mfa_limit(user_id).await?;
        self.clear_password_limits(&user).await?;
        security_event("user_offboarded", Some(user_id));
        Ok(())
    }
}

/// Dijalankan SETELAH faktor tersimpan, supaya perubahan yang berjalan bersamaan pasti terlihat oleh
/// salah satu pihak. Untuk faktor pertama: buat kode pemulihan dan cabut semua sesi lama.
/// `Err` = faktor harus dihapus lagi.
async fn activate_factor(
    users: &impl UserRepository,
    tokens: &impl TokenStore,
    store: &dyn MfaStore,
    user: &AuthUser,
    sid: &str,
    id: &str,
    first: bool,
) -> Result<Vec<String>, ArgusErr> {
    // Reset password, offboarding, dan pencabutan sesi yang berjalan bersamaan harus menang.
    let current = users.find_by_id(user.id).await?;
    if !current.is_some_and(|c| c.is_active && c.password_hash == user.password_hash)
        || !tokens.is_family_active(sid, user.id).await?
    {
        return Err(ArgusErr::UNAUTHENTICATED);
    }
    if !first {
        return Ok(Vec::new());
    }
    // Dua "faktor pertama" sekaligus: salah satunya bisa milik pencuri, jadi yang melihat faktor
    // lain mundur. Kode pemulihan dibuat sesudah ini agar hanya pemenangnya yang menulisnya.
    let records = store.list(user.id).await?;
    // Faktor ini sendiri bisa sudah dihapus `reset_mfa`.
    if records
        .iter()
        .any(|r| r.kind != MfaKind::RecoveryCode && r.id != id)
        || !records.iter().any(|r| r.id == id)
    {
        return Err(ArgusErr::UNAUTHENTICATED);
    }
    let codes = store_recovery_codes(store, user.id, &records).await?;
    tokens.revoke_all_for_user(user.id).await?;
    Ok(codes)
}

async fn store_recovery_codes(
    store: &dyn MfaStore,
    user_id: i64,
    records: &[MfaRecord],
) -> Result<Vec<String>, ArgusErr> {
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| new_recovery_code()).collect();
    let data = json_string(
        &codes
            .iter()
            .map(|c| hash_recovery_code(c))
            .collect::<Vec<_>>(),
    )?;
    match recovery_record(records) {
        Some(old) => {
            if !store.replace_data(&old.id, &old.data, &data).await? {
                return Err(ArgusErr::operation_ori(
                    "Recovery codes changed concurrently",
                ));
            }
        }
        None => {
            store
                .insert(MfaRecord {
                    id: format!("recovery_{user_id}"),
                    user_id,
                    kind: MfaKind::RecoveryCode,
                    name: String::new(),
                    data,
                    created_at: Timestamp::now(),
                })
                .await?
        }
    }
    Ok(codes)
}

async fn check_totp(
    m: &MfaConfig,
    user: &AuthUser,
    records: &[MfaRecord],
    code: &str,
) -> Result<Option<UsedFactor>, ArgusErr> {
    for r in records.iter().filter(|r| r.kind == MfaKind::Totp) {
        let data: TotpData = from_json(&r.data)?;
        let secret = m.decrypt(&totp_aad(user.id), &data.secret).ok_or_else(|| {
            ArgusErr::operation_ori("Failed to decrypt TOTP secret; was encryption_key changed?")
        })?;
        let Some(step) = m
            .totp(secret.clone(), &user.email)?
            .check_current(code.trim())
        else {
            continue;
        };
        if step <= data.last_step {
            return Ok(None);
        }
        let new = json_string(&TotpData {
            secret: m.encrypt(&totp_aad(user.id), &secret)?,
            last_step: step,
        })?;
        let saved = m.store.replace_data(&r.id, &r.data, &new).await?;
        return Ok(saved.then(|| UsedFactor::Factor(r.id.clone())));
    }
    Ok(None)
}

async fn use_recovery_code(
    m: &MfaConfig,
    records: &[MfaRecord],
    code: &str,
) -> Result<Option<UsedFactor>, ArgusErr> {
    let Some(r) = recovery_record(records) else {
        return Ok(None);
    };
    let mut hashes: Vec<String> = from_json(&r.data)?;
    let hash = hash_recovery_code(code);
    let Some(i) = hashes.iter().position(|h| *h == hash) else {
        return Ok(None);
    };
    hashes.remove(i);
    let saved = m
        .store
        .replace_data(&r.id, &r.data, &json_string(&hashes)?)
        .await?;
    Ok(saved.then_some(UsedFactor::Recovery(hashes)))
}

async fn check_passkey(
    m: &MfaConfig,
    records: &[MfaRecord],
    credential: &serde_json::Value,
    state: &PasskeyAuthentication,
) -> Result<Option<UsedFactor>, ArgusErr> {
    let Ok(credential) = PublicKeyCredential::deserialize(credential) else {
        return Ok(None);
    };
    let result = match m
        .webauthn()?
        .finish_passkey_authentication(&credential, state)
    {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(error = %e, "passkey assertion rejected");
            return Ok(None);
        }
    };
    for r in records.iter().filter(|r| r.kind == MfaKind::Passkey) {
        let mut passkey: Passkey = from_json(&r.data)?;
        let ok = match passkey.update_credential(&result) {
            None => continue,
            Some(true) => {
                m.store
                    .replace_data(&r.id, &r.data, &json_string(&passkey)?)
                    .await?
            }
            // Penghitung perangkat tidak naik = kemungkinan passkey digandakan.
            Some(false) => result.counter() == 0,
        };
        return Ok(ok.then(|| UsedFactor::Factor(r.id.clone())));
    }
    Ok(None)
}

/// Baris kode pemulihan bukan faktor, jadi tidak ikut dihitung.
fn check_factor_count(records: &[MfaRecord]) -> Result<(), ArgusErr> {
    if records
        .iter()
        .filter(|r| r.kind != MfaKind::RecoveryCode)
        .count()
        >= MAX_FACTORS
    {
        return Err(ArgusErr::BADREQUEST);
    }
    Ok(())
}

fn has_factor(records: &[MfaRecord]) -> bool {
    records.iter().any(|r| r.kind != MfaKind::RecoveryCode)
}

/// Faktor pertama bisa tersimpan tepat setelah `confirm` melihat user tanpa MFA. Tanpa cek ini,
/// pemegang password saja bisa mengganti kode pemulihan atau menghapus faktor yang baru dipasang.
fn require_proven(records: &[MfaRecord], used: Option<&UsedFactor>) -> Result<(), ArgusErr> {
    if has_factor(records) && used.is_none() {
        return Err(ArgusErr::UNAUTHENTICATED);
    }
    Ok(())
}

fn recovery_record(records: &[MfaRecord]) -> Option<&MfaRecord> {
    records.iter().find(|r| r.kind == MfaKind::RecoveryCode)
}

fn passkeys(records: &[MfaRecord]) -> Result<Vec<Passkey>, ArgusErr> {
    records
        .iter()
        .filter(|r| r.kind == MfaKind::Passkey)
        .map(|r| from_json(&r.data))
        .collect()
}

/// Diturunkan dari credential id, sehingga satu passkey tidak bisa terdaftar di dua akun.
fn passkey_id(p: &Passkey) -> String {
    format!(
        "passkey_{}",
        Sha256::digest(p.cred_id())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn totp_aad(user_id: i64) -> String {
    format!("argus-totp-secret\n{user_id}")
}

/// 16 karakter dari 31 = 79 bit, tanpa huruf dan angka yang mirip (0/o, 1/i/l).
fn new_recovery_code() -> String {
    const ALPHABET: &[u8; 31] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::rng();
    let chars: Vec<char> = (0..16)
        .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
        .collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

fn hash_recovery_code(code: &str) -> String {
    let normalized: String = code.chars().filter(|c| c.is_alphanumeric()).collect();
    sha256_hex(&normalized.to_lowercase())
}

fn to_json<T: Serialize>(v: &T) -> Result<Vec<u8>, ArgusErr> {
    serde_json::to_vec(v).map_err(|e| ArgusErr::operation("Failed to serialize MFA data", e))
}

fn json_string<T: Serialize>(v: &T) -> Result<String, ArgusErr> {
    serde_json::to_string(v).map_err(|e| ArgusErr::operation("Failed to serialize MFA data", e))
}

fn to_value<T: Serialize>(v: &T) -> Result<serde_json::Value, ArgusErr> {
    serde_json::to_value(v).map_err(|e| ArgusErr::operation("Failed to serialize MFA data", e))
}

fn from_json<T: DeserializeOwned>(s: &str) -> Result<T, ArgusErr> {
    serde_json::from_str(s).map_err(|e| ArgusErr::operation("Stored MFA data is corrupt", e))
}
