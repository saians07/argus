use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::STANDARD};

use super::{authenticator::{limit_key, sha256_hex}, jwt::PASSWORD_RESET_TTL};
use crate::errors::error::ArgusErr;

/// Penghitung jendela tetap. Implementasi bawaan: [`MemoryRateLimiter`] (satu proses) dan
/// `IrisRateLimiter` di Iris (lewat database, untuk banyak instance). Uji implementasi lain dengan
/// `argus::auth::testing::rate_limiter` (fitur `testing`).
#[async_trait::async_trait]
pub trait RateLimiter: Send + Sync {
    /// Tambah satu dan kembalikan jumlah terbaru dalam jendela berjalan. WAJIB atomik: dua
    /// pemanggil bersamaan tidak boleh mendapat angka yang sama. Jendela dimulai pada `hit`
    /// pertama dan tidak diperpanjang oleh `hit` berikutnya. `key` tidak memuat email mentah.
    async fn hit(&self, key: &str, window: Duration) -> Result<u32, ArgusErr>;
    /// Hitungan saat ini tanpa menambahnya. 0 bila tidak ada atau jendelanya sudah lewat.
    async fn count(&self, key: &str) -> Result<u32, ArgusErr>;
    async fn clear(&self, key: &str) -> Result<(), ArgusErr>;
}

/// Maksimal `max` kejadian per `window`.
#[derive(Debug, Clone, Copy)]
pub struct Limit {
    pub max: u32,
    pub window: Duration,
}

impl Limit {
    pub const fn new(max: u32, window: Duration) -> Self {
        Self { max, window }
    }
}

/// Dalam praktik permanen (100 tahun). Tetap bisa dibuka lewat `ArgusAuth::unban_client`.
pub const PERMANENT_BAN: Duration = Duration::from_secs(100 * 365 * 86400);

/// Ban untuk klien yang terus mencoba setelah dibatasi oleh `RateLimits::client`.
///
/// Bertingkat, karena satu IP sering dipakai banyak orang (NAT kantor, CGNAT operator seluler)
/// dan IP rumahan berganti pemilik: ban permanen langsung akan mengenai orang yang salah.
#[derive(Debug, Clone)]
pub struct ClientBan {
    /// Ban dijatuhkan pada percobaan ke sekian dalam satu jendela `RateLimits::client`.
    /// Harus lebih besar dari `client.max`. Default 300.
    pub after: u32,
    /// Lama ban pertama, kedua, dan seterusnya; nilai terakhir berlaku untuk pelanggaran
    /// berikutnya. Default 1 hari, 7 hari, lalu permanen. Riwayat pelanggaran diingat setahun.
    pub durations: Vec<Duration>,
}

impl Default for ClientBan {
    fn default() -> Self {
        Self { after: 300, durations: vec![DAY, DAY.saturating_mul(7), PERMANENT_BAN] }
    }
}

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
/// Berapa lama jeda login sebelumnya diingat.
pub(super) const DELAY_MEMORY: Duration = Duration::from_secs(7 * 86400);
pub(super) const YEAR: Duration = Duration::from_secs(365 * 86400);
pub(super) const DAY: Duration = Duration::from_secs(86400);

/// Batas percobaan bawaan. Semua nilai bisa diubah.
#[derive(Clone)]
pub struct RateLimits {
    pub limiter: Arc<dyn RateLimiter>,
    /// Percobaan login gagal sebelum jeda berikutnya. Default 10 per hari. Dihitung per akun untuk
    /// perangkat yang tidak dikenal, dan per perangkat untuk yang pernah berhasil login.
    pub login: Limit,
    /// Lama jeda pertama, kedua, dan seterusnya; nilai terakhir berlaku untuk selanjutnya. Default 15
    /// menit, 1 jam, lalu 4 jam. Riwayatnya diingat 7 hari, atau sampai login sukses atau reset
    /// password. Tebakan tanpa henti mendapat sekitar 60 percobaan sehari per akun.
    pub login_delays: Vec<Duration>,
    /// Konfirmasi ulang password, dan kode TOTP. Default 10 per 15 menit.
    pub confirm: Limit,
    /// Batas keras untuk hal yang sama, 100 per tahun (NIST SP 800-63B-4). Untuk TOTP hanya kegagalan
    /// yang dihitung, dan login sukses tidak menghapusnya.
    pub confirm_total: Limit,
    /// Semua konfirmasi password per user, termasuk yang berhasil, dan login per perangkat yang dikenal.
    /// Default 30 per 15 menit. Keduanya memakai kapasitas Argon2 yang dicadangkan, jadi satu akun
    /// tidak boleh memakainya tanpa batas. Konfirmasi lalu dijawab 429; login diperlakukan seperti dari
    /// perangkat tak dikenal.
    pub password_ops: Limit,
    /// Lama `ArgusAuth::security_hold` bernilai `true`. Default 24 jam, 1 jam sampai 7 hari.
    pub security_hold: Duration,
    /// Email verifikasi ke satu alamat tanpa `+tag`, per `AuthConfig::email_verification_ttl`.
    /// Default 2, jadi paling banyak 48 sehari dengan masa berlaku 1 jam.
    ///
    /// Jendelanya sengaja tidak bisa diatur sendiri: orang lain selalu bisa menghabiskan jatah ini,
    /// dan itu hanya aman selama tautan yang terkirim masih berlaku sampai jatahnya terbuka lagi.
    /// Untuk mengurangi email, panjangkan masa berlaku tokennya atau turunkan angka ini.
    pub email_verification_max: u32,
    /// Jeda antar email ke alamat alias (`a+1@`, atau Gmail bertitik), dihitung per kotak masuk, dan
    /// antar email ganti alamat. Default 1 per menit.
    pub email: Limit,
    /// Batas harian untuk email di atas, dan untuk pemberitahuan "alamat ini sudah terdaftar".
    /// Default 5 per hari.
    pub email_daily: Limit,
    /// Email reset password dan bukti pemilik, terpisah dari `email` dan `email_daily`: kalau
    /// digabung, orang lain bisa menghabiskannya lewat registrasi dan mengunci pemilik akun.
    /// Default 3 per 30 menit. Jendelanya tidak boleh lebih lama dari masa berlaku tokennya (30
    /// menit), supaya selama batas tercapai selalu ada email yang masih bisa dipakai.
    pub email_recovery: Limit,
    /// Untuk `ArgusAuth::throttle_client` (per IP). Default 100 per 15 menit.
    pub client: Limit,
    /// Tambahan untuk IPv6: satu pelanggan sering menguasai /56 atau /48, yaitu 256 atau 65.536 blok
    /// /64. Default 300 per 15 menit untuk /56 dan 1.000 untuk /48. Hanya membatasi, tidak mem-ban.
    pub client_v6_56: Limit,
    pub client_v6_48: Limit,
    /// `None` = klien hanya dibatasi, tidak pernah di-ban.
    pub client_ban: Option<ClientBan>,
    key: Option<hmac::Key>,
}

impl RateLimits {
    pub fn new(limiter: Arc<dyn RateLimiter>) -> Self {
        Self {
            limiter,
            login: Limit::new(10, DAY),
            login_delays: [15, 60, 240].map(|m| MINUTE.saturating_mul(m)).to_vec(),
            confirm: Limit::new(10, MINUTE.saturating_mul(15)),
            confirm_total: Limit::new(100, YEAR),
            password_ops: Limit::new(30, MINUTE.saturating_mul(15)),
            security_hold: DAY,
            email_verification_max: 2,
            email: Limit::new(1, MINUTE),
            email_daily: Limit::new(5, DAY),
            email_recovery: Limit::new(3, PASSWORD_RESET_TTL),
            client: Limit::new(100, MINUTE.saturating_mul(15)),
            client_v6_56: Limit::new(300, MINUTE.saturating_mul(15)),
            client_v6_48: Limit::new(1_000, MINUTE.saturating_mul(15)),
            client_ban: Some(ClientBan::default()),
            key: None,
        }
    }

    /// Samarkan email dan IP di limiter dan log dengan HMAC. Tanpa ini dipakai SHA-256 biasa: siapa
    /// pun yang memegang isi tabel limiter atau log bisa mencocokkan daftar email dan IP.
    ///
    /// `key` adalah 32 byte acak dalam base64. Harus sama di semua instance dan aplikasi yang berbagi
    /// limiter: bila berbeda, setiap aplikasi menghitung sendiri dan jatah tebakan berlipat.
    /// Menggantinya mengosongkan semua hitungan, termasuk ban.
    pub fn with_key(mut self, key: &str) -> Result<Self, ArgusErr> {
        let bytes = STANDARD
            .decode(key.trim())
            .ok()
            .filter(|b| b.len() == 32)
            .ok_or_else(|| ArgusErr::operation_ori("Rate limit key must be 32 random bytes in base64"))?;
        self.key = Some(hmac::Key::new(hmac::HMAC_SHA256, &bytes));
        Ok(self)
    }

    fn mask(&self, value: &str) -> String {
        match &self.key {
            Some(k) => hmac::sign(k, value.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect(),
            None => value.to_owned(),
        }
    }

    pub(super) fn key(&self, scope: &str, subject: &str) -> String {
        limit_key(scope, &self.mask(&subject.to_lowercase()))
    }

    /// Penanda pendek untuk log: cukup untuk mengelompokkan serangan tanpa mencatat email atau IP.
    pub(super) fn pseudonym(&self, subject: &str) -> String {
        sha256_hex(&self.mask(&subject.to_lowercase()))[..16].to_owned()
    }

    /// Jendela nol membuat setiap hitungan kembali ke 1 (tanpa batas), dan `max` nol menolak semua.
    pub(super) fn validate(&self) -> Result<(), ArgusErr> {
        let limits = [
            ("login", self.login),
            ("confirm", self.confirm),
            ("confirm_total", self.confirm_total),
            ("password_ops", self.password_ops),
            ("email", self.email),
            ("email_daily", self.email_daily),
            ("email_recovery", self.email_recovery),
            ("client", self.client),
            ("client_v6_56", self.client_v6_56),
            ("client_v6_48", self.client_v6_48),
        ];
        for (name, l) in limits {
            if l.max == 0 || l.window < SECOND {
                return Err(ArgusErr::operation_ori(format!("RateLimits.{name} needs max > 0 and window >= 1 second")));
            }
        }
        if self.email_verification_max == 0 {
            return Err(ArgusErr::operation_ori("RateLimits.email_verification_max must be > 0"));
        }
        // Batas panjang hanya berarti bila jendelanya memang lebih panjang.
        if self.confirm.window > self.confirm_total.window || self.email.window > self.email_daily.window {
            return Err(ArgusErr::operation_ori(
                "RateLimits windows must satisfy confirm <= confirm_total and email <= email_daily",
            ));
        }
        if self.login_delays.is_empty() || self.login_delays.iter().any(|d| *d < SECOND || *d > DAY) {
            return Err(ArgusErr::operation_ori("RateLimits.login_delays needs values between 1 second and 1 day"));
        }
        if self.security_hold < MINUTE.saturating_mul(60) || self.security_hold > DAY.saturating_mul(7) {
            return Err(ArgusErr::operation_ori("RateLimits.security_hold must be between 1 hour and 7 days"));
        }
        if self.email_recovery.window > PASSWORD_RESET_TTL {
            return Err(ArgusErr::operation_ori("RateLimits.email_recovery window must be <= 30 minutes, the token lifetime"));
        }
        if let Some(ban) = &self.client_ban
            && (ban.after <= self.client.max || ban.durations.is_empty() || ban.durations.iter().any(|d| *d < SECOND))
        {
            return Err(ArgusErr::operation_ori(
                "client_ban.after must exceed client.max, and durations must not be empty or below 1 second",
            ));
        }
        Ok(())
    }

    /// Hitungan di memori proses, untuk pengembangan dan tes: hilang saat restart (termasuk ban dan
    /// token MFA terpakai), tidak dibagi antar instance, dan banjir key bisa mengusir hitungan lama.
    pub fn in_memory() -> Self {
        Self::new(Arc::new(MemoryRateLimiter::default()))
    }

    pub(super) async fn allows(&self, limit: Limit, key: &str) -> Result<bool, ArgusErr> {
        Ok(self.limiter.hit(key, limit.window).await? <= limit.max)
    }
}

pub(super) const BAN_SCOPE: &str = "ban";
/// Penanda token MFA yang sudah dipakai.
pub(super) const MFA_USED_SCOPE: &str = "mfa-used";

/// Satu identitas per klien: port dibuang, IPv4-mapped disamakan dengan IPv4, dan IPv6 dipotong ke
/// /64 karena satu pelanggan menguasai seluruh blok itu. Selain IP dipakai apa adanya.
pub(super) fn client_identity(client: &str) -> String {
    let client = client.trim();
    // "[2001:db8::1]" tanpa port: bentuk di URL dan header `Forwarded`
    let client = client.strip_prefix('[').and_then(|c| c.strip_suffix(']')).unwrap_or(client);
    let ip = client
        .parse::<IpAddr>()
        .or_else(|_| client.parse::<SocketAddr>().map(|s| s.ip()))
        .map(|ip| ip.to_canonical());
    match ip {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Err(_) => client.to_owned(),
    }
}

/// Blok /56 dan /48 milik klien IPv6.
pub(super) fn wider_networks(client: &str) -> Option<[String; 2]> {
    let ip: std::net::Ipv6Addr = client_identity(client).strip_suffix("/64")?.parse().ok()?;
    let s = ip.segments();
    Some([format!("{:x}:{:x}:{:x}:{:x}::/56", s[0], s[1], s[2], s[3] & 0xff00), format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])])
}

/// Batas jumlah key agar banjir email acak tidak menghabiskan memori.
const MAX_KEYS: usize = 100_000;

#[derive(Default)]
pub struct MemoryRateLimiter {
    entries: Mutex<HashMap<String, (Instant, u32)>>,
}

impl MemoryRateLimiter {
    /// Buang sepersepuluh isi sekaligus: pemindaian O(n) hanya terjadi sekali per ribuan key baru,
    /// bukan di setiap request selama map penuh.
    fn make_room(m: &mut HashMap<String, (Instant, u32)>, now: Instant, max: usize) {
        if m.len() < max {
            return;
        }
        m.retain(|_, (ends, _)| *ends > now);
        let keep = max - (max / 10).max(1);
        if m.len() <= keep {
            return;
        }
        // Hitungan terkecil dibuang dulu, supaya akun yang sedang diserang tetap terjaga. Ban dan
        // token MFA terpakai paling akhir, supaya tidak bisa dihapus dengan membanjiri key acak.
        let sticky = |k: &str| k.starts_with(BAN_SCOPE) || k.starts_with(MFA_USED_SCOPE);
        let mut order: Vec<(bool, u32, Instant, String)> =
            m.iter().map(|(k, (ends, n))| (sticky(k), *n, *ends, k.clone())).collect();
        let excess = m.len() - keep;
        order.select_nth_unstable(excess - 1);
        for (.., k) in &order[..excess] {
            m.remove(k);
        }
    }
}

#[async_trait::async_trait]
impl RateLimiter for MemoryRateLimiter {
    async fn hit(&self, key: &str, window: Duration) -> Result<u32, ArgusErr> {
        let now = Instant::now();
        let mut m = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !m.contains_key(key) {
            Self::make_room(&mut m, now, MAX_KEYS);
        }
        let e = m.entry(key.to_owned()).or_insert((now + window, 0));
        if e.0 <= now {
            *e = (now + window, 0);
        }
        e.1 = e.1.saturating_add(1);
        Ok(e.1)
    }

    async fn count(&self, key: &str) -> Result<u32, ArgusErr> {
        let m = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Ok(m.get(key).filter(|(ends, _)| *ends > Instant::now()).map_or(0, |(_, n)| *n))
    }

    async fn clear(&self, key: &str) -> Result<(), ArgusErr> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn window_resets_and_clear_works() {
        let l = MemoryRateLimiter::default();
        let w = Duration::from_millis(40);
        assert_eq!(l.hit("a", w).await.unwrap(), 1);
        assert_eq!(l.hit("a", w).await.unwrap(), 2);
        assert_eq!(l.hit("b", w).await.unwrap(), 1);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(l.hit("a", w).await.unwrap(), 1);
        l.clear("a").await.unwrap();
        assert_eq!(l.hit("a", w).await.unwrap(), 1);
    }

    #[test]
    fn client_identity_cannot_be_dodged_by_formatting() {
        for same in ["203.0.113.7", " 203.0.113.7 ", "203.0.113.7:5000", "::ffff:203.0.113.7"] {
            assert_eq!(client_identity(same), "203.0.113.7");
        }
        let a = client_identity("2001:db8:1:2::1");
        assert_eq!(a, client_identity("[2001:db8:1:2:ffff::9]:443"));
        assert_eq!(a, client_identity("[2001:db8:1:2::1]"));
        assert_ne!(a, client_identity("2001:db8:1:3::1"));
        assert_eq!(client_identity("device-abc"), "device-abc");
    }

    #[test]
    fn flooding_random_keys_does_not_evict_a_key_under_attack() {
        let now = Instant::now();
        let ends = now + DAY;
        let mut m: HashMap<_, _> = (0..9).map(|i| (format!("r{i}"), (ends, 1))).collect();
        m.insert("victim".into(), (ends, 50));
        m.insert("ban:x".into(), (ends, 1));
        MemoryRateLimiter::make_room(&mut m, now, 10);
        assert!(m.contains_key("victim") && m.contains_key("ban:x") && m.len() < 10);
    }
}
