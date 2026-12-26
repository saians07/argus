use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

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

const MINUTE: Duration = Duration::from_secs(60);
pub(super) const YEAR: Duration = Duration::from_secs(365 * 86400);
const DAY: Duration = Duration::from_secs(86400);

/// Batas percobaan bawaan. Semua nilai bisa diubah.
#[derive(Clone)]
pub struct RateLimits {
    pub limiter: Arc<dyn RateLimiter>,
    /// Percobaan password per akun sejak login sukses terakhir. Default 10 per 15 menit.
    pub login: Limit,
    /// Percobaan login per akun yang masih dianggap wajar. Default 10 per hari. Kelebihannya
    /// dihitung ke `login_total`. Penyerang yang tetap di bawah angka ini mendapat paling banyak
    /// 3.650 tebakan setahun per akun.
    pub login_daily: Limit,
    /// Batas keras per akun, dihapus oleh login sukses atau reset password. Default 100 per tahun.
    /// Untuk login hanya menghitung kelebihan dari `login_daily`; untuk konfirmasi ulang dan kode
    /// TOTP semua percobaan dihitung (batas 100 kegagalan di NIST SP 800-63B-4).
    pub login_total: Limit,
    /// Jeda antar email ke satu alamat. Default 1 per menit.
    pub email: Limit,
    /// Batas harian email ke satu alamat. Default 5 per hari.
    pub email_daily: Limit,
    /// Untuk `ArgusAuth::throttle_client` (per IP). Default 100 per 15 menit.
    pub client: Limit,
    /// `None` = klien hanya dibatasi, tidak pernah di-ban.
    pub client_ban: Option<ClientBan>,
}

impl RateLimits {
    pub fn new(limiter: Arc<dyn RateLimiter>) -> Self {
        Self {
            limiter,
            login: Limit::new(10, MINUTE.saturating_mul(15)),
            login_daily: Limit::new(10, DAY),
            login_total: Limit::new(100, YEAR),
            email: Limit::new(1, MINUTE),
            email_daily: Limit::new(5, DAY),
            client: Limit::new(100, MINUTE.saturating_mul(15)),
            client_ban: Some(ClientBan::default()),
        }
    }

    /// Hitungan di memori proses: hilang saat restart dan tidak dibagi antar instance.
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

/// Batas jumlah key agar banjir email acak tidak menghabiskan memori.
const MAX_KEYS: usize = 100_000;

#[derive(Default)]
pub struct MemoryRateLimiter {
    entries: Mutex<HashMap<String, (Instant, u32)>>,
}

impl MemoryRateLimiter {
    fn make_room(m: &mut HashMap<String, (Instant, u32)>, now: Instant, max: usize) {
        if m.len() < max {
            return;
        }
        m.retain(|_, (ends, _)| *ends > now);
        // Masih penuh: buang hitungan terkecil dulu, supaya akun yang sedang diserang tetap terjaga.
        // Ban dan token MFA terpakai dibuang paling akhir, supaya tidak bisa dihapus dengan
        // membanjiri key acak.
        let sticky = |k: &str| k.starts_with(BAN_SCOPE) || k.starts_with(MFA_USED_SCOPE);
        let weight = |k: &str, n: u32| if sticky(k) { u32::MAX } else { n };
        while m.len() >= max {
            let min = m.iter().map(|(k, (_, n))| weight(k, *n)).min().unwrap_or(0);
            m.retain(|k, (_, n)| weight(k, *n) > min);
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
