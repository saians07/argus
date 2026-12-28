use std::time::Duration;

use openidconnect::{reqwest, url::Url};
use sha1::{Digest, Sha1};

use super::oidc::require_https_or_loopback;
use crate::errors::error::ArgusErr;

/// Jawaban aslinya di bawah 100 KB, termasuk padding.
const MAX_BODY: usize = 1024 * 1024;

/// Pengecekan password terhadap data kebocoran. Dipanggil tiap kali password baru ditetapkan.
#[async_trait::async_trait]
pub trait BreachedPasswordChecker: Send + Sync {
    /// `true` bila password pernah bocor. `Err` menggagalkan operasi (fail-closed).
    async fn is_breached(&self, password: &str) -> Result<bool, ArgusErr>;
}

/// Have I Been Pwned, model k-anonymity: hanya 5 karakter pertama hash SHA-1 yang dikirim, jadi
/// password maupun hash lengkapnya tidak pernah keluar dari server. SHA-1 di sini format API-nya,
/// bukan cara penyimpanan.
pub struct HibpChecker {
    http: reqwest::Client,
    base_url: String,
    fail_open: bool,
}

impl HibpChecker {
    pub fn new() -> Result<Self, ArgusErr> {
        Self::with_base_url("https://api.pwnedpasswords.com")
    }

    /// Untuk mirror internal yang kompatibel dengan `/range/{prefix}`. Wajib HTTPS, kecuali
    /// loopback: di jaringan, jawaban palsu bisa menyatakan password bocor sebagai aman.
    pub fn with_base_url(base_url: &str) -> Result<Self, ArgusErr> {
        let url = Url::parse(base_url).map_err(|_| ArgusErr::operation_ori("Invalid HIBP base URL"))?;
        require_https_or_loopback(&url, "HIBP base URL")?;
        let http = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .user_agent("argus-auth")
            .build()
            .map_err(|_| ArgusErr::operation_ori("Failed to build HIBP HTTP client"))?;
        Ok(Self { http, base_url: base_url.trim_end_matches('/').to_owned(), fail_open: false })
    }

    /// Default `false`: layanan mati = password baru ditolak sementara (503). Dengan `true`,
    /// password diterima tanpa dicek dan dicatat sebagai peringatan.
    pub fn with_fail_open(mut self, fail_open: bool) -> Self {
        self.fail_open = fail_open;
        self
    }

    /// `None` bila layanannya gagal atau jawabannya bukan daftar hash. Redirect, halaman login
    /// proxy, dan jawaban kosong tidak boleh terbaca sebagai "tidak bocor".
    async fn count(&self, prefix: &str, suffix: &str) -> Option<u64> {
        let mut response = self
            .http
            .get(format!("{}/range/{prefix}", self.base_url))
            .header("Add-Padding", "true") // samarkan jumlah hasil dari pengamat jaringan
            .send()
            .await
            .ok()?;
        if response.status() != reqwest::StatusCode::OK {
            return None;
        }
        let mut raw = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if raw.len() + chunk.len() > MAX_BODY {
                return None;
            }
            raw.extend_from_slice(&chunk);
        }
        let body = String::from_utf8(raw).ok()?;
        let (mut rows, mut found) = (0, 0);
        for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (hash, count) = line.split_once(':')?;
            if hash.len() != suffix.len() || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let count: u64 = count.trim().parse().ok()?;
            rows += 1;
            if hash.eq_ignore_ascii_case(suffix) {
                found = found.max(count); // baris padding `:0` tidak boleh menimpa yang asli
            }
        }
        (rows > 0).then_some(found)
    }
}

#[async_trait::async_trait]
impl BreachedPasswordChecker for HibpChecker {
    async fn is_breached(&self, password: &str) -> Result<bool, ArgusErr> {
        let hash: String = Sha1::digest(password.as_bytes()).iter().map(|b| format!("{b:02X}")).collect();
        let (prefix, suffix) = hash.split_at(5);
        match self.count(prefix, suffix).await {
            // Baris padding berjumlah 0 dan bukan kebocoran sungguhan.
            Some(count) => Ok(count > 0),
            None if self.fail_open => {
                tracing::warn!(target: "argus::security", event = "breach_check_skipped", "breached-password service unavailable");
                Ok(false)
            }
            None => {
                tracing::error!(target: "argus::security", event = "breach_check_failed", "breached-password service unavailable");
                Err(ArgusErr::UNAVAILABLE)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    /// Server palsu: membalas `body` dan mengembalikan request line yang diterima.
    async fn serve(status: &'static str, body: String) -> (String, tokio::task::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let r = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            s.write_all(r.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        (url, h)
    }

    // SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
    const SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    #[tokio::test]
    async fn only_the_hash_prefix_leaves_the_server() {
        let (url, req) = serve("200 OK", format!("{}:3\r\n{SUFFIX}:42\r\n", "A".repeat(35))).await;
        assert!(HibpChecker::with_base_url(&url).unwrap().is_breached("password").await.unwrap());
        let req = req.await.unwrap();
        assert!(req.starts_with("GET /range/5BAA6 "), "{req}");
        assert!(!req.contains("password") && !req.contains(SUFFIX));
    }

    #[tokio::test]
    async fn hostile_mirror_cannot_hide_a_breach_or_exhaust_memory() {
        let (url, _) = serve("200 OK", format!("{SUFFIX}:42\r\n{SUFFIX}:0\r\n")).await;
        assert!(HibpChecker::with_base_url(&url).unwrap().is_breached("password").await.unwrap());
        // terlalu besar = layanan dianggap gagal, bukan "bocor"
        let (url, _) = serve("200 OK", format!("{SUFFIX}:42\r\n{}", " ".repeat(MAX_BODY))).await;
        assert!(HibpChecker::with_base_url(&url).unwrap().count("5BAA6", SUFFIX).await.is_none());
    }

    #[tokio::test]
    async fn padding_rows_and_misses_are_not_breaches() {
        for body in [format!("{SUFFIX}:0\r\n"), format!("{}:9\r\n", "A".repeat(35))] {
            let (url, _) = serve("200 OK", body).await;
            assert!(!HibpChecker::with_base_url(&url).unwrap().is_breached("password").await.unwrap());
        }
    }

    #[tokio::test]
    async fn outage_is_fail_closed_unless_configured() {
        let (url, _) = serve("500 Oops", String::new()).await;
        let err = HibpChecker::with_base_url(&url).unwrap().is_breached("password").await.unwrap_err();
        assert_eq!(err.error_code(), 503);
        let (url, _) = serve("500 Oops", String::new()).await;
        let open = HibpChecker::with_base_url(&url).unwrap().with_fail_open(true);
        assert!(!open.is_breached("password").await.unwrap());
    }

    #[tokio::test]
    async fn anything_but_a_valid_range_is_an_error() {
        let captive = "<!DOCTYPE html>\n<a href=\"http://login\">Login</a>\n".to_string();
        let ok = format!("{}:3\r\n", "A".repeat(35));
        for (status, body) in [
            ("302 Found", String::new()),
            ("204 No Content", String::new()),
            ("203 Non-Authoritative Information", ok.clone()),
            ("200 OK", String::new()),
            ("200 OK", captive),
            ("200 OK", format!("{ok}potong")),
            ("200 OK", format!("{ok}{SUFFIX}:banyak\r\n")),
        ] {
            let ctx = format!("{status} {body:?}");
            let (url, _) = serve(status, body).await;
            let r = HibpChecker::with_base_url(&url).unwrap().is_breached("password").await;
            assert_eq!(r.err().map(|e| e.error_code()), Some(503), "{ctx}");
        }
    }

    #[test]
    fn mirror_must_use_https_unless_loopback() {
        assert!(HibpChecker::with_base_url("http://hibp.corp.id").is_err());
        assert!(HibpChecker::with_base_url("bukan url").is_err());
        for ok in ["https://hibp.corp.id/", "http://127.0.0.1:8080", "http://localhost:8080"] {
            assert!(HibpChecker::with_base_url(ok).is_ok(), "{ok}");
        }
    }
}
