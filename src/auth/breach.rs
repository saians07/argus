use std::time::Duration;

use openidconnect::reqwest;
use sha1::{Digest, Sha1};

use crate::errors::error::ArgusErr;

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

    /// Untuk mirror internal yang kompatibel dengan `/range/{prefix}`.
    pub fn with_base_url(base_url: &str) -> Result<Self, ArgusErr> {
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

    async fn range(&self, prefix: &str) -> Result<String, reqwest::Error> {
        self.http
            .get(format!("{}/range/{prefix}", self.base_url))
            .header("Add-Padding", "true") // samarkan jumlah hasil dari pengamat jaringan
            .send()
            .await?
            .error_for_status()?
            .text()
            .await
    }
}

#[async_trait::async_trait]
impl BreachedPasswordChecker for HibpChecker {
    async fn is_breached(&self, password: &str) -> Result<bool, ArgusErr> {
        let hash: String = Sha1::digest(password.as_bytes()).iter().map(|b| format!("{b:02X}")).collect();
        let (prefix, suffix) = hash.split_at(5);
        match self.range(prefix).await {
            // Baris padding berjumlah 0 dan bukan kebocoran sungguhan.
            Ok(body) => Ok(body.lines().filter_map(|l| l.trim().split_once(':')).any(|(s, n)| {
                s.eq_ignore_ascii_case(suffix) && n.trim() != "0"
            })),
            Err(_) if self.fail_open => {
                tracing::warn!(target: "argus::security", event = "breach_check_skipped", "breached-password service unavailable");
                Ok(false)
            }
            Err(_) => {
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
        let (url, req) = serve("200 OK", format!("0000:3\r\n{SUFFIX}:42\r\n")).await;
        assert!(HibpChecker::with_base_url(&url).unwrap().is_breached("password").await.unwrap());
        let req = req.await.unwrap();
        assert!(req.starts_with("GET /range/5BAA6 "), "{req}");
        assert!(!req.contains("password") && !req.contains(SUFFIX));
    }

    #[tokio::test]
    async fn padding_rows_and_misses_are_not_breaches() {
        for body in [format!("{SUFFIX}:0\r\n"), "ABC:9\r\n".into()] {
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
}
