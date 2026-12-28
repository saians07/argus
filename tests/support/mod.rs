//! Key RSA untuk test: dibuat sekali lalu di-cache di `<target>/argus-test-keys/`
//! (di luar git), dipakai bersama oleh test unit dan integration serta antar-run.
//! `cargo clean` menghapus cache dan key dibuat ulang pada run berikutnya.
#![allow(dead_code)]

use std::{fs, path::PathBuf};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding},
    traits::PublicKeyParts,
};

pub struct Pair {
    pub private_pem: String,
    pub public_pem: String,
    /// Modulus untuk JWK (base64url), dipakai IdP palsu.
    pub jwk_n: String,
}

/// Muat (atau buat bila belum ada) key untuk tiap `(nama, bit)`, secara paralel.
pub fn load(specs: &[(&str, usize)]) -> Vec<Pair> {
    std::thread::scope(|s| {
        let handles: Vec<_> = specs
            .iter()
            .map(|&(name, bits)| s.spawn(move || load_or_generate(name, bits)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

fn cache_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"))
        .join("argus-test-keys")
}

fn to_pair(private: &RsaPrivateKey) -> Pair {
    let public = RsaPublicKey::from(private);
    Pair {
        private_pem: private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
        public_pem: public.to_public_key_pem(LineEnding::LF).unwrap(),
        jwk_n: URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
    }
}

fn load_or_generate(name: &str, bits: usize) -> Pair {
    let dir = cache_dir();
    let path = dir.join(format!("{name}-{bits}.pem"));

    if let Ok(pem) = fs::read_to_string(&path)
        && let Ok(key) = RsaPrivateKey::from_pkcs8_pem(&pem)
        && key.size() * 8 == bits
    {
        return to_pair(&key);
    }

    let key = RsaPrivateKey::new(&mut argon2::password_hash::rand_core::OsRng, bits).unwrap();
    // Tulis ke file sementara lalu rename agar proses lain tidak pernah membaca file setengah jadi.
    let _ = fs::create_dir_all(&dir);
    let tmp = dir.join(format!("{name}-{bits}.{}.tmp", std::process::id()));
    if fs::write(&tmp, key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes()).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        let _ = fs::rename(&tmp, &path);
    }
    to_pair(&key)
}
