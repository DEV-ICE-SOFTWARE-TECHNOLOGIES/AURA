//! 100% Pure-Rust HTTPS client backed by `rustls` + `rustls-rustcrypto`.
//!
//! Uses the Android system CA-store (`/system/etc/security/cacerts` and
//! `/apex/com.android.conscrypt/cacerts`) with automatic `webpki-roots` fallback
//! so TLS works identically on booted Android, Custom Recovery, Linux, and Windows
//! with zero C dependencies (`no openssl-sys`, `no curl-sys`, `no aws-lc-sys`, `no ring`).

use std::io::Read;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use ureq::ResponseExt;

pub const ANDROID_CA_DIRS: &[&str] = &[
    "/system/etc/security/cacerts",
    "/apex/com.android.conscrypt/cacerts",
];

static CRYPTO_INSTALLED: OnceLock<()> = OnceLock::new();

/// Installs the pure-Rust `rustls-rustcrypto` provider as the process-wide default once.
pub fn ensure_rustls_provider_installed() {
    CRYPTO_INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::CryptoProvider::install_default(rustls_rustcrypto::provider());
    });
}

/// Pure-Rust PEM certificate parser extracting all `CERTIFICATE` blocks as DER bytes.
pub fn extract_pem_certs_der(pem: &str) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            break;
        };
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Ok(der) = BASE64_STD.decode(b64)
            && !der.is_empty()
        {
            out.push(der);
        }
        rest = &after_begin[end + END.len()..];
    }
    out
}

/// Load DER certificates from Android system CA directories if present.
pub fn load_android_ca_certs_der() -> Vec<Vec<u8>> {
    let mut certs = Vec::new();
    for dir_str in ANDROID_CA_DIRS {
        let dir = Path::new(dir_str);
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&path) {
                certs.extend(extract_pem_certs_der(&content));
            }
        }
    }
    certs
}

/// Build a `rustls::RootCertStore` combining Android CA certs + `webpki-roots` fallback.
pub fn build_combined_root_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in load_android_ca_certs_der() {
        let _ = store.add(CertificateDer::from(der));
    }
    store
}

/// Build a `ureq::Agent` configured strictly with Pure-Rust `rustls-rustcrypto`.
/// When `use_android_store` is true and Android CA certs exist, trusts the system CA store;
/// otherwise trusts `webpki-roots`.
pub fn build_ureq_agent(
    timeout_secs: u64,
    http_status_as_error: bool,
    use_android_store: bool,
) -> ureq::Agent {
    ensure_rustls_provider_installed();

    let provider = Arc::new(rustls_rustcrypto::provider());
    let android_certs: Vec<ureq::tls::Certificate<'static>> = if use_android_store {
        load_android_ca_certs_der()
            .into_iter()
            .map(|der| ureq::tls::Certificate::from_der(&der).to_owned())
            .collect()
    } else {
        Vec::new()
    };

    let roots = if !android_certs.is_empty() {
        ureq::tls::RootCerts::new_with_certs(&android_certs)
    } else {
        ureq::tls::RootCerts::WebPki
    };

    let tls_config = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider)
        .root_certs(roots)
        .build();

    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs.max(1))))
        .http_status_as_error(http_status_as_error)
        .max_redirects(8)
        .tls_config(tls_config)
        .build()
        .into()
}

/// Perform a strict HTTPS-only GET request using Pure-Rust `rustls`
/// (trying Android CA-store first if present, falling back to `webpki-roots`).
pub fn https_get_bytes(
    url: &str,
    extra_headers: &[(&str, &str)],
    timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err(format!("refusing non-HTTPS URL: {url}"));
    }

    let has_android_cas = ANDROID_CA_DIRS.iter().any(|d| Path::new(d).is_dir());
    let attempts: &[bool] = if has_android_cas {
        &[true, false]
    } else {
        &[false]
    };

    let ua = format!(
        "AURA-Updater/{} (Pure-Rust; rustls)",
        env!("CARGO_PKG_VERSION")
    );
    let mut last_err = String::new();

    for &use_android in attempts {
        let agent = build_ureq_agent(timeout_secs, false, use_android);
        let mut req = agent.get(url).header("User-Agent", &ua);
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        if let Ok(tok) = std::env::var("AURA_GITHUB_TOKEN") {
            let trimmed = tok.trim();
            if !trimmed.is_empty() && url.contains("api.github.com") {
                req = req.header("Authorization", &format!("Bearer {trimmed}"));
            }
        }

        let mut resp = match req.call() {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("HTTPS GET {url} failed: {e}");
                continue;
            }
        };
        let status = resp.status().as_u16();
        let final_uri = resp.get_uri().to_string();
        if !final_uri.starts_with("https://") {
            return Err(format!("refusing insecure redirect target: {final_uri}"));
        }

        let mut body = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(256 * 1024 * 1024)
            .read_to_end(&mut body)
            .map_err(|e| format!("read HTTPS response from {url}: {e}"))?;

        if !(200..300).contains(&status) {
            let snippet = String::from_utf8_lossy(&body[..body.len().min(256)]);
            return Err(format!("HTTP {status} from {url}: {}", snippet.trim()));
        }
        return Ok(body);
    }

    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_parser_extracts_valid_der_blocks() {
        let sample = "\
-----BEGIN CERTIFICATE-----
AQIDBA==
-----END CERTIFICATE-----
noise
-----BEGIN CERTIFICATE-----
BQYHCA==
-----END CERTIFICATE-----
";
        let certs = extract_pem_certs_der(sample);
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0], vec![1, 2, 3, 4]);
        assert_eq!(certs[1], vec![5, 6, 7, 8]);
    }

    #[test]
    fn rejects_non_https_urls_before_network() {
        let err = https_get_bytes("http://example.com/file.zip", &[], 5).unwrap_err();
        assert!(err.contains("non-HTTPS"));
    }

    #[test]
    fn combined_root_store_contains_webpki_roots() {
        let store = build_combined_root_store();
        assert!(!store.is_empty());
    }
}
