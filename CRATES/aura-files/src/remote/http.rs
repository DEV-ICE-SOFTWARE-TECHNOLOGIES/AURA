//! OS-free `CloudHttpTransport` trait and optional Pure-Rust `rustls` implementation.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

#[derive(Debug, Clone)]
pub struct CloudHttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl CloudHttpRequest {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        }
    }

    pub fn post(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: BTreeMap::new(),
            body,
        }
    }

    pub fn put(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: HttpMethod::Put,
            url: url.into(),
            headers: BTreeMap::new(),
            body,
        }
    }

    pub fn header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    pub fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct CloudHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl CloudHttpResponse {
    pub fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Abstract HTTP transport so Google Drive & OAuth2 run identically against
/// Pure-Rust `rustls` in production and `MockGDriveTransport` in CI/WASM tests.
pub trait CloudHttpTransport: Send + Sync {
    fn execute(&self, req: &CloudHttpRequest) -> Result<CloudHttpResponse, String>;
}

/// Production Pure-Rust `rustls` + `rustls-rustcrypto` HTTP client (zero C legacy).
/// Preserves HTTP `308 Resume Incomplete` responses via `http_status_as_error(false)`.
#[cfg(feature = "remote-cloud")]
#[derive(Debug, Clone)]
pub struct RustlsCloudHttpTransport {
    pub timeout_secs: u64,
}

#[cfg(feature = "remote-cloud")]
impl Default for RustlsCloudHttpTransport {
    fn default() -> Self {
        Self { timeout_secs: 120 }
    }
}

#[cfg(feature = "remote-cloud")]
impl RustlsCloudHttpTransport {
    const ANDROID_CA_DIRS: &[&str] = &[
        "/system/etc/security/cacerts",
        "/apex/com.android.conscrypt/cacerts",
    ];

    fn load_android_certs() -> Vec<ureq::tls::Certificate<'static>> {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        let mut out = Vec::new();
        for dir_str in Self::ANDROID_CA_DIRS {
            let Ok(entries) = std::fs::read_dir(dir_str) else {
                continue;
            };
            for ent in entries.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let Ok(pem) = std::fs::read_to_string(&p) else {
                    continue;
                };
                let mut rest = pem.as_str();
                while let Some(s) = rest.find("-----BEGIN CERTIFICATE-----") {
                    let after = &rest[s + 27..];
                    let Some(e) = after.find("-----END CERTIFICATE-----") else {
                        break;
                    };
                    let clean: String = after[..e]
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    if let Ok(der) = B64.decode(clean)
                        && !der.is_empty()
                    {
                        out.push(ureq::tls::Certificate::from_der(&der).to_owned());
                    }
                    rest = &after[e + 25..];
                }
            }
        }
        out
    }

    fn build_agent(&self, use_android_store: bool) -> ureq::Agent {
        use std::sync::Arc;
        use std::time::Duration;

        let _ = rustls::crypto::CryptoProvider::install_default(rustls_rustcrypto::provider());
        let provider = Arc::new(rustls_rustcrypto::provider());
        let android_certs = if use_android_store {
            Self::load_android_certs()
        } else {
            Vec::new()
        };
        let roots = if !android_certs.is_empty() {
            ureq::tls::RootCerts::new_with_certs(&android_certs)
        } else {
            ureq::tls::RootCerts::WebPki
        };
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(provider)
            .root_certs(roots)
            .build();
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(self.timeout_secs.max(5))))
            .http_status_as_error(false)
            .max_redirects(8)
            .tls_config(tls)
            .build()
            .into()
    }
}

#[cfg(feature = "remote-cloud")]
impl CloudHttpTransport for RustlsCloudHttpTransport {
    fn execute(&self, req: &CloudHttpRequest) -> Result<CloudHttpResponse, String> {
        use std::io::Read;
        if !req.url.starts_with("https://") {
            return Err(format!("refusing non-HTTPS cloud URL: {}", req.url));
        }
        let has_android = Self::ANDROID_CA_DIRS
            .iter()
            .any(|d| std::path::Path::new(d).is_dir());
        let attempts: &[bool] = if has_android {
            &[true, false]
        } else {
            &[false]
        };
        let mut last_err = String::new();

        for &use_android in attempts {
            let agent = self.build_agent(use_android);
            let call_res = match req.method {
                HttpMethod::Get => {
                    let mut b = agent.get(&req.url);
                    for (k, v) in &req.headers {
                        b = b.header(k.as_str(), v.as_str());
                    }
                    b.call()
                }
                HttpMethod::Delete => {
                    let mut b = agent.delete(&req.url);
                    for (k, v) in &req.headers {
                        b = b.header(k.as_str(), v.as_str());
                    }
                    b.call()
                }
                HttpMethod::Post => {
                    let mut b = agent.post(&req.url);
                    for (k, v) in &req.headers {
                        b = b.header(k.as_str(), v.as_str());
                    }
                    b.send(&req.body[..])
                }
                HttpMethod::Put => {
                    let mut b = agent.put(&req.url);
                    for (k, v) in &req.headers {
                        b = b.header(k.as_str(), v.as_str());
                    }
                    b.send(&req.body[..])
                }
                HttpMethod::Patch => {
                    let mut b = agent.patch(&req.url);
                    for (k, v) in &req.headers {
                        b = b.header(k.as_str(), v.as_str());
                    }
                    b.send(&req.body[..])
                }
            };

            let mut resp = match call_res {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("cloud HTTP error for {}: {e}", req.url);
                    continue;
                }
            };

            let status = resp.status().as_u16();
            let mut headers = BTreeMap::new();
            for (k, v) in resp.headers().iter() {
                if let Ok(vs) = v.to_str() {
                    headers.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
                }
            }
            let mut body = Vec::new();
            resp.body_mut()
                .as_reader()
                .take(256 * 1024 * 1024)
                .read_to_end(&mut body)
                .map_err(|e| format!("read cloud HTTP body: {e}"))?;
            return Ok(CloudHttpResponse {
                status,
                headers,
                body,
            });
        }
        Err(last_err)
    }
}
