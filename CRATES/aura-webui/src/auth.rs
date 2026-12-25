//! 256-bit CSPRNG token storage (`0600 root:root`), constant-time bearer verification,
//! and strict `Host`/`Origin` DNS-rebinding & CSRF guards for `aura-webui`.

use std::path::Path;
use std::sync::RwLock;

use aura_su::{FsOps, ZeroizingSecret, mask_superkey};

use crate::{WebUiError, WebUiResult};

pub const WEBUI_TOKEN_PATH: &str = "/data/adb/aura/webui.token";
pub const DEFAULT_WEBUI_PORT: u16 = 8484;
pub const WEBUI_TOKEN_BYTES: usize = 32; // 256 bits -> 64 hex chars

/// Thread-safe, zeroizing 256-bit session token store for `aura-webui`.
#[derive(Debug)]
pub struct TokenStore {
    secret: RwLock<ZeroizingSecret>,
}

impl TokenStore {
    /// Generates a fresh 256-bit CSPRNG token in memory (without writing to disk).
    pub fn generate_ephemeral() -> WebUiResult<Self> {
        let secret = generate_token_256()?;
        Ok(Self {
            secret: RwLock::new(secret),
        })
    }

    /// Creates a `TokenStore` from an explicit token string (for deterministic tests).
    pub fn from_token(token: impl Into<String>) -> WebUiResult<Self> {
        let token = token.into();
        validate_token_format(&token)?;
        Ok(Self {
            secret: RwLock::new(ZeroizingSecret::from_string(token)),
        })
    }

    /// Loads an existing valid 256-bit token from `path` (enforcing `0600`), or generates
    /// and persists a fresh one with `0600` permissions if absent/invalid.
    pub fn load_or_create(sys: &dyn FsOps, path: &Path) -> WebUiResult<Self> {
        if let Ok(raw) = sys.read_to_string(path) {
            let trimmed = raw.trim();
            if validate_token_format(trimmed).is_ok() {
                let _ = sys.set_permissions_mode(path, 0o600);
                return Ok(Self {
                    secret: RwLock::new(ZeroizingSecret::from_string(trimmed.to_string())),
                });
            }
        }
        let secret = generate_token_256()?;
        persist_token(sys, path, &secret)?;
        Ok(Self {
            secret: RwLock::new(secret),
        })
    }

    /// Rotates the active session token atomically (invalidating all previous Bearer tokens)
    /// and persists it to `path` with `0600` permissions. Returns the masked preview.
    pub fn rotate(&self, sys: &dyn FsOps, path: &Path) -> WebUiResult<String> {
        let next = generate_token_256()?;
        persist_token(sys, path, &next)?;
        let preview = format_masked_preview(&next);
        let mut guard = self.secret.write().expect("token store write lock");
        *guard = next;
        Ok(preview)
    }

    /// Constant-time verification of an HTTP `Authorization: Bearer <token>` header value.
    pub fn verify_bearer(&self, auth_header: Option<&str>) -> bool {
        let Some(raw) = auth_header else {
            return false;
        };
        let trimmed = raw.trim();
        let Some(provided) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        else {
            return false;
        };
        let provided = provided.trim();
        if provided.len() != WEBUI_TOKEN_BYTES * 2 {
            return false;
        }
        let guard = self.secret.read().expect("token store read lock");
        let Ok(expected) = guard.as_str() else {
            return false;
        };
        ct_eq(provided.as_bytes(), expected.as_bytes())
    }

    /// Returns a safe masked preview (e.g. `"a9****f2 (0600 FBE)"`) — never plaintext.
    pub fn masked_preview(&self) -> String {
        let guard = self.secret.read().expect("token store read lock");
        format_masked_preview(&guard)
    }
}

fn format_masked_preview(secret: &ZeroizingSecret) -> String {
    format!("{} (0600 FBE)", secret.masked())
}

/// Masks a raw token string safely without exposing its body.
pub fn mask_webui_token(raw: &str) -> String {
    format!("{} (0600 FBE)", mask_superkey(raw.trim()))
}

fn validate_token_format(token: &str) -> WebUiResult<()> {
    if token.len() != WEBUI_TOKEN_BYTES * 2 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WebUiError::Auth(
            "WebUI token must be exactly 64 hex characters (256-bit)".into(),
        ));
    }
    Ok(())
}

fn persist_token(sys: &dyn FsOps, path: &Path, secret: &ZeroizingSecret) -> WebUiResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sys.create_dir_all(parent)
            .map_err(|e| WebUiError::Auth(format!("create token dir: {e}")))?;
        let _ = sys.set_permissions_mode(parent, 0o750);
    }
    let raw = secret
        .as_str()
        .map_err(|e| WebUiError::Auth(format!("token utf8: {e}")))?;
    sys.write_string(path, raw)
        .map_err(|e| WebUiError::Auth(format!("write token {}: {e}", path.display())))?;
    sys.set_permissions_mode(path, 0o600)
        .map_err(|e| WebUiError::Auth(format!("chmod 0600 {}: {e}", path.display())))?;
    Ok(())
}

/// Generates a 256-bit (64 lowercase hex char) session token using the OS CSPRNG.
pub fn generate_token_256() -> WebUiResult<ZeroizingSecret> {
    let mut raw = [0u8; WEBUI_TOKEN_BYTES];
    fill_os_random(&mut raw)?;
    let encoded = hex::encode(raw);
    Ok(ZeroizingSecret::from_string(encoded))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Strictly validates the HTTP `Host` header against DNS-rebinding attacks.
///
/// Only loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) matching `bound_port` are accepted.
pub fn validate_host_header(host: Option<&str>, bound_port: u16) -> Result<(), &'static str> {
    let Some(raw) = host else {
        return Err("missing Host header");
    };
    let h = raw.trim().to_ascii_lowercase();
    if h.is_empty() || h.contains('/') || h.contains('@') || h.contains(' ') {
        return Err("malformed Host header");
    }

    let allowed_with_port = [
        format!("127.0.0.1:{bound_port}"),
        format!("localhost:{bound_port}"),
        format!("[::1]:{bound_port}"),
    ];
    if allowed_with_port.contains(&h) {
        return Ok(());
    }
    if bound_port == 80 && matches!(h.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return Ok(());
    }
    Err("rejected non-loopback or mismatched Host header")
}

/// Strictly validates the HTTP `Origin` (and optional `Sec-Fetch-Site`) headers against CSRF.
///
/// When `Origin` is present, it MUST be `http://127.0.0.1:<port>`, `http://localhost:<port>`,
/// or `http://[::1]:<port>` matching the bound port.
pub fn validate_origin_and_fetch_site(
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    bound_port: u16,
) -> Result<(), &'static str> {
    if let Some(site) = sec_fetch_site {
        let s = site.trim().to_ascii_lowercase();
        if !matches!(s.as_str(), "same-origin" | "none" | "") {
            return Err("rejected cross-site Sec-Fetch-Site header");
        }
    }
    let Some(raw) = origin else {
        return Ok(());
    };
    let o = raw.trim().to_ascii_lowercase();
    let allowed = [
        format!("http://127.0.0.1:{bound_port}"),
        format!("http://localhost:{bound_port}"),
        format!("http://[::1]:{bound_port}"),
    ];
    if allowed.contains(&o) {
        return Ok(());
    }
    if bound_port == 80
        && matches!(
            o.as_str(),
            "http://127.0.0.1" | "http://localhost" | "http://[::1]"
        )
    {
        return Ok(());
    }
    Err("rejected untrusted Origin header")
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> WebUiResult<()> {
    use std::fs::File;
    use std::io::Read;

    let mut f = File::open("/dev/urandom")?;
    f.read_exact(buf)?;
    Ok(())
}

#[cfg(windows)]
fn fill_os_random(buf: &mut [u8]) -> WebUiResult<()> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    let len = u32::try_from(buf.len())
        .map_err(|_| WebUiError::Auth("random buffer length overflow".into()))?;
    // SAFETY: `buf` is a valid mutable slice of `len` bytes and CNG permits null handle with system-preferred flag.
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(WebUiError::Auth(format!(
            "BCryptGenRandom failed with NTSTATUS 0x{status:08x}"
        )));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn fill_os_random(_buf: &mut [u8]) -> WebUiResult<()> {
    Err(WebUiError::Auth(
        "OS CSPRNG not available on this target".into(),
    ))
}

#[cfg(test)]
mod tests {
    use aura_su::MockSys;

    use super::*;

    #[test]
    fn token_store_creates_0600_verifies_and_rotates() {
        let sys = MockSys::new();
        let path = Path::new(WEBUI_TOKEN_PATH);

        let store = TokenStore::load_or_create(&sys, path).unwrap();
        assert_eq!(sys.get_permissions_mode(path).unwrap(), 0o600);
        let tok1 = sys.read_to_string(path).unwrap();
        assert_eq!(tok1.len(), 64);

        assert!(store.verify_bearer(Some(&format!("Bearer {tok1}"))));
        assert!(!store.verify_bearer(Some("Bearer wrong")));
        assert!(!store.verify_bearer(None));

        let preview = store.rotate(&sys, path).unwrap();
        assert!(preview.contains("****"));
        assert!(preview.contains("0600 FBE"));
        let tok2 = sys.read_to_string(path).unwrap();
        assert_ne!(tok1, tok2);
        assert!(!store.verify_bearer(Some(&format!("Bearer {tok1}"))));
        assert!(store.verify_bearer(Some(&format!("Bearer {tok2}"))));
    }

    #[test]
    fn host_and_origin_guards_block_dns_rebinding_and_csrf() {
        assert!(validate_host_header(Some("127.0.0.1:8484"), 8484).is_ok());
        assert!(validate_host_header(Some("localhost:8484"), 8484).is_ok());
        assert!(validate_host_header(Some("[::1]:8484"), 8484).is_ok());

        assert!(validate_host_header(None, 8484).is_err());
        assert!(validate_host_header(Some("evil.example:8484"), 8484).is_err());
        assert!(validate_host_header(Some("127.0.0.1.evil.com:8484"), 8484).is_err());
        assert!(validate_host_header(Some("127.0.0.1:9999"), 8484).is_err());
        assert!(validate_host_header(Some("0.0.0.0:8484"), 8484).is_err());

        assert!(validate_origin_and_fetch_site(None, None, 8484).is_ok());
        assert!(
            validate_origin_and_fetch_site(
                Some("http://127.0.0.1:8484"),
                Some("same-origin"),
                8484
            )
            .is_ok()
        );
        assert!(
            validate_origin_and_fetch_site(
                Some("http://localhost:8484"),
                Some("same-origin"),
                8484
            )
            .is_ok()
        );
        assert!(validate_origin_and_fetch_site(Some("https://evil.com"), None, 8484).is_err());
        assert!(validate_origin_and_fetch_site(Some("null"), None, 8484).is_err());
        assert!(
            validate_origin_and_fetch_site(Some("http://127.0.0.1:8484"), Some("cross-site"), 8484)
                .is_err()
        );
    }
}
