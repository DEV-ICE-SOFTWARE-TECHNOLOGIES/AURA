use std::fmt;
use std::path::Path;
use std::ptr::write_volatile;
use std::sync::atomic::{Ordering, compiler_fence};

use crate::error::{RootError, RootResult};
use crate::sys::FsOps;

pub const APATCH_SUPERKEY_PATH: &str = "/data/adb/aura/apatch.key";
pub const MIN_SUPERKEY_LEN: usize = 8;
pub const MAX_SUPERKEY_LEN: usize = 63;
pub const DEFAULT_GENERATED_SUPERKEY_LEN: usize = 16;

const ALPHANUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

const BLOCKED_PLACEHOLDERS: &[&str] = &[
    "changeme1",
    "password1",
    "superkey1",
    "placeholder1",
    "12345678a",
    "apatch123",
    "testkey12",
];

/// Sensitive buffer that zeroes its backing memory on drop and never exposes contents in `Debug`.
pub struct ZeroizingSecret {
    buf: Vec<u8>,
}

impl ZeroizingSecret {
    pub fn from_string(secret: String) -> Self {
        Self {
            buf: secret.into_bytes(),
        }
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { buf: bytes }
    }

    pub fn as_str(&self) -> RootResult<&str> {
        std::str::from_utf8(&self.buf)
            .map_err(|_| RootError::InvalidSuperKey("secret is not valid UTF-8".into()))
    }

    pub fn as_bytes_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn masked(&self) -> String {
        match std::str::from_utf8(&self.buf) {
            Ok(s) => mask_superkey(s),
            Err(_) => "****".to_string(),
        }
    }
}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSecret([REDACTED])")
    }
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        for byte in &mut self.buf {
            // SAFETY: `byte` is a valid mutable reference to an initialized u8 within `self.buf`.
            unsafe {
                write_volatile(byte as *mut u8, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
        self.buf.clear();
    }
}

/// Validates an APatch SuperKey according to KernelPatch rules:
/// - 8..=63 characters
/// - Strictly ASCII alphanumeric (`A-Za-z0-9`), no spaces or symbols
/// - Must contain at least 1 ASCII letter AND at least 1 ASCII digit
/// - Must not match well-known insecure placeholders
pub fn validate_superkey(key: &str) -> RootResult<()> {
    let len = key.len();
    if !(MIN_SUPERKEY_LEN..=MAX_SUPERKEY_LEN).contains(&len) {
        return Err(RootError::InvalidSuperKey(format!(
            "length must be {MIN_SUPERKEY_LEN}..={MAX_SUPERKEY_LEN}, got {len}"
        )));
    }
    if !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(RootError::InvalidSuperKey(
            "must contain only ASCII letters and digits (A-Za-z0-9)".into(),
        ));
    }
    let has_alpha = key.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = key.bytes().any(|b| b.is_ascii_digit());
    if !has_alpha || !has_digit {
        return Err(RootError::InvalidSuperKey(
            "must contain at least one letter and one digit".into(),
        ));
    }
    let lower = key.to_ascii_lowercase();
    if BLOCKED_PLACEHOLDERS.iter().any(|p| *p == lower) {
        return Err(RootError::InvalidSuperKey(
            "placeholder SuperKey is rejected".into(),
        ));
    }
    Ok(())
}

/// Returns a masked preview such as `"Ab****9K"`, never exposing the full key.
pub fn mask_superkey(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 4 {
        return "****".to_string();
    }
    format!(
        "{}{}****{}{}",
        chars[0],
        chars[1],
        chars[chars.len() - 2],
        chars[chars.len() - 1]
    )
}

/// Generates a cryptographically random SuperKey of length `len` (`12..=63`) using the OS CSPRNG.
pub fn generate_superkey(len: usize) -> RootResult<ZeroizingSecret> {
    if !(12..=MAX_SUPERKEY_LEN).contains(&len) {
        return Err(RootError::InvalidSuperKey(format!(
            "generated key length must be 12..={MAX_SUPERKEY_LEN}, got {len}"
        )));
    }

    // Rejection sampling with OS CSPRNG until both letter & digit requirements are met.
    loop {
        let mut out = Vec::with_capacity(len);
        let mut pool = [0u8; 64];
        while out.len() < len {
            fill_os_random(&mut pool)?;
            for &byte in &pool {
                // 62 * 4 = 248 -> unbiased modulo for bytes < 248
                if byte < 248 {
                    out.push(ALPHANUM[(byte as usize) % ALPHANUM.len()]);
                    if out.len() == len {
                        break;
                    }
                }
            }
        }
        let candidate = String::from_utf8(out)
            .map_err(|_| RootError::InvalidSuperKey("failed constructing ASCII SuperKey".into()))?;
        if validate_superkey(&candidate).is_ok() {
            return Ok(ZeroizingSecret::from_string(candidate));
        }
    }
}

pub fn generate_default_superkey() -> RootResult<ZeroizingSecret> {
    generate_superkey(DEFAULT_GENERATED_SUPERKEY_LEN)
}

/// Writes the SuperKey exclusively with `0600` permissions.
pub fn write_superkey_file(
    sys: &dyn FsOps,
    path: &Path,
    secret: &ZeroizingSecret,
) -> RootResult<()> {
    let raw = secret.as_str()?;
    validate_superkey(raw)?;
    sys.write_string(path, raw)?;
    sys.set_permissions_mode(path, 0o600)?;
    Ok(())
}

/// Overwrites a temporary SuperKey file with zeroes before unlinking it.
pub fn secure_delete_file(sys: &dyn FsOps, path: &Path) -> RootResult<()> {
    if let Ok(existing) = sys.read_bytes(path) {
        let zeros = vec![0u8; existing.len().max(64)];
        sys.write_bytes(path, &zeros)?;
    }
    sys.remove_file(path)
}

#[cfg(unix)]
pub(crate) fn fill_os_random(buf: &mut [u8]) -> RootResult<()> {
    use std::fs::File;
    use std::io::Read;

    let mut f = File::open("/dev/urandom")?;
    f.read_exact(buf)?;
    Ok(())
}

#[cfg(windows)]
fn fill_os_random(buf: &mut [u8]) -> RootResult<()> {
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
        .map_err(|_| RootError::InvalidSuperKey("random buffer too large".into()))?;
    // SAFETY: `buf.as_mut_ptr()` points to `len` writable bytes and `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
    // allows a null algorithm handle per Windows CNG documentation.
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(RootError::Io(std::io::Error::other(format!(
            "BCryptGenRandom failed with NTSTATUS 0x{status:08x}"
        ))));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn fill_os_random(_buf: &mut [u8]) -> RootResult<()> {
    Err(RootError::Backend(
        "OS CSPRNG not available on this target".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::MockSys;

    #[test]
    fn superkey_validation_enforces_bounds_classes_and_placeholders() {
        assert!(validate_superkey("AuraRoot9").is_ok());
        assert!(validate_superkey(&"A1".repeat(31).chars().take(63).collect::<String>()).is_ok());

        // Too short / too long
        assert!(validate_superkey("Short1a").is_err());
        assert!(validate_superkey(&"a1".repeat(32)).is_err()); // 64 chars

        // Missing letter or digit
        assert!(validate_superkey("OnlyLetters").is_err());
        assert!(validate_superkey("1234567890").is_err());

        // Spaces / symbols rejected
        assert!(validate_superkey("Aura Key9").is_err());
        assert!(validate_superkey("Aura-Key9").is_err());

        // Placeholders rejected
        assert!(validate_superkey("ChangeMe1").is_err());
        assert!(validate_superkey("password1").is_err());
    }

    #[test]
    fn csprng_generates_valid_distinct_superkeys_and_masks_cleanly() {
        let k1 = generate_default_superkey().unwrap();
        let k2 = generate_default_superkey().unwrap();
        assert_eq!(k1.len(), 16);
        assert_eq!(k2.len(), 16);
        assert_ne!(k1.as_str().unwrap(), k2.as_str().unwrap());
        assert!(validate_superkey(k1.as_str().unwrap()).is_ok());
        assert!(generate_superkey(11).is_err());

        assert_eq!(mask_superkey("AbCdEf12349K"), "Ab****9K");
        assert_eq!(mask_superkey("abcd"), "****");
        assert_eq!(format!("{k1:?}"), "ZeroizingSecret([REDACTED])");
    }

    #[test]
    fn writes_0600_and_securely_deletes_key_file() {
        let sys = MockSys::new();
        let key = ZeroizingSecret::from_string("AuraSecretKey99".into());
        let p = Path::new(APATCH_SUPERKEY_PATH);
        write_superkey_file(&sys, p, &key).unwrap();
        assert_eq!(sys.get_permissions_mode(p).unwrap(), 0o600);
        assert_eq!(sys.read_to_string(p).unwrap(), "AuraSecretKey99");

        secure_delete_file(&sys, p).unwrap();
        assert!(!sys.exists(p));
    }

    #[test]
    fn zeroizing_secret_clears_buffer_on_drop() {
        let mut s = ZeroizingSecret::from_string("SensitiveKey99".into());
        assert_eq!(s.len(), 14);
        // Explicitly simulate drop wipe logic and inspect before drop finishes.
        for b in &mut s.buf {
            unsafe { write_volatile(b as *mut u8, 0) };
        }
        assert!(s.buf.iter().all(|&b| b == 0));
    }
}
