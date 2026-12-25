use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{RootError, RootResult};
use crate::sys::SysEnv;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KmiSource {
    BootKernelBinary,
    KsudCurrentKmi,
    UnameRelease,
    VendorModuleVermagic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmiInfo {
    pub kmi: String,
    pub android_release: u32,
    pub kernel_major: u32,
    pub kernel_minor: u32,
    pub is_gki2: bool,
    pub source: KmiSource,
    /// Optional page-size hint parsed from kernel release or KMI string (e.g. `"4k"`, `"16k"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size_hint: Option<String>,
}

/// Returns true if the parsed `(android_release, kernel_major, kernel_minor)` satisfies GKI 2.0 (`android12-5.10`+).
pub fn is_gki2_kmi(android_release: u32, kernel_major: u32, kernel_minor: u32) -> bool {
    android_release >= 12 && (kernel_major > 5 || (kernel_major == 5 && kernel_minor >= 10))
}

fn detect_page_size_hint(text: &str) -> Option<String> {
    let token = text
        .split(|c: char| c.is_ascii_whitespace() || c == '\0')
        .find(|tok| !tok.is_empty())
        .unwrap_or(text);
    for seg in token.split(['-', '_']) {
        if seg.eq_ignore_ascii_case("4k") {
            return Some("4k".to_string());
        }
        if seg.eq_ignore_ascii_case("16k") {
            return Some("16k".to_string());
        }
    }
    None
}

/// Parse an explicit KMI string such as `"android14-6.1"` or `"android16-6.12-4k"` into normalized `KmiInfo`.
pub fn parse_kmi_string(raw: &str, source: KmiSource) -> RootResult<KmiInfo> {
    let trimmed = raw.trim();
    let (base, page_size_hint) = if let Some(stripped) = trimmed
        .strip_suffix("-4k")
        .or_else(|| trimmed.strip_suffix("_4k"))
    {
        (stripped, Some("4k".to_string()))
    } else if let Some(stripped) = trimmed
        .strip_suffix("-16k")
        .or_else(|| trimmed.strip_suffix("_16k"))
    {
        (stripped, Some("16k".to_string()))
    } else {
        (trimmed, None)
    };
    let rest = base
        .strip_prefix("android")
        .ok_or_else(|| RootError::InvalidKmi(trimmed.to_string()))?;
    let (android_part, kernel_part) = rest
        .split_once('-')
        .ok_or_else(|| RootError::InvalidKmi(trimmed.to_string()))?;
    if android_part.is_empty() || !android_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RootError::InvalidKmi(trimmed.to_string()));
    }
    let android_release: u32 = android_part
        .parse()
        .map_err(|_| RootError::InvalidKmi(trimmed.to_string()))?;

    let (maj_str, min_str) = kernel_part
        .split_once('.')
        .ok_or_else(|| RootError::InvalidKmi(trimmed.to_string()))?;
    let maj_digits: String = maj_str
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .map(char::from)
        .collect();
    let min_digits: String = min_str
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .map(char::from)
        .collect();
    if maj_digits.is_empty()
        || min_digits.is_empty()
        || maj_digits != maj_str
        || min_digits != min_str
    {
        return Err(RootError::InvalidKmi(trimmed.to_string()));
    }
    let kernel_major: u32 = maj_digits
        .parse()
        .map_err(|_| RootError::InvalidKmi(trimmed.to_string()))?;
    let kernel_minor: u32 = min_digits
        .parse()
        .map_err(|_| RootError::InvalidKmi(trimmed.to_string()))?;

    let kmi = format!("android{android_release}-{kernel_major}.{kernel_minor}");
    Ok(KmiInfo {
        kmi,
        android_release,
        kernel_major,
        kernel_minor,
        is_gki2: is_gki2_kmi(android_release, kernel_major, kernel_minor),
        source,
        page_size_hint,
    })
}

/// Parse KMI from a Linux `uname -r` or kernel banner string, e.g.:
/// - `"Linux version 6.1.124-android14-11-g1a2b3c4d ..."`
/// - `"6.1.75-android14-11-maybe-dirty"`
/// - `"5.15.148-android13-8-00001-g..."`
pub fn parse_kmi_from_uname(uname: &str) -> RootResult<KmiInfo> {
    parse_kmi_from_banner(uname, KmiSource::UnameRelease)
}

fn parse_kmi_from_banner(banner: &str, source: KmiSource) -> RootResult<KmiInfo> {
    // Look for `<major>.<minor>.<patch>-android<NN>` or `<major>.<minor>-android<NN>`
    let bytes = banner.as_bytes();
    for idx in 0..bytes.len() {
        if !bytes[idx].is_ascii_digit() {
            continue;
        }
        // Only start a version token at start or non-alphanumeric boundary
        if idx > 0 && bytes[idx - 1].is_ascii_alphanumeric() {
            continue;
        }
        let slice = &banner[idx..];
        if let Some((maj, min, android)) = match_kernel_android_prefix(slice) {
            let kmi = format!("android{android}-{maj}.{min}");
            let page_size_hint = detect_page_size_hint(slice);
            return Ok(KmiInfo {
                kmi,
                android_release: android,
                kernel_major: maj,
                kernel_minor: min,
                is_gki2: is_gki2_kmi(android, maj, min),
                source,
                page_size_hint,
            });
        }
    }
    Err(RootError::InvalidKmi(banner.trim().to_string()))
}

fn match_kernel_android_prefix(s: &str) -> Option<(u32, u32, u32)> {
    let (maj_s, rest) = split_digits(s)?;
    let rest = rest.strip_prefix('.')?;
    let (min_s, rest) = split_digits(rest)?;
    let rest = if let Some(after_dot) = rest.strip_prefix('.') {
        let (_patch_s, after_patch) = split_digits(after_dot)?;
        after_patch
    } else {
        rest
    };
    let rest = rest.strip_prefix("-android")?;
    let (android_s, after_android) = split_digits(rest)?;
    // Must end token or be followed by `-`, `_`, `.`, or whitespace
    if let Some(next) = after_android.chars().next()
        && !matches!(next, '-' | '_' | '.' | ' ' | '\t' | '\n' | '\r' | '\0')
    {
        return None;
    }
    let maj: u32 = maj_s.parse().ok()?;
    let min: u32 = min_s.parse().ok()?;
    let android: u32 = android_s.parse().ok()?;
    Some((maj, min, android))
}

fn split_digits(s: &str) -> Option<(&str, &str)> {
    let len = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 {
        None
    } else {
        Some((&s[..len], &s[len..]))
    }
}

/// Scan decompressed boot kernel bytes for `"Linux version X.Y.Z...-androidNN..."`.
pub fn parse_kmi_from_kernel_bytes(kernel_bytes: &[u8]) -> RootResult<KmiInfo> {
    const NEEDLE: &[u8] = b"Linux version ";
    for pos in kernel_bytes
        .windows(NEEDLE.len())
        .enumerate()
        .filter_map(|(i, w)| if w == NEEDLE { Some(i) } else { None })
    {
        let end = (pos + 160).min(kernel_bytes.len());
        let candidate = String::from_utf8_lossy(&kernel_bytes[pos + NEEDLE.len()..end]);
        if let Ok(info) = parse_kmi_from_banner(&candidate, KmiSource::BootKernelBinary) {
            return Ok(info);
        }
    }
    Err(RootError::InvalidKmi(
        "no Linux version androidNN banner found in boot kernel".into(),
    ))
}

/// Scan kernel module `.ko` bytes for `vermagic=<release> ...` and extract KMI.
pub fn parse_kmi_from_vermagic(ko_bytes: &[u8]) -> RootResult<KmiInfo> {
    const NEEDLE: &[u8] = b"vermagic=";
    for pos in ko_bytes
        .windows(NEEDLE.len())
        .enumerate()
        .filter_map(|(i, w)| if w == NEEDLE { Some(i) } else { None })
    {
        let end = (pos + 128).min(ko_bytes.len());
        let raw = &ko_bytes[pos + NEEDLE.len()..end];
        let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let text = String::from_utf8_lossy(&raw[..nul_pos]);
        if let Ok(info) = parse_kmi_from_banner(&text, KmiSource::VendorModuleVermagic) {
            return Ok(info);
        }
    }
    Err(RootError::InvalidKmi(
        "no valid vermagic= KMI found in kernel module".into(),
    ))
}

/// Match `(?:lkm-)?aarch64[-_](android[0-9]+-[0-9]+\.[0-9]+)_kernelsu\.ko` without regex dependency.
pub fn extract_kmi_from_lkm_filename(filename: &str) -> Option<String> {
    let base = filename.rsplit('/').next().unwrap_or(filename);
    let rest = base.strip_prefix("lkm-").unwrap_or(base);
    let rest = rest.strip_prefix("aarch64")?;
    let rest = rest.strip_prefix('-').or_else(|| rest.strip_prefix('_'))?;
    let kmi_part = rest.strip_suffix("_kernelsu.ko")?;
    parse_kmi_string(kmi_part, KmiSource::BootKernelBinary)
        .ok()
        .map(|info| info.kmi)
}

/// Authoritative KMI detection chain (`AURA-SU` / PLAN §6.2):
/// 1. Boot kernel binary (`Linux version X.Y.Z...androidNN`)
/// 2. `ksud boot-info current-kmi`
/// 3. `uname -r`
/// 4. `vermagic=` in `/vendor/lib/modules/*.ko`
pub fn detect_kmi_with_fallback(
    sys: &dyn SysEnv,
    boot_kernel_bytes: Option<&[u8]>,
) -> RootResult<KmiInfo> {
    if let Some(bytes) = boot_kernel_bytes
        && let Ok(info) = parse_kmi_from_kernel_bytes(bytes)
    {
        return Ok(info);
    }

    if let Ok(out) = sys.run("ksud", &["boot-info", "current-kmi"])
        && out.success()
        && let Ok(info) = parse_kmi_string(&out.stdout, KmiSource::KsudCurrentKmi)
    {
        return Ok(info);
    }

    if let Ok(out) = sys.run("uname", &["-r"])
        && out.success()
        && let Ok(info) = parse_kmi_from_uname(&out.stdout)
    {
        return Ok(info);
    }

    let vendor_mod_dir = Path::new("/vendor/lib/modules");
    if let Ok(entries) = sys.read_dir_names(vendor_mod_dir) {
        for name in entries {
            if !name.ends_with(".ko") {
                continue;
            }
            let path = vendor_mod_dir.join(name);
            if let Ok(bytes) = sys.read_bytes(&path)
                && let Ok(info) = parse_kmi_from_vermagic(&bytes)
            {
                return Ok(info);
            }
        }
    }

    Err(RootError::InvalidKmi(
        "unable to determine KMI from boot kernel, ksud, uname, or vendor modules".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{CommandOutput, MockSys};

    #[test]
    fn parses_boot_kernel_binary_banner() {
        let mut blob = vec![0u8; 64];
        blob.extend_from_slice(
            b"Linux version 6.1.124-android14-11-g99aabbcc (build-user@build-host) #1 SMP PREEMPT\0",
        );
        let info = parse_kmi_from_kernel_bytes(&blob).unwrap();
        assert_eq!(info.kmi, "android14-6.1");
        assert_eq!(info.android_release, 14);
        assert_eq!(info.kernel_major, 6);
        assert_eq!(info.kernel_minor, 1);
        assert!(info.is_gki2);
        assert_eq!(info.source, KmiSource::BootKernelBinary);
    }

    #[test]
    fn fallback_chain_uses_ksud_then_uname_then_vendor_ko() {
        // 1. ksud fallback
        let sys = MockSys::new().with_command(
            "ksud",
            &["boot-info", "current-kmi"],
            CommandOutput::ok("android15-6.6\n"),
        );
        let kmi = detect_kmi_with_fallback(&sys, Some(b"corrupt kernel")).unwrap();
        assert_eq!(kmi.kmi, "android15-6.6");
        assert_eq!(kmi.source, KmiSource::KsudCurrentKmi);

        // 2. uname fallback
        let sys = MockSys::new().with_command(
            "uname",
            &["-r"],
            CommandOutput::ok("5.15.148-android13-8-maybe-dirty\n"),
        );
        let kmi = detect_kmi_with_fallback(&sys, None).unwrap();
        assert_eq!(kmi.kmi, "android13-5.15");
        assert_eq!(kmi.source, KmiSource::UnameRelease);
        assert!(kmi.is_gki2);

        // 3. vendor .ko vermagic fallback
        let sys = MockSys::new().with_file(
            "/vendor/lib/modules/example.ko",
            b"\x7fELF...vermagic=5.10.209-android12-9-g1234 SMP preempt mod_unload aarch64\0",
        );
        let kmi = detect_kmi_with_fallback(&sys, None).unwrap();
        assert_eq!(kmi.kmi, "android12-5.10");
        assert_eq!(kmi.source, KmiSource::VendorModuleVermagic);
        assert!(kmi.is_gki2);
    }

    #[test]
    fn detects_legacy_non_gki2_and_rejects_invalid_strings() {
        let legacy = parse_kmi_string("android11-5.4", KmiSource::KsudCurrentKmi).unwrap();
        assert!(!legacy.is_gki2);

        let legacy_kernel = parse_kmi_from_uname("4.19.300-android12-1").unwrap();
        assert!(!legacy_kernel.is_gki2);

        assert!(parse_kmi_string("android-6.1", KmiSource::KsudCurrentKmi).is_err());
        assert!(parse_kmi_string("android14-6", KmiSource::KsudCurrentKmi).is_err());
        assert!(parse_kmi_from_uname("6.1.50-custom-lineage").is_err());
    }

    #[test]
    fn extracts_kmi_from_lkm_asset_filenames() {
        assert_eq!(
            extract_kmi_from_lkm_filename("android14-6.1_kernelsu.ko"),
            None
        );
        assert_eq!(
            extract_kmi_from_lkm_filename("aarch64_android14-6.1_kernelsu.ko").as_deref(),
            Some("android14-6.1")
        );
        assert_eq!(
            extract_kmi_from_lkm_filename("lkm-aarch64-android15-6.6_kernelsu.ko").as_deref(),
            Some("android15-6.6")
        );
        assert_eq!(
            extract_kmi_from_lkm_filename("x86_64-android14-6.1_kernelsu.ko"),
            None
        );
    }

    #[test]
    fn parses_poco_f8_ultra_android16_612_4k_kmi() {
        let uname = "6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k";
        let info = parse_kmi_from_uname(uname).unwrap();
        assert_eq!(info.kmi, "android16-6.12");
        assert_eq!(info.android_release, 16);
        assert_eq!(info.kernel_major, 6);
        assert_eq!(info.kernel_minor, 12);
        assert!(info.is_gki2);
        assert_eq!(info.page_size_hint.as_deref(), Some("4k"));
        assert_eq!(info.source, KmiSource::UnameRelease);

        let explicit = parse_kmi_string("android16-6.12-4k", KmiSource::KsudCurrentKmi).unwrap();
        assert_eq!(explicit.kmi, "android16-6.12");
        assert_eq!(explicit.page_size_hint.as_deref(), Some("4k"));
        assert!(explicit.is_gki2);

        let explicit_16k =
            parse_kmi_string("android16-6.12-16k", KmiSource::KsudCurrentKmi).unwrap();
        assert_eq!(explicit_16k.kmi, "android16-6.12");
        assert_eq!(explicit_16k.page_size_hint.as_deref(), Some("16k"));
    }
}
