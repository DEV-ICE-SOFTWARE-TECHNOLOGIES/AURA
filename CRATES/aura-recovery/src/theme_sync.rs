//! OS-free `/metadata/aura/theme.toml` loader for AURA Recovery.
//!
//! Never panics on missing, truncated, or malformed files — returns `None` so
//! the DRM/KMS renderer silently falls back to the IBM Carbon default.

use std::path::Path;

use aura_core::DiosThemeConfig;

/// Parses raw bytes from `/metadata/aura/theme.toml` safely.
pub fn load_recovery_theme_from_bytes(bytes: &[u8]) -> Option<DiosThemeConfig> {
    if bytes.is_empty() || bytes.len() > 16 * 1024 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    DiosThemeConfig::from_toml_lenient(text)
}

/// Reads and parses `/metadata/aura/theme.toml` if present and valid.
pub fn load_recovery_theme(path: &Path) -> Option<DiosThemeConfig> {
    let bytes = std::fs::read(path).ok()?;
    load_recovery_theme_from_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aura_core::{Language, Rgba, ThemeId};

    #[test]
    fn parses_valid_theme_and_silently_falls_back_on_corrupt_data() {
        let valid = b"accent_hex = \"#FF832B\"\ntheme_id = \"white\"\nlocale = \"de\"\n";
        let cfg = load_recovery_theme_from_bytes(valid).expect("valid");
        assert_eq!(cfg.resolved_theme(), Some(ThemeId::White));
        assert_eq!(cfg.resolved_language(), Some(Language::De));
        assert_eq!(
            DiosThemeConfig::parse_hex_rgba(&cfg.accent_hex),
            Some(Rgba::rgb(0xFF, 0x83, 0x2B))
        );

        assert!(load_recovery_theme_from_bytes(b"").is_none());
        assert!(load_recovery_theme_from_bytes(&[0xFF, 0xFE, 0x00]).is_none());
        assert!(load_recovery_theme_from_bytes(b"corrupted=!!!").is_none());
        assert!(load_recovery_theme(Path::new("/nonexistent/aura/theme.toml")).is_none());
    }
}
