//! Atomic, conflict-free persistent store for `AuraOptions` (`/data/adb/aura/options.toml`).
//!
//! Guarantees:
//! - Writes go to `<path>.tmp`, chmod `0600`, `fsync`, then atomic `rename`.
//! - Keeps `<path>.bak` of the last valid options file for automatic fallback on corruption.
//! - Merges unknown future keys and mode-specific `recovery_rotation` before writing so
//!   updates, downgrades, rollbacks, and Android <-> Recovery switches never lose options.
//! - Stored under `/data/adb/aura/` which is untouched by OTA updates, `run_takeover`,
//!   and `boot_guard::restore_snapshot`.

use std::path::{Path, PathBuf};

use aura_core::AuraOptions;

use crate::error::RootResult;
use crate::sys::FsOps;

pub const AURA_OPTIONS_PATH: &str = "/data/adb/aura/options.toml";
pub const AURA_OPTIONS_BAK_PATH: &str = "/data/adb/aura/options.toml.bak";

/// Resolve the canonical options file path for the current runtime environment.
pub fn resolve_options_path(sys: &dyn FsOps) -> PathBuf {
    if sys.is_dir(Path::new("/data/adb")) {
        return PathBuf::from(AURA_OPTIONS_PATH);
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("aura").join("options.toml");
    }
    PathBuf::from("/tmp/aura/options.toml")
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(".bak");
    path.with_file_name(name)
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Load `AuraOptions` leniently with automatic `.bak` recovery and safe default fallback.
pub fn load_options(sys: &dyn FsOps, path: &Path) -> AuraOptions {
    if let Ok(raw) = sys.read_to_string(path)
        && let Ok(opts) = AuraOptions::from_toml_lenient(&raw)
    {
        return opts;
    }
    let bak = backup_path_for(path);
    if let Ok(raw) = sys.read_to_string(&bak)
        && let Ok(opts) = AuraOptions::from_toml_lenient(&raw)
    {
        return opts;
    }
    AuraOptions::default()
}

/// Save `AuraOptions` atomically (`0600`), preserving unknown future keys & updating `.bak`.
pub fn save_options_atomic(sys: &dyn FsOps, path: &Path, opts: &AuraOptions) -> RootResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sys.create_dir_all(parent)?;
        if parent == Path::new("/data/adb/aura") {
            let _ = sys.set_permissions_mode(parent, 0o750);
        }
    }

    let merged = if let Ok(raw_existing) = sys.read_to_string(path) {
        if let Ok(existing) = AuraOptions::from_toml_lenient(&raw_existing) {
            let bak = backup_path_for(path);
            let _ = sys.write_string(&bak, &raw_existing);
            let _ = sys.set_permissions_mode(&bak, 0o600);
            opts.merge_preserving_unknown(&existing)
        } else {
            let mut copy = opts.clone();
            copy.sanitize();
            copy
        }
    } else {
        let mut copy = opts.clone();
        copy.sanitize();
        copy
    };

    let serialized = merged
        .to_toml_pretty()
        .map_err(crate::error::RootError::Backend)?;
    let tmp = temp_path_for(path);
    sys.write_string(&tmp, &serialized)?;
    let _ = sys.set_permissions_mode(&tmp, 0o600);
    let _ = sys.sync_file(&tmp);
    sys.rename_path(&tmp, path)?;
    let _ = sys.set_permissions_mode(path, 0o600);
    let _ = sys.sync_file(path);
    Ok(())
}

/// Reset options to defaults while still preserving unknown future keys if any existed.
pub fn reset_options(sys: &dyn FsOps, path: &Path) -> RootResult<AuraOptions> {
    let mut fresh = AuraOptions::default();
    if let Ok(raw) = sys.read_to_string(path)
        && let Ok(existing) = AuraOptions::from_toml_lenient(&raw)
    {
        fresh.extra = existing.extra;
    }
    save_options_atomic(sys, path, &fresh)?;
    Ok(fresh)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::MockSys;
    use aura_core::{Language, Rotation, ThemeId};

    #[test]
    fn atomic_save_creates_0600_backup_and_preserves_unknown_keys() {
        let sys = MockSys::new();
        let path = Path::new(AURA_OPTIONS_PATH);
        let bak = Path::new(AURA_OPTIONS_BAK_PATH);

        // Seed file written by a hypothetical newer AURA version.
        sys.write_string(
            path,
            "schema_version = 42\ntheme = \"white\"\nlanguage = \"de\"\nrecovery_rotation = \"Deg270\"\nfuture_aura_setting = \"hello\"\n",
        )
        .unwrap();

        let loaded = load_options(&sys, path);
        assert_eq!(loaded.theme, ThemeId::White);
        assert_eq!(loaded.language, Language::De);
        assert_eq!(loaded.recovery_rotation, Some(Rotation::Deg270));

        // Older client saves only theme change -> unknown key & recovery_rotation survive!
        let modified = AuraOptions {
            theme: ThemeId::Gray90,
            ..Default::default()
        };
        save_options_atomic(&sys, path, &modified).unwrap();

        assert_eq!(sys.get_permissions_mode(path).unwrap(), 0o600);
        assert_eq!(sys.get_permissions_mode(bak).unwrap(), 0o600);

        let after = load_options(&sys, path);
        assert_eq!(after.theme, ThemeId::Gray90);
        assert_eq!(after.recovery_rotation, Some(Rotation::Deg270));
        assert_eq!(after.schema_version, 42);
        assert_eq!(
            after
                .extra
                .get("future_aura_setting")
                .and_then(|v| v.as_str()),
            Some("hello")
        );
    }

    #[test]
    fn corrupt_primary_recovers_cleanly_from_bak() {
        let sys = MockSys::new();
        let path = Path::new(AURA_OPTIONS_PATH);
        let bak = Path::new(AURA_OPTIONS_BAK_PATH);

        let mut opts = AuraOptions {
            theme: ThemeId::Gray10,
            language: Language::De,
            ..Default::default()
        };
        save_options_atomic(&sys, path, &opts).unwrap();
        // Second save populates `.bak` with `Gray10` + `De`.
        opts.theme = ThemeId::White;
        save_options_atomic(&sys, path, &opts).unwrap();
        assert!(sys.is_file(bak));

        // Corrupt primary options.toml.
        sys.write_string(path, "{{{{INVALID TOML").unwrap();
        let recovered = load_options(&sys, path);
        assert_eq!(recovered.theme, ThemeId::Gray10);
        assert_eq!(recovered.language, Language::De);
    }

    #[test]
    fn options_survive_boot_guard_snapshot_restore() {
        let sys = MockSys::new().with_dir("/data/adb/modules/aura").with_file(
            "/data/adb/modules/aura/module.prop",
            "id=aura\nversion=V1\n",
        );
        let path = Path::new(AURA_OPTIONS_PATH);

        let initial = AuraOptions {
            theme: ThemeId::Gray90,
            ..Default::default()
        };
        save_options_atomic(&sys, path, &initial).unwrap();

        let snap = crate::boot_guard::create_snapshot(&sys, "snap-opt-1", 100, "test").unwrap();

        // User changes theme after snapshot.
        let mut updated = initial.clone();
        updated.theme = ThemeId::White;
        save_options_atomic(&sys, path, &updated).unwrap();

        // Restoring boot snapshot MUST NOT wipe user options.
        crate::boot_guard::restore_snapshot(&sys, &snap.id).unwrap();
        let loaded = load_options(&sys, path);
        assert_eq!(loaded.theme, ThemeId::White);
    }
}
