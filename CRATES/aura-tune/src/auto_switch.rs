//! Per-App AURA Tune Auto-Switch Engine (`tune-profiles.toml`, `0600` atomic persistence).
//!
//! Pure OS-free config & controller logic (`#![forbid(unsafe_code)]`, `wasm32`-ready) paired with
//! a lightweight, low-power `#[cfg(target_os = "linux")]` `AndroidForegroundObserver` that reads
//! `top-app/cgroup.procs` + `/proc/<pid>/cmdline` without fork/exec overhead and skips work when
//! the display backlight is off.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::stage1::{TuneError, TuneProfileKind, TuneResult};

/// Default persistent config location (`0600` root:root).
pub const TUNE_PROFILES_PATH: &str = "/data/adb/aura/tune-profiles.toml";
/// Schema version for `tune-profiles.toml`.
pub const TUNE_PROFILES_SCHEMA_VERSION: u32 = 1;
/// Default foreground poll interval in milliseconds when `auto_switch_enabled == true`.
pub const DEFAULT_AUTO_SWITCH_POLL_MS: u32 = 2000;

fn default_schema_version() -> u32 {
    TUNE_PROFILES_SCHEMA_VERSION
}

fn default_poll_interval_ms() -> u32 {
    DEFAULT_AUTO_SWITCH_POLL_MS
}

/// Validates an Android package name (strict ASCII safe characters, no path traversal or spaces).
pub fn is_valid_android_package_name(pkg: &str) -> bool {
    let trimmed = pkg.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 255
        && !trimmed.starts_with('.')
        && !trimmed.ends_with('.')
        && !trimmed.contains("..")
        && trimmed.contains('.')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
}

/// Persistent configuration stored at `/data/adb/aura/tune-profiles.toml` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneAutoSwitchConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub default_profile: TuneProfileKind,
    #[serde(default)]
    pub auto_switch_enabled: bool,
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u32,
    #[serde(default)]
    pub app_profiles: BTreeMap<String, TuneProfileKind>,
}

impl Default for TuneAutoSwitchConfig {
    fn default() -> Self {
        Self {
            schema_version: TUNE_PROFILES_SCHEMA_VERSION,
            default_profile: TuneProfileKind::Balanced,
            auto_switch_enabled: false,
            poll_interval_ms: DEFAULT_AUTO_SWITCH_POLL_MS,
            app_profiles: BTreeMap::new(),
        }
    }
}

impl TuneAutoSwitchConfig {
    pub fn validate(&self) -> TuneResult<()> {
        if self.schema_version != TUNE_PROFILES_SCHEMA_VERSION {
            return Err(TuneError::InvalidParam(format!(
                "unsupported tune-profiles schema_version {} (expected {TUNE_PROFILES_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if !(500..=30_000).contains(&self.poll_interval_ms) {
            return Err(TuneError::InvalidParam(format!(
                "poll_interval_ms must be 500..=30000 (got {})",
                self.poll_interval_ms
            )));
        }
        for pkg in self.app_profiles.keys() {
            if !is_valid_android_package_name(pkg) {
                return Err(TuneError::InvalidParam(format!(
                    "invalid Android package name `{pkg}` in app_profiles"
                )));
            }
        }
        Ok(())
    }

    pub fn set_app_profile(
        &mut self,
        package_name: &str,
        profile: Option<TuneProfileKind>,
    ) -> TuneResult<()> {
        let pkg = package_name.trim();
        if !is_valid_android_package_name(pkg) {
            return Err(TuneError::InvalidParam(format!(
                "invalid Android package name `{pkg}`"
            )));
        }
        match profile {
            Some(p) => {
                self.app_profiles.insert(pkg.to_string(), p);
            }
            None => {
                self.app_profiles.remove(pkg);
            }
        }
        Ok(())
    }
}

/// Loads `tune-profiles.toml` if present, otherwise returns `Default`.
pub fn load_auto_switch_config(path: &Path) -> TuneResult<TuneAutoSwitchConfig> {
    if !path.is_file() {
        return Ok(TuneAutoSwitchConfig::default());
    }
    let raw = std::fs::read_to_string(path).map_err(|e| TuneError::Io {
        node: path.display().to_string(),
        message: e.to_string(),
    })?;
    let cfg: TuneAutoSwitchConfig = toml::from_str(&raw).map_err(|e| TuneError::Io {
        node: path.display().to_string(),
        message: format!("TOML parse error: {e}"),
    })?;
    cfg.validate()?;
    Ok(cfg)
}

/// Atomically writes `tune-profiles.toml` with `0600` permissions on Unix.
pub fn save_auto_switch_config_atomic(path: &Path, cfg: &TuneAutoSwitchConfig) -> TuneResult<()> {
    cfg.validate()?;
    let encoded = toml::to_string_pretty(cfg).map_err(|e| TuneError::Io {
        node: path.display().to_string(),
        message: format!("TOML serialize error: {e}"),
    })?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| TuneError::Io {
            node: parent.display().to_string(),
            message: e.to_string(),
        })?;
    }
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, encoded.as_bytes()).map_err(|e| TuneError::Io {
        node: tmp.display().to_string(),
        message: e.to_string(),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        TuneError::Io {
            node: path.display().to_string(),
            message: e.to_string(),
        }
    })?;
    Ok(())
}

/// Stateful evaluator deciding when to switch the live AURA Tune profile on app changes.
#[derive(Debug, Clone)]
pub struct AutoSwitchController {
    pub active_profile: TuneProfileKind,
    pub last_foreground: Option<String>,
}

impl Default for AutoSwitchController {
    fn default() -> Self {
        Self {
            active_profile: TuneProfileKind::Balanced,
            last_foreground: None,
        }
    }
}

impl AutoSwitchController {
    pub fn new(initial_profile: TuneProfileKind) -> Self {
        Self {
            active_profile: initial_profile,
            last_foreground: None,
        }
    }

    /// Evaluates the desired profile for `fg_pkg`. Returns `Some(target)` only when a real
    /// switch should be applied; returns `None` when no kernel write is needed.
    pub fn evaluate(
        &mut self,
        cfg: &TuneAutoSwitchConfig,
        fg_pkg: Option<&str>,
    ) -> Option<TuneProfileKind> {
        let clean_fg = fg_pkg.map(str::trim).filter(|s| !s.is_empty());
        self.last_foreground = clean_fg.map(str::to_string);

        let desired = if cfg.auto_switch_enabled {
            clean_fg
                .and_then(|pkg| cfg.app_profiles.get(pkg).copied())
                .unwrap_or(cfg.default_profile)
        } else {
            cfg.default_profile
        };

        if desired != self.active_profile {
            self.active_profile = desired;
            Some(desired)
        } else {
            None
        }
    }
}

/// Lightweight observer returning the currently focused foreground Android package name.
pub trait ForegroundAppObserver {
    fn current_foreground_package(&self) -> Option<String>;
}

/// Deterministic mock observer for zero-root tests.
#[derive(Debug, Default, Clone)]
pub struct MockForegroundObserver {
    pub package: Option<String>,
}

impl ForegroundAppObserver for MockForegroundObserver {
    fn current_foreground_package(&self) -> Option<String> {
        self.package.clone()
    }
}

/// Low-power Linux/Android foreground observer:
/// 1. Skips work when display backlight brightness reports `0`.
/// 2. Reads `/dev/cpuctl/top-app/cgroup.procs` (or `/sys/fs/cgroup/top-app/cgroup.procs`).
/// 3. Inspects `/proc/<pid>/status` (`Uid >= 10000`) & `/proc/<pid>/cmdline` (base package).
///
/// Zero fork/exec in normal operation.
#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
pub struct AndroidForegroundObserver;

#[cfg(target_os = "linux")]
impl AndroidForegroundObserver {
    fn screen_is_off() -> bool {
        let Ok(entries) = std::fs::read_dir("/sys/class/backlight") else {
            return false;
        };
        let mut saw_any = false;
        for entry in entries.flatten() {
            let bpath = entry.path().join("brightness");
            if let Ok(raw) = std::fs::read_to_string(bpath)
                && let Ok(val) = raw.trim().parse::<u32>()
            {
                saw_any = true;
                if val > 0 {
                    return false;
                }
            }
        }
        saw_any
    }

    fn read_uid_for_pid(pid: &str) -> Option<u32> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                return rest.split_whitespace().next()?.parse::<u32>().ok();
            }
        }
        None
    }

    fn read_pkg_for_pid(pid: &str) -> Option<String> {
        let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let first = raw.split(|&b| b == 0).next()?;
        let text = std::str::from_utf8(first).ok()?.trim();
        let pkg = text.split(':').next()?.trim();
        if is_valid_android_package_name(pkg) {
            Some(pkg.to_string())
        } else {
            None
        }
    }
}

#[cfg(target_os = "linux")]
impl ForegroundAppObserver for AndroidForegroundObserver {
    fn current_foreground_package(&self) -> Option<String> {
        if Self::screen_is_off() {
            return None;
        }
        for cgroup_procs in [
            "/dev/cpuctl/top-app/cgroup.procs",
            "/sys/fs/cgroup/top-app/cgroup.procs",
        ] {
            let Ok(raw) = std::fs::read_to_string(cgroup_procs) else {
                continue;
            };
            // Reverse order prioritizes the most recently spawned/focused task.
            for pid in raw.lines().rev() {
                let p = pid.trim();
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if let Some(uid) = Self::read_uid_for_pid(p)
                    && uid >= 10_000
                    && let Some(pkg) = Self::read_pkg_for_pid(p)
                {
                    return Some(pkg);
                }
            }
        }
        None
    }
}

/// Detects total system RAM in MiB from `/proc/meminfo` (falls back to `8192` MiB).
pub fn detect_total_ram_mb() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/meminfo") {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:")
                    && let Some(kb_str) = rest.split_whitespace().next()
                    && let Ok(kb) = kb_str.parse::<u64>()
                    && kb > 0
                {
                    return (kb / 1024).max(1024);
                }
            }
        }
    }
    8192
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_roundtrips_tune_profiles_toml() {
        let dir = std::env::temp_dir().join(format!("aura_tune_cfg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("tune-profiles.toml");

        let mut cfg = TuneAutoSwitchConfig {
            default_profile: TuneProfileKind::Balanced,
            auto_switch_enabled: true,
            poll_interval_ms: 1500,
            ..Default::default()
        };
        cfg.set_app_profile("com.miHoYo.GenshinImpact", Some(TuneProfileKind::Gaming))
            .unwrap();
        assert!(
            cfg.set_app_profile("../evil", Some(TuneProfileKind::Gaming))
                .is_err()
        );
        assert!(
            cfg.set_app_profile("bad pkg", Some(TuneProfileKind::Battery))
                .is_err()
        );

        save_auto_switch_config_atomic(&path, &cfg).unwrap();
        let loaded = load_auto_switch_config(&path).unwrap();
        assert_eq!(loaded, cfg);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_switch_controller_switches_on_entry_and_restores_on_exit_or_disable() {
        let mut cfg = TuneAutoSwitchConfig {
            default_profile: TuneProfileKind::Balanced,
            auto_switch_enabled: true,
            ..Default::default()
        };
        cfg.set_app_profile("com.example.game", Some(TuneProfileKind::Gaming))
            .unwrap();
        cfg.set_app_profile("com.example.reader", Some(TuneProfileKind::Battery))
            .unwrap();

        let mut ctrl = AutoSwitchController::new(TuneProfileKind::Balanced);
        assert_eq!(ctrl.evaluate(&cfg, Some("com.example.other")), None);
        assert_eq!(
            ctrl.evaluate(&cfg, Some("com.example.game")),
            Some(TuneProfileKind::Gaming)
        );
        // Same app again -> no redundant sysfs writes
        assert_eq!(ctrl.evaluate(&cfg, Some("com.example.game")), None);
        // Switch directly to Battery app
        assert_eq!(
            ctrl.evaluate(&cfg, Some("com.example.reader")),
            Some(TuneProfileKind::Battery)
        );
        // Exit to launcher/unassigned app -> fallback to default_profile
        assert_eq!(
            ctrl.evaluate(&cfg, Some("com.google.android.apps.nexuslauncher")),
            Some(TuneProfileKind::Balanced)
        );
        // Enter game then disable auto-switch -> immediately restores default_profile
        assert_eq!(
            ctrl.evaluate(&cfg, Some("com.example.game")),
            Some(TuneProfileKind::Gaming)
        );
        cfg.auto_switch_enabled = false;
        assert_eq!(
            ctrl.evaluate(&cfg, Some("com.example.game")),
            Some(TuneProfileKind::Balanced)
        );
    }
}
