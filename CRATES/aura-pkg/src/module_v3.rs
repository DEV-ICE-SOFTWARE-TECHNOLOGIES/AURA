//! Systemless Modules 2.0 (EROFS) & `aura-manifest.toml` Schema v3 engine.
//!
//! Strictly OS-free (`#![forbid(unsafe_code)]` via crate root, `wasm32-unknown-unknown`-compatible).
//! Keeps physical EROFS partitions untouched while routing module changes declaratively across
//! four visibility scopes (`Zero-Touch`, `System-Scoped`, `App-Scoped`, `Slot-Aware`). Also ships
//! a pre-reboot VFS conflict detector and automatic Magisk / KernelSU legacy ZIP conversion.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Required `schema_version` for Systemless Modules 2.0 manifests.
pub const MODULE_SCHEMA_VERSION_V3: u32 = 3;

/// Canonical `package_kind` for Systemless Modules 2.0 manifests.
pub const PACKAGE_KIND_SYSTEMLESS_MODULE: &str = "systemless-module";

/// Allowed system partition target prefixes for VFS routing rules.
const ALLOWED_SYSTEM_PREFIXES: [&str; 6] = [
    "/system/",
    "/vendor/",
    "/product/",
    "/system_ext/",
    "/odm/",
    "/apex/",
];

/// Archive path prefixes auto-converted into System-Scoped VFS rules during legacy conversion.
const LEGACY_PARTITION_PREFIXES: [&str; 5] =
    ["system/", "vendor/", "product/", "system_ext/", "odm/"];

/// Known Magisk / KernelSU shell lifecycle scripts flagged as `LEGACY-SCRIPT`.
const LEGACY_SHELL_SCRIPTS: [&str; 6] = [
    "post-fs-data.sh",
    "service.sh",
    "boot-completed.sh",
    "uninstall.sh",
    "customize.sh",
    "action.sh",
];

fn default_true() -> bool {
    true
}

fn default_package_kind() -> String {
    PACKAGE_KIND_SYSTEMLESS_MODULE.to_string()
}

/// Slot visibility scope for Dual-Boot-safe module activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotScopeV3 {
    #[default]
    Shared,
    SlotA,
    SlotB,
}

impl SlotScopeV3 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::SlotA => "slot_a",
            Self::SlotB => "slot_b",
        }
    }

    pub const fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (Self::Shared, _) | (_, Self::Shared) => true,
            (Self::SlotA, Self::SlotA) | (Self::SlotB, Self::SlotB) => true,
            (Self::SlotA, Self::SlotB) | (Self::SlotB, Self::SlotA) => false,
        }
    }
}

/// File operation kind inside `[[vfs.rules]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsRuleOp {
    #[default]
    Replace,
    Add,
    Whiteout,
}

/// Visibility scope inside `[[vfs.rules]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsVisibilityScope {
    ZeroTouch,
    #[default]
    System,
    App,
}

/// `[compat]` constraints for Schema v3 modules.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CompatV3 {
    #[serde(default)]
    pub min_api: Option<u32>,
    #[serde(default)]
    pub max_api: Option<u32>,
    #[serde(default)]
    pub allowed_abis: Vec<String>,
    #[serde(default)]
    pub min_kmi: Option<String>,
    #[serde(default)]
    pub require_unlocked_bl: bool,
}

/// Single declarative rule in `[[vfs.rules]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsRuleManifest {
    #[serde(default)]
    pub op: VfsRuleOp,
    #[serde(default)]
    pub scope: VfsVisibilityScope,
    pub target: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub target_packages: Vec<String>,
    #[serde(default = "default_true")]
    pub preserve_xattr: bool,
}

/// `[vfs]` section holding declarative EROFS overlay routing rules.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VfsSection {
    #[serde(default)]
    pub rules: Vec<VfsRuleManifest>,
}

/// Single Pure-Rust On-Device RRO definition in `[[rro.overlays]]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RroOverlayManifest {
    pub target_package: String,
    pub overlay_name: String,
    #[serde(default)]
    pub resources: BTreeMap<String, toml::Value>,
}

/// `[rro]` section.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct RroSection {
    #[serde(default)]
    pub overlays: Vec<RroOverlayManifest>,
}

/// `[props]` section for Pure-Rust `resetprop` overrides with optional anti-placebo gates.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PropsSection {
    #[serde(default)]
    pub early_boot: BTreeMap<String, String>,
    #[serde(default)]
    pub late_boot: BTreeMap<String, String>,
    #[serde(default)]
    pub require_sysfs: Vec<String>,
    #[serde(default)]
    pub require_hal: Vec<String>,
}

/// `[sepolicy]` section holding minimal `allow` rules (never `permissive`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SepolicySection {
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Optional `[tuning]` section linking declarative AURA Tune profiles (`[A23]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TuningSection {
    #[serde(default)]
    pub zram_algo: Option<String>,
    #[serde(default)]
    pub tcp_congestion: Option<String>,
    #[serde(default)]
    pub io_scheduler: Option<String>,
    #[serde(default)]
    pub uclamp_profile: Option<String>,
}

/// Metadata attached only when a module was auto-converted from a legacy Magisk/KSU ZIP.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LegacyConversionMeta {
    pub converted_from: String,
    #[serde(default)]
    pub has_shell_scripts: bool,
    #[serde(default = "default_true")]
    pub script_sandbox: bool,
    #[serde(default)]
    pub legacy_scripts: Vec<String>,
}

/// Full `aura-manifest.toml` Schema v3 representation for Systemless Modules 2.0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleManifestV3 {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_package_kind")]
    pub package_kind: String,
    #[serde(default)]
    pub slot_scope: SlotScopeV3,
    #[serde(default)]
    pub compat: CompatV3,
    #[serde(default)]
    pub vfs: VfsSection,
    #[serde(default)]
    pub rro: RroSection,
    #[serde(default)]
    pub props: PropsSection,
    #[serde(default)]
    pub sepolicy: SepolicySection,
    #[serde(default)]
    pub tuning: Option<TuningSection>,
    #[serde(default)]
    pub legacy: Option<LegacyConversionMeta>,
}

/// Validation errors for Schema v3 manifests and legacy conversions.
#[derive(Debug, Error)]
pub enum ModuleV3Error {
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("unsupported schema_version {0} (expected 3)")]
    UnsupportedVersion(u32),
    #[error("invalid module id `{0}`")]
    InvalidModuleId(String),
    #[error("invalid package_kind `{0}` (expected `systemless-module`)")]
    InvalidPackageKind(String),
    #[error("invalid VFS rule: {0}")]
    InvalidVfsRule(String),
    #[error("forbidden permissive SELinux rule: `{0}`")]
    ForbiddenPermissive(String),
    #[error("unsafe archive entry path `{0}`")]
    UnsafeArchivePath(String),
}

/// Conflict detected when two modules modify overlapping targets/scopes in overlapping slots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsConflict {
    pub target_path: String,
    pub module_a: String,
    pub module_b: String,
    pub slot_overlap: String,
    #[serde(default)]
    pub reason: String,
}

/// Legacy root manager source kind for automatic Magisk/KSU ZIP conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacySourceKind {
    Magisk,
    Ksu,
}

impl LegacySourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Magisk => "magisk",
            Self::Ksu => "ksu",
        }
    }
}

/// Output of converting a legacy Magisk/KSU module archive into a Schema v3 manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct LegacyConversionResult {
    pub manifest: ModuleManifestV3,
    pub warnings: Vec<String>,
    pub legacy_script_flagged: bool,
}

fn validate_module_id_v3(id: &str) -> Result<(), ModuleV3Error> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains("..")
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ModuleV3Error::InvalidModuleId(id.to_string()));
    }
    Ok(())
}

fn canonicalize_system_target(raw: &str) -> Result<String, ModuleV3Error> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.contains('\\')
        || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(ModuleV3Error::InvalidVfsRule(format!(
            "target `{raw}` must be a clean absolute path"
        )));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(ModuleV3Error::InvalidVfsRule(format!(
                "target `{raw}` contains forbidden relative segment"
            )));
        }
        parts.push(seg);
    }
    let canonical = format!("/{}", parts.join("/"));
    if !ALLOWED_SYSTEM_PREFIXES
        .iter()
        .any(|prefix| canonical.starts_with(prefix))
    {
        return Err(ModuleV3Error::InvalidVfsRule(format!(
            "target `{canonical}` outside allowed system prefixes"
        )));
    }
    Ok(canonical)
}

fn validate_relative_source(raw: &str) -> Result<(), ModuleV3Error> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(ModuleV3Error::InvalidVfsRule(format!(
            "source `{raw}` must be a clean relative path"
        )));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ModuleV3Error::InvalidVfsRule(format!(
                "source `{raw}` contains forbidden path segment"
            )));
        }
    }
    Ok(())
}

impl ModuleManifestV3 {
    pub fn from_toml(input: &str) -> Result<Self, ModuleV3Error> {
        let manifest: Self = toml::from_str(input)?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), ModuleV3Error> {
        if self.schema_version != MODULE_SCHEMA_VERSION_V3 {
            return Err(ModuleV3Error::UnsupportedVersion(self.schema_version));
        }
        validate_module_id_v3(&self.id)?;
        if self.package_kind != PACKAGE_KIND_SYSTEMLESS_MODULE {
            return Err(ModuleV3Error::InvalidPackageKind(self.package_kind.clone()));
        }
        let mut seen_targets = std::collections::BTreeSet::new();
        for rule in &self.vfs.rules {
            let canonical = canonicalize_system_target(&rule.target)?;
            if !seen_targets.insert(canonical.clone()) {
                return Err(ModuleV3Error::InvalidVfsRule(format!(
                    "duplicate target `{canonical}` inside module `{}`",
                    self.id
                )));
            }
            match rule.op {
                VfsRuleOp::Whiteout => {
                    if rule.source.is_some() {
                        return Err(ModuleV3Error::InvalidVfsRule(format!(
                            "whiteout rule for `{}` must not specify source",
                            rule.target
                        )));
                    }
                }
                VfsRuleOp::Replace | VfsRuleOp::Add => {
                    let src = rule.source.as_deref().ok_or_else(|| {
                        ModuleV3Error::InvalidVfsRule(format!(
                            "rule for `{}` requires source path",
                            rule.target
                        ))
                    })?;
                    validate_relative_source(src)?;
                }
            }
            if rule.scope == VfsVisibilityScope::App {
                if rule.target_packages.is_empty() {
                    return Err(ModuleV3Error::InvalidVfsRule(format!(
                        "app-scoped rule for `{}` requires target_packages",
                        rule.target
                    )));
                }
                for pkg in &rule.target_packages {
                    let p = pkg.trim();
                    if p.is_empty()
                        || p.contains('/')
                        || p.contains("..")
                        || p.contains(char::is_whitespace)
                        || !p
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
                    {
                        return Err(ModuleV3Error::InvalidVfsRule(format!(
                            "invalid target package `{pkg}` for rule `{}`",
                            rule.target
                        )));
                    }
                }
            } else if !rule.target_packages.is_empty() {
                return Err(ModuleV3Error::InvalidVfsRule(format!(
                    "target_packages is only valid for app scope (rule `{}`)",
                    rule.target
                )));
            }
        }
        for line in &self.sepolicy.allow {
            if line.to_ascii_lowercase().contains("permissive") {
                return Err(ModuleV3Error::ForbiddenPermissive(line.clone()));
            }
        }
        Ok(())
    }
}

fn scopes_conflict(a: &VfsRuleManifest, b: &VfsRuleManifest) -> bool {
    match (a.scope, b.scope) {
        (VfsVisibilityScope::ZeroTouch, _) | (_, VfsVisibilityScope::ZeroTouch) => false,
        (VfsVisibilityScope::System, _) | (_, VfsVisibilityScope::System) => true,
        (VfsVisibilityScope::App, VfsVisibilityScope::App) => a
            .target_packages
            .iter()
            .any(|p| b.target_packages.iter().any(|q| q == p)),
    }
}

fn is_strict_ancestor_dir(ancestor: &str, child: &str) -> bool {
    if ancestor == child || !child.starts_with(ancestor) {
        return false;
    }
    child.as_bytes().get(ancestor.len()) == Some(&b'/')
}

/// Detect pre-reboot target path conflicts & parent-whiteout shadowing across modules whose
/// `slot_scope` and visibility `scope` values overlap.
pub fn detect_vfs_conflicts(modules: &[ModuleManifestV3]) -> Vec<VfsConflict> {
    let mut entries: Vec<(&ModuleManifestV3, &VfsRuleManifest, String)> = Vec::new();
    let mut conflicts = Vec::new();

    for module in modules {
        for rule in &module.vfs.rules {
            let Ok(canonical_target) = canonicalize_system_target(&rule.target) else {
                continue;
            };
            if rule.scope == VfsVisibilityScope::ZeroTouch {
                continue;
            }
            for (other_mod, other_rule, other_target) in &entries {
                if other_mod.id == module.id || !module.slot_scope.overlaps(other_mod.slot_scope) {
                    continue;
                }
                if !scopes_conflict(other_rule, rule) {
                    continue;
                }
                let exact_match = other_target == &canonical_target;
                let parent_whiteout = (other_rule.op == VfsRuleOp::Whiteout
                    && is_strict_ancestor_dir(other_target, &canonical_target))
                    || (rule.op == VfsRuleOp::Whiteout
                        && is_strict_ancestor_dir(&canonical_target, other_target));
                if !exact_match && !parent_whiteout {
                    continue;
                }
                let overlap = match (other_mod.slot_scope, module.slot_scope) {
                    (SlotScopeV3::SlotA, SlotScopeV3::SlotA) => "slot_a",
                    (SlotScopeV3::SlotB, SlotScopeV3::SlotB) => "slot_b",
                    (SlotScopeV3::SlotA, SlotScopeV3::Shared)
                    | (SlotScopeV3::Shared, SlotScopeV3::SlotA) => "slot_a",
                    (SlotScopeV3::SlotB, SlotScopeV3::Shared)
                    | (SlotScopeV3::Shared, SlotScopeV3::SlotB) => "slot_b",
                    _ => "shared",
                };
                let reason = if exact_match {
                    "exact_target_overlap"
                } else {
                    "parent_whiteout_shadow"
                };
                conflicts.push(VfsConflict {
                    target_path: canonical_target.clone(),
                    module_a: other_mod.id.clone(),
                    module_b: module.id.clone(),
                    slot_overlap: overlap.to_string(),
                    reason: reason.to_string(),
                });
            }
            entries.push((module, rule, canonical_target));
        }
    }

    conflicts
}

fn sanitize_fallback_id(raw: &str) -> String {
    let cleaned: String = raw
        .trim_end_matches(".zip")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "legacy_module".to_string()
    } else {
        cleaned
    }
}

/// Automatically convert a classic Magisk / KernelSU module archive into a Zero-Touch-safe
/// Schema v3 manifest. Pure file/prop/sepolicy changes become System-Scoped VFS rules; legacy
/// shell lifecycle scripts are flagged explicitly as `LEGACY-SCRIPT` under the 3-Fail
/// Bootloop-Guard.
pub fn convert_legacy_module(
    source_kind: LegacySourceKind,
    fallback_id: &str,
    module_prop: &str,
    archive_entries: &[String],
    system_prop: Option<&str>,
    sepolicy_rule: Option<&str>,
) -> Result<LegacyConversionResult, ModuleV3Error> {
    let mut id = sanitize_fallback_id(fallback_id);
    let mut name = id.clone();
    let mut version = "1.0.0".to_string();
    let mut author = "Unknown".to_string();
    let mut description = String::new();

    for line in module_prop.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim();
            match k.trim() {
                "id" if !val.is_empty() => id = val.to_string(),
                "name" if !val.is_empty() => name = val.to_string(),
                "version" if !val.is_empty() => version = val.to_string(),
                "author" if !val.is_empty() => author = val.to_string(),
                "description" => description = val.to_string(),
                _ => {}
            }
        }
    }
    validate_module_id_v3(&id)?;

    let mut rules = Vec::new();
    let mut legacy_scripts = Vec::new();
    let mut warnings = Vec::new();

    for raw_entry in archive_entries {
        let entry = raw_entry.trim().trim_start_matches("./");
        if entry.is_empty() || entry.ends_with('/') {
            continue;
        }
        if entry.starts_with('/')
            || entry.contains('\\')
            || entry.contains('\0')
            || entry.split('/').any(|s| s == "..")
        {
            return Err(ModuleV3Error::UnsafeArchivePath(raw_entry.clone()));
        }

        if LEGACY_SHELL_SCRIPTS.contains(&entry) {
            legacy_scripts.push(entry.to_string());
            continue;
        }

        if LEGACY_PARTITION_PREFIXES
            .iter()
            .any(|prefix| entry.starts_with(prefix))
        {
            if let Some(dir_path) = entry.strip_suffix("/.replace") {
                let target = canonicalize_system_target(&format!("/{dir_path}"))?;
                rules.push(VfsRuleManifest {
                    op: VfsRuleOp::Whiteout,
                    scope: VfsVisibilityScope::System,
                    target,
                    source: None,
                    target_packages: Vec::new(),
                    preserve_xattr: true,
                });
            } else {
                let target = canonicalize_system_target(&format!("/{entry}"))?;
                rules.push(VfsRuleManifest {
                    op: VfsRuleOp::Replace,
                    scope: VfsVisibilityScope::System,
                    target,
                    source: Some(entry.to_string()),
                    target_packages: Vec::new(),
                    preserve_xattr: true,
                });
            }
        }
    }

    let mut late_boot = BTreeMap::new();
    if let Some(prop_text) = system_prop {
        for line in prop_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                if !key.is_empty() {
                    late_boot.insert(key.to_string(), v.trim().to_string());
                }
            }
        }
    }

    let mut sepolicy_allow = Vec::new();
    if let Some(pol_text) = sepolicy_rule {
        for line in pol_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.to_ascii_lowercase().contains("permissive") {
                return Err(ModuleV3Error::ForbiddenPermissive(trimmed.to_string()));
            }
            sepolicy_allow.push(trimmed.to_string());
        }
    }

    let legacy_script_flagged = !legacy_scripts.is_empty();
    if legacy_script_flagged {
        warnings.push(format!(
            "LEGACY-SCRIPT: contains {} shell script(s) ({}) — runs sandboxed under 3-Fail Bootloop-Guard",
            legacy_scripts.len(),
            legacy_scripts.join(", ")
        ));
    }

    let manifest = ModuleManifestV3 {
        schema_version: MODULE_SCHEMA_VERSION_V3,
        id,
        name,
        version,
        author,
        description,
        package_kind: PACKAGE_KIND_SYSTEMLESS_MODULE.to_string(),
        slot_scope: SlotScopeV3::Shared,
        compat: CompatV3::default(),
        vfs: VfsSection { rules },
        rro: RroSection::default(),
        props: PropsSection {
            late_boot,
            ..Default::default()
        },
        sepolicy: SepolicySection {
            allow: sepolicy_allow,
        },
        tuning: None,
        legacy: Some(LegacyConversionMeta {
            converted_from: source_kind.as_str().to_string(),
            has_shell_scripts: legacy_script_flagged,
            script_sandbox: true,
            legacy_scripts,
        }),
    };
    manifest.validate()?;

    Ok(LegacyConversionResult {
        manifest,
        warnings,
        legacy_script_flagged,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_schema_v3_manifest() {
        let raw = r#"
schema_version = 3
id = "dev.ice.aura.audio"
name = "AURA Audio Tuning"
version = "1.0.0"
author = "DEV-ICE"
package_kind = "systemless-module"
slot_scope = "shared"

[compat]
min_api = 33
allowed_abis = ["arm64-v8a"]
min_kmi = "android15-6.6"
require_unlocked_bl = false

[[vfs.rules]]
op = "replace"
scope = "system"
target = "/vendor/etc/mixer_paths.xml"
source = "files/mixer_paths.xml"
preserve_xattr = true

[[vfs.rules]]
op = "whiteout"
scope = "system"
target = "/product/app/BloatApp"

[[rro.overlays]]
target_package = "com.android.systemui"
overlay_name = "AuraCompactQs"

[rro.overlays.resources]
quick_settings_num_columns = 3

[props]
early_boot = { "ro.config.media_vol_steps" = "100" }
require_sysfs = ["/sys/class/power_supply/battery"]

[sepolicy]
allow = ["allow aurad system_file file { read open }"]

[tuning]
zram_algo = "zstd"
tcp_congestion = "bbr"
"#;
        let m = ModuleManifestV3::from_toml(raw).unwrap();
        assert_eq!(m.schema_version, 3);
        assert_eq!(m.vfs.rules.len(), 2);
        assert_eq!(m.rro.overlays.len(), 1);
        assert_eq!(m.tuning.unwrap().zram_algo.as_deref(), Some("zstd"));
    }

    #[test]
    fn rejects_invalid_v3_fields_and_permissive_sepolicy() {
        let bad_ver = r#"
schema_version = 2
id = "bad"
name = "Bad"
version = "1.0"
"#;
        assert!(matches!(
            ModuleManifestV3::from_toml(bad_ver),
            Err(ModuleV3Error::UnsupportedVersion(2))
        ));

        let bad_pol = r#"
schema_version = 3
id = "bad_pol"
name = "Bad Pol"
version = "1.0"

[sepolicy]
allow = ["permissive aurad"]
"#;
        assert!(matches!(
            ModuleManifestV3::from_toml(bad_pol),
            Err(ModuleV3Error::ForbiddenPermissive(_))
        ));

        let bad_app_scope = r#"
schema_version = 3
id = "bad_app"
name = "Bad App"
version = "1.0"

[[vfs.rules]]
op = "replace"
scope = "app"
target = "/vendor/etc/test.xml"
source = "files/test.xml"
"#;
        assert!(ModuleManifestV3::from_toml(bad_app_scope).is_err());
    }

    #[test]
    fn detects_vfs_conflicts_respecting_slot_scope() {
        let make = |id: &str, slot: SlotScopeV3| ModuleManifestV3 {
            schema_version: 3,
            id: id.into(),
            name: id.into(),
            version: "1.0".into(),
            author: String::new(),
            description: String::new(),
            package_kind: PACKAGE_KIND_SYSTEMLESS_MODULE.into(),
            slot_scope: slot,
            compat: CompatV3::default(),
            vfs: VfsSection {
                rules: vec![VfsRuleManifest {
                    op: VfsRuleOp::Replace,
                    scope: VfsVisibilityScope::System,
                    target: "/vendor//etc/mixer_paths.xml".into(),
                    source: Some("files/mixer.xml".into()),
                    target_packages: vec![],
                    preserve_xattr: true,
                }],
            },
            rro: RroSection::default(),
            props: PropsSection::default(),
            sepolicy: SepolicySection::default(),
            tuning: None,
            legacy: None,
        };

        // Disjoint slots A vs B do NOT conflict.
        let disjoint = vec![
            make("mod_a", SlotScopeV3::SlotA),
            make("mod_b", SlotScopeV3::SlotB),
        ];
        assert!(detect_vfs_conflicts(&disjoint).is_empty());

        // Shared overlaps SlotA -> conflict reported.
        let overlap = vec![
            make("mod_shared", SlotScopeV3::Shared),
            make("mod_a", SlotScopeV3::SlotA),
        ];
        let hits = detect_vfs_conflicts(&overlap);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].target_path, "/vendor/etc/mixer_paths.xml");
        assert_eq!(hits[0].slot_overlap, "slot_a");
    }

    #[test]
    fn converts_legacy_magisk_and_ksu_modules_with_script_flagging() {
        let prop = "id=clean_audio\nname=Clean Audio\nversion=2.1\nauthor=Modder\n";
        let entries = vec![
            "module.prop".into(),
            "vendor/etc/mixer_paths.xml".into(),
            "product/app/OldApp/.replace".into(),
        ];
        let pure = convert_legacy_module(
            LegacySourceKind::Ksu,
            "clean_audio.zip",
            prop,
            &entries,
            Some("ro.config.media_vol_steps=100\n"),
            Some("allow audioserver vendor_configs_file file read\n"),
        )
        .unwrap();
        assert!(!pure.legacy_script_flagged);
        assert!(pure.warnings.is_empty());
        assert_eq!(pure.manifest.vfs.rules.len(), 2);
        assert_eq!(pure.manifest.vfs.rules[1].op, VfsRuleOp::Whiteout);
        assert_eq!(pure.manifest.vfs.rules[1].target, "/product/app/OldApp");
        assert_eq!(
            pure.manifest
                .props
                .late_boot
                .get("ro.config.media_vol_steps")
                .map(String::as_str),
            Some("100")
        );

        let with_script = convert_legacy_module(
            LegacySourceKind::Magisk,
            "scripted.zip",
            "id=scripted_mod\nname=Scripted\nversion=1.0\n",
            &["module.prop".into(), "service.sh".into()],
            None,
            None,
        )
        .unwrap();
        assert!(with_script.legacy_script_flagged);
        assert!(with_script.warnings[0].starts_with("LEGACY-SCRIPT:"));
        assert!(with_script.manifest.legacy.unwrap().script_sandbox);

        // Traversal rejected.
        assert!(
            convert_legacy_module(
                LegacySourceKind::Magisk,
                "evil.zip",
                "id=evil\n",
                &["../evil".into()],
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn scope_aware_whiteout_shadowing_and_duplicate_validation() {
        let make_rule = |op: VfsRuleOp, scope: VfsVisibilityScope, target: &str, pkgs: &[&str]| {
            VfsRuleManifest {
                op,
                scope,
                target: target.into(),
                source: if op == VfsRuleOp::Whiteout {
                    None
                } else {
                    Some("files/a".into())
                },
                target_packages: pkgs.iter().map(|s| (*s).to_string()).collect(),
                preserve_xattr: true,
            }
        };
        let make_mod =
            |id: &str, slot: SlotScopeV3, rules: Vec<VfsRuleManifest>| ModuleManifestV3 {
                schema_version: 3,
                id: id.into(),
                name: id.into(),
                version: "1.0".into(),
                author: String::new(),
                description: String::new(),
                package_kind: PACKAGE_KIND_SYSTEMLESS_MODULE.into(),
                slot_scope: slot,
                compat: CompatV3::default(),
                vfs: VfsSection { rules },
                rro: RroSection::default(),
                props: PropsSection::default(),
                sepolicy: SepolicySection::default(),
                tuning: None,
                legacy: None,
            };

        // 1. Same dir REPLACE + ADD + WHITEOUT coexist cleanly across modules
        let coex = vec![
            make_mod(
                "m_sys",
                SlotScopeV3::Shared,
                vec![
                    make_rule(
                        VfsRuleOp::Replace,
                        VfsVisibilityScope::System,
                        "/system/etc/d/a.conf",
                        &[],
                    ),
                    make_rule(
                        VfsRuleOp::Add,
                        VfsVisibilityScope::System,
                        "/system/etc/d/b.conf",
                        &[],
                    ),
                ],
            ),
            make_mod(
                "m_wo",
                SlotScopeV3::SlotA,
                vec![make_rule(
                    VfsRuleOp::Whiteout,
                    VfsVisibilityScope::System,
                    "/system/etc/d/c.conf",
                    &[],
                )],
            ),
        ];
        assert!(detect_vfs_conflicts(&coex).is_empty());

        // 2. Disjoint App-scoped rules on the SAME target do NOT conflict
        let disjoint_apps = vec![
            make_mod(
                "app1",
                SlotScopeV3::Shared,
                vec![make_rule(
                    VfsRuleOp::Replace,
                    VfsVisibilityScope::App,
                    "/vendor/etc/x.xml",
                    &["com.a"],
                )],
            ),
            make_mod(
                "app2",
                SlotScopeV3::Shared,
                vec![make_rule(
                    VfsRuleOp::Replace,
                    VfsVisibilityScope::App,
                    "/vendor/etc/x.xml",
                    &["com.b"],
                )],
            ),
        ];
        assert!(detect_vfs_conflicts(&disjoint_apps).is_empty());

        // 3. Overlapping App-scoped rules DO conflict
        let overlap_apps = vec![
            make_mod(
                "app1",
                SlotScopeV3::Shared,
                vec![make_rule(
                    VfsRuleOp::Replace,
                    VfsVisibilityScope::App,
                    "/vendor/etc/x.xml",
                    &["com.a", "com.shared"],
                )],
            ),
            make_mod(
                "app2",
                SlotScopeV3::Shared,
                vec![make_rule(
                    VfsRuleOp::Replace,
                    VfsVisibilityScope::App,
                    "/vendor/etc/x.xml",
                    &["com.shared"],
                )],
            ),
        ];
        let hits = detect_vfs_conflicts(&overlap_apps);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].reason, "exact_target_overlap");

        // 4. Parent-whiteout shadowing child Add/Replace detected
        let shadow = vec![
            make_mod(
                "wo_parent",
                SlotScopeV3::Shared,
                vec![make_rule(
                    VfsRuleOp::Whiteout,
                    VfsVisibilityScope::System,
                    "/system/etc/dir",
                    &[],
                )],
            ),
            make_mod(
                "child_add",
                SlotScopeV3::Shared,
                vec![make_rule(
                    VfsRuleOp::Add,
                    VfsVisibilityScope::System,
                    "/system/etc/dir/sub.conf",
                    &[],
                )],
            ),
        ];
        let sh = detect_vfs_conflicts(&shadow);
        assert_eq!(sh.len(), 1);
        assert_eq!(sh[0].reason, "parent_whiteout_shadow");

        // 5. Intra-module duplicate canonical targets & bad target_packages rejected
        let dup = make_mod(
            "dup",
            SlotScopeV3::Shared,
            vec![
                make_rule(
                    VfsRuleOp::Replace,
                    VfsVisibilityScope::System,
                    "/system/etc/a.conf",
                    &[],
                ),
                make_rule(
                    VfsRuleOp::Add,
                    VfsVisibilityScope::System,
                    "/system//etc/a.conf",
                    &[],
                ),
            ],
        );
        assert!(dup.validate().is_err());

        let bad_pkg = make_mod(
            "bad_pkg",
            SlotScopeV3::Shared,
            vec![make_rule(
                VfsRuleOp::Replace,
                VfsVisibilityScope::App,
                "/system/etc/a.conf",
                &["../evil"],
            )],
        );
        assert!(bad_pkg.validate().is_err());

        let sys_with_pkgs = make_mod(
            "sys_pkgs",
            SlotScopeV3::Shared,
            vec![make_rule(
                VfsRuleOp::Replace,
                VfsVisibilityScope::System,
                "/system/etc/a.conf",
                &["com.a"],
            )],
        );
        assert!(sys_with_pkgs.validate().is_err());
    }
}
