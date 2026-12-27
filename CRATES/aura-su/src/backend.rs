use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use aura_core::{
    AppEntry, BadgeTone, ExecutionContext, InstalledModule, RebootRequirement, RootCapabilities,
    RootFamily, RootVariant, SETTINGS_SCHEMA_VERSION, SettingApplyResult, SettingAvailability,
    SettingControl, SettingGroup, SettingItem, SettingSchema, SettingValue,
};

use crate::adapters::{
    APatchBackend, AuraSuBackend, KernelSuBackend, MagiskBackend, RecoveryBackend,
};
use crate::error::{RootError, RootResult};
use crate::ipc::AURAD_STATE_PATH;
use crate::kmi::detect_kmi_with_fallback;
use crate::legacy::detect_legacy_managers;
use crate::modules;
use crate::sys::SysEnv;
use crate::takeover::TakeoverState;

/// Unified interface implemented by every root family adapter and offline recovery mode.
pub trait RootBackend: Send + Sync {
    fn capabilities(&self) -> &RootCapabilities;

    fn settings_schema(&self, sys: &dyn SysEnv, ctx: ExecutionContext)
    -> RootResult<SettingSchema>;

    fn apply_setting(
        &self,
        sys: &dyn SysEnv,
        ctx: ExecutionContext,
        key: &str,
        value: SettingValue,
    ) -> RootResult<SettingApplyResult>;

    fn list_modules(&self, sys: &dyn SysEnv) -> RootResult<Vec<InstalledModule>> {
        modules::list_modules(sys)
    }
}

/// Automatically probes the active root environment and selects the appropriate `RootBackend`.
pub fn probe_backend(sys: &dyn SysEnv, ctx: ExecutionContext) -> Box<dyn RootBackend> {
    let active_slot = detect_active_slot(sys);
    let (kmi_string, is_gki2) = match detect_kmi_with_fallback(sys, None) {
        Ok(info) => (Some(info.kmi), info.is_gki2),
        Err(_) => (None, false),
    };
    let supports_ab_inactive_slot = !active_slot.is_empty();

    if ctx == ExecutionContext::CustomRecovery {
        let mut caps = probe_offline_capabilities(sys);
        caps.kmi_string = kmi_string;
        caps.is_gki2 = is_gki2;
        caps.supports_ab_inactive_slot = supports_ab_inactive_slot;
        caps.supports_live_boot_patch = true;
        return Box::new(RecoveryBackend::new(caps));
    }

    if let Some(mut caps) = probe_aura_su(sys) {
        if caps.kmi_string.is_none() {
            caps.kmi_string = kmi_string;
        }
        caps.is_gki2 = is_gki2 || caps.kmi_string.is_some();
        caps.supports_ab_inactive_slot = supports_ab_inactive_slot;
        caps.supports_live_boot_patch = true;
        return Box::new(AuraSuBackend::new(caps));
    }

    if let Some(mut caps) = probe_kernelsu(sys) {
        caps.kmi_string = kmi_string;
        caps.is_gki2 = is_gki2;
        caps.supports_ab_inactive_slot = supports_ab_inactive_slot;
        caps.supports_live_boot_patch = true;
        return Box::new(KernelSuBackend::new(caps));
    }

    if let Some(mut caps) = probe_apatch(sys) {
        caps.kmi_string = kmi_string;
        caps.is_gki2 = is_gki2;
        caps.supports_ab_inactive_slot = supports_ab_inactive_slot;
        caps.supports_live_boot_patch = true;
        return Box::new(APatchBackend::new(caps));
    }

    if let Some(mut caps) = probe_magisk(sys) {
        caps.kmi_string = kmi_string;
        caps.is_gki2 = is_gki2;
        caps.supports_ab_inactive_slot = supports_ab_inactive_slot;
        caps.supports_live_boot_patch = true;
        return Box::new(MagiskBackend::new(caps));
    }

    let caps = RootCapabilities {
        family: Some(RootFamily::None),
        variant: Some(RootVariant::Unrooted),
        version_name: "Unrooted".into(),
        version_code: 0,
        kmi_string,
        is_gki2,
        supports_ab_inactive_slot,
        supports_live_boot_patch: false,
        ..RootCapabilities::default()
    };
    Box::new(RecoveryBackend::new(caps))
}

fn probe_offline_capabilities(sys: &dyn SysEnv) -> RootCapabilities {
    if sys.is_file(Path::new("/data/adb/aura/su.key"))
        || sys.is_file(Path::new("/data/adb/aura/bin/aura-init"))
    {
        return RootCapabilities {
            family: Some(RootFamily::AuraSu),
            variant: Some(RootVariant::RecoveryOffline),
            version_name: "AURA-SU (Recovery Offline)".into(),
            supports_default_unmount: true,
            supports_app_profiles: true,
            ..RootCapabilities::default()
        };
    }
    if sys.is_file(Path::new("/data/adb/magisk.db")) {
        return RootCapabilities {
            family: Some(RootFamily::Magisk),
            variant: Some(RootVariant::RecoveryOffline),
            version_name: "Magisk (Recovery Offline)".into(),
            supports_boot_backup_sha1: true,
            ..RootCapabilities::default()
        };
    }
    if sys.is_dir(Path::new("/data/adb/ksu")) {
        return RootCapabilities {
            family: Some(RootFamily::KernelSu),
            variant: Some(RootVariant::RecoveryOffline),
            version_name: "KernelSU (Recovery Offline)".into(),
            ..RootCapabilities::default()
        };
    }
    if sys.is_dir(Path::new("/data/adb/ap")) {
        return RootCapabilities {
            family: Some(RootFamily::APatch),
            variant: Some(RootVariant::RecoveryOffline),
            version_name: "APatch (Recovery Offline)".into(),
            supports_superkey: true,
            supports_kpm: true,
            ..RootCapabilities::default()
        };
    }
    RootCapabilities {
        family: Some(RootFamily::None),
        variant: Some(RootVariant::RecoveryOffline),
        version_name: "Recovery Offline".into(),
        ..RootCapabilities::default()
    }
}

fn probe_aura_su(sys: &dyn SysEnv) -> Option<RootCapabilities> {
    #[derive(serde::Deserialize)]
    struct UapiLiveInfo {
        #[serde(default)]
        authenticated: bool,
        #[serde(default)]
        kmi: Option<String>,
    }

    let uapi = sys
        .read_to_string(Path::new("/data/adb/aura/uapi_live.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<UapiLiveInfo>(&raw).ok());

    let lkm_present = sys.is_dir(Path::new("/sys/module/aura_su"))
        || sys.is_file(Path::new("/sys/module/aura_su/parameters/kmi"));
    let uapi_auth = uapi.as_ref().is_some_and(|u| u.authenticated);

    if !lkm_present && !uapi_auth {
        return None;
    }

    let kmi_string = uapi
        .as_ref()
        .and_then(|u| u.kmi.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let ver = crate::updater::detect_installed_aura_version(sys, aura_core::aura_build_version());
    let version_name = format!("AURA-SU {ver}");

    Some(RootCapabilities {
        family: Some(RootFamily::AuraSu),
        variant: Some(RootVariant::AuraSuNative),
        version_name,
        version_code: 100,
        supports_default_unmount: true,
        supports_app_profiles: true,
        supports_live_boot_patch: true,
        kmi_string,
        ..RootCapabilities::default()
    })
}

fn probe_magisk(sys: &dyn SysEnv) -> Option<RootCapabilities> {
    let ver_out = sys.run("magisk", &["-v"]).ok()?;
    if !ver_out.success() {
        return None;
    }
    let ver_name = ver_out.stdout.trim().to_string();
    let lower = ver_name.to_ascii_lowercase();
    let variant = if lower.contains("kitsune") || lower.contains("delta") {
        RootVariant::KitsuneMask
    } else if lower.contains("alpha") {
        RootVariant::MagiskAlpha
    } else if lower.contains("canary") {
        RootVariant::MagiskCanary
    } else {
        RootVariant::MagiskOfficial
    };

    let version_code = sys
        .run("magisk", &["-V"])
        .ok()
        .and_then(|o| {
            if o.success() {
                o.stdout.trim().parse::<u64>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);

    Some(RootCapabilities {
        family: Some(RootFamily::Magisk),
        variant: Some(variant),
        version_name: ver_name,
        version_code,
        supports_zygisk: true,
        supports_denylist: true,
        supports_sulist_magiskhide: variant == RootVariant::KitsuneMask,
        supports_boot_backup_sha1: true,
        ..RootCapabilities::default()
    })
}

/// Resolve the `ksud` binary path from canonical KernelSU locations, falling back to `"ksud"`.
pub fn resolve_ksud_binary(sys: &dyn SysEnv) -> String {
    for cand in crate::temp_root::KSUD_SEARCH_PATHS {
        if sys.is_file(Path::new(cand)) {
            return (*cand).to_string();
        }
    }
    "ksud".to_string()
}

fn probe_kernelsu(sys: &dyn SysEnv) -> Option<RootCapabilities> {
    let ksud = resolve_ksud_binary(sys);
    let out = sys
        .run(&ksud, &["-V"])
        .ok()
        .filter(|o| o.success())
        .or_else(|| sys.run(&ksud, &["--version"]).ok().filter(|o| o.success()))?;

    let ver_name = out.stdout.trim().to_string();
    let lower = ver_name.to_ascii_lowercase();
    let variant = if lower.contains("sukisu") || lower.contains("ultra") {
        RootVariant::SukiSuUltra
    } else if lower.contains("next") {
        RootVariant::KernelSuNext
    } else {
        RootVariant::KernelSuOfficial
    };

    let (susfs_detected, susfs_version) = probe_susfs(sys);

    Some(RootCapabilities {
        family: Some(RootFamily::KernelSu),
        variant: Some(variant),
        version_name: ver_name,
        version_code: parse_digits_u64(out.stdout.trim()),
        supports_default_unmount: true,
        supports_app_profiles: true,
        supports_metamodule_mount_mode: true,
        susfs_detected,
        susfs_version,
        ..RootCapabilities::default()
    })
}

fn probe_susfs(sys: &dyn SysEnv) -> (bool, Option<String>) {
    let ksud = resolve_ksud_binary(sys);
    if let Ok(out) = sys.run(&ksud, &["susfs", "version"])
        && out.success()
        && !out.stdout.trim().is_empty()
    {
        return (true, Some(out.stdout.trim().to_string()));
    }
    if let Ok(raw) = sys.read_to_string(Path::new("/proc/susfs_version"))
        && !raw.trim().is_empty()
    {
        return (true, Some(raw.trim().to_string()));
    }
    if sys.is_dir(Path::new("/sys/kernel/susfs")) {
        return (true, Some("active".into()));
    }
    (false, None)
}

fn probe_apatch(sys: &dyn SysEnv) -> Option<RootCapabilities> {
    let apd_out = sys
        .run("apd", &["-V"])
        .ok()
        .filter(|o| o.success())
        .or_else(|| sys.run("kpatch", &["-v"]).ok().filter(|o| o.success()))?;

    let ver_name = apd_out.stdout.trim().to_string();
    Some(RootCapabilities {
        family: Some(RootFamily::APatch),
        variant: Some(RootVariant::APatch),
        version_name: ver_name.clone(),
        version_code: parse_digits_u64(&ver_name),
        supports_superkey: true,
        supports_kpm: true,
        supports_apatch_exclude: true,
        ..RootCapabilities::default()
    })
}

fn parse_digits_u64(s: &str) -> u64 {
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().unwrap_or(0)
}

/// Resolves the active Android slot suffix (`_a`, `_b`, or `""` for A-only) using
/// authoritative kernel sources first (`/proc/cmdline` -> `/proc/bootconfig` -> `getprop`).
pub fn detect_active_slot(sys: &dyn SysEnv) -> String {
    if let Ok(cmdline) = sys.read_to_string(Path::new("/proc/cmdline")) {
        for key in ["androidboot.slot_suffix=", "androidboot.slot="] {
            if let Some(after) = cmdline.split(key).nth(1)
                && let Some(token) = after.split_whitespace().next()
                && let Some(slot) = normalize_slot_value(token)
            {
                return slot;
            }
        }
    }

    if let Ok(bootconfig) = sys.read_to_string(Path::new("/proc/bootconfig")) {
        for line in bootconfig.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                if key == "androidboot.slot_suffix" || key == "androidboot.slot" {
                    let val = v.trim();
                    if let Some(slot) = normalize_slot_value(val) {
                        return slot;
                    }
                }
            }
        }
    }

    if let Ok(out) = sys.run("getprop", &["ro.boot.slot_suffix"])
        && out.success()
        && let Some(slot) = normalize_slot_value(&out.stdout)
    {
        return slot;
    }

    if let Ok(out) = sys.run("getprop", &["ro.boot.slot"])
        && out.success()
        && let Some(slot) = normalize_slot_value(&out.stdout)
    {
        return slot;
    }

    String::new()
}

fn normalize_slot_value(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim()
        .to_ascii_lowercase();
    match trimmed.as_str() {
        "" => None,
        "normal" => Some(String::new()),
        "a" | "_a" | "slot_a" => Some("_a".to_string()),
        "b" | "_b" | "slot_b" => Some("_b".to_string()),
        other => {
            if other.starts_with('_') {
                Some(other.to_string())
            } else {
                Some(format!("_{other}"))
            }
        }
    }
}

pub(crate) fn ensure_context_allows(
    ctx: ExecutionContext,
    availability: SettingAvailability,
    key: &str,
) -> RootResult<()> {
    if !availability.is_interactive_in(ctx) {
        return Err(RootError::UnsupportedInContext {
            key: key.to_string(),
        });
    }
    Ok(())
}

pub(crate) fn build_boot_patch_group(sys: &dyn SysEnv, caps: &RootCapabilities) -> SettingGroup {
    let slot = detect_active_slot(sys);
    let slot_label = if slot.is_empty() {
        "A-Only (none)".to_string()
    } else {
        slot
    };
    let kmi_label = caps
        .kmi_string
        .clone()
        .unwrap_or_else(|| "Unknown / Non-GKI".into());

    SettingGroup {
        id: "root.boot_patch".into(),
        title: "Boot Image Patcher & A/B Slot".into(),
        eyebrow: "PARTITION DISPATCH".into(),
        items: vec![
            SettingItem {
                key: "root.slot.active".into(),
                title: "Active Slot".into(),
                description: "Detected Android boot slot suffix (`_a`, `_b`, or A-Only).".into(),
                control: SettingControl::ReadOnlyBadge {
                    value: slot_label,
                    tone: BadgeTone::Info,
                },
                availability: SettingAvailability::Available,
                reboot: RebootRequirement::None,
            },
            SettingItem {
                key: "root.kmi".into(),
                title: "Kernel Module Interface (KMI)".into(),
                description: "Authoritative KMI string & GKI 2.0 classification.".into(),
                control: SettingControl::ReadOnlyBadge {
                    value: if caps.is_gki2 {
                        format!("{kmi_label} (GKI 2.0)")
                    } else {
                        kmi_label
                    },
                    tone: if caps.is_gki2 {
                        BadgeTone::Success
                    } else {
                        BadgeTone::Neutral
                    },
                },
                availability: SettingAvailability::Available,
                reboot: RebootRequirement::None,
            },
            SettingItem {
                key: "root.boot_patch.launch".into(),
                title: "Launch Boot Image Patcher".into(),
                description: "Patch active or inactive OTA slot / custom boot image.".into(),
                control: SettingControl::Action {
                    button_label: "Open Boot Patcher".into(),
                    destructive: false,
                    confirm_prompt: None,
                },
                availability: SettingAvailability::Available,
                reboot: RebootRequirement::Recommended,
            },
            SettingItem {
                key: "root.install.execute".into(),
                title: "Install / Flash Root via AURA".into(),
                description: "Patch boot image, embed AURA runtime, install AURA Launcher Icon & replace other root manager apps.".into(),
                control: SettingControl::Action {
                    button_label: "Install Root & Activate AURA".into(),
                    destructive: true,
                    confirm_prompt: Some(
                        "Patch boot image, place AURA Launcher Icon, and replace other root manager apps?".into(),
                    ),
                },
                availability: SettingAvailability::Available,
                reboot: RebootRequirement::Required,
            },
        ],
    }
}

pub(crate) fn build_takeover_group(sys: &dyn SysEnv) -> SettingGroup {
    let sole_manager = sys
        .read_to_string(Path::new(AURAD_STATE_PATH))
        .ok()
        .and_then(|raw| serde_json::from_str::<TakeoverState>(&raw).ok())
        .is_some_and(|st| st.sole_manager);
    let legacy = detect_legacy_managers(sys);
    let native_aura_su = probe_aura_su(sys).is_some();
    let trigger_present = crate::runtime_install::load_trigger_config(sys).is_some()
        || sys.is_file(Path::new("/data/adb/aura/trigger.json"));

    let mut include_replace_action = true;
    let (status_label, status_tone) = if native_aura_su && legacy.is_empty() {
        if trigger_present {
            include_replace_action = false;
            (
                "AURA-SU Native Sole Manager Active (Launcher Icon Ready)".to_string(),
                BadgeTone::Success,
            )
        } else {
            (
                "AURA-SU Native Active (Launcher Icon Pending)".to_string(),
                BadgeTone::Info,
            )
        }
    } else if sole_manager && legacy.is_empty() {
        (
            "AURA Sole Manager Active (Launcher Icon Ready)".to_string(),
            BadgeTone::Success,
        )
    } else if !legacy.is_empty() {
        let names: Vec<&str> = legacy.iter().map(|e| e.package_name.as_str()).collect();
        (
            format!("Co-existing with: {} (Launcher Icon Off)", names.join(", ")),
            BadgeTone::Info,
        )
    } else {
        (
            "Companion Mode (No Launcher Icon)".to_string(),
            BadgeTone::Neutral,
        )
    };

    let mut items = vec![SettingItem {
        key: "aura.takeover.status".into(),
        title: "AURA Manager Status".into(),
        description:
            "Shows whether AURA runs as companion or sole root manager with Launcher Icon.".into(),
        control: SettingControl::ReadOnlyBadge {
            value: status_label,
            tone: status_tone,
        },
        availability: SettingAvailability::Available,
        reboot: RebootRequirement::None,
    }];
    if include_replace_action {
        items.push(SettingItem {
            key: "aura.takeover.replace_managers".into(),
            title: "Replace Android Root Manager Apps".into(),
            description:
                "Uninstalls Magisk/KernelSU/Next/SukiSU/APatch apps, verifies aurad, and installs the AURA Launcher Icon."
                    .into(),
            control: SettingControl::Action {
                button_label: "Replace Root Apps & Add Icon".into(),
                destructive: true,
                confirm_prompt: Some(
                    "Uninstall all other root manager apps (Magisk/KSU/APatch) and install the AURA Launcher Icon?".into(),
                ),
            },
            availability: SettingAvailability::BootmodeOnly,
            reboot: RebootRequirement::Recommended,
        });
    }

    SettingGroup {
        id: "root.manager_takeover".into(),
        title: "Standalone Root Manager & Launcher".into(),
        eyebrow: "AURA MANAGER TAKEOVER".into(),
        items,
    }
}

pub(crate) fn schema_envelope(
    ctx: ExecutionContext,
    caps: &RootCapabilities,
    groups: Vec<SettingGroup>,
) -> SettingSchema {
    SettingSchema {
        schema_version: SETTINGS_SCHEMA_VERSION,
        context: ctx,
        capabilities: caps.clone(),
        pending_reboot: false,
        groups,
    }
}

/// Reads installed package names and UIDs from `/data/system/packages.list` or `pm list packages`.
pub(crate) fn list_installed_apps(
    sys: &dyn SysEnv,
    selected: &BTreeSet<String>,
    profile_summaries: &BTreeMap<String, String>,
) -> Vec<AppEntry> {
    let mut entries = BTreeMap::<String, AppEntry>::new();

    if let Ok(raw) = sys.read_to_string(Path::new("/data/system/packages.list")) {
        for line in raw.lines() {
            let mut cols = line.split_whitespace();
            let Some(pkg) = cols.next() else {
                continue;
            };
            let uid = cols
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(10000);
            let is_system = uid < 10000;
            entries.insert(
                pkg.to_string(),
                AppEntry {
                    package_name: pkg.to_string(),
                    uid,
                    label: pkg.to_string(),
                    is_system,
                    selected: selected.contains(pkg),
                    profile_summary: profile_summaries.get(pkg).cloned(),
                },
            );
        }
    } else if let Ok(out) = sys.run("pm", &["list", "packages"])
        && out.success()
    {
        for line in out.stdout.lines() {
            if let Some(pkg) = line.trim().strip_prefix("package:")
                && !pkg.is_empty()
            {
                entries.insert(
                    pkg.to_string(),
                    AppEntry {
                        package_name: pkg.to_string(),
                        uid: 10000,
                        label: pkg.to_string(),
                        is_system: false,
                        selected: selected.contains(pkg),
                        profile_summary: profile_summaries.get(pkg).cloned(),
                    },
                );
            }
        }
    }

    // Ensure selected packages absent from packages.list still appear accurately
    for pkg in selected {
        entries.entry(pkg.clone()).or_insert_with(|| AppEntry {
            package_name: pkg.clone(),
            uid: 10000,
            label: pkg.clone(),
            is_system: false,
            selected: true,
            profile_summary: profile_summaries.get(pkg).cloned(),
        });
    }

    entries.into_values().collect()
}

pub(crate) fn apply_boot_patch_trigger(
    sys: &dyn SysEnv,
    caps: &RootCapabilities,
    key: &str,
    value: &SettingValue,
) -> Option<RootResult<SettingApplyResult>> {
    if key != "root.boot_patch.launch" {
        return None;
    }
    match value {
        SettingValue::Trigger => {
            let msg = match caps.family {
                Some(family) if family != RootFamily::None => {
                    match crate::boot_patch::inspect_boot_target(sys, family, None) {
                        Ok(target) => {
                            let kmi_part = target
                                .kmi
                                .as_ref()
                                .map(|k| format!(", KMI {}", k.kmi))
                                .unwrap_or_default();
                            format!(
                                "Boot target ready: {} ({}{})",
                                target.partition_name,
                                target.block_device.display(),
                                kmi_part
                            )
                        }
                        Err(_) => "Boot image patcher target inspection ready".into(),
                    }
                }
                _ => "Boot image patcher target inspection ready".into(),
            };
            Some(Ok(SettingApplyResult {
                key: key.into(),
                applied: true,
                requires_reboot: false,
                message: msg,
                updated_schema: None,
            }))
        }
        _ => Some(Err(RootError::InvalidSetting {
            key: key.into(),
            reason: "expected Trigger value".into(),
        })),
    }
}

#[cfg(test)]
mod slot_tests {
    use super::*;
    use crate::sys::{CommandOutput, MockSys};

    #[test]
    fn detect_active_slot_prefers_cmdline_and_bootconfig_over_getprop() {
        let sys_bc = MockSys::new()
            .with_file(
                "/proc/bootconfig",
                "androidboot.slot_suffix = \"_b\"\nandroidboot.verifiedbootstate = \"yellow\"\n",
            )
            .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"));
        assert_eq!(detect_active_slot(&sys_bc), "_b");

        let sys_cmd = MockSys::new()
            .with_file("/proc/cmdline", "foo=1 androidboot.slot=a bar=2")
            .with_file("/proc/bootconfig", "androidboot.slot_suffix = \"_b\"\n")
            .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_b"));
        assert_eq!(detect_active_slot(&sys_cmd), "_a");

        let sys_prop = MockSys::new().with_command(
            "getprop",
            &["ro.boot.slot_suffix"],
            CommandOutput::ok("_b"),
        );
        assert_eq!(detect_active_slot(&sys_prop), "_b");
    }
}
