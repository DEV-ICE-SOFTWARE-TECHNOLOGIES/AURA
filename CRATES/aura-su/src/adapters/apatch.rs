use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use aura_core::{
    AppListMode, ExecutionContext, RebootRequirement, RootCapabilities, SettingApplyResult,
    SettingAvailability, SettingControl, SettingGroup, SettingItem, SettingSchema, SettingValue,
};

use crate::backend::{
    RootBackend, apply_boot_patch_trigger, build_boot_patch_group, build_takeover_group,
    ensure_context_allows, list_installed_apps, schema_envelope,
};
use crate::error::{RootError, RootResult};
use crate::superkey::{
    APATCH_SUPERKEY_PATH, ZeroizingSecret, mask_superkey, validate_superkey, write_superkey_file,
};
use crate::sys::SysEnv;

const AP_PACKAGE_CONFIG_PATH: &str = "/data/adb/ap/package_config";
const AP_DAEMON_DISABLED_PATH: &str = "/data/adb/ap/.daemon_disabled";
const AP_KP_EMBED_PATH: &str = "/data/adb/ap/.kp_embed";

pub struct APatchBackend {
    caps: RootCapabilities,
}

impl APatchBackend {
    pub fn new(caps: RootCapabilities) -> Self {
        Self { caps }
    }

    fn read_superkey_preview(sys: &dyn SysEnv) -> (bool, String) {
        let path = Path::new(APATCH_SUPERKEY_PATH);
        match sys.read_to_string(path) {
            Ok(raw) if !raw.trim().is_empty() => {
                let secret = ZeroizingSecret::from_string(raw.trim().to_string());
                let preview = format!("{} (0600 FBE)", secret.masked());
                drop(secret);
                (true, preview)
            }
            _ => (false, "Not configured".into()),
        }
    }

    fn read_exclude_list(sys: &dyn SysEnv) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        if let Ok(raw) = sys.read_to_string(Path::new(AP_PACKAGE_CONFIG_PATH)) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with("pkg,") {
                    continue;
                }
                let mut cols = trimmed.split(',');
                let Some(pkg) = cols.next() else {
                    continue;
                };
                let exclude = cols.next().unwrap_or("0").trim();
                if exclude == "1" {
                    set.insert(pkg.trim().to_string());
                }
            }
        }
        set
    }

    fn update_exclude_list(sys: &dyn SysEnv, pkg: &str, excluded: bool) -> RootResult<()> {
        let path = Path::new(AP_PACKAGE_CONFIG_PATH);
        let mut rows: BTreeMap<String, (String, String, String)> = BTreeMap::new();
        if let Ok(raw) = sys.read_to_string(path) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with("pkg,") {
                    continue;
                }
                let cols: Vec<&str> = trimmed.split(',').collect();
                if let Some(p) = cols.first() {
                    let exc = cols.get(1).copied().unwrap_or("0").to_string();
                    let allow = cols.get(2).copied().unwrap_or("0").to_string();
                    let uid = cols.get(3).copied().unwrap_or("10000").to_string();
                    rows.insert((*p).to_string(), (exc, allow, uid));
                }
            }
        }

        let exc_flag = if excluded { "1" } else { "0" }.to_string();
        rows.entry(pkg.to_string())
            .and_modify(|e| e.0 = exc_flag.clone())
            .or_insert_with(|| (exc_flag, "0".into(), "10000".into()));

        let mut out = String::from("pkg,exclude,allow,uid\n");
        for (p, (exc, allow, uid)) in rows {
            out.push_str(&format!("{p},{exc},{allow},{uid}\n"));
        }
        sys.write_string(path, &out)
    }
}

impl RootBackend for APatchBackend {
    fn capabilities(&self) -> &RootCapabilities {
        &self.caps
    }

    fn settings_schema(
        &self,
        sys: &dyn SysEnv,
        ctx: ExecutionContext,
    ) -> RootResult<SettingSchema> {
        let (configured, masked_preview) = Self::read_superkey_preview(sys);
        let excluded = Self::read_exclude_list(sys);
        let app_entries = list_installed_apps(sys, &excluded, &BTreeMap::new());
        let daemon_enabled = !sys.exists(Path::new(AP_DAEMON_DISABLED_PATH));
        let kp_embed = sys
            .read_to_string(Path::new(AP_KP_EMBED_PATH))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);

        let core_group = SettingGroup {
            id: "root.core".into(),
            title: "APatch / KernelPatch".into(),
            eyebrow: "APATCH · KERNELPATCH".into(),
            items: vec![
                SettingItem {
                    key: "apatch.superkey".into(),
                    title: "KernelPatch SuperKey".into(),
                    description:
                        "FBE-protected SuperKey (`0600 root:root`). Never returned in plaintext."
                            .into(),
                    control: SettingControl::Secret {
                        configured,
                        masked_preview,
                        allow_generate: true,
                    },
                    availability: SettingAvailability::Available,
                    reboot: RebootRequirement::None,
                },
                SettingItem {
                    key: "apatch.kpm.manage".into(),
                    title: "KernelPatch Modules (.kpm)".into(),
                    description: "Load, unload, or embed `.kpm` modules via `kpatch`.".into(),
                    control: SettingControl::Action {
                        button_label: "Manage KPM Modules".into(),
                        destructive: false,
                        confirm_prompt: None,
                    },
                    availability: SettingAvailability::BootmodeOnly,
                    reboot: RebootRequirement::None,
                },
                SettingItem {
                    key: "apatch.exclude_list".into(),
                    title: "Exclude List".into(),
                    description: "Exclude selected applications from APatch root hooks.".into(),
                    control: SettingControl::AppList {
                        mode: AppListMode::APatchExcludeList,
                        selected_count: excluded.len(),
                        entries: app_entries,
                    },
                    availability: SettingAvailability::BootmodeOnly,
                    reboot: RebootRequirement::None,
                },
                SettingItem {
                    key: "apatch.daemon_enabled".into(),
                    title: "APatch Superuser Daemon".into(),
                    description: "Enable `apd` userspace superuser daemon.".into(),
                    control: SettingControl::Toggle {
                        value: daemon_enabled,
                    },
                    availability: SettingAvailability::BootmodeOnly,
                    reboot: RebootRequirement::None,
                },
                SettingItem {
                    key: "apatch.kp_embed".into(),
                    title: "Embed KernelPatch Modules in Boot".into(),
                    description: "Include staged `.kpm` modules directly in patched `boot.img`."
                        .into(),
                    control: SettingControl::Toggle { value: kp_embed },
                    availability: SettingAvailability::Available,
                    reboot: RebootRequirement::Required,
                },
            ],
        };

        Ok(schema_envelope(
            ctx,
            &self.caps,
            vec![
                core_group,
                build_boot_patch_group(sys, &self.caps),
                build_takeover_group(sys),
            ],
        ))
    }

    fn apply_setting(
        &self,
        sys: &dyn SysEnv,
        ctx: ExecutionContext,
        key: &str,
        value: SettingValue,
    ) -> RootResult<SettingApplyResult> {
        if let Some(res) = apply_boot_patch_trigger(sys, &self.caps, key, &value) {
            return res;
        }

        match key {
            "apatch.superkey" => {
                let SettingValue::SecretRotate { new_secret } = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected SecretRotate".into(),
                    });
                };
                let new_secret_guard = ZeroizingSecret::from_string(new_secret);
                let new_str = new_secret_guard.as_str()?.to_string();
                validate_superkey(&new_str)?;

                let key_path = Path::new(APATCH_SUPERKEY_PATH);
                if let Ok(old_raw) = sys.read_to_string(key_path) {
                    let old_guard = ZeroizingSecret::from_string(old_raw.trim().to_string());
                    if let Ok(old_str) = old_guard.as_str()
                        && !old_str.is_empty()
                    {
                        let _ = sys.run("kpatch", &[old_str, "superkey", &new_str]);
                    }
                    drop(old_guard);
                }

                write_superkey_file(sys, key_path, &new_secret_guard)?;
                let masked = mask_superkey(&new_str);
                drop(new_secret_guard);

                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: false,
                    message: format!("SuperKey rotated ({masked}, 0600)"),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "apatch.kpm.manage" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::KpmAction {
                    action,
                    path_or_name,
                } = value
                else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected KpmAction".into(),
                    });
                };
                if !matches!(action.as_str(), "load" | "unload" | "embed" | "unembed") {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: format!("unsupported KPM action `{action}`"),
                    });
                }
                let key_raw = sys
                    .read_to_string(Path::new(APATCH_SUPERKEY_PATH))
                    .map_err(|_| RootError::InvalidSuperKey("SuperKey not configured".into()))?;
                let key_guard = ZeroizingSecret::from_string(key_raw.trim().to_string());
                let key_str = key_guard.as_str()?;
                let out = sys.run("kpatch", &[key_str, "kpm", &action, &path_or_name])?;
                drop(key_guard);
                if !out.success() {
                    return Err(RootError::CommandFailed {
                        cmd: format!("kpatch <redacted> kpm {action} {path_or_name}"),
                        status: out.status,
                        stderr: out.stderr,
                    });
                }
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: matches!(action.as_str(), "embed" | "unembed"),
                    message: format!("KPM `{action}` executed for {path_or_name}"),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "apatch.exclude_list" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::AppToggle {
                    package_name,
                    enabled,
                } = value
                else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected AppToggle".into(),
                    });
                };
                Self::update_exclude_list(sys, &package_name, enabled)?;
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: false,
                    message: format!("APatch exclude list updated for {package_name}"),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "apatch.daemon_enabled" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::Bool(enabled) = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected Bool".into(),
                    });
                };
                let p = Path::new(AP_DAEMON_DISABLED_PATH);
                if enabled {
                    sys.remove_file(p)?;
                } else {
                    sys.write_bytes(p, b"")?;
                }
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: false,
                    message: format!(
                        "APatch daemon {}",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "apatch.kp_embed" => {
                let SettingValue::Bool(enabled) = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected Bool".into(),
                    });
                };
                sys.write_string(Path::new(AP_KP_EMBED_PATH), if enabled { "1" } else { "0" })?;
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: true,
                    message: format!(
                        "KPM boot embedding {} (reboot required)",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            _ => Err(RootError::InvalidSetting {
                key: key.into(),
                reason: "unknown APatch setting key".into(),
            }),
        }
    }
}
