use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use aura_core::{
    AppListMode, BadgeTone, ExecutionContext, RebootRequirement, RootCapabilities, RootVariant,
    SelectOption, SettingApplyResult, SettingAvailability, SettingControl, SettingGroup,
    SettingItem, SettingSchema, SettingValue,
};

use crate::backend::{
    RootBackend, apply_boot_patch_trigger, build_boot_patch_group, build_takeover_group,
    ensure_context_allows, list_installed_apps, schema_envelope,
};
use crate::error::{RootError, RootResult};
use crate::sys::SysEnv;

const KSU_ALLOWLIST_PATH: &str = "/data/adb/ksu/.allowlist";
const KSU_DEFAULT_UNMOUNT_PATH: &str = "/data/adb/ksu/.default_unmount";
const KSU_MOUNT_MODE_PATH: &str = "/data/adb/ksu/.mount_mode";
const SUSFS_STATE_DIR: &str = "/data/adb/aura/susfs";

pub struct KernelSuBackend {
    caps: RootCapabilities,
}

impl KernelSuBackend {
    pub fn new(caps: RootCapabilities) -> Self {
        Self { caps }
    }

    fn eyebrow(&self) -> &'static str {
        match self.caps.variant {
            Some(RootVariant::SukiSuUltra) if self.caps.susfs_detected => "SUKISU ULTRA · SUSFS",
            Some(RootVariant::SukiSuUltra) => "SUKISU ULTRA",
            Some(RootVariant::KernelSuNext) if self.caps.susfs_detected => "KERNELSU NEXT · SUSFS",
            Some(RootVariant::KernelSuNext) => "KERNELSU NEXT",
            _ if self.caps.susfs_detected => "KERNELSU · SUSFS",
            _ => "KERNELSU",
        }
    }

    fn read_allowlist_and_profiles(
        sys: &dyn SysEnv,
    ) -> (BTreeSet<String>, BTreeMap<String, String>) {
        let mut selected = BTreeSet::new();
        let mut profiles = BTreeMap::new();
        if let Ok(raw) = sys.read_to_string(Path::new(KSU_ALLOWLIST_PATH)) {
            for line in raw.lines() {
                let pkg = line.trim();
                if !pkg.is_empty() && !pkg.starts_with('#') {
                    selected.insert(pkg.to_string());
                }
            }
        }
        let prof_dir = Path::new("/data/adb/ksu/profile");
        if let Ok(files) = sys.read_dir_names(prof_dir) {
            for pkg in files {
                if let Ok(body) = sys.read_to_string(&prof_dir.join(&pkg))
                    && !body.trim().is_empty()
                {
                    profiles.insert(pkg, body.trim().to_string());
                }
            }
        }
        (selected, profiles)
    }

    fn write_allowlist(sys: &dyn SysEnv, pkgs: &BTreeSet<String>) -> RootResult<()> {
        let mut out = String::new();
        for pkg in pkgs {
            out.push_str(pkg);
            out.push('\n');
        }
        sys.write_string(Path::new(KSU_ALLOWLIST_PATH), &out)
    }

    fn read_susfs_toggle(sys: &dyn SysEnv, name: &str) -> bool {
        let p = Path::new(SUSFS_STATE_DIR).join(name);
        sys.read_to_string(&p)
            .map(|s| s.trim() == "1" || s.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    fn apply_susfs_toggle(
        &self,
        sys: &dyn SysEnv,
        ctx: ExecutionContext,
        key: &str,
        subcmd: &str,
        state_file: &str,
        value: SettingValue,
    ) -> RootResult<SettingApplyResult> {
        if !self.caps.susfs_detected {
            return Err(RootError::UnsupportedCapability { key: key.into() });
        }
        ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
        let SettingValue::Bool(enabled) = value else {
            return Err(RootError::InvalidSetting {
                key: key.into(),
                reason: "expected Bool".into(),
            });
        };
        let arg = if enabled { "1" } else { "0" };
        let _ = sys.run("ksud", &["susfs", subcmd, arg]);
        sys.write_string(&Path::new(SUSFS_STATE_DIR).join(state_file), arg)?;
        Ok(SettingApplyResult {
            key: key.into(),
            applied: true,
            requires_reboot: false,
            message: format!("{key} {}", if enabled { "enabled" } else { "disabled" }),
            updated_schema: Some(self.settings_schema(sys, ctx)?),
        })
    }
}

impl RootBackend for KernelSuBackend {
    fn capabilities(&self) -> &RootCapabilities {
        &self.caps
    }

    fn settings_schema(
        &self,
        sys: &dyn SysEnv,
        ctx: ExecutionContext,
    ) -> RootResult<SettingSchema> {
        let default_unmount = sys
            .read_to_string(Path::new(KSU_DEFAULT_UNMOUNT_PATH))
            .map(|s| s.trim() == "1")
            .unwrap_or(true);
        let mount_mode = sys
            .read_to_string(Path::new(KSU_MOUNT_MODE_PATH))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "overlayfs".into());
        let (allowlist, profiles) = Self::read_allowlist_and_profiles(sys);
        let app_entries = list_installed_apps(sys, &allowlist, &profiles);

        let core_group = SettingGroup {
            id: "root.core".into(),
            title: "KernelSU Configuration".into(),
            eyebrow: self.eyebrow().into(),
            items: vec![
                SettingItem {
                    key: "ksu.default_unmount".into(),
                    title: "Unmount Modules by Default".into(),
                    description: "Automatically unmount systemless overlays for non-root apps."
                        .into(),
                    control: SettingControl::Toggle {
                        value: default_unmount,
                    },
                    availability: SettingAvailability::BootmodeOnly,
                    reboot: RebootRequirement::None,
                },
                SettingItem {
                    key: "ksu.app_profiles".into(),
                    title: "App Profiles & Superuser".into(),
                    description: "Configure root grants and per-app UID/GID/Caps/SELinux profiles."
                        .into(),
                    control: SettingControl::AppList {
                        mode: AppListMode::KernelSuAppProfiles,
                        selected_count: allowlist.len(),
                        entries: app_entries,
                    },
                    availability: SettingAvailability::BootmodeOnly,
                    reboot: RebootRequirement::None,
                },
                SettingItem {
                    key: "ksu.mount_mode".into(),
                    title: "Module Mount Mode".into(),
                    description: "Select OverlayFS, Magic Mount, or Metamodule mount strategy."
                        .into(),
                    control: SettingControl::Select {
                        value: mount_mode,
                        options: vec![
                            SelectOption {
                                id: "overlayfs".into(),
                                label: "OverlayFS (KernelSU Default)".into(),
                                description: None,
                            },
                            SelectOption {
                                id: "magic_mount".into(),
                                label: "Magic Mount".into(),
                                description: None,
                            },
                            SelectOption {
                                id: "metamodule".into(),
                                label: "Metamodule Managed".into(),
                                description: None,
                            },
                        ],
                    },
                    availability: SettingAvailability::BootmodeOnly,
                    reboot: RebootRequirement::Required,
                },
            ],
        };

        let mut groups = vec![core_group];

        if self.caps.susfs_detected {
            let susfs_ver = self
                .caps
                .susfs_version
                .clone()
                .unwrap_or_else(|| "detected".into());
            groups.push(SettingGroup {
                id: "root.susfs".into(),
                title: "SUSFS Kernel Stealth".into(),
                eyebrow: "KERNELSU · SUSFS".into(),
                items: vec![
                    SettingItem {
                        key: "ksu.susfs.version".into(),
                        title: "SUSFS Interface Version".into(),
                        description: "Kernel-level SUSFS hook probe status.".into(),
                        control: SettingControl::ReadOnlyBadge {
                            value: susfs_ver,
                            tone: BadgeTone::Success,
                        },
                        availability: SettingAvailability::Available,
                        reboot: RebootRequirement::None,
                    },
                    SettingItem {
                        key: "ksu.susfs.hide_mounts".into(),
                        title: "Hide Systemless Mounts".into(),
                        description: "Hide OverlayFS/bind mounts from `/proc/mounts`.".into(),
                        control: SettingControl::Toggle {
                            value: Self::read_susfs_toggle(sys, "hide_mounts"),
                        },
                        availability: SettingAvailability::BootmodeOnly,
                        reboot: RebootRequirement::None,
                    },
                    SettingItem {
                        key: "ksu.susfs.hide_paths".into(),
                        title: "Hide Suspected Paths".into(),
                        description: "Conceal root artifact paths via SUSFS path hiding.".into(),
                        control: SettingControl::Toggle {
                            value: Self::read_susfs_toggle(sys, "hide_paths"),
                        },
                        availability: SettingAvailability::BootmodeOnly,
                        reboot: RebootRequirement::None,
                    },
                    SettingItem {
                        key: "ksu.susfs.spoof_uname".into(),
                        title: "Spoof Kernel Uname".into(),
                        description: "Sanitize `/proc/version` and `uname` release strings.".into(),
                        control: SettingControl::Toggle {
                            value: Self::read_susfs_toggle(sys, "spoof_uname"),
                        },
                        availability: SettingAvailability::BootmodeOnly,
                        reboot: RebootRequirement::None,
                    },
                    SettingItem {
                        key: "ksu.susfs.hide_maps".into(),
                        title: "Hide Injected Maps".into(),
                        description: "Filter suspicious library mappings from `/proc/self/maps`."
                            .into(),
                        control: SettingControl::Toggle {
                            value: Self::read_susfs_toggle(sys, "hide_maps"),
                        },
                        availability: SettingAvailability::BootmodeOnly,
                        reboot: RebootRequirement::None,
                    },
                ],
            });
        }

        groups.push(build_boot_patch_group(sys, &self.caps));
        groups.push(build_takeover_group(sys));
        Ok(schema_envelope(ctx, &self.caps, groups))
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
            "ksu.default_unmount" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::Bool(enabled) = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected Bool".into(),
                    });
                };
                let flag = if enabled { "1" } else { "0" };
                let _ = sys.run("ksud", &["feature", "set", "default_unmount", flag]);
                sys.write_string(Path::new(KSU_DEFAULT_UNMOUNT_PATH), flag)?;
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: false,
                    message: format!(
                        "Default unmount {}",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "ksu.app_profiles" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                match value {
                    SettingValue::AppToggle {
                        package_name,
                        enabled,
                    } => {
                        let (mut allowlist, _) = Self::read_allowlist_and_profiles(sys);
                        if enabled {
                            allowlist.insert(package_name.clone());
                        } else {
                            allowlist.remove(&package_name);
                        }
                        Self::write_allowlist(sys, &allowlist)?;
                        Ok(SettingApplyResult {
                            key: key.into(),
                            applied: true,
                            requires_reboot: false,
                            message: format!("KernelSU allowlist updated for {package_name}"),
                            updated_schema: Some(self.settings_schema(sys, ctx)?),
                        })
                    }
                    SettingValue::AppProfileUpdate {
                        package_name,
                        uid,
                        gid,
                        groups,
                        capabilities,
                        selinux_context,
                        mount_namespace,
                    } => {
                        let summary = format!(
                            "uid={uid} gid={gid} groups={groups:?} caps={} selinux={selinux_context} ns={mount_namespace}",
                            capabilities.join(",")
                        );
                        sys.write_string(
                            &Path::new("/data/adb/ksu/profile").join(&package_name),
                            &summary,
                        )?;
                        let _ = sys.run(
                            "ksud",
                            &["profile", "set-sepolicy", &package_name, &selinux_context],
                        );
                        Ok(SettingApplyResult {
                            key: key.into(),
                            applied: true,
                            requires_reboot: false,
                            message: format!("App profile updated for {package_name}"),
                            updated_schema: Some(self.settings_schema(sys, ctx)?),
                        })
                    }
                    _ => Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected AppToggle or AppProfileUpdate".into(),
                    }),
                }
            }
            "ksu.mount_mode" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::String(mode) = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected String".into(),
                    });
                };
                if !matches!(mode.as_str(), "overlayfs" | "magic_mount" | "metamodule") {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: format!("invalid mount mode `{mode}`"),
                    });
                }
                sys.write_string(Path::new(KSU_MOUNT_MODE_PATH), &mode)?;
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: true,
                    message: format!("Mount mode set to {mode} (reboot required)"),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "ksu.susfs.hide_mounts" => {
                self.apply_susfs_toggle(sys, ctx, key, "hide_mounts", "hide_mounts", value)
            }
            "ksu.susfs.hide_paths" => {
                self.apply_susfs_toggle(sys, ctx, key, "hide_paths", "hide_paths", value)
            }
            "ksu.susfs.spoof_uname" => {
                self.apply_susfs_toggle(sys, ctx, key, "spoof_uname", "spoof_uname", value)
            }
            "ksu.susfs.hide_maps" => {
                self.apply_susfs_toggle(sys, ctx, key, "hide_maps", "hide_maps", value)
            }
            _ => Err(RootError::InvalidSetting {
                key: key.into(),
                reason: "unknown KernelSU setting key".into(),
            }),
        }
    }
}
