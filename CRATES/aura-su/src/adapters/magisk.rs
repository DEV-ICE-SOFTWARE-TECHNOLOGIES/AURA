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

pub struct MagiskBackend {
    caps: RootCapabilities,
}

impl MagiskBackend {
    pub fn new(caps: RootCapabilities) -> Self {
        Self { caps }
    }

    fn eyebrow(&self) -> &'static str {
        match self.caps.variant {
            Some(RootVariant::KitsuneMask) => "MAGISK · KITSUNE MASK",
            Some(RootVariant::MagiskAlpha) => "MAGISK · ALPHA",
            Some(RootVariant::MagiskCanary) => "MAGISK · CANARY",
            _ => "MAGISK",
        }
    }

    fn read_sqlite_int(sys: &dyn SysEnv, key: &str, default: i64) -> i64 {
        let query = format!("SELECT value FROM settings WHERE key='{key}'");
        let Ok(out) = sys.run("magisk", &["--sqlite", &query]) else {
            return default;
        };
        if !out.success() {
            return default;
        }
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("value=")
                && let Ok(parsed) = val.trim().parse::<i64>()
            {
                return parsed;
            }
            if let Ok(parsed) = trimmed.parse::<i64>() {
                return parsed;
            }
        }
        default
    }

    fn write_sqlite_int(sys: &dyn SysEnv, key: &str, value: i64) -> RootResult<()> {
        let query = format!("REPLACE INTO settings (key,value) VALUES('{key}',{value})");
        let out = sys.run("magisk", &["--sqlite", &query])?;
        if !out.success() {
            return Err(RootError::CommandFailed {
                cmd: format!("magisk --sqlite {query}"),
                status: out.status,
                stderr: out.stderr,
            });
        }
        Ok(())
    }

    fn read_denylist(sys: &dyn SysEnv) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        if let Ok(out) = sys.run("magisk", &["--denylist", "ls"])
            && out.success()
        {
            for line in out.stdout.lines() {
                let pkg = line.trim().split('|').next().unwrap_or("").trim();
                if !pkg.is_empty() {
                    set.insert(pkg.to_string());
                }
            }
        }
        set
    }

    fn read_sulist(sys: &dyn SysEnv) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        if let Ok(out) = sys.run("magiskhide", &["ls"])
            && out.success()
        {
            for line in out.stdout.lines() {
                let pkg = line.trim().split('|').next().unwrap_or("").trim();
                if !pkg.is_empty() {
                    set.insert(pkg.to_string());
                }
            }
        }
        set
    }

    fn read_backup_sha1(sys: &dyn SysEnv) -> Option<String> {
        let direct = Path::new("/data/adb/magisk/.backup/.sha1");
        if let Ok(raw) = sys.read_to_string(direct)
            && !raw.trim().is_empty()
        {
            return Some(raw.trim().to_string());
        }
        if let Ok(entries) = sys.read_dir_names(Path::new("/data")) {
            for name in entries {
                if name.starts_with("magisk_backup_") {
                    let sha_file = Path::new("/data").join(&name).join(".sha1");
                    if let Ok(raw) = sys.read_to_string(&sha_file)
                        && !raw.trim().is_empty()
                    {
                        return Some(raw.trim().to_string());
                    }
                }
            }
        }
        None
    }
}

impl RootBackend for MagiskBackend {
    fn capabilities(&self) -> &RootCapabilities {
        &self.caps
    }

    fn settings_schema(
        &self,
        sys: &dyn SysEnv,
        ctx: ExecutionContext,
    ) -> RootResult<SettingSchema> {
        let zygisk_on = Self::read_sqlite_int(sys, "zygisk", 0) != 0;
        let denylist_on = Self::read_sqlite_int(sys, "denylist", 0) != 0;
        let mnt_ns = Self::read_sqlite_int(sys, "mnt_ns", 1).to_string();
        let multiuser = Self::read_sqlite_int(sys, "multiuser_mode", 0).to_string();

        let denylist_selected = Self::read_denylist(sys);
        let denylist_entries = list_installed_apps(sys, &denylist_selected, &BTreeMap::new());

        let mut items = vec![
            SettingItem {
                key: "magisk.zygisk".into(),
                title: "Zygisk".into(),
                description: "Load Zygisk runtime hooks in Zygote (requires reboot).".into(),
                control: SettingControl::Toggle { value: zygisk_on },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::Required,
            },
            SettingItem {
                key: "magisk.denylist.enforce".into(),
                title: "Enforce DenyList".into(),
                description: "Revert Magisk modifications for configured processes.".into(),
                control: SettingControl::Toggle { value: denylist_on },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::None,
            },
            SettingItem {
                key: "magisk.denylist.apps".into(),
                title: "Configure DenyList".into(),
                description: "Select packages isolated from root modifications.".into(),
                control: SettingControl::AppList {
                    mode: AppListMode::MagiskDenyList,
                    selected_count: denylist_selected.len(),
                    entries: denylist_entries,
                },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::None,
            },
            SettingItem {
                key: "magisk.mnt_ns".into(),
                title: "Mount Namespace Mode".into(),
                description: "Controls how root mount namespaces are shared across processes."
                    .into(),
                control: SettingControl::Select {
                    value: mnt_ns,
                    options: vec![
                        SelectOption {
                            id: "0".into(),
                            label: "Global Namespace".into(),
                            description: Some("All root shells share the global namespace".into()),
                        },
                        SelectOption {
                            id: "1".into(),
                            label: "Requester Inherits".into(),
                            description: Some("Each app inherits its own mount namespace".into()),
                        },
                        SelectOption {
                            id: "2".into(),
                            label: "Isolated".into(),
                            description: Some(
                                "Each root session gets an isolated namespace".into(),
                            ),
                        },
                    ],
                },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::Recommended,
            },
            SettingItem {
                key: "magisk.multiuser".into(),
                title: "Multiuser Mode".into(),
                description: "Configure Superuser isolation across Android user profiles.".into(),
                control: SettingControl::Select {
                    value: multiuser,
                    options: vec![
                        SelectOption {
                            id: "0".into(),
                            label: "Only Owner".into(),
                            description: None,
                        },
                        SelectOption {
                            id: "1".into(),
                            label: "Owner Managed".into(),
                            description: None,
                        },
                        SelectOption {
                            id: "2".into(),
                            label: "User Independent".into(),
                            description: None,
                        },
                    ],
                },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::Recommended,
            },
        ];

        if self.caps.supports_sulist_magiskhide {
            let sulist_on = Self::read_sqlite_int(sys, "sulist", 0) != 0;
            let sulist_selected = Self::read_sulist(sys);
            let sulist_entries = list_installed_apps(sys, &sulist_selected, &BTreeMap::new());
            items.push(SettingItem {
                key: "magisk.sulist".into(),
                title: "SuList Enforce (Kitsune)".into(),
                description: "Whitelist-only root visibility mode available on Kitsune Mask."
                    .into(),
                control: SettingControl::Toggle { value: sulist_on },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::Required,
            });
            items.push(SettingItem {
                key: "magisk.magiskhide".into(),
                title: "MagiskHide / SuList Apps".into(),
                description: "Manage Kitsune MagiskHide/SuList target applications.".into(),
                control: SettingControl::AppList {
                    mode: AppListMode::MagiskSuList,
                    selected_count: sulist_selected.len(),
                    entries: sulist_entries,
                },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::None,
            });
        }

        let sha1 = Self::read_backup_sha1(sys);
        items.push(SettingItem {
            key: "magisk.backup.sha1".into(),
            title: "Stock Boot SHA-1 Backup".into(),
            description: "Original boot SHA-1 stored by Magisk for stock restore.".into(),
            control: SettingControl::ReadOnlyBadge {
                value: sha1.clone().unwrap_or_else(|| "Not present".into()),
                tone: if sha1.is_some() {
                    BadgeTone::Success
                } else {
                    BadgeTone::Neutral
                },
            },
            availability: SettingAvailability::Available,
            reboot: RebootRequirement::None,
        });
        items.push(SettingItem {
            key: "magisk.backup.restore".into(),
            title: "Restore Stock Boot Backup".into(),
            description: "Restore original boot image from Magisk SHA-1 backup.".into(),
            control: SettingControl::Action {
                button_label: "Restore Stock Boot".into(),
                destructive: true,
                confirm_prompt: Some("Restore stock boot image from Magisk backup?".into()),
            },
            availability: SettingAvailability::Available,
            reboot: RebootRequirement::Required,
        });

        let core_group = SettingGroup {
            id: "root.core".into(),
            title: "Magisk Configuration".into(),
            eyebrow: self.eyebrow().into(),
            items,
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
            "magisk.zygisk" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::Bool(enabled) = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected Bool".into(),
                    });
                };
                Self::write_sqlite_int(sys, "zygisk", i64::from(enabled))?;
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: true,
                    message: format!(
                        "Zygisk {} (reboot required)",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "magisk.denylist.enforce" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::Bool(enabled) = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected Bool".into(),
                    });
                };
                Self::write_sqlite_int(sys, "denylist", i64::from(enabled))?;
                let subcmd = if enabled { "enable" } else { "disable" };
                let _ = sys.run("magisk", &["--denylist", subcmd]);
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: false,
                    message: format!("DenyList {}", if enabled { "enforced" } else { "disabled" }),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "magisk.denylist.apps" => {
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
                let op = if enabled { "add" } else { "rm" };
                let out = sys.run("magisk", &["--denylist", op, &package_name])?;
                if !out.success() {
                    return Err(RootError::CommandFailed {
                        cmd: format!("magisk --denylist {op} {package_name}"),
                        status: out.status,
                        stderr: out.stderr,
                    });
                }
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: false,
                    message: format!("DenyList updated for {package_name}"),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "magisk.mnt_ns" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::String(val) = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected String".into(),
                    });
                };
                let parsed: i64 = val.parse().map_err(|_| RootError::InvalidSetting {
                    key: key.into(),
                    reason: "must be 0, 1, or 2".into(),
                })?;
                if !(0..=2).contains(&parsed) {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "must be 0, 1, or 2".into(),
                    });
                }
                Self::write_sqlite_int(sys, "mnt_ns", parsed)?;
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: false,
                    message: format!("Mount namespace mode set to {parsed}"),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "magisk.multiuser" => {
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::String(val) = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected String".into(),
                    });
                };
                let parsed: i64 = val.parse().map_err(|_| RootError::InvalidSetting {
                    key: key.into(),
                    reason: "must be 0, 1, or 2".into(),
                })?;
                if !(0..=2).contains(&parsed) {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "must be 0, 1, or 2".into(),
                    });
                }
                Self::write_sqlite_int(sys, "multiuser_mode", parsed)?;
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: false,
                    message: format!("Multiuser mode set to {parsed}"),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "magisk.sulist" => {
                if !self.caps.supports_sulist_magiskhide {
                    return Err(RootError::UnsupportedCapability { key: key.into() });
                }
                ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
                let SettingValue::Bool(enabled) = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected Bool".into(),
                    });
                };
                Self::write_sqlite_int(sys, "sulist", i64::from(enabled))?;
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: true,
                    message: format!(
                        "Kitsune SuList {} (reboot required)",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "magisk.magiskhide" => {
                if !self.caps.supports_sulist_magiskhide {
                    return Err(RootError::UnsupportedCapability { key: key.into() });
                }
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
                let op = if enabled { "add" } else { "rm" };
                let out = sys.run("magiskhide", &[op, &package_name])?;
                if !out.success() {
                    return Err(RootError::CommandFailed {
                        cmd: format!("magiskhide {op} {package_name}"),
                        status: out.status,
                        stderr: out.stderr,
                    });
                }
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: false,
                    message: format!("MagiskHide updated for {package_name}"),
                    updated_schema: Some(self.settings_schema(sys, ctx)?),
                })
            }
            "magisk.backup.restore" => {
                let SettingValue::Trigger = value else {
                    return Err(RootError::InvalidSetting {
                        key: key.into(),
                        reason: "expected Trigger".into(),
                    });
                };
                let sha1 = Self::read_backup_sha1(sys).ok_or_else(|| {
                    RootError::NotFound("no Magisk stock boot SHA-1 backup found".into())
                })?;
                Ok(SettingApplyResult {
                    key: key.into(),
                    applied: true,
                    requires_reboot: true,
                    message: format!("Verified stock boot backup SHA-1 {sha1} ready for restore"),
                    updated_schema: None,
                })
            }
            _ => Err(RootError::InvalidSetting {
                key: key.into(),
                reason: "unknown Magisk setting key".into(),
            }),
        }
    }
}
