use aura_core::{
    BadgeTone, ExecutionContext, RebootRequirement, RootCapabilities, RootFamily,
    SettingApplyResult, SettingAvailability, SettingControl, SettingGroup, SettingItem,
    SettingSchema, SettingValue,
};

use crate::backend::{
    RootBackend, apply_boot_patch_trigger, build_boot_patch_group, build_takeover_group,
    ensure_context_allows, schema_envelope,
};
use crate::error::{RootError, RootResult};
use crate::sys::SysEnv;

pub struct RecoveryBackend {
    caps: RootCapabilities,
}

impl RecoveryBackend {
    pub fn new(caps: RootCapabilities) -> Self {
        Self { caps }
    }
}

impl RootBackend for RecoveryBackend {
    fn capabilities(&self) -> &RootCapabilities {
        &self.caps
    }

    fn settings_schema(
        &self,
        sys: &dyn SysEnv,
        ctx: ExecutionContext,
    ) -> RootResult<SettingSchema> {
        let mut groups = Vec::new();

        let status_label = match self.caps.family {
            Some(RootFamily::AuraSu) => "AURA-SU Detected Offline (BOOTMODE ONLY toggles locked)",
            Some(RootFamily::Magisk) => "Magisk Detected Offline (BOOTMODE ONLY toggles locked)",
            Some(RootFamily::KernelSu) => {
                "KernelSU Detected Offline (BOOTMODE ONLY toggles locked)"
            }
            Some(RootFamily::APatch) => "APatch Detected Offline (BOOTMODE ONLY toggles locked)",
            _ => "No Active Root Daemon (Offline / Unrooted)",
        };

        let mut core_items = vec![SettingItem {
            key: "recovery.offline.status".into(),
            title: "Environment Mode".into(),
            description: "Booted-only daemon controls are disabled in Recovery/Offline mode."
                .into(),
            control: SettingControl::ReadOnlyBadge {
                value: status_label.into(),
                tone: BadgeTone::Warning,
            },
            availability: SettingAvailability::Available,
            reboot: RebootRequirement::None,
        }];

        // Include representative BootmodeOnly item so UI clearly renders BOOTMODE ONLY state in Recovery.
        if self.caps.family == Some(RootFamily::Magisk) {
            core_items.push(SettingItem {
                key: "magisk.zygisk".into(),
                title: "Zygisk (Bootmode Only)".into(),
                description: "Requires booted Android daemon (`magisk --sqlite`).".into(),
                control: SettingControl::Toggle { value: false },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::Required,
            });
        } else if self.caps.family == Some(RootFamily::KernelSu) {
            core_items.push(SettingItem {
                key: "ksu.default_unmount".into(),
                title: "Default Unmount (Bootmode Only)".into(),
                description: "Requires booted Android `ksud` runtime.".into(),
                control: SettingControl::Toggle { value: true },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::None,
            });
        } else if self.caps.family == Some(RootFamily::APatch) {
            core_items.push(SettingItem {
                key: "apatch.kpm.manage".into(),
                title: "KernelPatch Modules (Bootmode Only)".into(),
                description: "Live `kpatch` loading requires booted Android.".into(),
                control: SettingControl::Action {
                    button_label: "Manage KPM".into(),
                    destructive: false,
                    confirm_prompt: None,
                },
                availability: SettingAvailability::BootmodeOnly,
                reboot: RebootRequirement::None,
            });
        }

        groups.push(SettingGroup {
            id: "root.core".into(),
            title: "Offline Root Status".into(),
            eyebrow: "RECOVERY · OFFLINE".into(),
            items: core_items,
        });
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
        if key.starts_with("aura_su.")
            || key.starts_with("magisk.")
            || key.starts_with("ksu.")
            || key.starts_with("apatch.")
        {
            ensure_context_allows(ctx, SettingAvailability::BootmodeOnly, key)?;
            return Err(RootError::UnsupportedInContext { key: key.into() });
        }
        Err(RootError::InvalidSetting {
            key: key.into(),
            reason: "setting cannot be modified in offline/recovery mode".into(),
        })
    }
}
