//! Native `AURA-SU` GKI 2.0 backend adapter (Generic Netlink `"aura_su_v1"`).

use std::path::Path;

use aura_core::{
    BadgeTone, ExecutionContext, RebootRequirement, RootCapabilities, SettingApplyResult,
    SettingAvailability, SettingControl, SettingGroup, SettingItem, SettingSchema, SettingValue,
};
use serde::Deserialize;

use crate::backend::{
    RootBackend, apply_boot_patch_trigger, build_boot_patch_group, build_takeover_group,
    schema_envelope,
};
use crate::error::{RootError, RootResult};
use crate::sys::SysEnv;

pub const AURA_SU_SYSFS_DIR: &str = "/sys/module/aura_su";
pub const AURA_SU_UAPI_LIVE_PATH: &str = "/data/adb/aura/uapi_live.json";

#[derive(Debug, Default, Deserialize)]
struct UapiLiveSummary {
    #[serde(default)]
    authenticated: bool,
    #[serde(default)]
    boot_mode: Option<String>,
    #[serde(default)]
    trust_mode: Option<String>,
    #[serde(default)]
    kmi: Option<String>,
    #[serde(default)]
    active_uid_grants: u64,
    #[serde(default)]
    active_vfs_rules: u64,
}

fn read_uapi_live_summary(sys: &dyn SysEnv) -> Option<UapiLiveSummary> {
    let raw = sys.read_to_string(Path::new(AURA_SU_UAPI_LIVE_PATH)).ok()?;
    serde_json::from_str::<UapiLiveSummary>(&raw).ok()
}

pub struct AuraSuBackend {
    caps: RootCapabilities,
}

impl AuraSuBackend {
    pub fn new(caps: RootCapabilities) -> Self {
        Self { caps }
    }
}

impl RootBackend for AuraSuBackend {
    fn capabilities(&self) -> &RootCapabilities {
        &self.caps
    }

    fn settings_schema(
        &self,
        sys: &dyn SysEnv,
        ctx: ExecutionContext,
    ) -> RootResult<SettingSchema> {
        let lkm_loaded = sys.is_dir(Path::new(AURA_SU_SYSFS_DIR));
        let uapi = read_uapi_live_summary(sys);

        let (lkm_badge, lkm_tone) = if lkm_loaded {
            let kmi_suffix = uapi
                .as_ref()
                .and_then(|u| u.kmi.as_deref())
                .or(self.caps.kmi_string.as_deref())
                .map(|k| format!(" ({k})"))
                .unwrap_or_default();
            (format!("Loaded{kmi_suffix}"), BadgeTone::Success)
        } else {
            ("Not detected in sysfs".into(), BadgeTone::Warning)
        };

        let (uapi_badge, uapi_tone) = match uapi.as_ref() {
            Some(info) if info.authenticated => {
                let mode = info.trust_mode.as_deref().unwrap_or("unknown");
                let boot = info.boot_mode.as_deref().unwrap_or("unknown");
                (
                    format!("Authenticated · {mode} · {boot}"),
                    BadgeTone::Success,
                )
            }
            Some(_) => ("Unauthenticated".into(), BadgeTone::Warning),
            None => ("Pending handshake".into(), BadgeTone::Neutral),
        };

        let isolation_badge = match uapi.as_ref() {
            Some(info) => format!(
                "Zero-Touch ({} UID grants, {} VFS rules)",
                info.active_uid_grants, info.active_vfs_rules
            ),
            None => "Zero-Touch (per-UID pinning)".into(),
        };

        let core_group = SettingGroup {
            id: "root.core".into(),
            title: "AURA-SU Runtime".into(),
            eyebrow: "AURA-SU · NATIVE GKI 2.0".into(),
            items: vec![
                SettingItem {
                    key: "aura_su.lkm.status".into(),
                    title: "Kernel Module".into(),
                    description: "Native `aura_su.ko` Generic Netlink UAPI (`aura_su_v1`).".into(),
                    control: SettingControl::ReadOnlyBadge {
                        value: lkm_badge,
                        tone: lkm_tone,
                    },
                    availability: SettingAvailability::Available,
                    reboot: RebootRequirement::None,
                },
                SettingItem {
                    key: "aura_su.uapi.status".into(),
                    title: "UAPI Handshake".into(),
                    description:
                        "Ed25519 challenge-verify status between `aurad` and `aura_su.ko`.".into(),
                    control: SettingControl::ReadOnlyBadge {
                        value: uapi_badge,
                        tone: uapi_tone,
                    },
                    availability: SettingAvailability::Available,
                    reboot: RebootRequirement::None,
                },
                SettingItem {
                    key: "aura_su.isolation.mode".into(),
                    title: "Isolation Policy".into(),
                    description:
                        "No global `/system/bin/su`, no `throne_uid`, strict per-UID roles.".into(),
                    control: SettingControl::ReadOnlyBadge {
                        value: isolation_badge,
                        tone: BadgeTone::Info,
                    },
                    availability: SettingAvailability::Available,
                    reboot: RebootRequirement::None,
                },
            ],
        };

        let groups = vec![
            core_group,
            build_boot_patch_group(sys, &self.caps),
            build_takeover_group(sys),
        ];

        Ok(schema_envelope(ctx, &self.caps, groups))
    }

    fn apply_setting(
        &self,
        sys: &dyn SysEnv,
        _ctx: ExecutionContext,
        key: &str,
        value: SettingValue,
    ) -> RootResult<SettingApplyResult> {
        if let Some(res) = apply_boot_patch_trigger(sys, &self.caps, key, &value) {
            return res;
        }
        Err(RootError::UnsupportedCapability { key: key.into() })
    }
}
