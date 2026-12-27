//! Privacy-scrubbed hardware compatibility report generator (`aura doctor --report`).

use serde::{Deserialize, Serialize};

use aura_core::scrub_privacy;

use crate::device_quirks::DeviceQuirksDb;
use crate::sentinel_hw::probe_charging_bypass_node;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub aura_version: String,
    pub manufacturer: String,
    pub codename: String,
    pub soc: String,
    pub android_version: String,
    pub gki_kmi: String,
    pub drm_fps: String,
    pub turnip_support: bool,
    pub bypass_charging_node: Option<String>,
    pub backlight_node: Option<String>,
    pub fbe_status: String,
    pub ab_slot: String,
    pub matched_quirk_id: Option<String>,
    pub dream_service_note: Option<String>,
    #[serde(default)]
    pub bootloader_state: String,
    #[serde(default)]
    pub session_mode: String,
    #[serde(default)]
    pub write_guard_active: bool,
    #[serde(default)]
    pub ksud_path: Option<String>,
    #[serde(default)]
    pub hyperos_pm_note: Option<String>,
    pub notes: String,
}

#[cfg(target_os = "linux")]
fn read_prop(name: &str) -> String {
    std::process::Command::new("/system/bin/getprop")
        .arg(name)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Probe current host/device hardware and correlate with `REGISTRY/device-quirks.toml`.
pub fn collect_doctor_report() -> DoctorReport {
    #[cfg(target_os = "linux")]
    let (manufacturer, codename, soc, android_version, ab_slot, bypass_node, backlight_node, fbe) = {
        let mfg = read_prop("ro.product.manufacturer");
        let code = read_prop("ro.product.device");
        let soc = {
            let s = read_prop("ro.soc.model");
            if s.is_empty() {
                read_prop("ro.board.platform")
            } else {
                s
            }
        };
        let rel = read_prop("ro.build.version.release");
        let slot = read_prop("ro.boot.slot_suffix");
        let fbe = read_prop("ro.crypto.type");
        let bypass = probe_charging_bypass_node(&crate::sentinel_hw::LinuxSysfsProbe);
        let bl = crate::desk_daemon::probe_backlight_node();
        (mfg, code, soc, rel, slot, bypass, bl, fbe)
    };

    #[cfg(not(target_os = "linux"))]
    let (manufacturer, codename, soc, android_version, ab_slot, bypass_node, backlight_node, fbe) = {
        struct EmptyProbe;
        impl crate::sentinel_hw::SysfsProbe for EmptyProbe {
            fn node_exists(&self, _: &str) -> bool {
                false
            }
            fn read_node(&self, _: &str) -> Option<String> {
                None
            }
        }
        (
            std::env::consts::OS.to_string(),
            std::env::consts::ARCH.to_string(),
            "host-simulator".to_string(),
            "n/a".to_string(),
            "_a".to_string(),
            probe_charging_bypass_node(&EmptyProbe),
            None,
            "unknown".to_string(),
        )
    };

    let db = DeviceQuirksDb::load_embedded().ok();
    let quirk = db
        .as_ref()
        .and_then(|d| d.match_device(&manufacturer, &codename, &soc));

    let gki_kmi = {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/proc/version")
                .ok()
                .and_then(|v| {
                    v.split_whitespace()
                        .find(|tok| tok.contains("android"))
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "unknown".into())
        }
        #[cfg(not(target_os = "linux"))]
        {
            "host-build".to_string()
        }
    };

    let drm_fps = quirk
        .map(|q| q.drm_panel_mode.clone())
        .unwrap_or_else(|| "probe_required".into());

    let (bootloader_state, session_mode, write_guard_active, ksud_path) = {
        #[cfg(target_os = "linux")]
        {
            let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
            let ksud = aura_su::KSUD_SEARCH_PATHS
                .iter()
                .find(|p| std::path::Path::new(p).is_file())
                .map(|p| (*p).to_string());
            (
                guard.bootloader_state().summary(),
                guard.session_mode().as_str().to_string(),
                guard.write_guard_active(),
                ksud,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
            (
                guard.bootloader_state().summary(),
                guard.session_mode().as_str().to_string(),
                guard.write_guard_active(),
                None,
            )
        }
    };

    let hyperos_pm_note = quirk.and_then(|q| {
        if q.pm_install_hyperos_fallback {
            Some("HyperOS Security Guard pm install fallback active (cmd package install --bypass-low-target-sdk-block)".into())
        } else {
            None
        }
    });

    let aura_version = option_env!("AURA_RELEASE_TAG")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::fs::read_to_string("/data/adb/aura/version")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());

    DoctorReport {
        aura_version,
        manufacturer: if manufacturer.is_empty() {
            "unknown".into()
        } else {
            manufacturer
        },
        codename: if codename.is_empty() {
            "unknown".into()
        } else {
            codename
        },
        soc: if soc.is_empty() {
            "unknown".into()
        } else {
            soc
        },
        android_version: if android_version.is_empty() {
            "unknown".into()
        } else {
            android_version
        },
        gki_kmi,
        drm_fps,
        turnip_support: quirk.is_some_and(|q| q.turnip_capable),
        bypass_charging_node: bypass_node,
        backlight_node,
        fbe_status: if fbe.is_empty() {
            "unknown".into()
        } else {
            fbe
        },
        ab_slot: if ab_slot.is_empty() {
            "non-ab".into()
        } else {
            ab_slot
        },
        matched_quirk_id: quirk.map(|q| q.id.clone()),
        dream_service_note: quirk.and_then(|q| {
            if q.hyperos_dream_bypass {
                Some("HyperOS DreamService bypass recommended".into())
            } else {
                None
            }
        }),
        bootloader_state,
        session_mode,
        write_guard_active,
        ksud_path,
        hyperos_pm_note,
        notes: quirk.map(|q| q.notes.clone()).unwrap_or_default(),
    }
}

/// Format an XDA-ready Verified-Devices report scrubbed through `aura_core::scrub_privacy`.
pub fn format_doctor_report_markdown(report: &DoctorReport) -> String {
    let mut lines = vec![
        "### AURA Hardware Compatibility Report (`aura doctor --report`)".to_string(),
        String::new(),
        format!("- **AURA Version:** `{}`", report.aura_version),
        format!(
            "- **Device:** `{}` / `{}` (SoC: `{}`)",
            report.manufacturer, report.codename, report.soc
        ),
        format!(
            "- **Android / KMI:** `{}` · `{}`",
            report.android_version, report.gki_kmi
        ),
        format!(
            "- **Active Slot / FBE:** `{}` · `{}`",
            report.ab_slot, report.fbe_status
        ),
        format!("- **DRM Mode / FPS:** `{}`", report.drm_fps),
        format!(
            "- **Turnip / Freedreno:** `{}`",
            if report.turnip_support { "yes" } else { "no" }
        ),
        format!(
            "- **Bypass Charging Node:** `{}`",
            report
                .bypass_charging_node
                .as_deref()
                .unwrap_or("none detected")
        ),
        format!(
            "- **Backlight Node:** `{}`",
            report.backlight_node.as_deref().unwrap_or("none detected")
        ),
        format!(
            "- **Matched Quirk Profile:** `{}`",
            report.matched_quirk_id.as_deref().unwrap_or("none")
        ),
        format!(
            "- **Bootloader / Session:** `{}` · `{}` (Write-Guard: `{}`)",
            report.bootloader_state, report.session_mode, report.write_guard_active
        ),
        format!(
            "- **ksud Soft-Reboot Binary:** `{}`",
            report.ksud_path.as_deref().unwrap_or("not found")
        ),
    ];
    if let Some(pm_note) = &report.hyperos_pm_note {
        lines.push(format!("- **HyperOS pm Note:** {pm_note}"));
    }
    if let Some(ds) = &report.dream_service_note {
        lines.push(format!("- **DreamService Note:** {ds}"));
    }
    if !report.notes.is_empty() {
        lines.push(format!("- **Notes:** {}", report.notes));
    }
    lines.push(String::new());
    lines.push("_Privacy-scrubbed: 0 IMEIs, 0 serials, 0 IP/MAC addresses, 0 user paths._".into());
    scrub_privacy(&lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_report_scrubs_imei_ip_mac_and_user_paths() {
        let rep = DoctorReport {
            aura_version: env!("CARGO_PKG_VERSION").into(),
            manufacturer: "Google".into(),
            codename: "cheetah".into(),
            soc: "gs201".into(),
            android_version: "17".into(),
            gki_kmi: "android14-6.1".into(),
            drm_fps: "command_mode_atomic 70fps".into(),
            turnip_support: false,
            bypass_charging_node: Some("/sys/class/power_supply/battery/input_suspend".into()),
            backlight_node: None,
            fbe_status: "file".into(),
            ab_slot: "_a".into(),
            matched_quirk_id: Some("google-pixel-tensor".into()),
            dream_service_note: None,
            bootloader_state: "unlocked".into(),
            session_mode: "persistent_unlocked".into(),
            write_guard_active: false,
            ksud_path: Some("/data/adb/ksud".into()),
            hyperos_pm_note: None,
            notes:
                "imei=359881234567890 ip=192.168.1.42 mac=AA:BB:CC:DD:EE:FF /data/user/0/com.example"
                    .into(),
        };
        let md = format_doctor_report_markdown(&rep);
        assert!(!md.contains("359881234567890"));
        assert!(!md.contains("192.168.1.42"));
        assert!(!md.contains("AA:BB:CC:DD:EE:FF"));
        assert!(!md.contains("/data/user/0/"));
        assert!(md.contains("google-pixel-tensor"));
    }
}
