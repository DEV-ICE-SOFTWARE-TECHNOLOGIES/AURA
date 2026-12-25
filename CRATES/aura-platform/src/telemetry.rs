//! Live device telemetry collector (Android `getprop`, `/data/adb/modules`, `/sdcard/Download`, battery & storage).

use std::fs;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(target_os = "linux")]
use aura_core::DownloadArtifact;
use aura_core::{DeviceTelemetry, InstalledModule};

/// Collect live hardware & Android system telemetry; falls back gracefully on desktop hosts.
pub fn collect_telemetry(refresh_hz: u32) -> DeviceTelemetry {
    #[cfg(not(target_os = "linux"))]
    {
        let mut t = DeviceTelemetry::simulated();
        t.refresh_hz = refresh_hz;
        t
    }

    #[cfg(target_os = "linux")]
    {
        let is_android = Path::new("/system/bin/getprop").exists()
            || Path::new("/vendor/build.prop").exists()
            || Path::new("/data/adb").exists();
        if !is_android {
            let (storage_used_gb, storage_total_gb) = read_storage_gb("/");
            return DeviceTelemetry {
                model: "Linux Host".into(),
                codename: std::env::consts::ARCH.into(),
                android_version: "N/A".into(),
                api_level: "0".into(),
                kernel_release: read_kernel_release(),
                abi: std::env::consts::ARCH.into(),
                active_slot: "N/A".into(),
                root_provider: "None".into(),
                runtime_env: "Linux Host".into(),
                battery_pct: read_battery_pct(),
                refresh_hz,
                storage_used_gb,
                storage_total_gb,
                modules: Vec::new(),
                downloads: Vec::new(),
            };
        }

        let model = getprop("ro.product.model")
            .or_else(|| getprop("ro.product.bootimage.model"))
            .or_else(|| getprop("ro.product.odm.model"))
            .unwrap_or_else(|| "Android Device".into());
        let codename = getprop("ro.product.device")
            .or_else(|| getprop("ro.product.bootimage.device"))
            .or_else(|| getprop("ro.build.product"))
            .unwrap_or_else(|| "unknown".into());
        let android_version = getprop("ro.build.version.release").unwrap_or_else(|| "?".into());
        let api_level = getprop("ro.build.version.sdk").unwrap_or_else(|| "?".into());
        let abi = getprop("ro.product.cpu.abi").unwrap_or_else(|| "arm64-v8a".into());
        let active_slot = getprop("ro.boot.slot_suffix").unwrap_or_else(|| "A".into());
        let kernel_release = read_kernel_release();
        let root_provider = detect_root_provider();
        let battery_pct = read_battery_pct();
        let (storage_used_gb, storage_total_gb) = read_storage_gb("/data");
        let modules = scan_modules("/data/adb/modules");
        let downloads = scan_downloads("/sdcard/Download");
        let runtime_env = if getprop("ro.orangefox.boot").as_deref() == Some("1") {
            "OrangeFox Recovery (DRM)".into()
        } else if getprop("ro.twrp.boot").as_deref() == Some("1") {
            "TWRP Recovery (DRM)".into()
        } else if Path::new("/sbin/recovery").exists()
            || Path::new("/system/bin/recovery").exists()
            || !Path::new("/system/bin/app_process64").exists()
        {
            "Custom Recovery (DRM)".into()
        } else {
            "Android SurfaceControl".into()
        };

        DeviceTelemetry {
            model,
            codename,
            android_version,
            api_level,
            kernel_release,
            abi,
            active_slot,
            root_provider,
            runtime_env,
            battery_pct,
            refresh_hz,
            storage_used_gb,
            storage_total_gb,
            modules,
            downloads,
        }
    }
}

/// Toggle a Magisk/KSU/APatch module by creating or removing its `disable` flag file.
pub fn apply_module_toggle(module_id: &str, enabled: bool) -> std::io::Result<()> {
    let dir = Path::new("/data/adb/modules").join(module_id);
    if !dir.is_dir() {
        return Ok(());
    }
    let disable_file = dir.join("disable");
    if enabled {
        if disable_file.exists() {
            fs::remove_file(disable_file)?;
        }
    } else {
        fs::write(disable_file, b"")?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn getprop(key: &str) -> Option<String> {
    let out = Command::new("getprop").arg(key).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(target_os = "linux")]
fn detect_root_provider() -> String {
    if Path::new("/sbin/recovery").exists()
        || Path::new("/system/bin/recovery").exists()
        || getprop("ro.orangefox.boot").as_deref() == Some("1")
    {
        if let Some(ver) = getprop("ro.orangefox.release.version") {
            return format!("OrangeFox {ver}");
        }
        return "Recovery Root".into();
    }
    for (bin, args) in [
        ("magisk", &["-v"][..]),
        ("ksud", &["-V"][..]),
        ("apd", &["-V"][..]),
    ] {
        if let Ok(out) = Command::new(bin).args(args).output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "Root (su)".into()
}

#[cfg(target_os = "linux")]
fn read_kernel_release() -> String {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let s = raw.trim();
        if !s.is_empty() {
            return s.to_string();
        }
    }
    "Linux".into()
}

#[cfg(target_os = "linux")]
fn read_battery_pct() -> Option<u8> {
    for path in [
        "/sys/class/power_supply/battery/capacity",
        "/sys/class/power_supply/BAT0/capacity",
    ] {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(v) = raw.trim().parse::<u8>()
        {
            return Some(v.min(100));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_storage_gb(path: &str) -> (u32, u32) {
    use std::ffi::CString;
    let Ok(cpath) = CString::new(path) else {
        return (0, 0);
    };
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        return (0, 0);
    }
    let frsize = stat.f_frsize as u64;
    let total = stat.f_blocks as u64 * frsize;
    let avail = stat.f_bavail as u64 * frsize;
    let used = total.saturating_sub(avail);
    const GB: u64 = 1024 * 1024 * 1024;
    ((used / GB) as u32, (total / GB) as u32)
}

/// Parse a standard Magisk/KSU/APatch `module.prop` file.
pub fn parse_module_prop(
    id: &str,
    text: &str,
    enabled: bool,
    pending_remove: bool,
) -> InstalledModule {
    let mut name = id.to_string();
    let mut version = String::from("1.0");
    let mut author = String::from("Unknown");
    let mut description = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim();
            match k.trim() {
                "name" if !v.is_empty() => name = v.to_string(),
                "version" if !v.is_empty() => version = v.to_string(),
                "author" if !v.is_empty() => author = v.to_string(),
                "description" => description = v.to_string(),
                _ => {}
            }
        }
    }
    InstalledModule {
        id: id.to_string(),
        name,
        version,
        author,
        description,
        enabled,
        pending_remove,
        vfs_scope: None,
        legacy_script: false,
    }
}

#[cfg(target_os = "linux")]
fn scan_modules(root: &str) -> Vec<InstalledModule> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(id) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        let prop_path = path.join("module.prop");
        let Ok(text) = fs::read_to_string(&prop_path) else {
            continue;
        };
        let enabled = !path.join("disable").exists();
        let pending_remove = path.join("remove").exists();
        out.push(parse_module_prop(&id, &text, enabled, pending_remove));
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

#[cfg(target_os = "linux")]
fn scan_downloads(root: &str) -> Vec<DownloadArtifact> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        if !name.to_ascii_lowercase().ends_with(".zip") {
            continue;
        }
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        out.push(DownloadArtifact {
            name,
            path: path.to_string_lossy().to_string(),
            size_bytes,
        });
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

/// Parse `ro.config.media_vol_steps=<N>` from a `.prop` file text.
pub fn parse_media_vol_steps_prop(text: &str) -> Option<u32> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "ro.config.media_vol_steps"
            && let Ok(n) = v.trim().parse::<u32>()
            && (1..=200).contains(&n)
        {
            return Some(n);
        }
    }
    None
}

/// Detect configured media volume step count across Android OS & Custom Recovery:
/// 1. Live `getprop ro.config.media_vol_steps`
/// 2. Active systemless modules (`/data/adb/modules/*/system.prop`, skipping disabled modules)
/// 3. System `/system/build.prop` / `/product/etc/build.prop` / `/vendor/build.prop`
/// 4. AOSP standard default (`15`) when no custom steps are configured.
pub fn detect_media_volume_steps() -> u32 {
    #[cfg(target_os = "linux")]
    {
        if let Some(raw) = getprop("ro.config.media_vol_steps")
            && let Ok(n) = raw.trim().parse::<u32>()
            && (1..=200).contains(&n)
        {
            return n;
        }
        if let Ok(entries) = fs::read_dir("/data/adb/modules") {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() || path.join("disable").exists() || path.join("remove").exists() {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(path.join("system.prop"))
                    && let Some(n) = parse_media_vol_steps_prop(&text)
                {
                    return n;
                }
            }
        }
        for prop_file in [
            "/system/build.prop",
            "/system_root/system/build.prop",
            "/product/etc/build.prop",
            "/vendor/build.prop",
        ] {
            if let Ok(text) = fs::read_to_string(prop_file)
                && let Some(n) = parse_media_vol_steps_prop(&text)
            {
                return n;
            }
        }
    }
    15
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_module_prop_cleanly() {
        let prop =
            "id=demo\nname=AURA Demo\nversion=v1.2\nauthor=DEV-ICE\ndescription=IBM Carbon test\n";
        let m = parse_module_prop("demo", prop, true, false);
        assert_eq!(m.name, "AURA Demo");
        assert_eq!(m.version, "v1.2");
        assert_eq!(m.author, "DEV-ICE");
        assert!(m.enabled);
    }

    #[test]
    fn parses_media_vol_steps_from_system_prop() {
        let prop = "# custom audio module\nro.config.media_vol_steps=100\n";
        assert_eq!(parse_media_vol_steps_prop(prop), Some(100));
        assert_eq!(parse_media_vol_steps_prop("ro.product.model=Pixel\n"), None);
    }
}
