//! Live Android / Recovery device telemetry models shared between hardware & simulator backends.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledModule {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub enabled: bool,
    pub pending_remove: bool,
    /// Optional VFS visibility scope (`Zero-Touch`, `System-Scoped`, `App-Scoped`, `Slot-Aware`).
    #[serde(default)]
    pub vfs_scope: Option<String>,
    /// True when the module relies on converted Magisk/KSU legacy shell scripts.
    #[serde(default)]
    pub legacy_script: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadArtifact {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTelemetry {
    pub model: String,
    pub codename: String,
    pub android_version: String,
    pub api_level: String,
    pub kernel_release: String,
    pub abi: String,
    pub active_slot: String,
    pub root_provider: String,
    pub runtime_env: String,
    pub battery_pct: Option<u8>,
    pub refresh_hz: u32,
    pub storage_used_gb: u32,
    pub storage_total_gb: u32,
    pub modules: Vec<InstalledModule>,
    pub downloads: Vec<DownloadArtifact>,
}

impl DeviceTelemetry {
    /// Rich deterministic simulation telemetry for headless renders, desktop, and WASM.
    pub fn simulated() -> Self {
        Self {
            model: "Pixel 7 Pro".into(),
            codename: "cheetah".into(),
            android_version: "17".into(),
            api_level: "37".into(),
            kernel_release: "6.1.124-android14-gki".into(),
            abi: "arm64-v8a".into(),
            active_slot: "_a".into(),
            root_provider: "Magisk 31.1".into(),
            runtime_env: "Android SurfaceControl".into(),
            battery_pct: Some(88),
            refresh_hz: 120,
            storage_used_gb: 64,
            storage_total_gb: 256,
            modules: vec![
                InstalledModule {
                    id: "aura_runtime_core".into(),
                    name: "AURA Systemless Core".into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                    author: "DEV-ICE SOFTWARE TECHNOLOGIES".into(),
                    description: "Pure-Rust runtime environment with IBM Design Language shell."
                        .into(),
                    enabled: true,
                    pending_remove: false,
                    vfs_scope: None,
                    legacy_script: false,
                },
                InstalledModule {
                    id: "playintegrityfix".into(),
                    name: "Play Integrity Next".into(),
                    version: "v18.4".into(),
                    author: "Community".into(),
                    description: "Systemless hardware attestation compatibility overlay.".into(),
                    enabled: true,
                    pending_remove: false,
                    vfs_scope: None,
                    legacy_script: false,
                },
                InstalledModule {
                    id: "zygisk_lsposed".into(),
                    name: "Zygisk Framework Bridge".into(),
                    version: "v1.10.2".into(),
                    author: "LSPosed Team".into(),
                    description: "Modular runtime hooking service for booted Android.".into(),
                    enabled: true,
                    pending_remove: false,
                    vfs_scope: None,
                    legacy_script: false,
                },
                InstalledModule {
                    id: "experimental_dsp".into(),
                    name: "Audio Spatial DSP Overlay".into(),
                    version: "v2.3".into(),
                    author: "DEV-ICE Audio".into(),
                    description: "Low-latency vendor audio mixer tuning (currently disabled)."
                        .into(),
                    enabled: false,
                    pending_remove: false,
                    vfs_scope: None,
                    legacy_script: false,
                },
            ],
            downloads: vec![
                DownloadArtifact {
                    name: "AURA-ONLINE-SETUP.zip".into(),
                    path: "/sdcard/Download/AURA-ONLINE-SETUP.zip".into(),
                    size_bytes: 3_420_160,
                },
                DownloadArtifact {
                    name: "DIOS-Overlay-26.12.zip".into(),
                    path: "/sdcard/Download/DIOS-Overlay-26.12.zip".into(),
                    size_bytes: 18_874_368,
                },
            ],
        }
    }
}
