//! Core OS-free types for Universal AURA Recovery (build-time hijack & runtime hydration).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::donor::DonorFlavor;

/// Detected compression format of a recovery/vendor_boot ramdisk blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RamdiskCompressionKind {
    #[default]
    None,
    Gzip,
    Lz4Legacy,
    Zstd,
    Unknown,
}

impl RamdiskCompressionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Lz4Legacy => "lz4_legacy",
            Self::Zstd => "zstd",
            Self::Unknown => "unknown",
        }
    }
}

/// Container format carrying a recovery ramdisk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImageContainer {
    /// Standalone `ANDROID!` recovery image (header versions 0–4).
    RecoveryImg { header_version: u32 },
    /// `VNDRBOOT` v4 image containing a `VENDOR_RAMDISK_TYPE_RECOVERY` (type 2) fragment.
    VendorBootV4Fragment {
        fragment_index: usize,
        fragment_count: usize,
        fragment_name: String,
    },
    /// Shared ramdisk (`ANDROID!` boot image v0–v4 with first-stage init, or `VNDRBOOT` v3).
    BootImgSharedRamdisk {
        header_version: u32,
        is_vendor_boot_v3: bool,
    },
}

impl ImageContainer {
    pub fn default_partition_name(&self) -> &'static str {
        match self {
            Self::RecoveryImg { .. } => "recovery",
            Self::VendorBootV4Fragment { .. } => "vendor_boot",
            Self::BootImgSharedRamdisk {
                is_vendor_boot_v3: true,
                ..
            } => "vendor_boot",
            Self::BootImgSharedRamdisk {
                is_vendor_boot_v3: false,
                ..
            } => "boot",
        }
    }
}

/// Classification of the source recovery image prior to hijacking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum RecoverySourceKind {
    /// Existing custom recovery (TWRP / OrangeFox / PBRP / Lineage).
    DonorCustom {
        variant: DonorFlavor,
        has_prepdecrypt: bool,
    },
    /// Stock OEM recovery image or `vendor_boot` recovery fragment.
    StockOem {
        container: ImageContainer,
        has_touch_modules: bool,
    },
}

impl RecoverySourceKind {
    pub fn is_donor(&self) -> bool {
        matches!(self, Self::DonorCustom { .. })
    }
}

/// Encryption state of `/data` reported honestly in Recovery UI & Trust Bar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FbeState {
    Unlocked { method: String },
    Locked { reason: String },
    Unencrypted,
}

impl FbeState {
    pub fn is_unlocked(&self) -> bool {
        matches!(self, Self::Unlocked { .. } | Self::Unencrypted)
    }

    pub fn trust_badge(&self) -> &'static str {
        if self.is_unlocked() {
            "FBE UNLOCKED"
        } else {
            "FBE LOCKED"
        }
    }
}

/// Conversion mode selected for `hijack_recovery_image`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HijackMode {
    #[default]
    Auto,
    Stock,
    Donor,
}

/// Summary of a single `vendor_boot` v4 ramdisk table fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorFragmentSummary {
    pub index: usize,
    pub ramdisk_type: u32,
    pub name: String,
    pub offset: u32,
    pub size: u32,
}

/// Full OS-free inspection report for stock or donor recovery containers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryInspection {
    pub container: ImageContainer,
    pub source_kind: RecoverySourceKind,
    pub compression: RamdiskCompressionKind,
    pub input_sha256: String,
    pub total_size: usize,
    pub entry_count: usize,
    pub ramdisk_compressed_size: usize,
    pub ramdisk_uncompressed_size: usize,
    pub estimated_free_budget_bytes: usize,
    pub strippable_localization_count: usize,
    pub strippable_localization_bytes: usize,
    pub has_legacy_recovery_bin: bool,
    pub has_fbe_decrypt_assets: bool,
    pub has_touch_modules: bool,
    pub has_existing_seamless_pub: bool,
    pub has_avb_footer: bool,
    pub vendor_fragments: Vec<VendorFragmentSummary>,
}

/// Declarative per-device `vendor_dlkm` touchscreen hydration quirks.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DlkmTouchQuirk {
    #[serde(default)]
    pub extra_modules: Vec<String>,
    #[serde(default)]
    pub firmware_dir: Option<String>,
    #[serde(default)]
    pub load_delay_ms: Option<u64>,
    #[serde(default)]
    pub post_load_sysfs: BTreeMap<String, String>,
}

/// Declarative per-device live-vendor FBE borrowing quirks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FbeBorrowQuirk {
    #[serde(default)]
    pub extra_services: Vec<String>,
    #[serde(default)]
    pub extra_mounts: Vec<String>,
    #[serde(default)]
    pub required_props: Vec<String>,
    #[serde(default = "default_borrow_timeout_ms")]
    pub borrow_timeout_ms: u64,
    #[serde(default = "default_true")]
    pub supported: bool,
}

impl Default for FbeBorrowQuirk {
    fn default() -> Self {
        Self {
            extra_services: Vec::new(),
            extra_mounts: Vec::new(),
            required_props: Vec::new(),
            borrow_timeout_ms: default_borrow_timeout_ms(),
            supported: true,
        }
    }
}

const fn default_borrow_timeout_ms() -> u64 {
    8000
}

const fn default_true() -> bool {
    true
}

/// Declarative per-device recovery Wi-Fi driver & supplicant hydration quirks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryWifiQuirk {
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub firmware_dirs: Vec<String>,
    #[serde(default)]
    pub helper_daemons: Vec<String>,
    #[serde(default)]
    pub sysfs_triggers: BTreeMap<String, String>,
    #[serde(default = "default_wpa_supplicant_paths")]
    pub wpa_supplicant_paths: Vec<String>,
    #[serde(default = "default_wifi_iface")]
    pub iface_name: String,
}

impl Default for RecoveryWifiQuirk {
    fn default() -> Self {
        Self {
            modules: Vec::new(),
            firmware_dirs: Vec::new(),
            helper_daemons: Vec::new(),
            sysfs_triggers: BTreeMap::new(),
            wpa_supplicant_paths: default_wpa_supplicant_paths(),
            iface_name: default_wifi_iface(),
        }
    }
}

fn default_wpa_supplicant_paths() -> Vec<String> {
    vec![
        "/mnt/aura_vendor/bin/hw/wpa_supplicant".into(),
        "/mnt/aura_system/system/bin/wpa_supplicant".into(),
    ]
}

fn default_wifi_iface() -> String {
    "wlan0".into()
}

/// Device-specific recovery quirk profile parsed from `[[device]]` entries in `REGISTRY/device-quirks.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct QuirkProfile {
    pub id: String,
    #[serde(default)]
    pub match_platform: Vec<String>,
    #[serde(default)]
    pub match_brand: Vec<String>,
    #[serde(default)]
    pub match_device: Vec<String>,
    #[serde(default)]
    pub dlkm_touch: DlkmTouchQuirk,
    #[serde(default)]
    pub fbe_borrow: FbeBorrowQuirk,
    #[serde(default)]
    pub recovery_wifi: RecoveryWifiQuirk,
}

/// Build-time request for Universal AURA Recovery hijacking.
pub struct HijackRequest<'a> {
    pub mode: HijackMode,
    pub seamless_pubkey_hex: String,
    pub device_codename: Option<String>,
    pub aura_binary_bytes: Option<Vec<u8>>,
    pub partition_budget_bytes: Option<usize>,
    pub preserve_legacy_fallback: bool,
    pub force_split_stage: bool,
    pub avb_strategy: aura_su::AvbFooterStrategy<'a>,
    pub avb_partition_name: Option<String>,
}

/// Output summary produced by `hijack_recovery_image`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HijackReport {
    pub source_kind: RecoverySourceKind,
    pub container: ImageContainer,
    pub compression: RamdiskCompressionKind,
    pub input_sha256: String,
    pub output_sha256: String,
    pub output_size: usize,
    pub used_split_staging: bool,
    pub legacy_fallback_preserved: bool,
    pub aura_binary_embedded: bool,
    pub stripped_localization_count: usize,
    pub stripped_localization_bytes: usize,
    pub avb_footer_applied: bool,
    pub injected_paths: Vec<String>,
    #[serde(skip_serializing)]
    pub output_bytes: Vec<u8>,
}

/// Plan summary describing what actions a hijack would take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HijackPlan {
    pub effective_mode: HijackMode,
    pub container: ImageContainer,
    pub compression: RamdiskCompressionKind,
    pub strip_localization_count: usize,
    pub strip_localization_bytes: usize,
    pub will_split_stage: bool,
    pub will_preserve_legacy: bool,
}

/// Detected direct touchscreen input device capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectTouchDevice {
    pub event_path: String,
    pub name: String,
    pub has_input_prop_direct: bool,
    pub has_abs_mt_position_x: bool,
}

impl DirectTouchDevice {
    pub fn is_direct_touch(&self) -> bool {
        self.has_input_prop_direct && self.has_abs_mt_position_x
    }
}

/// Opaque mount handle returned by `RuntimePlatform::mount_logical_ro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountToken {
    pub partition_name: String,
    pub mount_point: String,
    pub dm_name: Option<String>,
}

/// Opaque handle representing a live isolated FBE borrow namespace worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BorrowHandle {
    pub pid: i32,
    pub unlocked: bool,
    pub method: String,
    pub failure_reason: Option<String>,
}

/// Single service entry scheduled inside the isolated FBE borrow namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BorrowServiceSpec {
    pub name: String,
    pub binary: String,
    pub args: Vec<String>,
    pub role: String,
    pub user: Option<String>,
    pub seclabel: Option<String>,
}

/// Deterministic plan executed by the Live-Vendor FBE Borrowing worker.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BorrowPlan {
    pub services: Vec<BorrowServiceSpec>,
    pub hals: Vec<crate::vintf_parse::VintfHalEntry>,
    pub sync_props: Vec<String>,
    pub extra_mounts: Vec<String>,
    pub borrow_timeout_ms: u64,
    pub supported: bool,
    /// Security invariant: ALWAYS `false` (AURA Recovery never sends `early_boot_ended`).
    pub send_early_boot_ended: bool,
}

/// How touchscreen navigation was made available during recovery boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchHydrationMode {
    Native,
    DlkmLoaded,
    #[default]
    KeyNavFallback,
}

impl TouchHydrationMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Native => "Native",
            Self::DlkmLoaded => "DLKM Loaded",
            Self::KeyNavFallback => "KeyNav Fallback",
        }
    }
}

/// Telemetry emitted after Phase A (`vendor_dlkm` touch hydration).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TouchHydrationReport {
    pub mode: TouchHydrationMode,
    pub keynav_ready: bool,
    pub loaded_modules: Vec<String>,
    pub skipped_blacklisted: Vec<String>,
    pub touch_devices: Vec<DirectTouchDevice>,
    pub notes: Vec<String>,
}

/// Telemetry emitted after Phase B (Live-Vendor FBE borrowing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FbeHydrationReport {
    pub state: FbeState,
    pub services_started: usize,
    pub teardown_completed: bool,
    pub early_boot_ended_sent: bool,
}

/// Mockable OS boundary isolating all Linux recovery runtime syscalls for zero-root tests.
pub trait RuntimePlatform {
    fn probe_direct_touch_devices(&self) -> crate::RecoveryResult<Vec<DirectTouchDevice>>;
    fn read_bus_modaliases(&self) -> crate::RecoveryResult<Vec<String>>;
    fn mount_logical_ro(
        &self,
        partition_name: &str,
        mount_point: &str,
    ) -> crate::RecoveryResult<MountToken>;
    fn unmount_logical(&self, token: MountToken) -> crate::RecoveryResult<()>;
    fn set_firmware_search_path(&self, path: &str) -> crate::RecoveryResult<()>;
    fn load_kernel_module(&self, ko_path: &str, params: &str) -> crate::RecoveryResult<()>;
    fn wait_for_touch_hotplug(
        &self,
        timeout_ms: u64,
    ) -> crate::RecoveryResult<Vec<DirectTouchDevice>>;
    fn spawn_borrow_namespace(
        &self,
        plan: &BorrowPlan,
        credential: Option<&aura_su::ZeroizingSecret>,
    ) -> crate::RecoveryResult<BorrowHandle>;
    fn teardown_borrow_namespace(&self, handle: BorrowHandle) -> crate::RecoveryResult<()>;
}

/// OS-free Phase B orchestrator ensuring guaranteed teardown and honest `FbeState::Locked` fallback.
pub fn orchestrate_fbe_borrow(
    platform: &dyn RuntimePlatform,
    plan: &BorrowPlan,
    credential: Option<&aura_su::ZeroizingSecret>,
) -> FbeHydrationReport {
    if !plan.supported {
        return FbeHydrationReport {
            state: FbeState::Locked {
                reason: "FBE borrowing disabled by device quirk".into(),
            },
            services_started: 0,
            teardown_completed: true,
            early_boot_ended_sent: false,
        };
    }
    if plan.send_early_boot_ended {
        return FbeHydrationReport {
            state: FbeState::Locked {
                reason: "security invariant violated: early_boot_ended forbidden".into(),
            },
            services_started: 0,
            teardown_completed: true,
            early_boot_ended_sent: false,
        };
    }
    match platform.spawn_borrow_namespace(plan, credential) {
        Ok(handle) => {
            let unlocked = handle.unlocked;
            let method = handle.method.clone();
            let reason = handle
                .failure_reason
                .clone()
                .unwrap_or_else(|| "borrow namespace did not unlock /data".into());
            let teardown_ok = platform.teardown_borrow_namespace(handle).is_ok();
            let state = if unlocked {
                FbeState::Unlocked { method }
            } else {
                FbeState::Locked { reason }
            };
            FbeHydrationReport {
                state,
                services_started: plan.services.len(),
                teardown_completed: teardown_ok,
                early_boot_ended_sent: false,
            }
        }
        Err(err) => FbeHydrationReport {
            state: FbeState::Locked {
                reason: err.to_string(),
            },
            services_started: 0,
            teardown_completed: true,
            early_boot_ended_sent: false,
        },
    }
}

/// OS-free Phase A orchestrator checking native touch before attempting `vendor_dlkm` hydration.
pub fn orchestrate_touch_hydration(
    platform: &dyn RuntimePlatform,
    load_plan: &crate::mod_resolve::TouchLoadPlan,
    firmware_dir: Option<&str>,
    hotplug_timeout_ms: u64,
    keynav_ready: bool,
) -> TouchHydrationReport {
    let mut report = TouchHydrationReport {
        keynav_ready,
        skipped_blacklisted: load_plan.blacklisted_skipped.clone(),
        ..Default::default()
    };

    if let Ok(existing) = platform.probe_direct_touch_devices() {
        let direct: Vec<_> = existing
            .into_iter()
            .filter(DirectTouchDevice::is_direct_touch)
            .collect();
        if !direct.is_empty() {
            report.mode = TouchHydrationMode::Native;
            report.touch_devices = direct;
            return report;
        }
    }

    if load_plan.load_order.is_empty() {
        report.mode = TouchHydrationMode::KeyNavFallback;
        report
            .notes
            .push("no allowlisted touch modules to load".into());
        return report;
    }

    let dlkm_tok = match platform.mount_logical_ro("vendor_dlkm", "/mnt/aura_dlkm") {
        Ok(t) => t,
        Err(e) => {
            report.mode = TouchHydrationMode::KeyNavFallback;
            report.notes.push(format!("vendor_dlkm mount failed: {e}"));
            return report;
        }
    };

    if let Some(fw) = firmware_dir {
        let _ = platform.set_firmware_search_path(fw);
    }

    for ko in &load_plan.load_order {
        if platform.load_kernel_module(ko, "").is_ok() {
            report.loaded_modules.push(ko.clone());
        } else {
            report.notes.push(format!("failed loading {ko}"));
        }
    }

    let hotplug = platform
        .wait_for_touch_hotplug(hotplug_timeout_ms)
        .unwrap_or_default()
        .into_iter()
        .filter(DirectTouchDevice::is_direct_touch)
        .collect::<Vec<_>>();

    let _ = platform.unmount_logical(dlkm_tok);

    if !hotplug.is_empty() {
        report.mode = TouchHydrationMode::DlkmLoaded;
        report.touch_devices = hotplug;
    } else {
        report.mode = TouchHydrationMode::KeyNavFallback;
        report
            .notes
            .push("no direct touch device appeared before hotplug timeout".into());
    }
    report
}
