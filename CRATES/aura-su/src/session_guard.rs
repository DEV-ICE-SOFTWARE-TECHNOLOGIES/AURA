//! OS-free Locked-Bootloader Guard, Spoof-Resistant Session Probe & Compile-Time `WritePermit`.
//!
//! Pure clean-room Rust with `#![forbid(unsafe_code)]`, mockable via `SessionProbeEnv` for
//! zero-root CI, and compatible with `wasm32-unknown-unknown` (no OS syscalls outside
//! `#[cfg(target_os = "linux")]`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::kmi::{KmiInfo, parse_kmi_from_uname};

/// Source path for the tmpfs marker written by `late-load.d/99-aura-daemon.sh`.
pub const LATE_LOAD_MARKER_PATH: &str = "/dev/.aura_late_load";
/// Source path for the tmpfs marker written by `post-fs-data.sh`.
pub const POST_FS_DATA_MARKER_PATH: &str = "/dev/.aura_post_fs_data";

/// Mockable environment probe for bootloader lock state, entry stage, KMI & Zygote ticks.
pub trait SessionProbeEnv: Send + Sync {
    fn read_proc_cmdline(&self) -> Option<String>;
    fn read_proc_bootconfig(&self) -> Option<String> {
        self.read_file_to_string("/proc/bootconfig")
    }
    fn get_prop(&self, key: &str) -> Option<String>;
    fn get_env(&self, key: &str) -> Option<String>;
    fn read_boot_id(&self) -> Option<String>;
    fn path_exists(&self, path: &str) -> bool;
    fn read_file_to_string(&self, path: &str) -> Option<String>;
    /// Returns `(pid, starttime_ticks)` of `zygote64` (preferred) or `zygote` from `/proc/<pid>/stat`.
    fn zygote_start_ticks(&self) -> Option<(u32, u64)>;

    /// Kernel release (`uname -r`) string; defaults to `/proc/sys/kernel/osrelease`
    /// with fallback to `/proc/version`.
    fn read_uname_release(&self) -> Option<String> {
        self.read_file_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.read_file_to_string("/proc/version")
                    .as_deref()
                    .and_then(parse_proc_version_release)
            })
    }
}

/// Extract the kernel release string from `/proc/version` (e.g. `"Linux version 6.12.69-android16-... ..."`).
pub fn parse_proc_version_release(proc_version: &str) -> Option<String> {
    let trimmed = proc_version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() >= 3
        && tokens[0].eq_ignore_ascii_case("Linux")
        && tokens[1].eq_ignore_ascii_case("version")
    {
        return Some(tokens[2].to_string());
    }
    tokens
        .into_iter()
        .find(|tok| tok.contains("-android"))
        .map(str::to_string)
}

/// Authoritative signal source that established the bootloader lock classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockSignalSource {
    ProcCmdline,
    ProcBootconfig,
    SystemProperties,
    XiaomiSecurebootLockstate,
    FailClosedMissingSignals,
}

impl LockSignalSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcCmdline => "proc_cmdline",
            Self::ProcBootconfig => "proc_bootconfig",
            Self::SystemProperties => "system_properties",
            Self::XiaomiSecurebootLockstate => "xiaomi_secureboot_lockstate",
            Self::FailClosedMissingSignals => "fail_closed_missing_signals",
        }
    }
}

/// Spoof-resistant bootloader verification state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BootloaderState {
    Unlocked {
        spoofed_props_detected: bool,
    },
    Locked {
        verified_boot_state: String,
        source: LockSignalSource,
    },
    UnknownFailClosed {
        reason: String,
    },
}

impl BootloaderState {
    pub fn is_unlocked(&self) -> bool {
        matches!(self, Self::Unlocked { .. })
    }

    pub fn write_guard_active(&self) -> bool {
        !self.is_unlocked()
    }

    pub fn summary(&self) -> String {
        match self {
            Self::Unlocked {
                spoofed_props_detected: true,
            } => "unlocked (spoofed_props_detected=true)".to_string(),
            Self::Unlocked {
                spoofed_props_detected: false,
            } => "unlocked".to_string(),
            Self::Locked {
                verified_boot_state,
                source,
            } => format!("locked ({verified_boot_state}, {})", source.as_str()),
            Self::UnknownFailClosed { reason } => format!("unknown_fail_closed ({reason})"),
        }
    }

    pub fn lock_source(&self) -> LockSignalSource {
        match self {
            Self::Unlocked { .. } => LockSignalSource::ProcCmdline,
            Self::Locked { source, .. } => *source,
            Self::UnknownFailClosed { .. } => LockSignalSource::FailClosedMissingSignals,
        }
    }
}

/// High-level AURA runtime session mode derived from bootloader state & entry stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    PersistentUnlocked,
    TemporaryRootLockedBl,
    TemporaryRootUnlockedBl,
    Recovery,
    FailClosedLocked,
}

impl SessionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PersistentUnlocked => "persistent_unlocked",
            Self::TemporaryRootLockedBl => "temporary_root_locked_bl",
            Self::TemporaryRootUnlockedBl => "temporary_root_unlocked_bl",
            Self::Recovery => "recovery",
            Self::FailClosedLocked => "fail_closed_locked",
        }
    }

    pub const fn is_temp_root(self) -> bool {
        matches!(
            self,
            Self::TemporaryRootLockedBl | Self::TemporaryRootUnlockedBl
        )
    }

    pub const fn write_guard_active(self) -> bool {
        matches!(self, Self::TemporaryRootLockedBl | Self::FailClosedLocked)
    }
}

/// Every destructive or partition-modifying operation gated by `WritePermit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedOperation {
    BootPartitionWrite,
    InitBootPartitionWrite,
    SuperPartitionDirectFlash,
    VbmetaWrite,
    RecoveryPartitionFlash,
    SlotSwitchOrBcbWrite,
    SeamlessPathBRamRecovery,
    SeamlessPathCRecoveryReboot,
    RawBlockDeviceRestore,
}

impl ProtectedOperation {
    pub const ALL: [ProtectedOperation; 9] = [
        Self::BootPartitionWrite,
        Self::InitBootPartitionWrite,
        Self::SuperPartitionDirectFlash,
        Self::VbmetaWrite,
        Self::RecoveryPartitionFlash,
        Self::SlotSwitchOrBcbWrite,
        Self::SeamlessPathBRamRecovery,
        Self::SeamlessPathCRecoveryReboot,
        Self::RawBlockDeviceRestore,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::BootPartitionWrite => "boot_partition_write",
            Self::InitBootPartitionWrite => "init_boot_partition_write",
            Self::SuperPartitionDirectFlash => "super_partition_direct_flash",
            Self::VbmetaWrite => "vbmeta_write",
            Self::RecoveryPartitionFlash => "recovery_partition_flash",
            Self::SlotSwitchOrBcbWrite => "slot_switch_or_bcb_write",
            Self::SeamlessPathBRamRecovery => "seamless_path_b_ram_recovery",
            Self::SeamlessPathCRecoveryReboot => "seamless_path_c_recovery_reboot",
            Self::RawBlockDeviceRestore => "raw_block_device_restore",
        }
    }
}

/// Typed guard error returned whenever a destructive operation is blocked.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum GuardError {
    #[error(
        "LOCKED_BOOTLOADER_WRITE_FORBIDDEN: `{operation:?}` blocked in session `{session_mode:?}` ({reason})"
    )]
    LockedBootloaderWriteForbidden {
        operation: ProtectedOperation,
        bootloader_state: BootloaderState,
        session_mode: SessionMode,
        reason: String,
    },
}

/// Complete snapshot produced by `LockedBootloaderGuard::probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionProbeReport {
    pub bootloader_state: BootloaderState,
    pub session_mode: SessionMode,
    pub write_guard_active: bool,
    pub is_temp_root: bool,
    pub late_load_detected: bool,
    pub late_load_reason: Option<String>,
    pub hyperos_detected: bool,
    pub hyperos_version: Option<String>,
    pub kmi: Option<KmiInfo>,
    pub kernel_release: Option<String>,
    pub kernel_boot_id: Option<String>,
    pub allowed_operations: Vec<String>,
    pub blocked_operations: Vec<ProtectedOperation>,
}

/// Opaque compile-time write permit.
///
/// Intentionally NOT `Clone`, NOT `Copy`, NOT `Serialize`, NOT `Deserialize`, and its field is
/// private so only `LockedBootloaderGuard::issue_write_permit` can construct an instance.
#[derive(Debug)]
pub struct WritePermit {
    operation: ProtectedOperation,
}

impl WritePermit {
    pub fn operation(&self) -> ProtectedOperation {
        self.operation
    }

    pub fn ensure_matches(
        &self,
        expected: ProtectedOperation,
        guard_fallback_reason: &str,
    ) -> Result<(), GuardError> {
        if self.operation == expected {
            Ok(())
        } else {
            Err(GuardError::LockedBootloaderWriteForbidden {
                operation: expected,
                bootloader_state: BootloaderState::UnknownFailClosed {
                    reason: format!(
                        "permit mismatch: got {:?}, expected {:?}",
                        self.operation, expected
                    ),
                },
                session_mode: SessionMode::FailClosedLocked,
                reason: guard_fallback_reason.to_string(),
            })
        }
    }
}

/// Compile-time guard enforcing fail-closed write protection on locked/unknown bootloaders.
#[derive(Debug, Clone)]
pub struct LockedBootloaderGuard {
    report: SessionProbeReport,
}

impl LockedBootloaderGuard {
    /// Probe the environment and build a spoof-resistant `LockedBootloaderGuard`.
    pub fn probe(env: &dyn SessionProbeEnv) -> Self {
        let cmdline = env.read_proc_cmdline().unwrap_or_default();
        let bootconfig = env.read_proc_bootconfig().unwrap_or_default();
        let bootloader_state = classify_bootloader(&cmdline, &bootconfig, env);
        let (late_load_detected, late_load_reason) = detect_late_load(env);
        let in_recovery = detect_recovery(&cmdline, &bootconfig, env);

        let session_mode = if in_recovery {
            match &bootloader_state {
                BootloaderState::Unlocked { .. } => SessionMode::Recovery,
                BootloaderState::Locked { .. } | BootloaderState::UnknownFailClosed { .. } => {
                    SessionMode::FailClosedLocked
                }
            }
        } else {
            match &bootloader_state {
                BootloaderState::Unlocked { .. } => {
                    if late_load_detected {
                        SessionMode::TemporaryRootUnlockedBl
                    } else {
                        SessionMode::PersistentUnlocked
                    }
                }
                BootloaderState::Locked { .. } => {
                    if late_load_detected {
                        SessionMode::TemporaryRootLockedBl
                    } else {
                        SessionMode::FailClosedLocked
                    }
                }
                BootloaderState::UnknownFailClosed { .. } => SessionMode::FailClosedLocked,
            }
        };

        let write_guard_active =
            bootloader_state.write_guard_active() || session_mode.write_guard_active();
        let is_temp_root = session_mode.is_temp_root();

        let hyperos_version = non_empty_prop(env, "ro.mi.os.version.name")
            .or_else(|| non_empty_prop(env, "ro.miui.ui.version.name"));
        let hyperos_detected = hyperos_version.is_some();

        let kernel_release = env
            .read_uname_release()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let kmi = kernel_release
            .as_deref()
            .and_then(|u| parse_kmi_from_uname(u).ok());
        let kernel_boot_id = env
            .read_boot_id()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let allowed_operations = vec![
            "aurad_ipc".to_string(),
            "gui_surface_control".to_string(),
            "modules_overlay".to_string(),
            "terminal_shell".to_string(),
            "linux_stage1".to_string(),
            "files_vfs".to_string(),
            "ghost_audit".to_string(),
            "desk_instrument".to_string(),
            "sentinel_firewall".to_string(),
            "boot_inspect_and_build_only".to_string(),
            "super_inspect_and_build_only".to_string(),
            "recovery_inspect_and_convert".to_string(),
            "slot_status_readonly".to_string(),
            "backup_create_readonly".to_string(),
            "backup_verify_readonly".to_string(),
        ];

        let blocked_operations = if write_guard_active {
            ProtectedOperation::ALL.to_vec()
        } else {
            Vec::new()
        };

        Self {
            report: SessionProbeReport {
                bootloader_state,
                session_mode,
                write_guard_active,
                is_temp_root,
                late_load_detected,
                late_load_reason,
                hyperos_detected,
                hyperos_version,
                kmi,
                kernel_release,
                kernel_boot_id,
                allowed_operations,
                blocked_operations,
            },
        }
    }

    pub fn from_report(report: SessionProbeReport) -> Self {
        Self { report }
    }

    pub fn report(&self) -> &SessionProbeReport {
        &self.report
    }

    pub fn bootloader_state(&self) -> &BootloaderState {
        &self.report.bootloader_state
    }

    pub fn session_mode(&self) -> SessionMode {
        self.report.session_mode
    }

    pub fn write_guard_active(&self) -> bool {
        self.report.write_guard_active || !self.report.bootloader_state.is_unlocked()
    }

    pub fn is_temp_root(&self) -> bool {
        self.report.is_temp_root
    }

    /// Read-only cloud backup create & verify are explicitly allowed under ALL session modes
    /// (including `TemporaryRootLockedBl` with active AVB write guard).
    pub const fn allows_readonly_cloud_backup(&self) -> bool {
        true
    }

    /// Issue an opaque `WritePermit` iff the bootloader is definitively verified unlocked.
    ///
    /// Fails closed on `Locked` or `UnknownFailClosed`.
    pub fn issue_write_permit(
        &self,
        operation: ProtectedOperation,
    ) -> Result<WritePermit, GuardError> {
        if !self.write_guard_active()
            && matches!(
                self.report.bootloader_state,
                BootloaderState::Unlocked { .. }
            )
            && matches!(
                self.report.session_mode,
                SessionMode::PersistentUnlocked
                    | SessionMode::TemporaryRootUnlockedBl
                    | SessionMode::Recovery
            )
        {
            Ok(WritePermit { operation })
        } else {
            let reason = match &self.report.bootloader_state {
                BootloaderState::Locked {
                    verified_boot_state,
                    source,
                } => format!(
                    "Bootloader is locked (verifiedbootstate={verified_boot_state}, source={}); AVB write protection prevents hard-brick",
                    source.as_str()
                ),
                BootloaderState::UnknownFailClosed { reason } => {
                    format!("Fail-closed: {reason}")
                }
                BootloaderState::Unlocked { .. } => {
                    "Session mode does not permit partition writes".to_string()
                }
            };
            Err(GuardError::LockedBootloaderWriteForbidden {
                operation,
                bootloader_state: self.report.bootloader_state.clone(),
                session_mode: self.report.session_mode,
                reason,
            })
        }
    }
}

fn non_empty_prop(env: &dyn SessionProbeEnv, key: &str) -> Option<String> {
    env.get_prop(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_cmdline_kv(cmdline: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for tok in cmdline.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn parse_bootconfig_kv(bootconfig: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in bootconfig.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim();
            if !key.is_empty() && !val.is_empty() {
                map.insert(key.to_string(), val.to_string());
            }
        }
    }
    map
}

fn kv_claims_locked(kv: &BTreeMap<String, String>) -> Option<String> {
    let flash = kv.get("androidboot.flash.locked").map(|s| s.as_str());
    let vboot = kv
        .get("androidboot.verifiedbootstate")
        .map(|s| s.to_ascii_lowercase());
    let vbmeta = kv
        .get("androidboot.vbmeta.device_state")
        .map(|s| s.to_ascii_lowercase());
    let locked = flash == Some("1")
        || vbmeta.as_deref() == Some("locked")
        || matches!(vboot.as_deref(), Some("green") | Some("yellow"));
    if locked {
        Some(vboot.unwrap_or_else(|| {
            if flash == Some("1") {
                "green".to_string()
            } else {
                "locked".to_string()
            }
        }))
    } else {
        None
    }
}

fn kv_claims_unlocked(kv: &BTreeMap<String, String>) -> bool {
    let flash = kv.get("androidboot.flash.locked").map(|s| s.as_str());
    let vboot = kv
        .get("androidboot.verifiedbootstate")
        .map(|s| s.to_ascii_lowercase());
    let vbmeta = kv
        .get("androidboot.vbmeta.device_state")
        .map(|s| s.to_ascii_lowercase());
    flash == Some("0")
        || vbmeta.as_deref() == Some("unlocked")
        || vboot.as_deref() == Some("orange")
}

fn props_claim_locked(env: &dyn SessionProbeEnv) -> bool {
    let p_flash = non_empty_prop(env, "ro.boot.flash.locked");
    let p_vboot = non_empty_prop(env, "ro.boot.verifiedbootstate").map(|s| s.to_ascii_lowercase());
    let p_vbmeta =
        non_empty_prop(env, "ro.boot.vbmeta.device_state").map(|s| s.to_ascii_lowercase());
    let p_xiaomi = non_empty_prop(env, "ro.secureboot.lockstate").map(|s| s.to_ascii_lowercase());

    p_flash.as_deref() == Some("1")
        || matches!(p_vboot.as_deref(), Some("green") | Some("yellow"))
        || p_vbmeta.as_deref() == Some("locked")
        || p_xiaomi.as_deref() == Some("locked")
}

fn classify_bootloader(
    cmdline: &str,
    bootconfig: &str,
    env: &dyn SessionProbeEnv,
) -> BootloaderState {
    let cmd_kv = parse_cmdline_kv(cmdline);
    let bc_kv = parse_bootconfig_kv(bootconfig);

    // Strict fail-closed precedence: ANY locked signal in `/proc/cmdline` or `/proc/bootconfig`
    // ALWAYS takes precedence over unlocked signals and over `getprop`.
    // When locked, inspect BOTH kernel maps for an explicit `androidboot.verifiedbootstate`
    // so split `cmdline: flash.locked=1` + `bootconfig: verifiedbootstate=yellow` classifies as AVB Yellow.
    let explicit_vboot = cmd_kv
        .get("androidboot.verifiedbootstate")
        .or_else(|| bc_kv.get("androidboot.verifiedbootstate"))
        .map(|s| s.to_ascii_lowercase());
    if let Some(fallback_state) = kv_claims_locked(&cmd_kv) {
        let verified_boot_state = explicit_vboot
            .filter(|v| matches!(v.as_str(), "green" | "yellow"))
            .unwrap_or(fallback_state);
        return BootloaderState::Locked {
            verified_boot_state,
            source: LockSignalSource::ProcCmdline,
        };
    }
    if let Some(fallback_state) = kv_claims_locked(&bc_kv) {
        let verified_boot_state = explicit_vboot
            .filter(|v| matches!(v.as_str(), "green" | "yellow"))
            .unwrap_or(fallback_state);
        return BootloaderState::Locked {
            verified_boot_state,
            source: LockSignalSource::ProcBootconfig,
        };
    }

    if kv_claims_unlocked(&cmd_kv) || kv_claims_unlocked(&bc_kv) {
        return BootloaderState::Unlocked {
            spoofed_props_detected: props_claim_locked(env),
        };
    }

    // Secondary fallback only when neither `/proc/cmdline` nor `/proc/bootconfig` carries lock tokens.
    let p_flash = non_empty_prop(env, "ro.boot.flash.locked");
    let p_vboot = non_empty_prop(env, "ro.boot.verifiedbootstate").map(|s| s.to_ascii_lowercase());
    let p_vbmeta =
        non_empty_prop(env, "ro.boot.vbmeta.device_state").map(|s| s.to_ascii_lowercase());
    let p_xiaomi = non_empty_prop(env, "ro.secureboot.lockstate").map(|s| s.to_ascii_lowercase());

    let std_locked = p_flash.as_deref() == Some("1")
        || p_vbmeta.as_deref() == Some("locked")
        || matches!(p_vboot.as_deref(), Some("green") | Some("yellow"));
    let xiaomi_locked = p_xiaomi.as_deref() == Some("locked");

    if std_locked {
        return BootloaderState::Locked {
            verified_boot_state: p_vboot.unwrap_or_else(|| "locked".to_string()),
            source: LockSignalSource::SystemProperties,
        };
    }
    if xiaomi_locked {
        return BootloaderState::Locked {
            verified_boot_state: p_vboot.unwrap_or_else(|| "locked".to_string()),
            source: LockSignalSource::XiaomiSecurebootLockstate,
        };
    }

    BootloaderState::UnknownFailClosed {
        reason: "no authoritative unlocked bootloader signal in /proc/cmdline or /proc/bootconfig"
            .to_string(),
    }
}

fn detect_late_load(env: &dyn SessionProbeEnv) -> (bool, Option<String>) {
    if env
        .get_env("KSU_LATE_LOAD")
        .is_some_and(|v| v.trim() == "1")
    {
        return (true, Some("env:KSU_LATE_LOAD=1".to_string()));
    }
    if env.get_env("AURA_ENTRY_STAGE").is_some_and(|v| {
        let low = v.trim().to_ascii_lowercase();
        matches!(
            low.as_str(),
            "late-load" | "sesame-handoff" | "sesame" | "ghost-session"
        )
    }) {
        return (
            true,
            Some(format!(
                "env:AURA_ENTRY_STAGE={}",
                env.get_env("AURA_ENTRY_STAGE").unwrap_or_default().trim()
            )),
        );
    }
    if env.path_exists(crate::temp_root::SESAME_HANDOFF_MARKER_PATH) {
        return (
            true,
            Some(format!(
                "marker:{}",
                crate::temp_root::SESAME_HANDOFF_MARKER_PATH
            )),
        );
    }
    if env.path_exists(LATE_LOAD_MARKER_PATH) {
        return (true, Some(format!("marker:{LATE_LOAD_MARKER_PATH}")));
    }

    // Heuristic: booted Android without post-fs-data marker while `kernelsu` LKM is loaded.
    let boot_completed = non_empty_prop(env, "sys.boot_completed").as_deref() == Some("1");
    let has_post_fs_data = env.path_exists(POST_FS_DATA_MARKER_PATH);
    if boot_completed && !has_post_fs_data {
        let modules = env.read_file_to_string("/proc/modules").unwrap_or_default();
        let has_ksu_module = modules.lines().any(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("kernelsu"))
        });
        if has_ksu_module {
            return (
                true,
                Some("heuristic:boot_completed_without_post_fs_data_and_kernelsu_lkm".to_string()),
            );
        }
    }

    (false, None)
}

fn detect_recovery(cmdline: &str, bootconfig: &str, env: &dyn SessionProbeEnv) -> bool {
    let bootmode = non_empty_prop(env, "ro.bootmode").map(|s| s.to_ascii_lowercase());
    let recovery_prop =
        non_empty_prop(env, "ro.twrp.boot").or_else(|| non_empty_prop(env, "ro.orangefox.boot"));
    if bootmode.as_deref() == Some("recovery") || recovery_prop.is_some() {
        return true;
    }
    if env
        .get_env("AURA_RECOVERY")
        .is_some_and(|v| v.trim() == "1")
    {
        return true;
    }
    let cmd_mode = parse_cmdline_kv(cmdline)
        .get("androidboot.mode")
        .map(|s| s.to_ascii_lowercase());
    let bc_mode = parse_bootconfig_kv(bootconfig)
        .get("androidboot.mode")
        .map(|s| s.to_ascii_lowercase());
    if cmd_mode.as_deref() == Some("recovery") || bc_mode.as_deref() == Some("recovery") {
        return true;
    }
    (env.path_exists("/twres") || env.path_exists("/sbin/recovery"))
        && !env.path_exists("/system/bin/app_process64")
}

/// Deterministic mock environment for zero-root CI unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MockSessionEnv {
    pub cmdline: Option<String>,
    pub props: BTreeMap<String, String>,
    pub envs: BTreeMap<String, String>,
    pub boot_id: Option<String>,
    pub files: BTreeMap<String, String>,
    pub paths: Vec<String>,
    pub zygote_ticks: Option<(u32, u64)>,
    pub uname_release: Option<String>,
}

impl MockSessionEnv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_cmdline(mut self, cmdline: impl Into<String>) -> Self {
        self.cmdline = Some(cmdline.into());
        self
    }

    pub fn with_prop(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.props.insert(key.into(), val.into());
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.envs.insert(key.into(), val.into());
        self
    }

    pub fn with_boot_id(mut self, boot_id: impl Into<String>) -> Self {
        self.boot_id = Some(boot_id.into());
        self
    }

    pub fn with_file(mut self, path: impl Into<String>, content: impl Into<String>) -> Self {
        let p = path.into();
        if !self.paths.contains(&p) {
            self.paths.push(p.clone());
        }
        self.files.insert(p, content.into());
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        let p = path.into();
        if !self.paths.contains(&p) {
            self.paths.push(p);
        }
        self
    }

    pub fn with_zygote_ticks(mut self, pid: u32, ticks: u64) -> Self {
        self.zygote_ticks = Some((pid, ticks));
        self
    }

    pub fn with_uname_release(mut self, uname: impl Into<String>) -> Self {
        self.uname_release = Some(uname.into());
        self
    }
}

impl SessionProbeEnv for MockSessionEnv {
    fn read_proc_cmdline(&self) -> Option<String> {
        self.cmdline.clone()
    }

    fn get_prop(&self, key: &str) -> Option<String> {
        self.props.get(key).cloned()
    }

    fn get_env(&self, key: &str) -> Option<String> {
        self.envs.get(key).cloned()
    }

    fn read_boot_id(&self) -> Option<String> {
        self.boot_id.clone()
    }

    fn path_exists(&self, path: &str) -> bool {
        self.paths.iter().any(|p| p == path) || self.files.contains_key(path)
    }

    fn read_file_to_string(&self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }

    fn zygote_start_ticks(&self) -> Option<(u32, u64)> {
        self.zygote_ticks
    }

    fn read_uname_release(&self) -> Option<String> {
        self.uname_release
            .clone()
            .or_else(|| {
                self.files
                    .get("/proc/sys/kernel/osrelease")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                self.files
                    .get("/proc/version")
                    .map(String::as_str)
                    .and_then(parse_proc_version_release)
            })
    }
}

/// Real Linux / Android environment adapter (zero `unsafe`).
#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxSessionProbeEnv;

#[cfg(target_os = "linux")]
impl LinuxSessionProbeEnv {
    fn parse_proc_stat_starttime(stat: &str) -> Option<u64> {
        let after_comm = stat.rsplit_once(')')?.1;
        // After ')': field 3 is index 0, so field 22 (starttime) is index 19.
        after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
    }
}

#[cfg(target_os = "linux")]
impl SessionProbeEnv for LinuxSessionProbeEnv {
    fn read_proc_cmdline(&self) -> Option<String> {
        std::fs::read_to_string("/proc/cmdline").ok()
    }

    fn get_prop(&self, key: &str) -> Option<String> {
        let bins = ["/system/bin/getprop", "getprop"];
        for bin in bins {
            if let Ok(out) = std::process::Command::new(bin).arg(key).output()
                && out.status.success()
            {
                let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !val.is_empty() {
                    return Some(val);
                }
                return None;
            }
        }
        None
    }

    fn get_env(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn read_boot_id(&self) -> Option<String> {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn path_exists(&self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }

    fn read_file_to_string(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn zygote_start_ticks(&self) -> Option<(u32, u64)> {
        let entries = std::fs::read_dir("/proc").ok()?;
        let mut fallback_zygote = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            let comm_trim = std::fs::read_to_string(entry.path().join("comm"))
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            // On Android, Zygote's `/proc/<pid>/comm` is often `main` while `/proc/<pid>/cmdline`
            // holds `zygote64` or `zygote` (argv[0]).
            let cmdline_argv0 =
                std::fs::read(entry.path().join("cmdline"))
                    .ok()
                    .and_then(|bytes| {
                        let first = bytes.split(|&b| b == 0).next()?;
                        let text = std::str::from_utf8(first).ok()?.trim();
                        let base = text.rsplit('/').next().unwrap_or(text);
                        if base.is_empty() {
                            None
                        } else {
                            Some(base.to_string())
                        }
                    });
            let is_zygote64 =
                comm_trim == "zygote64" || cmdline_argv0.as_deref() == Some("zygote64");
            let is_zygote = comm_trim == "zygote" || cmdline_argv0.as_deref() == Some("zygote");
            if !is_zygote64 && !is_zygote {
                continue;
            }
            let stat_path = entry.path().join("stat");
            let Ok(stat) = std::fs::read_to_string(stat_path) else {
                continue;
            };
            if let Some(ticks) = Self::parse_proc_stat_starttime(&stat) {
                if is_zygote64 {
                    return Some((pid, ticks));
                }
                fallback_zygote = Some((pid, ticks));
            }
        }
        fallback_zygote
    }

    fn read_uname_release(&self) -> Option<String> {
        if let Some(rel) = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            return Some(rel);
        }
        if let Some(rel) = std::fs::read_to_string("/proc/version")
            .ok()
            .as_deref()
            .and_then(parse_proc_version_release)
        {
            return Some(rel);
        }
        for bin in ["/system/bin/uname", "uname"] {
            if let Ok(out) = std::process::Command::new(bin).arg("-r").output()
                && out.status.success()
            {
                let rel = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !rel.is_empty() {
                    return Some(rel);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poco_f8_ultra_hyperos4_locked_bl_temp_root() {
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green androidboot.slot_suffix=_a")
            .with_prop("ro.secureboot.lockstate", "locked")
            .with_prop("ro.mi.os.version.name", "OS4.0.3.0")
            .with_prop("sys.boot_completed", "1")
            .with_env("KSU_LATE_LOAD", "1")
            .with_boot_id("boot-id-poco-001")
            .with_uname_release("6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k")
            .with_zygote_ticks(1200, 500);

        let guard = LockedBootloaderGuard::probe(&env);
        assert_eq!(guard.session_mode(), SessionMode::TemporaryRootLockedBl);
        assert!(guard.write_guard_active());
        assert!(guard.is_temp_root());
        assert!(guard.report().hyperos_detected);
        assert_eq!(
            guard.report().kmi.as_ref().map(|k| k.kmi.as_str()),
            Some("android16-6.12")
        );
        assert_eq!(
            guard
                .report()
                .kmi
                .as_ref()
                .and_then(|k| k.page_size_hint.as_deref()),
            Some("4k")
        );

        for op in ProtectedOperation::ALL {
            let err = guard.issue_write_permit(op).unwrap_err();
            assert!(matches!(
                err,
                GuardError::LockedBootloaderWriteForbidden { operation, .. } if operation == op
            ));
        }
    }

    #[test]
    fn unlocked_bl_with_pif_resetprop_spoof_stays_unlocked() {
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange androidboot.vbmeta.device_state=unlocked")
            .with_prop("ro.boot.flash.locked", "1")
            .with_prop("ro.boot.verifiedbootstate", "green")
            .with_prop("ro.boot.vbmeta.device_state", "locked")
            .with_prop("ro.secureboot.lockstate", "locked");

        let guard = LockedBootloaderGuard::probe(&env);
        assert_eq!(
            guard.bootloader_state(),
            &BootloaderState::Unlocked {
                spoofed_props_detected: true
            }
        );
        assert_eq!(guard.session_mode(), SessionMode::PersistentUnlocked);
        assert!(!guard.write_guard_active());
        let permit = guard
            .issue_write_permit(ProtectedOperation::BootPartitionWrite)
            .expect("unlocked cmdline must override spoofed getprop");
        assert_eq!(permit.operation(), ProtectedOperation::BootPartitionWrite);
    }

    #[test]
    fn empty_env_fails_closed() {
        let env = MockSessionEnv::new();
        let guard = LockedBootloaderGuard::probe(&env);
        assert!(matches!(
            guard.bootloader_state(),
            BootloaderState::UnknownFailClosed { .. }
        ));
        assert_eq!(guard.session_mode(), SessionMode::FailClosedLocked);
        assert!(guard.write_guard_active());
        for op in ProtectedOperation::ALL {
            assert!(guard.issue_write_permit(op).is_err());
        }
    }

    #[test]
    fn heuristic_detects_late_load_from_proc_modules() {
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
            .with_prop("sys.boot_completed", "1")
            .with_file(
                "/proc/modules",
                "kernelsu 204800 0 - Live 0x0000000000000000 (O)\n",
            );
        let guard = LockedBootloaderGuard::probe(&env);
        assert!(guard.report().late_load_detected);
        assert_eq!(guard.session_mode(), SessionMode::TemporaryRootLockedBl);
    }

    #[test]
    fn xiaomi_secureboot_lockstate_fallback_locks_guard() {
        let env = MockSessionEnv::new().with_prop("ro.secureboot.lockstate", "locked");
        let guard = LockedBootloaderGuard::probe(&env);
        assert_eq!(
            guard.bootloader_state(),
            &BootloaderState::Locked {
                verified_boot_state: "locked".to_string(),
                source: LockSignalSource::XiaomiSecurebootLockstate,
            }
        );
        assert!(guard.write_guard_active());
    }

    #[test]
    fn falls_back_to_proc_version_when_osrelease_unreadable() {
        let env = MockSessionEnv::new()
            .with_prop("ro.boot.flash.locked", "1")
            .with_prop("ro.boot.verifiedbootstate", "green")
            .with_file(
                "/proc/version",
                "Linux version 6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k (build-user@build-host) #1 SMP PREEMPT\n",
            );
        let guard = LockedBootloaderGuard::probe(&env);
        assert_eq!(
            guard.report().kernel_release.as_deref(),
            Some("6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k")
        );
        assert_eq!(
            guard.report().kmi.as_ref().map(|k| k.kmi.as_str()),
            Some("android16-6.12")
        );
        assert_eq!(
            guard
                .report()
                .kmi
                .as_ref()
                .and_then(|k| k.page_size_hint.as_deref()),
            Some("4k")
        );
    }

    #[test]
    fn temp_root_locked_bl_allows_readonly_cloud_backup_and_blocks_partition_writes() {
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
            .with_env("KSU_LATE_LOAD", "1");
        let guard = LockedBootloaderGuard::probe(&env);
        assert_eq!(guard.session_mode(), SessionMode::TemporaryRootLockedBl);
        assert!(guard.allows_readonly_cloud_backup());
        assert!(
            guard
                .report()
                .allowed_operations
                .contains(&"backup_create_readonly".to_string())
        );
        assert!(
            guard
                .report()
                .allowed_operations
                .contains(&"backup_verify_readonly".to_string())
        );
        assert!(
            guard
                .issue_write_permit(ProtectedOperation::BootPartitionWrite)
                .is_err()
        );
    }

    #[test]
    fn unlocked_proc_bootconfig_with_empty_cmdline_permits_writes() {
        let env = MockSessionEnv::new()
            .with_cmdline("")
            .with_file(
                "/proc/bootconfig",
                "androidboot.slot_suffix = \"_b\"\nandroidboot.vbmeta.device_state = \"unlocked\"\nandroidboot.verifiedbootstate = \"orange\"\n",
            )
            .with_prop("ro.boot.verifiedbootstate", "orange")
            .with_prop("ro.boot.vbmeta.device_state", "unlocked");
        let guard = LockedBootloaderGuard::probe(&env);
        assert!(guard.bootloader_state().is_unlocked());
        assert!(!guard.write_guard_active());
        assert!(
            guard
                .issue_write_permit(ProtectedOperation::InitBootPartitionWrite)
                .is_ok()
        );
    }

    #[test]
    fn locked_proc_bootconfig_overrides_spoofed_props() {
        let env = MockSessionEnv::new()
            .with_cmdline("")
            .with_file(
                "/proc/bootconfig",
                "androidboot.verifiedbootstate = \"green\"\nandroidboot.vbmeta.device_state = \"locked\"\n",
            )
            .with_prop("ro.boot.verifiedbootstate", "orange")
            .with_prop("ro.boot.flash.locked", "0");
        let guard = LockedBootloaderGuard::probe(&env);
        assert_eq!(
            guard.bootloader_state(),
            &BootloaderState::Locked {
                verified_boot_state: "green".to_string(),
                source: LockSignalSource::ProcBootconfig,
            }
        );
        assert!(guard.write_guard_active());
        assert!(
            guard
                .issue_write_permit(ProtectedOperation::InitBootPartitionWrite)
                .is_err()
        );
    }

    #[test]
    fn conflicting_cmdline_unlocked_and_bootconfig_locked_fails_closed() {
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange")
            .with_file(
                "/proc/bootconfig",
                "androidboot.verifiedbootstate = \"green\"\n",
            );
        let guard = LockedBootloaderGuard::probe(&env);
        assert_eq!(
            guard.bootloader_state(),
            &BootloaderState::Locked {
                verified_boot_state: "green".to_string(),
                source: LockSignalSource::ProcBootconfig,
            }
        );
        assert!(guard.write_guard_active());
    }

    #[test]
    fn recovery_detected_via_env_or_twres_without_app_process64() {
        let env1 = MockSessionEnv::new()
            .with_file(
                "/proc/bootconfig",
                "androidboot.verifiedbootstate = \"orange\"\n",
            )
            .with_env("AURA_RECOVERY", "1");
        let g1 = LockedBootloaderGuard::probe(&env1);
        assert_eq!(g1.session_mode(), SessionMode::Recovery);
        assert!(!g1.write_guard_active());

        let env2 = MockSessionEnv::new()
            .with_file(
                "/proc/bootconfig",
                "androidboot.verifiedbootstate = \"orange\"\n",
            )
            .with_path("/twres");
        let g2 = LockedBootloaderGuard::probe(&env2);
        assert_eq!(g2.session_mode(), SessionMode::Recovery);
        assert!(!g2.write_guard_active());
    }

    #[test]
    fn split_cmdline_locked_and_bootconfig_yellow_classifies_avb_yellow_fail_closed() {
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1")
            .with_file(
                "/proc/bootconfig",
                "androidboot.verifiedbootstate = \"yellow\"\nandroidboot.vbmeta.device_state = \"locked\"\n",
            );
        let guard = LockedBootloaderGuard::probe(&env);
        assert_eq!(
            guard.bootloader_state(),
            &BootloaderState::Locked {
                verified_boot_state: "yellow".to_string(),
                source: LockSignalSource::ProcCmdline,
            }
        );
        assert!(guard.write_guard_active());
        assert!(
            guard
                .issue_write_permit(ProtectedOperation::InitBootPartitionWrite)
                .is_err()
        );
    }

    #[test]
    fn sesame_handoff_marker_keeps_locked_bl_green_write_guard_active() {
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
            .with_path(crate::temp_root::SESAME_HANDOFF_MARKER_PATH);
        let guard = LockedBootloaderGuard::probe(&env);
        assert_eq!(guard.session_mode(), SessionMode::TemporaryRootLockedBl);
        assert!(guard.write_guard_active());
        assert!(guard.is_temp_root());
        for op in ProtectedOperation::ALL {
            assert!(guard.issue_write_permit(op).is_err());
        }
    }
}
