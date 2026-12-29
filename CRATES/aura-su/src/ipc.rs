//! Versioned length-prefixed JSON IPC protocol and Zero-Trust peer authentication
//! for `aurad` and the Zero-UI `AuraTrigger` stub.

use std::io::{Cursor, Read, Write};
use std::path::Path;

use aura_core::{
    ExecutionContext, KineticCheckpoint, RootFamily, RootVariant, SeamlessTier, SettingValue,
};
use aura_pkg::sha256_hex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::error::{RootError, RootResult};
use crate::sys::{FsOps, SysEnv};

pub const IPC_PROTOCOL_VERSION_V1: u32 = 1;
pub const IPC_PROTOCOL_VERSION: u32 = 2;
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

pub const AURAD_DIR: &str = "/data/adb/aura";
pub const AURAD_SOCKET_PATH: &str = "/data/adb/aura/aurad.sock";
pub const AURAD_ANDROID_SOCKET_PATH: &str = "/dev/socket/aurad";
pub const AURAD_LOCK_PATH: &str = "/data/adb/aura/aurad.lock";
pub const AURAD_TRIGGER_ABSTRACT_NAME: &str = "dev.ice.aura.trigger";
pub const AURAD_PID_PATH: &str = "/data/adb/aura/aurad.pid";
pub const AURAD_STATE_PATH: &str = "/data/adb/aura/state.json";
pub const TRIGGER_CERT_PIN_PATH: &str = "/data/adb/aura/trigger.cert.sha256";
pub const AURA_TRIGGER_PACKAGE: &str = "dev.ice.aura.trigger";
pub const DIOS_BRIDGE_PACKAGE: &str = "org.dios.bridge";
pub const DIOS_SHELL_PACKAGE: &str = "org.dios.shell";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcEnvelope<T> {
    pub protocol_version: u32,
    pub request_id: u64,
    pub payload: T,
}

impl<T> IpcEnvelope<T> {
    pub fn new(request_id: u64, payload: T) -> Self {
        Self::with_version(IPC_PROTOCOL_VERSION, request_id, payload)
    }

    pub fn with_version(protocol_version: u32, request_id: u64, payload: T) -> Self {
        Self {
            protocol_version,
            request_id,
            payload,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    /// Only allowed opcode for the Zero-UI stub APK `AuraTrigger` (launches SurfaceControl GUI).
    OpenGui,
    Ping,
    GetStatus,
    GetTelemetry,
    GetSettingsSchema {
        context: ExecutionContext,
    },
    ApplySetting {
        key: String,
        value: SettingValue,
    },
    ListModules,
    SetModuleEnabled {
        id: String,
        enabled: bool,
    },
    SetModuleRemove {
        id: String,
        pending_remove: bool,
    },
    InstallModuleZip {
        zip_path: String,
        expected_sha256: Option<String>,
        ed25519_pubkey: Option<String>,
        ed25519_sig: Option<String>,
        selected_props: Vec<String>,
        selected_dirs: Vec<String>,
    },
    RunTakeover {
        dry_run: bool,
        #[serde(default)]
        replace_legacy_managers: bool,
    },
    RunSelfTest,
    ListLegacyManagers,
    InspectBootTarget {
        method: RootFamily,
        slot: Option<String>,
    },
    PatchBootImage {
        method: RootFamily,
        variant: RootVariant,
        input_image: Option<String>,
        target_slot: Option<String>,
        superkey: Option<String>,
        kpm_paths: Vec<String>,
        allow_ors_handover: bool,
    },
    ListSnapshots,
    RestoreSnapshot {
        snapshot_id: String,
    },
    WebUiControl {
        action: String,
        port: Option<u16>,
    },
    GetSeamlessStatus,
    SetStrictMode {
        enabled: bool,
    },
    PrepareSeamlessHandoff {
        target_tier: SeamlessTier,
        checkpoint: KineticCheckpoint,
        queue: crate::seamless::OfflineQueue,
        confirm_token_digest: Option<String>,
    },
    ReadAuditLog {
        limit: usize,
    },
    /// Probe bootloader lock state, KMI, late-load status & Zygote-Sync (`uid == 0` only).
    GetSessionStatus,
    /// Trigger `ksud soft-reboot` preserving Temporary Root (`uid == 0` only; never silent cold fallback).
    TriggerSoftReboot {
        reason: String,
        #[serde(default = "default_true")]
        require_preserve_root: bool,
    },
    /// Read persistent conflict-free `AuraOptions` from `/data/adb/aura/options.toml` (`uid == 0`).
    GetOptions,
    /// Atomically persist `AuraOptions` serialized as TOML (lossless unknown keys, `0600`, `.bak`).
    SaveOptions {
        options_toml: String,
    },
    /// Check GitHub Releases for a newer AURA OTA update using Pure-Rust `rustls`.
    CheckSelfUpdate {
        #[serde(default)]
        channel: Option<String>,
    },
    /// Download, SHA-256 verify, and atomically apply an AURA OTA update.
    ApplySelfUpdate {
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        expected_pubkey_hex: Option<String>,
        #[serde(default)]
        channel: Option<String>,
    },
    /// Query status of the `aurad` background Cloud Backup worker.
    BackupStatus,
    /// Start or resume a Doze-immune read-only Cloud Backup job in `aurad`.
    BackupStart {
        account: String,
        preset: String,
        mode: String,
        #[serde(default)]
        hybrid_threshold_mib: Option<u64>,
        #[serde(default)]
        encrypt: bool,
        #[serde(default)]
        bypass_charging: bool,
        #[serde(default)]
        resume: bool,
        #[serde(default)]
        source_dir: Option<String>,
        #[serde(default)]
        device_codename: Option<String>,
    },
    /// Request graceful cancellation of an active Cloud Backup job.
    BackupCancel,
    /// Run the read-only Verify gate (`remote_id`, sizes, `md5Checksum`) for a Cloud Backup.
    BackupVerify {
        account: String,
        backup_name: String,
    },
    /// List discovered `*-BACKUP-*` folders on the configured Google Drive account.
    BackupList {
        account: String,
    },
    /// Stream-restore a Cloud Backup into `target_dir` (with Path-Traversal/Zip-Slip guard).
    BackupRestore {
        account: String,
        backup_name: String,
        target_dir: String,
        #[serde(default)]
        restore_dna: bool,
        #[serde(default)]
        restore_appdata: bool,
    },
    /// Re-randomize the Stealth-Trigger APK (`com.<rand8>.<rand6>`, `@<rand12>`, fresh V2 cert).
    ReRandomizeTrigger {
        #[serde(default)]
        label: Option<String>,
    },
    /// Completely uninstall AURA (`/data/adb/aura/`, `99-aura.sh` hooks, CLI symlinks, trigger APK).
    UninstallAura,
    /// Query native `"aura_su_v1"` Generic Netlink kernel engine status (`uid == 0` only).
    UapiStatus,
    /// Grant a granular per-UID role via `"aura_su_v1"` `CMD_GRANT_UID` (`uid == 0` only).
    UapiGrantUid {
        spec: crate::uapi::GrantSpec,
    },
    /// Revoke all kernel capability grants for a UID via `CMD_REVOKE_UID` (`uid == 0` only).
    UapiRevokeUid {
        uid: u32,
    },
    /// Stage an Opt-In RCU VFS rule via `CMD_VFS_RULE_ADD` (`uid == 0` only).
    UapiVfsRuleAdd {
        rule: crate::uapi::VfsRuleSpec,
    },
    /// Delete a staged Opt-In RCU VFS rule via `CMD_VFS_RULE_DEL` (`uid == 0` only).
    UapiVfsRuleDel {
        rule_id: u32,
    },
    /// Atomically swap staged VFS rules live via `CMD_VFS_COMMIT` (`uid == 0` only).
    UapiVfsCommit,
    /// List cached staged VFS rules plus active kernel counts (`uid == 0` only).
    UapiVfsList,
    /// Toggle kernel FRP-Write-Guard via `CMD_FRP_GUARD_SET` (`uid == 0` only).
    UapiFrpGuardSet {
        enabled: bool,
        #[serde(default)]
        hardware_gate_confirmed: bool,
    },
    /// Read active Channel-A stealth hygiene config (`uid == 0` only).
    UapiStealthGet,
    /// Update Channel-A stealth hygiene config via `CMD_STEALTH_CONFIG` (`uid == 0` only).
    UapiStealthSet {
        config: crate::uapi::StealthConfig,
    },
    /// List installed Android packages merged with active AURA-SU grants (`uid == 0` only).
    ListGrantApps,
    /// Grant or update an app's AURA-SU role/flags with atomic `0600` persistence (`uid == 0` only).
    SetAppGrant {
        spec: crate::uapi::GrantSpec,
        #[serde(default)]
        package_name: Option<String>,
    },
    /// Revoke an app's AURA-SU grant and update persistent `grants.toml` (`uid == 0` only).
    RevokeAppGrant {
        uid: u32,
    },
    /// Query live AURA Tune status, matched node count, and Per-App Auto-Switch config (`uid == 0` only).
    TuneGetStatus,
    /// Apply a Stage 1 AURA Tune profile (`battery|balanced|performance|gaming`) live (`uid == 0` only).
    TuneApplyProfile {
        profile: String,
        #[serde(default)]
        dry_run: bool,
    },
    /// Enable/disable the low-power Per-App Auto-Switch observer in `aurad` (`uid == 0` only).
    TuneSetAutoSwitch {
        enabled: bool,
    },
    /// Assign or clear (`profile: None`) a per-app AURA Tune profile (`uid == 0` only).
    TuneSetAppProfile {
        package_name: String,
        profile: Option<String>,
    },
    /// Spawn or attach a persistent `/dev/ptmx` PTY session in `aurad` (`uid == 0` only).
    TermSpawn {
        session_id: String,
        cols: u16,
        rows: u16,
        #[serde(default)]
        init_cmd: Option<String>,
    },
    /// Write raw UTF-8/byte payload (hex-encoded or raw bytes) to an active PTY session (`uid == 0` only).
    TermWrite {
        session_id: String,
        data: Vec<u8>,
    },
    /// Drain pending PTY output into the VT100 grid and return visible rows (`uid == 0` only).
    TermPoll {
        session_id: String,
    },
    /// Terminate an active PTY session (`uid == 0` only).
    TermKill {
        session_id: String,
    },
    /// List directory entries via `LinuxVfsProvider` (`uid == 0` only).
    FsList {
        uri: String,
    },
    /// Read bounded preview and container metadata via `LinuxVfsProvider` (`uid == 0` only).
    FsInspect {
        uri: String,
    },
    /// Copy a file across VFS paths honoring RO/EROFS guards (`uid == 0` only).
    FsCopy {
        src_uri: String,
        dst_uri: String,
    },
    /// Delete a file/empty dir honoring RO/EROFS guards (`uid == 0` only).
    FsDelete {
        uri: String,
    },
    /// Rename/move a file within VFS honoring RO/EROFS guards (`uid == 0` only).
    FsRename {
        src_uri: String,
        dst_uri: String,
    },
    /// Start/stop the bearer-authenticated 1-Tap HTTP file server (`uid == 0` only).
    FsServerToggle {
        enable: bool,
    },
    /// Probe live kernel & hardware capabilities for AURA Linux (`uid == 0` only).
    LinuxProbe,
    /// Download (HTTPS + SHA-256 verified) and extract a Linux rootfs profile (`uid == 0` only).
    LinuxInstallProfile {
        profile_id: String,
    },
    /// Start a side-by-side Linux container instance (`uid == 0` only).
    LinuxStartInstance {
        profile_id: String,
    },
    /// Stop an active Linux container instance (`uid == 0` only).
    LinuxStopInstance {
        profile_id: String,
    },
    /// Probe live Sentinel hardware nodes & firewall/USB state (`uid == 0` only).
    SentinelStatus,
    /// Toggle hardware bypass-charging sysfs node (`uid == 0` only).
    SentinelToggleBypass {
        enable: bool,
    },
    /// Apply live nftables/iptables firewall rules (`uid == 0` only).
    SentinelApplyFirewall,
    /// Toggle USB data lockdown sysfs node (`uid == 0` only).
    SentinelToggleUsbLockdown {
        lock: bool,
    },
    /// Run a live Ghost mount-namespace scan (`uid == 0` only).
    GhostScan {
        #[serde(default)]
        package: Option<String>,
    },
    /// Inspect live A/B slot state and VAB merge status (`uid == 0` only).
    SlotInspect,
    /// Inspect dynamic `super` partition metadata via `aura-super` (`uid == 0` only).
    SuperInspect,
    /// Export privacy-scrubbed AURA DNA lockfile + QR payload (`uid == 0` only).
    DnaExport,
    /// Read bounded privacy-scrubbed Blackbox crash timeline (`uid == 0` only).
    BlackboxRead,
    /// List loaded ITTK automation rules (`uid == 0` only).
    AutomationList,
    /// Reload `/data/adb/aura/automations.toml` (`uid == 0` only).
    AutomationReload,
    /// Probe donor recovery, ARSK rescue stream, and USB-OTG medic readiness (`uid == 0` only).
    RecoveryToolsProbe,
    /// Run AURA Vault pre-lock chain & key readiness check (`uid == 0` only).
    VaultPrelockCheck,
    /// Query persistent AURA Vault setup wizard state (`uid == 0` only).
    VaultGetState,
    /// Generate RSA Vault keypair & encrypted `vault-keys.enc` (`uid == 0` only).
    VaultGenerateKey {
        passphrase: String,
        #[serde(default)]
        bits: u32,
    },
    /// Backup stock slot, patch & sign `init_boot` + `vbmeta`, and flash unlocked dry-run (`uid == 0` only).
    VaultDryRunFlash {
        passphrase: String,
    },
    /// Restore SHA-256-verified stock `init_boot` + `vbmeta` backup (`uid == 0` only).
    VaultDryRunRestore,
    /// Emit verified `VaultHandoffManifest` JSON (`AURAVLT1` encrypted vault only, `uid == 0` only).
    VaultHandoff,
    /// Re-import encrypted `AURAVLT1` `vault-keys.enc` backup (`0600`, `uid == 0` only).
    VaultRestoreEncrypted {
        vault_b64: String,
        #[serde(default)]
        expected_sha256: Option<String>,
    },
    /// Query interactive AURA-SU prompt policy config (`uid == 0` only).
    GetSuPromptConfig,
    /// Update interactive AURA-SU prompt policy config (`uid == 0` only).
    SetSuPromptConfig {
        mode: String,
        #[serde(default)]
        zero_touch_packages: Option<Vec<String>>,
        #[serde(default)]
        require_hw_gate: Option<bool>,
    },
    /// Remove a UID from the permanent deny list (`uid == 0` only).
    ClearDeniedUid {
        uid: u32,
    },
    /// Poll currently pending interactive root prompt request (if any) (`uid == 0` only).
    GetPendingSuPrompt,
    /// Submit user decision for an active interactive root prompt (`uid == 0` only).
    SubmitSuPromptDecision {
        request_id: u64,
        decision: String,
        #[serde(default)]
        ttl_secs: u32,
    },
    /// Probe hardware capabilities for DIOS Settings gating (`RootUid0`, `DiosBridgeSystem`, `DiosShellReadOnly`).
    DiosHwProbeCapabilities,
    /// Apply power/charging/thermal policy for DIOS (`RootUid0`, `DiosBridgeSystem`).
    DiosHwSetPowerPolicy {
        #[serde(default)]
        bypass_charging: Option<bool>,
        #[serde(default)]
        charge_limit_pct: Option<u8>,
        #[serde(default)]
        slow_charge: Option<bool>,
        #[serde(default)]
        thermal_profile: Option<String>,
    },
    /// Apply display refresh/dimming/color policy for DIOS (`RootUid0`, `DiosBridgeSystem`).
    DiosHwSetDisplayPolicy {
        #[serde(default)]
        min_hz: Option<u32>,
        #[serde(default)]
        max_hz: Option<u32>,
        #[serde(default)]
        dc_dimming: Option<bool>,
        #[serde(default)]
        hdr_mode: Option<String>,
        #[serde(default)]
        color_profile: Option<String>,
        #[serde(default)]
        kelvin: Option<u32>,
        #[serde(default)]
        extra_dim: Option<bool>,
    },
    /// Toggle a device touch feature (`dt2w|st2w|sofod|htsr`) (`RootUid0`, `DiosBridgeSystem`).
    DiosHwSetTouchFeature {
        feature: String,
        enabled: bool,
    },
    /// Configure dimmed notification LED pulse (`RootUid0`, `DiosBridgeSystem`).
    DiosHwSetLedPulse {
        enabled: bool,
        #[serde(default)]
        strength_pct: Option<u8>,
    },
    /// Set DIOS device mode (`Normal|Dnd|Bedtime|Focus|Gaming|Cinema`) (`RootUid0`, `DiosBridgeSystem`).
    DiosHwSetDeviceMode {
        mode: String,
    },
    /// Atomically sync accent color, Carbon theme, and locale to `/metadata/aura/theme.toml` (`RootUid0`, `DiosBridgeSystem`).
    DiosThemeSyncAccent {
        accent_hex: String,
        theme_id: String,
        locale: String,
    },
    /// Delegate a recovery handoff request through the Ed25519 Seamless pipeline (`RootUid0`, `DiosBridgeSystem`).
    DiosRecoveryRequestHandoff {
        action: String,
        #[serde(default)]
        payload_toml: String,
    },
}

fn default_true() -> bool {
    true
}

/// Combined payload returned by `IpcRequest::GetSessionStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatusResponse {
    pub probe: crate::session_guard::SessionProbeReport,
    pub runtime: crate::temp_root::TempRootRuntimeStatus,
    /// True when an external KernelSU Manager holds `throne_uid` (app-profile ioctl reserved).
    #[serde(default)]
    pub ksu_throne_external: bool,
    /// True when a `ksud` userspace binary is present on disk.
    #[serde(default)]
    pub has_ksud: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok {
        data: serde_json::Value,
    },
    Err {
        code: String,
        message: String,
        recoverable: bool,
    },
}

impl IpcResponse {
    pub fn ok(data: serde_json::Value) -> Self {
        Self::Ok { data }
    }

    pub fn ok_serialize<T: Serialize>(value: &T) -> RootResult<Self> {
        Ok(Self::Ok {
            data: serde_json::to_value(value)?,
        })
    }

    pub fn err(code: impl Into<String>, message: impl Into<String>, recoverable: bool) -> Self {
        Self::Err {
            code: code.into(),
            message: message.into(),
            recoverable,
        }
    }
}

/// Encodes an `IpcEnvelope` as `[u32 BE payload_len][UTF-8 JSON]`.
pub fn encode_frame<T: Serialize>(envelope: &IpcEnvelope<T>) -> RootResult<Vec<u8>> {
    let json = serde_json::to_vec(envelope)?;
    if json.is_empty() || json.len() > MAX_FRAME_BYTES {
        return Err(RootError::Ipc(format!(
            "frame payload length {} out of bounds (1..={MAX_FRAME_BYTES})",
            json.len()
        )));
    }
    let len = u32::try_from(json.len())
        .map_err(|_| RootError::Ipc("frame payload exceeds u32 length".into()))?;
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// Writes a length-prefixed UTF-8 JSON IPC frame and flushes the stream.
pub fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    envelope: &IpcEnvelope<T>,
) -> RootResult<()> {
    let frame = encode_frame(envelope)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

/// Reads and validates a length-prefixed UTF-8 JSON IPC frame (`protocol_version` 1 or 2).
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> RootResult<IpcEnvelope<T>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(RootError::Ipc(format!(
            "rejected IPC frame length {len} (allowed 1..={MAX_FRAME_BYTES})"
        )));
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let envelope: IpcEnvelope<T> = serde_json::from_slice(&payload)?;
    if envelope.protocol_version != IPC_PROTOCOL_VERSION_V1
        && envelope.protocol_version != IPC_PROTOCOL_VERSION
    {
        return Err(RootError::Ipc(format!(
            "unsupported IPC protocol version {} (expected {IPC_PROTOCOL_VERSION_V1} or {IPC_PROTOCOL_VERSION})",
            envelope.protocol_version
        )));
    }
    Ok(envelope)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub selinux_context: Option<String>,
}

impl PeerCredentials {
    pub fn new(pid: i32, uid: u32, gid: u32) -> Self {
        Self {
            pid,
            uid,
            gid,
            selinux_context: None,
        }
    }

    pub fn with_selinux_context(mut self, ctx: impl Into<String>) -> Self {
        self.selinux_context = Some(ctx.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    RootUid0,
    DiosBridgeSystem,
    DiosShellReadOnly,
    AuraTriggerOpenGuiOnly,
    Denied,
}

impl PeerRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RootUid0 => "root_uid0",
            Self::DiosBridgeSystem => "dios_bridge_system",
            Self::DiosShellReadOnly => "dios_shell_read_only",
            Self::AuraTriggerOpenGuiOnly => "aura_trigger_open_gui_only",
            Self::Denied => "denied",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerAuthConfig {
    pub expected_package: String,
    pub pinned_cert_sha256: Option<String>,
    /// Target Linux abstract Unix socket name (without leading NUL or `@`).
    pub socket_name: String,
}

impl Default for TriggerAuthConfig {
    fn default() -> Self {
        Self {
            expected_package: AURA_TRIGGER_PACKAGE.to_string(),
            pinned_cert_sha256: None,
            socket_name: AURAD_TRIGGER_ABSTRACT_NAME.to_string(),
        }
    }
}

impl TriggerAuthConfig {
    /// Loads randomized Stealth-Trigger auth config from `/data/adb/aura/trigger.json` first,
    /// falling back to `/data/adb/aura/trigger.cert.sha256` + legacy package/socket defaults.
    pub fn load_from_sys(sys: &dyn FsOps, override_pin: Option<String>) -> Self {
        if let Some(cfg) = crate::runtime_install::load_trigger_config(sys) {
            let pinned_cert_sha256 = override_pin
                .and_then(|raw| normalize_sha256_hex(&raw))
                .or_else(|| normalize_sha256_hex(&cfg.cert_sha256));
            return Self {
                expected_package: cfg.package_name,
                pinned_cert_sha256,
                socket_name: cfg.socket_name,
            };
        }
        let candidate =
            override_pin.or_else(|| sys.read_to_string(Path::new(TRIGGER_CERT_PIN_PATH)).ok());
        let pinned_cert_sha256 = candidate.and_then(|raw| normalize_sha256_hex(&raw));
        Self {
            expected_package: AURA_TRIGGER_PACKAGE.to_string(),
            pinned_cert_sha256,
            socket_name: AURAD_TRIGGER_ABSTRACT_NAME.to_string(),
        }
    }
}

fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if clean.len() == 64 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(clean.to_ascii_lowercase())
    } else {
        None
    }
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Resolves all Android package names mapped to `uid` in `/data/system/packages.list`.
pub fn resolve_packages_for_uid(sys: &dyn FsOps, uid: u32) -> Vec<String> {
    let Ok(raw) = sys.read_to_string(Path::new("/data/system/packages.list")) else {
        return Vec::new();
    };
    let mut pkgs = Vec::new();
    for line in raw.lines() {
        let mut cols = line.split_whitespace();
        let Some(pkg) = cols.next() else {
            continue;
        };
        let Some(pkg_uid) = cols.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pkg_uid == uid {
            pkgs.push(pkg.to_string());
        }
    }
    pkgs
}

/// Resolves the installed base APK path for `package_name`.
pub fn resolve_apk_path(sys: &dyn SysEnv, package_name: &str) -> Option<String> {
    if let Ok(out) = sys.run("pm", &["path", package_name])
        && out.success()
    {
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if let Some(path) = trimmed.strip_prefix("package:")
                && !path.is_empty()
            {
                return Some(path.to_string());
            }
        }
    }

    if package_name == AURA_TRIGGER_PACKAGE {
        for candidate in [
            "/data/adb/aura/assets/AuraTrigger.apk",
            "/data/adb/modules/aura/aura-assets/AuraTrigger/AuraTrigger.apk",
            "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk",
            "/system/app/AuraTrigger/AuraTrigger.apk",
        ] {
            if sys.is_file(Path::new(candidate)) {
                return Some(candidate.to_string());
            }
        }
    }

    None
}

/// Extracts the SHA-256 hex digest of the primary signing certificate from an APK
/// using pure Rust (supports APK Signature Scheme v2/v3 first, then v1 JAR PKCS#7).
pub fn extract_apk_signing_cert_sha256(apk_bytes: &[u8]) -> RootResult<String> {
    if let Some(digest) = extract_v2_or_v3_cert_sha256(apk_bytes) {
        return Ok(digest);
    }
    if let Some(digest) = extract_v1_jar_cert_sha256(apk_bytes) {
        return Ok(digest);
    }
    Err(RootError::ArtifactVerificationFailed(
        "no valid APK v1/v2/v3 signing certificate found".into(),
    ))
}

fn find_zip_cd_offset_and_eocd(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.len() < 22 {
        return None;
    }
    let min_start = bytes.len().saturating_sub(22 + 65535);
    let mut pos = bytes.len() - 22;
    loop {
        if bytes[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = u16::from_le_bytes([bytes[pos + 20], bytes[pos + 21]]) as usize;
            if pos + 22 + comment_len == bytes.len() {
                let cd_offset = u32::from_le_bytes([
                    bytes[pos + 16],
                    bytes[pos + 17],
                    bytes[pos + 18],
                    bytes[pos + 19],
                ]) as usize;
                if cd_offset <= pos {
                    return Some((cd_offset, pos));
                }
            }
        }
        if pos == min_start {
            break;
        }
        pos -= 1;
    }
    None
}

fn find_zip_cd_offset(bytes: &[u8]) -> Option<usize> {
    find_zip_cd_offset_and_eocd(bytes).map(|(cd, _)| cd)
}

fn read_u32_le(slice: &[u8], offset: &mut usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let chunk = slice.get(*offset..end)?;
    *offset = end;
    Some(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}

fn read_len_prefixed<'a>(slice: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
    let len = read_u32_le(slice, offset)? as usize;
    let end = offset.checked_add(len)?;
    let data = slice.get(*offset..end)?;
    *offset = end;
    Some(data)
}

fn extract_v2_or_v3_cert_sha256(apk_bytes: &[u8]) -> Option<String> {
    const SIG_MAGIC: &[u8; 16] = b"APK Sig Block 42";
    const APK_V2_ID: u32 = 0x7109_871a;
    const APK_V3_ID: u32 = 0xf053_68c0;

    let cd_offset = find_zip_cd_offset(apk_bytes)?;
    if cd_offset < 32 || apk_bytes.get(cd_offset - 16..cd_offset)? != SIG_MAGIC {
        return None;
    }

    let size_footer = u64::from_le_bytes(
        apk_bytes
            .get(cd_offset - 24..cd_offset - 16)?
            .try_into()
            .ok()?,
    );
    let block_total = usize::try_from(size_footer.checked_add(8)?).ok()?;
    let block_start = cd_offset.checked_sub(block_total)?;
    let size_header = u64::from_le_bytes(
        apk_bytes
            .get(block_start..block_start + 8)?
            .try_into()
            .ok()?,
    );
    if size_header != size_footer {
        return None;
    }

    let pairs = apk_bytes.get(block_start + 8..cd_offset - 24)?;
    let mut cursor = 0usize;
    let mut fallback_v2: Option<String> = None;

    while cursor + 8 <= pairs.len() {
        let pair_len = usize::try_from(u64::from_le_bytes(
            pairs[cursor..cursor + 8].try_into().ok()?,
        ))
        .ok()?;
        cursor += 8;
        let pair_end = cursor.checked_add(pair_len)?;
        if pair_len < 4 || pair_end > pairs.len() {
            return None;
        }
        let id = u32::from_le_bytes(pairs[cursor..cursor + 4].try_into().ok()?);
        let value = &pairs[cursor + 4..pair_end];
        cursor = pair_end;

        if (id == APK_V3_ID || id == APK_V2_ID)
            && let Some(cert) = parse_v2_v3_first_cert(value)
        {
            let digest = sha256_hex(cert);
            if id == APK_V3_ID {
                return Some(digest);
            }
            if fallback_v2.is_none() {
                fallback_v2 = Some(digest);
            }
        }
    }

    fallback_v2
}

fn parse_v2_v3_first_cert(scheme_block: &[u8]) -> Option<&[u8]> {
    let mut off = 0usize;
    let signers = read_len_prefixed(scheme_block, &mut off)?;
    let mut s_off = 0usize;
    let first_signer = read_len_prefixed(signers, &mut s_off)?;
    let mut fs_off = 0usize;
    let signed_data = read_len_prefixed(first_signer, &mut fs_off)?;
    let mut sd_off = 0usize;
    let _digests = read_len_prefixed(signed_data, &mut sd_off)?;
    let certificates = read_len_prefixed(signed_data, &mut sd_off)?;
    let mut c_off = 0usize;
    let first_cert = read_len_prefixed(certificates, &mut c_off)?;
    if first_cert.is_empty() {
        None
    } else {
        Some(first_cert)
    }
}

struct DerTlv<'a> {
    tag: u8,
    body: &'a [u8],
    full: &'a [u8],
    rest: &'a [u8],
}

fn parse_der_tlv(data: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = data.first()?;
    let &len_byte = data.get(1)?;
    let (header_len, body_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || data.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &data[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_bytes, len)
    };
    let end = header_len.checked_add(body_len)?;
    let body = data.get(header_len..end)?;
    let full = data.get(..end)?;
    let rest = data.get(end..)?;
    Some(DerTlv {
        tag,
        body,
        full,
        rest,
    })
}

fn extract_v1_jar_cert_sha256(apk_bytes: &[u8]) -> Option<String> {
    const MAX_V1_CERT_BLOCK_BYTES: usize = 1024 * 1024;
    let mut archive = ZipArchive::new(Cursor::new(apk_bytes)).ok()?;
    let mut cert_block_bytes = None;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).ok()?;
        let upper = file.name().ok()?.to_ascii_uppercase();
        if upper.starts_with("META-INF/")
            && (upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC"))
        {
            let mut buf = Vec::new();
            std::io::Read::take(&mut file, (MAX_V1_CERT_BLOCK_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .ok()?;
            if buf.len() > MAX_V1_CERT_BLOCK_BYTES {
                return None;
            }
            cert_block_bytes = Some(buf);
            break;
        }
    }
    let pkcs7 = cert_block_bytes?;
    // PKCS#7 ContentInfo SEQUENCE { contentType OID, [0] EXPLICIT SignedData }
    let ci = parse_der_tlv(&pkcs7)?;
    if ci.tag != 0x30 {
        return None;
    }
    let oid = parse_der_tlv(ci.body)?;
    if oid.tag != 0x06 {
        return None;
    }
    let ctx0 = parse_der_tlv(oid.rest)?;
    if ctx0.tag != 0xa0 {
        return None;
    }
    let sd = parse_der_tlv(ctx0.body)?;
    if sd.tag != 0x30 {
        return None;
    }
    // Skip version (INTEGER), digestAlgorithms (SET), encapContentInfo (SEQUENCE)
    let mut sd_cursor = sd.body;
    for _ in 0..3 {
        sd_cursor = parse_der_tlv(sd_cursor)?.rest;
    }
    while !sd_cursor.is_empty() {
        let item = parse_der_tlv(sd_cursor)?;
        sd_cursor = item.rest;
        if item.tag == 0xa0 {
            let cert = parse_der_tlv(item.body)?;
            if cert.tag == 0x30 && !cert.full.is_empty() {
                return Some(sha256_hex(cert.full));
            }
        }
    }
    None
}

fn selinux_base_domain(raw: &str) -> &str {
    let trimmed = raw.trim().trim_end_matches('\0');
    let mut colons = 0usize;
    for (idx, b) in trimmed.bytes().enumerate() {
        if b == b':' {
            colons += 1;
            if colons == 4 {
                return &trimmed[..idx];
            }
        }
    }
    trimmed
}

fn is_allowed_dios_app_domain(base: &str) -> bool {
    let Some(domain) = base
        .strip_prefix("u:r:")
        .and_then(|s| s.strip_suffix(":s0"))
    else {
        return false;
    };
    for prefix in ["priv_app", "platform_app", "system_app"] {
        if domain == prefix {
            return true;
        }
        if let Some(ver) = domain
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix('_'))
            && !ver.is_empty()
            && ver.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// Authorizes an incoming Unix socket connection using kernel `SO_PEERCRED` + `SO_PEERSEC`
/// credentials, `/data/system/packages.list` UID mapping, and pinned APK certificate verification.
pub fn authorize_peer(
    sys: &dyn SysEnv,
    creds: PeerCredentials,
    auth: &TriggerAuthConfig,
) -> RootResult<PeerRole> {
    if creds.uid == 0 {
        return Ok(PeerRole::RootUid0);
    }

    // Check DIOS system domains via SO_PEERSEC first (never grant DIOS roles to untrusted_app).
    let pkgs = resolve_packages_for_uid(sys, creds.uid);
    if let Some(raw_ctx) = creds.selinux_context.as_deref() {
        let base = selinux_base_domain(raw_ctx);
        if base == "u:r:dios_bridge:s0"
            && (creds.uid == 1000 || pkgs.iter().any(|p| p == DIOS_BRIDGE_PACKAGE))
        {
            return Ok(PeerRole::DiosBridgeSystem);
        }
        if base == "u:r:dios_shell:s0" && pkgs.iter().any(|p| p == DIOS_SHELL_PACKAGE) {
            return Ok(PeerRole::DiosShellReadOnly);
        }
        if is_allowed_dios_app_domain(base) {
            if pkgs.iter().any(|p| p == DIOS_BRIDGE_PACKAGE) {
                return Ok(PeerRole::DiosBridgeSystem);
            }
            if pkgs.iter().any(|p| p == DIOS_SHELL_PACKAGE) {
                return Ok(PeerRole::DiosShellReadOnly);
            }
        }
    }

    if creds.uid < 10_000 {
        return Err(RootError::PermissionDenied(format!(
            "EACCES: rejected unauthorized system/shell peer uid={} pid={}",
            creds.uid, creds.pid
        )));
    }

    if !pkgs.iter().any(|p| p == &auth.expected_package) {
        return Err(RootError::PermissionDenied(format!(
            "EACCES: uid={} (pid={}) does not own `{}`",
            creds.uid, creds.pid, auth.expected_package
        )));
    }

    let Some(expected_pin) = auth
        .pinned_cert_sha256
        .as_deref()
        .and_then(normalize_sha256_hex)
    else {
        return Err(RootError::PermissionDenied(
            "EACCES: AuraTrigger signing certificate pin is not configured".into(),
        ));
    };

    let apk_path = resolve_apk_path(sys, &auth.expected_package).ok_or_else(|| {
        RootError::PermissionDenied(format!(
            "EACCES: unable to resolve APK path for `{}`",
            auth.expected_package
        ))
    })?;

    let apk_bytes = sys.read_bytes(Path::new(&apk_path)).map_err(|err| {
        RootError::PermissionDenied(format!("EACCES: failed to read `{apk_path}`: {err}"))
    })?;
    let actual_pin = extract_apk_signing_cert_sha256(&apk_bytes).map_err(|err| {
        RootError::PermissionDenied(format!(
            "EACCES: failed to verify `{apk_path}` signature: {err}"
        ))
    })?;

    if !ct_eq_bytes(actual_pin.as_bytes(), expected_pin.as_bytes()) {
        return Err(RootError::PermissionDenied(format!(
            "EACCES: `{}` certificate SHA-256 mismatch (got {actual_pin})",
            auth.expected_package
        )));
    }

    Ok(PeerRole::AuraTriggerOpenGuiOnly)
}

/// Central OS-free IPC v2 role authorization matrix.
pub fn authorize_opcode(role: PeerRole, req: &IpcRequest) -> RootResult<()> {
    match role {
        PeerRole::RootUid0 => Ok(()),
        PeerRole::DiosBridgeSystem => match req {
            IpcRequest::Ping
            | IpcRequest::GetTelemetry
            | IpcRequest::SentinelStatus
            | IpcRequest::CheckSelfUpdate { .. }
            | IpcRequest::DiosHwProbeCapabilities
            | IpcRequest::DiosHwSetPowerPolicy { .. }
            | IpcRequest::DiosHwSetDisplayPolicy { .. }
            | IpcRequest::DiosHwSetTouchFeature { .. }
            | IpcRequest::DiosHwSetLedPulse { .. }
            | IpcRequest::DiosHwSetDeviceMode { .. }
            | IpcRequest::DiosThemeSyncAccent { .. }
            | IpcRequest::DiosRecoveryRequestHandoff { .. } => Ok(()),
            _ => Err(RootError::PermissionDenied(format!(
                "EACCES: role `{}` may not invoke requested opcode",
                role.as_str()
            ))),
        },
        PeerRole::DiosShellReadOnly => match req {
            IpcRequest::Ping
            | IpcRequest::GetTelemetry
            | IpcRequest::DiosHwProbeCapabilities
            | IpcRequest::OpenGui => Ok(()),
            _ => Err(RootError::PermissionDenied(format!(
                "EACCES: role `{}` may only invoke read-only telemetry/capability or OpenGui",
                role.as_str()
            ))),
        },
        PeerRole::AuraTriggerOpenGuiOnly => match req {
            IpcRequest::OpenGui => Ok(()),
            _ => Err(RootError::PermissionDenied(
                "EACCES: AuraTrigger peer may only invoke OpenGui".into(),
            )),
        },
        PeerRole::Denied => Err(RootError::PermissionDenied(
            "EACCES: denied peer may not invoke any opcode".into(),
        )),
    }
}

/// Backwards-compatible alias for [`authorize_opcode`].
pub fn authorize_request(role: PeerRole, req: &IpcRequest) -> RootResult<()> {
    authorize_opcode(role, req)
}

/// Builds a minimal ZIP + APK Signature Scheme v2 signed blob containing `cert_der`
/// for deterministic cross-platform tests (no Android SDK / `apksigner` needed).
pub fn build_test_v2_signed_apk(cert_der: &[u8]) -> Vec<u8> {
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("AndroidManifest.xml", opts).unwrap();
        writer.write_all(b"AURA_TEST_MANIFEST").unwrap();
        writer.finish().unwrap();
    }
    let zip_bytes = cursor.into_inner();
    let (cd_offset, orig_eocd_pos) =
        find_zip_cd_offset_and_eocd(&zip_bytes).expect("valid test zip");

    let push_lp = |dst: &mut Vec<u8>, data: &[u8]| {
        dst.extend_from_slice(&(data.len() as u32).to_le_bytes());
        dst.extend_from_slice(data);
    };

    // certificates -> signer -> signed_data -> signers -> v2 block
    let mut certs = Vec::new();
    push_lp(&mut certs, cert_der);

    let mut signed_data = Vec::new();
    push_lp(&mut signed_data, &[]); // digests
    push_lp(&mut signed_data, &certs); // certificates

    let mut signer = Vec::new();
    push_lp(&mut signer, &signed_data);
    push_lp(&mut signer, &[]); // signatures
    push_lp(&mut signer, &[]); // public_key

    let mut signers_body = Vec::new();
    push_lp(&mut signers_body, &signer);

    let mut v2_value = Vec::new();
    push_lp(&mut v2_value, &signers_body);

    let pair_len = 4u64 + v2_value.len() as u64;
    let mut sig_pairs = Vec::new();
    sig_pairs.extend_from_slice(&pair_len.to_le_bytes());
    sig_pairs.extend_from_slice(&0x7109_871au32.to_le_bytes());
    sig_pairs.extend_from_slice(&v2_value);

    // Block size = size_of_pairs + 8 (size_footer) + 16 (magic)
    let size_value = (sig_pairs.len() + 24) as u64;
    let mut sig_block = Vec::new();
    sig_block.extend_from_slice(&size_value.to_le_bytes());
    sig_block.extend_from_slice(&sig_pairs);
    sig_block.extend_from_slice(&size_value.to_le_bytes());
    sig_block.extend_from_slice(b"APK Sig Block 42");

    let mut out = Vec::with_capacity(zip_bytes.len() + sig_block.len());
    out.extend_from_slice(&zip_bytes[..cd_offset]);
    out.extend_from_slice(&sig_block);
    out.extend_from_slice(&zip_bytes[cd_offset..]);

    // Patch Central Directory offset inside EOCD
    let new_cd_offset = (cd_offset + sig_block.len()) as u32;
    let eocd_pos = orig_eocd_pos + sig_block.len();
    out[eocd_pos + 16..eocd_pos + 20].copy_from_slice(&new_cd_offset.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{CommandOutput, MockSys};

    #[test]
    fn frame_roundtrips_all_key_requests_and_rejects_invalid_frames() {
        let requests = vec![
            IpcRequest::OpenGui,
            IpcRequest::Ping,
            IpcRequest::GetSettingsSchema {
                context: ExecutionContext::BootedAndroid,
            },
            IpcRequest::ApplySetting {
                key: "magisk.zygisk".into(),
                value: SettingValue::Bool(true),
            },
            IpcRequest::RunTakeover {
                dry_run: true,
                replace_legacy_managers: false,
            },
            IpcRequest::RunSelfTest,
            IpcRequest::PatchBootImage {
                method: RootFamily::APatch,
                variant: RootVariant::APatch,
                input_image: None,
                target_slot: Some("inactive".into()),
                superkey: None,
                kpm_paths: vec![],
                allow_ors_handover: true,
            },
        ];

        for (idx, req) in requests.into_iter().enumerate() {
            let env = IpcEnvelope::new(idx as u64 + 1, req.clone());
            let mut buf = Vec::new();
            write_frame(&mut buf, &env).unwrap();
            let decoded: IpcEnvelope<IpcRequest> = read_frame(&mut Cursor::new(&buf)).unwrap();
            assert_eq!(decoded, env);
        }

        let resp_env = IpcEnvelope::new(9, IpcResponse::ok(serde_json::json!({ "euid": 0 })));
        let mut resp_buf = Vec::new();
        write_frame(&mut resp_buf, &resp_env).unwrap();
        let decoded_resp: IpcEnvelope<IpcResponse> =
            read_frame(&mut Cursor::new(&resp_buf)).unwrap();
        assert_eq!(decoded_resp, resp_env);

        // Zero-length frame rejected
        let zero_frame = 0u32.to_be_bytes();
        assert!(matches!(
            read_frame::<_, IpcRequest>(&mut Cursor::new(&zero_frame)),
            Err(RootError::Ipc(_))
        ));

        // Oversized frame rejected before allocation
        let huge_len = ((MAX_FRAME_BYTES as u32) + 1).to_be_bytes();
        assert!(matches!(
            read_frame::<_, IpcRequest>(&mut Cursor::new(&huge_len)),
            Err(RootError::Ipc(_))
        ));

        // Unsupported protocol_version rejected
        let bad_ver = br#"{"protocol_version":99,"request_id":1,"payload":{"op":"ping"}}"#;
        let mut bad_buf = Vec::new();
        bad_buf.extend_from_slice(&(bad_ver.len() as u32).to_be_bytes());
        bad_buf.extend_from_slice(bad_ver);
        assert!(matches!(
            read_frame::<_, IpcRequest>(&mut Cursor::new(&bad_buf)),
            Err(RootError::Ipc(_))
        ));
    }

    #[test]
    fn extracts_v2_signing_cert_sha256_and_rejects_unsigned_apk() {
        let cert_der = b"\x30\x82\x01\x00AURA_TEST_CERT_DER";
        let expected = sha256_hex(cert_der);
        let signed_apk = build_test_v2_signed_apk(cert_der);
        let actual = extract_apk_signing_cert_sha256(&signed_apk).unwrap();
        assert_eq!(actual, expected);

        assert!(extract_apk_signing_cert_sha256(b"not-an-apk").is_err());
    }

    #[test]
    fn enforces_so_peercred_cert_pinning_and_strict_opengui_opcode_gating() {
        let cert_der = b"\x30\x82\x01\x00AURA_TRIGGER_CERT";
        let cert_pin = sha256_hex(cert_der);
        let apk_bytes = build_test_v2_signed_apk(cert_der);
        let apk_path = "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk";

        let sys = MockSys::new()
            .with_file(
                "/data/system/packages.list",
                "com.evil.app 10456 0 /data/user/0/com.evil.app default\n\
                 dev.ice.aura.trigger 10123 0 /data/user/0/dev.ice.aura.trigger default\n",
            )
            .with_file(apk_path, apk_bytes)
            .with_command(
                "pm",
                &["path", AURA_TRIGGER_PACKAGE],
                CommandOutput::ok(format!("package:{apk_path}\n")),
            );

        let auth = TriggerAuthConfig {
            expected_package: AURA_TRIGGER_PACKAGE.into(),
            pinned_cert_sha256: Some(cert_pin),
            socket_name: AURAD_TRIGGER_ABSTRACT_NAME.into(),
        };

        // 1. uid == 0 gets full access
        let root_role = authorize_peer(&sys, PeerCredentials::new(100, 0, 0), &auth).unwrap();
        assert_eq!(root_role, PeerRole::RootUid0);
        assert!(
            authorize_request(
                root_role,
                &IpcRequest::RunTakeover {
                    dry_run: false,
                    replace_legacy_managers: false,
                }
            )
            .is_ok()
        );

        // 2. AuraTrigger with matching UID + pinned cert gets AuraTriggerOpenGuiOnly
        let trigger_role =
            authorize_peer(&sys, PeerCredentials::new(2222, 10123, 10123), &auth).unwrap();
        assert_eq!(trigger_role, PeerRole::AuraTriggerOpenGuiOnly);
        assert!(authorize_request(trigger_role, &IpcRequest::OpenGui).is_ok());

        // Every privileged opcode must be denied with EACCES
        for forbidden in [
            IpcRequest::Ping,
            IpcRequest::GetStatus,
            IpcRequest::GetSettingsSchema {
                context: ExecutionContext::BootedAndroid,
            },
            IpcRequest::ApplySetting {
                key: "magisk.zygisk".into(),
                value: SettingValue::Bool(true),
            },
            IpcRequest::ListModules,
            IpcRequest::SetModuleEnabled {
                id: "aura".into(),
                enabled: false,
            },
            IpcRequest::RunTakeover {
                dry_run: false,
                replace_legacy_managers: false,
            },
            IpcRequest::RunSelfTest,
            IpcRequest::ListSnapshots,
            IpcRequest::RestoreSnapshot {
                snapshot_id: "s1".into(),
            },
            IpcRequest::PatchBootImage {
                method: RootFamily::Magisk,
                variant: RootVariant::MagiskOfficial,
                input_image: None,
                target_slot: None,
                superkey: None,
                kpm_paths: vec![],
                allow_ors_handover: false,
            },
        ] {
            assert!(
                matches!(
                    authorize_request(trigger_role, &forbidden),
                    Err(RootError::PermissionDenied(_))
                ),
                "expected EACCES for {forbidden:?}"
            );
        }

        // 3. Wrong certificate pin rejected
        let wrong_auth = TriggerAuthConfig {
            expected_package: AURA_TRIGGER_PACKAGE.into(),
            pinned_cert_sha256: Some("0".repeat(64)),
            socket_name: AURAD_TRIGGER_ABSTRACT_NAME.into(),
        };
        assert!(matches!(
            authorize_peer(&sys, PeerCredentials::new(2222, 10123, 10123), &wrong_auth),
            Err(RootError::PermissionDenied(_))
        ));

        // 4. Unconfigured pin fails closed
        let unpinned_auth = TriggerAuthConfig::default();
        assert!(matches!(
            authorize_peer(
                &sys,
                PeerCredentials::new(2222, 10123, 10123),
                &unpinned_auth
            ),
            Err(RootError::PermissionDenied(_))
        ));

        // 5. Foreign app UID and ADB shell UID (2000) and unverified uid=1000 rejected
        for bad_uid in [10456u32, 2000u32, 1000u32] {
            assert!(matches!(
                authorize_peer(&sys, PeerCredentials::new(3333, bad_uid, bad_uid), &auth),
                Err(RootError::PermissionDenied(_))
            ));
        }
    }

    #[test]
    fn ipc_v1_and_v2_roundtrip_and_reject_unknown_version() {
        let v1_env = IpcEnvelope::with_version(1, 7, IpcRequest::Ping);
        let mut buf1 = Vec::new();
        write_frame(&mut buf1, &v1_env).unwrap();
        let dec1: IpcEnvelope<IpcRequest> = read_frame(&mut Cursor::new(&buf1)).unwrap();
        assert_eq!(dec1.protocol_version, 1);

        let v2_env = IpcEnvelope::new(8, IpcRequest::DiosHwProbeCapabilities);
        assert_eq!(v2_env.protocol_version, 2);
        let mut buf2 = Vec::new();
        write_frame(&mut buf2, &v2_env).unwrap();
        let dec2: IpcEnvelope<IpcRequest> = read_frame(&mut Cursor::new(&buf2)).unwrap();
        assert_eq!(dec2.protocol_version, 2);
        assert_eq!(dec2.payload, IpcRequest::DiosHwProbeCapabilities);

        let bad_ver = br#"{"protocol_version":3,"request_id":1,"payload":{"op":"ping"}}"#;
        let mut bad_buf = Vec::new();
        bad_buf.extend_from_slice(&(bad_ver.len() as u32).to_be_bytes());
        bad_buf.extend_from_slice(bad_ver);
        assert!(read_frame::<_, IpcRequest>(&mut Cursor::new(&bad_buf)).is_err());
    }

    #[test]
    fn dios_role_matrix_enforces_peersec_and_strict_opcodes() {
        let sys = MockSys::new().with_file(
            "/data/system/packages.list",
            "org.dios.bridge 1000 0 /data/user_de/0/org.dios.bridge platform\n\
             org.dios.shell 10001 0 /data/user_de/0/org.dios.shell platform\n\
             com.evil.untrusted 10200 0 /data/user/0/com.evil.untrusted default\n",
        );
        let auth = TriggerAuthConfig::default();

        // DIOSBridge via u:r:dios_bridge:s0 and via priv_app + org.dios.bridge package
        let bridge_role = authorize_peer(
            &sys,
            PeerCredentials::new(400, 1000, 1000).with_selinux_context("u:r:dios_bridge:s0:c1,c2"),
            &auth,
        )
        .unwrap();
        assert_eq!(bridge_role, PeerRole::DiosBridgeSystem);

        let bridge_priv = authorize_peer(
            &sys,
            PeerCredentials::new(401, 1000, 1000).with_selinux_context("u:r:priv_app:s0"),
            &auth,
        )
        .unwrap();
        assert_eq!(bridge_priv, PeerRole::DiosBridgeSystem);

        // DIOSShell via u:r:dios_shell:s0
        let shell_role = authorize_peer(
            &sys,
            PeerCredentials::new(402, 10001, 10001).with_selinux_context("u:r:dios_shell:s0"),
            &auth,
        )
        .unwrap();
        assert_eq!(shell_role, PeerRole::DiosShellReadOnly);

        // untrusted_app is strictly denied even if uid=1000 claimed
        assert!(
            authorize_peer(
                &sys,
                PeerCredentials::new(403, 10200, 10200)
                    .with_selinux_context("u:r:untrusted_app:s0"),
                &auth,
            )
            .is_err()
        );

        // Allowed DIOSBridge opcodes
        for allowed in [
            IpcRequest::Ping,
            IpcRequest::GetTelemetry,
            IpcRequest::SentinelStatus,
            IpcRequest::CheckSelfUpdate { channel: None },
            IpcRequest::DiosHwProbeCapabilities,
            IpcRequest::DiosHwSetPowerPolicy {
                bypass_charging: Some(true),
                charge_limit_pct: Some(80),
                slow_charge: None,
                thermal_profile: None,
            },
            IpcRequest::DiosHwSetDisplayPolicy {
                min_hz: Some(10),
                max_hz: Some(120),
                dc_dimming: Some(true),
                hdr_mode: None,
                color_profile: None,
                kelvin: None,
                extra_dim: None,
            },
            IpcRequest::DiosHwSetTouchFeature {
                feature: "dt2w".into(),
                enabled: true,
            },
            IpcRequest::DiosHwSetLedPulse {
                enabled: true,
                strength_pct: Some(3),
            },
            IpcRequest::DiosHwSetDeviceMode {
                mode: "Normal".into(),
            },
            IpcRequest::DiosThemeSyncAccent {
                accent_hex: "#0F62FE".into(),
                theme_id: "g100".into(),
                locale: "de".into(),
            },
            IpcRequest::DiosRecoveryRequestHandoff {
                action: "reboot_recovery".into(),
                payload_toml: String::new(),
            },
        ] {
            assert!(
                authorize_opcode(PeerRole::DiosBridgeSystem, &allowed).is_ok(),
                "expected DiosBridgeSystem allowed for {allowed:?}"
            );
        }

        // Forbidden DIOSBridge opcodes (RootGrant, DirectFlash, SeamlessExec, etc.)
        for forbidden in [
            IpcRequest::OpenGui,
            IpcRequest::UapiStatus,
            IpcRequest::RevokeAppGrant { uid: 10200 },
            IpcRequest::UninstallAura,
            IpcRequest::VaultDryRunRestore,
            IpcRequest::PatchBootImage {
                method: RootFamily::Magisk,
                variant: RootVariant::MagiskOfficial,
                input_image: None,
                target_slot: None,
                superkey: None,
                kpm_paths: vec![],
                allow_ors_handover: false,
            },
            IpcRequest::InstallModuleZip {
                zip_path: "/sdcard/m.zip".into(),
                expected_sha256: None,
                ed25519_pubkey: None,
                ed25519_sig: None,
                selected_props: vec![],
                selected_dirs: vec![],
            },
            IpcRequest::TermKill {
                session_id: "s1".into(),
            },
            IpcRequest::FsDelete {
                uri: "/data/x".into(),
            },
            IpcRequest::LinuxStopInstance {
                profile_id: "debian".into(),
            },
        ] {
            assert!(
                authorize_opcode(PeerRole::DiosBridgeSystem, &forbidden).is_err(),
                "expected DiosBridgeSystem EACCES for {forbidden:?}"
            );
        }

        // DIOSShellReadOnly matrix
        for allowed in [
            IpcRequest::Ping,
            IpcRequest::GetTelemetry,
            IpcRequest::DiosHwProbeCapabilities,
            IpcRequest::OpenGui,
        ] {
            assert!(authorize_opcode(PeerRole::DiosShellReadOnly, &allowed).is_ok());
        }
        for forbidden in [
            IpcRequest::DiosThemeSyncAccent {
                accent_hex: "#0F62FE".into(),
                theme_id: "g100".into(),
                locale: "en".into(),
            },
            IpcRequest::DiosHwSetPowerPolicy {
                bypass_charging: Some(true),
                charge_limit_pct: None,
                slow_charge: None,
                thermal_profile: None,
            },
            IpcRequest::UapiStatus,
            IpcRequest::UninstallAura,
        ] {
            assert!(authorize_opcode(PeerRole::DiosShellReadOnly, &forbidden).is_err());
        }

        // Denied role refuses everything
        assert!(authorize_opcode(PeerRole::Denied, &IpcRequest::Ping).is_err());
        assert!(authorize_opcode(PeerRole::Denied, &IpcRequest::OpenGui).is_err());
    }

    #[test]
    fn authorize_peer_accepts_versioned_android17_platform_app_domains() {
        let sys = MockSys::new().with_file(
            "/data/system/packages.list",
            "org.dios.bridge 10023 0 /data/user_de/0/org.dios.bridge platform\n\
             org.dios.shell 10024 0 /data/user_de/0/org.dios.shell platform\n",
        );
        let auth = TriggerAuthConfig::default();

        assert_eq!(
            authorize_peer(
                &sys,
                PeerCredentials::new(500, 10023, 10023)
                    .with_selinux_context("u:r:platform_app_36:s0:c512,c768"),
                &auth,
            )
            .unwrap(),
            PeerRole::DiosBridgeSystem
        );

        assert_eq!(
            authorize_peer(
                &sys,
                PeerCredentials::new(501, 10024, 10024)
                    .with_selinux_context("u:r:platform_app_36:s0:c512,c768"),
                &auth,
            )
            .unwrap(),
            PeerRole::DiosShellReadOnly
        );

        assert!(
            authorize_peer(
                &sys,
                PeerCredentials::new(502, 10023, 10023)
                    .with_selinux_context("u:r:untrusted_app_36:s0:c512,c768"),
                &auth,
            )
            .is_err()
        );

        assert!(is_allowed_dios_app_domain("u:r:priv_app:s0"));
        assert!(is_allowed_dios_app_domain("u:r:priv_app_36:s0"));
        assert!(is_allowed_dios_app_domain("u:r:system_app_35:s0"));
        assert!(!is_allowed_dios_app_domain("u:r:platform_app_:s0"));
        assert!(!is_allowed_dios_app_domain("u:r:platform_app_evil:s0"));
        assert!(!is_allowed_dios_app_domain("u:r:untrusted_app:s0"));
        assert!(!is_allowed_dios_app_domain("u:r:untrusted_app_36:s0"));
    }
}
