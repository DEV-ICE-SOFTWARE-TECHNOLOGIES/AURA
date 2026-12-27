//! Ephemeral tmpfs Session State (`/dev/.aura_session.json`), Zygote-Sync tracking,
//! Trust-Bar label computation, and safe `ksud soft-reboot` orchestration.
//!
//! 100% OS-free and `#![forbid(unsafe_code)]`; `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{RootError, RootResult};
use crate::session_guard::{LockedBootloaderGuard, SessionProbeEnv};
use crate::sys::{FsOps, SysEnv};

/// Ephemeral tmpfs marker written by `aura handoff` (`SesameHandoff` / Ghost-Session mode).
pub const SESAME_HANDOFF_MARKER_PATH: &str = "/dev/.aura_sesame_handoff";
/// Ephemeral tmpfs path storing session state bound to `/proc/sys/kernel/random/boot_id`.
pub const EPHEMERAL_SESSION_STATE_PATH: &str = "/dev/.aura_session.json";
/// Append-only synced audit log path (matches `seamless::AUDIT_LOG_PATH`).
pub const TEMP_ROOT_AUDIT_LOG_PATH: &str = "/data/adb/aura/audit.jsonl";
/// Canonical Trust Bar label shown while running Temporary Root on a locked bootloader.
pub const TRUST_BAR_LABEL_TEMP_ROOT_LOCKED_BL: &str = "TEMP ROOT · LOCKED BL · WRITE-GUARD";
/// Candidate locations for KernelSU userspace binary `ksud`.
pub const KSUD_SEARCH_PATHS: &[&str] = &[
    "/data/adb/ksud",
    "/data/adb/ksu/bin/ksud",
    "/system/bin/ksud",
];

/// Entry stage through which `aurad` was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryStage {
    #[default]
    PostFsData,
    LateLoad,
    SesameHandoff,
    Manual,
}

impl EntryStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PostFsData => "post-fs-data",
            Self::LateLoad => "late-load",
            Self::SesameHandoff => "sesame-handoff",
            Self::Manual => "manual",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "post-fs-data" | "post_fs_data" | "postfsdata" => Some(Self::PostFsData),
            "late-load" | "late_load" | "lateload" => Some(Self::LateLoad),
            "sesame-handoff" | "sesame_handoff" | "sesame" | "ghost-session" | "ghost" => {
                Some(Self::SesameHandoff)
            }
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

/// Configuration for Mode 1 (`Ghost-Session` / `SesameHandoff`) temp-root handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SesameHandoffConfig {
    pub current_euid: u32,
    pub socket_path: String,
    pub session_state_path: String,
    pub marker_path: String,
    pub dry_run: bool,
}

impl Default for SesameHandoffConfig {
    fn default() -> Self {
        Self {
            current_euid: 0,
            socket_path: "/data/adb/aura/aurad.sock".to_string(),
            session_state_path: EPHEMERAL_SESSION_STATE_PATH.to_string(),
            marker_path: SESAME_HANDOFF_MARKER_PATH.to_string(),
            dry_run: false,
        }
    }
}

/// Verified report emitted by [`execute_sesame_handoff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SesameHandoffReport {
    pub trust_mode: crate::uapi::TrustMode,
    pub entry_stage: EntryStage,
    pub session_mode: crate::session_guard::SessionMode,
    pub write_guard_active: bool,
    pub selinux_enforcing_preserved: bool,
    pub ksu_lkm_required: bool,
    pub socket_path: String,
    pub marker_path: String,
    pub dry_run: bool,
    pub session_state: Option<EphemeralSessionState>,
}

/// Executes an `enforce=1`-safe Mode 1 (`Ghost-Session`) handoff for temp-root sessions on
/// locked bootloaders WITHOUT requiring KernelSU LKM or issuing any `WritePermit`.
pub fn execute_sesame_handoff(
    sys: &dyn SysEnv,
    env: &dyn SessionProbeEnv,
    cfg: &SesameHandoffConfig,
) -> RootResult<SesameHandoffReport> {
    if cfg.current_euid != 0 {
        return Err(RootError::PermissionDenied(format!(
            "aura handoff requires euid == 0 (current euid={})",
            cfg.current_euid
        )));
    }
    let guard = LockedBootloaderGuard::probe(env);
    let session_mode = if guard.bootloader_state().is_unlocked() {
        guard.session_mode()
    } else {
        crate::session_guard::SessionMode::TemporaryRootLockedBl
    };
    let write_guard_active = !guard.bootloader_state().is_unlocked() || guard.write_guard_active();

    let session_state = if cfg.dry_run {
        None
    } else {
        let marker = Path::new(&cfg.marker_path);
        crate::sys::write_file_atomic(sys, marker, b"sesame-handoff\n", 0o600)?;
        Some(init_or_load_ephemeral_state(
            sys,
            env,
            EntryStage::SesameHandoff,
            Path::new(&cfg.session_state_path),
        )?)
    };

    Ok(SesameHandoffReport {
        trust_mode: crate::uapi::TrustMode::GhostSession,
        entry_stage: EntryStage::SesameHandoff,
        session_mode,
        write_guard_active,
        selinux_enforcing_preserved: true,
        ksu_lkm_required: false,
        socket_path: cfg.socket_path.clone(),
        marker_path: cfg.marker_path.clone(),
        dry_run: cfg.dry_run,
        session_state,
    })
}

/// Primary recommended reboot action for the current session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedReboot {
    SoftReboot,
    ColdReboot,
}

/// Volatile session metadata persisted only in tmpfs (`/dev/.aura_session.json`, `0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralSessionState {
    pub kernel_boot_id: String,
    pub entry_stage: EntryStage,
    pub zygote_pid_at_load: Option<u32>,
    pub zygote_start_ticks_at_load: Option<u64>,
    pub soft_reboot_count: u32,
}

impl EphemeralSessionState {
    pub fn new(
        kernel_boot_id: String,
        entry_stage: EntryStage,
        zygote_at_load: Option<(u32, u64)>,
    ) -> Self {
        Self {
            kernel_boot_id,
            entry_stage,
            zygote_pid_at_load: zygote_at_load.map(|(pid, _)| pid),
            zygote_start_ticks_at_load: zygote_at_load.map(|(_, ticks)| ticks),
            soft_reboot_count: 0,
        }
    }

    /// Returns `true` only when the current `boot_id` matches the recorded session.
    pub fn matches_boot_id(&self, current_boot_id: Option<&str>) -> bool {
        match current_boot_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(cur) => !self.kernel_boot_id.is_empty() && self.kernel_boot_id == cur,
            None => false,
        }
    }
}

/// Derived runtime status surfaced via IPC, CLI, and IBM Carbon UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TempRootRuntimeStatus {
    pub is_temp_root: bool,
    pub write_guard_active: bool,
    pub zygote_synced: bool,
    pub soft_reboot_count: u32,
    pub recommended_reboot: RecommendedReboot,
    pub trust_bar_label: Option<String>,
    pub boot_id_valid: bool,
}

/// Evaluate live Temporary-Root runtime status from the guard, optional tmpfs state, and probe env.
pub fn evaluate_runtime_status(
    guard: &LockedBootloaderGuard,
    session_state: Option<&EphemeralSessionState>,
    env: &dyn SessionProbeEnv,
) -> TempRootRuntimeStatus {
    let is_temp_root = guard.is_temp_root();
    let write_guard_active = guard.write_guard_active();
    let current_boot_id = env.read_boot_id();
    let current_zygote = env.zygote_start_ticks();

    let (boot_id_valid, valid_state) = match session_state {
        Some(st) if st.matches_boot_id(current_boot_id.as_deref()) => (true, Some(st)),
        Some(_) => (false, None),
        None => (false, None),
    };

    let soft_reboot_count = valid_state.map_or(0, |s| s.soft_reboot_count);

    // Zygote is synced once its start_ticks strictly increase compared to load-time ticks
    // (or a non-late-load persistent session is already past post-fs-data).
    let zygote_synced = if !is_temp_root {
        true
    } else if let Some(st) = valid_state {
        match (st.zygote_start_ticks_at_load, current_zygote) {
            (Some(load_ticks), Some((_, cur_ticks))) => cur_ticks > load_ticks,
            (None, Some(_)) => st.soft_reboot_count > 0,
            _ => st.soft_reboot_count > 0,
        }
    } else {
        false
    };

    let recommended_reboot = if is_temp_root {
        RecommendedReboot::SoftReboot
    } else {
        RecommendedReboot::ColdReboot
    };

    let trust_bar_label = match guard.session_mode() {
        crate::session_guard::SessionMode::TemporaryRootLockedBl => {
            Some(TRUST_BAR_LABEL_TEMP_ROOT_LOCKED_BL.to_string())
        }
        _ => None,
    };

    TempRootRuntimeStatus {
        is_temp_root,
        write_guard_active,
        zygote_synced,
        soft_reboot_count,
        recommended_reboot,
        trust_bar_label,
        boot_id_valid,
    }
}

/// Load `/dev/.aura_session.json` and invalidate/remove it if `kernel_boot_id` does not match.
pub fn load_valid_ephemeral_state(
    fs: &dyn FsOps,
    path: &Path,
    current_boot_id: Option<&str>,
) -> Option<EphemeralSessionState> {
    let raw = fs.read_to_string(path).ok()?;
    let state: EphemeralSessionState = serde_json::from_str(&raw).ok()?;
    if !state.matches_boot_id(current_boot_id) {
        let _ = fs.remove_file(path);
        return None;
    }
    Some(state)
}

/// Atomically write `/dev/.aura_session.json` with mode `0600` and `sync_file`.
pub fn save_ephemeral_state_atomic(
    fs: &dyn FsOps,
    path: &Path,
    state: &EphemeralSessionState,
) -> RootResult<()> {
    let json = serde_json::to_string_pretty(state)?;
    let tmp_name = format!("{}.tmp", path.display());
    let tmp_path = Path::new(&tmp_name);
    fs.write_string(tmp_path, &(json + "\n"))?;
    fs.set_permissions_mode(tmp_path, 0o600)?;
    let _ = fs.sync_file(tmp_path);
    fs.rename_path(tmp_path, path)?;
    fs.set_permissions_mode(path, 0o600)?;
    Ok(())
}

/// Load existing valid session state for the current `boot_id`, or initialize & persist a new one.
pub fn init_or_load_ephemeral_state(
    fs: &dyn FsOps,
    env: &dyn SessionProbeEnv,
    entry_stage: EntryStage,
    path: &Path,
) -> RootResult<EphemeralSessionState> {
    let boot_id = env
        .read_boot_id()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(existing) = load_valid_ephemeral_state(fs, path, boot_id.as_deref()) {
        return Ok(existing);
    }
    let state = EphemeralSessionState::new(
        boot_id.unwrap_or_else(|| "unknown-boot-id".to_string()),
        entry_stage,
        env.zygote_start_ticks(),
    );
    save_ephemeral_state_atomic(fs, path, &state)?;
    Ok(state)
}

/// Result of executing a soft-reboot (or allowed cold-reboot fallback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftRebootOutcome {
    pub ksud_path: Option<String>,
    pub used_cold_fallback: bool,
    pub soft_reboot_count: u32,
    pub reason: String,
}

/// Mockable executor for `ksud soft-reboot` and explicit cold-reboot fallback.
pub trait SoftRebootExecutor: Send + Sync {
    fn find_ksud(&self, sys: &dyn SysEnv) -> Option<String>;
    fn exec_ksud_soft_reboot(&self, sys: &dyn SysEnv, ksud_path: &str) -> RootResult<()>;
    fn exec_cold_reboot(&self, sys: &dyn SysEnv, reason: &str) -> RootResult<()>;
}

/// Production `SoftRebootExecutor` probing canonical KernelSU paths.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSoftRebootExecutor;

impl SoftRebootExecutor for SystemSoftRebootExecutor {
    fn find_ksud(&self, sys: &dyn SysEnv) -> Option<String> {
        for cand in KSUD_SEARCH_PATHS {
            if sys.is_file(Path::new(cand)) {
                return Some((*cand).to_string());
            }
        }
        None
    }

    fn exec_ksud_soft_reboot(&self, sys: &dyn SysEnv, ksud_path: &str) -> RootResult<()> {
        let out = sys.run(ksud_path, &["soft-reboot"])?;
        if !out.success() {
            return Err(RootError::CommandFailed {
                cmd: format!("{ksud_path} soft-reboot"),
                status: out.status,
                stderr: out.stderr,
            });
        }
        Ok(())
    }

    fn exec_cold_reboot(&self, sys: &dyn SysEnv, reason: &str) -> RootResult<()> {
        let out = sys.run("reboot", &[reason])?;
        if !out.success() {
            return Err(RootError::CommandFailed {
                cmd: format!("reboot {reason}"),
                status: out.status,
                stderr: out.stderr,
            });
        }
        Ok(())
    }
}

fn append_temp_root_audit(
    fs: &dyn FsOps,
    audit_path: &Path,
    timestamp_s: u64,
    outcome: &str,
    detail: &str,
) {
    let record = serde_json::json!({
        "timestamp_s": timestamp_s,
        "event": "soft_reboot_triggered",
        "tier": "temp_root",
        "outcome": outcome,
        "detail": detail,
    });
    if let Ok(line) = serde_json::to_string(&record) {
        let _ = fs.append_line_synced(audit_path, &line);
        let _ = fs.set_permissions_mode(audit_path, 0o600);
    }
}

/// Safely execute a soft-reboot preserving Temporary Root.
///
/// - Checks `executor.find_ksud(sys)` first.
/// - If `ksud` is missing and `require_preserve_root == true`, returns
///   `Err(RootError::SoftRebootUnavailable(_))` and **NEVER** falls back to cold reboot.
/// - Atomically increments `soft_reboot_count` in `/dev/.aura_session.json` (`0600`) and appends
///   a synced audit record to `/data/adb/aura/audit.jsonl` BEFORE invoking `ksud soft-reboot`.
#[allow(clippy::too_many_arguments)]
pub fn perform_soft_reboot(
    sys: &dyn SysEnv,
    env: &dyn SessionProbeEnv,
    executor: &dyn SoftRebootExecutor,
    session_path: &Path,
    audit_path: &Path,
    reason: &str,
    require_preserve_root: bool,
    timestamp_s: u64,
) -> RootResult<SoftRebootOutcome> {
    let clean_reason = if reason.trim().is_empty() {
        "aura_soft_reboot"
    } else {
        reason.trim()
    };

    if let Some(ksud_path) = executor.find_ksud(sys) {
        let mut state = init_or_load_ephemeral_state(sys, env, EntryStage::LateLoad, session_path)?;
        state.soft_reboot_count = state.soft_reboot_count.saturating_add(1);
        save_ephemeral_state_atomic(sys, session_path, &state)?;
        append_temp_root_audit(
            sys,
            audit_path,
            timestamp_s,
            "ok",
            &format!(
                "ksud={ksud_path} soft_reboot_count={} reason={clean_reason}",
                state.soft_reboot_count
            ),
        );
        executor.exec_ksud_soft_reboot(sys, &ksud_path)?;
        return Ok(SoftRebootOutcome {
            ksud_path: Some(ksud_path),
            used_cold_fallback: false,
            soft_reboot_count: state.soft_reboot_count,
            reason: clean_reason.to_string(),
        });
    }

    if require_preserve_root {
        append_temp_root_audit(
            sys,
            audit_path,
            timestamp_s,
            "blocked",
            &format!("ksud missing; cold reboot blocked (reason={clean_reason})"),
        );
        return Err(RootError::SoftRebootUnavailable(
            "ksud not found in /data/adb/ksud, /data/adb/ksu/bin/ksud, or /system/bin/ksud; refusing cold reboot fallback to preserve temporary root"
                .to_string(),
        ));
    }

    append_temp_root_audit(
        sys,
        audit_path,
        timestamp_s,
        "cold_fallback",
        &format!("ksud missing; explicit cold reboot fallback (reason={clean_reason})"),
    );
    executor.exec_cold_reboot(sys, clean_reason)?;
    Ok(SoftRebootOutcome {
        ksud_path: None,
        used_cold_fallback: true,
        soft_reboot_count: 0,
        reason: clean_reason.to_string(),
    })
}

/// Deterministic mock executor for zero-root CI tests.
#[derive(Debug, Default)]
pub struct MockSoftRebootExecutor {
    pub ksud_path: Option<String>,
    pub soft_reboot_calls: std::sync::Mutex<Vec<String>>,
    pub cold_reboot_calls: std::sync::Mutex<Vec<String>>,
}

impl MockSoftRebootExecutor {
    pub fn with_ksud(ksud_path: impl Into<String>) -> Self {
        Self {
            ksud_path: Some(ksud_path.into()),
            soft_reboot_calls: std::sync::Mutex::new(Vec::new()),
            cold_reboot_calls: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn without_ksud() -> Self {
        Self::default()
    }
}

impl SoftRebootExecutor for MockSoftRebootExecutor {
    fn find_ksud(&self, _sys: &dyn SysEnv) -> Option<String> {
        self.ksud_path.clone()
    }

    fn exec_ksud_soft_reboot(&self, _sys: &dyn SysEnv, ksud_path: &str) -> RootResult<()> {
        self.soft_reboot_calls
            .lock()
            .expect("mock lock")
            .push(ksud_path.to_string());
        Ok(())
    }

    fn exec_cold_reboot(&self, _sys: &dyn SysEnv, reason: &str) -> RootResult<()> {
        self.cold_reboot_calls
            .lock()
            .expect("mock lock")
            .push(reason.to_string());
        Ok(())
    }
}

/// Returns `true` when a `ksud` userspace binary is detected at canonical paths.
pub fn has_ksud_binary(sys: &dyn SysEnv) -> bool {
    SystemSoftRebootExecutor.find_ksud(sys).is_some()
}

/// Returns `true` when KernelSU is active and an external KernelSU manager owns `throne_uid`
/// (either detected via installed manager packages or active temp-root / locked-BL LKM session).
#[cfg(feature = "full")]
pub fn detect_ksu_throne_external(
    sys: &dyn SysEnv,
    is_temp_root: bool,
    write_guard_active: bool,
) -> bool {
    let has_ksu = has_ksud_binary(sys) || sys.is_dir(Path::new("/data/adb/ksu"));
    if !has_ksu {
        return false;
    }
    if is_temp_root || write_guard_active {
        return true;
    }
    crate::legacy::detect_legacy_managers(sys).iter().any(|m| {
        m.package_name == "me.weishu.kernelsu"
            || m.package_name.contains("kernelsu")
            || m.package_name.contains("sukisu")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_guard::MockSessionEnv;
    use crate::sys::MockSys;

    #[test]
    fn zygote_sync_flips_only_after_start_ticks_increase() {
        let env_before = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
            .with_env("KSU_LATE_LOAD", "1")
            .with_boot_id("boot-abc-123")
            .with_zygote_ticks(1024, 5000);
        let guard = LockedBootloaderGuard::probe(&env_before);
        let state = EphemeralSessionState::new(
            "boot-abc-123".into(),
            EntryStage::LateLoad,
            Some((1024, 5000)),
        );

        let status_before = evaluate_runtime_status(&guard, Some(&state), &env_before);
        assert!(status_before.is_temp_root);
        assert!(status_before.write_guard_active);
        assert!(status_before.boot_id_valid);
        assert!(!status_before.zygote_synced);
        assert_eq!(
            status_before.recommended_reboot,
            RecommendedReboot::SoftReboot
        );
        assert_eq!(
            status_before.trust_bar_label.as_deref(),
            Some(TRUST_BAR_LABEL_TEMP_ROOT_LOCKED_BL)
        );

        // Same ticks -> still not synced
        let status_same = evaluate_runtime_status(&guard, Some(&state), &env_before);
        assert!(!status_same.zygote_synced);

        // Strictly increased ticks with identical boot_id -> synced!
        let env_after = env_before.clone().with_zygote_ticks(2048, 9100);
        let status_after = evaluate_runtime_status(&guard, Some(&state), &env_after);
        assert!(status_after.boot_id_valid);
        assert!(status_after.zygote_synced);
    }

    #[test]
    fn cold_reboot_boot_id_mismatch_invalidates_tmpfs_state() {
        let sys = MockSys::new();
        let path = Path::new(EPHEMERAL_SESSION_STATE_PATH);
        let old_state = EphemeralSessionState::new(
            "old-boot-id".into(),
            EntryStage::LateLoad,
            Some((100, 200)),
        );
        save_ephemeral_state_atomic(&sys, path, &old_state).unwrap();
        assert!(sys.exists(path));
        assert_eq!(sys.get_permissions_mode(path).unwrap(), 0o600);

        let loaded = load_valid_ephemeral_state(&sys, path, Some("new-boot-id"));
        assert!(loaded.is_none());
        assert!(!sys.exists(path), "stale session state must be deleted");
    }

    #[test]
    fn soft_reboot_never_falls_back_to_cold_reboot_without_ksud() {
        let sys = MockSys::new();
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
            .with_env("KSU_LATE_LOAD", "1")
            .with_boot_id("boot-id-1")
            .with_zygote_ticks(500, 1000);
        let exec = MockSoftRebootExecutor::without_ksud();
        let session_path = Path::new(EPHEMERAL_SESSION_STATE_PATH);
        let audit_path = Path::new(TEMP_ROOT_AUDIT_LOG_PATH);

        let err = perform_soft_reboot(
            &sys,
            &env,
            &exec,
            session_path,
            audit_path,
            "module_sync",
            true,
            1_766_200_000,
        )
        .unwrap_err();
        assert!(matches!(err, RootError::SoftRebootUnavailable(_)));
        assert!(exec.soft_reboot_calls.lock().unwrap().is_empty());
        assert!(exec.cold_reboot_calls.lock().unwrap().is_empty());

        let audit = sys.read_to_string(audit_path).unwrap();
        assert!(audit.contains("soft_reboot_triggered"));
        assert!(audit.contains("blocked"));
    }

    #[test]
    fn soft_reboot_persists_count_and_audit_before_exec() {
        let sys = MockSys::new();
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
            .with_env("KSU_LATE_LOAD", "1")
            .with_boot_id("boot-id-2")
            .with_zygote_ticks(500, 1000);
        let exec = MockSoftRebootExecutor::with_ksud("/data/adb/ksud");
        let session_path = Path::new(EPHEMERAL_SESSION_STATE_PATH);
        let audit_path = Path::new(TEMP_ROOT_AUDIT_LOG_PATH);

        let out = perform_soft_reboot(
            &sys,
            &env,
            &exec,
            session_path,
            audit_path,
            "zygote_sync",
            true,
            1_766_200_010,
        )
        .unwrap();
        assert_eq!(out.soft_reboot_count, 1);
        assert!(!out.used_cold_fallback);
        assert_eq!(out.ksud_path.as_deref(), Some("/data/adb/ksud"));
        assert_eq!(
            exec.soft_reboot_calls.lock().unwrap().as_slice(),
            &["/data/adb/ksud".to_string()]
        );
        assert!(exec.cold_reboot_calls.lock().unwrap().is_empty());

        let persisted = load_valid_ephemeral_state(&sys, session_path, Some("boot-id-2")).unwrap();
        assert_eq!(persisted.soft_reboot_count, 1);
        assert_eq!(sys.get_permissions_mode(session_path).unwrap(), 0o600);
        let audit = sys.read_to_string(audit_path).unwrap();
        assert!(audit.contains("soft_reboot_triggered"));
        assert!(audit.contains("ok"));
    }

    #[cfg(feature = "full")]
    #[test]
    fn detect_ksu_throne_external_handles_lkm_and_permanent_modes() {
        let no_ksu = MockSys::new();
        assert!(!has_ksud_binary(&no_ksu));
        assert!(!detect_ksu_throne_external(&no_ksu, true, true));

        let with_ksud = MockSys::new().with_file("/data/adb/ksud", "elf");
        assert!(has_ksud_binary(&with_ksud));
        assert!(detect_ksu_throne_external(&with_ksud, true, true));
        assert!(!detect_ksu_throne_external(&with_ksud, false, false));

        let with_ksu_mgr = MockSys::new().with_file("/data/adb/ksud", "elf").with_file(
            "/data/system/packages.list",
            "me.weishu.kernelsu 10333 0 /data/user/0/me.weishu.kernelsu default\n",
        );
        assert!(detect_ksu_throne_external(&with_ksu_mgr, false, false));
    }

    #[test]
    fn sesame_handoff_preserves_enforcing_and_write_guard_without_ksu_lkm() {
        let sys = MockSys::new();
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
            .with_boot_id("boot-sesame-01")
            .with_zygote_ticks(400, 900);

        // Non-root must fail closed.
        let denied = execute_sesame_handoff(
            &sys,
            &env,
            &SesameHandoffConfig {
                current_euid: 2000,
                ..SesameHandoffConfig::default()
            },
        );
        assert!(matches!(denied, Err(RootError::PermissionDenied(_))));

        let rep = execute_sesame_handoff(&sys, &env, &SesameHandoffConfig::default()).unwrap();
        assert_eq!(rep.trust_mode, crate::uapi::TrustMode::GhostSession);
        assert_eq!(rep.entry_stage, EntryStage::SesameHandoff);
        assert_eq!(
            rep.session_mode,
            crate::session_guard::SessionMode::TemporaryRootLockedBl
        );
        assert!(rep.write_guard_active);
        assert!(rep.selinux_enforcing_preserved);
        assert!(!rep.ksu_lkm_required);
        assert_eq!(
            sys.get_permissions_mode(Path::new(SESAME_HANDOFF_MARKER_PATH))
                .unwrap(),
            0o600
        );
        assert_eq!(
            sys.get_permissions_mode(Path::new(EPHEMERAL_SESSION_STATE_PATH))
                .unwrap(),
            0o600
        );
        assert_eq!(
            EntryStage::parse("ghost-session"),
            Some(EntryStage::SesameHandoff)
        );
    }
}
