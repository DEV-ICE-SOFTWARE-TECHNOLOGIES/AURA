//! Pure-Rust WebAssembly backend exposing AURA's live RGBA8888 framebuffer directly to JS Canvas2D.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use aura_core::{
    AuraApp, FrameOutcome, GRANT_FLAG_LEGACY_SU_SHIM, GRANT_ROLE_FULL_ROOT,
    GRANT_ROLE_SYSFS_HARDWARE, GrantAppEntry, InputEvent, KeyCode, NavAnimationMode, NavTab,
    RootSubtab, RuntimeControlState, SeamlessTier, SettingApplyResult, SettingSchema, ThemeId,
    TuneProfileUi, TuneUiStatus, WizardManifest, WorkspaceProfile,
};
use aura_su::{
    BytePatchRequest, GrantSpec, KernelUapiTransport, MockKernelUapi, StressTestMode, TrustMode,
    find_zip_entry_in_tail, inspect_boot_image_bytes, parse_crau_payload_header,
    patch_boot_image_bytes, run_multi_module_stress_test, sign_auth_challenge,
    signing_key_from_secret,
};

mod dios;
pub use dios::*;

pub(crate) struct WasmState {
    app: AuraApp,
    mock_uapi: MockKernelUapi,
    rgba_buf: Vec<u8>,
    sound_queue: VecDeque<u8>,
    action_queue: VecDeque<String>,
    current_action: String,
    pub(crate) result_json: String,
    patched_image: Vec<u8>,
    pub(crate) last_err: String,
}

fn new_demo_mock_uapi() -> MockKernelUapi {
    let secret = aura_su::ZeroizingSecret::from_bytes(vec![0x5Au8; 32]);
    let sk = signing_key_from_secret(&secret).expect("valid fixed demo ed25519 seed");
    let mut mock = MockKernelUapi::new(sk.verifying_key(), "android14-6.1", TrustMode::AuraFull);
    if let Ok(ch) = mock.auth_challenge() {
        let verify = sign_auth_challenge(&sk, &ch, 4242, [0x11u8; 32]);
        let _ = mock.auth_verify(&verify);
    }
    let _ = mock.grant_uid(&GrantSpec {
        uid: 10309,
        roles: GRANT_ROLE_FULL_ROOT,
        flags: GRANT_FLAG_LEGACY_SU_SHIM,
        ttl_secs: 0,
        hardware_gate_confirmed: true,
        landlock_paths: Vec::new(),
    });
    let _ = mock.grant_uid(&GrantSpec {
        uid: 10240,
        roles: GRANT_ROLE_SYSFS_HARDWARE,
        flags: 0,
        ttl_secs: 0,
        hardware_gate_confirmed: false,
        landlock_paths: Vec::new(),
    });
    mock
}

fn populate_wasm_su_tune_demo(app: &mut AuraApp) {
    app.grants_ui.uapi_connected = true;
    app.grants_ui.live_loaded = true;
    app.grants_ui.entries = vec![
        GrantAppEntry {
            uid: 10309,
            package_name: "org.adaway".into(),
            label: "AdAway".into(),
            is_system: false,
            granted: true,
            roles_mask: GRANT_ROLE_FULL_ROOT,
            flags_mask: GRANT_FLAG_LEGACY_SU_SHIM,
            ttl_secs: 0,
        },
        GrantAppEntry {
            uid: 10240,
            package_name: "com.termux".into(),
            label: "Termux".into(),
            is_system: false,
            granted: true,
            roles_mask: GRANT_ROLE_SYSFS_HARDWARE,
            flags_mask: 0,
            ttl_secs: 0,
        },
        GrantAppEntry {
            uid: 10315,
            package_name: "com.miHoYo.GenshinImpact".into(),
            label: "Genshin Impact".into(),
            is_system: false,
            granted: false,
            roles_mask: 0,
            flags_mask: 0,
            ttl_secs: 0,
        },
        GrantAppEntry {
            uid: 2000,
            package_name: "com.android.shell".into(),
            label: "Shell".into(),
            is_system: true,
            granted: false,
            roles_mask: 0,
            flags_mask: 0,
            ttl_secs: 0,
        },
    ];
    app.tune_ui.status = TuneUiStatus {
        active_profile: TuneProfileUi::Balanced,
        default_profile: TuneProfileUi::Balanced,
        auto_switch_enabled: true,
        foreground_package: Some("com.miHoYo.GenshinImpact".into()),
        matched_nodes: 21,
        total_nodes: 21,
        skipped_nodes: 0,
        failed_nodes: 0,
        ram_mb: 12288,
        app_profiles: BTreeMap::from([
            ("com.miHoYo.GenshinImpact".into(), TuneProfileUi::Gaming),
            ("com.termux".into(), TuneProfileUi::Performance),
        ]),
        live_probed: true,
    };
}

static STATE: OnceLock<Mutex<WasmState>> = OnceLock::new();

pub(crate) fn with_state<R>(f: impl FnOnce(&mut WasmState) -> R) -> R {
    let mutex = STATE.get_or_init(|| {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 720, 1560);
        populate_wasm_su_tune_demo(&mut app);
        app.start_splash();
        let mut st = WasmState {
            app,
            mock_uapi: new_demo_mock_uapi(),
            rgba_buf: Vec::new(),
            sound_queue: VecDeque::new(),
            action_queue: VecDeque::new(),
            current_action: String::new(),
            result_json: String::new(),
            patched_image: Vec::new(),
            last_err: String::new(),
        };
        st.drain_sounds();
        st.redraw();
        Mutex::new(st)
    });
    let mut guard = mutex.lock().expect("wasm state lock");
    f(&mut guard)
}

impl WasmState {
    fn drain_sounds(&mut self) {
        for cue in self.app.take_pending_sounds() {
            if self.sound_queue.len() >= 16 {
                self.sound_queue.pop_front();
            }
            self.sound_queue.push_back(cue.id());
        }
    }

    fn queue_outcome_action(&mut self, outcome: &FrameOutcome) {
        let json = match outcome {
            FrameOutcome::ApplyRootSetting { key, value } => Some(serde_json::json!({
                "kind": "apply_root_setting",
                "key": key,
                "value": value,
            })),
            FrameOutcome::ModuleToggled { id, enabled } => Some(serde_json::json!({
                "kind": "module_toggled",
                "id": id,
                "enabled": enabled,
            })),
            FrameOutcome::RestoreSnapshot { snapshot_id } => Some(serde_json::json!({
                "kind": "restore_snapshot",
                "snapshot_id": snapshot_id,
            })),
            FrameOutcome::WebUiControl { action, port } => Some(serde_json::json!({
                "kind": "webui_control",
                "action": action,
                "port": port,
            })),
            FrameOutcome::SetStrictMode(enabled) => Some(serde_json::json!({
                "kind": "set_strict_mode",
                "enabled": enabled,
            })),
            FrameOutcome::SeamlessEscalate { target, checkpoint } => Some(serde_json::json!({
                "kind": "seamless_escalate",
                "target": target,
                "checkpoint": checkpoint,
            })),
            FrameOutcome::RefreshOnlineHub => Some(serde_json::json!({
                "kind": "refresh_online_hub",
            })),
            FrameOutcome::DownloadHubProject(proj) => Some(serde_json::json!({
                "kind": "download_hub_project",
                "project": proj,
            })),
            FrameOutcome::OpenZipPackage(path) => Some(serde_json::json!({
                "kind": "open_zip_package",
                "path": path,
            })),
            FrameOutcome::CaptureScreenshot => Some(serde_json::json!({
                "kind": "capture_screenshot",
            })),
            FrameOutcome::HardwareKillSwitch => Some(serde_json::json!({
                "kind": "hardware_kill_switch",
            })),
            FrameOutcome::CheckSelfUpdate => Some(serde_json::json!({
                "kind": "check_self_update",
            })),
            FrameOutcome::ApplySelfUpdate => Some(serde_json::json!({
                "kind": "apply_self_update",
            })),
            FrameOutcome::StartCloudBackup => Some(serde_json::json!({
                "kind": "start_cloud_backup",
            })),
            FrameOutcome::ResumeCloudBackup => Some(serde_json::json!({
                "kind": "resume_cloud_backup",
            })),
            FrameOutcome::VerifyCloudBackup => Some(serde_json::json!({
                "kind": "verify_cloud_backup",
            })),
            FrameOutcome::RefreshCloudBackups => Some(serde_json::json!({
                "kind": "refresh_cloud_backups",
            })),
            FrameOutcome::StartCloudRestore => Some(serde_json::json!({
                "kind": "start_cloud_restore",
            })),
            FrameOutcome::TriggerSoftReboot {
                reason,
                require_preserve_root,
            } => {
                // In browser simulator mode, model a successful ksud soft-reboot flipping zygote_synced.
                if self.app.runtime_state.is_temp_root {
                    self.app.runtime_state.zygote_synced = true;
                    self.app.runtime_state.soft_reboot_count =
                        self.app.runtime_state.soft_reboot_count.saturating_add(1);
                }
                Some(serde_json::json!({
                    "kind": "trigger_soft_reboot",
                    "reason": reason,
                    "require_preserve_root": require_preserve_root,
                }))
            }
            FrameOutcome::TriggerColdReboot { reason } => Some(serde_json::json!({
                "kind": "trigger_cold_reboot",
                "reason": reason,
            })),
            FrameOutcome::ExecuteSetupWizard(plan) => Some(serde_json::json!({
                "kind": "execute_setup_wizard",
                "plan": plan,
            })),
            FrameOutcome::ReRandomizeTrigger { label } => Some(serde_json::json!({
                "kind": "re_randomize_trigger",
                "label": label,
            })),
            FrameOutcome::UapiSetGrant {
                uid,
                package_name,
                roles,
                flags,
                ttl_secs,
                hardware_gate_confirmed,
            } => {
                let spec = GrantSpec {
                    uid: *uid,
                    roles: *roles,
                    flags: *flags,
                    ttl_secs: *ttl_secs,
                    hardware_gate_confirmed: *hardware_gate_confirmed,
                    landlock_paths: Vec::new(),
                };
                match self.mock_uapi.grant_uid(&spec) {
                    Ok(()) => {
                        if let Some(e) = self.app.grants_ui.find_mut(*uid) {
                            e.granted = true;
                            e.roles_mask = *roles;
                            e.flags_mask = *flags;
                            e.ttl_secs = *ttl_secs;
                        }
                        self.app.runtime_state.uapi_active_grants =
                            self.app.grants_ui.active_grant_count() as u32;
                        self.app.status_banner =
                            Some(format!("Mock UAPI: granted {package_name} (UID {uid})"));
                    }
                    Err(err) => {
                        self.app.status_banner = Some(format!("Grant rejected: {err}"));
                    }
                }
                Some(serde_json::json!({
                    "kind": "uapi_set_grant",
                    "uid": uid,
                    "roles": roles,
                    "flags": flags,
                    "hardware_gate_confirmed": hardware_gate_confirmed,
                }))
            }
            FrameOutcome::UapiRevokeGrant { uid } => {
                let _ = self.mock_uapi.revoke_uid(*uid);
                if let Some(e) = self.app.grants_ui.find_mut(*uid) {
                    e.granted = false;
                    e.roles_mask = 0;
                    e.flags_mask = 0;
                    e.ttl_secs = 0;
                }
                self.app.runtime_state.uapi_active_grants =
                    self.app.grants_ui.active_grant_count() as u32;
                self.app.status_banner = Some(format!("Mock UAPI: revoked UID {uid}"));
                Some(serde_json::json!({
                    "kind": "uapi_revoke_grant",
                    "uid": uid,
                }))
            }
            FrameOutcome::RefreshGrants => {
                self.app.grants_ui.uapi_connected = true;
                self.app.grants_ui.live_loaded = true;
                Some(serde_json::json!({ "kind": "refresh_grants" }))
            }
            FrameOutcome::TuneApplyProfile(prof) => {
                self.app.tune_ui.status.active_profile = *prof;
                self.app.tune_ui.status.default_profile = *prof;
                self.app.tune_ui.status.live_probed = true;
                self.app.tune_ui.applying = false;
                self.app.status_banner = Some(format!(
                    "AURA Tune (WASM Demo): {} (21/21 nodes)",
                    prof.slug()
                ));
                Some(serde_json::json!({
                    "kind": "tune_apply_profile",
                    "profile": prof.slug(),
                }))
            }
            FrameOutcome::TuneSetAutoSwitch(enabled) => {
                self.app.tune_ui.status.auto_switch_enabled = *enabled;
                self.app.status_banner = Some(format!(
                    "Auto-Switch (WASM Demo): {}",
                    if *enabled { "ON" } else { "OFF" }
                ));
                Some(serde_json::json!({
                    "kind": "tune_set_auto_switch",
                    "enabled": enabled,
                }))
            }
            FrameOutcome::TuneSetAppProfile {
                package_name,
                profile,
            } => {
                match profile {
                    Some(p) => {
                        self.app
                            .tune_ui
                            .status
                            .app_profiles
                            .insert(package_name.clone(), *p);
                    }
                    None => {
                        self.app.tune_ui.status.app_profiles.remove(package_name);
                    }
                }
                Some(serde_json::json!({
                    "kind": "tune_set_app_profile",
                    "package_name": package_name,
                    "profile": profile.map(|p| p.slug()),
                }))
            }
            FrameOutcome::RefreshTune => {
                self.app.tune_ui.status.live_probed = true;
                Some(serde_json::json!({ "kind": "refresh_tune" }))
            }
            FrameOutcome::TermSpawn { session_id, .. } => {
                self.app.terminal_ui = aura_core::TerminalUiState {
                    session_id: session_id.clone(),
                    active: true,
                    alive: true,
                    cols: 60,
                    rows: 16,
                    profile_label: "WASM SIMULATOR · MOCK PTY".into(),
                    grid_rows: vec![aura_core::TermRowUi {
                        row: 0,
                        spans: vec![aura_core::TermSpanUi {
                            col_start: 0,
                            fg_rgb: [66, 190, 101],
                            bg_rgb: [22, 22, 22],
                            bold: false,
                            underline: false,
                            text: "aura@wasm:~$ [mock simulator]".into(),
                        }],
                    }],
                    ..aura_core::TerminalUiState::default()
                };
                Some(serde_json::json!({ "kind": "term_spawn", "session_id": session_id }))
            }
            FrameOutcome::TermWrite { session_id, .. } | FrameOutcome::TermKill { session_id } => {
                Some(serde_json::json!({ "kind": "term_io", "session_id": session_id }))
            }
            FrameOutcome::TermToggleIme(open) => {
                Some(serde_json::json!({ "kind": "term_ime", "open": open }))
            }
            FrameOutcome::WifiScan
            | FrameOutcome::WifiConnect { .. }
            | FrameOutcome::WifiContinueOffline
            | FrameOutcome::StartDiosFlash => None,
            FrameOutcome::FsList { uri }
            | FrameOutcome::FsInspect { uri }
            | FrameOutcome::FsDelete { uri } => {
                self.app.files_ui.live_loaded = true;
                Some(serde_json::json!({ "kind": "fs_op", "uri": uri }))
            }
            FrameOutcome::FsCopy { src_uri, dst_uri } => Some(serde_json::json!({
                "kind": "fs_copy",
                "src_uri": src_uri,
                "dst_uri": dst_uri,
            })),
            FrameOutcome::FsServerToggle { enable } => {
                self.app.files_ui.one_tap_server_running = *enable;
                Some(serde_json::json!({ "kind": "fs_server", "enable": enable }))
            }
            FrameOutcome::LinuxProbe => {
                self.app.linux_ui.probed = true;
                Some(serde_json::json!({ "kind": "linux_probe" }))
            }
            FrameOutcome::LinuxInstallProfile { profile_id }
            | FrameOutcome::LinuxStartInstance { profile_id }
            | FrameOutcome::LinuxStopInstance { profile_id } => Some(serde_json::json!({
                "kind": "linux_profile",
                "profile_id": profile_id,
            })),
            FrameOutcome::SentinelRefresh
            | FrameOutcome::SentinelToggleBypass { .. }
            | FrameOutcome::SentinelApplyFirewall
            | FrameOutcome::SentinelToggleUsbLockdown { .. }
            | FrameOutcome::GhostScan
            | FrameOutcome::SlotsRefresh
            | FrameOutcome::DnaExport
            | FrameOutcome::SuperInspect
            | FrameOutcome::BlackboxRead
            | FrameOutcome::RecoveryToolsProbe
            | FrameOutcome::RecoveryDecryptFbe(_)
            | FrameOutcome::RecoveryWipeCache
            | FrameOutcome::RecoveryWipeDalvik
            | FrameOutcome::RecoveryFactoryReset
            | FrameOutcome::RecoveryFormatData
            | FrameOutcome::RecoveryScanZips
            | FrameOutcome::RecoveryFlashZip(_)
            | FrameOutcome::AutomationReload
            | FrameOutcome::VaultPrelockCheck => Some(serde_json::json!({ "kind": "suite_op" })),
            FrameOutcome::SetSuPromptMode(mode) => {
                self.app.su_prompt_ui.mode = *mode;
                let _ = self.mock_uapi.set_prompt_config(&aura_su::PromptConfig {
                    mode: match mode {
                        aura_core::SuPromptModeUi::Interactive => aura_su::PromptMode::Interactive,
                        aura_core::SuPromptModeUi::StrictZeroTouch => {
                            aura_su::PromptMode::StrictZeroTouch
                        }
                    },
                    timeout_secs: 20,
                    zero_touch_uids: vec![10150],
                    denied_uids: self.app.su_prompt_ui.denied_uids.clone(),
                });
                Some(serde_json::json!({ "kind": "set_su_prompt_mode", "mode": mode.slug() }))
            }
            FrameOutcome::SubmitSuPromptDecision {
                request_id,
                decision,
            } => {
                let dec_kind = match decision {
                    aura_core::SuPromptDecisionUi::DenyOnce => {
                        aura_su::PromptDecisionKind::DenyOnce
                    }
                    aura_core::SuPromptDecisionUi::DenyPerm => {
                        aura_su::PromptDecisionKind::DenyPerm
                    }
                    aura_core::SuPromptDecisionUi::AllowOneShot => {
                        aura_su::PromptDecisionKind::AllowOneShot
                    }
                    aura_core::SuPromptDecisionUi::AllowScopedSysfs
                    | aura_core::SuPromptDecisionUi::AllowScopedNet => {
                        aura_su::PromptDecisionKind::AllowScoped
                    }
                    aura_core::SuPromptDecisionUi::AllowFull => {
                        aura_su::PromptDecisionKind::AllowFull
                    }
                };
                let _ = self
                    .mock_uapi
                    .submit_prompt_decision(&aura_su::SuPromptDecision {
                        request_id: *request_id,
                        decision: dec_kind,
                        roles: GRANT_ROLE_FULL_ROOT,
                        flags: GRANT_FLAG_LEGACY_SU_SHIM,
                        ttl_secs: 600,
                    });
                Some(serde_json::json!({
                    "kind": "submit_su_prompt_decision",
                    "request_id": request_id,
                    "decision": decision.slug(),
                }))
            }
            FrameOutcome::UninstallAura => Some(serde_json::json!({
                "kind": "uninstall_aura",
            })),
            FrameOutcome::Exit => Some(serde_json::json!({
                "kind": "exit",
            })),
            _ => None,
        };
        if let Some(val) = json
            && let Ok(encoded) = serde_json::to_string(&val)
        {
            if self.action_queue.len() >= 32 {
                self.action_queue.pop_front();
            }
            self.action_queue.push_back(encoded);
        }
    }

    fn redraw(&mut self) {
        self.drain_sounds();
        if let Some(pix) = self.app.render_into_cached() {
            self.rgba_buf.clear();
            self.rgba_buf.extend_from_slice(pix.data());
        }
    }
}

/// Allocate `len` bytes in WASM linear memory for passing UTF-8 manifests from JS.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len.max(1));
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Free a buffer previously returned by `aura_wasm_alloc`.
///
/// # Safety
/// `ptr` must have been allocated by `aura_wasm_alloc(len)` and not freed previously.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        // SAFETY: Caller guarantees `ptr` came from `aura_wasm_alloc(len)`.
        unsafe {
            let _ = Vec::from_raw_parts(ptr, 0, len.max(1));
        }
    }
}

/// Initialize or resize the live WASM framebuffer.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_init(width: u32, height: u32) {
    with_state(|st| {
        st.app.installer = None;
        st.app.resize(width, height);
        st.app.start_splash();
        st.redraw();
    });
}

/// Parse a UTF-8 `aura-manifest.toml` or `aura-manifest.json` buffer and open it in the 4-Step Wizard.
/// Returns `0` on success, `-1` on validation/parse error (read `aura_wasm_last_err_*`).
///
/// # Safety
/// `ptr` must point to `len` valid UTF-8/byte elements in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_load_manifest(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        with_state(|st| st.last_err = "Empty manifest input".into());
        return -1;
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let Ok(text) = std::str::from_utf8(slice) else {
        with_state(|st| st.last_err = "Manifest must be valid UTF-8".into());
        return -1;
    };
    let trimmed = text.trim_start();
    let parsed = if trimmed.starts_with('{') {
        WizardManifest::from_json(text)
    } else {
        WizardManifest::from_toml(text)
    };
    match parsed {
        Ok(manifest) => {
            with_state(|st| {
                st.last_err.clear();
                st.app.splash = aura_core::SplashState::finished();
                st.app.screensaver_active = false;
                st.app.kinetic.showcase_fullscreen = false;
                st.app.set_theme_animated(manifest.default_theme);
                st.app.open_installer_session(manifest, None, None);
                st.redraw();
            });
            0
        }
        Err(e) => {
            with_state(|st| st.last_err = e.to_string());
            -1
        }
    }
}

/// Pointer to the UTF-8 error string from the last failed `aura_wasm_load_manifest`.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_last_err_ptr() -> *const u8 {
    with_state(|st| st.last_err.as_ptr())
}

/// Byte length of the UTF-8 error string from the last failed `aura_wasm_load_manifest`.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_last_err_len() -> usize {
    with_state(|st| st.last_err.len())
}

/// Inject a pointer event (`kind`: 1 = down, 2 = move, 0 = up); returns 1 if a redraw occurred.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_pointer(x: i32, y: i32, kind: u32) -> u32 {
    with_state(|st| {
        let ev = match kind {
            1 => InputEvent::TouchDown { x, y },
            2 => InputEvent::TouchMove { x, y },
            _ => InputEvent::TouchUp { x, y },
        };
        let outcome = st.app.handle_event(ev);
        st.queue_outcome_action(&outcome);
        st.drain_sounds();
        if outcome != FrameOutcome::Idle {
            st.redraw();
            1
        } else {
            0
        }
    })
}

/// Inject a pointer tap `(x, y)` in canvas pixel coordinates; returns 1 if a redraw occurred.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_tap(x: i32, y: i32) -> u32 {
    aura_wasm_pointer(x, y, 0)
}

/// Scroll the active view vertically by `dy` pixels (positive drags content down); returns 1 if redrawn.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_scroll(dy: i32) -> u32 {
    with_state(|st| {
        if st.app.splash.active || st.app.exit_confirm_open || st.app.screensaver_active {
            return 0;
        }
        st.app.idle_seconds = 0.0;
        st.app.scroll.drag_by(dy as f32);
        st.redraw();
        1
    })
}

/// Inject a Linux hardware keycode (`116` Power, `115` Vol+, `114` Vol-, `158` Back).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_key(linux_code: u32) -> u32 {
    with_state(|st| {
        let key = match linux_code {
            116 => KeyCode::Power,
            115 => KeyCode::VolumeUp,
            114 => KeyCode::VolumeDown,
            158 | 14 => KeyCode::Back,
            _ => return 0,
        };
        let outcome = st.app.handle_event(InputEvent::KeyPress(key));
        st.queue_outcome_action(&outcome);
        st.drain_sounds();
        if outcome != FrameOutcome::Idle {
            st.redraw();
            1
        } else {
            0
        }
    })
}

/// Switch the active grouped SideNav route (`0..=11`) directly and settle the view transition.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_select_tab(idx: u32) -> u32 {
    with_state(|st| {
        st.app.splash = aura_core::SplashState::finished();
        st.app.screensaver_active = false;
        st.app.kinetic.showcase_fullscreen = false;
        st.app.installer = None;
        st.app.sidenav.close_drawer(true);
        let target = NavTab::from_index(idx as usize);
        st.app.switch_tab(target);
        for _ in 0..25 {
            st.app.tick(0.04);
        }
        st.redraw();
        target.index() as u32
    })
}

/// Switch official IBM Carbon theme (`0` Gray100, `1` Gray90, `2` Gray10, `3` White).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_theme(idx: u32) {
    with_state(|st| {
        let theme = ThemeId::ALL[(idx as usize) % ThemeId::ALL.len()];
        st.app.set_theme_animated(theme);
        st.redraw();
    });
}

/// Toggle the IBM Carbon Hamburger SideNav overlay drawer in portrait mode.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_toggle_sidenav() -> u32 {
    with_state(|st| {
        let instant = st.app.nav_animation == NavAnimationMode::Instant;
        st.app.sidenav.toggle_drawer(instant);
        st.redraw();
        u32::from(st.app.sidenav.open)
    })
}

/// Select navigation transition animation (`0` KineticFlight, `1` CarbonPulse, `2` DeckSwing, `3` Instant).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_nav_animation(idx: u32) {
    with_state(|st| {
        let mode = NavAnimationMode::ALL[(idx as usize) % NavAnimationMode::ALL.len()];
        st.app.set_nav_animation(mode);
        st.redraw();
    });
}

/// Toggle Zero-Trust Strict Mode (`aura.seamless.strict_mode`: disables Path B RAM Soft-Recovery).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_strict_mode(enabled: u32) -> u32 {
    with_state(|st| {
        let on = enabled != 0;
        st.app.seamless_policy.strict_mode = on;
        st.app.runtime_state.strict_mode = on;
        st.queue_outcome_action(&FrameOutcome::SetStrictMode(on));
        st.redraw();
        u32::from(on)
    })
}

/// Toggle the `TemporaryRootLockedBl` preset (`1` enabled, `0` standard unlocked simulator).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_temp_root_preset(enabled: i32) -> i32 {
    with_state(|st| {
        let on = enabled != 0;
        st.app.apply_temp_root_locked_bl_preset(on);
        st.redraw();
        i32::from(on)
    })
}

/// Switch the simulated session profile (`0` = Permanent Root, `1` = Temp Root · Locked BL).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_session_profile(profile: u32) -> u32 {
    with_state(|st| {
        let temp_root = profile != 0;
        st.app.apply_temp_root_locked_bl_preset(temp_root);
        st.redraw();
        u32::from(temp_root)
    })
}

/// Set `zygote_synced` state inside the browser simulator (`1` synced, `0` pending soft-reboot).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_zygote_synced(synced: i32) -> i32 {
    with_state(|st| {
        let on = synced != 0;
        st.app.runtime_state.zygote_synced = on;
        st.redraw();
        i32::from(on)
    })
}

/// Preview the Kinetic Curtain handover choreography (`0` LiveAb, `1` RamSoftRecovery, `2` NativeRecovery).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_preview_kinetic_curtain(tier: u32) -> u32 {
    with_state(|st| {
        let requested = SeamlessTier::ALL[(tier as usize) % SeamlessTier::ALL.len()];
        let effective = st.app.seamless_policy.enforce_tier(requested);
        st.app.runtime_state.seamless_nonce_counter = st
            .app
            .runtime_state
            .seamless_nonce_counter
            .saturating_add(1);
        let cp = st
            .app
            .kinetic
            .capture_checkpoint(effective, st.app.runtime_state.seamless_nonce_counter);
        st.app.kinetic_curtain.begin(effective, cp.clone());
        st.queue_outcome_action(&FrameOutcome::SeamlessEscalate {
            target: effective,
            checkpoint: cp,
        });
        st.redraw();
        match effective {
            SeamlessTier::LiveAb => 0,
            SeamlessTier::RamSoftRecovery => 1,
            SeamlessTier::NativeRecovery => 2,
        }
    })
}

/// Trigger a native AURA screenshot capture (emits flash + queues `capture_screenshot` action for PNG download).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_trigger_screenshot() -> u32 {
    with_state(|st| {
        let outcome = st.app.handle_event(InputEvent::CaptureScreenshot);
        st.queue_outcome_action(&outcome);
        st.drain_sounds();
        st.redraw();
        1
    })
}

/// Toggle the global IBM Carbon Command Palette (`⌘K`); returns `1` if open, `0` if closed.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_toggle_command_palette() -> u32 {
    with_state(|st| {
        let _ = st.app.handle_event(InputEvent::ToggleCommandPalette);
        st.app.command_palette.anim.advance(0.25);
        st.drain_sounds();
        st.redraw();
        u32::from(st.app.command_palette.open)
    })
}

/// Set the Command Palette search query from UTF-8 bytes in WASM linear memory.
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory (or `len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_palette_set_query(ptr: *const u8, len: usize) -> u32 {
    let query = if ptr.is_null() || len == 0 {
        String::new()
    } else {
        // SAFETY: Caller guarantees valid slice inside WASM linear memory.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf8_lossy(slice).into_owned()
    };
    with_state(|st| {
        if !st.app.command_palette.open {
            st.app.command_palette.open_palette();
            st.app.command_palette.anim.advance(0.25);
        }
        st.app.command_palette.set_query(query);
        st.redraw();
        1
    })
}

/// Confirm/execute the currently highlighted Command Palette item.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_palette_confirm() -> u32 {
    with_state(|st| {
        let outcome = st.app.handle_event(InputEvent::PaletteConfirm);
        st.queue_outcome_action(&outcome);
        st.app.command_palette.anim.advance(0.25);
        st.drain_sounds();
        st.redraw();
        1
    })
}

/// Open the cancelable 3-step First-Run Onboarding overlay.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_open_onboarding() -> u32 {
    with_state(|st| {
        st.app.splash = aura_core::SplashState::finished();
        st.app.screensaver_active = false;
        st.app.kinetic.showcase_fullscreen = false;
        st.app.start_onboarding();
        st.app.onboarding.anim.advance(0.30);
        st.drain_sounds();
        st.redraw();
        u32::from(st.app.onboarding.active)
    })
}

/// Switch SideNav Workspace Profile (`0` RootEssentials, `1` PowerModder, `2` FullWorkstation).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_workspace_profile(idx: u32) -> u32 {
    with_state(|st| {
        let profile = WorkspaceProfile::from_index(idx as usize);
        st.app.set_workspace_profile(profile);
        st.drain_sounds();
        st.redraw();
        idx % 3
    })
}

/// Open one of AURA's built-in 4-step Installer Wizard templates (`0` Module, `1` Mod, `2` ROM, `3` AURA GApps Kiosk).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_open_template(kind: u32) {
    with_state(|st| {
        let manifest = match kind {
            1 => WizardManifest::template_system_mod(),
            2 => WizardManifest::template_custom_rom(),
            3 => WizardManifest::from_toml(include_str!(
                "../../../TEMPLATES/aura-gapps/aura-manifest.toml"
            ))
            .expect("embedded aura-gapps template valid"),
            _ => WizardManifest::template_systemless_module(),
        };
        st.app.splash = aura_core::SplashState::finished();
        st.app.screensaver_active = false;
        st.app.kinetic.showcase_fullscreen = false;
        st.app.open_installer_session(manifest, None, None);
        st.redraw();
    });
}

/// Open the AURA GApps Kiosk Installer preview directly (`ui_mode = "installer-only"`).
/// Returns `0` on success, `-1` on error.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_open_gapps_kiosk() -> i32 {
    let raw = include_str!("../../../TEMPLATES/aura-gapps/aura-manifest.toml");
    match WizardManifest::from_toml(raw) {
        Ok(manifest) => {
            with_state(|st| {
                st.last_err.clear();
                st.app.enter_kiosk_install(
                    manifest,
                    None,
                    None,
                    aura_core::DeviceStorageState::simulated(),
                );
                if let Some(inst) = &st.app.installer
                    && let Ok(json) = serde_json::to_string(&inst.resolution)
                {
                    st.result_json = json;
                }
                st.redraw();
            });
            0
        }
        Err(e) => {
            with_state(|st| st.last_err = e.to_string());
            -1
        }
    }
}

/// Toggle an item inside the active Kiosk Installer session (running dependency/MicroG/budget resolver).
/// Writes updated JSON `ResolutionReport` into `aura_wasm_result_ptr/len` and returns its byte length.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_kiosk_toggle_item(idx: u32) -> usize {
    with_state(|st| {
        let json = if let Some(inst) = &mut st.app.installer {
            inst.toggle_option(idx as usize);
            inst.checks = aura_core::installer::evaluate_preflight_with_storage(
                &inst.manifest,
                &st.app.telemetry,
                inst.source_zip.is_some(),
                &inst.storage,
                &inst.resolution,
            );
            serde_json::to_string(&inst.resolution).ok()
        } else {
            None
        };
        st.redraw();
        match json {
            Some(j) => {
                st.last_err.clear();
                st.result_json = j;
                st.result_json.len()
            }
            None => 0,
        }
    })
}

/// Set Kiosk installation strategy (`0` Native, `1` SmartDataSplit, `2` SystemlessOverlay, `3` SuperResizeRequired).
/// Writes updated JSON `ResolutionReport` into `aura_wasm_result_ptr/len` and returns its byte length.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_kiosk_set_strategy(strategy: u32) -> usize {
    let target = match strategy {
        1 => aura_core::InstallStrategy::SmartDataSplit,
        2 => aura_core::InstallStrategy::SystemlessOverlay,
        3 => aura_core::InstallStrategy::SuperResizeRequired,
        _ => aura_core::InstallStrategy::NativePartition,
    };
    with_state(|st| {
        let json = if let Some(inst) = &mut st.app.installer {
            inst.set_strategy(target, &st.app.telemetry);
            serde_json::to_string(&inst.resolution).ok()
        } else {
            None
        };
        st.redraw();
        match json {
            Some(j) => {
                st.last_err.clear();
                st.result_json = j;
                st.result_json.len()
            }
            None => 0,
        }
    })
}

/// Produce a Zero-Write Dry-Run `DeployPlan` JSON for the active Kiosk session.
/// Writes JSON into `aura_wasm_result_ptr/len` and returns its byte length.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_kiosk_dry_run() -> usize {
    with_state(|st| {
        let plan_res = st.app.installer.as_ref().map(|inst| {
            let preview_files: Vec<String> = inst
                .options
                .iter()
                .filter(|i| i.selected)
                .filter_map(|i| {
                    i.chunk_id
                        .as_ref()
                        .map(|cid| format!("product/priv-app/{cid}/{cid}.apk"))
                })
                .collect();
            aura_pkg::build_dry_run_plan(&inst.manifest, &inst.resolution, &preview_files)
        });
        match plan_res {
            Some(Ok(plan)) => match serde_json::to_string(&plan) {
                Ok(json) => {
                    st.last_err.clear();
                    st.result_json = json;
                    st.result_json.len()
                }
                Err(e) => {
                    st.last_err = e.to_string();
                    0
                }
            },
            Some(Err(e)) => {
                st.last_err = e.to_string();
                0
            }
            None => {
                st.last_err = "No active installer session".into();
                0
            }
        }
    })
}

/// Replay the playful IBM 8-Bar + AURA launch splashscreen.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_replay_splash() {
    with_state(|st| {
        st.app.start_splash();
        st.redraw();
    });
}

/// Pop the next queued IBM Sonic Brand `SoundCue` ID (`0..=9`), or `-1` when the queue is empty.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_pop_sound() -> i32 {
    with_state(|st| {
        st.drain_sounds();
        st.sound_queue.pop_front().map_or(-1, i32::from)
    })
}

/// Advance IBM animations & kinetic scroll by `dt_ms`; returns 1 if a redraw occurred.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_tick(dt_ms: u32) -> u32 {
    with_state(|st| {
        let changed = st.app.tick(dt_ms as f32 / 1000.0);
        st.drain_sounds();
        if changed {
            st.redraw();
            1
        } else {
            0
        }
    })
}

/// Pointer to the premultiplied RGBA8888 framebuffer in WASM linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_frame_ptr() -> *const u8 {
    with_state(|st| st.rgba_buf.as_ptr())
}

/// Byte length of the RGBA8888 framebuffer (`width * height * 4`).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_frame_len() -> usize {
    with_state(|st| st.rgba_buf.len())
}

/// Inject a live JSON `SettingSchema` (e.g. from `aura-webui` `/api/v1/rpc`) into the Root tab.
/// Returns `0` on success, `-1` on invalid UTF-8/JSON (read `aura_wasm_last_err_*`).
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_set_root_schema(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        with_state(|st| st.last_err = "Empty SettingSchema JSON".into());
        return -1;
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    match serde_json::from_slice::<SettingSchema>(slice) {
        Ok(schema) => {
            with_state(|st| {
                st.last_err.clear();
                st.app.set_root_schema(schema);
                st.redraw();
            });
            0
        }
        Err(err) => {
            with_state(|st| st.last_err = format!("invalid SettingSchema JSON: {err}"));
            -1
        }
    }
}

/// Inject a live JSON `RuntimeControlState` (daemon/bootguard/WebUI status) into the System tab.
/// Returns `0` on success, `-1` on invalid JSON.
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_set_runtime_state(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        with_state(|st| st.last_err = "Empty RuntimeControlState JSON".into());
        return -1;
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    match serde_json::from_slice::<RuntimeControlState>(slice) {
        Ok(rt) => {
            with_state(|st| {
                st.last_err.clear();
                st.app.set_runtime_state(rt);
                st.redraw();
            });
            0
        }
        Err(err) => {
            with_state(|st| st.last_err = format!("invalid RuntimeControlState JSON: {err}"));
            -1
        }
    }
}

/// Apply a JSON `SettingApplyResult` returned by `aurad` `/api/v1/rpc` back into the live UI.
/// Returns `0` on success, `-1` on invalid JSON.
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_apply_setting_result(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        with_state(|st| st.last_err = "Empty SettingApplyResult JSON".into());
        return -1;
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    match serde_json::from_slice::<SettingApplyResult>(slice) {
        Ok(res) => {
            with_state(|st| {
                st.last_err.clear();
                st.app.apply_setting_result(res);
                st.redraw();
            });
            0
        }
        Err(err) => {
            with_state(|st| st.last_err = format!("invalid SettingApplyResult JSON: {err}"));
            -1
        }
    }
}

/// Pops the next queued host-bound UI action JSON into the internal action buffer and
/// returns its UTF-8 byte length (`0` when no action is pending).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_poll_action() -> usize {
    with_state(|st| match st.action_queue.pop_front() {
        Some(next) => {
            st.current_action = next;
            st.current_action.len()
        }
        None => {
            st.current_action.clear();
            0
        }
    })
}

/// Pointer to the UTF-8 JSON action popped by the most recent `aura_wasm_poll_action()`.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_action_ptr() -> *const u8 {
    with_state(|st| st.current_action.as_ptr())
}

/// Byte length of the UTF-8 JSON action popped by the most recent `aura_wasm_poll_action()`.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_action_len() -> usize {
    with_state(|st| st.current_action.len())
}

/// Inspect an Android `boot.img` / `init_boot.img` buffer completely in browser RAM.
/// Returns byte length of JSON report (read `aura_wasm_result_ptr/len`), or `0` on error (`aura_wasm_last_err_*`).
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_inspect_boot_image(ptr: *const u8, len: usize) -> usize {
    if ptr.is_null() || len == 0 {
        with_state(|st| st.last_err = "Empty boot image buffer".into());
        return 0;
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    match inspect_boot_image_bytes(bytes) {
        Ok(info) => match serde_json::to_string(&info) {
            Ok(json) => with_state(|st| {
                st.last_err.clear();
                st.result_json = json;
                st.result_json.len()
            }),
            Err(e) => {
                with_state(|st| st.last_err = format!("serialize inspection: {e}"));
                0
            }
        },
        Err(err) => {
            with_state(|st| st.last_err = err.to_string());
            0
        }
    }
}

/// Patch an Android `boot.img` / `init_boot.img` completely in browser RAM using a JSON `BytePatchRequest`.
/// Stores the patched image in `aura_wasm_patched_ptr/len` and the JSON report in `aura_wasm_result_ptr/len`.
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `img_ptr..img_ptr+img_len` and `cfg_ptr..cfg_ptr+cfg_len` must be valid in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_patch_boot_image(
    img_ptr: *const u8,
    img_len: usize,
    cfg_ptr: *const u8,
    cfg_len: usize,
) -> i32 {
    if img_ptr.is_null() || img_len == 0 || cfg_ptr.is_null() || cfg_len == 0 {
        with_state(|st| st.last_err = "Empty boot image or patch config".into());
        return -1;
    }
    // SAFETY: Caller guarantees valid slices inside WASM linear memory.
    let img = unsafe { std::slice::from_raw_parts(img_ptr, img_len) };
    let cfg_bytes = unsafe { std::slice::from_raw_parts(cfg_ptr, cfg_len) };
    let req: BytePatchRequest = match serde_json::from_slice(cfg_bytes) {
        Ok(r) => r,
        Err(e) => {
            with_state(|st| st.last_err = format!("invalid BytePatchRequest JSON: {e}"));
            return -1;
        }
    };
    match patch_boot_image_bytes(img, &req) {
        Ok((patched, report)) => match serde_json::to_string(&report) {
            Ok(json) => {
                with_state(|st| {
                    st.last_err.clear();
                    st.patched_image = patched;
                    st.result_json = json;
                });
                0
            }
            Err(e) => {
                with_state(|st| st.last_err = format!("serialize patch report: {e}"));
                -1
            }
        },
        Err(err) => {
            with_state(|st| st.last_err = err.to_string());
            -1
        }
    }
}

/// Locate `payload.bin` inside an OTA ZIP tail slice (64-bit `total_size` split into lo/hi u32 for JS).
/// Writes JSON `ZipEntryRange` into `aura_wasm_result_ptr/len` and returns its byte length (`0` on error).
///
/// # Safety
/// `tail_ptr..tail_ptr+tail_len` must be valid inside WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_ota_parse_zip_tail(
    tail_ptr: *const u8,
    tail_len: usize,
    total_size_lo: u32,
    total_size_hi: u32,
) -> usize {
    if tail_ptr.is_null() || tail_len == 0 {
        with_state(|st| st.last_err = "Empty ZIP tail slice".into());
        return 0;
    }
    let total_size = u64::from(total_size_lo) | (u64::from(total_size_hi) << 32);
    // SAFETY: Caller guarantees valid slice in WASM linear memory.
    let tail = unsafe { std::slice::from_raw_parts(tail_ptr, tail_len) };
    match find_zip_entry_in_tail(tail, total_size, "payload.bin") {
        Ok(entry) => match serde_json::to_string(&entry) {
            Ok(json) => with_state(|st| {
                st.last_err.clear();
                st.result_json = json;
                st.result_json.len()
            }),
            Err(e) => {
                with_state(|st| st.last_err = format!("serialize ZipEntryRange: {e}"));
                0
            }
        },
        Err(err) => {
            with_state(|st| st.last_err = err.to_string());
            0
        }
    }
}

/// Parse a `CrAU` v2 `payload.bin` header slice and return JSON `PayloadManifestSummary`
/// with exact HTTP byte ranges for `boot` / `init_boot` via `aura_wasm_result_ptr/len`.
///
/// # Safety
/// `hdr_ptr..hdr_ptr+hdr_len` must be valid inside WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_ota_parse_payload_header(
    hdr_ptr: *const u8,
    hdr_len: usize,
    payload_offset_lo: u32,
    payload_offset_hi: u32,
) -> usize {
    if hdr_ptr.is_null() || hdr_len == 0 {
        with_state(|st| st.last_err = "Empty payload.bin header".into());
        return 0;
    }
    let base_offset = u64::from(payload_offset_lo) | (u64::from(payload_offset_hi) << 32);
    // SAFETY: Caller guarantees valid slice in WASM linear memory.
    let hdr = unsafe { std::slice::from_raw_parts(hdr_ptr, hdr_len) };
    match parse_crau_payload_header(hdr, base_offset) {
        Ok(summary) => match serde_json::to_string(&summary) {
            Ok(json) => with_state(|st| {
                st.last_err.clear();
                st.result_json = json;
                st.result_json.len()
            }),
            Err(e) => {
                with_state(|st| st.last_err = format!("serialize PayloadManifestSummary: {e}"));
                0
            }
        },
        Err(err) => {
            with_state(|st| st.last_err = err.to_string());
            0
        }
    }
}

/// Verify an Ed25519-signed `catalog-<api>.toml` inside WASM linear memory and return JSON
/// `ChunkCatalog` via `aura_wasm_result_ptr/len`. Returns `0` on error (`aura_wasm_last_err_*`).
///
/// # Safety
/// All pointer/length pairs must reference valid slices inside WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_verify_catalog(
    cat_ptr: *const u8,
    cat_len: usize,
    pk_ptr: *const u8,
    pk_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> usize {
    if cat_ptr.is_null()
        || cat_len == 0
        || pk_ptr.is_null()
        || pk_len == 0
        || sig_ptr.is_null()
        || sig_len == 0
    {
        with_state(|st| {
            st.result_json.clear();
            st.last_err = "Empty catalog, pubkey, or signature input".into();
        });
        return 0;
    }
    // SAFETY: Caller guarantees valid slices in WASM linear memory.
    let cat_bytes = unsafe { std::slice::from_raw_parts(cat_ptr, cat_len) };
    let pk_bytes = unsafe { std::slice::from_raw_parts(pk_ptr, pk_len) };
    let sig_bytes = unsafe { std::slice::from_raw_parts(sig_ptr, sig_len) };
    let (Ok(pk_str), Ok(sig_str)) = (
        std::str::from_utf8(pk_bytes),
        std::str::from_utf8(sig_bytes),
    ) else {
        with_state(|st| {
            st.result_json.clear();
            st.last_err = "Pubkey and signature must be valid UTF-8 hex".into();
        });
        return 0;
    };
    match aura_pkg::verify_and_parse_catalog(cat_bytes, pk_str.trim(), sig_str.trim()) {
        Ok(catalog) => match serde_json::to_string(&catalog) {
            Ok(json) => with_state(|st| {
                st.last_err.clear();
                st.result_json = json;
                st.result_json.len()
            }),
            Err(e) => {
                with_state(|st| {
                    st.result_json.clear();
                    st.last_err = format!("serialize ChunkCatalog: {e}");
                });
                0
            }
        },
        Err(err) => {
            with_state(|st| {
                st.result_json.clear();
                st.last_err = err.to_string();
            });
            0
        }
    }
}

/// Verify SHA-256 hex digest over arbitrary bytes inside WASM linear memory.
/// Returns `1` on exact match, `0` on mismatch or invalid input (`aura_wasm_last_err_*`).
///
/// # Safety
/// Both pointer/length pairs must reference valid slices inside WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_verify_sha256(
    data_ptr: *const u8,
    data_len: usize,
    exp_ptr: *const u8,
    exp_len: usize,
) -> i32 {
    if exp_ptr.is_null() || exp_len == 0 {
        with_state(|st| st.last_err = "Empty expected SHA-256 hex".into());
        return 0;
    }
    // SAFETY: Caller guarantees valid slices in WASM linear memory.
    let data = if data_ptr.is_null() || data_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
    };
    let exp_bytes = unsafe { std::slice::from_raw_parts(exp_ptr, exp_len) };
    let Ok(exp_str) = std::str::from_utf8(exp_bytes) else {
        with_state(|st| st.last_err = "Expected SHA-256 must be valid UTF-8 hex".into());
        return 0;
    };
    match aura_pkg::verify_sha256(data, exp_str.trim()) {
        Ok(()) => {
            with_state(|st| st.last_err.clear());
            1
        }
        Err(err) => {
            with_state(|st| st.last_err = err.to_string());
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_result_ptr() -> *const u8 {
    with_state(|st| st.result_json.as_ptr())
}

/// Export current `AuraOptions` as JSON into `aura_wasm_result_ptr/len`.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_export_options_json() -> usize {
    with_state(|st| {
        let opts = st.app.export_options(false);
        match serde_json::to_string(&opts) {
            Ok(json) => {
                st.last_err.clear();
                st.result_json = json;
                st.result_json.len()
            }
            Err(e) => {
                st.last_err = format!("export options JSON: {e}");
                0
            }
        }
    })
}

/// Import `AuraOptions` JSON from WASM linear memory and apply it to the live UI.
///
/// # Safety
/// `ptr..ptr+len` must be valid inside WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_import_options_json(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        with_state(|st| st.last_err = "Empty options JSON".into());
        return -1;
    }
    // SAFETY: Caller guarantees valid slice in WASM linear memory.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    match serde_json::from_slice::<aura_core::AuraOptions>(slice) {
        Ok(opts) => {
            with_state(|st| {
                st.last_err.clear();
                st.app.apply_options(&opts, false);
                st.redraw();
            });
            0
        }
        Err(e) => {
            with_state(|st| st.last_err = format!("invalid AuraOptions JSON: {e}"));
            -1
        }
    }
}

/// Switch `Files` sub-tab (`0` = Storage Worlds, `1` = Cloud Backup).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_files_subtab(idx: u32) -> u32 {
    with_state(|st| {
        st.app.splash = aura_core::SplashState::finished();
        st.app.screensaver_active = false;
        st.app.kinetic.showcase_fullscreen = false;
        st.app.files_subtab = if idx == 0 {
            aura_core::FilesSubtab::StorageWorlds
        } else {
            aura_core::FilesSubtab::CloudBackup
        };
        st.app.switch_tab(NavTab::Files);
        st.redraw();
        u32::from(st.app.files_subtab == aura_core::FilesSubtab::CloudBackup)
    })
}

/// Run an interactive OS-free mock backup & Verify gate demo (`MYRON-BACKUP-261220`) in WASM RAM.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_run_mock_backup_demo() -> usize {
    use std::io::{Cursor, Read};
    use std::sync::Arc;

    let mock = Arc::new(aura_files::MockGDriveTransport::new());
    let drive = aura_files::GDriveProvider::new(
        "gdrive-primary",
        aura_su::ZeroizingSecret::from_string("ya29.wasm_demo".into()),
        mock,
    )
    .with_policy(aura_files::RateLimitPolicy::for_tests());

    let bname = "MYRON-BACKUP-261220";
    let entries = vec![
        aura_files::SourceFileEntry {
            rel_path: "aura-state.lock.toml".into(),
            size_bytes: 36,
            uid: 0,
            gid: 0,
            mode: 0o600,
            selinux_context: None,
            category: aura_files::SourceCategory::MetaFile,
        },
        aura_files::SourceFileEntry {
            rel_path: "DCIM/Camera/IMG_0001.jpg".into(),
            size_bytes: 2048,
            uid: 1023,
            gid: 1023,
            mode: 0o660,
            selinux_context: None,
            category: aura_files::SourceCategory::MediaFile,
        },
    ];
    let plan = aura_files::plan_backup(
        bname,
        "MYRON",
        aura_files::BackupPreset::PreUnlockEssentials,
        aura_files::BackupMode::Hybrid,
        aura_files::DEFAULT_HYBRID_THRESHOLD_BYTES,
        aura_files::DEFAULT_BUNDLE_TARGET_BYTES,
        aura_files::CompressionAlgo::Lz4,
        false,
        &entries,
        &[],
    );

    let result = (|| -> Result<aura_files::VerifyReport, String> {
        let root_id = drive
            .ensure_folder("root", bname)
            .map_err(|e| e.to_string())?;
        let bundles_id = drive
            .ensure_folder(&root_id, "bundles")
            .map_err(|e| e.to_string())?;
        let mut bundler = aura_files::StreamingTarBundleReader::new(
            vec![aura_files::BundleInputItem {
                rel_path: "DCIM/Camera/IMG_0001.jpg".into(),
                size_bytes: 2048,
                mode: 0o660,
                uid: 1023,
                gid: 1023,
                selinux_context: None,
                reader: Box::new(Cursor::new(vec![0x5Au8; 2048])),
            }],
            aura_files::CompressionAlgo::Lz4,
        );
        let mut bbytes = Vec::new();
        bundler
            .read_to_end(&mut bbytes)
            .map_err(|e| e.to_string())?;
        let bres = bundler.finish_digests();
        let (bmeta, bmd5) = drive
            .resumable_upload(
                &bundles_id,
                "bundle-0001.tar.lz4",
                "application/octet-stream",
                Some(bbytes.len() as u64),
                None,
                &mut Cursor::new(&bbytes),
                |_, _| {},
            )
            .map_err(|e| e.to_string())?;
        let mut manifest = aura_files::BackupManifest {
            schema_version: aura_files::BACKUP_MANIFEST_SCHEMA_VERSION,
            backup_name: bname.into(),
            device_codename: "MYRON".into(),
            created_epoch_s: 1_766_220_000,
            preset: aura_files::BackupPreset::PreUnlockEssentials,
            mode: aura_files::BackupMode::Hybrid,
            compression: aura_files::CompressionAlgo::Lz4,
            encrypted: false,
            verified_safe_to_unlock: false,
            total_source_bytes: plan.total_source_bytes,
            total_uploaded_bytes: bbytes.len() as u64,
            meta: vec![],
            files: vec![],
            bundles: vec![aura_files::ManifestBundle {
                bundle_name: "bundle-0001.tar.lz4".into(),
                remote_id: bmeta.id,
                compressed_bytes: bbytes.len() as u64,
                md5_hex: bmd5,
                sha256_hex: bres.sha256_hex,
                encrypted: false,
                members: bres.members,
            }],
            appdata: vec![],
        };
        aura_files::verify_and_commit_manifest(&drive, &root_id, &mut manifest)
    })();

    with_state(|st| match result {
        Ok(ver) => {
            st.app.cloud_backup.running = false;
            st.app.cloud_backup.progress_pct = 100;
            st.app.cloud_backup.bundles_done = ver.checked_bundles;
            st.app.cloud_backup.verified_safe_to_unlock = ver.verified_safe_to_unlock;
            st.app.cloud_backup.status_line =
                "VERIFIED · SAFE TO UNLOCK (MockGDriveTransport)".into();
            st.app.cloud_backup.wizard_step = aura_core::BackupWizardStep::LiveProgress;
            st.redraw();
            match serde_json::to_string(&ver) {
                Ok(json) => {
                    st.last_err.clear();
                    st.result_json = json;
                    st.result_json.len()
                }
                Err(e) => {
                    st.last_err = e.to_string();
                    0
                }
            }
        }
        Err(e) => {
            st.last_err = e;
            0
        }
    })
}

/// Run an interactive OS-free mock discovery + streaming restore demo with Zip-Slip guard check.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_run_mock_restore_demo() -> usize {
    use std::io::{Cursor, Read};
    use std::sync::Arc;

    let mock = Arc::new(aura_files::MockGDriveTransport::new());
    let drive = aura_files::GDriveProvider::new(
        "gdrive-primary",
        aura_su::ZeroizingSecret::from_string("ya29.wasm_demo".into()),
        mock,
    )
    .with_policy(aura_files::RateLimitPolicy::for_tests());

    let result = (|| -> Result<aura_files::RestoreReport, String> {
        let root_id = drive
            .ensure_folder("root", "MYRON-BACKUP-261220")
            .map_err(|e| e.to_string())?;
        let bundles_id = drive
            .ensure_folder(&root_id, "bundles")
            .map_err(|e| e.to_string())?;
        let mut bundler = aura_files::StreamingTarBundleReader::new(
            vec![aura_files::BundleInputItem {
                rel_path: "DCIM/Camera/IMG_0001.jpg".into(),
                size_bytes: 512,
                mode: 0o660,
                uid: 1023,
                gid: 1023,
                selinux_context: None,
                reader: Box::new(Cursor::new(vec![0x77u8; 512])),
            }],
            aura_files::CompressionAlgo::Lz4,
        );
        let mut bbytes = Vec::new();
        bundler
            .read_to_end(&mut bbytes)
            .map_err(|e| e.to_string())?;
        let bres = bundler.finish_digests();
        let (bmeta, bmd5) = drive
            .resumable_upload(
                &bundles_id,
                "bundle-0001.tar.lz4",
                "application/octet-stream",
                Some(bbytes.len() as u64),
                None,
                &mut Cursor::new(&bbytes),
                |_, _| {},
            )
            .map_err(|e| e.to_string())?;
        let mut manifest = aura_files::BackupManifest {
            schema_version: aura_files::BACKUP_MANIFEST_SCHEMA_VERSION,
            backup_name: "MYRON-BACKUP-261220".into(),
            device_codename: "MYRON".into(),
            created_epoch_s: 1_766_220_000,
            preset: aura_files::BackupPreset::PreUnlockEssentials,
            mode: aura_files::BackupMode::Hybrid,
            compression: aura_files::CompressionAlgo::Lz4,
            encrypted: false,
            verified_safe_to_unlock: false,
            total_source_bytes: 512,
            total_uploaded_bytes: bbytes.len() as u64,
            meta: vec![],
            files: vec![],
            bundles: vec![aura_files::ManifestBundle {
                bundle_name: "bundle-0001.tar.lz4".into(),
                remote_id: bmeta.id,
                compressed_bytes: bbytes.len() as u64,
                md5_hex: bmd5,
                sha256_hex: bres.sha256_hex,
                encrypted: false,
                members: bres.members,
            }],
            appdata: vec![],
        };
        aura_files::verify_and_commit_manifest(&drive, &root_id, &mut manifest)?;
        let _discovered = aura_files::discover_backups(&drive, "root")?;
        // Assert Zip-Slip guard remains active in WASM build.
        assert!(aura_files::validate_safe_rel_path("../etc/passwd").is_err());
        let mut sink = aura_files::MockRestoreSink::default();
        aura_files::restore_backup(
            &drive,
            &manifest,
            &mut sink,
            &aura_files::RestoreOptions::default(),
        )
    })();

    with_state(|st| match result {
        Ok(rep) => {
            st.app.cloud_backup.restore_verified = true;
            st.app.cloud_backup.mode = aura_core::BackupUiMode::RestoreWizard;
            st.redraw();
            match serde_json::to_string(&rep) {
                Ok(json) => {
                    st.last_err.clear();
                    st.result_json = json;
                    st.result_json.len()
                }
                Err(e) => {
                    st.last_err = e.to_string();
                    0
                }
            }
        }
        Err(e) => {
            st.last_err = e;
            0
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_run_mock_uapi_demo() -> usize {
    use aura_su::ZeroizingSecret;
    use aura_su::uapi::{
        GrantSpec, KernelUapiTransport, MockKernelUapi, ROLE_SYSFS_HARDWARE, TrustMode, VfsOp,
        VfsRuleSpec, VfsScope,
    };
    use aura_su::uapi_netlink::{AuraSuSession, signing_key_from_secret};

    let seed = [0x42u8; 32];
    let key_secret = ZeroizingSecret::from_bytes(seed.to_vec());
    let signing_key = match signing_key_from_secret(&key_secret) {
        Ok(k) => k,
        Err(e) => {
            return with_state(|st| {
                st.last_err = e.to_string();
                0
            });
        }
    };
    let pubkey = signing_key.verifying_key().to_bytes();
    let mut mock =
        match MockKernelUapi::from_pubkey_bytes(&pubkey, "android15-6.6", TrustMode::AuraVault) {
            Ok(m) => m,
            Err(e) => {
                return with_state(|st| {
                    st.last_err = e.to_string();
                    0
                });
            }
        };
    mock.set_active_slot(Some("_a".into()));

    let exe_sha = [0x11u8; 32];
    let run = (|| -> Result<serde_json::Value, String> {
        let session = AuraSuSession::perform_handshake(&mut mock, &key_secret, 4242, exe_sha)
            .map_err(|e| e.to_string())?;
        // Grant granular sysfs-only role (no global su, no full root).
        mock.grant_uid(&GrantSpec {
            uid: 10240,
            roles: ROLE_SYSFS_HARDWARE,
            flags: 0,
            ttl_secs: 600,
            hardware_gate_confirmed: false,
            landlock_paths: vec!["/sys/class/power_supply".into()],
        })
        .map_err(|e| e.to_string())?;
        // Stage and atomically commit a System-Scoped VFS rule.
        let rule = VfsRuleSpec {
            rule_id: 1,
            op: VfsOp::Replace,
            scope: VfsScope::System,
            target_path: "/system/etc/hosts".into(),
            backing_path: Some("/data/vendor_de/aura/vfs/vrw_r1_1".into()),
            target_uids: vec![],
            selinux_ctx: "u:object_r:system_file:s0".into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
        };
        mock.vfs_rule_add(&rule).map_err(|e| e.to_string())?;
        let committed = mock.vfs_commit().map_err(|e| e.to_string())?;
        // Verify AuraVault FRP-Write-Guard rejects unauthorized disable.
        let frp_disable_blocked = mock.set_frp_guard(false, false).is_err();
        let info = mock.get_info().map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "family": aura_su::uapi::AURA_SU_GENL_FAMILY,
            "session_id": session.session_id,
            "authenticated": info.authenticated,
            "trust_mode": info.trust_mode.badge(),
            "kmi": info.kmi,
            "active_vfs_rules": info.active_vfs_rules,
            "committed_vfs_rules": committed,
            "active_uid_grants": info.active_uid_grants,
            "frp_guard_active": info.frp_guard_active,
            "frp_disable_blocked": frp_disable_blocked,
        }))
    })();

    with_state(|st| match run {
        Ok(summary) => {
            st.app.runtime_state.trust_mode_badge = Some(TrustMode::AuraVault.badge().into());
            st.app.runtime_state.uapi_connected = true;
            st.app.runtime_state.uapi_active_vfs_rules = 1;
            st.app.runtime_state.uapi_active_grants = 1;
            st.redraw();
            match serde_json::to_string(&summary) {
                Ok(json) => {
                    st.last_err.clear();
                    st.result_json = json;
                    st.result_json.len()
                }
                Err(e) => {
                    st.last_err = e.to_string();
                    0
                }
            }
        }
        Err(e) => {
            st.last_err = e;
            0
        }
    })
}

/// Switch the active `Root` sub-tab (`0` Controls, `1` Grants, `2` AURA Tune) in the simulator.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_set_root_subtab(idx: u32) -> u32 {
    with_state(|st| {
        st.app.splash = aura_core::SplashState::finished();
        st.app.screensaver_active = false;
        st.app.kinetic.showcase_fullscreen = false;
        st.app.installer = None;
        st.app.sidenav.close_drawer(true);
        st.app.switch_tab(NavTab::Root);
        let sub = RootSubtab::from_index(idx as usize);
        st.app.root_subtab = sub;
        for _ in 0..25 {
            st.app.tick(0.04);
        }
        st.redraw();
        sub.index() as u32
    })
}

/// Runs the 3-module EROFS Schema v3 stress test in browser RAM against `MockKernelUapi`
/// and stores the JSON `StressTestReport` in `result_json` (`imports.length === 0`).
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_run_vfs_stress_demo() -> usize {
    with_state(|st| {
        let mut mock = new_demo_mock_uapi();
        let report = run_multi_module_stress_test(
            &mut mock,
            StressTestMode::DryRun,
            "/data/adb/aura/stress_sandbox",
            10500,
            10309,
            "_a",
        );
        match serde_json::to_string(&report) {
            Ok(json) => {
                st.last_err.clear();
                st.result_json = json;
                st.result_json.len()
            }
            Err(e) => {
                st.last_err = e.to_string();
                0
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_result_len() -> usize {
    with_state(|st| st.result_json.len())
}

#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_patched_ptr() -> *const u8 {
    with_state(|st| st.patched_image.as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_patched_len() -> usize {
    with_state(|st| st.patched_image.len())
}

#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_width() -> u32 {
    with_state(|st| st.app.metrics.width)
}

#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_height() -> u32 {
    with_state(|st| st.app.metrics.height)
}

/// Generates a deterministic RSA keypair & `pkmd.bin` + `otacerts.zip` completely in browser RAM.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_avb_keygen_demo(seed_u32: u32, bits: u32) -> usize {
    let key_bits = if bits == 4096 { 4096 } else { 2048 };
    let mut seed = [0u8; 32];
    let sb = seed_u32.to_le_bytes();
    for (i, b) in seed.iter_mut().enumerate() {
        *b = sb[i % 4].wrapping_add(i as u8);
    }
    let res = (|| -> Result<serde_json::Value, String> {
        let kp =
            aura_avb::AvbKeyPair::generate_with_seed(key_bits, seed).map_err(|e| e.to_string())?;
        let pkmd = aura_avb::encode_pkmd(&kp.public_key()).map_err(|e| e.to_string())?;
        let pkmd_sha256 = aura_pkg::sha256_hex(&pkmd);
        let cert = aura_avb::build_self_signed_ota_x509_der(&kp, "AURA Vault OTA", 1)
            .map_err(|e| e.to_string())?;
        let otacerts =
            aura_avb::build_otacerts_zip(&cert, "aura_vault").map_err(|e| e.to_string())?;
        let pkmd_hex: String = pkmd.iter().map(|b| format!("{b:02x}")).collect();
        Ok(serde_json::json!({
            "bits": key_bits,
            "pkmd_len": pkmd.len(),
            "pkmd_sha256": pkmd_sha256,
            "pkmd_hex": pkmd_hex,
            "otacerts_zip_bytes": otacerts.len(),
        }))
    })();
    with_state(|st| match res {
        Ok(val) => match serde_json::to_string(&val) {
            Ok(json) => {
                st.last_err.clear();
                st.result_json = json;
                st.result_json.len()
            }
            Err(e) => {
                st.last_err = e.to_string();
                0
            }
        },
        Err(e) => {
            st.last_err = e;
            0
        }
    })
}

/// Runs a full in-RAM AURA Vault chain verification demo (signed `init_boot` + `vbmeta` `flags=0`
/// + `pkmd.bin` + `vault-keys.enc` roundtrip + whole-file OTA ZIP sign/verify) with zero imports.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_avb_verify_chain_demo() -> usize {
    use aura_avb::{
        AvbAlgorithm, AvbDescriptor, AvbKeyPair, SignedAvbFooterHook, VaultArgon2Params,
        VaultKeyBundle, VbMetaBuildOptions, build_signed_vbmeta, decrypt_vault_bundle, encode_pkmd,
        encrypt_vault_bundle, verify_lock_set, verify_partition_footer,
    };
    use aura_su::{
        AuraSuInitBootRequest, AvbFooterStrategy, CpioEntry, TrustMode, ZeroizingSecret,
        build_synthetic_boot_image_v4, patch_init_boot_aura_su_with_strategy,
    };

    let res = (|| -> Result<(serde_json::Value, String), String> {
        let kp = AvbKeyPair::generate_with_seed(2048, [0x71u8; 32]).map_err(|e| e.to_string())?;
        let pkmd = encode_pkmd(&kp.public_key()).map_err(|e| e.to_string())?;
        let pkmd_fp = aura_pkg::sha256_hex(&pkmd);

        let ib_raw = build_synthetic_boot_image_v4(
            &[],
            &[CpioEntry::new("init", 0o100755, b"STOCK_INIT".to_vec())],
        );
        let hook = SignedAvbFooterHook {
            key: &kp,
            algo: AvbAlgorithm::Sha256Rsa2048,
            rollback_index: 0,
            salt_override: None,
        };
        let patched_ib = patch_init_boot_aura_su_with_strategy(
            &ib_raw,
            &AuraSuInitBootRequest {
                aura_init_bin: b"AURA_INIT",
                aura_su_ko: b"AURA_KO",
                pubkey_hex: "cold_bootstrap",
                kmi: "android14-6.1",
                trust_mode: TrustMode::AuraVault,
                slot: "_b",
                max_output_size: Some(64 * 1024),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                self_contained: Some(aura_su::SelfContainedPayload {
                    aura_daemon_bin: None,
                    trigger_template_apk: None,
                    bridge_dex: None,
                    cold_start_bootstrap: true,
                }),
                enforce_pixel_8mb_budget: true,
            },
            AvbFooterStrategy::CustomHook(&hook),
        )
        .map_err(|e| e.to_string())?;

        let (_, ib_hash) = verify_partition_footer(&patched_ib.image_bytes, Some(&pkmd))
            .map_err(|e| e.to_string())?;
        let vb = build_signed_vbmeta(
            &[AvbDescriptor::Hash(ib_hash)],
            &kp,
            AvbAlgorithm::Sha256Rsa2048,
            &VbMetaBuildOptions::default(),
        )
        .map_err(|e| e.to_string())?;

        let chain = verify_lock_set(&pkmd, &vb, &patched_ib.image_bytes);
        let pw = ZeroizingSecret::from_string("WasmDemoVault".into());
        let bundle = VaultKeyBundle {
            avb_pkcs8_der_b64: "REVNT19LRVk=".into(),
            ota_pkcs8_der_b64: "REVNT19PVEE=".into(),
            pkmd_sha256: pkmd_fp.clone(),
            key_bits: 2048,
            created_epoch_s: 1_760_000_000,
            zero_key_on_device: false,
        };
        let enc = encrypt_vault_bundle(
            &bundle,
            &pw,
            [1u8; 16],
            [2u8; 24],
            VaultArgon2Params::fast_for_tests(),
        )
        .map_err(|e| e.to_string())?;
        let vault_roundtrip_ok = decrypt_vault_bundle(&enc, &pw)
            .map(|b| b == bundle)
            .unwrap_or(false);

        let cert = aura_avb::build_self_signed_ota_x509_der(&kp, "AURA Vault OTA", 1)
            .map_err(|e| e.to_string())?;
        let dummy_zip = build_minimal_demo_zip();
        let signed_zip =
            aura_avb::sign_whole_file_ota_zip(&dummy_zip, &kp, &cert).map_err(|e| e.to_string())?;
        let ota_zip_verified = aura_avb::verify_whole_file_ota_zip(&signed_zip, &kp.public_key())
            .map(|r| r.valid)
            .unwrap_or(false);

        Ok((
            serde_json::json!({
                "chain_passed": chain.passed,
                "flags_zero_verified": chain.flags_zero_verified,
                "pkmd_matches_vbmeta": chain.pkmd_matches_vbmeta,
                "vbmeta_signature_valid": chain.vbmeta_signature_valid,
                "init_boot_footer_valid": chain.init_boot_footer_valid,
                "init_boot_linked_in_vbmeta": chain.init_boot_linked_in_vbmeta,
                "vault_roundtrip_ok": vault_roundtrip_ok,
                "ota_zip_verified": ota_zip_verified,
                "pkmd_sha256": pkmd_fp,
            }),
            pkmd_fp,
        ))
    })();

    with_state(|st| match res {
        Ok((val, fp)) => {
            st.app.vault_ui.avb_yellow_active = true;
            st.app.vault_ui.dm_verity_flags_zero = true;
            st.app.vault_ui.frp_guard_active = true;
            st.app.vault_ui.otacerts_vfs_active = true;
            st.app.vault_ui.vab_merge_clean = true;
            st.app.vault_ui.last_chain_verified = true;
            st.app.vault_ui.pkmd_fingerprint = Some(fp);
            st.app.runtime_state.trust_mode = aura_core::TrustBarMode::AuraVaultYellow;
            st.app.runtime_state.trust_mode_badge = Some("AURA VAULT".into());
            st.redraw();
            match serde_json::to_string(&val) {
                Ok(json) => {
                    st.last_err.clear();
                    st.result_json = json;
                    st.result_json.len()
                }
                Err(e) => {
                    st.last_err = e.to_string();
                    0
                }
            }
        }
        Err(e) => {
            st.last_err = e;
            0
        }
    })
}

fn build_minimal_demo_zip() -> Vec<u8> {
    // Valid empty ZIP EOCD record (22 bytes) — zero external dependencies.
    b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec()
}

/// Parses an `AVB0` VBMeta OR `AVBf`-footer partition buffer in browser RAM and writes
/// the full [`aura_avb::AvbImageInspection`] JSON to `result_json`.
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_avb_inspect(ptr: *const u8, len: usize) -> usize {
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    unsafe { aura_wasm_avb_inspect_image(ptr, len) }
}

/// Validates an AOSP `avb_pkmd.bin` blob (Montgomery `n0inv` & `rr`) in browser RAM and writes
/// `{ valid, key_num_bits, n0inv, byte_len, sha256 }` JSON to `result_json`.
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_avb_verify_pkmd(ptr: *const u8, len: usize) -> usize {
    if ptr.is_null() || len == 0 {
        return with_state(|st| {
            st.last_err = "null or empty pkmd buffer".into();
            0
        });
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    with_state(|st| match aura_avb::decode_pkmd(bytes) {
        Ok(dec) => {
            let val = serde_json::json!({
                "valid": true,
                "key_num_bits": dec.key_num_bits,
                "n0inv": dec.n0inv,
                "byte_len": bytes.len(),
                "sha256": aura_pkg::sha256_hex(bytes),
            });
            match serde_json::to_string(&val) {
                Ok(json) => {
                    st.last_err.clear();
                    st.result_json = json;
                    st.result_json.len()
                }
                Err(e) => {
                    st.last_err = e.to_string();
                    0
                }
            }
        }
        Err(e) => {
            st.last_err = e.to_string();
            0
        }
    })
}

/// Validates an AURA ↔ WebFlash `VaultHandoffManifest` JSON document in browser RAM,
/// enforcing `AURAVLT1` encryption, `pkmd.bin` Montgomery constants, SHA-256 digests, and
/// hard dry-run / OEM-unlock lock gates.
///
/// # Safety
/// `ptr` must point to `len` valid UTF-8 bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_avb_verify_handoff(ptr: *const u8, len: usize) -> usize {
    if ptr.is_null() || len == 0 {
        return with_state(|st| {
            st.last_err = "null or empty handoff JSON buffer".into();
            0
        });
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    with_state(|st| {
        let parsed = match serde_json::from_slice::<aura_avb::VaultHandoffManifest>(bytes) {
            Ok(m) => m,
            Err(e) => {
                st.last_err = format!("invalid handoff JSON: {e}");
                return 0;
            }
        };
        match parsed.verify_integrity() {
            Ok(verified) => match serde_json::to_string(&verified.summary) {
                Ok(json) => {
                    st.last_err.clear();
                    st.result_json = json;
                    st.result_json.len()
                }
                Err(e) => {
                    st.last_err = e.to_string();
                    0
                }
            },
            Err(e) => {
                st.last_err = e.to_string();
                0
            }
        }
    })
}

/// Parses an `AVB0` VBMeta OR `AVBf`-footer partition buffer in browser RAM and writes
/// the full [`aura_avb::AvbImageInspection`] JSON to `result_json`.
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_avb_inspect_image(ptr: *const u8, len: usize) -> usize {
    if ptr.is_null() || len == 0 {
        return with_state(|st| {
            st.last_err = "null or empty AVB image buffer".into();
            0
        });
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    with_state(|st| match aura_avb::inspect_avb_image(bytes) {
        Ok(inspection) => match serde_json::to_string(&inspection) {
            Ok(json) => {
                st.last_err.clear();
                st.result_json = json;
                st.result_json.len()
            }
            Err(e) => {
                st.last_err = e.to_string();
                0
            }
        },
        Err(e) => {
            st.last_err = e.to_string();
            0
        }
    })
}

/// Verifies an AURA Vault lock-set (`pkmd.bin`, `vbmeta.img`, `init_boot.img`) in browser RAM
/// and writes the full [`aura_avb::ChainVerificationReport`] JSON to `result_json`.
///
/// # Safety
/// All three `(ptr, len)` slices must be valid inside WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_avb_verify_chain(
    pkmd_ptr: *const u8,
    pkmd_len: usize,
    vb_ptr: *const u8,
    vb_len: usize,
    ib_ptr: *const u8,
    ib_len: usize,
) -> usize {
    if pkmd_ptr.is_null()
        || vb_ptr.is_null()
        || ib_ptr.is_null()
        || pkmd_len == 0
        || vb_len == 0
        || ib_len == 0
    {
        return with_state(|st| {
            st.last_err = "null or empty buffer passed to aura_wasm_avb_verify_chain".into();
            0
        });
    }
    // SAFETY: Caller guarantees all three ranges are valid inside WASM linear memory.
    let pkmd = unsafe { core::slice::from_raw_parts(pkmd_ptr, pkmd_len) };
    let vb = unsafe { core::slice::from_raw_parts(vb_ptr, vb_len) };
    let ib = unsafe { core::slice::from_raw_parts(ib_ptr, ib_len) };
    let report = aura_avb::verify_lock_set(pkmd, vb, ib);
    with_state(|st| match serde_json::to_string(&report) {
        Ok(json) => {
            st.last_err.clear();
            st.result_json = json;
            st.result_json.len()
        }
        Err(e) => {
            st.last_err = e.to_string();
            0
        }
    })
}

/// Parses an `AVB0` VBMeta buffer in browser RAM and writes its JSON summary to `result_json`.
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aura_wasm_avb_inspect_vbmeta(ptr: *const u8, len: usize) -> usize {
    if ptr.is_null() || len == 0 {
        return with_state(|st| {
            st.last_err = "null or empty vbmeta buffer".into();
            0
        });
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    with_state(|st| match aura_avb::parse_vbmeta(bytes) {
        Ok(parsed) => {
            let summary = serde_json::json!({
                "flags": parsed.header.flags,
                "dm_verity_enforced": parsed.header.flags == 0,
                "algorithm_type": parsed.header.algorithm_type,
                "rollback_index": parsed.header.rollback_index,
                "release_string": parsed.header.release_string,
                "descriptor_count": parsed.descriptors.len(),
            });
            match serde_json::to_string(&summary) {
                Ok(json) => {
                    st.last_err.clear();
                    st.result_json = json;
                    st.result_json.len()
                }
                Err(e) => {
                    st.last_err = e.to_string();
                    0
                }
            }
        }
        Err(e) => {
            st.last_err = e.to_string();
            0
        }
    })
}

/// Zero-import WASM demo trigger opening the 120-Hz IBM Carbon Root Prompt modal.
#[unsafe(no_mangle)]
pub extern "C" fn aura_wasm_trigger_su_prompt_demo() -> u32 {
    with_state(|st| {
        let _ = st.mock_uapi.set_prompt_config(&aura_su::PromptConfig {
            mode: aura_su::PromptMode::Interactive,
            timeout_secs: 20,
            zero_touch_uids: vec![10150],
            denied_uids: Vec::new(),
        });
        let req = st
            .mock_uapi
            .simulate_prompt_request(10309, 5150, "org.adaway", "su -c id");
        if let Some(r) = req {
            st.app.su_prompt_ui.active_prompt = Some(aura_core::PendingSuPromptUi {
                request_id: r.request_id,
                uid: r.uid,
                pid: r.pid,
                package_name: "org.adaway".into(),
                app_label: "AdAway".into(),
                comm: r.comm,
                argv_preview: r.argv_preview,
                timeout_secs: 20,
                remaining_secs: 20,
            });
            st.redraw();
            1
        } else {
            0
        }
    })
}

/// Zero-import WASM export inspecting any stock or donor recovery image
/// (`recovery.img`, `boot.img`, `vendor_boot.img` v3/v4) directly in browser RAM.
///
/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn inspect_recovery_image(ptr: *const u8, len: usize) -> usize {
    if ptr.is_null() || len == 0 {
        return with_state(|st| {
            st.last_err = "null or empty recovery image buffer".into();
            0
        });
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    with_state(|st| match aura_recovery::inspect_recovery_image(bytes) {
        Ok(inspection) => match serde_json::to_string(&inspection) {
            Ok(json) => {
                st.last_err.clear();
                st.result_json = json;
                st.result_json.len()
            }
            Err(e) => {
                st.last_err = e.to_string();
                0
            }
        },
        Err(e) => {
            st.last_err = e.to_string();
            0
        }
    })
}

/// Zero-import WASM export running build-time Universal AURA Recovery hijacking
/// (`auto` / `stock` / `donor`) directly in browser RAM.
/// Writes the JSON report to `result_json` and patched image bytes to `patched_image`.
///
/// # Safety
/// Both `(img_ptr, img_len)` and `(cfg_ptr, cfg_len)` must be valid inside WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hijack_recovery_image(
    img_ptr: *const u8,
    img_len: usize,
    cfg_ptr: *const u8,
    cfg_len: usize,
) -> i32 {
    if img_ptr.is_null() || img_len == 0 || cfg_ptr.is_null() || cfg_len == 0 {
        with_state(|st| {
            st.last_err = "null or empty buffer passed to hijack_recovery_image".into()
        });
        return -1;
    }
    // SAFETY: Caller guarantees both ranges are valid inside WASM linear memory.
    let img_bytes = unsafe { core::slice::from_raw_parts(img_ptr, img_len) };
    let cfg_bytes = unsafe { core::slice::from_raw_parts(cfg_ptr, cfg_len) };

    #[derive(serde::Deserialize)]
    struct WasmHijackConfig {
        #[serde(default)]
        mode: aura_recovery::HijackMode,
        seamless_pubkey_hex: String,
        #[serde(default)]
        device_codename: Option<String>,
        #[serde(default = "default_true")]
        preserve_legacy_fallback: bool,
        #[serde(default)]
        force_split_stage: bool,
        #[serde(default)]
        unsigned_avb: bool,
    }
    const fn default_true() -> bool {
        true
    }

    let cfg: WasmHijackConfig = match serde_json::from_slice(cfg_bytes) {
        Ok(c) => c,
        Err(e) => {
            with_state(|st| st.last_err = format!("invalid hijack config JSON: {e}"));
            return -2;
        }
    };
    let strategy = if cfg.unsigned_avb {
        aura_su::AvbFooterStrategy::UnsignedHashOnly
    } else {
        aura_su::AvbFooterStrategy::PreservePayloadOnly
    };
    let req = aura_recovery::HijackRequest {
        mode: cfg.mode,
        seamless_pubkey_hex: cfg.seamless_pubkey_hex,
        device_codename: cfg.device_codename,
        aura_binary_bytes: None,
        partition_budget_bytes: None,
        preserve_legacy_fallback: cfg.preserve_legacy_fallback,
        force_split_stage: cfg.force_split_stage,
        avb_strategy: strategy,
        avb_partition_name: None,
    };
    with_state(
        |st| match aura_recovery::hijack_recovery_image(img_bytes, &req) {
            Ok(report) => {
                st.patched_image = report.output_bytes.clone();
                match serde_json::to_string(&report) {
                    Ok(json) => {
                        st.last_err.clear();
                        st.result_json = json;
                        0
                    }
                    Err(e) => {
                        st.last_err = e.to_string();
                        -3
                    }
                }
            }
            Err(e) => {
                st.last_err = e.to_string();
                -4
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn wasm_exports_render_frame_and_load_manifest() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        aura_wasm_init(540, 1170);
        assert_eq!(aura_wasm_width(), 540);
        assert_eq!(aura_wasm_height(), 1170);
        assert_eq!(aura_wasm_frame_len(), 540 * 1170 * 4);
        assert_ne!(aura_wasm_pop_sound(), -1);

        let toml = br#"
schema_version = 2
id = "dev.ice.aura.test"
name = "Test Module"
version = "1.0.0"
default_theme = "g90"

[[pages]]
id = "opts"
kind = "checklist"
title = "Options"
"#;
        // SAFETY: `toml` points to a valid byte slice of length `toml.len()`.
        let rc = unsafe { aura_wasm_load_manifest(toml.as_ptr(), toml.len()) };
        assert_eq!(rc, 0);
        assert_eq!(aura_wasm_scroll(-120), 1);

        for idx in 0..NavTab::ALL.len() as u32 {
            assert_eq!(aura_wasm_select_tab(idx), idx);
        }

        let bad = b"not valid toml = =";
        // SAFETY: `bad` points to a valid byte slice of length `bad.len()`.
        assert_eq!(
            unsafe { aura_wasm_load_manifest(bad.as_ptr(), bad.len()) },
            -1
        );
        assert!(aura_wasm_last_err_len() > 0);
    }

    #[test]
    fn wasm_live_schema_runtime_injection_and_action_queue_work() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        with_state(|st| {
            st.action_queue.clear();
            st.current_action.clear();
        });
        aura_wasm_init(540, 1170);
        let schema_json = serde_json::to_vec(&SettingSchema::simulated_demo()).unwrap();
        // SAFETY: valid slice in memory
        assert_eq!(
            unsafe { aura_wasm_set_root_schema(schema_json.as_ptr(), schema_json.len()) },
            0
        );

        let rt_json = serde_json::to_vec(&RuntimeControlState::simulated()).unwrap();
        // SAFETY: valid slice in memory
        assert_eq!(
            unsafe { aura_wasm_set_runtime_state(rt_json.as_ptr(), rt_json.len()) },
            0
        );

        let apply_json = serde_json::to_vec(&SettingApplyResult {
            key: "ksu.default_unmount".into(),
            applied: true,
            requires_reboot: false,
            message: "Updated via WebUI RPC".into(),
            updated_schema: None,
        })
        .unwrap();
        // SAFETY: valid slice in memory
        assert_eq!(
            unsafe { aura_wasm_apply_setting_result(apply_json.as_ptr(), apply_json.len()) },
            0
        );

        // Invalid JSON rejected cleanly
        assert_eq!(
            unsafe { aura_wasm_set_root_schema(b"{bad".as_ptr(), 4) },
            -1
        );
        assert!(aura_wasm_last_err_len() > 0);

        // Queue empty initially
        assert_eq!(aura_wasm_poll_action(), 0);
        assert_eq!(aura_wasm_action_len(), 0);
    }

    #[test]
    fn wasm_webpatcher_inspects_and_patches_boot_image_in_ram() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let img = aura_su::build_synthetic_boot_image_v4(
            b"\x00Linux version 6.1.124-android14-11-g1234\x00",
            &[aura_su::CpioEntry::new(
                "init",
                0o100755,
                b"#!/bin/sh\n".to_vec(),
            )],
        );
        // SAFETY: valid slice
        let inspect_len = unsafe { aura_wasm_inspect_boot_image(img.as_ptr(), img.len()) };
        assert!(inspect_len > 0);
        assert_eq!(aura_wasm_result_len(), inspect_len);

        let cfg = serde_json::to_vec(&BytePatchRequest {
            method: aura_core::RootFamily::Magisk,
            variant: aura_core::RootVariant::MagiskOfficial,
            superkey: None,
            embed_aura_bootstrap: true,
            max_output_size: None,
        })
        .unwrap();
        // SAFETY: valid slices
        let rc =
            unsafe { aura_wasm_patch_boot_image(img.as_ptr(), img.len(), cfg.as_ptr(), cfg.len()) };
        assert_eq!(rc, 0);
        assert!(aura_wasm_patched_len() >= img.len());
    }

    #[test]
    fn wasm_strict_mode_and_kinetic_curtain_preview_enforce_policy() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        with_state(|st| {
            st.action_queue.clear();
            st.current_action.clear();
        });
        // Under strict mode, requesting Path B (1) escalates to Path C (2)
        assert_eq!(aura_wasm_set_strict_mode(1), 1);
        assert_eq!(aura_wasm_preview_kinetic_curtain(1), 2);
        assert!(aura_wasm_poll_action() > 0);
        // Disable strict mode -> Path B (1) permitted
        assert_eq!(aura_wasm_set_strict_mode(0), 0);
        assert_eq!(aura_wasm_preview_kinetic_curtain(1), 1);
        // Restore shared global WASM state so parallel tests see a clean action queue
        with_state(|st| {
            st.app.kinetic_curtain.abort();
            st.action_queue.clear();
            st.current_action.clear();
        });
    }

    #[test]
    fn wasm_options_roundtrip_and_mock_backup_restore_demos_pass() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let opt_len = aura_wasm_export_options_json();
        assert!(opt_len > 0);
        let opts = aura_core::AuraOptions {
            theme: ThemeId::White,
            language: aura_core::Language::De,
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&opts).unwrap();
        // SAFETY: valid slice
        assert_eq!(
            unsafe { aura_wasm_import_options_json(bytes.as_ptr(), bytes.len()) },
            0
        );
        with_state(|st| {
            assert_eq!(st.app.theme, ThemeId::White);
            assert_eq!(st.app.language, aura_core::Language::De);
        });

        assert_eq!(aura_wasm_set_files_subtab(1), 1);
        assert!(aura_wasm_run_mock_backup_demo() > 0);
        assert!(aura_wasm_run_mock_restore_demo() > 0);
        with_state(|st| {
            assert!(st.app.cloud_backup.verified_safe_to_unlock);
            assert!(st.app.cloud_backup.restore_verified);
        });
    }

    #[test]
    fn wasm_gapps_kiosk_microg_switch_budget_and_dry_run_work() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        aura_wasm_init(540, 1170);
        assert_eq!(aura_wasm_open_gapps_kiosk(), 0);
        with_state(|st| {
            assert!(st.app.kiosk_mode);
            assert!(!st.app.audio.master_enabled);
        });

        // Switch core radio to MicroG (index 1 in TEMPLATES/aura-gapps/aura-manifest.toml)
        let len = aura_wasm_kiosk_toggle_item(1);
        assert!(len > 0);
        let rep_json = with_state(|st| st.result_json.clone());
        let rep: aura_core::ResolutionReport = serde_json::from_str(&rep_json).unwrap();
        assert!(rep.requires_signature_spoofing);
        assert!(rep.selected_ids.contains(&"tier_microg".to_string()));
        assert!(
            rep.selected_ids.contains(&"pixel_wallpapers".to_string()),
            "Pixel Wallpapers (requires_gms=false) must stay enabled with MicroG"
        );
        assert!(
            !rep.selected_ids.contains(&"pixel_launcher".to_string()),
            "Pixel Launcher (requires_gms=true) must be disabled with MicroG"
        );

        // Dry-run emits valid DeployPlan JSON
        let dry_len = aura_wasm_kiosk_dry_run();
        assert!(dry_len > 0);
        let dry_json = with_state(|st| st.result_json.clone());
        let plan: aura_pkg::DeployPlan = serde_json::from_str(&dry_json).unwrap();
        assert!(plan.dry_run);
        assert!(plan.addon_d_script.contains("ADDOND_VERSION=2"));

        // Switch strategy to SystemlessOverlay (2)
        let s_len = aura_wasm_kiosk_set_strategy(2);
        assert!(s_len > 0);
        let s_rep: aura_core::ResolutionReport =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(
            s_rep.effective_strategy,
            aura_core::InstallStrategy::SystemlessOverlay
        );

        // Reset kiosk flag for sibling tests sharing global state
        with_state(|st| {
            st.app.kiosk_mode = false;
            st.app.installer = None;
        });
    }

    #[test]
    fn wasm_catalog_ed25519_and_chunk_sha256_verification_work() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let payload = b"AURA_GAPPS_CHUNK_FIXTURE";
        let chunk_sha = aura_pkg::sha256_hex(payload);
        let catalog_toml = format!(
            "schema_version = 1\napi_level = 36\nrelease_tag = \"api36-20261220\"\n\n\
             [[chunks]]\nid = \"core_gms\"\nfilename = \"core_gms.tar.zst\"\n\
             sha256 = \"{chunk_sha}\"\nsize_bytes = {}\nunpacked_mb = 180\ncompression = \"zstd\"\n",
            payload.len()
        );
        let (pk, sig) = aura_pkg::sign_ed25519(catalog_toml.as_bytes(), seed).unwrap();

        // Valid catalog verifies and produces JSON
        // SAFETY: valid slices in memory
        let len = unsafe {
            aura_wasm_verify_catalog(
                catalog_toml.as_ptr(),
                catalog_toml.len(),
                pk.as_ptr(),
                pk.len(),
                sig.as_ptr(),
                sig.len(),
            )
        };
        assert!(len > 0);
        let parsed: aura_pkg::ChunkCatalog =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(parsed.api_level, 36);
        assert_eq!(parsed.chunks.len(), 1);

        // Tampered catalog rejected
        let tampered = catalog_toml.replace("180", "999");
        // SAFETY: valid slices in memory
        let bad_len = unsafe {
            aura_wasm_verify_catalog(
                tampered.as_ptr(),
                tampered.len(),
                pk.as_ptr(),
                pk.len(),
                sig.as_ptr(),
                sig.len(),
            )
        };
        assert_eq!(bad_len, 0);
        assert!(aura_wasm_last_err_len() > 0);

        // Valid & invalid chunk SHA-256 checks
        // SAFETY: valid slices in memory
        assert_eq!(
            unsafe {
                aura_wasm_verify_sha256(
                    payload.as_ptr(),
                    payload.len(),
                    chunk_sha.as_ptr(),
                    chunk_sha.len(),
                )
            },
            1
        );
        let bad_sha = "00".repeat(32);
        // SAFETY: valid slices in memory
        assert_eq!(
            unsafe {
                aura_wasm_verify_sha256(
                    payload.as_ptr(),
                    payload.len(),
                    bad_sha.as_ptr(),
                    bad_sha.len(),
                )
            },
            0
        );
    }

    #[test]
    fn wasm_mock_uapi_demo_handshake_vfs_and_frp_guard_work() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let len = aura_wasm_run_mock_uapi_demo();
        assert!(len > 0);
        let summary: serde_json::Value =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(summary["family"], "aura_su_v1");
        assert_eq!(summary["authenticated"], true);
        assert_eq!(summary["trust_mode"], "AURA VAULT");
        assert_eq!(summary["active_vfs_rules"], 1);
        assert_eq!(summary["committed_vfs_rules"], 1);
        assert_eq!(summary["active_uid_grants"], 1);
        assert_eq!(summary["frp_guard_active"], true);
        assert_eq!(summary["frp_disable_blocked"], true);
        // Reset state so sibling WASM tests see clean defaults.
        with_state(|st| {
            st.app.runtime_state.trust_mode_badge = None;
            st.app.runtime_state.uapi_connected = false;
            st.app.runtime_state.uapi_active_vfs_rules = 0;
            st.app.runtime_state.uapi_active_grants = 0;
        });
    }

    #[test]
    fn wasm_grants_tune_subtabs_and_vfs_stress_demo_work() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(aura_wasm_set_root_subtab(1), 1);
        with_state(|st| {
            assert_eq!(st.app.active_tab, NavTab::Root);
            assert_eq!(st.app.root_subtab, RootSubtab::Grants);
            assert!(st.app.grants_ui.entries.len() >= 3);
            // Simulate requesting FULL_ROOT -> opens Hardware-Gate modal -> Vol+ confirms!
            st.app.grants_ui.pending_hw_gate = Some(aura_core::PendingHwGateGrant {
                uid: 10315,
                package_name: "com.miHoYo.GenshinImpact".into(),
                roles_mask: GRANT_ROLE_FULL_ROOT,
                flags_mask: GRANT_FLAG_LEGACY_SU_SHIM,
                ttl_secs: 0,
            });
        });
        assert_eq!(aura_wasm_key(115), 1); // Volume Up confirms Hardware-Gate
        with_state(|st| {
            let e = st
                .app
                .grants_ui
                .entries
                .iter()
                .find(|e| e.uid == 10315)
                .unwrap();
            assert!(e.granted);
            assert_eq!(e.roles_mask, GRANT_ROLE_FULL_ROOT);
        });

        assert_eq!(aura_wasm_set_root_subtab(2), 2);
        with_state(|st| {
            assert_eq!(st.app.root_subtab, RootSubtab::Tune);
            assert_eq!(st.app.tune_ui.status.matched_nodes, 21);
            assert_eq!(st.app.tune_ui.status.total_nodes, 21);
        });

        let len = aura_wasm_run_vfs_stress_demo();
        assert!(len > 0);
        let rep: aura_su::StressTestReport =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert!(rep.passed);
        assert!(rep.conflict_blocked);
        assert!(rep.rollback_verified);
        assert!(rep.zero_touch_isolated);
        assert!(rep.cleanup_verified);
        let _ = aura_wasm_set_root_subtab(0);
    }

    #[test]
    fn wasm_avb_keygen_verify_chain_and_inspect_vbmeta_work() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let len = aura_wasm_avb_keygen_demo(42, 2048);
        assert!(len > 0);
        let kg: serde_json::Value = with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(kg["bits"], 2048);
        assert_eq!(kg["pkmd_len"], 8 + 2 * 256);

        let vlen = aura_wasm_avb_verify_chain_demo();
        assert!(vlen > 0);
        let vr: serde_json::Value = with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(vr["chain_passed"], true);
        assert_eq!(vr["flags_zero_verified"], true);
        assert_eq!(vr["vault_roundtrip_ok"], true);
        assert_eq!(vr["ota_zip_verified"], true);

        let kp = aura_avb::AvbKeyPair::generate_with_seed(2048, [0x12u8; 32]).unwrap();
        let vb = aura_avb::build_signed_vbmeta(
            &[],
            &kp,
            aura_avb::AvbAlgorithm::Sha256Rsa2048,
            &aura_avb::VbMetaBuildOptions::default(),
        )
        .unwrap();
        let ilen = unsafe { aura_wasm_avb_inspect_vbmeta(vb.as_ptr(), vb.len()) };
        assert!(ilen > 0);
        let ir: serde_json::Value = with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(ir["flags"], 0);
        assert_eq!(ir["dm_verity_enforced"], true);

        // Inspect generic AVB image + verify complete chain (valid & tampered)
        let pkmd = aura_avb::encode_pkmd(&kp.public_key()).unwrap();
        let payload = vec![0x42u8; 4096];
        let ib = aura_avb::sign_partition_hash(
            &payload,
            64 * 1024,
            "init_boot",
            &[],
            &kp,
            aura_avb::AvbAlgorithm::Sha256Rsa2048,
            0,
            None,
        )
        .unwrap();
        let vb_linked = aura_avb::resign_vbmeta_for_init_boot(
            &aura_avb::build_signed_vbmeta(
                &[aura_avb::AvbDescriptor::Hash(aura_avb::HashDescriptor {
                    image_size: 4096,
                    hash_algorithm: "sha256".into(),
                    flags: 0,
                    partition_name: "init_boot".into(),
                    salt: vec![1; 32],
                    digest: vec![2; 32],
                })],
                &kp,
                aura_avb::AvbAlgorithm::Sha256Rsa2048,
                &aura_avb::VbMetaBuildOptions::default(),
            )
            .unwrap(),
            &ib,
            &kp,
            aura_avb::AvbAlgorithm::Sha256Rsa2048,
        )
        .unwrap();

        let img_len = unsafe { aura_wasm_avb_inspect_image(ib.as_ptr(), ib.len()) };
        assert!(img_len > 0);
        let img_json: serde_json::Value =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(img_json["kind"], "partition_footer");
        assert_eq!(img_json["dm_verity_enforced"], true);

        let chain_len = unsafe {
            aura_wasm_avb_verify_chain(
                pkmd.as_ptr(),
                pkmd.len(),
                vb_linked.as_ptr(),
                vb_linked.len(),
                ib.as_ptr(),
                ib.len(),
            )
        };
        assert!(chain_len > 0);
        let ch_json: serde_json::Value =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(ch_json["passed"], true);
        assert_eq!(ch_json["init_boot_within_budget"], true);

        let mut bad_ib = ib;
        bad_ib[16] ^= 0x01;
        let bad_len = unsafe {
            aura_wasm_avb_verify_chain(
                pkmd.as_ptr(),
                pkmd.len(),
                vb_linked.as_ptr(),
                vb_linked.len(),
                bad_ib.as_ptr(),
                bad_ib.len(),
            )
        };
        assert!(bad_len > 0);
        let bad_json: serde_json::Value =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(bad_json["passed"], false);

        assert_eq!(aura_wasm_set_root_subtab(3), 3);
        with_state(|st| {
            assert_eq!(st.app.root_subtab, RootSubtab::Vault);
        });
        let _ = aura_wasm_set_root_subtab(0);
    }

    #[test]
    fn wasm_avb_verify_pkmd_and_handoff_enforce_gates() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let kp = aura_avb::AvbKeyPair::generate_with_seed(2048, [0x74u8; 32]).unwrap();
        let pkmd = aura_avb::encode_pkmd(&kp.public_key()).unwrap();

        let plen = unsafe { aura_wasm_avb_verify_pkmd(pkmd.as_ptr(), pkmd.len()) };
        assert!(plen > 0);
        let pj: serde_json::Value = with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(pj["valid"], true);
        assert_eq!(pj["key_num_bits"], 2048);

        let mut bad_pkmd = pkmd.clone();
        bad_pkmd[5] ^= 0x01;
        assert_eq!(
            unsafe { aura_wasm_avb_verify_pkmd(bad_pkmd.as_ptr(), bad_pkmd.len()) },
            0
        );

        let mut enc_vault = aura_avb::VAULT_MAGIC.to_vec();
        enc_vault.extend_from_slice(&[0x33u8; 64]);
        let manifest_ok = aura_avb::VaultHandoffManifest::build(
            "cheetah",
            "_b",
            "orange",
            true,
            true,
            Some("boot-99".into()),
            &pkmd,
            Some(&enc_vault),
            true,
        )
        .unwrap();
        let ok_bytes = serde_json::to_vec(&manifest_ok).unwrap();
        assert!(unsafe { aura_wasm_avb_verify_handoff(ok_bytes.as_ptr(), ok_bytes.len()) } > 0);
        let hj: serde_json::Value = with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(hj["valid"], true);
        assert_eq!(hj["ready_for_lock"], true);
        assert_eq!(hj["has_encrypted_vault"], true);

        let manifest_blocked = aura_avb::VaultHandoffManifest::build(
            "cheetah", "_b", "orange", true, false, None, &pkmd, None, false,
        )
        .unwrap();
        let blk_bytes = serde_json::to_vec(&manifest_blocked).unwrap();
        assert!(unsafe { aura_wasm_avb_verify_handoff(blk_bytes.as_ptr(), blk_bytes.len()) } > 0);
        let bj: serde_json::Value = with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(bj["valid"], true);
        assert_eq!(bj["ready_for_lock"], false);
    }

    #[test]
    fn wasm_inspect_and_hijack_vendor_boot_v4_roundtrip() {
        let plat = b"PLATFORM-IMMUTABLE".to_vec();
        let dlkm = b"DLKM-IMMUTABLE".to_vec();
        let rec_entries = vec![
            aura_su::CpioEntry::new("system/bin/recovery", 0o100_755, b"STOCK-REC".to_vec()),
            aura_su::CpioEntry::new(
                "system/etc/init/recovery.rc",
                0o100_644,
                b"service recovery /system/bin/recovery\n    disabled\n".to_vec(),
            ),
            aura_su::CpioEntry::new("res/images/error_text.png", 0o100_644, vec![0x99; 512]),
        ];
        let rec_raw = aura_su::build_newc_cpio(&rec_entries).unwrap();
        let rec_gz =
            aura_su::recompress_ramdisk(&rec_raw, aura_su::RamdiskCompression::Gzip).unwrap();

        let frags = [
            (1u32, "platform", &plat),
            (2u32, "recovery", &rec_gz),
            (3u32, "dlkm", &dlkm),
        ];
        let mut combined = Vec::new();
        let mut table = Vec::new();
        for (rtype, rname, data) in &frags {
            let off = combined.len() as u32;
            let sz = data.len() as u32;
            combined.extend_from_slice(data);
            let mut entry = [0u8; 108];
            entry[0..4].copy_from_slice(&sz.to_le_bytes());
            entry[4..8].copy_from_slice(&off.to_le_bytes());
            entry[8..12].copy_from_slice(&rtype.to_le_bytes());
            entry[12..12 + rname.len()].copy_from_slice(rname.as_bytes());
            table.extend_from_slice(&entry);
        }
        let mut hdr = vec![0u8; 4096];
        hdr[0..8].copy_from_slice(b"VNDRBOOT");
        hdr[8..12].copy_from_slice(&4u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&4096u32.to_le_bytes());
        hdr[24..28].copy_from_slice(&(combined.len() as u32).to_le_bytes());
        hdr[2096..2100].copy_from_slice(&2128u32.to_le_bytes());
        hdr[2112..2116].copy_from_slice(&(table.len() as u32).to_le_bytes());
        hdr[2116..2120].copy_from_slice(&3u32.to_le_bytes());
        hdr[2120..2124].copy_from_slice(&108u32.to_le_bytes());
        let mut img = hdr;
        img.extend_from_slice(&combined);
        img.resize(img.len().div_ceil(4096) * 4096, 0);
        img.extend_from_slice(&table);
        img.resize(img.len().div_ceil(4096) * 4096, 0);

        let rlen = unsafe { inspect_recovery_image(img.as_ptr(), img.len()) };
        assert!(rlen > 0);
        let insp: serde_json::Value =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(insp["container"]["kind"], "vendor_boot_v4_fragment");
        assert_eq!(insp["strippable_localization_count"], 1);

        let cfg = serde_json::json!({
            "mode": "stock",
            "seamless_pubkey_hex": "aa".repeat(32),
            "preserve_legacy_fallback": true,
            "force_split_stage": true,
            "unsigned_avb": false
        });
        let cfg_bytes = serde_json::to_vec(&cfg).unwrap();
        let rc = unsafe {
            hijack_recovery_image(img.as_ptr(), img.len(), cfg_bytes.as_ptr(), cfg_bytes.len())
        };
        assert_eq!(rc, 0);
        let rep: serde_json::Value =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(rep["used_split_staging"], true);
        assert_eq!(rep["stripped_localization_count"], 1);
    }
}
