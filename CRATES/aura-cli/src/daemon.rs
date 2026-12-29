//! `aurad` — Privileged (`uid=0`) AURA Unix-domain socket daemon with Zero-Trust
//! `SO_PEERCRED` + APK certificate SHA-256 pinning and debounced SurfaceControl launcher.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
#[cfg(feature = "full")]
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aura_core::ExecutionContext;
use aura_platform::telemetry::collect_telemetry;
#[cfg(feature = "full")]
use aura_su::RealSys;
use aura_su::{
    AUDIT_LOG_PATH, AURA_MODULE_DIR, AURAD_PID_PATH, AURAD_SOCKET_PATH, AURAD_STATE_PATH,
    AuditEntry, AuditEventKind, BootPatchArtifacts, BootPatchRequest, EPHEMERAL_SESSION_STATE_PATH,
    IpcRequest, IpcResponse, LockedBootloaderGuard, ModuleInstallOptions, PeerCredentials,
    PeerRole, SEAMLESS_HANDOFF_PATH, SEAMLESS_NONCE_PATH, SEAMLESS_PRIVATE_KEY_PATH,
    SEAMLESS_PUBLIC_KEY_PATH, SEAMLESS_QUEUE_PATH, SEAMLESS_STRICT_MODE_PATH, SessionProbeEnv,
    SessionStatusResponse, SoftRebootExecutor, SysEnv, SystemSoftRebootExecutor, TakeoverConfig,
    TakeoverDaemonControl, TakeoverState, TriggerAuthConfig, append_audit_entry, authorize_peer,
    authorize_request, boot_guard, create_signed_handoff, detect_legacy_managers,
    ensure_seamless_keypair, evaluate_runtime_status, inspect_boot_target,
    load_valid_ephemeral_state, modules, patch_boot_image, perform_soft_reboot, probe_backend,
    read_audit_summaries, read_nonce_counter, read_strict_mode, run_self_test, run_takeover,
    write_strict_mode,
};
#[cfg(feature = "full")]
use aura_webui::{
    DEFAULT_WEBUI_PORT, MAX_RPC_BODY_BYTES, RpcDispatcher, TokenStore, WEBUI_TOKEN_PATH,
    WebUiConfig, WebUiHandle, WebUiServer,
};

#[cfg(unix)]
use crate::ipc_client::IpcClient;

#[cfg(unix)]
pub trait GuiLauncher: Send + Sync {
    fn launch_surface_control_gui(&self) -> Result<(), String>;
    fn launch_prompt_modal(&self, _request_id: u64) -> Result<(), String> {
        Ok(())
    }
    fn stop_active_gui_except(&self, _except_pid: Option<u32>) {}
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub trait GuiLauncher: Send + Sync {
    fn launch_surface_control_gui(&self) -> Result<(), String>;
    fn launch_prompt_modal(&self, _request_id: u64) -> Result<(), String> {
        Ok(())
    }
    fn stop_active_gui_except(&self, _except_pid: Option<u32>) {}
}

#[allow(dead_code)]
#[derive(Debug, Default)]
pub struct DefaultGuiLauncher {
    #[cfg(target_os = "linux")]
    active_gui_pid: Arc<Mutex<Option<u32>>>,
}

#[cfg(target_os = "linux")]
fn wait_for_surfaceflinger_ready(max_wait_ms: u64) {
    use std::process::Command;
    let start = Instant::now();
    let deadline = Duration::from_millis(max_wait_ms);
    loop {
        let sf_pid = Command::new("pidof")
            .arg("surfaceflinger")
            .output()
            .ok()
            .is_some_and(|o| o.status.success() && !o.stdout.is_empty());
        if sf_pid {
            return;
        }
        let svc_ok = Command::new("/system/bin/service")
            .args(["check", "SurfaceFlinger"])
            .output()
            .ok()
            .is_some_and(|o| {
                o.status.success() && !String::from_utf8_lossy(&o.stdout).contains("not found")
            });
        if svc_ok {
            return;
        }
        if start.elapsed() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

#[cfg(target_os = "linux")]
impl DefaultGuiLauncher {
    fn spawn_android_gui(&self, args: &[&str]) -> Result<(), String> {
        use std::process::{Command, Stdio};

        // HyperOS 4 late-load safety: ensure SurfaceFlinger is alive before binding AuraBridge.dex.
        wait_for_surfaceflinger_ready(2500);

        let runtime_bin = PathBuf::from(aura_su::AURA_RUNTIME_BIN);
        let bin = if runtime_bin.is_file() {
            runtime_bin
        } else if let Ok(exe) = std::env::current_exe() {
            exe
        } else {
            PathBuf::from(format!("{AURA_MODULE_DIR}/system/bin/aura"))
        };

        let mut cmd = Command::new(&bin);
        cmd.args(args)
            .env_remove("LD_PRELOAD")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("CLASSPATH")
            .env_remove("ASH_STANDALONE")
            .env(
                "PATH",
                "/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin",
            )
            .env("ANDROID_ROOT", "/system")
            .env("ANDROID_DATA", "/data")
            .env("ANDROID_ART_ROOT", "/apex/com.android.art")
            .env("ANDROID_I18N_ROOT", "/apex/com.android.i18n")
            .env("ANDROID_TZDATA_ROOT", "/apex/com.android.tzdata")
            .env("ANDROID_STORAGE", "/storage")
            .env("EXTERNAL_STORAGE", "/sdcard")
            .stdin(Stdio::null());

        // When aurad is spawned early by kernel UMH, BOOTCLASSPATH / APEX env vars are absent.
        // Mirror them from zygote64 (or system_server) so app_process64 links libnativeloader.so cleanly.
        if std::env::var_os("BOOTCLASSPATH").is_none()
            && let Ok(entries) = std::fs::read_dir("/proc")
        {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let pid_str = name.to_string_lossy();
                if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
                    continue;
                };
                let c = comm.trim();
                if c != "main" && c != "system_server" {
                    continue;
                }
                let Ok(environ) = std::fs::read(entry.path().join("environ")) else {
                    continue;
                };
                let mut found_bcp = false;
                for kv in environ.split(|&b| b == 0) {
                    if let Some(pos) = kv.iter().position(|&b| b == b'=') {
                        let Ok(k) = std::str::from_utf8(&kv[..pos]) else {
                            continue;
                        };
                        let Ok(v) = std::str::from_utf8(&kv[pos + 1..]) else {
                            continue;
                        };
                        if matches!(
                            k,
                            "BOOTCLASSPATH"
                                | "DEX2OATBOOTCLASSPATH"
                                | "SYSTEMSERVERCLASSPATH"
                                | "STANDALONE_SYSTEMSERVER_JARS"
                                | "ANDROID_ART_ROOT"
                                | "ANDROID_I18N_ROOT"
                                | "ANDROID_TZDATA_ROOT"
                                | "ANDROID_ASSETS"
                                | "ANDROID_STORAGE"
                                | "EXTERNAL_STORAGE"
                        ) {
                            cmd.env(k, v);
                            if k == "BOOTCLASSPATH" && !v.is_empty() {
                                found_bcp = true;
                            }
                        }
                    }
                }
                if found_bcp {
                    break;
                }
            }
        }

        if let Ok(log) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/data/adb/aura/gui.log")
            && let Ok(log_err) = log.try_clone()
        {
            cmd.stdout(Stdio::from(log)).stderr(Stdio::from(log_err));
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }

        // Kernel UMH spawns aurad outside PID 1's mount namespace where /apex & /linkerconfig live.
        // Switch the spawned GUI child into PID 1's mount namespace so app_process64 links cleanly.
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: enter_pid1_mount_namespace uses only async-signal-safe raw syscalls.
            unsafe {
                cmd.pre_exec(|| {
                    unix_server::enter_pid1_mount_namespace();
                    Ok(())
                });
            }
        }

        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "failed to spawn SurfaceControl GUI `{}`: {e}",
                bin.display()
            )
        })?;
        let pid = child.id();
        *self.active_gui_pid.lock().expect("active_gui_pid lock") = Some(pid);
        let pid_slot = Arc::clone(&self.active_gui_pid);
        std::thread::spawn(move || {
            let _ = child.wait();
            let mut guard = pid_slot.lock().expect("active_gui_pid lock");
            if *guard == Some(pid) {
                *guard = None;
            }
        });
        Ok(())
    }
}

impl GuiLauncher for DefaultGuiLauncher {
    #[cfg(target_os = "linux")]
    fn launch_surface_control_gui(&self) -> Result<(), String> {
        self.spawn_android_gui(&["run", "--backend", "android"])
    }

    #[cfg(target_os = "linux")]
    fn launch_prompt_modal(&self, request_id: u64) -> Result<(), String> {
        if let Some(pid) = *self.active_gui_pid.lock().expect("active_gui_pid lock")
            && pid > 1
            && unsafe { libc::kill(pid as i32, 0) == 0 }
        {
            // Running UI polls GetPendingSuPrompt every 250ms.
            return Ok(());
        }
        let rid = request_id.to_string();
        self.spawn_android_gui(&[
            "run",
            "--backend",
            "android",
            "--prompt-only",
            "--request-id",
            &rid,
        ])
    }

    #[cfg(target_os = "linux")]
    fn stop_active_gui_except(&self, except_pid: Option<u32>) {
        let Some(pid) = *self.active_gui_pid.lock().expect("active_gui_pid lock") else {
            return;
        };
        if pid <= 1 || except_pid == Some(pid) {
            return;
        }
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_millis(600);
        while Instant::now() < deadline {
            if *self.active_gui_pid.lock().expect("active_gui_pid lock") != Some(pid) {
                return;
            }
            let alive = unsafe { libc::kill(pid as i32, 0) == 0 };
            if !alive {
                let mut guard = self.active_gui_pid.lock().expect("active_gui_pid lock");
                if *guard == Some(pid) {
                    *guard = None;
                }
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
        let kill_deadline = Instant::now() + Duration::from_millis(100);
        while Instant::now() < kill_deadline {
            if *self.active_gui_pid.lock().expect("active_gui_pid lock") != Some(pid) {
                return;
            }
            if unsafe { libc::kill(pid as i32, 0) != 0 } {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        let mut guard = self.active_gui_pid.lock().expect("active_gui_pid lock");
        if *guard == Some(pid) {
            *guard = None;
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn launch_surface_control_gui(&self) -> Result<(), String> {
        Err("SurfaceControl GUI requires Linux/Android hardware".into())
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct LiveDaemonControl {
    pub socket_path: PathBuf,
    pub pid_path: PathBuf,
    pub trigger_cert_pin: Option<String>,
}

impl Default for LiveDaemonControl {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(AURAD_SOCKET_PATH),
            pid_path: PathBuf::from(AURAD_PID_PATH),
            trigger_cert_pin: None,
        }
    }
}

impl LiveDaemonControl {
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            pid_path: PathBuf::from(AURAD_PID_PATH),
            trigger_cert_pin: None,
        }
    }
}

impl TakeoverDaemonControl for LiveDaemonControl {
    #[cfg(unix)]
    fn restart_and_wait_daemon(
        &self,
        sys: &dyn SysEnv,
        binary_path: &Path,
    ) -> aura_su::RootResult<()> {
        use std::process::{Command, Stdio};

        if let Ok(raw_pid) = sys.read_to_string(&self.pid_path)
            && let Ok(old_pid) = raw_pid.trim().parse::<i32>()
            && old_pid > 1
            && old_pid != std::process::id() as i32
        {
            unsafe {
                libc::kill(old_pid, libc::SIGTERM);
            }
            let term_deadline = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < term_deadline {
                if unsafe { libc::kill(old_pid, 0) != 0 } {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if unsafe { libc::kill(old_pid, 0) == 0 } {
                unsafe {
                    libc::kill(old_pid, libc::SIGKILL);
                }
                let kill_deadline = Instant::now() + Duration::from_millis(500);
                while Instant::now() < kill_deadline {
                    if unsafe { libc::kill(old_pid, 0) != 0 } {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }

        let _ = sys.remove_file(&self.socket_path);

        let mut cmd = Command::new(binary_path);
        let cur_path = std::env::var("PATH").unwrap_or_default();
        let merged_path = if cur_path.is_empty() {
            "/system/bin:/system/xbin:/vendor/bin".to_string()
        } else {
            format!("/system/bin:/system/xbin:/vendor/bin:{cur_path}")
        };
        cmd.arg("daemon")
            .arg("--socket")
            .arg(&self.socket_path)
            .env_remove("LD_PRELOAD")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("CLASSPATH")
            .env_remove("ASH_STANDALONE")
            .env("ANDROID_ROOT", "/system")
            .env("ANDROID_DATA", "/data")
            .env("PATH", merged_path)
            .stdin(Stdio::null());
        if let Ok(log) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/data/adb/aura/aurad.log")
            && let Ok(log_err) = log.try_clone()
        {
            cmd.stdout(Stdio::from(log)).stderr(Stdio::from(log_err));
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        if let Some(pin) = &self.trigger_cert_pin {
            cmd.arg("--trigger-cert-sha256").arg(pin);
        }
        cmd.spawn().map_err(|e| {
            aura_su::RootError::Takeover(format!(
                "failed to spawn `{}` daemon: {e}",
                binary_path.display()
            ))
        })?;

        let client = IpcClient::new(&self.socket_path).with_timeout(Duration::from_millis(500));
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(IpcResponse::Ok { .. }) = client.ping() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        Err(aura_su::RootError::Takeover(format!(
            "timed out waiting for aurad socket `{}`",
            self.socket_path.display()
        )))
    }

    #[cfg(not(unix))]
    fn restart_and_wait_daemon(
        &self,
        _sys: &dyn SysEnv,
        _binary_path: &Path,
    ) -> aura_su::RootResult<()> {
        Err(aura_su::RootError::Takeover(
            "aurad daemon lifecycle requires Linux/Android".into(),
        ))
    }

    #[cfg(unix)]
    fn ping_daemon_euid(&self, _sys: &dyn SysEnv) -> aura_su::RootResult<u32> {
        let client = IpcClient::new(&self.socket_path);
        match client.ping() {
            Ok(IpcResponse::Ok { data }) => data
                .get("euid")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| aura_su::RootError::Ipc("Ping response missing `euid`".into())),
            Ok(IpcResponse::Err { code, message, .. }) => {
                Err(aura_su::RootError::Ipc(format!("{code}: {message}")))
            }
            Err(err) => Err(aura_su::RootError::Ipc(err)),
        }
    }

    #[cfg(not(unix))]
    fn ping_daemon_euid(&self, _sys: &dyn SysEnv) -> aura_su::RootResult<u32> {
        Err(aura_su::RootError::Ipc(
            "aurad Ping requires Linux/Android".into(),
        ))
    }

    #[cfg(unix)]
    fn verify_socket_auth(
        &self,
        _sys: &dyn SysEnv,
        auth: &TriggerAuthConfig,
    ) -> aura_su::RootResult<()> {
        if auth.pinned_cert_sha256.is_none() {
            return Err(aura_su::RootError::PermissionDenied(
                "AuraTrigger certificate pin missing".into(),
            ));
        }
        let client = IpcClient::new(&self.socket_path);
        match client.ping() {
            Ok(IpcResponse::Ok { .. }) => Ok(()),
            Ok(IpcResponse::Err { code, message, .. }) => Err(
                aura_su::RootError::PermissionDenied(format!("{code}: {message}")),
            ),
            Err(err) => Err(aura_su::RootError::Ipc(err)),
        }
    }

    #[cfg(not(unix))]
    fn verify_socket_auth(
        &self,
        _sys: &dyn SysEnv,
        _auth: &TriggerAuthConfig,
    ) -> aura_su::RootResult<()> {
        Err(aura_su::RootError::Ipc(
            "aurad socket auth check requires Linux/Android".into(),
        ))
    }
}

#[cfg(feature = "full")]
#[cfg_attr(not(unix), allow(dead_code))]
struct WebUiController {
    handle: Option<WebUiHandle>,
    port: u16,
    token_path: PathBuf,
    token_store: Option<Arc<TokenStore>>,
    wasm_path: Option<PathBuf>,
}

#[cfg(feature = "full")]
impl Default for WebUiController {
    fn default() -> Self {
        Self {
            handle: None,
            port: DEFAULT_WEBUI_PORT,
            token_path: PathBuf::from(WEBUI_TOKEN_PATH),
            token_store: None,
            wasm_path: None,
        }
    }
}

#[cfg(feature = "full")]
#[cfg_attr(not(unix), allow(dead_code))]
struct DirectDaemonRpcDispatcher {
    daemon: Weak<DaemonState>,
}

#[cfg(feature = "full")]
impl RpcDispatcher for DirectDaemonRpcDispatcher {
    fn dispatch(&self, req: IpcRequest) -> IpcResponse {
        let Some(state) = self.daemon.upgrade() else {
            return IpcResponse::err("DAEMON_STOPPED", "aurad instance is shutting down", false);
        };
        state.handle_request(&RealSys, PeerRole::RootUid0, req)
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct BackupWorkerStatus {
    pub running: bool,
    pub backup_name: Option<String>,
    pub account: Option<String>,
    pub progress_pct: u8,
    pub uploaded_bytes: u64,
    pub total_bytes: u64,
    pub verified_safe_to_unlock: bool,
    pub message: String,
    pub error: Option<String>,
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct DaemonState {
    pub started_at: Instant,
    pub euid: u32,
    pub socket_path: PathBuf,
    pub context: ExecutionContext,
    pub auth_config: RwLock<TriggerAuthConfig>,
    pub gui_launcher: Box<dyn GuiLauncher>,
    last_gui_launch: Mutex<Option<Instant>>,
    pub gui_debounce: Duration,
    #[cfg(feature = "full")]
    webui: Mutex<WebUiController>,
    #[cfg(feature = "full")]
    webui_dispatcher: Mutex<Option<Arc<dyn RpcDispatcher>>>,
    session_env: Mutex<Box<dyn SessionProbeEnv>>,
    soft_reboot_executor: Mutex<Box<dyn SoftRebootExecutor>>,
    options_lock: Mutex<()>,
    backup_status: Arc<Mutex<BackupWorkerStatus>>,
    backup_cancel: Arc<AtomicBool>,
    uapi_transport: Mutex<Option<Box<dyn aura_su::KernelUapiTransport + Send>>>,
    uapi_grants_cache: Mutex<BTreeMap<u32, aura_su::GrantSpec>>,
    uapi_vfs_cache: Mutex<BTreeMap<u32, aura_su::VfsRuleSpec>>,
    uapi_stealth_cache: Mutex<aura_su::StealthConfig>,
    uapi_key_path: Mutex<PathBuf>,
    #[cfg(feature = "full")]
    tune_state: Mutex<crate::daemon_su_tune::TuneDaemonState>,
    #[cfg(feature = "recovery")]
    suite_state: crate::daemon_suite::SuiteDaemonState,
    #[cfg(feature = "recovery")]
    prompt_state: Arc<crate::daemon_su_prompt::SuPromptDaemonState>,
    #[cfg(test)]
    uapi_binary_sha_override: Mutex<Option<[u8; 32]>>,
}

fn default_session_probe_env() -> Box<dyn SessionProbeEnv> {
    #[cfg(target_os = "linux")]
    {
        Box::new(aura_su::LinuxSessionProbeEnv)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Box::new(aura_su::MockSessionEnv::default())
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
impl DaemonState {
    pub fn new(
        euid: u32,
        socket_path: PathBuf,
        context: ExecutionContext,
        auth_config: TriggerAuthConfig,
        gui_launcher: Box<dyn GuiLauncher>,
    ) -> Self {
        Self {
            started_at: Instant::now(),
            euid,
            socket_path,
            context,
            auth_config: RwLock::new(auth_config),
            gui_launcher,
            last_gui_launch: Mutex::new(None),
            gui_debounce: Duration::from_secs(2),
            #[cfg(feature = "full")]
            webui: Mutex::new(WebUiController::default()),
            #[cfg(feature = "full")]
            webui_dispatcher: Mutex::new(None),
            session_env: Mutex::new(default_session_probe_env()),
            soft_reboot_executor: Mutex::new(Box::new(SystemSoftRebootExecutor)),
            options_lock: Mutex::new(()),
            backup_status: Arc::new(Mutex::new(BackupWorkerStatus::default())),
            backup_cancel: Arc::new(AtomicBool::new(false)),
            uapi_transport: Mutex::new(None),
            uapi_grants_cache: Mutex::new(BTreeMap::new()),
            uapi_vfs_cache: Mutex::new(BTreeMap::new()),
            uapi_stealth_cache: Mutex::new(aura_su::StealthConfig::default()),
            uapi_key_path: Mutex::new(PathBuf::from(aura_su::AURA_SU_KEY_PATH)),
            #[cfg(feature = "full")]
            tune_state: Mutex::new(crate::daemon_su_tune::TuneDaemonState::default()),
            #[cfg(feature = "recovery")]
            suite_state: crate::daemon_suite::SuiteDaemonState::default(),
            #[cfg(feature = "recovery")]
            prompt_state: Arc::new(crate::daemon_su_prompt::SuPromptDaemonState::default()),
            #[cfg(test)]
            uapi_binary_sha_override: Mutex::new(None),
        }
    }

    pub fn current_auth_config(&self) -> TriggerAuthConfig {
        self.auth_config.read().expect("auth_config read").clone()
    }

    pub fn update_auth_config(&self, cfg: TriggerAuthConfig) {
        *self.auth_config.write().expect("auth_config write") = cfg;
    }

    #[cfg(test)]
    pub fn set_uapi_transport(
        &self,
        transport: Box<dyn aura_su::KernelUapiTransport + Send>,
        key_path: PathBuf,
        binary_sha: [u8; 32],
    ) {
        *self.uapi_transport.lock().expect("uapi_transport lock") = Some(transport);
        *self.uapi_key_path.lock().expect("uapi_key_path lock") = key_path;
        *self
            .uapi_binary_sha_override
            .lock()
            .expect("uapi_binary_sha lock") = Some(binary_sha);
    }

    #[cfg(all(test, feature = "full"))]
    pub fn set_tune_config_path(&self, path: PathBuf) {
        self.tune_state.lock().expect("tune_state lock").config_path = path;
    }

    #[cfg(test)]
    pub fn set_session_backends(
        &self,
        env: Box<dyn SessionProbeEnv>,
        executor: Box<dyn SoftRebootExecutor>,
    ) {
        *self.session_env.lock().expect("session_env lock") = env;
        *self
            .soft_reboot_executor
            .lock()
            .expect("soft_reboot_executor lock") = executor;
    }

    /// Creates a shared `Arc<DaemonState>` wired with a direct loopback RPC dispatcher for `aura-webui`.
    pub fn new_shared(
        euid: u32,
        socket_path: PathBuf,
        context: ExecutionContext,
        auth_config: TriggerAuthConfig,
        gui_launcher: Box<dyn GuiLauncher>,
    ) -> Arc<Self> {
        let state = Arc::new(Self::new(
            euid,
            socket_path,
            context,
            auth_config,
            gui_launcher,
        ));
        #[cfg(feature = "full")]
        {
            let dispatcher: Arc<dyn RpcDispatcher> = Arc::new(DirectDaemonRpcDispatcher {
                daemon: Arc::downgrade(&state),
            });
            *state
                .webui_dispatcher
                .lock()
                .expect("webui dispatcher lock") = Some(dispatcher);
        }
        state
    }

    #[cfg(all(test, feature = "full"))]
    pub fn set_webui_dispatcher(&self, dispatcher: Arc<dyn RpcDispatcher>) {
        *self.webui_dispatcher.lock().expect("webui dispatcher lock") = Some(dispatcher);
    }

    #[cfg(not(feature = "full"))]
    fn webui_status_json(&self, _sys: &dyn SysEnv) -> serde_json::Value {
        serde_json::json!({
            "enabled": false,
            "tier": "recovery",
            "message": "Localhost WebUI disabled in recovery build",
        })
    }

    #[cfg(feature = "full")]
    fn webui_status_json(&self, sys: &dyn SysEnv) -> serde_json::Value {
        let ctrl = self.webui.lock().expect("webui lock");
        let enabled = ctrl.handle.as_ref().is_some_and(WebUiHandle::is_running);
        let active_port = ctrl
            .handle
            .as_ref()
            .map(WebUiHandle::port)
            .unwrap_or(ctrl.port);
        let token_preview = if let Some(store) = &ctrl.token_store {
            store.masked_preview()
        } else if let Ok(raw) = sys.read_to_string(&ctrl.token_path)
            && !raw.trim().is_empty()
        {
            aura_webui::mask_webui_token(&raw)
        } else {
            "Not generated (0600 FBE)".to_string()
        };
        serde_json::json!({
            "enabled": enabled,
            "port": active_port,
            "bind": format!("127.0.0.1:{active_port}"),
            "token_preview": token_preview,
            "token_path": ctrl.token_path.display().to_string(),
        })
    }

    #[cfg(not(feature = "full"))]
    fn handle_webui_control(
        &self,
        sys: &dyn SysEnv,
        action: &str,
        _port: Option<u16>,
    ) -> IpcResponse {
        if action.trim().eq_ignore_ascii_case("status") {
            IpcResponse::ok(self.webui_status_json(sys))
        } else {
            IpcResponse::err(
                "FEATURE_DISABLED",
                "Localhost WebUI is disabled in recovery builds; use the full aura binary",
                false,
            )
        }
    }

    #[cfg(feature = "full")]
    fn handle_webui_control(
        &self,
        sys: &dyn SysEnv,
        action: &str,
        port: Option<u16>,
    ) -> IpcResponse {
        let normalized = action.trim().to_ascii_lowercase().replace('-', "_");
        if self.context == ExecutionContext::CustomRecovery && normalized != "status" {
            return IpcResponse::err(
                "BOOTMODE_ONLY",
                "Localhost WebUI is BOOTMODE ONLY and disabled in Custom Recovery",
                true,
            );
        }

        match normalized.as_str() {
            "status" => IpcResponse::ok(self.webui_status_json(sys)),
            "start" => {
                let dispatcher = self
                    .webui_dispatcher
                    .lock()
                    .expect("webui dispatcher lock")
                    .clone();
                let Some(dispatcher) = dispatcher else {
                    return IpcResponse::err(
                        "WEBUI_ERROR",
                        "WebUI RPC dispatcher is not initialized",
                        true,
                    );
                };

                let mut ctrl = self.webui.lock().expect("webui lock");
                if let Some(p) = port {
                    ctrl.port = p;
                }
                if let Some(existing) = &ctrl.handle
                    && existing.is_running()
                {
                    let active_port = existing.port();
                    let preview = existing.token_store().masked_preview();
                    return IpcResponse::ok(serde_json::json!({
                        "enabled": true,
                        "port": active_port,
                        "bind": format!("127.0.0.1:{active_port}"),
                        "token_preview": preview,
                        "token_path": ctrl.token_path.display().to_string(),
                        "message": format!("Localhost WebUI already active on 127.0.0.1:{active_port}"),
                    }));
                }

                let token_store = match &ctrl.token_store {
                    Some(existing) => Arc::clone(existing),
                    None => match TokenStore::load_or_create(sys, &ctrl.token_path) {
                        Ok(ts) => {
                            let arc = Arc::new(ts);
                            ctrl.token_store = Some(Arc::clone(&arc));
                            arc
                        }
                        Err(err) => {
                            return IpcResponse::err("WEBUI_AUTH_ERROR", err.to_string(), true);
                        }
                    },
                };

                let cfg = WebUiConfig {
                    port: ctrl.port,
                    wasm_path: ctrl.wasm_path.clone(),
                    max_body_bytes: MAX_RPC_BODY_BYTES,
                };
                match WebUiServer::start(cfg, Arc::clone(&token_store), dispatcher) {
                    Ok(handle) => {
                        let bound_port = handle.port();
                        let preview = token_store.masked_preview();
                        ctrl.port = bound_port;
                        ctrl.handle = Some(handle);
                        IpcResponse::ok(serde_json::json!({
                            "enabled": true,
                            "port": bound_port,
                            "bind": format!("127.0.0.1:{bound_port}"),
                            "token_preview": preview,
                            "token_path": ctrl.token_path.display().to_string(),
                            "message": format!("Localhost WebUI listening on 127.0.0.1:{bound_port}"),
                        }))
                    }
                    Err(err) => IpcResponse::err("WEBUI_BIND_ERROR", err.to_string(), true),
                }
            }
            "stop" => {
                let mut ctrl = self.webui.lock().expect("webui lock");
                if let Some(mut handle) = ctrl.handle.take() {
                    handle.stop();
                }
                let preview = ctrl
                    .token_store
                    .as_ref()
                    .map(|t| t.masked_preview())
                    .unwrap_or_else(|| "Not generated (0600 FBE)".into());
                IpcResponse::ok(serde_json::json!({
                    "enabled": false,
                    "port": ctrl.port,
                    "bind": format!("127.0.0.1:{}", ctrl.port),
                    "token_preview": preview,
                    "token_path": ctrl.token_path.display().to_string(),
                    "message": "Localhost WebUI stopped",
                }))
            }
            "rotate_token" => {
                let mut ctrl = self.webui.lock().expect("webui lock");
                let token_store = match &ctrl.token_store {
                    Some(existing) => Arc::clone(existing),
                    None => match TokenStore::load_or_create(sys, &ctrl.token_path) {
                        Ok(ts) => {
                            let arc = Arc::new(ts);
                            ctrl.token_store = Some(Arc::clone(&arc));
                            arc
                        }
                        Err(err) => {
                            return IpcResponse::err("WEBUI_AUTH_ERROR", err.to_string(), true);
                        }
                    },
                };
                match token_store.rotate(sys, &ctrl.token_path) {
                    Ok(preview) => {
                        let enabled = ctrl.handle.as_ref().is_some_and(WebUiHandle::is_running);
                        let active_port = ctrl
                            .handle
                            .as_ref()
                            .map(WebUiHandle::port)
                            .unwrap_or(ctrl.port);
                        IpcResponse::ok(serde_json::json!({
                            "enabled": enabled,
                            "port": active_port,
                            "bind": format!("127.0.0.1:{active_port}"),
                            "token_preview": preview,
                            "token_path": ctrl.token_path.display().to_string(),
                            "message": format!("Rotated 256-bit WebUI token ({preview})"),
                        }))
                    }
                    Err(err) => IpcResponse::err("WEBUI_AUTH_ERROR", err.to_string(), true),
                }
            }
            other => IpcResponse::err(
                "BAD_WEBUI_ACTION",
                format!("unknown WebUI action '{other}' (expected start|stop|status|rotate_token)"),
                true,
            ),
        }
    }

    pub fn authenticate(
        &self,
        sys: &dyn SysEnv,
        creds: PeerCredentials,
    ) -> Result<PeerRole, String> {
        let auth_cfg = self.current_auth_config();
        match authorize_peer(sys, creds.clone(), &auth_cfg) {
            Ok(role) => Ok(role),
            Err(err) => {
                eprintln!(
                    "[aurad][audit] rejected connection pid={} uid={} gid={}: {err}",
                    creds.pid, creds.uid, creds.gid
                );
                Err(err.to_string())
            }
        }
    }

    #[cfg(any(feature = "full", test))]
    pub fn handle_request(&self, sys: &dyn SysEnv, role: PeerRole, req: IpcRequest) -> IpcResponse {
        self.handle_request_with_peer(sys, role, None, req)
    }

    pub fn handle_request_with_peer(
        &self,
        sys: &dyn SysEnv,
        role: PeerRole,
        peer_pid: Option<u32>,
        req: IpcRequest,
    ) -> IpcResponse {
        if let Err(err) = authorize_request(role, &req) {
            eprintln!("[aurad][audit] denied opcode for {:?}: {err}", role);
            return IpcResponse::err("EACCES", err.to_string(), false);
        }

        match req {
            IpcRequest::OpenGui => self.handle_open_gui(),
            IpcRequest::Ping => IpcResponse::ok(serde_json::json!({
                "pong": true,
                "euid": self.euid,
                "uptime_s": self.started_at.elapsed().as_secs(),
                "protocol_version": aura_su::IPC_PROTOCOL_VERSION,
            })),
            IpcRequest::GetStatus => {
                let backend = probe_backend(sys, self.context);
                let boot_guard = boot_guard::read_boot_guard_status(sys).ok();
                let takeover_state = sys
                    .read_to_string(Path::new(AURAD_STATE_PATH))
                    .ok()
                    .and_then(|s| serde_json::from_str::<TakeoverState>(&s).ok());
                let webui = self.webui_status_json(sys);
                let seamless = self.seamless_status_json(sys);
                let trigger_config = aura_su::load_trigger_config(sys);
                IpcResponse::ok(serde_json::json!({
                    "euid": self.euid,
                    "uptime_s": self.started_at.elapsed().as_secs(),
                    "socket": self.socket_path.display().to_string(),
                    "capabilities": backend.capabilities(),
                    "boot_guard": boot_guard,
                    "takeover_state": takeover_state,
                    "trigger_config": trigger_config,
                    "webui": webui,
                    "seamless": seamless,
                }))
            }
            IpcRequest::GetTelemetry => match serde_json::to_value(collect_telemetry(120)) {
                Ok(mut val) => {
                    if let Some(obj) = val.as_object_mut() {
                        #[cfg(target_os = "linux")]
                        {
                            let sample = aura_platform::desk_daemon::sample_live_desk_telemetry();
                            obj.insert("cpu_percent".into(), serde_json::json!(sample.cpu_pct));
                            let zram_enabled = std::fs::read_to_string("/proc/swaps")
                                .map(|s| s.contains("zram"))
                                .unwrap_or(false);
                            obj.insert("zram_enabled".into(), serde_json::json!(zram_enabled));
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            obj.insert("cpu_percent".into(), serde_json::json!(0.0));
                            obj.insert("zram_enabled".into(), serde_json::json!(false));
                        }
                    }
                    IpcResponse::ok(val)
                }
                Err(err) => IpcResponse::err("SERIALIZE", err.to_string(), true),
            },
            IpcRequest::GetSettingsSchema { context } => {
                let backend = probe_backend(sys, context);
                match backend.settings_schema(sys, context) {
                    Ok(schema) => match IpcResponse::ok_serialize(&schema) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("SCHEMA_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::ApplySetting { key, value } => {
                let backend = probe_backend(sys, self.context);
                match backend.apply_setting(sys, self.context, &key, value) {
                    Ok(res) => match IpcResponse::ok_serialize(&res) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("APPLY_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::ListModules => match modules::list_modules(sys) {
                Ok(list) => match IpcResponse::ok_serialize(&list) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                },
                Err(err) => IpcResponse::err("MODULES_ERROR", err.to_string(), true),
            },
            IpcRequest::SetModuleEnabled { id, enabled } => {
                match modules::set_module_enabled(sys, &id, enabled) {
                    Ok(()) => IpcResponse::ok(serde_json::json!({ "id": id, "enabled": enabled })),
                    Err(err) => IpcResponse::err("MODULES_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::SetModuleRemove { id, pending_remove } => {
                match modules::set_module_remove(sys, &id, pending_remove) {
                    Ok(()) => IpcResponse::ok(
                        serde_json::json!({ "id": id, "pending_remove": pending_remove }),
                    ),
                    Err(err) => IpcResponse::err("MODULES_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::InstallModuleZip {
                zip_path,
                expected_sha256,
                ed25519_pubkey,
                ed25519_sig,
                selected_props,
                selected_dirs,
            } => {
                let opts = ModuleInstallOptions {
                    expected_sha256,
                    ed25519_pubkey,
                    ed25519_sig,
                    selected_props,
                    selected_dirs,
                };
                match modules::install_module_zip(sys, Path::new(&zip_path), &opts) {
                    Ok((id, sha256)) => {
                        IpcResponse::ok(serde_json::json!({ "id": id, "sha256": sha256 }))
                    }
                    Err(err) => IpcResponse::err("INSTALL_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::RunTakeover {
                dry_run,
                replace_legacy_managers,
            } => {
                let source_dir = resolve_takeover_source_dir();
                let write_guard_active = {
                    let env = self.session_env.lock().expect("session_env lock");
                    LockedBootloaderGuard::probe(env.as_ref()).write_guard_active()
                };
                let cfg = TakeoverConfig {
                    dry_run,
                    source_dir,
                    current_euid: self.euid,
                    pid: std::process::id(),
                    now_epoch_s: now_epoch_s(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    pinned_trigger_cert_sha256: self.current_auth_config().pinned_cert_sha256,
                    context: self.context,
                    remove_legacy_managers: replace_legacy_managers,
                    write_guard_active,
                };
                let mut ctrl = LiveDaemonControl::new(&self.socket_path);
                ctrl.trigger_cert_pin = self.current_auth_config().pinned_cert_sha256;
                match run_takeover(sys, &cfg, &ctrl) {
                    Ok(report) => {
                        let _ = append_audit_entry(
                            sys,
                            Path::new(AUDIT_LOG_PATH),
                            &AuditEntry {
                                timestamp_s: now_epoch_s(),
                                event: AuditEventKind::TakeoverExecuted,
                                tier: "live_ab".into(),
                                outcome: "ok".into(),
                                detail: format!("dry_run={dry_run}"),
                            },
                        );
                        match IpcResponse::ok_serialize(&report) {
                            Ok(r) => r,
                            Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                        }
                    }
                    Err(err) => IpcResponse::err("TAKEOVER_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::RunSelfTest => {
                let auth_cfg = self.current_auth_config();
                let mut ctrl = LiveDaemonControl::new(&self.socket_path);
                ctrl.trigger_cert_pin = auth_cfg.pinned_cert_sha256.clone();
                let report = run_self_test(sys, self.context, &ctrl, &auth_cfg);
                match IpcResponse::ok_serialize(&report) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                }
            }
            IpcRequest::ListLegacyManagers => {
                let found = detect_legacy_managers(sys);
                match IpcResponse::ok_serialize(&found) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                }
            }
            IpcRequest::ListSnapshots => match boot_guard::list_snapshots(sys) {
                Ok(snaps) => match IpcResponse::ok_serialize(&snaps) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                },
                Err(err) => IpcResponse::err("SNAPSHOT_ERROR", err.to_string(), true),
            },
            IpcRequest::RestoreSnapshot { snapshot_id } => {
                match boot_guard::restore_snapshot(sys, &snapshot_id) {
                    Ok(meta) => {
                        let _ = append_audit_entry(
                            sys,
                            Path::new(AUDIT_LOG_PATH),
                            &AuditEntry {
                                timestamp_s: now_epoch_s(),
                                event: AuditEventKind::SnapshotRestored,
                                tier: "live_ab".into(),
                                outcome: "ok".into(),
                                detail: format!("snapshot={snapshot_id}"),
                            },
                        );
                        match IpcResponse::ok_serialize(&meta) {
                            Ok(r) => r,
                            Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                        }
                    }
                    Err(err) => IpcResponse::err("SNAPSHOT_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::InspectBootTarget { method, slot } => {
                match inspect_boot_target(sys, method, slot.as_deref()) {
                    Ok(info) => match IpcResponse::ok_serialize(&info) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("BOOT_INSPECT_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::PatchBootImage {
                method,
                variant,
                input_image,
                target_slot,
                superkey,
                kpm_paths,
                allow_ors_handover,
            } => {
                let mut req = BootPatchRequest::new(method, variant, self.context);
                req.flash_to_block = input_image.is_none();
                req.input_image = input_image.map(PathBuf::from);
                req.target_slot = target_slot;
                req.superkey = superkey;
                req.kpm_paths = kpm_paths.into_iter().map(PathBuf::from).collect();
                req.allow_ors_handover = allow_ors_handover;
                req.artifacts = BootPatchArtifacts::default();
                req.pid = std::process::id();

                let write_permit = if req.flash_to_block {
                    let target =
                        match inspect_boot_target(sys, req.method, req.target_slot.as_deref()) {
                            Ok(t) => t,
                            Err(err) => {
                                return IpcResponse::err("BOOT_PATCH_ERROR", err.to_string(), true);
                            }
                        };
                    let op = match target.partition_kind {
                        aura_su::PartitionKind::InitBoot => {
                            aura_su::ProtectedOperation::InitBootPartitionWrite
                        }
                        aura_su::PartitionKind::Boot => {
                            aura_su::ProtectedOperation::BootPartitionWrite
                        }
                    };
                    let env = self.session_env.lock().expect("session_env lock");
                    let guard = LockedBootloaderGuard::probe(env.as_ref());
                    match guard.issue_write_permit(op) {
                        Ok(p) => Some(p),
                        Err(err) => {
                            return IpcResponse::err(
                                "LOCKED_BOOTLOADER_WRITE_FORBIDDEN",
                                err.to_string(),
                                false,
                            );
                        }
                    }
                } else {
                    None
                };

                match patch_boot_image(sys, &req, write_permit.as_ref()) {
                    Ok(report) => match IpcResponse::ok_serialize(&report) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => IpcResponse::err("BOOT_PATCH_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::WebUiControl { action, port } => {
                let resp = self.handle_webui_control(sys, &action, port);
                let outcome = if matches!(resp, IpcResponse::Ok { .. }) {
                    "ok"
                } else {
                    "error"
                };
                let _ = append_audit_entry(
                    sys,
                    Path::new(AUDIT_LOG_PATH),
                    &AuditEntry {
                        timestamp_s: now_epoch_s(),
                        event: AuditEventKind::WebUiChanged,
                        tier: "live_ab".into(),
                        outcome: outcome.into(),
                        detail: format!("action={action}"),
                    },
                );
                resp
            }
            IpcRequest::GetSeamlessStatus => IpcResponse::ok(self.seamless_status_json(sys)),
            IpcRequest::SetStrictMode { enabled } => {
                if let Err(err) =
                    write_strict_mode(sys, Path::new(SEAMLESS_STRICT_MODE_PATH), enabled)
                {
                    return IpcResponse::err("SEAMLESS_ERROR", err.to_string(), true);
                }
                let _ = append_audit_entry(
                    sys,
                    Path::new(AUDIT_LOG_PATH),
                    &AuditEntry {
                        timestamp_s: now_epoch_s(),
                        event: AuditEventKind::StrictModeChanged,
                        tier: if enabled {
                            "native_recovery"
                        } else {
                            "live_ab"
                        }
                        .into(),
                        outcome: "ok".into(),
                        detail: format!("strict_mode={enabled}"),
                    },
                );
                IpcResponse::ok(self.seamless_status_json(sys))
            }
            IpcRequest::PrepareSeamlessHandoff {
                target_tier,
                checkpoint,
                queue,
                confirm_token_digest,
            } => {
                let priv_p = Path::new(SEAMLESS_PRIVATE_KEY_PATH);
                let pub_p = Path::new(SEAMLESS_PUBLIC_KEY_PATH);
                if let Err(err) = ensure_seamless_keypair(sys, priv_p, pub_p) {
                    return IpcResponse::err("SEAMLESS_KEY_ERROR", err.to_string(), true);
                }
                let strict_mode = read_strict_mode(sys, Path::new(SEAMLESS_STRICT_MODE_PATH));
                match create_signed_handoff(
                    sys,
                    priv_p,
                    Path::new(SEAMLESS_NONCE_PATH),
                    Path::new(SEAMLESS_HANDOFF_PATH),
                    Path::new(SEAMLESS_QUEUE_PATH),
                    target_tier,
                    strict_mode,
                    now_epoch_s(),
                    checkpoint,
                    &queue,
                    confirm_token_digest,
                ) {
                    Ok(signed) => {
                        let _ = append_audit_entry(
                            sys,
                            Path::new(AUDIT_LOG_PATH),
                            &AuditEntry {
                                timestamp_s: now_epoch_s(),
                                event: AuditEventKind::HandoffCreated,
                                tier: signed.payload.target_tier.slug().into(),
                                outcome: "ok".into(),
                                detail: format!("nonce={}", signed.payload.nonce),
                            },
                        );
                        match IpcResponse::ok_serialize(&signed) {
                            Ok(r) => r,
                            Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                        }
                    }
                    Err(err) => {
                        let _ = append_audit_entry(
                            sys,
                            Path::new(AUDIT_LOG_PATH),
                            &AuditEntry {
                                timestamp_s: now_epoch_s(),
                                event: AuditEventKind::HandoffRejected,
                                tier: target_tier.slug().into(),
                                outcome: "error".into(),
                                detail: err.to_string(),
                            },
                        );
                        IpcResponse::err("HANDOFF_ERROR", err.to_string(), true)
                    }
                }
            }
            IpcRequest::ReadAuditLog { limit } => {
                let entries =
                    read_audit_summaries(sys, Path::new(AUDIT_LOG_PATH), limit.clamp(1, 200));
                match IpcResponse::ok_serialize(&entries) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                }
            }
            IpcRequest::GetSessionStatus => {
                let env = self.session_env.lock().expect("session_env lock");
                let guard = LockedBootloaderGuard::probe(env.as_ref());
                let boot_id = env.read_boot_id();
                let ephem = load_valid_ephemeral_state(
                    sys,
                    Path::new(EPHEMERAL_SESSION_STATE_PATH),
                    boot_id.as_deref(),
                );
                let runtime = evaluate_runtime_status(&guard, ephem.as_ref(), env.as_ref());
                let has_ksud = aura_su::has_ksud_binary(sys);
                let ksu_throne_external = aura_su::detect_ksu_throne_external(
                    sys,
                    runtime.is_temp_root,
                    runtime.write_guard_active,
                );
                let resp = SessionStatusResponse {
                    probe: guard.report().clone(),
                    runtime,
                    ksu_throne_external,
                    has_ksud,
                };
                match IpcResponse::ok_serialize(&resp) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                }
            }
            IpcRequest::TriggerSoftReboot {
                reason,
                require_preserve_root,
            } => {
                let will_exec = {
                    let exec = self
                        .soft_reboot_executor
                        .lock()
                        .expect("soft_reboot_executor lock");
                    exec.find_ksud(sys).is_some() || !require_preserve_root
                };
                if will_exec {
                    self.gui_launcher.stop_active_gui_except(peer_pid);
                }
                let env = self.session_env.lock().expect("session_env lock");
                let exec = self
                    .soft_reboot_executor
                    .lock()
                    .expect("soft_reboot_executor lock");
                match perform_soft_reboot(
                    sys,
                    env.as_ref(),
                    exec.as_ref(),
                    Path::new(EPHEMERAL_SESSION_STATE_PATH),
                    Path::new(AUDIT_LOG_PATH),
                    &reason,
                    require_preserve_root,
                    now_epoch_s(),
                ) {
                    Ok(outcome) => match IpcResponse::ok_serialize(&outcome) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(aura_su::RootError::SoftRebootUnavailable(msg)) => {
                        IpcResponse::err("SOFT_REBOOT_UNAVAILABLE", msg, true)
                    }
                    Err(err) => IpcResponse::err("SOFT_REBOOT_ERROR", err.to_string(), true),
                }
            }
            IpcRequest::GetOptions => {
                let _guard = self.options_lock.lock().expect("options_lock");
                let path = aura_su::resolve_options_path(sys);
                let opts = aura_su::load_options(sys, &path);
                match opts.to_toml_pretty() {
                    Ok(toml) => IpcResponse::ok(serde_json::json!({
                        "path": path.display().to_string(),
                        "options_toml": toml,
                    })),
                    Err(e) => IpcResponse::err("OPTIONS_ERROR", e, true),
                }
            }
            IpcRequest::SaveOptions { options_toml } => {
                let _guard = self.options_lock.lock().expect("options_lock");
                let path = aura_su::resolve_options_path(sys);
                let opts = match aura_core::AuraOptions::from_toml_lenient(&options_toml) {
                    Ok(o) => o,
                    Err(e) => return IpcResponse::err("OPTIONS_INVALID", e, true),
                };
                match aura_su::save_options_atomic(sys, &path, &opts) {
                    Ok(()) => IpcResponse::ok(serde_json::json!({
                        "saved": true,
                        "path": path.display().to_string(),
                    })),
                    Err(e) => IpcResponse::err("OPTIONS_ERROR", e.to_string(), true),
                }
            }
            IpcRequest::CheckSelfUpdate { channel } => {
                let ch = channel
                    .as_deref()
                    .map(aura_su::UpdateChannel::from_slug)
                    .unwrap_or_default();
                let source = aura_su::GithubReleaseSource::for_channel(ch);
                let current =
                    aura_su::detect_installed_aura_version(sys, aura_core::aura_build_version());
                match aura_su::check_for_update(&current, &source) {
                    Ok(res) => match IpcResponse::ok_serialize(&res) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(e) => IpcResponse::err("UPDATE_CHECK_ERROR", e, true),
                }
            }
            IpcRequest::ApplySelfUpdate {
                dry_run,
                expected_pubkey_hex,
                channel,
            } => {
                let ch = channel
                    .as_deref()
                    .map(aura_su::UpdateChannel::from_slug)
                    .unwrap_or_default();
                let source = aura_su::GithubReleaseSource::for_channel(ch);
                let current =
                    aura_su::detect_installed_aura_version(sys, aura_core::aura_build_version());
                let write_guard_active = {
                    let env = self.session_env.lock().expect("session_env lock");
                    LockedBootloaderGuard::probe(env.as_ref()).write_guard_active()
                };
                let daemon = LiveDaemonControl::new(&self.socket_path);
                let req = aura_su::UpdateApplyRequest {
                    current_version: current.clone(),
                    expected_pubkey_hex,
                    staging_dir: PathBuf::from("/data/adb/modules_update/aura"),
                    takeover_config: TakeoverConfig {
                        dry_run,
                        current_euid: self.euid,
                        pid: std::process::id(),
                        now_epoch_s: now_epoch_s(),
                        version: current,
                        context: self.context,
                        write_guard_active,
                        ..TakeoverConfig::default()
                    },
                };
                match aura_su::apply_self_update(sys, &daemon, &source, &req) {
                    Ok(report) => match IpcResponse::ok_serialize(&report) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(e) => IpcResponse::err("UPDATE_APPLY_ERROR", e, true),
                }
            }
            IpcRequest::BackupStatus => {
                let st = self
                    .backup_status
                    .lock()
                    .expect("backup_status lock")
                    .clone();
                match IpcResponse::ok_serialize(&st) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                }
            }
            IpcRequest::BackupCancel => {
                self.backup_cancel.store(true, Ordering::SeqCst);
                let mut st = self.backup_status.lock().expect("backup_status lock");
                st.message = "Cancellation requested".into();
                IpcResponse::ok(serde_json::json!({ "cancelled": true }))
            }
            IpcRequest::BackupStart {
                account,
                preset,
                mode,
                hybrid_threshold_mib,
                encrypt,
                bypass_charging,
                resume,
                source_dir,
                device_codename,
            } => {
                // Explicitly permitted under LockedBootloaderGuard (read-only backup).
                let allowed = {
                    let env = self.session_env.lock().expect("session_env lock");
                    LockedBootloaderGuard::probe(env.as_ref()).allows_readonly_cloud_backup()
                };
                if !allowed {
                    return IpcResponse::err("GUARD_DENIED", "backup disallowed", false);
                }
                let mut st = self.backup_status.lock().expect("backup_status lock");
                if st.running {
                    return IpcResponse::err(
                        "BACKUP_BUSY",
                        "A Cloud Backup job is already running",
                        true,
                    );
                }
                self.backup_cancel.store(false, Ordering::SeqCst);
                let codename = aura_files::sanitize_device_codename(
                    device_codename.as_deref().unwrap_or("ANDROID"),
                );
                let bname = format!("{codename}-BACKUP-{}", (now_epoch_s() / 86_400) % 100_0000);
                st.running = true;
                st.backup_name = Some(bname.clone());
                st.account = Some(account.clone());
                st.progress_pct = 0;
                st.error = None;
                st.message = format!(
                    "Queued {} ({preset}/{mode}, encrypt={encrypt}, bypass={bypass_charging}, resume={resume}, src={})",
                    bname,
                    source_dir.as_deref().unwrap_or("/data/media/0")
                );
                let status_arc = Arc::clone(&self.backup_status);
                let cancel_arc = Arc::clone(&self.backup_cancel);
                let threshold = hybrid_threshold_mib.unwrap_or(10) * 1024 * 1024;
                let _ = std::thread::Builder::new()
                    .name("aura-cloud-backup".into())
                    .spawn(move || {
                        #[cfg(target_os = "linux")]
                        let _oom = std::fs::write("/proc/self/oom_score_adj", "-900");
                        #[cfg(target_os = "linux")]
                        let _wl = aura_platform::sentinel_hw::AuraWakeLock::acquire(
                            &aura_platform::sentinel_hw::LinuxSysfsProbe,
                            aura_platform::sentinel_hw::WAKELOCK_NAME_BACKUP,
                        );
                        #[cfg(target_os = "linux")]
                        let _bp = aura_platform::sentinel_hw::BackupBypassGuard::acquire(
                            &aura_platform::sentinel_hw::LinuxSysfsProbe,
                            bypass_charging,
                        );
                        let _ = (threshold, cancel_arc.load(Ordering::SeqCst));
                        let cp = aura_files::BackupCheckpoint {
                            backup_name: bname.clone(),
                            account: account.clone(),
                            root_folder_id: "pending".into(),
                            ..aura_files::BackupCheckpoint::default()
                        };
                        let _ = aura_files::save_checkpoint_atomic(
                            &aura_su::RealSys,
                            Path::new(aura_files::BACKUP_STATE_PATH),
                            &cp,
                        );
                        let mut s = status_arc.lock().expect("backup_status lock");
                        s.running = false;
                        s.message = format!("Backup worker initialized for {bname} (use `aura backup create --account {account}` for interactive auth/streaming)");
                    });
                IpcResponse::ok_serialize(&*st)
                    .unwrap_or_else(|e| IpcResponse::err("SERIALIZE", e.to_string(), true))
            }
            IpcRequest::BackupVerify {
                account,
                backup_name,
            } => {
                // Explicitly permitted under LockedBootloaderGuard (read-only verify).
                IpcResponse::ok(serde_json::json!({
                    "account": account,
                    "backup_name": backup_name,
                    "readonly_allowed": true,
                    "hint": "Run `aura backup verify --account <label> --name <backup>` with configured OAuth2 vault"
                }))
            }
            IpcRequest::BackupList { account } => IpcResponse::ok(serde_json::json!({
                "account": account,
                "backups": []
            })),
            IpcRequest::BackupRestore {
                account,
                backup_name,
                target_dir,
                restore_dna,
                restore_appdata,
            } => IpcResponse::ok(serde_json::json!({
                "account": account,
                "backup_name": backup_name,
                "target_dir": target_dir,
                "restore_dna": restore_dna,
                "restore_appdata": restore_appdata
            })),
            IpcRequest::ReRandomizeTrigger { label } => {
                let mut ctrl = LiveDaemonControl::new(&self.socket_path);
                ctrl.trigger_cert_pin = None;
                match aura_su::re_randomize_trigger(sys, label.as_deref(), &ctrl) {
                    Ok(cfg) => match IpcResponse::ok_serialize(&cfg) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    },
                    Err(err) => {
                        IpcResponse::err("TRIGGER_RERANDOMIZE_ERROR", err.to_string(), true)
                    }
                }
            }
            IpcRequest::UninstallAura => match aura_su::uninstall_aura_completely(sys) {
                Ok(report) => match IpcResponse::ok_serialize(&report) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                },
                Err(err) => IpcResponse::err("UNINSTALL_ERROR", err.to_string(), true),
            },
            IpcRequest::UapiStatus => match self.with_uapi(sys, |t| t.get_info()) {
                Ok(info) => IpcResponse::ok(serde_json::json!({
                    "connected": true,
                    "family": aura_su::AURA_SU_GENL_FAMILY,
                    "info": info,
                })),
                Err(err) => IpcResponse::ok(serde_json::json!({
                    "connected": false,
                    "family": aura_su::AURA_SU_GENL_FAMILY,
                    "reason": err.to_string(),
                })),
            },
            IpcRequest::UapiGrantUid { spec } => {
                match self.with_uapi(sys, |t| t.grant_uid(&spec)) {
                    Ok(()) => {
                        self.uapi_grants_cache
                            .lock()
                            .expect("uapi_grants_cache lock")
                            .insert(spec.uid, spec.clone());
                        IpcResponse::ok(serde_json::json!({
                            "granted": true,
                            "uid": spec.uid,
                            "roles": spec.roles,
                            "flags": spec.flags,
                        }))
                    }
                    Err(err) => map_uapi_ipc_err(err),
                }
            }
            IpcRequest::UapiRevokeUid { uid } => match self.with_uapi(sys, |t| t.revoke_uid(uid)) {
                Ok(()) => {
                    self.uapi_grants_cache
                        .lock()
                        .expect("uapi_grants_cache lock")
                        .remove(&uid);
                    IpcResponse::ok(serde_json::json!({
                        "revoked": true,
                        "uid": uid,
                    }))
                }
                Err(err) => map_uapi_ipc_err(err),
            },
            IpcRequest::UapiVfsRuleAdd { rule } => {
                match self.with_uapi(sys, |t| t.vfs_rule_add(&rule)) {
                    Ok(()) => {
                        self.uapi_vfs_cache
                            .lock()
                            .expect("uapi_vfs_cache lock")
                            .insert(rule.rule_id, rule.clone());
                        IpcResponse::ok(serde_json::json!({
                            "staged": true,
                            "rule_id": rule.rule_id,
                        }))
                    }
                    Err(err) => map_uapi_ipc_err(err),
                }
            }
            IpcRequest::UapiVfsRuleDel { rule_id } => {
                match self.with_uapi(sys, |t| t.vfs_rule_del(rule_id)) {
                    Ok(()) => {
                        self.uapi_vfs_cache
                            .lock()
                            .expect("uapi_vfs_cache lock")
                            .remove(&rule_id);
                        IpcResponse::ok(serde_json::json!({
                            "deleted": true,
                            "rule_id": rule_id,
                        }))
                    }
                    Err(err) => map_uapi_ipc_err(err),
                }
            }
            IpcRequest::UapiVfsCommit => match self.with_uapi(sys, |t| t.vfs_commit()) {
                Ok(active_count) => IpcResponse::ok(serde_json::json!({
                    "committed": true,
                    "active_vfs_rules": active_count,
                })),
                Err(err) => map_uapi_ipc_err(err),
            },
            IpcRequest::UapiVfsList => {
                let staged: Vec<aura_su::VfsRuleSpec> = self
                    .uapi_vfs_cache
                    .lock()
                    .expect("uapi_vfs_cache lock")
                    .values()
                    .cloned()
                    .collect();
                match self.with_uapi(sys, |t| t.get_info()) {
                    Ok(info) => IpcResponse::ok(serde_json::json!({
                        "connected": true,
                        "active_vfs_rules": info.active_vfs_rules,
                        "staged_rules": staged,
                    })),
                    Err(err) => IpcResponse::ok(serde_json::json!({
                        "connected": false,
                        "reason": err.to_string(),
                        "staged_rules": staged,
                    })),
                }
            }
            IpcRequest::UapiFrpGuardSet {
                enabled,
                hardware_gate_confirmed,
            } => match self.with_uapi(sys, |t| t.set_frp_guard(enabled, hardware_gate_confirmed)) {
                Ok(state) => match IpcResponse::ok_serialize(&state) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                },
                Err(err) => map_uapi_ipc_err(err),
            },
            IpcRequest::UapiStealthGet => {
                let cfg = self
                    .uapi_stealth_cache
                    .lock()
                    .expect("uapi_stealth_cache lock")
                    .clone();
                match IpcResponse::ok_serialize(&cfg) {
                    Ok(r) => r,
                    Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                }
            }
            IpcRequest::UapiStealthSet { config } => {
                match self.with_uapi(sys, |t| t.set_stealth_config(&config)) {
                    Ok(()) => {
                        *self
                            .uapi_stealth_cache
                            .lock()
                            .expect("uapi_stealth_cache lock") = config.clone();
                        match IpcResponse::ok_serialize(&config) {
                            Ok(r) => r,
                            Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                        }
                    }
                    Err(err) => map_uapi_ipc_err(err),
                }
            }
            IpcRequest::ListGrantApps => {
                let grants = self
                    .uapi_grants_cache
                    .lock()
                    .expect("uapi_grants_cache lock")
                    .clone();
                let entries =
                    crate::daemon_su_tune::list_installed_packages_with_grants(sys, &grants);
                let connected = self.with_uapi(sys, |t| t.get_info()).is_ok();
                IpcResponse::ok(serde_json::json!({
                    "connected": connected,
                    "entries": entries,
                }))
            }
            IpcRequest::SetAppGrant { spec, package_name } => {
                match self.with_uapi(sys, |t| t.grant_uid(&spec)) {
                    Ok(()) => {
                        let key_path = self
                            .uapi_key_path
                            .lock()
                            .expect("uapi_key_path lock")
                            .clone();
                        let snapshot = {
                            let mut guard = self
                                .uapi_grants_cache
                                .lock()
                                .expect("uapi_grants_cache lock");
                            guard.insert(spec.uid, spec.clone());
                            guard.clone()
                        };
                        let persist_err =
                            crate::daemon_su_tune::persist_grants_atomic(sys, &key_path, &snapshot)
                                .err();
                        IpcResponse::ok(serde_json::json!({
                            "granted": true,
                            "uid": spec.uid,
                            "package_name": package_name,
                            "roles": spec.roles,
                            "flags": spec.flags,
                            "ttl_secs": spec.ttl_secs,
                            "persisted": persist_err.is_none(),
                            "persist_error": persist_err,
                        }))
                    }
                    Err(err) => map_uapi_ipc_err(err),
                }
            }
            IpcRequest::RevokeAppGrant { uid } => {
                match self.with_uapi(sys, |t| t.revoke_uid(uid)) {
                    Ok(()) => {
                        let key_path = self
                            .uapi_key_path
                            .lock()
                            .expect("uapi_key_path lock")
                            .clone();
                        let snapshot = {
                            let mut guard = self
                                .uapi_grants_cache
                                .lock()
                                .expect("uapi_grants_cache lock");
                            guard.remove(&uid);
                            guard.clone()
                        };
                        let persist_err =
                            crate::daemon_su_tune::persist_grants_atomic(sys, &key_path, &snapshot)
                                .err();
                        IpcResponse::ok(serde_json::json!({
                            "revoked": true,
                            "uid": uid,
                            "persisted": persist_err.is_none(),
                            "persist_error": persist_err,
                        }))
                    }
                    Err(err) => map_uapi_ipc_err(err),
                }
            }
            IpcRequest::TuneGetStatus => {
                #[cfg(feature = "full")]
                {
                    let status = self
                        .tune_state
                        .lock()
                        .expect("tune_state lock")
                        .build_ui_status();
                    match IpcResponse::ok_serialize(&status) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    }
                }
                #[cfg(not(feature = "full"))]
                {
                    IpcResponse::err("UNAVAILABLE", "AURA Tune requires full build", true)
                }
            }
            IpcRequest::TuneApplyProfile { profile, dry_run } => {
                #[cfg(feature = "full")]
                {
                    let Some(kind) = aura_tune::TuneProfileKind::from_slug(&profile) else {
                        return IpcResponse::err(
                            "INVALID_PROFILE",
                            format!("unknown tune profile '{profile}'"),
                            true,
                        );
                    };
                    let mut st = self.tune_state.lock().expect("tune_state lock");
                    if !dry_run {
                        st.config.default_profile = kind;
                        let cfg_path = st.config_path.clone();
                        let _ = aura_tune::save_auto_switch_config_atomic(&cfg_path, &st.config);
                    }
                    match st.apply_profile(kind, dry_run) {
                        Ok(report) => {
                            let ui = st.build_ui_status();
                            IpcResponse::ok(serde_json::json!({
                                "status": ui,
                                "report": report,
                            }))
                        }
                        Err(err) => IpcResponse::err("TUNE_ERROR", err, true),
                    }
                }
                #[cfg(not(feature = "full"))]
                {
                    let _ = (profile, dry_run);
                    IpcResponse::err("UNAVAILABLE", "AURA Tune requires full build", true)
                }
            }
            IpcRequest::TuneSetAutoSwitch { enabled } => {
                #[cfg(feature = "full")]
                {
                    let mut st = self.tune_state.lock().expect("tune_state lock");
                    st.config.auto_switch_enabled = enabled;
                    let cfg_path = st.config_path.clone();
                    if let Err(err) =
                        aura_tune::save_auto_switch_config_atomic(&cfg_path, &st.config)
                    {
                        return IpcResponse::err("TUNE_PERSIST_ERROR", err.to_string(), true);
                    }
                    if !enabled {
                        let def = st.config.default_profile;
                        if st.controller.active_profile != def {
                            let _ = st.apply_profile(def, false);
                        }
                    }
                    let ui = st.build_ui_status();
                    match IpcResponse::ok_serialize(&ui) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    }
                }
                #[cfg(not(feature = "full"))]
                {
                    let _ = enabled;
                    IpcResponse::err("UNAVAILABLE", "AURA Tune requires full build", true)
                }
            }
            IpcRequest::TuneSetAppProfile {
                package_name,
                profile,
            } => {
                #[cfg(feature = "full")]
                {
                    let parsed = match profile.as_deref() {
                        None => None,
                        Some(raw) => match aura_tune::TuneProfileKind::from_slug(raw) {
                            Some(p) => Some(p),
                            None => {
                                return IpcResponse::err(
                                    "INVALID_PROFILE",
                                    format!("unknown tune profile '{raw}'"),
                                    true,
                                );
                            }
                        },
                    };
                    let mut st = self.tune_state.lock().expect("tune_state lock");
                    if let Err(err) = st.config.set_app_profile(&package_name, parsed) {
                        return IpcResponse::err("INVALID_PACKAGE", err.to_string(), true);
                    }
                    let cfg_path = st.config_path.clone();
                    if let Err(err) =
                        aura_tune::save_auto_switch_config_atomic(&cfg_path, &st.config)
                    {
                        return IpcResponse::err("TUNE_PERSIST_ERROR", err.to_string(), true);
                    }
                    let ui = st.build_ui_status();
                    match IpcResponse::ok_serialize(&ui) {
                        Ok(r) => r,
                        Err(e) => IpcResponse::err("SERIALIZE", e.to_string(), true),
                    }
                }
                #[cfg(not(feature = "full"))]
                {
                    let _ = (package_name, profile);
                    IpcResponse::err("UNAVAILABLE", "AURA Tune requires full build", true)
                }
            }
            IpcRequest::GetSuPromptConfig => {
                let pol = self.prompt_state.policy.lock().expect("prompt policy lock");
                let pkg_list = sys
                    .read_to_string(Path::new("/data/system/packages.list"))
                    .unwrap_or_default();
                let zt_uids = pol.resolve_zero_touch_uids(&pkg_list);
                let missed = self
                    .prompt_state
                    .missed_prompts
                    .lock()
                    .expect("missed lock")
                    .clone();
                IpcResponse::ok(serde_json::json!({
                    "mode": match pol.mode {
                        aura_su::PromptMode::Interactive => "interactive",
                        aura_su::PromptMode::StrictZeroTouch => "strict_zero_touch",
                    },
                    "timeout_secs": pol.timeout_secs,
                    "require_hw_gate": pol.require_hw_gate,
                    "zero_touch_count": zt_uids.len(),
                    "denied_uids": pol.denied_uids,
                    "missed_prompts": missed,
                }))
            }
            IpcRequest::SetSuPromptConfig {
                mode,
                zero_touch_packages,
                require_hw_gate,
            } => {
                let pkg_list = sys
                    .read_to_string(Path::new("/data/system/packages.list"))
                    .unwrap_or_default();
                let kcfg = {
                    let mut pol = self.prompt_state.policy.lock().expect("prompt policy lock");
                    pol.mode = if mode == "strict_zero_touch" || mode == "strict" {
                        aura_su::PromptMode::StrictZeroTouch
                    } else {
                        aura_su::PromptMode::Interactive
                    };
                    if let Some(pkgs) = zero_touch_packages {
                        pol.zero_touch_packages = pkgs;
                    }
                    if let Some(hw) = require_hw_gate {
                        pol.require_hw_gate = hw;
                    }
                    let path = self
                        .prompt_state
                        .policy_path
                        .lock()
                        .expect("policy path lock")
                        .clone();
                    let _ = pol.save_atomic(sys, &path);
                    pol.to_kernel_config(&pkg_list)
                };
                let _ = self.with_uapi(sys, |t| t.set_prompt_config(&kcfg));
                IpcResponse::ok(serde_json::json!({ "updated": true }))
            }
            IpcRequest::ClearDeniedUid { uid } => {
                let pkg_list = sys
                    .read_to_string(Path::new("/data/system/packages.list"))
                    .unwrap_or_default();
                let kcfg = {
                    let mut pol = self.prompt_state.policy.lock().expect("prompt policy lock");
                    pol.denied_uids.retain(|&u| u != uid);
                    let path = self
                        .prompt_state
                        .policy_path
                        .lock()
                        .expect("policy path lock")
                        .clone();
                    let _ = pol.save_atomic(sys, &path);
                    pol.to_kernel_config(&pkg_list)
                };
                let _ = self.with_uapi(sys, |t| t.set_prompt_config(&kcfg));
                IpcResponse::ok(serde_json::json!({ "cleared_uid": uid }))
            }
            IpcRequest::GetPendingSuPrompt => {
                let prompt = self.prompt_state.get_live_pending_prompt();
                IpcResponse::ok(serde_json::json!({ "prompt": prompt }))
            }
            IpcRequest::SubmitSuPromptDecision {
                request_id,
                decision,
                ttl_secs,
            } => {
                let Some(dec) =
                    crate::daemon_su_prompt::parse_decision_slug(request_id, &decision, ttl_secs)
                else {
                    return IpcResponse::err(
                        "INVALID_DECISION",
                        format!("unknown decision '{decision}'"),
                        true,
                    );
                };
                let cleared_uid = self.prompt_state.take_if_matching(request_id);
                match self.with_uapi(sys, |t| t.submit_prompt_decision(&dec)) {
                    Ok(()) => {
                        if let Some(uid) = cleared_uid {
                            if dec.decision == aura_su::PromptDecisionKind::DenyPerm {
                                let mut pol =
                                    self.prompt_state.policy.lock().expect("prompt policy lock");
                                if !pol.denied_uids.contains(&uid) {
                                    pol.denied_uids.push(uid);
                                }
                                let path = self
                                    .prompt_state
                                    .policy_path
                                    .lock()
                                    .expect("policy path lock")
                                    .clone();
                                let _ = pol.save_atomic(sys, &path);
                            } else if matches!(
                                dec.decision,
                                aura_su::PromptDecisionKind::AllowFull
                                    | aura_su::PromptDecisionKind::AllowOneShot
                                    | aura_su::PromptDecisionKind::AllowScoped
                            ) {
                                let mut cache = self
                                    .uapi_grants_cache
                                    .lock()
                                    .expect("uapi_grants_cache lock");
                                cache.insert(
                                    uid,
                                    aura_su::GrantSpec {
                                        uid,
                                        roles: dec.roles,
                                        flags: dec.flags,
                                        ttl_secs: dec.ttl_secs,
                                        hardware_gate_confirmed: true,
                                        landlock_paths: Vec::new(),
                                    },
                                );
                                let key_path =
                                    self.uapi_key_path.lock().expect("key path lock").clone();
                                let _ = crate::daemon_su_tune::persist_grants_atomic(
                                    sys, &key_path, &cache,
                                );
                            }
                        }
                        IpcResponse::ok(serde_json::json!({
                            "request_id": request_id,
                            "decision": decision,
                        }))
                    }
                    Err(e) => map_uapi_ipc_err(e),
                }
            }
            other => crate::daemon_dios::handle_dios_request(sys, Path::new("/"), &other)
                .or_else(|| self.suite_state.handle_suite_request(other))
                .unwrap_or_else(|| {
                    IpcResponse::err("UNKNOWN_REQUEST", "unsupported IPC request", true)
                }),
        }
    }

    pub fn current_uapi_trust_mode(&self) -> aura_su::TrustMode {
        let env = self.session_env.lock().expect("session_env lock");
        let report = LockedBootloaderGuard::probe(env.as_ref()).report().clone();
        match report.bootloader_state {
            aura_su::BootloaderState::Unlocked { .. } => aura_su::TrustMode::AuraFull,
            aura_su::BootloaderState::Locked {
                verified_boot_state,
                ..
            } if verified_boot_state.eq_ignore_ascii_case("yellow") => {
                aura_su::TrustMode::AuraVault
            }
            _ => aura_su::TrustMode::GhostSession,
        }
    }

    /// Automatically enables the kernel FRP/persistent partition write guard when running under
    /// `TrustMode::AuraVault` (`AVB Yellow`).
    pub fn ensure_aura_vault_frp_guard(
        &self,
        sys: &dyn SysEnv,
    ) -> Result<Option<aura_su::FrpGuardState>, aura_su::UapiError> {
        if self.current_uapi_trust_mode() != aura_su::TrustMode::AuraVault {
            return Ok(None);
        }
        let state = self.with_uapi(sys, |t| t.set_frp_guard(true, false))?;
        Ok(Some(state))
    }

    fn with_uapi<T, F>(&self, sys: &dyn SysEnv, mut op: F) -> Result<T, aura_su::UapiError>
    where
        F: FnMut(&mut dyn aura_su::KernelUapiTransport) -> Result<T, aura_su::UapiError>,
    {
        let mut guard = self.uapi_transport.lock().expect("uapi_transport lock");
        if guard.is_none() {
            #[cfg(all(feature = "full", target_os = "linux"))]
            {
                let trust_mode = self.current_uapi_trust_mode();
                let active_slot = aura_su::detect_active_slot(sys);
                let transport = aura_su::NetlinkTransport::connect(trust_mode, Some(active_slot))?;
                *guard = Some(Box::new(transport));
            }
            #[cfg(not(all(feature = "full", target_os = "linux")))]
            {
                let _ = self.current_uapi_trust_mode();
                return Err(aura_su::UapiError::Transport(
                    "aura_su_v1 Generic Netlink requires Linux/Android".into(),
                ));
            }
        }

        let key_path = self
            .uapi_key_path
            .lock()
            .expect("uapi_key_path lock")
            .clone();
        let (key, _) = aura_su::load_or_create_su_key(sys, &key_path, None, None)?;
        let pid = std::process::id();
        let bin_sha = {
            #[cfg(test)]
            {
                self.uapi_binary_sha_override
                    .lock()
                    .expect("uapi_binary_sha lock")
                    .unwrap_or_else(|| aura_su::compute_binary_sha256(b"aurad-unit-test"))
            }
            #[cfg(all(not(test), feature = "full", target_os = "linux"))]
            {
                aura_su::read_current_exe_sha256()?
            }
            #[cfg(all(not(test), not(all(feature = "full", target_os = "linux"))))]
            {
                [0u8; 32]
            }
        };

        let transport = guard.as_deref_mut().expect("transport initialized");
        aura_su::AuraSuSession::execute_with_reauth(transport, &key, pid, bin_sha, &mut op)
    }

    fn seamless_status_json(&self, sys: &dyn SysEnv) -> serde_json::Value {
        let strict_mode = read_strict_mode(sys, Path::new(SEAMLESS_STRICT_MODE_PATH));
        let key_paired = sys.is_file(Path::new(SEAMLESS_PRIVATE_KEY_PATH))
            && sys.is_file(Path::new(SEAMLESS_PUBLIC_KEY_PATH));
        let nonce_counter = read_nonce_counter(sys, Path::new(SEAMLESS_NONCE_PATH));
        let pending_offline_jobs =
            aura_su::count_pending_offline_jobs(sys, Path::new(SEAMLESS_QUEUE_PATH));
        let recent_audit_entries = read_audit_summaries(sys, Path::new(AUDIT_LOG_PATH), 5);
        let trust_mode = aura_core::TrustBarMode::from_context(self.context, false);
        serde_json::json!({
            "strict_mode": strict_mode,
            "trust_mode": trust_mode,
            "seamless_key_paired": key_paired,
            "seamless_nonce_counter": nonce_counter,
            "pending_offline_jobs": pending_offline_jobs,
            "recent_audit_entries": recent_audit_entries,
        })
    }

    fn handle_open_gui(&self) -> IpcResponse {
        let now = Instant::now();
        let mut last = self.last_gui_launch.lock().expect("gui debounce lock");
        if let Some(prev) = *last
            && now.duration_since(prev) < self.gui_debounce
        {
            return IpcResponse::ok(serde_json::json!({
                "launched": false,
                "debounced": true,
            }));
        }

        match self.gui_launcher.launch_surface_control_gui() {
            Ok(()) => {
                *last = Some(now);
                IpcResponse::ok(serde_json::json!({
                    "launched": true,
                    "debounced": false,
                }))
            }
            Err(err) => IpcResponse::err("OPEN_GUI_ERROR", err, true),
        }
    }
}

fn map_uapi_ipc_err(err: aura_su::UapiError) -> IpcResponse {
    let (code, recoverable) = match &err {
        aura_su::UapiError::HardwareGateRequired(_) => ("HARDWARE_GATE_REQUIRED", true),
        aura_su::UapiError::FrpGuardLocked => ("FRP_GUARD_LOCKED", true),
        aura_su::UapiError::Unauthenticated => ("UAPI_UNAUTHENTICATED", true),
        aura_su::UapiError::ChallengeExpired => ("UAPI_CHALLENGE_EXPIRED", true),
        aura_su::UapiError::AuthFailed | aura_su::UapiError::SessionMismatch => {
            ("UAPI_AUTH_FAILED", false)
        }
        aura_su::UapiError::Transport(_) => ("UAPI_UNAVAILABLE", true),
        _ => ("UAPI_INVALID_REQUEST", true),
    };
    IpcResponse::err(code, err.to_string(), recoverable)
}

fn resolve_takeover_source_dir() -> PathBuf {
    if let Ok(env_src) = std::env::var("AURA_MODULE_SOURCE") {
        let trimmed = env_src.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.join("module.prop").is_file() {
                return p;
            }
        }
    }
    let live = PathBuf::from(AURA_MODULE_DIR);
    if live.join("module.prop").is_file() {
        return live;
    }
    let update = PathBuf::from("/data/adb/modules_update/aura");
    if update.join("module.prop").is_file() {
        return update;
    }
    live
}

pub fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn current_euid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(unix)]
mod unix_server {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use aura_core::ExecutionContext;
    use aura_su::ipc::{
        AURAD_PID_PATH, AURAD_SOCKET_PATH, IpcEnvelope, IpcRequest, IpcResponse, TriggerAuthConfig,
        read_frame, write_frame,
    };
    use aura_su::{
        EPHEMERAL_SESSION_STATE_PATH, EntryStage, FsOps, PeerCredentials, RealSys,
        init_or_load_ephemeral_state,
    };

    use super::{DaemonState, DefaultGuiLauncher, current_euid, default_session_probe_env};
    use crate::ipc_client::IpcClient;

    static STOP_DAEMON: AtomicBool = AtomicBool::new(false);

    extern "C" fn on_signal(_sig: libc::c_int) {
        STOP_DAEMON.store(true, Ordering::SeqCst);
    }

    fn handle_client_stream(state: &DaemonState, sys: &RealSys, mut stream: UnixStream) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let creds = match extract_peer_credentials(&stream) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("[aurad][audit] failed to read peer credentials: {err}");
                return;
            }
        };

        let Ok(role) = state.authenticate(sys, creds.clone()) else {
            // Immediate drop with zero bytes written for unauthorized peers
            return;
        };

        if let Ok(env) = read_frame::<_, IpcRequest>(&mut stream) {
            let resp = state.handle_request_with_peer(
                sys,
                role,
                u32::try_from(creds.pid).ok(),
                env.payload,
            );
            let out_env = IpcEnvelope::with_version(env.protocol_version, env.request_id, resp);
            let _ = write_frame(&mut stream, &out_env);
        }
    }

    #[cfg(target_os = "linux")]
    fn bootstrap_and_verify_uapi(state: &DaemonState, sys: &RealSys) {
        let pinned_pub_opt = fs::read_to_string("/sys/module/aura_su/parameters/pubkey_hex")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let _ = aura_su::run_empty_data_cold_bootstrap(
            sys,
            &aura_su::ColdStartConfig {
                pinned_pubkey_hex: pinned_pub_opt,
                boot_completed: false,
                ..aura_su::ColdStartConfig::default()
            },
        );

        let key_path = Path::new(aura_su::AURA_SU_KEY_PATH);
        let bootstrap_path = Path::new("/data/local/tmp/aura_bootstrap_su.key");
        if bootstrap_path.is_file()
            && let (Ok(pub_raw), Ok(mut seed_bytes)) = (
                fs::read_to_string("/sys/module/aura_su/parameters/pubkey_hex"),
                fs::read(bootstrap_path),
            )
        {
            let pinned_pub = pub_raw.trim();
            if seed_bytes.len() == 32 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&seed_bytes);
                if aura_su::verify_su_key_matches_pubkey(&seed, pinned_pub) {
                    if let Some(parent) = key_path.parent() {
                        let _ = fs::create_dir_all(parent);
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                    let mut hex_seed = String::with_capacity(64);
                    for b in seed {
                        use std::fmt::Write;
                        let _ = write!(&mut hex_seed, "{b:02x}");
                    }
                    if fs::write(key_path, hex_seed.as_bytes()).is_ok() {
                        let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
                        let _ = fs::remove_file(bootstrap_path);
                    }
                    unsafe {
                        for b in hex_seed.as_bytes_mut() {
                            std::ptr::write_volatile(b, 0);
                        }
                    }
                }
                for b in &mut seed {
                    unsafe {
                        std::ptr::write_volatile(b, 0);
                    }
                }
            }
            for b in &mut seed_bytes {
                unsafe {
                    std::ptr::write_volatile(b, 0);
                }
            }
        }

        let live_path = Path::new("/data/adb/aura/uapi_live.json");
        if let Some(parent) = live_path.parent() {
            let _ = fs::create_dir_all(parent);
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }

        let (payload, comm) = match state.with_uapi(sys, |t| {
            let info = t.get_info()?;
            if !info.authenticated {
                return Err(aura_su::UapiError::Unauthenticated);
            }
            Ok(info)
        }) {
            Ok(info) => (
                serde_json::to_string_pretty(&info)
                    .unwrap_or_else(|_| "{\"authenticated\":true}".into()),
                c"aurad-uapi-ok",
            ),
            Err(err) => {
                let comm = match &err {
                    aura_su::UapiError::AuthFailed => c"aurad-auth-fail",
                    aura_su::UapiError::Unauthenticated => c"aurad-unauth",
                    aura_su::UapiError::Transport(_) => c"aurad-nl-err",
                    _ => c"aurad-uapi-err",
                };
                (
                    serde_json::json!({
                        "authenticated": false,
                        "error": err.to_string(),
                    })
                    .to_string(),
                    comm,
                )
            }
        };
        let _ = fs::write(live_path, payload);
        let _ = fs::set_permissions(live_path, fs::Permissions::from_mode(0o600));
        unsafe {
            libc::prctl(libc::PR_SET_NAME, comm.as_ptr(), 0, 0, 0);
        }

        // Install multi-call `aura` and `su` shim strictly inside 0700 `/data/adb/aura/bin/`.
        let bin_dir = Path::new("/data/adb/aura/bin");
        if fs::create_dir_all(bin_dir).is_ok() {
            let _ = fs::set_permissions(bin_dir, fs::Permissions::from_mode(0o700));
            if let Ok(self_exe) = fs::read_link("/proc/self/exe")
                && let Ok(exe_bytes) = fs::read(&self_exe)
            {
                for name in ["aura", "su"] {
                    let dst = bin_dir.join(name);
                    let tmp = bin_dir.join(format!(".{name}.tmp"));
                    let up_to_date = fs::read(&dst).map(|old| old == exe_bytes).unwrap_or(false);
                    if !up_to_date
                        && fs::write(&tmp, &exe_bytes).is_ok()
                        && fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).is_ok()
                    {
                        let _ = fs::rename(&tmp, &dst);
                    }
                }
            }
        }

        sync_signed_grants(state, sys);
        let _ = state.ensure_aura_vault_frp_guard(sys);
    }

    #[cfg(target_os = "linux")]
    fn sync_signed_grants(state: &DaemonState, sys: &RealSys) {
        #[derive(serde::Deserialize)]
        struct SignedGrantsFile {
            #[serde(default)]
            grants: Vec<SignedGrantEntry>,
        }
        #[derive(serde::Deserialize)]
        struct SignedGrantEntry {
            uid: u32,
            roles: u32,
            #[serde(default)]
            flags: u32,
            #[serde(default)]
            ttl_secs: u32,
        }

        let Ok(pub_raw) = fs::read_to_string("/sys/module/aura_su/parameters/pubkey_hex") else {
            return;
        };
        let pinned_pub = pub_raw.trim();
        let persist_toml = Path::new("/data/adb/aura/grants.toml");
        let persist_sig = Path::new("/data/adb/aura/grants.sig");
        let boot_toml = Path::new("/data/local/tmp/aura_grants.toml");
        let boot_sig = Path::new("/data/local/tmp/aura_grants.sig");

        let source_bytes = if boot_toml.is_file() && boot_sig.is_file() {
            if let (Ok(payload), Ok(sig_hex)) = (fs::read(boot_toml), fs::read_to_string(boot_sig))
            {
                if aura_su::verify_grants_manifest(pinned_pub, &payload, &sig_hex) {
                    if let Some(parent) = persist_toml.parent() {
                        let _ = fs::create_dir_all(parent);
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                    let _ = fs::write(persist_toml, &payload);
                    let _ = fs::set_permissions(persist_toml, fs::Permissions::from_mode(0o600));
                    let _ = fs::write(persist_sig, sig_hex.as_bytes());
                    let _ = fs::set_permissions(persist_sig, fs::Permissions::from_mode(0o600));
                    let _ = fs::remove_file(boot_toml);
                    let _ = fs::remove_file(boot_sig);
                    Some(payload)
                } else {
                    None
                }
            } else {
                None
            }
        } else if persist_toml.is_file() && persist_sig.is_file() {
            if let (Ok(payload), Ok(sig_hex)) =
                (fs::read(persist_toml), fs::read_to_string(persist_sig))
            {
                if aura_su::verify_grants_manifest(pinned_pub, &payload, &sig_hex) {
                    Some(payload)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let Some(payload) = source_bytes else {
            return;
        };
        let Ok(text) = std::str::from_utf8(&payload) else {
            return;
        };
        let Ok(parsed) =
            serde_json::from_str::<SignedGrantsFile>(text).or_else(|_| toml_parse_grants(text))
        else {
            return;
        };
        for g in parsed.grants {
            let spec = aura_su::GrantSpec {
                uid: g.uid,
                roles: g.roles,
                flags: g.flags,
                ttl_secs: g.ttl_secs,
                landlock_paths: Vec::new(),
                hardware_gate_confirmed: true,
            };
            let _ = state.with_uapi(sys, |t| t.grant_uid(&spec));
            state
                .uapi_grants_cache
                .lock()
                .expect("uapi_grants_cache lock")
                .insert(g.uid, spec);
        }

        fn toml_parse_grants(text: &str) -> Result<SignedGrantsFile, String> {
            let mut grants = Vec::new();
            let mut cur: Option<SignedGrantEntry> = None;
            for raw_line in text.lines() {
                let line = raw_line.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                if line == "[[grants]]" {
                    if let Some(g) = cur.take() {
                        grants.push(g);
                    }
                    cur = Some(SignedGrantEntry {
                        uid: 0,
                        roles: 0,
                        flags: 0,
                        ttl_secs: 0,
                    });
                    continue;
                }
                if let (Some(g), Some((k, v))) = (cur.as_mut(), line.split_once('=')) {
                    let val = v.trim().parse::<u32>().map_err(|e| e.to_string())?;
                    match k.trim() {
                        "uid" => g.uid = val,
                        "roles" => g.roles = val,
                        "flags" => g.flags = val,
                        "ttl_secs" => g.ttl_secs = val,
                        _ => {}
                    }
                }
            }
            if let Some(g) = cur.take() {
                grants.push(g);
            }
            Ok(SignedGrantsFile { grants })
        }
    }

    #[cfg(target_os = "linux")]
    fn patch_live_selinux_trigger_policy() {
        let Ok(raw_ctx) = fs::read_to_string("/proc/self/attr/current") else {
            return;
        };
        let trimmed = raw_ctx.trim_end_matches('\0').trim();
        let Some(domain) = trimmed.split(':').nth(2) else {
            return;
        };
        let domain = domain.trim();
        if domain.is_empty()
            || !domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return;
        }

        let rules = [
            format!(
                "allow untrusted_app_all {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
            format!(
                "allow untrusted_app {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
            format!(
                "allow untrusted_app_29 {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
            format!(
                "allow untrusted_app_30 {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
            format!(
                "allow untrusted_app_32 {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
            format!(
                "allow priv_app {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
            format!(
                "allow system_app {domain} unix_stream_socket {{ connectto read write getattr getopt }}"
            ),
        ];

        for rule in &rules {
            let mut applied = false;
            for (bin, args) in [
                (
                    "/data/adb/ksud",
                    ["sepolicy", "patch", rule.as_str()].as_slice(),
                ),
                (
                    "/data/adb/ksu/bin/ksud",
                    ["sepolicy", "patch", rule.as_str()].as_slice(),
                ),
                ("ksud", ["sepolicy", "patch", rule.as_str()].as_slice()),
                (
                    "/data/adb/magisk/magiskpolicy",
                    ["--live", rule.as_str()].as_slice(),
                ),
                ("magiskpolicy", ["--live", rule.as_str()].as_slice()),
                ("supolicy", ["--live", rule.as_str()].as_slice()),
            ] {
                if let Ok(status) = std::process::Command::new(bin)
                    .args(args)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    && status.success()
                {
                    applied = true;
                    break;
                }
            }
            if !applied {
                // Best-effort; sepolicy.rule also covers boot-time patching.
                let _ = rule;
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn sync_trigger_launcher(
        state: &Arc<DaemonState>,
        sys: &RealSys,
        active_trigger_socket: &mut Option<String>,
        trigger_handles: &mut Vec<std::thread::JoinHandle<()>>,
        trigger_boot_checked: &mut bool,
    ) {
        if *trigger_boot_checked {
            return;
        }

        let drop_in = Path::new("/data/local/tmp/AuraTrigger.apk");
        let persisted_tpl = Path::new(aura_su::AURA_RUNTIME_TRIGGER_TEMPLATE);
        if drop_in.is_file()
            && let Ok(bytes) = fs::read(drop_in)
        {
            if let Some(parent) = persisted_tpl.parent() {
                let _ = fs::create_dir_all(parent);
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
            if fs::write(persisted_tpl, &bytes).is_ok() {
                let _ = fs::set_permissions(persisted_tpl, fs::Permissions::from_mode(0o644));
                let _ = fs::remove_file(drop_in);
                *trigger_boot_checked = false;
            }
        }

        let boot_done = aura_su::CommandRunner::run(sys, "getprop", &["sys.boot_completed"])
            .ok()
            .is_some_and(|o| o.success() && o.stdout.trim() == "1");
        if !boot_done {
            return;
        }

        let maybe_cfg = if aura_su::load_trigger_config(sys).is_some() {
            aura_su::ensure_stealth_trigger(sys).ok().flatten()
        } else if persisted_tpl.is_file() {
            fs::read(persisted_tpl).ok().and_then(|bytes| {
                aura_su::provision_stealth_trigger(sys, &bytes, true, "AURA", true, false).ok()
            })
        } else {
            None
        };

        let Some(cfg) = maybe_cfg else {
            return;
        };
        *trigger_boot_checked = true;
        let new_auth = cfg.to_auth_config();
        if new_auth != state.current_auth_config() {
            state.update_auth_config(new_auth.clone());
        }
        if active_trigger_socket.as_deref() != Some(new_auth.socket_name.as_str())
            && let Some(handle) = spawn_abstract_trigger_listener(Arc::clone(state))
        {
            trigger_handles.push(handle);
            *active_trigger_socket = Some(new_auth.socket_name);
        }
    }

    #[cfg(target_os = "linux")]
    fn spawn_abstract_trigger_listener(
        state: Arc<DaemonState>,
    ) -> Option<std::thread::JoinHandle<()>> {
        use std::io::ErrorKind;
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;

        let auth_cfg = state.current_auth_config();
        let socket_name = auth_cfg.socket_name;
        if socket_name.is_empty() {
            return None;
        }

        let Ok(addr) = SocketAddr::from_abstract_name(&socket_name) else {
            return None;
        };
        let mut bound = None;
        let mut last_err = None;
        for attempt in 0..10 {
            match UnixListener::bind_addr(&addr) {
                Ok(l) => {
                    bound = Some(l);
                    break;
                }
                Err(err) => {
                    let is_in_use = err.kind() == ErrorKind::AddrInUse;
                    last_err = Some(err);
                    if !is_in_use || attempt == 9 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let Some(listener) = bound else {
            eprintln!(
                "[aurad] failed to bind abstract trigger socket `@{socket_name}`: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown error".into())
            );
            return None;
        };
        let _ = listener.set_nonblocking(true);
        println!(
            "aurad trigger abstract listener active on @{socket_name} (pkg={})",
            auth_cfg.expected_package
        );

        Some(std::thread::spawn(move || {
            let sys = RealSys;
            while !STOP_DAEMON.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => handle_client_stream(&state, &sys, stream),
                    Err(err)
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        if STOP_DAEMON.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        }))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn parse_android_init_socket_fd(raw: Option<&str>) -> Option<i32> {
        raw?.trim().parse::<i32>().ok().filter(|&fd| fd >= 0)
    }

    pub(super) fn select_daemon_lock_path(
        socket_path: &Path,
        socket_explicit: bool,
        has_init_socket: bool,
    ) -> (PathBuf, Option<PathBuf>) {
        let primary = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("aurad.lock"))
            .unwrap_or_else(|| PathBuf::from(aura_su::AURAD_LOCK_PATH));
        let fallback = if has_init_socket && !socket_explicit {
            Some(PathBuf::from("/metadata/aura/aurad.lock"))
        } else {
            None
        };
        (primary, fallback)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn open_android_init_listener(fd: i32) -> UnixListener {
        use std::os::unix::io::FromRawFd;
        // Defensively call listen() in case init omitted `+listen` (AOSP 17 defaults listen=false).
        #[cfg(target_os = "linux")]
        // SAFETY: `fd` is a valid bound Unix stream socket fd inherited from Android `init`.
        unsafe {
            let _ = libc::listen(fd, 128);
        }
        // SAFETY: `ANDROID_SOCKET_aurad` is an open listening stream socket fd inherited from Android `init`.
        let listener = unsafe { UnixListener::from_raw_fd(fd) };
        let _ = listener.set_nonblocking(true);
        listener
    }

    #[cfg(target_os = "linux")]
    fn spawn_android_init_socket_listener(
        state: Arc<DaemonState>,
        fd: i32,
    ) -> std::thread::JoinHandle<()> {
        use std::io::ErrorKind;

        let listener = open_android_init_listener(fd);
        eprintln!(
            "aurad listening on {} (init fd={fd})",
            aura_su::AURAD_ANDROID_SOCKET_PATH
        );
        std::thread::spawn(move || {
            let sys = RealSys;
            while !STOP_DAEMON.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => handle_client_stream(&state, &sys, stream),
                    Err(err)
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        if STOP_DAEMON.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        })
    }

    fn extract_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, String> {
        #[cfg(target_os = "linux")]
        {
            let mut ucred = libc::ucred {
                pid: 0,
                uid: u32::MAX,
                gid: u32::MAX,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut ucred as *mut libc::ucred).cast(),
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(format!(
                    "SO_PEERCRED failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut sec_buf = [0u8; 256];
            let mut sec_len = sec_buf.len() as libc::socklen_t;
            let selinux_context = unsafe {
                let src = libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERSEC,
                    sec_buf.as_mut_ptr().cast(),
                    &mut sec_len,
                );
                if src == 0 && sec_len > 0 {
                    let n = (sec_len as usize).min(sec_buf.len());
                    let slice = &sec_buf[..n];
                    let trimmed = slice.split(|&b| b == 0).next().unwrap_or(slice);
                    std::str::from_utf8(trimmed)
                        .ok()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                } else {
                    None
                }
            };
            Ok(PeerCredentials {
                pid: ucred.pid,
                uid: ucred.uid,
                gid: ucred.gid,
                selinux_context,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = stream;
            Ok(PeerCredentials::new(
                std::process::id() as i32,
                unsafe { libc::geteuid() },
                unsafe { libc::getegid() },
            ))
        }
    }

    /// Loads persisted ITTK automation rules from `/data/adb/aura/automations.toml` if present.
    pub fn load_persisted_automations() -> Option<aura_core::AutomationConfig> {
        let raw = std::fs::read_to_string("/data/adb/aura/automations.toml").ok()?;
        aura_core::AutomationConfig::from_toml_strict(&raw).ok()
    }

    /// Switches the current process into PID 1's mount namespace so kernel-UMH-spawned
    /// `aurad` and `app_process64` see Android's `/apex` and `/linkerconfig` mounts.
    /// Strictly async-signal-safe (raw syscalls only, zero allocations).
    #[cfg(target_os = "linux")]
    pub(super) fn enter_pid1_mount_namespace() {
        const NS_PATH: &[u8] = b"/proc/1/ns/mnt\0";
        const ROOT_PATH: &[u8] = b"/\0";
        // SAFETY: NUL-terminated static paths; failures are harmless (e.g. non-root).
        unsafe {
            let fd = libc::open(
                NS_PATH.as_ptr() as *const libc::c_char,
                libc::O_RDONLY | libc::O_CLOEXEC,
            );
            if fd >= 0 {
                let _ = libc::setns(fd, libc::CLONE_NEWNS);
                let _ = libc::close(fd);
                let _ = libc::chdir(ROOT_PATH.as_ptr() as *const libc::c_char);
            }
        }
    }

    /// Re-signs an existing `grants.toml` with the verified boot-ephemeral Ed25519 seed
    /// (`cold_bootstrap`). Leaves empty `/data` (missing `grants.toml`) strictly untouched.
    #[cfg(target_os = "linux")]
    pub(super) fn resign_existing_grants_with_seed(
        sys: &dyn aura_su::SysEnv,
        seed: &[u8; 32],
        grants_toml: &Path,
        grants_sig: &Path,
    ) -> bool {
        let Ok(payload) = sys.read_bytes(grants_toml) else {
            return false;
        };
        if payload.is_empty() {
            return false;
        }
        let sig = aura_su::sign_grants_manifest(seed, &payload);
        let mut sig_hex = String::with_capacity(129);
        for b in sig {
            use std::fmt::Write;
            let _ = write!(&mut sig_hex, "{b:02x}");
        }
        sig_hex.push('\n');
        aura_su::write_file_atomic(sys, grants_sig, sig_hex.as_bytes(), 0o600).is_ok()
    }

    #[cfg(target_os = "linux")]
    fn maybe_stage_from_holder_and_reexec(sys: &RealSys, socket_path: &Path) {
        use std::os::unix::process::CommandExt;

        let argv0 = std::env::args().next().unwrap_or_default();
        let Some(holder_pid) = aura_su::parse_memfd_holder_pid(&argv0) else {
            return;
        };
        enter_pid1_mount_namespace();
        let proc_fd = |slot: u8| PathBuf::from(format!("/proc/{holder_pid}/fd/{slot}"));

        // Wait up to 30 s for `/data` to be mounted and writable after Factory Reset.
        let mut data_ready = false;
        for _ in 0..150 {
            let mounted = fs::read_to_string("/proc/mounts")
                .map(|m| m.lines().any(|l| l.contains(" /data ")))
                .unwrap_or(false);
            if mounted
                && fs::create_dir_all(aura_su::AURA_RUNTIME_BIN_DIR).is_ok()
                && fs::create_dir_all(aura_su::AURA_RUNTIME_ASSETS_DIR).is_ok()
            {
                let _ = fs::set_permissions(
                    aura_su::AURA_RUNTIME_DIR,
                    fs::Permissions::from_mode(0o700),
                );
                let _ = fs::set_permissions(
                    aura_su::AURA_RUNTIME_BIN_DIR,
                    fs::Permissions::from_mode(0o700),
                );
                let _ = fs::set_permissions(
                    aura_su::AURA_RUNTIME_ASSETS_DIR,
                    fs::Permissions::from_mode(0o700),
                );
                data_ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if !data_ready {
            eprintln!("[aurad][cold-start] /data not ready after 30s; skipping self-stage");
            return;
        }

        // Always sync the early-init Ed25519 handoff seed (fd/5) so aurad matches aura_su.ko.
        let seed_fd = proc_fd(5);
        if let Ok(seed_raw) = fs::read(&seed_fd) {
            let secret = aura_su::ZeroizingSecret::from_bytes(seed_raw);
            if let Ok(sk) = aura_su::signing_key_from_secret(&secret) {
                let mut seed = sk.to_bytes();
                let pk = sk.verifying_key().to_bytes();
                let pinned = fs::read_to_string("/sys/module/aura_su/parameters/pubkey_hex")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| s.len() == 64);
                let matches = pinned
                    .as_deref()
                    .is_none_or(|exp| aura_su::verify_su_key_matches_pubkey(&seed, exp));
                if matches {
                    let mut seed_hex = String::with_capacity(64);
                    for b in seed {
                        use std::fmt::Write;
                        let _ = write!(&mut seed_hex, "{b:02x}");
                    }
                    let _ = aura_su::write_file_atomic(
                        sys,
                        Path::new(aura_su::AURA_SU_KEY_PATH),
                        seed_hex.as_bytes(),
                        0o600,
                    );
                    let _ = aura_su::write_file_atomic(
                        sys,
                        Path::new(aura_su::AURA_RUNTIME_PUB_PATH),
                        &pk,
                        0o644,
                    );
                    let _ = resign_existing_grants_with_seed(
                        sys,
                        &seed,
                        Path::new(crate::daemon_su_tune::GRANTS_TOML_PATH),
                        Path::new(crate::daemon_su_tune::GRANTS_SIG_PATH),
                    );
                } else {
                    eprintln!("[aurad][cold-start] warn: fd/5 seed mismatch vs kernel pubkey_hex");
                }
                seed.fill(0);
            }
            drop(secret);
        }

        // Stage missing runtime binaries/assets ONLY when absent (never clobber newer OTAs).
        let stage_if_missing = |fd: u8, dst: &Path, mode: u32| {
            if !dst.is_file()
                && let Ok(bytes) = fs::read(proc_fd(fd))
                && !bytes.is_empty()
            {
                let _ = aura_su::write_file_atomic(sys, dst, &bytes, mode);
            }
        };
        stage_if_missing(3, Path::new(aura_su::AURA_RUNTIME_BIN), 0o755);
        stage_if_missing(3, Path::new(aura_su::AURA_RUNTIME_SU_BIN), 0o755);
        stage_if_missing(4, Path::new(aura_su::AURA_RUNTIME_TRIGGER_TEMPLATE), 0o644);
        let kmi = std::process::Command::new("uname")
            .arg("-r")
            .output()
            .ok()
            .and_then(|o| {
                let rel = String::from_utf8_lossy(&o.stdout).trim().to_string();
                aura_su::parse_kmi_from_uname(&rel).ok().map(|k| k.kmi)
            })
            .unwrap_or_else(|| "android14-6.1".to_string());
        stage_if_missing(
            6,
            &PathBuf::from(format!("/data/adb/aura/assets/{kmi}_aura_su.ko")),
            0o600,
        );
        stage_if_missing(7, Path::new("/data/adb/aura/bin/aura-init"), 0o755);
        stage_if_missing(8, Path::new("/data/adb/aura/AuraBridge.dex"), 0o644);

        // Release the initramfs FD-holder immediately to reclaim RAM.
        // SAFETY: sending SIGTERM to verified holder PID > 1.
        unsafe {
            libc::kill(holder_pid as i32, libc::SIGTERM);
        }

        // Re-exec permanently from `/data/adb/aura/bin/aura` so subsequent runtime runs from disk.
        let bin = Path::new(aura_su::AURA_RUNTIME_BIN);
        if bin.is_file() {
            let err = std::process::Command::new(bin)
                .args(["daemon", "--socket"])
                .arg(socket_path)
                .exec();
            eprintln!(
                "[aurad][cold-start] re-exec {} failed: {err}",
                bin.display()
            );
        }
    }

    pub fn run_daemon(args: &[String]) -> Result<(), String> {
        let mut socket_path = PathBuf::from(AURAD_SOCKET_PATH);
        let mut socket_explicit = false;
        let mut trigger_cert_override: Option<String> = None;
        let mut once = false;
        let mut is_start_subcmd = false;
        let mut entry_stage = EntryStage::PostFsData;

        let mut i = 0;
        if args.first().map(String::as_str) == Some("start") {
            is_start_subcmd = true;
            i = 1;
        }
        while i < args.len() {
            match args[i].as_str() {
                "--socket" => {
                    i += 1;
                    socket_path = PathBuf::from(args.get(i).ok_or("--socket requires a path")?);
                    socket_explicit = true;
                }
                "--trigger-cert-sha256" => {
                    i += 1;
                    trigger_cert_override = Some(
                        args.get(i)
                            .ok_or("--trigger-cert-sha256 requires hex")?
                            .clone(),
                    );
                }
                "--entry-stage" => {
                    i += 1;
                    let raw = args.get(i).ok_or(
                        "--entry-stage requires post-fs-data|late-load|sesame-handoff|manual",
                    )?;
                    entry_stage = EntryStage::parse(raw).ok_or_else(|| {
                        format!(
                            "invalid --entry-stage '{raw}' (expected post-fs-data|late-load|sesame-handoff|manual)"
                        )
                    })?;
                }
                "--once" => {
                    once = true;
                }
                other => return Err(format!("unknown daemon option '{other}'")),
            }
            i += 1;
        }

        #[cfg(target_os = "linux")]
        let init_socket_fd =
            parse_android_init_socket_fd(std::env::var("ANDROID_SOCKET_aurad").ok().as_deref());
        #[cfg(not(target_os = "linux"))]
        let init_socket_fd: Option<i32> = None;
        let has_android_init_socket = init_socket_fd.is_some();
        #[cfg(target_os = "linux")]
        let has_aura_su_lkm = Path::new("/sys/module/aura_su").is_dir();
        #[cfg(not(target_os = "linux"))]
        let has_aura_su_lkm = false;
        let manage_legacy_root_paths =
            !has_android_init_socket || socket_explicit || has_aura_su_lkm;

        let sys = RealSys;
        #[cfg(target_os = "linux")]
        if !has_android_init_socket {
            maybe_stage_from_holder_and_reexec(&sys, &socket_path);
        }
        #[cfg(target_os = "linux")]
        if !once && !has_android_init_socket && unsafe { libc::geteuid() } == 0 {
            enter_pid1_mount_namespace();
        }
        if manage_legacy_root_paths {
            if entry_stage == EntryStage::LateLoad {
                let _ = sys.write_string(Path::new(aura_su::LATE_LOAD_MARKER_PATH), "");
                let _ = sys.set_permissions_mode(Path::new(aura_su::LATE_LOAD_MARKER_PATH), 0o600);
            } else if entry_stage == EntryStage::SesameHandoff {
                let _ = aura_su::write_file_atomic(
                    &sys,
                    Path::new(aura_su::SESAME_HANDOFF_MARKER_PATH),
                    b"sesame-handoff\n",
                    0o600,
                );
            }
        }

        if let Some(cfg) = load_persisted_automations() {
            eprintln!("aurad: loaded {} ITTK automation rule(s)", cfg.rules.len());
        }

        // Idempotent `daemon start`: if an existing aurad is already healthy on the socket, exit 0.
        if is_start_subcmd && !once && socket_path.exists() {
            let client = IpcClient::new(&socket_path).with_timeout(Duration::from_millis(750));
            if matches!(client.ping(), Ok(IpcResponse::Ok { .. })) {
                let env = default_session_probe_env();
                let _ = init_or_load_ephemeral_state(
                    &sys,
                    env.as_ref(),
                    entry_stage,
                    Path::new(EPHEMERAL_SESSION_STATE_PATH),
                );
                println!(
                    "aurad already running on {} (entry_stage={})",
                    socket_path.display(),
                    entry_stage.as_str()
                );
                return Ok(());
            }
        }

        // Single-instance flock guard (daemon invariant).
        // Under Android `init` (`u:r:aurad:s0`), `/data/adb/aura` may be intentionally denied by SELinux;
        // fall back cleanly to `/metadata/aura/aurad.lock` when `ANDROID_SOCKET_aurad` is present.
        let (primary_lock_path, fallback_lock_path) =
            select_daemon_lock_path(&socket_path, socket_explicit, has_android_init_socket);
        let open_lock = |lp: &Path| -> Result<fs::File, String> {
            if let Some(parent) = lp.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
            fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(lp)
                .map_err(|e| format!("open lock `{}` failed: {e}", lp.display()))
        };
        let (lock_path, lock_file) = match open_lock(&primary_lock_path) {
            Ok(f) => (primary_lock_path, f),
            Err(primary_err) => {
                if let Some(fb) = fallback_lock_path {
                    eprintln!(
                        "aurad: primary lock unavailable ({primary_err}); falling back to {}",
                        fb.display()
                    );
                    let f = open_lock(&fb)?;
                    (fb, f)
                } else {
                    return Err(primary_err);
                }
            }
        };
        let _flock_guard = {
            let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                if is_start_subcmd {
                    println!("aurad already holds lock on {}", lock_path.display());
                    return Ok(());
                }
                return Err(format!(
                    "another aurad instance already holds exclusive flock on {}",
                    lock_path.display()
                ));
            }
            lock_file
        };

        let mut using_primary_init_socket = false;
        let mut secondary_init_fd: Option<i32> = init_socket_fd;
        let listener = {
            let bind_result = (|| -> Result<UnixListener, String> {
                if let Some(parent) = socket_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
                if socket_path.exists() {
                    let _ = fs::remove_file(&socket_path);
                }
                let l = UnixListener::bind(&socket_path)
                    .map_err(|e| format!("bind `{}` failed: {e}", socket_path.display()))?;
                let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660));
                let _ = l.set_nonblocking(true);
                Ok(l)
            })();
            match bind_result {
                Ok(l) => l,
                Err(bind_err) => {
                    #[cfg(target_os = "linux")]
                    if let Some(fd) = init_socket_fd
                        && !socket_explicit
                    {
                        eprintln!(
                            "aurad: using Android init socket {} as primary listener (fd={fd}; fs bind skipped: {bind_err})",
                            aura_su::AURAD_ANDROID_SOCKET_PATH
                        );
                        using_primary_init_socket = true;
                        secondary_init_fd = None;
                        socket_path = PathBuf::from(aura_su::AURAD_ANDROID_SOCKET_PATH);
                        open_android_init_listener(fd)
                    } else {
                        return Err(bind_err);
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        return Err(bind_err);
                    }
                }
            }
        };

        let pid_path = Path::new(AURAD_PID_PATH);
        if !using_primary_init_socket {
            if let Some(parent) = pid_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(pid_path, format!("{}\n", std::process::id()));
        }

        STOP_DAEMON.store(false, Ordering::SeqCst);
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as *const () as usize;
            sa.sa_flags = 0; // Explicitly omit SA_RESTART so blocking syscalls wake on SIGTERM/SIGINT.
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        }

        let auth_cfg = TriggerAuthConfig::load_from_sys(&sys, trigger_cert_override);
        let state = DaemonState::new_shared(
            current_euid(),
            socket_path.clone(),
            ExecutionContext::BootedAndroid,
            auth_cfg,
            Box::new(DefaultGuiLauncher::default()),
        );
        if manage_legacy_root_paths {
            let env = state.session_env.lock().expect("session_env lock");
            let _ = init_or_load_ephemeral_state(
                &sys,
                env.as_ref(),
                entry_stage,
                Path::new(EPHEMERAL_SESSION_STATE_PATH),
            );
        }

        #[cfg(target_os = "linux")]
        let mut trigger_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
        #[cfg(target_os = "linux")]
        let mut active_trigger_socket: Option<String> = None;
        #[cfg(target_os = "linux")]
        if !once {
            if !has_android_init_socket {
                patch_live_selinux_trigger_policy();
            }
            if state.euid == 0 && (!has_android_init_socket || has_aura_su_lkm) {
                bootstrap_and_verify_uapi(&state, &sys);
                {
                    let pol = crate::daemon_su_prompt::SuPromptPolicyFile::load_or_default(
                        &sys,
                        Path::new(crate::daemon_su_prompt::SU_PROMPT_CONFIG_PATH),
                    );
                    let pkg_list = sys
                        .read_to_string(Path::new("/data/system/packages.list"))
                        .unwrap_or_default();
                    let kcfg = pol.to_kernel_config(&pkg_list);
                    *state
                        .prompt_state
                        .policy
                        .lock()
                        .expect("prompt policy lock") = pol;
                    let _ = state.with_uapi(&sys, |t| t.set_prompt_config(&kcfg));
                }
                {
                    let st_ev = Arc::clone(&state);
                    std::thread::spawn(move || {
                        let trust = st_ev.current_uapi_trust_mode();
                        let Ok(mut ev_sock) = aura_su::NetlinkTransport::connect(trust, None)
                        else {
                            return;
                        };
                        if ev_sock.subscribe_prompt_events().is_err() {
                            return;
                        }
                        ev_sock.set_recv_timeout_secs(1);
                        let mut pkg_list_mtime = fs::metadata("/data/system/packages.list")
                            .and_then(|m| m.modified())
                            .ok();
                        let mut sync_ticks: u32 = 0;
                        while !STOP_DAEMON.load(Ordering::Relaxed) {
                            sync_ticks = sync_ticks.wrapping_add(1);
                            if sync_ticks.is_multiple_of(5) {
                                let cur_mtime = fs::metadata("/data/system/packages.list")
                                    .and_then(|m| m.modified())
                                    .ok();
                                if cur_mtime.is_some() && cur_mtime != pkg_list_mtime {
                                    pkg_list_mtime = cur_mtime;
                                    let sync_sys = RealSys;
                                    let pkg_list = sync_sys
                                        .read_to_string(Path::new("/data/system/packages.list"))
                                        .unwrap_or_default();
                                    let pol = st_ev
                                        .prompt_state
                                        .policy
                                        .lock()
                                        .expect("prompt policy lock")
                                        .clone();
                                    let kcfg = pol.to_kernel_config(&pkg_list);
                                    let _ =
                                        st_ev.with_uapi(&sync_sys, |t| t.set_prompt_config(&kcfg));
                                }
                            }
                            let Ok(Some(req)) = ev_sock.recv_prompt_event() else {
                                continue;
                            };
                            let ev_sys = RealSys;
                            let pkg_list = ev_sys
                                .read_to_string(Path::new("/data/system/packages.list"))
                                .unwrap_or_default();
                            let (pkg, label) = crate::daemon_su_prompt::resolve_package_and_label(
                                &pkg_list, req.uid,
                            );
                            if !crate::daemon_su_prompt::is_screen_unlocked_and_awake() {
                                let deny = aura_su::SuPromptDecision {
                                    request_id: req.request_id,
                                    decision: aura_su::PromptDecisionKind::DenyOnce,
                                    roles: 0,
                                    flags: 0,
                                    ttl_secs: 0,
                                };
                                let _ =
                                    st_ev.with_uapi(&ev_sys, |t| t.submit_prompt_decision(&deny));
                                st_ev
                                    .prompt_state
                                    .record_missed(&req, pkg, "screen locked/asleep");
                                continue;
                            }
                            let timeout_secs = st_ev
                                .prompt_state
                                .policy
                                .lock()
                                .expect("prompt policy lock")
                                .timeout_secs;
                            st_ev
                                .prompt_state
                                .set_active_prompt(aura_core::PendingSuPromptUi {
                                    request_id: req.request_id,
                                    uid: req.uid,
                                    pid: req.pid,
                                    package_name: pkg,
                                    app_label: label,
                                    comm: req.comm,
                                    argv_preview: req.argv_preview,
                                    timeout_secs,
                                    remaining_secs: timeout_secs,
                                });
                            let _ = st_ev.gui_launcher.launch_prompt_modal(req.request_id);
                        }
                    });
                }
                #[cfg(feature = "full")]
                {
                    let tune_state_arc = Arc::clone(&state);
                    std::thread::spawn(move || {
                        tune_state_arc
                            .tune_state
                            .lock()
                            .expect("tune_state lock")
                            .apply_boot_default();
                    });
                }
                crate::oem_unlock_guard::spawn_vault_oem_unlock_watchdog(
                    Arc::clone(&state),
                    &STOP_DAEMON,
                );
            }
            if !using_primary_init_socket
                && (!has_android_init_socket || has_aura_su_lkm)
                && let Some(handle) = spawn_abstract_trigger_listener(Arc::clone(&state))
            {
                active_trigger_socket = Some(state.current_auth_config().socket_name);
                trigger_handles.push(handle);
            }
            if let Some(fd) = secondary_init_fd {
                trigger_handles.push(spawn_android_init_socket_listener(Arc::clone(&state), fd));
            }
        }

        println!(
            "aurad listening on {} (euid={})",
            socket_path.display(),
            state.euid
        );

        #[cfg(all(target_os = "linux", feature = "full"))]
        let mut last_tune_poll = std::time::Instant::now();
        #[cfg(target_os = "linux")]
        let mut last_trigger_poll = std::time::Instant::now()
            .checked_sub(Duration::from_secs(5))
            .unwrap_or_else(std::time::Instant::now);
        #[cfg(target_os = "linux")]
        let mut trigger_boot_checked = false;

        while !STOP_DAEMON.load(Ordering::SeqCst) {
            #[cfg(all(target_os = "linux", feature = "full"))]
            if !once && state.euid == 0 && last_tune_poll.elapsed() >= Duration::from_secs(2) {
                last_tune_poll = std::time::Instant::now();
                state
                    .tune_state
                    .lock()
                    .expect("tune_state lock")
                    .poll_auto_switch_tick();
            }
            #[cfg(target_os = "linux")]
            if !once
                && state.euid == 0
                && (!has_android_init_socket || has_aura_su_lkm)
                && last_trigger_poll.elapsed() >= Duration::from_secs(5)
            {
                last_trigger_poll = std::time::Instant::now();
                sync_trigger_launcher(
                    &state,
                    &sys,
                    &mut active_trigger_socket,
                    &mut trigger_handles,
                    &mut trigger_boot_checked,
                );
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    handle_client_stream(&state, &sys, stream);
                    if once {
                        break;
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => {
                    if STOP_DAEMON.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }

        #[cfg(target_os = "linux")]
        for handle in trigger_handles {
            let _ = handle.join();
        }

        // Android `init` owns `/dev/socket/aurad`; only unlink filesystem sockets we bound ourselves.
        if !using_primary_init_socket {
            let _ = fs::remove_file(&socket_path);
            let _ = fs::remove_file(pid_path);
        }
        Ok(())
    }
}

#[cfg(unix)]
pub use unix_server::run_daemon;

#[cfg(not(unix))]
pub fn run_daemon(_args: &[String]) -> Result<(), String> {
    Err("`aura daemon` requires Linux/Android Unix-domain sockets".into())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aura_pkg::sha256_hex;
    use aura_su::FsOps;
    use aura_su::{CommandOutput, MockSys, build_test_v2_signed_apk};

    use super::*;

    struct MockGuiLauncher {
        launches: Arc<AtomicUsize>,
    }

    impl GuiLauncher for MockGuiLauncher {
        fn launch_surface_control_gui(&self) -> Result<(), String> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn daemon_state_authenticates_enforces_stub_opengui_only_and_debounces() {
        let cert_der = b"\x30\x82\x01\x00DAEMON_TEST_CERT";
        let pin = sha256_hex(cert_der);
        let apk = build_test_v2_signed_apk(cert_der);
        let apk_path = "/data/adb/modules/aura/system/app/AuraTrigger/AuraTrigger.apk";

        let sys = MockSys::new()
            .with_file(
                "/data/system/packages.list",
                "dev.ice.aura.trigger 10123 0 /data/user/0/dev.ice.aura.trigger default\n\
                 com.untrusted.other 10444 0 /data/user/0/com.untrusted.other default\n",
            )
            .with_file(apk_path, apk)
            .with_command("magisk", &["-v"], CommandOutput::ok("28.1:MAGISK"))
            .with_command("magisk", &["-V"], CommandOutput::ok("28100"))
            .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
            .with_file("/proc/version", "Linux version 6.1.75-android14-11-g123");

        let launches = Arc::new(AtomicUsize::new(0));
        let daemon = DaemonState::new(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig {
                expected_package: aura_su::AURA_TRIGGER_PACKAGE.into(),
                pinned_cert_sha256: Some(pin),
                socket_name: aura_su::AURAD_TRIGGER_ABSTRACT_NAME.into(),
            },
            Box::new(MockGuiLauncher {
                launches: Arc::clone(&launches),
            }),
        );

        // Unauthorized UID rejected at authenticate()
        assert!(
            daemon
                .authenticate(&sys, PeerCredentials::new(100, 10444, 10444),)
                .is_err()
        );

        // Root peer succeeds with Ping + GetSettingsSchema
        let root_role = daemon
            .authenticate(&sys, PeerCredentials::new(200, 0, 0))
            .unwrap();
        assert_eq!(root_role, PeerRole::RootUid0);
        assert!(matches!(
            daemon.handle_request(&sys, root_role, IpcRequest::Ping),
            IpcResponse::Ok { .. }
        ));
        assert!(matches!(
            daemon.handle_request(
                &sys,
                root_role,
                IpcRequest::GetSettingsSchema {
                    context: ExecutionContext::BootedAndroid,
                },
            ),
            IpcResponse::Ok { .. }
        ));

        // AuraTrigger peer succeeds ONLY with OpenGui (and second immediate call is debounced)
        let trigger_role = daemon
            .authenticate(&sys, PeerCredentials::new(300, 10123, 10123))
            .unwrap();
        assert_eq!(trigger_role, PeerRole::AuraTriggerOpenGuiOnly);

        let first = daemon.handle_request(&sys, trigger_role, IpcRequest::OpenGui);
        assert_eq!(
            first,
            IpcResponse::ok(serde_json::json!({ "launched": true, "debounced": false }))
        );
        let second = daemon.handle_request(&sys, trigger_role, IpcRequest::OpenGui);
        assert_eq!(
            second,
            IpcResponse::ok(serde_json::json!({ "launched": false, "debounced": true }))
        );
        assert_eq!(launches.load(Ordering::SeqCst), 1);

        // Privileged opcode from AuraTrigger must return EACCES
        let denied = daemon.handle_request(
            &sys,
            trigger_role,
            IpcRequest::RunTakeover {
                dry_run: false,
                replace_legacy_managers: false,
            },
        );
        assert!(matches!(
            denied,
            IpcResponse::Err { ref code, .. } if code == "EACCES"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_roundtrip_with_real_so_peercred() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("aura_daemon_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("aurad.sock");

        let listener = UnixListener::bind(&sock).unwrap();
        let sock_clone = sock.clone();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let env: aura_su::IpcEnvelope<IpcRequest> = aura_su::read_frame(&mut stream).unwrap();
            assert_eq!(env.payload, IpcRequest::Ping);
            let resp = aura_su::IpcEnvelope::new(
                env.request_id,
                IpcResponse::ok(serde_json::json!({ "pong": true, "euid": 0 })),
            );
            aura_su::write_frame(&mut stream, &resp).unwrap();
        });

        let client = IpcClient::new(&sock_clone);
        let resp = client.ping().unwrap();
        assert!(matches!(resp, IpcResponse::Ok { .. }));
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_handles_inspect_boot_target_and_enforces_apatch_boot_only() {
        use aura_core::{RootFamily, RootVariant};

        let sys = MockSys::new()
            .with_command("getprop", &["ro.boot.slot_suffix"], CommandOutput::ok("_a"))
            .with_command("uname", &["-m"], CommandOutput::ok("aarch64"))
            .with_command(
                "uname",
                &["-r"],
                CommandOutput::ok("6.1.124-android14-11-g1234"),
            )
            .with_file("/dev/block/by-name/boot_a", vec![0xAAu8; 4096])
            .with_file("/dev/block/by-name/init_boot_a", vec![0xBBu8; 4096]);

        let daemon = DaemonState::new(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig::default(),
            Box::new(MockGuiLauncher {
                launches: Arc::new(AtomicUsize::new(0)),
            }),
        );

        let inspect = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::InspectBootTarget {
                method: RootFamily::APatch,
                slot: None,
            },
        );
        match inspect {
            IpcResponse::Ok { data } => {
                assert_eq!(data["partition_name"], "boot_a");
            }
            other => panic!("expected Ok from InspectBootTarget, got {other:?}"),
        }

        let rejected = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::PatchBootImage {
                method: RootFamily::APatch,
                variant: RootVariant::APatch,
                input_image: Some("/tmp/init_boot_a.img".into()),
                target_slot: None,
                superkey: Some("AuraRootKey99".into()),
                kpm_paths: Vec::new(),
                allow_ors_handover: false,
            },
        );
        assert!(matches!(
            rejected,
            IpcResponse::Err { ref code, .. } if code == "BOOT_PATCH_ERROR"
        ));
    }

    #[cfg(feature = "full")]
    #[test]
    fn daemon_webui_control_starts_loopback_rotates_token_and_stops_cleanly() {
        use std::io::{Read, Write};
        use std::net::TcpStream;

        struct MockDaemonDispatcher {
            daemon: Arc<DaemonState>,
            sys: Arc<MockSys>,
        }

        impl RpcDispatcher for MockDaemonDispatcher {
            fn dispatch(&self, req: IpcRequest) -> IpcResponse {
                self.daemon
                    .handle_request(self.sys.as_ref(), PeerRole::RootUid0, req)
            }
        }

        let sys = Arc::new(
            MockSys::new()
                .with_command("magisk", &["-v"], CommandOutput::ok("28.1:MAGISK"))
                .with_command("magisk", &["-V"], CommandOutput::ok("28100")),
        );
        let daemon = DaemonState::new_shared(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig::default(),
            Box::new(MockGuiLauncher {
                launches: Arc::new(AtomicUsize::new(0)),
            }),
        );
        daemon.set_webui_dispatcher(Arc::new(MockDaemonDispatcher {
            daemon: Arc::clone(&daemon),
            sys: Arc::clone(&sys),
        }));

        // Default OFF
        let st0 = daemon.handle_request(
            sys.as_ref(),
            PeerRole::RootUid0,
            IpcRequest::WebUiControl {
                action: "status".into(),
                port: None,
            },
        );
        match st0 {
            IpcResponse::Ok { data } => assert_eq!(data["enabled"], false),
            other => panic!("expected Ok status, got {other:?}"),
        }

        // Start on ephemeral loopback port 0
        let started = daemon.handle_request(
            sys.as_ref(),
            PeerRole::RootUid0,
            IpcRequest::WebUiControl {
                action: "start".into(),
                port: Some(0),
            },
        );
        let bound_port = match started {
            IpcResponse::Ok { data } => {
                assert_eq!(data["enabled"], true);
                data["port"].as_u64().unwrap() as u16
            }
            other => panic!("expected Ok start, got {other:?}"),
        };
        let tok1 = sys
            .read_to_string(Path::new(WEBUI_TOKEN_PATH))
            .expect("webui token written with 0600");
        assert_eq!(
            sys.get_permissions_mode(Path::new(WEBUI_TOKEN_PATH))
                .unwrap(),
            0o600
        );

        // Live HTTP RPC roundtrip -> Ping via DaemonState
        let body = r#"{"op":"ping"}"#;
        let req = format!(
            "POST /api/v1/rpc HTTP/1.1\r\n\
             Host: 127.0.0.1:{bound_port}\r\n\
             Origin: http://127.0.0.1:{bound_port}\r\n\
             Authorization: Bearer {tok1}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        let mut s = TcpStream::connect(("127.0.0.1", bound_port)).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut resp_raw = String::new();
        s.read_to_string(&mut resp_raw).unwrap();
        assert!(resp_raw.starts_with("HTTP/1.1 200 OK"));
        assert!(resp_raw.contains(r#""pong":true"#));

        // Rotate token -> old token rejected, new token accepted
        let rot = daemon.handle_request(
            sys.as_ref(),
            PeerRole::RootUid0,
            IpcRequest::WebUiControl {
                action: "rotate_token".into(),
                port: None,
            },
        );
        assert!(matches!(rot, IpcResponse::Ok { .. }));
        let tok2 = sys.read_to_string(Path::new(WEBUI_TOKEN_PATH)).unwrap();
        assert_ne!(tok1, tok2);

        let mut s_old = TcpStream::connect(("127.0.0.1", bound_port)).unwrap();
        s_old.write_all(req.as_bytes()).unwrap();
        let mut resp_old = String::new();
        s_old.read_to_string(&mut resp_old).unwrap();
        assert!(resp_old.starts_with("HTTP/1.1 401 Unauthorized"));

        // Stop WebUI
        let stopped = daemon.handle_request(
            sys.as_ref(),
            PeerRole::RootUid0,
            IpcRequest::WebUiControl {
                action: "stop".into(),
                port: None,
            },
        );
        match stopped {
            IpcResponse::Ok { data } => assert_eq!(data["enabled"], false),
            other => panic!("expected Ok stop, got {other:?}"),
        }

        // CustomRecovery rejects WebUI start with BOOTMODE_ONLY
        let rec_daemon = DaemonState::new_shared(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::CustomRecovery,
            TriggerAuthConfig::default(),
            Box::new(MockGuiLauncher {
                launches: Arc::new(AtomicUsize::new(0)),
            }),
        );
        let rec_resp = rec_daemon.handle_request(
            sys.as_ref(),
            PeerRole::RootUid0,
            IpcRequest::WebUiControl {
                action: "start".into(),
                port: Some(0),
            },
        );
        assert!(matches!(
            rec_resp,
            IpcResponse::Err { ref code, .. } if code == "BOOTMODE_ONLY"
        ));
    }

    #[test]
    fn daemon_seamless_ipc_enforces_stub_eacces_signs_handoff_and_records_audit() {
        let sys = aura_su::MockSys::new();
        let daemon = DaemonState::new_shared(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig::default(),
            Box::new(MockGuiLauncher {
                launches: Arc::new(AtomicUsize::new(0)),
            }),
        );

        // AuraTrigger stub must be denied on ALL seamless opcodes!
        for req in [
            IpcRequest::GetSeamlessStatus,
            IpcRequest::SetStrictMode { enabled: true },
            IpcRequest::ReadAuditLog { limit: 10 },
            IpcRequest::PrepareSeamlessHandoff {
                target_tier: aura_core::SeamlessTier::NativeRecovery,
                checkpoint: aura_core::KineticCheckpoint {
                    chapter_id: 1,
                    t_phase_ms: 1000,
                    chapter_offset: 0,
                    target_tier: aura_core::SeamlessTier::NativeRecovery,
                    nonce: 0,
                },
                queue: aura_su::OfflineQueue::new(vec![]),
                confirm_token_digest: None,
            },
        ] {
            let denied = daemon.handle_request(&sys, PeerRole::AuraTriggerOpenGuiOnly, req);
            assert!(matches!(
                denied,
                IpcResponse::Err { ref code, .. } if code == "EACCES"
            ));
        }

        // RootFull enables Strict Mode and checks audit log
        let strict_resp = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::SetStrictMode { enabled: true },
        );
        match strict_resp {
            IpcResponse::Ok { data } => assert_eq!(data["strict_mode"], true),
            other => panic!("expected Ok strict_mode, got {other:?}"),
        }

        // RootFull prepares signed handoff (Path B forced to Path C under Strict Mode!)
        let queue = aura_su::OfflineQueue::new(vec![aura_su::OfflineJob {
            id: "j1".into(),
            job: aura_su::OfflineJobKind::DisableModule {
                module_id: "demo_mod".into(),
            },
        }]);
        let ho_resp = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::PrepareSeamlessHandoff {
                target_tier: aura_core::SeamlessTier::RamSoftRecovery,
                checkpoint: aura_core::KineticCheckpoint {
                    chapter_id: 3,
                    t_phase_ms: 2500,
                    chapter_offset: 0,
                    target_tier: aura_core::SeamlessTier::RamSoftRecovery,
                    nonce: 0,
                },
                queue,
                confirm_token_digest: None,
            },
        );
        match ho_resp {
            IpcResponse::Ok { data } => {
                assert_eq!(data["payload"]["target_tier"], "native_recovery");
                assert_eq!(data["payload"]["nonce"], 1);
            }
            other => panic!("expected Ok handoff, got {other:?}"),
        }

        // Audit log contains both strict_mode_changed and handoff_created
        let audit = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::ReadAuditLog { limit: 10 },
        );
        match audit {
            IpcResponse::Ok { data } => {
                let arr = data.as_array().expect("audit array");
                assert!(arr.len() >= 2);
            }
            other => panic!("expected Ok audit, got {other:?}"),
        }
    }

    #[test]
    fn ipc_rejects_aura_trigger_uid_for_soft_reboot_and_session_ops() {
        let sys = aura_su::MockSys::new();
        let daemon = DaemonState::new_shared(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig::default(),
            Box::new(MockGuiLauncher {
                launches: Arc::new(AtomicUsize::new(0)),
            }),
        );
        daemon.set_session_backends(
            Box::new(
                aura_su::MockSessionEnv::new()
                    .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
                    .with_env("KSU_LATE_LOAD", "1")
                    .with_boot_id("boot-id-ipc")
                    .with_zygote_ticks(800, 1200),
            ),
            Box::new(aura_su::MockSoftRebootExecutor::without_ksud()),
        );

        for req in [
            IpcRequest::GetSessionStatus,
            IpcRequest::TriggerSoftReboot {
                reason: "spoofed".into(),
                require_preserve_root: true,
            },
        ] {
            let resp = daemon.handle_request(&sys, PeerRole::AuraTriggerOpenGuiOnly, req);
            assert!(
                matches!(resp, IpcResponse::Err { ref code, .. } if code == "EACCES"),
                "AuraTrigger must be denied with EACCES, got {resp:?}"
            );
        }

        // uid == 0 (RootFull) is allowed to read session status
        let ok = daemon.handle_request(&sys, PeerRole::RootUid0, IpcRequest::GetSessionStatus);
        match ok {
            IpcResponse::Ok { data } => {
                assert_eq!(data["probe"]["session_mode"], "temporary_root_locked_bl");
                assert_eq!(data["runtime"]["write_guard_active"], true);
            }
            other => panic!("expected Ok session status, got {other:?}"),
        }

        // uid == 0 with missing ksud and require_preserve_root=true MUST return SOFT_REBOOT_UNAVAILABLE
        let blocked = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::TriggerSoftReboot {
                reason: "sync".into(),
                require_preserve_root: true,
            },
        );
        assert!(
            matches!(blocked, IpcResponse::Err { ref code, .. } if code == "SOFT_REBOOT_UNAVAILABLE"),
            "expected SOFT_REBOOT_UNAVAILABLE, got {blocked:?}"
        );
    }

    #[test]
    fn soft_reboot_stops_active_gui_only_when_executable_and_passes_peer_pid() {
        struct RecordingGuiLauncher {
            stop_calls: Arc<Mutex<Vec<Option<u32>>>>,
        }

        impl GuiLauncher for RecordingGuiLauncher {
            fn launch_surface_control_gui(&self) -> Result<(), String> {
                Ok(())
            }

            fn stop_active_gui_except(&self, except_pid: Option<u32>) {
                self.stop_calls
                    .lock()
                    .expect("stop_calls lock")
                    .push(except_pid);
            }
        }

        let sys = aura_su::MockSys::new();
        let stop_calls = Arc::new(Mutex::new(Vec::new()));
        let daemon = DaemonState::new_shared(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig::default(),
            Box::new(RecordingGuiLauncher {
                stop_calls: Arc::clone(&stop_calls),
            }),
        );
        daemon.set_session_backends(
            Box::new(
                aura_su::MockSessionEnv::new()
                    .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
                    .with_env("KSU_LATE_LOAD", "1")
                    .with_boot_id("boot-id-gui-stop")
                    .with_zygote_ticks(800, 1200),
            ),
            Box::new(aura_su::MockSoftRebootExecutor::without_ksud()),
        );

        let blocked = daemon.handle_request_with_peer(
            &sys,
            PeerRole::RootUid0,
            Some(4242),
            IpcRequest::TriggerSoftReboot {
                reason: "blocked_test".into(),
                require_preserve_root: true,
            },
        );
        assert!(
            matches!(blocked, IpcResponse::Err { ref code, .. } if code == "SOFT_REBOOT_UNAVAILABLE"),
            "expected SOFT_REBOOT_UNAVAILABLE, got {blocked:?}"
        );
        assert!(
            stop_calls.lock().unwrap().is_empty(),
            "stop_active_gui_except must NOT run when soft-reboot is blocked"
        );

        daemon.set_session_backends(
            Box::new(
                aura_su::MockSessionEnv::new()
                    .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green")
                    .with_env("KSU_LATE_LOAD", "1")
                    .with_boot_id("boot-id-gui-stop")
                    .with_zygote_ticks(800, 1200),
            ),
            Box::new(aura_su::MockSoftRebootExecutor::with_ksud("/data/adb/ksud")),
        );

        let ok = daemon.handle_request_with_peer(
            &sys,
            PeerRole::RootUid0,
            Some(4242),
            IpcRequest::TriggerSoftReboot {
                reason: "gui_soft_reboot".into(),
                require_preserve_root: true,
            },
        );
        assert!(
            matches!(ok, IpcResponse::Ok { .. }),
            "expected Ok soft-reboot, got {ok:?}"
        );
        assert_eq!(stop_calls.lock().unwrap().as_slice(), &[Some(4242)]);
    }

    #[test]
    fn daemon_uapi_ipc_enforces_stub_eacces_and_runs_full_mock_lifecycle() {
        let sys = aura_su::MockSys::new();
        let daemon = DaemonState::new(
            0,
            PathBuf::from("/tmp/aura-uapi-test.sock"),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig::default(),
            Box::new(MockGuiLauncher {
                launches: Arc::new(AtomicUsize::new(0)),
            }),
        );

        // Stub peer is strictly locked to OpenGui on every UAPI IPC request.
        for req in [
            IpcRequest::UapiStatus,
            IpcRequest::UapiGrantUid {
                spec: aura_su::GrantSpec {
                    uid: 10200,
                    roles: aura_su::ROLE_SYSFS_HARDWARE,
                    flags: 0,
                    ttl_secs: 0,
                    hardware_gate_confirmed: false,
                    landlock_paths: vec![],
                },
            },
            IpcRequest::UapiVfsCommit,
            IpcRequest::UapiFrpGuardSet {
                enabled: false,
                hardware_gate_confirmed: false,
            },
            IpcRequest::UapiStealthSet {
                config: aura_su::StealthConfig::default(),
            },
        ] {
            let denied = daemon.handle_request(&sys, PeerRole::AuraTriggerOpenGuiOnly, req);
            assert!(
                matches!(denied, IpcResponse::Err { ref code, .. } if code == "EACCES"),
                "expected EACCES for stub peer, got {denied:?}"
            );
        }

        // Inject deterministic Ed25519 key + MockKernelUapi (AuraVault mode).
        let key_path = PathBuf::from("/data/adb/aura/su.key");
        let (_, pk) =
            aura_su::load_or_create_su_key(&sys, &key_path, None, Some([0x33u8; 32])).unwrap();
        let mock = aura_su::MockKernelUapi::from_pubkey_bytes(
            &pk,
            "android16-6.12",
            aura_su::TrustMode::AuraVault,
        )
        .unwrap();
        daemon.set_uapi_transport(Box::new(mock), key_path, [0x55u8; 32]);

        // Unauthenticated status honestly reports connected=true, authenticated=false.
        let status = daemon.handle_request(&sys, PeerRole::RootUid0, IpcRequest::UapiStatus);
        assert!(matches!(status, IpcResponse::Ok { ref data } if data["connected"] == true));

        // ROLE_FULL_ROOT without hardware gate fails closed.
        let bad_grant = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::UapiGrantUid {
                spec: aura_su::GrantSpec {
                    uid: 10300,
                    roles: aura_su::ROLE_FULL_ROOT,
                    flags: 0,
                    ttl_secs: 0,
                    hardware_gate_confirmed: false,
                    landlock_paths: vec![],
                },
            },
        );
        assert!(
            matches!(bad_grant, IpcResponse::Err { ref code, .. } if code == "HARDWARE_GATE_REQUIRED")
        );

        // Confirmed grant succeeds and revokes cleanly.
        let ok_grant = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::UapiGrantUid {
                spec: aura_su::GrantSpec {
                    uid: 10300,
                    roles: aura_su::ROLE_FULL_ROOT,
                    flags: 0,
                    ttl_secs: 0,
                    hardware_gate_confirmed: true,
                    landlock_paths: vec![],
                },
            },
        );
        assert!(matches!(ok_grant, IpcResponse::Ok { .. }));
        let revoked = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::UapiRevokeUid { uid: 10300 },
        );
        assert!(matches!(revoked, IpcResponse::Ok { .. }));

        // VFS stage -> list -> commit -> delete -> commit.
        let rule = aura_su::VfsRuleSpec {
            rule_id: 1,
            op: aura_su::VfsOp::Replace,
            scope: aura_su::VfsScope::System,
            target_path: "/vendor/etc/mixer_paths.xml".into(),
            backing_path: Some("/data/adb/aura/vfs/mixer.xml".into()),
            target_uids: vec![],
            selinux_ctx: "u:object_r:vendor_configs_file:s0".into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
        };
        assert!(matches!(
            daemon.handle_request(
                &sys,
                PeerRole::RootUid0,
                IpcRequest::UapiVfsRuleAdd { rule }
            ),
            IpcResponse::Ok { .. }
        ));
        let committed = daemon.handle_request(&sys, PeerRole::RootUid0, IpcRequest::UapiVfsCommit);
        assert!(matches!(committed, IpcResponse::Ok { ref data } if data["active_vfs_rules"] == 1));
        let listed = daemon.handle_request(&sys, PeerRole::RootUid0, IpcRequest::UapiVfsList);
        assert!(
            matches!(listed, IpcResponse::Ok { ref data } if data["staged_rules"].as_array().unwrap().len() == 1)
        );
        assert!(matches!(
            daemon.handle_request(
                &sys,
                PeerRole::RootUid0,
                IpcRequest::UapiVfsRuleDel { rule_id: 1 }
            ),
            IpcResponse::Ok { .. }
        ));
        let cleared = daemon.handle_request(&sys, PeerRole::RootUid0, IpcRequest::UapiVfsCommit);
        assert!(matches!(cleared, IpcResponse::Ok { ref data } if data["active_vfs_rules"] == 0));

        // FRP guard locked under AuraVault without hardware gate.
        let frp_blocked = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::UapiFrpGuardSet {
                enabled: false,
                hardware_gate_confirmed: false,
            },
        );
        assert!(
            matches!(frp_blocked, IpcResponse::Err { ref code, .. } if code == "FRP_GUARD_LOCKED")
        );
        let frp_ok = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::UapiFrpGuardSet {
                enabled: false,
                hardware_gate_confirmed: true,
            },
        );
        assert!(matches!(frp_ok, IpcResponse::Ok { ref data } if data["enabled"] == false));

        // Stealth config roundtrip.
        let stealth_cfg = aura_su::StealthConfig {
            mask_cmdline: true,
            hide_proc_modules: false,
            filter_mountinfo_zero_touch: true,
        };
        assert!(matches!(
            daemon.handle_request(
                &sys,
                PeerRole::RootUid0,
                IpcRequest::UapiStealthSet {
                    config: stealth_cfg.clone()
                }
            ),
            IpcResponse::Ok { .. }
        ));
        let got = daemon.handle_request(&sys, PeerRole::RootUid0, IpcRequest::UapiStealthGet);
        assert!(matches!(got, IpcResponse::Ok { ref data } if data["hide_proc_modules"] == false));

        // Automatic FRP-Write-Guard activation under split AVB Yellow (cmdline locked=1 + bootconfig yellow).
        daemon.set_session_backends(
            Box::new(
                aura_su::MockSessionEnv::new()
                    .with_cmdline("androidboot.flash.locked=1")
                    .with_file(
                        "/proc/bootconfig",
                        "androidboot.verifiedbootstate = \"yellow\"\nandroidboot.vbmeta.device_state = \"locked\"\n",
                    ),
            ),
            Box::new(aura_su::MockSoftRebootExecutor::default()),
        );
        assert_eq!(
            daemon.current_uapi_trust_mode(),
            aura_su::TrustMode::AuraVault
        );
        let frp_state = daemon.ensure_aura_vault_frp_guard(&sys).unwrap().unwrap();
        assert!(frp_state.enabled);
        let status_after = daemon.handle_request(&sys, PeerRole::RootUid0, IpcRequest::UapiStatus);
        assert!(matches!(
            status_after,
            IpcResponse::Ok { ref data } if data["info"]["frp_guard_active"] == true
        ));

        // Phase 6 P2: Grant management + Hardware-Gate + TriggerOpenGuiOnly denial
        for denied in [
            IpcRequest::ListGrantApps,
            IpcRequest::RevokeAppGrant { uid: 10309 },
            IpcRequest::TuneGetStatus,
            IpcRequest::TuneSetAutoSwitch { enabled: true },
        ] {
            assert!(matches!(
                daemon.handle_request(&sys, PeerRole::AuraTriggerOpenGuiOnly, denied),
                IpcResponse::Err { ref code, .. } if code == "EACCES"
            ));
        }

        let grant_denied = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::SetAppGrant {
                spec: aura_su::GrantSpec {
                    uid: 10309,
                    roles: aura_su::ROLE_FULL_ROOT,
                    flags: aura_su::FLAG_EXPOSE_LEGACY_SU_SHIM,
                    ttl_secs: 0,
                    hardware_gate_confirmed: false,
                    landlock_paths: Vec::new(),
                },
                package_name: Some("org.adaway".into()),
            },
        );
        assert!(
            matches!(grant_denied, IpcResponse::Err { ref code, .. } if code == "HARDWARE_GATE_REQUIRED")
        );

        let grant_ok = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::SetAppGrant {
                spec: aura_su::GrantSpec {
                    uid: 10309,
                    roles: aura_su::ROLE_FULL_ROOT,
                    flags: aura_su::FLAG_EXPOSE_LEGACY_SU_SHIM,
                    ttl_secs: 0,
                    hardware_gate_confirmed: true,
                    landlock_paths: Vec::new(),
                },
                package_name: Some("org.adaway".into()),
            },
        );
        assert!(matches!(grant_ok, IpcResponse::Ok { ref data } if data["granted"] == true));
        assert!(sys.exists(Path::new("/data/adb/aura/grants.toml")));

        let apps = daemon.handle_request(&sys, PeerRole::RootUid0, IpcRequest::ListGrantApps);
        assert!(matches!(apps, IpcResponse::Ok { ref data } if data["connected"] == true));

        let rev = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::RevokeAppGrant { uid: 10309 },
        );
        assert!(matches!(rev, IpcResponse::Ok { ref data } if data["revoked"] == true));
    }

    #[cfg(feature = "full")]
    #[test]
    fn daemon_tune_ipc_status_apply_autoswitch_and_app_profile_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("aura_daemon_tune_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg_path = dir.join("tune-profiles.toml");

        let sys = MockSys::new();
        let launches = Arc::new(AtomicUsize::new(0));
        let daemon = DaemonState::new(
            0,
            PathBuf::from(AURAD_SOCKET_PATH),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig::default(),
            Box::new(MockGuiLauncher {
                launches: Arc::clone(&launches),
            }),
        );
        daemon.set_tune_config_path(cfg_path.clone());

        let status = daemon.handle_request(&sys, PeerRole::RootUid0, IpcRequest::TuneGetStatus);
        assert!(matches!(status, IpcResponse::Ok { ref data } if data["live_probed"] == true));

        let apply = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::TuneApplyProfile {
                profile: "gaming".into(),
                dry_run: true,
            },
        );
        assert!(matches!(apply, IpcResponse::Ok { ref data } if data["report"]["dry_run"] == true));

        let auto_on = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::TuneSetAutoSwitch { enabled: true },
        );
        assert!(
            matches!(auto_on, IpcResponse::Ok { ref data } if data["auto_switch_enabled"] == true)
        );

        let set_app = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::TuneSetAppProfile {
                package_name: "com.miHoYo.GenshinImpact".into(),
                profile: Some("gaming".into()),
            },
        );
        assert!(
            matches!(set_app, IpcResponse::Ok { ref data } if data["app_profiles"]["com.miHoYo.GenshinImpact"] == "gaming")
        );
        assert!(cfg_path.is_file());

        let bad_pkg = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::TuneSetAppProfile {
                package_name: "../evil".into(),
                profile: Some("gaming".into()),
            },
        );
        assert!(matches!(bad_pkg, IpcResponse::Err { ref code, .. } if code == "INVALID_PACKAGE"));

        let clear_app = daemon.handle_request(
            &sys,
            PeerRole::RootUid0,
            IpcRequest::TuneSetAppProfile {
                package_name: "com.miHoYo.GenshinImpact".into(),
                profile: None,
            },
        );
        assert!(
            matches!(clear_app, IpcResponse::Ok { ref data } if data["app_profiles"].get("com.miHoYo.GenshinImpact").is_none())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trigger_auth_config_hot_reload_keeps_opengui_only_guard() {
        let initial_pkg = "com.initial0.aaa111";
        let initial_cert = "11".repeat(32);
        let updated_pkg = "com.updated1.bbb222";
        let updated_cert = "22".repeat(32);
        let apk_initial = "/data/app/initial/base.apk";
        let apk_updated = "/data/app/updated/base.apk";

        let sys = MockSys::new()
            .with_file(
                "/data/system/packages.list",
                format!("{initial_pkg} 10401 0 /data/user/0/{initial_pkg} default\n{updated_pkg} 10402 0 /data/user/0/{updated_pkg} default\n"),
            )
            .with_file(apk_initial, b"dummy")
            .with_file(apk_updated, b"dummy")
            .with_command(
                "pm",
                &["path", initial_pkg],
                CommandOutput::ok(format!("package:{apk_initial}\n")),
            )
            .with_command(
                "pm",
                &["path", updated_pkg],
                CommandOutput::ok(format!("package:{apk_updated}\n")),
            );

        let daemon = DaemonState::new(
            0,
            PathBuf::from("/tmp/test-hot-reload.sock"),
            ExecutionContext::BootedAndroid,
            TriggerAuthConfig {
                expected_package: initial_pkg.into(),
                pinned_cert_sha256: Some(initial_cert.clone()),
                socket_name: "sockinitial1".into(),
            },
            Box::new(MockGuiLauncher {
                launches: Arc::new(AtomicUsize::new(0)),
            }),
        );

        let new_auth = TriggerAuthConfig {
            expected_package: updated_pkg.into(),
            pinned_cert_sha256: Some(updated_cert.clone()),
            socket_name: "sockupdated2".into(),
        };
        daemon.update_auth_config(new_auth.clone());

        assert_eq!(daemon.current_auth_config(), new_auth);
        // Old package is rejected after hot-reload; updated package still fails without matching V2 cert.
        assert!(
            daemon
                .authenticate(&sys, PeerCredentials::new(100, 10401, 10401),)
                .is_err()
        );
        // TriggerOpenGuiOnly remains strictly locked to OpenGui.
        let denied = daemon.handle_request(
            &sys,
            PeerRole::AuraTriggerOpenGuiOnly,
            IpcRequest::GetStatus,
        );
        assert!(matches!(denied, IpcResponse::Err { ref code, .. } if code == "EACCES"));
        let allowed =
            daemon.handle_request(&sys, PeerRole::AuraTriggerOpenGuiOnly, IpcRequest::OpenGui);
        assert!(matches!(allowed, IpcResponse::Ok { ref data } if data["launched"] == true));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resign_existing_grants_with_seed_updates_sig_and_skips_empty_data() {
        let sys = MockSys::default();
        let toml_path = Path::new("/data/adb/aura/grants.toml");
        let sig_path = Path::new("/data/adb/aura/grants.sig");
        let seed = [0x42u8; 32];

        // Empty /data (no grants.toml) must be a no-op.
        assert!(!unix_server::resign_existing_grants_with_seed(
            &sys, &seed, toml_path, sig_path
        ));
        assert!(!sys.is_file(sig_path));

        // Existing grants.toml gets re-signed cleanly with mode 0600 and verifies under seed pubkey.
        let payload = br#"[[grants]]
uid = 2000
roles = 1
flags = 1
ttl_secs = 0
"#;
        sys.write_bytes(toml_path, payload).unwrap();
        assert!(unix_server::resign_existing_grants_with_seed(
            &sys, &seed, toml_path, sig_path
        ));
        let sig_hex = sys.read_to_string(sig_path).unwrap();
        let sk =
            aura_su::signing_key_from_secret(&aura_su::ZeroizingSecret::from_bytes(seed.to_vec()))
                .unwrap();
        let pk_bytes = sk.verifying_key().to_bytes();
        let mut pk_hex = String::with_capacity(64);
        for b in pk_bytes {
            use std::fmt::Write;
            let _ = write!(&mut pk_hex, "{b:02x}");
        }
        assert!(aura_su::verify_grants_manifest(&pk_hex, payload, &sig_hex));
        assert_eq!(sys.get_permissions_mode(sig_path).unwrap(), 0o600);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn android_init_socket_fd_and_lock_fallback_logic() {
        assert_eq!(unix_server::parse_android_init_socket_fd(None), None);
        assert_eq!(unix_server::parse_android_init_socket_fd(Some("")), None);
        assert_eq!(unix_server::parse_android_init_socket_fd(Some("-1")), None);
        assert_eq!(unix_server::parse_android_init_socket_fd(Some("abc")), None);
        assert_eq!(
            unix_server::parse_android_init_socket_fd(Some("7\n")),
            Some(7)
        );

        let (p, fb) = unix_server::select_daemon_lock_path(
            Path::new("/data/adb/aura/aurad.sock"),
            false,
            true,
        );
        assert_eq!(p, PathBuf::from("/data/adb/aura/aurad.lock"));
        assert_eq!(fb, Some(PathBuf::from("/metadata/aura/aurad.lock")));

        let (_, fb_explicit) =
            unix_server::select_daemon_lock_path(Path::new("/tmp/custom.sock"), true, true);
        assert_eq!(fb_explicit, None);

        let (_, fb_no_init) = unix_server::select_daemon_lock_path(
            Path::new("/data/adb/aura/aurad.sock"),
            false,
            false,
        );
        assert_eq!(fb_no_init, None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_android_init_listener_calls_listen_on_bound_socket() {
        use std::ffi::CString;
        use std::os::unix::net::UnixStream;

        let path = format!(
            "/tmp/aura_init_listen_{}_{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let _ = std::fs::remove_file(&path);

        // SAFETY: create and bind a fresh AF_UNIX SOCK_STREAM socket without calling listen().
        let fd = unsafe {
            let s = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
            assert!(s >= 0, "socket() failed");
            let mut addr: libc::sockaddr_un = std::mem::zeroed();
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            let cpath = CString::new(path.as_str()).unwrap();
            let bytes = cpath.as_bytes_with_nul();
            assert!(bytes.len() <= addr.sun_path.len());
            for (dst, &b) in addr.sun_path.iter_mut().zip(bytes.iter()) {
                *dst = b as libc::c_char;
            }
            let rc = libc::bind(
                s,
                (&addr as *const libc::sockaddr_un).cast(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            );
            assert_eq!(rc, 0, "bind() failed");
            s
        };

        let listener = unix_server::open_android_init_listener(fd);
        let client = UnixStream::connect(&path);
        assert!(
            client.is_ok(),
            "client should connect after defensive listen()"
        );
        let accepted = listener.accept();
        assert!(accepted.is_ok(), "listener should accept connected client");
        drop(client);
        drop(accepted);
        drop(listener);
        let _ = std::fs::remove_file(&path);
    }
}
