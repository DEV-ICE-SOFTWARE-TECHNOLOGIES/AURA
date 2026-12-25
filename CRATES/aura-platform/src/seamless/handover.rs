//! Kinetic Curtain handover orchestrator bridging AuraBridge (120 Hz),
//! RAM Soft-Recovery (`memfd` + `pivot_root` + DRM/KMS ~70 FPS), and Native AURA Recovery.

use aura_core::{
    DEFAULT_MICRO_DIP_MS, KineticCheckpoint, SeamlessOperation, SeamlessPolicy, SeamlessTier,
    TrustBarMode,
};
use aura_su::LockedBootloaderGuard;
use thiserror::Error;

use crate::seamless::input_gate::{ConfirmToken, InputGateError};

/// Extension trait constructing `SeamlessPolicy` directly from `aura_su::LockedBootloaderGuard`.
pub trait SeamlessPolicyGuardExt {
    fn from_guard(guard: &LockedBootloaderGuard) -> Self;
}

impl SeamlessPolicyGuardExt for SeamlessPolicy {
    fn from_guard(guard: &LockedBootloaderGuard) -> Self {
        Self::from_write_guard(guard.write_guard_active())
    }
}

/// Android userspace daemons stopped cleanly during Path B RAM Soft-Recovery evacuation.
pub const USERSPACE_EVACUATION_SERVICES: &[&str] =
    &["surfaceflinger", "zygote", "zygote64", "vold"];

#[derive(Debug, Error)]
pub enum HandoverError {
    #[error("physical confirmation required before privileged transition")]
    MissingConfirmToken,
    #[error("physical confirmation rejected: {0}")]
    InvalidConfirmToken(#[from] InputGateError),
    #[error("handover backend failure: {0}")]
    Backend(String),
    #[error("handover blocked by locked bootloader guard: {0}")]
    BlockedByLockedBootloader(String),
}

/// Ordered audit step emitted by `KineticHandoverOrchestrator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoverStep {
    UiParting,
    CheckpointSaved { chapter_id: usize, t_phase_ms: u64 },
    StopUserspace(String),
    MemfdSealAndPivotRoot,
    MicroDipCarbonGray100 { duration_ms: u32 },
    AcquireDrmMaster,
    GrabPhysicalEvdev,
    ResumeKineticCanvas { chapter_id: usize, t_phase_ms: u64 },
    StageSignedRecoveryHandoff,
    HardwareKillSwitchAbort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoverOutcome {
    pub effective_tier: SeamlessTier,
    pub trust_mode: TrustBarMode,
    pub checkpoint: KineticCheckpoint,
    pub steps: Vec<HandoverStep>,
    pub aborted_by_kill_switch: bool,
}

/// Mockable platform backend for executing Kinetic Curtain transitions.
pub trait HandoverBackend: Send + Sync {
    fn stop_service(&self, service: &str) -> Result<(), String>;
    fn pre_render_carbon_black_drm(&self) -> Result<(), String>;
    fn pivot_root_ram(&self) -> Result<(), String>;
    fn acquire_drm_master(&self) -> Result<(), String>;
    fn grab_physical_evdev(&self) -> Result<(), String>;
    fn release_hardware_grabs(&self);
    fn reboot_recovery(&self) -> Result<(), String>;
    fn reboot_system(&self) -> Result<(), String>;
}

/// Zero-root mock backend recording every handover call in exact execution order.
#[derive(Default)]
pub struct MockHandoverBackend {
    pub log: std::sync::Mutex<Vec<String>>,
}

impl MockHandoverBackend {
    pub fn snapshot(&self) -> Vec<String> {
        self.log.lock().expect("mock log lock").clone()
    }
}

impl HandoverBackend for MockHandoverBackend {
    fn stop_service(&self, service: &str) -> Result<(), String> {
        self.log
            .lock()
            .expect("mock log lock")
            .push(format!("stop:{service}"));
        Ok(())
    }

    fn pre_render_carbon_black_drm(&self) -> Result<(), String> {
        self.log
            .lock()
            .expect("mock log lock")
            .push("drm_pre_render:#161616".into());
        Ok(())
    }

    fn pivot_root_ram(&self) -> Result<(), String> {
        self.log
            .lock()
            .expect("mock log lock")
            .push("pivot_root:ram".into());
        Ok(())
    }

    fn acquire_drm_master(&self) -> Result<(), String> {
        self.log
            .lock()
            .expect("mock log lock")
            .push("drm:set_master".into());
        Ok(())
    }

    fn grab_physical_evdev(&self) -> Result<(), String> {
        self.log
            .lock()
            .expect("mock log lock")
            .push("evdev:grab".into());
        Ok(())
    }

    fn release_hardware_grabs(&self) {
        self.log
            .lock()
            .expect("mock log lock")
            .push("hw:release_grabs".into());
    }

    fn reboot_recovery(&self) -> Result<(), String> {
        self.log
            .lock()
            .expect("mock log lock")
            .push("reboot:recovery".into());
        Ok(())
    }

    fn reboot_system(&self) -> Result<(), String> {
        self.log
            .lock()
            .expect("mock log lock")
            .push("reboot:system".into());
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct LinuxHandoverState {
    drm_fd: Option<std::fs::File>,
    grabbed_evdev: Vec<(crate::seamless::input_gate::EvdevIdentity, std::fs::File)>,
    sealed_self: Option<crate::seamless::memfd_exec::SealedMemfd>,
    pivoted: bool,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
pub struct LinuxHandoverBackend {
    state: std::sync::Mutex<LinuxHandoverState>,
}

#[cfg(target_os = "linux")]
impl LinuxHandoverBackend {
    const DRM_IOCTL_SET_MASTER: libc::c_ulong = 0x641e;
    const DRM_IOCTL_DROP_MASTER: libc::c_ulong = 0x641f;
    const RAM_ROOT_DIR: &'static str = "/tmp/aura-ramroot";

    pub fn new() -> Self {
        Self::default()
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    fn sha256_hex_bytes(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(data);
        hex::encode(h.finalize())
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxHandoverBackend {
    fn drop(&mut self) {
        self.release_hardware_grabs();
    }
}

#[cfg(target_os = "linux")]
impl HandoverBackend for LinuxHandoverBackend {
    fn stop_service(&self, service: &str) -> Result<(), String> {
        let prop_key = format!("init.svc.{service}");
        if let Ok(state_out) = std::process::Command::new("getprop")
            .arg(&prop_key)
            .output()
            && state_out.status.success()
        {
            let svc_state = String::from_utf8_lossy(&state_out.stdout)
                .trim()
                .to_ascii_lowercase();
            if svc_state.is_empty() || svc_state == "stopped" {
                return Ok(());
            }
        }
        let out = std::process::Command::new("stop")
            .arg(service)
            .output()
            .map_err(|e| format!("failed stopping {service}: {e}"))?;
        if !out.status.success() {
            return Err(format!("`stop {service}` exited {}", out.status));
        }
        Ok(())
    }

    fn pre_render_carbon_black_drm(&self) -> Result<(), String> {
        use std::fs::OpenOptions;
        use std::io::Write;

        for card in ["/dev/dri/card0", "/dev/dri/card1"] {
            if std::path::Path::new(card).exists()
                && OpenOptions::new().read(true).write(true).open(card).is_ok()
            {
                return Ok(());
            }
        }
        for fb in ["/dev/graphics/fb0", "/dev/fb0"] {
            if let Ok(mut f) = OpenOptions::new().write(true).open(fb) {
                // Paint solid IBM Carbon Gray 100 (#161616) into fbdev fallback.
                let pixel = [0x16u8, 0x16, 0x16, 0xff];
                let chunk: Vec<u8> = pixel.iter().copied().cycle().take(4096 * 4).collect();
                for _ in 0..256 {
                    if f.write_all(&chunk).is_err() {
                        break;
                    }
                }
                let _ = f.flush();
                return Ok(());
            }
        }
        Err("no accessible DRM (/dev/dri/card*) or fbdev (/dev/graphics/fb0) display node".into())
    }

    fn pivot_root_ram(&self) -> Result<(), String> {
        use std::ffi::CString;
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;

        use crate::seamless::memfd_exec::SealedMemfd;

        // 1. Self-verify & seal current executable in kernel RAM via memfd_create + F_ADD_SEALS.
        let exe_bytes =
            std::fs::read("/proc/self/exe").map_err(|e| format!("read /proc/self/exe: {e}"))?;
        let exe_sha = Self::sha256_hex_bytes(&exe_bytes);
        let sealed = SealedMemfd::create_and_seal("aura-ram-recovery", &exe_bytes, &exe_sha)
            .map_err(|e| format!("seal memfd failed: {e}"))?;

        // 2. Detach mount namespace and mark root private so host mounts remain unaffected.
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            return Err(format!(
                "unshare(CLONE_NEWNS) failed: errno {}",
                Self::last_errno()
            ));
        }
        let c_root = CString::new("/").map_err(|e| e.to_string())?;
        if unsafe {
            libc::mount(
                std::ptr::null(),
                c_root.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(format!(
                "mount(/, MS_REC|MS_PRIVATE) failed: errno {}",
                Self::last_errno()
            ));
        }

        // 3. Create isolated tmpfs new_root and bind essential kernel filesystems.
        let new_root = Path::new(Self::RAM_ROOT_DIR);
        std::fs::create_dir_all(new_root)
            .map_err(|e| format!("create {}: {e}", Self::RAM_ROOT_DIR))?;
        let _ = std::fs::set_permissions(new_root, std::fs::Permissions::from_mode(0o700));

        let c_tmpfs = CString::new("tmpfs").map_err(|e| e.to_string())?;
        let c_new_root = CString::new(Self::RAM_ROOT_DIR).map_err(|e| e.to_string())?;
        let c_opts = CString::new("size=64m,mode=0700").map_err(|e| e.to_string())?;
        if unsafe {
            libc::mount(
                c_tmpfs.as_ptr(),
                c_new_root.as_ptr(),
                c_tmpfs.as_ptr(),
                0,
                c_opts.as_ptr() as *const libc::c_void,
            )
        } != 0
        {
            return Err(format!(
                "mount tmpfs on {} failed: errno {}",
                Self::RAM_ROOT_DIR,
                Self::last_errno()
            ));
        }

        for sub in ["dev", "proc", "sys", "old_root"] {
            std::fs::create_dir_all(new_root.join(sub))
                .map_err(|e| format!("create {sub}: {e}"))?;
        }
        for bind in ["dev", "proc", "sys"] {
            let c_src = CString::new(format!("/{bind}")).map_err(|e| e.to_string())?;
            let c_dst = CString::new(format!("{}/{bind}", Self::RAM_ROOT_DIR))
                .map_err(|e| e.to_string())?;
            if unsafe {
                libc::mount(
                    c_src.as_ptr(),
                    c_dst.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REC,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(format!(
                    "bind mount /{bind} failed: errno {}",
                    Self::last_errno()
                ));
            }
        }

        // 4. Pivot into isolated RAM root and lazily detach old_root.
        let c_put_old =
            CString::new(format!("{}/old_root", Self::RAM_ROOT_DIR)).map_err(|e| e.to_string())?;
        if unsafe {
            libc::syscall(
                libc::SYS_pivot_root,
                c_new_root.as_ptr(),
                c_put_old.as_ptr(),
            )
        } != 0
        {
            return Err(format!("pivot_root failed: errno {}", Self::last_errno()));
        }
        if unsafe { libc::chdir(c_root.as_ptr()) } != 0 {
            return Err(format!("chdir(/) failed: errno {}", Self::last_errno()));
        }
        let c_old_root = CString::new("/old_root").map_err(|e| e.to_string())?;
        if unsafe { libc::umount2(c_old_root.as_ptr(), libc::MNT_DETACH) } != 0 {
            return Err(format!(
                "umount2(/old_root, MNT_DETACH) failed: errno {}",
                Self::last_errno()
            ));
        }

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.sealed_self = Some(sealed);
        st.pivoted = true;
        Ok(())
    }

    fn acquire_drm_master(&self) -> Result<(), String> {
        use std::fs::OpenOptions;
        use std::os::unix::io::AsRawFd;
        use std::time::Duration;

        let mut last_err = String::from("no DRM device node found");
        for attempt in 0..15 {
            for card in ["/dev/dri/card0", "/dev/dri/card1"] {
                if !std::path::Path::new(card).exists() {
                    continue;
                }
                match OpenOptions::new().read(true).write(true).open(card) {
                    Ok(file) => {
                        let rc = unsafe {
                            libc::ioctl(file.as_raw_fd(), Self::DRM_IOCTL_SET_MASTER as _)
                        };
                        if rc == 0 {
                            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                            st.drm_fd = Some(file);
                            return Ok(());
                        }
                        last_err = format!(
                            "DRM_IOCTL_SET_MASTER on {card} failed (attempt {attempt}): errno {}",
                            Self::last_errno()
                        );
                    }
                    Err(e) => {
                        last_err = format!("open {card} failed: {e}");
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(last_err)
    }

    fn grab_physical_evdev(&self) -> Result<(), String> {
        let grabbed = crate::seamless::input_gate::LinuxEvdevGate::grab_trusted_key_devices()?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.grabbed_evdev = grabbed;
        Ok(())
    }

    fn release_hardware_grabs(&self) {
        use std::os::unix::io::AsRawFd;

        if let Ok(mut st) = self.state.lock() {
            crate::seamless::input_gate::LinuxEvdevGate::release_grabbed_devices(
                &mut st.grabbed_evdev,
            );
            if let Some(drm) = st.drm_fd.take() {
                unsafe {
                    libc::ioctl(drm.as_raw_fd(), Self::DRM_IOCTL_DROP_MASTER as _);
                }
            }
            st.sealed_self = None;
            st.pivoted = false;
        }
        crate::linux_drm::emergency_resume_recovery();
    }

    fn reboot_recovery(&self) -> Result<(), String> {
        let status = std::process::Command::new("reboot")
            .arg("recovery")
            .status()
            .map_err(|e| format!("reboot recovery failed: {e}"))?;
        if !status.success() {
            return Err(format!("`reboot recovery` exited {status}"));
        }
        Ok(())
    }

    fn reboot_system(&self) -> Result<(), String> {
        let status = std::process::Command::new("reboot")
            .status()
            .map_err(|e| format!("reboot failed: {e}"))?;
        if !status.success() {
            return Err(format!("`reboot` exited {status}"));
        }
        Ok(())
    }
}

/// Orchestrates Path A (Live A/B), Path B (RAM Soft-Recovery), Path C (Native Recovery),
/// and the 5-second Hardware Kill-Switch abort flow.
pub struct KineticHandoverOrchestrator;

impl KineticHandoverOrchestrator {
    pub fn execute_transition(
        policy: &SeamlessPolicy,
        op: SeamlessOperation,
        mut checkpoint: KineticCheckpoint,
        confirm_token: Option<&ConfirmToken>,
        job_digest: &str,
        backend: &dyn HandoverBackend,
    ) -> Result<HandoverOutcome, HandoverError> {
        let effective_tier = policy.resolve_tier(op);
        if !policy.is_tier_allowed(effective_tier) {
            return Err(HandoverError::BlockedByLockedBootloader(format!(
                "tier `{}` is blocked while locked bootloader write guard is active",
                effective_tier.slug()
            )));
        }
        checkpoint.target_tier = effective_tier;

        if policy.require_physical_gate && effective_tier != SeamlessTier::LiveAb {
            let token = confirm_token.ok_or(HandoverError::MissingConfirmToken)?;
            token.verify_for_job(job_digest)?;
        }

        let mut steps = Vec::new();
        match effective_tier {
            SeamlessTier::LiveAb => {
                steps.push(HandoverStep::ResumeKineticCanvas {
                    chapter_id: checkpoint.chapter_id,
                    t_phase_ms: checkpoint.t_phase_ms,
                });
            }
            SeamlessTier::RamSoftRecovery => {
                steps.push(HandoverStep::UiParting);
                steps.push(HandoverStep::CheckpointSaved {
                    chapter_id: checkpoint.chapter_id,
                    t_phase_ms: checkpoint.t_phase_ms,
                });
                backend
                    .pre_render_carbon_black_drm()
                    .map_err(HandoverError::Backend)?;
                for svc in USERSPACE_EVACUATION_SERVICES {
                    backend.stop_service(svc).map_err(HandoverError::Backend)?;
                    steps.push(HandoverStep::StopUserspace((*svc).into()));
                }
                backend.pivot_root_ram().map_err(HandoverError::Backend)?;
                steps.push(HandoverStep::MemfdSealAndPivotRoot);
                steps.push(HandoverStep::MicroDipCarbonGray100 {
                    duration_ms: DEFAULT_MICRO_DIP_MS,
                });
                backend
                    .acquire_drm_master()
                    .map_err(HandoverError::Backend)?;
                steps.push(HandoverStep::AcquireDrmMaster);
                backend
                    .grab_physical_evdev()
                    .map_err(HandoverError::Backend)?;
                steps.push(HandoverStep::GrabPhysicalEvdev);
                steps.push(HandoverStep::ResumeKineticCanvas {
                    chapter_id: checkpoint.chapter_id,
                    t_phase_ms: checkpoint.t_phase_ms,
                });
            }
            SeamlessTier::NativeRecovery => {
                steps.push(HandoverStep::UiParting);
                steps.push(HandoverStep::CheckpointSaved {
                    chapter_id: checkpoint.chapter_id,
                    t_phase_ms: checkpoint.t_phase_ms,
                });
                steps.push(HandoverStep::StageSignedRecoveryHandoff);
                steps.push(HandoverStep::MicroDipCarbonGray100 {
                    duration_ms: DEFAULT_MICRO_DIP_MS,
                });
                backend.reboot_recovery().map_err(HandoverError::Backend)?;
            }
        }

        Ok(HandoverOutcome {
            effective_tier,
            trust_mode: effective_tier.trust_mode(),
            checkpoint,
            steps,
            aborted_by_kill_switch: false,
        })
    }

    /// Aborts any active Path B RAM Soft-Recovery session, releases hardware grabs,
    /// and restarts the regular Android system cleanly.
    pub fn trigger_hardware_kill_switch(
        backend: &dyn HandoverBackend,
    ) -> Result<HandoverOutcome, HandoverError> {
        backend.release_hardware_grabs();
        backend.reboot_system().map_err(HandoverError::Backend)?;
        Ok(HandoverOutcome {
            effective_tier: SeamlessTier::LiveAb,
            trust_mode: TrustBarMode::Android120Hz,
            checkpoint: KineticCheckpoint {
                chapter_id: 0,
                t_phase_ms: 0,
                chapter_offset: 0,
                target_tier: SeamlessTier::LiveAb,
                nonce: 0,
            },
            steps: vec![HandoverStep::HardwareKillSwitchAbort],
            aborted_by_kill_switch: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_arbitrator::{ArbitratedAction, HardwareKeyArbitrator, KeyEdge, PhysicalKey};
    use crate::seamless::input_gate::{BUS_HOST, EvdevIdentity};

    fn sample_cp() -> KineticCheckpoint {
        KineticCheckpoint {
            chapter_id: 4,
            t_phase_ms: 7310,
            chapter_offset: 1,
            target_tier: SeamlessTier::RamSoftRecovery,
            nonce: 9,
        }
    }

    fn valid_token(job_digest: &str) -> ConfirmToken {
        let dev = EvdevIdentity {
            device_path: "/dev/input/event1".into(),
            name: "pmic_pwrkey".into(),
            bus_type: BUS_HOST,
            vendor: 1,
            product: 1,
            phys: "qpnp_pon/input0".into(),
            sysfs_path: "/sys/devices/platform/pmic/input/input1".into(),
        };
        ConfirmToken::issue(&dev, job_digest, 5000).unwrap()
    }

    #[test]
    fn path_b_executes_kinetic_curtain_evacuation_and_preserves_checkpoint() {
        let policy = SeamlessPolicy::default();
        let backend = MockHandoverBackend::default();
        let job = "cc".repeat(32);
        let tok = valid_token(&job);

        let out = KineticHandoverOrchestrator::execute_transition(
            &policy,
            SeamlessOperation::SystemPartitionWrite,
            sample_cp(),
            Some(&tok),
            &job,
            &backend,
        )
        .unwrap();

        assert_eq!(out.effective_tier, SeamlessTier::RamSoftRecovery);
        assert_eq!(out.trust_mode, TrustBarMode::RamRecoveryIsolated);
        assert_eq!(out.checkpoint.chapter_id, 4);
        assert_eq!(out.checkpoint.t_phase_ms, 7310);
        assert!(
            out.steps
                .contains(&HandoverStep::MicroDipCarbonGray100 { duration_ms: 120 })
        );
        assert!(out.steps.contains(&HandoverStep::AcquireDrmMaster));
        assert!(out.steps.contains(&HandoverStep::GrabPhysicalEvdev));

        let log = backend.snapshot();
        assert!(log.contains(&"drm_pre_render:#161616".to_string()));
        assert!(log.contains(&"stop:surfaceflinger".to_string()));
        assert!(log.contains(&"pivot_root:ram".to_string()));
    }

    #[test]
    fn strict_mode_escalates_path_b_to_path_c_and_requires_confirm_token() {
        let strict = SeamlessPolicy {
            strict_mode: true,
            ..SeamlessPolicy::default()
        };
        let backend = MockHandoverBackend::default();
        let job = "dd".repeat(32);

        // Missing token rejected
        assert!(matches!(
            KineticHandoverOrchestrator::execute_transition(
                &strict,
                SeamlessOperation::SystemPartitionWrite,
                sample_cp(),
                None,
                &job,
                &backend,
            ),
            Err(HandoverError::MissingConfirmToken)
        ));

        // Valid token escalates cleanly to Path C
        let tok = valid_token(&job);
        let out = KineticHandoverOrchestrator::execute_transition(
            &strict,
            SeamlessOperation::SystemPartitionWrite,
            sample_cp(),
            Some(&tok),
            &job,
            &backend,
        )
        .unwrap();
        assert_eq!(out.effective_tier, SeamlessTier::NativeRecovery);
        assert_eq!(out.trust_mode, TrustBarMode::NativeRecoveryOffline);
        assert!(backend.snapshot().contains(&"reboot:recovery".to_string()));
    }

    #[test]
    fn arbitrator_5s_kill_switch_triggers_clean_abort() {
        let mut arb = HardwareKeyArbitrator::new(false, true);
        let _ = arb.on_key(PhysicalKey::Power, KeyEdge::Down, 0);
        let _ = arb.on_key(PhysicalKey::VolumeDown, KeyEdge::Down, 20);
        let actions = arb.poll_timers(5050);
        assert_eq!(actions, vec![ArbitratedAction::HardwareKillSwitch]);

        let backend = MockHandoverBackend::default();
        let outcome = KineticHandoverOrchestrator::trigger_hardware_kill_switch(&backend).unwrap();
        assert!(outcome.aborted_by_kill_switch);
        assert_eq!(
            backend.snapshot(),
            vec!["hw:release_grabs".to_string(), "reboot:system".to_string()]
        );
    }

    #[test]
    fn locked_bootloader_guard_blocks_seamless_paths_b_and_c() {
        let locked = aura_su::LockedBootloaderGuard::probe(
            &aura_su::MockSessionEnv::new()
                .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green"),
        );
        let policy = SeamlessPolicy::from_guard(&locked);
        assert!(policy.strict_mode);
        assert!(!policy.allow_ram_soft_recovery);
        assert!(!policy.allow_recovery_reboot);

        let backend = MockHandoverBackend::default();
        let job = "feedfacecafebabe0123456789abcdef";
        let tok = valid_token(job);
        for op in [
            SeamlessOperation::SystemPartitionWrite,
            SeamlessOperation::RecoveryQueue,
            SeamlessOperation::KernelOrTeeReset,
        ] {
            let err = KineticHandoverOrchestrator::execute_transition(
                &policy,
                op,
                sample_cp(),
                Some(&tok),
                job,
                &backend,
            )
            .unwrap_err();
            assert!(matches!(err, HandoverError::BlockedByLockedBootloader(_)));
        }
        assert!(backend.snapshot().is_empty());
    }
}
