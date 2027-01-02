//! Linux Runtime Hydration Orchestrator for Universal AURA Recovery:
//! Phase A (KeyNav-First + `vendor_dlkm` touch) -> Phase B (Live-Vendor FBE borrowing) -> Ed25519 handoff.
//!
//! `unsafe` is strictly isolated to `runtime/sys.rs`; all sibling modules forbid `unsafe_code`.

use std::fs::File;
use std::path::Path;

use aura_su::{
    RealSys, SEAMLESS_HANDOFF_PATH, SEAMLESS_NONCE_PATH, SEAMLESS_PUBLIC_KEY_PATH,
    SEAMLESS_QUEUE_PATH, ZeroizingSecret,
};
use serde::{Deserialize, Serialize};

use crate::converter::{RecoveryError, RecoveryResult};
use crate::handoff::consume_recovery_handoff;
use crate::model::{
    BorrowHandle, BorrowPlan, DirectTouchDevice, FbeHydrationReport, FbeState, MountToken,
    QuirkProfile, RuntimePlatform, TouchHydrationReport,
};
use crate::runtime::dlkm_touch::{
    hydrate_touch_dlkm, read_live_bus_modaliases, scan_input_devices,
};
use crate::runtime::dm_mount::{detect_active_slot, mount_super_partition_ro};
use crate::runtime::vendor_fbe::run_live_vendor_fbe_borrow;

pub mod dhcp;
pub mod dlkm_touch;
pub mod dm_mount;
pub mod ops_linux;
pub mod sntp;
pub mod sys;
pub mod vendor_fbe;
pub mod wifi;
pub mod wpa_ctrl;

/// Structured telemetry emitted once Recovery Runtime Hydration completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryHydrationSummary {
    pub touch: TouchHydrationReport,
    pub fbe: FbeHydrationReport,
    pub handoff_verified: bool,
    pub handoff_note: Option<String>,
    #[serde(default)]
    pub wifi_ephemeral: Option<wifi::WifiConnectionInfo>,
}

/// Real Linux implementation of [`RuntimePlatform`].
pub struct LinuxRuntimePlatform;

#[forbid(unsafe_code)]
impl RuntimePlatform for LinuxRuntimePlatform {
    fn probe_direct_touch_devices(&self) -> RecoveryResult<Vec<DirectTouchDevice>> {
        let (_, touch) = scan_input_devices();
        Ok(touch)
    }

    fn read_bus_modaliases(&self) -> RecoveryResult<Vec<String>> {
        Ok(read_live_bus_modaliases())
    }

    fn mount_logical_ro(
        &self,
        partition_name: &str,
        mount_point: &str,
    ) -> RecoveryResult<MountToken> {
        let slot = detect_active_slot();
        let guard = mount_super_partition_ro(partition_name, &slot, Path::new(mount_point), true)?;
        let dm_name = guard.dm_name.clone();
        guard.disarm();
        Ok(MountToken {
            partition_name: partition_name.to_string(),
            mount_point: mount_point.to_string(),
            dm_name,
        })
    }

    fn unmount_logical(&self, token: MountToken) -> RecoveryResult<()> {
        let _ = sys::umount_detach(Path::new(&token.mount_point));
        if let Some(dm) = token.dm_name {
            let _ = sys::dm_remove(&dm);
        }
        Ok(())
    }

    fn set_firmware_search_path(&self, path: &str) -> RecoveryResult<()> {
        std::fs::write("/sys/module/firmware_class/parameters/path", path)
            .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("set firmware path: {e}")))
    }

    fn load_kernel_module(&self, ko_path: &str, params: &str) -> RecoveryResult<()> {
        let file = File::open(ko_path)
            .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("open {ko_path}: {e}")))?;
        sys::finit_module_file(&file, params)
            .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("finit_module {ko_path}: {e}")))
    }

    fn wait_for_touch_hotplug(&self, timeout_ms: u64) -> RecoveryResult<Vec<DirectTouchDevice>> {
        let _ = sys::watch_dev_input_hotplug(timeout_ms);
        let (_, touch) = scan_input_devices();
        Ok(touch)
    }

    fn spawn_borrow_namespace(
        &self,
        plan: &BorrowPlan,
        credential: Option<&ZeroizingSecret>,
    ) -> RecoveryResult<BorrowHandle> {
        if plan.send_early_boot_ended {
            return Err(RecoveryError::UnsupportedRamdisk(
                "security invariant violated: early_boot_ended forbidden".into(),
            ));
        }
        let report = run_live_vendor_fbe_borrow(None, credential);
        match report.state {
            FbeState::Unlocked { method } => Ok(BorrowHandle {
                pid: 0,
                unlocked: true,
                method,
                failure_reason: None,
            }),
            FbeState::Unencrypted => Ok(BorrowHandle {
                pid: 0,
                unlocked: true,
                method: "unencrypted".into(),
                failure_reason: None,
            }),
            FbeState::Locked { reason } => Ok(BorrowHandle {
                pid: 0,
                unlocked: false,
                method: "live_vendor_borrow".into(),
                failure_reason: Some(reason),
            }),
        }
    }

    fn teardown_borrow_namespace(&self, _handle: BorrowHandle) -> RecoveryResult<()> {
        Ok(())
    }
}

/// Executes Phase A (Touch) -> Phase B (optional FBE Borrow) -> Ed25519 handoff verification.
pub struct RecoveryRuntimeOrchestrator;

#[forbid(unsafe_code)]
impl RecoveryRuntimeOrchestrator {
    pub fn hydrate(
        quirk: Option<&QuirkProfile>,
        attempt_fbe_borrow: bool,
        credential: Option<&ZeroizingSecret>,
    ) -> RecoveryHydrationSummary {
        Self::hydrate_with_wifi(quirk, attempt_fbe_borrow, credential).0
    }

    pub fn hydrate_with_wifi(
        quirk: Option<&QuirkProfile>,
        attempt_fbe_borrow: bool,
        credential: Option<&ZeroizingSecret>,
    ) -> (RecoveryHydrationSummary, Option<wifi::RecoveryWifiSession>) {
        let touch = hydrate_touch_dlkm(quirk);
        let fbe = if attempt_fbe_borrow {
            run_live_vendor_fbe_borrow(quirk, credential)
        } else {
            FbeHydrationReport {
                state: FbeState::Locked {
                    reason: "FBE unlock not yet requested".into(),
                },
                services_started: 0,
                teardown_completed: true,
                early_boot_ended_sent: false,
            }
        };
        let (handoff_verified, handoff_note, wifi_ephemeral, wifi_session) =
            if Path::new(SEAMLESS_HANDOFF_PATH).is_file() {
                match consume_recovery_handoff(
                    &RealSys,
                    Path::new(SEAMLESS_PUBLIC_KEY_PATH),
                    Path::new(SEAMLESS_NONCE_PATH),
                    Path::new(SEAMLESS_HANDOFF_PATH),
                    Path::new(SEAMLESS_QUEUE_PATH),
                ) {
                    Ok(v) => {
                        match crate::bcb::clear_misc_bcb() {
                            Ok(outcome) => {
                                eprintln!("aura_recovery: post-handoff misc BCB: {outcome:?}");
                            }
                            Err(e) => {
                                eprintln!("aura_recovery: post-handoff misc BCB error: {e}");
                            }
                        }
                        let (wifi_info, live_sess) = if let Some(creds) = v.wifi_ephemeral {
                            match wifi::RecoveryWifiSession::bring_up(quirk) {
                                Ok(sess) => match sess
                                    .connect_ephemeral(creds, Path::new(SEAMLESS_HANDOFF_PATH))
                                {
                                    Ok(info) => (Some(info), Some(sess)),
                                    Err(_) => {
                                        drop(sess);
                                        (None, None)
                                    }
                                },
                                Err(_) => {
                                    aura_su::wipe_ephemeral_handoff_file(
                                        &RealSys,
                                        Path::new(SEAMLESS_HANDOFF_PATH),
                                    );
                                    (None, None)
                                }
                            }
                        } else {
                            (None, None)
                        };
                        (
                            true,
                            Some(format!(
                                "nonce={} jobs={}",
                                v.payload.nonce,
                                v.queue.jobs.len()
                            )),
                            wifi_info,
                            live_sess,
                        )
                    }
                    Err(e) => (false, Some(e.to_string()), None, None),
                }
            } else {
                (false, None, None, None)
            };

        (
            RecoveryHydrationSummary {
                touch,
                fbe,
                handoff_verified,
                handoff_note,
                wifi_ephemeral,
            },
            wifi_session,
        )
    }
}

#[cfg(test)]
#[forbid(unsafe_code)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use crate::mod_resolve::DlkmProbeState;
    use crate::runtime::dlkm_touch::{load_probe_state, persist_probe_state};
    use crate::runtime::dm_mount::{
        MountGuard, detect_active_slot_from, detect_fs_type_from_header,
    };
    use crate::runtime::sys::{
        DmLinearSegment, build_dm_linear_table_bytes, create_cloexec_pipe, read_secret_from_fd,
        write_secret_to_fd,
    };

    #[test]
    fn dm_linear_table_builder_and_fs_magic_detection() {
        let segs = vec![
            DmLinearSegment {
                sector_start: 0,
                num_sectors: 2048,
                dev_path: "/dev/block/by-name/super".into(),
                physical_start_sector: 4096,
            },
            DmLinearSegment {
                sector_start: 2048,
                num_sectors: 1024,
                dev_path: "/dev/block/by-name/super".into(),
                physical_start_sector: 8192,
            },
        ];
        let table = build_dm_linear_table_bytes(&segs).expect("table");
        // Verify exact uapi/linux/dm-ioctl.h struct dm_target_spec layout:
        // sector_start (0..8), length (8..16), status (16..20), next (20..24),
        // target_type[16] (24..40), params (40..).
        let next0 = u32::from_le_bytes([table[20], table[21], table[22], table[23]]) as usize;
        assert!(next0 >= 40 && next0 % 8 == 0);
        assert_eq!(&table[24..30], b"linear");
        assert_eq!(&table[40..69], b"/dev/block/by-name/super 4096");
        assert_eq!(&table[next0 + 24..next0 + 30], b"linear");
        assert_eq!(
            &table[next0 + 40..next0 + 69],
            b"/dev/block/by-name/super 8192"
        );

        let mut erofs = vec![0u8; 4096];
        erofs[1024..1028].copy_from_slice(&0xe0f5_e1e2u32.to_le_bytes());
        assert_eq!(detect_fs_type_from_header(&erofs), Some("erofs"));

        let mut ext4 = vec![0u8; 4096];
        ext4[1080..1082].copy_from_slice(&0xef53u16.to_le_bytes());
        assert_eq!(detect_fs_type_from_header(&ext4), Some("ext4"));

        assert_eq!(
            detect_active_slot_from("androidboot.slot_suffix=_b", ""),
            "_b"
        );
        assert_eq!(
            detect_active_slot_from("", "androidboot.slot_suffix = \"_b\""),
            "_b"
        );
        assert_eq!(
            detect_active_slot_from("", "androidboot.slot_suffix = \"_a\""),
            "_a"
        );
    }

    #[test]
    fn mount_guard_drops_in_reverse_order_unmount_before_dm_remove() {
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let l1 = log.clone();
        let l2 = log.clone();
        {
            let mut guards = Vec::new();
            guards.push(MountGuard::with_cleanup(
                Path::new("/mnt/first").into(),
                Some("aura_first".into()),
                move |m, dm| {
                    l1.lock().unwrap().push(format!("umount:{}", m.display()));
                    l1.lock().unwrap().push(format!("dm_rm:{}", dm.unwrap()));
                },
            ));
            guards.push(MountGuard::with_cleanup(
                Path::new("/mnt/second").into(),
                Some("aura_second".into()),
                move |m, dm| {
                    l2.lock().unwrap().push(format!("umount:{}", m.display()));
                    l2.lock().unwrap().push(format!("dm_rm:{}", dm.unwrap()));
                },
            ));
            while let Some(g) = guards.pop() {
                drop(g);
            }
        }
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                "umount:/mnt/second",
                "dm_rm:aura_second",
                "umount:/mnt/first",
                "dm_rm:aura_first",
            ]
        );
    }

    #[test]
    fn dlkm_probe_state_tempdir_crash_recovery_simulation() {
        let tmp = std::env::temp_dir().join(format!("aura_dlkm_state_{}", std::process::id()));
        let mut st = DlkmProbeState::default();
        st.mark_loading("drivers/input/touchscreen/bad_touch.ko");
        persist_probe_state(&tmp, &st).expect("persist");

        let mut reloaded = load_probe_state(&tmp);
        let recovered = reloaded.recover_from_previous_boot();
        assert_eq!(recovered.as_deref(), Some("bad_touch"));
        assert!(reloaded.is_blacklisted("bad_touch.ko"));
        persist_probe_state(&tmp, &reloaded).expect("persist recovered");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn zeroizing_secret_pipe_roundtrip() {
        let (r, w) = create_cloexec_pipe().expect("pipe");
        let secret = ZeroizingSecret::from_string("pin-1337-test".into());
        let written = write_secret_to_fd(&w, &secret).expect("write");
        assert_eq!(written, 13);
        drop(w);
        let got = read_secret_from_fd(&r, 128).expect("read");
        assert_eq!(got.as_bytes_slice(), b"pin-1337-test");
        drop(got);
        drop(secret);
    }
}
