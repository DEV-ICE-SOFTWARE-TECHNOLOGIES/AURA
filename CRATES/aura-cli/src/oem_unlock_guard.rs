//! AURA Vault (`AVB Yellow`) OEM-Unlock Self-Healing Watchdog.
//!
//! While running locked under `TrustMode::AuraVault` (`verifiedbootstate=yellow`),
//! disabling "OEM unlocking" in Developer Options would prevent future recovery via
//! `fastboot flashing unlock` if the user ever needed to revert. Instead of touching
//! `/system`, Zygote, or triggering `DISALLOW_FACTORY_RESET` (which disables OEM unlock
//! inside Titan M2 / FRP), `aurad` polls `IOemLockService` every 30 seconds in steady
//! state (3 seconds while waiting for boot completion) and immediately re-enables
//! `setOemUnlockAllowedByUser(true)` whenever it is flipped off.
//! Outside `TrustMode::AuraVault` (`AuraFull` / `GhostSession`), this guard is strictly
//! inactive, and unlocking + removing AURA removes it completely without leaving residue.

#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::time::Duration;

use aura_su::TrustMode;

const BOOT_WAIT_INTERVAL_TICKS: usize = 30; // 30 * 100 ms = 3 s
const STEADY_POLL_INTERVAL_TICKS: usize = 300; // 300 * 100 ms = 30 s
#[cfg(target_os = "linux")]
const POLL_TICK_MS: u64 = 100;
#[cfg(target_os = "linux")]
const AUDIT_LOG_PATH: &str = "/data/adb/aura/audit.jsonl";

/// Parses 8-hex-digit 32-bit words inside Android's `service call ...` `Result: Parcel(...)` output.
fn parse_parcel_u32_words(stdout: &str) -> Vec<u32> {
    let Some(start) = stdout.find("Parcel(") else {
        return Vec::new();
    };
    let rest = &stdout[start + "Parcel(".len()..];
    let body = rest.split('\'').next().unwrap_or(rest);
    let body = body.split(')').next().unwrap_or(body);
    body.split_whitespace()
        .filter(|tok| tok.len() == 8 && tok.bytes().all(|b| b.is_ascii_hexdigit()))
        .filter_map(|tok| u32::from_str_radix(tok, 16).ok())
        .collect()
}

/// Parses a boolean return value from `service call oem_lock 5` (`isOemUnlockAllowedByUser`).
///
/// Requires at least 2 words (`[EX_NONE, value]`) and `words[0] == 0`. Returns `None` on
/// Binder exceptions, missing service, or malformed output.
pub(crate) fn parse_service_call_bool(stdout: &str) -> Option<bool> {
    let words = parse_parcel_u32_words(stdout);
    if words.len() >= 2 && words[0] == 0 {
        Some(words[1] != 0)
    } else {
        None
    }
}

/// Returns `true` when `service call` succeeded with Binder exception code `EX_NONE` (`0`).
pub(crate) fn is_service_call_ok(stdout: &str) -> bool {
    let words = parse_parcel_u32_words(stdout);
    !words.is_empty() && words[0] == 0
}

/// Mockable Binder backend for `IOemLockService` (`oem_lock`).
pub(crate) trait OemLockBackend {
    fn is_boot_completed(&self) -> bool;
    fn is_oem_unlock_allowed_by_user(&self) -> Option<bool>;
    fn set_oem_unlock_allowed_by_user(&self, allowed: bool) -> Result<(), String>;
}

/// Live Android `IOemLockService` backend via `service call oem_lock`.
#[cfg(target_os = "linux")]
pub(crate) struct AndroidOemLockBackend;

#[cfg(target_os = "linux")]
impl OemLockBackend for AndroidOemLockBackend {
    fn is_boot_completed(&self) -> bool {
        std::process::Command::new("getprop")
            .arg("sys.boot_completed")
            .output()
            .ok()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
    }

    fn is_oem_unlock_allowed_by_user(&self) -> Option<bool> {
        let out = std::process::Command::new("service")
            .args(["call", "oem_lock", "5"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_service_call_bool(&String::from_utf8_lossy(&out.stdout))
    }

    fn set_oem_unlock_allowed_by_user(&self, allowed: bool) -> Result<(), String> {
        if !allowed {
            return Err("OEM-Unlock guard never disables OEM unlocking".to_string());
        }
        let out = std::process::Command::new("service")
            .args(["call", "oem_lock", "4", "i32", "1"])
            .output()
            .map_err(|e| format!("service call oem_lock 4 failed: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if out.status.success() && is_service_call_ok(&stdout) {
            Ok(())
        } else {
            Err(format!(
                "oem_lock setOemUnlockAllowedByUser(true) failed: {}",
                stdout.trim()
            ))
        }
    }
}

/// Outcome of a single watchdog enforcement check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OemGuardTick {
    Inactive,
    WaitingBoot,
    AlreadyEnabled,
    RestoredToEnabled,
    ServiceUnavailable,
}

/// Executes one pure, mockable self-healing tick for the AVB Yellow OEM-Unlock guard.
pub(crate) fn enforce_oem_unlock_once(
    trust_mode: TrustMode,
    backend: &dyn OemLockBackend,
) -> Result<OemGuardTick, String> {
    if trust_mode != TrustMode::AuraVault {
        return Ok(OemGuardTick::Inactive);
    }
    if !backend.is_boot_completed() {
        return Ok(OemGuardTick::WaitingBoot);
    }
    match backend.is_oem_unlock_allowed_by_user() {
        Some(true) => Ok(OemGuardTick::AlreadyEnabled),
        Some(false) => {
            backend.set_oem_unlock_allowed_by_user(true)?;
            if backend.is_oem_unlock_allowed_by_user() == Some(true) {
                Ok(OemGuardTick::RestoredToEnabled)
            } else {
                Err("OEM-Unlock verification failed after restore attempt".to_string())
            }
        }
        None => Ok(OemGuardTick::ServiceUnavailable),
    }
}

/// Chooses the next poll delay (in 100 ms ticks) based on the latest guard tick.
///
/// Uses a fast 3 s interval while waiting for boot completion or `oem_lock` startup,
/// then relaxes to a quiet 30 s steady-state cadence to minimize Binder and `dmesg` noise.
pub(crate) fn next_poll_interval_ticks(tick: OemGuardTick) -> usize {
    match tick {
        OemGuardTick::WaitingBoot | OemGuardTick::ServiceUnavailable => BOOT_WAIT_INTERVAL_TICKS,
        OemGuardTick::Inactive | OemGuardTick::AlreadyEnabled | OemGuardTick::RestoredToEnabled => {
            STEADY_POLL_INTERVAL_TICKS
        }
    }
}

#[cfg(target_os = "linux")]
fn append_oem_unlock_audit_entry(detail: &str) {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let entry = serde_json::json!({
        "ts": crate::daemon::now_epoch_s(),
        "event": "vault_oem_unlock_restored",
        "trust_mode": "aura_vault",
        "detail": detail,
    });
    if let Ok(mut line) = serde_json::to_string(&entry) {
        line.push('\n');
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(AUDIT_LOG_PATH)
        {
            let _ = f.write_all(line.as_bytes());
            let _ =
                std::fs::set_permissions(AUDIT_LOG_PATH, std::fs::Permissions::from_mode(0o600));
        }
    }
}

/// Spawns the background OEM-Unlock self-healing watchdog strictly when running in
/// `TrustMode::AuraVault` (`AVB Yellow`). Returns immediately with zero overhead otherwise.
#[cfg(target_os = "linux")]
pub(crate) fn spawn_vault_oem_unlock_watchdog(
    state: Arc<crate::daemon::DaemonState>,
    stop: &'static AtomicBool,
) {
    if state.current_uapi_trust_mode() != TrustMode::AuraVault {
        return;
    }
    std::thread::spawn(move || {
        let backend = AndroidOemLockBackend;
        while !stop.load(Ordering::SeqCst) {
            let sleep_ticks = match enforce_oem_unlock_once(TrustMode::AuraVault, &backend) {
                Ok(tick) => {
                    if tick == OemGuardTick::RestoredToEnabled {
                        let msg = "OEM-Unlock Self-Healing Watchdog: re-enabled OEM unlocking in Titan M2 / FRP (AVB Yellow anti-brick guard)";
                        eprintln!("[aurad][vault] {msg}");
                        append_oem_unlock_audit_entry(msg);
                    }
                    next_poll_interval_ticks(tick)
                }
                Err(e) => {
                    eprintln!("[aurad][vault] OEM-Unlock watchdog error: {e}");
                    STEADY_POLL_INTERVAL_TICKS
                }
            };
            for _ in 0..sleep_ticks {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(POLL_TICK_MS));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    struct MockOemLock {
        boot_completed: bool,
        allowed: RefCell<Option<bool>>,
        set_calls: Cell<u32>,
        fail_set: bool,
    }

    impl MockOemLock {
        fn new(boot_completed: bool, allowed: Option<bool>) -> Self {
            Self {
                boot_completed,
                allowed: RefCell::new(allowed),
                set_calls: Cell::new(0),
                fail_set: false,
            }
        }
    }

    impl OemLockBackend for MockOemLock {
        fn is_boot_completed(&self) -> bool {
            self.boot_completed
        }

        fn is_oem_unlock_allowed_by_user(&self) -> Option<bool> {
            *self.allowed.borrow()
        }

        fn set_oem_unlock_allowed_by_user(&self, allowed: bool) -> Result<(), String> {
            if !allowed {
                return Err("OEM-Unlock guard never disables OEM unlocking".to_string());
            }
            self.set_calls.set(self.set_calls.get() + 1);
            if self.fail_set {
                return Err("mock binder failure".to_string());
            }
            *self.allowed.borrow_mut() = Some(true);
            Ok(())
        }
    }

    #[test]
    fn parse_service_call_bool_handles_real_android17_parcels_and_errors() {
        assert_eq!(
            parse_service_call_bool("Result: Parcel(\t00000000 00000001   '........')"),
            Some(true)
        );
        assert_eq!(
            parse_service_call_bool("Result: Parcel(\t00000000 00000000   '........')"),
            Some(false)
        );
        assert_eq!(
            parse_service_call_bool("Result: Parcel(\tffffffff 00000001   'SecurityException')"),
            None
        );
        assert_eq!(
            parse_service_call_bool("Service oem_lock does not exist"),
            None
        );
        assert!(is_service_call_ok("Result: Parcel(\t00000000    '....')"));
        assert!(!is_service_call_ok("Result: Parcel(\tffffffff    '....')"));
        assert!(!is_service_call_ok("error"));
    }

    #[test]
    fn enforce_oem_unlock_is_strictly_inactive_outside_aura_vault() {
        for mode in [TrustMode::AuraFull, TrustMode::GhostSession] {
            let mock = MockOemLock::new(true, Some(false));
            assert_eq!(
                enforce_oem_unlock_once(mode, &mock).unwrap(),
                OemGuardTick::Inactive
            );
            assert_eq!(mock.set_calls.get(), 0);
            assert_eq!(*mock.allowed.borrow(), Some(false));
        }
    }

    #[test]
    fn enforce_oem_unlock_waits_for_boot_and_heals_disabled_toggle_in_aura_vault() {
        let waiting = MockOemLock::new(false, Some(false));
        assert_eq!(
            enforce_oem_unlock_once(TrustMode::AuraVault, &waiting).unwrap(),
            OemGuardTick::WaitingBoot
        );
        assert_eq!(waiting.set_calls.get(), 0);

        let already = MockOemLock::new(true, Some(true));
        assert_eq!(
            enforce_oem_unlock_once(TrustMode::AuraVault, &already).unwrap(),
            OemGuardTick::AlreadyEnabled
        );
        assert_eq!(already.set_calls.get(), 0);

        let flipped = MockOemLock::new(true, Some(false));
        assert_eq!(
            enforce_oem_unlock_once(TrustMode::AuraVault, &flipped).unwrap(),
            OemGuardTick::RestoredToEnabled
        );
        assert_eq!(flipped.set_calls.get(), 1);
        assert_eq!(*flipped.allowed.borrow(), Some(true));

        let broken = MockOemLock {
            boot_completed: true,
            allowed: RefCell::new(Some(false)),
            set_calls: Cell::new(0),
            fail_set: true,
        };
        assert!(enforce_oem_unlock_once(TrustMode::AuraVault, &broken).is_err());
    }

    #[test]
    fn enforce_oem_unlock_handles_unavailable_service_without_writing() {
        let mock = MockOemLock::new(true, None);
        assert_eq!(
            enforce_oem_unlock_once(TrustMode::AuraVault, &mock).unwrap(),
            OemGuardTick::ServiceUnavailable
        );
        assert_eq!(mock.set_calls.get(), 0);
    }

    #[test]
    fn next_poll_interval_ticks_uses_fast_boot_wait_and_quiet_steady_cadence() {
        assert_eq!(next_poll_interval_ticks(OemGuardTick::WaitingBoot), 30);
        assert_eq!(
            next_poll_interval_ticks(OemGuardTick::ServiceUnavailable),
            30
        );
        assert_eq!(next_poll_interval_ticks(OemGuardTick::AlreadyEnabled), 300);
        assert_eq!(
            next_poll_interval_ticks(OemGuardTick::RestoredToEnabled),
            300
        );
        assert_eq!(next_poll_interval_ticks(OemGuardTick::Inactive), 300);
    }
}
