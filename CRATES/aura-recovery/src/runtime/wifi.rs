//! Panic-safe vendor-borrowed Wi-Fi bringup & clean `Drop` teardown for AURA Recovery.
//! Uses `aura-super` RO mounts, `/metadata/aura/dlkm_probe.state` crash-blacklisting,
//! pure-Rust `wpa_ctrl`, DHCPv4 (`RTNETLINK`), and SNTPv4 RTC sync.
//! Strictly `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use aura_su::{
    EphemeralWifiCredentials, RealSys, WifiSecurityKind, ZeroizingSecret,
    wipe_ephemeral_handoff_file,
};
use serde::{Deserialize, Serialize};

use crate::converter::{RecoveryError, RecoveryResult};
use crate::mod_resolve::{
    DLKM_PROBE_STATE_PATH, parse_modules_dep, resolve_explicit_modules_order,
};
use crate::model::QuirkProfile;
use crate::runtime::dlkm_touch::{load_probe_state, persist_probe_state};
use crate::runtime::dm_mount::{MountGuard, detect_active_slot, mount_super_partition_ro};
use crate::runtime::wpa_ctrl::{WifiScanEntry, WpaCtrlClient};
use crate::runtime::{dhcp, sntp, sys};

const FW_CLASS_PATH_NODE: &str = "/sys/module/firmware_class/parameters/path";
const WIFI_WORK_DIR: &str = "/tmp/aura_wifi";
const RESOLV_CONF_PATH: &str = "/tmp/resolv.conf";
const BORROW_LD_LIBRARY_PATH: &str = "/mnt/aura_vendor/lib64:/mnt/aura_vendor/lib:/mnt/aura_system/system/lib64:/vendor/lib64:/system/lib64";
const USB_TETHER_IFACES: &[&str] = &["usb0", "rndis0", "ncm0", "eth0"];

/// Active recovery Wi-Fi connection summary shown in UI & logs (never contains PSK).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiConnectionInfo {
    pub iface: String,
    pub ssid: String,
    pub ipv4: String,
    pub gateway: Option<String>,
    pub dns_servers: Vec<String>,
    pub rtc_synced: bool,
}

/// Auto-detects active USB reverse tethering / Ethernet interfaces in Recovery.
pub fn detect_usb_reverse_tethering() -> Option<String> {
    for iface in USB_TETHER_IFACES {
        let base = Path::new("/sys/class/net").join(iface);
        if !base.exists() {
            continue;
        }
        let oper = fs::read_to_string(base.join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let carrier = fs::read_to_string(base.join("carrier"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if oper == "up" || carrier == "1" {
            return Some((*iface).to_string());
        }
    }
    None
}

/// Live recovery Wi-Fi session. `Drop` cleanly terminates helper daemons + `wpa_supplicant`,
/// removes `/tmp/aura_wifi`, and unmounts all borrowed RO `super` partitions in reverse order.
pub struct RecoveryWifiSession {
    pub iface: String,
    ctrl_socket: PathBuf,
    work_dir: PathBuf,
    child_pids: Vec<i32>,
    mounts: Vec<MountGuard>,
}

impl RecoveryWifiSession {
    /// Brings up the Wi-Fi interface (loading `.ko` drivers only if `iface` is not already present)
    /// and starts a temporary `wpa_supplicant` bound to `/tmp/aura_wifi/ctrl/{iface}`.
    pub fn bring_up(quirk: Option<&QuirkProfile>) -> RecoveryResult<Self> {
        let iface = quirk
            .map(|q| q.recovery_wifi.iface_name.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("wlan0")
            .to_string();
        let slot = detect_active_slot();
        let work_dir = PathBuf::from(WIFI_WORK_DIR);
        let ctrl_dir = work_dir.join("ctrl");
        let _ = fs::create_dir_all(&ctrl_dir);

        let mut session = Self {
            ctrl_socket: ctrl_dir.join(&iface),
            work_dir,
            iface,
            child_pids: Vec::new(),
            mounts: Vec::new(),
        };

        let iface_sysfs = Path::new("/sys/class/net").join(&session.iface);
        if !iface_sysfs.exists() {
            session.hydrate_wifi_drivers(&slot, quirk)?;
        }

        let wpa_bin = session.locate_wpa_supplicant(&slot, quirk)?;
        let conf_path = session.work_dir.join("wpa_supplicant.conf");
        let conf = format!(
            "ctrl_interface={}\nupdate_config=0\n",
            ctrl_dir.to_string_lossy()
        );
        fs::write(&conf_path, conf)
            .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("write wpa conf: {e}")))?;

        let child = Command::new(&wpa_bin)
            .env("LD_LIBRARY_PATH", BORROW_LD_LIBRARY_PATH)
            .arg("-i")
            .arg(&session.iface)
            .arg("-c")
            .arg(&conf_path)
            .arg("-D")
            .arg("nl80211")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("spawn wpa_supplicant: {e}")))?;
        session.child_pids.push(child.id() as i32);

        let deadline = Instant::now() + Duration::from_millis(2500);
        while Instant::now() < deadline {
            if session.ctrl_socket.exists() {
                return Ok(session);
            }
            thread::sleep(Duration::from_millis(100));
        }
        Err(RecoveryError::UnsupportedRamdisk(format!(
            "wpa_supplicant control socket {} did not appear",
            session.ctrl_socket.display()
        )))
    }

    fn hydrate_wifi_drivers(
        &mut self,
        slot: &str,
        quirk: Option<&QuirkProfile>,
    ) -> RecoveryResult<()> {
        let dlkm_mnt = Path::new("/mnt/aura_vendor_dlkm");
        if let Ok(g) = mount_super_partition_ro("vendor_dlkm", slot, dlkm_mnt, true) {
            self.mounts.push(g);
        }
        let vendor_mnt = Path::new("/mnt/aura_vendor");
        if let Ok(g) = mount_super_partition_ro("vendor", slot, vendor_mnt, false) {
            self.mounts.push(g);
        }

        if let Some(q) = quirk {
            let fw_dir = q
                .recovery_wifi
                .firmware_dirs
                .iter()
                .find(|d| Path::new(d.as_str()).is_dir())
                .map(String::as_str)
                .unwrap_or("/mnt/aura_vendor/firmware");
            if Path::new(fw_dir).is_dir() {
                let _ = fs::write(FW_CLASS_PATH_NODE, fw_dir);
            }

            if !q.recovery_wifi.modules.is_empty()
                && let Some(mod_dir) = find_wifi_modules_dir()
            {
                let state_path = Path::new(DLKM_PROBE_STATE_PATH);
                let mut state = load_probe_state(state_path);
                if state.recover_from_previous_boot().is_some() {
                    let _ = persist_probe_state(state_path, &state);
                }
                let dep_raw = fs::read_to_string(mod_dir.join("modules.dep")).unwrap_or_default();
                let deps = parse_modules_dep(&dep_raw);
                let plan = resolve_explicit_modules_order(&deps, &q.recovery_wifi.modules, &state);
                for rel_ko in &plan.load_order {
                    let full = super::dlkm_touch::resolve_ko_in_modules_dir(&mod_dir, rel_ko);
                    if !full.is_file() {
                        continue;
                    }
                    state.mark_loading(rel_ko);
                    let _ = persist_probe_state(state_path, &state);
                    match File::open(&full).and_then(|f| sys::finit_module_file(&f, "")) {
                        Ok(()) => {}
                        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                        Err(_) => state.add_blacklist(rel_ko),
                    }
                    state.mark_loaded();
                    let _ = persist_probe_state(state_path, &state);
                }
            }

            for (sysfs_path, value) in &q.recovery_wifi.sysfs_triggers {
                if Path::new(sysfs_path).exists() {
                    let _ = fs::write(sysfs_path, value);
                }
            }

            for daemon in &q.recovery_wifi.helper_daemons {
                if let Some(bin) = find_helper_binary(daemon)
                    && let Ok(child) = Command::new(&bin)
                        .env("LD_LIBRARY_PATH", BORROW_LD_LIBRARY_PATH)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                {
                    self.child_pids.push(child.id() as i32);
                }
            }
        }

        let iface_sysfs = Path::new("/sys/class/net").join(&self.iface);
        let deadline = Instant::now() + Duration::from_millis(3000);
        while Instant::now() < deadline {
            if iface_sysfs.exists() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
        Err(RecoveryError::UnsupportedRamdisk(format!(
            "Wi-Fi interface '{}' did not appear after DLKM bringup",
            self.iface
        )))
    }

    fn locate_wpa_supplicant(
        &mut self,
        slot: &str,
        quirk: Option<&QuirkProfile>,
    ) -> RecoveryResult<PathBuf> {
        let mut candidates: Vec<String> = quirk
            .map(|q| q.recovery_wifi.wpa_supplicant_paths.clone())
            .unwrap_or_default();
        candidates.extend([
            "/mnt/aura_vendor/bin/hw/wpa_supplicant".into(),
            "/mnt/aura_system/system/bin/wpa_supplicant".into(),
            "/vendor/bin/hw/wpa_supplicant".into(),
            "/system/bin/wpa_supplicant".into(),
        ]);

        if let Some(found) = candidates.iter().map(PathBuf::from).find(|p| p.is_file()) {
            return Ok(found);
        }
        let sys_mnt = Path::new("/mnt/aura_system");
        if let Ok(g) = mount_super_partition_ro("system", slot, sys_mnt, false) {
            self.mounts.push(g);
        }
        candidates
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .ok_or_else(|| {
                RecoveryError::UnsupportedRamdisk(
                    "wpa_supplicant binary not found on device".into(),
                )
            })
    }

    /// Triggers a scan and returns deduplicated SSIDs sorted strongest-first.
    pub fn scan(&self) -> RecoveryResult<Vec<WifiScanEntry>> {
        let ctrl = WpaCtrlClient::connect(&self.ctrl_socket)?;
        ctrl.scan()?;
        thread::sleep(Duration::from_millis(1200));
        ctrl.scan_results()
    }

    /// Associates with `ssid`, obtains an IPv4 lease via DHCPv4, configures DNS, and syncs RTC.
    pub fn connect(
        &self,
        ssid: &str,
        psk: Option<&ZeroizingSecret>,
        security: WifiSecurityKind,
    ) -> RecoveryResult<WifiConnectionInfo> {
        let ctrl = WpaCtrlClient::connect(&self.ctrl_socket)?;
        let _net_id = ctrl.connect_network(ssid, psk, security)?;

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut associated = false;
        while Instant::now() < deadline {
            if let Ok(st) = ctrl.status()
                && st.wpa_state == "COMPLETED"
            {
                associated = true;
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        if !associated {
            return Err(RecoveryError::UnsupportedRamdisk(
                "Wi-Fi association timed out (check password/signal)".into(),
            ));
        }

        let lease = dhcp::acquire_ipv4_and_configure(&self.iface, Path::new(RESOLV_CONF_PATH))?;
        let rtc_synced = sntp::sync_rtc_if_needed(&[], false)
            .map(|r| r.synced || r.source == "rtc_valid")
            .unwrap_or(false);

        Ok(WifiConnectionInfo {
            iface: self.iface.clone(),
            ssid: ssid.to_string(),
            ipv4: lease.ipv4_string(),
            gateway: lease.gateway_string(),
            dns_servers: lease.dns_strings(),
            rtc_synced,
        })
    }

    /// Connects using an Ed25519-verified ephemeral ticket and **always** wipes `handoff_path`.
    pub fn connect_ephemeral(
        &self,
        ticket: EphemeralWifiCredentials,
        handoff_path: &Path,
    ) -> RecoveryResult<WifiConnectionInfo> {
        let res = self.connect(&ticket.ssid, ticket.psk.as_ref(), ticket.security);
        wipe_ephemeral_handoff_file(&RealSys, handoff_path);
        drop(ticket);
        res
    }

    /// Explicitly tears down daemons, work dir, and RO `super` mounts before flashing/reboot.
    pub fn teardown(self) {
        drop(self);
    }
}

impl Drop for RecoveryWifiSession {
    fn drop(&mut self) {
        while let Some(pid) = self.child_pids.pop() {
            sys::kill_process_graceful(pid, 800);
        }
        let _ = fs::remove_dir_all(&self.work_dir);
        while let Some(guard) = self.mounts.pop() {
            drop(guard);
        }
    }
}

fn find_wifi_modules_dir() -> Option<PathBuf> {
    for base in [
        "/mnt/aura_vendor_dlkm/lib/modules",
        "/vendor_dlkm/lib/modules",
        "/lib/modules",
    ] {
        let p = Path::new(base);
        if p.join("modules.dep").is_file() {
            return Some(p.to_path_buf());
        }
        if let Ok(rd) = fs::read_dir(p) {
            for ent in rd.filter_map(Result::ok) {
                let sub = ent.path();
                if sub.is_dir() && sub.join("modules.dep").is_file() {
                    return Some(sub);
                }
            }
        }
    }
    None
}

fn find_helper_binary(name: &str) -> Option<PathBuf> {
    for dir in [
        "/mnt/aura_vendor/bin",
        "/mnt/aura_vendor/bin/hw",
        "/vendor/bin",
        "/vendor/bin/hw",
    ] {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}
