//! Pure-Rust `wpa_supplicant` control-interface client (`UnixDatagram`).
//! Zero C libraries (`libwpa_client` is NOT used). Strictly `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aura_su::{WifiSecurityKind, ZeroizingSecret};

use crate::converter::{RecoveryError, RecoveryResult};

static CTRL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Single deduplicated Wi-Fi access point parsed from `SCAN_RESULTS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiScanEntry {
    pub bssid: String,
    pub freq_mhz: u32,
    pub signal_dbm: i32,
    pub security: WifiSecurityKind,
    pub ssid: String,
}

/// Subset of `STATUS` key-value pairs reported by `wpa_supplicant`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WpaStatus {
    pub wpa_state: String,
    pub ssid: Option<String>,
    pub ip_address: Option<String>,
    pub key_mgmt: Option<String>,
}

/// Pure-Rust `UnixDatagram` client bound to an ephemeral local socket path.
pub struct WpaCtrlClient {
    sock: UnixDatagram,
    local_path: PathBuf,
}

impl WpaCtrlClient {
    /// Connects to a `wpa_supplicant` control socket (e.g. `/tmp/aura_wifi/ctrl/wlan0`).
    pub fn connect(ctrl_socket_path: &Path) -> RecoveryResult<Self> {
        let seq = CTRL_SEQ.fetch_add(1, Ordering::Relaxed);
        let local_path =
            std::env::temp_dir().join(format!("aura_wpa_ctrl_{}_{seq}.sock", std::process::id()));
        let _ = fs::remove_file(&local_path);
        let sock = UnixDatagram::bind(&local_path)
            .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("wpa_ctrl bind: {e}")))?;
        sock.set_read_timeout(Some(Duration::from_millis(2500)))
            .ok();
        sock.set_write_timeout(Some(Duration::from_millis(1500)))
            .ok();
        if let Err(e) = sock.connect(ctrl_socket_path) {
            let _ = fs::remove_file(&local_path);
            return Err(RecoveryError::UnsupportedRamdisk(format!(
                "wpa_ctrl connect {}: {e}",
                ctrl_socket_path.display()
            )));
        }
        Ok(Self { sock, local_path })
    }

    /// Sends one command and returns its reply, ignoring unsolicited `<N>CTRL-EVENT-...` lines.
    pub fn request(&self, cmd: &str) -> RecoveryResult<String> {
        self.sock
            .send(cmd.as_bytes())
            .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("wpa_ctrl send: {e}")))?;
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut buf = [0u8; 8192];
        loop {
            if Instant::now() >= deadline {
                return Err(RecoveryError::UnsupportedRamdisk(
                    "wpa_ctrl command timed out".into(),
                ));
            }
            match self.sock.recv(&mut buf) {
                Ok(n) => {
                    let s = String::from_utf8_lossy(&buf[..n]);
                    if s.starts_with('<') {
                        continue;
                    }
                    return Ok(s.into_owned());
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    return Err(RecoveryError::UnsupportedRamdisk(format!(
                        "wpa_ctrl recv: {e}"
                    )));
                }
            }
        }
    }

    pub fn scan(&self) -> RecoveryResult<()> {
        let reply = self.request("SCAN")?;
        if reply.trim() == "OK" || reply.contains("FAIL-BUSY") {
            return Ok(());
        }
        Err(RecoveryError::UnsupportedRamdisk(format!(
            "wpa_ctrl SCAN rejected: {}",
            reply.trim()
        )))
    }

    pub fn scan_results(&self) -> RecoveryResult<Vec<WifiScanEntry>> {
        let raw = self.request("SCAN_RESULTS")?;
        Ok(parse_scan_results(&raw))
    }

    pub fn status(&self) -> RecoveryResult<WpaStatus> {
        let raw = self.request("STATUS")?;
        Ok(parse_wpa_status(&raw))
    }

    pub fn disconnect(&self) -> RecoveryResult<()> {
        let _ = self.request("DISCONNECT")?;
        Ok(())
    }

    /// Configures and selects a network (Open, WPA2-PSK, WPA3-SAE, or WPA2/WPA3 transition).
    /// Never includes any PSK content in error messages or logs.
    pub fn connect_network(
        &self,
        ssid: &str,
        psk: Option<&ZeroizingSecret>,
        security: WifiSecurityKind,
    ) -> RecoveryResult<u32> {
        validate_wpa_field("ssid", ssid)?;
        if ssid.is_empty() || ssid.len() > 32 {
            return Err(RecoveryError::UnsupportedRamdisk(
                "Wi-Fi SSID must be 1..=32 bytes".into(),
            ));
        }

        let id_raw = self.request("ADD_NETWORK")?;
        let net_id: u32 = id_raw.trim().parse().map_err(|_| {
            RecoveryError::UnsupportedRamdisk(format!(
                "ADD_NETWORK unexpected reply: {}",
                id_raw.trim()
            ))
        })?;

        let set_ok = |cmd: &str, label: &str| -> RecoveryResult<()> {
            let r = self.request(cmd)?;
            if r.trim() == "OK" {
                Ok(())
            } else {
                Err(RecoveryError::UnsupportedRamdisk(format!(
                    "SET_NETWORK {label} failed"
                )))
            }
        };

        let quoted_ssid = format!("\"{}\"", escape_wpa_quoted(ssid));
        set_ok(&format!("SET_NETWORK {net_id} ssid {quoted_ssid}"), "ssid")?;

        match security {
            WifiSecurityKind::Open => {
                set_ok(&format!("SET_NETWORK {net_id} key_mgmt NONE"), "key_mgmt")?;
            }
            WifiSecurityKind::Wpa2Psk => {
                let secret = require_psk(psk)?;
                set_ok(
                    &format!("SET_NETWORK {net_id} key_mgmt WPA-PSK"),
                    "key_mgmt",
                )?;
                let mut cmd = format!("SET_NETWORK {net_id} psk \"{}\"", escape_wpa_quoted(secret));
                let res = set_ok(&cmd, "psk");
                cmd.clear();
                res?;
            }
            WifiSecurityKind::Wpa3Sae => {
                let secret = require_psk(psk)?;
                set_ok(&format!("SET_NETWORK {net_id} key_mgmt SAE"), "key_mgmt")?;
                set_ok(&format!("SET_NETWORK {net_id} ieee80211w 2"), "ieee80211w")?;
                let mut cmd = format!(
                    "SET_NETWORK {net_id} sae_password \"{}\"",
                    escape_wpa_quoted(secret)
                );
                let res = set_ok(&cmd, "sae_password");
                cmd.clear();
                res?;
            }
            WifiSecurityKind::Wpa2Wpa3 => {
                let secret = require_psk(psk)?;
                set_ok(
                    &format!("SET_NETWORK {net_id} key_mgmt WPA-PSK SAE"),
                    "key_mgmt",
                )?;
                set_ok(&format!("SET_NETWORK {net_id} ieee80211w 1"), "ieee80211w")?;
                let mut cmd = format!("SET_NETWORK {net_id} psk \"{}\"", escape_wpa_quoted(secret));
                let res = set_ok(&cmd, "psk");
                cmd.clear();
                res?;
            }
        }

        let en = self.request(&format!("ENABLE_NETWORK {net_id}"))?;
        if en.trim() != "OK" {
            return Err(RecoveryError::UnsupportedRamdisk(
                "ENABLE_NETWORK failed".into(),
            ));
        }
        let sel = self.request(&format!("SELECT_NETWORK {net_id}"))?;
        if sel.trim() != "OK" {
            return Err(RecoveryError::UnsupportedRamdisk(
                "SELECT_NETWORK failed".into(),
            ));
        }
        Ok(net_id)
    }
}

impl Drop for WpaCtrlClient {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.local_path);
    }
}

fn require_psk(psk: Option<&ZeroizingSecret>) -> RecoveryResult<&str> {
    let sec = psk
        .ok_or_else(|| RecoveryError::UnsupportedRamdisk("Wi-Fi password required".into()))?
        .as_str()
        .map_err(|_| RecoveryError::UnsupportedRamdisk("Wi-Fi password must be UTF-8".into()))?;
    validate_wpa_field("password", sec)?;
    if sec.len() < 8 || sec.len() > 64 {
        return Err(RecoveryError::UnsupportedRamdisk(
            "Wi-Fi password must be 8..=64 characters".into(),
        ));
    }
    Ok(sec)
}

fn validate_wpa_field(label: &str, val: &str) -> RecoveryResult<()> {
    if val.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "Wi-Fi {label} contains invalid control characters"
        )));
    }
    Ok(())
}

fn escape_wpa_quoted(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Decodes `\xNN` escapes emitted by `wpa_supplicant` in `SCAN_RESULTS` SSIDs.
pub fn decode_wpa_ssid_escapes(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'x'
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3]))
        {
            out.push((hi << 4) | lo);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses `wpa_supplicant` `SCAN_RESULTS`, deduplicates by SSID keeping strongest RSSI,
/// and sorts strongest-first.
pub fn parse_scan_results(raw: &str) -> Vec<WifiScanEntry> {
    let mut by_ssid: BTreeMap<String, WifiScanEntry> = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() || trimmed.starts_with("bssid ") {
            continue;
        }
        let mut parts = trimmed.splitn(5, '\t');
        let (Some(bssid), Some(freq_s), Some(sig_s), Some(flags), Some(ssid_raw)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        let ssid = decode_wpa_ssid_escapes(ssid_raw).trim().to_string();
        if ssid.is_empty() {
            continue;
        }
        let freq_mhz = freq_s.trim().parse::<u32>().unwrap_or(0);
        let signal_dbm = sig_s.trim().parse::<i32>().unwrap_or(-100);
        let security = classify_wpa_flags(flags);
        let entry = WifiScanEntry {
            bssid: bssid.trim().to_string(),
            freq_mhz,
            signal_dbm,
            security,
            ssid: ssid.clone(),
        };
        match by_ssid.get(&ssid) {
            Some(prev) if prev.signal_dbm >= entry.signal_dbm => {}
            _ => {
                by_ssid.insert(ssid, entry);
            }
        }
    }
    let mut out: Vec<WifiScanEntry> = by_ssid.into_values().collect();
    out.sort_by(|a, b| b.signal_dbm.cmp(&a.signal_dbm).then(a.ssid.cmp(&b.ssid)));
    out
}

pub fn classify_wpa_flags(flags: &str) -> WifiSecurityKind {
    let upper = flags.to_ascii_uppercase();
    let has_sae = upper.contains("SAE");
    let has_wpa2 = upper.contains("WPA2") || upper.contains("PSK");
    match (has_wpa2, has_sae) {
        (true, true) => WifiSecurityKind::Wpa2Wpa3,
        (false, true) => WifiSecurityKind::Wpa3Sae,
        (true, false) => WifiSecurityKind::Wpa2Psk,
        (false, false) => WifiSecurityKind::Open,
    }
}

/// Parses key-value lines emitted by `wpa_supplicant` `STATUS`.
pub fn parse_wpa_status(raw: &str) -> WpaStatus {
    let mut st = WpaStatus::default();
    for line in raw.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        match k {
            "wpa_state" => st.wpa_state = v.to_string(),
            "ssid" => st.ssid = Some(decode_wpa_ssid_escapes(v)),
            "ip_address" => st.ip_address = Some(v.to_string()),
            "key_mgmt" => st.key_mgmt = Some(v.to_string()),
            _ => {}
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn parses_and_deduplicates_scan_results_with_escapes() {
        let raw = "\
bssid / frequency / signal level / flags / ssid\n\
aa:bb:cc:dd:ee:01\t5180\t-68\t[WPA2-PSK-CCMP][ESS]\tHomeNet\n\
aa:bb:cc:dd:ee:02\t2412\t-45\t[WPA2-PSK-CCMP][ESS]\tHomeNet\n\
aa:bb:cc:dd:ee:03\t5200\t-52\t[WPA2-SAE-CCMP][ESS]\tModernWpa3\n\
aa:bb:cc:dd:ee:04\t5220\t-60\t[WPA2-PSK+SAE-CCMP][ESS]\tMixed\n\
aa:bb:cc:dd:ee:05\t2437\t-75\t[ESS]\tCaf\\xc3\\xa9\n\
aa:bb:cc:dd:ee:06\t2462\t-40\t[ESS]\t\n";

        let list = parse_scan_results(raw);
        assert_eq!(list.len(), 4);
        assert_eq!(list[0].ssid, "HomeNet");
        assert_eq!(list[0].signal_dbm, -45);
        assert_eq!(list[0].security, WifiSecurityKind::Wpa2Psk);
        assert_eq!(list[1].ssid, "ModernWpa3");
        assert_eq!(list[1].security, WifiSecurityKind::Wpa2Wpa3);
        assert_eq!(list[2].ssid, "Mixed");
        assert_eq!(list[2].security, WifiSecurityKind::Wpa2Wpa3);
        assert_eq!(list[3].ssid, "Café");
        assert_eq!(list[3].security, WifiSecurityKind::Open);
        assert_eq!(
            classify_wpa_flags("[SAE-CCMP][ESS]"),
            WifiSecurityKind::Wpa3Sae
        );
    }

    #[test]
    fn mock_unix_datagram_server_exercises_scan_wpa2_wpa3_and_status() {
        let srv_path = std::env::temp_dir().join(format!(
            "aura_wpa_mock_{}_{}.sock",
            std::process::id(),
            CTRL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_file(&srv_path);
        let srv = UnixDatagram::bind(&srv_path).expect("bind mock server");
        srv.set_read_timeout(Some(Duration::from_secs(3))).ok();

        let srv_handle = thread::spawn(move || {
            let mut log = Vec::new();
            let mut buf = [0u8; 1024];
            for _ in 0..16 {
                let Ok((n, peer)) = srv.recv_from(&mut buf) else {
                    break;
                };
                let peer_path = peer.as_pathname().expect("client pathname");
                let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
                log.push(cmd.clone());
                if cmd == "SCAN" {
                    let _ = srv.send_to(b"<3>CTRL-EVENT-SCAN-STARTED ", peer_path);
                    let _ = srv.send_to(b"OK\n", peer_path);
                } else if cmd == "SCAN_RESULTS" {
                    let _ = srv.send_to(
                        b"bssid / frequency / signal level / flags / ssid\n00:11:22:33:44:55\t5180\t-48\t[SAE-CCMP][ESS]\tLab3\n",
                        peer_path,
                    );
                } else if cmd == "ADD_NETWORK" {
                    let _ = srv.send_to(b"0\n", peer_path);
                } else if cmd == "STATUS" {
                    let _ = srv.send_to(
                        b"wpa_state=COMPLETED\nssid=Lab3\nkey_mgmt=SAE\nip_address=192.168.1.25\n",
                        peer_path,
                    );
                } else {
                    let _ = srv.send_to(b"OK\n", peer_path);
                }
            }
            log
        });

        let client = WpaCtrlClient::connect(&srv_path).expect("connect mock client");
        client.scan().expect("scan");
        let res = client.scan_results().expect("scan_results");
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].ssid, "Lab3");
        assert_eq!(res[0].security, WifiSecurityKind::Wpa3Sae);

        let psk = ZeroizingSecret::from_string("VerySecret123!".into());
        assert_eq!(
            client
                .connect_network("Lab3", Some(&psk), WifiSecurityKind::Wpa3Sae)
                .unwrap(),
            0
        );
        assert_eq!(
            client
                .connect_network("Lab2", Some(&psk), WifiSecurityKind::Wpa2Psk)
                .unwrap(),
            0
        );
        let st = client.status().unwrap();
        assert_eq!(st.wpa_state, "COMPLETED");
        assert_eq!(st.ssid.as_deref(), Some("Lab3"));
        assert_eq!(st.key_mgmt.as_deref(), Some("SAE"));
        drop(client);

        let log = srv_handle.join().unwrap();
        assert!(log.iter().any(|c| c == "SET_NETWORK 0 key_mgmt SAE"));
        assert!(log.iter().any(|c| c == "SET_NETWORK 0 ieee80211w 2"));
        assert!(
            log.iter()
                .any(|c| c.starts_with("SET_NETWORK 0 sae_password "))
        );
        assert!(log.iter().any(|c| c == "SET_NETWORK 0 key_mgmt WPA-PSK"));
        assert!(log.iter().any(|c| c == "ENABLE_NETWORK 0"));
        assert!(log.iter().any(|c| c == "SELECT_NETWORK 0"));
        let _ = fs::remove_file(&srv_path);
    }
}
