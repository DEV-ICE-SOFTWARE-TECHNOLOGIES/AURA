//! On-Device Auto-OTA Pipeline: `otacerts.zip` VFS rule, Virtual-A/B Guard,
//! `update_engine_client` invocation plan, and `127.0.0.1`-only HTTP Range loopback server.

use aura_su::{VfsOp, VfsRuleSpec, VfsScope};
use serde::{Deserialize, Serialize};

use crate::{AvbError, AvbResult};

pub const OTACERTS_TARGET_PATH: &str = "/system/etc/security/otacerts.zip";
pub const OTACERTS_BACKING_PATH: &str = "/data/adb/aura/vault/otacerts.zip";

/// Key custody strategy for on-device OTA re-signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtaResignMode {
    /// Vault key stays encrypted (`0600`) in `/data/adb/aura/vault-keys.enc` on-device.
    #[default]
    OnDeviceVaultKey,
    /// Private key never resides on device; patched images are signed off-device (WebFastboot/PC).
    ZeroKeyOnDevice,
}

/// Actionable plan emitted for `update_engine_client` targeting the inactive A/B slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoOtaPlan {
    pub inactive_slot: String,
    pub mode: OtaResignMode,
    pub payload_size: u64,
    pub loopback_url: String,
    pub update_engine_args: Vec<String>,
}

/// Builds the Zero-Touch `VfsScope::System` rule overlaying `/system/etc/security/otacerts.zip`
/// so `update_engine` trusts the user's Vault OTA certificate without modifying banking apps.
pub fn build_otacerts_vfs_rule(rule_id: u32, backing_path: Option<&str>) -> VfsRuleSpec {
    VfsRuleSpec {
        rule_id,
        op: VfsOp::Replace,
        scope: VfsScope::System,
        target_path: OTACERTS_TARGET_PATH.to_string(),
        backing_path: Some(backing_path.unwrap_or(OTACERTS_BACKING_PATH).to_string()),
        target_uids: Vec::new(),
        selinux_ctx: "u:object_r:system_file:s0".to_string(),
        uid: 0,
        gid: 0,
        mode: 0o644,
    }
}

/// Validates Virtual-A/B merge state and constructs the exact `update_engine_client` arguments.
pub fn plan_auto_ota_resign(
    vab_merge_clean: bool,
    inactive_slot: &str,
    payload_size: u64,
    mode: OtaResignMode,
    loopback_port: u16,
) -> AvbResult<AutoOtaPlan> {
    if !vab_merge_clean {
        return Err(AvbError::VabMergeInProgress);
    }
    let slot = match inactive_slot.trim().to_ascii_lowercase().as_str() {
        "a" | "_a" => "_a".to_string(),
        "b" | "_b" => "_b".to_string(),
        other => {
            return Err(AvbError::InvalidFormat(format!(
                "invalid inactive slot '{other}' (expected _a or _b)"
            )));
        }
    };
    let loopback_url = format!("http://127.0.0.1:{loopback_port}/payload.bin");
    let update_engine_args = vec![
        "--update".to_string(),
        "--follow".to_string(),
        format!("--payload={loopback_url}"),
        "--offset=0".to_string(),
        format!("--size={payload_size}"),
        "--headers=SWITCH_SLOT_ON_REBOOT=1".to_string(),
    ];
    Ok(AutoOtaPlan {
        inactive_slot: slot,
        mode,
        payload_size,
        loopback_url,
        update_engine_args,
    })
}

/// Temporary `127.0.0.1`-only loopback HTTP server serving `payload.bin` with `206 Partial Content`.
#[cfg(feature = "full")]
pub struct LoopbackOtaServer {
    port: u16,
    stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(feature = "full")]
impl LoopbackOtaServer {
    /// Binds strictly to `127.0.0.1:0` (never `0.0.0.0`).
    pub fn start(payload_bytes: std::sync::Arc<Vec<u8>>) -> AvbResult<Self> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| AvbError::Io(format!("bind 127.0.0.1:0 failed: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| AvbError::Io(format!("local_addr failed: {e}")))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| AvbError::Io(format!("set_nonblocking failed: {e}")))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stop_flag);
        let handle = std::thread::spawn(move || {
            while !stop_worker.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let mut reader = match stream.try_clone() {
                            Ok(c) => BufReader::new(c),
                            Err(_) => continue,
                        };
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let mut range_hdr: Option<String> = None;
                        loop {
                            let mut line = String::new();
                            let n = reader.read_line(&mut line).unwrap_or(0);
                            if n == 0 || line == "\r\n" || line == "\n" {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("range")
                            {
                                range_hdr = Some(v.trim().to_string());
                            }
                        }

                        if path != "/payload.bin" || (method != "GET" && method != "HEAD") {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            continue;
                        }

                        let total = payload_bytes.len();
                        if let Some(raw_range) = range_hdr
                            && let Some((start, end)) = parse_byte_range(&raw_range, total)
                        {
                            let len = end - start + 1;
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {len}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            if method == "GET" {
                                let _ = stream.write_all(&payload_bytes[start..=end]);
                            }
                        } else {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {total}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            if method == "GET" {
                                let _ = stream.write_all(&payload_bytes);
                            }
                        }
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            port,
            stop_flag,
            handle: Some(handle),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/payload.bin", self.port)
    }

    pub fn stop(&mut self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(feature = "full")]
impl Drop for LoopbackOtaServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(feature = "full")]
fn parse_byte_range(header: &str, total: usize) -> Option<(usize, usize)> {
    if total == 0 {
        return None;
    }
    let spec = header.strip_prefix("bytes=")?.trim();
    let (s_str, e_str) = spec.split_once('-')?;
    let start = s_str.trim().parse::<usize>().ok()?;
    if start >= total {
        return None;
    }
    let end = if e_str.trim().is_empty() {
        total - 1
    } else {
        e_str.trim().parse::<usize>().ok()?.min(total - 1)
    };
    (start <= end).then_some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_ota_plan_blocks_dirty_vab_and_builds_otacerts_rule() {
        assert_eq!(
            plan_auto_ota_resign(false, "_b", 1024, OtaResignMode::OnDeviceVaultKey, 8080),
            Err(AvbError::VabMergeInProgress)
        );
        let plan =
            plan_auto_ota_resign(true, "a", 4096, OtaResignMode::ZeroKeyOnDevice, 45678).unwrap();
        assert_eq!(plan.inactive_slot, "_a");
        assert!(plan.loopback_url.starts_with("http://127.0.0.1:45678/"));
        assert!(plan.update_engine_args.contains(&"--update".to_string()));

        let rule = build_otacerts_vfs_rule(77, None);
        assert_eq!(rule.scope, VfsScope::System);
        assert_eq!(rule.target_path, OTACERTS_TARGET_PATH);
        assert!(rule.target_uids.is_empty());
    }

    #[cfg(feature = "full")]
    #[test]
    fn loopback_ota_server_serves_head_full_get_and_206_range() {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::sync::Arc;

        let data: Vec<u8> = (0u8..128).collect();
        let mut srv = LoopbackOtaServer::start(Arc::new(data.clone())).unwrap();
        let addr = format!("127.0.0.1:{}", srv.port());

        // HEAD
        let mut s1 = TcpStream::connect(&addr).unwrap();
        s1.write_all(b"HEAD /payload.bin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).unwrap();
        assert!(r1.starts_with("HTTP/1.1 200 OK"));
        assert!(r1.contains("Content-Length: 128"));

        // 206 Partial Content
        let mut s2 = TcpStream::connect(&addr).unwrap();
        s2.write_all(b"GET /payload.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=16-47\r\n\r\n")
            .unwrap();
        let mut r2 = Vec::new();
        s2.read_to_end(&mut r2).unwrap();
        let split = r2.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdr = String::from_utf8_lossy(&r2[..split]);
        assert!(hdr.starts_with("HTTP/1.1 206 Partial Content"));
        assert!(hdr.contains("Content-Range: bytes 16-47/128"));
        assert_eq!(&r2[split + 4..], &data[16..=47]);

        srv.stop();
    }
}
