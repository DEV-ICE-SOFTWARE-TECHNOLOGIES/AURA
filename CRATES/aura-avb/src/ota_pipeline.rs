//! On-Device Auto-OTA Pipeline: `otacerts.zip` VFS rule, Virtual-A/B Guard,
//! `update_engine_client` invocation plan, and `127.0.0.1`-only HTTP Range loopback server.

use aura_su::{
    AuraSuInitBootRequest, AvbFooterStrategy, SelfContainedPayload, TrustMode, VfsOp, VfsRuleSpec,
    VfsScope, patch_init_boot_aura_su_with_strategy,
};
use serde::{Deserialize, Serialize};

use crate::footer::SignedAvbFooterHook;
use crate::key::AvbKeyPair;
use crate::pkmd::encode_pkmd;
use crate::sign::resign_vbmeta_for_init_boot;
use crate::verify::{ChainVerificationReport, verify_lock_set};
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

/// Request parameters for patching & re-signing the inactive A/B slot after an OTA update
/// before rebooting under AURA Vault (`AVB Yellow`).
pub struct InactiveSlotResignRequest<'a> {
    pub active_slot: &'a str,
    pub vab_merge_clean: bool,
    pub mode: OtaResignMode,
    pub block_dir: &'a str,
    pub aura_init_bin: &'a [u8],
    pub aura_su_ko: &'a [u8],
    pub pubkey_hex: &'a str,
    pub kmi: &'a str,
    pub self_contained: Option<SelfContainedPayload<'a>>,
    pub dry_run: bool,
}

/// Result returned by [`resign_inactive_slot_for_ota`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InactiveSlotResignReport {
    pub active_slot: String,
    pub inactive_slot: String,
    pub init_boot_path: String,
    pub vbmeta_path: String,
    pub pkmd_sha256: String,
    pub verification: ChainVerificationReport,
    pub wrote_partitions: bool,
}

#[cfg(feature = "full")]
fn normalize_slot_and_inactive(active_slot: &str) -> AvbResult<(String, String)> {
    match active_slot.trim().to_ascii_lowercase().as_str() {
        "a" | "_a" => Ok(("_a".to_string(), "_b".to_string())),
        "b" | "_b" => Ok(("_b".to_string(), "_a".to_string())),
        other => Err(AvbError::InvalidFormat(format!(
            "invalid active slot '{other}' (expected _a or _b)"
        ))),
    }
}

/// OS-free pure helper that patches `stock_init_boot` with AURA-SU, signs its AVB footer,
/// re-signs `stock_vbmeta` (`flags = 0`), and verifies the full chain before returning.
pub fn resign_inactive_slot_images(
    stock_init_boot: &[u8],
    stock_vbmeta: &[u8],
    inactive_slot: &str,
    key: &AvbKeyPair,
    req: &AuraSuInitBootRequest<'_>,
) -> AvbResult<(Vec<u8>, Vec<u8>, ChainVerificationReport)> {
    let algo = key.default_algorithm();
    let pkmd = encode_pkmd(&key.public_key())?;
    let vb_rb = crate::vbmeta::parse_vbmeta(stock_vbmeta)?
        .header
        .rollback_index;
    let ib_rb = crate::footer::parse_avb_footer(stock_init_boot)
        .ok()
        .map(|f| f.vbmeta.header.rollback_index)
        .unwrap_or(0);
    let hook = SignedAvbFooterHook {
        key,
        algo,
        rollback_index: ib_rb.max(vb_rb),
        salt_override: None,
    };
    let effective_req = AuraSuInitBootRequest {
        aura_init_bin: req.aura_init_bin,
        aura_su_ko: req.aura_su_ko,
        pubkey_hex: req.pubkey_hex,
        kmi: req.kmi,
        trust_mode: TrustMode::AuraVault,
        slot: inactive_slot,
        max_output_size: Some(req.max_output_size.unwrap_or(stock_init_boot.len())),
        skip_lkm: req.skip_lkm,
        hooks_enable: req.hooks_enable,
        daemon_path: req.daemon_path,
        self_contained: req.self_contained.clone(),
        enforce_pixel_8mb_budget: true,
    };
    let patched_ib = patch_init_boot_aura_su_with_strategy(
        stock_init_boot,
        &effective_req,
        AvbFooterStrategy::CustomHook(&hook),
    )
    .map_err(|e| AvbError::Io(format!("inactive slot init_boot patch failed: {e}")))?;

    let signed_vb = resign_vbmeta_for_init_boot(stock_vbmeta, &patched_ib.image_bytes, key, algo)?;
    let report = verify_lock_set(&pkmd, &signed_vb, &patched_ib.image_bytes);
    if !report.passed {
        return Err(AvbError::VerificationFailed(
            "inactive slot AVB chain verification failed; aborting with zero writes".into(),
        ));
    }
    Ok((patched_ib.image_bytes, signed_vb, report))
}

/// On-device helper that reads `init_boot<inactive>` and `vbmeta<inactive>`, patches & re-signs
/// both in RAM using the Vault key, verifies the full chain, and writes back ONLY if
/// `verify_lock_set` passes and `!req.dry_run`.
#[cfg(feature = "full")]
pub fn resign_inactive_slot_for_ota(
    sys: &dyn aura_su::SysEnv,
    req: &InactiveSlotResignRequest<'_>,
    key: &AvbKeyPair,
) -> AvbResult<InactiveSlotResignReport> {
    if !req.vab_merge_clean {
        return Err(AvbError::VabMergeInProgress);
    }
    if req.mode != OtaResignMode::OnDeviceVaultKey {
        return Err(AvbError::Vault(
            "ZeroKeyOnDevice mode enabled; sign inactive slot off-device before reboot".into(),
        ));
    }
    let (active_slot, inactive_slot) = normalize_slot_and_inactive(req.active_slot)?;
    let base = std::path::Path::new(req.block_dir);
    let ib_path = base.join(format!("init_boot{inactive_slot}"));
    let vb_path = base.join(format!("vbmeta{inactive_slot}"));

    let stock_ib = sys
        .read_bytes(&ib_path)
        .map_err(|e| AvbError::Io(format!("read {}: {e}", ib_path.display())))?;
    let stock_vb = sys
        .read_bytes(&vb_path)
        .map_err(|e| AvbError::Io(format!("read {}: {e}", vb_path.display())))?;

    let patch_req = AuraSuInitBootRequest {
        aura_init_bin: req.aura_init_bin,
        aura_su_ko: req.aura_su_ko,
        pubkey_hex: req.pubkey_hex,
        kmi: req.kmi,
        trust_mode: TrustMode::AuraVault,
        slot: &inactive_slot,
        max_output_size: Some(stock_ib.len()),
        skip_lkm: false,
        hooks_enable: true,
        daemon_path: None,
        self_contained: req.self_contained.clone(),
        enforce_pixel_8mb_budget: true,
    };

    let (signed_ib, signed_vb, verification) =
        resign_inactive_slot_images(&stock_ib, &stock_vb, &inactive_slot, key, &patch_req)?;

    let wrote_partitions = if !req.dry_run && verification.passed {
        let mut vb_to_write = signed_vb;
        if vb_to_write.len() < stock_vb.len() {
            vb_to_write.resize(stock_vb.len(), 0);
        }
        sys.write_at(&ib_path, 0, &signed_ib)
            .map_err(|e| AvbError::Io(format!("write {}: {e}", ib_path.display())))?;
        sys.write_at(&vb_path, 0, &vb_to_write)
            .map_err(|e| AvbError::Io(format!("write {}: {e}", vb_path.display())))?;
        true
    } else {
        false
    };

    let pkmd_sha256 = key.public_key_sha256_fingerprint()?;
    Ok(InactiveSlotResignReport {
        active_slot,
        inactive_slot,
        init_boot_path: ib_path.to_string_lossy().to_string(),
        vbmeta_path: vb_path.to_string_lossy().to_string(),
        pkmd_sha256,
        verification,
        wrote_partitions,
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

    #[cfg(feature = "full")]
    #[test]
    fn resign_inactive_slot_for_ota_verifies_and_guards_writes() {
        use std::path::Path;

        use aura_su::sys::{FsOps, MockSys};
        use aura_su::{CpioEntry, build_synthetic_boot_image_v4};

        use crate::key::AvbAlgorithm;
        use crate::sign::sign_partition_hash;
        use crate::vbmeta::{
            AvbDescriptor, HashDescriptor, VbMetaBuildOptions, build_signed_vbmeta,
        };
        use crate::verify::verify_lock_set;

        let stock_key = AvbKeyPair::generate_with_seed(2048, [0x13u8; 32]).unwrap();
        let vault_key = AvbKeyPair::generate_with_seed(2048, [0x14u8; 32]).unwrap();
        let algo = AvbAlgorithm::Sha256Rsa2048;

        let ib_raw = build_synthetic_boot_image_v4(
            &[],
            &[CpioEntry::new("init", 0o100755, b"STOCK_INIT".to_vec())],
        );
        let stock_ib = sign_partition_hash(
            &ib_raw,
            64 * 1024,
            "init_boot",
            &[],
            &stock_key,
            algo,
            0,
            None,
        )
        .unwrap();
        let stock_vb = build_signed_vbmeta(
            &[AvbDescriptor::Hash(HashDescriptor {
                image_size: ib_raw.len() as u64,
                hash_algorithm: "sha256".into(),
                flags: 0,
                partition_name: "init_boot".into(),
                salt: vec![1; 32],
                digest: vec![2; 32],
            })],
            &stock_key,
            algo,
            &VbMetaBuildOptions {
                rollback_index: 1_796_428_800,
                ..Default::default()
            },
        )
        .unwrap();

        let sys = MockSys::new();
        let ib_path = Path::new("/dev/block/by-name/init_boot_a");
        let vb_path = Path::new("/dev/block/by-name/vbmeta_a");
        sys.create_dir_all(Path::new("/dev/block/by-name")).unwrap();
        sys.write_bytes(ib_path, &stock_ib).unwrap();
        sys.write_bytes(vb_path, &stock_vb).unwrap();

        let pk_hex = "ab".repeat(32);

        // Dirty VAB merge must abort with zero writes.
        let err_vab = resign_inactive_slot_for_ota(
            &sys,
            &InactiveSlotResignRequest {
                active_slot: "_b",
                vab_merge_clean: false,
                mode: OtaResignMode::OnDeviceVaultKey,
                block_dir: "/dev/block/by-name",
                aura_init_bin: b"AURA_INIT",
                aura_su_ko: b"AURA_KO",
                pubkey_hex: &pk_hex,
                kmi: "android14-6.1",
                self_contained: None,
                dry_run: false,
            },
            &vault_key,
        )
        .unwrap_err();
        assert_eq!(err_vab, AvbError::VabMergeInProgress);
        assert_eq!(sys.read_bytes(ib_path).unwrap(), stock_ib);
        assert_eq!(sys.read_bytes(vb_path).unwrap(), stock_vb);

        // ZeroKeyOnDevice mode must abort with zero writes.
        let err_zero = resign_inactive_slot_for_ota(
            &sys,
            &InactiveSlotResignRequest {
                active_slot: "_b",
                vab_merge_clean: true,
                mode: OtaResignMode::ZeroKeyOnDevice,
                block_dir: "/dev/block/by-name",
                aura_init_bin: b"AURA_INIT",
                aura_su_ko: b"AURA_KO",
                pubkey_hex: &pk_hex,
                kmi: "android14-6.1",
                self_contained: None,
                dry_run: false,
            },
            &vault_key,
        )
        .unwrap_err();
        assert!(matches!(err_zero, AvbError::Vault(_)));
        assert_eq!(sys.read_bytes(vb_path).unwrap(), stock_vb);

        // Dry run verifies chain without touching block devices.
        let dry = resign_inactive_slot_for_ota(
            &sys,
            &InactiveSlotResignRequest {
                active_slot: "_b",
                vab_merge_clean: true,
                mode: OtaResignMode::OnDeviceVaultKey,
                block_dir: "/dev/block/by-name",
                aura_init_bin: b"AURA_INIT",
                aura_su_ko: b"AURA_KO",
                pubkey_hex: &pk_hex,
                kmi: "android14-6.1",
                self_contained: None,
                dry_run: true,
            },
            &vault_key,
        )
        .unwrap();
        assert_eq!(dry.inactive_slot, "_a");
        assert!(dry.verification.passed);
        assert!(!dry.wrote_partitions);
        assert_eq!(sys.read_bytes(ib_path).unwrap(), stock_ib);

        // Live run writes verified pair targeting inactive slot `_a`.
        let live = resign_inactive_slot_for_ota(
            &sys,
            &InactiveSlotResignRequest {
                active_slot: "_b",
                vab_merge_clean: true,
                mode: OtaResignMode::OnDeviceVaultKey,
                block_dir: "/dev/block/by-name",
                aura_init_bin: b"AURA_INIT",
                aura_su_ko: b"AURA_KO",
                pubkey_hex: &pk_hex,
                kmi: "android14-6.1",
                self_contained: None,
                dry_run: false,
            },
            &vault_key,
        )
        .unwrap();
        assert!(live.wrote_partitions);
        let new_ib = sys.read_bytes(ib_path).unwrap();
        let new_vb = sys.read_bytes(vb_path).unwrap();
        let pkmd = encode_pkmd(&vault_key.public_key()).unwrap();
        assert!(verify_lock_set(&pkmd, &new_vb, &new_ib).passed);
        assert_eq!(
            crate::footer::parse_avb_footer(&new_ib)
                .unwrap()
                .vbmeta
                .header
                .rollback_index,
            1_796_428_800
        );

        // Tampered vbmeta (missing init_boot descriptor) aborts with zero writes.
        let bad_vb =
            build_signed_vbmeta(&[], &stock_key, algo, &VbMetaBuildOptions::default()).unwrap();
        sys.write_bytes(vb_path, &bad_vb).unwrap();
        assert!(
            resign_inactive_slot_for_ota(
                &sys,
                &InactiveSlotResignRequest {
                    active_slot: "_b",
                    vab_merge_clean: true,
                    mode: OtaResignMode::OnDeviceVaultKey,
                    block_dir: "/dev/block/by-name",
                    aura_init_bin: b"AURA_INIT",
                    aura_su_ko: b"AURA_KO",
                    pubkey_hex: &pk_hex,
                    kmi: "android14-6.1",
                    self_contained: None,
                    dry_run: false,
                },
                &vault_key,
            )
            .is_err()
        );
        assert_eq!(sys.read_bytes(vb_path).unwrap(), bad_vb);
    }
}
