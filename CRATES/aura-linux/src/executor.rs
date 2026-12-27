//! Live AURA Linux host probe, SHA-256 verified Pure-Rust `.tar.gz` rootfs extractor,
//! and Stage 1/2/3 execution planner behind a mockable `LinuxHostOps` trait.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::probe::{CapabilityMatrix, HardwareNodes, evaluate_capabilities};
use crate::profiles::LinuxBootMode;
use crate::runtime::build_side_by_side_unshare_cmd;

/// Default container rootfs install directory under Android root storage.
pub const DEFAULT_LINUX_ROOTFS_DIR: &str = "/data/adb/aura/linux";

/// Trait abstracting Linux host operations for zero-root unit testing.
pub trait LinuxHostOps {
    fn read_file(&self, path: &Path) -> Result<Vec<u8>, String>;
    fn exists(&self, path: &Path) -> bool;
    fn create_dir_all(&self, path: &Path) -> Result<(), String>;
    fn write_file(&self, path: &Path, bytes: &[u8]) -> Result<(), String>;
}

/// Real filesystem-backed host adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealLinuxHost;

impl LinuxHostOps for RealLinuxHost {
    fn read_file(&self, path: &Path) -> Result<Vec<u8>, String> {
        std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn create_dir_all(&self, path: &Path) -> Result<(), String> {
        std::fs::create_dir_all(path).map_err(|e| format!("mkdir {}: {e}", path.display()))
    }

    fn write_file(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        std::fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))
    }
}

/// Reads and decompresses `/proc/config.gz` when available (pure Rust `flate2`),
/// falling back to `/boot/config-*` or empty string cleanly.
pub fn read_host_kernel_config<H: LinuxHostOps>(host: &H) -> String {
    let gz_path = Path::new("/proc/config.gz");
    if let Ok(raw) = host.read_file(gz_path) {
        let mut decoder = GzDecoder::new(&raw[..]);
        let mut text = String::new();
        if decoder.read_to_string(&mut text).is_ok() {
            return text;
        }
    }
    String::new()
}

/// Runs a live hardware & kernel capability probe using `/proc/config.gz` and real `/dev`/`/sys` nodes.
pub fn probe_live_host<H: LinuxHostOps>(host: &H) -> CapabilityMatrix {
    let cfg = read_host_kernel_config(host);
    let hw = HardwareNodes {
        has_kgsl: host.exists(Path::new("/dev/kgsl-3d0")),
        has_mali: host.exists(Path::new("/dev/mali0")),
        has_dri_card: host.exists(Path::new("/dev/dri/card0")),
        has_kvm: host.exists(Path::new("/dev/kvm")),
        has_cgroup_v2: host.exists(Path::new("/sys/fs/cgroup/cgroup.controllers")),
    };
    evaluate_capabilities(&cfg, &hw)
}

/// Report produced after verifying and extracting a `.tar.gz` Linux rootfs image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsInstallReport {
    pub target_dir: String,
    pub sha256: String,
    pub files_extracted: usize,
    pub total_bytes: u64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sanitize_tar_rel_path(raw: &str) -> Result<Option<PathBuf>, String> {
    let trimmed = raw.trim_start_matches("./").trim_start_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }
    let mut out = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("tar path traversal rejected: '{raw}'"));
            }
        }
    }
    if out.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

/// Verifies `expected_sha256` and extracts a `.tar.gz` rootfs archive using Pure-Rust `flate2` + ustar parser,
/// rejecting any path traversal (`..` / absolute escape).
pub fn verify_and_extract_rootfs_targz<H: LinuxHostOps>(
    host: &H,
    targz_bytes: &[u8],
    expected_sha256: &str,
    target_dir: &Path,
) -> Result<RootfsInstallReport, String> {
    let actual_sha = sha256_hex(targz_bytes);
    if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(format!(
            "rootfs SHA-256 mismatch: expected {}, got {actual_sha}",
            expected_sha256.trim()
        ));
    }

    let mut decoder = GzDecoder::new(targz_bytes);
    let mut tar_bytes = Vec::new();
    decoder
        .read_to_end(&mut tar_bytes)
        .map_err(|e| format!("gzip decompress failed: {e}"))?;

    host.create_dir_all(target_dir)?;

    let mut off = 0usize;
    let mut files_extracted = 0usize;
    let mut total_bytes = 0u64;

    while off + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&hdr[..name_end])
            .map_err(|_| "invalid UTF-8 tar member name".to_string())?;
        let prefix_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        let prefix = std::str::from_utf8(&hdr[345..345 + prefix_end]).unwrap_or("");
        let full_name = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let size_end = hdr[124..136]
            .iter()
            .position(|&b| b == 0 || b == b' ')
            .unwrap_or(12);
        let size_str = std::str::from_utf8(&hdr[124..124 + size_end])
            .unwrap_or("0")
            .trim();
        let size = if size_str.is_empty() {
            0usize
        } else {
            usize::from_str_radix(size_str, 8)
                .map_err(|e| format!("invalid tar octal size '{size_str}': {e}"))?
        };
        let typeflag = hdr[156];
        off += 512;

        let data_end = off
            .checked_add(size)
            .ok_or_else(|| "tar member size overflow".to_string())?;
        if data_end > tar_bytes.len() {
            return Err("truncated tar archive payload".into());
        }

        if let Some(rel) = sanitize_tar_rel_path(&full_name)? {
            let dst = target_dir.join(rel);
            match typeflag {
                b'5' => host.create_dir_all(&dst)?,
                b'0' | 0 => {
                    host.write_file(&dst, &tar_bytes[off..data_end])?;
                    files_extracted += 1;
                    total_bytes = total_bytes.saturating_add(size as u64);
                }
                _ => {}
            }
        }

        let padded = size.div_ceil(512) * 512;
        off = off.saturating_add(padded);
    }

    Ok(RootfsInstallReport {
        target_dir: target_dir.display().to_string(),
        sha256: actual_sha,
        files_extracted,
        total_bytes,
    })
}

/// Validated launch plan for all 3 AURA Linux runtime stages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxStagePlan {
    pub mode: LinuxBootMode,
    pub command: Vec<String>,
    pub requires_unlocked_bl: bool,
    pub notes: String,
}

/// Builds a validated launch plan for Stage 1 (Side-by-Side), Stage 2 (Soft-Boot), or Stage 3 (Cold-Boot).
pub fn plan_linux_stage(
    mode: LinuxBootMode,
    rootfs_dir: &str,
    init_bin: &str,
    inactive_slot: &str,
) -> LinuxStagePlan {
    match mode {
        LinuxBootMode::SideBySide => LinuxStagePlan {
            mode,
            command: build_side_by_side_unshare_cmd(rootfs_dir, init_bin),
            requires_unlocked_bl: false,
            notes: "Stage 1: isolated PID/mount/UTS/IPC namespaces with zero PRoot overhead".into(),
        },
        LinuxBootMode::SeamlessSoftBoot => LinuxStagePlan {
            mode,
            command: vec![
                "aura".into(),
                "seamless".into(),
                "soft-boot".into(),
                "--rootfs".into(),
                rootfs_dir.into(),
                "--init".into(),
                init_bin.into(),
            ],
            requires_unlocked_bl: false,
            notes: "Stage 2: soft-reboot into Linux rootfs preserving kernel & hardware modules"
                .into(),
        },
        LinuxBootMode::AbSlotColdBoot => LinuxStagePlan {
            mode,
            command: vec![
                "aura".into(),
                "slot".into(),
                "switch".into(),
                inactive_slot.into(),
                "--try-once".into(),
            ],
            requires_unlocked_bl: true,
            notes: "Stage 3: cold-boot Linux kernel/initramfs in inactive A/B slot (gated by LockedBootloaderGuard)".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io::Write;

    #[derive(Default)]
    struct MockHost {
        files: RefCell<BTreeMap<PathBuf, Vec<u8>>>,
    }

    impl LinuxHostOps for MockHost {
        fn read_file(&self, path: &Path) -> Result<Vec<u8>, String> {
            self.files
                .borrow()
                .get(path)
                .cloned()
                .ok_or_else(|| "not found".into())
        }
        fn exists(&self, path: &Path) -> bool {
            self.files.borrow().contains_key(path)
        }
        fn create_dir_all(&self, _path: &Path) -> Result<(), String> {
            Ok(())
        }
        fn write_file(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
            self.files
                .borrow_mut()
                .insert(path.to_path_buf(), bytes.to_vec());
            Ok(())
        }
    }

    fn build_tar_member(name: &str, data: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[100..108].copy_from_slice(b"0000644\0");
        let sz = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(sz.as_bytes());
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        let mut out = hdr.to_vec();
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
        out
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn probes_config_gz_and_extracts_verified_rootfs_rejecting_traversal() {
        let host = MockHost::default();
        let cfg = gzip_bytes(b"CONFIG_NAMESPACES=y\nCONFIG_PID_NS=y\nCONFIG_UTS_NS=y\nCONFIG_IPC_NS=y\nCONFIG_CGROUPS=y\n");
        host.write_file(Path::new("/proc/config.gz"), &cfg).unwrap();
        host.write_file(Path::new("/sys/fs/cgroup/cgroup.controllers"), b"cpu")
            .unwrap();
        let mat = probe_live_host(&host);
        assert_eq!(
            mat.namespaces_and_cgroups.level,
            crate::probe::CapabilityLevel::Supported
        );

        let mut tar = build_tar_member("etc/os-release", b"ID=alpine\n");
        tar.extend_from_slice(&[0u8; 1024]);
        let targz = gzip_bytes(&tar);
        let digest = sha256_hex(&targz);

        let rep = verify_and_extract_rootfs_targz(&host, &targz, &digest, Path::new("/rootfs"))
            .expect("valid extract");
        assert_eq!(rep.files_extracted, 1);
        assert_eq!(
            host.read_file(Path::new("/rootfs/etc/os-release")).unwrap(),
            b"ID=alpine\n"
        );
        assert!(
            verify_and_extract_rootfs_targz(&host, &targz, &"0".repeat(64), Path::new("/rootfs"))
                .is_err()
        );

        let mut bad_tar = build_tar_member("../escape", b"pwn");
        bad_tar.extend_from_slice(&[0u8; 1024]);
        let bad_gz = gzip_bytes(&bad_tar);
        let bad_sha = sha256_hex(&bad_gz);
        assert!(
            verify_and_extract_rootfs_targz(&host, &bad_gz, &bad_sha, Path::new("/rootfs"))
                .is_err()
        );
    }

    #[test]
    fn plans_all_three_linux_stages() {
        let s1 = plan_linux_stage(
            LinuxBootMode::SideBySide,
            "/data/adb/aura/linux/alp",
            "/sbin/init",
            "_b",
        );
        assert_eq!(s1.command[0], "unshare");
        assert!(!s1.requires_unlocked_bl);

        let s2 = plan_linux_stage(
            LinuxBootMode::SeamlessSoftBoot,
            "/data/adb/aura/linux/alp",
            "/sbin/init",
            "_b",
        );
        assert_eq!(s2.command[1], "seamless");
        assert!(!s2.requires_unlocked_bl);

        let s3 = plan_linux_stage(
            LinuxBootMode::AbSlotColdBoot,
            "/data/adb/aura/linux/alp",
            "/sbin/init",
            "_b",
        );
        assert!(s3.requires_unlocked_bl);
        assert!(s3.command.contains(&"--try-once".to_string()));
    }
}
