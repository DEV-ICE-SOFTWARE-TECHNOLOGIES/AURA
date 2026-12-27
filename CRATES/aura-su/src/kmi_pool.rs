//! Pure-Rust KMI Pool Manifest Resolver & `init_boot` Patcher Coupling.
//!
//! OS-free core (`#![forbid(unsafe_code)]`, `wasm32-unknown-unknown`-compatible) supporting:
//! - Strict `kmi-pool-manifest.json` (`schema_version = 1`) parsing & validation
//! - Authoritative KMI extraction from `boot<slot>` kernel binary
//! - Exact KMI matching, SHA-256 verification, ELF64 `EM_AARCH64` check, and `.ko` `vermagic` check
//! - Fail-closed `LockedBootloaderGuard` (`WritePermit`) enforcement before any flash write
//! - Feature-gated sources: `OfflineZipLkmSource`, `LocalDirLkmSource`, and `OnlineGithubLkmSource`

#![forbid(unsafe_code)]

#[cfg(feature = "full")]
use std::path::PathBuf;

use aura_pkg::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::boot_img_core::{
    AuraSuInitBootReport, AuraSuInitBootRequest, patch_init_boot_aura_su_bytes,
};
use crate::error::{RootError, RootResult};
use crate::kmi::{
    KmiSource, parse_kmi_from_kernel_bytes, parse_kmi_from_vermagic, parse_kmi_string,
};
use crate::session_guard::{
    BootloaderState, GuardError, ProtectedOperation, SessionMode, WritePermit,
};
use crate::uapi::TrustMode;

pub const KMI_POOL_SCHEMA_VERSION: u32 = 1;
pub const KMI_POOL_MANIFEST_PATH: &str = "/data/adb/aura/kmi-pool-manifest.json";
const MIN_LKM_ELF_BYTES: usize = 4 * 1024;
const EM_AARCH64: u16 = 183;

/// Single verified GKI 2.0 `aura_su.ko` artifact entry inside `kmi-pool-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmiPoolEntry {
    pub kmi: String,
    #[serde(default)]
    pub kernel_release_pattern: String,
    pub asset_name: String,
    pub zip_entry: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub build_id: String,
    #[serde(default)]
    pub vermagic: String,
    #[serde(default)]
    pub page_size: String,
    #[serde(default)]
    pub elf_machine: String,
}

/// Pool manifest emitted by `.github/workflows/lkm-kmi.yml` (`SCRIPTS/generate_kmi_pool_manifest.py`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmiPoolManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub release_tag: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub entries: Vec<KmiPoolEntry>,
}

impl KmiPoolManifest {
    /// Parses and validates a `kmi-pool-manifest.json` document.
    pub fn from_json(raw: &str) -> RootResult<Self> {
        let parsed: Self = serde_json::from_str(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn validate(&self) -> RootResult<()> {
        if self.schema_version != KMI_POOL_SCHEMA_VERSION {
            return Err(RootError::ArtifactVerificationFailed(format!(
                "unsupported kmi-pool-manifest schema_version {} (expected {KMI_POOL_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        for entry in &self.entries {
            parse_kmi_string(&entry.kmi, KmiSource::BootKernelBinary)?;
            let sha = entry.sha256.trim();
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(RootError::ArtifactVerificationFailed(format!(
                    "invalid sha256 digest for KMI `{}`",
                    entry.kmi
                )));
            }
            if entry.asset_name.trim().is_empty()
                || entry.asset_name.contains('/')
                || entry.asset_name.contains("..")
            {
                return Err(RootError::ArtifactVerificationFailed(format!(
                    "unsafe asset_name `{}` for KMI `{}`",
                    entry.asset_name, entry.kmi
                )));
            }
            if entry.zip_entry.trim().is_empty()
                || entry.zip_entry.starts_with('/')
                || entry.zip_entry.contains("..")
            {
                return Err(RootError::ArtifactVerificationFailed(format!(
                    "unsafe zip_entry `{}` for KMI `{}`",
                    entry.zip_entry, entry.kmi
                )));
            }
        }
        Ok(())
    }

    /// Strict exact KMI lookup (fails closed on missing KMI; never falls back to a different KMI).
    pub fn find_exact_kmi(&self, kmi: &str) -> RootResult<&KmiPoolEntry> {
        let normalized = parse_kmi_string(kmi, KmiSource::BootKernelBinary)?.kmi;
        self.entries
            .iter()
            .find(|e| e.kmi.trim().eq_ignore_ascii_case(&normalized))
            .ok_or_else(|| {
                RootError::InvalidKmi(format!(
                    "no aura_su.ko artifact in KMI pool manifest for exact KMI `{normalized}`"
                ))
            })
    }

    /// Constructs the verified HTTPS GitHub Release download URL for `entry`.
    pub fn release_download_url(&self, entry: &KmiPoolEntry) -> RootResult<String> {
        let repo = if self.repo.trim().is_empty() {
            "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA"
        } else {
            self.repo.trim()
        };
        let tag = self.release_tag.trim();
        if tag.is_empty() || tag == "dev" || tag == "pending" {
            return Err(RootError::ArtifactVerificationFailed(format!(
                "invalid release_tag `{tag}` for online KMI download"
            )));
        }
        Ok(format!(
            "https://github.com/{repo}/releases/download/{tag}/{}",
            entry.asset_name
        ))
    }
}

/// OS-free ELF64 little-endian `EM_AARCH64` check for `aura_su.ko` payloads.
fn verify_ko_elf_aarch64(bytes: &[u8]) -> RootResult<()> {
    if bytes.len() < MIN_LKM_ELF_BYTES {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "aura_su.ko too small ({} bytes < {MIN_LKM_ELF_BYTES})",
            bytes.len()
        )));
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err(RootError::ArtifactVerificationFailed(
            "aura_su.ko missing \\x7fELF magic".into(),
        ));
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "aura_su.ko must be ELF64 little-endian (class={}, data={})",
            bytes[4], bytes[5]
        )));
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_machine != EM_AARCH64 {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "aura_su.ko e_machine is {e_machine}, expected {EM_AARCH64} (EM_AARCH64)"
        )));
    }
    Ok(())
}

/// Verifies `aura_su.ko` size, SHA-256, ELF64 `EM_AARCH64`, and optional embedded `vermagic=`.
pub fn verify_kmi_lkm_bytes(bytes: &[u8], entry: &KmiPoolEntry) -> RootResult<()> {
    if entry.size_bytes > 0 && bytes.len() as u64 != entry.size_bytes {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "aura_su.ko size mismatch for `{}`: expected {} bytes, got {}",
            entry.kmi,
            entry.size_bytes,
            bytes.len()
        )));
    }
    let actual_sha = sha256_hex(bytes);
    let expected_sha = entry.sha256.trim().to_ascii_lowercase();
    if actual_sha != expected_sha {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "aura_su.ko SHA-256 mismatch for `{}`: expected {expected_sha}, got {actual_sha}",
            entry.kmi
        )));
    }
    verify_ko_elf_aarch64(bytes)?;

    if bytes.windows(b"vermagic=".len()).any(|w| w == b"vermagic=") {
        let embedded = parse_kmi_from_vermagic(bytes)?;
        let expected_kmi = parse_kmi_string(&entry.kmi, KmiSource::BootKernelBinary)?.kmi;
        if !embedded.kmi.eq_ignore_ascii_case(&expected_kmi) {
            return Err(RootError::InvalidKmi(format!(
                "aura_su.ko vermagic KMI `{}` does not match expected `{expected_kmi}`",
                embedded.kmi
            )));
        }
    }
    Ok(())
}

/// Abstract source supplying raw `aura_su.ko` bytes for a matched [`KmiPoolEntry`].
pub trait KmiLkmSource {
    fn fetch_lkm(&self, entry: &KmiPoolEntry) -> RootResult<Vec<u8>>;
}

/// Input parameters for resolving `aura_su.ko` from a KMI pool and patching `init_boot.img`.
pub struct AuraSuPoolPatchParams<'a> {
    pub boot_image_bytes: &'a [u8],
    pub init_boot_bytes: &'a [u8],
    pub aura_init_bin: &'a [u8],
    pub pubkey_hex: &'a str,
    pub trust_mode: TrustMode,
    pub slot: &'a str,
    pub max_output_size: Option<usize>,
    pub skip_lkm: bool,
    pub hooks_enable: bool,
    pub daemon_path: Option<&'a str>,
    pub flash_to_block: bool,
}

/// Resolves exact KMI authoritatively from `boot_image_bytes`, fetches & verifies the matching
/// `aura_su.ko` from `manifest` via `source`, and patches `init_boot_bytes` (preserving AVB footer).
///
/// Fails closed if:
/// - `flash_to_block == true` without a valid `InitBootPartitionWrite` [`WritePermit`]
/// - KMI cannot be extracted from `boot_image_bytes`
/// - Exact KMI is missing from `manifest`
/// - Downloaded/extracted `.ko` fails size, SHA-256, ELF64 `EM_AARCH64`, or `vermagic` check
pub fn patch_init_boot_from_kmi_pool(
    manifest: &KmiPoolManifest,
    source: &dyn KmiLkmSource,
    params: &AuraSuPoolPatchParams<'_>,
    write_permit: Option<&WritePermit>,
) -> RootResult<(Vec<u8>, AuraSuInitBootReport, KmiPoolEntry)> {
    // 1. Fail-closed LockedBootloaderGuard check before touching any payload or flash.
    if params.flash_to_block {
        let permit = write_permit.ok_or_else(|| GuardError::LockedBootloaderWriteForbidden {
            operation: ProtectedOperation::InitBootPartitionWrite,
            bootloader_state: BootloaderState::UnknownFailClosed {
                reason: "missing WritePermit for init_boot flash".to_string(),
            },
            session_mode: SessionMode::FailClosedLocked,
            reason: "Refusing init_boot block write without verified WritePermit".to_string(),
        })?;
        permit.ensure_matches(
            ProtectedOperation::InitBootPartitionWrite,
            "WritePermit does not authorize InitBootPartitionWrite",
        )?;
    }

    manifest.validate()?;

    // 2. Authoritative KMI detection strictly from boot<slot> kernel binary.
    let kmi_info = parse_kmi_from_kernel_bytes(params.boot_image_bytes)?;
    let entry = manifest.find_exact_kmi(&kmi_info.kmi)?.clone();

    // 3. Fetch single matching aura_su.ko and verify size + SHA-256 + EM_AARCH64 + vermagic.
    let ko_bytes = source.fetch_lkm(&entry)?;
    verify_kmi_lkm_bytes(&ko_bytes, &entry)?;

    // 4. Patch init_boot.img ramdisk cleanly (preserving AVB hash footer when present).
    let (patched, report) = patch_init_boot_aura_su_bytes(
        params.init_boot_bytes,
        &AuraSuInitBootRequest {
            aura_init_bin: params.aura_init_bin,
            aura_su_ko: &ko_bytes,
            pubkey_hex: params.pubkey_hex,
            kmi: &entry.kmi,
            trust_mode: params.trust_mode,
            slot: params.slot,
            max_output_size: params.max_output_size,
            skip_lkm: params.skip_lkm,
            hooks_enable: params.hooks_enable,
            daemon_path: params.daemon_path,
            self_contained: None,
            enforce_pixel_8mb_budget: true,
        },
    )?;

    Ok((patched, report, entry))
}

/// Lazily streams only the single matching `<kmi>_aura_su.ko` from a self-contained `AURA-VXXXXXX.zip`.
#[cfg(feature = "full")]
pub struct OfflineZipLkmSource {
    pub zip_path: PathBuf,
}

#[cfg(feature = "full")]
impl KmiLkmSource for OfflineZipLkmSource {
    fn fetch_lkm(&self, entry: &KmiPoolEntry) -> RootResult<Vec<u8>> {
        let tmp_path =
            std::env::temp_dir().join(format!("aura_kmi_{}_{}.ko", std::process::id(), entry.kmi));
        let res = aura_pkg::stream_extract_zip_entry(
            &self.zip_path,
            &entry.zip_entry,
            &tmp_path,
            Some(&entry.sha256),
        );
        match res {
            Ok(_) => {
                let bytes = std::fs::read(&tmp_path);
                let _ = std::fs::remove_file(&tmp_path);
                Ok(bytes?)
            }
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_path);
                Err(RootError::ArtifactVerificationFailed(err.to_string()))
            }
        }
    }
}

/// Reads `<kmi>_aura_su.ko` from a local staging directory.
#[cfg(feature = "full")]
pub struct LocalDirLkmSource {
    pub dir: PathBuf,
}

#[cfg(feature = "full")]
impl KmiLkmSource for LocalDirLkmSource {
    fn fetch_lkm(&self, entry: &KmiPoolEntry) -> RootResult<Vec<u8>> {
        let path = self.dir.join(&entry.asset_name);
        std::fs::read(&path).map_err(|e| {
            RootError::NotFound(format!(
                "missing local KMI module `{}`: {e}",
                path.display()
            ))
        })
    }
}

/// Downloads ONLY the single matching `<kmi>_aura_su.ko` over HTTPS (`rustls`) from GitHub Releases.
#[cfg(feature = "https-ota")]
pub struct OnlineGithubLkmSource {
    pub manifest: KmiPoolManifest,
    pub timeout_secs: u64,
}

#[cfg(feature = "https-ota")]
impl KmiLkmSource for OnlineGithubLkmSource {
    fn fetch_lkm(&self, entry: &KmiPoolEntry) -> RootResult<Vec<u8>> {
        let url = self.manifest.release_download_url(entry)?;
        crate::tls_http::https_get_bytes(&url, &[], self.timeout_secs.max(10))
            .map_err(RootError::ArtifactVerificationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot_img_core::{CpioEntry, build_synthetic_boot_image_v4};
    use crate::session_guard::{LockedBootloaderGuard, MockSessionEnv};

    struct StaticLkmSource {
        bytes: Vec<u8>,
    }

    impl KmiLkmSource for StaticLkmSource {
        fn fetch_lkm(&self, _entry: &KmiPoolEntry) -> RootResult<Vec<u8>> {
            Ok(self.bytes.clone())
        }
    }

    fn build_fake_ko(machine: u16, vermagic: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // LE
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        let vm = format!("vermagic={vermagic}\0");
        buf[256..256 + vm.len()].copy_from_slice(vm.as_bytes());
        buf
    }

    fn build_manifest_for(kmi: &str, ko: &[u8]) -> KmiPoolManifest {
        KmiPoolManifest {
            schema_version: 1,
            release_tag: "V261246".into(),
            repo: "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA".into(),
            entries: vec![KmiPoolEntry {
                kmi: kmi.into(),
                kernel_release_pattern: "6.1.*-android14-*".into(),
                asset_name: format!("{kmi}_aura_su.ko"),
                zip_entry: format!("aura-assets/kmi-pool/{kmi}_aura_su.ko"),
                size_bytes: ko.len() as u64,
                sha256: sha256_hex(ko),
                build_id: "16614533".into(),
                vermagic: "6.1.172-android14-11-g6857 SMP preempt mod_unload aarch64".into(),
                page_size: "4k".into(),
                elf_machine: "EM_AARCH64".into(),
            }],
        }
    }

    fn synthetic_boot_and_init_boot(banner: &str) -> (Vec<u8>, Vec<u8>) {
        let boot = build_synthetic_boot_image_v4(
            banner.as_bytes(),
            &[CpioEntry::new("init", 0o100755, b"#!/bin/sh\n".to_vec())],
        );
        let init_boot = build_synthetic_boot_image_v4(
            &[],
            &[CpioEntry::new("init", 0o100755, b"#!/bin/sh\n".to_vec())],
        );
        (boot, init_boot)
    }

    #[test]
    fn resolves_exact_kmi_and_patches_init_boot_cleanly() {
        let ko = build_fake_ko(
            EM_AARCH64,
            "6.1.172-android14-11-g6857 SMP preempt mod_unload aarch64",
        );
        let manifest = build_manifest_for("android14-6.1", &ko);
        let (boot, init_boot) = synthetic_boot_and_init_boot(
            "\x00Linux version 6.1.172-android14-11-g685790ab (build@ci) #1 SMP\0",
        );
        let pk = "ab".repeat(32);
        let (patched, report, entry) = patch_init_boot_from_kmi_pool(
            &manifest,
            &StaticLkmSource { bytes: ko },
            &AuraSuPoolPatchParams {
                boot_image_bytes: &boot,
                init_boot_bytes: &init_boot,
                aura_init_bin: b"FAKE_INIT_BIN",
                pubkey_hex: &pk,
                trust_mode: TrustMode::AuraFull,
                slot: "_b",
                max_output_size: Some(init_boot.len() + 65536),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                flash_to_block: false,
            },
            None,
        )
        .unwrap();

        assert_eq!(entry.kmi, "android14-6.1");
        assert_eq!(report.kmi, "android14-6.1");
        assert_eq!(report.slot, "_b");
        assert!(patched.len() >= init_boot.len());
    }

    #[test]
    fn fails_closed_on_missing_kmi_corrupt_sha_wrong_arch_and_vermagic_mismatch() {
        let good_ko = build_fake_ko(
            EM_AARCH64,
            "6.1.172-android14-11-g6857 SMP preempt mod_unload aarch64",
        );
        let manifest = build_manifest_for("android14-6.1", &good_ko);
        let (boot_66, init_boot) =
            synthetic_boot_and_init_boot("\x00Linux version 6.6.30-android15-8-gdead\0");
        let (boot_61, _) =
            synthetic_boot_and_init_boot("\x00Linux version 6.1.172-android14-11-g6857\0");
        let pk = "cd".repeat(32);

        // 1. Missing KMI in pool manifest
        let err = patch_init_boot_from_kmi_pool(
            &manifest,
            &StaticLkmSource {
                bytes: good_ko.clone(),
            },
            &AuraSuPoolPatchParams {
                boot_image_bytes: &boot_66,
                init_boot_bytes: &init_boot,
                aura_init_bin: b"INIT",
                pubkey_hex: &pk,
                trust_mode: TrustMode::AuraFull,
                slot: "_a",
                max_output_size: Some(init_boot.len() + 65536),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                flash_to_block: false,
            },
            None,
        )
        .unwrap_err();
        assert!(matches!(err, RootError::InvalidKmi(_)));

        // 2. Corrupt SHA-256
        let mut bad_ko = good_ko.clone();
        bad_ko[500] ^= 0xFF;
        let err = patch_init_boot_from_kmi_pool(
            &manifest,
            &StaticLkmSource { bytes: bad_ko },
            &AuraSuPoolPatchParams {
                boot_image_bytes: &boot_61,
                init_boot_bytes: &init_boot,
                aura_init_bin: b"INIT",
                pubkey_hex: &pk,
                trust_mode: TrustMode::AuraFull,
                slot: "_a",
                max_output_size: Some(init_boot.len() + 65536),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                flash_to_block: false,
            },
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));

        // 3. Wrong ELF architecture (x86_64 e_machine = 62)
        let x86_ko = build_fake_ko(62, "6.1.172-android14-11 SMP mod_unload");
        let x86_manifest = build_manifest_for("android14-6.1", &x86_ko);
        let err = verify_kmi_lkm_bytes(&x86_ko, &x86_manifest.entries[0]).unwrap_err();
        assert!(err.to_string().contains("EM_AARCH64"));

        // 4. Vermagic KMI mismatch inside .ko
        let wrong_vm_ko = build_fake_ko(EM_AARCH64, "6.6.1-android15-8 SMP mod_unload aarch64");
        let wrong_vm_manifest = build_manifest_for("android14-6.1", &wrong_vm_ko);
        let err = verify_kmi_lkm_bytes(&wrong_vm_ko, &wrong_vm_manifest.entries[0]).unwrap_err();
        assert!(err.to_string().contains("vermagic KMI"));
    }

    #[test]
    fn fails_closed_on_locked_bootloader_guard_when_flashing() {
        let ko = build_fake_ko(
            EM_AARCH64,
            "6.1.172-android14-11-g6857 SMP preempt mod_unload aarch64",
        );
        let manifest = build_manifest_for("android14-6.1", &ko);
        let (boot, init_boot) =
            synthetic_boot_and_init_boot("\x00Linux version 6.1.172-android14-11-g6857\0");
        let pk = "ef".repeat(32);

        // Missing permit must fail closed
        let err = patch_init_boot_from_kmi_pool(
            &manifest,
            &StaticLkmSource { bytes: ko.clone() },
            &AuraSuPoolPatchParams {
                boot_image_bytes: &boot,
                init_boot_bytes: &init_boot,
                aura_init_bin: b"INIT",
                pubkey_hex: &pk,
                trust_mode: TrustMode::AuraFull,
                slot: "_b",
                max_output_size: Some(init_boot.len() + 65536),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                flash_to_block: true,
            },
            None,
        )
        .unwrap_err();
        assert!(matches!(err, RootError::LockedBootloader(_)));

        // Wrong permit kind (BootPartitionWrite instead of InitBootPartitionWrite) must fail closed
        let env = MockSessionEnv::new().with_cmdline("androidboot.verifiedbootstate=orange");
        let guard = LockedBootloaderGuard::probe(&env);
        let wrong_permit = guard
            .issue_write_permit(ProtectedOperation::BootPartitionWrite)
            .unwrap();
        let err = patch_init_boot_from_kmi_pool(
            &manifest,
            &StaticLkmSource { bytes: ko.clone() },
            &AuraSuPoolPatchParams {
                boot_image_bytes: &boot,
                init_boot_bytes: &init_boot,
                aura_init_bin: b"INIT",
                pubkey_hex: &pk,
                trust_mode: TrustMode::AuraFull,
                slot: "_b",
                max_output_size: Some(init_boot.len() + 65536),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                flash_to_block: true,
            },
            Some(&wrong_permit),
        )
        .unwrap_err();
        assert!(matches!(err, RootError::LockedBootloader(_)));

        // Matching InitBootPartitionWrite permit succeeds
        let ok_permit = guard
            .issue_write_permit(ProtectedOperation::InitBootPartitionWrite)
            .unwrap();
        let res = patch_init_boot_from_kmi_pool(
            &manifest,
            &StaticLkmSource { bytes: ko },
            &AuraSuPoolPatchParams {
                boot_image_bytes: &boot,
                init_boot_bytes: &init_boot,
                aura_init_bin: b"INIT",
                pubkey_hex: &pk,
                trust_mode: TrustMode::AuraFull,
                slot: "_b",
                max_output_size: Some(init_boot.len() + 65536),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                flash_to_block: true,
            },
            Some(&ok_permit),
        );
        assert!(res.is_ok());
    }
}
