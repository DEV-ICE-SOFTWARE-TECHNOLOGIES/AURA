//! Native Per-Method Boot-Image Patcher Pipeline & Recovery Parity
//!
//! Enforces strict per-method partition dispatch (never `BLOCK=auto`):
//! - **Magisk & Forks**: `init_boot<slot>` (if present) else `boot<slot>`, staging strictly outside `/dev/tmp`, stub suppression.
//! - **KernelSU & Forks (LKM)**: authoritative KMI parsed from `boot<slot>` kernel binary + GKI 2.0 & `EM_AARCH64` `.ko` pre-flight before any write.
//! - **APatch (KernelPatch)**: **HARD ASSERTION `boot` ONLY** (never `init_boot`), SuperKey validation & zeroizing wipe, direct `kptools` exit-code & size check before repack/flash.
//! - **A/B Inactive Slot & ORS Handover**: targets inactive OTA slot (`_a` <-> `_b`) and falls back to deterministic `openrecoveryscript` if live block writes are denied.

use std::path::{Path, PathBuf};

use aura_core::{ExecutionContext, RootFamily, RootVariant};
use aura_pkg::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::backend::detect_active_slot;
use crate::boot_guard;
use crate::error::{RootError, RootResult};
use crate::ipc::{TRIGGER_CERT_PIN_PATH, extract_apk_signing_cert_sha256};
use crate::kmi::{
    KmiInfo, detect_kmi_with_fallback, extract_kmi_from_lkm_filename, parse_kmi_from_kernel_bytes,
};
use crate::session_guard::{
    BootloaderState, GuardError, ProtectedOperation, SessionMode, WritePermit,
};
use crate::sources::{verify_aarch64_elf, verify_magisk_apk};
use crate::superkey::{
    APATCH_SUPERKEY_PATH, ZeroizingSecret, secure_delete_file, validate_superkey,
    write_superkey_file,
};
use crate::sys::SysEnv;
use crate::takeover::{
    AURA_BIN_REL, AURA_MODULE_DIR, AURA_TRIGGER_APK_REL, AURA_TRIGGER_ASSET_APK_REL,
    AURA_TRIGGER_ASSET_CERT_REL, AURA_TRIGGER_CERT_REL, CANONICAL_AURA_MODULE_ID,
    LEGACY_AURA_MODULE_DIR, resolve_source_trigger_apk,
};

pub const BOOTED_WORK_BASE: &str = "/data/adb/aura/work";
pub const RECOVERY_WORK_BASE: &str = "/tmp/aura-work";
pub const BOOTED_PATCHED_DIR: &str = "/data/adb/aura/patched";
pub const RECOVERY_PATCHED_DIR: &str = "/tmp/aura-patched";
pub const AURA_SU_PAYLOAD_DIR: &str = "/data/adb/aura/su/payloads";
pub const RECOVERY_AURA_SU_PAYLOAD_DIR: &str = "/tmp/aura-su/payloads";
pub const DEFAULT_ORS_PATH: &str = "/cache/recovery/openrecoveryscript";
pub const FALLBACK_ORS_PATH: &str = "/data/cache/recovery/openrecoveryscript";

pub const BLOCK_BY_NAME_CANDIDATES: &[&str] =
    &["/dev/block/by-name", "/dev/block/bootdevice/by-name"];

pub use crate::boot_img_core::PartitionKind;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotSelection {
    Active,
    Inactive,
    Explicit(String),
}

impl SlotSelection {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Self::Active,
            Some(s) if s.eq_ignore_ascii_case("active") => Self::Active,
            Some(s) if s.eq_ignore_ascii_case("inactive") => Self::Inactive,
            Some(s) => Self::Explicit(if s.starts_with('_') {
                s.to_string()
            } else {
                format!("_{s}")
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootTargetInfo {
    pub method: RootFamily,
    pub active_slot: String,
    pub target_slot: String,
    pub is_ab: bool,
    pub is_inactive_slot: bool,
    pub partition_kind: PartitionKind,
    pub partition_name: String,
    pub block_device: PathBuf,
    pub partition_size: u64,
    pub kmi: Option<KmiInfo>,
    pub is_arm64: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPatchArtifacts {
    pub magisk_apk: Option<PathBuf>,
    pub magiskboot_bin: Option<PathBuf>,
    pub ksud_bin: Option<PathBuf>,
    pub lkm_dir: Option<PathBuf>,
    pub lkm_path: Option<PathBuf>,
    pub kptools_bin: Option<PathBuf>,
    pub kpimg_path: Option<PathBuf>,
    pub aura_module_source: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPatchRequest {
    pub method: RootFamily,
    pub variant: RootVariant,
    pub context: ExecutionContext,
    pub input_image: Option<PathBuf>,
    pub target_slot: Option<String>,
    pub flash_to_block: bool,
    pub superkey: Option<String>,
    pub kpm_paths: Vec<PathBuf>,
    pub allow_ors_handover: bool,
    pub artifacts: BootPatchArtifacts,
    pub pid: u32,
}

impl BootPatchRequest {
    pub fn new(method: RootFamily, variant: RootVariant, context: ExecutionContext) -> Self {
        Self {
            method,
            variant,
            context,
            input_image: None,
            target_slot: None,
            flash_to_block: true,
            superkey: None,
            kpm_paths: Vec::new(),
            allow_ors_handover: true,
            artifacts: BootPatchArtifacts::default(),
            pid: std::process::id(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlashDisposition {
    DirectBlockWrite {
        block_device: PathBuf,
        bytes_written: u64,
    },
    OutputFileOnly {
        output_image: PathBuf,
        bytes_written: u64,
    },
    OpenRecoveryScriptHandover {
        script_path: PathBuf,
        patched_image: PathBuf,
        partition_name: String,
        script_content: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPatchReport {
    pub method: RootFamily,
    pub variant: RootVariant,
    pub context: ExecutionContext,
    pub target: BootTargetInfo,
    pub staging_dir: PathBuf,
    pub patched_image_path: PathBuf,
    pub patched_size: u64,
    pub patched_sha256: String,
    pub kmi: Option<String>,
    pub aura_bootstrap_embedded: bool,
    pub magisk_stub_blocked: bool,
    pub superkey_masked: Option<String>,
    pub disposition: FlashDisposition,
    pub notes: Vec<String>,
}

/// Returns the opposite A/B slot (`"_a"` <-> `"_b"`), or `None` on A-only devices.
pub fn other_slot(active: &str) -> Option<&'static str> {
    match active.trim() {
        "_a" | "a" => Some("_b"),
        "_b" | "b" => Some("_a"),
        _ => None,
    }
}

/// Resolves `(active_slot, target_slot, is_inactive_slot)`.
pub fn resolve_target_slot(
    sys: &dyn SysEnv,
    requested: Option<&str>,
) -> RootResult<(String, String, bool)> {
    let active = detect_active_slot(sys);
    match SlotSelection::parse(requested) {
        SlotSelection::Active => Ok((active.clone(), active, false)),
        SlotSelection::Inactive => {
            let Some(other) = other_slot(&active) else {
                return Err(RootError::Backend(
                    "inactive slot requested on non-A/B (A-Only) device".into(),
                ));
            };
            Ok((active, other.to_string(), true))
        }
        SlotSelection::Explicit(explicit) => {
            let is_inactive = !active.is_empty() && explicit != active;
            Ok((active, explicit, is_inactive))
        }
    }
}

/// Verifies ARM64 (`aarch64` / `arm64-v8a`) host architecture for KernelSU/APatch patching.
pub fn is_arm64_arch(sys: &dyn SysEnv) -> bool {
    if let Ok(out) = sys.run("uname", &["-m"])
        && out.success()
    {
        let m = out.stdout.trim().to_ascii_lowercase();
        if m == "aarch64" || m == "arm64" {
            return true;
        }
        if !m.is_empty() {
            return false;
        }
    }
    if let Ok(out) = sys.run("getprop", &["ro.product.cpu.abi"])
        && out.success()
    {
        let abi = out.stdout.trim().to_ascii_lowercase();
        return abi.starts_with("arm64");
    }
    false
}

/// Hard safety assertion: APatch MUST target `boot` only, NEVER `init_boot`.
pub fn assert_apatch_boot_only(path: &Path) -> RootResult<()> {
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if norm.contains("init_boot") || base.contains("init_boot") {
        return Err(RootError::ApatchBootOnlyViolation(path.to_path_buf()));
    }
    Ok(())
}

/// Hard safety assertion: staging directories MUST NEVER live under `/dev/tmp`
/// because Magisk's `update-binary` executes `rm -rf /dev/tmp` on startup.
pub fn assert_staging_not_dev_tmp(dir: &Path) -> RootResult<()> {
    let raw = dir.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_end_matches('/');
    if trimmed == "/dev/tmp" || trimmed.starts_with("/dev/tmp/") {
        return Err(RootError::Backend(format!(
            "staging path `{}` under /dev/tmp is forbidden (Magisk update-binary wipes /dev/tmp)",
            dir.display()
        )));
    }
    Ok(())
}

/// Allocates a method- and context-specific staging directory strictly outside `/dev/tmp`.
pub fn allocate_staging_dir(
    ctx: ExecutionContext,
    method: RootFamily,
    pid: u32,
) -> RootResult<PathBuf> {
    let slug = match method {
        RootFamily::AuraSu => "aura_su",
        RootFamily::Magisk => "magisk",
        RootFamily::KernelSu => "ksu",
        RootFamily::APatch => "apatch",
        RootFamily::None => {
            return Err(RootError::Backend(
                "cannot allocate boot patcher staging for RootFamily::None".into(),
            ));
        }
    };
    let base = match ctx {
        ExecutionContext::CustomRecovery => RECOVERY_WORK_BASE,
        _ => BOOTED_WORK_BASE,
    };
    let dir = PathBuf::from(format!("{base}/{slug}-{pid}"));
    assert_staging_not_dev_tmp(&dir)?;
    Ok(dir)
}

/// Resolves a partition block device path explicitly without `BLOCK=auto`.
/// Searches `/dev/block/by-name/`, `/dev/block/bootdevice/by-name/`,
/// `/dev/block/platform/*/by-name/`, and `/dev/block/platform/*/*/by-name/`.
pub fn resolve_partition_block(sys: &dyn SysEnv, partition_name: &str) -> RootResult<PathBuf> {
    for base in BLOCK_BY_NAME_CANDIDATES {
        let cand = Path::new(base).join(partition_name);
        if sys.exists(&cand) {
            return Ok(cand);
        }
    }

    let platform_root = Path::new("/dev/block/platform");
    if let Ok(nodes) = sys.read_dir_names(platform_root) {
        for node in nodes {
            let node_dir = platform_root.join(&node);
            let direct = node_dir.join("by-name").join(partition_name);
            if sys.exists(&direct) {
                return Ok(direct);
            }
            if let Ok(children) = sys.read_dir_names(&node_dir) {
                for child in children {
                    if child == "by-name" {
                        continue;
                    }
                    let nested = node_dir.join(child).join("by-name").join(partition_name);
                    if sys.exists(&nested) {
                        return Ok(nested);
                    }
                }
            }
        }
    }

    Err(RootError::NotFound(format!(
        "partition `{partition_name}` not found in explicit /dev/block/**/by-name paths"
    )))
}

/// Queries partition size in bytes via `blockdev --getsize64`, falling back to file byte length.
pub fn query_partition_size(sys: &dyn SysEnv, block_device: &Path) -> RootResult<u64> {
    let dev_str = block_device.to_string_lossy();
    if let Ok(out) = sys.run("blockdev", &["--getsize64", dev_str.as_ref()])
        && out.success()
        && let Ok(sz) = out.stdout.trim().parse::<u64>()
        && sz > 0
    {
        return Ok(sz);
    }

    let bytes = sys.read_bytes(block_device)?;
    if bytes.is_empty() {
        return Err(RootError::Backend(format!(
            "block device `{}` reported 0 bytes",
            block_device.display()
        )));
    }
    Ok(bytes.len() as u64)
}

/// Inspects the exact target partition, slot, block device, size, and KMI for `method`.
pub fn inspect_boot_target(
    sys: &dyn SysEnv,
    method: RootFamily,
    target_slot: Option<&str>,
) -> RootResult<BootTargetInfo> {
    if method == RootFamily::None {
        return Err(RootError::Backend(
            "cannot inspect boot target for RootFamily::None".into(),
        ));
    }

    let (active_slot, resolved_slot, is_inactive_slot) = resolve_target_slot(sys, target_slot)?;
    let is_ab = !active_slot.is_empty() || !resolved_slot.is_empty();
    let is_arm64 = is_arm64_arch(sys);

    let init_boot_name = format!("init_boot{resolved_slot}");
    let boot_name = format!("boot{resolved_slot}");

    let (partition_kind, partition_name, block_device) = match method {
        RootFamily::APatch => {
            let dev = resolve_partition_block(sys, &boot_name)?;
            assert_apatch_boot_only(&dev)?;
            (PartitionKind::Boot, boot_name.clone(), dev)
        }
        RootFamily::Magisk | RootFamily::KernelSu | RootFamily::AuraSu => {
            if let Ok(dev) = resolve_partition_block(sys, &init_boot_name) {
                (PartitionKind::InitBoot, init_boot_name, dev)
            } else {
                let dev = resolve_partition_block(sys, &boot_name)?;
                (PartitionKind::Boot, boot_name.clone(), dev)
            }
        }
        RootFamily::None => unreachable!(),
    };

    let partition_size = query_partition_size(sys, &block_device)?;

    // Authoritative KMI: always read `boot<slot>` first because `init_boot` has no kernel!
    let kmi = resolve_authoritative_kmi_for_slot(sys, &boot_name).ok();

    Ok(BootTargetInfo {
        method,
        active_slot,
        target_slot: resolved_slot,
        is_ab,
        is_inactive_slot,
        partition_kind,
        partition_name,
        block_device,
        partition_size,
        kmi,
        is_arm64,
    })
}

fn resolve_authoritative_kmi_for_slot(
    sys: &dyn SysEnv,
    boot_part_name: &str,
) -> RootResult<KmiInfo> {
    let boot_bytes = resolve_partition_block(sys, boot_part_name)
        .ok()
        .and_then(|dev| sys.read_bytes(&dev).ok());

    if let Some(ref bytes) = boot_bytes
        && let Ok(info) = parse_kmi_from_kernel_bytes(bytes)
    {
        return Ok(info);
    }

    detect_kmi_with_fallback(sys, boot_bytes.as_deref())
}

/// Generates a deterministic TWRP/OrangeFox/AERA `openrecoveryscript` for Recovery handover.
pub fn generate_openrecoveryscript(
    partition_name: &str,
    image_path: &Path,
    sha256: &str,
    method: RootFamily,
    target_slot: &str,
) -> String {
    let method_label = match method {
        RootFamily::AuraSu => "aura-su",
        RootFamily::Magisk => "magisk",
        RootFamily::KernelSu => "kernelsu",
        RootFamily::APatch => "apatch",
        RootFamily::None => "none",
    };
    let slot_label = if target_slot.is_empty() {
        "a-only"
    } else {
        target_slot
    };
    format!(
        "# AURA OpenRecoveryScript Handover\n\
         # method={method_label} partition={partition_name} slot={slot_label}\n\
         # sha256={sha256}\n\
         print AURA flashing {partition_name} ({method_label})\n\
         flash {partition_name} {}\n",
        image_path.display()
    )
}

fn aura_su_method_subdir(method: RootFamily, variant: RootVariant) -> Option<&'static str> {
    match (method, variant) {
        (RootFamily::AuraSu, _) => Some("aura_su"),
        (RootFamily::Magisk, RootVariant::KitsuneMask) => Some("kitsune"),
        (RootFamily::Magisk, RootVariant::MagiskAlpha | RootVariant::MagiskCanary) => {
            Some("magisk_alpha")
        }
        (RootFamily::Magisk, _) => Some("magisk"),
        (RootFamily::KernelSu, RootVariant::KernelSuNext) => Some("ksu_next"),
        (RootFamily::KernelSu, RootVariant::SukiSuUltra) => Some("sukisu"),
        (RootFamily::KernelSu, _) => Some("ksu"),
        (RootFamily::APatch, _) => Some("apatch"),
        (RootFamily::None, _) => None,
    }
}

/// Auto-discovers staged `AURA-SU` payloads (`/data/adb/aura/su/payloads`,
/// `/tmp/aura-su/payloads`, or `$AURA_SU_PAYLOAD_DIR`) and companion `tools/magiskboot`,
/// preserving any explicit CLI/caller artifact paths in `existing`.
pub fn discover_aura_su_artifacts(
    sys: &dyn SysEnv,
    method: RootFamily,
    variant: RootVariant,
    context: ExecutionContext,
    existing: &BootPatchArtifacts,
) -> BootPatchArtifacts {
    let mut out = existing.clone();

    let mut payload_roots: Vec<PathBuf> = Vec::new();
    if let Ok(env_dir) = std::env::var("AURA_SU_PAYLOAD_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            payload_roots.push(PathBuf::from(trimmed));
        }
    }
    if context == ExecutionContext::CustomRecovery {
        payload_roots.push(PathBuf::from(RECOVERY_AURA_SU_PAYLOAD_DIR));
    }
    payload_roots.push(PathBuf::from(AURA_SU_PAYLOAD_DIR));

    if out.magiskboot_bin.is_none() {
        if let Ok(env_mb) = std::env::var("AURA_SU_MAGISKBOOT") {
            let p = PathBuf::from(env_mb.trim());
            if !p.as_os_str().is_empty() && sys.is_file(&p) {
                out.magiskboot_bin = Some(p);
            }
        }
        if out.magiskboot_bin.is_none() {
            for root in &payload_roots {
                if let Some(parent) = root.parent() {
                    let cand = parent.join("tools").join("magiskboot");
                    if sys.is_file(&cand) {
                        out.magiskboot_bin = Some(cand);
                        break;
                    }
                }
            }
        }
        if out.magiskboot_bin.is_none() {
            let fallback_mb = Path::new("/data/adb/aura/su/tools/magiskboot");
            if sys.is_file(fallback_mb) {
                out.magiskboot_bin = Some(fallback_mb.to_path_buf());
            }
        }
    }

    if out.aura_module_source.is_none() {
        if let Ok(env_src) = std::env::var("AURA_SU_AURA_SOURCE") {
            let p = PathBuf::from(env_src.trim());
            if !p.as_os_str().is_empty() && sys.is_dir(&p) {
                out.aura_module_source = Some(p);
            }
        }
        if out.aura_module_source.is_none() {
            for root in &payload_roots {
                if let Some(parent) = root.parent() {
                    let cand = parent.join("aura-module");
                    if sys.is_dir(&cand) {
                        out.aura_module_source = Some(cand);
                        break;
                    }
                }
            }
        }
    }

    let Some(subdir) = aura_su_method_subdir(method, variant) else {
        return out;
    };

    for root in payload_roots {
        let method_dir = root.join(subdir);
        if !sys.is_dir(&method_dir) {
            continue;
        }
        let mut entries = sys.read_dir_names(&method_dir).unwrap_or_default();
        entries.sort();

        match method {
            RootFamily::Magisk => {
                if out.magisk_apk.is_none()
                    && let Some(apk) = entries
                        .iter()
                        .find(|n| n.to_ascii_lowercase().ends_with(".apk"))
                {
                    out.magisk_apk = Some(method_dir.join(apk));
                }
            }
            RootFamily::KernelSu => {
                if out.ksud_bin.is_none()
                    && let Some(ksud) = entries.iter().find(|n| n.starts_with("ksud"))
                {
                    out.ksud_bin = Some(method_dir.join(ksud));
                }
                if out.lkm_dir.is_none() && entries.iter().any(|n| n.ends_with("_kernelsu.ko")) {
                    out.lkm_dir = Some(method_dir.clone());
                }
            }
            RootFamily::APatch => {
                if out.kptools_bin.is_none() {
                    for name in ["kptools-android", "kptools"] {
                        let cand = method_dir.join(name);
                        if sys.is_file(&cand) {
                            out.kptools_bin = Some(cand);
                            break;
                        }
                    }
                }
                if out.kpimg_path.is_none() {
                    for name in ["kpimg-android", "kpimg"] {
                        let cand = method_dir.join(name);
                        if sys.is_file(&cand) {
                            out.kpimg_path = Some(cand);
                            break;
                        }
                    }
                }
            }
            RootFamily::AuraSu | RootFamily::None => {}
        }
    }

    out
}

/// Flashes an already-patched boot or `init_boot` image directly to its block device.
///
/// Requires a compile-time `&WritePermit` matching `BootPartitionWrite` or `InitBootPartitionWrite`.
pub fn flash_boot_image_to_block(
    sys: &dyn SysEnv,
    target: &BootTargetInfo,
    persistent_patched: &Path,
    patched_bytes: &[u8],
    permit: &WritePermit,
) -> RootResult<FlashDisposition> {
    let required_op = match target.partition_kind {
        PartitionKind::InitBoot => ProtectedOperation::InitBootPartitionWrite,
        PartitionKind::Boot => ProtectedOperation::BootPartitionWrite,
    };
    permit.ensure_matches(
        required_op,
        "Direct boot/init_boot block device write requires a matching WritePermit",
    )?;
    write_patched_to_block(sys, persistent_patched, &target.block_device, patched_bytes)?;
    Ok(FlashDisposition::DirectBlockWrite {
        block_device: target.block_device.clone(),
        bytes_written: patched_bytes.len() as u64,
    })
}

/// Executes the full native Boot-Image Patcher Pipeline with strict per-method safety guards,
/// identical across `BootedAndroid` and `CustomRecovery`.
///
/// When `req.flash_to_block == true`, a matching compile-time `&WritePermit`
/// (`BootPartitionWrite` or `InitBootPartitionWrite`) MUST be supplied; otherwise the call
/// fails closed with `RootError::LockedBootloader`. Pure `OutputFileOnly` / `BuildOnly` exports
/// accept `write_permit = None` and remain permitted on locked bootloaders.
pub fn patch_boot_image(
    sys: &dyn SysEnv,
    req: &BootPatchRequest,
    write_permit: Option<&WritePermit>,
) -> RootResult<BootPatchReport> {
    if req.method == RootFamily::None {
        return Err(RootError::Backend(
            "cannot patch boot image for RootFamily::None".into(),
        ));
    }

    let mut effective_req = req.clone();
    effective_req.artifacts =
        discover_aura_su_artifacts(sys, req.method, req.variant, req.context, &req.artifacts);
    let req = &effective_req;

    if req.method == RootFamily::APatch
        && let Some(inp) = &req.input_image
    {
        assert_apatch_boot_only(inp)?;
    }

    let mut target = inspect_boot_target(sys, req.method, req.target_slot.as_deref())?;
    if req.flash_to_block {
        let required_op = match target.partition_kind {
            PartitionKind::InitBoot => ProtectedOperation::InitBootPartitionWrite,
            PartitionKind::Boot => ProtectedOperation::BootPartitionWrite,
        };
        let permit = write_permit.ok_or_else(|| GuardError::LockedBootloaderWriteForbidden {
            operation: required_op,
            bootloader_state: BootloaderState::UnknownFailClosed {
                reason: "missing WritePermit for block-device flash".to_string(),
            },
            session_mode: SessionMode::FailClosedLocked,
            reason: "Refusing boot/init_boot block write without verified WritePermit".to_string(),
        })?;
        permit.ensure_matches(
            required_op,
            "WritePermit does not match target boot partition kind",
        )?;
    }
    let staging_dir = allocate_staging_dir(req.context, req.method, req.pid)?;
    assert_staging_not_dev_tmp(&staging_dir)?;
    sys.create_dir_all(&staging_dir)?;

    let mut notes = Vec::new();
    let mut magisk_stub_blocked = false;
    let mut superkey_masked = None;

    let patched_tmp = match req.method {
        RootFamily::Magisk => {
            let out = run_magisk_patch(sys, req, &target, &staging_dir, &mut notes)?;
            magisk_stub_blocked = suppress_magisk_stub(sys)?;
            out
        }
        RootFamily::KernelSu => {
            let (out, kmi_info) =
                run_kernelsu_lkm_patch(sys, req, &target, &staging_dir, &mut notes)?;
            target.kmi = Some(kmi_info);
            out
        }
        RootFamily::APatch => {
            let (out, masked) = run_apatch_patch(sys, req, &target, &staging_dir, &mut notes)?;
            superkey_masked = Some(masked);
            out
        }
        RootFamily::AuraSu => {
            let _ = sys.remove_dir_all(&staging_dir);
            return Err(RootError::Backend(
                "native AURA-SU init_boot patching runs via `aura setup` or `patch_init_boot_for_aura_su`"
                    .into(),
            ));
        }
        RootFamily::None => unreachable!(),
    };

    let patched_bytes = sys.read_bytes(&patched_tmp)?;
    let patched_size = patched_bytes.len() as u64;
    if patched_size == 0 || patched_size > target.partition_size {
        let _ = sys.remove_dir_all(&staging_dir);
        return Err(RootError::Backend(format!(
            "patched image size {} bytes out of bounds for `{}` (partition_size={})",
            patched_size, target.partition_name, target.partition_size
        )));
    }

    let patched_sha256 = sha256_hex(&patched_bytes);
    let patched_dir = PathBuf::from(match req.context {
        ExecutionContext::CustomRecovery => RECOVERY_PATCHED_DIR,
        _ => BOOTED_PATCHED_DIR,
    });
    sys.create_dir_all(&patched_dir)?;
    let short_sha: String = patched_sha256.chars().take(12).collect();
    let persistent_patched = patched_dir.join(format!("{}-{short_sha}.img", target.partition_name));
    sys.write_bytes(&persistent_patched, &patched_bytes)?;
    sys.set_permissions_mode(&persistent_patched, 0o644)?;
    sys.sync_file(&persistent_patched)?;

    let disposition = if !req.flash_to_block {
        FlashDisposition::OutputFileOnly {
            output_image: persistent_patched.clone(),
            bytes_written: patched_size,
        }
    } else {
        let Some(permit) = write_permit else {
            return Err(RootError::LockedBootloader(
                GuardError::LockedBootloaderWriteForbidden {
                    operation: match target.partition_kind {
                        PartitionKind::InitBoot => ProtectedOperation::InitBootPartitionWrite,
                        PartitionKind::Boot => ProtectedOperation::BootPartitionWrite,
                    },
                    bootloader_state: BootloaderState::UnknownFailClosed {
                        reason: "missing WritePermit".into(),
                    },
                    session_mode: SessionMode::FailClosedLocked,
                    reason: "WritePermit required for direct block write".into(),
                },
            ));
        };
        match flash_boot_image_to_block(sys, &target, &persistent_patched, &patched_bytes, permit) {
            Ok(disp) => disp,
            Err(write_err) => {
                if req.allow_ors_handover {
                    let script_content = generate_openrecoveryscript(
                        &target.partition_name,
                        &persistent_patched,
                        &patched_sha256,
                        req.method,
                        &target.target_slot,
                    );
                    let script_path = write_ors_script(sys, &script_content)?;
                    notes.push(format!(
                        "direct block write blocked ({write_err}); staged openrecoveryscript at {}",
                        script_path.display()
                    ));
                    FlashDisposition::OpenRecoveryScriptHandover {
                        script_path,
                        patched_image: persistent_patched.clone(),
                        partition_name: target.partition_name.clone(),
                        script_content,
                    }
                } else {
                    return Err(write_err);
                }
            }
        }
    };

    let aura_bootstrap_embedded =
        embed_aura_bootstrap_module(sys, req.artifacts.aura_module_source.as_deref(), req.pid)?;

    let kmi = target.kmi.as_ref().map(|k| k.kmi.clone());

    Ok(BootPatchReport {
        method: req.method,
        variant: req.variant,
        context: req.context,
        target,
        staging_dir,
        patched_image_path: persistent_patched,
        patched_size,
        patched_sha256,
        kmi,
        aura_bootstrap_embedded,
        magisk_stub_blocked,
        superkey_masked,
        disposition,
        notes,
    })
}

fn dump_stock_image(
    sys: &dyn SysEnv,
    req: &BootPatchRequest,
    block_device: &Path,
    stock_path: &Path,
) -> RootResult<()> {
    if let Some(inp) = &req.input_image {
        let bytes = sys.read_bytes(inp)?;
        if bytes.is_empty() {
            return Err(RootError::Backend(format!(
                "input image `{}` is empty",
                inp.display()
            )));
        }
        sys.write_bytes(stock_path, &bytes)?;
        return Ok(());
    }

    let if_arg = format!("if={}", block_device.display());
    let of_arg = format!("of={}", stock_path.display());
    let out = sys.run("dd", &[&if_arg, &of_arg, "bs=4096"])?;
    if out.success() && sys.is_file(stock_path) {
        return Ok(());
    }
    if out.status != 127 {
        return Err(RootError::CommandFailed {
            cmd: format!("dd {if_arg} {of_arg}"),
            status: out.status,
            stderr: out.stderr,
        });
    }

    let bytes = sys.read_bytes(block_device)?;
    if bytes.is_empty() {
        return Err(RootError::Backend(format!(
            "block device `{}` is empty",
            block_device.display()
        )));
    }
    sys.write_bytes(stock_path, &bytes)?;
    Ok(())
}

fn run_magisk_patch(
    sys: &dyn SysEnv,
    req: &BootPatchRequest,
    target: &BootTargetInfo,
    staging_dir: &Path,
    notes: &mut Vec<String>,
) -> RootResult<PathBuf> {
    if let Some(apk_path) = &req.artifacts.magisk_apk {
        let apk_bytes = sys.read_bytes(apk_path)?;
        verify_magisk_apk(&apk_bytes)?;
        notes.push(format!("verified Magisk APK `{}`", apk_path.display()));
    }

    let stock_path = staging_dir.join("stock.img");
    let patched_path = staging_dir.join("new-boot.img");
    dump_stock_image(sys, req, &target.block_device, &stock_path)?;

    let mb = resolve_tool_bin(
        req.artifacts.magiskboot_bin.as_deref(),
        &["/data/adb/magisk/magiskboot"],
        "magiskboot",
        sys,
    );
    let stock_str = stock_path.to_string_lossy().into_owned();
    let patched_str = patched_path.to_string_lossy().into_owned();

    let unpack = sys.run(&mb, &["unpack", &stock_str])?;
    if !unpack.success() {
        return Err(RootError::CommandFailed {
            cmd: format!("{mb} unpack {stock_str}"),
            status: unpack.status,
            stderr: unpack.stderr,
        });
    }

    let repack = sys.run(&mb, &["repack", &stock_str, &patched_str])?;
    if !repack.success() {
        return Err(RootError::CommandFailed {
            cmd: format!("{mb} repack {stock_str} {patched_str}"),
            status: repack.status,
            stderr: repack.stderr,
        });
    }

    if !sys.is_file(&patched_path) {
        return Err(RootError::Backend(format!(
            "magiskboot repack did not create `{}`",
            patched_path.display()
        )));
    }
    Ok(patched_path)
}

fn suppress_magisk_stub(sys: &dyn SysEnv) -> RootResult<bool> {
    let stub_path = Path::new("/data/adb/magisk/stub.apk");
    if sys.exists(stub_path) {
        sys.remove_file(stub_path)?;
    }
    if sys.is_dir(Path::new("/data/adb")) {
        let guard = Path::new("/data/adb/aura/magisk_stub_guard");
        sys.write_string(guard, "suppress_stub=1\n")?;
        sys.set_permissions_mode(guard, 0o600)?;
    }
    Ok(true)
}

fn run_kernelsu_lkm_patch(
    sys: &dyn SysEnv,
    req: &BootPatchRequest,
    target: &BootTargetInfo,
    staging_dir: &Path,
    notes: &mut Vec<String>,
) -> RootResult<(PathBuf, KmiInfo)> {
    // Hard Pre-Flight 1: ARM64 required
    if !target.is_arm64 {
        return Err(RootError::Backend(
            "KernelSU LKM patching requires ARM64 (aarch64) architecture".into(),
        ));
    }

    // Hard Pre-Flight 2: Authoritative KMI parsed from `boot<slot>` (never from `init_boot`)
    let boot_part_name = format!("boot{}", target.target_slot);
    let kmi = resolve_authoritative_kmi_for_slot(sys, &boot_part_name)?;
    if !kmi.is_gki2 {
        return Err(RootError::InvalidKmi(format!(
            "non-GKI 2.0 kernel `{}` is incompatible with KernelSU LKM",
            kmi.kmi
        )));
    }
    notes.push(format!(
        "authoritative KMI `{}` resolved via {:?}",
        kmi.kmi, kmi.source
    ));

    // Hard Pre-Flight 3: Verify `ksud` and matching `<kmi>_kernelsu.ko` BEFORE any write
    let ksud = resolve_tool_bin(
        req.artifacts.ksud_bin.as_deref(),
        &["/data/adb/ksu/bin/ksud", "/data/adb/aura/bin/ksud"],
        "ksud",
        sys,
    );
    if sys.is_file(Path::new(&ksud)) {
        let ksud_bytes = sys.read_bytes(Path::new(&ksud))?;
        verify_aarch64_elf(&ksud_bytes)?;
    }

    let ko_path = resolve_matching_ksu_lkm(sys, req, &kmi.kmi)?;
    let ko_bytes = sys.read_bytes(&ko_path)?;
    verify_aarch64_elf(&ko_bytes)?;
    notes.push(format!(
        "verified AArch64 LKM `{}` for `{}`",
        ko_path.display(),
        kmi.kmi
    ));

    let stock_path = staging_dir.join("stock.img");
    dump_stock_image(sys, req, &target.block_device, &stock_path)?;

    let help_text = sys
        .run(&ksud, &["boot-patch", "--help"])
        .map(|o| format!("{}\n{}", o.stdout, o.stderr))
        .unwrap_or_default();
    let supports_magiskboot_flag = help_text.contains("--magiskboot");
    let supports_out_name_flag = help_text.contains("--out-name");

    let stock_str = stock_path.to_string_lossy().into_owned();
    let ko_str = ko_path.to_string_lossy().into_owned();
    let out_dir_str = staging_dir.to_string_lossy().into_owned();
    let mb = req
        .artifacts
        .magiskboot_bin
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    let mut args: Vec<&str> = vec![
        "boot-patch",
        "-b",
        &stock_str,
        "-m",
        &ko_str,
        "--kmi",
        &kmi.kmi,
        "-o",
        &out_dir_str,
    ];
    if supports_magiskboot_flag && let Some(ref mb_str) = mb {
        args.push("--magiskboot");
        args.push(mb_str);
    }
    if supports_out_name_flag {
        args.push("--out-name");
        args.push("patched.img");
    }

    let patch_out = sys.run(&ksud, &args)?;
    if !patch_out.success() {
        return Err(RootError::CommandFailed {
            cmd: format!("{ksud} {}", args.join(" ")),
            status: patch_out.status,
            stderr: patch_out.stderr,
        });
    }

    let expected_out = staging_dir.join("patched.img");
    if sys.is_file(&expected_out) {
        return Ok((expected_out, kmi));
    }

    for entry in sys.read_dir_names(staging_dir)? {
        if entry.starts_with("kernelsu_patched") && entry.ends_with(".img") {
            return Ok((staging_dir.join(entry), kmi));
        }
    }

    Err(RootError::Backend(format!(
        "ksud boot-patch succeeded but no patched image found in `{}`",
        staging_dir.display()
    )))
}

fn resolve_matching_ksu_lkm(
    sys: &dyn SysEnv,
    req: &BootPatchRequest,
    kmi: &str,
) -> RootResult<PathBuf> {
    if let Some(explicit) = &req.artifacts.lkm_path {
        if !sys.is_file(explicit) {
            return Err(RootError::NotFound(explicit.display().to_string()));
        }
        if let Some(name) = explicit.file_name().and_then(|s| s.to_str())
            && let Some(file_kmi) = extract_kmi_from_lkm_filename(name)
            && file_kmi != kmi
        {
            return Err(RootError::InvalidKmi(format!(
                "LKM `{name}` targets `{file_kmi}`, expected `{kmi}`"
            )));
        }
        return Ok(explicit.clone());
    }

    let search_dirs: Vec<PathBuf> = match &req.artifacts.lkm_dir {
        Some(dir) => vec![dir.clone()],
        None => vec![
            PathBuf::from("/data/adb/aura/lkm"),
            PathBuf::from("/data/adb/ksu/lkm"),
        ],
    };

    for dir in search_dirs {
        if let Ok(entries) = sys.read_dir_names(&dir) {
            for name in entries {
                if extract_kmi_from_lkm_filename(&name).as_deref() == Some(kmi) {
                    return Ok(dir.join(name));
                }
            }
        }
    }

    Err(RootError::NotFound(format!(
        "missing matching KernelSU LKM `{kmi}_kernelsu.ko`"
    )))
}

fn run_apatch_patch(
    sys: &dyn SysEnv,
    req: &BootPatchRequest,
    target: &BootTargetInfo,
    staging_dir: &Path,
    notes: &mut Vec<String>,
) -> RootResult<(PathBuf, String)> {
    // Hard Pre-Flight 1: ARM64 required
    if !target.is_arm64 {
        return Err(RootError::Backend(
            "APatch patching requires ARM64 (aarch64) architecture".into(),
        ));
    }

    // Hard Pre-Flight 2: APatch MUST target `boot` ONLY — never `init_boot`
    assert_apatch_boot_only(&target.block_device)?;
    if target.partition_kind != PartitionKind::Boot {
        return Err(RootError::ApatchBootOnlyViolation(
            target.block_device.clone(),
        ));
    }

    // Hard Pre-Flight 3: SuperKey validation & FBE 0600 storage
    let secret = if let Some(raw) = &req.superkey {
        ZeroizingSecret::from_string(raw.clone())
    } else {
        let existing = sys.read_to_string(Path::new(APATCH_SUPERKEY_PATH))?;
        ZeroizingSecret::from_string(existing.trim().to_string())
    };
    validate_superkey(secret.as_str()?)?;
    let masked = secret.masked();
    if sys.is_dir(Path::new("/data/adb")) {
        write_superkey_file(sys, Path::new(APATCH_SUPERKEY_PATH), &secret)?;
    }

    // Hard Pre-Flight 4: Verify kptools & kpimg
    let kptools = resolve_tool_bin(
        req.artifacts.kptools_bin.as_deref(),
        &["/data/adb/ap/bin/kptools", "/data/adb/aura/bin/kptools"],
        "kptools",
        sys,
    );
    if sys.is_file(Path::new(&kptools)) {
        let kp_bytes = sys.read_bytes(Path::new(&kptools))?;
        verify_aarch64_elf(&kp_bytes)?;
    }

    let kpimg_path = req
        .artifacts
        .kpimg_path
        .clone()
        .unwrap_or_else(|| PathBuf::from("/data/adb/ap/kpimg"));
    let kpimg_bytes = sys.read_bytes(&kpimg_path)?;
    if kpimg_bytes.is_empty() {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "kpimg `{}` is empty",
            kpimg_path.display()
        )));
    }

    let stock_path = staging_dir.join("stock.img");
    let kernel_path = staging_dir.join("kernel");
    let patched_kernel_path = staging_dir.join("kernel.patched");
    let patched_boot_path = staging_dir.join("new-boot.img");
    dump_stock_image(sys, req, &target.block_device, &stock_path)?;

    let mb = resolve_tool_bin(
        req.artifacts.magiskboot_bin.as_deref(),
        &["/data/adb/magisk/magiskboot", "/data/adb/ap/bin/magiskboot"],
        "magiskboot",
        sys,
    );
    let stock_str = stock_path.to_string_lossy().into_owned();
    let unpack = sys.run(&mb, &["unpack", &stock_str])?;
    if !unpack.success() {
        return Err(RootError::CommandFailed {
            cmd: format!("{mb} unpack {stock_str}"),
            status: unpack.status,
            stderr: unpack.stderr,
        });
    }

    if !sys.is_file(&kernel_path) {
        return Err(RootError::Backend(format!(
            "unpacked kernel missing at `{}`",
            kernel_path.display()
        )));
    }

    let kernel_str = kernel_path.to_string_lossy().into_owned();
    let probe_kallsyms = sys.run(&kptools, &["-f", "--image", &kernel_str])?;
    if !probe_kallsyms.success() {
        return Err(RootError::CommandFailed {
            cmd: format!("{kptools} -f --image {kernel_str}"),
            status: probe_kallsyms.status,
            stderr: probe_kallsyms.stderr,
        });
    }
    let kallsyms_combined = format!("{}\n{}", probe_kallsyms.stdout, probe_kallsyms.stderr);
    if kallsyms_combined.contains("CONFIG_KALLSYMS=n") {
        return Err(RootError::Backend(
            "target kernel lacks CONFIG_KALLSYMS=y required by APatch".into(),
        ));
    }

    // Direct exit-code & output-size check (NEVER piped!) before repack or flash.
    let kpimg_str = kpimg_path.to_string_lossy().into_owned();
    let patched_kernel_str = patched_kernel_path.to_string_lossy().into_owned();
    let raw_key = secret.as_str()?;
    let kpm_strs: Vec<String> = req
        .kpm_paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();

    let mut patch_args: Vec<&str> = vec![
        "-p",
        "--image",
        &kernel_str,
        "--skey",
        raw_key,
        "--kpimg",
        &kpimg_str,
        "--out",
        &patched_kernel_str,
    ];
    for kpm in &kpm_strs {
        patch_args.push("-M");
        patch_args.push(kpm);
    }

    let kp_patch_res = sys.run(&kptools, &patch_args);
    drop(secret);

    let kp_out = kp_patch_res?;
    if !kp_out.success() {
        let _ = secure_delete_file(sys, &patched_kernel_path);
        return Err(RootError::CommandFailed {
            cmd: format!("{kptools} -p --image {kernel_str} --skey [REDACTED]"),
            status: kp_out.status,
            stderr: kp_out.stderr,
        });
    }

    let patched_kernel_bytes = sys.read_bytes(&patched_kernel_path).map_err(|_| {
        RootError::Backend(format!(
            "kptools exited 0 but `{}` was not created",
            patched_kernel_path.display()
        ))
    })?;
    if patched_kernel_bytes.is_empty() {
        let _ = secure_delete_file(sys, &patched_kernel_path);
        return Err(RootError::Backend(
            "kptools produced 0-byte patched kernel — aborting before repack/flash".into(),
        ));
    }

    sys.write_bytes(&kernel_path, &patched_kernel_bytes)?;
    let _ = secure_delete_file(sys, &patched_kernel_path);

    let patched_boot_str = patched_boot_path.to_string_lossy().into_owned();
    let repack = sys.run(&mb, &["repack", &stock_str, &patched_boot_str])?;
    let _ = secure_delete_file(sys, &kernel_path);
    if !repack.success() {
        return Err(RootError::CommandFailed {
            cmd: format!("{mb} repack {stock_str} {patched_boot_str}"),
            status: repack.status,
            stderr: repack.stderr,
        });
    }

    if !sys.is_file(&patched_boot_path) {
        return Err(RootError::Backend(format!(
            "magiskboot repack did not create `{}`",
            patched_boot_path.display()
        )));
    }
    notes.push(format!(
        "APatch kernel patched (`boot` only, {} KPM module(s))",
        req.kpm_paths.len()
    ));

    Ok((patched_boot_path, masked))
}

fn resolve_tool_bin(
    explicit: Option<&Path>,
    candidates: &[&str],
    fallback: &str,
    sys: &dyn SysEnv,
) -> String {
    if let Some(p) = explicit {
        return p.to_string_lossy().into_owned();
    }
    for cand in candidates {
        if sys.is_file(Path::new(cand)) {
            return (*cand).to_string();
        }
    }
    fallback.to_string()
}

fn write_patched_to_block(
    sys: &dyn SysEnv,
    patched_file: &Path,
    block_device: &Path,
    patched_bytes: &[u8],
) -> RootResult<()> {
    let if_arg = format!("if={}", patched_file.display());
    let of_arg = format!("of={}", block_device.display());
    let out = sys.run("dd", &[&if_arg, &of_arg, "bs=4096", "conv=fsync"])?;
    if out.success() {
        return Ok(());
    }
    if out.status == 127 {
        sys.write_bytes(block_device, patched_bytes)?;
        return Ok(());
    }
    Err(RootError::PermissionDenied(format!(
        "block write `{}` failed (exit {}): {}",
        block_device.display(),
        out.status,
        out.stderr.trim()
    )))
}

fn write_ors_script(sys: &dyn SysEnv, content: &str) -> RootResult<PathBuf> {
    let primary = Path::new(DEFAULT_ORS_PATH);
    if sys.write_string(primary, content).is_ok() {
        let _ = sys.set_permissions_mode(primary, 0o644);
        let _ = sys.sync_file(primary);
        return Ok(primary.to_path_buf());
    }

    let fallback = Path::new(FALLBACK_ORS_PATH);
    sys.write_string(fallback, content)?;
    let _ = sys.set_permissions_mode(fallback, 0o644);
    let _ = sys.sync_file(fallback);
    Ok(fallback.to_path_buf())
}

/// Ensures canonical `/data/adb/modules/aura/` bootstrap module is atomically embedded
/// after boot-image patching whenever `/data/adb` and source artifacts are available.
pub fn embed_aura_bootstrap_module(
    sys: &dyn SysEnv,
    source_override: Option<&Path>,
    pid: u32,
) -> RootResult<bool> {
    if !sys.is_dir(Path::new("/data/adb")) {
        return Ok(false);
    }

    let live_dir = Path::new(AURA_MODULE_DIR);
    let source = source_override.unwrap_or(live_dir);
    if !sys.is_file(&source.join("module.prop")) || !sys.is_file(&source.join(AURA_BIN_REL)) {
        return Ok(false);
    }

    let staging = PathBuf::from(format!("/data/adb/modules/.aura.bootpatch.{pid}"));
    let backup = PathBuf::from(format!("/data/adb/modules/.aura.bootpatch.old.{pid}"));
    sys.remove_dir_all(&staging)?;
    sys.create_dir_all(&staging)?;

    let raw_prop = sys.read_to_string(&source.join("module.prop"))?;
    let canonical_prop = normalize_module_prop_id(&raw_prop);
    let prop_dst = staging.join("module.prop");
    sys.write_string(&prop_dst, &canonical_prop)?;
    sys.set_permissions_mode(&prop_dst, 0o644)?;
    sys.sync_file(&prop_dst)?;

    let bin_bytes = sys.read_bytes(&source.join(AURA_BIN_REL))?;
    let bin_dst = staging.join(AURA_BIN_REL);
    sys.write_bytes(&bin_dst, &bin_bytes)?;
    sys.set_permissions_mode(&bin_dst, 0o755)?;
    sys.sync_file(&bin_dst)?;

    for script in ["service.sh", "post-fs-data.sh", "action.sh"] {
        let src_script = source.join(script);
        if sys.is_file(&src_script) {
            let data = sys.read_bytes(&src_script)?;
            let dst = staging.join(script);
            sys.write_bytes(&dst, &data)?;
            sys.set_permissions_mode(&dst, 0o755)?;
            sys.sync_file(&dst)?;
        }
    }

    if let Some(apk_src) = resolve_source_trigger_apk(sys, source) {
        let apk_data = sys.read_bytes(&apk_src)?;
        if !apk_data.is_empty() {
            for rel in [AURA_TRIGGER_ASSET_APK_REL, AURA_TRIGGER_APK_REL] {
                let apk_dst = staging.join(rel);
                sys.write_bytes(&apk_dst, &apk_data)?;
                sys.set_permissions_mode(&apk_dst, 0o644)?;
                sys.sync_file(&apk_dst)?;
            }

            let mut resolved_pin: Option<String> = None;
            for cert_rel in [AURA_TRIGGER_ASSET_CERT_REL, AURA_TRIGGER_CERT_REL] {
                let cert_src = source.join(cert_rel);
                if sys.is_file(&cert_src)
                    && let Ok(raw) = sys.read_to_string(&cert_src)
                {
                    let trimmed = raw.trim().to_string();
                    if !trimmed.is_empty() {
                        resolved_pin = Some(trimmed);
                    }
                    let cert_dst = staging.join(AURA_TRIGGER_ASSET_CERT_REL);
                    let _ = sys.write_string(&cert_dst, &format!("{}\n", raw.trim()));
                    let _ = sys.set_permissions_mode(&cert_dst, 0o644);
                    let _ = sys.sync_file(&cert_dst);
                    break;
                }
            }
            if resolved_pin.is_none() {
                resolved_pin = extract_apk_signing_cert_sha256(&apk_data).ok();
            }
            if let Some(pin) = resolved_pin {
                let _ = sys.create_dir_all(Path::new("/data/adb/aura"));
                let _ = sys.set_permissions_mode(Path::new("/data/adb/aura"), 0o750);
                let pin_path = Path::new(TRIGGER_CERT_PIN_PATH);
                let _ = sys.write_string(pin_path, &format!("{pin}\n"));
                let _ = sys.set_permissions_mode(pin_path, 0o600);
                let _ = sys.sync_file(pin_path);
            }
        }
    }

    let sepolicy_src = source.join("sepolicy.rule");
    if sys.is_file(&sepolicy_src) {
        let rule_data = sys.read_bytes(&sepolicy_src)?;
        let rule_dst = staging.join("sepolicy.rule");
        sys.write_bytes(&rule_dst, &rule_data)?;
        sys.set_permissions_mode(&rule_dst, 0o644)?;
        sys.sync_file(&rule_dst)?;
    }

    let _ = sys.remove_dir_all(&backup);
    let had_live = sys.is_dir(live_dir);
    if had_live {
        sys.rename_path(live_dir, &backup)?;
    }
    if let Err(err) = sys.rename_path(&staging, live_dir) {
        if had_live {
            let _ = sys.rename_path(&backup, live_dir);
        }
        let _ = sys.remove_dir_all(&staging);
        return Err(err);
    }
    let _ = sys.remove_dir_all(&backup);

    if sys.is_dir(Path::new(LEGACY_AURA_MODULE_DIR)) {
        let _ = sys.remove_dir_all(Path::new(LEGACY_AURA_MODULE_DIR));
    }

    // Ensure /data/adb/aura exists with 0750
    let _ = boot_guard::read_boot_guard_status(sys);
    Ok(true)
}

fn normalize_module_prop_id(raw: &str) -> String {
    let mut seen = false;
    let mut lines = Vec::new();
    for line in raw.lines() {
        if line.trim().starts_with("id=") {
            lines.push(format!("id={CANONICAL_AURA_MODULE_ID}"));
            seen = true;
        } else {
            lines.push(line.trim_end_matches('\r').to_string());
        }
    }
    if !seen {
        lines.insert(0, format!("id={CANONICAL_AURA_MODULE_ID}"));
    }
    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}
