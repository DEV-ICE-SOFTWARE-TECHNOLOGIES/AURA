//! Persistent AURA Vault setup state machine (`/data/adb/aura/vault-state.json`) and
//! mockable on-device dry-run flash, restore, pre-lock check, and vault re-import executors.

#[cfg(feature = "full")]
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::AvbError;
#[cfg(feature = "full")]
use crate::AvbResult;
use crate::verify::verify_vbmeta_signature;

pub const VAULT_STATE_PATH: &str = "/data/adb/aura/vault-state.json";
pub const VAULT_BACKUP_DIR: &str = "/data/adb/aura/avb-backup";
pub const VAULT_PKMD_PATH: &str = "/data/adb/aura/vault/avb_pkmd.bin";

/// Guided 5-step AURA Vault setup stage persisted across the mandatory unlocked reboot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultSetupStage {
    #[default]
    Idle,
    KeyReady,
    DryRunFlashed,
    DryRunVerified,
    VaultLockedYellow,
}

impl VaultSetupStage {
    pub const fn as_slug(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::KeyReady => "key_ready",
            Self::DryRunFlashed => "dry_run_flashed",
            Self::DryRunVerified => "dry_run_verified",
            Self::VaultLockedYellow => "vault_locked_yellow",
        }
    }

    pub const fn step_number(self) -> u8 {
        match self {
            Self::Idle => 1,
            Self::KeyReady => 2,
            Self::DryRunFlashed => 3,
            Self::DryRunVerified => 4,
            Self::VaultLockedYellow => 5,
        }
    }
}

/// Checksum-verified stock partition backup created before the mandatory unlocked dry-run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultBackupRecord {
    pub slot: String,
    pub init_boot_backup_path: String,
    pub init_boot_sha256: String,
    pub vbmeta_backup_path: String,
    pub vbmeta_sha256: String,
    pub created_epoch_s: u64,
}

fn default_true() -> bool {
    true
}

/// Result of post-reboot pre-lock verification (`prelock-check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPrelockCheckDetail {
    pub boot_id_changed: bool,
    pub aura_su_live: bool,
    pub aurad_ok: bool,
    pub selinux_enforcing: bool,
    pub oem_unlock_allowed: bool,
    pub vbmeta_key_matched: bool,
    pub vbmeta_flags_zero: bool,
    #[serde(default = "default_true")]
    pub slot_digests_matched: bool,
    pub all_passed: bool,
    pub reasons: Vec<String>,
}

/// Persisted state file stored at `/data/adb/aura/vault-state.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPersistedState {
    pub schema_version: u32,
    pub stage: VaultSetupStage,
    pub key_fingerprint_sha256: Option<String>,
    pub slot: Option<String>,
    pub pre_reboot_boot_id: Option<String>,
    pub dry_run_boot_id: Option<String>,
    pub backup: Option<VaultBackupRecord>,
    pub last_prelock: Option<VaultPrelockCheckDetail>,
    pub updated_epoch_s: u64,
}

impl Default for VaultPersistedState {
    fn default() -> Self {
        Self {
            schema_version: 1,
            stage: VaultSetupStage::Idle,
            key_fingerprint_sha256: None,
            slot: None,
            pre_reboot_boot_id: None,
            dry_run_boot_id: None,
            backup: None,
            last_prelock: None,
            updated_epoch_s: 0,
        }
    }
}

/// Pure OS-free evaluator for post-reboot AVB Yellow dry-run verification.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_prelock_check(
    state: &VaultPersistedState,
    booted_vbmeta: &[u8],
    current_boot_id: &str,
    aura_su_live: bool,
    aurad_ok: bool,
    selinux_enforcing: bool,
    oem_unlock_allowed: bool,
) -> VaultPrelockCheckDetail {
    let mut reasons = Vec::new();

    let boot_id_changed = state.pre_reboot_boot_id.as_deref().is_some_and(|pre| {
        !pre.trim().is_empty() && !current_boot_id.trim().is_empty() && pre != current_boot_id
    });
    if !boot_id_changed {
        reasons.push("boot_id unchanged — reboot into the dry-run slot first".to_string());
    }
    if !aura_su_live {
        reasons.push("aura_su.ko kernel module is not loaded".to_string());
    }
    if !aurad_ok {
        reasons.push("aurad daemon is not healthy".to_string());
    }
    if !selinux_enforcing {
        reasons.push("SELinux is not in Enforcing mode".to_string());
    }
    if !oem_unlock_allowed {
        reasons.push("OEM Unlocking is disabled (sys.oem_unlock_allowed != 1)".to_string());
    }

    let (vbmeta_flags_zero, vbmeta_key_matched) = match verify_vbmeta_signature(booted_vbmeta, None)
    {
        Ok(parsed) => {
            let actual_fp = aura_pkg::sha256_hex(&parsed.public_key_bytes);
            let matched = state
                .key_fingerprint_sha256
                .as_deref()
                .is_some_and(|exp| actual_fp.eq_ignore_ascii_case(exp));
            if !matched {
                reasons.push("booted vbmeta public key does not match enrolled Vault key".into());
            }
            (parsed.header.flags == 0, matched)
        }
        Err(AvbError::VerificationDisableForbidden(flags)) => {
            reasons.push(format!("booted vbmeta has non-zero flags ({flags:#x})"));
            (false, false)
        }
        Err(e) => {
            reasons.push(format!("booted vbmeta verification failed: {e}"));
            (false, false)
        }
    };

    let all_passed = boot_id_changed
        && aura_su_live
        && aurad_ok
        && selinux_enforcing
        && oem_unlock_allowed
        && vbmeta_key_matched
        && vbmeta_flags_zero;

    VaultPrelockCheckDetail {
        boot_id_changed,
        aura_su_live,
        aurad_ok,
        selinux_enforcing,
        oem_unlock_allowed,
        vbmeta_key_matched,
        vbmeta_flags_zero,
        slot_digests_matched: true,
        all_passed,
        reasons,
    }
}

/// Applies the zero-I/O bootloader digest cross-check (`ro.boot.vbmeta.<part>.digest`)
/// to an existing [`VaultPrelockCheckDetail`]. Any mismatch fails the pre-lock gate.
pub fn apply_boot_digest_check(
    detail: &mut VaultPrelockCheckDetail,
    vbmeta_bytes: &[u8],
    reported_digests: &[(String, String)],
) {
    match crate::verify::check_vbmeta_boot_digests(vbmeta_bytes, reported_digests) {
        Ok(mismatches) if !mismatches.is_empty() => {
            detail.slot_digests_matched = false;
            detail.all_passed = false;
            for msg in mismatches {
                if !detail.reasons.contains(&msg) {
                    detail.reasons.push(msg);
                }
            }
        }
        Ok(_) => {
            detail.slot_digests_matched = true;
        }
        Err(e) => {
            let msg = format!("vbmeta digest cross-check failed: {e}");
            detail.slot_digests_matched = false;
            detail.all_passed = false;
            if !detail.reasons.contains(&msg) {
                detail.reasons.push(msg);
            }
        }
    }
}

/// Request parameters for [`execute_dry_run_flash`].
#[cfg(feature = "full")]
pub struct DryRunFlashRequest<'a> {
    pub slot: &'a str,
    pub block_dir: &'a str,
    pub backup_dir: &'a str,
    pub state_path: &'a Path,
    pub pkmd_path: &'a Path,
    pub aura_init_bin: &'a [u8],
    pub aura_su_ko: &'a [u8],
    pub pubkey_hex: &'a str,
    pub kmi: &'a str,
    pub self_contained: Option<aura_su::SelfContainedPayload<'a>>,
    pub epoch_s: u64,
}

#[cfg(feature = "full")]
fn normalize_slot(slot: &str) -> AvbResult<String> {
    match slot.trim().to_ascii_lowercase().as_str() {
        "a" | "_a" => Ok("_a".to_string()),
        "b" | "_b" => Ok("_b".to_string()),
        other => Err(AvbError::InvalidFormat(format!(
            "invalid slot '{other}' (expected _a or _b)"
        ))),
    }
}

#[cfg(feature = "full")]
pub fn load_vault_state(sys: &dyn aura_su::FsOps, path: &Path) -> VaultPersistedState {
    sys.read_bytes(path)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

#[cfg(feature = "full")]
pub fn save_vault_state_atomic(
    sys: &dyn aura_su::FsOps,
    path: &Path,
    state: &VaultPersistedState,
) -> AvbResult<()> {
    let json = serde_json::to_vec_pretty(state)
        .map_err(|e| AvbError::Vault(format!("serialize vault state: {e}")))?;
    aura_su::write_file_atomic(sys, path, &json, 0o600).map_err(|e| AvbError::Io(e.to_string()))
}

/// Backs up stock `init_boot<slot>` + `vbmeta<slot>` (SHA-256 verified), patches & signs both
/// with the Vault key (`flags = 0`), verifies the full chain, writes to the active slot ONLY
/// when `LockedBootloaderGuard` grants a `WritePermit` (unlocked BL), and records `DryRunFlashed`.
#[cfg(feature = "full")]
pub fn execute_dry_run_flash(
    sys: &dyn aura_su::SysEnv,
    guard: &aura_su::LockedBootloaderGuard,
    req: &DryRunFlashRequest<'_>,
    key: &crate::key::AvbKeyPair,
    current_boot_id: &str,
) -> AvbResult<VaultPersistedState> {
    let _permit = guard
        .issue_write_permit(aura_su::ProtectedOperation::InitBootPartitionWrite)
        .map_err(|e| AvbError::Vault(format!("LOCKED_BOOTLOADER: {e}")))?;

    let slot = normalize_slot(req.slot)?;
    let block_base = Path::new(req.block_dir);
    let ib_dev = block_base.join(format!("init_boot{slot}"));
    let vb_dev = block_base.join(format!("vbmeta{slot}"));

    let mut state = load_vault_state(sys, req.state_path);
    let backup_dir = Path::new(req.backup_dir);
    sys.create_dir_all(backup_dir)
        .map_err(|e| AvbError::Io(format!("create {}: {e}", backup_dir.display())))?;
    let _ = sys.set_permissions_mode(backup_dir, 0o700);

    // Reuse the original SHA-256-verified stock backup across repeated dry-run attempts on the
    // same slot so re-patching always starts from clean stock images instead of patched blocks.
    let reused_stock = state.backup.clone().and_then(|existing| {
        if existing.slot != slot {
            return None;
        }
        let ib_bytes = sys
            .read_bytes(Path::new(&existing.init_boot_backup_path))
            .ok()?;
        let vb_bytes = sys
            .read_bytes(Path::new(&existing.vbmeta_backup_path))
            .ok()?;
        if aura_pkg::sha256_hex(&ib_bytes).eq_ignore_ascii_case(&existing.init_boot_sha256)
            && aura_pkg::sha256_hex(&vb_bytes).eq_ignore_ascii_case(&existing.vbmeta_sha256)
        {
            Some((existing, ib_bytes, vb_bytes))
        } else {
            None
        }
    });

    let (backup, stock_ib, stock_vb) = match reused_stock {
        Some(triple) => triple,
        None => {
            let ib_bytes = sys
                .read_bytes(&ib_dev)
                .map_err(|e| AvbError::Io(format!("read {}: {e}", ib_dev.display())))?;
            let vb_bytes = sys
                .read_bytes(&vb_dev)
                .map_err(|e| AvbError::Io(format!("read {}: {e}", vb_dev.display())))?;
            let ib_bak = backup_dir.join(format!("init_boot{slot}.stock.img"));
            let vb_bak = backup_dir.join(format!("vbmeta{slot}.stock.img"));
            let ib_sha = aura_pkg::sha256_hex(&ib_bytes);
            let vb_sha = aura_pkg::sha256_hex(&vb_bytes);
            aura_su::write_file_atomic(sys, &ib_bak, &ib_bytes, 0o600)
                .map_err(|e| AvbError::Io(e.to_string()))?;
            aura_su::write_file_atomic(sys, &vb_bak, &vb_bytes, 0o600)
                .map_err(|e| AvbError::Io(e.to_string()))?;
            let rec = VaultBackupRecord {
                slot: slot.clone(),
                init_boot_backup_path: ib_bak.to_string_lossy().to_string(),
                init_boot_sha256: ib_sha,
                vbmeta_backup_path: vb_bak.to_string_lossy().to_string(),
                vbmeta_sha256: vb_sha,
                created_epoch_s: req.epoch_s,
            };
            (rec, ib_bytes, vb_bytes)
        }
    };

    let patch_req = aura_su::AuraSuInitBootRequest {
        aura_init_bin: req.aura_init_bin,
        aura_su_ko: req.aura_su_ko,
        pubkey_hex: req.pubkey_hex,
        kmi: req.kmi,
        trust_mode: aura_su::TrustMode::AuraVault,
        slot: &slot,
        max_output_size: Some(stock_ib.len()),
        skip_lkm: false,
        hooks_enable: true,
        daemon_path: None,
        self_contained: req.self_contained.clone(),
        enforce_pixel_8mb_budget: true,
    };
    let (signed_ib, signed_vb, report) = crate::ota_pipeline::resign_inactive_slot_images(
        &stock_ib, &stock_vb, &slot, key, &patch_req,
    )?;
    if !report.passed {
        return Err(AvbError::VerificationFailed(
            "dry-run AVB chain verification failed; aborting with zero partition writes".into(),
        ));
    }

    let pkmd = crate::pkmd::encode_pkmd(&key.public_key())?;
    let pkmd_sha256 = aura_pkg::sha256_hex(&pkmd);

    // Zero-pad vbmeta to original partition length so no stale OEM trailing bytes remain.
    let mut vb_to_write = signed_vb;
    if vb_to_write.len() < stock_vb.len() {
        vb_to_write.resize(stock_vb.len(), 0);
    }

    // Anti-brick verified: write patched+signed pair to unlocked active slot via fsynced write_at.
    sys.write_at(&ib_dev, 0, &signed_ib)
        .map_err(|e| AvbError::Io(format!("write {}: {e}", ib_dev.display())))?;
    sys.write_at(&vb_dev, 0, &vb_to_write)
        .map_err(|e| AvbError::Io(format!("write {}: {e}", vb_dev.display())))?;
    aura_su::write_file_atomic(sys, req.pkmd_path, &pkmd, 0o644)
        .map_err(|e| AvbError::Io(e.to_string()))?;

    state.stage = VaultSetupStage::DryRunFlashed;
    state.key_fingerprint_sha256 = Some(pkmd_sha256);
    state.slot = Some(slot);
    state.pre_reboot_boot_id = Some(current_boot_id.trim().to_string());
    state.dry_run_boot_id = None;
    state.backup = Some(backup);
    state.last_prelock = None;
    state.updated_epoch_s = req.epoch_s;
    save_vault_state_atomic(sys, req.state_path, &state)?;
    Ok(state)
}

/// Restores the SHA-256-verified stock `init_boot` + `vbmeta` backup (unlocked bootloader only).
#[cfg(feature = "full")]
pub fn execute_dry_run_restore(
    sys: &dyn aura_su::SysEnv,
    guard: &aura_su::LockedBootloaderGuard,
    block_dir: &str,
    state_path: &Path,
    epoch_s: u64,
) -> AvbResult<VaultPersistedState> {
    let _permit = guard
        .issue_write_permit(aura_su::ProtectedOperation::InitBootPartitionWrite)
        .map_err(|e| AvbError::Vault(format!("LOCKED_BOOTLOADER: {e}")))?;

    let mut state = load_vault_state(sys, state_path);
    let backup = state
        .backup
        .clone()
        .ok_or_else(|| AvbError::Vault("no stock AVB backup recorded to restore".into()))?;
    let slot = normalize_slot(&backup.slot)?;
    let ib_bak = sys
        .read_bytes(Path::new(&backup.init_boot_backup_path))
        .map_err(|e| AvbError::Io(format!("read backup {}: {e}", backup.init_boot_backup_path)))?;
    let vb_bak = sys
        .read_bytes(Path::new(&backup.vbmeta_backup_path))
        .map_err(|e| AvbError::Io(format!("read backup {}: {e}", backup.vbmeta_backup_path)))?;

    if !aura_pkg::sha256_hex(&ib_bak).eq_ignore_ascii_case(&backup.init_boot_sha256) {
        return Err(AvbError::VerificationFailed(
            "init_boot stock backup SHA-256 mismatch; refusing restore".into(),
        ));
    }
    if !aura_pkg::sha256_hex(&vb_bak).eq_ignore_ascii_case(&backup.vbmeta_sha256) {
        return Err(AvbError::VerificationFailed(
            "vbmeta stock backup SHA-256 mismatch; refusing restore".into(),
        ));
    }

    let base = Path::new(block_dir);
    sys.write_at(&base.join(format!("init_boot{slot}")), 0, &ib_bak)
        .map_err(|e| AvbError::Io(format!("restore init_boot{slot}: {e}")))?;
    sys.write_at(&base.join(format!("vbmeta{slot}")), 0, &vb_bak)
        .map_err(|e| AvbError::Io(format!("restore vbmeta{slot}: {e}")))?;

    state.stage = VaultSetupStage::KeyReady;
    state.pre_reboot_boot_id = None;
    state.dry_run_boot_id = None;
    state.last_prelock = None;
    state.updated_epoch_s = epoch_s;
    save_vault_state_atomic(sys, state_path, &state)?;
    Ok(state)
}

/// Evaluates post-reboot live state against the booted `vbmeta<slot>` and transitions
/// `DryRunFlashed -> DryRunVerified` (or `VaultLockedYellow` when already locked in yellow).
#[cfg(feature = "full")]
#[allow(clippy::too_many_arguments)]
pub fn execute_prelock_check(
    sys: &dyn aura_su::SysEnv,
    state_path: &Path,
    block_dir: &str,
    current_boot_id: &str,
    aura_su_live: bool,
    aurad_ok: bool,
    selinux_enforcing: bool,
    oem_unlock_allowed: bool,
    verified_boot_state: &str,
    bootloader_locked: bool,
    epoch_s: u64,
) -> AvbResult<VaultPersistedState> {
    let mut state = load_vault_state(sys, state_path);
    if bootloader_locked && verified_boot_state.eq_ignore_ascii_case("yellow") {
        state.stage = VaultSetupStage::VaultLockedYellow;
        state.updated_epoch_s = epoch_s;
        save_vault_state_atomic(sys, state_path, &state)?;
        return Ok(state);
    }

    let slot = normalize_slot(state.slot.as_deref().unwrap_or("_b"))?;
    let vb_path = Path::new(block_dir).join(format!("vbmeta{slot}"));
    let booted_vb = sys
        .read_bytes(&vb_path)
        .map_err(|e| AvbError::Io(format!("read {}: {e}", vb_path.display())))?;

    let detail = evaluate_prelock_check(
        &state,
        &booted_vb,
        current_boot_id,
        aura_su_live,
        aurad_ok,
        selinux_enforcing,
        oem_unlock_allowed,
    );
    if detail.all_passed {
        state.stage = VaultSetupStage::DryRunVerified;
        state.dry_run_boot_id = Some(current_boot_id.trim().to_string());
    }
    state.last_prelock = Some(detail);
    state.updated_epoch_s = epoch_s;
    save_vault_state_atomic(sys, state_path, &state)?;
    Ok(state)
}

/// Validates and atomically re-imports an encrypted `AURAVLT1` `vault-keys.enc` backup (`0600`).
#[cfg(feature = "full")]
pub fn restore_encrypted_vault_bundle(
    sys: &dyn aura_su::FsOps,
    encrypted_bytes: &[u8],
    expected_sha256: Option<&str>,
    target_path: &Path,
) -> AvbResult<String> {
    if !encrypted_bytes.starts_with(crate::vault::VAULT_MAGIC) {
        return Err(AvbError::Vault(
            "refusing non-AURAVLT1 payload; only encrypted vault-keys.enc may be restored".into(),
        ));
    }
    let actual_sha = aura_pkg::sha256_hex(encrypted_bytes);
    if let Some(exp) = expected_sha256
        && !exp.trim().is_empty()
        && !actual_sha.eq_ignore_ascii_case(exp.trim())
    {
        return Err(AvbError::VerificationFailed(format!(
            "vault-keys.enc SHA-256 mismatch: got {actual_sha}, expected {exp}"
        )));
    }
    crate::vault::save_vault_file_atomic(sys, target_path, encrypted_bytes)?;
    Ok(actual_sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "full")]
    #[test]
    fn dry_run_flash_prelock_check_and_restore_lifecycle() {
        use aura_su::sys::{FsOps, MockSys};
        use aura_su::{
            CpioEntry, LockedBootloaderGuard, MockSessionEnv, build_synthetic_boot_image_v4,
        };

        use crate::key::{AvbAlgorithm, AvbKeyPair};
        use crate::sign::sign_partition_hash;
        use crate::vbmeta::{
            AvbDescriptor, HashDescriptor, VbMetaBuildOptions, build_signed_vbmeta,
        };

        let stock_key = AvbKeyPair::generate_with_seed(2048, [0x31u8; 32]).unwrap();
        let vault_key = AvbKeyPair::generate_with_seed(2048, [0x32u8; 32]).unwrap();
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
            &VbMetaBuildOptions::default(),
        )
        .unwrap();

        let sys = MockSys::new();
        sys.create_dir_all(Path::new("/dev/block/by-name")).unwrap();
        sys.create_dir_all(Path::new("/data/adb/aura/vault"))
            .unwrap();
        let ib_dev = Path::new("/dev/block/by-name/init_boot_b");
        let vb_dev = Path::new("/dev/block/by-name/vbmeta_b");
        sys.write_bytes(ib_dev, &stock_ib).unwrap();
        sys.write_bytes(vb_dev, &stock_vb).unwrap();

        let state_path = Path::new(VAULT_STATE_PATH);
        let pkmd_path = Path::new(VAULT_PKMD_PATH);
        let req = DryRunFlashRequest {
            slot: "_b",
            block_dir: "/dev/block/by-name",
            backup_dir: VAULT_BACKUP_DIR,
            state_path,
            pkmd_path,
            aura_init_bin: b"AURA_INIT",
            aura_su_ko: b"AURA_KO",
            pubkey_hex: "cold_bootstrap",
            kmi: "android14-6.1",
            self_contained: Some(aura_su::SelfContainedPayload {
                aura_daemon_bin: None,
                trigger_template_apk: None,
                bridge_dex: None,
                cold_start_bootstrap: true,
            }),
            epoch_s: 1_760_000_000,
        };

        // 1. Locked bootloader MUST hard-block dry-run-flash with zero writes.
        let locked_env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=1 androidboot.verifiedbootstate=green");
        let locked_guard = LockedBootloaderGuard::probe(&locked_env);
        assert!(execute_dry_run_flash(&sys, &locked_guard, &req, &vault_key, "boot-1").is_err());
        assert_eq!(sys.read_bytes(ib_dev).unwrap(), stock_ib);
        assert_eq!(sys.read_bytes(vb_dev).unwrap(), stock_vb);

        // 2. Unlocked bootloader succeeds, writes signed images + stock backup + DryRunFlashed.
        let unlocked_env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange");
        let unlocked_guard = LockedBootloaderGuard::probe(&unlocked_env);
        let st = execute_dry_run_flash(&sys, &unlocked_guard, &req, &vault_key, "boot-1").unwrap();
        assert_eq!(st.stage, VaultSetupStage::DryRunFlashed);
        assert_eq!(st.pre_reboot_boot_id.as_deref(), Some("boot-1"));
        assert!(st.backup.is_some());
        assert_ne!(sys.read_bytes(vb_dev).unwrap(), stock_vb);

        // 3. Same boot_id MUST NOT unlock DryRunVerified.
        let st_same = execute_prelock_check(
            &sys,
            state_path,
            "/dev/block/by-name",
            "boot-1",
            true,
            true,
            true,
            true,
            "orange",
            false,
            1_760_000_010,
        )
        .unwrap();
        assert_eq!(st_same.stage, VaultSetupStage::DryRunFlashed);
        assert!(!st_same.last_prelock.as_ref().unwrap().boot_id_changed);

        // 4. New boot_id + live aura_su + enforcing + OEM unlock + matching vbmeta => DryRunVerified!
        let st_ok = execute_prelock_check(
            &sys,
            state_path,
            "/dev/block/by-name",
            "boot-2",
            true,
            true,
            true,
            true,
            "orange",
            false,
            1_760_000_020,
        )
        .unwrap();
        assert_eq!(st_ok.stage, VaultSetupStage::DryRunVerified);
        assert_eq!(st_ok.dry_run_boot_id.as_deref(), Some("boot-2"));
        assert!(st_ok.last_prelock.as_ref().unwrap().all_passed);

        // 5. Restore rejects tampered backup and succeeds when SHA-256 matches.
        let bak_vb = Path::new(&st_ok.backup.as_ref().unwrap().vbmeta_backup_path);
        let mut corrupt_vb = sys.read_bytes(bak_vb).unwrap();
        corrupt_vb[10] ^= 0xFF;
        sys.write_bytes(bak_vb, &corrupt_vb).unwrap();
        assert!(
            execute_dry_run_restore(&sys, &unlocked_guard, "/dev/block/by-name", state_path, 2)
                .is_err()
        );
        sys.write_bytes(bak_vb, &stock_vb).unwrap();
        let st_rest =
            execute_dry_run_restore(&sys, &unlocked_guard, "/dev/block/by-name", state_path, 3)
                .unwrap();
        assert_eq!(st_rest.stage, VaultSetupStage::KeyReady);
        assert_eq!(sys.read_bytes(ib_dev).unwrap(), stock_ib);
        assert_eq!(sys.read_bytes(vb_dev).unwrap(), stock_vb);

        // 6. Encrypted vault re-import refuses plaintext and verifies SHA-256.
        let target = Path::new("/data/adb/aura/vault-keys.enc");
        assert!(restore_encrypted_vault_bundle(&sys, b"PLAINTEXT", None, target).is_err());
        let mut enc = crate::vault::VAULT_MAGIC.to_vec();
        enc.extend_from_slice(&[0x77u8; 64]);
        let sha = restore_encrypted_vault_bundle(&sys, &enc, None, target).unwrap();
        assert!(restore_encrypted_vault_bundle(&sys, &enc, Some("00"), target).is_err());
        assert_eq!(
            restore_encrypted_vault_bundle(&sys, &enc, Some(&sha), target).unwrap(),
            sha
        );
    }
}
