//! OS-free A/B Slot Manager, Pure-Rust Android BCB (`BOOT_CTRL_MAGIC`),
//! Virtual-A/B Merge Guard, Shared-AURA Dual-Boot Backing Store,
//! Slot-Aware Module Routing (`Shared | SlotA | SlotB`), Per-Slot Profiles,
//! and Cross-Slot 3-Fail Bootloop Guard.
//!
//! 100% `wasm32-unknown-unknown`-compatible (host ops strictly via `CommandRunner`/`FsOps`).

use std::path::{Path, PathBuf};

use aura_core::RootFamily;
use serde::{Deserialize, Serialize};

use crate::error::{RootError, RootResult};
use crate::session_guard::{ProtectedOperation, WritePermit};
use crate::sys::{CommandRunner, FsOps};

pub const BOOT_CTRL_MAGIC: u32 = 0x4241_4342; // "BCAB" little-endian
pub const BOOT_CTRL_VERSION: u8 = 1;
pub const BOOT_CTRL_SLOT_META_OFFSET: usize = 0;
pub const BOOT_CTRL_BYTES: usize = 32;
pub const BCB_MISC_OFFSET: u64 = 2048;
pub const MISC_PARTITION_CANDIDATES: &[&str] = &[
    "/dev/block/by-name/misc",
    "/dev/block/bootdevice/by-name/misc",
    "/dev/block/platform/soc/by-name/misc",
];

pub const SHARED_BACKING_STORE_DIR: &str = "/metadata/aura/shared";
pub const SHARED_BACKING_IMAGE_PATH: &str = "/metadata/aura/aura_shared.img";
pub const SLOT_PROFILE_A_PATH: &str = "/data/adb/aura/profile_a.toml";
pub const SLOT_PROFILE_B_PATH: &str = "/data/adb/aura/profile_b.toml";

/// Physical A/B slot identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotId {
    #[default]
    A,
    B,
}

impl SlotId {
    pub fn suffix(self) -> &'static str {
        match self {
            Self::A => "_a",
            Self::B => "_b",
        }
    }

    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }

    pub fn from_str_loose(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "a" | "_a" | "0" | "slot_a" => Some(Self::A),
            "b" | "_b" | "1" | "slot_b" => Some(Self::B),
            _ => None,
        }
    }

    pub fn profile_path(self) -> &'static str {
        match self {
            Self::A => SLOT_PROFILE_A_PATH,
            Self::B => SLOT_PROFILE_B_PATH,
        }
    }
}

/// Slot scope used for Dual-Boot module routing (`Shared | SlotA | SlotB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotScope {
    #[default]
    Shared,
    SlotA,
    SlotB,
}

impl SlotScope {
    pub fn matches_slot(self, active: SlotId) -> bool {
        match self {
            Self::Shared => true,
            Self::SlotA => active == SlotId::A,
            Self::SlotB => active == SlotId::B,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Shared => "SHARED",
            Self::SlotA => "SLOT A",
            Self::SlotB => "SLOT B",
        }
    }
}

/// Android `slot_metadata` flags inside `bootloader_control`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SlotFlags {
    pub priority: u8,
    pub retry_count: u8,
    pub successful: bool,
    pub verity_corrupted: bool,
}

impl SlotFlags {
    pub fn is_unbootable(self) -> bool {
        self.priority == 0 || (!self.successful && self.retry_count == 0)
    }

    pub fn to_bytes(self) -> [u8; 4] {
        let mut b1 = self.retry_count & 0x07;
        if self.successful {
            b1 |= 1 << 3;
        }
        if self.verity_corrupted {
            b1 |= 1 << 4;
        }
        [self.priority & 0x0F, b1, 0, 0]
    }

    pub fn from_bytes(raw: [u8; 4]) -> Self {
        Self {
            priority: raw[0] & 0x0F,
            retry_count: raw[1] & 0x07,
            successful: (raw[1] & (1 << 3)) != 0,
            verity_corrupted: (raw[1] & (1 << 4)) != 0,
        }
    }
}

/// Pure-Rust `bootloader_control` (32 bytes, stored in `misc` partition at offset 2048).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootloaderControl {
    pub slot_suffix: String,
    pub magic: u32,
    pub version: u8,
    pub nb_slot: u8,
    pub recovery_tries_remaining: u8,
    pub merge_status: u8,
    pub slots: [SlotFlags; 2],
}

impl BootloaderControl {
    pub fn new(active: SlotId) -> Self {
        let (a, b) = match active {
            SlotId::A => (
                SlotFlags {
                    priority: 15,
                    retry_count: 7,
                    successful: true,
                    verity_corrupted: false,
                },
                SlotFlags {
                    priority: 14,
                    retry_count: 7,
                    successful: true,
                    verity_corrupted: false,
                },
            ),
            SlotId::B => (
                SlotFlags {
                    priority: 14,
                    retry_count: 7,
                    successful: true,
                    verity_corrupted: false,
                },
                SlotFlags {
                    priority: 15,
                    retry_count: 7,
                    successful: true,
                    verity_corrupted: false,
                },
            ),
        };
        Self {
            slot_suffix: active.suffix().to_string(),
            magic: BOOT_CTRL_MAGIC,
            version: BOOT_CTRL_VERSION,
            nb_slot: 2,
            recovery_tries_remaining: 0,
            merge_status: 0,
            slots: [a, b],
        }
    }

    /// Switches target slot; when `try_once == true`, sets `retry_count = 1`,
    /// `successful = false` so a failed boot falls back automatically.
    pub fn switch_slot(&mut self, target: SlotId, try_once: bool) {
        self.slot_suffix = target.suffix().to_string();
        let active_idx = target.index();
        let other_idx = target.other().index();
        self.slots[active_idx].priority = 15;
        self.slots[other_idx].priority = self.slots[other_idx].priority.clamp(1, 14);
        if try_once {
            self.slots[active_idx].retry_count = 1;
            self.slots[active_idx].successful = false;
        } else {
            self.slots[active_idx].retry_count = 7;
            self.slots[active_idx].successful = true;
        }
    }

    pub fn to_bytes(&self) -> [u8; BOOT_CTRL_BYTES] {
        let mut buf = [0u8; BOOT_CTRL_BYTES];
        let sfx = self.slot_suffix.as_bytes();
        let len = sfx.len().min(4);
        buf[0..len].copy_from_slice(&sfx[..len]);
        buf[4..8].copy_from_slice(&self.magic.to_le_bytes());
        buf[8] = self.version;
        buf[9] = self.nb_slot;
        buf[10] = self.recovery_tries_remaining & 0x07;
        buf[11] = self.merge_status & 0x07;
        buf[12..16].copy_from_slice(&self.slots[0].to_bytes());
        buf[16..20].copy_from_slice(&self.slots[1].to_bytes());
        // Slots 2 and 3 remain zeroed (buf[20..28]).
        let crc = crc32_ieee(&buf[0..28]);
        buf[28..32].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn parse(raw: &[u8]) -> RootResult<Self> {
        if raw.len() < BOOT_CTRL_BYTES {
            return Err(RootError::Backend(
                "BCB buffer smaller than 32 bytes".into(),
            ));
        }
        let magic = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if magic != BOOT_CTRL_MAGIC {
            return Err(RootError::Backend(format!(
                "invalid BCB magic 0x{magic:08x} (expected 0x{BOOT_CTRL_MAGIC:08x})"
            )));
        }
        let expected_crc = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        let actual_crc = crc32_ieee(&raw[0..28]);
        if expected_crc != actual_crc {
            return Err(RootError::Backend(format!(
                "BCB CRC32 mismatch: expected 0x{expected_crc:08x}, actual 0x{actual_crc:08x}"
            )));
        }
        let sfx_end = raw[0..4].iter().position(|&b| b == 0).unwrap_or(4);
        let slot_suffix = String::from_utf8_lossy(&raw[0..sfx_end]).into_owned();
        Ok(Self {
            slot_suffix,
            magic,
            version: raw[8],
            nb_slot: raw[9],
            recovery_tries_remaining: raw[10] & 0x07,
            merge_status: raw[11] & 0x07,
            slots: [
                SlotFlags::from_bytes([raw[12], raw[13], raw[14], raw[15]]),
                SlotFlags::from_bytes([raw[16], raw[17], raw[18], raw[19]]),
            ],
        })
    }
}

/// Virtual-A/B merge state guarding destructive slot / dual-boot actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VabMergeStatus {
    None,
    Snapshotted,
    Merging,
    #[default]
    Unknown,
}

impl VabMergeStatus {
    pub fn blocks_destructive_ops(self) -> bool {
        matches!(self, Self::Snapshotted | Self::Merging)
    }

    pub fn parse_snapshotctl(output: &str) -> Self {
        let low = output.to_ascii_lowercase();
        if low.contains("merge-state: merging") || low.contains("state: merging") {
            Self::Merging
        } else if low.contains("state: snapshotted") || low.contains("wait-for-merge") {
            Self::Snapshotted
        } else if low.contains("merge-state: none")
            || low.contains("state: none")
            || low.contains("state: merged")
            || low.trim() == "none"
        {
            Self::None
        } else {
            Self::Unknown
        }
    }
}

/// Per-slot runtime status shown on the `Slots & Storage` dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotInfo {
    pub slot: SlotId,
    pub active: bool,
    pub flags: SlotFlags,
    pub rom_label: String,
    pub root_method: Option<RootFamily>,
    pub kmi: Option<String>,
}

/// Combined A/B slot dashboard snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotDashboard {
    pub active_slot: SlotId,
    pub vab_status: VabMergeStatus,
    pub slots: [SlotInfo; 2],
    pub shared_store_enabled: bool,
}

/// Strictly separated per-slot root policy (`profile_a.toml` / `profile_b.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SlotAppProfile {
    pub slot: SlotId,
    pub root_method: Option<RootFamily>,
    pub allowed_uids: Vec<u32>,
    pub denied_packages: Vec<String>,
    pub sulist_packages: Vec<String>,
    pub module_overrides: Vec<(String, SlotScope)>,
}

impl SlotAppProfile {
    pub fn load<F: FsOps>(fs: &F, slot: SlotId) -> RootResult<Self> {
        let path = Path::new(slot.profile_path());
        if !fs.is_file(path) {
            return Ok(Self {
                slot,
                ..Default::default()
            });
        }
        let text = fs.read_to_string(path)?;
        toml::from_str(&text)
            .map_err(|e| RootError::Backend(format!("parse {}: {e}", path.display())))
    }

    pub fn save<F: FsOps>(&self, fs: &F) -> RootResult<()> {
        let path = Path::new(self.slot.profile_path());
        if let Some(parent) = path.parent() {
            fs.create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self)
            .map_err(|e| RootError::Backend(format!("serialize profile: {e}")))?;
        fs.write_string(path, &text)?;
        fs.set_permissions_mode(path, 0o600)?;
        Ok(())
    }
}

/// Evaluates whether a module with a given `SlotScope` should activate on `active_slot`.
pub fn should_activate_module_on_slot(scope: SlotScope, active_slot: SlotId) -> bool {
    scope.matches_slot(active_slot)
}

/// Outcome of the Cross-Slot 3-Fail Bootloop Guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossSlotGuardDecision {
    pub failed_slot: SlotId,
    pub consecutive_failures: u8,
    pub fallback_triggered: bool,
    pub target_slot: SlotId,
    pub reason: String,
    pub pstore_excerpt: Option<String>,
}

/// Decides whether to automatically fall back to the healthy opposite slot after repeated failures.
pub fn evaluate_cross_slot_bootloop(
    active_slot: SlotId,
    consecutive_failures: u8,
    max_failures: u8,
    pstore_text: Option<&str>,
) -> CrossSlotGuardDecision {
    let limit = max_failures.max(1);
    let fallback_triggered = consecutive_failures >= limit;
    let target_slot = if fallback_triggered {
        active_slot.other()
    } else {
        active_slot
    };
    let pstore_excerpt = pstore_text
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.lines().take(6).collect::<Vec<_>>().join("\n"));

    let reason = if fallback_triggered {
        format!(
            "Slot {} reached {consecutive_failures}/{limit} failed boots; rescuing back to healthy slot {}",
            active_slot.suffix(),
            target_slot.suffix()
        )
    } else {
        format!(
            "Slot {} healthy/within retry budget ({consecutive_failures}/{limit})",
            active_slot.suffix()
        )
    };

    CrossSlotGuardDecision {
        failed_slot: active_slot,
        consecutive_failures,
        fallback_triggered,
        target_slot,
        reason,
        pstore_excerpt,
    }
}

/// Resolves the device's `misc` partition block node (uses `exists()` for Linux block devices).
pub fn resolve_misc_partition<F: FsOps>(fs: &F) -> Option<PathBuf> {
    MISC_PARTITION_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| fs.exists(p))
}

/// Reads and CRC32-verifies the 32-byte `bootloader_control` struct at `misc + 2048`.
pub fn read_bcb_from_misc<F: FsOps>(fs: &F, misc_path: &Path) -> RootResult<BootloaderControl> {
    let raw = fs.read_at(misc_path, BCB_MISC_OFFSET, BOOT_CTRL_BYTES)?;
    BootloaderControl::parse(&raw)
}

/// Writes `bootloader_control` to `misc + 2048` and verifies exact readback + CRC32.
///
/// Requires a compile-time `&WritePermit` for `ProtectedOperation::SlotSwitchOrBcbWrite`.
pub fn write_bcb_to_misc<F: FsOps>(
    fs: &F,
    misc_path: &Path,
    bcb: &BootloaderControl,
    permit: &WritePermit,
) -> RootResult<()> {
    permit.ensure_matches(
        ProtectedOperation::SlotSwitchOrBcbWrite,
        "BCB write to misc partition requires SlotSwitchOrBcbWrite permit",
    )?;
    let expected = bcb.to_bytes();
    fs.write_at(misc_path, BCB_MISC_OFFSET, &expected)?;
    let readback = fs.read_at(misc_path, BCB_MISC_OFFSET, BOOT_CTRL_BYTES)?;
    let parsed = BootloaderControl::parse(&readback)?;
    if parsed.to_bytes() != expected {
        return Err(RootError::Backend(format!(
            "BCB readback mismatch on {} at offset {BCB_MISC_OFFSET}",
            misc_path.display()
        )));
    }
    Ok(())
}

/// Probes current A/B slot status and Virtual-A/B merge state via `CommandRunner`/`FsOps`.
pub fn query_slot_dashboard<S: CommandRunner + FsOps>(sys: &S) -> SlotDashboard {
    let active_slot = sys
        .run("getprop", &["ro.boot.slot_suffix"])
        .ok()
        .and_then(|o| SlotId::from_str_loose(&o.stdout))
        .unwrap_or(SlotId::A);

    let vab_status = sys
        .run("snapshotctl", &["dump"])
        .ok()
        .map(|o| VabMergeStatus::parse_snapshotctl(&o.stdout))
        .unwrap_or(VabMergeStatus::Unknown);

    let rom_active = sys
        .run("getprop", &["ro.build.display.id"])
        .ok()
        .map(|o| o.stdout.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown ROM".into());

    let shared_store_enabled = sys.is_file(Path::new(SHARED_BACKING_IMAGE_PATH))
        || sys.is_dir(Path::new(SHARED_BACKING_STORE_DIR));

    let bcb_opt = resolve_misc_partition(sys).and_then(|misc| read_bcb_from_misc(sys, &misc).ok());

    let make_info = |slot: SlotId| SlotInfo {
        slot,
        active: slot == active_slot,
        flags: if let Some(bcb) = &bcb_opt {
            bcb.slots[slot.index()]
        } else if slot == active_slot {
            SlotFlags {
                priority: 15,
                retry_count: 7,
                successful: true,
                verity_corrupted: false,
            }
        } else {
            SlotFlags {
                priority: 14,
                retry_count: 7,
                successful: true,
                verity_corrupted: false,
            }
        },
        rom_label: if slot == active_slot {
            rom_active.clone()
        } else {
            "Inactive / Standby".into()
        },
        root_method: None,
        kmi: None,
    };

    SlotDashboard {
        active_slot,
        vab_status,
        slots: [make_info(SlotId::A), make_info(SlotId::B)],
        shared_store_enabled,
    }
}

/// Switches active slot via `bootctl` (honoring Virtual-A/B merge guard), and when `try_once`
/// is enabled and `misc` exists, persists & readback-verifies the `try-once` BCB (`retry_count=1`,
/// `successful=false`, CRC32) at offset `2048`.
///
/// Requires a compile-time `&WritePermit` for `ProtectedOperation::SlotSwitchOrBcbWrite`.
pub fn execute_slot_switch<S: CommandRunner + FsOps>(
    sys: &S,
    target: SlotId,
    try_once: bool,
    permit: &WritePermit,
) -> RootResult<BootloaderControl> {
    permit.ensure_matches(
        ProtectedOperation::SlotSwitchOrBcbWrite,
        "A/B slot switch requires SlotSwitchOrBcbWrite permit",
    )?;
    let vab = sys
        .run("snapshotctl", &["dump"])
        .ok()
        .map(|o| VabMergeStatus::parse_snapshotctl(&o.stdout))
        .unwrap_or(VabMergeStatus::None);
    if vab.blocks_destructive_ops() {
        return Err(RootError::Backend(format!(
            "Virtual A/B merge active ({vab:?}); slot switch blocked"
        )));
    }

    let idx_str = target.index().to_string();
    let out = sys.run("bootctl", &["set-active-boot-slot", &idx_str])?;
    if !out.success() {
        return Err(RootError::Backend(format!(
            "bootctl set-active-boot-slot {idx_str} failed: {}",
            out.stderr.trim()
        )));
    }

    let misc_opt = resolve_misc_partition(sys);
    let mut bcb = misc_opt
        .as_deref()
        .and_then(|misc| read_bcb_from_misc(sys, misc).ok())
        .unwrap_or_else(|| BootloaderControl::new(target.other()));
    bcb.switch_slot(target, try_once);

    if try_once && let Some(misc_path) = misc_opt {
        write_bcb_to_misc(sys, &misc_path, &bcb, permit)?;
    }
    Ok(bcb)
}

/// Pure-Rust IEEE 802.3 CRC32 (matches Android `bootloader_control.crc32_le`).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{CommandOutput, MockSys};

    #[test]
    fn bcb_serializes_parses_try_once_and_checks_crc32() {
        let mut bcb = BootloaderControl::new(SlotId::A);
        bcb.switch_slot(SlotId::B, true);
        let raw = bcb.to_bytes();
        let parsed = BootloaderControl::parse(&raw).expect("parse bcb");
        assert_eq!(parsed.slot_suffix, "_b");
        assert_eq!(parsed.slots[1].retry_count, 1);
        assert!(!parsed.slots[1].successful);
        assert!(parsed.slots[0].successful);

        let mut corrupt = raw;
        corrupt[10] ^= 0x03;
        assert!(BootloaderControl::parse(&corrupt).is_err());
    }

    #[test]
    fn vab_merge_guard_blocks_slot_switch() {
        let sys = MockSys::default()
            .with_command(
                "snapshotctl",
                &["dump"],
                CommandOutput::ok("Merge-state: merging\n"),
            )
            .with_command(
                "bootctl",
                &["set-active-boot-slot", "1"],
                CommandOutput::ok(""),
            );
        let unlocked_guard = crate::session_guard::LockedBootloaderGuard::probe(
            &crate::session_guard::MockSessionEnv::new()
                .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange"),
        );
        let permit = unlocked_guard
            .issue_write_permit(ProtectedOperation::SlotSwitchOrBcbWrite)
            .unwrap();
        assert!(execute_slot_switch(&sys, SlotId::B, true, &permit).is_err());

        let clean_sys = MockSys::default()
            .with_command(
                "snapshotctl",
                &["dump"],
                CommandOutput::ok("Merge-state: none\n"),
            )
            .with_command(
                "bootctl",
                &["set-active-boot-slot", "1"],
                CommandOutput::ok(""),
            );
        let unlocked_guard = crate::session_guard::LockedBootloaderGuard::probe(
            &crate::session_guard::MockSessionEnv::new()
                .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange"),
        );
        let permit = unlocked_guard
            .issue_write_permit(ProtectedOperation::SlotSwitchOrBcbWrite)
            .unwrap();
        let bcb = execute_slot_switch(&clean_sys, SlotId::B, true, &permit).expect("switch ok");
        assert_eq!(bcb.slot_suffix, "_b");
        assert_eq!(bcb.slots[1].retry_count, 1);
    }

    #[test]
    fn slot_scope_routing_and_per_slot_profiles_stay_isolated() {
        assert!(should_activate_module_on_slot(SlotScope::Shared, SlotId::A));
        assert!(should_activate_module_on_slot(SlotScope::Shared, SlotId::B));
        assert!(should_activate_module_on_slot(SlotScope::SlotA, SlotId::A));
        assert!(!should_activate_module_on_slot(SlotScope::SlotA, SlotId::B));
        assert!(should_activate_module_on_slot(SlotScope::SlotB, SlotId::B));

        let sys = MockSys::default();
        let pa = SlotAppProfile {
            slot: SlotId::A,
            root_method: Some(RootFamily::KernelSu),
            allowed_uids: vec![10100],
            denied_packages: vec!["com.bank.a".into()],
            ..Default::default()
        };
        let pb = SlotAppProfile {
            slot: SlotId::B,
            root_method: Some(RootFamily::Magisk),
            allowed_uids: vec![10200],
            denied_packages: vec!["com.bank.b".into()],
            ..Default::default()
        };
        pa.save(&sys).unwrap();
        pb.save(&sys).unwrap();
        let la = SlotAppProfile::load(&sys, SlotId::A).unwrap();
        let lb = SlotAppProfile::load(&sys, SlotId::B).unwrap();
        assert_eq!(la.allowed_uids, vec![10100]);
        assert_eq!(lb.allowed_uids, vec![10200]);
        assert_eq!(la.root_method, Some(RootFamily::KernelSu));
        assert_eq!(lb.root_method, Some(RootFamily::Magisk));
    }

    #[test]
    fn cross_slot_bootloop_guard_rescues_after_three_failures() {
        let ok = evaluate_cross_slot_bootloop(SlotId::B, 2, 3, None);
        assert!(!ok.fallback_triggered);
        assert_eq!(ok.target_slot, SlotId::B);

        let rescue = evaluate_cross_slot_bootloop(
            SlotId::B,
            3,
            3,
            Some("Kernel panic - not syncing\nRIP: drv_fault"),
        );
        assert!(rescue.fallback_triggered);
        assert_eq!(rescue.target_slot, SlotId::A);
        assert!(rescue.pstore_excerpt.unwrap().contains("Kernel panic"));
    }

    #[test]
    fn try_once_persists_verified_bcb_to_misc_and_preserves_surrounding_bytes() {
        let misc_path = Path::new("/dev/block/by-name/misc");
        let mut misc_img = vec![0x5Au8; 4096];
        let initial_bcb = BootloaderControl::new(SlotId::A).to_bytes();
        misc_img[2048..2080].copy_from_slice(&initial_bcb);

        let sys = MockSys::default()
            .with_command(
                "snapshotctl",
                &["dump"],
                CommandOutput::ok("Merge-state: none\n"),
            )
            .with_command(
                "bootctl",
                &["set-active-boot-slot", "1"],
                CommandOutput::ok(""),
            )
            .with_command(
                "getprop",
                &["ro.boot.slot_suffix"],
                CommandOutput::ok("_b\n"),
            );
        sys.write_bytes(misc_path, &misc_img).unwrap();

        let unlocked_guard = crate::session_guard::LockedBootloaderGuard::probe(
            &crate::session_guard::MockSessionEnv::new()
                .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange"),
        );
        let permit = unlocked_guard
            .issue_write_permit(ProtectedOperation::SlotSwitchOrBcbWrite)
            .unwrap();
        let bcb = execute_slot_switch(&sys, SlotId::B, true, &permit).expect("try-once switch");
        assert_eq!(bcb.slot_suffix, "_b");
        assert_eq!(bcb.slots[1].retry_count, 1);
        assert!(!bcb.slots[1].successful);

        let raw_after = sys.read_bytes(misc_path).unwrap();
        assert_eq!(raw_after.len(), 4096);
        assert!(
            raw_after[..2048].iter().all(|&b| b == 0x5A),
            "bytes before BCB offset 2048 must remain untouched"
        );
        let parsed = read_bcb_from_misc(&sys, misc_path).expect("readback bcb");
        assert_eq!(parsed.slot_suffix, "_b");
        assert_eq!(parsed.slots[1].retry_count, 1);
        assert!(!parsed.slots[1].successful);
        assert!(parsed.slots[0].successful);

        let dash = query_slot_dashboard(&sys);
        assert_eq!(dash.slots[1].flags.retry_count, 1);
        assert!(!dash.slots[1].flags.successful);
        assert!(dash.slots[0].flags.successful);
    }
}
