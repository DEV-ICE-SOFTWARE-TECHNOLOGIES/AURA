//! OS-free EROFS Virtual-RW journal translating file edits and deletions (whiteouts) into
//! versioned, validated `"aura_su_v1"` RCU VFS redirect rules while preserving POSIX ownership,
//! mode bits, and `security.selinux` extended attributes.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use aura_pkg::sha256_hex;
use aura_su::uapi::{VfsOp, VfsRuleSpec, VfsScope, canonicalize_abs_path, validate_vfs_rule};
use serde::{Deserialize, Serialize};

use crate::guards::FileMetaSnapshot;

/// Default FBE-backed directory holding versioned Virtual-RW backing files.
pub const EROFS_VRW_BACKING_DIR: &str = "/data/vendor_de/aura/vfs";

/// Default SELinux context fallback when a snapshot did not record one explicitly.
pub const EROFS_VRW_DEFAULT_SELINUX_CTX: &str = "u:object_r:system_file:s0";

/// Single versioned Virtual-RW entry staged for atomic `CMD_VFS_COMMIT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualRwEntry {
    pub rule_id: u32,
    pub op: VfsOp,
    pub scope: VfsScope,
    pub target_path: String,
    pub backing_path: Option<String>,
    pub content_sha256: Option<String>,
    pub meta: FileMetaSnapshot,
    #[serde(default)]
    pub target_uids: Vec<u32>,
    pub revision: u64,
}

impl VirtualRwEntry {
    /// Converts this entry into a typed `"aura_su_v1"` `VfsRuleSpec`.
    pub fn to_vfs_rule_spec(&self) -> VfsRuleSpec {
        VfsRuleSpec {
            rule_id: self.rule_id,
            op: self.op,
            scope: self.scope,
            target_path: self.target_path.clone(),
            backing_path: self.backing_path.clone(),
            target_uids: self.target_uids.clone(),
            selinux_ctx: self
                .meta
                .selinux_context
                .clone()
                .unwrap_or_else(|| EROFS_VRW_DEFAULT_SELINUX_CTX.to_string()),
            uid: self.meta.uid,
            gid: self.meta.gid,
            mode: self.meta.mode,
        }
    }
}

/// Versioned journal tracking staged EROFS Virtual-RW edits and whiteouts with an
/// immutable read-only freeze toggle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErofsVirtualRwJournal {
    immutable_locked: bool,
    next_rule_id: u32,
    revision: u64,
    entries: Vec<VirtualRwEntry>,
}

impl Default for ErofsVirtualRwJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl ErofsVirtualRwJournal {
    /// Creates an empty, unlocked EROFS Virtual-RW journal.
    pub fn new() -> Self {
        Self {
            immutable_locked: false,
            next_rule_id: 1,
            revision: 0,
            entries: Vec::new(),
        }
    }

    /// Toggles the read-only immutable freeze lock. When enabled, new edits and whiteouts fail.
    pub fn set_immutable_lock(&mut self, locked: bool) {
        self.immutable_locked = locked;
    }

    pub fn is_immutable_locked(&self) -> bool {
        self.immutable_locked
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn entries(&self) -> &[VirtualRwEntry] {
        &self.entries
    }

    /// Stages a file edit or creation, producing a SHA-256-fingerprinted backing path under
    /// `/data/vendor_de/aura/vfs` and preserving `uid`/`gid`/`mode`/`security.selinux`.
    pub fn stage_edit(
        &mut self,
        target_path: &str,
        payload: &[u8],
        meta: FileMetaSnapshot,
        scope: VfsScope,
        target_uids: Vec<u32>,
        is_new_file: bool,
    ) -> Result<VirtualRwEntry, String> {
        if self.immutable_locked {
            return Err(
                "EROFS Virtual-RW journal is frozen (immutable read-only lock active)".into(),
            );
        }
        let canonical = canonicalize_abs_path(target_path).map_err(|e| e.to_string())?;
        let next_rev = self.revision.saturating_add(1);
        let rule_id = self.next_rule_id;
        let backing_path = format!("{EROFS_VRW_BACKING_DIR}/vrw_r{next_rev}_{rule_id}");
        let op = if is_new_file {
            VfsOp::Add
        } else {
            VfsOp::Replace
        };
        let entry = VirtualRwEntry {
            rule_id,
            op,
            scope,
            target_path: canonical.clone(),
            backing_path: Some(backing_path),
            content_sha256: Some(sha256_hex(payload)),
            meta: FileMetaSnapshot {
                path: canonical.clone(),
                ..meta
            },
            target_uids,
            revision: next_rev,
        };
        validate_vfs_rule(&entry.to_vfs_rule_spec(), None).map_err(|e| e.to_string())?;
        self.record_entry(entry.clone(), canonical, next_rev);
        Ok(entry)
    }

    /// Stages a whiteout (logical deletion) without touching underlying EROFS blocks.
    pub fn stage_whiteout(
        &mut self,
        target_path: &str,
        meta: FileMetaSnapshot,
        scope: VfsScope,
        target_uids: Vec<u32>,
    ) -> Result<VirtualRwEntry, String> {
        if self.immutable_locked {
            return Err(
                "EROFS Virtual-RW journal is frozen (immutable read-only lock active)".into(),
            );
        }
        let canonical = canonicalize_abs_path(target_path).map_err(|e| e.to_string())?;
        let next_rev = self.revision.saturating_add(1);
        let rule_id = self.next_rule_id;
        let entry = VirtualRwEntry {
            rule_id,
            op: VfsOp::Whiteout,
            scope,
            target_path: canonical.clone(),
            backing_path: None,
            content_sha256: None,
            meta: FileMetaSnapshot {
                path: canonical.clone(),
                ..meta
            },
            target_uids,
            revision: next_rev,
        };
        validate_vfs_rule(&entry.to_vfs_rule_spec(), None).map_err(|e| e.to_string())?;
        self.record_entry(entry.clone(), canonical, next_rev);
        Ok(entry)
    }

    /// Converts all staged entries into validated `"aura_su_v1"` `VfsRuleSpec` rules.
    pub fn to_uapi_rules(&self, active_slot: Option<&str>) -> Result<Vec<VfsRuleSpec>, String> {
        let mut out = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let spec = entry.to_vfs_rule_spec();
            validate_vfs_rule(&spec, active_slot).map_err(|e| e.to_string())?;
            out.push(spec);
        }
        Ok(out)
    }

    fn record_entry(&mut self, entry: VirtualRwEntry, canonical_target: String, next_rev: u64) {
        self.entries.retain(|e| e.target_path != canonical_target);
        self.entries.push(entry);
        self.next_rule_id = self.next_rule_id.saturating_add(1);
        self.revision = next_rev;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta(path: &str, ctx: &str) -> FileMetaSnapshot {
        FileMetaSnapshot {
            path: path.into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
            selinux_context: Some(ctx.into()),
        }
    }

    #[test]
    fn stages_edit_and_whiteout_preserving_metadata_and_selinux() {
        let mut journal = ErofsVirtualRwJournal::new();
        let edit = journal
            .stage_edit(
                "/system/etc/hosts",
                b"127.0.0.1 localhost\n",
                sample_meta("/system/etc/hosts", "u:object_r:system_file:s0"),
                VfsScope::System,
                vec![],
                false,
            )
            .unwrap();
        assert_eq!(edit.op, VfsOp::Replace);
        assert_eq!(edit.revision, 1);
        assert!(edit.content_sha256.as_deref().unwrap().len() == 64);
        assert_eq!(
            edit.backing_path.as_deref(),
            Some("/data/vendor_de/aura/vfs/vrw_r1_1")
        );

        let wo = journal
            .stage_whiteout(
                "/product/app/BloatApp/BloatApp.apk",
                sample_meta(
                    "/product/app/BloatApp/BloatApp.apk",
                    "u:object_r:system_file:s0",
                ),
                VfsScope::System,
                vec![],
            )
            .unwrap();
        assert_eq!(wo.op, VfsOp::Whiteout);
        assert!(wo.backing_path.is_none());
        assert_eq!(wo.revision, 2);

        let rules = journal.to_uapi_rules(Some("_a")).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].selinux_ctx, "u:object_r:system_file:s0");
        assert_eq!(rules[0].mode, 0o644);
        assert_eq!(rules[1].op, VfsOp::Whiteout);
    }

    #[test]
    fn immutable_lock_blocks_mutations_and_replaces_same_target() {
        let mut journal = ErofsVirtualRwJournal::new();
        let first = journal
            .stage_edit(
                "/vendor/etc/mixer_paths.xml",
                b"<v1/>",
                sample_meta(
                    "/vendor/etc/mixer_paths.xml",
                    "u:object_r:vendor_configs_file:s0",
                ),
                VfsScope::SlotA,
                vec![],
                false,
            )
            .unwrap();
        let second = journal
            .stage_edit(
                "/vendor/etc/mixer_paths.xml",
                b"<v2/>",
                sample_meta(
                    "/vendor/etc/mixer_paths.xml",
                    "u:object_r:vendor_configs_file:s0",
                ),
                VfsScope::SlotA,
                vec![],
                false,
            )
            .unwrap();
        assert_eq!(journal.entries().len(), 1);
        assert_ne!(first.content_sha256, second.content_sha256);
        assert!(journal.to_uapi_rules(Some("_b")).is_err());

        journal.set_immutable_lock(true);
        assert!(journal.is_immutable_locked());
        assert!(
            journal
                .stage_edit(
                    "/system/etc/build.prop",
                    b"ro.test=1\n",
                    sample_meta("/system/etc/build.prop", "u:object_r:system_file:s0"),
                    VfsScope::System,
                    vec![],
                    false,
                )
                .is_err()
        );
        assert!(
            journal
                .stage_whiteout(
                    "/system/etc/build.prop",
                    sample_meta("/system/etc/build.prop", "u:object_r:system_file:s0"),
                    VfsScope::System,
                    vec![],
                )
                .is_err()
        );
    }
}
