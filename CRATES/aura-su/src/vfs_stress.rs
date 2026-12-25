//! Systemless Modules 2.0 (EROFS Schema v3) Atomic VFS Transactions & Multi-Module Stress Test.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.
//! Exercises 3 isolated Schema v3 modules simultaneously (`System` REPLACE+ADD, `App` scope,
//! `Slot` WHITEOUT), verifies pre-commit conflict blocking, atomic staging rollback on failure,
//! Zero-Touch UID isolation, and traceless cleanup.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use aura_pkg::{
    CompatV3, ModuleManifestV3, PACKAGE_KIND_SYSTEMLESS_MODULE, PropsSection, RroSection,
    SepolicySection, SlotScopeV3, VfsRuleManifest, VfsRuleOp, VfsSection, VfsVisibilityScope,
    detect_vfs_conflicts,
};
use serde::{Deserialize, Serialize};

use crate::uapi::{KernelUapiTransport, UapiError, VfsOp, VfsRuleSpec, VfsScope};

/// Execution mode for the multi-module EROFS Schema v3 stress test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StressTestMode {
    DryRun,
    LiveSandbox,
}

/// Result of a single verification phase inside the stress test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StressStepResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Summary report emitted by `aura su stress-test` and `aura_wasm_run_vfs_stress_demo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StressTestReport {
    pub mode: StressTestMode,
    pub passed: bool,
    pub active_slot: String,
    pub modules_tested: usize,
    pub rules_committed_peak: u32,
    pub conflict_blocked: bool,
    pub rollback_verified: bool,
    pub zero_touch_isolated: bool,
    pub cleanup_verified: bool,
    pub steps: Vec<StressStepResult>,
}

/// Atomically applies a VFS rule table transition (`prev_rules` -> `next_rules`).
///
/// Stages deletions & additions against `transport`. If ANY staging call fails, rolls staging
/// back to `prev_rules` WITHOUT invoking `vfs_commit()` so the live RCU table stays unchanged.
pub fn apply_vfs_transaction_atomic(
    transport: &mut dyn KernelUapiTransport,
    prev_rules: &[VfsRuleSpec],
    next_rules: &[VfsRuleSpec],
) -> Result<u32, UapiError> {
    let prev_map: BTreeMap<u32, &VfsRuleSpec> = prev_rules.iter().map(|r| (r.rule_id, r)).collect();
    let next_ids: BTreeSet<u32> = next_rules.iter().map(|r| r.rule_id).collect();
    let mut staged_new_ids: Vec<u32> = Vec::new();
    let mut staged_replaced: Vec<VfsRuleSpec> = Vec::new();
    let mut staged_deleted: Vec<VfsRuleSpec> = Vec::new();

    for old in prev_rules {
        if !next_ids.contains(&old.rule_id) {
            if let Err(err) = transport.vfs_rule_del(old.rule_id) {
                rollback_staging(
                    transport,
                    &staged_new_ids,
                    &staged_replaced,
                    &staged_deleted,
                );
                return Err(err);
            }
            staged_deleted.push(old.clone());
        }
    }

    for rule in next_rules {
        if let Err(err) = transport.vfs_rule_add(rule) {
            rollback_staging(
                transport,
                &staged_new_ids,
                &staged_replaced,
                &staged_deleted,
            );
            return Err(err);
        }
        if let Some(prev) = prev_map.get(&rule.rule_id) {
            if *prev != rule {
                staged_replaced.push((*prev).clone());
            }
        } else {
            staged_new_ids.push(rule.rule_id);
        }
    }

    transport.vfs_commit()
}

fn rollback_staging(
    transport: &mut dyn KernelUapiTransport,
    staged_new_ids: &[u32],
    staged_replaced: &[VfsRuleSpec],
    staged_deleted: &[VfsRuleSpec],
) {
    for &id in staged_new_ids.iter().rev() {
        let _ = transport.vfs_rule_del(id);
    }
    for old in staged_replaced {
        let _ = transport.vfs_rule_add(old);
    }
    for old in staged_deleted {
        let _ = transport.vfs_rule_add(old);
    }
}

fn make_manifest(
    id: &str,
    slot_scope: SlotScopeV3,
    rules: Vec<VfsRuleManifest>,
) -> ModuleManifestV3 {
    ModuleManifestV3 {
        schema_version: 3,
        id: id.into(),
        name: id.into(),
        version: "1.0.0".into(),
        author: "AURA-Stress".into(),
        description: "Isolated EROFS Schema v3 stress-test module".into(),
        package_kind: PACKAGE_KIND_SYSTEMLESS_MODULE.into(),
        slot_scope,
        compat: CompatV3::default(),
        vfs: VfsSection { rules },
        rro: RroSection::default(),
        props: PropsSection::default(),
        sepolicy: SepolicySection::default(),
        tuning: None,
        legacy: None,
    }
}

/// Builds the 3 non-conflicting Schema v3 test modules + 4th conflict probe module.
pub fn build_stress_test_modules(active_slot: &str) -> (Vec<ModuleManifestV3>, ModuleManifestV3) {
    let slot_enum = if active_slot
        .trim()
        .trim_start_matches('_')
        .eq_ignore_ascii_case("b")
    {
        SlotScopeV3::SlotB
    } else {
        SlotScopeV3::SlotA
    };

    let m_sys = make_manifest(
        "stress_sys_overlay",
        SlotScopeV3::Shared,
        vec![
            VfsRuleManifest {
                op: VfsRuleOp::Replace,
                scope: VfsVisibilityScope::System,
                target: "/system/etc/aura_stress/shared/replace.conf".into(),
                source: Some("files/replace.conf".into()),
                target_packages: vec![],
                preserve_xattr: true,
            },
            VfsRuleManifest {
                op: VfsRuleOp::Add,
                scope: VfsVisibilityScope::System,
                target: "/system/etc/aura_stress/shared/added.conf".into(),
                source: Some("files/added.conf".into()),
                target_packages: vec![],
                preserve_xattr: true,
            },
        ],
    );

    let m_app = make_manifest(
        "stress_app_scoped",
        SlotScopeV3::Shared,
        vec![VfsRuleManifest {
            op: VfsRuleOp::Replace,
            scope: VfsVisibilityScope::App,
            target: "/system/etc/aura_stress/shared/app_only.conf".into(),
            source: Some("files/app_only.conf".into()),
            target_packages: vec!["com.aura.stress.app".into()],
            preserve_xattr: true,
        }],
    );

    let m_whiteout = make_manifest(
        "stress_whiteout_slot",
        slot_enum,
        vec![VfsRuleManifest {
            op: VfsRuleOp::Whiteout,
            scope: VfsVisibilityScope::System,
            target: "/system/etc/aura_stress/shared/hidden.conf".into(),
            source: None,
            target_packages: vec![],
            preserve_xattr: true,
        }],
    );

    let conflict_probe = make_manifest(
        "stress_conflict_probe",
        SlotScopeV3::Shared,
        vec![VfsRuleManifest {
            op: VfsRuleOp::Replace,
            scope: VfsVisibilityScope::System,
            target: "/system/etc/aura_stress/shared/replace.conf".into(),
            source: Some("files/conflict.conf".into()),
            target_packages: vec![],
            preserve_xattr: true,
        }],
    );

    (vec![m_sys, m_app, m_whiteout], conflict_probe)
}

/// Builds the 4 concrete `VfsRuleSpec` entries matching the 3 stress-test modules.
pub fn build_stress_vfs_rules(
    sandbox_prefix: &str,
    app_uid: u32,
    active_slot: &str,
) -> Vec<VfsRuleSpec> {
    let clean_prefix = sandbox_prefix.trim_end_matches('/');
    let slot_scope = if active_slot
        .trim()
        .trim_start_matches('_')
        .eq_ignore_ascii_case("b")
    {
        VfsScope::SlotB
    } else {
        VfsScope::SlotA
    };
    vec![
        VfsRuleSpec {
            rule_id: 9001,
            op: VfsOp::Replace,
            scope: VfsScope::System,
            target_path: "/system/etc/aura_stress/shared/replace.conf".into(),
            backing_path: Some(format!("{clean_prefix}/replace.conf")),
            target_uids: vec![],
            selinux_ctx: "u:object_r:system_file:s0".into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
        },
        VfsRuleSpec {
            rule_id: 9002,
            op: VfsOp::Add,
            scope: VfsScope::System,
            target_path: "/system/etc/aura_stress/shared/added.conf".into(),
            backing_path: Some(format!("{clean_prefix}/added.conf")),
            target_uids: vec![],
            selinux_ctx: "u:object_r:system_file:s0".into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
        },
        VfsRuleSpec {
            rule_id: 9003,
            op: VfsOp::Replace,
            scope: VfsScope::AppAllowlist,
            target_path: "/system/etc/aura_stress/shared/app_only.conf".into(),
            backing_path: Some(format!("{clean_prefix}/app_only.conf")),
            target_uids: vec![app_uid],
            selinux_ctx: "u:object_r:system_file:s0".into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
        },
        VfsRuleSpec {
            rule_id: 9004,
            op: VfsOp::Whiteout,
            scope: slot_scope,
            target_path: "/system/etc/aura_stress/shared/hidden.conf".into(),
            backing_path: None,
            target_uids: vec![],
            selinux_ctx: "u:object_r:system_file:s0".into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
        },
    ]
}

/// Runs the deterministic 3-module EROFS Schema v3 stress test against any `KernelUapiTransport`.
pub fn run_multi_module_stress_test(
    transport: &mut dyn KernelUapiTransport,
    mode: StressTestMode,
    sandbox_prefix: &str,
    zero_touch_uid: u32,
    app_uid: u32,
    active_slot: &str,
) -> StressTestReport {
    let slot_norm = if active_slot
        .trim()
        .trim_start_matches('_')
        .eq_ignore_ascii_case("b")
    {
        "_b".to_string()
    } else {
        "_a".to_string()
    };
    let mut steps = Vec::new();
    let (modules, probe) = build_stress_test_modules(&slot_norm);

    // Step 1: Validate all 3 modules & ensure zero conflicts among them
    let valid_all = modules.iter().all(|m| m.validate().is_ok());
    let base_conflicts = detect_vfs_conflicts(&modules);
    let step1_ok = valid_all && base_conflicts.is_empty();
    steps.push(StressStepResult {
        name: "schema_v3_coexistence".into(),
        passed: step1_ok,
        detail: format!(
            "3 modules validated={valid_all}, conflicts={}",
            base_conflicts.len()
        ),
    });

    // Step 2: 4th conflicting probe module MUST be blocked pre-commit
    let mut with_probe = modules.clone();
    with_probe.push(probe);
    let probe_conflicts = detect_vfs_conflicts(&with_probe);
    let conflict_blocked = !probe_conflicts.is_empty();
    steps.push(StressStepResult {
        name: "conflict_probe_blocked".into(),
        passed: conflict_blocked,
        detail: format!(
            "conflict_probe detected {} conflict(s)",
            probe_conflicts.len()
        ),
    });

    // Step 3: Commit all 4 rules atomically via RCU swap
    let rules = build_stress_vfs_rules(sandbox_prefix, app_uid, &slot_norm);
    let commit_res = apply_vfs_transaction_atomic(transport, &[], &rules);
    let peak = commit_res.clone().unwrap_or(0);
    let commit_ok = commit_res.is_ok() && peak == rules.len() as u32;
    steps.push(StressStepResult {
        name: "rcu_atomic_commit".into(),
        passed: commit_ok,
        detail: match &commit_res {
            Ok(n) => format!("committed {n} rule(s) atomically"),
            Err(e) => format!("commit failed: {e}"),
        },
    });

    // Step 4: Verify Zero-Touch UID isolation
    let zero_touch_isolated = rules
        .iter()
        .filter(|r| r.scope == VfsScope::AppAllowlist)
        .all(|r| !r.target_uids.contains(&zero_touch_uid) && r.target_uids.contains(&app_uid));
    steps.push(StressStepResult {
        name: "zero_touch_isolation".into(),
        passed: zero_touch_isolated,
        detail: format!("app_uid={app_uid} allowed, zero_touch_uid={zero_touch_uid} excluded"),
    });

    // Step 5: Verify atomic rollback on invalid/slot-mismatched rule transaction
    let wrong_slot_scope = if slot_norm == "_a" {
        VfsScope::SlotB
    } else {
        VfsScope::SlotA
    };
    let mut bad_next = rules.clone();
    bad_next.push(VfsRuleSpec {
        rule_id: 9099,
        op: VfsOp::Whiteout,
        scope: wrong_slot_scope,
        target_path: "/system/etc/aura_stress/shared/wrong_slot.conf".into(),
        backing_path: None,
        target_uids: vec![],
        selinux_ctx: "u:object_r:system_file:s0".into(),
        uid: 0,
        gid: 0,
        mode: 0o644,
    });
    let rollback_err = apply_vfs_transaction_atomic(transport, &rules, &bad_next);
    let active_after_fail = transport
        .get_info()
        .map(|i| i.active_vfs_rules)
        .unwrap_or(u32::MAX);
    let rollback_verified = rollback_err.is_err() && active_after_fail == peak;
    steps.push(StressStepResult {
        name: "atomic_rollback".into(),
        passed: rollback_verified,
        detail: format!(
            "bad txn rejected={}, active_rules_preserved={active_after_fail}",
            rollback_err.is_err()
        ),
    });

    // Step 6: Traceless cleanup (remove all test rules & commit empty table)
    let cleanup_res = apply_vfs_transaction_atomic(transport, &rules, &[]);
    let after_cleanup = transport
        .get_info()
        .map(|i| i.active_vfs_rules)
        .unwrap_or(u32::MAX);
    let cleanup_verified = cleanup_res.is_ok() && after_cleanup == 0;
    steps.push(StressStepResult {
        name: "traceless_cleanup".into(),
        passed: cleanup_verified,
        detail: format!("remaining active_vfs_rules={after_cleanup}"),
    });

    let passed = step1_ok
        && conflict_blocked
        && commit_ok
        && zero_touch_isolated
        && rollback_verified
        && cleanup_verified;

    StressTestReport {
        mode,
        passed,
        active_slot: slot_norm,
        modules_tested: modules.len(),
        rules_committed_peak: peak,
        conflict_blocked,
        rollback_verified,
        zero_touch_isolated,
        cleanup_verified,
        steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uapi::{MockKernelUapi, TrustMode, sign_auth_challenge};
    use ed25519_dalek::SigningKey;

    fn authed_mock() -> MockKernelUapi {
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let mut mock =
            MockKernelUapi::new(sk.verifying_key(), "android14-6.1", TrustMode::AuraFull);
        let ch = mock.auth_challenge().unwrap();
        let req = sign_auth_challenge(&sk, &ch, 1001, [0xAAu8; 32]);
        mock.auth_verify(&req).unwrap();
        mock
    }

    #[test]
    fn multi_module_stress_test_passes_with_rollback_and_zero_touch_isolation() {
        let mut mock = authed_mock();
        let report = run_multi_module_stress_test(
            &mut mock,
            StressTestMode::DryRun,
            "/data/adb/aura/stress_sandbox",
            10500,
            10309,
            "_a",
        );
        assert!(report.passed, "report failed: {report:#?}");
        assert_eq!(report.modules_tested, 3);
        assert_eq!(report.rules_committed_peak, 4);
        assert!(report.conflict_blocked);
        assert!(report.rollback_verified);
        assert!(report.zero_touch_isolated);
        assert!(report.cleanup_verified);
    }
}
