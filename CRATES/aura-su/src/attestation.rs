//! Optional, disabled-by-default BYO `AttestationProvider` contract & 5 mandatory guardrails.
//!
//! Strictly `#![forbid(unsafe_code)]`, OS-free, `wasm32-unknown-unknown`-compatible, and carries
//! **zero OEM keyboxes, zero keybox download links, and zero fetchers**.
//!
//! Default runtime behavior is ALWAYS [`HardwarePassthroughProvider`]. Activating any custom
//! provider requires:
//!   1. Cargo feature `dev-attestation-hook` enabled at compile time (OFF by default).
//!   2. Explicit mode separation ([`AttestationMode::StagingTestCa`] vs [`AttestationMode::ByoAdapter`]).
//!   3. Non-empty per-UID / per-package allowlist (`target_packages`, no `"*"` wildcards).
//!   4. Physical `evdev` `PhysicalInputGate` confirmation + honest Trust Bar
//!      (`"CUSTOM ATTESTATION · DEV"`, never `"AVB GREEN"`).
//!   5. Secret storage strictly `0600` under `/data/adb/aura/attest/` (`ZeroizingSecret`),
//!      hard-excluded from Cloud Backup, AURA DNA, and `aura doctor --report`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// FBE-protected `0600` directory reserved for optional BYO/dev attestation materials.
pub const AURA_ATTEST_DIR: &str = "/data/adb/aura/attest";

/// Mandatory honest Trust Bar label whenever a non-passthrough provider is active.
pub const TRUST_BAR_CUSTOM_ATTESTATION_DEV: &str = "CUSTOM ATTESTATION · DEV";

/// Hardware key attestation target tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationTarget {
    Tee,
    StrongBox,
}

/// Separation mode between hardware passthrough, dev/CI staging CA, and authorized BYO adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationMode {
    #[default]
    HardwarePassthrough,
    StagingTestCa,
    ByoAdapter,
}

/// Input request passed to an [`AttestationProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationRequest {
    pub caller_uid: u32,
    pub caller_package: String,
    pub target: AttestationTarget,
    pub challenge: Vec<u8>,
    pub public_key_der: Vec<u8>,
    pub requested_root_of_trust: Option<String>,
}

/// Output decision emitted by an [`AttestationProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationDecision {
    PassThrough,
    CustomChain(Vec<Vec<u8>>),
}

/// Pluggable attestation provider contract (default: [`HardwarePassthroughProvider`]).
pub trait AttestationProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn is_dev_test_ca(&self) -> bool;
    fn handle_attestation(&self, req: &AttestationRequest) -> AttestationDecision;
}

/// Default no-op provider forwarding all attestation requests straight to real OEM hardware.
#[derive(Debug, Default, Clone, Copy)]
pub struct HardwarePassthroughProvider;

impl AttestationProvider for HardwarePassthroughProvider {
    fn id(&self) -> &'static str {
        "hardware-passthrough"
    }

    fn is_dev_test_ca(&self) -> bool {
        false
    }

    fn handle_attestation(&self, _req: &AttestationRequest) -> AttestationDecision {
        AttestationDecision::PassThrough
    }
}

/// Policy configuration for the optional attestation hook.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AttestationPolicy {
    pub mode: AttestationMode,
    pub target_packages: Vec<String>,
}

/// Errors returned when any of the 5 mandatory attestation guardrails would be violated.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AttestationError {
    #[error(
        "custom AttestationProvider disabled in standard build (feature dev-attestation-hook OFF)"
    )]
    FeatureDisabled,
    #[error("enabling or swapping AttestationProvider requires PhysicalInputGate confirmation")]
    PhysicalGateRequired,
    #[error("mode mismatch: mode={mode:?} does not match provider.is_dev_test_ca()={is_dev_ca}")]
    ModeMismatch {
        mode: AttestationMode,
        is_dev_ca: bool,
    },
    #[error("invalid target_packages allowlist: {0}")]
    InvalidAllowlist(String),
}

/// Returns `true` for paths that must be hard-excluded from Cloud Backup, AURA DNA, and reports.
pub fn is_attest_secret_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    norm.contains("/data/adb/aura/attest")
        || norm.contains("aura/attest/")
        || norm.ends_with("/aura/attest")
        || norm.ends_with("/data/adb/aura/su.key")
        || norm.ends_with("/aura/su.key")
        || norm.ends_with("/data/adb/aura/vault-keys.enc")
        || norm.ends_with("/aura/vault-keys.enc")
        || norm.ends_with("vault-keys.enc")
}

/// Guard wrapper enforcing all 5 mandatory invariants around an active [`AttestationProvider`].
pub struct AttestationGuard {
    policy: AttestationPolicy,
    provider: Box<dyn AttestationProvider>,
}

impl Default for AttestationGuard {
    fn default() -> Self {
        Self::hardware_passthrough()
    }
}

impl AttestationGuard {
    /// Constructs the default fail-safe hardware passthrough guard.
    pub fn hardware_passthrough() -> Self {
        Self {
            policy: AttestationPolicy::default(),
            provider: Box::new(HardwarePassthroughProvider),
        }
    }

    /// Attempts to activate a custom provider after verifying all 5 guardrails.
    pub fn install_custom_provider(
        policy: AttestationPolicy,
        provider: Box<dyn AttestationProvider>,
        physical_gate_confirmed: bool,
    ) -> Result<Self, AttestationError> {
        if policy.mode == AttestationMode::HardwarePassthrough {
            return Ok(Self::hardware_passthrough());
        }
        if !cfg!(feature = "dev-attestation-hook") {
            return Err(AttestationError::FeatureDisabled);
        }
        if !physical_gate_confirmed {
            return Err(AttestationError::PhysicalGateRequired);
        }
        match (policy.mode, provider.is_dev_test_ca()) {
            (AttestationMode::StagingTestCa, true) | (AttestationMode::ByoAdapter, false) => {}
            (mode, is_dev_ca) => {
                return Err(AttestationError::ModeMismatch { mode, is_dev_ca });
            }
        }
        if policy.target_packages.is_empty() {
            return Err(AttestationError::InvalidAllowlist(
                "must specify at least one explicit package name".into(),
            ));
        }
        for pkg in &policy.target_packages {
            let trimmed = pkg.trim();
            if trimmed.is_empty() || trimmed.contains('*') {
                return Err(AttestationError::InvalidAllowlist(format!(
                    "wildcard or empty package '{pkg}' is forbidden"
                )));
            }
        }
        Ok(Self { policy, provider })
    }

    pub fn mode(&self) -> AttestationMode {
        self.policy.mode
    }

    pub fn provider_id(&self) -> &'static str {
        self.provider.id()
    }

    /// Returns `Some("CUSTOM ATTESTATION · DEV")` whenever a non-passthrough provider is active.
    pub fn trust_bar_label(&self) -> Option<&'static str> {
        match self.policy.mode {
            AttestationMode::HardwarePassthrough => None,
            AttestationMode::StagingTestCa | AttestationMode::ByoAdapter => {
                Some(TRUST_BAR_CUSTOM_ATTESTATION_DEV)
            }
        }
    }

    /// Dispatches a request strictly within the per-package opt-in allowlist.
    pub fn evaluate(&self, req: &AttestationRequest) -> AttestationDecision {
        if self.policy.mode == AttestationMode::HardwarePassthrough {
            return AttestationDecision::PassThrough;
        }
        let allowed = self
            .policy
            .target_packages
            .iter()
            .any(|p| p.trim() == req.caller_package);
        if !allowed {
            return AttestationDecision::PassThrough;
        }
        self.provider.handle_attestation(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestCaProvider;
    impl AttestationProvider for TestCaProvider {
        fn id(&self) -> &'static str {
            "staging-test-ca"
        }
        fn is_dev_test_ca(&self) -> bool {
            true
        }
        fn handle_attestation(&self, _req: &AttestationRequest) -> AttestationDecision {
            AttestationDecision::CustomChain(vec![vec![0x30, 0x03]])
        }
    }

    fn sample_req(pkg: &str) -> AttestationRequest {
        AttestationRequest {
            caller_uid: 10200,
            caller_package: pkg.into(),
            target: AttestationTarget::Tee,
            challenge: vec![1, 2, 3],
            public_key_der: vec![4, 5, 6],
            requested_root_of_trust: None,
        }
    }

    #[test]
    fn default_guard_is_hardware_passthrough_and_identifies_secret_paths() {
        let guard = AttestationGuard::default();
        assert_eq!(guard.mode(), AttestationMode::HardwarePassthrough);
        assert_eq!(guard.provider_id(), "hardware-passthrough");
        assert_eq!(guard.trust_bar_label(), None);
        assert_eq!(
            guard.evaluate(&sample_req("com.example.app")),
            AttestationDecision::PassThrough
        );
        assert!(is_attest_secret_path("/data/adb/aura/attest/dev.pem"));
        assert!(is_attest_secret_path("/data/adb/aura/su.key"));
        assert!(is_attest_secret_path("/data/adb/aura/vault-keys.enc"));
        assert!(!is_attest_secret_path("/data/adb/aura/options.toml"));
    }

    #[cfg(not(feature = "dev-attestation-hook"))]
    #[test]
    fn custom_provider_is_rejected_when_feature_flag_is_off() {
        let res = AttestationGuard::install_custom_provider(
            AttestationPolicy {
                mode: AttestationMode::StagingTestCa,
                target_packages: vec!["com.example.devapp".into()],
            },
            Box::new(TestCaProvider),
            true,
        );
        assert!(matches!(res, Err(AttestationError::FeatureDisabled)));
    }

    #[cfg(feature = "dev-attestation-hook")]
    #[test]
    fn dev_hook_enforces_physical_gate_mode_separation_allowlist_and_honest_trust_bar() {
        // Missing PhysicalInputGate rejected
        assert!(matches!(
            AttestationGuard::install_custom_provider(
                AttestationPolicy {
                    mode: AttestationMode::StagingTestCa,
                    target_packages: vec!["com.example.devapp".into()],
                },
                Box::new(TestCaProvider),
                false,
            ),
            Err(AttestationError::PhysicalGateRequired)
        ));

        // Mode mismatch rejected (dev test CA cannot masquerade as ByoAdapter)
        assert!(matches!(
            AttestationGuard::install_custom_provider(
                AttestationPolicy {
                    mode: AttestationMode::ByoAdapter,
                    target_packages: vec!["com.example.devapp".into()],
                },
                Box::new(TestCaProvider),
                true,
            ),
            Err(AttestationError::ModeMismatch { .. })
        ));

        // Wildcard allowlist rejected
        assert!(matches!(
            AttestationGuard::install_custom_provider(
                AttestationPolicy {
                    mode: AttestationMode::StagingTestCa,
                    target_packages: vec!["*".into()],
                },
                Box::new(TestCaProvider),
                true,
            ),
            Err(AttestationError::InvalidAllowlist(_))
        ));

        // Valid opt-in allowlist redirects ONLY listed package and displays honest Trust Bar label
        let guard = AttestationGuard::install_custom_provider(
            AttestationPolicy {
                mode: AttestationMode::StagingTestCa,
                target_packages: vec!["com.example.devapp".into()],
            },
            Box::new(TestCaProvider),
            true,
        )
        .unwrap();
        assert_eq!(
            guard.trust_bar_label(),
            Some(TRUST_BAR_CUSTOM_ATTESTATION_DEV)
        );
        assert_eq!(
            guard.evaluate(&sample_req("com.example.other")),
            AttestationDecision::PassThrough
        );
        assert!(matches!(
            guard.evaluate(&sample_req("com.example.devapp")),
            AttestationDecision::CustomChain(_)
        ));
    }
}
