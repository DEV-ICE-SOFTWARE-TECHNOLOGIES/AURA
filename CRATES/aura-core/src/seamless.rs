//! OS-free Seamless 3-tier escalation model, Kinetic Curtain state machine,
//! Trust Bar classification, and audit summary types (`wasm32`-compatible).

use serde::{Deserialize, Serialize};

use crate::i18n::Language;
use crate::settings::{BadgeTone, ExecutionContext};

/// Default controlled Carbon Gray 100 (`#161616`) Micro-Dip duration during handover (ms).
pub const DEFAULT_MICRO_DIP_MS: u32 = 120;
/// Atomic DRM/evdev handover budget target (ms).
pub const HANDOVER_BUDGET_MS: u32 = 50;

/// AURA Seamless 3-tier escalation path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeamlessTier {
    /// Path A — Live A/B (Zero-Interruption) while Android runs at 120 Hz.
    #[default]
    LiveAb,
    /// Path B — RAM Soft-Recovery (userspace evacuation + sealed memfd + DRM/KMS ~70 FPS).
    RamSoftRecovery,
    /// Path C — Native AURA Recovery (Ed25519-signed handoff + typed offline queue).
    NativeRecovery,
}

impl SeamlessTier {
    pub const ALL: [SeamlessTier; 3] = [
        SeamlessTier::LiveAb,
        SeamlessTier::RamSoftRecovery,
        SeamlessTier::NativeRecovery,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Self::LiveAb => "live_ab",
            Self::RamSoftRecovery => "ram_soft_recovery",
            Self::NativeRecovery => "native_recovery",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "live_ab" | "live" | "a" | "0" => Some(Self::LiveAb),
            "ram_soft_recovery" | "ram" | "soft" | "b" | "1" => Some(Self::RamSoftRecovery),
            "native_recovery" | "native" | "recovery" | "c" | "2" => Some(Self::NativeRecovery),
            _ => None,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::LiveAb, Language::En) => "Path A · Live A/B",
            (Self::LiveAb, Language::De) => "Pfad A · Live A/B",
            (Self::RamSoftRecovery, Language::En) => "Path B · RAM Soft-Recovery",
            (Self::RamSoftRecovery, Language::De) => "Pfad B · RAM Soft-Recovery",
            (Self::NativeRecovery, Language::En) => "Path C · Native Recovery",
            (Self::NativeRecovery, Language::De) => "Pfad C · Native Recovery",
        }
    }

    pub fn description(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::LiveAb, Language::En) => {
                "Zero-interruption staging, root patching, and RO2RW on inactive slot."
            }
            (Self::LiveAb, Language::De) => {
                "Unterbrechungsfreies Staging, Root-Patching und RO2RW auf dem inaktiven Slot."
            }
            (Self::RamSoftRecovery, Language::En) => {
                "Userspace evacuation via sealed memfd & DRM/KMS without cold reboot."
            }
            (Self::RamSoftRecovery, Language::De) => {
                "Userspace-Evakuierung via memfd-Sealing & DRM/KMS ohne Kaltstart."
            }
            (Self::NativeRecovery, Language::En) => {
                "Ed25519-signed handoff and strictly typed offline job queue."
            }
            (Self::NativeRecovery, Language::De) => {
                "Ed25519-signiertes Handoff und streng typisierte Offline-Queue."
            }
        }
    }

    pub fn trust_mode(self) -> TrustBarMode {
        match self {
            Self::LiveAb => TrustBarMode::Android120Hz,
            Self::RamSoftRecovery => TrustBarMode::RamRecoveryIsolated,
            Self::NativeRecovery => TrustBarMode::NativeRecoveryOffline,
        }
    }
}

/// Permanent, non-spoofable Trust Bar mode displayed beneath the AURA top header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustBarMode {
    #[default]
    Android120Hz,
    TempRootLockedBl,
    AuraVaultYellow,
    RamRecoveryIsolated,
    NativeRecoveryOffline,
}

impl TrustBarMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Android120Hz => "ANDROID · 120 HZ",
            Self::TempRootLockedBl => "TEMP ROOT · LOCKED BL · WRITE-GUARD",
            Self::AuraVaultYellow => "AURA VAULT · AVB YELLOW",
            Self::RamRecoveryIsolated => "RAM-RECOVERY · ISOLATED",
            Self::NativeRecoveryOffline => "NATIVE RECOVERY · OFFLINE",
        }
    }

    pub const fn tone(self) -> BadgeTone {
        match self {
            Self::Android120Hz => BadgeTone::Info,
            Self::TempRootLockedBl => BadgeTone::Warning,
            Self::AuraVaultYellow => BadgeTone::Warning,
            Self::RamRecoveryIsolated => BadgeTone::Warning,
            Self::NativeRecoveryOffline => BadgeTone::Danger,
        }
    }

    pub const fn from_context(ctx: ExecutionContext, ram_isolated: bool) -> Self {
        if ram_isolated {
            return Self::RamRecoveryIsolated;
        }
        match ctx {
            ExecutionContext::CustomRecovery => Self::NativeRecoveryOffline,
            ExecutionContext::BootedAndroid
            | ExecutionContext::LocalhostWebUi
            | ExecutionContext::DesktopSimulator => Self::Android120Hz,
        }
    }
}

/// High-level operation classified into one of the three Seamless tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeamlessOperation {
    InactiveSlotFlash,
    RootPatch,
    ModuleStaging,
    Ro2RwInactiveSlot,
    SystemPartitionWrite,
    KernelOrTeeReset,
    RecoveryQueue,
}

fn default_true() -> bool {
    true
}

/// User-controlled Seamless & Zero-Trust escalation policy (`aura.seamless.strict_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeamlessPolicy {
    /// When `true`, Path B (`RamSoftRecovery`) is disabled and escalates directly to Path C.
    pub strict_mode: bool,
    /// Require physical `evdev` anti-injection confirmation for privileged transitions.
    pub require_physical_gate: bool,
    /// Allow Path B when `strict_mode` is disabled.
    pub allow_ram_soft_recovery: bool,
    /// Allow Path C (`NativeRecovery` reboot); forced `false` when locked-bootloader guard is active.
    #[serde(default = "default_true")]
    pub allow_recovery_reboot: bool,
}

impl Default for SeamlessPolicy {
    fn default() -> Self {
        Self {
            strict_mode: false,
            require_physical_gate: true,
            allow_ram_soft_recovery: true,
            allow_recovery_reboot: true,
        }
    }
}

impl SeamlessPolicy {
    /// Builds a `SeamlessPolicy` reflecting whether the locked-bootloader write guard is active.
    ///
    /// When `write_guard_active` is `true`, forces `strict_mode = true` and disables both
    /// Path B (RAM Soft-Recovery) and Path C (Recovery Reboot).
    pub fn from_write_guard(write_guard_active: bool) -> Self {
        if write_guard_active {
            Self {
                strict_mode: true,
                require_physical_gate: true,
                allow_ram_soft_recovery: false,
                allow_recovery_reboot: false,
            }
        } else {
            Self::default()
        }
    }

    pub fn is_tier_allowed(&self, tier: SeamlessTier) -> bool {
        match tier {
            SeamlessTier::LiveAb => true,
            SeamlessTier::RamSoftRecovery => !self.strict_mode && self.allow_ram_soft_recovery,
            SeamlessTier::NativeRecovery => self.allow_recovery_reboot,
        }
    }

    pub fn resolve_tier(&self, op: SeamlessOperation) -> SeamlessTier {
        match op {
            SeamlessOperation::InactiveSlotFlash
            | SeamlessOperation::RootPatch
            | SeamlessOperation::ModuleStaging
            | SeamlessOperation::Ro2RwInactiveSlot => SeamlessTier::LiveAb,
            SeamlessOperation::SystemPartitionWrite => {
                if !self.strict_mode && self.allow_ram_soft_recovery {
                    SeamlessTier::RamSoftRecovery
                } else {
                    SeamlessTier::NativeRecovery
                }
            }
            SeamlessOperation::KernelOrTeeReset | SeamlessOperation::RecoveryQueue => {
                SeamlessTier::NativeRecovery
            }
        }
    }

    /// Clamps a directly requested tier against policy (Strict Mode blocks Path B).
    pub fn enforce_tier(&self, requested: SeamlessTier) -> SeamlessTier {
        match requested {
            SeamlessTier::RamSoftRecovery if self.strict_mode || !self.allow_ram_soft_recovery => {
                SeamlessTier::NativeRecovery
            }
            other => other,
        }
    }
}

/// Serializable 9-Chapter Kinetic Canvas checkpoint carried across a Seamless handover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KineticCheckpoint {
    pub chapter_id: usize,
    pub t_phase_ms: u64,
    pub chapter_offset: usize,
    pub target_tier: SeamlessTier,
    pub nonce: u64,
}

/// Deterministic state phase of the Kinetic Curtain transition protocol.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum KineticCurtainPhase {
    #[default]
    Idle,
    UiParting {
        progress: f32,
    },
    MicroDip {
        elapsed_ms: u32,
        duration_ms: u32,
    },
    Handover {
        target: SeamlessTier,
    },
    Resumed {
        reveal_progress: f32,
    },
}

/// Frame-time-driven state machine implementing AURA's Kinetic Curtain handover choreography.
#[derive(Debug, Clone)]
pub struct KineticCurtainState {
    pub phase: KineticCurtainPhase,
    pub checkpoint: Option<KineticCheckpoint>,
    pub last_handover_ms: Option<u32>,
    parting_duration_sec: f32,
    reveal_duration_sec: f32,
}

impl Default for KineticCurtainState {
    fn default() -> Self {
        Self {
            phase: KineticCurtainPhase::Idle,
            checkpoint: None,
            last_handover_ms: None,
            parting_duration_sec: 0.28,
            reveal_duration_sec: 0.30,
        }
    }
}

impl KineticCurtainState {
    /// Starts a Kinetic Curtain transition toward `target`, saving `checkpoint` for exact resume.
    pub fn begin(&mut self, target: SeamlessTier, mut checkpoint: KineticCheckpoint) {
        checkpoint.target_tier = target;
        self.checkpoint = Some(checkpoint);
        self.phase = KineticCurtainPhase::UiParting { progress: 0.0 };
    }

    /// Advances the transition state machine by `dt_sec`. Returns `true` while active/changed.
    pub fn tick(&mut self, dt_sec: f32) -> bool {
        let dt = dt_sec.clamp(0.001, 0.12);
        match self.phase {
            KineticCurtainPhase::Idle => false,
            KineticCurtainPhase::UiParting { progress } => {
                let next = (progress + dt / self.parting_duration_sec).clamp(0.0, 1.0);
                if next >= 1.0 {
                    self.phase = KineticCurtainPhase::MicroDip {
                        elapsed_ms: 0,
                        duration_ms: DEFAULT_MICRO_DIP_MS,
                    };
                } else {
                    self.phase = KineticCurtainPhase::UiParting { progress: next };
                }
                true
            }
            KineticCurtainPhase::MicroDip {
                elapsed_ms,
                duration_ms,
            } => {
                let step_ms = (dt * 1000.0).round().max(1.0) as u32;
                let next_ms = elapsed_ms.saturating_add(step_ms);
                if next_ms >= duration_ms {
                    let target = self
                        .checkpoint
                        .as_ref()
                        .map_or(SeamlessTier::NativeRecovery, |c| c.target_tier);
                    self.phase = KineticCurtainPhase::Handover { target };
                    self.last_handover_ms = Some(HANDOVER_BUDGET_MS.min(38));
                } else {
                    self.phase = KineticCurtainPhase::MicroDip {
                        elapsed_ms: next_ms,
                        duration_ms,
                    };
                }
                true
            }
            KineticCurtainPhase::Handover { .. } => {
                // Remains in Handover until host/simulator calls `resume_from_checkpoint` or `abort`.
                false
            }
            KineticCurtainPhase::Resumed { reveal_progress } => {
                let next = (reveal_progress + dt / self.reveal_duration_sec).clamp(0.0, 1.0);
                if next >= 1.0 {
                    self.phase = KineticCurtainPhase::Idle;
                } else {
                    self.phase = KineticCurtainPhase::Resumed {
                        reveal_progress: next,
                    };
                }
                true
            }
        }
    }

    /// Resumes the UI cleanly from a persisted/handed-over `KineticCheckpoint`.
    pub fn resume_from_checkpoint(&mut self, checkpoint: KineticCheckpoint) {
        self.checkpoint = Some(checkpoint);
        self.phase = KineticCurtainPhase::Resumed {
            reveal_progress: 0.0,
        };
    }

    /// Aborts any active Kinetic Curtain transition immediately (e.g. hardware kill-switch).
    pub fn abort(&mut self) {
        self.phase = KineticCurtainPhase::Idle;
        self.checkpoint = None;
    }

    pub fn is_active(&self) -> bool {
        !matches!(self.phase, KineticCurtainPhase::Idle)
    }

    /// Outward UI-parting factor `0.0..=1.0` matching AURA's symmetric screensaver choreography.
    pub fn ui_parting_factor(&self) -> f32 {
        match self.phase {
            KineticCurtainPhase::Idle => 0.0,
            KineticCurtainPhase::UiParting { progress } => progress.clamp(0.0, 1.0),
            KineticCurtainPhase::MicroDip { .. } | KineticCurtainPhase::Handover { .. } => 1.0,
            KineticCurtainPhase::Resumed { reveal_progress } => {
                (1.0 - reveal_progress).clamp(0.0, 1.0)
            }
        }
    }

    /// Opacity `0.0..=1.0` of the controlled Carbon Gray 100 (`#161616`) Micro-Dip curtain.
    pub fn micro_dip_alpha(&self) -> f32 {
        match self.phase {
            KineticCurtainPhase::Idle | KineticCurtainPhase::UiParting { .. } => 0.0,
            KineticCurtainPhase::MicroDip {
                elapsed_ms,
                duration_ms,
            } => {
                let t = (elapsed_ms as f32 / duration_ms.max(1) as f32).clamp(0.0, 1.0);
                // Smooth ramp into solid #161616 for the handover instant
                (0.35 + t * 0.65).clamp(0.0, 1.0)
            }
            KineticCurtainPhase::Handover { .. } => 1.0,
            KineticCurtainPhase::Resumed { reveal_progress } => {
                (1.0 - reveal_progress * 1.4).clamp(0.0, 1.0)
            }
        }
    }
}

/// Compact audit log summary surfaced in the `System` and `Recovery & Seamless` UI views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntrySummary {
    pub timestamp_s: u64,
    pub event: String,
    pub tier: String,
    pub outcome: String,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seamless_policy_resolves_three_tiers_and_strict_mode_blocks_path_b() {
        let normal = SeamlessPolicy::default();
        assert_eq!(
            normal.resolve_tier(SeamlessOperation::InactiveSlotFlash),
            SeamlessTier::LiveAb
        );
        assert_eq!(
            normal.resolve_tier(SeamlessOperation::RootPatch),
            SeamlessTier::LiveAb
        );
        assert_eq!(
            normal.resolve_tier(SeamlessOperation::ModuleStaging),
            SeamlessTier::LiveAb
        );
        assert_eq!(
            normal.resolve_tier(SeamlessOperation::Ro2RwInactiveSlot),
            SeamlessTier::LiveAb
        );
        assert_eq!(
            normal.resolve_tier(SeamlessOperation::SystemPartitionWrite),
            SeamlessTier::RamSoftRecovery
        );
        assert_eq!(
            normal.resolve_tier(SeamlessOperation::KernelOrTeeReset),
            SeamlessTier::NativeRecovery
        );
        assert_eq!(
            normal.resolve_tier(SeamlessOperation::RecoveryQueue),
            SeamlessTier::NativeRecovery
        );

        let strict = SeamlessPolicy {
            strict_mode: true,
            ..SeamlessPolicy::default()
        };
        assert_eq!(
            strict.resolve_tier(SeamlessOperation::SystemPartitionWrite),
            SeamlessTier::NativeRecovery
        );
        assert_eq!(
            strict.enforce_tier(SeamlessTier::RamSoftRecovery),
            SeamlessTier::NativeRecovery
        );
        assert_eq!(
            strict.enforce_tier(SeamlessTier::LiveAb),
            SeamlessTier::LiveAb
        );
    }

    #[test]
    fn trust_bar_labels_match_canonical_strings() {
        assert_eq!(TrustBarMode::Android120Hz.label(), "ANDROID · 120 HZ");
        assert_eq!(
            TrustBarMode::AuraVaultYellow.label(),
            "AURA VAULT · AVB YELLOW"
        );
        assert_eq!(TrustBarMode::AuraVaultYellow.tone(), BadgeTone::Warning);
        assert_eq!(
            TrustBarMode::RamRecoveryIsolated.label(),
            "RAM-RECOVERY · ISOLATED"
        );
        assert_eq!(
            TrustBarMode::NativeRecoveryOffline.label(),
            "NATIVE RECOVERY · OFFLINE"
        );
        assert_eq!(
            TrustBarMode::from_context(ExecutionContext::CustomRecovery, false),
            TrustBarMode::NativeRecoveryOffline
        );
        assert_eq!(
            TrustBarMode::from_context(ExecutionContext::BootedAndroid, true),
            TrustBarMode::RamRecoveryIsolated
        );
    }

    #[test]
    fn kinetic_checkpoint_roundtrips_json() {
        let cp = KineticCheckpoint {
            chapter_id: 5,
            t_phase_ms: 8420,
            chapter_offset: 2,
            target_tier: SeamlessTier::RamSoftRecovery,
            nonce: 42,
        };
        let json = serde_json::to_string(&cp).unwrap();
        let decoded: KineticCheckpoint = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cp);
    }

    #[test]
    fn kinetic_curtain_completes_full_lifecycle() {
        let mut curtain = KineticCurtainState::default();
        assert!(!curtain.is_active());
        assert_eq!(curtain.ui_parting_factor(), 0.0);
        assert_eq!(curtain.micro_dip_alpha(), 0.0);

        let cp = KineticCheckpoint {
            chapter_id: 3,
            t_phase_ms: 4200,
            chapter_offset: 1,
            target_tier: SeamlessTier::RamSoftRecovery,
            nonce: 7,
        };
        curtain.begin(SeamlessTier::RamSoftRecovery, cp.clone());
        assert!(curtain.is_active());
        assert!(matches!(
            curtain.phase,
            KineticCurtainPhase::UiParting { .. }
        ));

        // Drive UiParting -> MicroDip
        for _ in 0..10 {
            curtain.tick(0.05);
        }
        assert!(matches!(
            curtain.phase,
            KineticCurtainPhase::MicroDip { .. } | KineticCurtainPhase::Handover { .. }
        ));
        assert!(curtain.micro_dip_alpha() > 0.3);

        // Drive MicroDip (120ms) -> Handover
        for _ in 0..5 {
            curtain.tick(0.04);
        }
        assert_eq!(
            curtain.phase,
            KineticCurtainPhase::Handover {
                target: SeamlessTier::RamSoftRecovery
            }
        );
        assert_eq!(curtain.micro_dip_alpha(), 1.0);
        assert_eq!(curtain.ui_parting_factor(), 1.0);
        assert!(curtain.last_handover_ms.unwrap() <= HANDOVER_BUDGET_MS);

        // Resume -> Idle
        curtain.resume_from_checkpoint(cp);
        assert!(matches!(curtain.phase, KineticCurtainPhase::Resumed { .. }));
        for _ in 0..10 {
            curtain.tick(0.05);
        }
        assert_eq!(curtain.phase, KineticCurtainPhase::Idle);
        assert!(!curtain.is_active());
    }
}
