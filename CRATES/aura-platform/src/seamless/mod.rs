//! AURA Seamless & Zero-Trust platform layer:
//! - `input_gate`: Physical `evdev` anti-injection confirmation gate (`EVIOCGRAB`, rejects `uinput`/`BUS_VIRTUAL`).
//! - `memfd_exec`: SHA-256 self-check, `memfd_create`, `F_ADD_SEALS`, and `execveat(..., AT_EMPTY_PATH)`.
//! - `handover`: Kinetic Curtain handover orchestrator (Path A/B/C + 5s hardware kill-switch).

pub mod handover;
pub mod input_gate;
pub mod memfd_exec;

#[cfg(target_os = "linux")]
pub use handover::LinuxHandoverBackend;
pub use handover::{
    HandoverBackend, HandoverError, HandoverOutcome, HandoverStep, KineticHandoverOrchestrator,
    MockHandoverBackend, SeamlessPolicyGuardExt, USERSPACE_EVACUATION_SERVICES,
};
#[cfg(target_os = "linux")]
pub use input_gate::LinuxEvdevGate;
pub use input_gate::{
    BUS_HOST, BUS_I2C, BUS_SPI, BUS_VIRTUAL, ConfirmToken, EvdevGateBackend, EvdevIdentity,
    InputGateError, MockEvdevGate, PhysicalInputGate,
};
#[cfg(target_os = "linux")]
pub use memfd_exec::SealedMemfd;
pub use memfd_exec::{
    F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, MemfdError, MemfdExecPlan,
    REQUIRED_SEALS,
};
