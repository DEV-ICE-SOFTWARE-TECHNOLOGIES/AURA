//! Focused Kiosk wizard state machines (OS-free, `#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub mod dios_setup;

pub use dios_setup::{
    DiosGappsModuleUi, DiosGappsPreset, DiosHubCard, DiosInstallMode, DiosLaunchPath,
    DiosSetupState, DiosStep, DiosSuMode,
};
