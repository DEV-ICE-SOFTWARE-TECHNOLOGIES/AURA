//! AURA Tune — KMI-safe Stage 1 tuning (all 3 Trust Modes) & gated Stage 2 Adreno DTBO GPU tuner.
//!
//! Strictly `#![forbid(unsafe_code)]`, OS-free core logic compatible with `wasm32-unknown-unknown`,
//! with Linux sysfs/procfs access isolated behind the mockable [`TuneSysAdapter`] trait.

#![forbid(unsafe_code)]

pub mod auto_switch;
pub mod stage1;
pub mod stage2_dtbo;

#[cfg(target_os = "linux")]
pub use auto_switch::AndroidForegroundObserver;
pub use auto_switch::{
    AutoSwitchController, DEFAULT_AUTO_SWITCH_POLL_MS, ForegroundAppObserver,
    MockForegroundObserver, TUNE_PROFILES_PATH, TUNE_PROFILES_SCHEMA_VERSION, TuneAutoSwitchConfig,
    detect_total_ram_mb, is_valid_android_package_name, load_auto_switch_config,
    save_auto_switch_config_atomic,
};

#[cfg(target_os = "linux")]
pub use stage1::LinuxTuneSys;
pub use stage1::{
    CgroupUclampSpec, EfficiencyCapConfig, FeatureLkmKind, IoSchedulerConfig, MglruConfig,
    MockTuneSys, Stage1Profile, TcpCongestionConfig, TuneAction, TuneApplyReport, TuneError,
    TuneNodeFailure, TuneProfileKind, TuneResult, TuneSysAdapter, ZramConfig, apply_stage1_plan,
    build_stage1_plan, check_kmi_lkm_compat,
};
pub use stage2_dtbo::{
    DT_TABLE_MAGIC, DtboGpuOpp, DtboGpuTuneDecision, DtboGpuTuneRequest, DtboRewriteReport,
    FdtHeaderInfo, inspect_fdt_blob, rewrite_adreno_dtbo_image, rewrite_adreno_fdt_opps,
    validate_dtbo_tune_gates,
};
