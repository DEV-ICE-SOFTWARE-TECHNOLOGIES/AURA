//! AURA Root Engine — Unified backend probing, adapters, KMI/SuperKey/BootGuard, and sources verification.

pub mod adapters;
pub mod backend;
pub mod boot_guard;
pub mod error;
pub mod ipc;
pub mod kmi;
pub mod legacy;
pub mod modules;
pub mod sources;
pub mod superkey;
pub mod sys;
pub mod takeover;

pub use adapters::{APatchBackend, KernelSuBackend, MagiskBackend, RecoveryBackend};
pub use backend::{RootBackend, detect_active_slot, probe_backend};
pub use boot_guard::{
    BOOT_GUARD_PATH, BootGuardStatus, DEFAULT_MAX_BOOT_FAILURES, SNAPSHOTS_DIR, SnapshotMeta,
    create_snapshot, list_snapshots, mark_boot_completed, read_boot_guard_status,
    record_boot_attempt, restore_snapshot,
};
pub use error::{RootError, RootResult};
pub use ipc::{
    AURA_TRIGGER_PACKAGE, AURAD_DIR, AURAD_PID_PATH, AURAD_SOCKET_PATH, AURAD_STATE_PATH,
    IPC_PROTOCOL_VERSION, IpcEnvelope, IpcRequest, IpcResponse, MAX_FRAME_BYTES, PeerCredentials,
    PeerRole, TRIGGER_CERT_PIN_PATH, TriggerAuthConfig, authorize_peer, authorize_request,
    build_test_v2_signed_apk, encode_frame, extract_apk_signing_cert_sha256, read_frame,
    resolve_apk_path, resolve_packages_for_uid, write_frame,
};
pub use kmi::{
    KmiInfo, KmiSource, detect_kmi_with_fallback, extract_kmi_from_lkm_filename, is_gki2_kmi,
    parse_kmi_from_kernel_bytes, parse_kmi_from_uname, parse_kmi_from_vermagic, parse_kmi_string,
};
pub use legacy::{
    LEGACY_MANAGER_PACKAGES, LegacyManagerEntry, detect_legacy_managers, uninstall_legacy_manager,
};
pub use modules::{
    ADB_MODULES_DIR, ADB_MODULES_UPDATE_DIR, ModuleInstallOptions, install_module_zip,
    list_modules, parse_module_prop, set_module_enabled, set_module_remove, validate_module_id,
};
pub use sources::{
    EMBEDDED_SOURCES_JSON, MIN_AARCH64_ELF_BYTES, MIN_MAGISK_APK_BYTES, SourceEntry, SourceKind,
    SourcesManifest, bundle_fingerprint, verify_aarch64_elf, verify_artifact_sha256,
    verify_magisk_apk,
};
pub use superkey::{
    APATCH_SUPERKEY_PATH, DEFAULT_GENERATED_SUPERKEY_LEN, MAX_SUPERKEY_LEN, MIN_SUPERKEY_LEN,
    ZeroizingSecret, generate_default_superkey, generate_superkey, mask_superkey,
    secure_delete_file, validate_superkey, write_superkey_file,
};
pub use sys::{CommandOutput, CommandRunner, FsOps, MockSys, RealSys, SysEnv, copy_dir_recursive};
pub use takeover::{
    AURA_BIN_REL, AURA_MODULE_DIR, AURA_TRIGGER_APK_REL, CANONICAL_AURA_MODULE_ID, GateResult,
    LEGACY_AURA_MODULE_DIR, LEGACY_AURA_MODULE_ID, SelfTestReport, TakeoverConfig,
    TakeoverDaemonControl, TakeoverReport, TakeoverState, run_self_test, run_takeover,
};
