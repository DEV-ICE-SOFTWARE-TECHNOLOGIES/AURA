//! AURA Root Engine — Unified backend probing, adapters, KMI/SuperKey/BootGuard, and sources verification.

#[cfg(feature = "full")]
pub mod adapters;
pub mod attestation;
#[cfg(feature = "full")]
pub mod backend;
#[cfg(feature = "full")]
pub mod boot_guard;
pub mod boot_img_core;
#[cfg(feature = "full")]
pub mod boot_patch;
#[cfg(feature = "full")]
pub mod cold_bootstrap;
pub mod error;
#[cfg(feature = "full")]
pub mod ipc;
pub mod kmi;
pub mod kmi_pool;
#[cfg(feature = "full")]
pub mod legacy;
#[cfg(feature = "full")]
pub mod medic;
#[cfg(feature = "full")]
pub mod modules;
#[cfg(feature = "full")]
pub mod options_store;
pub mod ota_range;
#[cfg(feature = "full")]
pub mod runtime_install;
pub mod seamless;
pub mod session_guard;
#[cfg(feature = "full")]
pub mod slots;
#[cfg(feature = "full")]
pub mod sources;
pub mod superkey;
pub mod sys;
#[cfg(feature = "full")]
pub mod takeover;
pub mod temp_root;
#[cfg(feature = "https-ota")]
pub mod tls_http;
pub mod uapi;
#[cfg(all(feature = "full", target_os = "linux"))]
pub mod uapi_linux;
pub mod uapi_netlink;
#[cfg(feature = "full")]
pub mod updater;
pub mod vfs_stress;

#[cfg(feature = "full")]
pub use adapters::{APatchBackend, KernelSuBackend, MagiskBackend, RecoveryBackend};
pub use attestation::{
    AURA_ATTEST_DIR, AttestationDecision, AttestationError, AttestationGuard, AttestationMode,
    AttestationPolicy, AttestationProvider, AttestationRequest, AttestationTarget,
    HardwarePassthroughProvider, TRUST_BAR_CUSTOM_ATTESTATION_DEV, is_attest_secret_path,
};
#[cfg(feature = "full")]
pub use backend::{RootBackend, detect_active_slot, probe_backend, resolve_ksud_binary};
#[cfg(feature = "full")]
pub use boot_guard::{
    BOOT_GUARD_PATH, BootGuardStatus, DEFAULT_MAX_BOOT_FAILURES, SNAPSHOTS_DIR, SnapshotMeta,
    create_snapshot, list_snapshots, mark_boot_completed, read_boot_guard_status,
    record_boot_attempt, restore_snapshot,
};
pub use boot_img_core::{
    ANDROID_BOOT_MAGIC, AuraSuInitBootReport, AuraSuInitBootRequest, AvbDescriptorContext,
    AvbFooterHook, AvbFooterStrategy, BootImageHeader, BootImageInspection, BytePatchReport,
    BytePatchRequest, COLD_START_AUTO_PUBKEY, CPIO_NEWC_MAGIC, CpioEntry, DEFAULT_BOOT_PAGE_SIZE,
    InitBootBudgetBreakdown, PIXEL_INIT_BOOT_BUDGET_BYTES, PartitionKind, PatchedBootImage,
    RamdiskCompression, SelfContainedPayload, VENDOR_BOOT_MAGIC, build_newc_cpio,
    build_synthetic_boot_image_v4, compress_lz4_legacy, decompress_lz4_legacy, decompress_ramdisk,
    detect_ramdisk_compression, inspect_boot_image_bytes, parse_avb_descriptor_context,
    parse_newc_cpio, patch_boot_image_bytes, patch_init_boot_aura_su_bytes,
    patch_init_boot_aura_su_with_strategy, rebuild_boot_image_preserving_sections,
    recompress_ramdisk,
};
#[cfg(feature = "full")]
pub use boot_patch::{
    AURA_SU_PAYLOAD_DIR, BOOTED_PATCHED_DIR, BOOTED_WORK_BASE, BootPatchArtifacts, BootPatchReport,
    BootPatchRequest, BootTargetInfo, DEFAULT_ORS_PATH, FALLBACK_ORS_PATH, FlashDisposition,
    RECOVERY_AURA_SU_PAYLOAD_DIR, RECOVERY_PATCHED_DIR, RECOVERY_WORK_BASE, SlotSelection,
    allocate_staging_dir, assert_apatch_boot_only, assert_staging_not_dev_tmp,
    discover_aura_su_artifacts, embed_aura_bootstrap_module, flash_boot_image_to_block,
    generate_openrecoveryscript, inspect_boot_target, is_arm64_arch, other_slot, patch_boot_image,
    query_partition_size, resolve_partition_block, resolve_target_slot,
};
#[cfg(feature = "full")]
pub use cold_bootstrap::{
    AURA_RUNTIME_PUB_PATH, COLD_KEY_HANDOFF_PATH, COLD_STAGE_DIR, ColdStartConfig, ColdStartReport,
    parse_memfd_holder_pid, run_empty_data_cold_bootstrap,
};
pub use error::{RootError, RootResult};
#[cfg(feature = "full")]
pub use ipc::{
    AURA_TRIGGER_PACKAGE, AURAD_ANDROID_SOCKET_PATH, AURAD_DIR, AURAD_LOCK_PATH, AURAD_PID_PATH,
    AURAD_SOCKET_PATH, AURAD_STATE_PATH, AURAD_TRIGGER_ABSTRACT_NAME, DIOS_BRIDGE_PACKAGE,
    DIOS_SHELL_PACKAGE, IPC_PROTOCOL_VERSION, IPC_PROTOCOL_VERSION_V1, IpcEnvelope, IpcRequest,
    IpcResponse, MAX_FRAME_BYTES, PeerCredentials, PeerRole, SessionStatusResponse,
    TRIGGER_CERT_PIN_PATH, TriggerAuthConfig, authorize_opcode, authorize_peer, authorize_request,
    build_test_v2_signed_apk, encode_frame, extract_apk_signing_cert_sha256, read_frame,
    resolve_apk_path, resolve_packages_for_uid, write_frame,
};
pub use kmi::{
    KmiInfo, KmiSource, detect_kmi_with_fallback, extract_kmi_from_lkm_filename, is_gki2_kmi,
    parse_kmi_from_kernel_bytes, parse_kmi_from_uname, parse_kmi_from_vermagic, parse_kmi_string,
};
#[cfg(feature = "https-ota")]
pub use kmi_pool::OnlineGithubLkmSource;
pub use kmi_pool::{
    AuraSuPoolPatchParams, KMI_POOL_MANIFEST_PATH, KMI_POOL_SCHEMA_VERSION, KmiLkmSource,
    KmiPoolEntry, KmiPoolManifest, patch_init_boot_from_kmi_pool, verify_kmi_lkm_bytes,
};
#[cfg(feature = "full")]
pub use kmi_pool::{LocalDirLkmSource, OfflineZipLkmSource};
#[cfg(feature = "full")]
pub use legacy::{
    LEGACY_MANAGER_PACKAGES, LegacyManagerEntry, detect_legacy_managers, uninstall_legacy_manager,
};
#[cfg(feature = "full")]
pub use medic::{FastbootReply, MedicStep, UsbFastbootTransport, run_medic_slot_rescue};
#[cfg(feature = "full")]
pub use modules::{
    ADB_MODULES_DIR, ADB_MODULES_UPDATE_DIR, ModuleInstallOptions, install_module_zip,
    list_modules, parse_module_prop, set_module_enabled, set_module_remove, validate_module_id,
};
#[cfg(feature = "full")]
pub use options_store::{
    AURA_OPTIONS_BAK_PATH, AURA_OPTIONS_PATH, load_options, reset_options, resolve_options_path,
    save_options_atomic,
};
pub use ota_range::{
    CRAU_MAGIC, CRAU_VERSION_V2, InstallOpType, PartitionExtent, PayloadManifestSummary,
    PayloadOperation, PayloadPartitionPlan, ZipEntryRange, build_synthetic_crau_payload,
    find_zip_entry_in_tail, parse_crau_payload_header, reconstruct_partition_from_chunks,
};
#[cfg(feature = "full")]
pub use runtime_install::{
    AURA_CLI_SYMLINK_DIRS, AURA_KSU_LATE_LOAD_HOOK, AURA_RUNTIME_ASSETS_DIR, AURA_RUNTIME_BIN,
    AURA_RUNTIME_BIN_DIR, AURA_RUNTIME_BRIDGE_DEX, AURA_RUNTIME_DIR, AURA_RUNTIME_INIT_BIN,
    AURA_RUNTIME_KMI_MANIFEST, AURA_RUNTIME_SU_BIN, AURA_RUNTIME_TRIGGER_TEMPLATE,
    AURA_SERVICE_D_HOOK, AURA_TRIGGER_CONFIG_PATH, DEFAULT_TRIGGER_LABELS, RuntimeInstallConfig,
    RuntimeInstallReport, TriggerConfig, UninstallReport, ensure_stealth_trigger,
    install_module_free_runtime, install_trigger_from_template, load_trigger_config,
    provision_stealth_trigger, re_randomize_trigger, render_ksu_late_load_hook_script,
    render_service_d_hook_script, run_runtime_self_test, save_trigger_config,
    uninstall_aura_completely,
};
pub use seamless::{
    AUDIT_LOG_PATH, AuditEntry, AuditEventKind, EphemeralWifiCredentials, EphemeralWifiTicket,
    HANDOFF_SCHEMA_VERSION, HandoffPayload, OfflineJob, OfflineJobKind, OfflineQueue,
    SEAMLESS_HANDOFF_PATH, SEAMLESS_NONCE_PATH, SEAMLESS_PRIVATE_KEY_PATH,
    SEAMLESS_PUBLIC_KEY_PATH, SEAMLESS_QUEUE_PATH, SEAMLESS_STRICT_MODE_PATH, SignedHandoff,
    WifiSecurityKind, append_audit_entry, count_pending_offline_jobs, create_signed_handoff,
    create_signed_handoff_with_wifi, ensure_seamless_keypair, generate_seamless_keypair_hex,
    read_audit_entries, read_audit_summaries, read_nonce_counter, read_strict_mode,
    verify_and_consume_handoff, verify_and_consume_handoff_with_wifi,
    verify_wifi_ephemeral_binding, wipe_ephemeral_handoff_file, write_nonce_counter,
    write_strict_mode,
};
#[cfg(target_os = "linux")]
pub use session_guard::LinuxSessionProbeEnv;
pub use session_guard::{
    BootloaderState, GuardError, LATE_LOAD_MARKER_PATH, LockSignalSource, LockedBootloaderGuard,
    MockSessionEnv, POST_FS_DATA_MARKER_PATH, ProtectedOperation, SessionMode, SessionProbeEnv,
    SessionProbeReport, WritePermit,
};
#[cfg(feature = "full")]
pub use slots::{
    BCB_MISC_OFFSET, BOOT_CTRL_BYTES, BOOT_CTRL_MAGIC, BOOT_CTRL_VERSION, BootloaderControl,
    CrossSlotGuardDecision, MISC_PARTITION_CANDIDATES, SHARED_BACKING_IMAGE_PATH,
    SHARED_BACKING_STORE_DIR, SLOT_PROFILE_A_PATH, SLOT_PROFILE_B_PATH, SlotAppProfile,
    SlotDashboard, SlotFlags, SlotId, SlotInfo, SlotScope, VabMergeStatus, crc32_ieee,
    evaluate_cross_slot_bootloop, execute_slot_switch, query_slot_dashboard, read_bcb_from_misc,
    resolve_misc_partition, should_activate_module_on_slot, write_bcb_to_misc,
};
#[cfg(feature = "full")]
pub use sources::{
    MIN_AARCH64_ELF_BYTES, MIN_MAGISK_APK_BYTES, bundle_fingerprint, verify_aarch64_elf,
    verify_artifact_sha256, verify_magisk_apk,
};
pub use superkey::{
    APATCH_SUPERKEY_PATH, DEFAULT_GENERATED_SUPERKEY_LEN, MAX_SUPERKEY_LEN, MIN_SUPERKEY_LEN,
    ZeroizingSecret, generate_default_superkey, generate_superkey, mask_superkey,
    secure_delete_file, validate_superkey, write_superkey_file,
};
pub use sys::{
    CommandOutput, CommandRunner, FsOps, MockSys, RealSys, SysEnv, copy_dir_recursive,
    write_file_atomic,
};
#[cfg(feature = "full")]
pub use takeover::{
    AURA_BIN_REL, AURA_MODULE_DIR, AURA_TRIGGER_APK_REL, AURA_TRIGGER_ASSET_APK_REL,
    AURA_TRIGGER_ASSET_CERT_REL, AURA_TRIGGER_CERT_REL, CANONICAL_AURA_MODULE_ID, GateResult,
    KSU_LATE_LOAD_DIR, KSU_LATE_LOAD_HOOK_DST, KSU_LATE_LOAD_HOOK_REL, LEGACY_AURA_MODULE_DIR,
    LEGACY_AURA_MODULE_ID, SelfTestReport, TakeoverConfig, TakeoverDaemonControl, TakeoverReport,
    TakeoverState, resolve_source_trigger_apk, run_self_test, run_takeover,
};
#[cfg(feature = "full")]
pub use temp_root::detect_ksu_throne_external;
pub use temp_root::{
    EPHEMERAL_SESSION_STATE_PATH, EntryStage, EphemeralSessionState, KSUD_SEARCH_PATHS,
    MockSoftRebootExecutor, RecommendedReboot, SESAME_HANDOFF_MARKER_PATH, SesameHandoffConfig,
    SesameHandoffReport, SoftRebootExecutor, SoftRebootOutcome, SystemSoftRebootExecutor,
    TEMP_ROOT_AUDIT_LOG_PATH, TRUST_BAR_LABEL_TEMP_ROOT_LOCKED_BL, TempRootRuntimeStatus,
    evaluate_runtime_status, execute_sesame_handoff, has_ksud_binary, init_or_load_ephemeral_state,
    load_valid_ephemeral_state, perform_soft_reboot, save_ephemeral_state_atomic,
};
pub use uapi::{
    AURA_SU_AUTH_DOMAIN, AURA_SU_GENL_FAMILY, AURA_SU_KEY_PATH, AURA_SU_NONCE_LEN,
    AURA_SU_NONCE_TTL_SECS, AURA_SU_PUBKEY_PATH, AURA_SU_UAPI_VERSION, AuraSuAttr, AuraSuBootMode,
    AuraSuCmd, AuthChallengeResponse, AuthVerifyRequest, FLAG_ALL_MASK, FLAG_EXPOSE_LEGACY_SU_SHIM,
    FLAG_LANDLOCK_ENFORCE, FrpGuardState, GrantSpec, KernelInfo, KernelUapiTransport,
    MockKernelUapi, PromptConfig, PromptDecisionKind, PromptMode, ROLE_ALL_MASK, ROLE_FULL_ROOT,
    ROLE_NETWORK_GUARD, ROLE_ONE_SHOT, ROLE_SYSFS_HARDWARE, SepolicyRule, StealthConfig,
    SuPromptDecision, SuPromptRequest, TrustMode, UapiError, VfsOp, VfsRuleSpec, VfsScope,
    build_auth_signing_message, canonicalize_abs_path, sign_auth_challenge,
    validate_frp_guard_change, validate_grant_spec, validate_sepolicy_rule, validate_vfs_rule,
    verify_auth_signature,
};
#[cfg(all(feature = "full", target_os = "linux"))]
pub use uapi_linux::{NetlinkTransport, read_current_exe_sha256};
pub use uapi_netlink::{
    AURA_GRANTS_SIGN_DOMAIN, AuraSuSession, CTRL_ATTR_FAMILY_ID, CTRL_ATTR_FAMILY_NAME,
    CTRL_CMD_GETFAMILY, GENL_HDRLEN, GENL_ID_CTRL, MAX_GENL_FRAME_BYTES, NETLINK_GENERIC,
    NLA_HDRLEN, NLM_F_ACK, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NLMSG_HDRLEN, NlaEntry,
    STEALTH_FLAG_FILTER_MOUNTINFO, STEALTH_FLAG_HIDE_PROC_MODULES, STEALTH_FLAG_MASK_CMDLINE,
    compute_binary_sha256, decode_auth_challenge, decode_frp_guard, decode_kernel_info,
    decode_vfs_commit_count, encode_auth_verify, encode_ctrl_getfamily, encode_frp_guard,
    encode_genl_msg, encode_grant_spec, encode_revoke_uid, encode_sepolicy_rule,
    encode_stealth_config, encode_vfs_rule, encode_vfs_rule_del, load_or_create_su_key,
    map_netlink_errno, parse_ctrl_family_id, parse_genl_reply, sign_grants_manifest,
    signing_key_from_secret, verify_grants_manifest, verify_su_key_matches_pubkey,
    verify_su_keypair_binding,
};
#[cfg(feature = "full")]
pub use updater::{
    AURA_BOOT_STAMP_PATH, AURA_LAST_OTA_ZIP_PATH, AURA_VERSION_PATH, BootComponentStamp,
    BootUpdateStatus, GITHUB_LATEST_RELEASE_API, GITHUB_RELEASES_LIST_API, GithubReleaseSource,
    ReleaseAssetInfo, UpdateApplyReport, UpdateApplyRequest, UpdateChannel, UpdateCheckResult,
    UpdateSource, apply_self_update, check_for_update, detect_installed_aura_version,
    is_newer_version, parse_sha256sums,
};
pub use vfs_stress::{
    StressStepResult, StressTestMode, StressTestReport, apply_vfs_transaction_atomic,
    build_stress_test_modules, build_stress_vfs_rules, run_multi_module_stress_test,
};
