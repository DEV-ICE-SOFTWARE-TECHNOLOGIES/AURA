#![forbid(unsafe_code)]

//! AURA Package & Cryptography Engine — Pure-Rust ZIP inspection, packaging, SHA-256, Ed25519 & Installer.

#[cfg(feature = "apk-signer")]
pub mod apk_stealth;
#[cfg(feature = "archive")]
pub mod archive;
pub mod chunks;
pub mod deploy;
pub mod device_compat;
pub mod dios_manifest;
pub mod gapps_bridge;
pub mod gapps_gates;
pub mod hub_dios;
#[cfg(feature = "archive")]
pub mod installer;
#[cfg(feature = "archive")]
pub mod lazy_payload;
pub mod module_v3;
pub mod registry_validate;
pub mod resolver;
#[cfg(not(target_arch = "wasm32"))]
pub mod stream_flash;
pub mod verify;

#[cfg(feature = "apk-signer")]
pub use apk_stealth::{
    ApkStealthError, RepackTriggerRequest, RepackTriggerResult, TEMPLATE_TRIGGER_LABEL,
    TEMPLATE_TRIGGER_PACKAGE, TEMPLATE_TRIGGER_SOCKET, generate_random_package_name,
    generate_random_socket_name, patch_axml_strings, repack_and_sign_trigger_apk, sign_apk_v2,
    verify_apk_v2_signature,
};
#[cfg(feature = "archive")]
pub use archive::{ArchiveError, PackageArchive};
pub use chunks::{
    CatalogChunkEntry, ChunkCatalog, ChunkCompression, ChunkError, ChunkExtractReport, ChunkSink,
    MemoryChunkSink, build_tar_bytes, build_tar_lz4_chunk, detect_compression, extract_tar_stream,
    validate_safe_chunk_path, validate_safe_symlink_target, verify_and_extract_chunk,
    verify_and_parse_catalog, write_chunk_to_dir,
};
#[cfg(feature = "net")]
pub use chunks::{download_verified_chunk, fetch_https_bytes};
pub use deploy::{
    DeployError, DeployPlan, DeployReport, DeployRoots, build_dry_run_plan, execute_chunked_deploy,
    generate_addon_d_v2,
};
pub use device_compat::{
    DIOS_DEVICES_INDEX_DOMAIN, DIOS_MANIFEST_DOMAIN, DeviceCompatError, DiosDeviceEntry,
    DiosDevicesIndex, DiosPayloadChunk, DiosReleaseLatest, GappsUpstreamRef, HardwareIdentity,
    match_device_in_index, sign_domain_ed25519, verify_and_parse_devices_index,
    verify_device_against_manifest, verify_domain_ed25519,
};
pub use dios_manifest::{
    DiosAddonsSection, DiosAuraSuSection, DiosCompatSection, DiosGappsAddonSection, DiosGappsMode,
    DiosManifestError, DiosPackageManifest, DiosPayloadEntry, FirmwareBaseCheckReport,
    FirmwareBaseStatus, check_firmware_base_compatibility, parse_dios_manifest,
    verify_and_parse_dios_manifest,
};
pub use gapps_bridge::{
    GappsBridgeError, GappsCatalogProvider, GappsProfilePreset, GappsSourceTier,
    ResolvedGappsSource, compute_chunks_size, glob_matches_filename, resolve_gapps_source,
    select_chunks_for_profile,
};
#[cfg(feature = "archive")]
pub use gapps_bridge::{
    LocalZipGappsProvider, MergeOfflineOptions, MergeOfflineReport, merge_offline_dios_bundle,
};
pub use gapps_gates::{
    slice_privapp_permissions_xml, verify_apk_has_classes_dex, verify_elf64_dt_needed,
    verify_uses_library_deps,
};
#[cfg(feature = "net")]
pub use hub_dios::fetch_and_evaluate_dios_hub;
pub use hub_dios::{
    DIOS_RELEASES_INDEX_SIG_URL, DIOS_RELEASES_INDEX_URL, DIOS_RELEASES_PUBKEY_HEX,
    DIOS_RELEASES_REPO, DiosHubFilterOutcome, DiosHubOffer, DiosLaunchRoute,
    evaluate_dios_hub_index, evaluate_dios_hub_index_pinned, filter_dios_hub_offer,
    select_dios_launch_route,
};
#[cfg(feature = "archive")]
pub use installer::{
    PackCiOptions, PackCiReport, PackProfile, execute_live_package_install,
    generate_host_handoff_customize_sh, generate_host_handoff_update_binary, inspect_zip_package,
    pack_directory_ci, pack_directory_to_zip,
};
#[cfg(feature = "archive")]
pub use lazy_payload::{
    ExtractedEntryReport, KMI_POOL_MANIFEST_ENTRY, PayloadBundleKind, SetupZipInventory,
    inspect_setup_zip, stream_extract_aura_su_lkm, stream_extract_zip_entry,
};
pub use module_v3::{
    CompatV3, LegacyConversionMeta, LegacyConversionResult, LegacySourceKind,
    MODULE_SCHEMA_VERSION_V3, ModuleManifestV3, ModuleV3Error, PACKAGE_KIND_SYSTEMLESS_MODULE,
    PropsSection, RroOverlayManifest, RroSection, SepolicySection, SlotScopeV3, TuningSection,
    VfsConflict, VfsRuleManifest, VfsRuleOp, VfsSection, VfsVisibilityScope, convert_legacy_module,
    detect_vfs_conflicts,
};
pub use registry_validate::{
    ALLOWED_HUB_TEMPLATES, ALLOWED_STARTER_KINDS, RegistryJsonDocument, RegistryJsonEntry,
    RegistryValidationError, RegistryValidationReport, StarterCatalogDocument, StarterCatalogEntry,
    validate_registry_pair, validate_starter_catalog,
};
pub use resolver::{
    DeviceStorageState, InstallStrategy, PartitionBudget, PartitionFsKind, ResolutionReport,
    apply_selection_change, detect_dependency_cycles, resolve_plan,
};
#[cfg(not(target_arch = "wasm32"))]
pub use stream_flash::{
    DiosFlashReport, DiosSuReattachAction, StreamChunkMetrics, StreamFlashError,
    execute_dios_atomic_flash, stream_verify_and_decompress_zstd,
};
pub use verify::{VerifyError, sha256_hex, sign_ed25519, verify_ed25519, verify_sha256};
