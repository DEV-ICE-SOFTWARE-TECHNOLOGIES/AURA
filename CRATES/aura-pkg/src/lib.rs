#![forbid(unsafe_code)]

//! AURA Package & Cryptography Engine — Pure-Rust ZIP inspection, packaging, SHA-256, Ed25519 & Installer.

#[cfg(feature = "apk-signer")]
pub mod apk_stealth;
#[cfg(feature = "archive")]
pub mod archive;
pub mod chunks;
pub mod deploy;
pub mod gapps_gates;
#[cfg(feature = "archive")]
pub mod installer;
#[cfg(feature = "archive")]
pub mod lazy_payload;
pub mod module_v3;
pub mod registry_validate;
pub mod resolver;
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
#[cfg(feature = "net")]
pub use chunks::download_verified_chunk;
pub use chunks::{
    CatalogChunkEntry, ChunkCatalog, ChunkCompression, ChunkError, ChunkExtractReport, ChunkSink,
    MemoryChunkSink, build_tar_bytes, build_tar_lz4_chunk, detect_compression, extract_tar_stream,
    validate_safe_chunk_path, validate_safe_symlink_target, verify_and_extract_chunk,
    verify_and_parse_catalog, write_chunk_to_dir,
};
pub use deploy::{
    DeployError, DeployPlan, DeployReport, DeployRoots, build_dry_run_plan, execute_chunked_deploy,
    generate_addon_d_v2,
};
pub use gapps_gates::{
    slice_privapp_permissions_xml, verify_apk_has_classes_dex, verify_elf64_dt_needed,
    verify_uses_library_deps,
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
pub use verify::{VerifyError, sha256_hex, sign_ed25519, verify_ed25519, verify_sha256};
