//! Empty-`/data` Cold-Start Bootstrap for self-contained AURA-SU `init_boot` images.
//!
//! Runs safely after `fastboot flashing lock` (or a factory reset that wipes `/data`):
//!   1. Ensures `/data/adb/aura`, `/data/adb/aura/bin`, `/data/adb/aura/assets` (`0700`).
//!   2. Initializes or consumes the early-init Ed25519 `su.key` handoff (`0600`) & `su.pub` (`0644`),
//!      verifying match against the kernel's pinned `pubkey_hex` when provided.
//!   3. Atomically stages `aura` + multi-call `su` (`0755`, decompressing LZ4-legacy if needed)
//!      and `AuraTrigger.apk` template (`0644`).
//!   4. Defers randomized Stealth-Icon provisioning until `sys.boot_completed == 1`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::boot_img_core::decompress_lz4_legacy;
use crate::error::{RootError, RootResult};
use crate::runtime_install::{
    AURA_RUNTIME_ASSETS_DIR, AURA_RUNTIME_BIN, AURA_RUNTIME_BIN_DIR, AURA_RUNTIME_DIR,
    AURA_RUNTIME_SU_BIN, AURA_RUNTIME_TRIGGER_TEMPLATE, AURA_TRIGGER_CONFIG_PATH, TriggerConfig,
    load_trigger_config, provision_stealth_trigger,
};
use crate::superkey::ZeroizingSecret;
use crate::sys::{SysEnv, write_file_atomic};
use crate::uapi::AURA_SU_KEY_PATH;
use crate::uapi_netlink::{
    load_or_create_su_key, signing_key_from_secret, verify_su_key_matches_pubkey,
};

pub const COLD_KEY_HANDOFF_PATH: &str = "/dev/.aura_cold_su.key";
pub const COLD_STAGE_DIR: &str = "/dev/.aura_stage";
pub const AURA_RUNTIME_PUB_PATH: &str = "/data/adb/aura/su.pub";

/// Parses the cold-start FD-holder PID from `argv[0]` formatted as `"/proc/<pid>/fd/3"`.
pub fn parse_memfd_holder_pid(argv0: &str) -> Option<u32> {
    let rest = argv0.strip_prefix("/proc/")?;
    let pid_str = rest.strip_suffix("/fd/3")?;
    let pid = pid_str.parse::<u32>().ok()?;
    (pid > 1).then_some(pid)
}

/// Configuration driving [`run_empty_data_cold_bootstrap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdStartConfig {
    pub cold_key_handoff_path: PathBuf,
    pub pinned_pubkey_hex: Option<String>,
    pub staged_daemon_bin: Option<PathBuf>,
    pub staged_trigger_template: Option<PathBuf>,
    pub boot_completed: bool,
    pub trigger_label: String,
    pub key_seed_override: Option<[u8; 32]>,
}

impl Default for ColdStartConfig {
    fn default() -> Self {
        Self {
            cold_key_handoff_path: PathBuf::from(COLD_KEY_HANDOFF_PATH),
            pinned_pubkey_hex: None,
            staged_daemon_bin: Some(PathBuf::from(COLD_STAGE_DIR).join("aura_daemon.lz4")),
            staged_trigger_template: Some(
                PathBuf::from(COLD_STAGE_DIR).join("aura_trigger_tpl.apk"),
            ),
            boot_completed: false,
            trigger_label: "AURA".to_string(),
            key_seed_override: None,
        }
    }
}

/// Summary of actions performed during an empty-`/data` cold-start pass.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ColdStartReport {
    pub dirs_created: bool,
    pub key_initialized: bool,
    pub key_consumed_from_handoff: bool,
    pub key_binding_verified: bool,
    pub daemon_staged: bool,
    pub trigger_template_staged: bool,
    pub deferred_trigger_until_boot_completed: bool,
    pub trigger_provisioned: Option<TriggerConfig>,
}

/// Executes an idempotent empty-`/data` cold-start bootstrap pass over `sys`.
pub fn run_empty_data_cold_bootstrap(
    sys: &dyn SysEnv,
    cfg: &ColdStartConfig,
) -> RootResult<ColdStartReport> {
    let mut report = ColdStartReport::default();

    // 1. Ensure `/data/adb/aura{,/bin,/assets}` exist with strict `0700` permissions.
    for dir in [
        AURA_RUNTIME_DIR,
        AURA_RUNTIME_BIN_DIR,
        AURA_RUNTIME_ASSETS_DIR,
    ] {
        let p = Path::new(dir);
        if !sys.is_dir(p) {
            report.dirs_created = true;
        }
        sys.create_dir_all(p)?;
        let _ = sys.set_permissions_mode(p, 0o700);
    }

    // 2. Initialize or verify `su.key` (`0600`) & `su.pub` (`0644`).
    let key_path = Path::new(AURA_SU_KEY_PATH);
    let pub_path = Path::new(AURA_RUNTIME_PUB_PATH);
    let pinned_clean = cfg
        .pinned_pubkey_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));

    if !sys.is_file(key_path) && sys.is_file(&cfg.cold_key_handoff_path) {
        let raw = sys.read_bytes(&cfg.cold_key_handoff_path)?;
        let secret = ZeroizingSecret::from_bytes(raw);
        let sk = signing_key_from_secret(&secret)
            .map_err(|e| RootError::Backend(format!("invalid cold-start su.key handoff: {e}")))?;
        let mut seed = sk.to_bytes();
        let pk = sk.verifying_key().to_bytes();
        if let Some(expected) = pinned_clean
            && !verify_su_key_matches_pubkey(&seed, expected)
        {
            seed.fill(0);
            return Err(RootError::Backend(
                "cold-start su.key handoff does not match kernel pinned pubkey_hex".into(),
            ));
        }
        let hex_seed = hex::encode(seed);
        seed.fill(0);
        write_file_atomic(sys, key_path, hex_seed.as_bytes(), 0o600)?;
        write_file_atomic(sys, pub_path, &pk, 0o644)?;
        // Securely erase handoff file from tmpfs after atomic persistence.
        let zeros = vec![0u8; 64];
        let _ = sys.write_bytes(&cfg.cold_key_handoff_path, &zeros);
        let _ = sys.remove_file(&cfg.cold_key_handoff_path);
        report.key_initialized = true;
        report.key_consumed_from_handoff = true;
        report.key_binding_verified = pinned_clean.is_some();
    } else if !sys.is_file(key_path) {
        let (_, pk) =
            load_or_create_su_key(sys, key_path, Some(pub_path), cfg.key_seed_override)
                .map_err(|e| RootError::Backend(format!("cold-start su.key init failed: {e}")))?;
        report.key_initialized = true;
        report.key_binding_verified =
            pinned_clean.is_some_and(|exp| hex::encode(pk).eq_ignore_ascii_case(exp));
    } else if let Ok((_, pk)) = load_or_create_su_key(sys, key_path, Some(pub_path), None) {
        report.key_binding_verified =
            pinned_clean.is_some_and(|exp| hex::encode(pk).eq_ignore_ascii_case(exp));
    }

    // 3. Stage `aura` + multi-call `su` (`0755`) if missing.
    let bin_dst = Path::new(AURA_RUNTIME_BIN);
    let su_dst = Path::new(AURA_RUNTIME_SU_BIN);
    if (!sys.is_file(bin_dst) || !sys.is_file(su_dst))
        && let Some(src) = &cfg.staged_daemon_bin
        && sys.is_file(src)
    {
        let raw = sys.read_bytes(src)?;
        let ext = src.extension().and_then(|e| e.to_str());
        let bin_bytes = if ext.is_some_and(|e| e.eq_ignore_ascii_case("lz4")) {
            decompress_lz4_legacy(&raw)?
        } else if ext.is_some_and(|e| e.eq_ignore_ascii_case("gz")) {
            use std::io::Read;
            let mut dec = flate2::read::GzDecoder::new(raw.as_slice());
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| RootError::Backend(format!("gunzip staged daemon failed: {e}")))?;
            out
        } else {
            raw
        };
        if !sys.is_file(bin_dst) {
            write_file_atomic(sys, bin_dst, &bin_bytes, 0o755)?;
        }
        if !sys.is_file(su_dst) {
            write_file_atomic(sys, su_dst, &bin_bytes, 0o755)?;
        }
        report.daemon_staged = true;
    }

    // 4. Stage `AuraTrigger.apk` template (`0644`) if missing.
    let tpl_dst = Path::new(AURA_RUNTIME_TRIGGER_TEMPLATE);
    if !sys.is_file(tpl_dst)
        && let Some(tpl_src) = &cfg.staged_trigger_template
        && sys.is_file(tpl_src)
    {
        let tpl_bytes = sys.read_bytes(tpl_src)?;
        write_file_atomic(sys, tpl_dst, &tpl_bytes, 0o644)?;
        report.trigger_template_staged = true;
    }

    // 5. Provision randomized Stealth-Icon strictly AFTER `sys.boot_completed=1`.
    if !cfg.boot_completed {
        if load_trigger_config(sys).is_none() && sys.is_file(tpl_dst) {
            report.deferred_trigger_until_boot_completed = true;
        }
    } else if !sys.is_file(Path::new(AURA_TRIGGER_CONFIG_PATH)) && sys.is_file(tpl_dst) {
        let tpl_bytes = sys.read_bytes(tpl_dst)?;
        let trig =
            provision_stealth_trigger(sys, &tpl_bytes, true, &cfg.trigger_label, true, false)?;
        report.trigger_provisioned = Some(trig);
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use aura_pkg::{TEMPLATE_TRIGGER_LABEL, TEMPLATE_TRIGGER_PACKAGE, TEMPLATE_TRIGGER_SOCKET};
    use ed25519_dalek::SigningKey;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::boot_img_core::compress_lz4_legacy;
    use crate::sys::{CommandOutput, FsOps, MockSys};

    fn minimal_trigger_apk() -> Vec<u8> {
        let strings = [
            "manifest",
            TEMPLATE_TRIGGER_PACKAGE,
            TEMPLATE_TRIGGER_LABEL,
            TEMPLATE_TRIGGER_SOCKET,
            "a.a.A",
        ];
        let mut string_data = Vec::new();
        let mut offsets = Vec::new();
        for s in strings {
            offsets.push(string_data.len() as u32);
            string_data.push(s.chars().count() as u8);
            string_data.push(s.len() as u8);
            string_data.extend_from_slice(s.as_bytes());
            string_data.push(0);
        }
        while string_data.len() % 4 != 0 {
            string_data.push(0);
        }
        let header_size = 28u32;
        let strings_start = header_size + (strings.len() as u32) * 4;
        let pool_size = strings_start + string_data.len() as u32;
        let mut pool = Vec::new();
        pool.extend_from_slice(&0x0001u16.to_le_bytes());
        pool.extend_from_slice(&(header_size as u16).to_le_bytes());
        pool.extend_from_slice(&pool_size.to_le_bytes());
        pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        pool.extend_from_slice(&(1u32 << 8).to_le_bytes());
        pool.extend_from_slice(&strings_start.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        for off in offsets {
            pool.extend_from_slice(&off.to_le_bytes());
        }
        pool.extend_from_slice(&string_data);
        let mut axml = Vec::new();
        axml.extend_from_slice(&0x0003u16.to_le_bytes());
        axml.extend_from_slice(&8u16.to_le_bytes());
        axml.extend_from_slice(&(8 + pool.len() as u32).to_le_bytes());
        axml.extend_from_slice(&pool);

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            w.start_file("AndroidManifest.xml", opts).unwrap();
            w.write_all(&axml).unwrap();
            w.start_file("classes.dex", opts).unwrap();
            w.write_all(b"dex\n039\0").unwrap();
            w.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn empty_data_cold_start_initializes_dirs_key_bins_and_defers_trigger_until_boot_completed() {
        let seed = [0x44u8; 32];
        let pk_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let daemon_raw = b"\x7fELF_COLD_START_AURA_DAEMON";
        let daemon_lz4 = compress_lz4_legacy(daemon_raw).unwrap();
        let tpl = minimal_trigger_apk();

        let sys = MockSys::new()
            .with_dir("/data/adb")
            .with_file(COLD_KEY_HANDOFF_PATH, hex::encode(seed))
            .with_file("/dev/.aura_stage/aura_daemon.lz4", daemon_lz4)
            .with_file("/dev/.aura_stage/aura_trigger_tpl.apk", tpl)
            .with_command(
                "pm",
                &["install", "-r", "/data/local/tmp/aura_trigger_install.apk"],
                CommandOutput::ok("Success\n"),
            );

        // Phase A: early init before sys.boot_completed=1
        let cfg_early = ColdStartConfig {
            pinned_pubkey_hex: Some(pk_hex.clone()),
            boot_completed: false,
            ..ColdStartConfig::default()
        };
        let rep_a = run_empty_data_cold_bootstrap(&sys, &cfg_early).unwrap();
        assert!(rep_a.dirs_created);
        assert!(rep_a.key_initialized);
        assert!(rep_a.key_consumed_from_handoff);
        assert!(rep_a.key_binding_verified);
        assert!(rep_a.daemon_staged);
        assert!(rep_a.trigger_template_staged);
        assert!(rep_a.deferred_trigger_until_boot_completed);
        assert!(rep_a.trigger_provisioned.is_none());
        assert!(!sys.exists(Path::new(COLD_KEY_HANDOFF_PATH)));
        assert_eq!(
            sys.get_permissions_mode(Path::new(AURA_RUNTIME_DIR))
                .unwrap(),
            0o700
        );
        assert_eq!(
            sys.get_permissions_mode(Path::new(AURA_SU_KEY_PATH))
                .unwrap(),
            0o600
        );
        assert_eq!(
            sys.get_permissions_mode(Path::new(AURA_RUNTIME_BIN))
                .unwrap(),
            0o755
        );
        assert_eq!(
            sys.read_bytes(Path::new(AURA_RUNTIME_BIN)).unwrap(),
            daemon_raw
        );

        // Phase B: after sys.boot_completed=1
        let cfg_booted = ColdStartConfig {
            pinned_pubkey_hex: Some(pk_hex),
            boot_completed: true,
            ..ColdStartConfig::default()
        };
        let rep_b = run_empty_data_cold_bootstrap(&sys, &cfg_booted).unwrap();
        assert!(!rep_b.key_initialized);
        assert!(rep_b.key_binding_verified);
        assert!(rep_b.trigger_provisioned.is_some());
        assert_eq!(
            sys.get_permissions_mode(Path::new(AURA_TRIGGER_CONFIG_PATH))
                .unwrap(),
            0o600
        );

        // Idempotent re-run does not re-provision trigger.
        let rep_c = run_empty_data_cold_bootstrap(&sys, &cfg_booted).unwrap();
        assert!(rep_c.trigger_provisioned.is_none());
    }

    #[test]
    fn parse_memfd_holder_pid_validates_format() {
        assert_eq!(parse_memfd_holder_pid("/proc/42/fd/3"), Some(42));
        assert_eq!(parse_memfd_holder_pid("/proc/1/fd/3"), None);
        assert_eq!(parse_memfd_holder_pid("/data/adb/aura/bin/aura"), None);
        assert_eq!(parse_memfd_holder_pid("/proc/abc/fd/3"), None);
        assert_eq!(parse_memfd_holder_pid("/proc/99/fd/4"), None);
    }
}
