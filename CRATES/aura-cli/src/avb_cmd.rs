//! Thin CLI subcommands for AURA Vault / AVB2 (`aura avb`).

use std::path::{Path, PathBuf};

#[cfg(test)]
use aura_avb::AvbAlgorithm;
use aura_avb::{
    AvbDescriptor, AvbImageKind, AvbKeyPair, DryRunFlashRequest, InactiveSlotResignRequest,
    OtaResignMode, SignedAvbFooterHook, VAULT_BACKUP_DIR, VAULT_KEYS_PATH, VAULT_MAGIC,
    VAULT_PKMD_PATH, VAULT_STATE_PATH, VaultArgon2Params, VaultHandoffManifest, VaultKeyBundle,
    VaultSetupStage, build_otacerts_zip, build_self_signed_ota_x509_der, decrypt_vault_bundle,
    encode_pkmd, encrypt_vault_bundle_random, execute_dry_run_flash, execute_dry_run_restore,
    execute_prelock_check, inspect_avb_image, load_vault_state, parse_avb_footer,
    rebuild_vbmeta_updating_partition, resign_inactive_slot_for_ota, resign_vbmeta_for_init_boot,
    restore_encrypted_vault_bundle, save_vault_file_atomic, sign_partition_hash, verify_lock_set,
    verify_partition_footer,
};
use aura_su::{
    AURAD_SOCKET_PATH, AuraSuInitBootRequest, AvbFooterStrategy, IpcRequest, IpcResponse,
    PIXEL_INIT_BOOT_BUDGET_BYTES, RealSys, SelfContainedPayload, TrustMode, ZeroizingSecret,
    patch_init_boot_aura_su_with_strategy, write_file_atomic,
};
use base64::Engine;

use crate::daemon::now_epoch_s;
use crate::ipc_client::IpcClient;

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn read_passphrase(args: &[String]) -> Result<ZeroizingSecret, String> {
    if let Some(pw) = flag_value(args, "--passphrase") {
        if pw.is_empty() {
            return Err("passphrase must not be empty".into());
        }
        return Ok(ZeroizingSecret::from_string(pw));
    }
    if let Some(var) = flag_value(args, "--passphrase-env") {
        let pw = std::env::var(&var).map_err(|_| format!("env var '{var}' is not set"))?;
        if pw.is_empty() {
            return Err(format!("env var '{var}' is empty"));
        }
        return Ok(ZeroizingSecret::from_string(pw));
    }
    Err("missing required --passphrase <pw> or --passphrase-env <VAR>".into())
}

pub fn cmd_avb(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "usage: aura avb <keygen|inspect|sign|verify|lock-plan|export-pkmd|patch-lock-set|verify-chain|dry-run-flash|dry-run-restore|prelock-check|handoff|restore-vault|unlock-prep|resign-inactive-slot> [options]"
                .into(),
        );
    };
    let rest = &args[1..];
    match sub {
        "keygen" => cmd_keygen(rest),
        "inspect" => cmd_inspect(rest),
        "sign" => cmd_sign(rest),
        "verify" | "verify-chain" => cmd_verify_chain(rest),
        "lock-plan" => cmd_lock_plan(rest),
        "export-pkmd" => cmd_export_pkmd(rest),
        "patch-lock-set" => cmd_patch_lock_set(rest),
        "dry-run-flash" => cmd_dry_run_flash(rest),
        "dry-run-restore" => cmd_dry_run_restore(rest),
        "prelock-check" => cmd_prelock_check(rest),
        "handoff" => cmd_handoff(rest),
        "restore-vault" => cmd_restore_vault(rest),
        "unlock-prep" => cmd_unlock_prep(rest),
        "resign-inactive-slot" => cmd_resign_inactive_slot(rest),
        other => Err(format!("unknown `aura avb` subcommand '{other}'")),
    }
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let out_dir = flag_value(args, "--out");
    let output_vault = flag_value(args, "--output");
    if out_dir.is_none() && output_vault.is_none() {
        return Err(
            "usage: aura avb keygen (--out <dir> | --output <vault-keys.enc> --passphrase <pw>|--passphrase-env <VAR>) [--bits 4096|2048] [--pkmd-out <pkmd.bin>] [--otacerts-out <otacerts.zip>] [--zero-key-on-device]"
                .into(),
        );
    }

    let bits = match flag_value(args, "--bits") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| format!("invalid --bits '{raw}'"))?,
        None => 4096,
    };
    let zero_key_on_device = args.iter().any(|a| a == "--zero-key-on-device");
    let test_fast_kdf = args.iter().any(|a| a == "--fast-kdf");
    let has_passphrase = args
        .iter()
        .any(|a| a == "--passphrase" || a == "--passphrase-env");

    let avb_key = AvbKeyPair::generate_random(bits).map_err(|e| e.to_string())?;
    let pkmd = encode_pkmd(&avb_key.public_key()).map_err(|e| e.to_string())?;
    let pkmd_sha256 = aura_pkg::sha256_hex(&pkmd);

    if let Some(dir_str) = out_dir {
        let dir = PathBuf::from(&dir_str);
        std::fs::create_dir_all(&dir).map_err(|e| format!("create dir {}: {e}", dir.display()))?;
        let pkmd_path = dir.join("avb_pkmd.bin");
        write_file_atomic(&RealSys, &pkmd_path, &pkmd, 0o644).map_err(|e| e.to_string())?;

        if let Some(pkmd_out) = flag_value(args, "--pkmd-out") {
            write_file_atomic(&RealSys, Path::new(&pkmd_out), &pkmd, 0o644)
                .map_err(|e| e.to_string())?;
        }

        if has_passphrase {
            let passphrase = read_passphrase(args)?;
            let ota_key = AvbKeyPair::generate_random(bits.min(2048)).map_err(|e| e.to_string())?;
            let avb_der = avb_key.to_pkcs8_der().map_err(|e| e.to_string())?;
            let ota_der = ota_key.to_pkcs8_der().map_err(|e| e.to_string())?;
            let b64 = base64::engine::general_purpose::STANDARD;
            let bundle = VaultKeyBundle {
                avb_pkcs8_der_b64: b64.encode(avb_der.as_bytes_slice()),
                ota_pkcs8_der_b64: b64.encode(ota_der.as_bytes_slice()),
                pkmd_sha256: pkmd_sha256.clone(),
                key_bits: bits as u32,
                created_epoch_s: now_epoch_s(),
                zero_key_on_device,
            };
            let params = if test_fast_kdf {
                VaultArgon2Params::fast_for_tests()
            } else {
                VaultArgon2Params::default()
            };
            let enc = encrypt_vault_bundle_random(&bundle, &passphrase, params)
                .map_err(|e| e.to_string())?;
            let vault_path = dir.join("vault-keys.enc");
            save_vault_file_atomic(&RealSys, &vault_path, &enc).map_err(|e| e.to_string())?;

            if let Some(ota_out) = flag_value(args, "--otacerts-out") {
                let cert = build_self_signed_ota_x509_der(&ota_key, "AURA Vault OTA", 1)
                    .map_err(|e| e.to_string())?;
                let otacerts =
                    build_otacerts_zip(&cert, "aura_vault").map_err(|e| e.to_string())?;
                write_file_atomic(&RealSys, Path::new(&ota_out), &otacerts, 0o644)
                    .map_err(|e| e.to_string())?;
            }

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "vault_path": vault_path,
                    "pkmd_path": pkmd_path,
                    "key_bits": bits,
                    "pkmd_len": pkmd.len(),
                    "pkmd_sha256": pkmd_sha256,
                    "zero_key_on_device": zero_key_on_device,
                }))
                .map_err(|e| e.to_string())?
            );
        } else {
            let key_path = dir.join("avb.key");
            let pem = avb_key.to_pkcs8_pem().map_err(|e| e.to_string())?;
            write_file_atomic(&RealSys, &key_path, pem.as_bytes_slice(), 0o600)
                .map_err(|e| e.to_string())?;

            if let Some(ota_out) = flag_value(args, "--otacerts-out") {
                let ota_key =
                    AvbKeyPair::generate_random(bits.min(2048)).map_err(|e| e.to_string())?;
                let cert = build_self_signed_ota_x509_der(&ota_key, "AURA Vault OTA", 1)
                    .map_err(|e| e.to_string())?;
                let otacerts =
                    build_otacerts_zip(&cert, "aura_vault").map_err(|e| e.to_string())?;
                write_file_atomic(&RealSys, Path::new(&ota_out), &otacerts, 0o644)
                    .map_err(|e| e.to_string())?;
            }

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "key_path": key_path,
                    "pkmd_path": pkmd_path,
                    "key_bits": bits,
                    "pkmd_len": pkmd.len(),
                    "pkmd_sha256": pkmd_sha256,
                }))
                .map_err(|e| e.to_string())?
            );
        }
        return Ok(());
    }

    let output = output_vault.expect("checked above");
    let passphrase = read_passphrase(args)?;
    let ota_key = AvbKeyPair::generate_random(bits.min(2048)).map_err(|e| e.to_string())?;

    let avb_der = avb_key.to_pkcs8_der().map_err(|e| e.to_string())?;
    let ota_der = ota_key.to_pkcs8_der().map_err(|e| e.to_string())?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let bundle = VaultKeyBundle {
        avb_pkcs8_der_b64: b64.encode(avb_der.as_bytes_slice()),
        ota_pkcs8_der_b64: b64.encode(ota_der.as_bytes_slice()),
        pkmd_sha256: pkmd_sha256.clone(),
        key_bits: bits as u32,
        created_epoch_s: now_epoch_s(),
        zero_key_on_device,
    };

    let params = if test_fast_kdf {
        VaultArgon2Params::fast_for_tests()
    } else {
        VaultArgon2Params::default()
    };
    let enc =
        encrypt_vault_bundle_random(&bundle, &passphrase, params).map_err(|e| e.to_string())?;
    save_vault_file_atomic(&RealSys, Path::new(&output), &enc).map_err(|e| e.to_string())?;

    if let Some(pkmd_out) = flag_value(args, "--pkmd-out") {
        write_file_atomic(&RealSys, Path::new(&pkmd_out), &pkmd, 0o644)
            .map_err(|e| e.to_string())?;
    }
    if let Some(ota_out) = flag_value(args, "--otacerts-out") {
        let cert = build_self_signed_ota_x509_der(&ota_key, "AURA Vault OTA", 1)
            .map_err(|e| e.to_string())?;
        let otacerts = build_otacerts_zip(&cert, "aura_vault").map_err(|e| e.to_string())?;
        write_file_atomic(&RealSys, Path::new(&ota_out), &otacerts, 0o644)
            .map_err(|e| e.to_string())?;
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "vault_path": output,
            "key_bits": bits,
            "pkmd_len": pkmd.len(),
            "pkmd_sha256": pkmd_sha256,
            "zero_key_on_device": zero_key_on_device,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn load_avb_key_auto(key_path: &str, args: &[String]) -> Result<AvbKeyPair, String> {
    let raw = std::fs::read(key_path).map_err(|e| format!("read {key_path}: {e}"))?;
    if raw.starts_with(VAULT_MAGIC) {
        let (key, _) = load_avb_key_from_vault(key_path, args)?;
        return Ok(key);
    }
    let secret = ZeroizingSecret::from_bytes(raw);
    AvbKeyPair::from_pkcs8_bytes(&secret).map_err(|e| e.to_string())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let image_path =
        flag_value(args, "--image").ok_or("usage: aura avb inspect --image <path> [--json]")?;
    let as_json = args.iter().any(|a| a == "--json");
    let bytes = std::fs::read(&image_path).map_err(|e| format!("read {image_path}: {e}"))?;
    let info = inspect_avb_image(&bytes).map_err(|e| e.to_string())?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let kind_label = match info.kind {
        AvbImageKind::VbMeta => "VBMeta (AVB0)",
        AvbImageKind::PartitionFooter => "Partition Footer (AVBf)",
    };
    println!("AURA AVB2 INSPECT · {kind_label}");
    println!("  File         : {image_path} ({} bytes)", info.image_bytes);
    println!("  Algorithm    : {}", info.algorithm_name);
    println!(
        "  Flags        : {:#x} ({})",
        info.header.flags,
        if info.dm_verity_enforced {
            "dm-verity ENFORCED"
        } else {
            "VERIFICATION ALTERED"
        }
    );
    println!(
        "  Rollback     : index={} location={}",
        info.header.rollback_index, info.header.rollback_index_location
    );
    println!(
        "  libavb Min   : {}.{}",
        info.header.required_libavb_version_major, info.header.required_libavb_version_minor
    );
    println!("  Release      : {}", info.header.release_string);
    if let Some(fp) = &info.pkmd_sha256 {
        println!("  Key SHA-256  : {fp}");
    }
    if let (Some(orig), Some(off), Some(sz)) = (
        info.footer_original_image_size,
        info.footer_vbmeta_offset,
        info.footer_vbmeta_size,
    ) {
        println!("  Footer       : orig_size={orig} vbmeta_offset={off} vbmeta_size={sz}");
    }
    println!("  Descriptors  : {}", info.descriptors.len());
    for (idx, desc) in info.descriptors.iter().enumerate() {
        match desc {
            AvbDescriptor::Hash(h) => println!(
                "    [{idx}] HASH          partition={} alg={} size={} flags={:#x}",
                h.partition_name, h.hash_algorithm, h.image_size, h.flags
            ),
            AvbDescriptor::ChainPartition(c) => println!(
                "    [{idx}] CHAIN         partition={} rb_loc={} key_len={} flags={:#x}",
                c.partition_name,
                c.rollback_index_location,
                c.public_key.len(),
                c.flags
            ),
            AvbDescriptor::Hashtree(ht) => println!(
                "    [{idx}] HASHTREE      partition={} alg={} image={} flags={:#x}",
                ht.partition_name, ht.hash_algorithm, ht.image_size, ht.flags
            ),
            AvbDescriptor::KernelCmdline(k) => println!(
                "    [{idx}] CMDLINE       flags={:#x} {}",
                k.flags, k.cmdline
            ),
            AvbDescriptor::Property(p) => println!(
                "    [{idx}] PROPERTY      {} = {}",
                p.key,
                String::from_utf8_lossy(&p.value)
            ),
            AvbDescriptor::Raw { tag, body } => {
                println!("    [{idx}] RAW(tag={tag}) len={}", body.len())
            }
        }
    }
    Ok(())
}

fn cmd_sign(args: &[String]) -> Result<(), String> {
    let ib_path = flag_value(args, "--init-boot")
        .ok_or("usage: aura avb sign --init-boot <path> --vbmeta <path> --key <avb.key|vault-keys.enc> --out-dir <dir> [--passphrase <pw>|--passphrase-env <VAR>] [--partition-size <bytes>] [--init <aura-init> --lkm <aura_su.ko> --pubkey <hex|cold_bootstrap> --kmi <kmi> [--slot _b] [--self-contained]]")?;
    let vb_path = flag_value(args, "--vbmeta").ok_or("missing --vbmeta <vbmeta.img>")?;
    let key_path = flag_value(args, "--key").ok_or("missing --key <avb.key|vault-keys.enc>")?;
    let out_dir = PathBuf::from(flag_value(args, "--out-dir").ok_or("missing --out-dir <dir>")?);

    let key = load_avb_key_auto(&key_path, args)?;
    let algo = key.default_algorithm();
    let pkmd = encode_pkmd(&key.public_key()).map_err(|e| e.to_string())?;
    let ib_in = std::fs::read(&ib_path).map_err(|e| format!("read {ib_path}: {e}"))?;
    let vb_in = std::fs::read(&vb_path).map_err(|e| format!("read {vb_path}: {e}"))?;
    let vb_rb = aura_avb::parse_vbmeta(&vb_in)
        .map(|v| v.header.rollback_index)
        .unwrap_or(0);
    let ib_rb = parse_avb_footer(&ib_in)
        .map(|f| f.vbmeta.header.rollback_index)
        .unwrap_or(0);
    let effective_rb = ib_rb.max(vb_rb);

    let part_size = match flag_value(args, "--partition-size") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| format!("invalid --partition-size '{raw}'"))?,
        None => ib_in.len(),
    };

    let signed_ib = if let (Some(init_path), Some(lkm_path)) =
        (flag_value(args, "--init"), flag_value(args, "--lkm"))
    {
        let pubkey_hex = flag_value(args, "--pubkey").unwrap_or_else(|| "cold_bootstrap".into());
        let kmi = flag_value(args, "--kmi").ok_or("missing --kmi <kmi> when patching init_boot")?;
        let slot = flag_value(args, "--slot").unwrap_or_else(|| "_b".into());
        let self_contained = args.iter().any(|a| a == "--self-contained")
            || pubkey_hex.eq_ignore_ascii_case("cold_bootstrap");
        let init_bin = std::fs::read(&init_path).map_err(|e| format!("read {init_path}: {e}"))?;
        let lkm_bin = std::fs::read(&lkm_path).map_err(|e| format!("read {lkm_path}: {e}"))?;
        let daemon_bin = match flag_value(args, "--daemon") {
            Some(p) => Some(std::fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
            None => None,
        };
        let trigger_apk = match flag_value(args, "--trigger") {
            Some(p) => Some(std::fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
            None => None,
        };
        let bridge_dex = match flag_value(args, "--bridge-dex") {
            Some(p) => Some(std::fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
            None => None,
        };
        let hook = SignedAvbFooterHook {
            key: &key,
            algo,
            rollback_index: effective_rb,
            salt_override: None,
        };
        let sc = (self_contained
            || daemon_bin.is_some()
            || trigger_apk.is_some()
            || bridge_dex.is_some())
        .then_some(SelfContainedPayload {
            aura_daemon_bin: daemon_bin.as_deref(),
            trigger_template_apk: trigger_apk.as_deref(),
            bridge_dex: bridge_dex.as_deref(),
            cold_start_bootstrap: true,
        });
        let patched = patch_init_boot_aura_su_with_strategy(
            &ib_in,
            &AuraSuInitBootRequest {
                aura_init_bin: &init_bin,
                aura_su_ko: &lkm_bin,
                pubkey_hex: &pubkey_hex,
                kmi: &kmi,
                trust_mode: TrustMode::AuraVault,
                slot: &slot,
                max_output_size: Some(part_size),
                skip_lkm: false,
                hooks_enable: true,
                daemon_path: None,
                self_contained: sc,
                enforce_pixel_8mb_budget: true,
            },
            AvbFooterStrategy::CustomHook(&hook),
        )
        .map_err(|e| e.to_string())?;
        patched.image_bytes
    } else {
        sign_partition_hash(
            &ib_in,
            part_size,
            "init_boot",
            &[],
            &key,
            algo,
            effective_rb,
            None,
        )
        .map_err(|e| e.to_string())?
    };

    let signed_vb =
        resign_vbmeta_for_init_boot(&vb_in, &signed_ib, &key, algo).map_err(|e| e.to_string())?;
    let report = verify_lock_set(&pkmd, &signed_vb, &signed_ib);
    if !report.passed {
        return Err(format!(
            "AVB chain verification failed before write; aborting cleanly: {report:?}"
        ));
    }

    std::fs::create_dir_all(&out_dir)
        .map_err(|e| format!("create dir {}: {e}", out_dir.display()))?;
    let ib_out = out_dir.join("init_boot_signed.img");
    let vb_out = out_dir.join("vbmeta_signed.img");
    let pkmd_out = out_dir.join("avb_pkmd.bin");
    write_file_atomic(&RealSys, &ib_out, &signed_ib, 0o644).map_err(|e| e.to_string())?;
    write_file_atomic(&RealSys, &vb_out, &signed_vb, 0o644).map_err(|e| e.to_string())?;
    write_file_atomic(&RealSys, &pkmd_out, &pkmd, 0o644).map_err(|e| e.to_string())?;

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "init_boot_signed": ib_out,
            "vbmeta_signed": vb_out,
            "avb_pkmd": pkmd_out,
            "pkmd_sha256": aura_pkg::sha256_hex(&pkmd),
            "verification": report,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_lock_plan(args: &[String]) -> Result<(), String> {
    let dir = flag_value(args, "--out-dir").unwrap_or_else(|| "<out-dir>".into());
    let as_json = args.iter().any(|a| a == "--json");
    let plan = serde_json::json!({
        "target": "Pixel 7 Pro (cheetah) — AVB Yellow (AURA Vault)",
        "warnings": [
            "NEVER disable 'OEM Unlocking' in Developer Options.",
            "Back up all personal data first: `fastboot flashing lock` wipes /data.",
            "Confirm `aura avb verify` exits 0 before flashing anything.",
            "AVB Yellow uses your custom key (SELF_SIGNED); Play Integrity STRONG is never spoofed."
        ],
        "stages": [
            {
                "stage": "0 — Verify Offline",
                "commands": [
                    format!("aura avb verify --init-boot {dir}/init_boot_signed.img --vbmeta {dir}/vbmeta_signed.img --pkmd {dir}/avb_pkmd.bin")
                ]
            },
            {
                "stage": "1 — Mandatory Unlocked Dry-Run",
                "commands": [
                    format!("fastboot flash init_boot {dir}/init_boot_signed.img"),
                    format!("fastboot flash vbmeta {dir}/vbmeta_signed.img"),
                    "fastboot reboot"
                ],
                "note": "Verify Android boots cleanly and AURA-SU works while bootloader stays UNLOCKED."
            },
            {
                "stage": "2 — Enroll Custom AVB Key",
                "commands": [
                    "fastboot reboot bootloader",
                    "fastboot erase avb_custom_key",
                    format!("fastboot flash avb_custom_key {dir}/avb_pkmd.bin")
                ]
            },
            {
                "stage": "3 — Relock to AVB Yellow",
                "commands": [
                    "fastboot flashing lock"
                ],
                "note": "Confirm on device. /data will be wiped; self-contained init_boot bootstraps AURA."
            },
            {
                "stage": "4 — Post-Lock Verification",
                "note": "Yellow warning screen matching your key fingerprint is expected. Verify verifiedbootstate=yellow, flash.locked=1, and FRP-Write-Guard active."
            }
        ]
    });
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!("AURA VAULT · AVB YELLOW SAFE RELOCK PLAN (Pixel 7 Pro / cheetah)");
    println!("WARNINGS:");
    for w in plan["warnings"].as_array().into_iter().flatten() {
        if let Some(s) = w.as_str() {
            println!("  ! {s}");
        }
    }
    for st in plan["stages"].as_array().into_iter().flatten() {
        println!("\nStage {}:", st["stage"].as_str().unwrap_or(""));
        for cmd in st["commands"].as_array().into_iter().flatten() {
            if let Some(c) = cmd.as_str() {
                println!("  $ {c}");
            }
        }
        if let Some(note) = st["note"].as_str() {
            println!("  -> {note}");
        }
    }
    Ok(())
}

fn cmd_resign_inactive_slot(args: &[String]) -> Result<(), String> {
    let key_path = flag_value(args, "--key")
        .or_else(|| flag_value(args, "--vault"))
        .ok_or("usage: aura avb resign-inactive-slot --key|--vault <path> --active-slot <_a|_b> --init <aura-init> --lkm <aura_su.ko> --pubkey <hex|cold_bootstrap> --kmi <kmi> [--block-dir /dev/block/by-name] [--vab-clean] [--dry-run] [--self-contained]")?;
    let active_slot = flag_value(args, "--active-slot").ok_or("missing --active-slot <_a|_b>")?;
    let init_path = flag_value(args, "--init").ok_or("missing --init <aura-init>")?;
    let lkm_path = flag_value(args, "--lkm").ok_or("missing --lkm <aura_su.ko>")?;
    let pubkey_hex = flag_value(args, "--pubkey").ok_or("missing --pubkey <hex|cold_bootstrap>")?;
    let kmi = flag_value(args, "--kmi").ok_or("missing --kmi <kmi>")?;
    let block_dir = flag_value(args, "--block-dir").unwrap_or_else(|| "/dev/block/by-name".into());
    let vab_merge_clean = args.iter().any(|a| a == "--vab-clean");
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let self_contained = args.iter().any(|a| a == "--self-contained")
        || pubkey_hex.eq_ignore_ascii_case("cold_bootstrap");

    let key = load_avb_key_auto(&key_path, args)?;
    let init_bin = std::fs::read(&init_path).map_err(|e| format!("read {init_path}: {e}"))?;
    let lkm_bin = std::fs::read(&lkm_path).map_err(|e| format!("read {lkm_path}: {e}"))?;
    let sc = self_contained.then_some(SelfContainedPayload {
        aura_daemon_bin: None,
        trigger_template_apk: None,
        bridge_dex: None,
        cold_start_bootstrap: true,
    });
    let report = resign_inactive_slot_for_ota(
        &RealSys,
        &InactiveSlotResignRequest {
            active_slot: &active_slot,
            vab_merge_clean,
            mode: OtaResignMode::OnDeviceVaultKey,
            block_dir: &block_dir,
            aura_init_bin: &init_bin,
            aura_su_ko: &lkm_bin,
            pubkey_hex: &pubkey_hex,
            kmi: &kmi,
            self_contained: sc,
            dry_run,
        },
        &key,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn load_avb_key_from_vault(
    vault_path: &str,
    args: &[String],
) -> Result<(AvbKeyPair, VaultKeyBundle), String> {
    let passphrase = read_passphrase(args)?;
    let enc = std::fs::read(vault_path).map_err(|e| format!("read {vault_path}: {e}"))?;
    let bundle = decrypt_vault_bundle(&enc, &passphrase).map_err(|e| e.to_string())?;
    let der = base64::engine::general_purpose::STANDARD
        .decode(&bundle.avb_pkcs8_der_b64)
        .map_err(|e| format!("decode avb key b64: {e}"))?;
    let secret = ZeroizingSecret::from_bytes(der);
    let key = AvbKeyPair::from_pkcs8_der(&secret).map_err(|e| e.to_string())?;
    Ok((key, bundle))
}

fn cmd_export_pkmd(args: &[String]) -> Result<(), String> {
    let vault = flag_value(args, "--vault")
        .ok_or("usage: aura avb export-pkmd --vault <vault-keys.enc> --output <pkmd.bin> --passphrase <pw>")?;
    let output = flag_value(args, "--output").ok_or("missing required --output <pkmd.bin>")?;
    let (key, _) = load_avb_key_from_vault(&vault, args)?;
    let pkmd = encode_pkmd(&key.public_key()).map_err(|e| e.to_string())?;
    write_file_atomic(&RealSys, Path::new(&output), &pkmd, 0o644).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "output": output,
            "key_bits": key.key_bits(),
            "pkmd_len": pkmd.len(),
            "pkmd_sha256": aura_pkg::sha256_hex(&pkmd),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_patch_lock_set(args: &[String]) -> Result<(), String> {
    let ib_path = flag_value(args, "--init-boot").ok_or("missing --init-boot <init_boot.img>")?;
    let vb_path = flag_value(args, "--vbmeta").ok_or("missing --vbmeta <vbmeta.img>")?;
    let vault_path = flag_value(args, "--vault").ok_or("missing --vault <vault-keys.enc>")?;
    let init_path = flag_value(args, "--init").ok_or("missing --init <aura-init>")?;
    let lkm_path = flag_value(args, "--lkm").ok_or("missing --lkm <aura_su.ko>")?;
    let pubkey_hex =
        flag_value(args, "--pubkey").ok_or("missing --pubkey <64hex|cold_bootstrap>")?;
    let kmi = flag_value(args, "--kmi").ok_or("missing --kmi <kmi>")?;
    let out_dir = PathBuf::from(flag_value(args, "--out-dir").ok_or("missing --out-dir <dir>")?);
    let slot = flag_value(args, "--slot").unwrap_or_else(|| "_b".into());
    let self_contained = args.iter().any(|a| a == "--self-contained")
        || pubkey_hex.eq_ignore_ascii_case("cold_bootstrap");

    let (key, _bundle) = load_avb_key_from_vault(&vault_path, args)?;
    let algo = key.default_algorithm();
    let pkmd = encode_pkmd(&key.public_key()).map_err(|e| e.to_string())?;
    let ib_in = std::fs::read(&ib_path).map_err(|e| format!("read {ib_path}: {e}"))?;
    let vb_in = std::fs::read(&vb_path).map_err(|e| format!("read {vb_path}: {e}"))?;
    let init_bin = std::fs::read(&init_path).map_err(|e| format!("read {init_path}: {e}"))?;
    let lkm_bin = std::fs::read(&lkm_path).map_err(|e| format!("read {lkm_path}: {e}"))?;

    let vb_rb = aura_avb::parse_vbmeta(&vb_in)
        .map(|v| v.header.rollback_index)
        .unwrap_or(0);
    let ib_rb = parse_avb_footer(&ib_in)
        .map(|f| f.vbmeta.header.rollback_index)
        .unwrap_or(0);
    let hook = SignedAvbFooterHook {
        key: &key,
        algo,
        rollback_index: ib_rb.max(vb_rb),
        salt_override: None,
    };
    let sc = self_contained.then_some(SelfContainedPayload {
        aura_daemon_bin: None,
        trigger_template_apk: None,
        bridge_dex: None,
        cold_start_bootstrap: true,
    });
    let patched_ib = patch_init_boot_aura_su_with_strategy(
        &ib_in,
        &AuraSuInitBootRequest {
            aura_init_bin: &init_bin,
            aura_su_ko: &lkm_bin,
            pubkey_hex: &pubkey_hex,
            kmi: &kmi,
            trust_mode: TrustMode::AuraVault,
            slot: &slot,
            max_output_size: Some(ib_in.len()),
            skip_lkm: false,
            hooks_enable: true,
            daemon_path: None,
            self_contained: sc,
            enforce_pixel_8mb_budget: true,
        },
        AvbFooterStrategy::CustomHook(&hook),
    )
    .map_err(|e| e.to_string())?;

    let (_, ib_hash_desc) =
        verify_partition_footer(&patched_ib.image_bytes, Some(&pkmd)).map_err(|e| e.to_string())?;
    let rebuilt_vb = rebuild_vbmeta_updating_partition(
        &vb_in,
        &ib_hash_desc.partition_name,
        Some(&ib_hash_desc),
        Some(&pkmd),
        &key,
        algo,
    )
    .map_err(|e| e.to_string())?;

    let report = verify_lock_set(&pkmd, &rebuilt_vb, &patched_ib.image_bytes);
    if !report.passed {
        return Err(format!("lock-set verification failed: {report:?}"));
    }

    let pkmd_out = out_dir.join("pkmd.bin");
    let vb_out = out_dir.join("vbmeta_vault.img");
    let ib_out = out_dir.join("init_boot_vault.img");
    write_file_atomic(&RealSys, &pkmd_out, &pkmd, 0o644).map_err(|e| e.to_string())?;
    write_file_atomic(&RealSys, &vb_out, &rebuilt_vb, 0o644).map_err(|e| e.to_string())?;
    write_file_atomic(&RealSys, &ib_out, &patched_ib.image_bytes, 0o644)
        .map_err(|e| e.to_string())?;

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "pkmd": pkmd_out,
            "vbmeta": vb_out,
            "init_boot": ib_out,
            "pkmd_sha256": aura_pkg::sha256_hex(&pkmd),
            "verification": report,
            "budget": patched_ib.report.budget,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_verify_chain(args: &[String]) -> Result<(), String> {
    let pkmd_path = flag_value(args, "--pkmd").ok_or("missing --pkmd <pkmd.bin>")?;
    let vb_path = flag_value(args, "--vbmeta").ok_or("missing --vbmeta <vbmeta.img>")?;
    let ib_path = flag_value(args, "--init-boot").ok_or("missing --init-boot <init_boot.img>")?;
    let pkmd = std::fs::read(&pkmd_path).map_err(|e| format!("read {pkmd_path}: {e}"))?;
    let vb = std::fs::read(&vb_path).map_err(|e| format!("read {vb_path}: {e}"))?;
    let ib = std::fs::read(&ib_path).map_err(|e| format!("read {ib_path}: {e}"))?;
    let report = verify_lock_set(&pkmd, &vb, &ib);
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    if report.passed {
        Ok(())
    } else {
        Err("AVB2 lock-set verification failed".into())
    }
}

fn cmd_prelock_check(args: &[String]) -> Result<(), String> {
    let has_offline_flags = flag_value(args, "--pkmd").is_some()
        || flag_value(args, "--vbmeta").is_some()
        || flag_value(args, "--init-boot").is_some();
    if !has_offline_flags || args.iter().any(|a| a == "--live") {
        let state_path = flag_value(args, "--state")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(VAULT_STATE_PATH));
        let block_dir =
            flag_value(args, "--block-dir").unwrap_or_else(|| "/dev/block/by-name".into());
        let boot_id = flag_value(args, "--boot-id").unwrap_or_else(|| {
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        });
        let selinux_enforcing = std::fs::read_to_string("/sys/fs/selinux/enforce")
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let oem_unlock_allowed = crate::daemon_suite::probe_oem_unlock_allowed();
        let aura_su_live = Path::new("/sys/module/aura_su").is_dir();
        #[cfg(target_os = "linux")]
        let bl_guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
        #[cfg(not(target_os = "linux"))]
        let bl_guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
        let (locked, vbs) = match bl_guard.bootloader_state() {
            aura_su::BootloaderState::Unlocked { .. } => (false, "orange".to_string()),
            aura_su::BootloaderState::Locked {
                verified_boot_state,
                ..
            } => (true, verified_boot_state.to_ascii_lowercase()),
            aura_su::BootloaderState::UnknownFailClosed { .. } => (false, String::new()),
        };
        let mut st = execute_prelock_check(
            &RealSys,
            &state_path,
            &block_dir,
            &boot_id,
            aura_su_live,
            true,
            selinux_enforcing,
            oem_unlock_allowed,
            &vbs,
            locked,
            now_epoch_s(),
        )
        .map_err(|e| e.to_string())?;
        if st.stage != VaultSetupStage::VaultLockedYellow {
            let active_slot = st.slot.as_deref().unwrap_or("_b");
            let vb_path = Path::new(&block_dir).join(format!("vbmeta{active_slot}"));
            if let Ok(vb_bytes) = std::fs::read(&vb_path) {
                let reported = crate::daemon_suite::probe_boot_vbmeta_digests(&vb_bytes);
                if let Some(ref mut detail) = st.last_prelock {
                    aura_avb::apply_boot_digest_check(detail, &vb_bytes, &reported);
                    if !detail.all_passed {
                        if st.stage == VaultSetupStage::DryRunVerified {
                            st.stage = VaultSetupStage::DryRunFlashed;
                            st.dry_run_boot_id = None;
                        }
                        aura_avb::save_vault_state_atomic(&RealSys, &state_path, &st)
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
        );
        return if st.stage == VaultSetupStage::DryRunVerified
            || st.stage == VaultSetupStage::VaultLockedYellow
        {
            Ok(())
        } else {
            Err("live prelock-check did not pass; DO NOT run fastboot flashing lock".into())
        };
    }

    let pkmd_path = flag_value(args, "--pkmd").ok_or("missing --pkmd <pkmd.bin>")?;
    let vb_path = flag_value(args, "--vbmeta").ok_or("missing --vbmeta <vbmeta.img>")?;
    let ib_path = flag_value(args, "--init-boot").ok_or("missing --init-boot <init_boot.img>")?;
    let pkmd = std::fs::read(&pkmd_path).map_err(|e| format!("read {pkmd_path}: {e}"))?;
    let vb = std::fs::read(&vb_path).map_err(|e| format!("read {vb_path}: {e}"))?;
    let ib = std::fs::read(&ib_path).map_err(|e| format!("read {ib_path}: {e}"))?;
    let report = verify_lock_set(&pkmd, &vb, &ib);
    let budget_ok = ib.len() <= PIXEL_INIT_BOOT_BUDGET_BYTES;
    let footer_ok = parse_avb_footer(&ib).is_ok();
    let passed = report.passed && budget_ok && footer_ok;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "ready_to_lock": passed,
            "init_boot_bytes": ib.len(),
            "pixel_budget_bytes": PIXEL_INIT_BOOT_BUDGET_BYTES,
            "budget_ok": budget_ok,
            "footer_ok": footer_ok,
            "chain": report,
            "mandatory_next_steps": [
                "fastboot erase avb_custom_key",
                "fastboot flash avb_custom_key pkmd.bin",
                "fastboot flash init_boot init_boot_vault.img",
                "fastboot flash vbmeta vbmeta_vault.img",
                "MANDATORY: boot Android unlocked once to verify stability BEFORE `fastboot flashing lock`",
            ]
        }))
        .map_err(|e| e.to_string())?
    );
    if passed {
        Ok(())
    } else {
        Err("prelock-check failed; DO NOT run fastboot flashing lock".into())
    }
}

fn cmd_dry_run_flash(args: &[String]) -> Result<(), String> {
    let vault_path = flag_value(args, "--vault").unwrap_or_else(|| VAULT_KEYS_PATH.into());
    let key = load_avb_key_auto(&vault_path, args)?;
    let slot = flag_value(args, "--slot").unwrap_or_else(|| aura_su::detect_active_slot(&RealSys));
    let init_path =
        flag_value(args, "--init").unwrap_or_else(|| "/data/adb/aura/bin/aura-init".into());
    let kmi = flag_value(args, "--kmi").unwrap_or_else(|| {
        std::process::Command::new("uname")
            .arg("-r")
            .output()
            .ok()
            .and_then(|o| {
                let rel = String::from_utf8_lossy(&o.stdout).trim().to_string();
                aura_su::parse_kmi_from_uname(&rel).ok().map(|k| k.kmi)
            })
            .unwrap_or_else(|| "android14-6.1".into())
    });
    let lkm_path = match flag_value(args, "--lkm") {
        Some(p) => PathBuf::from(p),
        None => crate::daemon_suite::resolve_aura_su_lkm_path(&kmi).ok_or_else(|| {
            format!("missing aura_su.ko for {kmi} under /data/adb/aura/assets/ or /data/adb/aura/")
        })?,
    };
    let pubkey_hex = flag_value(args, "--pubkey")
        .unwrap_or_else(crate::daemon_suite::resolve_existing_su_pubkey_hex);
    let block_dir = flag_value(args, "--block-dir").unwrap_or_else(|| "/dev/block/by-name".into());
    let backup_dir = flag_value(args, "--backup-dir").unwrap_or_else(|| VAULT_BACKUP_DIR.into());
    let state_path = flag_value(args, "--state")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(VAULT_STATE_PATH));
    let pkmd_path = flag_value(args, "--pkmd-out")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(VAULT_PKMD_PATH));
    let self_contained = args.iter().any(|a| a == "--self-contained")
        || pubkey_hex.eq_ignore_ascii_case("cold_bootstrap");

    let init_bin = std::fs::read(&init_path).map_err(|e| format!("read {init_path}: {e}"))?;
    let lkm_bin =
        std::fs::read(&lkm_path).map_err(|e| format!("read {}: {e}", lkm_path.display()))?;
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    #[cfg(target_os = "linux")]
    let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
    #[cfg(not(target_os = "linux"))]
    let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
    let sc = self_contained.then_some(SelfContainedPayload {
        aura_daemon_bin: None,
        trigger_template_apk: None,
        bridge_dex: None,
        cold_start_bootstrap: true,
    });
    let st = execute_dry_run_flash(
        &RealSys,
        &guard,
        &DryRunFlashRequest {
            slot: &slot,
            block_dir: &block_dir,
            backup_dir: &backup_dir,
            state_path: &state_path,
            pkmd_path: &pkmd_path,
            aura_init_bin: &init_bin,
            aura_su_ko: &lkm_bin,
            pubkey_hex: &pubkey_hex,
            kmi: &kmi,
            self_contained: sc,
            epoch_s: now_epoch_s(),
        },
        &key,
        &boot_id,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_dry_run_restore(args: &[String]) -> Result<(), String> {
    let block_dir = flag_value(args, "--block-dir").unwrap_or_else(|| "/dev/block/by-name".into());
    let state_path = flag_value(args, "--state")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(VAULT_STATE_PATH));
    #[cfg(target_os = "linux")]
    let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
    #[cfg(not(target_os = "linux"))]
    let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
    let st = execute_dry_run_restore(&RealSys, &guard, &block_dir, &state_path, now_epoch_s())
        .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_handoff(args: &[String]) -> Result<(), String> {
    let state_path = flag_value(args, "--state")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(VAULT_STATE_PATH));
    let pkmd_path = flag_value(args, "--pkmd")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(VAULT_PKMD_PATH));
    let vault_path = flag_value(args, "--vault")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(VAULT_KEYS_PATH));
    let as_json = args.iter().any(|a| a == "--json");

    let st = load_vault_state(&RealSys, &state_path);
    let pkmd =
        std::fs::read(&pkmd_path).map_err(|e| format!("read {}: {e}", pkmd_path.display()))?;
    let enc_vault = std::fs::read(&vault_path).ok();
    let device = flag_value(args, "--device").unwrap_or_else(|| {
        std::process::Command::new("getprop")
            .arg("ro.product.device")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into())
    });
    let slot = flag_value(args, "--slot")
        .or_else(|| st.slot.clone())
        .unwrap_or_else(|| aura_su::detect_active_slot(&RealSys));
    #[cfg(target_os = "linux")]
    let bl_guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
    #[cfg(not(target_os = "linux"))]
    let bl_guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
    let vbs = match bl_guard.bootloader_state() {
        aura_su::BootloaderState::Unlocked { .. } => "orange".to_string(),
        aura_su::BootloaderState::Locked {
            verified_boot_state,
            ..
        } => verified_boot_state.to_ascii_lowercase(),
        aura_su::BootloaderState::UnknownFailClosed { .. } => "unknown".to_string(),
    };
    let oem_unlock_allowed = crate::daemon_suite::probe_oem_unlock_allowed();
    let dry_run_verified = st.stage == VaultSetupStage::DryRunVerified;
    let chain_verified = st.last_prelock.as_ref().is_some_and(|p| p.all_passed);

    let manifest = VaultHandoffManifest::build(
        device,
        slot,
        vbs,
        oem_unlock_allowed,
        dry_run_verified,
        st.dry_run_boot_id,
        &pkmd,
        enc_vault.as_deref(),
        chain_verified,
    )
    .map_err(|e| e.to_string())?;
    manifest.verify_integrity().map_err(|e| e.to_string())?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string(&manifest).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?
        );
    }
    Ok(())
}

fn cmd_restore_vault(args: &[String]) -> Result<(), String> {
    let input = flag_value(args, "--in")
        .ok_or("usage: aura avb restore-vault --in <vault-keys.enc> [--expected-sha256 <hex>] [--out </data/adb/aura/vault-keys.enc>]")?;
    let expected = flag_value(args, "--expected-sha256");
    let out = flag_value(args, "--out").unwrap_or_else(|| VAULT_KEYS_PATH.into());
    let bytes = std::fs::read(&input).map_err(|e| format!("read {input}: {e}"))?;
    let sha =
        restore_encrypted_vault_bundle(&RealSys, &bytes, expected.as_deref(), Path::new(&out))
            .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "restored": true,
            "path": out,
            "sha256": sha,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_unlock_prep(args: &[String]) -> Result<(), String> {
    let confirmed = args.iter().any(|a| a == "--hardware-gate-confirmed");
    if !confirmed {
        return Err(
            "PHYSICAL_GATE_REQUIRED: disabling FRP-Write-Guard for unlock-prep requires --hardware-gate-confirmed (physical evdev Vol+ confirmation)".into(),
        );
    }
    let socket = flag_value(args, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(AURAD_SOCKET_PATH));
    let client = IpcClient::new(socket);
    match client.send(IpcRequest::UapiFrpGuardSet {
        enabled: false,
        hardware_gate_confirmed: true,
    })? {
        IpcResponse::Ok { data } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        IpcResponse::Err { code, message, .. } => Err(format!("{code}: {message}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aura_avb::{AvbDescriptor, HashDescriptor, VbMetaBuildOptions, build_signed_vbmeta};
    use aura_su::{CpioEntry, build_synthetic_boot_image_v4};

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn unlock_prep_refuses_without_hardware_gate() {
        let err = cmd_unlock_prep(&[]).unwrap_err();
        assert!(err.contains("PHYSICAL_GATE_REQUIRED"));
    }

    #[test]
    fn avb_cli_end_to_end_keygen_patch_verify_and_prelock_check() {
        let dir = std::env::temp_dir().join(format!("aura_avb_cli_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let vault = dir.join("vault-keys.enc");
        let pkmd = dir.join("pkmd.bin");
        let otacerts = dir.join("otacerts.zip");
        cmd_avb(&s(&[
            "keygen",
            "--output",
            vault.to_str().unwrap(),
            "--passphrase",
            "TestVaultPw#9",
            "--bits",
            "2048",
            "--fast-kdf",
            "--pkmd-out",
            pkmd.to_str().unwrap(),
            "--otacerts-out",
            otacerts.to_str().unwrap(),
        ]))
        .unwrap();
        assert!(vault.is_file());
        assert!(pkmd.is_file());
        assert!(otacerts.is_file());

        let exported_pkmd = dir.join("exported.pkmd");
        cmd_avb(&s(&[
            "export-pkmd",
            "--vault",
            vault.to_str().unwrap(),
            "--output",
            exported_pkmd.to_str().unwrap(),
            "--passphrase",
            "TestVaultPw#9",
        ]))
        .unwrap();
        assert_eq!(
            std::fs::read(&pkmd).unwrap(),
            std::fs::read(&exported_pkmd).unwrap()
        );

        let stock_ib_raw = build_synthetic_boot_image_v4(
            &[],
            &[CpioEntry::new("init", 0o100755, b"STOCK_INIT".to_vec())],
        );
        let stock_ib = aura_su::boot_img_core::append_unsigned_avb_hash_footer(
            &stock_ib_raw,
            64 * 1024,
            "init_boot",
            &[],
        )
        .unwrap();
        let stock_key = AvbKeyPair::generate_with_seed(2048, [0x99u8; 32]).unwrap();
        let stock_vb = build_signed_vbmeta(
            &[AvbDescriptor::Hash(HashDescriptor {
                image_size: stock_ib_raw.len() as u64,
                hash_algorithm: "sha256".into(),
                flags: 0,
                partition_name: "init_boot".into(),
                salt: vec![1; 32],
                digest: vec![2; 32],
            })],
            &stock_key,
            AvbAlgorithm::Sha256Rsa2048,
            &VbMetaBuildOptions::default(),
        )
        .unwrap();

        let ib_in = dir.join("init_boot_in.img");
        let vb_in = dir.join("vbmeta_in.img");
        let init_bin = dir.join("aura-init");
        let lkm_bin = dir.join("aura_su.ko");
        let out_dir = dir.join("out");
        std::fs::write(&ib_in, stock_ib).unwrap();
        std::fs::write(&vb_in, stock_vb).unwrap();
        std::fs::write(&init_bin, b"AURA_INIT").unwrap();
        std::fs::write(&lkm_bin, b"AURA_KO").unwrap();

        cmd_avb(&s(&[
            "patch-lock-set",
            "--init-boot",
            ib_in.to_str().unwrap(),
            "--vbmeta",
            vb_in.to_str().unwrap(),
            "--vault",
            vault.to_str().unwrap(),
            "--init",
            init_bin.to_str().unwrap(),
            "--lkm",
            lkm_bin.to_str().unwrap(),
            "--pubkey",
            "cold_bootstrap",
            "--kmi",
            "android14-6.1",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--self-contained",
            "--passphrase",
            "TestVaultPw#9",
        ]))
        .unwrap();

        let out_pk = out_dir.join("pkmd.bin");
        let out_vb = out_dir.join("vbmeta_vault.img");
        let out_ib = out_dir.join("init_boot_vault.img");
        cmd_avb(&s(&[
            "verify-chain",
            "--pkmd",
            out_pk.to_str().unwrap(),
            "--vbmeta",
            out_vb.to_str().unwrap(),
            "--init-boot",
            out_ib.to_str().unwrap(),
        ]))
        .unwrap();
        cmd_avb(&s(&[
            "prelock-check",
            "--pkmd",
            out_pk.to_str().unwrap(),
            "--vbmeta",
            out_vb.to_str().unwrap(),
            "--init-boot",
            out_ib.to_str().unwrap(),
        ]))
        .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn avb_cli_keygen_out_dir_inspect_sign_verify_and_lock_plan() {
        let dir = std::env::temp_dir().join(format!("aura_avb_cli_sign_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let key_dir = dir.join("keys");
        cmd_avb(&s(&[
            "keygen",
            "--out",
            key_dir.to_str().unwrap(),
            "--bits",
            "2048",
        ]))
        .unwrap();
        let key_file = key_dir.join("avb.key");
        let pkmd_file = key_dir.join("avb_pkmd.bin");
        assert!(key_file.is_file());
        assert!(pkmd_file.is_file());

        let stock_ib_raw = build_synthetic_boot_image_v4(
            &[],
            &[CpioEntry::new("init", 0o100755, b"STOCK_INIT".to_vec())],
        );
        let stock_key = AvbKeyPair::generate_with_seed(2048, [0x88u8; 32]).unwrap();
        let stock_ib = sign_partition_hash(
            &stock_ib_raw,
            64 * 1024,
            "init_boot",
            &[],
            &stock_key,
            AvbAlgorithm::Sha256Rsa2048,
            0,
            None,
        )
        .unwrap();
        let stock_vb = build_signed_vbmeta(
            &[AvbDescriptor::Hash(HashDescriptor {
                image_size: stock_ib_raw.len() as u64,
                hash_algorithm: "sha256".into(),
                flags: 0,
                partition_name: "init_boot".into(),
                salt: vec![1; 32],
                digest: vec![2; 32],
            })],
            &stock_key,
            AvbAlgorithm::Sha256Rsa2048,
            &VbMetaBuildOptions::default(),
        )
        .unwrap();

        let ib_in = dir.join("stock_ib.img");
        let vb_in = dir.join("stock_vb.img");
        let signed_dir = dir.join("signed");
        std::fs::write(&ib_in, stock_ib).unwrap();
        std::fs::write(&vb_in, stock_vb).unwrap();

        cmd_avb(&s(&["inspect", "--image", ib_in.to_str().unwrap()])).unwrap();
        cmd_avb(&s(&[
            "inspect",
            "--image",
            vb_in.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();

        cmd_avb(&s(&[
            "sign",
            "--init-boot",
            ib_in.to_str().unwrap(),
            "--vbmeta",
            vb_in.to_str().unwrap(),
            "--key",
            key_file.to_str().unwrap(),
            "--out-dir",
            signed_dir.to_str().unwrap(),
        ]))
        .unwrap();

        let ib_signed = signed_dir.join("init_boot_signed.img");
        let vb_signed = signed_dir.join("vbmeta_signed.img");
        let pkmd_signed = signed_dir.join("avb_pkmd.bin");
        cmd_avb(&s(&[
            "verify",
            "--init-boot",
            ib_signed.to_str().unwrap(),
            "--vbmeta",
            vb_signed.to_str().unwrap(),
            "--pkmd",
            pkmd_signed.to_str().unwrap(),
        ]))
        .unwrap();
        cmd_avb(&s(&[
            "lock-plan",
            "--out-dir",
            signed_dir.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();

        // Tampered signed init_boot must fail verify.
        let mut tampered = std::fs::read(&ib_signed).unwrap();
        tampered[24] ^= 0xFF;
        std::fs::write(&ib_signed, tampered).unwrap();
        assert!(
            cmd_avb(&s(&[
                "verify",
                "--init-boot",
                ib_signed.to_str().unwrap(),
                "--vbmeta",
                vb_signed.to_str().unwrap(),
                "--pkmd",
                pkmd_signed.to_str().unwrap(),
            ]))
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn avb_cli_handoff_and_restore_vault_enforce_encryption() {
        let dir = std::env::temp_dir().join(format!("aura_avb_handoff_cli_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let kp = AvbKeyPair::generate_with_seed(2048, [0x71u8; 32]).unwrap();
        let pkmd = encode_pkmd(&kp.public_key()).unwrap();
        let pkmd_path = dir.join("avb_pkmd.bin");
        let state_path = dir.join("vault-state.json");
        let vault_path = dir.join("vault-keys.enc");
        std::fs::write(&pkmd_path, &pkmd).unwrap();

        // Plaintext vault payload must be rejected by restore-vault and handoff.
        let plain = dir.join("plain.key");
        std::fs::write(&plain, b"-----BEGIN PRIVATE KEY-----").unwrap();
        assert!(
            cmd_avb(&s(&[
                "restore-vault",
                "--in",
                plain.to_str().unwrap(),
                "--out",
                vault_path.to_str().unwrap(),
            ]))
            .is_err()
        );

        let mut enc = VAULT_MAGIC.to_vec();
        enc.extend_from_slice(&[0x55u8; 80]);
        let enc_in = dir.join("enc_in.enc");
        std::fs::write(&enc_in, &enc).unwrap();
        let sha = aura_pkg::sha256_hex(&enc);
        cmd_avb(&s(&[
            "restore-vault",
            "--in",
            enc_in.to_str().unwrap(),
            "--expected-sha256",
            &sha,
            "--out",
            vault_path.to_str().unwrap(),
        ]))
        .unwrap();

        cmd_avb(&s(&[
            "handoff",
            "--json",
            "--state",
            state_path.to_str().unwrap(),
            "--pkmd",
            pkmd_path.to_str().unwrap(),
            "--vault",
            vault_path.to_str().unwrap(),
            "--device",
            "cheetah",
            "--slot",
            "_b",
        ]))
        .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
