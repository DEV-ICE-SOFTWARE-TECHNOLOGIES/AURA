//! Thin CLI subcommands for AURA Vault / AVB2 (`aura avb`).

use std::path::{Path, PathBuf};

#[cfg(test)]
use aura_avb::AvbAlgorithm;
use aura_avb::{
    AvbKeyPair, SignedAvbFooterHook, VaultArgon2Params, VaultKeyBundle, build_otacerts_zip,
    build_self_signed_ota_x509_der, decrypt_vault_bundle, encode_pkmd, encrypt_vault_bundle,
    parse_avb_footer, rebuild_vbmeta_updating_partition, save_vault_file_atomic, verify_lock_set,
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
            "usage: aura avb <keygen|export-pkmd|patch-lock-set|verify-chain|prelock-check|unlock-prep> [options]"
                .into(),
        );
    };
    let rest = &args[1..];
    match sub {
        "keygen" => cmd_keygen(rest),
        "export-pkmd" => cmd_export_pkmd(rest),
        "patch-lock-set" => cmd_patch_lock_set(rest),
        "verify-chain" => cmd_verify_chain(rest),
        "prelock-check" => cmd_prelock_check(rest),
        "unlock-prep" => cmd_unlock_prep(rest),
        other => Err(format!("unknown `aura avb` subcommand '{other}'")),
    }
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let output = flag_value(args, "--output")
        .ok_or("usage: aura avb keygen --output <vault-keys.enc> --passphrase <pw>|--passphrase-env <VAR> [--bits 4096|2048] [--pkmd-out <pkmd.bin>] [--otacerts-out <otacerts.zip>] [--zero-key-on-device]")?;
    let passphrase = read_passphrase(args)?;
    let bits = match flag_value(args, "--bits") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| format!("invalid --bits '{raw}'"))?,
        None => 4096,
    };
    let zero_key_on_device = args.iter().any(|a| a == "--zero-key-on-device");
    let test_fast_kdf = args.iter().any(|a| a == "--fast-kdf");

    let avb_key = AvbKeyPair::generate_random(bits).map_err(|e| e.to_string())?;
    let ota_key = AvbKeyPair::generate_random(bits.min(2048)).map_err(|e| e.to_string())?;
    let pkmd = encode_pkmd(&avb_key.public_key()).map_err(|e| e.to_string())?;
    let pkmd_sha256 = aura_pkg::sha256_hex(&pkmd);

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

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    for (i, b) in salt.iter_mut().enumerate() {
        *b = pkmd_sha256.as_bytes()[i] ^ 0xA5;
    }
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = pkmd_sha256.as_bytes()[i + 16] ^ 0x5A;
    }
    let params = if test_fast_kdf {
        VaultArgon2Params::fast_for_tests()
    } else {
        VaultArgon2Params::default()
    };
    let enc = encrypt_vault_bundle(&bundle, &passphrase, salt, nonce, params)
        .map_err(|e| e.to_string())?;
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
    let self_contained = args.iter().any(|a| a == "--self-contained");

    let (key, _bundle) = load_avb_key_from_vault(&vault_path, args)?;
    let algo = key.default_algorithm();
    let pkmd = encode_pkmd(&key.public_key()).map_err(|e| e.to_string())?;
    let ib_in = std::fs::read(&ib_path).map_err(|e| format!("read {ib_path}: {e}"))?;
    let vb_in = std::fs::read(&vb_path).map_err(|e| format!("read {vb_path}: {e}"))?;
    let init_bin = std::fs::read(&init_path).map_err(|e| format!("read {init_path}: {e}"))?;
    let lkm_bin = std::fs::read(&lkm_path).map_err(|e| format!("read {lkm_path}: {e}"))?;

    let hook = SignedAvbFooterHook {
        key: &key,
        algo,
        rollback_index: 0,
        salt_override: None,
    };
    let sc = self_contained.then_some(SelfContainedPayload {
        aura_daemon_bin: None,
        trigger_template_apk: None,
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
}
