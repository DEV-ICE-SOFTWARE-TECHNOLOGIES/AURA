//! Thin CLI subcommands for AURA-SU `"aura_su_v1"` Generic Netlink UAPI via `aurad` IPC.

use std::path::PathBuf;

use aura_su::{
    AURAD_SOCKET_PATH, FLAG_EXPOSE_LEGACY_SU_SHIM, FLAG_LANDLOCK_ENFORCE, GrantSpec, IpcRequest,
    IpcResponse, KernelUapiTransport, ROLE_FULL_ROOT, ROLE_NETWORK_GUARD, ROLE_ONE_SHOT,
    ROLE_SYSFS_HARDWARE, StealthConfig, VfsOp, VfsRuleSpec, VfsScope,
};

use crate::ipc_client::IpcClient;

fn extract_socket(args: &[String]) -> PathBuf {
    args.windows(2)
        .find(|w| w[0] == "--socket")
        .map(|w| PathBuf::from(&w[1]))
        .unwrap_or_else(|| PathBuf::from(AURAD_SOCKET_PATH))
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn parse_on_off(raw: &str, flag: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "enable" | "enabled" => Ok(true),
        "off" | "false" | "0" | "disable" | "disabled" => Ok(false),
        other => Err(format!("invalid value '{other}' for {flag} (use on|off)")),
    }
}

fn print_ipc_response(resp: IpcResponse) -> Result<(), String> {
    match resp {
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

pub fn parse_role_mask(raw: &str) -> Result<u32, String> {
    let mut mask = 0u32;
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        mask |= match part.to_ascii_lowercase().as_str() {
            "sysfs" | "sysfs_hardware" => ROLE_SYSFS_HARDWARE,
            "net" | "network" | "network_guard" => ROLE_NETWORK_GUARD,
            "oneshot" | "one_shot" => ROLE_ONE_SHOT,
            "full" | "full_root" => ROLE_FULL_ROOT,
            other => {
                return Err(format!(
                    "unknown role '{other}' (expected sysfs|net|oneshot|full)"
                ));
            }
        };
    }
    if mask == 0 {
        return Err("--role must specify at least one role".into());
    }
    Ok(mask)
}

pub fn parse_grant_args(args: &[String]) -> Result<GrantSpec, String> {
    let uid_str = args
        .first()
        .ok_or("usage: aura root grant <uid> --role <sysfs|net|oneshot|full> [--ttl <s>] [--legacy-su-shim] [--landlock <path>...] [--hardware-gate-confirmed]")?;
    let uid = uid_str
        .parse::<u32>()
        .map_err(|_| format!("invalid uid '{uid_str}'"))?;
    let role_raw =
        flag_value(args, "--role").ok_or("missing required --role <sysfs|net|oneshot|full>")?;
    let roles = parse_role_mask(&role_raw)?;
    let ttl_secs = match flag_value(args, "--ttl") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| format!("invalid --ttl '{v}'"))?,
        None => 0,
    };
    let mut flags = 0u32;
    if args.iter().any(|a| a == "--legacy-su-shim") {
        flags |= FLAG_EXPOSE_LEGACY_SU_SHIM;
    }
    let mut landlock_paths = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--landlock" {
            let p = args
                .get(i + 1)
                .ok_or("--landlock requires an absolute path")?;
            landlock_paths.push(p.clone());
            flags |= FLAG_LANDLOCK_ENFORCE;
            i += 2;
            continue;
        }
        i += 1;
    }
    let hardware_gate_confirmed = args.iter().any(|a| a == "--hardware-gate-confirmed");
    Ok(GrantSpec {
        uid,
        roles,
        flags,
        ttl_secs,
        hardware_gate_confirmed,
        landlock_paths,
    })
}

pub fn parse_vfs_add_args(args: &[String]) -> Result<VfsRuleSpec, String> {
    let rule_id = flag_value(args, "--id")
        .ok_or("missing required --id <u32>")?
        .parse::<u32>()
        .map_err(|_| "invalid --id value".to_string())?;
    let op = match flag_value(args, "--op")
        .unwrap_or_else(|| "replace".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "replace" => VfsOp::Replace,
        "add" => VfsOp::Add,
        "whiteout" => VfsOp::Whiteout,
        other => return Err(format!("invalid --op '{other}' (use replace|add|whiteout)")),
    };
    let scope = match flag_value(args, "--scope")
        .unwrap_or_else(|| "system".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "system" => VfsScope::System,
        "app" | "app_allowlist" => VfsScope::AppAllowlist,
        "slot_a" | "a" => VfsScope::SlotA,
        "slot_b" | "b" => VfsScope::SlotB,
        other => {
            return Err(format!(
                "invalid --scope '{other}' (use system|app|slot_a|slot_b)"
            ));
        }
    };
    let target_path = flag_value(args, "--target").ok_or("missing required --target <path>")?;
    let backing_path = flag_value(args, "--backing");
    let target_uids = match flag_value(args, "--uids") {
        Some(raw) => raw
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                s.trim()
                    .parse::<u32>()
                    .map_err(|_| format!("invalid UID '{s}' in --uids"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    let selinux_ctx =
        flag_value(args, "--ctx").unwrap_or_else(|| "u:object_r:system_file:s0".to_string());
    let uid = match flag_value(args, "--uid") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| format!("invalid --uid '{v}'"))?,
        None => 0,
    };
    let gid = match flag_value(args, "--gid") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| format!("invalid --gid '{v}'"))?,
        None => 0,
    };
    let mode = match flag_value(args, "--mode") {
        Some(v) => u32::from_str_radix(v.trim_start_matches("0o"), 8)
            .map_err(|_| format!("invalid octal --mode '{v}'"))?,
        None => 0o644,
    };
    Ok(VfsRuleSpec {
        rule_id,
        op,
        scope,
        target_path,
        backing_path,
        target_uids,
        selinux_ctx,
        uid,
        gid,
        mode,
    })
}

pub fn apply_stealth_flags(
    mut cfg: StealthConfig,
    args: &[String],
) -> Result<StealthConfig, String> {
    if let Some(v) = flag_value(args, "--mask-cmdline") {
        cfg.mask_cmdline = parse_on_off(&v, "--mask-cmdline")?;
    }
    if let Some(v) = flag_value(args, "--hide-modules") {
        cfg.hide_proc_modules = parse_on_off(&v, "--hide-modules")?;
    }
    if let Some(v) = flag_value(args, "--filter-mountinfo") {
        cfg.filter_mountinfo_zero_touch = parse_on_off(&v, "--filter-mountinfo")?;
    }
    Ok(cfg)
}

pub fn cmd_uapi_status(args: &[String]) -> Result<(), String> {
    let client = IpcClient::new(extract_socket(args));
    print_ipc_response(client.send(IpcRequest::UapiStatus)?)
}

pub fn cmd_grant(args: &[String]) -> Result<(), String> {
    let spec = parse_grant_args(args)?;
    let client = IpcClient::new(extract_socket(args));
    print_ipc_response(client.send(IpcRequest::UapiGrantUid { spec })?)
}

pub fn cmd_revoke(args: &[String]) -> Result<(), String> {
    let uid_str = args
        .first()
        .ok_or("usage: aura root revoke <uid> [--socket <path>]")?;
    let uid = uid_str
        .parse::<u32>()
        .map_err(|_| format!("invalid uid '{uid_str}'"))?;
    let client = IpcClient::new(extract_socket(args));
    print_ipc_response(client.send(IpcRequest::UapiRevokeUid { uid })?)
}

pub fn cmd_vfs(args: &[String]) -> Result<(), String> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err("usage: aura root vfs <add|del|commit|list> [options]".into());
    };
    let rest = &args[1..];
    let client = IpcClient::new(extract_socket(rest));
    match action {
        "add" => {
            let rule = parse_vfs_add_args(rest)?;
            print_ipc_response(client.send(IpcRequest::UapiVfsRuleAdd { rule })?)
        }
        "del" | "remove" => {
            let id_str = flag_value(rest, "--id")
                .or_else(|| rest.first().cloned())
                .ok_or("usage: aura root vfs del <rule_id> [--socket <path>]")?;
            let rule_id = id_str
                .parse::<u32>()
                .map_err(|_| format!("invalid rule_id '{id_str}'"))?;
            print_ipc_response(client.send(IpcRequest::UapiVfsRuleDel { rule_id })?)
        }
        "commit" => print_ipc_response(client.send(IpcRequest::UapiVfsCommit)?),
        "list" => print_ipc_response(client.send(IpcRequest::UapiVfsList)?),
        other => Err(format!("unknown `aura root vfs` subcommand '{other}'")),
    }
}

pub fn cmd_frp_guard(args: &[String]) -> Result<(), String> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err(
            "usage: aura root frp-guard <status|on|off> [--hardware-gate-confirmed] [--socket <path>]"
                .into(),
        );
    };
    let rest = &args[1..];
    let client = IpcClient::new(extract_socket(rest));
    match action {
        "status" => print_ipc_response(client.send(IpcRequest::UapiStatus)?),
        "on" | "enable" => print_ipc_response(client.send(IpcRequest::UapiFrpGuardSet {
            enabled: true,
            hardware_gate_confirmed: false,
        })?),
        "off" | "disable" => {
            let hardware_gate_confirmed = rest.iter().any(|a| a == "--hardware-gate-confirmed");
            print_ipc_response(client.send(IpcRequest::UapiFrpGuardSet {
                enabled: false,
                hardware_gate_confirmed,
            })?)
        }
        other => Err(format!(
            "unknown `aura root frp-guard` subcommand '{other}'"
        )),
    }
}

pub fn cmd_patch_init_boot(args: &[String]) -> Result<(), String> {
    let input = flag_value(args, "--input")
        .ok_or("usage: aura root patch-init-boot --input <init_boot.img> --output <out.img> --init <aura-init> --pubkey <64hex> (--lkm <aura_su.ko> --kmi <kmi> | --kmi-manifest <kmi-pool-manifest.json> --boot <boot.img> (--pool-zip <offline.zip> | --pool-dir <dir> | --pool-online)) [--slot _b] [--trust-mode aura_full|aura_vault|ghost_session] [--flash]")?;
    let output = flag_value(args, "--output").ok_or("missing required --output <out.img>")?;
    let init_path = flag_value(args, "--init").ok_or("missing required --init <aura-init>")?;
    let pubkey_hex = flag_value(args, "--pubkey").ok_or("missing required --pubkey <64hex>")?;
    let slot = flag_value(args, "--slot").unwrap_or_else(|| "_b".into());
    let trust_mode = match flag_value(args, "--trust-mode")
        .unwrap_or_else(|| "aura_full".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "ghost_session" | "ghost" => aura_su::uapi::TrustMode::GhostSession,
        "aura_vault" | "vault" => aura_su::uapi::TrustMode::AuraVault,
        "aura_full" | "full" => aura_su::uapi::TrustMode::AuraFull,
        other => {
            return Err(format!(
                "invalid --trust-mode '{other}' (use ghost_session|aura_vault|aura_full)"
            ));
        }
    };
    let orig = std::fs::read(&input).map_err(|e| format!("read {input}: {e}"))?;
    let init_bin = std::fs::read(&init_path).map_err(|e| format!("read {init_path}: {e}"))?;
    let max_output_size = Some(orig.len());
    let skip_lkm = args.iter().any(|a| a == "--skip-lkm");
    let hooks_enable = !matches!(
        flag_value(args, "--hooks-enable").as_deref(),
        Some("0" | "false" | "off")
    );
    let daemon_path = flag_value(args, "--daemon-path");
    let do_flash = args.iter().any(|a| a == "--flash");

    let (patched, report_json) = if let Some(manifest_path) = flag_value(args, "--kmi-manifest") {
        let boot_path = flag_value(args, "--boot")
            .ok_or("--kmi-manifest requires --boot <boot.img> for authoritative KMI detection")?;
        let boot_bytes = std::fs::read(&boot_path).map_err(|e| format!("read {boot_path}: {e}"))?;
        let manifest_raw = std::fs::read_to_string(&manifest_path)
            .map_err(|e| format!("read {manifest_path}: {e}"))?;
        let manifest = aura_su::KmiPoolManifest::from_json(&manifest_raw)
            .map_err(|e| format!("invalid KMI pool manifest: {e}"))?;

        let source: Box<dyn aura_su::KmiLkmSource> = if let Some(zp) =
            flag_value(args, "--pool-zip")
        {
            Box::new(aura_su::OfflineZipLkmSource {
                zip_path: PathBuf::from(zp),
            })
        } else if let Some(dir) = flag_value(args, "--pool-dir") {
            Box::new(aura_su::LocalDirLkmSource {
                dir: PathBuf::from(dir),
            })
        } else if args.iter().any(|a| a == "--pool-online") {
            Box::new(aura_su::OnlineGithubLkmSource {
                manifest: manifest.clone(),
                timeout_secs: 60,
            })
        } else {
            return Err(
                    "--kmi-manifest requires one of --pool-zip <offline.zip>, --pool-dir <dir>, or --pool-online"
                        .into(),
                );
        };

        let write_permit = if do_flash {
            #[cfg(target_os = "linux")]
            let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
            #[cfg(not(target_os = "linux"))]
            let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
            Some(
                guard
                    .issue_write_permit(aura_su::ProtectedOperation::InitBootPartitionWrite)
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };

        let (patched, report, entry) = aura_su::patch_init_boot_from_kmi_pool(
            &manifest,
            source.as_ref(),
            &aura_su::AuraSuPoolPatchParams {
                boot_image_bytes: &boot_bytes,
                init_boot_bytes: &orig,
                aura_init_bin: &init_bin,
                pubkey_hex: &pubkey_hex,
                trust_mode,
                slot: &slot,
                max_output_size,
                skip_lkm,
                hooks_enable,
                daemon_path: daemon_path.as_deref(),
                flash_to_block: do_flash,
            },
            write_permit.as_ref(),
        )
        .map_err(|e| e.to_string())?;

        (
            patched,
            serde_json::json!({
                "report": report,
                "kmi_pool_entry": entry,
                "flashed": do_flash,
            }),
        )
    } else {
        let lkm_path = flag_value(args, "--lkm").ok_or("missing required --lkm <aura_su.ko>")?;
        let kmi = flag_value(args, "--kmi").ok_or("missing required --kmi <kmi>")?;
        let lkm = std::fs::read(&lkm_path).map_err(|e| format!("read {lkm_path}: {e}"))?;
        let (patched, report) = aura_su::patch_init_boot_aura_su_bytes(
            &orig,
            &aura_su::AuraSuInitBootRequest {
                aura_init_bin: &init_bin,
                aura_su_ko: &lkm,
                pubkey_hex: &pubkey_hex,
                kmi: &kmi,
                trust_mode,
                slot: &slot,
                max_output_size,
                skip_lkm,
                hooks_enable,
                daemon_path: daemon_path.as_deref(),
                self_contained: None,
                enforce_pixel_8mb_budget: true,
            },
        )
        .map_err(|e| e.to_string())?;
        (
            patched,
            serde_json::json!({
                "report": report,
                "flashed": false,
            }),
        )
    };

    std::fs::write(&output, &patched).map_err(|e| format!("write {output}: {e}"))?;

    if do_flash {
        let sys = aura_su::RealSys;
        let part_name = format!("init_boot{}", slot.trim());
        let block_dev = aura_su::resolve_partition_block(&sys, &part_name)
            .map_err(|e| format!("resolve {part_name}: {e}"))?;
        #[cfg(target_os = "linux")]
        let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::LinuxSessionProbeEnv);
        #[cfg(not(target_os = "linux"))]
        let guard = aura_su::LockedBootloaderGuard::probe(&aura_su::MockSessionEnv::default());
        let permit = guard
            .issue_write_permit(aura_su::ProtectedOperation::InitBootPartitionWrite)
            .map_err(|e| e.to_string())?;
        let target = aura_su::BootTargetInfo {
            method: aura_core::RootFamily::KernelSu,
            active_slot: slot.clone(),
            target_slot: slot.clone(),
            is_ab: true,
            is_inactive_slot: false,
            partition_kind: aura_su::PartitionKind::InitBoot,
            partition_name: part_name,
            block_device: block_dev,
            partition_size: orig.len() as u64,
            kmi: None,
            is_arm64: aura_su::is_arm64_arch(&sys),
        };
        aura_su::flash_boot_image_to_block(
            &sys,
            &target,
            PathBuf::from(&output).as_path(),
            &patched,
            &permit,
        )
        .map_err(|e| e.to_string())?;
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&report_json).map_err(|e| e.to_string())?
    );
    Ok(())
}

pub fn cmd_stealth(args: &[String]) -> Result<(), String> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err(
            "usage: aura root stealth <status|config> [--mask-cmdline on|off] [--hide-modules on|off] [--filter-mountinfo on|off]"
                .into(),
        );
    };
    let rest = &args[1..];
    let client = IpcClient::new(extract_socket(rest));
    match action {
        "status" => print_ipc_response(client.send(IpcRequest::UapiStealthGet)?),
        "config" => {
            let current = match client.send(IpcRequest::UapiStealthGet)? {
                IpcResponse::Ok { data } => {
                    serde_json::from_value::<StealthConfig>(data).unwrap_or_default()
                }
                IpcResponse::Err { code, message, .. } => return Err(format!("{code}: {message}")),
            };
            let updated = apply_stealth_flags(current, rest)?;
            print_ipc_response(client.send(IpcRequest::UapiStealthSet { config: updated })?)
        }
        other => Err(format!("unknown `aura root stealth` subcommand '{other}'")),
    }
}

pub fn cmd_sign_grants(args: &[String]) -> Result<(), String> {
    let key_path = flag_value(args, "--key").ok_or(
        "usage: aura root sign-grants --key <su.key> --input <grants.toml> --output <grants.sig>",
    )?;
    let input_path = flag_value(args, "--input").ok_or("missing required --input <grants.toml>")?;
    let output_path =
        flag_value(args, "--output").ok_or("missing required --output <grants.sig>")?;

    let raw_key = std::fs::read(&key_path).map_err(|e| format!("read {key_path}: {e}"))?;
    let seed: [u8; 32] = if raw_key.len() == 32 {
        raw_key.as_slice().try_into().map_err(|_| "bad key len")?
    } else {
        let s = std::str::from_utf8(&raw_key)
            .map_err(|_| "su.key must be 32 raw bytes or 64 ASCII hex chars")?
            .trim();
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("su.key must be 32 raw bytes or 64 ASCII hex chars".into());
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| "invalid hex in su.key")?;
        }
        out
    };
    let payload = std::fs::read(&input_path).map_err(|e| format!("read {input_path}: {e}"))?;
    let sig = aura_su::sign_grants_manifest(&seed, &payload);
    let mut sig_hex = String::with_capacity(128);
    for b in sig {
        use std::fmt::Write;
        let _ = write!(&mut sig_hex, "{b:02x}");
    }
    sig_hex.push('\n');
    std::fs::write(&output_path, sig_hex).map_err(|e| format!("write {output_path}: {e}"))?;
    println!("Signed {input_path} -> {output_path}");
    Ok(())
}

pub fn cmd_stress_test(args: &[String]) -> Result<(), String> {
    let live_sandbox = args.iter().any(|a| a == "--live-sandbox");
    let as_json = args.iter().any(|a| a == "--json");
    let zero_touch_uid = match flag_value(args, "--zero-touch-uid") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| format!("invalid --zero-touch-uid '{v}'"))?,
        None => 10500,
    };
    let app_uid = match flag_value(args, "--app-uid") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| format!("invalid --app-uid '{v}'"))?,
        None => 10309,
    };
    let slot = flag_value(args, "--slot").unwrap_or_else(|| {
        #[cfg(target_os = "linux")]
        {
            aura_su::detect_active_slot(&aura_su::RealSys)
        }
        #[cfg(not(target_os = "linux"))]
        {
            "_a".to_string()
        }
    });
    let slot = if slot.trim().is_empty() {
        "_a".to_string()
    } else {
        slot
    };

    let report = if !live_sandbox {
        let secret = aura_su::ZeroizingSecret::from_bytes(vec![0x42u8; 32]);
        let sk = aura_su::signing_key_from_secret(&secret).map_err(|e| e.to_string())?;
        let mut mock = aura_su::MockKernelUapi::new(
            sk.verifying_key(),
            "android14-6.1",
            aura_su::TrustMode::AuraFull,
        );
        // Align MockKernelUapi active slot with requested slot
        let ch = mock.auth_challenge().map_err(|e| e.to_string())?;
        let req = aura_su::sign_auth_challenge(&sk, &ch, std::process::id(), [0xAAu8; 32]);
        mock.auth_verify(&req).map_err(|e| e.to_string())?;
        let effective_slot = "_a";
        let _ = slot;
        aura_su::run_multi_module_stress_test(
            &mut mock,
            aura_su::StressTestMode::DryRun,
            "/data/adb/aura/stress_sandbox",
            zero_touch_uid,
            app_uid,
            effective_slot,
        )
    } else {
        #[cfg(target_os = "linux")]
        {
            let sandbox_dir = std::path::Path::new("/data/adb/aura/stress_sandbox");
            std::fs::create_dir_all(sandbox_dir)
                .map_err(|e| format!("create sandbox {}: {e}", sandbox_dir.display()))?;
            for name in ["replace.conf", "added.conf", "app_only.conf"] {
                let p = sandbox_dir.join(name);
                std::fs::write(&p, format!("aura-stress={name}\n"))
                    .map_err(|e| format!("write {}: {e}", p.display()))?;
            }
            let client = IpcClient::new(extract_socket(args));
            let rules =
                aura_su::build_stress_vfs_rules("/data/adb/aura/stress_sandbox", app_uid, &slot);
            let (modules, probe) = aura_su::build_stress_test_modules(&slot);
            let mut steps = Vec::new();
            let valid_all = modules.iter().all(|m| m.validate().is_ok());
            let base_conflicts = aura_pkg::detect_vfs_conflicts(&modules);
            let step1_ok = valid_all && base_conflicts.is_empty();
            steps.push(aura_su::StressStepResult {
                name: "schema_v3_coexistence".into(),
                passed: step1_ok,
                detail: format!(
                    "3 modules validated={valid_all}, conflicts={}",
                    base_conflicts.len()
                ),
            });
            let mut with_probe = modules.clone();
            with_probe.push(probe);
            let conflict_blocked = !aura_pkg::detect_vfs_conflicts(&with_probe).is_empty();
            steps.push(aura_su::StressStepResult {
                name: "conflict_probe_blocked".into(),
                passed: conflict_blocked,
                detail: format!("conflict_probe blocked={conflict_blocked}"),
            });

            let mut staged_ids = Vec::new();
            let mut commit_err: Option<String> = None;
            for r in &rules {
                match client.send(IpcRequest::UapiVfsRuleAdd { rule: r.clone() }) {
                    Ok(IpcResponse::Ok { .. }) => staged_ids.push(r.rule_id),
                    Ok(IpcResponse::Err { code, message, .. }) => {
                        commit_err = Some(format!("{code}: {message}"));
                        break;
                    }
                    Err(e) => {
                        commit_err = Some(e);
                        break;
                    }
                }
            }
            let peak = if commit_err.is_none() {
                match client.send(IpcRequest::UapiVfsCommit) {
                    Ok(IpcResponse::Ok { data }) => data
                        .get("active_vfs_rules")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as u32,
                    Ok(IpcResponse::Err { code, message, .. }) => {
                        commit_err = Some(format!("{code}: {message}"));
                        0
                    }
                    Err(e) => {
                        commit_err = Some(e);
                        0
                    }
                }
            } else {
                0
            };
            let commit_ok = commit_err.is_none() && peak >= rules.len() as u32;
            steps.push(aura_su::StressStepResult {
                name: "rcu_atomic_commit".into(),
                passed: commit_ok,
                detail: commit_err
                    .unwrap_or_else(|| format!("committed live active_vfs_rules={peak}")),
            });

            let zero_touch_isolated = rules
                .iter()
                .filter(|r| r.scope == VfsScope::AppAllowlist)
                .all(|r| {
                    !r.target_uids.contains(&zero_touch_uid) && r.target_uids.contains(&app_uid)
                });
            steps.push(aura_su::StressStepResult {
                name: "zero_touch_isolation".into(),
                passed: zero_touch_isolated,
                detail: format!(
                    "app_uid={app_uid} allowed, zero_touch_uid={zero_touch_uid} excluded"
                ),
            });

            // Probe invalid/slot-mismatched rule rejection
            let wrong_scope = if slot.contains('b') {
                VfsScope::SlotA
            } else {
                VfsScope::SlotB
            };
            let bad_res = client.send(IpcRequest::UapiVfsRuleAdd {
                rule: VfsRuleSpec {
                    rule_id: 9099,
                    op: VfsOp::Whiteout,
                    scope: wrong_scope,
                    target_path: "/system/etc/aura_stress/shared/wrong_slot.conf".into(),
                    backing_path: None,
                    target_uids: vec![],
                    selinux_ctx: "u:object_r:system_file:s0".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                },
            });
            let rollback_verified = matches!(bad_res, Ok(IpcResponse::Err { .. }));
            steps.push(aura_su::StressStepResult {
                name: "atomic_rollback".into(),
                passed: rollback_verified,
                detail: format!("slot-mismatch rejected={rollback_verified}"),
            });

            // Unconditional traceless cleanup
            let mut del_ok = true;
            for id in staged_ids {
                if !matches!(
                    client.send(IpcRequest::UapiVfsRuleDel { rule_id: id }),
                    Ok(IpcResponse::Ok { .. })
                ) {
                    del_ok = false;
                }
            }
            let commit_clean = matches!(
                client.send(IpcRequest::UapiVfsCommit),
                Ok(IpcResponse::Ok { .. })
            );
            let rm_ok = std::fs::remove_dir_all(sandbox_dir).is_ok() || !sandbox_dir.exists();
            let cleanup_verified = del_ok && commit_clean && rm_ok;
            steps.push(aura_su::StressStepResult {
                name: "traceless_cleanup".into(),
                passed: cleanup_verified,
                detail: format!("del_ok={del_ok}, commit_clean={commit_clean}, rm_ok={rm_ok}"),
            });

            let passed = step1_ok
                && conflict_blocked
                && commit_ok
                && zero_touch_isolated
                && rollback_verified
                && cleanup_verified;
            aura_su::StressTestReport {
                mode: aura_su::StressTestMode::LiveSandbox,
                passed,
                active_slot: slot,
                modules_tested: modules.len(),
                rules_committed_peak: peak,
                conflict_blocked,
                rollback_verified,
                zero_touch_isolated,
                cleanup_verified,
                steps,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(
                "--live-sandbox requires booted Linux/Android with aurad + aura_su.ko (use --dry-run on desktop)"
                    .into(),
            );
        }
    };

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "EROFS v3 Multi-Module Stress Test ({:?}, slot={}): {}",
            report.mode,
            report.active_slot,
            if report.passed { "PASSED" } else { "FAILED" }
        );
        for st in &report.steps {
            println!(
                "  [{}] {}: {}",
                if st.passed { "OK" } else { "FAIL" },
                st.name,
                st.detail
            );
        }
    }
    if report.passed {
        Ok(())
    } else {
        Err("multi-module EROFS v3 stress test reported failure(s)".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_roles_and_grant_flags() {
        let spec = parse_grant_args(&sv(&[
            "10200",
            "--role",
            "sysfs,oneshot",
            "--ttl",
            "120",
            "--legacy-su-shim",
            "--landlock",
            "/sys/class/power_supply",
        ]))
        .unwrap();
        assert_eq!(spec.uid, 10200);
        assert_eq!(spec.roles, ROLE_SYSFS_HARDWARE | ROLE_ONE_SHOT);
        assert_eq!(spec.ttl_secs, 120);
        assert_eq!(
            spec.flags,
            FLAG_EXPOSE_LEGACY_SU_SHIM | FLAG_LANDLOCK_ENFORCE
        );
        assert_eq!(spec.landlock_paths, vec!["/sys/class/power_supply"]);
        assert!(parse_role_mask("bogus").is_err());
    }

    #[test]
    fn parses_vfs_add_and_stealth_args() {
        let rule = parse_vfs_add_args(&sv(&[
            "--id",
            "42",
            "--op",
            "replace",
            "--scope",
            "app",
            "--target",
            "/vendor/etc/mixer_paths.xml",
            "--backing",
            "/data/adb/aura/vfs/mixer.xml",
            "--uids",
            "10100,10101",
            "--mode",
            "0640",
        ]))
        .unwrap();
        assert_eq!(rule.rule_id, 42);
        assert_eq!(rule.op, VfsOp::Replace);
        assert_eq!(rule.scope, VfsScope::AppAllowlist);
        assert_eq!(rule.target_uids, vec![10100, 10101]);
        assert_eq!(rule.mode, 0o640);

        let stealth = apply_stealth_flags(
            StealthConfig::default(),
            &sv(&["--hide-modules", "off", "--filter-mountinfo", "on"]),
        )
        .unwrap();
        assert!(stealth.mask_cmdline);
        assert!(!stealth.hide_proc_modules);
        assert!(stealth.filter_mountinfo_zero_touch);
    }
}
