//! DIOS Engine-unter-OS IPC v2 handlers for `aurad`.
//!
//! Handles `DiosHw*`, `DiosThemeSyncAccent`, and `DiosRecoveryRequestHandoff` cleanly
//! without bloating `daemon.rs`.

use std::path::Path;

use aura_core::{
    DIOS_THEME_TOML_PATH, DiosDisplayPolicy, DiosPowerPolicy, DiosThemeConfig, KineticCheckpoint,
    SeamlessTier,
};
use aura_platform::dios_hw::{
    apply_display_policy, apply_led_pulse, apply_power_policy, apply_touch_feature,
    probe_dios_hw_capabilities,
};
use aura_su::{
    AUDIT_LOG_PATH, AuditEntry, AuditEventKind, IpcRequest, IpcResponse, OfflineQueue,
    SEAMLESS_HANDOFF_PATH, SEAMLESS_NONCE_PATH, SEAMLESS_PRIVATE_KEY_PATH,
    SEAMLESS_PUBLIC_KEY_PATH, SEAMLESS_QUEUE_PATH, SEAMLESS_STRICT_MODE_PATH, SysEnv,
    append_audit_entry, create_signed_handoff, ensure_seamless_keypair, read_strict_mode,
    write_file_atomic,
};

use crate::daemon::now_epoch_s;

/// Atomically writes a validated `DiosThemeConfig` to `/metadata/aura/theme.toml` (`0644`).
pub fn write_dios_theme_toml(
    sys: &dyn SysEnv,
    path: &Path,
    cfg: &DiosThemeConfig,
) -> Result<String, String> {
    if DiosThemeConfig::parse_hex_rgba(&cfg.accent_hex).is_none() {
        return Err(format!(
            "invalid accent_hex `{}` (expected #RRGGBB)",
            cfg.accent_hex
        ));
    }
    if cfg.resolved_theme().is_none() {
        return Err(format!("invalid theme_id `{}`", cfg.theme_id));
    }
    if cfg.resolved_language().is_none() {
        return Err(format!("invalid locale `{}` (expected en|de)", cfg.locale));
    }
    let body = cfg.to_toml();
    if let Some(parent) = path.parent() {
        let _ = sys.create_dir_all(parent);
    }
    write_file_atomic(sys, path, body.as_bytes(), 0o644)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(body)
}

/// Dispatches a `IpcRequest::Dios*` opcode against `sysroot` (always `/` on device).
pub fn handle_dios_request(
    sys: &dyn SysEnv,
    sysroot: &Path,
    req: &IpcRequest,
) -> Option<IpcResponse> {
    match req {
        IpcRequest::DiosHwProbeCapabilities => {
            let caps = probe_dios_hw_capabilities(sysroot);
            Some(match IpcResponse::ok_serialize(&caps) {
                Ok(r) => r,
                Err(e) => IpcResponse::err("SERIALIZE_ERROR", e.to_string(), false),
            })
        }
        IpcRequest::DiosHwSetPowerPolicy {
            bypass_charging,
            charge_limit_pct,
            slow_charge,
            thermal_profile,
        } => {
            let policy = DiosPowerPolicy {
                bypass_charging: *bypass_charging,
                charge_limit_pct: *charge_limit_pct,
                slow_charge: *slow_charge,
                thermal_profile: thermal_profile.clone(),
            };
            let dry_run = std::env::var("AURA_DIOS_HW_DRY_RUN").as_deref() == Ok("1");
            let (applied, notes) = apply_power_policy(sysroot, &policy, dry_run);
            Some(IpcResponse::ok(serde_json::json!({
                "applied": applied,
                "notes": notes,
            })))
        }
        IpcRequest::DiosHwSetDisplayPolicy {
            min_hz,
            max_hz,
            dc_dimming,
            hdr_mode,
            color_profile,
            kelvin,
            extra_dim,
        } => {
            let policy = DiosDisplayPolicy {
                min_hz: *min_hz,
                max_hz: *max_hz,
                dc_dimming: *dc_dimming,
                hdr_mode: hdr_mode.clone(),
                color_profile: color_profile.clone(),
                kelvin: *kelvin,
                extra_dim: *extra_dim,
            };
            let dry_run = std::env::var("AURA_DIOS_HW_DRY_RUN").as_deref() == Ok("1");
            let (applied, notes) = apply_display_policy(sysroot, &policy, dry_run);
            Some(IpcResponse::ok(serde_json::json!({
                "applied": applied,
                "notes": notes,
            })))
        }
        IpcRequest::DiosHwSetTouchFeature { feature, enabled } => {
            let dry_run = std::env::var("AURA_DIOS_HW_DRY_RUN").as_deref() == Ok("1");
            let (applied, message) = apply_touch_feature(sysroot, feature, *enabled, dry_run);
            Some(IpcResponse::ok(serde_json::json!({
                "feature": feature,
                "enabled": enabled,
                "applied": applied,
                "message": message,
            })))
        }
        IpcRequest::DiosHwSetLedPulse {
            enabled,
            strength_pct,
        } => {
            let dry_run = std::env::var("AURA_DIOS_HW_DRY_RUN").as_deref() == Ok("1");
            let strength = strength_pct.unwrap_or(3);
            let (applied, message) = apply_led_pulse(sysroot, *enabled, strength, dry_run);
            Some(IpcResponse::ok(serde_json::json!({
                "enabled": enabled,
                "strength_pct": strength.clamp(1, 5),
                "applied": applied,
                "message": message,
            })))
        }
        IpcRequest::DiosHwSetDeviceMode { mode } => Some(IpcResponse::ok(serde_json::json!({
            "mode": mode,
            "applied": true,
        }))),
        IpcRequest::DiosThemeSyncAccent {
            accent_hex,
            theme_id,
            locale,
        } => {
            let cfg = DiosThemeConfig {
                accent_hex: accent_hex.clone(),
                theme_id: theme_id.clone(),
                locale: locale.clone(),
            };
            let target = sysroot.join(DIOS_THEME_TOML_PATH.trim_start_matches('/'));
            match write_dios_theme_toml(sys, &target, &cfg) {
                Ok(toml) => Some(IpcResponse::ok(serde_json::json!({
                    "path": target.display().to_string(),
                    "synced": true,
                    "toml": toml,
                }))),
                Err(err) => Some(IpcResponse::err("INVALID_THEME", err, true)),
            }
        }
        IpcRequest::DiosRecoveryRequestHandoff {
            action,
            payload_toml,
        } => {
            let allowed = matches!(
                action.as_str(),
                "reboot_recovery" | "apply_ota" | "backup_data" | "wipe_cache"
            );
            if !allowed {
                return Some(IpcResponse::err(
                    "INVALID_HANDOFF_ACTION",
                    format!(
                        "unsupported recovery handoff action `{action}` (expected reboot_recovery|apply_ota|backup_data|wipe_cache)"
                    ),
                    true,
                ));
            }
            let priv_p = Path::new(SEAMLESS_PRIVATE_KEY_PATH);
            let pub_p = Path::new(SEAMLESS_PUBLIC_KEY_PATH);
            if let Err(err) = ensure_seamless_keypair(sys, priv_p, pub_p) {
                return Some(IpcResponse::err(
                    "SEAMLESS_KEY_ERROR",
                    err.to_string(),
                    true,
                ));
            }
            let strict_mode = read_strict_mode(sys, Path::new(SEAMLESS_STRICT_MODE_PATH));
            let now_s = now_epoch_s();
            let checkpoint = KineticCheckpoint {
                chapter_id: 1,
                t_phase_ms: 0,
                chapter_offset: 0,
                target_tier: SeamlessTier::NativeRecovery,
                nonce: 0,
            };
            let queue = OfflineQueue::new(Vec::new());
            match create_signed_handoff(
                sys,
                priv_p,
                Path::new(SEAMLESS_NONCE_PATH),
                Path::new(SEAMLESS_HANDOFF_PATH),
                Path::new(SEAMLESS_QUEUE_PATH),
                SeamlessTier::NativeRecovery,
                strict_mode,
                now_s,
                checkpoint,
                &queue,
                None,
            ) {
                Ok(signed) => {
                    if !payload_toml.trim().is_empty() {
                        let _ = sys.write_bytes(
                            Path::new("/metadata/aura/ota_handoff.toml"),
                            payload_toml.as_bytes(),
                        );
                    }
                    let _ = append_audit_entry(
                        sys,
                        Path::new(AUDIT_LOG_PATH),
                        &AuditEntry {
                            timestamp_s: now_s,
                            event: AuditEventKind::HandoffCreated,
                            tier: signed.payload.target_tier.slug().into(),
                            outcome: "ok".into(),
                            detail: format!(
                                "dios_action={action} nonce={} payload_len={}",
                                signed.payload.nonce,
                                payload_toml.len()
                            ),
                        },
                    );
                    Some(IpcResponse::ok(serde_json::json!({
                        "handoff_path": SEAMLESS_HANDOFF_PATH,
                        "action": action,
                        "nonce": signed.payload.nonce,
                        "tier": signed.payload.target_tier.slug(),
                        "pubkey_hex": signed.pubkey_hex,
                        "signature_hex": signed.signature_hex,
                        "pipeline": "ed25519_seamless",
                    })))
                }
                Err(err) => {
                    let _ = append_audit_entry(
                        sys,
                        Path::new(AUDIT_LOG_PATH),
                        &AuditEntry {
                            timestamp_s: now_s,
                            event: AuditEventKind::HandoffRejected,
                            tier: SeamlessTier::NativeRecovery.slug().into(),
                            outcome: "error".into(),
                            detail: format!("dios_action={action} err={err}"),
                        },
                    );
                    Some(IpcResponse::err("HANDOFF_ERROR", err.to_string(), true))
                }
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aura_su::{FsOps, MockSys};

    #[test]
    fn theme_sync_writes_metadata_toml_atomically_and_rejects_bad_hex() {
        let sys = MockSys::new();
        let path = Path::new("/metadata/aura/theme.toml");
        let cfg = DiosThemeConfig {
            accent_hex: "#42BE65".into(),
            theme_id: "g90".into(),
            locale: "de".into(),
        };
        let toml = write_dios_theme_toml(&sys, path, &cfg).expect("write ok");
        assert!(toml.contains("#42BE65"));
        let saved = sys.read_to_string(path).expect("saved file");
        assert_eq!(saved, toml);

        let bad = DiosThemeConfig {
            accent_hex: "not-a-color".into(),
            theme_id: "g100".into(),
            locale: "en".into(),
        };
        assert!(write_dios_theme_toml(&sys, path, &bad).is_err());
    }

    #[test]
    fn dios_recovery_handoff_creates_signed_ed25519_handoff_and_rejects_bad_action() {
        let sys = MockSys::new();
        let bad_resp = handle_dios_request(
            &sys,
            Path::new("/"),
            &IpcRequest::DiosRecoveryRequestHandoff {
                action: "format_everything".into(),
                payload_toml: String::new(),
            },
        )
        .expect("handled");
        assert!(
            matches!(bad_resp, IpcResponse::Err { ref code, .. } if code == "INVALID_HANDOFF_ACTION")
        );

        let ok_resp = handle_dios_request(
            &sys,
            Path::new("/"),
            &IpcRequest::DiosRecoveryRequestHandoff {
                action: "reboot_recovery".into(),
                payload_toml: "source = \"dios\"\n".into(),
            },
        )
        .expect("handled");
        match ok_resp {
            IpcResponse::Ok { data } => {
                assert_eq!(data["action"], "reboot_recovery");
                assert_eq!(data["tier"], "native_recovery");
                assert_eq!(data["nonce"], 1);
                assert_eq!(data["signature_hex"].as_str().unwrap().len(), 128);
                assert_eq!(data["pubkey_hex"].as_str().unwrap().len(), 64);
                assert!(sys.is_file(Path::new(SEAMLESS_HANDOFF_PATH)));
            }
            other => panic!("expected Ok signed handoff, got {other:?}"),
        }
    }
}
