//! Zero-import WASM exports for the AURA DIOS Web-Installer (`SITE/webflash.html`).
//!
//! Enforces the pinned `DIOS-Releases` Ed25519 trust anchor (`aura_pkg::DIOS_RELEASES_PUBKEY_HEX`),
//! domain-separated verification (`DIOS-DEVICES-INDEX-V1\0`, `DIOS-MANIFEST-V1\0`), strict
//! `recovery`/`vendor_boot` partition allowlist, and RAM-only ephemeral Wi-Fi ticket validation.
//! Deliberately emits compact scalar JSON summaries to avoid heavy `serde` monomorphization in WASM.

use aura_pkg::{
    DIOS_DEVICES_INDEX_DOMAIN, DIOS_RELEASES_PUBKEY_HEX, DIOS_RELEASES_REPO, HardwareIdentity,
    sha256_hex, verify_and_parse_dios_manifest, verify_device_against_manifest,
    verify_domain_ed25519,
};

use crate::with_state;

const ALLOWED_RECOVERY_PARTITIONS: [&str; 2] = ["recovery", "vendor_boot"];

/// Reads an optional UTF-8 string slice from WASM linear memory.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr..ptr+len` must be valid bytes in WASM memory.
unsafe fn read_opt_str<'a>(ptr: *const u8, len: usize) -> Result<Option<&'a str>, String> {
    if ptr.is_null() || len == 0 {
        return Ok(None);
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid inside WASM linear memory.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    let text = core::str::from_utf8(bytes)
        .map_err(|_| "expected valid UTF-8 string".to_string())?
        .trim();
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

fn store_json(json: Result<String, String>) -> usize {
    with_state(|st| match json {
        Ok(s) => {
            st.last_err.clear();
            st.result_json = s;
            st.result_json.len()
        }
        Err(e) => {
            st.last_err = e;
            0
        }
    })
}

fn is_hex64(s: &str) -> bool {
    let t = s.trim();
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_index_value(
    index_bytes: &[u8],
    pubkey_hex: &str,
    sig_hex: &str,
) -> Result<serde_json::Value, String> {
    verify_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, index_bytes, pubkey_hex, sig_hex)
        .map_err(|e| format!("signature verification failed: {e}"))?;
    let val: serde_json::Value =
        serde_json::from_slice(index_bytes).map_err(|e| format!("index JSON parse error: {e}"))?;
    let schema = val
        .get("schema_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if schema != 1 {
        return Err(format!(
            "unsupported devices-index schema_version {schema} (expected 1)"
        ));
    }
    Ok(val)
}

fn arr_contains_ci(val: Option<&serde_json::Value>, needle: &str) -> bool {
    val.and_then(|v| v.as_array()).is_some_and(|arr| {
        arr.iter()
            .filter_map(|x| x.as_str())
            .any(|s| s.eq_ignore_ascii_case(needle))
    })
}

/// Zero-import WASM export verifying `DIOS-DEVICES-INDEX-V1\0 || index_bytes` with Ed25519.
/// Defaults to the pinned [`DIOS_RELEASES_PUBKEY_HEX`] when `pubkey_ptr` is null or empty.
///
/// # Safety
/// Non-null `(ptr, len)` ranges must be valid in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn verify_dios_index(
    index_ptr: *const u8,
    index_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
    pubkey_ptr: *const u8,
    pubkey_len: usize,
) -> usize {
    if index_ptr.is_null() || index_len == 0 {
        return store_json(Err("null or empty devices-index.json buffer".into()));
    }
    // SAFETY: Caller guarantees valid ranges in WASM linear memory.
    let index_bytes = unsafe { core::slice::from_raw_parts(index_ptr, index_len) };
    let sig_hex = match unsafe { read_opt_str(sig_ptr, sig_len) } {
        Ok(Some(s)) => s,
        Ok(None) => return store_json(Err("missing devices-index.json.sig hex".into())),
        Err(e) => return store_json(Err(format!("invalid signature UTF-8: {e}"))),
    };
    let pubkey_hex = match unsafe { read_opt_str(pubkey_ptr, pubkey_len) } {
        Ok(Some(pk)) => pk,
        Ok(None) => DIOS_RELEASES_PUBKEY_HEX,
        Err(e) => return store_json(Err(format!("invalid pubkey UTF-8: {e}"))),
    };

    match verify_index_value(index_bytes, pubkey_hex, sig_hex) {
        Ok(idx) => {
            let device_count = idx
                .get("devices")
                .and_then(|v| v.as_object())
                .map_or(0, |m| m.len());
            let gapps = idx.get("gapps_upstream");
            store_json(
                serde_json::to_string(&serde_json::json!({
                    "valid": true,
                    "pinned_pubkey_hex": pubkey_hex,
                    "schema_version": 1,
                    "generated_at": idx.get("generated_at").and_then(|v| v.as_str()).unwrap_or(""),
                    "device_count": device_count,
                    "gapps_repo": gapps.and_then(|g| g.get("repo")).and_then(|v| v.as_str()).unwrap_or(""),
                    "gapps_pubkey_hex": gapps.and_then(|g| g.get("public_key_hex")).and_then(|v| v.as_str()).unwrap_or(""),
                }))
                .map_err(|e| e.to_string()),
            )
        }
        Err(e) => store_json(Err(e)),
    }
}

fn opt_str_field(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Zero-import WASM export verifying `devices-index.json` + `.sig` and strictly matching an
/// authoritative hardware identity (`vendor_device` or `fastboot_product` + optional `soc_platform`).
/// Sets `can_flash = true` strictly when `status == "available"`.
///
/// # Safety
/// Non-null `(ptr, len)` ranges must be valid in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn match_dios_device(
    index_ptr: *const u8,
    index_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
    pubkey_ptr: *const u8,
    pubkey_len: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> usize {
    if index_ptr.is_null() || index_len == 0 || req_ptr.is_null() || req_len == 0 {
        return store_json(Err(
            "null or empty buffer passed to match_dios_device".into()
        ));
    }
    // SAFETY: Caller guarantees valid ranges in WASM linear memory.
    let index_bytes = unsafe { core::slice::from_raw_parts(index_ptr, index_len) };
    let req_bytes = unsafe { core::slice::from_raw_parts(req_ptr, req_len) };
    let sig_hex = match unsafe { read_opt_str(sig_ptr, sig_len) } {
        Ok(Some(s)) => s,
        Ok(None) => return store_json(Err("missing devices-index.json.sig hex".into())),
        Err(e) => return store_json(Err(format!("invalid signature UTF-8: {e}"))),
    };
    let pubkey_hex = match unsafe { read_opt_str(pubkey_ptr, pubkey_len) } {
        Ok(Some(pk)) => pk,
        Ok(None) => DIOS_RELEASES_PUBKEY_HEX,
        Err(e) => return store_json(Err(format!("invalid pubkey UTF-8: {e}"))),
    };

    let req: serde_json::Value = match serde_json::from_slice(req_bytes) {
        Ok(r) => r,
        Err(e) => return store_json(Err(format!("invalid device match JSON: {e}"))),
    };
    let vendor_id = opt_str_field(&req, "vendor_device");
    let fb_id = opt_str_field(&req, "fastboot_product");
    let soc_req = opt_str_field(&req, "soc_platform");

    let idx = match verify_index_value(index_bytes, pubkey_hex, sig_hex) {
        Ok(v) => v,
        Err(reason) => {
            return store_json(
                serde_json::to_string(&serde_json::json!({
                    "status": "verification_failed",
                    "can_flash": false,
                    "avb_yellow_supported": false,
                    "reason": reason,
                }))
                .map_err(|e| e.to_string()),
            );
        }
    };

    let mut payload = serde_json::json!({
        "status": "unsupported_device",
        "can_flash": false,
        "avb_yellow_supported": false,
        "reason": "Device ID / SoC does not match any supported native DIOS build.",
    });

    if (vendor_id.is_some() || fb_id.is_some())
        && let Some(devices) = idx.get("devices").and_then(|v| v.as_object())
    {
        let gapps = idx.get("gapps_upstream");
        let gapps_repo = gapps
            .and_then(|g| g.get("repo"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let gapps_pk = gapps
            .and_then(|g| g.get("public_key_hex"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        for (key, entry) in devices {
            let v_match = vendor_id
                .as_deref()
                .is_some_and(|v| arr_contains_ci(entry.get("match_vendor_devices"), v));
            let f_match = fb_id
                .as_deref()
                .is_some_and(|f| arr_contains_ci(entry.get("fastboot_products"), f));
            if !v_match && !f_match {
                continue;
            }
            let entry_soc = entry
                .get("soc_platform")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if let Some(ref s) = soc_req
                && !entry_soc.eq_ignore_ascii_case(s)
            {
                continue;
            }
            let dev_name = entry
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(key.as_str());
            let has_native = entry
                .get("has_native_build")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let latest = entry.get("latest").and_then(|v| v.as_object());
            let version = latest
                .and_then(|l| l.get("version"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let release_tag = latest
                .and_then(|l| l.get("release_tag"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let rec_asset = latest
                .and_then(|l| l.get("recovery_asset"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let rec_sha = latest
                .and_then(|l| l.get("recovery_sha256"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let man_asset = latest
                .and_then(|l| l.get("manifest_asset"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let man_sig = latest
                .and_then(|l| l.get("manifest_sig_asset"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            if !has_native
                || version.trim().is_empty()
                || release_tag.trim().is_empty()
                || rec_asset.trim().is_empty()
                || man_asset.trim().is_empty()
                || man_sig.trim().is_empty()
                || !is_hex64(&rec_sha)
            {
                payload = serde_json::json!({
                    "status": "not_published_yet",
                    "can_flash": false,
                    "avb_yellow_supported": false,
                    "device_key": key,
                    "device_name": dev_name,
                    "reason": format!("No signed DIOS release published yet for {dev_name} ({key})."),
                });
                break;
            }

            let avb_mode = entry
                .get("avb_lock_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let avb_yellow = avb_mode == "yellow-custom-key";
            let base = format!(
                "https://github.com/{DIOS_RELEASES_REPO}/releases/download/{}",
                release_tag.trim()
            );
            let chunk_count = latest
                .and_then(|l| l.get("chunks"))
                .and_then(|v| v.as_array())
                .map_or(0, |a| a.len());

            payload = serde_json::json!({
                "status": "available",
                "can_flash": true,
                "avb_yellow_supported": avb_yellow,
                "offer": {
                    "device_key": key,
                    "device_name": dev_name,
                    "soc_platform": entry_soc,
                    "android_api": entry.get("android_api").and_then(|v| v.as_u64()).unwrap_or(0),
                    "recovery_partition": entry.get("recovery_partition").and_then(|v| v.as_str()).unwrap_or(""),
                    "avb_lock_mode": avb_mode,
                    "default_gapps_profile": entry.get("default_gapps_profile").and_then(|v| v.as_str()).unwrap_or(""),
                    "version": version,
                    "release_tag": release_tag,
                    "recovery_asset": rec_asset,
                    "recovery_sha256": rec_sha,
                    "manifest_asset": man_asset,
                    "manifest_sig_asset": man_sig,
                    "total_size_mb": latest.and_then(|l| l.get("total_size_mb")).and_then(|v| v.as_u64()).unwrap_or(0),
                    "chunk_count": chunk_count,
                    "gapps_repo": gapps_repo,
                    "gapps_pubkey_hex": gapps_pk,
                    "recovery_url": format!("{base}/{}", rec_asset.trim()),
                    "manifest_url": format!("{base}/{}", man_asset.trim()),
                    "manifest_sig_url": format!("{base}/{}", man_sig.trim()),
                }
            });
            break;
        }
    }

    store_json(serde_json::to_string(&payload).map_err(|e| e.to_string()))
}

/// Zero-import WASM export verifying `DIOS-MANIFEST-V1\0 || manifest_bytes` and optionally
/// enforcing exact device-ID + SoC match against `[compat]`.
///
/// # Safety
/// Non-null `(ptr, len)` ranges must be valid in WASM linear memory.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn verify_dios_manifest(
    manifest_ptr: *const u8,
    manifest_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
    pubkey_ptr: *const u8,
    pubkey_len: usize,
    dev_ptr: *const u8,
    dev_len: usize,
    soc_ptr: *const u8,
    soc_len: usize,
) -> usize {
    if manifest_ptr.is_null() || manifest_len == 0 {
        return store_json(Err("null or empty manifest buffer".into()));
    }
    // SAFETY: Caller guarantees valid ranges in WASM linear memory.
    let manifest_bytes = unsafe { core::slice::from_raw_parts(manifest_ptr, manifest_len) };
    let sig_hex = match unsafe { read_opt_str(sig_ptr, sig_len) } {
        Ok(Some(s)) => s,
        Ok(None) => return store_json(Err("missing manifest signature hex".into())),
        Err(e) => return store_json(Err(format!("invalid signature UTF-8: {e}"))),
    };
    let pubkey_hex = match unsafe { read_opt_str(pubkey_ptr, pubkey_len) } {
        Ok(Some(pk)) => pk,
        Ok(None) => DIOS_RELEASES_PUBKEY_HEX,
        Err(e) => return store_json(Err(format!("invalid pubkey UTF-8: {e}"))),
    };

    let manifest = match verify_and_parse_dios_manifest(manifest_bytes, pubkey_hex, sig_hex) {
        Ok(m) => m,
        Err(e) => return store_json(Err(e.to_string())),
    };

    if let Ok(Some(dev)) = unsafe { read_opt_str(dev_ptr, dev_len) } {
        let soc = unsafe { read_opt_str(soc_ptr, soc_len) }
            .ok()
            .flatten()
            .map(str::to_string);
        let hw = HardwareIdentity {
            vendor_device: Some(dev.to_string()),
            fastboot_product: Some(dev.to_string()),
            soc_platform: soc,
            android_api: None,
        };
        if let Err(e) = verify_device_against_manifest(
            &hw,
            &manifest.compat.allowed_devices,
            &manifest.compat.soc_platform,
        ) {
            return store_json(Err(e.to_string()));
        }
    }

    store_json(
        serde_json::to_string(&serde_json::json!({
            "valid": true,
            "supports_aura_vault": manifest.supports_aura_vault(),
            "version": manifest.version,
            "android_api": manifest.android_api,
            "soc_platform": manifest.compat.soc_platform,
            "avb_lock_mode": manifest.compat.avb_lock_mode,
            "allowed_devices": manifest.compat.allowed_devices,
            "chunk_count": manifest.chunks.len(),
        }))
        .map_err(|e| e.to_string()),
    )
}

fn normalize_wifi_security(raw: Option<&str>) -> &'static str {
    match raw
        .unwrap_or("wpa2_wpa3")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "open" => "open",
        "wpa2" | "wpa2_psk" => "wpa2_psk",
        "wpa3" | "wpa3_sae" => "wpa3_sae",
        _ => "wpa2_wpa3",
    }
}

fn toml_escape(val: &str) -> String {
    val.replace('\\', "\\\\").replace('"', "\\\"")
}

fn validate_and_hash_wifi_ticket(
    ssid: &str,
    security: &str,
    psk: Option<&str>,
) -> Result<String, String> {
    if ssid.is_empty() || ssid.len() > 32 {
        return Err("wifi_ephemeral.ssid must be 1..=32 bytes".into());
    }
    if ssid.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("wifi_ephemeral.ssid contains control characters".into());
    }
    if security != "open" {
        let p = psk.unwrap_or("");
        if p.len() < 8 || p.len() > 64 {
            return Err("wifi_ephemeral.psk must be 8..=64 bytes for secured networks".into());
        }
        if p.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
            return Err("wifi_ephemeral.psk contains control characters".into());
        }
    }
    let mut buf = Vec::with_capacity(64 + ssid.len());
    buf.extend_from_slice(b"AURA-WIFI-EPHEMERAL-V1\0");
    buf.extend_from_slice(ssid.as_bytes());
    buf.push(0);
    buf.extend_from_slice(security.as_bytes());
    buf.push(0);
    if let Some(p) = psk {
        buf.extend_from_slice(p.as_bytes());
    }
    Ok(sha256_hex(&buf))
}

/// Zero-import WASM export validating a RAM-only DIOS Web-Installer handoff envelope
/// (`recovery`/`vendor_boot` partition allowlist + optional ephemeral Wi-Fi validation).
/// Secrets never leave browser RAM.
///
/// # Safety
/// `(req_ptr, req_len)` must be valid inside WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn build_handoff_envelope(req_ptr: *const u8, req_len: usize) -> usize {
    if req_ptr.is_null() || req_len == 0 {
        return store_json(Err("null or empty handoff envelope request".into()));
    }
    // SAFETY: Caller guarantees valid range inside WASM linear memory.
    let req_bytes = unsafe { core::slice::from_raw_parts(req_ptr, req_len) };
    let req: serde_json::Value = match serde_json::from_slice(req_bytes) {
        Ok(r) => r,
        Err(e) => return store_json(Err(format!("invalid handoff request JSON: {e}"))),
    };

    let dev = opt_str_field(&req, "device_key").unwrap_or_default();
    if dev.is_empty()
        || !dev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return store_json(Err("invalid device_key".into()));
    }
    let tag = opt_str_field(&req, "release_tag").unwrap_or_default();
    if tag.is_empty() || tag.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return store_json(Err("invalid release_tag".into()));
    }
    let part = opt_str_field(&req, "recovery_partition").unwrap_or_default();
    if !ALLOWED_RECOVERY_PARTITIONS.contains(&part.as_str()) {
        return store_json(Err(format!(
            "unsupported recovery_partition '{part}' (allowed: recovery, vendor_boot)"
        )));
    }
    let slot = match opt_str_field(&req, "slot").as_deref() {
        Some("_b") | Some("b") => "_b",
        _ => "_a",
    };

    let mut toml_buf = format!(
        "schema_version = 1\nsource = \"webflash\"\ndevice_key = \"{}\"\nrelease_tag = \"{}\"\nrecovery_partition = \"{}\"\ntarget_slot = \"{}\"\n",
        toml_escape(&dev),
        toml_escape(&tag),
        toml_escape(&part),
        toml_escape(slot),
    );

    let mut has_wifi = false;
    let mut wifi_sha: Option<String> = None;
    if let Some(ssid) = opt_str_field(&req, "wifi_ssid") {
        let sec = normalize_wifi_security(opt_str_field(&req, "wifi_security").as_deref());
        let psk = if sec == "open" {
            None
        } else {
            opt_str_field(&req, "wifi_psk")
        };
        let sha = match validate_and_hash_wifi_ticket(&ssid, sec, psk.as_deref()) {
            Ok(s) => s,
            Err(e) => return store_json(Err(e)),
        };
        toml_buf.push_str(&format!(
            "\n[wifi_ephemeral]\nssid = \"{}\"\nsecurity = \"{}\"\n",
            toml_escape(&ssid),
            sec,
        ));
        if let Some(ref p) = psk {
            toml_buf.push_str(&format!("psk = \"{}\"\n", toml_escape(p)));
        }
        toml_buf.push_str(&format!("canonical_sha256 = \"{sha}\"\n"));
        has_wifi = true;
        wifi_sha = Some(sha);
    }

    store_json(
        serde_json::to_string(&serde_json::json!({
            "schema_version": 1,
            "device_key": dev,
            "release_tag": tag,
            "recovery_partition": part,
            "target_slot": slot,
            "has_wifi_ticket": has_wifi,
            "wifi_ephemeral_sha256": wifi_sha,
            "handoff_toml": toml_buf,
        }))
        .map_err(|e| e.to_string()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TEST_LOCK;
    use aura_pkg::{DIOS_DEVICES_INDEX_DOMAIN, DIOS_MANIFEST_DOMAIN, sign_domain_ed25519};

    const TEST_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    fn sample_index(has_native: bool, with_latest: bool) -> Vec<u8> {
        let latest = if with_latest {
            serde_json::json!({
                "version": "17.0-20261229-BETA",
                "release_tag": "myron-20261229",
                "recovery_asset": "aura-recovery-myron.img",
                "recovery_sha256": "bb".repeat(32),
                "manifest_asset": "dios-myron-manifest.toml",
                "manifest_sig_asset": "dios-myron-manifest.toml.sig",
                "total_size_mb": 2840,
                "chunks": []
            })
        } else {
            serde_json::Value::Null
        };
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "generated_at": "2026-12-29T13:48:53Z",
            "gapps_upstream": {
                "repo": "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-GApps",
                "public_key_hex": "aa".repeat(32)
            },
            "devices": {
                "myron": {
                    "name": "POCO F8 Ultra",
                    "match_vendor_devices": ["myron"],
                    "fastboot_products": ["myron"],
                    "soc_platform": "sm8850",
                    "has_native_build": has_native,
                    "android_api": 37,
                    "recovery_partition": "recovery",
                    "avb_lock_mode": "orange-unlocked",
                    "default_gapps_profile": "profile_dios_snapdragon",
                    "latest": latest
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn wasm_verify_and_match_dios_index_fail_closed() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let raw = sample_index(true, true);
        let (pk, sig) = sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &raw, TEST_SEED).unwrap();

        let vlen = unsafe {
            verify_dios_index(
                raw.as_ptr(),
                raw.len(),
                sig.as_ptr(),
                sig.len(),
                pk.as_ptr(),
                pk.len(),
            )
        };
        assert!(vlen > 0);
        let vj: serde_json::Value = with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(vj["device_count"], 1);

        // Pinned production key must reject test-signed index
        let bad_pin = unsafe {
            verify_dios_index(
                raw.as_ptr(),
                raw.len(),
                sig.as_ptr(),
                sig.len(),
                core::ptr::null(),
                0,
            )
        };
        assert_eq!(bad_pin, 0);

        // Available match
        let req_ok = br#"{"fastboot_product":"myron","soc_platform":"sm8850"}"#;
        assert!(
            unsafe {
                match_dios_device(
                    raw.as_ptr(),
                    raw.len(),
                    sig.as_ptr(),
                    sig.len(),
                    pk.as_ptr(),
                    pk.len(),
                    req_ok.as_ptr(),
                    req_ok.len(),
                )
            } > 0
        );
        let ok_json: serde_json::Value =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(ok_json["status"], "available");
        assert_eq!(ok_json["can_flash"], true);

        // Unpublished initial catalog shape -> can_flash strictly false
        let init_raw = sample_index(false, false);
        let (pk2, sig2) =
            sign_domain_ed25519(DIOS_DEVICES_INDEX_DOMAIN, &init_raw, TEST_SEED).unwrap();
        assert!(
            unsafe {
                match_dios_device(
                    init_raw.as_ptr(),
                    init_raw.len(),
                    sig2.as_ptr(),
                    sig2.len(),
                    pk2.as_ptr(),
                    pk2.len(),
                    req_ok.as_ptr(),
                    req_ok.len(),
                )
            } > 0
        );
        let init_json: serde_json::Value =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(init_json["status"], "not_published_yet");
        assert_eq!(init_json["can_flash"], false);

        // Unsupported device
        let req_bad = br#"{"fastboot_product":"cheetah","soc_platform":"gs201"}"#;
        assert!(
            unsafe {
                match_dios_device(
                    raw.as_ptr(),
                    raw.len(),
                    sig.as_ptr(),
                    sig.len(),
                    pk.as_ptr(),
                    pk.len(),
                    req_bad.as_ptr(),
                    req_bad.len(),
                )
            } > 0
        );
        let unsup_json: serde_json::Value =
            with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(unsup_json["status"], "unsupported_device");
        assert_eq!(unsup_json["can_flash"], false);
    }

    #[test]
    fn wasm_verify_dios_manifest_and_build_handoff_envelope() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = br#"
schema_version = 2
ui_mode = "installer-only"
package_kind = "dios_rom"
version = "17.0-20261229-BETA"
android_api = 37

[compat]
allowed_devices = ["myron"]
soc_platform = "sm8850"
avb_lock_mode = "orange-unlocked"

[addons.gapps]
mode = "dynamic_online"
default_profile = "profile_dios_snapdragon"
"#;
        let (pk, sig) = sign_domain_ed25519(DIOS_MANIFEST_DOMAIN, manifest, TEST_SEED).unwrap();
        let dev = b"myron";
        let soc = b"sm8850";
        assert!(
            unsafe {
                verify_dios_manifest(
                    manifest.as_ptr(),
                    manifest.len(),
                    sig.as_ptr(),
                    sig.len(),
                    pk.as_ptr(),
                    pk.len(),
                    dev.as_ptr(),
                    dev.len(),
                    soc.as_ptr(),
                    soc.len(),
                )
            } > 0
        );
        let wrong_dev = b"cheetah";
        assert_eq!(
            unsafe {
                verify_dios_manifest(
                    manifest.as_ptr(),
                    manifest.len(),
                    sig.as_ptr(),
                    sig.len(),
                    pk.as_ptr(),
                    pk.len(),
                    wrong_dev.as_ptr(),
                    wrong_dev.len(),
                    soc.as_ptr(),
                    soc.len(),
                )
            },
            0
        );

        let env_ok = br#"{"device_key":"myron","release_tag":"myron-20261229","recovery_partition":"vendor_boot","slot":"_b","wifi_ssid":"HomeNet","wifi_psk":"secretpass123","wifi_security":"wpa2_wpa3"}"#;
        assert!(unsafe { build_handoff_envelope(env_ok.as_ptr(), env_ok.len()) } > 0);
        let ej: serde_json::Value = with_state(|st| serde_json::from_str(&st.result_json).unwrap());
        assert_eq!(ej["recovery_partition"], "vendor_boot");
        assert_eq!(ej["has_wifi_ticket"], true);
        assert!(
            ej["handoff_toml"]
                .as_str()
                .unwrap()
                .contains("[wifi_ephemeral]")
        );

        // Exact hash parity with aura_su::EphemeralWifiTicket::canonical_sha256
        let su_ticket = aura_su::EphemeralWifiTicket {
            ssid: "HomeNet".into(),
            psk: Some("secretpass123".into()),
            security: aura_su::WifiSecurityKind::Wpa2Wpa3,
        };
        assert_eq!(
            ej["wifi_ephemeral_sha256"].as_str().unwrap(),
            su_ticket.canonical_sha256()
        );

        // Reject forbidden partition target
        let env_bad = br#"{"device_key":"myron","release_tag":"myron-20261229","recovery_partition":"super"}"#;
        assert_eq!(
            unsafe { build_handoff_envelope(env_bad.as_ptr(), env_bad.len()) },
            0
        );
    }
}
