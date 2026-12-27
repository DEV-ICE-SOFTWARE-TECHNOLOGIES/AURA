//! Stage 2 Expert Opt-In: Pure-Rust Qualcomm Adreno DTBO GPU Tuner safety gates & FDT parser.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero C `libfdt`. Locked bootloaders (`GhostSession`) are
//! rejected at both runtime and type level (`Option<&WritePermit>`).

use aura_su::session_guard::{ProtectedOperation, WritePermit};
use aura_su::uapi::TrustMode;
use serde::{Deserialize, Serialize};

use crate::stage1::{TuneError, TuneResult};

/// Standard Flattened Device Tree (FDT) big-endian magic (`0xd00dfeed`).
pub const FDT_MAGIC: u32 = 0xd00d_feed;
/// Android DTBO container table big-endian magic (`0xd7b7ab1e`).
pub const DT_TABLE_MAGIC: u32 = 0xd7b7_ab1e;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// Report emitted by pure-Rust Adreno FDT/DTBO binary OPP rewriting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtboRewriteReport {
    pub approved: bool,
    pub matched_quirk_profile: String,
    pub avb_resign_required: bool,
    pub dtb_entries_scanned: usize,
    pub dtb_entries_patched: usize,
    pub opp_levels_rewritten: usize,
    pub original_sha256: String,
    pub patched_sha256: String,
}

/// Single GPU Operating Performance Point (OPP) entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtboGpuOpp {
    pub freq_mhz: u32,
    pub voltage_level: u32,
}

/// Request to validate a Qualcomm Adreno DTBO GPU OPP table edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtboGpuTuneRequest {
    pub device_codename: String,
    pub soc_prefix: String,
    pub trust_mode: TrustMode,
    pub opps: Vec<DtboGpuOpp>,
    pub try_once_enabled: bool,
    pub max_boot_failures: u8,
}

/// Result of passing all Stage 2 DTBO GPU tuning gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtboGpuTuneDecision {
    pub approved: bool,
    pub matched_quirk_profile: String,
    pub avb_resign_required: bool,
    pub opp_count: usize,
}

#[derive(Debug, Deserialize)]
struct QuirksFile {
    #[serde(default)]
    profiles: Vec<QuirkProfileEntry>,
}

#[derive(Debug, Deserialize)]
struct QuirkProfileEntry {
    id: String,
    #[serde(default)]
    codenames: Vec<String>,
    #[serde(default)]
    soc_prefixes: Vec<String>,
    #[serde(default)]
    turnip_capable: bool,
}

/// Validates all Stage 2 Adreno DTBO GPU tuning guardrails before any DTBO write:
/// 1. Blocks `TrustMode::GhostSession` and requires a `WritePermit`.
/// 2. Requires a matching `turnip_capable = true` profile in `REGISTRY/device-quirks.toml`.
/// 3. Enforces Try-Once (`try_once_enabled == true`) + 3-Fail Bootloop-Guard (`max_boot_failures == 3`).
/// 4. Validates strictly descending OPP frequencies within safe `150..=1100 MHz` bounds.
/// 5. Signals `avb_resign_required = true` when running under `TrustMode::AuraVault`.
pub fn validate_dtbo_tune_gates(
    req: &DtboGpuTuneRequest,
    write_permit: Option<&WritePermit>,
    quirks_toml: &str,
) -> TuneResult<DtboGpuTuneDecision> {
    if req.trust_mode == TrustMode::GhostSession {
        return Err(TuneError::DtboGateRejected(
            "blocked in GhostSession (locked bootloader GREEN)".into(),
        ));
    }
    let permit = write_permit.ok_or_else(|| {
        TuneError::DtboGateRejected(
            "missing compile-time WritePermit from LockedBootloaderGuard".into(),
        )
    })?;
    if !matches!(
        permit.operation(),
        ProtectedOperation::BootPartitionWrite | ProtectedOperation::VbmetaWrite
    ) {
        return Err(TuneError::DtboGateRejected(format!(
            "WritePermit operation '{:?}' is not authorized for DTBO GPU tuning",
            permit.operation()
        )));
    }

    if !req.try_once_enabled || req.max_boot_failures != 3 {
        return Err(TuneError::DtboGateRejected(
            "Stage 2 DTBO tuning requires try_once_enabled=true and max_boot_failures=3".into(),
        ));
    }

    if req.opps.is_empty() {
        return Err(TuneError::DtboGateRejected(
            "OPP table must not be empty".into(),
        ));
    }
    let mut prev_freq = u32::MAX;
    for opp in &req.opps {
        if !(150..=1100).contains(&opp.freq_mhz) {
            return Err(TuneError::DtboGateRejected(format!(
                "OPP frequency {} MHz outside safe bounds 150..=1100 MHz",
                opp.freq_mhz
            )));
        }
        if opp.freq_mhz >= prev_freq {
            return Err(TuneError::DtboGateRejected(
                "OPP table frequencies must be strictly descending".into(),
            ));
        }
        prev_freq = opp.freq_mhz;
    }

    let quirks: QuirksFile = toml::from_str(quirks_toml)
        .map_err(|e| TuneError::DtboGateRejected(format!("invalid device-quirks.toml: {e}")))?;
    let codename_lc = req.device_codename.trim().to_ascii_lowercase();
    let soc_lc = req.soc_prefix.trim().to_ascii_lowercase();
    let matched = quirks.profiles.into_iter().find(|p| {
        p.turnip_capable
            && (p
                .codenames
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&codename_lc))
                || p.soc_prefixes
                    .iter()
                    .any(|s| soc_lc.starts_with(&s.to_ascii_lowercase())))
    });

    let Some(profile) = matched else {
        return Err(TuneError::DtboGateRejected(format!(
            "device '{}' (SoC '{}') is not a turnip_capable Qualcomm Adreno profile in device-quirks.toml",
            req.device_codename, req.soc_prefix
        )));
    };

    Ok(DtboGpuTuneDecision {
        approved: true,
        matched_quirk_profile: profile.id,
        avb_resign_required: req.trust_mode == TrustMode::AuraVault,
        opp_count: req.opps.len(),
    })
}

/// Verified Flattened Device Tree (FDT) header metadata (pure Rust, zero C `libfdt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdtHeaderInfo {
    pub total_size: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub version: u32,
    pub last_comp_version: u32,
}

/// Overflow-safe pure-Rust FDT header verifier (`magic == 0xd00dfeed`, `version >= 17`).
pub fn inspect_fdt_blob(bytes: &[u8]) -> TuneResult<FdtHeaderInfo> {
    if bytes.len() < 40 {
        return Err(TuneError::InvalidParam(
            "FDT blob shorter than 40-byte header".into(),
        ));
    }
    let be_u32 = |off: usize| -> u32 {
        u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    };
    let magic = be_u32(0);
    if magic != FDT_MAGIC {
        return Err(TuneError::InvalidParam(format!(
            "invalid FDT magic 0x{magic:08x} (expected 0xd00dfeed)"
        )));
    }
    let total_size = be_u32(4);
    let off_dt_struct = be_u32(8);
    let off_dt_strings = be_u32(12);
    let version = be_u32(20);
    let last_comp_version = be_u32(24);

    if version < 17 {
        return Err(TuneError::InvalidParam(format!(
            "unsupported FDT version {version} (expected >= 17)"
        )));
    }
    if (total_size as usize) < 40 || (total_size as usize) > bytes.len() {
        return Err(TuneError::InvalidParam(format!(
            "FDT totalsize {total_size} invalid for buffer len {}",
            bytes.len()
        )));
    }
    if off_dt_struct < 40
        || off_dt_struct >= total_size
        || off_dt_strings < 40
        || off_dt_strings >= total_size
    {
        return Err(TuneError::InvalidParam(
            "FDT section offsets outside blob bounds".into(),
        ));
    }

    Ok(FdtHeaderInfo {
        total_size,
        off_dt_struct,
        off_dt_strings,
        version,
        last_comp_version,
    })
}

fn read_be_u32(buf: &[u8], off: usize) -> TuneResult<u32> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| TuneError::InvalidParam(format!("truncated FDT/DTBO u32 at {off}")))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_cstr(buf: &[u8], off: usize) -> String {
    let Some(slice) = buf.get(off..) else {
        return String::new();
    };
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn align4(v: usize) -> usize {
    (v + 3) & !3
}

/// Parses an Adreno `qcom,gpu-pwrlevel@<idx>` index from a node name.
fn parse_gpu_pwrlevel_index(node_name: &str) -> Option<usize> {
    node_name
        .strip_prefix("qcom,gpu-pwrlevel@")?
        .parse::<usize>()
        .ok()
}

/// Rewrites `qcom,gpu-freq` (Hz) and `qcom,level` inside an FDT v17 blob's
/// `qcom,gpu-pwrlevels` subtree after passing all Stage 2 safety gates.
pub fn rewrite_adreno_fdt_opps(
    fdt_bytes: &[u8],
    req: &DtboGpuTuneRequest,
    write_permit: Option<&WritePermit>,
    quirks_toml: &str,
) -> TuneResult<(Vec<u8>, DtboRewriteReport)> {
    let decision = validate_dtbo_tune_gates(req, write_permit, quirks_toml)?;
    let (out, rewritten) = rewrite_single_fdt_unchecked(fdt_bytes, &req.opps)?;
    if rewritten == 0 {
        return Err(TuneError::DtboGateRejected(
            "no qcom,gpu-pwrlevel@* OPP nodes found inside FDT".into(),
        ));
    }
    let _ = inspect_fdt_blob(&out)?;
    Ok((
        out.clone(),
        DtboRewriteReport {
            approved: decision.approved,
            matched_quirk_profile: decision.matched_quirk_profile,
            avb_resign_required: decision.avb_resign_required,
            dtb_entries_scanned: 1,
            dtb_entries_patched: 1,
            opp_levels_rewritten: rewritten,
            original_sha256: aura_pkg::sha256_hex(fdt_bytes),
            patched_sha256: aura_pkg::sha256_hex(&out),
        },
    ))
}

fn rewrite_single_fdt_unchecked(
    fdt_bytes: &[u8],
    opps: &[DtboGpuOpp],
) -> TuneResult<(Vec<u8>, usize)> {
    let info = inspect_fdt_blob(fdt_bytes)?;
    let off_struct = info.off_dt_struct as usize;
    let size_dt_struct = read_be_u32(fdt_bytes, 36)? as usize;
    let struct_end = off_struct
        .checked_add(size_dt_struct)
        .filter(|&e| e <= fdt_bytes.len())
        .ok_or_else(|| TuneError::InvalidParam("FDT struct block out of bounds".into()))?;
    let off_strings = info.off_dt_strings as usize;
    let size_dt_strings = read_be_u32(fdt_bytes, 32)? as usize;
    let strings_end = off_strings
        .checked_add(size_dt_strings)
        .filter(|&e| e <= fdt_bytes.len())
        .ok_or_else(|| TuneError::InvalidParam("FDT strings block out of bounds".into()))?;
    let strings = &fdt_bytes[off_strings..strings_end];

    let mut out = fdt_bytes.to_vec();
    let mut pos = off_struct;
    let mut stack: Vec<String> = Vec::new();
    let mut active_pwrlevel_idx: Option<usize> = None;
    let mut opp_rewritten = 0usize;

    while pos + 4 <= struct_end {
        let tok = read_be_u32(&out, pos)?;
        pos += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let name = read_cstr(&out[..struct_end], pos);
                let adv = align4(name.len() + 1);
                pos = pos
                    .checked_add(adv)
                    .filter(|&e| e <= struct_end)
                    .ok_or_else(|| TuneError::InvalidParam("FDT node name overflow".into()))?;
                let in_pwrlevels = stack.iter().any(|s| s.contains("qcom,gpu-pwrlevels"));
                active_pwrlevel_idx = if in_pwrlevels {
                    parse_gpu_pwrlevel_index(&name)
                } else {
                    None
                };
                stack.push(name);
            }
            FDT_END_NODE => {
                stack.pop();
                active_pwrlevel_idx = None;
            }
            FDT_PROP => {
                if pos + 8 > struct_end {
                    return Err(TuneError::InvalidParam("truncated FDT_PROP header".into()));
                }
                let prop_len = read_be_u32(&out, pos)? as usize;
                let name_off = read_be_u32(&out, pos + 4)? as usize;
                pos += 8;
                let prop_end = pos
                    .checked_add(prop_len)
                    .filter(|&e| e <= struct_end)
                    .ok_or_else(|| TuneError::InvalidParam("FDT_PROP body overflow".into()))?;
                if let Some(idx) = active_pwrlevel_idx
                    && let Some(opp) = opps.get(idx)
                    && prop_len == 4
                {
                    let prop_name = read_cstr(strings, name_off);
                    if prop_name == "qcom,gpu-freq" {
                        let hz = opp.freq_mhz.saturating_mul(1_000_000);
                        out[pos..pos + 4].copy_from_slice(&hz.to_be_bytes());
                        opp_rewritten += 1;
                    } else if prop_name == "qcom,level" {
                        out[pos..pos + 4].copy_from_slice(&opp.voltage_level.to_be_bytes());
                        opp_rewritten += 1;
                    }
                }
                pos = align4(prop_end);
            }
            FDT_NOP => {}
            FDT_END => break,
            other => {
                return Err(TuneError::InvalidParam(format!(
                    "unknown FDT structure token 0x{other:x}"
                )));
            }
        }
    }
    Ok((out, opp_rewritten))
}

/// Rewrites Adreno GPU OPPs across an Android `dtbo.img` (`0xd7b7_ab1e` multi-DTB table)
/// OR a standalone FDT v17 (`0xd00d_feed`) blob.
pub fn rewrite_adreno_dtbo_image(
    dtbo_bytes: &[u8],
    req: &DtboGpuTuneRequest,
    write_permit: Option<&WritePermit>,
    quirks_toml: &str,
) -> TuneResult<(Vec<u8>, DtboRewriteReport)> {
    let decision = validate_dtbo_tune_gates(req, write_permit, quirks_toml)?;
    if dtbo_bytes.len() < 32 {
        return Err(TuneError::InvalidParam(
            "DTBO image shorter than 32-byte header".into(),
        ));
    }
    let magic = read_be_u32(dtbo_bytes, 0)?;
    if magic == FDT_MAGIC {
        return rewrite_adreno_fdt_opps(dtbo_bytes, req, write_permit, quirks_toml);
    }
    if magic != DT_TABLE_MAGIC {
        return Err(TuneError::InvalidParam(format!(
            "invalid DTBO magic 0x{magic:08x} (expected 0xd7b7ab1e or 0xd00dfeed)"
        )));
    }
    let header_size = read_be_u32(dtbo_bytes, 8)? as usize;
    let entry_size = read_be_u32(dtbo_bytes, 12)? as usize;
    let entry_count = read_be_u32(dtbo_bytes, 16)? as usize;
    let entries_offset = read_be_u32(dtbo_bytes, 20)? as usize;
    if entry_size < 32 || entry_count == 0 {
        return Err(TuneError::InvalidParam(
            "invalid DTBO table entry_size or entry_count".into(),
        ));
    }
    let table_end = entries_offset
        .checked_add(
            entry_count
                .checked_mul(entry_size)
                .ok_or_else(|| TuneError::InvalidParam("DTBO entry table overflow".into()))?,
        )
        .filter(|&e| e <= dtbo_bytes.len())
        .ok_or_else(|| TuneError::InvalidParam("DTBO entry table out of bounds".into()))?;

    let mut out = vec![0u8; header_size.max(table_end)];
    out[..table_end].copy_from_slice(&dtbo_bytes[..table_end]);
    let mut patched_entries = 0usize;
    let mut total_opp_rewrites = 0usize;

    for i in 0..entry_count {
        let eoff = entries_offset + i * entry_size;
        let dt_size = read_be_u32(dtbo_bytes, eoff)? as usize;
        let dt_offset = read_be_u32(dtbo_bytes, eoff + 4)? as usize;
        let dt_end = dt_offset
            .checked_add(dt_size)
            .filter(|&e| e <= dtbo_bytes.len())
            .ok_or_else(|| TuneError::InvalidParam(format!("DTBO entry {i} out of bounds")))?;
        let raw_dtb = &dtbo_bytes[dt_offset..dt_end];
        let (new_dtb, rewritten) = rewrite_single_fdt_unchecked(raw_dtb, &req.opps)?;
        let _ = inspect_fdt_blob(&new_dtb)?;
        if rewritten > 0 {
            patched_entries += 1;
            total_opp_rewrites += rewritten;
        }
        let new_off = out.len();
        out.extend_from_slice(&new_dtb);
        out[eoff..eoff + 4].copy_from_slice(&(new_dtb.len() as u32).to_be_bytes());
        out[eoff + 4..eoff + 8].copy_from_slice(&(new_off as u32).to_be_bytes());
    }

    if total_opp_rewrites == 0 {
        return Err(TuneError::DtboGateRejected(
            "no qcom,gpu-pwrlevel@* OPP nodes found across DTBO entries".into(),
        ));
    }

    let total_size = out.len() as u32;
    out[4..8].copy_from_slice(&total_size.to_be_bytes());

    Ok((
        out.clone(),
        DtboRewriteReport {
            approved: decision.approved,
            matched_quirk_profile: decision.matched_quirk_profile,
            avb_resign_required: decision.avb_resign_required,
            dtb_entries_scanned: entry_count,
            dtb_entries_patched: patched_entries,
            opp_levels_rewritten: total_opp_rewrites,
            original_sha256: aura_pkg::sha256_hex(dtbo_bytes),
            patched_sha256: aura_pkg::sha256_hex(&out),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aura_su::session_guard::{LockedBootloaderGuard, MockSessionEnv};

    const QUIRKS: &str = include_str!("../../../REGISTRY/device-quirks.toml");

    fn unlocked_permit() -> WritePermit {
        let env = MockSessionEnv::new()
            .with_cmdline("androidboot.flash.locked=0 androidboot.verifiedbootstate=orange");
        let guard = LockedBootloaderGuard::probe(&env);
        guard
            .issue_write_permit(ProtectedOperation::BootPartitionWrite)
            .expect("unlocked permit")
    }

    fn adreno_req(trust_mode: TrustMode) -> DtboGpuTuneRequest {
        DtboGpuTuneRequest {
            device_codename: "myron".into(),
            soc_prefix: "sm8850".into(),
            trust_mode,
            opps: vec![
                DtboGpuOpp {
                    freq_mhz: 900,
                    voltage_level: 10,
                },
                DtboGpuOpp {
                    freq_mhz: 650,
                    voltage_level: 6,
                },
            ],
            try_once_enabled: true,
            max_boot_failures: 3,
        }
    }

    #[test]
    fn dtbo_gates_enforce_locked_bl_adreno_try_once_and_avb_resign() {
        let permit = unlocked_permit();

        // GhostSession blocked even with permit.
        assert!(
            validate_dtbo_tune_gates(&adreno_req(TrustMode::GhostSession), Some(&permit), QUIRKS)
                .is_err()
        );
        // Missing permit blocked.
        assert!(validate_dtbo_tune_gates(&adreno_req(TrustMode::AuraFull), None, QUIRKS).is_err());

        // Non-Adreno device (Pixel Tensor Mali) blocked.
        let mut tensor = adreno_req(TrustMode::AuraFull);
        tensor.device_codename = "cheetah".into();
        tensor.soc_prefix = "gs201".into();
        assert!(validate_dtbo_tune_gates(&tensor, Some(&permit), QUIRKS).is_err());

        // Disabled Try-Once or wrong max_boot_failures blocked.
        let mut no_try = adreno_req(TrustMode::AuraFull);
        no_try.try_once_enabled = false;
        assert!(validate_dtbo_tune_gates(&no_try, Some(&permit), QUIRKS).is_err());

        let mut bad_fail = adreno_req(TrustMode::AuraFull);
        bad_fail.max_boot_failures = 5;
        assert!(validate_dtbo_tune_gates(&bad_fail, Some(&permit), QUIRKS).is_err());

        // AuraVault requires AVB resign; AuraFull does not.
        let vault_ok =
            validate_dtbo_tune_gates(&adreno_req(TrustMode::AuraVault), Some(&permit), QUIRKS)
                .unwrap();
        assert!(vault_ok.approved);
        assert!(vault_ok.avb_resign_required);
        assert_eq!(
            vault_ok.matched_quirk_profile,
            "xiaomi-hyperos4-poco-f8-ultra"
        );

        let full_ok =
            validate_dtbo_tune_gates(&adreno_req(TrustMode::AuraFull), Some(&permit), QUIRKS)
                .unwrap();
        assert!(full_ok.approved);
        assert!(!full_ok.avb_resign_required);
    }

    #[test]
    fn fdt_header_verifier_accepts_valid_and_rejects_corrupt_blobs() {
        let mut blob = vec![0u8; 128];
        blob[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        blob[4..8].copy_from_slice(&128u32.to_be_bytes());
        blob[8..12].copy_from_slice(&56u32.to_be_bytes());
        blob[12..16].copy_from_slice(&96u32.to_be_bytes());
        blob[20..24].copy_from_slice(&17u32.to_be_bytes());
        blob[24..28].copy_from_slice(&16u32.to_be_bytes());

        let info = inspect_fdt_blob(&blob).unwrap();
        assert_eq!(info.total_size, 128);
        assert_eq!(info.version, 17);

        blob[0] = 0x00;
        assert!(inspect_fdt_blob(&blob).is_err());
    }

    fn build_synthetic_adreno_fdt(freq0_hz: u32, lvl0: u32, freq1_hz: u32, lvl1: u32) -> Vec<u8> {
        let mut strings = Vec::new();
        let off_freq = strings.len() as u32;
        strings.extend_from_slice(b"qcom,gpu-freq\0");
        let off_lvl = strings.len() as u32;
        strings.extend_from_slice(b"qcom,level\0");

        let push_node = |buf: &mut Vec<u8>, name: &str| {
            buf.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            buf.extend_from_slice(name.as_bytes());
            buf.push(0);
            while !buf.len().is_multiple_of(4) {
                buf.push(0);
            }
        };
        let push_prop_u32 = |buf: &mut Vec<u8>, name_off: u32, val: u32| {
            buf.extend_from_slice(&FDT_PROP.to_be_bytes());
            buf.extend_from_slice(&4u32.to_be_bytes());
            buf.extend_from_slice(&name_off.to_be_bytes());
            buf.extend_from_slice(&val.to_be_bytes());
        };

        let mut st = Vec::new();
        push_node(&mut st, "");
        push_node(&mut st, "qcom,gpu-pwrlevels");
        push_node(&mut st, "qcom,gpu-pwrlevel@0");
        push_prop_u32(&mut st, off_freq, freq0_hz);
        push_prop_u32(&mut st, off_lvl, lvl0);
        st.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        push_node(&mut st, "qcom,gpu-pwrlevel@1");
        push_prop_u32(&mut st, off_freq, freq1_hz);
        push_prop_u32(&mut st, off_lvl, lvl1);
        st.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        st.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        st.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        st.extend_from_slice(&FDT_END.to_be_bytes());

        let hdr_sz = 40u32;
        let off_struct = hdr_sz;
        let off_strings = off_struct + st.len() as u32;
        let total = off_strings + strings.len() as u32;

        let mut out = vec![0u8; total as usize];
        out[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        out[4..8].copy_from_slice(&total.to_be_bytes());
        out[8..12].copy_from_slice(&off_struct.to_be_bytes());
        out[12..16].copy_from_slice(&off_strings.to_be_bytes());
        out[20..24].copy_from_slice(&17u32.to_be_bytes());
        out[24..28].copy_from_slice(&16u32.to_be_bytes());
        out[32..36].copy_from_slice(&(strings.len() as u32).to_be_bytes());
        out[36..40].copy_from_slice(&(st.len() as u32).to_be_bytes());
        out[off_struct as usize..off_strings as usize].copy_from_slice(&st);
        out[off_strings as usize..total as usize].copy_from_slice(&strings);
        out
    }

    #[test]
    fn rewrites_adreno_fdt_and_dtbo_table_opps_cleanly() {
        let permit = unlocked_permit();
        let fdt = build_synthetic_adreno_fdt(700_000_000, 8, 500_000_000, 4);
        let (patched_fdt, rep) = rewrite_adreno_fdt_opps(
            &fdt,
            &adreno_req(TrustMode::AuraVault),
            Some(&permit),
            QUIRKS,
        )
        .unwrap();
        assert!(rep.avb_resign_required);
        assert_eq!(rep.opp_levels_rewritten, 4);
        assert_ne!(rep.original_sha256, rep.patched_sha256);
        assert!(
            patched_fdt
                .windows(4)
                .any(|w| w == 900_000_000u32.to_be_bytes())
        );
        assert!(
            patched_fdt
                .windows(4)
                .any(|w| w == 650_000_000u32.to_be_bytes())
        );

        // Wrap inside an Android 0xd7b7ab1e DTBO table header + 1 entry.
        let mut dtbo = vec![0u8; 64];
        dtbo[0..4].copy_from_slice(&DT_TABLE_MAGIC.to_be_bytes());
        dtbo[8..12].copy_from_slice(&32u32.to_be_bytes()); // header_size
        dtbo[12..16].copy_from_slice(&32u32.to_be_bytes()); // entry_size
        dtbo[16..20].copy_from_slice(&1u32.to_be_bytes()); // entry_count
        dtbo[20..24].copy_from_slice(&32u32.to_be_bytes()); // entries_offset
        dtbo[32..36].copy_from_slice(&(fdt.len() as u32).to_be_bytes());
        dtbo[36..40].copy_from_slice(&64u32.to_be_bytes());
        dtbo.extend_from_slice(&fdt);
        let total_len = dtbo.len() as u32;
        dtbo[4..8].copy_from_slice(&total_len.to_be_bytes());

        let (patched_dtbo, dtbo_rep) = rewrite_adreno_dtbo_image(
            &dtbo,
            &adreno_req(TrustMode::AuraFull),
            Some(&permit),
            QUIRKS,
        )
        .unwrap();
        assert!(!dtbo_rep.avb_resign_required);
        assert_eq!(dtbo_rep.dtb_entries_scanned, 1);
        assert_eq!(dtbo_rep.dtb_entries_patched, 1);
        assert_eq!(dtbo_rep.opp_levels_rewritten, 4);
        assert_eq!(
            read_be_u32(&patched_dtbo, 4).unwrap() as usize,
            patched_dtbo.len()
        );
    }
}
