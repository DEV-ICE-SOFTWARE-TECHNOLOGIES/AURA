//! Minimal panic-free Pure-Rust VINTF XML, `vendor/etc/init/*.rc`, and `build.prop` parser
//! building deterministic `BorrowPlan` schedules for isolated Live-Vendor FBE Borrowing.
//!
//! Security invariant: `send_early_boot_ended` is strictly ALWAYS `false`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{BorrowPlan, BorrowServiceSpec, QuirkProfile};

const TARGET_VINTF_HALS: &[&str] = &[
    "android.hardware.security.keymint",
    "android.hardware.keymaster",
    "android.hardware.gatekeeper",
    "android.hardware.weaver",
];

const KNOWN_TEE_DAEMONS: &[&str] = &[
    "qseecomd",
    "ssgqmigd",
    "trusty_apploader",
    "storageproxyd",
    "teegris",
    "tzdaemon",
    "beanpod",
    "beanpod_keymint",
    "trustonic",
    "mcDriverDaemon",
    "keymint_tee",
];

/// Parsed `<hal>` entry from `/vendor/etc/vintf/manifest*.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VintfHalEntry {
    pub format: String,
    pub name: String,
    pub version: Option<String>,
    pub instances: Vec<String>,
}

/// Parsed `service <name> <binary> [args...]` block from `/vendor/etc/init/*.rc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorInitService {
    pub name: String,
    pub binary: String,
    pub args: Vec<String>,
    pub class_name: Option<String>,
    pub user: Option<String>,
    pub group: Vec<String>,
    pub seclabel: Option<String>,
    pub oneshot: bool,
    pub disabled: bool,
}

/// Version & security-patch fingerprint extracted from `system/build.prop` & `vendor/build.prop`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BuildPropFingerprint {
    pub os_release: Option<String>,
    pub os_sdk: Option<String>,
    pub security_patch: Option<String>,
    pub vendor_security_patch: Option<String>,
    pub device: Option<String>,
    pub brand: Option<String>,
    pub platform: Option<String>,
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')?;
    Some(tag[start..start + end].to_string())
}

fn extract_xml_tag_text(block: &str, tag_name: &str) -> Option<String> {
    let open = format!("<{tag_name}>");
    let close = format!("</{tag_name}>");
    let s = block.find(&open)? + open.len();
    let e = block[s..].find(&close)?;
    let val = block[s..s + e].trim();
    (!val.is_empty()).then(|| val.to_string())
}

/// Extracts security-relevant `<hal>` blocks (`KeyMint`, `Keymaster`, `Gatekeeper`, `Weaver`)
/// from a VINTF manifest XML without panicking on malformed markup.
pub fn parse_vintf_manifest(xml: &str) -> Vec<VintfHalEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while let Some(rel_start) = xml[pos..].find("<hal") {
        let start = pos + rel_start;
        let after_hal = start + 4;
        if after_hal < xml.len() {
            let next_ch = xml.as_bytes()[after_hal];
            if !matches!(next_ch, b' ' | b'\t' | b'\r' | b'\n' | b'>') {
                pos = after_hal;
                continue;
            }
        }
        let Some(rel_open_end) = xml[start..].find('>') else {
            break;
        };
        let open_end = start + rel_open_end;
        let open_tag = &xml[start..=open_end];
        let Some(rel_close) = xml[open_end + 1..].find("</hal>") else {
            pos = open_end + 1;
            continue;
        };
        let body = &xml[open_end + 1..open_end + 1 + rel_close];
        pos = open_end + 1 + rel_close + 6;

        let Some(name) = extract_xml_tag_text(body, "name") else {
            continue;
        };
        if !TARGET_VINTF_HALS.iter().any(|t| name.starts_with(t)) {
            continue;
        }
        let format = extract_xml_attr(open_tag, "format").unwrap_or_else(|| "hidl".to_string());
        let version = extract_xml_tag_text(body, "version");

        let mut instances = Vec::new();
        let mut ipos = 0usize;
        while let Some(istart) = body[ipos..].find("<instance>") {
            let s = ipos + istart + "<instance>".len();
            let Some(iend) = body[s..].find("</instance>") else {
                break;
            };
            let inst = body[s..s + iend].trim();
            if !inst.is_empty() {
                instances.push(inst.to_string());
            }
            ipos = s + iend + "</instance>".len();
        }
        // Fallback: parse `<fqname>@1.0::IKeymasterDevice/default</fqname>`
        if instances.is_empty()
            && let Some(fq) = extract_xml_tag_text(body, "fqname")
            && let Some((_, inst)) = fq.split_once('/')
        {
            instances.push(inst.trim().to_string());
        }

        out.push(VintfHalEntry {
            format,
            name,
            version,
            instances,
        });
    }
    out
}

/// Parses `service <name> <binary> [args...]` blocks from `vendor/etc/init/*.rc`.
pub fn parse_init_rc_services(rc: &str) -> Vec<VendorInitService> {
    let mut services = Vec::new();
    let mut current: Option<VendorInitService> = None;

    for raw_line in rc.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        if !is_indented {
            if let Some(svc) = current.take() {
                services.push(svc);
            }
            if let Some(rest) = trimmed.strip_prefix("service ") {
                let mut parts = rest.split_whitespace();
                if let (Some(name), Some(binary)) = (parts.next(), parts.next()) {
                    current = Some(VendorInitService {
                        name: name.to_string(),
                        binary: binary.to_string(),
                        args: parts.map(String::from).collect(),
                        class_name: None,
                        user: None,
                        group: Vec::new(),
                        seclabel: None,
                        oneshot: false,
                        disabled: false,
                    });
                }
            }
        } else if let Some(ref mut svc) = current {
            let mut parts = trimmed.split_whitespace();
            match parts.next() {
                Some("class") => svc.class_name = parts.next().map(String::from),
                Some("user") => svc.user = parts.next().map(String::from),
                Some("group") => svc.group = parts.map(String::from).collect(),
                Some("seclabel") => svc.seclabel = parts.next().map(String::from),
                Some("oneshot") => svc.oneshot = true,
                Some("disabled") => svc.disabled = true,
                _ => {}
            }
        }
    }
    if let Some(svc) = current {
        services.push(svc);
    }
    services
}

/// Parses `system/build.prop` and `vendor/build.prop` key-value lines into a fingerprint.
pub fn parse_build_props(system_prop: &str, vendor_prop: &str) -> BuildPropFingerprint {
    let mut kv = BTreeMap::new();
    for src in [system_prop, vendor_prop] {
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                kv.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    BuildPropFingerprint {
        os_release: kv.get("ro.build.version.release").cloned(),
        os_sdk: kv.get("ro.build.version.sdk").cloned(),
        security_patch: kv.get("ro.build.version.security_patch").cloned(),
        vendor_security_patch: kv.get("ro.vendor.build.security_patch").cloned(),
        device: kv
            .get("ro.product.device")
            .or_else(|| kv.get("ro.product.vendor.device"))
            .cloned(),
        brand: kv
            .get("ro.product.brand")
            .or_else(|| kv.get("ro.product.vendor.brand"))
            .cloned(),
        platform: kv.get("ro.board.platform").cloned(),
    }
}

fn svc_to_spec(svc: &VendorInitService, role: &str) -> BorrowServiceSpec {
    BorrowServiceSpec {
        name: svc.name.clone(),
        binary: svc.binary.clone(),
        args: svc.args.clone(),
        role: role.to_string(),
        user: svc.user.clone(),
        seclabel: svc.seclabel.clone(),
    }
}

/// Builds a deterministic Live-Vendor FBE BorrowPlan:
/// 1. `servicemanager` / `hwservicemanager`
/// 2. Known TEE daemons (Qualcomm `qseecomd`, Tensor `trusty_apploader`/`storageproxyd`, MediaTek `beanpod`/`trustonic`)
/// 3. VINTF-matched KeyMint / Keymaster / Gatekeeper / Weaver HAL services
/// 4. Extra services declared in `QuirkProfile::fbe_borrow`
///
/// Always keeps `send_early_boot_ended = false`.
pub fn build_fbe_borrow_plan(
    vintf_xmls: &[&str],
    init_rcs: &[&str],
    props: &BuildPropFingerprint,
    quirk: Option<&QuirkProfile>,
) -> BorrowPlan {
    let mut hals = Vec::new();
    for xml in vintf_xmls {
        hals.extend(parse_vintf_manifest(xml));
    }
    let mut services = Vec::new();
    for rc in init_rcs {
        services.extend(parse_init_rc_services(rc));
    }

    let mut ordered: Vec<BorrowServiceSpec> = Vec::new();
    let mut added: Vec<String> = Vec::new();
    let mut push_unique = |spec: BorrowServiceSpec| {
        if !added.iter().any(|n| n == &spec.name) {
            added.push(spec.name.clone());
            ordered.push(spec);
        }
    };

    // 1. Binder service managers first.
    push_unique(BorrowServiceSpec {
        name: "servicemanager".into(),
        binary: "/system/bin/servicemanager".into(),
        args: Vec::new(),
        role: "binder".into(),
        user: Some("system".into()),
        seclabel: Some("u:r:servicemanager:s0".into()),
    });
    if hals.iter().any(|h| h.format.eq_ignore_ascii_case("hidl")) {
        push_unique(BorrowServiceSpec {
            name: "hwservicemanager".into(),
            binary: "/system/bin/hwservicemanager".into(),
            args: Vec::new(),
            role: "hw_binder".into(),
            user: Some("system".into()),
            seclabel: Some("u:r:hwservicemanager:s0".into()),
        });
    }

    // 2. TEE daemons from init RCs.
    for svc in &services {
        let low = svc.name.to_ascii_lowercase();
        let bin_low = svc.binary.to_ascii_lowercase();
        if KNOWN_TEE_DAEMONS.iter().any(|t| {
            low.contains(&t.to_ascii_lowercase()) || bin_low.contains(&t.to_ascii_lowercase())
        }) {
            push_unique(svc_to_spec(svc, "tee"));
        }
    }

    // 3. VINTF-discovered KeyMint / Keymaster / Gatekeeper / Weaver HAL binaries.
    for hal in &hals {
        let role = if hal.name.contains("keymint") {
            "keymint"
        } else if hal.name.contains("keymaster") {
            "keymaster"
        } else if hal.name.contains("gatekeeper") {
            "gatekeeper"
        } else if hal.name.contains("weaver") {
            "weaver"
        } else {
            "hal"
        };
        for svc in &services {
            let bin_low = svc.binary.to_ascii_lowercase();
            let name_low = svc.name.to_ascii_lowercase();
            if bin_low.contains(role) || name_low.contains(role) {
                push_unique(svc_to_spec(svc, role));
            }
        }
    }

    // 4. Quirk extra_services.
    if let Some(q) = quirk {
        for extra in &q.fbe_borrow.extra_services {
            if let Some(svc) = services.iter().find(|s| s.name == *extra) {
                push_unique(svc_to_spec(svc, "quirk_tee"));
            }
        }
    }

    let mut sync_props = Vec::new();
    if let Some(ref v) = props.os_release {
        sync_props.push(format!("ro.build.version.release={v}"));
    }
    if let Some(ref v) = props.security_patch {
        sync_props.push(format!("ro.build.version.security_patch={v}"));
    }
    if let Some(ref v) = props.vendor_security_patch {
        sync_props.push(format!("ro.vendor.build.security_patch={v}"));
    }
    let mut extra_mounts = Vec::new();
    let mut borrow_timeout_ms = 8000u64;
    let mut supported = true;
    if let Some(q) = quirk {
        for p in &q.fbe_borrow.required_props {
            if !sync_props.contains(p) {
                sync_props.push(p.clone());
            }
        }
        extra_mounts.extend(q.fbe_borrow.extra_mounts.clone());
        borrow_timeout_ms = q.fbe_borrow.borrow_timeout_ms;
        supported = q.fbe_borrow.supported;
    }

    BorrowPlan {
        services: ordered,
        hals,
        sync_props,
        extra_mounts,
        borrow_timeout_ms,
        supported,
        send_early_boot_ended: false,
    }
}
