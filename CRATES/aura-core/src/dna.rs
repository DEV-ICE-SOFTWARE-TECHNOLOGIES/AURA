//! AURA DNA & Time Machine — Deterministic `aura-state.lock.toml`, diff engine,
//! atomic rollback plan generator, and compact QR-code payload codec.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnaModuleRef {
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub slot_scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuraDnaLockfile {
    pub schema_version: u32,
    pub created_label: String,
    pub boot_fingerprint: String,
    pub kmi: String,
    pub root_method: String,
    pub modules: Vec<DnaModuleRef>,
    pub settings: BTreeMap<String, String>,
    pub linux_profiles: Vec<String>,
}

impl AuraDnaLockfile {
    /// Removes any setting entries referencing local secrets (`vault-keys.enc`, `su.key`,
    /// or `/data/adb/aura/attest`) so DNA exports never leak key material paths.
    pub fn sanitize_dna_lockfile(&mut self) {
        self.settings.retain(|k, v| {
            let kl = k.to_ascii_lowercase();
            let vl = v.to_ascii_lowercase();
            !kl.contains("vault-keys.enc")
                && !vl.contains("vault-keys.enc")
                && !vl.contains("/data/adb/aura/su.key")
                && !vl.contains("/data/adb/aura/attest")
                && !kl.contains("su.key")
        });
    }

    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| format!("serialize DNA lockfile: {e}"))
    }

    pub fn from_toml(s: &str) -> Result<Self, String> {
        toml::from_str(s).map_err(|e| format!("parse DNA lockfile: {e}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnaDiff {
    pub added_modules: Vec<String>,
    pub removed_modules: Vec<String>,
    #[serde(default)]
    pub updated_modules: Vec<String>,
    pub changed_settings: Vec<(String, Option<String>, Option<String>)>,
}

/// Computes a structured diff between an older snapshot and the current DNA state.
pub fn diff_dna_states(old: &AuraDnaLockfile, current: &AuraDnaLockfile) -> DnaDiff {
    let old_map: BTreeMap<&str, (&str, &str)> = old
        .modules
        .iter()
        .map(|m| (m.id.as_str(), (m.version.as_str(), m.sha256.as_str())))
        .collect();
    let cur_map: BTreeMap<&str, (&str, &str)> = current
        .modules
        .iter()
        .map(|m| (m.id.as_str(), (m.version.as_str(), m.sha256.as_str())))
        .collect();

    let mut added_modules = Vec::new();
    let mut removed_modules = Vec::new();
    let mut updated_modules = Vec::new();
    for (id, cur_meta) in &cur_map {
        match old_map.get(id) {
            None => added_modules.push((*id).to_string()),
            Some(old_meta) if old_meta != cur_meta => updated_modules.push((*id).to_string()),
            Some(_) => {}
        }
    }
    for id in old_map.keys() {
        if !cur_map.contains_key(id) {
            removed_modules.push((*id).to_string());
        }
    }

    let mut changed_settings = Vec::new();
    for (k, v) in &old.settings {
        let nv = current.settings.get(k);
        if nv != Some(v) {
            changed_settings.push((k.clone(), Some(v.clone()), nv.cloned()));
        }
    }
    for (k, v) in &current.settings {
        if !old.settings.contains_key(k) {
            changed_settings.push((k.clone(), None, Some(v.clone())));
        }
    }

    DnaDiff {
        added_modules,
        removed_modules,
        updated_modules,
        changed_settings,
    }
}

/// Generates an ordered atomic rollback plan reverting `current` back to `target`.
pub fn build_restore_plan(target: &AuraDnaLockfile, current: &AuraDnaLockfile) -> Vec<String> {
    let diff = diff_dna_states(target, current);
    let mut steps = Vec::new();
    for m in diff.added_modules {
        steps.push(format!("disable_module:{m}"));
    }
    for m in diff.removed_modules {
        steps.push(format!("reinstall_module_from_hub:{m}"));
    }
    for m in diff.updated_modules {
        steps.push(format!("reinstall_module_from_hub:{m}"));
    }
    for (k, old_val, new_val) in diff.changed_settings {
        if let Some(val) = old_val {
            steps.push(format!("restore_setting:{k}={val}"));
        } else if new_val.is_some() {
            steps.push(format!("remove_setting:{k}"));
        }
    }
    steps
}

/// Encodes a DNA lockfile into a compact URL-safe ASCII QR payload (`AURA-DNA1:<hex>`).
pub fn encode_dna_qr_payload(dna: &AuraDnaLockfile) -> Result<String, String> {
    let json = serde_json::to_vec(dna).map_err(|e| e.to_string())?;
    Ok(format!("AURA-DNA1:{}", hex::encode(json)))
}

pub fn decode_dna_qr_payload(payload: &str) -> Result<AuraDnaLockfile, String> {
    let body = payload
        .strip_prefix("AURA-DNA1:")
        .ok_or_else(|| "invalid DNA QR payload prefix".to_string())?;
    let bytes = hex::decode(body).map_err(|e| format!("invalid DNA QR hex: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid DNA QR JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(mods: Vec<DnaModuleRef>, theme: &str) -> AuraDnaLockfile {
        let mut settings = BTreeMap::new();
        settings.insert("theme".into(), theme.into());
        AuraDnaLockfile {
            schema_version: 1,
            created_label: "Tue 18:00".into(),
            boot_fingerprint: "fp123".into(),
            kmi: "android14-6.1".into(),
            root_method: "sukisu_ultra".into(),
            modules: mods,
            settings,
            linux_profiles: vec!["debian-arm64-dev".into()],
        }
    }

    #[test]
    fn dna_roundtrips_toml_qr_and_builds_rollback_plan() {
        let m1 = DnaModuleRef {
            id: "mod_a".into(),
            version: "1.0".into(),
            sha256: "aa".repeat(32),
            slot_scope: "shared".into(),
        };
        let m2 = DnaModuleRef {
            id: "mod_b".into(),
            version: "2.0".into(),
            sha256: "bb".repeat(32),
            slot_scope: "slot_a".into(),
        };
        let m1_updated = DnaModuleRef {
            version: "1.1".into(),
            ..m1.clone()
        };
        let old = sample(vec![m1], "g100");
        let mut cur = sample(vec![m1_updated, m2], "g10");
        cur.settings.insert("extra_flag".into(), "1".into());

        let toml = old.to_toml().unwrap();
        assert_eq!(AuraDnaLockfile::from_toml(&toml).unwrap(), old);

        let qr = encode_dna_qr_payload(&old).unwrap();
        assert_eq!(decode_dna_qr_payload(&qr).unwrap(), old);

        let plan = build_restore_plan(&old, &cur);
        assert!(plan.contains(&"disable_module:mod_b".to_string()));
        assert!(plan.contains(&"reinstall_module_from_hub:mod_a".to_string()));
        assert!(plan.contains(&"restore_setting:theme=g100".to_string()));
        assert!(plan.contains(&"remove_setting:extra_flag".to_string()));

        let mut dirty = old.clone();
        dirty
            .settings
            .insert("vault_path".into(), "/data/adb/aura/vault-keys.enc".into());
        dirty
            .settings
            .insert("key_ref".into(), "/data/adb/aura/su.key".into());
        dirty
            .settings
            .insert("attest_dir".into(), "/data/adb/aura/attest/dev.pem".into());
        dirty.sanitize_dna_lockfile();
        assert!(!dirty.settings.contains_key("vault_path"));
        assert!(!dirty.settings.contains_key("key_ref"));
        assert!(!dirty.settings.contains_key("attest_dir"));
        assert_eq!(
            dirty.settings.get("theme").map(String::as_str),
            Some("g100")
        );
    }
}
