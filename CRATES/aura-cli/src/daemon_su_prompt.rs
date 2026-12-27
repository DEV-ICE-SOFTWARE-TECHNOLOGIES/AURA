//! Focused `aurad` subsystem for interactive AURA-SU root permission prompts:
//! - Persistent `0600` policy config at `/data/adb/aura/su-prompt.toml`
//! - Interactive Prompt Mode (default) vs Strict Zero-Touch Mode
//! - Default Zero-Touch protection list (GMS, Wallet, Play Store, Banking, Anti-Cheat prefixes)
//! - Lockscreen / screen-off fail-closed guard (`DenyOnce` + missed prompt banner)
//! - Netlink `"aura_su_v1"` unicast event listener + `aura ui --prompt-only` wakeup

use std::path::Path;
use std::sync::Mutex;

use aura_core::{MissedSuPromptUi, PendingSuPromptUi};
use aura_su::{
    FLAG_EXPOSE_LEGACY_SU_SHIM, FsOps, PromptConfig, PromptDecisionKind, PromptMode,
    ROLE_FULL_ROOT, ROLE_NETWORK_GUARD, ROLE_ONE_SHOT, ROLE_SYSFS_HARDWARE, SuPromptDecision,
    SuPromptRequest,
};
use serde::{Deserialize, Serialize};

pub const SU_PROMPT_CONFIG_PATH: &str = "/data/adb/aura/su-prompt.toml";
pub const SU_PROMPT_DEFAULT_TIMEOUT_SECS: u32 = 20;

/// Sensible default Zero-Touch protection rules (0% `su` visibility even in Interactive mode).
pub const DEFAULT_ZERO_TOUCH_PACKAGES: &[&str] = &[
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.google.android.apps.walletnfcrel",
    "com.android.vending",
    "com.google.android.apps.nbu.paisa.user",
    "com.paypal.android.p2pmobile",
    "com.revolut.revolut",
    "de.dkb.portalapp",
    "de.n26.android",
    "com.sparkasse.",
    "com.starfinanz.",
    "de.fiducia.",
    "de.vr.",
    "de.atruvia.",
    "de.postbank.",
    "de.consorsbank.",
    "de.comdirect.",
    "de.dkb.",
    "com.c24bank.",
    "de.traderepublic.",
    "com.klarna.",
    "com.transferwise.",
    "com.bunq.",
    "com.ing.",
    "de.ingdiba.",
    "com.commerzbank.",
    "com.deutschebank.",
    "com.chase.",
    "com.bankofamerica.",
    // Medical / Diabetes / CGM / eID
    "fx.camdiab.",
    "com.dexcom.",
    "com.freestylelibre.",
    "com.abbott.",
    "com.medtronic.",
    "com.tandemdiabetes.",
    "com.insulet.",
    "com.roche.",
    "de.gematik.",
    "de.governikus.",
    // Anti-cheat / Games
    "com.epicgames.",
    "com.riotgames.",
    "com.activision.callofduty.",
    "com.tencent.ig",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuPromptPolicyFile {
    #[serde(default)]
    pub mode: PromptMode,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u32,
    #[serde(default)]
    pub require_hw_gate: bool,
    #[serde(default = "default_zero_touch_list")]
    pub zero_touch_packages: Vec<String>,
    #[serde(default)]
    pub denied_uids: Vec<u32>,
}

fn default_timeout_secs() -> u32 {
    SU_PROMPT_DEFAULT_TIMEOUT_SECS
}

fn default_zero_touch_list() -> Vec<String> {
    DEFAULT_ZERO_TOUCH_PACKAGES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

impl Default for SuPromptPolicyFile {
    fn default() -> Self {
        Self {
            mode: PromptMode::StrictZeroTouch,
            timeout_secs: SU_PROMPT_DEFAULT_TIMEOUT_SECS,
            require_hw_gate: false,
            zero_touch_packages: default_zero_touch_list(),
            denied_uids: Vec::new(),
        }
    }
}

impl SuPromptPolicyFile {
    pub fn load_or_default(sys: &dyn FsOps, path: &Path) -> Self {
        sys.read_to_string(path)
            .ok()
            .and_then(|raw| toml_parse_policy(&raw))
            .unwrap_or_default()
    }

    pub fn save_atomic(&self, sys: &dyn FsOps, path: &Path) -> Result<(), String> {
        let mut out = format!(
            "mode = \"{}\"\ntimeout_secs = {}\nrequire_hw_gate = {}\n",
            match self.mode {
                PromptMode::Interactive => "interactive",
                PromptMode::StrictZeroTouch => "strict_zero_touch",
            },
            self.timeout_secs.clamp(5, 60),
            self.require_hw_gate
        );
        out.push_str("zero_touch_packages = [\n");
        for pkg in &self.zero_touch_packages {
            out.push_str(&format!("  \"{}\",\n", pkg.replace('"', "")));
        }
        out.push_str("]\ndenied_uids = [");
        for (i, uid) in self.denied_uids.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&uid.to_string());
        }
        out.push_str("]\n");
        aura_su::write_file_atomic(sys, path, out.as_bytes(), 0o600)
            .map_err(|e| format!("write {}: {e}", path.display()))
    }

    /// Resolves `zero_touch_packages` (exact match or prefix ending in `.`) against `packages.list`.
    pub fn resolve_zero_touch_uids(&self, packages_list_text: &str) -> Vec<u32> {
        let mut uids = Vec::new();
        for line in packages_list_text.lines() {
            let mut cols = line.split_whitespace();
            let Some(pkg) = cols.next() else {
                continue;
            };
            let Some(uid) = cols.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let matched = self.zero_touch_packages.iter().any(|pat| {
                if pat.ends_with('.') {
                    pkg.starts_with(pat.as_str())
                } else {
                    pkg == pat.as_str()
                }
            });
            if matched && !uids.contains(&uid) {
                uids.push(uid);
            }
        }
        uids
    }

    pub fn to_kernel_config(&self, packages_list_text: &str) -> PromptConfig {
        PromptConfig {
            mode: self.mode,
            timeout_secs: self.timeout_secs.clamp(5, 60),
            zero_touch_uids: self.resolve_zero_touch_uids(packages_list_text),
            denied_uids: self.denied_uids.clone(),
        }
    }
}

fn toml_parse_policy(raw: &str) -> Option<SuPromptPolicyFile> {
    let mut pol = SuPromptPolicyFile::default();
    let mut in_zt_array = false;
    let mut zt_custom = Vec::new();
    let mut saw_zt = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if in_zt_array {
            if t.starts_with(']') {
                in_zt_array = false;
                continue;
            }
            let item = t.trim_end_matches(',').trim().trim_matches('"');
            if !item.is_empty() {
                zt_custom.push(item.to_string());
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("mode")
            && let Some(val) = rest.trim().strip_prefix('=')
        {
            let v = val.trim().trim_matches('"');
            pol.mode = if v == "strict_zero_touch" || v == "strict" {
                PromptMode::StrictZeroTouch
            } else {
                PromptMode::Interactive
            };
        } else if let Some(rest) = t.strip_prefix("timeout_secs")
            && let Some(val) = rest.trim().strip_prefix('=')
        {
            if let Ok(n) = val.trim().parse::<u32>() {
                pol.timeout_secs = n.clamp(5, 60);
            }
        } else if let Some(rest) = t.strip_prefix("require_hw_gate")
            && let Some(val) = rest.trim().strip_prefix('=')
        {
            pol.require_hw_gate = val.trim() == "true";
        } else if t.starts_with("zero_touch_packages") && t.contains('[') {
            saw_zt = true;
            if t.contains(']') {
                let inner = t
                    .split_once('[')
                    .and_then(|(_, r)| r.split_once(']'))
                    .map(|(mid, _)| mid)
                    .unwrap_or("");
                for part in inner.split(',') {
                    let s = part.trim().trim_matches('"');
                    if !s.is_empty() {
                        zt_custom.push(s.to_string());
                    }
                }
            } else {
                in_zt_array = true;
            }
        } else if let Some(rest) = t.strip_prefix("denied_uids")
            && let Some(val) = rest.trim().strip_prefix('=')
        {
            let inner = val.trim().trim_start_matches('[').trim_end_matches(']');
            pol.denied_uids = inner
                .split(',')
                .filter_map(|p| p.trim().parse::<u32>().ok())
                .collect();
        }
    }
    if saw_zt {
        pol.zero_touch_packages = zt_custom;
    }
    Some(pol)
}

/// Resolves package name and friendly label for a UID from `packages.list`.
pub fn resolve_package_and_label(packages_list_text: &str, uid: u32) -> (String, String) {
    for line in packages_list_text.lines() {
        let mut cols = line.split_whitespace();
        let Some(pkg) = cols.next() else {
            continue;
        };
        let Some(u) = cols.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if u == uid {
            let label = pkg
                .rsplit('.')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(pkg)
                .to_string();
            return (pkg.to_string(), label);
        }
    }
    (format!("uid.{uid}"), format!("UID {uid}"))
}

/// Parses a UI decision slug into a kernel `SuPromptDecision`.
pub fn parse_decision_slug(request_id: u64, slug: &str, ttl_secs: u32) -> Option<SuPromptDecision> {
    match slug.trim().to_ascii_lowercase().as_str() {
        "deny_once" => Some(SuPromptDecision {
            request_id,
            decision: PromptDecisionKind::DenyOnce,
            roles: 0,
            flags: 0,
            ttl_secs: 0,
        }),
        "deny_perm" => Some(SuPromptDecision {
            request_id,
            decision: PromptDecisionKind::DenyPerm,
            roles: 0,
            flags: 0,
            ttl_secs: 0,
        }),
        "allow_oneshot" => Some(SuPromptDecision {
            request_id,
            decision: PromptDecisionKind::AllowOneShot,
            roles: ROLE_ONE_SHOT | ROLE_FULL_ROOT,
            flags: FLAG_EXPOSE_LEGACY_SU_SHIM,
            ttl_secs: if ttl_secs > 0 { ttl_secs } else { 600 },
        }),
        "allow_scoped_sysfs" => Some(SuPromptDecision {
            request_id,
            decision: PromptDecisionKind::AllowScoped,
            roles: ROLE_SYSFS_HARDWARE,
            flags: 0,
            ttl_secs,
        }),
        "allow_scoped_net" => Some(SuPromptDecision {
            request_id,
            decision: PromptDecisionKind::AllowScoped,
            roles: ROLE_NETWORK_GUARD,
            flags: 0,
            ttl_secs,
        }),
        "allow_full" => Some(SuPromptDecision {
            request_id,
            decision: PromptDecisionKind::AllowFull,
            roles: ROLE_FULL_ROOT,
            flags: FLAG_EXPOSE_LEGACY_SU_SHIM,
            ttl_secs,
        }),
        _ => None,
    }
}

/// Shared daemon state tracking interactive prompt policy, active request, and missed requests.
pub struct SuPromptDaemonState {
    pub policy: Mutex<SuPromptPolicyFile>,
    pub active_prompt: Mutex<Option<PendingSuPromptUi>>,
    pub active_expires_at: Mutex<Option<std::time::Instant>>,
    pub missed_prompts: Mutex<Vec<MissedSuPromptUi>>,
    pub policy_path: Mutex<std::path::PathBuf>,
}

impl Default for SuPromptDaemonState {
    fn default() -> Self {
        Self {
            policy: Mutex::new(SuPromptPolicyFile::default()),
            active_prompt: Mutex::new(None),
            active_expires_at: Mutex::new(None),
            missed_prompts: Mutex::new(Vec::new()),
            policy_path: Mutex::new(std::path::PathBuf::from(SU_PROMPT_CONFIG_PATH)),
        }
    }
}

impl SuPromptDaemonState {
    /// Stores a newly arrived prompt request and starts its monotonic expiry deadline.
    pub fn set_active_prompt(&self, prompt: PendingSuPromptUi) {
        let secs = prompt.timeout_secs.max(1) as u64;
        *self.active_prompt.lock().expect("active prompt lock") = Some(prompt);
        *self.active_expires_at.lock().expect("active expires lock") =
            Some(std::time::Instant::now() + std::time::Duration::from_secs(secs));
    }

    /// Returns the active prompt with live `remaining_secs`, auto-clearing & recording missed on expiry.
    pub fn get_live_pending_prompt(&self) -> Option<PendingSuPromptUi> {
        let mut active = self.active_prompt.lock().expect("active prompt lock");
        let mut exp = self.active_expires_at.lock().expect("active expires lock");
        let Some(ref mut prompt) = *active else {
            *exp = None;
            return None;
        };
        if let Some(deadline) = *exp {
            let now = std::time::Instant::now();
            if now >= deadline {
                let expired = prompt.clone();
                *active = None;
                *exp = None;
                drop(exp);
                drop(active);
                self.record_missed(
                    &SuPromptRequest {
                        request_id: expired.request_id,
                        uid: expired.uid,
                        pid: expired.pid,
                        comm: expired.comm,
                        argv_preview: expired.argv_preview,
                    },
                    expired.package_name,
                    "timed out (fail-closed)",
                );
                return None;
            }
            prompt.remaining_secs = deadline.duration_since(now).as_secs_f32().ceil() as u32;
        }
        Some(prompt.clone())
    }

    /// Clears the active prompt if it matches `request_id` and returns its UID.
    pub fn take_if_matching(&self, request_id: u64) -> Option<u32> {
        let mut active = self.active_prompt.lock().expect("active prompt lock");
        let mut exp = self.active_expires_at.lock().expect("active expires lock");
        let uid = active
            .as_ref()
            .filter(|p| p.request_id == request_id)
            .map(|p| p.uid);
        if uid.is_some() {
            *active = None;
            *exp = None;
        }
        uid
    }

    pub fn record_missed(&self, req: &SuPromptRequest, pkg: String, reason: &str) {
        let mut list = self.missed_prompts.lock().expect("missed_prompts lock");
        list.insert(
            0,
            MissedSuPromptUi {
                uid: req.uid,
                package_name: pkg,
                argv_preview: req.argv_preview.clone(),
                reason: reason.to_string(),
            },
        );
        list.truncate(16);
    }
}

/// Fail-closed check: returns `false` if screen appears off or keyguard is showing.
#[cfg(target_os = "linux")]
pub fn is_screen_unlocked_and_awake() -> bool {
    if let Ok(entries) = std::fs::read_dir("/sys/class/backlight") {
        let mut any_on = false;
        let mut saw_any = false;
        for ent in entries.flatten() {
            let bpath = ent.path().join("brightness");
            if let Ok(raw) = std::fs::read_to_string(&bpath)
                && let Ok(val) = raw.trim().parse::<u32>()
            {
                saw_any = true;
                if val > 0 {
                    any_on = true;
                    break;
                }
            }
        }
        if saw_any && !any_on {
            return false;
        }
    }
    if let Ok(out) = std::process::Command::new("/system/bin/dumpsys")
        .args(["window", "policy"])
        .output()
        && out.status.success()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        if txt.contains("mShowingLockscreen=true") || txt.contains("isStatusBarKeyguard=true") {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use aura_su::MockSys;

    #[test]
    fn policy_persists_0600_and_resolves_zero_touch_prefixes() {
        let sys = MockSys::new();
        let path = Path::new("/data/adb/aura/su-prompt.toml");
        let mut pol = SuPromptPolicyFile::default();
        pol.denied_uids.push(10404);
        pol.save_atomic(&sys, path).expect("save policy");
        let loaded = SuPromptPolicyFile::load_or_default(&sys, path);
        assert_eq!(loaded.mode, PromptMode::StrictZeroTouch);
        assert_eq!(loaded.denied_uids, vec![10404]);

        let pkg_list = "\
com.google.android.gms 10123 0 /data/user/0/com.google.android.gms
de.ingdiba.bankingapp 10250 0 /data/user/0/de.ingdiba.bankingapp
com.starfinanz.mobile.android.pushtan 10321 0 /data/user/0/com.starfinanz.mobile.android.pushtan
fx.camdiab.camapsfx 10322 0 /data/user/0/fx.camdiab.camapsfx
org.adaway 10309 0 /data/user/0/org.adaway
";
        let zt = loaded.resolve_zero_touch_uids(pkg_list);
        assert!(zt.contains(&10123));
        assert!(zt.contains(&10250));
        assert!(zt.contains(&10321));
        assert!(zt.contains(&10322));
        assert!(!zt.contains(&10309));
    }

    #[test]
    fn decision_slugs_and_missed_prompts_work() {
        let d_full = parse_decision_slug(7, "allow_full", 0).unwrap();
        assert_eq!(d_full.decision, PromptDecisionKind::AllowFull);
        assert_eq!(
            d_full.flags & FLAG_EXPOSE_LEGACY_SU_SHIM,
            FLAG_EXPOSE_LEGACY_SU_SHIM
        );

        let d_os = parse_decision_slug(8, "allow_oneshot", 0).unwrap();
        assert_eq!(d_os.ttl_secs, 600);

        let d_net = parse_decision_slug(9, "allow_scoped_net", 0).unwrap();
        assert_eq!(d_net.roles, ROLE_NETWORK_GUARD);

        assert!(parse_decision_slug(10, "bogus", 0).is_none());

        let st = SuPromptDaemonState::default();
        st.record_missed(
            &SuPromptRequest {
                request_id: 1,
                uid: 10309,
                pid: 42,
                comm: "adaway".into(),
                argv_preview: "su -c id".into(),
            },
            "org.adaway".into(),
            "screen locked",
        );
        assert_eq!(st.missed_prompts.lock().unwrap().len(), 1);
    }

    #[test]
    fn active_prompt_counts_down_and_auto_expires_fail_closed() {
        let st = SuPromptDaemonState::default();
        st.set_active_prompt(PendingSuPromptUi {
            request_id: 42,
            uid: 10312,
            pid: 99,
            package_name: "com.joeykrim.rootcheck".into(),
            app_label: "rootcheck".into(),
            comm: "rootcheck".into(),
            argv_preview: "su".into(),
            timeout_secs: 20,
            remaining_secs: 20,
        });
        let live = st.get_live_pending_prompt().expect("still active");
        assert!(live.remaining_secs >= 19 && live.remaining_secs <= 20);

        // Simulate deadline reached.
        *st.active_expires_at.lock().unwrap() =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
        assert!(st.get_live_pending_prompt().is_none());
        let missed = st.missed_prompts.lock().unwrap();
        assert_eq!(missed.len(), 1);
        assert_eq!(missed[0].uid, 10312);
        assert!(missed[0].reason.contains("timed out"));
    }
}
