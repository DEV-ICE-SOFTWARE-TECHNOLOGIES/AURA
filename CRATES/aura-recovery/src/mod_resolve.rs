//! OS-free Pure-Rust `modules.dep` / `modules.alias` parser, modalias glob matcher,
//! strict Touch-Allowlist filter, topological dependency resolver (with cycle protection),
//! and persistent crash-blacklist state for `/metadata/aura/dlkm_probe.state`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub const DLKM_PROBE_STATE_PATH: &str = "/metadata/aura/dlkm_probe.state";

/// Known touchscreen driver IC / framework substrings permitted by the strict Touch-Allowlist.
const TOUCH_ALLOWLIST_TOKENS: &[&str] = &[
    "goodix",
    "synaptics",
    "fts",
    "focaltech",
    "nt36",
    "novatek",
    "sec_ts",
    "himax",
    "ilitek",
    "xiaomi_touch",
    "oplus_bsp_tp",
    "ftm5",
    "s3908",
    "atmel_mxt",
    "elan",
    "himax_mmi",
    "touch_offload",
    "goog_touch_interface",
    "heatmap",
];

/// Single entry parsed from `modules.alias` (`alias <pattern> <module_name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleAliasEntry {
    pub pattern: String,
    pub module_name: String,
}

/// Output of `resolve_touch_load_order`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TouchLoadPlan {
    /// Ordered relative module paths (dependencies first, leaf touch driver last).
    pub load_order: Vec<String>,
    /// Modules skipped because they appear in `dlkm_probe.state` crash blacklist.
    pub blacklisted_skipped: Vec<String>,
    /// Non-touch modules matched by alias but explicitly rejected by the allowlist.
    pub rejected_non_touch: Vec<String>,
    /// Any cyclic dependencies safely broken during topological traversal.
    pub cycle_warnings: Vec<String>,
}

/// Persistent crash-blacklist state stored at `/metadata/aura/dlkm_probe.state`.
/// Writing `in_flight` + `sync_data()` before `finit_module` ensures a kernel panic
/// automatically blacklists the offending module on the next recovery boot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DlkmProbeState {
    pub in_flight: Option<String>,
    pub blacklisted: Vec<String>,
}

impl DlkmProbeState {
    /// Parses `dlkm_probe.state` (`IN_FLIGHT=<name>` / `BLACKLIST=<name>` lines).
    pub fn parse(raw: &str) -> Self {
        let mut st = Self::default();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("IN_FLIGHT=") {
                let v = val.trim();
                if !v.is_empty() {
                    st.in_flight = Some(normalize_mod_name(v));
                }
            } else if let Some(val) = trimmed.strip_prefix("BLACKLIST=") {
                let v = normalize_mod_name(val);
                if !v.is_empty() && !st.blacklisted.iter().any(|b| b == &v) {
                    st.blacklisted.push(v);
                }
            }
        }
        st
    }

    /// Serializes deterministically for atomic write + `sync_data()`.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        if let Some(ref cur) = self.in_flight {
            out.push_str("IN_FLIGHT=");
            out.push_str(&normalize_mod_name(cur));
            out.push('\n');
        }
        for b in &self.blacklisted {
            out.push_str("BLACKLIST=");
            out.push_str(&normalize_mod_name(b));
            out.push('\n');
        }
        out
    }

    /// If `in_flight` was left set from a previous boot, a crash/panic occurred while loading it:
    /// promote it to `blacklisted` and clear `in_flight`.
    pub fn recover_from_previous_boot(&mut self) -> Option<String> {
        let crashed = self.in_flight.take()?;
        let norm = normalize_mod_name(&crashed);
        if !self.blacklisted.iter().any(|b| b == &norm) {
            self.blacklisted.push(norm.clone());
        }
        Some(norm)
    }

    pub fn is_blacklisted(&self, module_name_or_path: &str) -> bool {
        let norm = normalize_mod_name(module_name_or_path);
        self.blacklisted.iter().any(|b| b == &norm)
    }

    pub fn mark_loading(&mut self, module_name_or_path: &str) {
        self.in_flight = Some(normalize_mod_name(module_name_or_path));
    }

    pub fn mark_loaded(&mut self) {
        self.in_flight = None;
    }

    pub fn add_blacklist(&mut self, module_name_or_path: &str) {
        let norm = normalize_mod_name(module_name_or_path);
        if !norm.is_empty() && !self.blacklisted.iter().any(|b| b == &norm) {
            self.blacklisted.push(norm);
        }
    }
}

/// Normalizes a module filename/path to canonical lowercase basename with `-` mapped to `_`.
pub fn normalize_mod_name(input: &str) -> String {
    let base = input.trim().rsplit('/').next().unwrap_or(input.trim());
    let stripped = base
        .strip_suffix(".ko")
        .or_else(|| base.strip_suffix(".ko.xz"))
        .or_else(|| base.strip_suffix(".ko.gz"))
        .or_else(|| base.strip_suffix(".ko.zst"))
        .unwrap_or(base);
    stripped.to_ascii_lowercase().replace('-', "_")
}

/// Parses `modules.dep` (`<path.ko>: <dep1.ko> <dep2.ko>`).
pub fn parse_modules_dep(content: &str) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let mod_path = lhs.trim().to_string();
        if mod_path.is_empty() {
            continue;
        }
        let deps = rhs
            .split_whitespace()
            .filter(|d| !d.is_empty())
            .map(String::from)
            .collect();
        map.insert(mod_path, deps);
    }
    map
}

/// Parses `modules.alias` (`alias <glob_pattern> <module_name>`).
pub fn parse_modules_alias(content: &str) -> Vec<ModuleAliasEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("alias ") {
            let mut parts = rest.split_whitespace();
            if let (Some(pat), Some(mod_name)) = (parts.next(), parts.next()) {
                out.push(ModuleAliasEntry {
                    pattern: pat.to_string(),
                    module_name: normalize_mod_name(mod_name),
                });
            }
        }
    }
    out
}

/// Non-recursive iterative glob matcher supporting `*` and `?` (safe against backtracking bombs).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Strict Touch-Allowlist filter preventing blind loading of modem/display/watchdog/audio modules.
pub fn is_touch_module(module_path: &str, module_name: &str, extra_modules: &[String]) -> bool {
    let path_lc = module_path.to_ascii_lowercase();
    let norm = normalize_mod_name(module_name);

    if extra_modules
        .iter()
        .any(|extra| normalize_mod_name(extra) == norm)
    {
        return true;
    }
    if path_lc.contains("drivers/input/touchscreen/") {
        return true;
    }
    TOUCH_ALLOWLIST_TOKENS.iter().any(|tok| norm.contains(tok))
}

/// Resolves an ordered, cycle-safe, blacklist-filtered list of touch `.ko` modules to load.
pub fn resolve_touch_load_order(
    deps: &BTreeMap<String, Vec<String>>,
    aliases: &[ModuleAliasEntry],
    bus_modaliases: &[String],
    extra_modules: &[String],
    probe_state: &DlkmProbeState,
) -> TouchLoadPlan {
    // Map normalized module name -> path in modules.dep
    let mut name_to_path: BTreeMap<String, String> = BTreeMap::new();
    for path in deps.keys() {
        name_to_path.insert(normalize_mod_name(path), path.clone());
    }

    let mut plan = TouchLoadPlan::default();
    let mut candidates: Vec<String> = Vec::new();
    let mut seen_cand: BTreeSet<String> = BTreeSet::new();
    let mut seen_rejected: BTreeSet<String> = BTreeSet::new();

    for alias_query in bus_modaliases {
        let q = alias_query.trim();
        if q.is_empty() {
            continue;
        }
        for entry in aliases {
            if !glob_match(&entry.pattern, q) {
                continue;
            }
            let mod_path = name_to_path
                .get(&entry.module_name)
                .map(String::as_str)
                .unwrap_or("");
            if is_touch_module(mod_path, &entry.module_name, extra_modules) {
                if !mod_path.is_empty() && seen_cand.insert(mod_path.to_string()) {
                    candidates.push(mod_path.to_string());
                }
            } else if seen_rejected.insert(entry.module_name.clone()) {
                plan.rejected_non_touch.push(entry.module_name.clone());
            }
        }
    }

    // Also include explicitly requested extra_modules when present in modules.dep.
    for extra in extra_modules {
        let norm = normalize_mod_name(extra);
        if let Some(mod_path) = name_to_path.get(&norm)
            && seen_cand.insert(mod_path.clone())
        {
            candidates.push(mod_path.clone());
        }
    }

    // DFS topological sort: dependencies first, leaf driver last, with cycle breaking.
    topological_sort_modules(deps, &candidates, probe_state, &mut plan);

    plan
}

/// Resolves an explicit list of kernel module names/filenames (e.g. from `[device.recovery_wifi].modules`)
/// into cycle-safe topological load order using `modules.dep`, honoring `DlkmProbeState`.
pub fn resolve_explicit_modules_order(
    deps: &BTreeMap<String, Vec<String>>,
    requested_modules: &[String],
    probe_state: &DlkmProbeState,
) -> TouchLoadPlan {
    let mut name_to_path: BTreeMap<String, String> = BTreeMap::new();
    for path in deps.keys() {
        name_to_path.insert(normalize_mod_name(path), path.clone());
    }

    let mut candidates: Vec<String> = Vec::new();
    let mut seen_cand: BTreeSet<String> = BTreeSet::new();
    for req in requested_modules {
        let norm = normalize_mod_name(req);
        if let Some(mod_path) = name_to_path.get(&norm)
            && seen_cand.insert(mod_path.clone())
        {
            candidates.push(mod_path.clone());
        }
    }

    let mut plan = TouchLoadPlan::default();
    topological_sort_modules(deps, &candidates, probe_state, &mut plan);
    plan
}

fn topological_sort_modules(
    deps: &BTreeMap<String, Vec<String>>,
    candidates: &[String],
    probe_state: &DlkmProbeState,
    plan: &mut TouchLoadPlan,
) {
    let mut visiting: BTreeSet<String> = BTreeSet::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut skipped_seen: BTreeSet<String> = BTreeSet::new();

    fn visit(
        node: &str,
        deps: &BTreeMap<String, Vec<String>>,
        probe_state: &DlkmProbeState,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        skipped_seen: &mut BTreeSet<String>,
        plan: &mut TouchLoadPlan,
    ) {
        if visited.contains(node) {
            return;
        }
        if probe_state.is_blacklisted(node) {
            let norm = normalize_mod_name(node);
            if skipped_seen.insert(norm.clone()) {
                plan.blacklisted_skipped.push(norm);
            }
            visited.insert(node.to_string());
            return;
        }
        if !visiting.insert(node.to_string()) {
            plan.cycle_warnings
                .push(format!("dependency cycle broken at {node}"));
            return;
        }
        if let Some(node_deps) = deps.get(node) {
            for dep in node_deps {
                visit(
                    dep,
                    deps,
                    probe_state,
                    visiting,
                    visited,
                    skipped_seen,
                    plan,
                );
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
        plan.load_order.push(node.to_string());
    }

    for cand in candidates {
        visit(
            cand,
            deps,
            probe_state,
            &mut visiting,
            &mut visited,
            &mut skipped_seen,
            plan,
        );
    }
}
