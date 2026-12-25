//! OS-free dependency, conflict, MicroG compatibility, net-delta storage, and
//! installation strategy resolver for AURA Schema v2 packages.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::schema::{InstallTarget, WizardItem, WizardManifest};

/// Filesystem mutability classification for target Android partitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PartitionFsKind {
    #[default]
    Ext4Rw,
    ErofsRo,
    Unknown,
}

impl PartitionFsKind {
    pub const fn label(self) -> &'static str {
        match self {
            PartitionFsKind::Ext4Rw => "EXT4-RW",
            PartitionFsKind::ErofsRo => "EROFS (RO)",
            PartitionFsKind::Unknown => "UNKNOWN",
        }
    }

    pub const fn is_read_only(self) -> bool {
        matches!(self, PartitionFsKind::ErofsRo)
    }
}

/// Live or simulated partition & environment storage snapshot for Pre-Flight budgeting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStorageState {
    pub product_free_mb: u32,
    pub product_total_mb: u32,
    pub product_fs: PartitionFsKind,
    pub system_ext_free_mb: u32,
    pub system_ext_total_mb: u32,
    pub system_ext_fs: PartitionFsKind,
    pub data_free_mb: u32,
    pub data_total_mb: u32,
    /// Measured sizes (MiB) of existing AOSP app directories keyed by exact path.
    #[serde(default)]
    pub existing_aosp_sizes_mb: BTreeMap<String, u32>,
    pub is_recovery: bool,
    pub has_root_modules_dir: bool,
    pub first_boot_gms_clean: bool,
    pub signature_spoofing_supported: bool,
}

impl DeviceStorageState {
    /// Deterministic realistic snapshot for desktop previews, tests, and `aura-wasm`.
    pub fn simulated() -> Self {
        let mut existing = BTreeMap::new();
        existing.insert("/product/priv-app/Launcher3QuickStep".into(), 18);
        existing.insert("/product/priv-app/Trebuchet".into(), 18);
        existing.insert("/product/app/Launcher3".into(), 16);
        existing.insert("/product/priv-app/ThemePicker".into(), 22);
        existing.insert("/product/app/WallpaperPicker2".into(), 14);
        existing.insert("/product/priv-app/Dialer".into(), 26);
        existing.insert("/product/app/messaging".into(), 15);
        existing.insert("/product/priv-app/Contacts".into(), 14);
        existing.insert("/product/app/LatinIME".into(), 24);
        existing.insert("/product/app/webview".into(), 92);
        existing.insert("/product/priv-app/QuickSearchBox".into(), 12);
        existing.insert("/product/priv-app/SoundPicker".into(), 8);
        existing.insert("/system_ext/priv-app/StorageManager".into(), 10);
        existing.insert("/system_ext/priv-app/SettingsIntelligence".into(), 12);
        existing.insert("/product/app/ExactCalculator".into(), 4);
        existing.insert("/product/app/Calendar".into(), 10);
        existing.insert("/product/app/Etar".into(), 9);
        existing.insert("/product/app/DeskClock".into(), 11);
        existing.insert("/product/app/Email".into(), 14);
        existing.insert("/product/app/Gallery2".into(), 16);
        existing.insert("/product/app/Browser".into(), 18);
        existing.insert("/product/app/Jelly".into(), 8);

        Self {
            product_free_mb: 260,
            product_total_mb: 2048,
            product_fs: PartitionFsKind::Ext4Rw,
            system_ext_free_mb: 140,
            system_ext_total_mb: 512,
            system_ext_fs: PartitionFsKind::Ext4Rw,
            data_free_mb: 18_432,
            data_total_mb: 112_640,
            existing_aosp_sizes_mb: existing,
            is_recovery: false,
            has_root_modules_dir: true,
            first_boot_gms_clean: true,
            signature_spoofing_supported: true,
        }
    }
}

impl Default for DeviceStorageState {
    fn default() -> Self {
        Self::simulated()
    }
}

/// Recommended or user-selected installation placement strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallStrategy {
    #[default]
    NativePartition,
    SmartDataSplit,
    SystemlessOverlay,
    SuperResizeRequired,
}

impl InstallStrategy {
    pub const fn label(self) -> &'static str {
        match self {
            InstallStrategy::NativePartition => "Native Partition",
            InstallStrategy::SmartDataSplit => "Smart-Split (/data)",
            InstallStrategy::SystemlessOverlay => "Systemless Overlay",
            InstallStrategy::SuperResizeRequired => "aura-super Resize",
        }
    }

    pub const fn badge(self) -> &'static str {
        match self {
            InstallStrategy::NativePartition => "NATIVE",
            InstallStrategy::SmartDataSplit => "SPLIT",
            InstallStrategy::SystemlessOverlay => "OVERLAY",
            InstallStrategy::SuperResizeRequired => "RESIZE",
        }
    }
}

/// Net-delta budget summary for a single partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionBudget {
    pub partition: String,
    pub free_mb: u32,
    pub gross_required_mb: u32,
    pub reclaimed_aosp_mb: u32,
    /// Signed delta: `gross_required_mb - reclaimed_aosp_mb`.
    pub net_delta_mb: i32,
    pub min_headroom_mb: u32,
    pub remaining_after_mb: i32,
    pub fits: bool,
    pub read_only_fs: bool,
}

/// Complete live resolver output driving Kiosk UI, Pre-Flight, Dry-Run, and deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolutionReport {
    pub selected_ids: Vec<String>,
    pub auto_enabled_depends: Vec<String>,
    pub blocked_conflicts: Vec<(String, String)>,
    pub disabled_by_conflict: Vec<String>,
    pub product: PartitionBudget,
    pub system_ext: PartitionBudget,
    pub data: PartitionBudget,
    pub total_download_kb: u32,
    pub smart_split_offloaded_ids: Vec<String>,
    pub recommended_strategy: InstallStrategy,
    pub effective_strategy: InstallStrategy,
    pub requires_signature_spoofing: bool,
    pub requires_gms_warning: bool,
    pub replaced_aosp_paths: Vec<String>,
    pub warnings: Vec<String>,
}

fn item_partition(item: &WizardItem) -> &'static str {
    match item.partition.as_deref() {
        Some("system_ext") | Some("/system_ext") => "system_ext",
        Some("data") | Some("/data") => "data",
        _ => "product",
    }
}

fn aosp_path_partition(path: &str) -> &'static str {
    if path.starts_with("/system_ext/") || path.starts_with("system_ext/") {
        "system_ext"
    } else if path.starts_with("/data/") || path.starts_with("data/") {
        "data"
    } else {
        "product"
    }
}

fn is_microg_item(item: &WizardItem) -> bool {
    item.requires_signature_spoofing || item.id.to_ascii_lowercase().contains("microg")
}

/// Check if an item is blocked by GMS/MicroG compatibility given the active selection.
fn is_blocked_by_active_selection(candidate: &WizardItem, items: &[WizardItem]) -> Option<String> {
    let microg_active = items.iter().any(|i| i.selected && is_microg_item(i));
    for sel in items.iter().filter(|i| i.selected && i.id != candidate.id) {
        if sel.conflicts.iter().any(|c| c == &candidate.id)
            || candidate.conflicts.iter().any(|c| c == &sel.id)
        {
            return Some(sel.id.clone());
        }
    }
    if microg_active
        && candidate.requires_gms == Some(true)
        && let Some(mg) = items.iter().find(|i| i.selected && is_microg_item(i))
    {
        return Some(mg.id.clone());
    }
    None
}

/// Detect any cycle in the `depends` graph using 3-color DFS.
pub fn detect_dependency_cycles(items: &[WizardItem]) -> Result<(), Vec<String>> {
    let mut deps_by_id: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for item in items {
        deps_by_id.insert(
            item.id.as_str(),
            item.depends.iter().map(String::as_str).collect(),
        );
    }

    // 0 = unvisited, 1 = visiting, 2 = done
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();

    fn dfs<'a>(
        node: &'a str,
        deps_by_id: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
    ) -> Option<Vec<String>> {
        state.insert(node, 1);
        stack.push(node);
        if let Some(deps) = deps_by_id.get(node) {
            for &dep in deps {
                match state.get(dep).copied().unwrap_or(0) {
                    1 => {
                        let start = stack.iter().position(|&n| n == dep).unwrap_or(0);
                        let mut cycle: Vec<String> =
                            stack[start..].iter().map(|s| (*s).to_string()).collect();
                        cycle.push(dep.to_string());
                        return Some(cycle);
                    }
                    0 if deps_by_id.contains_key(dep) => {
                        if let Some(cycle) = dfs(dep, deps_by_id, state, stack) {
                            return Some(cycle);
                        }
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node, 2);
        None
    }

    for item in items {
        if state.get(item.id.as_str()).copied().unwrap_or(0) == 0
            && let Some(cycle) = dfs(item.id.as_str(), &deps_by_id, &mut state, &mut stack)
        {
            return Err(cycle);
        }
    }
    Ok(())
}

/// Apply a checkbox/radio toggle at `toggled_idx`, enforcing transitive `depends`,
/// bidirectional `conflicts`, and MicroG-vs-GMS rules (while preserving `requires_gms = false`).
///
/// Returns human-readable adjustment notes describing auto-enabled/disabled items.
pub fn apply_selection_change(items: &mut [WizardItem], toggled_idx: usize) -> Vec<String> {
    let mut notes = Vec::new();
    let Some(target) = items.get(toggled_idx).cloned() else {
        return notes;
    };

    let selecting = if target.radio_group.is_some() {
        true
    } else {
        !target.selected
    };

    if selecting {
        // Select radio or checkbox
        if let Some(group) = target.radio_group.clone() {
            for (i, item) in items.iter_mut().enumerate() {
                if item.radio_group.as_deref() == Some(group.as_str()) {
                    item.selected = i == toggled_idx;
                }
            }
        } else {
            items[toggled_idx].selected = true;
        }

        // Transitively enable dependencies (BFS)
        let mut queue = vec![target.id.clone()];
        let mut seen = BTreeSet::new();
        seen.insert(target.id.clone());
        while let Some(cur_id) = queue.pop() {
            let cur_deps = items
                .iter()
                .find(|i| i.id == cur_id)
                .map(|i| i.depends.clone())
                .unwrap_or_default();
            for dep_id in cur_deps {
                if !seen.insert(dep_id.clone()) {
                    continue;
                }
                let dep_group = items
                    .iter()
                    .find(|i| i.id == dep_id)
                    .and_then(|i| i.radio_group.clone());
                if let Some(dep_item_idx) = items.iter().position(|i| i.id == dep_id) {
                    if !items[dep_item_idx].selected {
                        if let Some(grp) = dep_group {
                            for (i, it) in items.iter_mut().enumerate() {
                                if it.radio_group.as_deref() == Some(grp.as_str()) {
                                    it.selected = i == dep_item_idx;
                                }
                            }
                        } else {
                            items[dep_item_idx].selected = true;
                        }
                        notes.push(format!("Auto-enabled '{dep_id}' (required by '{cur_id}')"));
                    }
                    queue.push(dep_id);
                }
            }
        }

        // Enforce conflicts & MicroG-vs-GMS compatibility
        let active_conflicts: BTreeSet<(String, String)> = {
            let mut pairs = BTreeSet::new();
            let microg_active = items.iter().any(|i| i.selected && is_microg_item(i));
            let microg_id = items
                .iter()
                .find(|i| i.selected && is_microg_item(i))
                .map(|i| i.id.clone());

            for sel in items.iter().filter(|i| i.selected) {
                for c in &sel.conflicts {
                    pairs.insert((c.clone(), sel.id.clone()));
                }
            }
            for item in items.iter().filter(|i| i.selected) {
                for c in &item.conflicts {
                    if items.iter().any(|o| o.selected && &o.id == c) {
                        pairs.insert((item.id.clone(), c.clone()));
                    }
                }
                // MicroG blocks only `requires_gms == Some(true)` items; `Some(false)` stays allowed.
                if microg_active
                    && item.requires_gms == Some(true)
                    && let Some(ref mg_id) = microg_id
                {
                    pairs.insert((item.id.clone(), mg_id.clone()));
                }
            }
            pairs
        };

        // Disable conflicting items, keeping the item the user just toggled (unless it itself is blocked)
        for (drop_id, reason_id) in active_conflicts {
            if drop_id == target.id {
                continue;
            }
            if let Some(item) = items.iter_mut().find(|i| i.id == drop_id && i.selected) {
                item.selected = false;
                notes.push(format!(
                    "Disabled '{drop_id}' (conflicts with '{reason_id}')"
                ));
            }
        }
    } else {
        // Deselect checkbox and cascade-disable items depending on it
        items[toggled_idx].selected = false;
    }

    // Cascade-disable any selected item whose dependency is now unselected
    let mut changed = true;
    while changed {
        changed = false;
        let selected_set: BTreeSet<String> = items
            .iter()
            .filter(|i| i.selected)
            .map(|i| i.id.clone())
            .collect();
        let to_disable: Vec<(usize, String, String)> = items
            .iter()
            .enumerate()
            .filter(|(_, i)| i.selected)
            .filter_map(|(idx, i)| {
                let missing = i.depends.iter().find(|d| {
                    // Only enforce dependencies that exist as items in this list
                    items.iter().any(|x| &x.id == *d) && !selected_set.contains(*d)
                })?;
                Some((idx, i.id.clone(), missing.clone()))
            })
            .collect();
        for (idx, item_id, missing_dep) in to_disable {
            items[idx].selected = false;
            notes.push(format!(
                "Disabled '{item_id}' (missing dependency '{missing_dep}')"
            ));
            changed = true;
        }
    }

    notes
}

fn compute_budget(
    partition: &str,
    free_mb: u32,
    read_only_fs: bool,
    min_headroom_mb: u32,
    gross_required_mb: u32,
    reclaimed_aosp_mb: u32,
    enforce_ro: bool,
) -> PartitionBudget {
    let net_delta_mb = gross_required_mb as i32 - reclaimed_aosp_mb as i32;
    let remaining_after_mb = free_mb as i32 - net_delta_mb;
    let fits = if enforce_ro && read_only_fs && gross_required_mb > 0 {
        false
    } else {
        remaining_after_mb >= min_headroom_mb as i32
    };
    PartitionBudget {
        partition: partition.to_string(),
        free_mb,
        gross_required_mb,
        reclaimed_aosp_mb,
        net_delta_mb,
        min_headroom_mb,
        remaining_after_mb,
        fits,
        read_only_fs,
    }
}

/// Evaluate dependency/conflict state, net-delta storage budgets, and optimal install strategy.
pub fn resolve_plan(
    manifest: &WizardManifest,
    items: &[WizardItem],
    storage: &DeviceStorageState,
    user_strategy_override: Option<InstallStrategy>,
) -> ResolutionReport {
    let guard = manifest.compat.partition_space_guard.unwrap_or_default();

    let mut selected_ids = Vec::new();
    let mut auto_enabled_depends = Vec::new();
    let mut blocked_conflicts = Vec::new();
    let mut disabled_by_conflict = Vec::new();
    let mut total_download_kb = 0u32;

    let selected_set: BTreeSet<&str> = items
        .iter()
        .filter(|i| i.selected)
        .map(|i| i.id.as_str())
        .collect();

    for item in items {
        if item.selected {
            selected_ids.push(item.id.clone());
            total_download_kb = total_download_kb.saturating_add(item.download_kb.unwrap_or(0));
            for dep in &item.depends {
                if selected_set.contains(dep.as_str()) && !auto_enabled_depends.contains(dep) {
                    auto_enabled_depends.push(dep.clone());
                }
            }
        } else if let Some(blocker) = is_blocked_by_active_selection(item, items) {
            blocked_conflicts.push((item.id.clone(), blocker));
            if item.requires_gms == Some(true) {
                disabled_by_conflict.push(item.id.clone());
            }
        }
    }

    // Collect deduplicated replaced AOSP paths for selected items
    let mut replaced_aosp_set: BTreeSet<String> = BTreeSet::new();
    for item in items.iter().filter(|i| i.selected) {
        for p in &item.replaces_aosp {
            replaced_aosp_set.insert(p.clone());
        }
    }
    let replaced_aosp_paths: Vec<String> = replaced_aosp_set.iter().cloned().collect();

    let mut reclaimed_product = 0u32;
    let mut reclaimed_sysext = 0u32;
    for path in &replaced_aosp_set {
        let sz = storage
            .existing_aosp_sizes_mb
            .get(path)
            .copied()
            .unwrap_or(0);
        match aosp_path_partition(path) {
            "system_ext" => reclaimed_sysext = reclaimed_sysext.saturating_add(sz),
            "product" => reclaimed_product = reclaimed_product.saturating_add(sz),
            _ => {}
        }
    }

    // Helper to tally gross partition demand with optional Smart-Split offloading
    let calc_raw = |allow_smart_split: bool| -> (u32, u32, u32, Vec<String>) {
        let mut prod = 0u32;
        let mut sysext = 0u32;
        let mut data = 0u32;
        let mut offloaded = Vec::new();
        for item in items.iter().filter(|i| i.selected) {
            match item.install_target {
                InstallTarget::DataOnly => {
                    data = data.saturating_add(item.size_mb);
                }
                InstallTarget::DataPreferred if allow_smart_split => {
                    data = data.saturating_add(item.size_mb);
                    offloaded.push(item.id.clone());
                }
                InstallTarget::System | InstallTarget::DataPreferred => {
                    match item_partition(item) {
                        "system_ext" => sysext = sysext.saturating_add(item.size_mb),
                        "data" => data = data.saturating_add(item.size_mb),
                        _ => prod = prod.saturating_add(item.size_mb),
                    }
                }
            }
        }
        (prod, sysext, data, offloaded)
    };

    let (nat_prod, nat_sysext, nat_data, _) = calc_raw(false);
    let nat_prod_b = compute_budget(
        "/product",
        storage.product_free_mb,
        storage.product_fs.is_read_only(),
        guard.product_min_mb,
        nat_prod,
        reclaimed_product,
        true,
    );
    let nat_sysext_b = compute_budget(
        "/system_ext",
        storage.system_ext_free_mb,
        storage.system_ext_fs.is_read_only(),
        guard.system_ext_min_mb,
        nat_sysext,
        reclaimed_sysext,
        true,
    );
    let nat_data_b = compute_budget(
        "/data",
        storage.data_free_mb,
        false,
        guard.data_min_mb,
        nat_data,
        0,
        false,
    );

    let (spl_prod, spl_sysext, spl_data, spl_offloaded) = calc_raw(true);
    let spl_prod_b = compute_budget(
        "/product",
        storage.product_free_mb,
        storage.product_fs.is_read_only(),
        guard.product_min_mb,
        spl_prod,
        reclaimed_product,
        true,
    );
    let spl_sysext_b = compute_budget(
        "/system_ext",
        storage.system_ext_free_mb,
        storage.system_ext_fs.is_read_only(),
        guard.system_ext_min_mb,
        spl_sysext,
        reclaimed_sysext,
        true,
    );
    let spl_data_b = compute_budget(
        "/data",
        storage.data_free_mb,
        false,
        guard.data_min_mb,
        spl_data,
        0,
        false,
    );

    let sys_ro_with_payload = (storage.product_fs.is_read_only() && nat_prod > 0)
        || (storage.system_ext_fs.is_read_only() && nat_sysext > 0);

    let recommended_strategy = if sys_ro_with_payload {
        if storage.has_root_modules_dir {
            InstallStrategy::SystemlessOverlay
        } else {
            InstallStrategy::SuperResizeRequired
        }
    } else if nat_prod_b.fits && nat_sysext_b.fits && nat_data_b.fits {
        InstallStrategy::NativePartition
    } else if !spl_offloaded.is_empty() && spl_prod_b.fits && spl_sysext_b.fits && spl_data_b.fits {
        InstallStrategy::SmartDataSplit
    } else if storage.has_root_modules_dir {
        InstallStrategy::SystemlessOverlay
    } else {
        InstallStrategy::SuperResizeRequired
    };

    let effective_strategy = user_strategy_override.unwrap_or(recommended_strategy);

    let (product, system_ext, data, smart_split_offloaded_ids) = match effective_strategy {
        InstallStrategy::SmartDataSplit => (spl_prod_b, spl_sysext_b, spl_data_b, spl_offloaded),
        InstallStrategy::SystemlessOverlay => {
            // Systemless overlay lives under /data/adb/modules_update/ without touching RO partitions.
            let total_overlay_mb = nat_prod.saturating_add(nat_sysext).saturating_add(nat_data);
            (
                compute_budget(
                    "/product",
                    storage.product_free_mb,
                    storage.product_fs.is_read_only(),
                    0,
                    0,
                    0,
                    false,
                ),
                compute_budget(
                    "/system_ext",
                    storage.system_ext_free_mb,
                    storage.system_ext_fs.is_read_only(),
                    0,
                    0,
                    0,
                    false,
                ),
                compute_budget(
                    "/data",
                    storage.data_free_mb,
                    false,
                    guard.data_min_mb,
                    total_overlay_mb,
                    0,
                    false,
                ),
                Vec::new(),
            )
        }
        InstallStrategy::NativePartition | InstallStrategy::SuperResizeRequired => {
            (nat_prod_b, nat_sysext_b, nat_data_b, Vec::new())
        }
    };

    let requires_signature_spoofing = items
        .iter()
        .any(|i| i.selected && i.requires_signature_spoofing);
    let gms_selected = items
        .iter()
        .any(|i| i.selected && !is_microg_item(i) && i.id.to_ascii_lowercase().contains("core"));
    let requires_gms_warning =
        manifest.compat.check_first_boot_gms && gms_selected && !storage.first_boot_gms_clean;

    let mut warnings = Vec::new();
    if sys_ro_with_payload {
        warnings.push(
            "Read-only EROFS partition detected — switch to Systemless Overlay or aura-super Resize."
                .into(),
        );
    }
    if !product.fits && effective_strategy != InstallStrategy::SystemlessOverlay {
        warnings.push(format!(
            "/product short by {} MB after replacing {} MB AOSP apps.",
            (guard.product_min_mb as i32 - product.remaining_after_mb).max(0),
            product.reclaimed_aosp_mb
        ));
    }
    if !system_ext.fits && effective_strategy != InstallStrategy::SystemlessOverlay {
        warnings.push(format!(
            "/system_ext short by {} MB after replacing {} MB AOSP apps.",
            (guard.system_ext_min_mb as i32 - system_ext.remaining_after_mb).max(0),
            system_ext.reclaimed_aosp_mb
        ));
    }
    if requires_gms_warning {
        warnings.push(
            "Dirty flash detected (/data/system/users/0 exists) — GMS permissions may require pm grant helper."
                .into(),
        );
    }
    if requires_signature_spoofing && !storage.signature_spoofing_supported {
        warnings.push("MicroG requires ROM signature spoofing support (not yet detected).".into());
    }

    ResolutionReport {
        selected_ids,
        auto_enabled_depends,
        blocked_conflicts,
        disabled_by_conflict,
        product,
        system_ext,
        data,
        total_download_kb,
        smart_split_offloaded_ids,
        recommended_strategy,
        effective_strategy,
        requires_signature_spoofing,
        requires_gms_warning,
        replaced_aosp_paths,
        warnings,
    }
}
