//! Focused `aurad` helpers for Per-UID Grant persistence/listing and AURA Tune auto-switching.

use std::collections::BTreeMap;
use std::path::Path;

use aura_core::GrantAppEntry;
use aura_su::{FsOps, GrantSpec, SysEnv};

pub const GRANTS_TOML_PATH: &str = "/data/adb/aura/grants.toml";
pub const GRANTS_SIG_PATH: &str = "/data/adb/aura/grants.sig";

/// Merges `/data/system/packages.list` with active in-memory/kernel AURA-SU grants.
/// Never panics on missing or malformed lines; sorts granted entries first, then by label.
pub fn list_installed_packages_with_grants(
    sys: &dyn SysEnv,
    active_grants: &BTreeMap<u32, GrantSpec>,
) -> Vec<GrantAppEntry> {
    let mut by_uid: BTreeMap<u32, GrantAppEntry> = BTreeMap::new();
    if let Ok(raw) = sys.read_to_string(Path::new("/data/system/packages.list")) {
        for line in raw.lines() {
            let mut cols = line.split_whitespace();
            let Some(pkg) = cols.next() else {
                continue;
            };
            let Some(uid) = cols.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if by_uid.contains_key(&uid) {
                continue;
            }
            let is_system = uid < 10_000
                || pkg.starts_with("com.android.")
                || pkg.starts_with("com.google.android.gms")
                || pkg == "android";
            let label = pkg
                .rsplit('.')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(pkg)
                .to_string();
            let grant = active_grants.get(&uid);
            by_uid.insert(
                uid,
                GrantAppEntry {
                    uid,
                    package_name: pkg.to_string(),
                    label,
                    is_system,
                    granted: grant.is_some(),
                    roles_mask: grant.map_or(0, |g| g.roles),
                    flags_mask: grant.map_or(0, |g| g.flags),
                    ttl_secs: grant.map_or(0, |g| g.ttl_secs),
                },
            );
        }
    }

    // Include any granted UID absent from packages.list (e.g. shell 2000 or newly provisioned app).
    for (&uid, g) in active_grants {
        by_uid.entry(uid).or_insert_with(|| GrantAppEntry {
            uid,
            package_name: format!("uid.{uid}"),
            label: format!("UID {uid}"),
            is_system: uid < 10_000,
            granted: true,
            roles_mask: g.roles,
            flags_mask: g.flags,
            ttl_secs: g.ttl_secs,
        });
    }

    let mut out: Vec<GrantAppEntry> = by_uid.into_values().collect();
    out.sort_by(|a, b| {
        b.granted
            .cmp(&a.granted)
            .then_with(|| a.is_system.cmp(&b.is_system))
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
    out
}

/// Serializes active grants as `[[grants]]` TOML and writes atomically (`0600`).
/// When `key_path` holds a valid 32-byte/64-hex Ed25519 seed, also emits `grants.sig` (`0600`)
/// so `sync_signed_grants` reloads grants on reboot.
pub fn persist_grants_atomic(
    sys: &dyn FsOps,
    key_path: &Path,
    grants: &BTreeMap<u32, GrantSpec>,
) -> Result<(), String> {
    let mut toml_buf = String::from("# Managed atomically by aurad (0600)\n");
    for g in grants.values() {
        toml_buf.push_str(&format!(
            "\n[[grants]]\nuid = {}\nroles = {}\nflags = {}\nttl_secs = {}\n",
            g.uid, g.roles, g.flags, g.ttl_secs
        ));
    }
    let dir = Path::new("/data/adb/aura");
    let _ = sys.create_dir_all(dir);
    let grants_path = Path::new(GRANTS_TOML_PATH);
    sys.write_bytes(grants_path, toml_buf.as_bytes())
        .map_err(|e| format!("write {GRANTS_TOML_PATH}: {e}"))?;
    let _ = sys.set_permissions_mode(grants_path, 0o600);

    if let Ok(raw_key) = sys.read_bytes(key_path)
        && let Some(seed) = parse_key_seed_32(&raw_key)
    {
        let sig = aura_su::sign_grants_manifest(&seed, toml_buf.as_bytes());
        let mut sig_hex = String::with_capacity(129);
        for b in sig {
            use std::fmt::Write;
            let _ = write!(&mut sig_hex, "{b:02x}");
        }
        sig_hex.push('\n');
        let sig_path = Path::new(GRANTS_SIG_PATH);
        let _ = sys.write_bytes(sig_path, sig_hex.as_bytes());
        let _ = sys.set_permissions_mode(sig_path, 0o600);
    }
    Ok(())
}

fn parse_key_seed_32(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() == 32 {
        return raw.try_into().ok();
    }
    let s = std::str::from_utf8(raw).ok()?.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(feature = "full")]
pub struct TuneDaemonState {
    pub config: aura_tune::TuneAutoSwitchConfig,
    pub controller: aura_tune::AutoSwitchController,
    pub ram_mb: u64,
    pub matched_nodes: usize,
    pub total_nodes: usize,
    pub skipped_nodes: usize,
    pub failed_nodes: usize,
    pub live_probed: bool,
    pub config_path: std::path::PathBuf,
}

#[cfg(feature = "full")]
impl Default for TuneDaemonState {
    fn default() -> Self {
        let cfg_path = std::path::PathBuf::from(aura_tune::TUNE_PROFILES_PATH);
        let cfg = aura_tune::load_auto_switch_config(&cfg_path).unwrap_or_default();
        let initial = cfg.default_profile;
        Self {
            config: cfg,
            controller: aura_tune::AutoSwitchController::new(initial),
            ram_mb: aura_tune::detect_total_ram_mb(),
            matched_nodes: 0,
            total_nodes: 0,
            skipped_nodes: 0,
            failed_nodes: 0,
            live_probed: false,
            config_path: cfg_path,
        }
    }
}

#[cfg(feature = "full")]
impl TuneDaemonState {
    pub fn apply_profile(
        &mut self,
        profile_kind: aura_tune::TuneProfileKind,
        dry_run: bool,
    ) -> Result<aura_tune::TuneApplyReport, String> {
        let profile = aura_tune::Stage1Profile::preset(profile_kind, self.ram_mb);
        let plan = aura_tune::build_stage1_plan(&profile).map_err(|e| e.to_string())?;
        let total = plan.len();
        let report = {
            #[cfg(target_os = "linux")]
            {
                let mut sys = aura_tune::LinuxTuneSys;
                aura_tune::apply_stage1_plan(&mut sys, &plan, dry_run).map_err(|e| e.to_string())?
            }
            #[cfg(not(target_os = "linux"))]
            {
                let mut sys = aura_tune::MockTuneSys::with_standard_android_nodes();
                let _ = dry_run;
                aura_tune::apply_stage1_plan(&mut sys, &plan, true).map_err(|e| e.to_string())?
            }
        };
        let matched = report.applied.len();
        let skipped = report.skipped_missing.len() + report.skipped_unsupported.len();
        let failed = report.failed.len();
        self.total_nodes = total;
        self.matched_nodes = matched;
        self.skipped_nodes = skipped;
        self.failed_nodes = failed;
        self.live_probed = true;
        if !dry_run {
            self.controller.active_profile = profile_kind;
        }
        Ok(report)
    }

    pub fn apply_boot_default(&mut self) {
        let _ = self.apply_profile(self.config.default_profile, false);
    }

    pub fn ensure_probed(&mut self) {
        if !self.live_probed {
            let _ = self.apply_profile(self.controller.active_profile, true);
        }
    }

    pub fn build_ui_status(&mut self) -> aura_core::TuneUiStatus {
        self.ensure_probed();
        let map_prof = |p: aura_tune::TuneProfileKind| match p {
            aura_tune::TuneProfileKind::Battery => aura_core::TuneProfileUi::Battery,
            aura_tune::TuneProfileKind::Balanced => aura_core::TuneProfileUi::Balanced,
            aura_tune::TuneProfileKind::Performance => aura_core::TuneProfileUi::Performance,
            aura_tune::TuneProfileKind::Gaming => aura_core::TuneProfileUi::Gaming,
        };
        let app_profiles = self
            .config
            .app_profiles
            .iter()
            .map(|(k, &v)| (k.clone(), map_prof(v)))
            .collect();
        aura_core::TuneUiStatus {
            active_profile: map_prof(self.controller.active_profile),
            default_profile: map_prof(self.config.default_profile),
            auto_switch_enabled: self.config.auto_switch_enabled,
            foreground_package: self.controller.last_foreground.clone(),
            matched_nodes: self.matched_nodes,
            total_nodes: self.total_nodes,
            skipped_nodes: self.skipped_nodes,
            failed_nodes: self.failed_nodes,
            ram_mb: self.ram_mb,
            app_profiles,
            live_probed: self.live_probed,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn poll_auto_switch_tick(&mut self) {
        if !self.config.auto_switch_enabled {
            return;
        }
        use aura_tune::ForegroundAppObserver;
        let fg = aura_tune::AndroidForegroundObserver.current_foreground_package();
        if let Some(target) = self.controller.evaluate(&self.config, fg.as_deref()) {
            let _ = self.apply_profile(target, false);
        }
    }
}
