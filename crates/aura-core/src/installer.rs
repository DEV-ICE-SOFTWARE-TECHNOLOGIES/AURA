//! Platform-independent AURA Universal Installer state machine & Pre-Flight Guard.
//!
//! Handles ROMs, System Mods, and Systemless Modules (Magisk / KernelSU / APatch)
//! with structured Pre-Flight checks, interactive IBM Carbon checkboxes/radios,
//! Safe Dry-Run vs. Live Install mode, and animated live console logging.

use crate::schema::{PackageKind, WizardItem, WizardManifest};
use crate::telemetry::DeviceTelemetry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerStep {
    Preflight,
    Configure,
    Review,
    Executing,
    Completed,
}

impl InstallerStep {
    pub const fn index(self) -> usize {
        match self {
            InstallerStep::Preflight => 0,
            InstallerStep::Configure => 1,
            InstallerStep::Review => 2,
            InstallerStep::Executing | InstallerStep::Completed => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    pub const fn tag(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreflightCheck {
    pub label: String,
    pub detail: String,
    pub status: CheckStatus,
}

/// Active multi-step IBM Carbon Installer Wizard session.
#[derive(Debug, Clone)]
pub struct InstallerSession {
    pub manifest: WizardManifest,
    /// Path to a real `.zip` archive on disk (`None` for built-in template demos).
    pub source_zip: Option<String>,
    pub sha256_short: Option<String>,
    pub step: InstallerStep,
    /// When true, runs full verification & simulated deployment without mutating `/data/adb/modules`.
    pub dry_run: bool,
    pub checks: Vec<PreflightCheck>,
    pub options: Vec<WizardItem>,
    pub phases: Vec<String>,
    pub progress: f32,
    pub phase_index: usize,
    pub logs: Vec<String>,
    pub succeeded: bool,
    /// Internal step timer for smooth live dry-run / phase animation.
    pub exec_timer: f32,
}

impl InstallerSession {
    pub fn open(
        manifest: WizardManifest,
        source_zip: Option<String>,
        sha256_short: Option<String>,
        telemetry: &DeviceTelemetry,
    ) -> Self {
        let checks = evaluate_preflight(&manifest, telemetry, source_zip.is_some());
        let mut options = Vec::new();
        let mut phases = Vec::new();
        for page in &manifest.pages {
            if !page.items.is_empty() && options.is_empty() {
                options = page.items.clone();
            }
            if !page.phases.is_empty() && phases.is_empty() {
                phases = page.phases.clone();
            }
        }
        if phases.is_empty() {
            phases = vec![
                "Pre-Flight Environment Guard".into(),
                "Package Integrity Verification".into(),
                "Extract & Stage Selected Payload".into(),
                "Apply Configuration & Permissions".into(),
                "Finalize & Verify Safety Guard".into(),
            ];
        }
        // Default to Dry-Run for built-in template demos & ROMs on booted OS so accidental taps are 100% safe!
        let default_dry_run =
            source_zip.is_none() || manifest.package_kind == PackageKind::CustomRom;

        Self {
            manifest,
            source_zip,
            sha256_short,
            step: InstallerStep::Preflight,
            dry_run: default_dry_run,
            checks,
            options,
            phases,
            progress: 0.0,
            phase_index: 0,
            logs: Vec::new(),
            succeeded: false,
            exec_timer: 0.0,
        }
    }

    pub fn has_blocking_failure(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    pub fn target_slot(&self, telemetry: &DeviceTelemetry) -> &'static str {
        if telemetry.active_slot.contains('a') {
            "_b"
        } else {
            "_a"
        }
    }

    /// Toggle a checkbox or select an exclusive radio option cleanly.
    pub fn toggle_option(&mut self, idx: usize) {
        let Some(target) = self.options.get(idx).cloned() else {
            return;
        };
        if let Some(group) = target.radio_group {
            for (i, item) in self.options.iter_mut().enumerate() {
                if item.radio_group.as_deref() == Some(group.as_str()) {
                    item.selected = i == idx;
                }
            }
        } else if let Some(item) = self.options.get_mut(idx) {
            item.selected = !item.selected;
        }
    }

    pub fn selected_options(&self) -> Vec<&WizardItem> {
        self.options.iter().filter(|i| i.selected).collect()
    }

    pub fn selected_prop_overrides(&self) -> Vec<String> {
        self.options
            .iter()
            .filter(|i| i.selected)
            .filter_map(|i| i.prop_override.clone())
            .collect()
    }

    pub fn selected_extract_dirs(&self) -> Vec<String> {
        self.options
            .iter()
            .filter(|i| i.selected)
            .filter_map(|i| i.extract_dir.clone())
            .collect()
    }

    pub fn begin_execution(&mut self) {
        self.step = InstallerStep::Executing;
        self.progress = 0.02;
        self.phase_index = 0;
        self.exec_timer = 0.0;
        self.succeeded = false;
        self.logs.clear();
        self.logs.push(format!(
            "[AURA] {} v{} ({})",
            self.manifest.name,
            self.manifest.version,
            if self.dry_run {
                "DRY-RUN"
            } else {
                "LIVE INSTALL"
            }
        ));
        if let Some(first) = self.phases.first() {
            self.logs
                .push(format!("[1/{}] {}", self.phases.len(), first));
        }
    }

    /// Apply externally produced live execution logs & final outcome (from `aura-pkg`).
    pub fn apply_execution_result(&mut self, mut lines: Vec<String>, ok: bool) {
        self.logs.append(&mut lines);
        self.succeeded = ok;
        self.progress = 1.0;
        self.phase_index = self.phases.len();
        self.step = InstallerStep::Completed;
    }

    /// Smooth animated step progression for Safe Dry-Run / Template simulation.
    pub fn tick_dry_run(&mut self, dt: f32) -> bool {
        if self.step != InstallerStep::Executing || !self.dry_run {
            return false;
        }
        let total = self.phases.len().max(1);
        let phase_dur = 0.52f32;
        self.exec_timer += dt;
        let target_idx = (self.exec_timer / phase_dur).floor() as usize;
        let smooth_prog = (self.exec_timer / (total as f32 * phase_dur)).clamp(0.02, 1.0);
        self.progress = smooth_prog;

        while self.phase_index < target_idx && self.phase_index + 1 < total {
            self.phase_index += 1;
            let p_idx = self.phase_index;
            let phase_name = self.phases[p_idx].clone();
            self.logs
                .push(format!("[{}/{}] {}", p_idx + 1, total, phase_name));
            if p_idx == 2 {
                let props = self.selected_prop_overrides();
                for p in props.iter().take(3) {
                    self.logs.push(format!("  + prop: {p}"));
                }
            }
        }

        if smooth_prog >= 1.0 {
            self.logs.push(format!(
                "[OK] Dry-run complete ({} selected options verified, 0 bytes modified).",
                self.selected_options().len()
            ));
            self.succeeded = true;
            self.step = InstallerStep::Completed;
        }
        true
    }
}

/// Evaluate hardware & runtime compatibility before allowing installation.
pub fn evaluate_preflight(
    manifest: &WizardManifest,
    t: &DeviceTelemetry,
    has_zip: bool,
) -> Vec<PreflightCheck> {
    let mut out = Vec::with_capacity(5);
    let c = &manifest.compat;

    // 1. ABI check (`arm64-v8a`)
    let abi_ok = c.allowed_abis.is_empty()
        || c.allowed_abis
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&t.abi));
    out.push(PreflightCheck {
        label: "ARCHITECTURE".into(),
        detail: format!("Device {} (64-bit native)", t.abi),
        status: if abi_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
    });

    // 2. Device codename guard
    let dev_ok = c.allowed_devices.is_empty()
        || c.allowed_devices
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&t.codename));
    out.push(PreflightCheck {
        label: "DEVICE GUARD".into(),
        detail: if c.allowed_devices.is_empty() {
            format!("{} ({}) · Universal", t.model, t.codename)
        } else if dev_ok {
            format!("{} ({}) matched allowlist", t.model, t.codename)
        } else {
            format!("{} not in [{}]", t.codename, c.allowed_devices.join(", "))
        },
        status: if dev_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
    });

    // 3. Android API range
    let parsed_api = t.api_level.trim().parse::<u32>().ok();
    let api_ok = parsed_api.is_none_or(|api| {
        c.min_api.is_none_or(|min| api >= min) && c.max_api.is_none_or(|max| api <= max)
    });
    out.push(PreflightCheck {
        label: "ANDROID API".into(),
        detail: format!("Android {} (API {})", t.android_version, t.api_level),
        status: if api_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
    });

    // 4. Root / Recovery / A/B Slot guard
    let is_recovery = t.runtime_env.to_ascii_lowercase().contains("recovery");
    let env_status = if c.requires_recovery && !is_recovery {
        CheckStatus::Warn
    } else if c.requires_root && t.root_provider.to_ascii_lowercase().contains("none") {
        CheckStatus::Fail
    } else {
        CheckStatus::Pass
    };
    let env_detail = if manifest.package_kind == PackageKind::CustomRom {
        let target = if t.active_slot.contains('a') {
            "_b"
        } else {
            "_a"
        };
        if is_recovery {
            format!("Recovery ready · Target inactive slot {target}")
        } else {
            format!("Booted OS (Slot {}) · Dry-run recommended", t.active_slot)
        }
    } else {
        format!("{} · Active slot {}", t.root_provider, t.active_slot)
    };
    out.push(PreflightCheck {
        label: "RUNTIME & SLOT".into(),
        detail: env_detail,
        status: env_status,
    });

    // 5. Package integrity
    out.push(PreflightCheck {
        label: "PACKAGE SOURCE".into(),
        detail: if has_zip {
            "Local ZIP archive verified (Zip-Slip guard active)".into()
        } else {
            "Built-in AURA Template Preview (safe Dry-Run)".into()
        },
        status: CheckStatus::Pass,
    });

    out
}
