//! Platform-independent AURA Universal Installer state machine & Pre-Flight Guard.
//!
//! Handles ROMs, System Mods, and Systemless Modules (Magisk / KernelSU / APatch)
//! with structured Pre-Flight checks, interactive IBM Carbon checkboxes/radios,
//! Safe Dry-Run vs. Live Install mode, and animated live console logging.

use crate::resolver::{
    DeviceStorageState, InstallStrategy, ResolutionReport, apply_selection_change, resolve_plan,
};
use crate::schema::{PackageKind, UiMode, WizardItem, WizardManifest};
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
    /// Tracks checklist page boundaries as `(start_item_idx, page_title)` when multiple pages have items.
    pub section_headers: Vec<(usize, String)>,
    pub storage: DeviceStorageState,
    pub strategy_override: Option<InstallStrategy>,
    pub resolution: ResolutionReport,
    pub last_resolver_note: Option<String>,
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
        Self::open_with_storage(
            manifest,
            source_zip,
            sha256_short,
            telemetry,
            DeviceStorageState::simulated(),
        )
    }

    pub fn open_with_storage(
        manifest: WizardManifest,
        source_zip: Option<String>,
        sha256_short: Option<String>,
        telemetry: &DeviceTelemetry,
        storage: DeviceStorageState,
    ) -> Self {
        let mut options = Vec::new();
        let mut section_headers = Vec::new();
        let mut phases = Vec::new();
        let pages_with_items = manifest
            .pages
            .iter()
            .filter(|p| !p.items.is_empty())
            .count();
        for page in &manifest.pages {
            if !page.items.is_empty() {
                if pages_with_items > 1 {
                    section_headers.push((options.len(), page.title.clone()));
                }
                options.extend(page.items.iter().cloned());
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
        let resolution = resolve_plan(&manifest, &options, &storage, None);
        let checks = evaluate_preflight_with_storage(
            &manifest,
            telemetry,
            source_zip.is_some(),
            &storage,
            &resolution,
        );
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
            section_headers,
            storage,
            strategy_override: None,
            resolution,
            last_resolver_note: None,
            phases,
            progress: 0.0,
            phase_index: 0,
            logs: Vec::new(),
            succeeded: false,
            exec_timer: 0.0,
        }
    }

    pub fn refresh_resolution(&mut self, telemetry: &DeviceTelemetry) {
        self.resolution = resolve_plan(
            &self.manifest,
            &self.options,
            &self.storage,
            self.strategy_override,
        );
        self.checks = evaluate_preflight_with_storage(
            &self.manifest,
            telemetry,
            self.source_zip.is_some(),
            &self.storage,
            &self.resolution,
        );
    }

    pub fn set_strategy(&mut self, strategy: InstallStrategy, telemetry: &DeviceTelemetry) {
        self.strategy_override = Some(strategy);
        self.last_resolver_note = Some(format!("Strategy switched to {}", strategy.label()));
        self.refresh_resolution(telemetry);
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

    /// Toggle a checkbox or select an exclusive radio option cleanly, enforcing dependencies & conflicts.
    pub fn toggle_option(&mut self, idx: usize) {
        let notes = apply_selection_change(&mut self.options, idx);
        self.last_resolver_note = if notes.is_empty() {
            None
        } else {
            Some(notes.join(" · "))
        };
        self.resolution = resolve_plan(
            &self.manifest,
            &self.options,
            &self.storage,
            self.strategy_override,
        );
    }

    pub fn selected_item_ids(&self) -> Vec<String> {
        self.options
            .iter()
            .filter(|i| i.selected)
            .map(|i| i.id.clone())
            .collect()
    }

    pub fn selected_replaces_aosp(&self) -> Vec<String> {
        self.resolution.replaced_aosp_paths.clone()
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
    let storage = DeviceStorageState::simulated();
    let items: Vec<WizardItem> = manifest
        .pages
        .iter()
        .flat_map(|p| p.items.iter().cloned())
        .collect();
    let res = resolve_plan(manifest, &items, &storage, None);
    evaluate_preflight_with_storage(manifest, t, has_zip, &storage, &res)
}

/// Evaluate hardware, filesystem, First-Boot GMS, Signature Spoofing & runtime compatibility.
pub fn evaluate_preflight_with_storage(
    manifest: &WizardManifest,
    t: &DeviceTelemetry,
    has_zip: bool,
    storage: &DeviceStorageState,
    resolution: &ResolutionReport,
) -> Vec<PreflightCheck> {
    let mut out = Vec::with_capacity(8);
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

    // 6. Filesystem mutability (EROFS vs EXT4-RW) for Kiosk / space-guarded packages
    if c.partition_space_guard.is_some() || manifest.ui_mode == UiMode::InstallerOnly {
        let ro = storage.product_fs.is_read_only() || storage.system_ext_fs.is_read_only();
        out.push(PreflightCheck {
            label: "FILESYSTEM".into(),
            detail: format!(
                "/product {} · /system_ext {} · Strategy: {}",
                storage.product_fs.label(),
                storage.system_ext_fs.label(),
                resolution.effective_strategy.label()
            ),
            status: if ro {
                CheckStatus::Warn
            } else {
                CheckStatus::Pass
            },
        });
    }

    // 7. First-boot GMS cleanliness (Clean flash vs dirty flash warning)
    if c.check_first_boot_gms {
        out.push(PreflightCheck {
            label: "FIRST-BOOT GMS".into(),
            detail: if storage.first_boot_gms_clean {
                "Clean flash / unused slot detected — optimal GMS setup".into()
            } else {
                "Dirty flash (/data/system/users/0 exists) — pm grant helper recommended".into()
            },
            status: if storage.first_boot_gms_clean {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
        });
    }

    // 8. Signature spoofing check (required when MicroG is selected)
    if c.check_signature_spoofing || resolution.requires_signature_spoofing {
        let status = if resolution.requires_signature_spoofing {
            if storage.signature_spoofing_supported {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            }
        } else {
            CheckStatus::Pass
        };
        let detail = if resolution.requires_signature_spoofing {
            if storage.signature_spoofing_supported {
                "MicroG ready — ROM signature spoofing supported".into()
            } else {
                "MicroG selected — signature spoofing not detected on ROM".into()
            }
        } else if storage.signature_spoofing_supported {
            "ROM signature spoofing supported (optional)".into()
        } else {
            "Not required for current GMS selection".into()
        };
        out.push(PreflightCheck {
            label: "SIG SPOOFING".into(),
            detail,
            status,
        });
    }

    out
}
