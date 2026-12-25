//! Stage 1 KMI-safe kernel tuning (compatible with all 3 Trust Modes: Ghost-Session, Vault, Full).
//!
//! Covers ZSTD-ZRAM, MGLRU, TCP congestion control (`bbr`/`bbr2`/`bbr3`), I/O schedulers,
//! per-cgroup EAS/`uclamp` profiles, safe efficiency frequency capping, and KMI checks for
//! optional feature LKMs (WireGuard, Docker Overlay/Netfilter, `btrfs`/`ntfs3`, USB-HID gadget).

use std::collections::BTreeMap;

use aura_pkg::TuningSection;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by Stage 1 / Stage 2 tuning validation and application.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TuneError {
    #[error("invalid tuning parameter: {0}")]
    InvalidParam(String),
    #[error("KMI mismatch: running='{running}', lkm='{lkm}'")]
    KmiMismatch { running: String, lkm: String },
    #[error("DTBO GPU tuning rejected: {0}")]
    DtboGateRejected(String),
    #[error("I/O error on '{node}': {message}")]
    Io { node: String, message: String },
}

pub type TuneResult<T> = Result<T, TuneError>;

/// High-level AURA Tune profile preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuneProfileKind {
    Battery,
    #[default]
    Balanced,
    Performance,
    Gaming,
}

impl TuneProfileKind {
    pub const ALL: [Self; 4] = [
        Self::Battery,
        Self::Balanced,
        Self::Performance,
        Self::Gaming,
    ];

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "battery" | "eco" => Some(Self::Battery),
            "balanced" | "default" => Some(Self::Balanced),
            "performance" | "perf" => Some(Self::Performance),
            "gaming" | "game" => Some(Self::Gaming),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Battery => "battery",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
            Self::Gaming => "gaming",
        }
    }
}

/// ZSTD/LZ4 ZRAM and VM watermark configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZramConfig {
    pub size_percent: u8,
    pub algorithm: String,
    pub page_cluster: u8,
    pub swappiness: u8,
    pub watermark_scale_factor: u16,
}

impl ZramConfig {
    pub fn validate(&self) -> TuneResult<()> {
        if !(50..=75).contains(&self.size_percent) {
            return Err(TuneError::InvalidParam(format!(
                "zram.size_percent must be 50..=75 (got {})",
                self.size_percent
            )));
        }
        if !matches!(self.algorithm.as_str(), "zstd" | "lz4") {
            return Err(TuneError::InvalidParam(format!(
                "zram.algorithm must be 'zstd' or 'lz4' (got '{}')",
                self.algorithm
            )));
        }
        if self.swappiness > 200 {
            return Err(TuneError::InvalidParam(format!(
                "zram.swappiness must be 0..=200 (got {})",
                self.swappiness
            )));
        }
        if !(10..=500).contains(&self.watermark_scale_factor) {
            return Err(TuneError::InvalidParam(format!(
                "zram.watermark_scale_factor must be 10..=500 (got {})",
                self.watermark_scale_factor
            )));
        }
        Ok(())
    }

    /// Computes target ZRAM disk size in bytes from total RAM (MiB).
    pub fn disksize_bytes(&self, ram_mb: u64) -> u64 {
        let total = ram_mb.saturating_mul(1024 * 1024);
        total.saturating_mul(u64::from(self.size_percent)) / 100
    }
}

/// Multi-Gen LRU (MGLRU) configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MglruConfig {
    pub enabled_mask: u8,
    pub min_ttl_ms: u32,
}

impl Default for MglruConfig {
    fn default() -> Self {
        Self {
            enabled_mask: 7,
            min_ttl_ms: 1000,
        }
    }
}

impl MglruConfig {
    pub fn validate(&self) -> TuneResult<()> {
        if self.enabled_mask > 7 {
            return Err(TuneError::InvalidParam(format!(
                "mglru.enabled_mask must be 0..=7 (got {})",
                self.enabled_mask
            )));
        }
        Ok(())
    }
}

/// TCP congestion control, qdisc, and ECN configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpCongestionConfig {
    pub congestion: String,
    pub qdisc: String,
    pub ecn: u8,
    pub require_tcp_bbr_lkm: bool,
}

impl TcpCongestionConfig {
    pub fn validate(&self) -> TuneResult<()> {
        if !matches!(self.congestion.as_str(), "bbr" | "bbr2" | "bbr3" | "cubic") {
            return Err(TuneError::InvalidParam(format!(
                "tcp.congestion must be bbr|bbr2|bbr3|cubic (got '{}')",
                self.congestion
            )));
        }
        if !matches!(self.qdisc.as_str(), "fq" | "fq_codel") {
            return Err(TuneError::InvalidParam(format!(
                "tcp.qdisc must be fq|fq_codel (got '{}')",
                self.qdisc
            )));
        }
        if self.ecn > 2 {
            return Err(TuneError::InvalidParam(format!(
                "tcp.ecn must be 0..=2 (got {})",
                self.ecn
            )));
        }
        Ok(())
    }
}

/// Block I/O scheduler tuning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoSchedulerConfig {
    pub device_glob: String,
    pub scheduler: String,
    pub read_ahead_kb: u32,
    pub iostats: bool,
}

impl IoSchedulerConfig {
    pub fn validate(&self) -> TuneResult<()> {
        if !matches!(
            self.scheduler.as_str(),
            "mq-deadline" | "kyber" | "bfq" | "none"
        ) {
            return Err(TuneError::InvalidParam(format!(
                "io.scheduler must be mq-deadline|kyber|bfq|none (got '{}')",
                self.scheduler
            )));
        }
        if !(16..=2048).contains(&self.read_ahead_kb) {
            return Err(TuneError::InvalidParam(format!(
                "io.read_ahead_kb must be 16..=2048 (got {})",
                self.read_ahead_kb
            )));
        }
        Ok(())
    }
}

/// Per-cgroup EAS / `uclamp` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupUclampSpec {
    pub cgroup: String,
    pub uclamp_min: u8,
    pub uclamp_max: u8,
}

impl CgroupUclampSpec {
    pub fn validate(&self) -> TuneResult<()> {
        if !matches!(
            self.cgroup.as_str(),
            "top-app" | "foreground" | "background" | "dex2oat"
        ) {
            return Err(TuneError::InvalidParam(format!(
                "unsupported cgroup '{}' (expected top-app|foreground|background|dex2oat)",
                self.cgroup
            )));
        }
        if self.uclamp_max > 100 || self.uclamp_min > self.uclamp_max {
            return Err(TuneError::InvalidParam(format!(
                "invalid uclamp bounds for '{}': min={}, max={} (require min <= max <= 100)",
                self.cgroup, self.uclamp_min, self.uclamp_max
            )));
        }
        Ok(())
    }
}

/// Safe efficiency frequency capping (0% crash risk — never undervolts or overclocks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EfficiencyCapConfig {
    pub prime_max_khz: Option<u32>,
    pub big_max_khz: Option<u32>,
    pub uclamp_max_cap: u8,
}

impl EfficiencyCapConfig {
    pub fn validate(&self) -> TuneResult<()> {
        if !(20..=100).contains(&self.uclamp_max_cap) {
            return Err(TuneError::InvalidParam(format!(
                "efficiency_cap.uclamp_max_cap must be 20..=100 (got {})",
                self.uclamp_max_cap
            )));
        }
        Ok(())
    }
}

/// Optional KMI-verified feature LKMs supported by AURA Tune.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureLkmKind {
    WireGuard,
    DockerOverlayNetfilter,
    Btrfs,
    Ntfs3,
    UsbHidGadget,
}

impl FeatureLkmKind {
    pub const fn module_name(self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard.ko",
            Self::DockerOverlayNetfilter => "overlay.ko",
            Self::Btrfs => "btrfs.ko",
            Self::Ntfs3 => "ntfs3.ko",
            Self::UsbHidGadget => "usb_f_hid.ko",
        }
    }
}

/// Verify that an optional feature LKM targets the exact same GKI KMI series as the running kernel.
pub fn check_kmi_lkm_compat(running_kmi: &str, lkm_kmi: &str) -> TuneResult<()> {
    let run = running_kmi.trim();
    let lkm = lkm_kmi.trim();
    if run.is_empty() || lkm.is_empty() || !run.eq_ignore_ascii_case(lkm) {
        return Err(TuneError::KmiMismatch {
            running: run.to_string(),
            lkm: lkm.to_string(),
        });
    }
    Ok(())
}

/// Complete declarative Stage 1 AURA Tune profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage1Profile {
    pub kind: TuneProfileKind,
    pub ram_mb: u64,
    pub zram: ZramConfig,
    pub mglru: MglruConfig,
    pub tcp: TcpCongestionConfig,
    pub io: IoSchedulerConfig,
    pub uclamp: Vec<CgroupUclampSpec>,
    pub efficiency_cap: EfficiencyCapConfig,
    pub optional_lkms: Vec<FeatureLkmKind>,
}

impl Stage1Profile {
    /// Builds a validated preset profile scaled for `ram_mb`.
    pub fn preset(kind: TuneProfileKind, ram_mb: u64) -> Self {
        let (size_pct, swappiness, wmark, cong, qdisc, sched, ra_kb, cap, uclamp) = match kind {
            TuneProfileKind::Battery => (
                75,
                120,
                60,
                "bbr",
                "fq_codel",
                "kyber",
                128,
                75,
                vec![
                    CgroupUclampSpec {
                        cgroup: "top-app".into(),
                        uclamp_min: 5,
                        uclamp_max: 75,
                    },
                    CgroupUclampSpec {
                        cgroup: "foreground".into(),
                        uclamp_min: 0,
                        uclamp_max: 60,
                    },
                    CgroupUclampSpec {
                        cgroup: "background".into(),
                        uclamp_min: 0,
                        uclamp_max: 30,
                    },
                    CgroupUclampSpec {
                        cgroup: "dex2oat".into(),
                        uclamp_min: 0,
                        uclamp_max: 40,
                    },
                ],
            ),
            TuneProfileKind::Balanced => (
                60,
                100,
                100,
                "bbr",
                "fq",
                "mq-deadline",
                256,
                100,
                vec![
                    CgroupUclampSpec {
                        cgroup: "top-app".into(),
                        uclamp_min: 10,
                        uclamp_max: 100,
                    },
                    CgroupUclampSpec {
                        cgroup: "foreground".into(),
                        uclamp_min: 0,
                        uclamp_max: 80,
                    },
                    CgroupUclampSpec {
                        cgroup: "background".into(),
                        uclamp_min: 0,
                        uclamp_max: 40,
                    },
                    CgroupUclampSpec {
                        cgroup: "dex2oat".into(),
                        uclamp_min: 0,
                        uclamp_max: 60,
                    },
                ],
            ),
            TuneProfileKind::Performance => (
                50,
                80,
                150,
                "bbr2",
                "fq",
                "kyber",
                512,
                100,
                vec![
                    CgroupUclampSpec {
                        cgroup: "top-app".into(),
                        uclamp_min: 25,
                        uclamp_max: 100,
                    },
                    CgroupUclampSpec {
                        cgroup: "foreground".into(),
                        uclamp_min: 10,
                        uclamp_max: 95,
                    },
                    CgroupUclampSpec {
                        cgroup: "background".into(),
                        uclamp_min: 0,
                        uclamp_max: 50,
                    },
                    CgroupUclampSpec {
                        cgroup: "dex2oat".into(),
                        uclamp_min: 10,
                        uclamp_max: 85,
                    },
                ],
            ),
            TuneProfileKind::Gaming => (
                50,
                60,
                180,
                "bbr3",
                "fq",
                "mq-deadline",
                512,
                100,
                vec![
                    CgroupUclampSpec {
                        cgroup: "top-app".into(),
                        uclamp_min: 40,
                        uclamp_max: 100,
                    },
                    CgroupUclampSpec {
                        cgroup: "foreground".into(),
                        uclamp_min: 15,
                        uclamp_max: 100,
                    },
                    CgroupUclampSpec {
                        cgroup: "background".into(),
                        uclamp_min: 0,
                        uclamp_max: 35,
                    },
                    CgroupUclampSpec {
                        cgroup: "dex2oat".into(),
                        uclamp_min: 0,
                        uclamp_max: 30,
                    },
                ],
            ),
        };
        Self {
            kind,
            ram_mb: ram_mb.max(1024),
            zram: ZramConfig {
                size_percent: size_pct,
                algorithm: "zstd".into(),
                page_cluster: 0,
                swappiness,
                watermark_scale_factor: wmark,
            },
            mglru: MglruConfig::default(),
            tcp: TcpCongestionConfig {
                congestion: cong.into(),
                qdisc: qdisc.into(),
                ecn: 1,
                require_tcp_bbr_lkm: matches!(cong, "bbr" | "bbr2" | "bbr3"),
            },
            io: IoSchedulerConfig {
                device_glob: "sda".into(),
                scheduler: sched.into(),
                read_ahead_kb: ra_kb,
                iostats: false,
            },
            uclamp,
            efficiency_cap: EfficiencyCapConfig {
                prime_max_khz: if kind == TuneProfileKind::Battery {
                    Some(2_200_000)
                } else {
                    None
                },
                big_max_khz: if kind == TuneProfileKind::Battery {
                    Some(1_900_000)
                } else {
                    None
                },
                uclamp_max_cap: cap,
            },
            optional_lkms: Vec::new(),
        }
    }

    /// Converts an `aura-manifest.toml` Schema v3 `[tuning]` table into a validated Stage 1 profile.
    pub fn from_schema_v3(tuning: &TuningSection, ram_mb: u64) -> TuneResult<Self> {
        let base_kind = tuning
            .uclamp_profile
            .as_deref()
            .and_then(TuneProfileKind::from_slug)
            .unwrap_or(TuneProfileKind::Balanced);
        let mut profile = Self::preset(base_kind, ram_mb);
        if let Some(algo) = &tuning.zram_algo {
            profile.zram.algorithm = algo.trim().to_ascii_lowercase();
        }
        if let Some(tcp) = &tuning.tcp_congestion {
            let norm = tcp.trim().to_ascii_lowercase();
            profile.tcp.require_tcp_bbr_lkm = norm.starts_with("bbr");
            profile.tcp.congestion = norm;
        }
        if let Some(sched) = &tuning.io_scheduler {
            profile.io.scheduler = sched.trim().to_ascii_lowercase();
        }
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> TuneResult<()> {
        self.zram.validate()?;
        self.mglru.validate()?;
        self.tcp.validate()?;
        self.io.validate()?;
        self.efficiency_cap.validate()?;
        for spec in &self.uclamp {
            spec.validate()?;
        }
        Ok(())
    }
}

/// A single deterministic sysfs/procfs tuning write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneAction {
    pub node: String,
    pub value: String,
    pub subsystem: String,
}

/// Outcome summary returned by [`apply_stage1_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TuneApplyReport {
    pub dry_run: bool,
    pub applied: Vec<TuneAction>,
    pub skipped_missing: Vec<String>,
}

/// Mockable sysfs/procfs adapter keeping `aura-tune` pure and testable without root.
pub trait TuneSysAdapter {
    fn node_exists(&self, path: &str) -> bool;
    fn read_node(&self, path: &str) -> Option<String>;
    fn write_node(&mut self, path: &str, value: &str) -> TuneResult<()>;
}

/// In-memory mock sysfs/procfs adapter for CI tests and WASM demos.
#[derive(Debug, Clone, Default)]
pub struct MockTuneSys {
    pub nodes: BTreeMap<String, String>,
}

impl MockTuneSys {
    pub fn with_standard_android_nodes() -> Self {
        let mut nodes = BTreeMap::new();
        for p in [
            "/sys/block/zram0/comp_algorithm",
            "/sys/block/zram0/disksize",
            "/proc/sys/vm/page-cluster",
            "/proc/sys/vm/swappiness",
            "/proc/sys/vm/watermark_scale_factor",
            "/sys/kernel/mm/lru_gen/enabled",
            "/sys/kernel/mm/lru_gen/min_ttl_ms",
            "/proc/sys/net/ipv4/tcp_congestion_control",
            "/proc/sys/net/core/default_qdisc",
            "/proc/sys/net/ipv4/tcp_ecn",
            "/sys/block/sda/queue/scheduler",
            "/sys/block/sda/queue/read_ahead_kb",
            "/sys/block/sda/queue/iostats",
            "/dev/cpuctl/top-app/cpu.uclamp.min",
            "/dev/cpuctl/top-app/cpu.uclamp.max",
            "/dev/cpuctl/foreground/cpu.uclamp.min",
            "/dev/cpuctl/foreground/cpu.uclamp.max",
            "/dev/cpuctl/background/cpu.uclamp.min",
            "/dev/cpuctl/background/cpu.uclamp.max",
            "/dev/cpuctl/dex2oat/cpu.uclamp.min",
            "/dev/cpuctl/dex2oat/cpu.uclamp.max",
        ] {
            nodes.insert(p.to_string(), String::new());
        }
        Self { nodes }
    }
}

impl TuneSysAdapter for MockTuneSys {
    fn node_exists(&self, path: &str) -> bool {
        self.nodes.contains_key(path)
    }

    fn read_node(&self, path: &str) -> Option<String> {
        self.nodes.get(path).cloned()
    }

    fn write_node(&mut self, path: &str, value: &str) -> TuneResult<()> {
        if !self.nodes.contains_key(path) {
            return Err(TuneError::Io {
                node: path.to_string(),
                message: "ENOENT".into(),
            });
        }
        self.nodes.insert(path.to_string(), value.to_string());
        Ok(())
    }
}

/// Real Linux sysfs/procfs adapter (pure `std::fs`, zero `unsafe`).
#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxTuneSys;

#[cfg(target_os = "linux")]
impl TuneSysAdapter for LinuxTuneSys {
    fn node_exists(&self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }

    fn read_node(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn write_node(&mut self, path: &str, value: &str) -> TuneResult<()> {
        std::fs::write(path, value).map_err(|e| TuneError::Io {
            node: path.to_string(),
            message: e.to_string(),
        })
    }
}

/// Compiles a validated [`Stage1Profile`] into an ordered list of sysfs/procfs actions.
pub fn build_stage1_plan(profile: &Stage1Profile) -> TuneResult<Vec<TuneAction>> {
    profile.validate()?;
    let mut actions = vec![
        TuneAction {
            node: "/sys/block/zram0/comp_algorithm".into(),
            value: profile.zram.algorithm.clone(),
            subsystem: "zram".into(),
        },
        TuneAction {
            node: "/sys/block/zram0/disksize".into(),
            value: profile.zram.disksize_bytes(profile.ram_mb).to_string(),
            subsystem: "zram".into(),
        },
        TuneAction {
            node: "/proc/sys/vm/page-cluster".into(),
            value: profile.zram.page_cluster.to_string(),
            subsystem: "vm".into(),
        },
        TuneAction {
            node: "/proc/sys/vm/swappiness".into(),
            value: profile.zram.swappiness.to_string(),
            subsystem: "vm".into(),
        },
        TuneAction {
            node: "/proc/sys/vm/watermark_scale_factor".into(),
            value: profile.zram.watermark_scale_factor.to_string(),
            subsystem: "vm".into(),
        },
        TuneAction {
            node: "/sys/kernel/mm/lru_gen/enabled".into(),
            value: profile.mglru.enabled_mask.to_string(),
            subsystem: "mglru".into(),
        },
        TuneAction {
            node: "/sys/kernel/mm/lru_gen/min_ttl_ms".into(),
            value: profile.mglru.min_ttl_ms.to_string(),
            subsystem: "mglru".into(),
        },
        TuneAction {
            node: "/proc/sys/net/core/default_qdisc".into(),
            value: profile.tcp.qdisc.clone(),
            subsystem: "tcp".into(),
        },
        TuneAction {
            node: "/proc/sys/net/ipv4/tcp_congestion_control".into(),
            value: profile.tcp.congestion.clone(),
            subsystem: "tcp".into(),
        },
        TuneAction {
            node: "/proc/sys/net/ipv4/tcp_ecn".into(),
            value: profile.tcp.ecn.to_string(),
            subsystem: "tcp".into(),
        },
        TuneAction {
            node: format!("/sys/block/{}/queue/scheduler", profile.io.device_glob),
            value: profile.io.scheduler.clone(),
            subsystem: "io".into(),
        },
        TuneAction {
            node: format!("/sys/block/{}/queue/read_ahead_kb", profile.io.device_glob),
            value: profile.io.read_ahead_kb.to_string(),
            subsystem: "io".into(),
        },
        TuneAction {
            node: format!("/sys/block/{}/queue/iostats", profile.io.device_glob),
            value: u8::from(profile.io.iostats).to_string(),
            subsystem: "io".into(),
        },
    ];

    for spec in &profile.uclamp {
        let capped_max = spec.uclamp_max.min(profile.efficiency_cap.uclamp_max_cap);
        let eff_min = spec.uclamp_min.min(capped_max);
        actions.push(TuneAction {
            node: format!("/dev/cpuctl/{}/cpu.uclamp.min", spec.cgroup),
            value: eff_min.to_string(),
            subsystem: "uclamp".into(),
        });
        actions.push(TuneAction {
            node: format!("/dev/cpuctl/{}/cpu.uclamp.max", spec.cgroup),
            value: capped_max.to_string(),
            subsystem: "uclamp".into(),
        });
    }

    if let Some(prime_khz) = profile.efficiency_cap.prime_max_khz {
        actions.push(TuneAction {
            node: "/sys/devices/system/cpu/cpufreq/policy7/scaling_max_freq".into(),
            value: prime_khz.to_string(),
            subsystem: "efficiency_cap".into(),
        });
    }
    if let Some(big_khz) = profile.efficiency_cap.big_max_khz {
        actions.push(TuneAction {
            node: "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq".into(),
            value: big_khz.to_string(),
            subsystem: "efficiency_cap".into(),
        });
    }
    Ok(actions)
}

/// Applies (or dry-runs) a Stage 1 plan honestly, skipping absent sysfs/procfs nodes.
pub fn apply_stage1_plan<S: TuneSysAdapter>(
    sys: &mut S,
    plan: &[TuneAction],
    dry_run: bool,
) -> TuneResult<TuneApplyReport> {
    let mut report = TuneApplyReport {
        dry_run,
        ..TuneApplyReport::default()
    };
    for action in plan {
        if !sys.node_exists(&action.node) {
            report.skipped_missing.push(action.node.clone());
            continue;
        }
        if !dry_run {
            sys.write_node(&action.node, &action.value)?;
        }
        report.applied.push(action.clone());
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage1_presets_validate_and_apply_honestly_with_missing_nodes() {
        for kind in TuneProfileKind::ALL {
            let profile = Stage1Profile::preset(kind, 12_288);
            profile.validate().unwrap();
            let plan = build_stage1_plan(&profile).unwrap();
            assert!(!plan.is_empty());

            let mut sys = MockTuneSys::with_standard_android_nodes();
            let report = apply_stage1_plan(&mut sys, &plan, false).unwrap();
            assert_eq!(
                sys.read_node("/sys/block/zram0/comp_algorithm").as_deref(),
                Some("zstd")
            );
            assert_eq!(
                sys.read_node("/proc/sys/vm/page-cluster").as_deref(),
                Some("0")
            );
            assert_eq!(
                sys.read_node("/sys/kernel/mm/lru_gen/enabled").as_deref(),
                Some("7")
            );
            if kind == TuneProfileKind::Battery {
                // Policy 4/7 nodes absent in mock -> honestly reported as skipped_missing.
                assert_eq!(report.skipped_missing.len(), 2);
            } else {
                assert!(report.skipped_missing.is_empty());
            }
        }
    }

    #[test]
    fn stage1_converts_schema_v3_tuning_and_checks_kmi_lkm_compat() {
        let sec = TuningSection {
            zram_algo: Some("zstd".into()),
            tcp_congestion: Some("bbr3".into()),
            io_scheduler: Some("kyber".into()),
            uclamp_profile: Some("gaming".into()),
        };
        let profile = Stage1Profile::from_schema_v3(&sec, 16_384).unwrap();
        assert_eq!(profile.kind, TuneProfileKind::Gaming);
        assert_eq!(profile.tcp.congestion, "bbr3");
        assert!(profile.tcp.require_tcp_bbr_lkm);
        assert_eq!(profile.io.scheduler, "kyber");
        assert_eq!(profile.zram.disksize_bytes(16_384), 8_589_934_592);

        assert!(check_kmi_lkm_compat("android14-6.1", "android14-6.1").is_ok());
        assert!(matches!(
            check_kmi_lkm_compat("android14-6.1", "android16-6.12"),
            Err(TuneError::KmiMismatch { .. })
        ));
    }

    #[test]
    fn stage1_rejects_invalid_bounds() {
        let mut bad = Stage1Profile::preset(TuneProfileKind::Balanced, 8192);
        bad.zram.size_percent = 95;
        assert!(bad.validate().is_err());

        let mut bad_uclamp = Stage1Profile::preset(TuneProfileKind::Balanced, 8192);
        bad_uclamp.uclamp[0].uclamp_min = 90;
        bad_uclamp.uclamp[0].uclamp_max = 50;
        assert!(bad_uclamp.validate().is_err());
    }
}
