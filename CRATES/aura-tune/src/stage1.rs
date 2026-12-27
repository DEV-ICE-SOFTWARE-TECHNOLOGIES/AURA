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

/// Per-node skip or failure entry recorded by [`apply_stage1_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneNodeFailure {
    pub node: String,
    pub value: String,
    pub subsystem: String,
    pub reason: String,
}

/// Outcome summary returned by [`apply_stage1_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TuneApplyReport {
    pub dry_run: bool,
    pub applied: Vec<TuneAction>,
    pub skipped_missing: Vec<String>,
    #[serde(default)]
    pub skipped_unsupported: Vec<TuneNodeFailure>,
    #[serde(default)]
    pub failed: Vec<TuneNodeFailure>,
}

/// Mockable sysfs/procfs adapter keeping `aura-tune` pure and testable without root.
pub trait TuneSysAdapter {
    fn node_exists(&self, path: &str) -> bool;
    fn read_node(&self, path: &str) -> Option<String>;
    fn write_node(&mut self, path: &str, value: &str) -> TuneResult<()>;

    /// Optionally performs safe swapoff -> reset -> comp_algorithm -> disksize -> mkswap -> swapon.
    /// Returns `None` when the adapter does not implement live ZRAM swap reconfiguration.
    fn reconfigure_zram(
        &mut self,
        _algorithm: &str,
        _disksize_bytes: u64,
    ) -> Option<TuneResult<()>> {
        None
    }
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
fn run_swap_tool(tool: &str, args: &[&str], node: &str) -> TuneResult<()> {
    let sys_path = format!("/system/bin/{tool}");
    let bin = if std::path::Path::new(&sys_path).is_file() {
        sys_path.as_str()
    } else {
        tool
    };
    let output = std::process::Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| TuneError::Io {
            node: node.to_string(),
            message: format!("spawn {bin}: {e}"),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(TuneError::Io {
            node: node.to_string(),
            message: format!(
                "{bin} {} exited {:?}: {stderr}",
                args.join(" "),
                output.status.code()
            ),
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn parse_mem_available_bytes(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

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

    fn reconfigure_zram(&mut self, algorithm: &str, disksize_bytes: u64) -> Option<TuneResult<()>> {
        const ZRAM_DEV: &str = "/dev/block/zram0";
        const ZRAM_SYS: &str = "/sys/block/zram0";
        const ZRAM_ALGO: &str = "/sys/block/zram0/comp_algorithm";
        const ZRAM_SIZE: &str = "/sys/block/zram0/disksize";
        const ZRAM_RESET: &str = "/sys/block/zram0/reset";
        const ZRAM_MM_STAT: &str = "/sys/block/zram0/mm_stat";
        const HEADROOM_BYTES: u64 = 512 * 1024 * 1024;

        let algo_raw = match std::fs::read_to_string(ZRAM_ALGO) {
            Ok(s) => s,
            Err(e) => {
                return Some(Err(TuneError::Io {
                    node: ZRAM_ALGO.into(),
                    message: e.to_string(),
                }));
            }
        };
        let mut active_algo = None;
        let mut algo_supported = false;
        for tok in algo_raw.split_whitespace() {
            let clean = tok.trim_matches(|c| c == '[' || c == ']');
            if tok.starts_with('[') && tok.ends_with(']') {
                active_algo = Some(clean.to_string());
            }
            if clean == algorithm {
                algo_supported = true;
            }
        }
        if !algo_supported {
            return Some(Err(TuneError::InvalidParam(format!(
                "zram algorithm '{algorithm}' unavailable (supported: {})",
                algo_raw.trim()
            ))));
        }

        let current_size = std::fs::read_to_string(ZRAM_SIZE)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let swap_active = std::fs::read_to_string("/proc/swaps")
            .map(|s| s.lines().any(|l| l.starts_with(ZRAM_DEV)))
            .unwrap_or(false);

        if swap_active && active_algo.as_deref() == Some(algorithm) && disksize_bytes > 0 {
            let diff = current_size.abs_diff(disksize_bytes);
            if diff.saturating_mul(20) <= disksize_bytes {
                return Some(Ok(()));
            }
        }

        // OOM safety guard before tearing down active swap.
        if swap_active {
            let mem_avail = std::fs::read_to_string("/proc/meminfo")
                .ok()
                .and_then(|s| parse_mem_available_bytes(&s))
                .unwrap_or(0);
            let orig_data = std::fs::read_to_string(ZRAM_MM_STAT)
                .ok()
                .and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
                .unwrap_or(0);
            if mem_avail <= orig_data.saturating_add(HEADROOM_BYTES) {
                return Some(Err(TuneError::Io {
                    node: ZRAM_SYS.into(),
                    message: format!(
                        "insufficient MemAvailable ({mem_avail} B) for safe swapoff (orig_data={orig_data} B + 512 MiB headroom)"
                    ),
                }));
            }
            if let Err(e) = run_swap_tool("swapoff", &[ZRAM_DEV], ZRAM_DEV) {
                return Some(Err(e));
            }
        }

        let reconfig_res = (|| -> TuneResult<()> {
            self.write_node(ZRAM_RESET, "1")?;
            self.write_node(ZRAM_ALGO, algorithm)?;
            self.write_node(ZRAM_SIZE, &disksize_bytes.to_string())?;
            run_swap_tool("mkswap", &[ZRAM_DEV], ZRAM_DEV)?;
            run_swap_tool("swapon", &[ZRAM_DEV], ZRAM_DEV)?;
            Ok(())
        })();

        if reconfig_res.is_err() && swap_active {
            let _ = run_swap_tool("swapon", &[ZRAM_DEV], ZRAM_DEV);
        }

        Some(reconfig_res)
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

/// Applies (or dry-runs) a Stage 1 plan honestly, skipping absent/unsupported nodes
/// and continuing past individual node failures so partial tuning still succeeds cleanly.
pub fn apply_stage1_plan<S: TuneSysAdapter>(
    sys: &mut S,
    plan: &[TuneAction],
    dry_run: bool,
) -> TuneResult<TuneApplyReport> {
    const ZRAM_ALGO_NODE: &str = "/sys/block/zram0/comp_algorithm";
    const ZRAM_SIZE_NODE: &str = "/sys/block/zram0/disksize";
    const TCP_CC_NODE: &str = "/proc/sys/net/ipv4/tcp_congestion_control";
    const TCP_AVAIL_NODE: &str = "/proc/sys/net/ipv4/tcp_available_congestion_control";
    const QDISC_NODE: &str = "/proc/sys/net/core/default_qdisc";

    let mut report = TuneApplyReport {
        dry_run,
        ..TuneApplyReport::default()
    };

    let mut zram_handled = false;
    if !dry_run {
        let algo_act = plan.iter().find(|a| a.node == ZRAM_ALGO_NODE);
        let size_act = plan.iter().find(|a| a.node == ZRAM_SIZE_NODE);
        if let (Some(aa), Some(sa)) = (algo_act, size_act)
            && sys.node_exists(ZRAM_ALGO_NODE)
            && sys.node_exists(ZRAM_SIZE_NODE)
            && let Ok(disksize_bytes) = sa.value.trim().parse::<u64>()
            && let Some(res) = sys.reconfigure_zram(aa.value.trim(), disksize_bytes)
        {
            zram_handled = true;
            match res {
                Ok(()) => {
                    report.applied.push(aa.clone());
                    report.applied.push(sa.clone());
                }
                Err(err) => {
                    let reason = err.to_string();
                    report.failed.push(TuneNodeFailure {
                        node: aa.node.clone(),
                        value: aa.value.clone(),
                        subsystem: aa.subsystem.clone(),
                        reason: reason.clone(),
                    });
                    report.failed.push(TuneNodeFailure {
                        node: sa.node.clone(),
                        value: sa.value.clone(),
                        subsystem: sa.subsystem.clone(),
                        reason,
                    });
                }
            }
        }
    }

    for action in plan {
        if zram_handled && (action.node == ZRAM_ALGO_NODE || action.node == ZRAM_SIZE_NODE) {
            continue;
        }
        if !sys.node_exists(&action.node) {
            report.skipped_missing.push(action.node.clone());
            continue;
        }

        if action.node == TCP_CC_NODE {
            let mut chosen = action.value.clone();
            if let Some(avail_raw) = sys.read_node(TCP_AVAIL_NODE) {
                let avail_trimmed = avail_raw.trim();
                if !avail_trimmed.is_empty() {
                    let avail: Vec<&str> = avail_trimmed.split_whitespace().collect();
                    if !avail.contains(&chosen.as_str()) {
                        if chosen.starts_with("bbr") && avail.contains(&"bbr") {
                            chosen = "bbr".into();
                        } else {
                            report.skipped_unsupported.push(TuneNodeFailure {
                                node: action.node.clone(),
                                value: action.value.clone(),
                                subsystem: action.subsystem.clone(),
                                reason: format!("unavailable (available: {avail_trimmed})"),
                            });
                            continue;
                        }
                    }
                }
            }
            if !dry_run && let Err(err) = sys.write_node(&action.node, &chosen) {
                report.failed.push(TuneNodeFailure {
                    node: action.node.clone(),
                    value: chosen,
                    subsystem: action.subsystem.clone(),
                    reason: err.to_string(),
                });
                continue;
            }
            let mut applied = action.clone();
            applied.value = chosen;
            report.applied.push(applied);
            continue;
        }

        if action.node == QDISC_NODE {
            if !dry_run {
                match sys.write_node(&action.node, &action.value) {
                    Ok(()) => report.applied.push(action.clone()),
                    Err(first_err) if action.value == "fq" => {
                        match sys.write_node(&action.node, "fq_codel") {
                            Ok(()) => {
                                let mut fallback = action.clone();
                                fallback.value = "fq_codel".into();
                                report.applied.push(fallback);
                            }
                            Err(fb_err) => {
                                report.skipped_unsupported.push(TuneNodeFailure {
                                    node: action.node.clone(),
                                    value: action.value.clone(),
                                    subsystem: action.subsystem.clone(),
                                    reason: format!("{first_err}; fallback fq_codel: {fb_err}"),
                                });
                            }
                        }
                    }
                    Err(err) => {
                        report.skipped_unsupported.push(TuneNodeFailure {
                            node: action.node.clone(),
                            value: action.value.clone(),
                            subsystem: action.subsystem.clone(),
                            reason: err.to_string(),
                        });
                    }
                }
            } else {
                report.applied.push(action.clone());
            }
            continue;
        }

        if action.node.starts_with("/sys/block/")
            && action.node.ends_with("/queue/scheduler")
            && let Some(sched_raw) = sys.read_node(&action.node)
        {
            let sched_trimmed = sched_raw.trim();
            if !sched_trimmed.is_empty() {
                let tokens: Vec<&str> = sched_trimmed.split_whitespace().collect();
                let active_token = format!("[{}]", action.value);
                if tokens.iter().any(|&t| t == active_token) {
                    report.applied.push(action.clone());
                    continue;
                }
                let available = tokens
                    .iter()
                    .any(|&t| t.trim_matches(|c| c == '[' || c == ']') == action.value);
                if !available {
                    report.skipped_unsupported.push(TuneNodeFailure {
                        node: action.node.clone(),
                        value: action.value.clone(),
                        subsystem: action.subsystem.clone(),
                        reason: format!("unavailable (available: {sched_trimmed})"),
                    });
                    continue;
                }
            }
        }

        if !dry_run && let Err(err) = sys.write_node(&action.node, &action.value) {
            report.failed.push(TuneNodeFailure {
                node: action.node.clone(),
                value: action.value.clone(),
                subsystem: action.subsystem.clone(),
                reason: err.to_string(),
            });
            continue;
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

    struct FaultInjectTuneSys {
        inner: MockTuneSys,
        fail_node: Option<String>,
        zram_result: Option<TuneResult<()>>,
        zram_calls: usize,
    }

    impl TuneSysAdapter for FaultInjectTuneSys {
        fn node_exists(&self, path: &str) -> bool {
            self.inner.node_exists(path)
        }

        fn read_node(&self, path: &str) -> Option<String> {
            self.inner.read_node(path)
        }

        fn write_node(&mut self, path: &str, value: &str) -> TuneResult<()> {
            if self.fail_node.as_deref() == Some(path) {
                return Err(TuneError::Io {
                    node: path.to_string(),
                    message: "EACCES".into(),
                });
            }
            self.inner.write_node(path, value)
        }

        fn reconfigure_zram(
            &mut self,
            algorithm: &str,
            disksize_bytes: u64,
        ) -> Option<TuneResult<()>> {
            self.zram_calls += 1;
            let res = self.zram_result.take()?;
            if res.is_ok() {
                let _ = self
                    .inner
                    .write_node("/sys/block/zram0/comp_algorithm", algorithm);
                let _ = self
                    .inner
                    .write_node("/sys/block/zram0/disksize", &disksize_bytes.to_string());
            }
            Some(res)
        }
    }

    #[test]
    fn apply_stage1_skips_unsupported_tcp_and_continues_on_node_failure() {
        let mut inner = MockTuneSys::with_standard_android_nodes();
        inner.nodes.insert(
            "/proc/sys/net/ipv4/tcp_available_congestion_control".into(),
            "reno cubic\n".into(),
        );
        inner.nodes.insert(
            "/sys/block/sda/queue/scheduler".into(),
            "[mq-deadline] kyber bfq none\n".into(),
        );
        let mut sys = FaultInjectTuneSys {
            inner,
            fail_node: Some("/proc/sys/net/core/default_qdisc".into()),
            zram_result: Some(Err(TuneError::Io {
                node: "/sys/block/zram0".into(),
                message: "EBUSY".into(),
            })),
            zram_calls: 0,
        };

        let profile = Stage1Profile::preset(TuneProfileKind::Balanced, 12_288);
        let plan = build_stage1_plan(&profile).unwrap();
        let report = apply_stage1_plan(&mut sys, &plan, false).unwrap();

        assert_eq!(sys.zram_calls, 1);
        assert_eq!(report.failed.len(), 2);
        assert_eq!(report.skipped_unsupported.len(), 2);
        assert!(
            report
                .skipped_unsupported
                .iter()
                .any(|f| f.node.ends_with("tcp_congestion_control")
                    && f.reason.contains("reno cubic"))
        );
        assert!(
            report
                .skipped_unsupported
                .iter()
                .any(|f| f.node.ends_with("default_qdisc"))
        );
        assert_eq!(
            sys.read_node("/proc/sys/vm/swappiness").as_deref(),
            Some("100")
        );
        assert_eq!(
            sys.read_node("/sys/kernel/mm/lru_gen/enabled").as_deref(),
            Some("7")
        );
        assert_eq!(
            sys.read_node("/dev/cpuctl/top-app/cpu.uclamp.min")
                .as_deref(),
            Some("10")
        );
    }

    #[test]
    fn apply_stage1_falls_back_from_bbr3_to_bbr_and_reconfigures_zram() {
        let mut inner = MockTuneSys::with_standard_android_nodes();
        inner.nodes.insert(
            "/proc/sys/net/ipv4/tcp_available_congestion_control".into(),
            "reno cubic bbr\n".into(),
        );
        let mut sys = FaultInjectTuneSys {
            inner,
            fail_node: None,
            zram_result: Some(Ok(())),
            zram_calls: 0,
        };

        let profile = Stage1Profile::preset(TuneProfileKind::Gaming, 12_288);
        let plan = build_stage1_plan(&profile).unwrap();
        let report = apply_stage1_plan(&mut sys, &plan, false).unwrap();

        assert_eq!(sys.zram_calls, 1);
        assert!(report.failed.is_empty());
        assert!(report.skipped_unsupported.is_empty());
        assert_eq!(
            sys.read_node("/proc/sys/net/ipv4/tcp_congestion_control")
                .as_deref(),
            Some("bbr")
        );
        assert_eq!(
            sys.read_node("/sys/block/zram0/comp_algorithm").as_deref(),
            Some("zstd")
        );
    }
}
