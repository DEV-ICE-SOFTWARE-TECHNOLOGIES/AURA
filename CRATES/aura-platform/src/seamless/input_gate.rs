//! Physical `evdev` anti-injection confirmation gate (`PhysicalInputGate`).
//!
//! Defends privileged Seamless/Recovery/RO2RW confirmations against synthetic input
//! injection (`uinput`, `BUS_VIRTUAL`, empty `phys` paths, `/sys/devices/virtual/input/*`).
//! Binds every issued `ConfirmToken` cryptographically to the target `job_digest`.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

static CONFIRM_TOKEN_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn process_hmac_key() -> &'static [u8; 32] {
    CONFIRM_TOKEN_KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        #[cfg(unix)]
        {
            use std::io::Read;
            if let Ok(mut f) = std::fs::File::open("/dev/urandom")
                && f.read_exact(&mut key).is_ok()
            {
                return key;
            }
        }
        #[cfg(windows)]
        {
            #[link(name = "bcrypt")]
            unsafe extern "system" {
                fn BCryptGenRandom(
                    h_algorithm: *mut core::ffi::c_void,
                    pb_buffer: *mut u8,
                    cb_buffer: u32,
                    dw_flags: u32,
                ) -> i32;
            }
            const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
            // SAFETY: `key` is a valid, writable 32-byte stack buffer and null algorithm
            // handle is required when `BCRYPT_USE_SYSTEM_PREFERRED_RNG` is set.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    key.as_mut_ptr(),
                    key.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status == 0 {
                return key;
            }
        }
        // Fallback for non-unix/non-windows targets (e.g. wasm32) without OS RNG.
        let mut h = Sha256::new();
        h.update(b"AURA-CONFIRM-KEY-FALLBACK|");
        h.update(std::process::id().to_le_bytes());
        if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            h.update(d.as_nanos().to_le_bytes());
        }
        h.update((&key as *const _ as usize).to_le_bytes());
        key.copy_from_slice(&h.finalize());
        key
    })
}

fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..key.len() {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Linux `input.h` bus identifiers.
pub const BUS_VIRTUAL: u16 = 0x06;
pub const BUS_I2C: u16 = 0x18;
pub const BUS_HOST: u16 = 0x19;
pub const BUS_SPI: u16 = 0x1c;

#[derive(Debug, Error)]
pub enum InputGateError {
    #[error("rejected virtual evdev bus (BUS_VIRTUAL)")]
    VirtualBusRejected,
    #[error("rejected uinput/virtual evdev device `{0}`")]
    UinputRejected(String),
    #[error("rejected evdev device with empty physical path (`phys`)")]
    EmptyPhysPath,
    #[error("rejected virtual sysfs input path `{0}`")]
    VirtualSysfsPath(String),
    #[error("no trusted physical evdev device found for confirmation")]
    NoTrustedPhysicalDevice,
    #[error("confirmation token job digest mismatch")]
    JobDigestMismatch,
    #[error("invalid or forged confirmation token")]
    InvalidConfirmToken,
    #[error("physical confirmation timed out")]
    TimedOut,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Hardware identity reported by Linux `evdev` ioctls (`EVIOCGID`, `EVIOCGNAME`, `EVIOCGPHYS`)
/// and resolved sysfs device node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvdevIdentity {
    pub device_path: String,
    pub name: String,
    pub bus_type: u16,
    pub vendor: u16,
    pub product: u16,
    pub phys: String,
    pub sysfs_path: String,
}

impl EvdevIdentity {
    /// Rejects synthetic/virtual input sources (`BUS_VIRTUAL`, `uinput`, empty `phys`,
    /// `/sys/devices/virtual/input/*`).
    pub fn is_trusted_physical(&self) -> Result<(), InputGateError> {
        if self.bus_type == BUS_VIRTUAL {
            return Err(InputGateError::VirtualBusRejected);
        }
        let lower_name = self.name.to_ascii_lowercase();
        if lower_name.contains("uinput") || lower_name.contains("virtual") {
            return Err(InputGateError::UinputRejected(self.name.clone()));
        }
        if self.phys.trim().is_empty() {
            return Err(InputGateError::EmptyPhysPath);
        }
        let lower_sysfs = self.sysfs_path.to_ascii_lowercase();
        if lower_sysfs.starts_with("/sys/devices/virtual/input")
            || lower_sysfs.contains("/virtual/input/")
        {
            return Err(InputGateError::VirtualSysfsPath(self.sysfs_path.clone()));
        }
        Ok(())
    }
}

/// Unforgeable (within the privileged boundary) confirmation proof bound to `job_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmToken {
    pub job_digest: String,
    pub device_phys: String,
    pub device_bus: u16,
    pub confirmed_at_ms: u64,
    pub token_digest: String,
}

impl ConfirmToken {
    fn payload_bytes(
        job_digest: &str,
        device_phys: &str,
        device_bus: u16,
        confirmed_at_ms: u64,
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(
            b"AURA-CONFIRM-TOKEN-V1|".len() + job_digest.len() + device_phys.len() + 16,
        );
        msg.extend_from_slice(b"AURA-CONFIRM-TOKEN-V1|");
        msg.extend_from_slice(job_digest.trim().to_ascii_lowercase().as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(device_phys.trim().as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(&device_bus.to_le_bytes());
        msg.push(b'|');
        msg.extend_from_slice(&confirmed_at_ms.to_le_bytes());
        msg
    }

    fn compute_digest(
        job_digest: &str,
        device_phys: &str,
        device_bus: u16,
        confirmed_at_ms: u64,
    ) -> String {
        let msg = Self::payload_bytes(job_digest, device_phys, device_bus, confirmed_at_ms);
        hex::encode(hmac_sha256(process_hmac_key(), &msg))
    }

    /// Issues a `ConfirmToken` strictly after verifying `identity.is_trusted_physical()`.
    pub fn issue(
        identity: &EvdevIdentity,
        job_digest: &str,
        confirmed_at_ms: u64,
    ) -> Result<Self, InputGateError> {
        identity.is_trusted_physical()?;
        if identity.bus_type == BUS_VIRTUAL {
            return Err(InputGateError::VirtualBusRejected);
        }
        let clean_job = job_digest.trim().to_ascii_lowercase();
        let token_digest = Self::compute_digest(
            &clean_job,
            &identity.phys,
            identity.bus_type,
            confirmed_at_ms,
        );
        Ok(Self {
            job_digest: clean_job,
            device_phys: identity.phys.clone(),
            device_bus: identity.bus_type,
            confirmed_at_ms,
            token_digest,
        })
    }

    /// Verifies that this token came from a non-virtual device and binds to `expected_job_digest`.
    pub fn verify_for_job(&self, expected_job_digest: &str) -> Result<(), InputGateError> {
        if self.device_bus == BUS_VIRTUAL {
            return Err(InputGateError::VirtualBusRejected);
        }
        if self.device_phys.trim().is_empty() {
            return Err(InputGateError::EmptyPhysPath);
        }
        let expected = expected_job_digest.trim().to_ascii_lowercase();
        if self.job_digest != expected {
            return Err(InputGateError::JobDigestMismatch);
        }
        let recomputed = Self::compute_digest(
            &self.job_digest,
            &self.device_phys,
            self.device_bus,
            self.confirmed_at_ms,
        );
        if !ct_eq(self.token_digest.as_bytes(), recomputed.as_bytes()) {
            return Err(InputGateError::InvalidConfirmToken);
        }
        Ok(())
    }
}

/// Mockable backend trait for enumerating `evdev` hardware nodes and waiting for confirmation.
pub trait EvdevGateBackend: Send + Sync {
    fn enumerate_devices(&self) -> Vec<EvdevIdentity>;
    /// Grabs `device` exclusively (via `EVIOCGRAB` on Linux) and waits for a physical confirmation edge.
    fn await_physical_confirm(
        &self,
        device: &EvdevIdentity,
        timeout_ms: u64,
    ) -> Result<u64, InputGateError>;
    /// Grabs all candidate trusted devices simultaneously and returns the exact confirming device + timestamp.
    fn await_physical_confirm_any(
        &self,
        devices: &[EvdevIdentity],
        timeout_ms: u64,
    ) -> Result<(EvdevIdentity, u64), InputGateError> {
        let first = devices
            .first()
            .ok_or(InputGateError::NoTrustedPhysicalDevice)?;
        let ts = self.await_physical_confirm(first, timeout_ms)?;
        Ok((first.clone(), ts))
    }
}

/// Deterministic mock backend for zero-root CI tests.
pub struct MockEvdevGate {
    pub devices: Vec<EvdevIdentity>,
    pub confirm_result: Result<u64, InputGateError>,
    /// Optional index into the prioritized trusted device slice simulating which key device fired.
    pub confirm_device_index: usize,
}

impl MockEvdevGate {
    pub fn with_devices(devices: Vec<EvdevIdentity>, confirmed_at_ms: u64) -> Self {
        Self {
            devices,
            confirm_result: Ok(confirmed_at_ms),
            confirm_device_index: 0,
        }
    }

    pub fn with_confirming_index(
        devices: Vec<EvdevIdentity>,
        confirmed_at_ms: u64,
        confirm_device_index: usize,
    ) -> Self {
        Self {
            devices,
            confirm_result: Ok(confirmed_at_ms),
            confirm_device_index,
        }
    }
}

impl EvdevGateBackend for MockEvdevGate {
    fn enumerate_devices(&self) -> Vec<EvdevIdentity> {
        self.devices.clone()
    }

    fn await_physical_confirm(
        &self,
        _device: &EvdevIdentity,
        _timeout_ms: u64,
    ) -> Result<u64, InputGateError> {
        match &self.confirm_result {
            Ok(ts) => Ok(*ts),
            Err(InputGateError::TimedOut) => Err(InputGateError::TimedOut),
            Err(InputGateError::VirtualBusRejected) => Err(InputGateError::VirtualBusRejected),
            Err(InputGateError::EmptyPhysPath) => Err(InputGateError::EmptyPhysPath),
            Err(InputGateError::NoTrustedPhysicalDevice) => {
                Err(InputGateError::NoTrustedPhysicalDevice)
            }
            Err(e) => Err(InputGateError::UinputRejected(e.to_string())),
        }
    }

    fn await_physical_confirm_any(
        &self,
        devices: &[EvdevIdentity],
        timeout_ms: u64,
    ) -> Result<(EvdevIdentity, u64), InputGateError> {
        let dev = devices
            .get(self.confirm_device_index)
            .or_else(|| devices.first())
            .ok_or(InputGateError::NoTrustedPhysicalDevice)?;
        let ts = self.await_physical_confirm(dev, timeout_ms)?;
        Ok((dev.clone(), ts))
    }
}

/// Lower score = higher priority when selecting hardware confirmation key devices.
pub fn hardware_key_priority(dev: &EvdevIdentity) -> u8 {
    let name_low = dev.name.to_ascii_lowercase();
    let phys_low = dev.phys.to_ascii_lowercase();
    let is_key_dev = ["pwrkey", "power", "gpio", "pon", "key", "button", "vol"]
        .iter()
        .any(|kw| name_low.contains(kw) || phys_low.contains(kw));
    if is_key_dev { 0 } else { 1 }
}

/// Anti-injection confirmation gate enforcing trusted physical `evdev` origins.
pub struct PhysicalInputGate<B: EvdevGateBackend> {
    backend: B,
}

impl<B: EvdevGateBackend> PhysicalInputGate<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    /// Selects ALL strictly trusted physical devices (hardware keys prioritized first),
    /// awaits a physical press across them simultaneously, and binds the proof to the
    /// exact confirming device and `job_digest`.
    pub fn confirm(
        &self,
        job_digest: &str,
        timeout_ms: u64,
    ) -> Result<ConfirmToken, InputGateError> {
        let devices = self.backend.enumerate_devices();
        let mut first_err: Option<InputGateError> = None;
        let mut trusted: Vec<EvdevIdentity> = Vec::new();

        for dev in devices {
            match dev.is_trusted_physical() {
                Ok(()) => trusted.push(dev),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        if trusted.is_empty() {
            return Err(first_err.unwrap_or(InputGateError::NoTrustedPhysicalDevice));
        }
        // Stable sort puts dedicated hardware-key devices ahead of generic input nodes.
        trusted.sort_by_key(hardware_key_priority);

        let (confirmed_dev, confirmed_at_ms) = self
            .backend
            .await_physical_confirm_any(&trusted, timeout_ms)?;
        ConfirmToken::issue(&confirmed_dev, job_digest, confirmed_at_ms)
    }
}

#[cfg(target_os = "linux")]
pub struct LinuxEvdevGate;

#[cfg(target_os = "linux")]
impl LinuxEvdevGate {
    const EVIOCGRAB: libc::c_ulong = 0x4004_4590;
    const EV_KEY: u16 = 0x01;
    const KEY_POWER: u16 = 116;
    const KEY_VOLUMEUP: u16 = 115;

    fn ioc_read(ty: u8, nr: u8, size: usize) -> libc::c_ulong {
        ((2 as libc::c_ulong) << 30)
            | ((size as libc::c_ulong) << 16)
            | ((ty as libc::c_ulong) << 8)
            | (nr as libc::c_ulong)
    }

    fn supports_confirm_keys(fd: std::os::unix::io::RawFd) -> Option<bool> {
        let mut key_bits = [0u8; 96]; // Covers KEY_MAX (0x2ff = 767)
        let rc = unsafe {
            libc::ioctl(
                fd,
                Self::ioc_read(b'E', 0x20 + Self::EV_KEY as u8, key_bits.len()) as _,
                key_bits.as_mut_ptr(),
            )
        };
        if rc < 0 {
            return None;
        }
        let has_bit = |code: u16| -> bool {
            let idx = (code as usize) / 8;
            let bit = (code as usize) % 8;
            key_bits.get(idx).is_some_and(|b| (b & (1 << bit)) != 0)
        };
        Some(has_bit(Self::KEY_POWER) || has_bit(Self::KEY_VOLUMEUP))
    }

    fn probe_identity(path: &std::path::Path) -> Option<(EvdevIdentity, Option<bool>)> {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        #[repr(C)]
        #[derive(Default)]
        struct InputId {
            bustype: u16,
            vendor: u16,
            product: u16,
            version: u16,
        }

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        let fd = file.as_raw_fd();

        let mut id = InputId::default();
        let rc = unsafe {
            libc::ioctl(
                fd,
                Self::ioc_read(b'E', 0x02, std::mem::size_of::<InputId>()) as _,
                &mut id,
            )
        };
        if rc < 0 {
            return None;
        }

        let mut name_buf = [0u8; 256];
        let name_rc = unsafe {
            libc::ioctl(
                fd,
                Self::ioc_read(b'E', 0x06, name_buf.len()) as _,
                name_buf.as_mut_ptr(),
            )
        };
        let name = if name_rc > 0 {
            let len = name_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or((name_rc as usize).min(name_buf.len()));
            String::from_utf8_lossy(&name_buf[..len]).into_owned()
        } else {
            String::new()
        };

        let mut phys_buf = [0u8; 256];
        let phys_rc = unsafe {
            libc::ioctl(
                fd,
                Self::ioc_read(b'E', 0x07, phys_buf.len()) as _,
                phys_buf.as_mut_ptr(),
            )
        };
        let phys = if phys_rc > 0 {
            let len = phys_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or((phys_rc as usize).min(phys_buf.len()));
            String::from_utf8_lossy(&phys_buf[..len]).into_owned()
        } else {
            String::new()
        };

        let file_name = path.file_name()?.to_string_lossy();
        let sysfs_link = format!("/sys/class/input/{file_name}/device");
        let sysfs_path = std::fs::canonicalize(&sysfs_link)
            .map(|p| p.display().to_string())
            .unwrap_or(sysfs_link);

        let has_confirm_key = Self::supports_confirm_keys(fd);

        Some((
            EvdevIdentity {
                device_path: path.display().to_string(),
                name,
                bus_type: id.bustype,
                vendor: id.vendor,
                product: id.product,
                phys,
                sysfs_path,
            },
            has_confirm_key,
        ))
    }

    /// Exclusively grabs all trusted physical confirmation-key devices via `EVIOCGRAB`.
    pub(crate) fn grab_trusted_key_devices() -> Result<Vec<(EvdevIdentity, std::fs::File)>, String>
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        let gate = LinuxEvdevGate;
        let mut candidates: Vec<EvdevIdentity> = gate
            .enumerate_devices()
            .into_iter()
            .filter(|d| d.is_trusted_physical().is_ok())
            .collect();
        candidates.sort_by_key(hardware_key_priority);

        let mut grabbed = Vec::new();
        for dev in candidates {
            let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&dev.device_path)
            else {
                continue;
            };
            let fd = file.as_raw_fd();
            let rc = unsafe { libc::ioctl(fd, Self::EVIOCGRAB as _, 1 as libc::c_int) };
            if rc == 0 {
                grabbed.push((dev, file));
            }
        }
        if grabbed.is_empty() {
            return Err("no trusted physical evdev key device could be grabbed".into());
        }
        Ok(grabbed)
    }

    pub(crate) fn release_grabbed_devices(devices: &mut Vec<(EvdevIdentity, std::fs::File)>) {
        use std::os::unix::io::AsRawFd;
        for (_, file) in devices.drain(..) {
            unsafe {
                libc::ioctl(file.as_raw_fd(), Self::EVIOCGRAB as _, 0 as libc::c_int);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl EvdevGateBackend for LinuxEvdevGate {
    fn enumerate_devices(&self) -> Vec<EvdevIdentity> {
        let mut key_capable = Vec::new();
        let mut fallback_all = Vec::new();
        let mut saw_cap_probe = false;
        if let Ok(entries) = std::fs::read_dir("/dev/input") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with("event")
                    && let Some((id, has_key)) = Self::probe_identity(&entry.path())
                {
                    if let Some(capable) = has_key {
                        saw_cap_probe = true;
                        if capable {
                            key_capable.push(id.clone());
                        }
                    }
                    fallback_all.push(id);
                }
            }
        }
        if !key_capable.is_empty() {
            key_capable
        } else if saw_cap_probe {
            // Keep untrusted devices only so callers can surface explicit rejection reasons if no key device exists.
            fallback_all
        } else {
            fallback_all
        }
    }

    fn await_physical_confirm(
        &self,
        device: &EvdevIdentity,
        timeout_ms: u64,
    ) -> Result<u64, InputGateError> {
        self.await_physical_confirm_any(std::slice::from_ref(device), timeout_ms)
            .map(|(_, ts)| ts)
    }

    fn await_physical_confirm_any(
        &self,
        devices: &[EvdevIdentity],
        timeout_ms: u64,
    ) -> Result<(EvdevIdentity, u64), InputGateError> {
        use std::fs::OpenOptions;
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct RawInputEvent {
            tv_sec: libc::c_long,
            tv_usec: libc::c_long,
            type_: u16,
            code: u16,
            value: i32,
        }

        let mut handles: Vec<(EvdevIdentity, std::fs::File, bool)> = Vec::new();
        for dev in devices {
            if let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&dev.device_path)
            {
                let fd = file.as_raw_fd();
                let grabbed =
                    unsafe { libc::ioctl(fd, Self::EVIOCGRAB as _, 1 as libc::c_int) } == 0;
                handles.push((dev.clone(), file, grabbed));
            }
        }
        if handles.is_empty() {
            return Err(InputGateError::NoTrustedPhysicalDevice);
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let ev_size = std::mem::size_of::<RawInputEvent>();
        let mut buf = vec![0u8; ev_size * 8];
        let mut result: Result<(EvdevIdentity, u64), InputGateError> =
            Err(InputGateError::TimedOut);

        let mut pfds: Vec<libc::pollfd> = handles
            .iter()
            .map(|(_, f, _)| libc::pollfd {
                fd: f.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();

        while Instant::now() < deadline {
            for p in &mut pfds {
                p.revents = 0;
            }
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 50) };
            if rc > 0 {
                for (idx, pfd) in pfds.iter().enumerate() {
                    if (pfd.revents & libc::POLLIN) == 0 {
                        continue;
                    }
                    let (dev, file, _) = &mut handles[idx];
                    if let Ok(n) = file.read(&mut buf) {
                        let count = n / ev_size;
                        for i in 0..count {
                            let ev: RawInputEvent = unsafe {
                                std::ptr::read_unaligned(
                                    buf.as_ptr().add(i * ev_size) as *const RawInputEvent
                                )
                            };
                            if ev.type_ == Self::EV_KEY
                                && ev.value == 1
                                && (ev.code == Self::KEY_POWER || ev.code == Self::KEY_VOLUMEUP)
                            {
                                let now_ms = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_millis()
                                    as u64;
                                result = Ok((dev.clone(), now_ms));
                                break;
                            }
                        }
                    }
                    if result.is_ok() {
                        break;
                    }
                }
                if result.is_ok() {
                    break;
                }
            }
        }

        for (_, file, grabbed) in handles {
            if grabbed {
                unsafe {
                    libc::ioctl(file.as_raw_fd(), Self::EVIOCGRAB as _, 0 as libc::c_int);
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn physical_dev() -> EvdevIdentity {
        EvdevIdentity {
            device_path: "/dev/input/event1".into(),
            name: "pmic_pwrkey".into(),
            bus_type: BUS_HOST,
            vendor: 0x0001,
            product: 0x0001,
            phys: "qpnp_pon/input0".into(),
            sysfs_path: "/sys/devices/platform/soc/c440000.qcom,spmi/input/input1".into(),
        }
    }

    #[test]
    fn rejects_bus_virtual_uinput_empty_phys_and_virtual_sysfs() {
        let bus_virtual = EvdevIdentity {
            bus_type: BUS_VIRTUAL,
            ..physical_dev()
        };
        assert!(matches!(
            bus_virtual.is_trusted_physical(),
            Err(InputGateError::VirtualBusRejected)
        ));

        let uinput = EvdevIdentity {
            name: "uinput-inject-keys".into(),
            ..physical_dev()
        };
        assert!(matches!(
            uinput.is_trusted_physical(),
            Err(InputGateError::UinputRejected(_))
        ));

        let empty_phys = EvdevIdentity {
            phys: "   ".into(),
            ..physical_dev()
        };
        assert!(matches!(
            empty_phys.is_trusted_physical(),
            Err(InputGateError::EmptyPhysPath)
        ));

        let virtual_sysfs = EvdevIdentity {
            sysfs_path: "/sys/devices/virtual/input/input9".into(),
            ..physical_dev()
        };
        assert!(matches!(
            virtual_sysfs.is_trusted_physical(),
            Err(InputGateError::VirtualSysfsPath(_))
        ));
    }

    #[test]
    fn confirm_token_binds_to_job_digest_and_rejects_forgery() {
        let job_a = "aa".repeat(32);
        let job_b = "bb".repeat(32);
        let gate = PhysicalInputGate::new(MockEvdevGate::with_devices(vec![physical_dev()], 999));

        let token = gate.confirm(&job_a, 1000).unwrap();
        assert!(token.verify_for_job(&job_a).is_ok());
        assert!(matches!(
            token.verify_for_job(&job_b),
            Err(InputGateError::JobDigestMismatch)
        ));

        let mut forged = token.clone();
        forged.device_phys = "evil/input0".into();
        assert!(matches!(
            forged.verify_for_job(&job_a),
            Err(InputGateError::InvalidConfirmToken)
        ));

        // Unkeyed SHA-256 over the payload must NOT produce a valid ConfirmToken.
        let mut unkeyed_hasher = Sha256::new();
        unkeyed_hasher.update(ConfirmToken::payload_bytes(
            &job_a,
            &token.device_phys,
            token.device_bus,
            token.confirmed_at_ms,
        ));
        let mut unkeyed_forged = token;
        unkeyed_forged.token_digest = hex::encode(unkeyed_hasher.finalize());
        assert!(matches!(
            unkeyed_forged.verify_for_job(&job_a),
            Err(InputGateError::InvalidConfirmToken)
        ));
    }

    #[test]
    fn gate_skips_virtual_devices_and_fails_if_only_virtual_exist() {
        let virtual_only = EvdevIdentity {
            bus_type: BUS_VIRTUAL,
            name: "uinput-bot".into(),
            ..physical_dev()
        };
        let gate_fail =
            PhysicalInputGate::new(MockEvdevGate::with_devices(vec![virtual_only.clone()], 1));
        assert!(gate_fail.confirm(&"11".repeat(32), 100).is_err());

        let gate_mixed = PhysicalInputGate::new(MockEvdevGate::with_devices(
            vec![virtual_only, physical_dev()],
            1234,
        ));
        let token = gate_mixed.confirm(&"11".repeat(32), 100).unwrap();
        assert_eq!(token.device_phys, "qpnp_pon/input0");
    }

    #[test]
    fn gate_prioritizes_hardware_keys_and_binds_confirming_device() {
        let touch = EvdevIdentity {
            device_path: "/dev/input/event0".into(),
            name: "synaptics_dsx_touchscreen".into(),
            bus_type: BUS_I2C,
            vendor: 0x06cb,
            product: 0x0001,
            phys: "i2c-2/input0".into(),
            sysfs_path: "/sys/devices/platform/soc/i2c-2/input/input0".into(),
        };
        let virtual_uinput = EvdevIdentity {
            device_path: "/dev/input/event9".into(),
            name: "uinput-inject".into(),
            bus_type: BUS_VIRTUAL,
            ..physical_dev()
        };
        let pwr = EvdevIdentity {
            device_path: "/dev/input/event1".into(),
            name: "pmic_pwrkey".into(),
            bus_type: BUS_HOST,
            phys: "qpnp_pon/input0".into(),
            ..physical_dev()
        };
        let gpio = EvdevIdentity {
            device_path: "/dev/input/event2".into(),
            name: "gpio-keys".into(),
            bus_type: BUS_HOST,
            phys: "gpio-keys/input0".into(),
            ..physical_dev()
        };

        assert_eq!(hardware_key_priority(&touch), 1);
        assert_eq!(hardware_key_priority(&pwr), 0);
        assert_eq!(hardware_key_priority(&gpio), 0);

        // Index 0 after priority sort is `pmic_pwrkey` (not `touchscreen`!)
        let gate_first = PhysicalInputGate::new(MockEvdevGate::with_devices(
            vec![
                touch.clone(),
                virtual_uinput.clone(),
                pwr.clone(),
                gpio.clone(),
            ],
            4321,
        ));
        let tok0 = gate_first.confirm(&"22".repeat(32), 100).unwrap();
        assert_eq!(tok0.device_phys, "qpnp_pon/input0");

        // When secondary key device (`gpio-keys`) confirms first, token binds to it
        let gate_second = PhysicalInputGate::new(MockEvdevGate::with_confirming_index(
            vec![touch, virtual_uinput, pwr, gpio],
            5432,
            1,
        ));
        let tok1 = gate_second.confirm(&"22".repeat(32), 100).unwrap();
        assert_eq!(tok1.device_phys, "gpio-keys/input0");
    }
}
