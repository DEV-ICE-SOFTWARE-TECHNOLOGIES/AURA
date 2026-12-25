//! Pure-Rust Linux Kernel Vibrator / Haptics Driver for Recovery & Rooted Android.
//!
//! Zero C dependencies — automatically probes the three standard Linux/Android vibrator ABIs:
//! 1. Modern LED-haptics class (`/sys/class/leds/vibrator/{duration,activate,gain,brightness}`)
//!    used on Qualcomm `qcom-hv-haptics`, Cirrus `cs40l26`, Awinic `aw8697`, and Pixel Tensor.
//! 2. Classic Android `timed_output` (`/sys/class/timed_output/vibrator/enable`).
//! 3. Linux `evdev` Force-Feedback (`/dev/input/event*` with `EV_FF` + `FF_RUMBLE`), used by
//!    modern Qualcomm/OnePlus/Xiaomi/Pixel kernels when LED sysfs is not exposed.
//!
//! All hardware writes run on a lightweight background thread via a bounded non-blocking channel
//! so haptics never stall AURA's 120 Hz UI loop.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

use aura_core::HapticPulse;

// Linux evdev Force-Feedback UAPI (`include/uapi/linux/input.h`)
const EV_FF: u16 = 0x15;
const FF_RUMBLE: u16 = 0x50;
const FF_CONSTANT: u16 = 0x52;
const FF_GAIN: u16 = 0x60;
const FF_MAX: usize = 0x7f;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> libc::Ioctl {
    ((dir << 30) | ((size as u32) << 16) | (ty << 8) | nr) as libc::Ioctl
}
const fn eviocgbit(ev: u32, len: usize) -> libc::Ioctl {
    ioc(IOC_READ, b'E' as u32, 0x20 + ev, len)
}
const EVIOCSFF: libc::Ioctl = ioc(
    IOC_WRITE,
    b'E' as u32,
    0x80,
    std::mem::size_of::<FfEffect>(),
);
const EVIOCRMFF: libc::Ioctl = ioc(
    IOC_WRITE,
    b'E' as u32,
    0x81,
    std::mem::size_of::<libc::c_int>(),
);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FfTrigger {
    button: u16,
    interval: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FfReplay {
    length: u16,
    delay: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FfRumbleEffect {
    strong_magnitude: u16,
    weak_magnitude: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FfConstantEffect {
    level: i16,
}

/// ABI-compatible Linux `struct ff_effect` (48 bytes on 64-bit Linux; `u` is pointer-aligned
/// at offset 16 because `ff_periodic_effect` contains `s16 *custom_data`).
#[repr(C)]
#[derive(Clone, Copy)]
struct FfEffect {
    type_: u16,
    id: i16,
    direction: u16,
    trigger: FfTrigger,
    replay: FfReplay,
    u: [usize; 4],
}

impl FfEffect {
    fn rumble(duration_ms: u16, magnitude: u16) -> Self {
        let mut eff = Self {
            type_: FF_RUMBLE,
            id: -1,
            direction: 0,
            trigger: FfTrigger::default(),
            replay: FfReplay {
                length: duration_ms,
                delay: 0,
            },
            u: [0; 4],
        };
        let rumble = FfRumbleEffect {
            strong_magnitude: magnitude,
            weak_magnitude: magnitude,
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &rumble as *const FfRumbleEffect as *const u8,
                eff.u.as_mut_ptr() as *mut u8,
                std::mem::size_of::<FfRumbleEffect>(),
            );
        }
        eff
    }

    fn constant(duration_ms: u16, level: i16) -> Self {
        let mut eff = Self {
            type_: FF_CONSTANT,
            id: -1,
            direction: 0,
            trigger: FfTrigger::default(),
            replay: FfReplay {
                length: duration_ms,
                delay: 0,
            },
            u: [0; 4],
        };
        let constant = FfConstantEffect { level };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &constant as *const FfConstantEffect as *const u8,
                eff.u.as_mut_ptr() as *mut u8,
                std::mem::size_of::<FfConstantEffect>(),
            );
        }
        eff
    }
}

#[repr(C)]
struct InputEventRaw {
    tv_sec: libc::c_long,
    tv_usec: libc::c_long,
    type_: u16,
    code: u16,
    value: i32,
}

enum HapticsDevice {
    LedClass {
        duration_path: PathBuf,
        activate_path: PathBuf,
        gain_path: Option<PathBuf>,
        state_path: Option<PathBuf>,
    },
    TimedOutput {
        enable_path: PathBuf,
    },
    EvdevFf {
        file: File,
        last_effect_id: i16,
    },
}

impl HapticsDevice {
    fn pulse(&mut self, pulse: HapticPulse) {
        let ms = pulse.duration_ms.clamp(5, 120);
        match self {
            Self::LedClass {
                duration_path,
                activate_path,
                gain_path,
                state_path,
            } => {
                if let Some(gain) = gain_path {
                    // Qualcomm qcom-hv-haptics / aw8697 gain typically uses 0x00..0x80 or 0..255.
                    let _ = fs::write(gain, format!("{}", (pulse.amplitude as u32 * 128) / 255));
                }
                if let Some(state) = state_path {
                    let _ = fs::write(state, "1");
                }
                let _ = fs::write(duration_path, format!("{ms}"));
                let _ = fs::write(activate_path, "1");
            }
            Self::TimedOutput { enable_path } => {
                let _ = fs::write(enable_path, format!("{ms}"));
            }
            Self::EvdevFf {
                file,
                last_effect_id,
            } => {
                let fd = file.as_raw_fd();
                if *last_effect_id >= 0 {
                    let id = *last_effect_id as libc::c_int;
                    unsafe {
                        libc::ioctl(fd, EVIOCRMFF, id);
                    }
                    *last_effect_id = -1;
                }
                let mag = ((pulse.amplitude as u32) * 0xFFFF / 255) as u16;
                // Set FF_GAIN before effect playback (required by Qualcomm qcom-hv-haptics).
                let gain_ev = InputEventRaw {
                    tv_sec: 0,
                    tv_usec: 0,
                    type_: EV_FF,
                    code: FF_GAIN,
                    value: mag as i32,
                };
                let gain_bytes = unsafe {
                    std::slice::from_raw_parts(
                        &gain_ev as *const InputEventRaw as *const u8,
                        std::mem::size_of::<InputEventRaw>(),
                    )
                };
                let _ = file.write_all(gain_bytes);

                let mut eff = FfEffect::rumble(ms as u16, mag);
                let mut uploaded =
                    unsafe { libc::ioctl(fd, EVIOCSFF, &mut eff) } == 0 && eff.id >= 0;
                if !uploaded {
                    eff = FfEffect::constant(ms as u16, 0x7FFF);
                    uploaded = unsafe { libc::ioctl(fd, EVIOCSFF, &mut eff) } == 0 && eff.id >= 0;
                }
                if uploaded {
                    *last_effect_id = eff.id;
                    let ev = InputEventRaw {
                        tv_sec: 0,
                        tv_usec: 0,
                        type_: EV_FF,
                        code: eff.id as u16,
                        value: 1,
                    };
                    let bytes = unsafe {
                        std::slice::from_raw_parts(
                            &ev as *const InputEventRaw as *const u8,
                            std::mem::size_of::<InputEventRaw>(),
                        )
                    };
                    let _ = file.write_all(bytes);
                }
            }
        }
    }
}

/// Non-blocking Linux hardware haptics controller (works in Recovery & Rooted Android).
pub struct LinuxHaptics {
    tx: Option<SyncSender<HapticPulse>>,
    worker: Option<JoinHandle<()>>,
}

impl LinuxHaptics {
    /// Probes available Linux vibrator interfaces and starts a background pulse worker.
    /// Returns a silent no-op handle if the hardware exposes no vibrator device.
    pub fn open() -> Self {
        let Some(mut dev) = discover_haptics_device() else {
            return Self {
                tx: None,
                worker: None,
            };
        };
        let (tx, rx) = mpsc::sync_channel::<HapticPulse>(4);
        let worker = thread::Builder::new()
            .name("aura-haptics".into())
            .spawn(move || {
                while let Ok(pulse) = rx.recv() {
                    dev.pulse(pulse);
                }
            })
            .ok();
        Self {
            tx: if worker.is_some() { Some(tx) } else { None },
            worker,
        }
    }

    /// Fires a hardware vibration pulse asynchronously (never blocks the UI thread).
    pub fn vibrate(&self, pulse: HapticPulse) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(pulse);
        }
    }

    pub fn is_available(&self) -> bool {
        self.tx.is_some()
    }
}

impl Drop for LinuxHaptics {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn discover_haptics_device() -> Option<HapticsDevice> {
    // 1. Modern LED-haptics class (`/sys/class/leds/vibrator`)
    let led_root = Path::new("/sys/class/leds/vibrator");
    let duration_path = led_root.join("duration");
    let activate_path = led_root.join("activate");
    if duration_path.exists() && activate_path.exists() {
        let gain_path = ["gain", "brightness"]
            .iter()
            .map(|f| led_root.join(f))
            .find(|p| p.exists());
        let state_path = Some(led_root.join("state")).filter(|p| p.exists());
        return Some(HapticsDevice::LedClass {
            duration_path,
            activate_path,
            gain_path,
            state_path,
        });
    }

    // 2. Classic Android `timed_output`
    let timed = PathBuf::from("/sys/class/timed_output/vibrator/enable");
    if timed.exists() {
        return Some(HapticsDevice::TimedOutput { enable_path: timed });
    }

    // 3. Linux `evdev` Force-Feedback (`EV_FF` + `FF_RUMBLE`)
    discover_evdev_ff()
}

fn discover_evdev_ff() -> Option<HapticsDevice> {
    let entries = fs::read_dir("/dev/input").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("event") {
            continue;
        }
        let Ok(file) = OpenOptions::new().read(true).write(true).open(entry.path()) else {
            continue;
        };
        let mut ff_bits = [0u8; (FF_MAX / 8) + 1];
        let rc = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                eviocgbit(EV_FF as u32, ff_bits.len()),
                ff_bits.as_mut_ptr(),
            )
        };
        if rc >= 0 {
            let rumble_byte = (FF_RUMBLE as usize) / 8;
            let rumble_mask = 1u8 << ((FF_RUMBLE as usize) % 8);
            let const_byte = (FF_CONSTANT as usize) / 8;
            let const_mask = 1u8 << ((FF_CONSTANT as usize) % 8);
            let has_rumble =
                rumble_byte < ff_bits.len() && (ff_bits[rumble_byte] & rumble_mask) != 0;
            let has_const = const_byte < ff_bits.len() && (ff_bits[const_byte] & const_mask) != 0;
            if has_rumble || has_const {
                return Some(HapticsDevice::EvdevFf {
                    file,
                    last_effect_id: -1,
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evdev_ff_effect_struct_size_matches_linux_uapi() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::offset_of!(FfEffect, u), 16);
            assert_eq!(std::mem::size_of::<FfEffect>(), 48);
        }
    }
}
