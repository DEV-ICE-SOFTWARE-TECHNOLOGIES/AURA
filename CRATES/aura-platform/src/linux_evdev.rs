//! Pure-Rust Linux `evdev` (MT Protocol Type-B + Hardware Keys + RAII `EVIOCGRAB`)
//! and remote FIFO (`/data/local/tmp/aura_remote_input`) input backend.

use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use aura_core::{InputEvent, KeyCode, RemoteCommand, Rotation};

use crate::key_arbitrator::{HardwareKeyArbitrator, KeyEdge, PhysicalKey};
use crate::linux_recovery::{detect_runtime_mode, remote_fifo_path};
use crate::rotation::map_touch_rotation;
use crate::{InputBackend, RuntimeMode};

const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_ABS: u16 = 0x03;

const SYN_REPORT: u16 = 0;
const BTN_TOUCH: u16 = 0x14a;
const ABS_MT_SLOT: u16 = 0x2f;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;

const EVIOCGRAB: libc::c_ulong = 0x4004_4590;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputAbsInfo {
    value: i32,
    minimum: i32,
    maximum: i32,
    fuzz: i32,
    flat: i32,
    resolution: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LinuxInputEvent {
    tv_sec: libc::c_long,
    tv_usec: libc::c_long,
    type_: u16,
    code: u16,
    value: i32,
}

fn ioc_read(ty: u8, nr: u8, size: usize) -> libc::c_ulong {
    ((2 as libc::c_ulong) << 30)
        | ((size as libc::c_ulong) << 16)
        | ((ty as libc::c_ulong) << 8)
        | (nr as libc::c_ulong)
}

fn test_bit(bit: usize, arr: &[u8]) -> bool {
    (arr.get(bit / 8).copied().unwrap_or(0) & (1 << (bit % 8))) != 0
}

struct EvdevDevice {
    file: File,
    grabbed: bool,
    should_grab: bool,
    is_touch: bool,
    min_x: i32,
    max_x: i32,
    min_y: i32,
    max_y: i32,
    slot: i32,
    raw_x: i32,
    raw_y: i32,
    touching: bool,
    was_touching: bool,
    has_xy: bool,
    release_pending: bool,
}

impl Drop for EvdevDevice {
    fn drop(&mut self) {
        if self.grabbed {
            unsafe {
                libc::ioctl(self.file.as_raw_fd(), EVIOCGRAB as _, 0 as libc::c_int);
            }
            self.grabbed = false;
        }
    }
}

pub struct LinuxEvdevInput {
    devices: Vec<EvdevDevice>,
    queue: VecDeque<InputEvent>,
    fifo_rx: Option<Receiver<InputEvent>>,
    fifo_path: String,
    phys_w: u32,
    phys_h: u32,
    rotation: Rotation,
    arbitrator: HardwareKeyArbitrator,
    started_at: Instant,
}

impl LinuxEvdevInput {
    pub fn open(phys_w: u32, phys_h: u32, grab_touch: bool) -> Self {
        let mut devices = Vec::new();
        if let Ok(entries) = fs::read_dir("/dev/input") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else {
                    continue;
                };
                if !s.starts_with("event") {
                    continue;
                }
                if let Some(dev) = probe_evdev(&entry.path(), grab_touch) {
                    devices.push(dev);
                }
            }
        }

        let has_touch = devices.iter().any(|d| d.is_touch);
        let in_recovery = detect_runtime_mode() == RuntimeMode::AndroidRecovery;
        let arbitrator = HardwareKeyArbitrator::new(in_recovery, has_touch);

        let fifo_path = remote_fifo_path().to_string();
        let fifo_rx = spawn_remote_fifo_reader(&fifo_path);

        Self {
            devices,
            queue: VecDeque::new(),
            fifo_rx,
            fifo_path,
            phys_w,
            phys_h,
            rotation: Rotation::Deg0,
            arbitrator,
            started_at: Instant::now(),
        }
    }

    pub fn key_nav_active(&self) -> bool {
        self.arbitrator.key_nav_mode()
    }

    pub fn set_rotation(&mut self, rot: Rotation) {
        self.rotation = rot;
    }

    /// Explicitly release all active `EVIOCGRAB` locks without dropping the reader FDs.
    pub fn release_grabs(&mut self) {
        for dev in &mut self.devices {
            if dev.grabbed {
                unsafe {
                    libc::ioctl(dev.file.as_raw_fd(), EVIOCGRAB as _, 0 as libc::c_int);
                }
                dev.grabbed = false;
            }
        }
    }

    /// Re-acquire `EVIOCGRAB` on devices that were originally configured to be grabbed.
    pub fn reacquire_grabs(&mut self) {
        for dev in &mut self.devices {
            if dev.should_grab && !dev.grabbed {
                let grc =
                    unsafe { libc::ioctl(dev.file.as_raw_fd(), EVIOCGRAB as _, 1 as libc::c_int) };
                if grc == 0 {
                    dev.grabbed = true;
                }
            }
        }
    }

    fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Poll hardware evdev + remote FIFO, waiting up to `timeout_ms` when idle.
    pub fn pump(&mut self, timeout_ms: i32) {
        // 1. Drain any pending remote FIFO events first (already in logical coords)
        if let Some(rx) = &self.fifo_rx {
            while let Ok(ev) = rx.try_recv() {
                self.queue.push_back(ev);
            }
        }
        // 1b. Evaluate HardwareKeyArbitrator hold timers (Kill-Switch, KeyNav toggle, Volume auto-repeat)
        let now_ms = self.now_ms();
        for act in self.arbitrator.poll_timers(now_ms) {
            self.queue.push_back(act.to_input_event());
        }
        if !self.queue.is_empty() || self.devices.is_empty() {
            if self.queue.is_empty() && timeout_ms > 0 {
                thread::sleep(Duration::from_millis(timeout_ms.min(16) as u64));
            }
            return;
        }

        let eff_timeout = if self.arbitrator.has_pending_timers() {
            timeout_ms.min(12)
        } else {
            timeout_ms
        };

        let mut pollfds: Vec<libc::pollfd> = self
            .devices
            .iter()
            .map(|d| libc::pollfd {
                fd: d.file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();

        let rc = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                eff_timeout.clamp(0, 50),
            )
        };
        if rc <= 0 {
            return;
        }

        let ev_size = std::mem::size_of::<LinuxInputEvent>();
        let mut raw = vec![0u8; ev_size * 16];

        for (dev, pfd) in self.devices.iter_mut().zip(pollfds.iter()) {
            if (pfd.revents & libc::POLLIN) == 0 {
                continue;
            }
            let Ok(n) = dev.file.read(&mut raw) else {
                continue;
            };
            let count = n / ev_size;
            for i in 0..count {
                let ev: LinuxInputEvent = unsafe {
                    std::ptr::read_unaligned(raw.as_ptr().add(i * ev_size) as *const LinuxInputEvent)
                };
                let ev_now_ms = self.started_at.elapsed().as_millis() as u64;
                process_evdev_event(
                    dev,
                    ev,
                    self.phys_w,
                    self.phys_h,
                    self.rotation,
                    &mut self.arbitrator,
                    ev_now_ms,
                    &mut self.queue,
                );
            }
        }
    }
}

impl InputBackend for LinuxEvdevInput {
    fn poll_event(&mut self) -> Option<InputEvent> {
        self.queue.pop_front()
    }
}

impl Drop for LinuxEvdevInput {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.fifo_path);
    }
}

fn probe_evdev(path: &Path, grab_touch: bool) -> Option<EvdevDevice> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let fd = file.as_raw_fd();

    let mut evbits = [0u8; 8];
    let rc = unsafe {
        libc::ioctl(
            fd,
            ioc_read(b'E', 0x20, evbits.len()) as _,
            evbits.as_mut_ptr(),
        )
    };
    if rc < 0 {
        return None;
    }

    let has_abs = test_bit(EV_ABS as usize, &evbits);
    let has_key = test_bit(EV_KEY as usize, &evbits);

    let mut is_touch = false;
    let mut min_x = 0;
    let mut max_x = 0;
    let mut min_y = 0;
    let mut max_y = 0;

    if has_abs {
        let mut absbits = [0u8; 16];
        let arc = unsafe {
            libc::ioctl(
                fd,
                ioc_read(b'E', 0x20 + EV_ABS as u8, absbits.len()) as _,
                absbits.as_mut_ptr(),
            )
        };
        if arc >= 0
            && test_bit(ABS_MT_POSITION_X as usize, &absbits)
            && test_bit(ABS_MT_POSITION_Y as usize, &absbits)
        {
            let mut xi = InputAbsInfo::default();
            let mut yi = InputAbsInfo::default();
            let r1 = unsafe {
                libc::ioctl(
                    fd,
                    ioc_read(
                        b'E',
                        0x40 + ABS_MT_POSITION_X as u8,
                        std::mem::size_of::<InputAbsInfo>(),
                    ) as _,
                    &mut xi,
                )
            };
            let r2 = unsafe {
                libc::ioctl(
                    fd,
                    ioc_read(
                        b'E',
                        0x40 + ABS_MT_POSITION_Y as u8,
                        std::mem::size_of::<InputAbsInfo>(),
                    ) as _,
                    &mut yi,
                )
            };
            if r1 >= 0 && r2 >= 0 && xi.maximum > xi.minimum && yi.maximum > yi.minimum {
                is_touch = true;
                min_x = xi.minimum;
                max_x = xi.maximum;
                min_y = yi.minimum;
                max_y = yi.maximum;
            }
        }
    }

    if !is_touch && !has_key {
        return None;
    }

    // Detect dedicated hardware key devices (Volume keys OR dedicated Power key)
    // so AURA can handle Volume & Power->Screensaver cleanly without Android sleeping behind AURA!
    // RAII Drop always releases EVIOCGRAB on exit/SIGTERM/SIGINT, and SoC PMIC 10s hard-reset stays untouched.
    let mut is_dedicated_hw_keys = false;
    if !is_touch && has_key {
        let mut keybits = [0u8; 96];
        let krc = unsafe {
            libc::ioctl(
                fd,
                ioc_read(b'E', 0x20 + EV_KEY as u8, keybits.len()) as _,
                keybits.as_mut_ptr(),
            )
        };
        if krc >= 0 {
            let has_vol_up = test_bit(115, &keybits);
            let has_vol_dn = test_bit(114, &keybits);
            let has_power = test_bit(116, &keybits);
            let has_enter = test_bit(28, &keybits);
            // Grab dedicated volume or power key devices (avoid grabbing full USB/BT keyboards)
            is_dedicated_hw_keys = (has_vol_up || has_vol_dn || has_power) && !has_enter;
        }
    }

    let should_grab = grab_touch && (is_touch || is_dedicated_hw_keys);
    let mut grabbed = false;
    if should_grab {
        let grc = unsafe { libc::ioctl(fd, EVIOCGRAB as _, 1 as libc::c_int) };
        if grc == 0 {
            grabbed = true;
        }
    }

    Some(EvdevDevice {
        file,
        grabbed,
        should_grab,
        is_touch,
        min_x,
        max_x,
        min_y,
        max_y,
        slot: 0,
        raw_x: 0,
        raw_y: 0,
        touching: false,
        was_touching: false,
        has_xy: false,
        release_pending: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_evdev_event(
    dev: &mut EvdevDevice,
    ev: LinuxInputEvent,
    phys_w: u32,
    phys_h: u32,
    rot: Rotation,
    arbitrator: &mut HardwareKeyArbitrator,
    now_ms: u64,
    out: &mut VecDeque<InputEvent>,
) {
    if dev.is_touch {
        match (ev.type_, ev.code) {
            (EV_ABS, ABS_MT_SLOT) => dev.slot = ev.value,
            (EV_ABS, ABS_MT_TRACKING_ID) if dev.slot == 0 => {
                if ev.value < 0 {
                    dev.release_pending = true;
                } else {
                    dev.touching = true;
                    dev.release_pending = false;
                }
            }
            (EV_KEY, BTN_TOUCH) => {
                if ev.value == 0 {
                    dev.release_pending = true;
                } else {
                    dev.touching = true;
                    dev.release_pending = false;
                }
            }
            (EV_ABS, ABS_MT_POSITION_X) if dev.slot == 0 => {
                dev.raw_x = ev.value;
                dev.has_xy = true;
                dev.touching = true;
            }
            (EV_ABS, ABS_MT_POSITION_Y) if dev.slot == 0 => {
                dev.raw_y = ev.value;
                dev.has_xy = true;
                dev.touching = true;
            }
            (EV_SYN, SYN_REPORT) if dev.has_xy => {
                let span_x = (dev.max_x - dev.min_x).max(1) as f32;
                let span_y = (dev.max_y - dev.min_y).max(1) as f32;
                let px = (((dev.raw_x - dev.min_x) as f32 / span_x)
                    * (phys_w.saturating_sub(1)) as f32)
                    .round() as i32;
                let py = (((dev.raw_y - dev.min_y) as f32 / span_y)
                    * (phys_h.saturating_sub(1)) as f32)
                    .round() as i32;
                let (lx, ly) = map_touch_rotation(px, py, phys_w, phys_h, rot);

                if dev.release_pending {
                    if dev.was_touching {
                        out.push_back(InputEvent::TouchUp { x: lx, y: ly });
                    }
                    dev.touching = false;
                    dev.was_touching = false;
                    dev.release_pending = false;
                } else if dev.touching {
                    if !dev.was_touching {
                        out.push_back(InputEvent::TouchDown { x: lx, y: ly });
                        dev.was_touching = true;
                    } else {
                        out.push_back(InputEvent::TouchMove { x: lx, y: ly });
                    }
                }
            }
            _ => {}
        }
    } else if ev.type_ == EV_KEY {
        let edge = match ev.value {
            1 => Some(KeyEdge::Down),
            0 => Some(KeyEdge::Up),
            _ => None, // Kernel repeat (`2`) is replaced by deterministic arbitrator timers
        };
        if let Some(edge) = edge {
            let phys = match ev.code {
                115 => Some(PhysicalKey::VolumeUp),
                114 => Some(PhysicalKey::VolumeDown),
                116 => Some(PhysicalKey::Power),
                158 | 14 => Some(PhysicalKey::Back),
                _ => None,
            };
            if let Some(pk) = phys {
                for act in arbitrator.on_key(pk, edge, now_ms) {
                    out.push_back(act.to_input_event());
                }
            } else if matches!(ev.code, 28 | 102) && edge == KeyEdge::Down {
                out.push_back(InputEvent::KeyPress(KeyCode::Select));
            }
        }
    }
}

fn spawn_remote_fifo_reader(path: &str) -> Option<Receiver<InputEvent>> {
    let cpath = CString::new(path).ok()?;
    let _ = fs::remove_file(path);
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o666) };
    if rc != 0 {
        return None;
    }
    unsafe {
        libc::chmod(cpath.as_ptr(), 0o666);
    }

    let (tx, rx) = mpsc::channel();
    let path_owned = path.to_string();
    thread::spawn(move || {
        let Ok(mut file) = OpenOptions::new().read(true).write(true).open(&path_owned) else {
            return;
        };
        let mut line = String::new();
        let mut byte = [0u8; 1];
        while let Ok(n) = file.read(&mut byte) {
            if n == 0 {
                break;
            }
            let ch = byte[0] as char;
            if ch == '\r' {
                continue;
            }
            if ch != '\n' {
                if line.len() < 160 {
                    line.push(ch);
                }
                continue;
            }
            if let Some(cmd) = RemoteCommand::parse_line(&line) {
                match cmd {
                    RemoteCommand::Tap { x, y } => {
                        let _ = tx.send(InputEvent::TouchDown { x, y });
                        thread::sleep(Duration::from_millis(25));
                        let _ = tx.send(InputEvent::TouchUp { x, y });
                    }
                    RemoteCommand::Swipe {
                        x0,
                        y0,
                        x1,
                        y1,
                        duration_ms,
                    } => {
                        let steps = 8i32;
                        let step_ms = (duration_ms / steps as u32).max(10) as u64;
                        let _ = tx.send(InputEvent::TouchDown { x: x0, y: y0 });
                        for i in 1..=steps {
                            thread::sleep(Duration::from_millis(step_ms));
                            let ix = x0 + ((x1 - x0) * i) / steps;
                            let iy = y0 + ((y1 - y0) * i) / steps;
                            let _ = tx.send(InputEvent::TouchMove { x: ix, y: iy });
                        }
                        let _ = tx.send(InputEvent::TouchUp { x: x1, y: y1 });
                    }
                    RemoteCommand::Key(k) => {
                        let _ = tx.send(InputEvent::KeyPress(k));
                    }
                }
            }
            line.clear();
        }
    });
    Some(rx)
}
