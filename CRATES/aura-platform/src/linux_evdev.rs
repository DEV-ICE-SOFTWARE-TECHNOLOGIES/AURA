//! Pure-Rust Linux `evdev` (MT Protocol Type-B + single-touch fallback + Hardware Keys +
//! RAII `EVIOCGRAB` + post-hydration hot-open rescan) and remote FIFO input backend.

use std::collections::{HashSet, VecDeque};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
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
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const ABS_MT_SLOT: u16 = 0x2f;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;

const EVIOCGRAB: libc::c_ulong = 0x4004_4590;
const RESCAN_INTERVAL: Duration = Duration::from_millis(500);
const RESCAN_MAX_WINDOW: Duration = Duration::from_secs(10);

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

/// Pure axis scaler mapping a raw `EVIOCGABS` coordinate `[min..=max]` onto `[0..=phys_extent-1]`.
pub fn scale_abs_to_phys(raw: i32, min: i32, max: i32, phys_extent: u32) -> i32 {
    if phys_extent <= 1 {
        return 0;
    }
    let span = i64::from(max) - i64::from(min);
    if span <= 0 {
        return 0;
    }
    let clamped = i64::from(raw).clamp(i64::from(min), i64::from(max)) - i64::from(min);
    let max_out = i64::from(phys_extent - 1);
    ((clamped as f64 / span as f64) * max_out as f64).round() as i32
}

/// Pure Multitouch Protocol Type-B (+ single-touch `ABS_X`/`ABS_Y` fallback) state machine.
/// Tracks `current_slot` (initialized from `EVIOCGABS(ABS_MT_SLOT)`) and locks onto whichever
/// slot becomes active first instead of hardcoding slot 0.
#[derive(Debug, Clone)]
pub struct MtTouchState {
    pub min_x: i32,
    pub max_x: i32,
    pub min_y: i32,
    pub max_y: i32,
    pub is_mt: bool,
    pub current_slot: i32,
    pub active_slot: Option<i32>,
    pub raw_x: i32,
    pub raw_y: i32,
    pub has_xy: bool,
    pub touching: bool,
    pub was_touching: bool,
    pub release_pending: bool,
}

impl MtTouchState {
    pub fn new(
        min_x: i32,
        max_x: i32,
        min_y: i32,
        max_y: i32,
        is_mt: bool,
        init_slot: i32,
    ) -> Self {
        Self {
            min_x,
            max_x,
            min_y,
            max_y,
            is_mt,
            current_slot: init_slot,
            active_slot: None,
            raw_x: min_x,
            raw_y: min_y,
            has_xy: false,
            touching: false,
            was_touching: false,
            release_pending: false,
        }
    }

    /// Processes one raw `(type_, code, value)` triple and returns an optional `InputEvent`.
    pub fn feed(
        &mut self,
        type_: u16,
        code: u16,
        value: i32,
        phys_w: u32,
        phys_h: u32,
        rot: Rotation,
    ) -> Option<InputEvent> {
        match (type_, code) {
            (EV_ABS, ABS_MT_SLOT) if self.is_mt => {
                self.current_slot = value;
            }
            (EV_ABS, ABS_MT_TRACKING_ID) if self.is_mt => {
                if value < 0 {
                    if self.active_slot == Some(self.current_slot) {
                        self.release_pending = true;
                    }
                } else if self.active_slot.is_none() || self.active_slot == Some(self.current_slot)
                {
                    self.active_slot = Some(self.current_slot);
                    self.touching = true;
                    self.release_pending = false;
                }
            }
            (EV_KEY, BTN_TOUCH) => {
                if value == 0 {
                    self.release_pending = true;
                } else {
                    if self.is_mt && self.active_slot.is_none() {
                        self.active_slot = Some(self.current_slot);
                    }
                    self.touching = true;
                    self.release_pending = false;
                }
            }
            (EV_ABS, ABS_MT_POSITION_X) if self.is_mt => {
                if self.active_slot.is_none() {
                    self.active_slot = Some(self.current_slot);
                }
                if self.active_slot == Some(self.current_slot) {
                    self.raw_x = value;
                    self.has_xy = true;
                    if !self.release_pending {
                        self.touching = true;
                    }
                }
            }
            (EV_ABS, ABS_MT_POSITION_Y) if self.is_mt => {
                if self.active_slot.is_none() {
                    self.active_slot = Some(self.current_slot);
                }
                if self.active_slot == Some(self.current_slot) {
                    self.raw_y = value;
                    self.has_xy = true;
                    if !self.release_pending {
                        self.touching = true;
                    }
                }
            }
            (EV_ABS, ABS_X) if !self.is_mt => {
                self.raw_x = value;
                self.has_xy = true;
                if !self.release_pending {
                    self.touching = true;
                }
            }
            (EV_ABS, ABS_Y) if !self.is_mt => {
                self.raw_y = value;
                self.has_xy = true;
                if !self.release_pending {
                    self.touching = true;
                }
            }
            (EV_SYN, SYN_REPORT) if self.has_xy => {
                let px = scale_abs_to_phys(self.raw_x, self.min_x, self.max_x, phys_w);
                let py = scale_abs_to_phys(self.raw_y, self.min_y, self.max_y, phys_h);
                let (lx, ly) = map_touch_rotation(px, py, phys_w, phys_h, rot);

                if self.release_pending {
                    let ev = if self.was_touching {
                        Some(InputEvent::TouchUp { x: lx, y: ly })
                    } else {
                        None
                    };
                    self.touching = false;
                    self.was_touching = false;
                    self.release_pending = false;
                    self.active_slot = None;
                    return ev;
                } else if self.touching {
                    if !self.was_touching {
                        self.was_touching = true;
                        return Some(InputEvent::TouchDown { x: lx, y: ly });
                    }
                    return Some(InputEvent::TouchMove { x: lx, y: ly });
                }
            }
            _ => {}
        }
        None
    }
}

/// Pure helper returning newly discovered `/dev/input/event*` paths not yet in `already_opened`.
pub fn discover_new_event_paths(
    candidates: &[PathBuf],
    already_opened: &HashSet<PathBuf>,
) -> Vec<PathBuf> {
    let mut fresh: Vec<PathBuf> = candidates
        .iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("event"))
                && !already_opened.contains(*p)
        })
        .cloned()
        .collect();
    fresh.sort();
    fresh
}

struct EvdevDevice {
    file: File,
    grabbed: bool,
    should_grab: bool,
    is_touch: bool,
    touch_state: MtTouchState,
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
    opened_paths: HashSet<PathBuf>,
    grab_touch: bool,
    queue: VecDeque<InputEvent>,
    fifo_rx: Option<Receiver<InputEvent>>,
    fifo_path: String,
    phys_w: u32,
    phys_h: u32,
    rotation: Rotation,
    arbitrator: HardwareKeyArbitrator,
    started_at: Instant,
    last_rescan: Instant,
    in_recovery: bool,
}

impl LinuxEvdevInput {
    pub fn open(phys_w: u32, phys_h: u32, grab_touch: bool) -> Self {
        let in_recovery = detect_runtime_mode() == RuntimeMode::AndroidRecovery;
        let fifo_path = remote_fifo_path().to_string();
        let fifo_rx = spawn_remote_fifo_reader(&fifo_path);

        let mut this = Self {
            devices: Vec::new(),
            opened_paths: HashSet::new(),
            grab_touch,
            queue: VecDeque::new(),
            fifo_rx,
            fifo_path,
            phys_w,
            phys_h,
            rotation: Rotation::Deg0,
            arbitrator: HardwareKeyArbitrator::new(in_recovery, false),
            started_at: Instant::now(),
            last_rescan: Instant::now(),
            in_recovery,
        };
        this.rescan_devices();
        let has_touch = this.has_touch_device();
        this.arbitrator = HardwareKeyArbitrator::new(in_recovery, has_touch);
        this
    }

    pub fn has_touch_device(&self) -> bool {
        self.devices.iter().any(|d| d.is_touch)
    }

    /// Scans `/dev/input/event*` for newly created devices without duplicating open FDs.
    /// Returns the number of newly opened devices.
    pub fn rescan_devices(&mut self) -> usize {
        let Ok(entries) = fs::read_dir("/dev/input") else {
            return 0;
        };
        let candidates: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        let fresh = discover_new_event_paths(&candidates, &self.opened_paths);
        let had_touch = self.has_touch_device();
        let mut added = 0usize;

        for path in fresh {
            if let Some(dev) = probe_evdev(&path, self.grab_touch) {
                if dev.is_touch {
                    eprintln!(
                        "[aura-evdev] opened touch device: {} (mt={} slot={} x={}..{} y={}..{} grab={})",
                        path.display(),
                        dev.touch_state.is_mt,
                        dev.touch_state.current_slot,
                        dev.touch_state.min_x,
                        dev.touch_state.max_x,
                        dev.touch_state.min_y,
                        dev.touch_state.max_y,
                        dev.grabbed
                    );
                }
                self.opened_paths.insert(path);
                self.devices.push(dev);
                added += 1;
            }
        }

        if !had_touch && self.has_touch_device() && self.in_recovery {
            self.arbitrator.on_touch_panel_detected();
        }
        added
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
        // 0. In recovery, periodically rescan `/dev/input` for up to 10s if touch isn't up yet.
        if self.in_recovery
            && !self.has_touch_device()
            && self.started_at.elapsed() <= RESCAN_MAX_WINDOW
            && self.last_rescan.elapsed() >= RESCAN_INTERVAL
        {
            self.last_rescan = Instant::now();
            self.rescan_devices();
        }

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

fn read_abs_info(fd: libc::c_int, code: u16) -> Option<InputAbsInfo> {
    let mut info = InputAbsInfo::default();
    let rc = unsafe {
        libc::ioctl(
            fd,
            ioc_read(b'E', 0x40 + code as u8, std::mem::size_of::<InputAbsInfo>()) as _,
            &mut info,
        )
    };
    (rc >= 0).then_some(info)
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
    let mut touch_state = MtTouchState::new(0, 0, 0, 0, true, 0);

    if has_abs {
        let mut absbits = [0u8; 16];
        let arc = unsafe {
            libc::ioctl(
                fd,
                ioc_read(b'E', 0x20 + EV_ABS as u8, absbits.len()) as _,
                absbits.as_mut_ptr(),
            )
        };
        if arc >= 0 {
            if test_bit(ABS_MT_POSITION_X as usize, &absbits)
                && test_bit(ABS_MT_POSITION_Y as usize, &absbits)
            {
                if let (Some(xi), Some(yi)) = (
                    read_abs_info(fd, ABS_MT_POSITION_X),
                    read_abs_info(fd, ABS_MT_POSITION_Y),
                ) && xi.maximum > xi.minimum
                    && yi.maximum > yi.minimum
                {
                    let init_slot = if test_bit(ABS_MT_SLOT as usize, &absbits) {
                        read_abs_info(fd, ABS_MT_SLOT)
                            .map(|si| si.value)
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    is_touch = true;
                    touch_state = MtTouchState::new(
                        xi.minimum, xi.maximum, yi.minimum, yi.maximum, true, init_slot,
                    );
                }
            } else if test_bit(ABS_X as usize, &absbits)
                && test_bit(ABS_Y as usize, &absbits)
                && let (Some(xi), Some(yi)) = (read_abs_info(fd, ABS_X), read_abs_info(fd, ABS_Y))
                && xi.maximum > xi.minimum
                && yi.maximum > yi.minimum
            {
                is_touch = true;
                touch_state =
                    MtTouchState::new(xi.minimum, xi.maximum, yi.minimum, yi.maximum, false, 0);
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
        touch_state,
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
        if let Some(input_ev) = dev
            .touch_state
            .feed(ev.type_, ev.code, ev.value, phys_w, phys_h, rot)
        {
            out.push_back(input_ev);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_protocol_b_with_nonzero_initial_slot_emits_down_move_up() {
        let mut st = MtTouchState::new(0, 119_999, 0, 260_799, true, 9);
        assert_eq!(
            st.feed(EV_ABS, ABS_MT_SLOT, 0, 1200, 2608, Rotation::Deg0),
            None
        );
        assert_eq!(
            st.feed(EV_ABS, ABS_MT_TRACKING_ID, 42, 1200, 2608, Rotation::Deg0),
            None
        );
        assert_eq!(
            st.feed(
                EV_ABS,
                ABS_MT_POSITION_X,
                60_000,
                1200,
                2608,
                Rotation::Deg0
            ),
            None
        );
        assert_eq!(
            st.feed(
                EV_ABS,
                ABS_MT_POSITION_Y,
                130_400,
                1200,
                2608,
                Rotation::Deg0
            ),
            None
        );
        let down = st.feed(EV_SYN, SYN_REPORT, 0, 1200, 2608, Rotation::Deg0);
        assert_eq!(down, Some(InputEvent::TouchDown { x: 600, y: 1304 }));

        let _ = st.feed(
            EV_ABS,
            ABS_MT_POSITION_X,
            119_999,
            1200,
            2608,
            Rotation::Deg0,
        );
        let mv = st.feed(EV_SYN, SYN_REPORT, 0, 1200, 2608, Rotation::Deg0);
        assert_eq!(mv, Some(InputEvent::TouchMove { x: 1199, y: 1304 }));

        let _ = st.feed(EV_ABS, ABS_MT_TRACKING_ID, -1, 1200, 2608, Rotation::Deg0);
        let up = st.feed(EV_SYN, SYN_REPORT, 0, 1200, 2608, Rotation::Deg0);
        assert_eq!(up, Some(InputEvent::TouchUp { x: 1199, y: 1304 }));
        assert_eq!(st.active_slot, None);
    }

    #[test]
    fn mt_protocol_b_without_btn_touch_tracks_nonzero_active_slot() {
        let mut st = MtTouchState::new(0, 119_999, 0, 260_799, true, 2);
        // Finger lands directly on slot 2 with no BTN_TOUCH event.
        st.feed(EV_ABS, ABS_MT_TRACKING_ID, 7, 1200, 2608, Rotation::Deg0);
        st.feed(
            EV_ABS,
            ABS_MT_POSITION_X,
            24_000,
            1200,
            2608,
            Rotation::Deg0,
        );
        st.feed(
            EV_ABS,
            ABS_MT_POSITION_Y,
            52_160,
            1200,
            2608,
            Rotation::Deg0,
        );
        assert_eq!(
            st.feed(EV_SYN, SYN_REPORT, 0, 1200, 2608, Rotation::Deg0),
            Some(InputEvent::TouchDown { x: 240, y: 521 })
        );
        // Secondary finger on slot 3 must NOT hijack or release slot 2.
        st.feed(EV_ABS, ABS_MT_SLOT, 3, 1200, 2608, Rotation::Deg0);
        st.feed(EV_ABS, ABS_MT_TRACKING_ID, 8, 1200, 2608, Rotation::Deg0);
        st.feed(
            EV_ABS,
            ABS_MT_POSITION_X,
            90_000,
            1200,
            2608,
            Rotation::Deg0,
        );
        st.feed(EV_ABS, ABS_MT_TRACKING_ID, -1, 1200, 2608, Rotation::Deg0);
        assert_eq!(
            st.feed(EV_SYN, SYN_REPORT, 0, 1200, 2608, Rotation::Deg0),
            Some(InputEvent::TouchMove { x: 240, y: 521 })
        );
        // Lifting slot 2 emits TouchUp.
        st.feed(EV_ABS, ABS_MT_SLOT, 2, 1200, 2608, Rotation::Deg0);
        st.feed(EV_ABS, ABS_MT_TRACKING_ID, -1, 1200, 2608, Rotation::Deg0);
        assert_eq!(
            st.feed(EV_SYN, SYN_REPORT, 0, 1200, 2608, Rotation::Deg0),
            Some(InputEvent::TouchUp { x: 240, y: 521 })
        );
    }

    #[test]
    fn scale_abs_to_phys_handles_myron_bounds_and_clamping() {
        assert_eq!(scale_abs_to_phys(0, 0, 119_999, 1200), 0);
        assert_eq!(scale_abs_to_phys(60_000, 0, 119_999, 1200), 600);
        assert_eq!(scale_abs_to_phys(119_999, 0, 119_999, 1200), 1199);
        assert_eq!(scale_abs_to_phys(0, 0, 260_799, 2608), 0);
        assert_eq!(scale_abs_to_phys(260_799, 0, 260_799, 2608), 2607);
        assert_eq!(scale_abs_to_phys(-500, 0, 119_999, 1200), 0);
        assert_eq!(scale_abs_to_phys(999_999, 0, 119_999, 1200), 1199);
    }

    #[test]
    fn discover_new_event_paths_deduplicates_and_filters_non_events() {
        let mut opened = HashSet::new();
        opened.insert(PathBuf::from("/dev/input/event0"));
        opened.insert(PathBuf::from("/dev/input/event1"));
        let candidates = vec![
            PathBuf::from("/dev/input/event0"),
            PathBuf::from("/dev/input/event7"),
            PathBuf::from("/dev/input/mice"),
            PathBuf::from("/dev/input/event2"),
        ];
        assert_eq!(
            discover_new_event_paths(&candidates, &opened),
            vec![
                PathBuf::from("/dev/input/event2"),
                PathBuf::from("/dev/input/event7"),
            ]
        );
    }
}
