//! Pure-Rust Linux DRM/KMS (Atomic + Legacy) and fbdev Display Backend for Android Custom Recovery.
//!
//! Zero C dependencies (`libc::ioctl` + standard Linux DRM/fbdev ABI only):
//! - Automatically probes `/dev/dri/card0` (and `card1`) on modern Android Recoveries (OrangeFox, TWRP,
//!   Pixel Tensor GS201/Qualcomm/MediaTek) with double-buffered Dumb Buffers and DRM Atomic Commit.
//! - Queries primary plane supported FourCCs (`ABGR8888`/`XBGR8888` zero-swap, or `ARGB8888`/`XRGB8888`
//!   fast RB-swap) so colors match IBM Carbon sRGB 1:1 on every SoC.
//! - Falls back cleanly to Legacy KMS (`SETCRTC`) and `/dev/graphics/fb0` / `/dev/fb0` on older devices.

use std::fs::{self, File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use aura_core::{
    DEFAULT_TILE_SIZE, DamageRect, DamageTracker, FrameBudgetTelemetry, Rotation, SoundCue,
};
use tiny_skia::Pixmap;

use crate::aera_audio::AeraAudioClient;
use crate::linux_alsa::DirectAlsaAudio;
use crate::linux_recovery::detect_runtime_mode;
use crate::render_simd::TileScheduler;
use crate::rotation::{blit_rotated_rgba_strided, logical_dimensions};
use crate::telemetry::detect_media_volume_steps;
use crate::{DisplayBackend, PlatformError, RuntimeMode};

// Linux 5.6+ pidfd syscalls (same numbers on aarch64, arm, x86_64, riscv64)
const SYS_PIDFD_OPEN: libc::c_long = 434;
const SYS_PIDFD_GETFD: libc::c_long = 438;

/// Tracks a paused recovery process so fatal-signal/panic guards can always resume it.
static PAUSED_RECOVERY_PID: AtomicI32 = AtomicI32::new(0);

/// Emergency helper callable from signal handlers or panic hooks to resume a paused recovery.
pub fn emergency_resume_recovery() {
    let pid = PAUSED_RECOVERY_PID.swap(0, Ordering::SeqCst);
    if pid > 1 {
        unsafe {
            libc::kill(pid, libc::SIGCONT);
        }
    }
}

// ── Linux ioctl encoding (identical on aarch64, x86_64, arm, riscv64) ──────────
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const IOC_RW: u32 = IOC_READ | IOC_WRITE;

const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> libc::c_ulong {
    ((dir << 30) | ((size as u32) << 16) | (ty << 8) | nr) as libc::c_ulong
}
const fn drm_io(nr: u32) -> libc::c_ulong {
    ioc(IOC_NONE, b'd' as u32, nr, 0)
}
const fn drm_iow<T>(nr: u32) -> libc::c_ulong {
    ioc(IOC_WRITE, b'd' as u32, nr, std::mem::size_of::<T>())
}
const fn drm_iowr<T>(nr: u32) -> libc::c_ulong {
    ioc(IOC_RW, b'd' as u32, nr, std::mem::size_of::<T>())
}

const DRM_CLIENT_CAP_UNIVERSAL_PLANES: u64 = 2;
const DRM_CLIENT_CAP_ATOMIC: u64 = 3;

const DRM_MODE_CONNECTED: u32 = 1;
const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
const DRM_MODE_CONNECTOR_LVDS: u32 = 7;
const DRM_MODE_CONNECTOR_DISPLAY_PORT: u32 = 10;
const DRM_MODE_CONNECTOR_HDMI_A: u32 = 11;
const DRM_MODE_CONNECTOR_EDP: u32 = 14;
const DRM_MODE_CONNECTOR_VIRTUAL: u32 = 15;
const DRM_MODE_CONNECTOR_DSI: u32 = 16;
const DRM_MODE_CONNECTOR_DPI: u32 = 17;
const DRM_MODE_CONNECTOR_WRITEBACK: u32 = 18;
const DRM_MODE_OBJECT_CRTC: u32 = 0xcccc_cccc;
const DRM_MODE_OBJECT_CONNECTOR: u32 = 0xc0c0_c0c0;
const DRM_MODE_OBJECT_PLANE: u32 = 0xeeee_eeee;
const DRM_MODE_ATOMIC_NONBLOCK: u32 = 0x0200;
const DRM_MODE_ATOMIC_ALLOW_MODESET: u32 = 0x0400;

const fn fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

const DRM_FORMAT_ABGR8888: u32 = fourcc(b'A', b'B', b'2', b'4');
const DRM_FORMAT_XBGR8888: u32 = fourcc(b'X', b'B', b'2', b'4');
const DRM_FORMAT_ARGB8888: u32 = fourcc(b'A', b'R', b'2', b'4');
const DRM_FORMAT_XRGB8888: u32 = fourcc(b'X', b'R', b'2', b'4');
const DRM_FORMAT_RGBA8888: u32 = fourcc(b'R', b'A', b'2', b'4');
const DRM_FORMAT_BGRA8888: u32 = fourcc(b'B', b'A', b'2', b'4');

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmSetClientCap {
    capability: u64,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeCardRes {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmModeInfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    type_: u32,
    name: [u8; 32],
}

impl Default for DrmModeInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeGetConnector {
    encoders_ptr: u64,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    encoder_id: u32,
    connector_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeGetEncoder {
    encoder_id: u32,
    encoder_type: u32,
    crtc_id: u32,
    possible_crtcs: u32,
    possible_clones: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeCrtc {
    set_connectors_ptr: u64,
    count_connectors: u32,
    crtc_id: u32,
    fb_id: u32,
    x: u32,
    y: u32,
    gamma_size: u32,
    mode_valid: u32,
    mode: DrmModeInfo,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeCreateDumb {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeMapDumb {
    handle: u32,
    pad: u32,
    offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeDestroyDumb {
    handle: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeFbCmd2 {
    fb_id: u32,
    width: u32,
    height: u32,
    pixel_format: u32,
    flags: u32,
    handles: [u32; 4],
    pitches: [u32; 4],
    offsets: [u32; 4],
    modifier: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeGetPlaneRes {
    plane_id_ptr: u64,
    count_planes: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeGetPlane {
    plane_id: u32,
    crtc_id: u32,
    fb_id: u32,
    possible_crtcs: u32,
    gamma_size: u32,
    count_format_types: u32,
    format_type_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeObjGetProperties {
    props_ptr: u64,
    prop_values_ptr: u64,
    count_props: u32,
    obj_id: u32,
    obj_type: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmModeGetProperty {
    values_ptr: u64,
    enum_blob_ptr: u64,
    prop_id: u32,
    flags: u32,
    name: [u8; 32],
    count_values: u32,
    count_enum_blobs: u32,
}

impl Default for DrmModeGetProperty {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeAtomic {
    flags: u32,
    count_objs: u32,
    objs_ptr: u64,
    count_props_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    reserved: u64,
    user_data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeCreateBlob {
    data: u64,
    length: u32,
    blob_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeDestroyBlob {
    blob_id: u32,
}

const DRM_IOCTL_SET_CLIENT_CAP: libc::c_ulong = drm_iow::<DrmSetClientCap>(0x0d);
const DRM_IOCTL_SET_MASTER: libc::c_ulong = drm_io(0x1e);
const DRM_IOCTL_DROP_MASTER: libc::c_ulong = drm_io(0x1f);
const DRM_IOCTL_MODE_GETRESOURCES: libc::c_ulong = drm_iowr::<DrmModeCardRes>(0xA0);
const DRM_IOCTL_MODE_GETCRTC: libc::c_ulong = drm_iowr::<DrmModeCrtc>(0xA1);
const DRM_IOCTL_MODE_SETCRTC: libc::c_ulong = drm_iowr::<DrmModeCrtc>(0xA2);
const DRM_IOCTL_MODE_GETENCODER: libc::c_ulong = drm_iowr::<DrmModeGetEncoder>(0xA6);
const DRM_IOCTL_MODE_GETCONNECTOR: libc::c_ulong = drm_iowr::<DrmModeGetConnector>(0xA7);
const DRM_IOCTL_MODE_GETPROPERTY: libc::c_ulong = drm_iowr::<DrmModeGetProperty>(0xAA);
const DRM_IOCTL_MODE_RMFB: libc::c_ulong = drm_iowr::<u32>(0xAF);
const DRM_IOCTL_MODE_CREATE_DUMB: libc::c_ulong = drm_iowr::<DrmModeCreateDumb>(0xB2);
const DRM_IOCTL_MODE_MAP_DUMB: libc::c_ulong = drm_iowr::<DrmModeMapDumb>(0xB3);
const DRM_IOCTL_MODE_DESTROY_DUMB: libc::c_ulong = drm_iowr::<DrmModeDestroyDumb>(0xB4);
const DRM_IOCTL_MODE_GETPLANERESOURCES: libc::c_ulong = drm_iowr::<DrmModeGetPlaneRes>(0xB5);
const DRM_IOCTL_MODE_GETPLANE: libc::c_ulong = drm_iowr::<DrmModeGetPlane>(0xB6);
const DRM_IOCTL_MODE_ADDFB2: libc::c_ulong = drm_iowr::<DrmModeFbCmd2>(0xB8);
const DRM_IOCTL_MODE_OBJ_GETPROPERTIES: libc::c_ulong = drm_iowr::<DrmModeObjGetProperties>(0xB9);
const DRM_IOCTL_MODE_ATOMIC: libc::c_ulong = drm_iowr::<DrmModeAtomic>(0xBC);
const DRM_IOCTL_MODE_CREATEPROPBLOB: libc::c_ulong = drm_iowr::<DrmModeCreateBlob>(0xBD);
const DRM_IOCTL_MODE_DESTROYPROPBLOB: libc::c_ulong = drm_iowr::<DrmModeDestroyBlob>(0xBE);

// ── fbdev fallback ABI ─────────────────────────────────────────────────────────
const FBIOGET_VSCREENINFO: libc::c_ulong = 0x4600;
const FBIOGET_FSCREENINFO: libc::c_ulong = 0x4602;
const FBIOPAN_DISPLAY: libc::c_ulong = 0x4606;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FbBitfield {
    offset: u32,
    length: u32,
    msb_right: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FbVarScreenInfo {
    xres: u32,
    yres: u32,
    xres_virtual: u32,
    yres_virtual: u32,
    xoffset: u32,
    yoffset: u32,
    bits_per_pixel: u32,
    grayscale: u32,
    red: FbBitfield,
    green: FbBitfield,
    blue: FbBitfield,
    transp: FbBitfield,
    nonstd: u32,
    activate: u32,
    height: u32,
    width: u32,
    accel_flags: u32,
    pixclock: u32,
    left_margin: u32,
    right_margin: u32,
    upper_margin: u32,
    lower_margin: u32,
    hsync_len: u32,
    vsync_len: u32,
    sync: u32,
    vmode: u32,
    rotate: u32,
    colorspace: u32,
    reserved: [u32; 4],
}

impl Default for FbVarScreenInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FbFixScreenInfo {
    id: [u8; 16],
    smem_start: libc::c_ulong,
    smem_len: u32,
    type_: u32,
    type_aux: u32,
    visual: u32,
    xpanstep: u16,
    ypanstep: u16,
    ywrapstep: u16,
    line_length: u32,
    mmio_start: libc::c_ulong,
    mmio_len: u32,
    accel: u32,
    capabilities: u16,
    reserved: [u16; 2],
}

impl Default for FbFixScreenInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[allow(clippy::unnecessary_cast)]
fn ioctl_ok<T>(fd: i32, req: libc::c_ulong, arg: &mut T) -> Result<(), PlatformError> {
    let rc = unsafe { libc::ioctl(fd, req as _, arg as *mut T) };
    if rc < 0 {
        Err(PlatformError::Io(std::io::Error::last_os_error()))
    } else {
        Ok(())
    }
}

#[allow(clippy::unnecessary_cast)]
fn ioctl_void(fd: i32, req: libc::c_ulong) {
    unsafe {
        let _ = libc::ioctl(fd, req as _);
    }
}

#[allow(clippy::unnecessary_cast)]
fn ioctl_void_ok(fd: i32, req: libc::c_ulong) -> bool {
    unsafe { libc::ioctl(fd, req as _) == 0 }
}

struct DrmMasterHandoff {
    owner_pid: libc::pid_t,
    owner_dup_fd: i32,
    paused_owner: bool,
}

fn proc_comm_is_blocked(pid: libc::pid_t) -> bool {
    let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) else {
        return true;
    };
    let c = comm.trim();
    c.is_empty()
        || c == "init"
        || c == "adbd"
        || c == "surfaceflinger"
        || c.contains("composer")
        || c == "sh"
        || c == "ash"
        || c == "bash"
        || c == "busybox"
        || c == "toybox"
        || c == "updater"
        || c == "update-binary"
}

fn read_ppid(pid: libc::pid_t) -> Option<libc::pid_t> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 2..)?;
    let mut parts = rest.split_whitespace();
    let _state = parts.next()?;
    let ppid = parts.next()?.parse::<libc::pid_t>().ok()?;
    if ppid > 1 && ppid != pid {
        Some(ppid)
    } else {
        None
    }
}

fn wait_pid_stopped(pid: libc::pid_t) {
    for _ in 0..10 {
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some(rparen) = stat.rfind(')')
            && stat.as_bytes().get(rparen + 2) == Some(&b'T')
        {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn try_steal_master_from_pid(
    our_fd: i32,
    pid: libc::pid_t,
    card_path: &str,
) -> Option<DrmMasterHandoff> {
    if proc_comm_is_blocked(pid) {
        return None;
    }
    let fd_dir = fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
    let mut cand_fds = Vec::new();
    for entry in fd_dir.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(fd_num) = name.parse::<i32>() else {
            continue;
        };
        if let Ok(target) = fs::read_link(entry.path())
            && target.to_string_lossy() == card_path
        {
            cand_fds.push(fd_num);
            if cand_fds.len() >= 16 {
                break;
            }
        }
    }
    if cand_fds.is_empty() {
        return None;
    }

    let paused_owner = unsafe { libc::kill(pid, libc::SIGSTOP) == 0 };
    if paused_owner {
        PAUSED_RECOVERY_PID.store(pid, Ordering::SeqCst);
        wait_pid_stopped(pid);
    }

    for target_fd in cand_fds {
        let pidfd =
            unsafe { libc::syscall(SYS_PIDFD_OPEN, pid as libc::c_long, 0 as libc::c_long) } as i32;
        if pidfd < 0 {
            continue;
        }
        let dup_fd = unsafe {
            libc::syscall(
                SYS_PIDFD_GETFD,
                pidfd as libc::c_long,
                target_fd as libc::c_long,
                0 as libc::c_long,
            )
        } as i32;
        unsafe {
            libc::close(pidfd);
        }
        if dup_fd < 0 {
            continue;
        }

        if ioctl_void_ok(dup_fd, DRM_IOCTL_DROP_MASTER) {
            if ioctl_void_ok(our_fd, DRM_IOCTL_SET_MASTER) {
                eprintln!(
                    "[aura-drm] Acquired DRM master from pid={pid} fd={target_fd} via pidfd_getfd"
                );
                return Some(DrmMasterHandoff {
                    owner_pid: pid,
                    owner_dup_fd: dup_fd,
                    paused_owner,
                });
            }
            // Restore master if our SET_MASTER failed
            ioctl_void(dup_fd, DRM_IOCTL_SET_MASTER);
        }
        unsafe {
            libc::close(dup_fd);
        }
    }

    if paused_owner {
        PAUSED_RECOVERY_PID.store(0, Ordering::SeqCst);
        unsafe {
            libc::kill(pid, libc::SIGCONT);
        }
    }
    None
}

fn acquire_recovery_drm_master(our_fd: i32, card_path: &str) -> Option<DrmMasterHandoff> {
    if detect_runtime_mode() != RuntimeMode::AndroidRecovery {
        return None;
    }
    if std::env::var("AURA_DRM_NO_STEAL").as_deref() == Ok("1") {
        return None;
    }

    let self_pid = unsafe { libc::getpid() };
    let mut ancestors = Vec::new();
    let mut cur = unsafe { libc::getppid() };
    while cur > 1 && ancestors.len() < 8 {
        ancestors.push(cur);
        if let Some(h) = try_steal_master_from_pid(our_fd, cur, card_path) {
            return Some(h);
        }
        match read_ppid(cur) {
            Some(next) => cur = next,
            None => break,
        }
    }

    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(pid) = name.parse::<libc::pid_t>() else {
                continue;
            };
            if pid <= 1 || pid == self_pid || ancestors.contains(&pid) {
                continue;
            }
            if let Some(h) = try_steal_master_from_pid(our_fd, pid, card_path) {
                return Some(h);
            }
        }
    }
    None
}

fn drm_obj_props(fd: i32, obj_id: u32, obj_type: u32) -> Vec<(String, u32, u64)> {
    let mut gp = DrmModeObjGetProperties {
        obj_id,
        obj_type,
        ..Default::default()
    };
    if ioctl_ok(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &mut gp).is_err() || gp.count_props == 0 {
        return Vec::new();
    }
    let n = gp.count_props as usize;
    let mut prop_ids = vec![0u32; n];
    let mut prop_vals = vec![0u64; n];
    gp.props_ptr = prop_ids.as_mut_ptr() as u64;
    gp.prop_values_ptr = prop_vals.as_mut_ptr() as u64;
    if ioctl_ok(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &mut gp).is_err() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut p = DrmModeGetProperty {
            prop_id: prop_ids[i],
            ..Default::default()
        };
        if ioctl_ok(fd, DRM_IOCTL_MODE_GETPROPERTY, &mut p).is_ok() {
            let nul = p.name.iter().position(|&b| b == 0).unwrap_or(p.name.len());
            let name = String::from_utf8_lossy(&p.name[..nul]).into_owned();
            out.push((name, prop_ids[i], prop_vals[i]));
        }
    }
    out
}

fn find_prop(props: &[(String, u32, u64)], wanted: &str) -> Option<u32> {
    props
        .iter()
        .find(|(n, _, _)| n == wanted)
        .map(|(_, id, _)| *id)
}

fn find_prop_val(props: &[(String, u32, u64)], wanted: &str) -> Option<(u32, u64)> {
    props
        .iter()
        .find(|(n, _, _)| n == wanted)
        .map(|(_, id, val)| (*id, *val))
}

#[derive(Clone, Copy)]
struct SavedPlaneState {
    plane_id: u32,
    prop_fb_id: u32,
    prop_crtc_id: u32,
    prop_src_x: u32,
    prop_src_y: u32,
    prop_src_w: u32,
    prop_src_h: u32,
    prop_crtc_x: u32,
    prop_crtc_y: u32,
    prop_crtc_w: u32,
    prop_crtc_h: u32,
    fb_id: u64,
    crtc_id: u64,
    src_x: u64,
    src_y: u64,
    src_w: u64,
    src_h: u64,
    crtc_x: u64,
    crtc_y: u64,
    crtc_w: u64,
    crtc_h: u64,
}

fn capture_plane_state(plane_id: u32, pprops: &[(String, u32, u64)]) -> Option<SavedPlaneState> {
    let (prop_fb_id, fb_id) = find_prop_val(pprops, "FB_ID")?;
    let (prop_crtc_id, crtc_id) = find_prop_val(pprops, "CRTC_ID")?;
    let (prop_src_x, src_x) = find_prop_val(pprops, "SRC_X")?;
    let (prop_src_y, src_y) = find_prop_val(pprops, "SRC_Y")?;
    let (prop_src_w, src_w) = find_prop_val(pprops, "SRC_W")?;
    let (prop_src_h, src_h) = find_prop_val(pprops, "SRC_H")?;
    let (prop_crtc_x, crtc_x) = find_prop_val(pprops, "CRTC_X")?;
    let (prop_crtc_y, crtc_y) = find_prop_val(pprops, "CRTC_Y")?;
    let (prop_crtc_w, crtc_w) = find_prop_val(pprops, "CRTC_W")?;
    let (prop_crtc_h, crtc_h) = find_prop_val(pprops, "CRTC_H")?;
    Some(SavedPlaneState {
        plane_id,
        prop_fb_id,
        prop_crtc_id,
        prop_src_x,
        prop_src_y,
        prop_src_w,
        prop_src_h,
        prop_crtc_x,
        prop_crtc_y,
        prop_crtc_w,
        prop_crtc_h,
        fb_id,
        crtc_id,
        src_x,
        src_y,
        src_w,
        src_h,
        crtc_x,
        crtc_y,
        crtc_w,
        crtc_h,
    })
}

struct DumbBuffer {
    handle: u32,
    fb_id: u32,
    pitch: u32,
    size: usize,
    ptr: *mut u8,
}

#[derive(Clone, Copy)]
struct AtomicProps {
    conn_crtc_id: u32,
    crtc_mode_id: u32,
    crtc_active: u32,
    plane_id: u32,
    plane_fb_id: u32,
    plane_crtc_id: u32,
    plane_src_x: u32,
    plane_src_y: u32,
    plane_src_w: u32,
    plane_src_h: u32,
    plane_crtc_x: u32,
    plane_crtc_y: u32,
    plane_crtc_w: u32,
    plane_crtc_h: u32,
    mode_blob_id: u32,
}

struct DrmKmsBackend {
    file: File,
    connector_id: u32,
    crtc_id: u32,
    mode: DrmModeInfo,
    width: u32,
    height: u32,
    refresh_hz: u32,
    swap_rb: bool,
    buffers: Vec<DumbBuffer>,
    buffer_ages: Vec<u8>,
    front_idx: usize,
    atomic: Option<AtomicProps>,
    supports_plane_scaling: bool,
    damage_tracker: DamageTracker,
    tile_scheduler: TileScheduler,
    budget_telemetry: FrameBudgetTelemetry,
    saved_fb_id: u32,
    saved_planes: Vec<SavedPlaneState>,
    handoff: Option<DrmMasterHandoff>,
    modeset_done: bool,
    format_name: &'static str,
}

impl DrmKmsBackend {
    fn open() -> Result<Self, PlatformError> {
        let mut last_err = String::from("no /dev/dri/card* device found");
        for dev in ["/dev/dri/card0", "/dev/dri/card1"] {
            if !Path::new(dev).exists() {
                continue;
            }
            match Self::open_card(dev) {
                Ok(b) => return Ok(b),
                Err(e) => last_err = format!("{dev}: {e}"),
            }
        }
        Err(PlatformError::Display(last_err))
    }

    fn open_card(path: &str) -> Result<Self, PlatformError> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let fd = file.as_raw_fd();

        // Try acquiring DRM master directly; if Recovery holds master, perform clean pidfd_getfd handoff.
        let mut handoff = None;
        if !ioctl_void_ok(fd, DRM_IOCTL_SET_MASTER) {
            handoff = acquire_recovery_drm_master(fd, path);
        }

        let mut cap_planes = DrmSetClientCap {
            capability: DRM_CLIENT_CAP_UNIVERSAL_PLANES,
            value: 1,
        };
        let _ = ioctl_ok(fd, DRM_IOCTL_SET_CLIENT_CAP, &mut cap_planes);

        let mut cap_atomic = DrmSetClientCap {
            capability: DRM_CLIENT_CAP_ATOMIC,
            value: 1,
        };
        let atomic_supported = ioctl_ok(fd, DRM_IOCTL_SET_CLIENT_CAP, &mut cap_atomic).is_ok();

        let mut res = DrmModeCardRes::default();
        ioctl_ok(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)?;
        if res.count_connectors == 0 || res.count_crtcs == 0 {
            return Err(PlatformError::Display(
                "DRM card has no connectors/CRTCs".into(),
            ));
        }

        let mut crtcs = vec![0u32; res.count_crtcs as usize];
        let mut connectors = vec![0u32; res.count_connectors as usize];
        let mut encoders = vec![0u32; res.count_encoders.max(1) as usize];
        let mut fbs = vec![0u32; res.count_fbs.max(1) as usize];
        res.crtc_id_ptr = crtcs.as_mut_ptr() as u64;
        res.connector_id_ptr = connectors.as_mut_ptr() as u64;
        res.encoder_id_ptr = encoders.as_mut_ptr() as u64;
        res.fb_id_ptr = fbs.as_mut_ptr() as u64;
        ioctl_ok(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)?;

        // Rank all connected physical connectors and skip Virtual / Writeback connectors.
        // Qualcomm Snapdragon SDE/MSM DRM (e.g. sm8850 OnePlus 15) registers Virtual-1 / Virtual-2
        // writeback connectors (5120x2560) BEFORE DSI-1 (1272x2772) and marks them CONNECTED;
        // selecting a Virtual/Writeback connector fails atomic commit with EINVAL ("no out fb" /
        // "invalid dest"). Prefer active built-in panels (DSI/eDP/DPI/LVDS) over external ports.
        let mut best_score = 0u32;
        let mut chosen_conn = 0u32;
        let mut chosen_enc = 0u32;
        let mut chosen_active_crtc = 0u32;
        let mut chosen_modes: Vec<DrmModeInfo> = Vec::new();
        let mut conn_encoders: Vec<u32> = Vec::new();
        for &cid in &connectors {
            let mut c = DrmModeGetConnector {
                connector_id: cid,
                ..Default::default()
            };
            if ioctl_ok(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut c).is_err() {
                continue;
            }
            if c.connection != DRM_MODE_CONNECTED || c.count_modes == 0 {
                continue;
            }
            if connector_priority(c.connector_type, false).is_none() {
                continue;
            }
            let mut modes = vec![DrmModeInfo::default(); c.count_modes as usize];
            let mut encs = vec![0u32; c.count_encoders.max(1) as usize];
            let mut props = vec![0u32; c.count_props.max(1) as usize];
            let mut pvals = vec![0u64; c.count_props.max(1) as usize];
            c.modes_ptr = modes.as_mut_ptr() as u64;
            c.encoders_ptr = encs.as_mut_ptr() as u64;
            c.props_ptr = props.as_mut_ptr() as u64;
            c.prop_values_ptr = pvals.as_mut_ptr() as u64;
            if ioctl_ok(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut c).is_err() {
                continue;
            }

            // Detect whether this connector already drives an active CRTC (via encoder or Atomic CRTC_ID)
            let mut active_crtc = 0u32;
            if c.encoder_id != 0 {
                let mut enc = DrmModeGetEncoder {
                    encoder_id: c.encoder_id,
                    ..Default::default()
                };
                if ioctl_ok(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).is_ok() && enc.crtc_id != 0 {
                    active_crtc = enc.crtc_id;
                }
            }
            if active_crtc == 0 {
                let c_props = drm_obj_props(fd, cid, DRM_MODE_OBJECT_CONNECTOR);
                if let Some((_, val)) = find_prop_val(&c_props, "CRTC_ID")
                    && val != 0
                {
                    active_crtc = val as u32;
                }
            }

            let Some(score) = connector_priority(c.connector_type, active_crtc != 0) else {
                continue;
            };
            if score > best_score {
                best_score = score;
                chosen_conn = cid;
                chosen_enc = c.encoder_id;
                chosen_active_crtc = active_crtc;
                chosen_modes = modes;
                conn_encoders = encs[..c.count_encoders as usize].to_vec();
            }
        }
        if chosen_conn == 0 || chosen_modes.is_empty() {
            return Err(PlatformError::Display(
                "no connected physical DRM display found".into(),
            ));
        }

        // Resolve CRTC (prefer the connector's already-active CRTC before falling back)
        let mut crtc_id = chosen_active_crtc;
        if crtc_id == 0 && chosen_enc != 0 {
            let mut enc = DrmModeGetEncoder {
                encoder_id: chosen_enc,
                ..Default::default()
            };
            if ioctl_ok(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).is_ok() && enc.crtc_id != 0 {
                crtc_id = enc.crtc_id;
            }
        }
        if crtc_id == 0 {
            for &eid in &conn_encoders {
                let mut enc = DrmModeGetEncoder {
                    encoder_id: eid,
                    ..Default::default()
                };
                if ioctl_ok(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).is_ok() {
                    for (idx, &cand) in crtcs.iter().enumerate() {
                        if (enc.possible_crtcs & 1u32.checked_shl(idx as u32).unwrap_or(0)) != 0 {
                            crtc_id = cand;
                            break;
                        }
                    }
                    if crtc_id != 0 {
                        break;
                    }
                }
            }
        }
        if crtc_id == 0 {
            crtc_id = crtcs[0];
        }
        let crtc_idx = crtcs.iter().position(|&c| c == crtc_id).unwrap_or(0);

        // If the chosen CRTC is already active (e.g. Recovery DSI-1 @ 120Hz CMD mode on Snapdragon SDE),
        // adopt its exact active DrmModeInfo so plane geometry matches the CRTC 1:1 with zero modeset flicker.
        let mut cur_crtc = DrmModeCrtc {
            crtc_id,
            ..Default::default()
        };
        let active_mode = if ioctl_ok(fd, DRM_IOCTL_MODE_GETCRTC, &mut cur_crtc).is_ok()
            && cur_crtc.mode_valid != 0
            && cur_crtc.mode.hdisplay > 0
            && cur_crtc.mode.vdisplay > 0
        {
            Some(cur_crtc.mode)
        } else {
            None
        };

        // Otherwise select the highest refresh mode (>= 120 Hz -> >= 90 Hz -> >= 60 Hz)
        // at the preferred/active resolution.
        let mode = active_mode.unwrap_or_else(|| select_best_refresh_mode(&chosen_modes));

        // Probe primary plane, native supported FourCC formats, AND all active planes on this CRTC.
        // Modern dual-pipe DPUs (e.g. exynos-drm / QHD+ split scanout) split left & right halves
        // across plane-0 and plane-1; we must disable extra planes while AURA owns scanout and
        // restore every plane's exact geometry on handback.
        let mut primary_plane_id = 0u32;
        let mut saved_fb_id = 0u32;
        let mut saved_planes: Vec<SavedPlaneState> = Vec::new();
        let mut plane_formats: Vec<u32> = Vec::new();
        let mut fallback_plane_id = 0u32;
        let mut fallback_formats: Vec<u32> = Vec::new();
        let mut pres = DrmModeGetPlaneRes::default();
        if ioctl_ok(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &mut pres).is_ok()
            && pres.count_planes > 0
        {
            let mut plane_ids = vec![0u32; pres.count_planes as usize];
            pres.plane_id_ptr = plane_ids.as_mut_ptr() as u64;
            if ioctl_ok(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &mut pres).is_ok() {
                for &pid in &plane_ids {
                    let mut pl = DrmModeGetPlane {
                        plane_id: pid,
                        ..Default::default()
                    };
                    if ioctl_ok(fd, DRM_IOCTL_MODE_GETPLANE, &mut pl).is_err() {
                        continue;
                    }
                    if (pl.possible_crtcs & 1u32.checked_shl(crtc_idx as u32).unwrap_or(0)) == 0 {
                        continue;
                    }
                    let pprops = drm_obj_props(fd, pid, DRM_MODE_OBJECT_PLANE);
                    if pl.crtc_id == crtc_id
                        && pl.fb_id != 0
                        && let Some(sp) = capture_plane_state(pid, &pprops)
                    {
                        saved_planes.push(sp);
                    }
                    let is_primary = pprops
                        .iter()
                        .find(|(n, _, _)| n == "type")
                        .is_some_and(|(_, _, v)| *v == 1);
                    if !is_primary {
                        continue;
                    }
                    let mut fmts = vec![0u32; pl.count_format_types.max(1) as usize];
                    pl.format_type_ptr = fmts.as_mut_ptr() as u64;
                    if ioctl_ok(fd, DRM_IOCTL_MODE_GETPLANE, &mut pl).is_ok() {
                        let fmt_vec = fmts[..pl.count_format_types as usize].to_vec();
                        if primary_plane_id == 0 && pl.crtc_id == crtc_id && pl.fb_id != 0 {
                            primary_plane_id = pid;
                            saved_fb_id = pl.fb_id;
                            plane_formats = fmt_vec;
                        } else if fallback_plane_id == 0 {
                            fallback_plane_id = pid;
                            fallback_formats = fmt_vec;
                        }
                    }
                }
            }
        }
        if primary_plane_id == 0 && fallback_plane_id != 0 {
            primary_plane_id = fallback_plane_id;
            plane_formats = fallback_formats;
        }

        // Choose best pixel format:
        // On Samsung DPU / Google Tensor (exynos-drm), DRM_FORMAT_ABGR8888 (AB24) reverses
        // channel order in hardware; DRM_FORMAT_RGBA8888 (RA24) matches tiny-skia [R,G,B,A]
        // zero-swap 1:1 (true colors & true AMOLED black), with BGRA8888 (BA24) fallback.
        let is_exynos_drm = Path::new("/sys/bus/platform/drivers/exynos-drm").exists();
        let candidate_formats: [(u32, bool, &'static str); 4] = if is_exynos_drm {
            [
                (DRM_FORMAT_RGBA8888, false, "RGBA8888-exynos"),
                (DRM_FORMAT_BGRA8888, true, "BGRA8888-exynos"),
                (DRM_FORMAT_ABGR8888, false, "ABGR8888"),
                (DRM_FORMAT_XRGB8888, true, "XRGB8888"),
            ]
        } else {
            [
                (DRM_FORMAT_ABGR8888, false, "ABGR8888"),
                (DRM_FORMAT_XBGR8888, false, "XBGR8888"),
                (DRM_FORMAT_ARGB8888, true, "ARGB8888"),
                (DRM_FORMAT_XRGB8888, true, "XRGB8888"),
            ]
        };
        let (pixel_format, swap_rb, format_name) = if !plane_formats.is_empty() {
            candidate_formats
                .iter()
                .copied()
                .find(|(fmt, _, _)| plane_formats.contains(fmt))
                .unwrap_or(if is_exynos_drm {
                    (DRM_FORMAT_RGBA8888, false, "RGBA8888-exynos")
                } else {
                    (DRM_FORMAT_XRGB8888, true, "XRGB8888")
                })
        } else if is_exynos_drm {
            (DRM_FORMAT_RGBA8888, false, "RGBA8888-exynos")
        } else {
            (DRM_FORMAT_ABGR8888, false, "ABGR8888")
        };

        let width = u32::from(mode.hdisplay);
        let height = u32::from(mode.vdisplay);
        let refresh_hz = mode.vrefresh.clamp(30, 144);

        // Allocate 3 dumb buffers (triple-buffered tear-free 120-FPS scanout), falling back to 2 if constrained.
        let (buffers, swap_rb, format_name) = match (
            Self::alloc_dumb(fd, width, height, pixel_format),
            Self::alloc_dumb(fd, width, height, pixel_format),
        ) {
            (Ok(b0), Ok(b1)) => {
                let mut bufs = vec![b0, b1];
                if let Ok(b2) = Self::alloc_dumb(fd, width, height, pixel_format) {
                    bufs.push(b2);
                }
                (bufs, swap_rb, format_name)
            }
            _ => {
                let b0 = Self::alloc_dumb(fd, width, height, DRM_FORMAT_XRGB8888)?;
                let b1 = Self::alloc_dumb(fd, width, height, DRM_FORMAT_XRGB8888)?;
                let mut bufs = vec![b0, b1];
                if let Ok(b2) = Self::alloc_dumb(fd, width, height, DRM_FORMAT_XRGB8888) {
                    bufs.push(b2);
                }
                (bufs, true, "XRGB8888")
            }
        };
        let buffer_ages = vec![0u8; buffers.len()];

        // Gather Atomic KMS property IDs if supported
        let atomic = if atomic_supported && primary_plane_id != 0 {
            let c_props = drm_obj_props(fd, chosen_conn, DRM_MODE_OBJECT_CONNECTOR);
            let k_props = drm_obj_props(fd, crtc_id, DRM_MODE_OBJECT_CRTC);
            let p_props = drm_obj_props(fd, primary_plane_id, DRM_MODE_OBJECT_PLANE);
            let mut blob = DrmModeCreateBlob {
                data: &mode as *const DrmModeInfo as u64,
                length: std::mem::size_of::<DrmModeInfo>() as u32,
                blob_id: 0,
            };
            let blob_ok = ioctl_ok(fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &mut blob).is_ok();
            if blob_ok {
                match (
                    find_prop(&c_props, "CRTC_ID"),
                    find_prop(&k_props, "MODE_ID"),
                    find_prop(&k_props, "ACTIVE"),
                    find_prop(&p_props, "FB_ID"),
                    find_prop(&p_props, "CRTC_ID"),
                    find_prop(&p_props, "SRC_X"),
                    find_prop(&p_props, "SRC_Y"),
                    find_prop(&p_props, "SRC_W"),
                    find_prop(&p_props, "SRC_H"),
                    find_prop(&p_props, "CRTC_X"),
                    find_prop(&p_props, "CRTC_Y"),
                    find_prop(&p_props, "CRTC_W"),
                    find_prop(&p_props, "CRTC_H"),
                ) {
                    (
                        Some(conn_crtc_id),
                        Some(crtc_mode_id),
                        Some(crtc_active),
                        Some(plane_fb_id),
                        Some(plane_crtc_id),
                        Some(plane_src_x),
                        Some(plane_src_y),
                        Some(plane_src_w),
                        Some(plane_src_h),
                        Some(plane_crtc_x),
                        Some(plane_crtc_y),
                        Some(plane_crtc_w),
                        Some(plane_crtc_h),
                    ) => Some(AtomicProps {
                        conn_crtc_id,
                        crtc_mode_id,
                        crtc_active,
                        plane_id: primary_plane_id,
                        plane_fb_id,
                        plane_crtc_id,
                        plane_src_x,
                        plane_src_y,
                        plane_src_w,
                        plane_src_h,
                        plane_crtc_x,
                        plane_crtc_y,
                        plane_crtc_w,
                        plane_crtc_h,
                        mode_blob_id: blob.blob_id,
                    }),
                    _ => None,
                }
            } else {
                None
            }
        } else {
            None
        };

        let supports_plane_scaling =
            atomic.is_some_and(|a| a.plane_src_w != 0 && a.plane_crtc_w != 0);
        let worker_threads = thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(1);

        Ok(Self {
            file,
            connector_id: chosen_conn,
            crtc_id,
            mode,
            width,
            height,
            refresh_hz,
            swap_rb,
            buffers,
            buffer_ages,
            front_idx: 0,
            atomic,
            supports_plane_scaling,
            damage_tracker: DamageTracker::new(width, height),
            tile_scheduler: TileScheduler::new(DEFAULT_TILE_SIZE, worker_threads),
            budget_telemetry: FrameBudgetTelemetry::new(refresh_hz, 120),
            saved_fb_id,
            saved_planes,
            handoff,
            modeset_done: false,
            format_name,
        })
    }

    fn alloc_dumb(
        fd: i32,
        width: u32,
        height: u32,
        pixel_format: u32,
    ) -> Result<DumbBuffer, PlatformError> {
        let mut creq = DrmModeCreateDumb {
            width,
            height,
            bpp: 32,
            ..Default::default()
        };
        ioctl_ok(fd, DRM_IOCTL_MODE_CREATE_DUMB, &mut creq)?;

        let mut fb = DrmModeFbCmd2 {
            width,
            height,
            pixel_format,
            handles: [creq.handle, 0, 0, 0],
            pitches: [creq.pitch, 0, 0, 0],
            ..Default::default()
        };
        if let Err(e) = ioctl_ok(fd, DRM_IOCTL_MODE_ADDFB2, &mut fb) {
            let mut dreq = DrmModeDestroyDumb {
                handle: creq.handle,
            };
            let _ = ioctl_ok(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dreq);
            return Err(e);
        }

        let mut mreq = DrmModeMapDumb {
            handle: creq.handle,
            ..Default::default()
        };
        ioctl_ok(fd, DRM_IOCTL_MODE_MAP_DUMB, &mut mreq)?;

        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                creq.size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                mreq.offset as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            let mut rm = fb.fb_id;
            let _ = ioctl_ok(fd, DRM_IOCTL_MODE_RMFB, &mut rm);
            let mut dreq = DrmModeDestroyDumb {
                handle: creq.handle,
            };
            let _ = ioctl_ok(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dreq);
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }

        Ok(DumbBuffer {
            handle: creq.handle,
            fb_id: fb.fb_id,
            pitch: creq.pitch,
            size: creq.size as usize,
            ptr: ptr as *mut u8,
        })
    }

    fn present_frame(&mut self, frame: &Pixmap, rot: Rotation) -> Result<(), PlatformError> {
        let full = DamageRect::full(frame.width(), frame.height());
        self.present_frame_damaged(frame, rot, full)
    }

    fn present_frame_damaged(
        &mut self,
        frame: &Pixmap,
        rot: Rotation,
        frame_damage: DamageRect,
    ) -> Result<(), PlatformError> {
        let started = Instant::now();
        let n_bufs = self.buffers.len();
        let back_idx = (self.front_idx + 1) % n_bufs;

        self.damage_tracker.resize(frame.width(), frame.height());
        self.damage_tracker.push_frame_damage(frame_damage);
        let back_age = self.buffer_ages[back_idx];
        let redraw_rect = self.damage_tracker.damage_for_buffer_age(back_age);
        let frame_area = (frame.width() as u64)
            .saturating_mul(frame.height() as u64)
            .max(1);
        let dirty_ratio = redraw_rect.area() as f32 / frame_area as f32;

        let buf = &self.buffers[back_idx];
        let dst = unsafe { std::slice::from_raw_parts_mut(buf.ptr, buf.size) };
        if redraw_rect.is_empty() && self.modeset_done {
            // No pixel changes required for this buffer.
        } else {
            self.tile_scheduler.blit_damaged_rotated(
                frame.data(),
                frame.width(),
                frame.height(),
                dst,
                self.width,
                self.height,
                buf.pitch as usize,
                rot,
                self.swap_rb,
                redraw_rect,
            );
        }

        let fb_id = buf.fb_id;
        let fd = self.file.as_raw_fd();

        if let Some(a) = self.atomic {
            if !self.modeset_done {
                // When taking over an already-active recovery CRTC, try a fast plane-only commit first
                // so we avoid an unnecessary panel modeset flicker. Disable any extra overlay/split
                // planes (e.g. exynos-drm right-half plane-1) in the same atomic commit.
                if self.handoff.is_some() && self.saved_fb_id != 0 {
                    let mut objs = vec![a.plane_id];
                    let mut counts = vec![10u32];
                    let mut props = vec![
                        a.plane_fb_id,
                        a.plane_crtc_id,
                        a.plane_src_x,
                        a.plane_src_y,
                        a.plane_src_w,
                        a.plane_src_h,
                        a.plane_crtc_x,
                        a.plane_crtc_y,
                        a.plane_crtc_w,
                        a.plane_crtc_h,
                    ];
                    let mut vals = vec![
                        u64::from(fb_id),
                        u64::from(self.crtc_id),
                        0u64,
                        0u64,
                        u64::from(self.width) << 16,
                        u64::from(self.height) << 16,
                        0u64,
                        0u64,
                        u64::from(self.width),
                        u64::from(self.height),
                    ];
                    for sp in &self.saved_planes {
                        if sp.plane_id == a.plane_id {
                            continue;
                        }
                        objs.push(sp.plane_id);
                        counts.push(2);
                        props.push(sp.prop_fb_id);
                        props.push(sp.prop_crtc_id);
                        vals.push(0);
                        vals.push(0);
                    }
                    let mut fast_req = DrmModeAtomic {
                        flags: 0,
                        count_objs: objs.len() as u32,
                        objs_ptr: objs.as_ptr() as u64,
                        count_props_ptr: counts.as_ptr() as u64,
                        props_ptr: props.as_ptr() as u64,
                        prop_values_ptr: vals.as_ptr() as u64,
                        reserved: 0,
                        user_data: 0,
                    };
                    if ioctl_ok(fd, DRM_IOCTL_MODE_ATOMIC, &mut fast_req).is_ok() {
                        self.modeset_done = true;
                        self.advance_buffer_ages(back_idx);
                        self.budget_telemetry
                            .record_frame(started.elapsed().as_micros() as u64, dirty_ratio);
                        return Ok(());
                    }
                }

                let mut objs = vec![self.connector_id, self.crtc_id, a.plane_id];
                let mut counts = vec![1u32, 2u32, 10u32];
                let mut props = vec![
                    a.conn_crtc_id,
                    a.crtc_mode_id,
                    a.crtc_active,
                    a.plane_fb_id,
                    a.plane_crtc_id,
                    a.plane_src_x,
                    a.plane_src_y,
                    a.plane_src_w,
                    a.plane_src_h,
                    a.plane_crtc_x,
                    a.plane_crtc_y,
                    a.plane_crtc_w,
                    a.plane_crtc_h,
                ];
                let mut vals = vec![
                    u64::from(self.crtc_id),
                    u64::from(a.mode_blob_id),
                    1u64,
                    u64::from(fb_id),
                    u64::from(self.crtc_id),
                    0u64,
                    0u64,
                    u64::from(self.width) << 16,
                    u64::from(self.height) << 16,
                    0u64,
                    0u64,
                    u64::from(self.width),
                    u64::from(self.height),
                ];
                for sp in &self.saved_planes {
                    if sp.plane_id == a.plane_id {
                        continue;
                    }
                    objs.push(sp.plane_id);
                    counts.push(2);
                    props.push(sp.prop_fb_id);
                    props.push(sp.prop_crtc_id);
                    vals.push(0);
                    vals.push(0);
                }
                let mut req = DrmModeAtomic {
                    flags: DRM_MODE_ATOMIC_ALLOW_MODESET,
                    count_objs: objs.len() as u32,
                    objs_ptr: objs.as_ptr() as u64,
                    count_props_ptr: counts.as_ptr() as u64,
                    props_ptr: props.as_ptr() as u64,
                    prop_values_ptr: vals.as_ptr() as u64,
                    reserved: 0,
                    user_data: 0,
                };
                if ioctl_ok(fd, DRM_IOCTL_MODE_ATOMIC, &mut req).is_ok() {
                    self.modeset_done = true;
                    self.advance_buffer_ages(back_idx);
                    self.budget_telemetry
                        .record_frame(started.elapsed().as_micros() as u64, dirty_ratio);
                    return Ok(());
                }
                // Fall back to legacy SETCRTC if kernel rejected atomic commit
                self.atomic = None;
            } else {
                let objs = [a.plane_id];
                let counts = [1u32];
                let props = [a.plane_fb_id];
                let vals = [u64::from(fb_id)];
                let mut req = DrmModeAtomic {
                    flags: DRM_MODE_ATOMIC_NONBLOCK,
                    count_objs: 1,
                    objs_ptr: objs.as_ptr() as u64,
                    count_props_ptr: counts.as_ptr() as u64,
                    props_ptr: props.as_ptr() as u64,
                    prop_values_ptr: vals.as_ptr() as u64,
                    reserved: 0,
                    user_data: 0,
                };
                if ioctl_ok(fd, DRM_IOCTL_MODE_ATOMIC, &mut req).is_err() {
                    // Gracefully fall back to blocking atomic commit on EBUSY/EINVAL.
                    req.flags = 0;
                    ioctl_ok(fd, DRM_IOCTL_MODE_ATOMIC, &mut req)?;
                }
                self.advance_buffer_ages(back_idx);
                self.budget_telemetry
                    .record_frame(started.elapsed().as_micros() as u64, dirty_ratio);
                return Ok(());
            }
        }

        // Legacy KMS fallback
        let mut conn = self.connector_id;
        let mut crtc = DrmModeCrtc {
            set_connectors_ptr: &mut conn as *mut u32 as u64,
            count_connectors: 1,
            crtc_id: self.crtc_id,
            fb_id,
            x: 0,
            y: 0,
            gamma_size: 0,
            mode_valid: 1,
            mode: self.mode,
        };
        ioctl_ok(fd, DRM_IOCTL_MODE_SETCRTC, &mut crtc)?;
        self.modeset_done = true;
        self.advance_buffer_ages(back_idx);
        self.budget_telemetry
            .record_frame(started.elapsed().as_micros() as u64, dirty_ratio);
        Ok(())
    }

    fn advance_buffer_ages(&mut self, presented_idx: usize) {
        self.front_idx = presented_idx;
        for (i, age) in self.buffer_ages.iter_mut().enumerate() {
            if i == presented_idx {
                *age = 1;
            } else if *age > 0 {
                *age = age.saturating_add(1).min(4);
            }
        }
    }
}

impl Drop for DrmKmsBackend {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();

        // Restore recovery's previous scanout plane(s) BEFORE removing AURA's dumb buffers,
        // so single-plane AND split-scanout (dual-plane) recoveries resume cleanly upon handback.
        if self.saved_fb_id != 0 {
            if let Some(a) = self.atomic {
                if !self.saved_planes.is_empty() {
                    let mut objs = Vec::with_capacity(self.saved_planes.len());
                    let mut counts = Vec::with_capacity(self.saved_planes.len());
                    let mut props = Vec::with_capacity(self.saved_planes.len() * 10);
                    let mut vals = Vec::with_capacity(self.saved_planes.len() * 10);
                    for sp in &self.saved_planes {
                        objs.push(sp.plane_id);
                        counts.push(10u32);
                        props.extend_from_slice(&[
                            sp.prop_fb_id,
                            sp.prop_crtc_id,
                            sp.prop_src_x,
                            sp.prop_src_y,
                            sp.prop_src_w,
                            sp.prop_src_h,
                            sp.prop_crtc_x,
                            sp.prop_crtc_y,
                            sp.prop_crtc_w,
                            sp.prop_crtc_h,
                        ]);
                        vals.extend_from_slice(&[
                            sp.fb_id, sp.crtc_id, sp.src_x, sp.src_y, sp.src_w, sp.src_h,
                            sp.crtc_x, sp.crtc_y, sp.crtc_w, sp.crtc_h,
                        ]);
                    }
                    let mut req = DrmModeAtomic {
                        flags: 0,
                        count_objs: objs.len() as u32,
                        objs_ptr: objs.as_ptr() as u64,
                        count_props_ptr: counts.as_ptr() as u64,
                        props_ptr: props.as_ptr() as u64,
                        prop_values_ptr: vals.as_ptr() as u64,
                        reserved: 0,
                        user_data: 0,
                    };
                    let _ = ioctl_ok(fd, DRM_IOCTL_MODE_ATOMIC, &mut req);
                } else {
                    let objs = [a.plane_id];
                    let counts = [1u32];
                    let props = [a.plane_fb_id];
                    let vals = [u64::from(self.saved_fb_id)];
                    let mut req = DrmModeAtomic {
                        flags: 0,
                        count_objs: 1,
                        objs_ptr: objs.as_ptr() as u64,
                        count_props_ptr: counts.as_ptr() as u64,
                        props_ptr: props.as_ptr() as u64,
                        prop_values_ptr: vals.as_ptr() as u64,
                        reserved: 0,
                        user_data: 0,
                    };
                    let _ = ioctl_ok(fd, DRM_IOCTL_MODE_ATOMIC, &mut req);
                }
            } else {
                let mut conn = self.connector_id;
                let mut crtc = DrmModeCrtc {
                    set_connectors_ptr: &mut conn as *mut u32 as u64,
                    count_connectors: 1,
                    crtc_id: self.crtc_id,
                    fb_id: self.saved_fb_id,
                    x: 0,
                    y: 0,
                    gamma_size: 0,
                    mode_valid: 1,
                    mode: self.mode,
                };
                let _ = ioctl_ok(fd, DRM_IOCTL_MODE_SETCRTC, &mut crtc);
            }
        }

        if let Some(a) = self.atomic {
            let mut dblob = DrmModeDestroyBlob {
                blob_id: a.mode_blob_id,
            };
            let _ = ioctl_ok(fd, DRM_IOCTL_MODE_DESTROYPROPBLOB, &mut dblob);
        }
        for b in &mut self.buffers {
            if !b.ptr.is_null() {
                unsafe {
                    libc::munmap(b.ptr as *mut libc::c_void, b.size);
                }
                b.ptr = ptr::null_mut();
            }
            let mut rm = b.fb_id;
            let _ = ioctl_ok(fd, DRM_IOCTL_MODE_RMFB, &mut rm);
            let mut dreq = DrmModeDestroyDumb { handle: b.handle };
            let _ = ioctl_ok(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dreq);
        }
        ioctl_void(fd, DRM_IOCTL_DROP_MASTER);

        if let Some(h) = self.handoff.take() {
            if h.owner_dup_fd >= 0 {
                ioctl_void(h.owner_dup_fd, DRM_IOCTL_SET_MASTER);
                unsafe {
                    libc::close(h.owner_dup_fd);
                }
            }
            if h.paused_owner {
                PAUSED_RECOVERY_PID.store(0, Ordering::SeqCst);
                unsafe {
                    libc::kill(h.owner_pid, libc::SIGCONT);
                }
            }
        }
    }
}

struct FbdevBackend {
    file: File,
    vinfo: FbVarScreenInfo,
    pitch: usize,
    size: usize,
    ptr: *mut u8,
    swap_rb: bool,
    page_idx: usize,
    double_buffered: bool,
}

impl FbdevBackend {
    fn open() -> Result<Self, PlatformError> {
        let mut last_err = String::from("no /dev/graphics/fb0 or /dev/fb0 found");
        for dev in ["/dev/graphics/fb0", "/dev/fb0"] {
            if !Path::new(dev).exists() {
                continue;
            }
            match Self::open_dev(dev) {
                Ok(b) => return Ok(b),
                Err(e) => last_err = format!("{dev}: {e}"),
            }
        }
        Err(PlatformError::Display(last_err))
    }

    fn open_dev(path: &str) -> Result<Self, PlatformError> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let fd = file.as_raw_fd();
        let mut vinfo = FbVarScreenInfo::default();
        let mut finfo = FbFixScreenInfo::default();
        ioctl_ok(fd, FBIOGET_VSCREENINFO, &mut vinfo)?;
        ioctl_ok(fd, FBIOGET_FSCREENINFO, &mut finfo)?;
        if vinfo.xres == 0 || vinfo.yres == 0 || vinfo.bits_per_pixel != 32 {
            return Err(PlatformError::Display(format!(
                "unsupported fbdev mode {}x{}@{}bpp",
                vinfo.xres, vinfo.yres, vinfo.bits_per_pixel
            )));
        }
        let size = finfo.smem_len as usize;
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        let swap_rb = vinfo.red.offset > vinfo.blue.offset;
        let double_buffered = vinfo.yres_virtual >= vinfo.yres * 2;
        Ok(Self {
            file,
            vinfo,
            pitch: finfo.line_length as usize,
            size,
            ptr: ptr as *mut u8,
            swap_rb,
            page_idx: 0,
            double_buffered,
        })
    }

    fn present_frame(&mut self, frame: &Pixmap, rot: Rotation) -> Result<(), PlatformError> {
        let next_page = if self.double_buffered {
            1 - self.page_idx
        } else {
            0
        };
        let byte_off = next_page * (self.vinfo.yres as usize) * self.pitch;
        let slice_len = (self.vinfo.yres as usize) * self.pitch;
        if byte_off + slice_len > self.size {
            return Err(PlatformError::Display("fbdev mmap too small".into()));
        }
        let dst = unsafe { std::slice::from_raw_parts_mut(self.ptr.add(byte_off), slice_len) };
        blit_rotated_rgba_strided(
            frame.data(),
            frame.width(),
            frame.height(),
            dst,
            self.vinfo.xres,
            self.vinfo.yres,
            self.pitch,
            rot,
            self.swap_rb,
        );
        self.vinfo.yoffset = (next_page as u32) * self.vinfo.yres;
        let _ = ioctl_ok(self.file.as_raw_fd(), FBIOPAN_DISPLAY, &mut self.vinfo);
        self.page_idx = next_page;
        Ok(())
    }
}

impl Drop for FbdevBackend {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.size);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

enum RecoveryBackendInner {
    Drm(Box<DrmKmsBackend>),
    Fbdev(FbdevBackend),
}

enum RecoveryAudio {
    Aera(AeraAudioClient),
    DirectAlsa(DirectAlsaAudio),
}

/// Pure-Rust Recovery Display Backend (DRM/KMS Atomic + Legacy + fbdev fallback).
pub struct RecoveryDisplay {
    inner: RecoveryBackendInner,
    rotation: Rotation,
    vol_current: u32,
    vol_max: u32,
    backlight_path: Option<String>,
    backlight_active_val: u32,
    audio: Option<RecoveryAudio>,
}

impl RecoveryDisplay {
    pub fn open() -> Result<Self, PlatformError> {
        // On GKI 2.0 devices with `androidboot.load_modules_parallel=true`, msm_drm may register
        // /dev/dri/card0 a few seconds after recovery init starts. Retry cleanly up to 10s.
        let mut last_err = String::new();
        let mut opened = None;
        for attempt in 0..40u32 {
            match DrmKmsBackend::open() {
                Ok(drm) => {
                    opened = Some(RecoveryBackendInner::Drm(Box::new(drm)));
                    break;
                }
                Err(drm_err) => match FbdevBackend::open() {
                    Ok(fb) => {
                        opened = Some(RecoveryBackendInner::Fbdev(fb));
                        break;
                    }
                    Err(fb_err) => {
                        last_err = format!(
                            "Recovery display init failed (DRM: {drm_err}; fbdev: {fb_err})"
                        );
                        if attempt == 0 {
                            eprintln!("[aura-recovery] Waiting for DRM/fbdev display ({last_err})");
                        }
                        thread::sleep(Duration::from_millis(250));
                    }
                },
            }
        }
        let inner = opened.ok_or(PlatformError::Display(last_err))?;
        let vol_max = detect_media_volume_steps();
        let default_step = (vol_max * 2) / 3;
        let (audio, vol_current) = if let Some(aera) = AeraAudioClient::start() {
            let cur = if let Some(pct) = AeraAudioClient::read_volume_percent() {
                AeraAudioClient::percent_to_step(pct, vol_max)
            } else {
                AeraAudioClient::write_volume_percent(AeraAudioClient::step_to_percent(
                    default_step,
                    vol_max,
                ));
                default_step
            };
            (Some(RecoveryAudio::Aera(aera)), cur)
        } else {
            let init_pct = AeraAudioClient::step_to_percent(default_step, vol_max);
            let alsa = DirectAlsaAudio::start(init_pct).map(RecoveryAudio::DirectAlsa);
            (alsa, default_step)
        };
        let (backlight_path, backlight_active_val) = discover_backlight();

        Ok(Self {
            inner,
            rotation: Rotation::Deg0,
            vol_current,
            vol_max,
            backlight_path,
            backlight_active_val,
            audio,
        })
    }

    pub fn backend_label(&self) -> String {
        match &self.inner {
            RecoveryBackendInner::Drm(d) => format!(
                "DRM/KMS-{}-{}",
                if d.atomic.is_some() {
                    "Atomic"
                } else {
                    "Legacy"
                },
                d.format_name
            ),
            RecoveryBackendInner::Fbdev(_) => "Linux-fbdev".into(),
        }
    }

    pub fn physical_dimensions(&self) -> (u32, u32) {
        match &self.inner {
            RecoveryBackendInner::Drm(d) => (d.width, d.height),
            RecoveryBackendInner::Fbdev(f) => (f.vinfo.xres, f.vinfo.yres),
        }
    }

    pub fn refresh_hz(&self) -> u32 {
        match &self.inner {
            RecoveryBackendInner::Drm(d) => d.refresh_hz,
            RecoveryBackendInner::Fbdev(_) => 60,
        }
    }

    pub fn buffer_count(&self) -> usize {
        match &self.inner {
            RecoveryBackendInner::Drm(d) => d.buffers.len(),
            RecoveryBackendInner::Fbdev(_) => 1,
        }
    }

    pub fn supports_plane_scaling(&self) -> bool {
        match &self.inner {
            RecoveryBackendInner::Drm(d) => d.supports_plane_scaling,
            RecoveryBackendInner::Fbdev(_) => false,
        }
    }

    pub fn frame_budget_telemetry(&self) -> Option<&FrameBudgetTelemetry> {
        match &self.inner {
            RecoveryBackendInner::Drm(d) => Some(&d.budget_telemetry),
            RecoveryBackendInner::Fbdev(_) => None,
        }
    }

    pub fn present_damaged(
        &mut self,
        frame: &Pixmap,
        damage: DamageRect,
    ) -> Result<(), PlatformError> {
        let rot = self.rotation;
        match &mut self.inner {
            RecoveryBackendInner::Drm(d) => d.present_frame_damaged(frame, rot, damage),
            RecoveryBackendInner::Fbdev(f) => f.present_frame(frame, rot),
        }
    }

    pub fn set_rotation(&mut self, rot: Rotation) {
        self.rotation = rot;
    }

    pub fn volume_state(&self) -> (u32, u32) {
        (self.vol_current, self.vol_max)
    }

    pub fn set_volume(&mut self, vol: u32) {
        self.vol_current = vol.min(self.vol_max);
        let pct = AeraAudioClient::step_to_percent(self.vol_current, self.vol_max);
        match &self.audio {
            Some(RecoveryAudio::Aera(_)) => AeraAudioClient::write_volume_percent(pct),
            Some(RecoveryAudio::DirectAlsa(alsa)) => alsa.set_volume_percent(pct),
            None => {}
        }
    }

    pub fn play_sound(&mut self, cue: SoundCue) {
        match &mut self.audio {
            Some(RecoveryAudio::Aera(aera)) => aera.play_sound(cue),
            Some(RecoveryAudio::DirectAlsa(alsa)) => alsa.play_sound(cue),
            None => {}
        }
    }

    pub fn poke_wake(&mut self) {
        if let Some(path) = &self.backlight_path
            && let Ok(cur) = fs::read_to_string(path)
            && cur.trim() == "0"
        {
            let _ = fs::write(path, self.backlight_active_val.to_string());
        }
    }
}

impl DisplayBackend for RecoveryDisplay {
    fn dimensions(&self) -> (u32, u32) {
        let (pw, ph) = self.physical_dimensions();
        logical_dimensions(pw, ph, self.rotation)
    }

    fn present(&mut self, frame: &Pixmap) -> Result<(), PlatformError> {
        let rot = self.rotation;
        match &mut self.inner {
            RecoveryBackendInner::Drm(d) => d.present_frame(frame, rot),
            RecoveryBackendInner::Fbdev(f) => f.present_frame(frame, rot),
        }
    }
}

fn discover_backlight() -> (Option<String>, u32) {
    let Ok(entries) = fs::read_dir("/sys/class/backlight") else {
        return (None, 0);
    };
    for entry in entries.flatten() {
        let b = entry.path().join("brightness");
        let max_b = entry.path().join("max_brightness");
        if b.exists() {
            let max_v = fs::read_to_string(&max_b)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(255);
            let cur_v = fs::read_to_string(&b)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .filter(|&v| v > 0)
                .unwrap_or((max_v * 65) / 100);
            return (Some(b.to_string_lossy().into_owned()), cur_v.max(1));
        }
    }
    (None, 0)
}

/// Rank DRM connectors so physical panels (especially active DSI panels on Qualcomm Snapdragon
/// SDE/MSM kernels like sm8850/OnePlus 15) are always preferred, while Virtual and Writeback
/// connectors are skipped completely.
fn connector_priority(connector_type: u32, is_active: bool) -> Option<u32> {
    if connector_type == DRM_MODE_CONNECTOR_VIRTUAL
        || connector_type == DRM_MODE_CONNECTOR_WRITEBACK
    {
        return None;
    }
    let base = match connector_type {
        DRM_MODE_CONNECTOR_DSI => 500,
        DRM_MODE_CONNECTOR_EDP | DRM_MODE_CONNECTOR_DPI | DRM_MODE_CONNECTOR_LVDS => 400,
        DRM_MODE_CONNECTOR_DISPLAY_PORT | DRM_MODE_CONNECTOR_HDMI_A => 200,
        _ => 50,
    };
    Some(base + if is_active { 1000 } else { 0 })
}

/// Selects the preferred display mode, strongly preferring `>= 120 Hz` -> `>= 90 Hz` -> `>= 60 Hz`
/// refresh rates when multiple modes share the preferred panel resolution.
fn select_best_refresh_mode(modes: &[DrmModeInfo]) -> DrmModeInfo {
    let pref = modes
        .iter()
        .copied()
        .find(|m| (m.type_ & DRM_MODE_TYPE_PREFERRED) != 0)
        .unwrap_or(modes[0]);
    modes
        .iter()
        .copied()
        .filter(|m| m.hdisplay == pref.hdisplay && m.vdisplay == pref.vdisplay)
        .max_by_key(|m| {
            let tier = if m.vrefresh >= 120 {
                3u32
            } else if m.vrefresh >= 90 {
                2
            } else if m.vrefresh >= 60 {
                1
            } else {
                0
            };
            (tier, m.vrefresh)
        })
        .unwrap_or(pref)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_best_refresh_mode_prefers_120hz_then_90hz_then_60hz() {
        let mk = |h, v, hz, pref: bool| DrmModeInfo {
            hdisplay: h,
            vdisplay: v,
            vrefresh: hz,
            type_: if pref { DRM_MODE_TYPE_PREFERRED } else { 0 },
            ..Default::default()
        };
        let modes = [
            mk(1440, 3120, 60, true),
            mk(1440, 3120, 90, false),
            mk(1440, 3120, 120, false),
            mk(1080, 2340, 144, false),
        ];
        assert_eq!(select_best_refresh_mode(&modes).vrefresh, 120);
        assert_eq!(select_best_refresh_mode(&modes).hdisplay, 1440);

        let fallback = [mk(1440, 3120, 60, true), mk(1440, 3120, 90, false)];
        assert_eq!(select_best_refresh_mode(&fallback).vrefresh, 90);

        let only_60 = [mk(1440, 3120, 60, true), mk(1440, 3120, 30, false)];
        assert_eq!(select_best_refresh_mode(&only_60).vrefresh, 60);
    }

    #[test]
    fn snapdragon_connector_priority_skips_virtual_and_prefers_dsi() {
        // Qualcomm SDE/MSM kernels (e.g. sm8850 OnePlus 15) expose Virtual-1/Virtual-2 before DSI-1.
        assert_eq!(connector_priority(DRM_MODE_CONNECTOR_VIRTUAL, true), None);
        assert_eq!(connector_priority(DRM_MODE_CONNECTOR_VIRTUAL, false), None);
        assert_eq!(connector_priority(DRM_MODE_CONNECTOR_WRITEBACK, true), None);

        let dsi_active = connector_priority(DRM_MODE_CONNECTOR_DSI, true).unwrap();
        let dsi_idle = connector_priority(DRM_MODE_CONNECTOR_DSI, false).unwrap();
        let dp_idle = connector_priority(DRM_MODE_CONNECTOR_DISPLAY_PORT, false).unwrap();
        assert!(dsi_active > dsi_idle);
        assert!(dsi_idle > dp_idle);
    }

    #[test]
    fn drm_abi_struct_sizes_match_linux_uapi() {
        assert_eq!(std::mem::size_of::<DrmSetClientCap>(), 16);
        assert_eq!(std::mem::size_of::<DrmModeCardRes>(), 64);
        assert_eq!(std::mem::size_of::<DrmModeInfo>(), 68);
        assert_eq!(std::mem::size_of::<DrmModeGetConnector>(), 80);
        assert_eq!(std::mem::size_of::<DrmModeGetEncoder>(), 20);
        assert_eq!(std::mem::size_of::<DrmModeCrtc>(), 104);
        assert_eq!(std::mem::size_of::<DrmModeCreateDumb>(), 32);
        assert_eq!(std::mem::size_of::<DrmModeMapDumb>(), 16);
        assert_eq!(std::mem::size_of::<DrmModeFbCmd2>(), 104);
        assert_eq!(std::mem::size_of::<DrmModeGetPlaneRes>(), 16);
        assert_eq!(std::mem::size_of::<DrmModeGetPlane>(), 32);
        assert_eq!(std::mem::size_of::<DrmModeObjGetProperties>(), 32);
        assert_eq!(std::mem::size_of::<DrmModeGetProperty>(), 64);
        assert_eq!(std::mem::size_of::<DrmModeAtomic>(), 56);
        assert_eq!(std::mem::size_of::<DrmModeCreateBlob>(), 16);
    }
}
