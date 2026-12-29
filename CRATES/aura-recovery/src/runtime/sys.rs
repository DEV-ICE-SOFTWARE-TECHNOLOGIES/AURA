//! Audited Linux syscall wrapper layer for `aura-recovery` runtime hydration.
//!
//! This is the **sole** module inside `CRATES/aura-recovery` permitted to use `unsafe`.
//! Every `unsafe` block carries an explicit `// SAFETY:` justification.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aura_su::ZeroizingSecret;

// Linux Device-Mapper ioctl constants (uapi/linux/dm-ioctl.h)
const DM_IOCTL_TYPE: u32 = 0xfd;
const DM_IOCTL_HEADER_SIZE: usize = 312;
const DM_TARGET_SPEC_SIZE: usize = 40;
const DM_VERSION_MAJOR: u32 = 4;
const DM_READONLY_FLAG: u32 = 1 << 0;

const fn dm_iowr(nr: u32) -> u64 {
    // _IOWR(0xfd, nr, struct dm_ioctl) on Linux: dir=3 (R|W) << 30 | size << 16 | type << 8 | nr
    (3u64 << 30) | ((DM_IOCTL_HEADER_SIZE as u64) << 16) | ((DM_IOCTL_TYPE as u64) << 8) | nr as u64
}

const DM_DEV_CREATE: u64 = dm_iowr(0x03);
const DM_DEV_REMOVE: u64 = dm_iowr(0x04);
const DM_DEV_SUSPEND: u64 = dm_iowr(0x06); // used for DM_DEV_RESUME when flags == 0
const DM_TABLE_LOAD: u64 = dm_iowr(0x09);

// Linux evdev constants
const EV_KEY: u32 = 0x01;
const EV_ABS: u32 = 0x03;
const KEY_VOLUMEDOWN: usize = 114;
const KEY_VOLUMEUP: usize = 115;
const KEY_POWER: usize = 116;
const ABS_MT_POSITION_X: usize = 0x35;
const INPUT_PROP_DIRECT: usize = 0x01;

// Linux fscrypt ioctl: _IOW('f', 23, struct fscrypt_add_key_arg)
const FS_IOC_ADD_ENCRYPTION_KEY: u64 = 0xc050_6617;

/// Single contiguous linear extent mapped onto a backing block device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmLinearSegment {
    pub sector_start: u64,
    pub num_sectors: u64,
    pub dev_path: String,
    pub physical_start_sector: u64,
}

/// Capabilities probed from an `/dev/input/event*` device node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvdevCaps {
    pub name: String,
    pub has_input_prop_direct: bool,
    pub has_abs_mt_position_x: bool,
    pub has_key_volume_up: bool,
    pub has_key_volume_down: bool,
    pub has_key_power: bool,
}

impl EvdevCaps {
    pub fn is_direct_touch(&self) -> bool {
        self.has_input_prop_direct && self.has_abs_mt_position_x
    }

    pub fn has_keynav(&self) -> bool {
        self.has_key_volume_up || self.has_key_volume_down || self.has_key_power
    }
}

/// Pure serializer for a Linux DM `linear` target table payload (zero syscalls, unit-testable).
pub fn build_dm_linear_table_bytes(segments: &[DmLinearSegment]) -> io::Result<Vec<u8>> {
    if segments.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DM linear table requires at least one segment",
        ));
    }
    let mut buf = Vec::with_capacity(segments.len() * 96);
    for seg in segments {
        let params = format!("{} {}\0", seg.dev_path, seg.physical_start_sector);
        let padded_params_len = (params.len() + 7) & !7;
        let next_offset = DM_TARGET_SPEC_SIZE + padded_params_len;
        let mut spec = vec![0u8; next_offset];
        spec[0..8].copy_from_slice(&seg.sector_start.to_le_bytes());
        spec[8..16].copy_from_slice(&seg.num_sectors.to_le_bytes());
        // status = 0 (offset 16..20)
        // struct dm_target_spec: next at 20..24, target_type[16] at 24..40, params at 40..
        spec[20..24].copy_from_slice(&(next_offset as u32).to_le_bytes());
        let tname = b"linear";
        spec[24..24 + tname.len()].copy_from_slice(tname);
        spec[DM_TARGET_SPEC_SIZE..DM_TARGET_SPEC_SIZE + params.len()]
            .copy_from_slice(params.as_bytes());
        buf.extend_from_slice(&spec);
    }
    Ok(buf)
}

fn init_dm_ioctl_buf(name: &str, flags: u32, payload: &[u8]) -> io::Result<Vec<u8>> {
    if name.is_empty() || name.len() >= 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DM device name length",
        ));
    }
    let total = DM_IOCTL_HEADER_SIZE + payload.len();
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&DM_VERSION_MAJOR.to_le_bytes());
    // version minor/patch = 0 (4..12)
    buf[12..16].copy_from_slice(&(total as u32).to_le_bytes());
    buf[16..20].copy_from_slice(&(DM_IOCTL_HEADER_SIZE as u32).to_le_bytes());
    // target_count = 0 (20..24), open_count = 0 (24..28)
    // flags at offset 28..32 (uapi/linux/dm-ioctl.h)
    buf[28..32].copy_from_slice(&flags.to_le_bytes());
    let name_bytes = name.as_bytes();
    buf[48..48 + name_bytes.len()].copy_from_slice(name_bytes);
    if !payload.is_empty() {
        buf[DM_IOCTL_HEADER_SIZE..].copy_from_slice(payload);
    }
    Ok(buf)
}

fn open_dm_control() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/mapper/control")
        .or_else(|_| {
            // Android init/ueventd exposes Device-Mapper at /dev/device-mapper.
            OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/device-mapper")
        })
}

fn dm_ioctl_call(ctl: &File, req: u64, buf: &mut [u8]) -> io::Result<()> {
    // SAFETY: `ctl` is an open Device-Mapper control fd and `buf` is at least
    // `DM_IOCTL_HEADER_SIZE` bytes matching `struct dm_ioctl.data_size`.
    let rc = unsafe { libc::ioctl(ctl.as_raw_fd(), req as _, buf.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Creates, loads, and resumes a read-only Device-Mapper linear device.
pub fn dm_create_linear_ro(dm_name: &str, segments: &[DmLinearSegment]) -> io::Result<PathBuf> {
    let table = build_dm_linear_table_bytes(segments)?;
    let ctl = open_dm_control()?;

    let mut create_buf = init_dm_ioctl_buf(dm_name, DM_READONLY_FLAG, &[])?;
    dm_ioctl_call(&ctl, DM_DEV_CREATE, &mut create_buf)?;

    let mut load_buf = init_dm_ioctl_buf(dm_name, DM_READONLY_FLAG, &table)?;
    // Set target_count at offset 20..24 of struct dm_ioctl (uapi/linux/dm-ioctl.h).
    load_buf[20..24].copy_from_slice(&(segments.len() as u32).to_le_bytes());
    if let Err(e) = dm_ioctl_call(&ctl, DM_TABLE_LOAD, &mut load_buf) {
        let _ = dm_remove(dm_name);
        return Err(e);
    }

    let mut resume_buf = init_dm_ioctl_buf(dm_name, DM_READONLY_FLAG, &[])?;
    if let Err(e) = dm_ioctl_call(&ctl, DM_DEV_SUSPEND, &mut resume_buf) {
        let _ = dm_remove(dm_name);
        return Err(e);
    }

    let mapper_path = PathBuf::from(format!("/dev/mapper/{dm_name}"));
    // dev (__u64) sits at offset 40..48 of struct dm_ioctl.
    let dev_num = u64::from_le_bytes([
        resume_buf[40],
        resume_buf[41],
        resume_buf[42],
        resume_buf[43],
        resume_buf[44],
        resume_buf[45],
        resume_buf[46],
        resume_buf[47],
    ]);
    let minor = (dev_num & 0xff) | ((dev_num >> 12) & 0xfff00);
    let block_path = PathBuf::from(format!("/dev/block/dm-{minor}"));
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if mapper_path.exists() {
            return Ok(mapper_path);
        }
        if block_path.exists() {
            return Ok(block_path);
        }
        if Instant::now() >= deadline {
            return Ok(block_path);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Removes a Device-Mapper device by name.
pub fn dm_remove(dm_name: &str) -> io::Result<()> {
    let ctl = open_dm_control()?;
    let mut buf = init_dm_ioctl_buf(dm_name, 0, &[])?;
    dm_ioctl_call(&ctl, DM_DEV_REMOVE, &mut buf)
}

/// Mounts a filesystem read-only. Set `noexec = true` for `vendor_dlkm` and `false` for borrowed
/// `vendor`/`system` partitions whose HAL binaries execute inside the borrow namespace.
pub fn mount_ro(source: &Path, target: &Path, fstype: &str, noexec: bool) -> io::Result<()> {
    let c_src = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in mount source"))?;
    let c_tgt = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in mount target"))?;
    let c_fs = CString::new(fstype)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in fstype"))?;
    let mut flags = libc::MS_RDONLY | libc::MS_NOSUID;
    if noexec {
        flags |= libc::MS_NOEXEC | libc::MS_NODEV;
    }
    // SAFETY: All CStrings remain alive and NUL-terminated for the duration of `mount(2)`.
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ptr(),
            flags,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Recursive read-only bind-mount used inside the isolated FBE borrow mount namespace.
pub fn mount_bind_ro(source: &Path, target: &Path) -> io::Result<()> {
    let c_src = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in bind source"))?;
    let c_tgt = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in bind target"))?;
    // SAFETY: Both CStrings are valid NUL-terminated pointers.
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Remount target read-only with valid NUL-terminated pointer.
    let rc2 = unsafe {
        libc::mount(
            std::ptr::null(),
            c_tgt.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
            std::ptr::null(),
        )
    };
    if rc2 < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Unmounts `target`, falling back to `MNT_DETACH` if busy.
pub fn umount_detach(target: &Path) -> io::Result<()> {
    let c_tgt = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in umount target"))?;
    // SAFETY: `c_tgt` is valid and NUL-terminated.
    let rc = unsafe { libc::umount2(c_tgt.as_ptr(), 0) };
    if rc == 0 {
        return Ok(());
    }
    // SAFETY: Retry lazy detach unmount with valid NUL-terminated target.
    let rc2 = unsafe { libc::umount2(c_tgt.as_ptr(), libc::MNT_DETACH) };
    if rc2 < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Loads a kernel module directly from an open `.ko` file descriptor via `finit_module(2)`.
pub fn finit_module_file(file: &File, params: &str) -> io::Result<()> {
    let c_params = CString::new(params)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in module params"))?;
    // SAFETY: `file` is a valid open fd and `c_params` is a valid NUL-terminated string.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_finit_module,
            file.as_raw_fd(),
            c_params.as_ptr(),
            0,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Enters new private PID and mount namespaces so borrowed HAL daemons are strictly isolated.
pub fn unshare_pid_mount_ns() -> io::Result<()> {
    // SAFETY: Standard Linux `unshare(2)` flags requiring no pointers.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let root = c"/";
    // SAFETY: Static NUL-terminated string pointer; marks mounts private in child namespace.
    let rc2 = unsafe {
        libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if rc2 < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Probes an `/dev/input/event*` node for direct touchscreen & hardware key capabilities.
pub fn evdev_probe_device(path: &Path) -> io::Result<EvdevCaps> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let fd = file.as_raw_fd();

    let mut caps = EvdevCaps::default();
    let mut name_buf = [0u8; 128];
    // EVIOCGNAME(len) = _IOC(_IOC_READ, 'E', 0x06, len)
    let req_name = (2u64 << 30) | ((name_buf.len() as u64) << 16) | ((b'E' as u64) << 8) | 0x06;
    // SAFETY: `fd` is open and `name_buf` matches the length encoded in `req_name`.
    if unsafe { libc::ioctl(fd, req_name as _, name_buf.as_mut_ptr()) } >= 0 {
        let end = name_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_buf.len());
        caps.name = String::from_utf8_lossy(&name_buf[..end]).into_owned();
    }

    let test_bit = |bits: &[u8], idx: usize| -> bool {
        bits.get(idx / 8)
            .is_some_and(|byte| (byte & (1 << (idx % 8))) != 0)
    };

    let mut prop_bits = [0u8; 8];
    let req_prop = (2u64 << 30) | ((prop_bits.len() as u64) << 16) | ((b'E' as u64) << 8) | 0x09;
    // SAFETY: `fd` is open and `prop_bits` matches the size encoded in `req_prop`.
    if unsafe { libc::ioctl(fd, req_prop as _, prop_bits.as_mut_ptr()) } >= 0 {
        caps.has_input_prop_direct = test_bit(&prop_bits, INPUT_PROP_DIRECT);
    }

    let mut abs_bits = [0u8; 16];
    let req_abs = (2u64 << 30)
        | ((abs_bits.len() as u64) << 16)
        | ((b'E' as u64) << 8)
        | (0x20 + EV_ABS as u64);
    // SAFETY: `fd` is open and `abs_bits` matches the size encoded in `req_abs`.
    if unsafe { libc::ioctl(fd, req_abs as _, abs_bits.as_mut_ptr()) } >= 0 {
        caps.has_abs_mt_position_x = test_bit(&abs_bits, ABS_MT_POSITION_X);
    }

    let mut key_bits = [0u8; 96];
    let req_key = (2u64 << 30)
        | ((key_bits.len() as u64) << 16)
        | ((b'E' as u64) << 8)
        | (0x20 + EV_KEY as u64);
    // SAFETY: `fd` is open and `key_bits` matches the size encoded in `req_key`.
    if unsafe { libc::ioctl(fd, req_key as _, key_bits.as_mut_ptr()) } >= 0 {
        caps.has_key_volume_down = test_bit(&key_bits, KEY_VOLUMEDOWN);
        caps.has_key_volume_up = test_bit(&key_bits, KEY_VOLUMEUP);
        caps.has_key_power = test_bit(&key_bits, KEY_POWER);
    }
    Ok(caps)
}

/// Watches `/dev/input/` via `inotify` for newly created `event*` nodes up to `timeout_ms`.
pub fn watch_dev_input_hotplug(timeout_ms: u64) -> io::Result<Vec<PathBuf>> {
    // SAFETY: Standard `inotify_init1(2)` syscall with valid flags.
    let inotify_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if inotify_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `inotify_fd` is a newly created valid owned fd.
    let owned = unsafe { OwnedFd::from_raw_fd(inotify_fd) };
    let dir = c"/dev/input";
    // SAFETY: `owned` is valid and `dir` is a static NUL-terminated string.
    let wd = unsafe { libc::inotify_add_watch(owned.as_raw_fd(), dir.as_ptr(), libc::IN_CREATE) };
    if wd < 0 {
        return Err(io::Error::last_os_error());
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut created = Vec::new();
    let mut ev_buf = [0u8; 4096];

    while Instant::now() < deadline {
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: owned.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid stack `pollfd`.
        let ready = unsafe { libc::poll(&mut pfd, 1, rem) };
        if ready <= 0 {
            continue;
        }
        // SAFETY: `ev_buf` is a writable stack buffer of length 4096.
        let n = unsafe { libc::read(owned.as_raw_fd(), ev_buf.as_mut_ptr().cast(), ev_buf.len()) };
        if n <= 0 {
            continue;
        }
        let mut off = 0usize;
        let header_sz = std::mem::size_of::<libc::inotify_event>();
        while off + header_sz <= n as usize {
            let name_len = u32::from_ne_bytes([
                ev_buf[off + 12],
                ev_buf[off + 13],
                ev_buf[off + 14],
                ev_buf[off + 15],
            ]) as usize;
            let name_start = off + header_sz;
            let name_end = name_start.saturating_add(name_len).min(n as usize);
            let raw_name = &ev_buf[name_start..name_end];
            let c_end = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            let name = String::from_utf8_lossy(&raw_name[..c_end]);
            if name.starts_with("event") {
                created.push(PathBuf::from(format!("/dev/input/{name}")));
            }
            off = name_start + name_len;
        }
        if !created.is_empty() {
            break;
        }
    }
    Ok(created)
}

/// Sends `SIGKILL` to a worker PID and reaps it cleanly.
pub fn kill_and_reap(pid: i32) -> io::Result<()> {
    if pid <= 0 {
        return Ok(());
    }
    // SAFETY: Caller passes a child PID returned by `fork(2)`.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        let mut status: libc::c_int = 0;
        libc::waitpid(pid, &mut status, 0);
    }
    Ok(())
}

/// Creates an anonymous pipe pair `(read_fd, write_fd)` with `O_CLOEXEC`.
pub fn create_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` holds 2 writable `c_int` slots.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and produced two distinct valid open fds.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

/// Writes `ZeroizingSecret` bytes over an anonymous pipe fd and returns bytes written.
pub fn write_secret_to_fd(fd: &OwnedFd, secret: &ZeroizingSecret) -> io::Result<usize> {
    let bytes = secret.as_bytes_slice();
    let mut written = 0usize;
    while written < bytes.len() {
        // SAFETY: `fd` is an open pipe write-end and slice bounds are valid.
        let n = unsafe {
            libc::write(
                fd.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        written += n as usize;
    }
    Ok(written)
}

/// Reads secret bytes from an anonymous pipe fd directly into a `ZeroizingSecret`.
pub fn read_secret_from_fd(fd: &OwnedFd, max_bytes: usize) -> io::Result<ZeroizingSecret> {
    let mut buf = vec![0u8; max_bytes.min(4096)];
    let mut total = 0usize;
    loop {
        if total >= buf.len() {
            break;
        }
        // SAFETY: `fd` is an open pipe read-end and buffer slice is writable.
        let n = unsafe {
            libc::read(
                fd.as_raw_fd(),
                buf[total..].as_mut_ptr().cast(),
                buf.len() - total,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    buf.truncate(total);
    Ok(ZeroizingSecret::from_bytes(buf))
}

/// Installs a raw fscrypt key onto `mount_dir` via `FS_IOC_ADD_ENCRYPTION_KEY`.
pub fn add_fscrypt_key_ioctl(mount_dir: &Path, key_raw: &[u8]) -> io::Result<()> {
    if key_raw.is_empty() || key_raw.len() > 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid fscrypt key length",
        ));
    }
    let dir = File::open(mount_dir)?;
    // struct fscrypt_add_key_arg (80-byte header) + raw[key_raw.len()]
    let mut arg = vec![0u8; 80 + key_raw.len()];
    // key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER (2) at offset 0..4
    arg[0..4].copy_from_slice(&2u32.to_le_bytes());
    // raw_size at offset 40..44
    arg[40..44].copy_from_slice(&(key_raw.len() as u32).to_le_bytes());
    arg[80..80 + key_raw.len()].copy_from_slice(key_raw);
    // SAFETY: `dir` is an open directory fd and `arg` contains the full header + raw key bytes.
    let rc = unsafe {
        libc::ioctl(
            dir.as_raw_fd(),
            FS_IOC_ADD_ENCRYPTION_KEY as _,
            arg.as_mut_ptr(),
        )
    };
    arg.fill(0);
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Forks an isolated worker running `child_fn`, waits up to `timeout_ms`, and sends `SIGKILL`
/// on timeout so borrowed daemons can never hang recovery or pin `super`.
pub fn fork_with_watchdog<F>(timeout_ms: u64, child_fn: F) -> io::Result<(i32, bool)>
where
    F: FnOnce() -> i32,
{
    // SAFETY: Standard POSIX `fork(2)`. Child calls `child_fn` and immediately exits via `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        let code = child_fn();
        // SAFETY: Child terminates without running parent destructors or stdio flushes.
        unsafe { libc::_exit(code) };
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid` is our direct child and `status` is valid stack storage.
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == pid {
            let ok = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
            return Ok((pid, ok));
        }
        if waited < 0 {
            return Err(io::Error::last_os_error());
        }
        if Instant::now() >= deadline {
            let _ = kill_and_reap(pid);
            return Ok((pid, false));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Sets the Linux wall-clock (`CLOCK_REALTIME`) from a validated SNTP/HTTP timestamp.
pub fn set_realtime_clock(secs: i64, nsec: i64) -> io::Result<()> {
    let ts = libc::timespec {
        tv_sec: secs as _,
        tv_nsec: nsec as _,
    };
    // SAFETY: `ts` is a fully initialized `timespec` living on the stack for the syscall.
    let rc = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Resolves interface index and 6-byte hardware MAC address via `if_nametoindex` + `SIOCGIFHWADDR`.
pub fn get_iface_index_and_mac(iface: &str) -> io::Result<(u32, [u8; 6])> {
    if iface.is_empty() || iface.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid network interface name length",
        ));
    }
    let c_if = CString::new(iface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in iface name"))?;
    // SAFETY: `c_if` is valid and NUL-terminated.
    let ifindex = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if ifindex == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: Standard `socket(2)` call creating an AF_INET datagram fd for ioctl query.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly created valid owned fd.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };

    // struct ifreq layout on Linux: char ifr_name[16] followed by union (sa_family u16, sa_data[14]).
    let mut ifr = [0u8; 40];
    let name_bytes = iface.as_bytes();
    ifr[..name_bytes.len()].copy_from_slice(name_bytes);
    const SIOCGIFHWADDR: u64 = 0x8927;
    // SAFETY: `sock` is open and `ifr` is a 40-byte stack buffer matching `struct ifreq`.
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), SIOCGIFHWADDR as _, ifr.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&ifr[18..24]);
    Ok((ifindex, mac))
}

/// Sends a single `NETLINK_ROUTE` message with `NLM_F_ACK` and validates the kernel `NLMSG_ERROR`.
pub fn rtnetlink_send_ack(msg: &[u8]) -> io::Result<()> {
    if msg.len() < 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rtnetlink message shorter than nlmsghdr",
        ));
    }
    // SAFETY: Creating a route netlink datagram socket with CLOEXEC.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a valid newly opened owned fd.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as _;
    // SAFETY: `addr` is properly zeroed with `AF_NETLINK` and valid size.
    let bind_rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as _,
        )
    };
    if bind_rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut kernel_addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel_addr.nl_family = libc::AF_NETLINK as _;
    // SAFETY: `msg` and `kernel_addr` remain valid for the duration of `sendto`.
    let sent = unsafe {
        libc::sendto(
            sock.as_raw_fd(),
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&kernel_addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as _,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut reply = [0u8; 256];
    // SAFETY: `reply` is writable stack memory of length 256.
    let recvd = unsafe { libc::recv(sock.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
    if recvd < 20 {
        return Err(if recvd < 0 {
            io::Error::last_os_error()
        } else {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated netlink ack")
        });
    }
    let nlmsg_type = u16::from_ne_bytes([reply[4], reply[5]]);
    if nlmsg_type != libc::NLMSG_ERROR as u16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected netlink reply type {nlmsg_type}"),
        ));
    }
    let errno = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
    if errno < 0 {
        return Err(io::Error::from_raw_os_error(-errno));
    }
    Ok(())
}

/// Binds a UDP socket exclusively to `iface` via `SO_BINDTODEVICE` (for pre-IP DHCPv4).
pub fn bind_udp_to_device(sock: &std::net::UdpSocket, iface: &str) -> io::Result<()> {
    let c_if = CString::new(iface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in iface name"))?;
    let bytes = c_if.as_bytes_with_nul();
    // SAFETY: `sock` is an open socket and `bytes` is a valid NUL-terminated interface name.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr().cast(),
            bytes.len() as _,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Gracefully terminates a child PID with `SIGTERM`, waits up to `grace_ms`, then `SIGKILL`s & reaps.
pub fn kill_process_graceful(pid: i32, grace_ms: u64) {
    if pid <= 0 {
        return;
    }
    // SAFETY: Caller passes a spawned child PID.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_millis(grace_ms);
    let mut status: libc::c_int = 0;
    while Instant::now() < deadline {
        // SAFETY: `pid` is a child process and `status` is valid stack storage.
        let w = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if w == pid || w < 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = kill_and_reap(pid);
}
