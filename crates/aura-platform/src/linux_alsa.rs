//! Pure-Rust Direct Linux ALSA PCM Playback Fallback (`/dev/snd/pcmC*D*p`).
//!
//! Zero C dependencies (`libc::ioctl` + standard Linux `sound/asound.h` UAPI only).
//! Used automatically on non-AERA recoveries (OrangeFox, TWRP, Lineage Recovery) when
//! `/system/bin/aera-audio-bridge` is absent:
//! - Prefers USB-C audio DACs / headsets (`snd-usb-audio`), which work out-of-the-box
//!   in most recovery kernels without Qualcomm AGM/PAL vendor blobs.
//! - Falls back to standard pre-routed ALSA playback nodes (`pcmC0D0p`, etc.) on older
//!   or simpler kernels.
//! - Fails silently and cleanly when no functional ALSA playback node exists.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aura_core::{SAMPLE_RATE, SoundCue, synthesize_cue_pcm16_le};

// ── Linux ALSA UAPI (`include/uapi/sound/asound.h`) ──────────────────────────

const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const IOC_RW: u32 = IOC_READ | IOC_WRITE;

const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> libc::Ioctl {
    ((dir << 30) | ((size as u32) << 16) | (ty << 8) | nr) as libc::Ioctl
}
const fn snd_io(nr: u32) -> libc::Ioctl {
    ioc(IOC_NONE, b'A' as u32, nr, 0)
}
const fn snd_iow<T>(nr: u32) -> libc::Ioctl {
    ioc(IOC_WRITE, b'A' as u32, nr, std::mem::size_of::<T>())
}
const fn snd_iowr<T>(nr: u32) -> libc::Ioctl {
    ioc(IOC_RW, b'A' as u32, nr, std::mem::size_of::<T>())
}

const SNDRV_PCM_IOCTL_HW_PARAMS: libc::Ioctl = snd_iowr::<SndPcmHwParams>(0x11);
const SNDRV_PCM_IOCTL_SW_PARAMS: libc::Ioctl = snd_iowr::<SndPcmSwParams>(0x13);
const SNDRV_PCM_IOCTL_PREPARE: libc::Ioctl = snd_io(0x40);
const SNDRV_PCM_IOCTL_DROP: libc::Ioctl = snd_io(0x43);
const SNDRV_PCM_IOCTL_WRITEI_FRAMES: libc::Ioctl = snd_iow::<SndXferi>(0x50);

const SNDRV_PCM_ACCESS_RW_INTERLEAVED: u32 = 3;
const SNDRV_PCM_FORMAT_S16_LE: u32 = 2;
const SNDRV_PCM_SUBFORMAT_STD: u32 = 0;

// Interval indices inside `SndPcmHwParams::intervals` (index = param - 8)
const INTV_CHANNELS: usize = 2; // SNDRV_PCM_HW_PARAM_CHANNELS (10)
const INTV_RATE: usize = 3; // SNDRV_PCM_HW_PARAM_RATE (11)
const INTV_PERIOD_SIZE: usize = 5; // SNDRV_PCM_HW_PARAM_PERIOD_SIZE (13)
const INTV_PERIODS: usize = 7; // SNDRV_PCM_HW_PARAM_PERIODS (15)
const INTV_BUFFER_SIZE: usize = 9; // SNDRV_PCM_HW_PARAM_BUFFER_SIZE (17)

const CHUNK_FRAMES: usize = 960; // 20 ms at 48 kHz
const MAX_VOICES: usize = 8;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SndMask {
    bits: [u32; 8],
}

impl SndMask {
    fn full() -> Self {
        Self {
            bits: [u32::MAX; 8],
        }
    }

    fn single(bit: u32) -> Self {
        let mut m = Self::default();
        let idx = (bit / 32) as usize;
        if idx < 8 {
            m.bits[idx] = 1u32 << (bit % 32);
        }
        m
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SndInterval {
    min: u32,
    max: u32,
    flags: u32, // bit 0: openmin, bit 1: openmax, bit 2: integer, bit 3: empty
}

impl SndInterval {
    fn any() -> Self {
        Self {
            min: 0,
            max: u32::MAX,
            flags: 0,
        }
    }

    fn range(min: u32, max: u32) -> Self {
        Self { min, max, flags: 4 } // integer = 1
    }

    fn exact(val: u32) -> Self {
        Self {
            min: val,
            max: val,
            flags: 4,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SndPcmHwParams {
    flags: u32,
    masks: [SndMask; 3],
    mres: [SndMask; 5],
    intervals: [SndInterval; 12],
    ires: [SndInterval; 9],
    rmask: u32,
    cmask: u32,
    info: u32,
    msbits: u32,
    rate_num: u32,
    rate_den: u32,
    fifo_size: usize,
    reserved: [u8; 64],
}

impl SndPcmHwParams {
    fn new(channels: u32, rate: u32) -> Self {
        let mut p = Self {
            flags: 0,
            masks: [
                SndMask::single(SNDRV_PCM_ACCESS_RW_INTERLEAVED),
                SndMask::single(SNDRV_PCM_FORMAT_S16_LE),
                SndMask::single(SNDRV_PCM_SUBFORMAT_STD),
            ],
            mres: [SndMask::full(); 5],
            intervals: [SndInterval::any(); 12],
            ires: [SndInterval::any(); 9],
            rmask: u32::MAX,
            cmask: 0,
            info: 0,
            msbits: 0,
            rate_num: 0,
            rate_den: 0,
            fifo_size: 0,
            reserved: [0; 64],
        };
        p.intervals[INTV_CHANNELS] = SndInterval::exact(channels);
        p.intervals[INTV_RATE] = SndInterval::exact(rate);
        p.intervals[INTV_PERIOD_SIZE] = SndInterval::range(256, 4096);
        p.intervals[INTV_PERIODS] = SndInterval::range(2, 8);
        p
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SndPcmSwParams {
    tstamp_mode: i32,
    period_step: u32,
    sleep_min: u32,
    avail_min: usize,
    xfer_align: usize,
    start_threshold: usize,
    stop_threshold: usize,
    silence_threshold: usize,
    silence_size: usize,
    boundary: usize,
    proto: u32,
    tstamp_type: u32,
    reserved: [u8; 56],
}

impl Default for SndPcmSwParams {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
struct SndXferi {
    result: isize,
    buf: *mut libc::c_void,
    frames: usize,
}

#[derive(Clone, Copy)]
struct ActiveVoice {
    cue_idx: usize,
    pos: usize,
}

/// Pure-Rust background ALSA PCM playback worker for non-AERA recoveries (TWRP/OrangeFox/USB DAC).
pub struct DirectAlsaAudio {
    tx: SyncSender<SoundCue>,
    volume_pct: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl DirectAlsaAudio {
    /// Probes `/dev/snd/pcmC*D*p` (preferring USB-C audio DACs) and starts a non-blocking
    /// background mixer thread if a usable playback device is found.
    pub fn start(initial_volume_pct: u32) -> Option<Self> {
        let (file, channels) = open_best_playback_pcm()?;
        let volume_pct = Arc::new(AtomicU32::new(initial_volume_pct.min(100)));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel::<SoundCue>(16);

        let vol_clone = Arc::clone(&volume_pct);
        let stop_clone = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("aura-alsa".into())
            .spawn(move || run_alsa_worker(file, channels, rx, vol_clone, stop_clone))
            .ok()?;

        Some(Self {
            tx,
            volume_pct,
            stop,
            worker: Some(worker),
        })
    }

    pub fn set_volume_percent(&self, pct: u32) {
        self.volume_pct.store(pct.min(100), Ordering::Relaxed);
    }

    pub fn play_sound(&self, cue: SoundCue) {
        let _ = self.tx.try_send(cue);
    }
}

impl Drop for DirectAlsaAudio {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn parse_pcm_playback_name(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("pcmC")?.strip_suffix('p')?;
    let (card_s, dev_s) = rest.split_once('D')?;
    Some((card_s.parse().ok()?, dev_s.parse().ok()?))
}

fn is_usb_sound_card(card: u32) -> bool {
    let usbid = format!("/proc/asound/card{card}/usbid");
    if PathBuf::from(usbid).exists() {
        return true;
    }
    let id_path = format!("/proc/asound/card{card}/id");
    if let Ok(id) = fs::read_to_string(id_path) {
        let lower = id.to_ascii_lowercase();
        return lower.contains("usb") || lower.contains("dac") || lower.contains("headset");
    }
    false
}

fn should_skip_pcm_device(card: u32, dev: u32) -> bool {
    let info_path = format!("/proc/asound/card{card}/pcm{dev}p/info");
    if let Ok(info) = fs::read_to_string(info_path) {
        let lower = info.to_ascii_lowercase();
        for bad in [
            "hdmi",
            "displayport",
            "modem",
            "voice",
            "incall",
            "compress",
        ] {
            if lower.contains(bad) {
                return true;
            }
        }
    }
    false
}

fn discover_playback_candidates() -> Vec<(u32, PathBuf)> {
    let Ok(entries) = fs::read_dir("/dev/snd") else {
        return Vec::new();
    };
    let mut candidates: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some((card, dev)) = parse_pcm_playback_name(name_str) else {
            continue;
        };
        if should_skip_pcm_device(card, dev) {
            continue;
        }
        // Rank USB-C audio DACs first (0..), then card0/dev0, then others.
        let priority = if is_usb_sound_card(card) {
            dev
        } else {
            1000 + card * 64 + dev
        };
        candidates.push((priority, entry.path()));
    }
    candidates.sort_by_key(|(prio, _)| *prio);
    candidates
}

fn open_best_playback_pcm() -> Option<(File, u32)> {
    for (_, path) in discover_playback_candidates() {
        let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)
        else {
            continue;
        };

        for channels in [2u32, 1u32] {
            if configure_pcm(file.as_raw_fd(), channels) {
                // Switch back to blocking mode for clean hardware-paced writes.
                unsafe {
                    let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
                    if flags >= 0 {
                        libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
                    }
                }
                return Some((file, channels));
            }
        }
    }
    None
}

fn configure_pcm(fd: libc::c_int, channels: u32) -> bool {
    let mut hw = SndPcmHwParams::new(channels, SAMPLE_RATE);
    if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &mut hw) } < 0 {
        return false;
    }
    let period_size = (hw.intervals[INTV_PERIOD_SIZE].min as usize).max(256);
    let buffer_size = (hw.intervals[INTV_BUFFER_SIZE].min as usize).max(period_size * 2);

    let mut sw = SndPcmSwParams {
        period_step: 1,
        avail_min: period_size,
        xfer_align: 1,
        start_threshold: period_size,
        stop_threshold: buffer_size,
        ..SndPcmSwParams::default()
    };
    if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &mut sw) } < 0 {
        return false;
    }
    unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) == 0 }
}

fn write_pcm_frames(fd: libc::c_int, samples: &[i16], channels: u32) -> bool {
    let ch = channels.max(1) as usize;
    let total_frames = samples.len() / ch;
    let mut offset_frames = 0usize;

    while offset_frames < total_frames {
        let ptr = unsafe { samples.as_ptr().add(offset_frames * ch) as *mut libc::c_void };
        let mut xfer = SndXferi {
            result: 0,
            buf: ptr,
            frames: total_frames - offset_frames,
        };
        let rc = unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &mut xfer) };
        if rc == 0 {
            let written = xfer.result.max(0) as usize;
            if written == 0 {
                return false;
            }
            offset_frames += written;
            continue;
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::EINTR {
            continue;
        }
        if err == libc::EPIPE || err == libc::ESTRPIPE {
            if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) } != 0 {
                return false;
            }
            continue;
        }
        return false;
    }
    true
}

fn run_alsa_worker(
    file: File,
    channels: u32,
    rx: mpsc::Receiver<SoundCue>,
    volume_pct: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
) {
    let cues: Vec<Vec<i16>> = SoundCue::ALL
        .iter()
        .map(|&cue| {
            let raw = synthesize_cue_pcm16_le(cue);
            raw.as_chunks::<2>()
                .0
                .iter()
                .map(|&b| i16::from_le_bytes(b))
                .collect()
        })
        .collect();

    let fd = file.as_raw_fd();
    let ch = channels.max(1) as usize;
    let mut voices: [Option<ActiveVoice>; MAX_VOICES] = [None; MAX_VOICES];
    let mut out = vec![0i16; CHUNK_FRAMES * ch];
    let mut idle_chunks = 0u32;

    while !stop.load(Ordering::Relaxed) {
        let has_active = voices.iter().any(Option::is_some);
        if !has_active && idle_chunks >= 10 {
            match rx.recv_timeout(Duration::from_millis(80)) {
                Ok(cue) => {
                    trigger_voice(&mut voices, cue.id() as usize, cues.len());
                    idle_chunks = 0;
                    let _ = unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) };
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        } else {
            while let Ok(cue) = rx.try_recv() {
                trigger_voice(&mut voices, cue.id() as usize, cues.len());
                idle_chunks = 0;
            }
        }

        let vol = volume_pct.load(Ordering::Relaxed).min(100) as i32;
        let vol_sq = vol * vol;
        let mut any_sound = false;

        out.fill(0);
        for frame in 0..CHUNK_FRAMES {
            let mut acc: i32 = 0;
            for slot in voices.iter_mut() {
                if let Some(v) = slot {
                    let cue = &cues[v.cue_idx];
                    if v.pos < cue.len() {
                        acc += cue[v.pos] as i32;
                        v.pos += 1;
                        any_sound = true;
                        if v.pos >= cue.len() {
                            *slot = None;
                        }
                    } else {
                        *slot = None;
                    }
                }
            }
            let scaled = ((acc.clamp(i16::MIN as i32, i16::MAX as i32)) * vol_sq) / 10_000;
            let sample = scaled.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            for c in 0..ch {
                out[frame * ch + c] = sample;
            }
        }

        if any_sound {
            idle_chunks = 0;
        } else {
            idle_chunks = idle_chunks.saturating_add(1);
        }

        if !write_pcm_frames(fd, &out, channels) {
            break;
        }
    }

    unsafe {
        libc::ioctl(fd, SNDRV_PCM_IOCTL_DROP);
    }
}

fn trigger_voice(voices: &mut [Option<ActiveVoice>; MAX_VOICES], cue_idx: usize, cue_count: usize) {
    if cue_idx >= cue_count {
        return;
    }
    let mut target = 0usize;
    let mut max_pos = 0usize;
    for (idx, slot) in voices.iter().enumerate() {
        match slot {
            None => {
                target = idx;
                break;
            }
            Some(v) => {
                if v.pos >= max_pos {
                    max_pos = v.pos;
                    target = idx;
                }
            }
        }
    }
    voices[target] = Some(ActiveVoice { cue_idx, pos: 0 });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alsa_uapi_struct_sizes_match_64bit_linux_kernel() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<SndMask>(), 32);
            assert_eq!(std::mem::size_of::<SndInterval>(), 12);
            assert_eq!(std::mem::size_of::<SndPcmHwParams>(), 608);
            assert_eq!(std::mem::size_of::<SndPcmSwParams>(), 136);
            assert_eq!(std::mem::size_of::<SndXferi>(), 24);
        }
    }

    #[test]
    fn parses_alsa_playback_device_names_only() {
        assert_eq!(parse_pcm_playback_name("pcmC0D0p"), Some((0, 0)));
        assert_eq!(parse_pcm_playback_name("pcmC1D2p"), Some((1, 2)));
        assert_eq!(parse_pcm_playback_name("pcmC0D0c"), None);
        assert_eq!(parse_pcm_playback_name("controlC0"), None);
    }
}
