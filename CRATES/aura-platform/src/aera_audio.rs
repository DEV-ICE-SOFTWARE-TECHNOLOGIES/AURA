//! AERA Recovery Audio Bridge client (`aera-audio-bridge --browser-audio`).
//!
//! On AERA Recovery builds with hardware audio support, `/system/bin/aera-audio-bridge`
//! exposes a root-owned abstract `AF_UNIX` stream socket (`\0aera-browser-audio-v1`)
//! that forwards fixed-format 48 kHz stereo S16LE PCM to the device's stock AGM/PAL
//! speaker pipeline while reading master volume (0..=100) from `/tmp/aera-audio-volume`.
//!
//! Per AERA's security model, the bridge validates `SO_PEERCRED` and only accepts
//! connections from the restricted media/browser UIDs (`99092` / `99090`). This module
//! spawns the bridge as root and forks an unprivileged (`uid/gid 99092`) real-time PCM
//! mixer child that pre-loads all AURA IBM Sonic Brand cues and streams 20 ms stereo
//! chunks on demand with zero frame stall on the main UI thread.

use std::ffi::CStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use aura_core::{SAMPLE_RATE, SoundCue, synthesize_cue_pcm16_le};

const AERA_BRIDGE_PATH: &CStr = c"/system/bin/aera-audio-bridge";
const AERA_BRIDGE_ARG0: &CStr = c"aera-audio-bridge";
const AERA_BRIDGE_ARG1: &CStr = c"--browser-audio";
const AERA_VOLUME_PATH: &str = "/tmp/aera-audio-volume";
const AERA_SOCKET_NAME: &[u8] = b"aera-browser-audio-v1";
const AERA_MEDIA_UID: libc::uid_t = 99092;
const AERA_MEDIA_GID: libc::gid_t = 99092;
const AERA_AUDIO_MAGIC: u32 = 0x4152_5041; // "APRA" LE
const AERA_CHANNELS: u32 = 2;
const AERA_BITS: u32 = 16;

const CHUNK_FRAMES: usize = 960; // 20 ms at 48 kHz
const CHUNK_STEREO_SAMPLES: usize = CHUNK_FRAMES * 2;
const CHUNK_NS: i64 = 20_000_000;
const MAX_VOICES: usize = 8;

static CHILD_STOPPED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_child_stop(_sig: libc::c_int) {
    CHILD_STOPPED.store(true, Ordering::SeqCst);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveVoice {
    cue_idx: usize,
    pos: usize,
}

/// Manages the AERA Recovery `aera-audio-bridge` daemon and unprivileged PCM mixer client.
pub struct AeraAudioClient {
    bridge_pid: libc::pid_t,
    client_pid: libc::pid_t,
    pipe_tx: libc::c_int,
}

impl AeraAudioClient {
    /// Returns `true` when running as root in an AERA Recovery environment that ships
    /// `/system/bin/aera-audio-bridge`.
    pub fn is_available() -> bool {
        unsafe { libc::geteuid() == 0 && libc::access(AERA_BRIDGE_PATH.as_ptr(), libc::X_OK) == 0 }
    }

    /// Reads the current AERA recovery audio volume percentage (`0..=100`), if present.
    pub fn read_volume_percent() -> Option<u32> {
        let raw = fs::read_to_string(AERA_VOLUME_PATH).ok()?;
        let val: i32 = raw.trim().parse().ok()?;
        Some(val.clamp(0, 100) as u32)
    }

    /// Writes the AERA recovery audio volume percentage (`0..=100`) to `/tmp/aera-audio-volume`.
    pub fn write_volume_percent(percent: u32) {
        let clamped = percent.min(100);
        if let Ok(mut file) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(AERA_VOLUME_PATH)
        {
            let _ = write!(file, "{clamped}");
        }
    }

    /// Converts an AERA volume percentage (`0..=100`) into a UI step (`0..=vol_max`).
    pub fn percent_to_step(percent: u32, vol_max: u32) -> u32 {
        if vol_max == 0 {
            return 0;
        }
        ((percent.min(100) * vol_max + 50) / 100).min(vol_max)
    }

    /// Converts a UI volume step (`0..=vol_max`) into an AERA percentage (`0..=100`).
    pub fn step_to_percent(step: u32, vol_max: u32) -> u32 {
        if vol_max == 0 {
            return 0;
        }
        ((step.min(vol_max) * 100 + vol_max / 2) / vol_max).min(100)
    }

    /// Starts the AERA audio bridge and unprivileged mixer child if available.
    /// Returns `None` silently on non-AERA recoveries or devices without `aera-audio-bridge`.
    pub fn start() -> Option<Self> {
        if !Self::is_available() {
            return None;
        }

        // Pre-synthesize all 10 IBM Sonic Brand cues before fork() so the child needs zero
        // heap allocations after dropping privileges.
        let mut cues: Vec<Vec<i16>> = Vec::with_capacity(SoundCue::ALL.len());
        for cue in SoundCue::ALL {
            let pcm_le = synthesize_cue_pcm16_le(cue);
            cues.push(pcm16_le_to_samples(&pcm_le));
        }

        // Spawn `/system/bin/aera-audio-bridge --browser-audio` as root.
        // If another bridge is already bound to `\0aera-browser-audio-v1`, this child exits
        // harmlessly with code 70 while our client connects to the active bridge.
        let bridge_pid = unsafe { libc::fork() };
        if bridge_pid < 0 {
            return None;
        }
        if bridge_pid == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0);
                if libc::getppid() == 1 {
                    libc::_exit(0);
                }
                libc::execl(
                    AERA_BRIDGE_PATH.as_ptr(),
                    AERA_BRIDGE_ARG0.as_ptr(),
                    AERA_BRIDGE_ARG1.as_ptr(),
                    ptr::null::<libc::c_char>(),
                );
                libc::_exit(127);
            }
        }

        // Create cue command pipe (parent -> unprivileged mixer child).
        let mut pipe_fds = [-1 as libc::c_int; 2];
        if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            reap_child(bridge_pid);
            return None;
        }
        let pipe_rx = pipe_fds[0];
        let pipe_tx = pipe_fds[1];

        // Make parent write end non-blocking so play_sound() never stalls the render loop.
        unsafe {
            let flags = libc::fcntl(pipe_tx, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(pipe_tx, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        let client_pid = unsafe { libc::fork() };
        if client_pid < 0 {
            unsafe {
                libc::close(pipe_rx);
                libc::close(pipe_tx);
            }
            reap_child(bridge_pid);
            return None;
        }
        if client_pid == 0 {
            unsafe {
                libc::close(pipe_tx);
            }
            let code = run_unprivileged_mixer(pipe_rx, &cues);
            unsafe {
                libc::close(pipe_rx);
                libc::_exit(code);
            }
        }

        unsafe {
            libc::close(pipe_rx);
        }

        Some(Self {
            bridge_pid,
            client_pid,
            pipe_tx,
        })
    }

    /// Enqueues a pre-synthesized IBM Sonic Brand cue for immediate playback (non-blocking).
    pub fn play_sound(&mut self, cue: SoundCue) {
        if self.pipe_tx < 0 {
            return;
        }
        let byte = [cue.id()];
        let rc = unsafe {
            libc::write(
                self.pipe_tx,
                byte.as_ptr() as *const libc::c_void,
                byte.len(),
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EPIPE || err == libc::EBADF {
                unsafe {
                    libc::close(self.pipe_tx);
                }
                self.pipe_tx = -1;
            }
        }
    }
}

impl Drop for AeraAudioClient {
    fn drop(&mut self) {
        // Closing pipe_tx signals clean EOF to the mixer child, which closes the audio socket
        // so aera-audio-bridge tears down its PAL stream cleanly before we terminate it.
        if self.pipe_tx >= 0 {
            unsafe {
                libc::close(self.pipe_tx);
            }
            self.pipe_tx = -1;
        }
        reap_child(self.client_pid);
        reap_child(self.bridge_pid);
    }
}

fn pcm16_le_to_samples(bytes: &[u8]) -> Vec<i16> {
    let mut samples = Vec::with_capacity(bytes.len() / 2);
    for &pair in bytes.as_chunks::<2>().0 {
        samples.push(i16::from_le_bytes(pair));
    }
    samples
}

fn build_handshake() -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&AERA_AUDIO_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&SAMPLE_RATE.to_le_bytes());
    out[8..12].copy_from_slice(&AERA_CHANNELS.to_le_bytes());
    out[12..16].copy_from_slice(&AERA_BITS.to_le_bytes());
    out
}

fn trigger_voice(voices: &mut [Option<ActiveVoice>; MAX_VOICES], cue_idx: usize, cue_count: usize) {
    if cue_idx >= cue_count {
        return;
    }
    // Use the first free slot, or steal the voice furthest into playback.
    let mut target_slot = 0usize;
    let mut max_pos = 0usize;
    for (idx, slot) in voices.iter().enumerate() {
        match slot {
            None => {
                target_slot = idx;
                break;
            }
            Some(v) => {
                if v.pos >= max_pos {
                    max_pos = v.pos;
                    target_slot = idx;
                }
            }
        }
    }
    voices[target_slot] = Some(ActiveVoice { cue_idx, pos: 0 });
}

fn mix_chunk(
    voices: &mut [Option<ActiveVoice>; MAX_VOICES],
    cues: &[Vec<i16>],
    out_stereo: &mut [i16; CHUNK_STEREO_SAMPLES],
) {
    out_stereo.fill(0);
    for frame in 0..CHUNK_FRAMES {
        let mut acc: i32 = 0;
        for slot in voices.iter_mut() {
            if let Some(voice) = slot {
                let cue = &cues[voice.cue_idx];
                if voice.pos < cue.len() {
                    acc += cue[voice.pos] as i32;
                    voice.pos += 1;
                    if voice.pos >= cue.len() {
                        *slot = None;
                    }
                } else {
                    *slot = None;
                }
            }
        }
        let sample = acc.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        out_stereo[frame * 2] = sample;
        out_stereo[frame * 2 + 1] = sample;
    }
}

fn send_all(fd: libc::c_int, mut data: &[u8]) -> bool {
    while !data.is_empty() && !CHILD_STOPPED.load(Ordering::Relaxed) {
        let n = unsafe {
            libc::send(
                fd,
                data.as_ptr() as *const libc::c_void,
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n > 0 {
            data = &data[n as usize..];
            continue;
        }
        if n < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                continue;
            }
        }
        return false;
    }
    data.is_empty()
}

fn run_unprivileged_mixer(pipe_rx: libc::c_int, cues: &[Vec<i16>]) -> libc::c_int {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(
            libc::SIGTERM,
            handle_child_stop as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_child_stop as *const () as libc::sighandler_t,
        );
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0);
        if libc::getppid() == 1 {
            return 0;
        }

        // Drop privileges to AERA's restricted media UID so aera-audio-bridge's
        // SO_PEERCRED check accepts this client.
        if libc::setgroups(0, ptr::null()) != 0
            || libc::setgid(AERA_MEDIA_GID) != 0
            || libc::setuid(AERA_MEDIA_UID) != 0
        {
            return 1;
        }

        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return 1;
        }

        let timeout = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            &timeout as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );

        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        ptr::copy_nonoverlapping(
            AERA_SOCKET_NAME.as_ptr(),
            addr.sun_path.as_mut_ptr().add(1).cast::<u8>(),
            AERA_SOCKET_NAME.len(),
        );
        let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path)
            + 1
            + AERA_SOCKET_NAME.len()) as libc::socklen_t;

        // Retry connect while aera-audio-bridge finishes binding the abstract socket.
        let mut connected = false;
        for _ in 0..150 {
            if CHILD_STOPPED.load(Ordering::Relaxed) {
                break;
            }
            if libc::connect(
                fd,
                &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                addr_len,
            ) == 0
            {
                connected = true;
                break;
            }
            libc::usleep(20_000);
        }

        let mut peer: libc::ucred = std::mem::zeroed();
        let mut peer_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if !connected
            || libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut peer as *mut libc::ucred as *mut libc::c_void,
                &mut peer_len,
            ) != 0
            || peer_len != std::mem::size_of::<libc::ucred>() as libc::socklen_t
            || peer.uid != 0
        {
            libc::close(fd);
            return 1;
        }

        let hello = build_handshake();
        if !send_all(fd, &hello) {
            libc::close(fd);
            return 1;
        }

        let rx_flags = libc::fcntl(pipe_rx, libc::F_GETFL);
        if rx_flags >= 0 {
            libc::fcntl(pipe_rx, libc::F_SETFL, rx_flags | libc::O_NONBLOCK);
        }

        let mut voices: [Option<ActiveVoice>; MAX_VOICES] = [None; MAX_VOICES];
        let mut pcm = [0i16; CHUNK_STEREO_SAMPLES];
        let mut cmd_buf = [0u8; 32];
        let mut deadline: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut deadline);

        while !CHILD_STOPPED.load(Ordering::Relaxed) {
            let n = libc::read(
                pipe_rx,
                cmd_buf.as_mut_ptr() as *mut libc::c_void,
                cmd_buf.len(),
            );
            if n == 0 {
                break;
            }
            if n > 0 {
                for &cue_id in &cmd_buf[..n as usize] {
                    trigger_voice(&mut voices, cue_id as usize, cues.len());
                }
            } else {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err != libc::EAGAIN && err != libc::EINTR {
                    break;
                }
            }

            mix_chunk(&mut voices, cues, &mut pcm);

            let pcm_bytes =
                std::slice::from_raw_parts(pcm.as_ptr() as *const u8, std::mem::size_of_val(&pcm));
            if !send_all(fd, pcm_bytes) {
                break;
            }

            deadline.tv_nsec += CHUNK_NS;
            if deadline.tv_nsec >= 1_000_000_000 {
                deadline.tv_sec += 1;
                deadline.tv_nsec -= 1_000_000_000;
            }
            libc::clock_nanosleep(
                libc::CLOCK_MONOTONIC,
                libc::TIMER_ABSTIME,
                &deadline,
                ptr::null_mut(),
            );
            let mut now: libc::timespec = std::mem::zeroed();
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now);
            if now.tv_sec > deadline.tv_sec + 1 {
                deadline = now;
            }
        }

        libc::close(fd);
    }
    0
}

fn reap_child(pid: libc::pid_t) {
    if pid <= 0 {
        return;
    }
    unsafe {
        let mut status: libc::c_int = 0;
        if libc::waitpid(pid, &mut status, libc::WNOHANG) != 0 {
            return;
        }
        libc::kill(pid, libc::SIGTERM);
        for _ in 0..20 {
            if libc::waitpid(pid, &mut status, libc::WNOHANG) != 0 {
                return;
            }
            libc::usleep(10_000);
        }
        libc::kill(pid, libc::SIGKILL);
        while libc::waitpid(pid, &mut status, 0) < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err != libc::EINTR {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_matches_aera_bridge_protocol() {
        let h = build_handshake();
        assert_eq!(&h[0..4], &0x4152_5041u32.to_le_bytes());
        assert_eq!(&h[4..8], &48_000u32.to_le_bytes());
        assert_eq!(&h[8..12], &2u32.to_le_bytes());
        assert_eq!(&h[12..16], &16u32.to_le_bytes());
    }

    #[test]
    fn polyphonic_mixer_outputs_stereo_and_saturates_cleanly() {
        let cues = vec![vec![20_000i16; 4], vec![20_000i16; 2]];
        let mut voices = [None; MAX_VOICES];
        trigger_voice(&mut voices, 0, cues.len());
        trigger_voice(&mut voices, 1, cues.len());

        let mut out = [0i16; CHUNK_STEREO_SAMPLES];
        mix_chunk(&mut voices, &cues, &mut out);

        // First 2 frames: 20_000 + 20_000 clamped to i16::MAX on both L and R.
        assert_eq!(out[0], i16::MAX);
        assert_eq!(out[1], i16::MAX);
        assert_eq!(out[2], i16::MAX);
        assert_eq!(out[3], i16::MAX);
        // Frames 2..4: only voice 0 remains (20_000 on L and R).
        assert_eq!(out[4], 20_000);
        assert_eq!(out[5], 20_000);
        assert_eq!(out[6], 20_000);
        assert_eq!(out[7], 20_000);
        // Remaining frames are silent and all voices finished.
        assert_eq!(out[8], 0);
        assert_eq!(out[9], 0);
        assert!(voices.iter().all(|v| v.is_none()));
    }

    #[test]
    fn volume_percent_roundtrips_cleanly() {
        assert_eq!(AeraAudioClient::step_to_percent(0, 15), 0);
        assert_eq!(AeraAudioClient::step_to_percent(15, 15), 100);
        assert_eq!(AeraAudioClient::percent_to_step(0, 100), 0);
        assert_eq!(AeraAudioClient::percent_to_step(100, 100), 100);
        assert_eq!(AeraAudioClient::percent_to_step(30, 100), 30);
    }
}
