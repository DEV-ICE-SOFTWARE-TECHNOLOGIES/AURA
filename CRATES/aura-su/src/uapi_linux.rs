//! Linux `NETLINK_GENERIC` socket adapter for `"aura_su_v1"` (zero C / zero `libnl`).
//!
//! Strictly compiled behind `#[cfg(all(feature = "full", target_os = "linux"))]`. Every mutating
//! call executes the Phase 1 OS-free pre-syscall validators before sending a single Netlink byte.

use std::fs;
use std::os::fd::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::uapi::{
    AURA_SU_GENL_FAMILY, AuraSuCmd, AuthChallengeResponse, AuthVerifyRequest, FrpGuardState,
    GrantSpec, KernelInfo, KernelUapiTransport, SepolicyRule, StealthConfig, TrustMode, UapiError,
    VfsRuleSpec, validate_frp_guard_change, validate_grant_spec, validate_sepolicy_rule,
    validate_vfs_rule,
};
use crate::uapi_netlink::{
    MAX_GENL_FRAME_BYTES, NETLINK_GENERIC, NlaEntry, compute_binary_sha256, decode_auth_challenge,
    decode_frp_guard, decode_kernel_info, decode_vfs_commit_count, encode_auth_verify,
    encode_ctrl_getfamily, encode_frp_guard, encode_genl_msg, encode_grant_spec, encode_revoke_uid,
    encode_sepolicy_rule, encode_stealth_config, encode_vfs_rule, encode_vfs_rule_del,
    parse_ctrl_family_id, parse_genl_reply,
};

/// Compute the SHA-256 digest of the currently running executable (`/proc/self/exe`).
pub fn read_current_exe_sha256() -> Result<[u8; 32], UapiError> {
    let bytes = fs::read("/proc/self/exe")
        .map_err(|e| UapiError::Transport(format!("read /proc/self/exe: {e}")))?;
    Ok(compute_binary_sha256(&bytes))
}

/// Pure-Rust Linux Generic Netlink socket transport for `"aura_su_v1"`.
pub struct NetlinkTransport {
    fd: RawFd,
    family_id: u16,
    seq: AtomicU32,
    trust_mode: TrustMode,
    active_slot: Option<String>,
}

impl NetlinkTransport {
    /// Open and bind a `NETLINK_GENERIC` socket and resolve `"aura_su_v1"`.
    /// Returns `UapiError::Transport` honestly when `aura_su.ko` is not loaded.
    pub fn connect(trust_mode: TrustMode, active_slot: Option<String>) -> Result<Self, UapiError> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_GENERIC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(UapiError::Transport(format!(
                "open NETLINK_GENERIC socket failed: {err}"
            )));
        }

        let mut transport = Self {
            fd,
            family_id: 0,
            seq: AtomicU32::new(1),
            trust_mode,
            active_slot,
        };

        // Bound send/receive waits so missing kernel handlers never hang aurad.
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                transport.fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            libc::setsockopt(
                transport.fd,
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as u16;
        local.nl_pid = 0;
        local.nl_groups = 0;
        let bind_rc = unsafe {
            libc::bind(
                transport.fd,
                (&local as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bind_rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(UapiError::Transport(format!(
                "bind NETLINK_GENERIC socket failed: {err}"
            )));
        }

        let seq = transport.next_seq();
        let req = encode_ctrl_getfamily(seq, AURA_SU_GENL_FAMILY);
        let reply = transport.exchange(&req)?;
        let family_id = parse_ctrl_family_id(&reply, seq).map_err(|e| match e {
            UapiError::RuleNotFound(_) => UapiError::Transport(
                "aura_su_v1 Generic Netlink family not registered (aura_su.ko not loaded)".into(),
            ),
            other => other,
        })?;
        transport.family_id = family_id;
        Ok(transport)
    }

    fn next_seq(&self) -> u32 {
        let s = self.seq.fetch_add(1, Ordering::Relaxed);
        if s == 0 {
            self.seq.fetch_add(1, Ordering::Relaxed)
        } else {
            s
        }
    }

    fn exchange(&self, req: &[u8]) -> Result<Vec<u8>, UapiError> {
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as u16;
        let sent = unsafe {
            libc::sendto(
                self.fd,
                req.as_ptr().cast(),
                req.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 || sent as usize != req.len() {
            let err = std::io::Error::last_os_error();
            return Err(UapiError::Transport(format!(
                "netlink sendto failed: {err}"
            )));
        }

        let mut buf = vec![0u8; MAX_GENL_FRAME_BYTES];
        let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut from_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let recvd = unsafe {
            libc::recvfrom(
                self.fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&mut from as *mut libc::sockaddr_nl).cast(),
                ptr::addr_of_mut!(from_len),
            )
        };
        if recvd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(UapiError::Transport(format!(
                "netlink recvfrom failed: {err}"
            )));
        }
        buf.truncate(recvd as usize);
        Ok(buf)
    }

    fn call_cmd(&mut self, cmd: AuraSuCmd, attrs: &[NlaEntry]) -> Result<Vec<NlaEntry>, UapiError> {
        let seq = self.next_seq();
        let req = encode_genl_msg(self.family_id, seq, cmd, attrs);
        let reply = self.exchange(&req)?;
        parse_genl_reply(&reply, seq)
    }
}

impl Drop for NetlinkTransport {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

impl KernelUapiTransport for NetlinkTransport {
    fn get_info(&self) -> Result<KernelInfo, UapiError> {
        let seq = self.next_seq();
        let req = encode_genl_msg(self.family_id, seq, AuraSuCmd::GetInfo, &[]);
        let reply = self.exchange(&req)?;
        let attrs = parse_genl_reply(&reply, seq)?;
        decode_kernel_info(&attrs)
    }

    fn auth_challenge(&mut self) -> Result<AuthChallengeResponse, UapiError> {
        let attrs = self.call_cmd(AuraSuCmd::AuthChallenge, &[])?;
        decode_auth_challenge(&attrs)
    }

    fn auth_verify(&mut self, req: &AuthVerifyRequest) -> Result<(), UapiError> {
        let _ = self.call_cmd(AuraSuCmd::AuthVerify, &encode_auth_verify(req))?;
        Ok(())
    }

    fn grant_uid(&mut self, spec: &GrantSpec) -> Result<(), UapiError> {
        validate_grant_spec(spec, self.trust_mode)?;
        let _ = self.call_cmd(AuraSuCmd::GrantUid, &encode_grant_spec(spec))?;
        Ok(())
    }

    fn revoke_uid(&mut self, uid: u32) -> Result<(), UapiError> {
        let _ = self.call_cmd(AuraSuCmd::RevokeUid, &encode_revoke_uid(uid))?;
        Ok(())
    }

    fn vfs_rule_add(&mut self, rule: &VfsRuleSpec) -> Result<(), UapiError> {
        validate_vfs_rule(rule, self.active_slot.as_deref())?;
        let _ = self.call_cmd(AuraSuCmd::VfsRuleAdd, &encode_vfs_rule(rule))?;
        Ok(())
    }

    fn vfs_rule_del(&mut self, rule_id: u32) -> Result<(), UapiError> {
        let _ = self.call_cmd(AuraSuCmd::VfsRuleDel, &encode_vfs_rule_del(rule_id))?;
        Ok(())
    }

    fn vfs_commit(&mut self) -> Result<u32, UapiError> {
        let attrs = self.call_cmd(AuraSuCmd::VfsCommit, &[])?;
        decode_vfs_commit_count(&attrs)
    }

    fn set_frp_guard(
        &mut self,
        enabled: bool,
        hardware_gate_confirmed: bool,
    ) -> Result<FrpGuardState, UapiError> {
        validate_frp_guard_change(enabled, self.trust_mode, hardware_gate_confirmed)?;
        let attrs = self.call_cmd(AuraSuCmd::FrpGuardSet, &encode_frp_guard(enabled))?;
        decode_frp_guard(&attrs)
    }

    fn set_stealth_config(&mut self, cfg: &StealthConfig) -> Result<(), UapiError> {
        let _ = self.call_cmd(AuraSuCmd::StealthConfig, &encode_stealth_config(cfg))?;
        Ok(())
    }

    fn patch_sepolicy(&mut self, rule: &SepolicyRule) -> Result<(), UapiError> {
        validate_sepolicy_rule(rule)?;
        let _ = self.call_cmd(AuraSuCmd::SepolicyPatch, &encode_sepolicy_rule(rule))?;
        Ok(())
    }
}
