//! OS-free Generic Netlink (`NETLINK_GENERIC`) wire codec & Ed25519 session manager for
//! `"aura_su_v1"`.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero C / zero `libnl`, and `wasm32-unknown-unknown`-safe.
//! All framing matches Linux's `nlmsghdr` (16 bytes) + `genlmsghdr` (4 bytes) + 4-byte-aligned
//! `nlattr` ABI so `KERNEL/aura-su-lkm/` (`aura_su.ko`) and userspace speak the exact same wire
//! format.

#![forbid(unsafe_code)]

use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::superkey::ZeroizingSecret;
use crate::sys::FsOps;
use crate::uapi::{
    AURA_SU_NONCE_LEN, AURA_SU_NONCE_TTL_SECS, AURA_SU_UAPI_VERSION, AuraSuAttr, AuraSuBootMode,
    AuraSuCmd, AuthChallengeResponse, AuthVerifyRequest, FrpGuardState, GrantSpec, KernelInfo,
    KernelUapiTransport, SepolicyRule, StealthConfig, TrustMode, UapiError, VfsOp, VfsRuleSpec,
    VfsScope, sign_auth_challenge,
};

/// Linux `NETLINK_GENERIC` protocol number.
pub const NETLINK_GENERIC: i32 = 16;
/// Netlink message type for errors and ACKs.
pub const NLMSG_ERROR: u16 = 2;
/// Netlink message type marking end of multipart dump.
pub const NLMSG_DONE: u16 = 3;
/// Netlink request flag.
pub const NLM_F_REQUEST: u16 = 0x0001;
/// Netlink ACK-request flag.
pub const NLM_F_ACK: u16 = 0x0004;
/// Generic Netlink controller family ID.
pub const GENL_ID_CTRL: u16 = 0x0010;
/// Size of `struct nlmsghdr`.
pub const NLMSG_HDRLEN: usize = 16;
/// Size of `struct genlmsghdr`.
pub const GENL_HDRLEN: usize = 4;
/// Size of `struct nlattr`.
pub const NLA_HDRLEN: usize = 4;
/// Controller command `CTRL_CMD_GETFAMILY`.
pub const CTRL_CMD_GETFAMILY: u8 = 3;
/// Controller attribute `CTRL_ATTR_FAMILY_ID`.
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
/// Controller attribute `CTRL_ATTR_FAMILY_NAME`.
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;

/// Bitmask for `AuraSuAttr::StealthFlags`.
pub const STEALTH_FLAG_MASK_CMDLINE: u32 = 1 << 0;
pub const STEALTH_FLAG_HIDE_PROC_MODULES: u32 = 1 << 1;
pub const STEALTH_FLAG_FILTER_MOUNTINFO: u32 = 1 << 2;

/// Maximum Netlink payload bytes accepted in a single reply frame.
pub const MAX_GENL_FRAME_BYTES: usize = 64 * 1024;

#[inline]
fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Decoded or outgoing Generic Netlink attribute (`struct nlattr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlaEntry {
    pub attr_type: u16,
    pub payload: Vec<u8>,
}

impl NlaEntry {
    pub fn u32(attr_type: u16, val: u32) -> Self {
        Self {
            attr_type,
            payload: val.to_ne_bytes().to_vec(),
        }
    }

    pub fn u64(attr_type: u16, val: u64) -> Self {
        Self {
            attr_type,
            payload: val.to_ne_bytes().to_vec(),
        }
    }

    pub fn u8_val(attr_type: u16, val: u8) -> Self {
        Self {
            attr_type,
            payload: vec![val],
        }
    }

    pub fn bytes(attr_type: u16, val: &[u8]) -> Self {
        Self {
            attr_type,
            payload: val.to_vec(),
        }
    }

    /// NUL-terminated string attribute matching kernel `NLA_NUL_STRING`.
    pub fn nul_str(attr_type: u16, val: &str) -> Self {
        let mut payload = val.as_bytes().to_vec();
        if !payload.ends_with(&[0]) {
            payload.push(0);
        }
        Self { attr_type, payload }
    }

    pub fn u32_slice(attr_type: u16, vals: &[u32]) -> Self {
        let mut payload = Vec::with_capacity(vals.len() * 4);
        for v in vals {
            payload.extend_from_slice(&v.to_ne_bytes());
        }
        Self { attr_type, payload }
    }

    pub fn as_u8(&self) -> Result<u8, UapiError> {
        self.payload
            .first()
            .copied()
            .ok_or_else(|| UapiError::Transport("empty u8 nlattr".into()))
    }

    pub fn as_u16(&self) -> Result<u16, UapiError> {
        let arr: [u8; 2] = self
            .payload
            .get(..2)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| UapiError::Transport("truncated u16 nlattr".into()))?;
        Ok(u16::from_ne_bytes(arr))
    }

    pub fn as_u32(&self) -> Result<u32, UapiError> {
        let arr: [u8; 4] = self
            .payload
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| UapiError::Transport("truncated u32 nlattr".into()))?;
        Ok(u32::from_ne_bytes(arr))
    }

    pub fn as_u64(&self) -> Result<u64, UapiError> {
        let arr: [u8; 8] = self
            .payload
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| UapiError::Transport("truncated u64 nlattr".into()))?;
        Ok(u64::from_ne_bytes(arr))
    }

    pub fn as_str(&self) -> Result<String, UapiError> {
        let trimmed = match self.payload.iter().position(|b| *b == 0) {
            Some(pos) => &self.payload[..pos],
            None => &self.payload[..],
        };
        std::str::from_utf8(trimmed)
            .map(str::to_string)
            .map_err(|_| UapiError::Transport("invalid UTF-8 string nlattr".into()))
    }

    pub fn as_fixed<const N: usize>(&self) -> Result<[u8; N], UapiError> {
        self.payload
            .as_slice()
            .try_into()
            .map_err(|_| UapiError::Transport(format!("expected {N}-byte nlattr")))
    }

    pub fn as_u32_vec(&self) -> Result<Vec<u32>, UapiError> {
        let (chunks, rem) = self.payload.as_chunks::<4>();
        if !rem.is_empty() {
            return Err(UapiError::Transport("unaligned u32[] nlattr".into()));
        }
        Ok(chunks.iter().map(|c| u32::from_ne_bytes(*c)).collect())
    }
}

fn find_attr(attrs: &[NlaEntry], attr_type: u16) -> Option<&NlaEntry> {
    attrs.iter().find(|a| a.attr_type == attr_type)
}

fn encode_raw_genl(
    family_id: u16,
    flags: u16,
    seq: u32,
    cmd: u8,
    version: u8,
    attrs: &[NlaEntry],
) -> Vec<u8> {
    let mut nla_buf = Vec::new();
    for attr in attrs {
        let nla_len = NLA_HDRLEN + attr.payload.len();
        let aligned = nlmsg_align(nla_len);
        nla_buf.extend_from_slice(&(nla_len as u16).to_ne_bytes());
        nla_buf.extend_from_slice(&attr.attr_type.to_ne_bytes());
        nla_buf.extend_from_slice(&attr.payload);
        nla_buf.resize(nla_buf.len() + (aligned - nla_len), 0);
    }

    let total_len = NLMSG_HDRLEN + GENL_HDRLEN + nla_buf.len();
    let mut out = Vec::with_capacity(total_len);
    // nlmsghdr
    out.extend_from_slice(&(total_len as u32).to_ne_bytes());
    out.extend_from_slice(&family_id.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid (kernel assigns)
    // genlmsghdr
    out.push(cmd);
    out.push(version);
    out.extend_from_slice(&0u16.to_ne_bytes());
    // nlattrs
    out.extend_from_slice(&nla_buf);
    out
}

/// Encode a `CTRL_CMD_GETFAMILY` request resolving `family_name` to a dynamic kernel family ID.
pub fn encode_ctrl_getfamily(seq: u32, family_name: &str) -> Vec<u8> {
    encode_raw_genl(
        GENL_ID_CTRL,
        NLM_F_REQUEST,
        seq,
        CTRL_CMD_GETFAMILY,
        1,
        &[NlaEntry::nul_str(CTRL_ATTR_FAMILY_NAME, family_name)],
    )
}

/// Encode a Generic Netlink request targeting `"aura_su_v1"`.
pub fn encode_genl_msg(family_id: u16, seq: u32, cmd: AuraSuCmd, attrs: &[NlaEntry]) -> Vec<u8> {
    let flags = match cmd {
        AuraSuCmd::GetInfo
        | AuraSuCmd::AuthChallenge
        | AuraSuCmd::PromptWait
        | AuraSuCmd::VfsCommit
        | AuraSuCmd::FrpGuardSet => NLM_F_REQUEST,
        AuraSuCmd::AuthVerify
        | AuraSuCmd::GrantUid
        | AuraSuCmd::RevokeUid
        | AuraSuCmd::PromptConfig
        | AuraSuCmd::PromptDecision
        | AuraSuCmd::PromptSubscribe
        | AuraSuCmd::VfsRuleAdd
        | AuraSuCmd::VfsRuleDel
        | AuraSuCmd::StealthConfig
        | AuraSuCmd::SepolicyPatch
        | AuraSuCmd::EvtSuPromptRequest => NLM_F_REQUEST | NLM_F_ACK,
    };
    encode_raw_genl(
        family_id,
        flags,
        seq,
        cmd as u8,
        AURA_SU_UAPI_VERSION as u8,
        attrs,
    )
}

/// Map a negative Linux errno from `NLMSG_ERROR` into a structured `UapiError`.
pub fn map_netlink_errno(errno: i32) -> UapiError {
    match errno {
        -1 => UapiError::Unauthenticated,    // EPERM
        -13 => UapiError::FrpGuardLocked,    // EACCES
        -2 => UapiError::RuleNotFound(0),    // ENOENT
        -110 => UapiError::ChallengeExpired, // ETIMEDOUT
        other => UapiError::Transport(format!("netlink errno {other}")),
    }
}

/// Parse a single Generic Netlink reply frame into its `nlattr` list.
/// Returns `Ok(vec![])` on a zero-error `NLMSG_ERROR` ACK or `NLMSG_DONE`.
pub fn parse_genl_reply(reply: &[u8], expected_seq: u32) -> Result<Vec<NlaEntry>, UapiError> {
    if reply.len() < NLMSG_HDRLEN || reply.len() > MAX_GENL_FRAME_BYTES {
        return Err(UapiError::Transport(format!(
            "invalid netlink reply length {}",
            reply.len()
        )));
    }
    let msg_len = u32::from_ne_bytes(reply[0..4].try_into().expect("4 bytes")) as usize;
    let msg_type = u16::from_ne_bytes(reply[4..6].try_into().expect("2 bytes"));
    let msg_seq = u32::from_ne_bytes(reply[8..12].try_into().expect("4 bytes"));

    if msg_len < NLMSG_HDRLEN || msg_len > reply.len() {
        return Err(UapiError::Transport(format!(
            "truncated netlink message (declared {msg_len}, got {})",
            reply.len()
        )));
    }
    if expected_seq != 0 && msg_seq != expected_seq {
        return Err(UapiError::Transport(format!(
            "netlink sequence mismatch (expected {expected_seq}, got {msg_seq})"
        )));
    }
    if msg_type == NLMSG_DONE {
        return Ok(Vec::new());
    }
    if msg_type == NLMSG_ERROR {
        if msg_len < NLMSG_HDRLEN + 4 {
            return Err(UapiError::Transport("truncated NLMSG_ERROR".into()));
        }
        let errno = i32::from_ne_bytes(reply[16..20].try_into().expect("4 bytes"));
        if errno == 0 {
            return Ok(Vec::new());
        }
        return Err(map_netlink_errno(errno));
    }
    if msg_len < NLMSG_HDRLEN + GENL_HDRLEN {
        return Err(UapiError::Transport("truncated genlmsghdr".into()));
    }

    let mut pos = NLMSG_HDRLEN + GENL_HDRLEN;
    let mut attrs = Vec::new();
    while pos + NLA_HDRLEN <= msg_len {
        let nla_len = u16::from_ne_bytes(reply[pos..pos + 2].try_into().expect("2 bytes")) as usize;
        let raw_type = u16::from_ne_bytes(reply[pos + 2..pos + 4].try_into().expect("2 bytes"));
        if nla_len < NLA_HDRLEN || pos + nla_len > msg_len {
            return Err(UapiError::Transport(format!(
                "invalid nlattr length {nla_len} at offset {pos}"
            )));
        }
        // Strip NLA_F_NESTED (0x8000) and NLA_F_NET_BYTEORDER (0x4000) bits.
        let attr_type = raw_type & 0x3FFF;
        let payload = reply[pos + NLA_HDRLEN..pos + nla_len].to_vec();
        attrs.push(NlaEntry { attr_type, payload });
        let step = nlmsg_align(nla_len);
        if pos + step > msg_len {
            break;
        }
        pos += step;
    }
    Ok(attrs)
}

/// Extract `CTRL_ATTR_FAMILY_ID` from a `CTRL_CMD_GETFAMILY` response.
pub fn parse_ctrl_family_id(reply: &[u8], expected_seq: u32) -> Result<u16, UapiError> {
    let attrs = parse_genl_reply(reply, expected_seq)?;
    find_attr(&attrs, CTRL_ATTR_FAMILY_ID)
        .ok_or_else(|| UapiError::Transport("missing CTRL_ATTR_FAMILY_ID".into()))?
        .as_u16()
}

/// Encode `CMD_AUTH_VERIFY` attributes.
pub fn encode_auth_verify(req: &AuthVerifyRequest) -> Vec<NlaEntry> {
    vec![
        NlaEntry::u64(AuraSuAttr::SessionId as u16, req.session_id),
        NlaEntry::u32(AuraSuAttr::Pid as u16, req.pid),
        NlaEntry::bytes(AuraSuAttr::BinarySha256 as u16, &req.binary_sha256),
        NlaEntry::bytes(AuraSuAttr::Signature as u16, &req.signature),
    ]
}

/// Decode `CMD_AUTH_CHALLENGE` reply attributes.
pub fn decode_auth_challenge(attrs: &[NlaEntry]) -> Result<AuthChallengeResponse, UapiError> {
    let session_id = find_attr(attrs, AuraSuAttr::SessionId as u16)
        .ok_or_else(|| UapiError::Transport("missing SessionId".into()))?
        .as_u64()?;
    let nonce: [u8; AURA_SU_NONCE_LEN] = find_attr(attrs, AuraSuAttr::Nonce as u16)
        .ok_or_else(|| UapiError::Transport("missing Nonce".into()))?
        .as_fixed()?;
    let ttl_secs = find_attr(attrs, AuraSuAttr::TtlSecs as u16)
        .map(|a| a.as_u32())
        .transpose()?
        .unwrap_or(AURA_SU_NONCE_TTL_SECS);
    Ok(AuthChallengeResponse {
        session_id,
        nonce,
        ttl_secs,
    })
}

/// Decode `CMD_GET_INFO` reply attributes into `KernelInfo`.
pub fn decode_kernel_info(attrs: &[NlaEntry]) -> Result<KernelInfo, UapiError> {
    let abi_version = find_attr(attrs, AuraSuAttr::AbiVersion as u16)
        .map(|a| a.as_u32())
        .transpose()?
        .unwrap_or(AURA_SU_UAPI_VERSION);
    let kmi = find_attr(attrs, AuraSuAttr::Kmi as u16)
        .map(|a| a.as_str())
        .transpose()?
        .unwrap_or_else(|| "unknown".into());
    let boot_mode = match find_attr(attrs, AuraSuAttr::BootMode as u16)
        .map(|a| a.as_u8())
        .transpose()?
        .unwrap_or(0)
    {
        1 => AuraSuBootMode::LateLoad,
        _ => AuraSuBootMode::EarlyBoot,
    };
    let trust_mode = match find_attr(attrs, AuraSuAttr::TrustMode as u16)
        .map(|a| a.as_u8())
        .transpose()?
        .unwrap_or(2)
    {
        0 => TrustMode::GhostSession,
        1 => TrustMode::AuraVault,
        _ => TrustMode::AuraFull,
    };
    let frp_guard_active = find_attr(attrs, AuraSuAttr::FrpEnabled as u16)
        .map(|a| a.as_u8())
        .transpose()?
        .unwrap_or(0)
        != 0;
    let active_vfs_rules = find_attr(attrs, AuraSuAttr::RuleId as u16)
        .map(|a| a.as_u32())
        .transpose()?
        .unwrap_or(0);
    let active_uid_grants = find_attr(attrs, AuraSuAttr::Uid as u16)
        .map(|a| a.as_u32())
        .transpose()?
        .unwrap_or(0);
    let authenticated = find_attr(attrs, AuraSuAttr::Flags as u16)
        .map(|a| a.as_u32())
        .transpose()?
        .unwrap_or(0)
        != 0;
    Ok(KernelInfo {
        abi_version,
        kmi,
        boot_mode,
        trust_mode,
        frp_guard_active,
        active_vfs_rules,
        active_uid_grants,
        authenticated,
    })
}

/// Encode `CMD_GRANT_UID` attributes.
pub fn encode_grant_spec(spec: &GrantSpec) -> Vec<NlaEntry> {
    let mut attrs = vec![
        NlaEntry::u32(AuraSuAttr::Uid as u16, spec.uid),
        NlaEntry::u32(AuraSuAttr::Roles as u16, spec.roles),
        NlaEntry::u32(AuraSuAttr::Flags as u16, spec.flags),
        NlaEntry::u32(AuraSuAttr::TtlSecs as u16, spec.ttl_secs),
    ];
    if !spec.landlock_paths.is_empty() {
        attrs.push(NlaEntry::nul_str(
            AuraSuAttr::BackingPath as u16,
            &spec.landlock_paths.join(":"),
        ));
    }
    attrs
}

/// Encode `CMD_REVOKE_UID` attributes.
pub fn encode_revoke_uid(uid: u32) -> Vec<NlaEntry> {
    vec![NlaEntry::u32(AuraSuAttr::Uid as u16, uid)]
}

/// Encode `CMD_VFS_RULE_ADD` attributes.
pub fn encode_vfs_rule(rule: &VfsRuleSpec) -> Vec<NlaEntry> {
    let op_byte = match rule.op {
        VfsOp::Replace => 0u8,
        VfsOp::Add => 1u8,
        VfsOp::Whiteout => 2u8,
    };
    let scope_byte = match rule.scope {
        VfsScope::System => 0u8,
        VfsScope::AppAllowlist => 1u8,
        VfsScope::SlotA => 2u8,
        VfsScope::SlotB => 3u8,
    };
    let mut attrs = vec![
        NlaEntry::u32(AuraSuAttr::RuleId as u16, rule.rule_id),
        NlaEntry::u8_val(AuraSuAttr::VfsOp as u16, op_byte),
        NlaEntry::u8_val(AuraSuAttr::VfsScope as u16, scope_byte),
        NlaEntry::nul_str(AuraSuAttr::TargetPath as u16, &rule.target_path),
        NlaEntry::nul_str(AuraSuAttr::SelinuxCtx as u16, &rule.selinux_ctx),
        NlaEntry::u32(AuraSuAttr::Uid as u16, rule.uid),
        NlaEntry::u32(AuraSuAttr::Gid as u16, rule.gid),
        NlaEntry::u32(AuraSuAttr::Mode as u16, rule.mode),
    ];
    if let Some(ref backing) = rule.backing_path {
        attrs.push(NlaEntry::nul_str(AuraSuAttr::BackingPath as u16, backing));
    }
    if !rule.target_uids.is_empty() {
        attrs.push(NlaEntry::u32_slice(
            AuraSuAttr::TargetUids as u16,
            &rule.target_uids,
        ));
    }
    attrs
}

/// Encode `CMD_VFS_RULE_DEL` attributes.
pub fn encode_vfs_rule_del(rule_id: u32) -> Vec<NlaEntry> {
    vec![NlaEntry::u32(AuraSuAttr::RuleId as u16, rule_id)]
}

/// Decode `CMD_VFS_COMMIT` reply count.
pub fn decode_vfs_commit_count(attrs: &[NlaEntry]) -> Result<u32, UapiError> {
    find_attr(attrs, AuraSuAttr::RuleId as u16)
        .ok_or_else(|| UapiError::Transport("missing committed rule count".into()))?
        .as_u32()
}

/// Encode `CMD_FRP_GUARD_SET` attributes.
pub fn encode_frp_guard(enabled: bool) -> Vec<NlaEntry> {
    vec![NlaEntry::u8_val(
        AuraSuAttr::FrpEnabled as u16,
        u8::from(enabled),
    )]
}

/// Decode `CMD_FRP_GUARD_SET` reply state.
pub fn decode_frp_guard(attrs: &[NlaEntry]) -> Result<FrpGuardState, UapiError> {
    let enabled = find_attr(attrs, AuraSuAttr::FrpEnabled as u16)
        .ok_or_else(|| UapiError::Transport("missing FrpEnabled".into()))?
        .as_u8()?
        != 0;
    let partition_label = find_attr(attrs, AuraSuAttr::TargetPath as u16)
        .map(|a| a.as_str())
        .transpose()?
        .unwrap_or_else(|| "frp".into());
    Ok(FrpGuardState {
        enabled,
        partition_label,
    })
}

/// Encode `CMD_STEALTH_CONFIG` attributes.
pub fn encode_stealth_config(cfg: &StealthConfig) -> Vec<NlaEntry> {
    let mut flags = 0u32;
    if cfg.mask_cmdline {
        flags |= STEALTH_FLAG_MASK_CMDLINE;
    }
    if cfg.hide_proc_modules {
        flags |= STEALTH_FLAG_HIDE_PROC_MODULES;
    }
    if cfg.filter_mountinfo_zero_touch {
        flags |= STEALTH_FLAG_FILTER_MOUNTINFO;
    }
    vec![NlaEntry::u32(AuraSuAttr::StealthFlags as u16, flags)]
}

/// Encode `CMD_SEPOLICY_PATCH` attributes.
pub fn encode_sepolicy_rule(rule: &SepolicyRule) -> Vec<NlaEntry> {
    let formatted = format!(
        "allow {} {} {} {{ {} }}",
        rule.source_type,
        rule.target_type,
        rule.class,
        rule.perms.join(" ")
    );
    vec![NlaEntry::nul_str(
        AuraSuAttr::SepolicyRule as u16,
        &formatted,
    )]
}

/// Compute SHA-256 digest of binary bytes for `CMD_AUTH_VERIFY` executable pinning.
pub fn compute_binary_sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Parse an Ed25519 `SigningKey` from either 32 raw bytes or a 64-char hex seed inside
/// `ZeroizingSecret`.
pub fn signing_key_from_secret(secret: &ZeroizingSecret) -> Result<SigningKey, UapiError> {
    let raw = secret.as_bytes_slice();
    if raw.len() == 32 {
        let arr: [u8; 32] = raw.try_into().expect("32 bytes");
        return Ok(SigningKey::from_bytes(&arr));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| UapiError::AuthFailed)?
        .trim();
    let decoded = hex::decode(text).map_err(|_| UapiError::AuthFailed)?;
    let arr: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| UapiError::AuthFailed)?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Domain separator for signed AURA-SU grants manifests.
pub const AURA_GRANTS_SIGN_DOMAIN: &[u8] = b"AURA_GRANTS_V1\0";

/// Signs a raw `grants.toml` payload with an Ed25519 32-byte seed under [`AURA_GRANTS_SIGN_DOMAIN`].
pub fn sign_grants_manifest(seed: &[u8; 32], payload: &[u8]) -> [u8; 64] {
    let mut msg = Vec::with_capacity(AURA_GRANTS_SIGN_DOMAIN.len() + payload.len());
    msg.extend_from_slice(AURA_GRANTS_SIGN_DOMAIN);
    msg.extend_from_slice(payload);
    SigningKey::from_bytes(seed).sign(&msg).to_bytes()
}

/// Strictly verifies an Ed25519-signed `grants.toml` payload against `pubkey_hex` and `sig_hex`.
pub fn verify_grants_manifest(pubkey_hex: &str, payload: &[u8], sig_hex: &str) -> bool {
    let Ok(pk_bytes) = hex::decode(pubkey_hex.trim()) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.as_slice().try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.as_slice().try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    let mut msg = Vec::with_capacity(AURA_GRANTS_SIGN_DOMAIN.len() + payload.len());
    msg.extend_from_slice(AURA_GRANTS_SIGN_DOMAIN);
    msg.extend_from_slice(payload);
    vk.verify_strict(&msg, &sig).is_ok()
}

/// Returns `true` iff the Ed25519 public key derived from `seed` matches `expected_pubkey_hex`.
pub fn verify_su_key_matches_pubkey(seed: &[u8; 32], expected_pubkey_hex: &str) -> bool {
    let expected = expected_pubkey_hex.trim();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let pk = SigningKey::from_bytes(seed).verifying_key().to_bytes();
    hex::encode(pk).eq_ignore_ascii_case(expected)
}

fn parse_pubkey_bytes_flex(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() == 32 {
        return raw.try_into().ok();
    }
    let trimmed = std::str::from_utf8(raw).ok()?.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let decoded = hex::decode(trimmed).ok()?;
        return decoded.as_slice().try_into().ok();
    }
    None
}

/// Verifies that `key_path` (`su.key`) and `pub_path` (`su.pub`, raw 32 bytes or 64 ASCII hex)
/// form a matching Ed25519 keypair, returning the derived 32-byte public key on success.
pub fn verify_su_keypair_binding(
    sys: &dyn FsOps,
    key_path: &Path,
    pub_path: &Path,
) -> Result<[u8; 32], UapiError> {
    let key_bytes = sys
        .read_bytes(key_path)
        .map_err(|e| UapiError::Transport(format!("read su.key: {e}")))?;
    let secret = ZeroizingSecret::from_bytes(key_bytes);
    let sk = signing_key_from_secret(&secret)?;
    let derived_pk = sk.verifying_key().to_bytes();

    let pub_bytes = sys
        .read_bytes(pub_path)
        .map_err(|e| UapiError::Transport(format!("read su.pub: {e}")))?;
    let stored_pk = parse_pubkey_bytes_flex(&pub_bytes).ok_or(UapiError::AuthFailed)?;
    if stored_pk == derived_pk {
        Ok(derived_pk)
    } else {
        Err(UapiError::AuthFailed)
    }
}

/// Load the device-specific `0600` Ed25519 `su.key` into `ZeroizingSecret`, or generate and
/// atomically persist it (plus optional raw 32-byte `su.pub` anchor, reconciling stale drift).
pub fn load_or_create_su_key(
    sys: &dyn FsOps,
    key_path: &Path,
    pub_path: Option<&Path>,
    seed_override: Option<[u8; 32]>,
) -> Result<(ZeroizingSecret, [u8; 32]), UapiError> {
    if sys.is_file(key_path) {
        let bytes = sys
            .read_bytes(key_path)
            .map_err(|e| UapiError::Transport(format!("read su.key: {e}")))?;
        let secret = ZeroizingSecret::from_bytes(bytes);
        let sk = signing_key_from_secret(&secret)?;
        let pk = sk.verifying_key().to_bytes();
        if let Some(pp) = pub_path {
            let matches = sys
                .is_file(pp)
                .then(|| sys.read_bytes(pp).ok())
                .flatten()
                .and_then(|raw| parse_pubkey_bytes_flex(&raw))
                .is_some_and(|existing| existing == pk);
            if !matches {
                crate::sys::write_file_atomic(sys, pp, &pk, 0o644)
                    .map_err(|e| UapiError::Transport(format!("write su.pub: {e}")))?;
            }
        }
        return Ok((secret, pk));
    }

    let mut seed = if let Some(s) = seed_override {
        s
    } else {
        #[cfg(feature = "full")]
        {
            let mut buf = [0u8; 32];
            getrandom::fill(&mut buf)
                .map_err(|e| UapiError::Transport(format!("CSPRNG su.key failure: {e}")))?;
            buf
        }
        #[cfg(not(feature = "full"))]
        {
            return Err(UapiError::Transport(
                "su.key generation requires feature `full` or explicit seed_override".into(),
            ));
        }
    };

    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let hex_seed = hex::encode(seed);
    seed.fill(0);

    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        sys.create_dir_all(parent)
            .map_err(|e| UapiError::Transport(format!("mkdir su.key parent: {e}")))?;
        let _ = sys.set_permissions_mode(parent, 0o700);
    }
    crate::sys::write_file_atomic(sys, key_path, hex_seed.as_bytes(), 0o600)
        .map_err(|e| UapiError::Transport(format!("write su.key: {e}")))?;

    if let Some(pp) = pub_path {
        crate::sys::write_file_atomic(sys, pp, &pk, 0o644)
            .map_err(|e| UapiError::Transport(format!("write su.pub: {e}")))?;
    }

    Ok((ZeroizingSecret::from_string(hex_seed), pk))
}

/// High-level Ed25519 challenge-verify & automatic soft-reboot re-authentication helper.
pub struct AuraSuSession;

impl AuraSuSession {
    /// Execute `CMD_AUTH_CHALLENGE` -> sign `AURA_SU_AUTH_V1` -> `CMD_AUTH_VERIFY`.
    pub fn perform_handshake(
        transport: &mut dyn KernelUapiTransport,
        key: &ZeroizingSecret,
        pid: u32,
        binary_sha256: [u8; 32],
    ) -> Result<AuthChallengeResponse, UapiError> {
        let sk = signing_key_from_secret(key)?;
        let challenge = transport.auth_challenge()?;
        let req = sign_auth_challenge(&sk, &challenge, pid, binary_sha256);
        transport.auth_verify(&req)?;
        Ok(challenge)
    }

    /// Run `op(transport)` and, if the kernel rejects with `Unauthenticated` (e.g. after a
    /// soft-reboot or daemon restart), perform one fresh Ed25519 handshake and retry.
    pub fn execute_with_reauth<T, F>(
        transport: &mut dyn KernelUapiTransport,
        key: &ZeroizingSecret,
        pid: u32,
        binary_sha256: [u8; 32],
        mut op: F,
    ) -> Result<T, UapiError>
    where
        F: FnMut(&mut dyn KernelUapiTransport) -> Result<T, UapiError>,
    {
        match op(transport) {
            Err(UapiError::Unauthenticated) => {
                Self::perform_handshake(transport, key, pid, binary_sha256)?;
                op(transport)
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::MockSys;
    use crate::uapi::{
        AURA_SU_GENL_FAMILY, MockKernelUapi, ROLE_SYSFS_HARDWARE, build_auth_signing_message,
    };
    use ed25519_dalek::VerifyingKey;

    #[test]
    fn netlink_ctrl_and_error_frames_roundtrip_and_map_errnos() {
        let req = encode_ctrl_getfamily(7, AURA_SU_GENL_FAMILY);
        let attrs = parse_genl_reply(&req, 7).unwrap();
        assert_eq!(
            find_attr(&attrs, CTRL_ATTR_FAMILY_NAME)
                .unwrap()
                .as_str()
                .unwrap(),
            AURA_SU_GENL_FAMILY
        );

        let reply = encode_raw_genl(
            GENL_ID_CTRL,
            0,
            7,
            CTRL_CMD_GETFAMILY,
            1,
            &[NlaEntry::bytes(CTRL_ATTR_FAMILY_ID, &42u16.to_ne_bytes())],
        );
        assert_eq!(parse_ctrl_family_id(&reply, 7).unwrap(), 42);

        // Zero-error ACK returns Ok(vec![]).
        let mut ack = vec![0u8; 20];
        ack[0..4].copy_from_slice(&20u32.to_ne_bytes());
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack[8..12].copy_from_slice(&9u32.to_ne_bytes());
        assert!(parse_genl_reply(&ack, 9).unwrap().is_empty());

        // -EPERM / -EACCES / -ENOENT / -ETIMEDOUT mapping.
        assert_eq!(map_netlink_errno(-1), UapiError::Unauthenticated);
        assert_eq!(map_netlink_errno(-13), UapiError::FrpGuardLocked);
        assert_eq!(map_netlink_errno(-2), UapiError::RuleNotFound(0));
        assert_eq!(map_netlink_errno(-110), UapiError::ChallengeExpired);
    }

    #[test]
    fn all_eleven_uapi_commands_encode_and_decode_cleanly() {
        let challenge_reply = encode_genl_msg(
            33,
            1,
            AuraSuCmd::AuthChallenge,
            &[
                NlaEntry::u64(AuraSuAttr::SessionId as u16, 99),
                NlaEntry::bytes(AuraSuAttr::Nonce as u16, &[0x5A; AURA_SU_NONCE_LEN]),
                NlaEntry::u32(AuraSuAttr::TtlSecs as u16, 5),
            ],
        );
        let ch = decode_auth_challenge(&parse_genl_reply(&challenge_reply, 1).unwrap()).unwrap();
        assert_eq!(ch.session_id, 99);
        assert_eq!(ch.nonce, [0x5A; AURA_SU_NONCE_LEN]);
        assert_eq!(ch.ttl_secs, 5);

        let verify_req = AuthVerifyRequest {
            session_id: 99,
            pid: 1234,
            binary_sha256: [0x12; 32],
            signature: [0x34; 64],
        };
        let verify_msg = encode_genl_msg(
            33,
            2,
            AuraSuCmd::AuthVerify,
            &encode_auth_verify(&verify_req),
        );
        assert!(!parse_genl_reply(&verify_msg, 2).unwrap().is_empty());

        let info_reply = encode_genl_msg(
            33,
            3,
            AuraSuCmd::GetInfo,
            &[
                NlaEntry::u32(AuraSuAttr::AbiVersion as u16, 1),
                NlaEntry::nul_str(AuraSuAttr::Kmi as u16, "android16-6.12"),
                NlaEntry::u8_val(AuraSuAttr::BootMode as u16, 1),
                NlaEntry::u8_val(AuraSuAttr::TrustMode as u16, 1),
                NlaEntry::u8_val(AuraSuAttr::FrpEnabled as u16, 1),
                NlaEntry::u32(AuraSuAttr::RuleId as u16, 4),
                NlaEntry::u32(AuraSuAttr::Uid as u16, 2),
                NlaEntry::u32(AuraSuAttr::Flags as u16, 1),
            ],
        );
        let info = decode_kernel_info(&parse_genl_reply(&info_reply, 3).unwrap()).unwrap();
        assert_eq!(info.kmi, "android16-6.12");
        assert_eq!(info.boot_mode, AuraSuBootMode::LateLoad);
        assert_eq!(info.trust_mode, TrustMode::AuraVault);
        assert!(info.frp_guard_active);
        assert!(info.authenticated);
        assert_eq!(info.active_vfs_rules, 4);
        assert_eq!(info.active_uid_grants, 2);

        let vfs_rule = VfsRuleSpec {
            rule_id: 7,
            op: VfsOp::Replace,
            scope: VfsScope::AppAllowlist,
            target_path: "/vendor/etc/mixer_paths.xml".into(),
            backing_path: Some("/data/adb/aura/vfs/mixer.xml".into()),
            target_uids: vec![10100, 10101],
            selinux_ctx: "u:object_r:vendor_configs_file:s0".into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
        };
        let vfs_msg = encode_genl_msg(33, 4, AuraSuCmd::VfsRuleAdd, &encode_vfs_rule(&vfs_rule));
        let vfs_attrs = parse_genl_reply(&vfs_msg, 4).unwrap();
        assert_eq!(
            find_attr(&vfs_attrs, AuraSuAttr::TargetUids as u16)
                .unwrap()
                .as_u32_vec()
                .unwrap(),
            vec![10100, 10101]
        );

        let commit_reply = encode_genl_msg(
            33,
            5,
            AuraSuCmd::VfsCommit,
            &[NlaEntry::u32(AuraSuAttr::RuleId as u16, 3)],
        );
        assert_eq!(
            decode_vfs_commit_count(&parse_genl_reply(&commit_reply, 5).unwrap()).unwrap(),
            3
        );

        let frp_reply = encode_genl_msg(33, 6, AuraSuCmd::FrpGuardSet, &encode_frp_guard(true));
        assert!(
            decode_frp_guard(&parse_genl_reply(&frp_reply, 6).unwrap())
                .unwrap()
                .enabled
        );

        assert!(
            !encode_grant_spec(&GrantSpec {
                uid: 10050,
                roles: ROLE_SYSFS_HARDWARE,
                flags: 0,
                ttl_secs: 0,
                hardware_gate_confirmed: false,
                landlock_paths: vec!["/sys/class/power_supply".into()],
            })
            .is_empty()
        );
        assert!(!encode_revoke_uid(10050).is_empty());
        assert!(!encode_vfs_rule_del(7).is_empty());
        assert!(!encode_stealth_config(&StealthConfig::default()).is_empty());
        assert!(
            !encode_sepolicy_rule(&SepolicyRule {
                source_type: "aurad".into(),
                target_type: "system_file".into(),
                class: "file".into(),
                perms: vec!["read".into()],
            })
            .is_empty()
        );
    }

    #[test]
    fn key_persistence_and_soft_reboot_reauth_work_end_to_end() {
        let sys = MockSys::new();
        let key_path = Path::new("/data/adb/aura/su.key");
        let pub_path = Path::new("/etc/aura/su.pub");
        let seed = [0x42u8; 32];

        let (secret, pk_bytes) =
            load_or_create_su_key(&sys, key_path, Some(pub_path), Some(seed)).unwrap();
        assert_eq!(sys.get_permissions_mode(key_path).unwrap(), 0o600);
        assert_eq!(sys.read_bytes(pub_path).unwrap(), pk_bytes);
        assert_eq!(format!("{secret:?}"), "ZeroizingSecret([REDACTED])");

        let (reloaded, pk_bytes_2) = load_or_create_su_key(&sys, key_path, None, None).unwrap();
        assert_eq!(pk_bytes, pk_bytes_2);
        assert_eq!(
            verify_su_keypair_binding(&sys, key_path, pub_path).unwrap(),
            pk_bytes
        );

        // Hex-encoded su.pub also binds cleanly.
        let hex_pub_path = Path::new("/data/adb/aura/su.pub.hex");
        crate::sys::write_file_atomic(
            &sys,
            hex_pub_path,
            format!("{}\n", hex::encode(pk_bytes)).as_bytes(),
            0o644,
        )
        .unwrap();
        assert_eq!(
            verify_su_keypair_binding(&sys, key_path, hex_pub_path).unwrap(),
            pk_bytes
        );

        // Mismatched su.pub fails binding check, and load_or_create_su_key reconciles drift.
        crate::sys::write_file_atomic(&sys, pub_path, &[0xEEu8; 32], 0o644).unwrap();
        assert_eq!(
            verify_su_keypair_binding(&sys, key_path, pub_path),
            Err(UapiError::AuthFailed)
        );
        let (_, reconciled_pk) =
            load_or_create_su_key(&sys, key_path, Some(pub_path), None).unwrap();
        assert_eq!(reconciled_pk, pk_bytes);
        assert_eq!(
            verify_su_keypair_binding(&sys, key_path, pub_path).unwrap(),
            pk_bytes
        );

        let vk = VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let mut mock = MockKernelUapi::new(vk, "android16-6.12", TrustMode::AuraVault);
        let bin_hash = compute_binary_sha256(b"aurad-test-binary");
        assert_eq!(
            build_auth_signing_message(1, &[0u8; 32], 10, &bin_hash).len(),
            crate::uapi::AURA_SU_AUTH_DOMAIN.len() + 8 + 32 + 4 + 32
        );

        // Initial call auto-authenticates via execute_with_reauth.
        let count = AuraSuSession::execute_with_reauth(&mut mock, &reloaded, 500, bin_hash, |t| {
            t.vfs_commit()
        })
        .unwrap();
        assert_eq!(count, 0);
        assert!(mock.get_info().unwrap().authenticated);

        // Pinning rejection (different caller PID) triggers re-handshake and succeeds for new PID.
        mock.simulate_caller_pid_change(999);
        let info_after =
            AuraSuSession::execute_with_reauth(&mut mock, &reloaded, 999, bin_hash, |t| {
                t.vfs_commit()?;
                t.get_info()
            })
            .unwrap();
        assert!(info_after.authenticated);

        // Soft-reboot clears session pin while FRP guard persists; next call re-handshakes cleanly.
        mock.simulate_soft_reboot();
        assert!(!mock.get_info().unwrap().authenticated);
        let info_post_sr =
            AuraSuSession::execute_with_reauth(&mut mock, &reloaded, 1001, bin_hash, |t| {
                t.vfs_commit()?;
                t.get_info()
            })
            .unwrap();
        assert!(info_post_sr.authenticated);
        assert!(info_post_sr.frp_guard_active);
    }

    #[test]
    fn verify_grants_manifest_accepts_valid_and_rejects_tampered_or_wrong_key() {
        let seed = [0x33u8; 32];
        let pk_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let other_pk_hex = hex::encode(
            SigningKey::from_bytes(&[0x44u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let payload = b"[[grants]]\nuid = 2000\nroles = 8\nflags = 1\nttl_secs = 0\n";
        let sig_hex = hex::encode(sign_grants_manifest(&seed, payload));

        assert!(verify_grants_manifest(&pk_hex, payload, &sig_hex));
        assert!(!verify_grants_manifest(&other_pk_hex, payload, &sig_hex));
        assert!(!verify_grants_manifest(
            &pk_hex,
            b"[[grants]]\nuid = 10999\n",
            &sig_hex
        ));
        assert!(!verify_grants_manifest(&pk_hex, payload, "bad-sig"));
    }

    #[test]
    fn verify_su_key_matches_pubkey_checks_exact_ed25519_pair() {
        let seed = [0x11u8; 32];
        let pk_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        assert!(verify_su_key_matches_pubkey(&seed, &pk_hex));
        assert!(verify_su_key_matches_pubkey(
            &seed,
            &format!("  {}\n", pk_hex.to_ascii_uppercase())
        ));
        assert!(!verify_su_key_matches_pubkey(&[0x22u8; 32], &pk_hex));
        assert!(!verify_su_key_matches_pubkey(&seed, "not-a-valid-key"));
    }

    #[test]
    fn encode_genl_msg_sets_nlm_f_ack_only_for_non_reply_commands() {
        let msg_flags = |cmd| {
            let frame = encode_genl_msg(42, 1, cmd, &[]);
            u16::from_ne_bytes(frame[6..8].try_into().unwrap())
        };
        for cmd in [
            AuraSuCmd::GetInfo,
            AuraSuCmd::AuthChallenge,
            AuraSuCmd::VfsCommit,
            AuraSuCmd::FrpGuardSet,
        ] {
            assert_eq!(msg_flags(cmd), NLM_F_REQUEST, "{cmd:?} must omit NLM_F_ACK");
        }
        for cmd in [
            AuraSuCmd::AuthVerify,
            AuraSuCmd::GrantUid,
            AuraSuCmd::RevokeUid,
            AuraSuCmd::VfsRuleAdd,
            AuraSuCmd::VfsRuleDel,
            AuraSuCmd::StealthConfig,
            AuraSuCmd::SepolicyPatch,
        ] {
            assert_eq!(
                msg_flags(cmd),
                NLM_F_REQUEST | NLM_F_ACK,
                "{cmd:?} must include NLM_F_ACK"
            );
        }
    }
}
