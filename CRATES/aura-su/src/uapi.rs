//! OS-free AURA-SU Generic Netlink UAPI (`"aura_su_v1"`) contract, validators & mock transport.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible so the userspace
//! protocol, Ed25519 challenge-verify handshake, role bitmasks, RCU VFS rule routing,
//! FRP-Write-Guard, stealth hygiene config, and SELinux rule validators can be tested without
//! root or Linux kernel headers.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Linux Generic Netlink family name exposed by `KERNEL/aura-su-lkm/` (`aura_su.ko`).
pub const AURA_SU_GENL_FAMILY: &str = "aura_su_v1";

/// Protocol ABI version for `"aura_su_v1"`.
pub const AURA_SU_UAPI_VERSION: u32 = 1;

/// Domain separation tag prepended to Ed25519 session handshake payloads.
pub const AURA_SU_AUTH_DOMAIN: &[u8] = b"AURA_SU_AUTH_V1";

/// Kernel-generated challenge nonce size in bytes.
pub const AURA_SU_NONCE_LEN: usize = 32;

/// Maximum lifetime of a session handshake nonce in seconds.
pub const AURA_SU_NONCE_TTL_SECS: u32 = 5;

/// Public key anchor path embedded inside initramfs (or late-load staging).
pub const AURA_SU_PUBKEY_PATH: &str = "/etc/aura/su.pub";

/// Device-specific `0600` private key path read by `aurad` as a `ZeroizingSecret`.
pub const AURA_SU_KEY_PATH: &str = "/data/adb/aura/su.key";

/// Granular UID privilege role: read/write hardware sysfs nodes (`power_supply`, `thermal`, `cpu`).
pub const ROLE_SYSFS_HARDWARE: u32 = 1 << 0;
/// Granular UID privilege role: `CAP_NET_ADMIN` / `CAP_NET_RAW` for nftables/eBPF firewalling.
pub const ROLE_NETWORK_GUARD: u32 = 1 << 1;
/// Granular UID privilege role: time-bounded grant requiring `ttl_secs > 0`.
pub const ROLE_ONE_SHOT: u32 = 1 << 2;
/// Granular UID privilege role: full root (requires physical `evdev` `PhysicalInputGate` confirmation).
pub const ROLE_FULL_ROOT: u32 = 1 << 3;
/// Mask of all valid UID role bits.
pub const ROLE_ALL_MASK: u32 =
    ROLE_SYSFS_HARDWARE | ROLE_NETWORK_GUARD | ROLE_ONE_SHOT | ROLE_FULL_ROOT;

/// Grant flag: expose virtual legacy `su` shim strictly inside the target UID's mount namespace.
pub const FLAG_EXPOSE_LEGACY_SU_SHIM: u32 = 1 << 0;
/// Grant flag: enforce kernel Landlock path allowlist for the target UID.
pub const FLAG_LANDLOCK_ENFORCE: u32 = 1 << 1;
/// Mask of all valid grant flag bits.
pub const FLAG_ALL_MASK: u32 = FLAG_EXPOSE_LEGACY_SU_SHIM | FLAG_LANDLOCK_ENFORCE;

/// Allowed system partition prefixes for VFS routing targets.
const ALLOWED_VFS_TARGET_PREFIXES: [&str; 6] = [
    "/system/",
    "/vendor/",
    "/product/",
    "/system_ext/",
    "/odm/",
    "/apex/",
];

/// Allowed FBE-backed backing path prefixes for non-whiteout VFS rules.
const ALLOWED_VFS_BACKING_PREFIXES: [&str; 2] = ["/data/adb/aura/", "/data/vendor_de/aura/"];

/// The three unified AURA trust operating modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustMode {
    /// Mode 1 — Locked BL GREEN (Sesame/RAM). Real OEM attestation, flash writes locked.
    GhostSession,
    /// Mode 2 — Locked BL YELLOW (`avb_custom_key`). Custom root of trust, `dm-verity`, FRP guard.
    AuraVault,
    /// Mode 3 — Unlocked BL ORANGE / Custom ROMs. Full modding freedom + `aura_core` anchor.
    #[default]
    AuraFull,
}

impl TrustMode {
    pub const fn badge(self) -> &'static str {
        match self {
            Self::GhostSession => "GHOST SESSION",
            Self::AuraVault => "AURA VAULT",
            Self::AuraFull => "AURA FULL",
        }
    }

    pub const fn allows_flash_writes(self) -> bool {
        !matches!(self, Self::GhostSession)
    }

    pub const fn requires_frp_guard(self) -> bool {
        matches!(self, Self::AuraVault)
    }
}

/// How `aura_su.ko` was loaded for the current boot session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuraSuBootMode {
    #[default]
    EarlyBoot,
    LateLoad,
}

/// Generic Netlink command opcodes for `"aura_su_v1"`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuraSuCmd {
    GetInfo = 0x01,
    AuthChallenge = 0x02,
    AuthVerify = 0x03,
    GrantUid = 0x10,
    RevokeUid = 0x11,
    PromptConfig = 0x12,
    PromptDecision = 0x13,
    PromptSubscribe = 0x14,
    PromptWait = 0x15,
    VfsRuleAdd = 0x20,
    VfsRuleDel = 0x21,
    VfsCommit = 0x22,
    FrpGuardSet = 0x30,
    StealthConfig = 0x31,
    SepolicyPatch = 0x32,
    EvtSuPromptRequest = 0x40,
}

/// Interactive root prompt operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptMode {
    StrictZeroTouch = 0,
    #[default]
    Interactive = 1,
}

/// Interactive prompt decision code mirrored with `enum aura_su_prompt_decision`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptDecisionKind {
    DenyOnce = 0,
    DenyPerm = 1,
    AllowOneShot = 2,
    AllowScoped = 3,
    AllowFull = 4,
}

impl PromptDecisionKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DenyPerm,
            2 => Self::AllowOneShot,
            3 => Self::AllowScoped,
            4 => Self::AllowFull,
            _ => Self::DenyOnce,
        }
    }
}

/// Configuration pushed to `aura_su.ko` via `AURA_SU_CMD_PROMPT_CONFIG`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptConfig {
    pub mode: PromptMode,
    pub timeout_secs: u32,
    #[serde(default)]
    pub zero_touch_uids: Vec<u32>,
    #[serde(default)]
    pub denied_uids: Vec<u32>,
}

impl Default for PromptConfig {
    fn default() -> Self {
        Self {
            mode: PromptMode::Interactive,
            timeout_secs: 20,
            zero_touch_uids: Vec::new(),
            denied_uids: Vec::new(),
        }
    }
}

/// Unicast event emitted by `aura_su.ko` (`AURA_SU_EVT_SU_PROMPT_REQUEST`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuPromptRequest {
    pub request_id: u64,
    pub uid: u32,
    pub pid: u32,
    pub comm: String,
    pub argv_preview: String,
}

/// Decision sent back to `aura_su.ko` via `AURA_SU_CMD_PROMPT_DECISION`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuPromptDecision {
    pub request_id: u64,
    pub decision: PromptDecisionKind,
    pub roles: u32,
    pub flags: u32,
    pub ttl_secs: u32,
}

/// Netlink attribute IDs for `"aura_su_v1"`.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuraSuAttr {
    AbiVersion = 1,
    Kmi = 2,
    BootMode = 3,
    TrustMode = 4,
    SessionId = 5,
    Nonce = 6,
    Pid = 7,
    BinarySha256 = 8,
    Signature = 9,
    Uid = 10,
    Roles = 11,
    Flags = 12,
    TtlSecs = 13,
    RuleId = 14,
    VfsOp = 15,
    VfsScope = 16,
    TargetPath = 17,
    BackingPath = 18,
    TargetUids = 19,
    SelinuxCtx = 20,
    Gid = 21,
    Mode = 22,
    FrpEnabled = 23,
    StealthFlags = 24,
    SepolicyRule = 25,
    RequestId = 26,
    PromptMode = 27,
    PromptDecision = 28,
    Comm = 29,
    ArgvPreview = 30,
    ZeroTouchUids = 31,
    DeniedUids = 32,
    TimeoutSecs = 33,
}

/// Kernel response to `CMD_AUTH_CHALLENGE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthChallengeResponse {
    pub session_id: u64,
    pub nonce: [u8; AURA_SU_NONCE_LEN],
    pub ttl_secs: u32,
}

/// Daemon request for `CMD_AUTH_VERIFY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthVerifyRequest {
    pub session_id: u64,
    pub pid: u32,
    pub binary_sha256: [u8; 32],
    pub signature: [u8; 64],
}

/// Kernel status returned by `CMD_GET_INFO`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelInfo {
    pub abi_version: u32,
    pub kmi: String,
    pub boot_mode: AuraSuBootMode,
    pub trust_mode: TrustMode,
    pub frp_guard_active: bool,
    pub active_vfs_rules: u32,
    pub active_uid_grants: u32,
    pub authenticated: bool,
}

/// Granular per-UID capability grant specification for `CMD_GRANT_UID`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSpec {
    pub uid: u32,
    pub roles: u32,
    pub flags: u32,
    pub ttl_secs: u32,
    pub hardware_gate_confirmed: bool,
    #[serde(default)]
    pub landlock_paths: Vec<String>,
}

/// Operation kind for an Opt-In RCU VFS redirect rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsOp {
    Replace,
    Add,
    Whiteout,
}

/// Visibility scope for an Opt-In RCU VFS redirect rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsScope {
    System,
    AppAllowlist,
    SlotA,
    SlotB,
}

/// Atomic VFS rule submitted via `CMD_VFS_RULE_ADD` and swapped via `CMD_VFS_COMMIT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsRuleSpec {
    pub rule_id: u32,
    pub op: VfsOp,
    pub scope: VfsScope,
    pub target_path: String,
    pub backing_path: Option<String>,
    #[serde(default)]
    pub target_uids: Vec<u32>,
    pub selinux_ctx: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// State of the kernel FRP/persistent partition write guard (`CMD_FRP_GUARD_SET`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrpGuardState {
    pub enabled: bool,
    pub partition_label: String,
}

/// Kernel Channel-A stealth hygiene options (`CMD_STEALTH_CONFIG`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthConfig {
    pub mask_cmdline: bool,
    pub hide_proc_modules: bool,
    pub filter_mountinfo_zero_touch: bool,
}

impl Default for StealthConfig {
    fn default() -> Self {
        Self {
            mask_cmdline: true,
            hide_proc_modules: true,
            filter_mountinfo_zero_touch: true,
        }
    }
}

/// Minimal declarative SELinux `allow` rule (`CMD_SEPOLICY_PATCH`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SepolicyRule {
    pub source_type: String,
    pub target_type: String,
    pub class: String,
    pub perms: Vec<String>,
}

/// Validation & transport errors for `"aura_su_v1"`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UapiError {
    #[error("control plane is not authenticated")]
    Unauthenticated,
    #[error("authentication challenge missing or expired")]
    ChallengeExpired,
    #[error("authentication signature verification failed")]
    AuthFailed,
    #[error("session_id mismatch")]
    SessionMismatch,
    #[error("invalid absolute path `{path}`: {reason}")]
    InvalidPath { path: String, reason: String },
    #[error("invalid grant spec: {0}")]
    InvalidGrant(String),
    #[error("physical evdev Hardware-Gate confirmation required for `{0}`")]
    HardwareGateRequired(String),
    #[error("invalid VFS rule: {0}")]
    InvalidVfsRule(String),
    #[error("slot mismatch: rule targets `{rule_slot}`, active slot is `{active_slot}`")]
    SlotMismatch {
        rule_slot: String,
        active_slot: String,
    },
    #[error("disallowed SELinux rule: {0}")]
    InvalidSepolicy(String),
    #[error("FRP write guard is mandatory under AURA Vault without Hardware-Gate confirmation")]
    FrpGuardLocked,
    #[error("rule id {0} not found")]
    RuleNotFound(u32),
    #[error("uid {0} has no active grant")]
    GrantNotFound(u32),
    #[error("transport error: {0}")]
    Transport(String),
}

/// Build the exact domain-separated message signed during `CMD_AUTH_VERIFY`.
pub fn build_auth_signing_message(
    session_id: u64,
    nonce: &[u8; AURA_SU_NONCE_LEN],
    pid: u32,
    binary_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(AURA_SU_AUTH_DOMAIN.len() + 8 + AURA_SU_NONCE_LEN + 4 + 32);
    msg.extend_from_slice(AURA_SU_AUTH_DOMAIN);
    msg.extend_from_slice(&session_id.to_le_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&pid.to_le_bytes());
    msg.extend_from_slice(binary_sha256);
    msg
}

/// Sign a kernel `AuthChallengeResponse` with the daemon's Ed25519 `SigningKey`.
pub fn sign_auth_challenge(
    signing_key: &SigningKey,
    challenge: &AuthChallengeResponse,
    pid: u32,
    binary_sha256: [u8; 32],
) -> AuthVerifyRequest {
    let msg =
        build_auth_signing_message(challenge.session_id, &challenge.nonce, pid, &binary_sha256);
    let sig = signing_key.sign(&msg);
    AuthVerifyRequest {
        session_id: challenge.session_id,
        pid,
        binary_sha256,
        signature: sig.to_bytes(),
    }
}

/// Strictly verify an `AuthVerifyRequest` against a pinned Ed25519 `VerifyingKey`.
pub fn verify_auth_signature(
    verifying_key: &VerifyingKey,
    challenge: &AuthChallengeResponse,
    req: &AuthVerifyRequest,
) -> Result<(), UapiError> {
    if req.session_id != challenge.session_id {
        return Err(UapiError::SessionMismatch);
    }
    let msg = build_auth_signing_message(
        req.session_id,
        &challenge.nonce,
        req.pid,
        &req.binary_sha256,
    );
    let sig = Signature::from_bytes(&req.signature);
    verifying_key
        .verify_strict(&msg, &sig)
        .map_err(|_| UapiError::AuthFailed)
}

/// Canonicalize an absolute POSIX path and reject traversal, NUL bytes, or control characters.
pub fn canonicalize_abs_path(path: &str) -> Result<String, UapiError> {
    if path.is_empty() {
        return Err(UapiError::InvalidPath {
            path: path.into(),
            reason: "empty path".into(),
        });
    }
    if !path.starts_with('/') {
        return Err(UapiError::InvalidPath {
            path: path.into(),
            reason: "path must be absolute".into(),
        });
    }
    if path.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(UapiError::InvalidPath {
            path: path.into(),
            reason: "contains NUL or control character".into(),
        });
    }
    if path.contains('\\') {
        return Err(UapiError::InvalidPath {
            path: path.into(),
            reason: "backslash not allowed".into(),
        });
    }

    let mut segments = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(UapiError::InvalidPath {
                path: path.into(),
                reason: "relative segment `.` or `..` forbidden".into(),
            });
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Ok("/".into());
    }
    Ok(format!("/{}", segments.join("/")))
}

/// Validate a `GrantSpec` prior to emitting `CMD_GRANT_UID`.
pub fn validate_grant_spec(spec: &GrantSpec, _trust_mode: TrustMode) -> Result<(), UapiError> {
    if spec.roles == 0 {
        return Err(UapiError::InvalidGrant(
            "roles bitmask must be nonzero".into(),
        ));
    }
    if (spec.roles & !ROLE_ALL_MASK) != 0 {
        return Err(UapiError::InvalidGrant(format!(
            "unknown role bits: 0x{:x}",
            spec.roles & !ROLE_ALL_MASK
        )));
    }
    if (spec.flags & !FLAG_ALL_MASK) != 0 {
        return Err(UapiError::InvalidGrant(format!(
            "unknown flag bits: 0x{:x}",
            spec.flags & !FLAG_ALL_MASK
        )));
    }
    if (spec.roles & ROLE_ONE_SHOT) != 0 && spec.ttl_secs == 0 {
        return Err(UapiError::InvalidGrant(
            "ROLE_ONE_SHOT requires ttl_secs > 0".into(),
        ));
    }
    if (spec.roles & ROLE_FULL_ROOT) != 0 && !spec.hardware_gate_confirmed {
        return Err(UapiError::HardwareGateRequired("ROLE_FULL_ROOT".into()));
    }
    if (spec.flags & FLAG_LANDLOCK_ENFORCE) != 0 {
        if spec.landlock_paths.is_empty() {
            return Err(UapiError::InvalidGrant(
                "FLAG_LANDLOCK_ENFORCE requires at least one allowlisted path".into(),
            ));
        }
        for p in &spec.landlock_paths {
            let _ = canonicalize_abs_path(p)?;
        }
    }
    Ok(())
}

/// Validate a `VfsRuleSpec` prior to emitting `CMD_VFS_RULE_ADD`.
pub fn validate_vfs_rule(rule: &VfsRuleSpec, active_slot: Option<&str>) -> Result<(), UapiError> {
    if rule.rule_id == 0 {
        return Err(UapiError::InvalidVfsRule("rule_id must be nonzero".into()));
    }
    let target = canonicalize_abs_path(&rule.target_path)?;
    if !ALLOWED_VFS_TARGET_PREFIXES
        .iter()
        .any(|prefix| target.starts_with(prefix))
    {
        return Err(UapiError::InvalidVfsRule(format!(
            "target `{target}` is outside allowed system prefixes"
        )));
    }
    match rule.op {
        VfsOp::Whiteout => {
            if rule.backing_path.is_some() {
                return Err(UapiError::InvalidVfsRule(
                    "whiteout rule must not specify backing_path".into(),
                ));
            }
        }
        VfsOp::Replace | VfsOp::Add => {
            let raw_backing = rule.backing_path.as_deref().ok_or_else(|| {
                UapiError::InvalidVfsRule("replace/add rule requires backing_path".into())
            })?;
            let backing = canonicalize_abs_path(raw_backing)?;
            if !ALLOWED_VFS_BACKING_PREFIXES
                .iter()
                .any(|prefix| backing.starts_with(prefix))
            {
                return Err(UapiError::InvalidVfsRule(format!(
                    "backing_path `{backing}` must reside under /data/adb/aura/ or /data/vendor_de/aura/"
                )));
            }
        }
    }
    if rule.scope == VfsScope::AppAllowlist && rule.target_uids.is_empty() {
        return Err(UapiError::InvalidVfsRule(
            "AppAllowlist scope requires at least one target UID".into(),
        ));
    }
    if rule.scope != VfsScope::AppAllowlist && !rule.target_uids.is_empty() {
        return Err(UapiError::InvalidVfsRule(
            "target_uids is only valid for AppAllowlist scope".into(),
        ));
    }
    if let Some(slot) = active_slot {
        let norm = slot.trim().trim_start_matches('_').to_ascii_lowercase();
        let mismatch = match rule.scope {
            VfsScope::SlotA if norm == "b" => Some(("slot_a", "slot_b")),
            VfsScope::SlotB if norm == "a" => Some(("slot_b", "slot_a")),
            _ => None,
        };
        if let Some((rule_slot, active_slot)) = mismatch {
            return Err(UapiError::SlotMismatch {
                rule_slot: rule_slot.into(),
                active_slot: active_slot.into(),
            });
        }
    }
    if rule.mode > 0o7777 {
        return Err(UapiError::InvalidVfsRule(format!(
            "invalid POSIX mode 0o{:o}",
            rule.mode
        )));
    }
    Ok(())
}

/// Validate toggling the kernel FRP-Write-Guard under the active `TrustMode`.
pub fn validate_frp_guard_change(
    enable: bool,
    trust_mode: TrustMode,
    hardware_gate_confirmed: bool,
) -> Result<(), UapiError> {
    if !enable && trust_mode.requires_frp_guard() && !hardware_gate_confirmed {
        return Err(UapiError::FrpGuardLocked);
    }
    Ok(())
}

fn is_valid_selinux_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok != "*"
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validate a minimal SELinux `allow` rule (never `permissive`, never wildcards).
pub fn validate_sepolicy_rule(rule: &SepolicyRule) -> Result<(), UapiError> {
    if rule.source_type.eq_ignore_ascii_case("permissive")
        || rule.target_type.eq_ignore_ascii_case("permissive")
        || rule.class.eq_ignore_ascii_case("permissive")
    {
        return Err(UapiError::InvalidSepolicy(
            "permissive rules are strictly forbidden".into(),
        ));
    }
    if !is_valid_selinux_token(&rule.source_type)
        || !is_valid_selinux_token(&rule.target_type)
        || !is_valid_selinux_token(&rule.class)
    {
        return Err(UapiError::InvalidSepolicy(
            "source_type, target_type, and class must be valid safe tokens (no `*` or whitespace)"
                .into(),
        ));
    }
    if rule.perms.is_empty() {
        return Err(UapiError::InvalidSepolicy(
            "perms must contain at least one permission".into(),
        ));
    }
    for perm in &rule.perms {
        if perm.eq_ignore_ascii_case("permissive") || !is_valid_selinux_token(perm) {
            return Err(UapiError::InvalidSepolicy(format!(
                "invalid permission token `{perm}`"
            )));
        }
    }
    Ok(())
}

/// Mockable transport abstraction for `"aura_su_v1"` Generic Netlink UAPI.
pub trait KernelUapiTransport {
    fn get_info(&self) -> Result<KernelInfo, UapiError>;
    fn auth_challenge(&mut self) -> Result<AuthChallengeResponse, UapiError>;
    fn auth_verify(&mut self, req: &AuthVerifyRequest) -> Result<(), UapiError>;
    fn grant_uid(&mut self, spec: &GrantSpec) -> Result<(), UapiError>;
    fn revoke_uid(&mut self, uid: u32) -> Result<(), UapiError>;
    fn vfs_rule_add(&mut self, rule: &VfsRuleSpec) -> Result<(), UapiError>;
    fn vfs_rule_del(&mut self, rule_id: u32) -> Result<(), UapiError>;
    fn vfs_commit(&mut self) -> Result<u32, UapiError>;
    fn set_frp_guard(
        &mut self,
        enabled: bool,
        hardware_gate_confirmed: bool,
    ) -> Result<FrpGuardState, UapiError>;
    fn set_stealth_config(&mut self, cfg: &StealthConfig) -> Result<(), UapiError>;
    fn patch_sepolicy(&mut self, rule: &SepolicyRule) -> Result<(), UapiError>;
    fn set_prompt_config(&mut self, _cfg: &PromptConfig) -> Result<(), UapiError> {
        Ok(())
    }
    fn submit_prompt_decision(&mut self, _dec: &SuPromptDecision) -> Result<(), UapiError> {
        Ok(())
    }
}

/// Stateful in-memory simulator for `cargo test` and `aura-wasm` (`imports === 0`).
#[derive(Debug, Clone)]
pub struct MockKernelUapi {
    pinned_key: VerifyingKey,
    kmi: String,
    boot_mode: AuraSuBootMode,
    trust_mode: TrustMode,
    active_slot: Option<String>,
    next_session_id: u64,
    pending_challenge: Option<AuthChallengeResponse>,
    challenge_expired: bool,
    authenticated_pid: Option<u32>,
    caller_pid: Option<u32>,
    grants: BTreeMap<u32, GrantSpec>,
    staged_vfs_rules: BTreeMap<u32, VfsRuleSpec>,
    active_vfs_rules: BTreeMap<u32, VfsRuleSpec>,
    frp_guard: FrpGuardState,
    stealth: StealthConfig,
    sepolicy_rules: Vec<SepolicyRule>,
    prompt_config: PromptConfig,
    pending_prompts: BTreeMap<u64, SuPromptRequest>,
    next_prompt_id: u64,
}

impl MockKernelUapi {
    pub fn new(pinned_key: VerifyingKey, kmi: impl Into<String>, trust_mode: TrustMode) -> Self {
        Self {
            pinned_key,
            kmi: kmi.into(),
            boot_mode: AuraSuBootMode::EarlyBoot,
            trust_mode,
            active_slot: Some("a".into()),
            next_session_id: 1,
            pending_challenge: None,
            challenge_expired: false,
            authenticated_pid: None,
            caller_pid: None,
            grants: BTreeMap::new(),
            staged_vfs_rules: BTreeMap::new(),
            active_vfs_rules: BTreeMap::new(),
            frp_guard: FrpGuardState {
                enabled: trust_mode.requires_frp_guard(),
                partition_label: "frp".into(),
            },
            stealth: StealthConfig::default(),
            sepolicy_rules: Vec::new(),
            prompt_config: PromptConfig::default(),
            pending_prompts: BTreeMap::new(),
            next_prompt_id: 1,
        }
    }

    pub fn from_pubkey_bytes(
        pubkey_bytes: &[u8; 32],
        kmi: impl Into<String>,
        trust_mode: TrustMode,
    ) -> Result<Self, UapiError> {
        let vk = VerifyingKey::from_bytes(pubkey_bytes).map_err(|_| UapiError::AuthFailed)?;
        Ok(Self::new(vk, kmi, trust_mode))
    }

    pub fn expire_pending_challenge(&mut self) {
        self.challenge_expired = true;
    }

    /// Simulates a different calling process attempting to invoke the pinned control plane.
    pub fn simulate_caller_pid_change(&mut self, pid: u32) {
        self.caller_pid = Some(pid);
    }

    /// Simulates a soft-reboot where the daemon session pin resets while active VFS rules and
    /// FRP guard state persist in the kernel.
    pub fn simulate_soft_reboot(&mut self) {
        self.authenticated_pid = None;
        self.pending_challenge = None;
        self.challenge_expired = false;
        self.caller_pid = None;
    }

    pub fn list_active_vfs_rules(&self) -> Vec<VfsRuleSpec> {
        self.active_vfs_rules.values().cloned().collect()
    }

    pub fn list_staged_vfs_rules(&self) -> Vec<VfsRuleSpec> {
        self.staged_vfs_rules.values().cloned().collect()
    }

    pub fn set_active_slot(&mut self, slot: Option<String>) {
        self.active_slot = slot;
    }

    pub fn active_vfs_rule_count(&self) -> usize {
        self.active_vfs_rules.len()
    }

    pub fn staged_vfs_rule_count(&self) -> usize {
        self.staged_vfs_rules.len()
    }

    pub fn get_grant(&self, uid: u32) -> Option<&GrantSpec> {
        self.grants.get(&uid)
    }

    pub fn stealth_config(&self) -> &StealthConfig {
        &self.stealth
    }

    pub fn sepolicy_rule_count(&self) -> usize {
        self.sepolicy_rules.len()
    }

    fn require_auth(&self) -> Result<(), UapiError> {
        match (self.authenticated_pid, self.caller_pid) {
            (Some(pinned), Some(caller)) if pinned == caller => Ok(()),
            (Some(_), None) => Ok(()),
            _ => Err(UapiError::Unauthenticated),
        }
    }
}

impl KernelUapiTransport for MockKernelUapi {
    fn get_info(&self) -> Result<KernelInfo, UapiError> {
        Ok(KernelInfo {
            abi_version: AURA_SU_UAPI_VERSION,
            kmi: self.kmi.clone(),
            boot_mode: self.boot_mode,
            trust_mode: self.trust_mode,
            frp_guard_active: self.frp_guard.enabled,
            active_vfs_rules: self.active_vfs_rules.len() as u32,
            active_uid_grants: self.grants.len() as u32,
            authenticated: self.authenticated_pid.is_some(),
        })
    }

    fn auth_challenge(&mut self) -> Result<AuthChallengeResponse, UapiError> {
        let sid = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1).max(1);
        let mut nonce = [0u8; AURA_SU_NONCE_LEN];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = ((sid as u8).wrapping_mul(31)).wrapping_add(i as u8 ^ 0xA5);
        }
        let ch = AuthChallengeResponse {
            session_id: sid,
            nonce,
            ttl_secs: AURA_SU_NONCE_TTL_SECS,
        };
        self.pending_challenge = Some(ch.clone());
        self.challenge_expired = false;
        Ok(ch)
    }

    fn auth_verify(&mut self, req: &AuthVerifyRequest) -> Result<(), UapiError> {
        if self.challenge_expired {
            self.pending_challenge = None;
            return Err(UapiError::ChallengeExpired);
        }
        let ch = self
            .pending_challenge
            .take()
            .ok_or(UapiError::ChallengeExpired)?;
        verify_auth_signature(&self.pinned_key, &ch, req)?;
        self.authenticated_pid = Some(req.pid);
        self.caller_pid = Some(req.pid);
        Ok(())
    }

    fn grant_uid(&mut self, spec: &GrantSpec) -> Result<(), UapiError> {
        self.require_auth()?;
        validate_grant_spec(spec, self.trust_mode)?;
        self.grants.insert(spec.uid, spec.clone());
        Ok(())
    }

    fn revoke_uid(&mut self, uid: u32) -> Result<(), UapiError> {
        self.require_auth()?;
        self.grants
            .remove(&uid)
            .map(|_| ())
            .ok_or(UapiError::GrantNotFound(uid))
    }

    fn vfs_rule_add(&mut self, rule: &VfsRuleSpec) -> Result<(), UapiError> {
        self.require_auth()?;
        validate_vfs_rule(rule, self.active_slot.as_deref())?;
        let mut canonical = rule.clone();
        canonical.target_path = canonicalize_abs_path(&rule.target_path)?;
        if let Some(ref b) = rule.backing_path {
            canonical.backing_path = Some(canonicalize_abs_path(b)?);
        }
        self.staged_vfs_rules.insert(canonical.rule_id, canonical);
        Ok(())
    }

    fn vfs_rule_del(&mut self, rule_id: u32) -> Result<(), UapiError> {
        self.require_auth()?;
        if self.staged_vfs_rules.remove(&rule_id).is_some() {
            Ok(())
        } else {
            Err(UapiError::RuleNotFound(rule_id))
        }
    }

    fn vfs_commit(&mut self) -> Result<u32, UapiError> {
        self.require_auth()?;
        // Atomic RCU-style double-buffer swap.
        self.active_vfs_rules = self.staged_vfs_rules.clone();
        Ok(self.active_vfs_rules.len() as u32)
    }

    fn set_frp_guard(
        &mut self,
        enabled: bool,
        hardware_gate_confirmed: bool,
    ) -> Result<FrpGuardState, UapiError> {
        self.require_auth()?;
        validate_frp_guard_change(enabled, self.trust_mode, hardware_gate_confirmed)?;
        self.frp_guard.enabled = enabled;
        Ok(self.frp_guard.clone())
    }

    fn set_stealth_config(&mut self, cfg: &StealthConfig) -> Result<(), UapiError> {
        self.require_auth()?;
        self.stealth = cfg.clone();
        Ok(())
    }

    fn patch_sepolicy(&mut self, rule: &SepolicyRule) -> Result<(), UapiError> {
        self.require_auth()?;
        validate_sepolicy_rule(rule)?;
        self.sepolicy_rules.push(rule.clone());
        Ok(())
    }

    fn set_prompt_config(&mut self, cfg: &PromptConfig) -> Result<(), UapiError> {
        self.require_auth()?;
        self.prompt_config = cfg.clone();
        Ok(())
    }

    fn submit_prompt_decision(&mut self, dec: &SuPromptDecision) -> Result<(), UapiError> {
        self.require_auth()?;
        let req = self
            .pending_prompts
            .remove(&dec.request_id)
            .ok_or(UapiError::RuleNotFound(dec.request_id as u32))?;
        match dec.decision {
            PromptDecisionKind::DenyOnce => {}
            PromptDecisionKind::DenyPerm => {
                if !self.prompt_config.denied_uids.contains(&req.uid) {
                    self.prompt_config.denied_uids.push(req.uid);
                }
            }
            PromptDecisionKind::AllowOneShot => {
                self.grants.insert(
                    req.uid,
                    GrantSpec {
                        uid: req.uid,
                        roles: ROLE_ONE_SHOT | ROLE_FULL_ROOT,
                        flags: FLAG_EXPOSE_LEGACY_SU_SHIM,
                        ttl_secs: if dec.ttl_secs > 0 { dec.ttl_secs } else { 600 },
                        hardware_gate_confirmed: true,
                        landlock_paths: Vec::new(),
                    },
                );
            }
            PromptDecisionKind::AllowScoped => {
                self.grants.insert(
                    req.uid,
                    GrantSpec {
                        uid: req.uid,
                        roles: dec.roles & !ROLE_FULL_ROOT,
                        flags: dec.flags,
                        ttl_secs: dec.ttl_secs,
                        hardware_gate_confirmed: false,
                        landlock_paths: Vec::new(),
                    },
                );
            }
            PromptDecisionKind::AllowFull => {
                self.grants.insert(
                    req.uid,
                    GrantSpec {
                        uid: req.uid,
                        roles: if dec.roles != 0 {
                            dec.roles
                        } else {
                            ROLE_FULL_ROOT
                        },
                        flags: dec.flags | FLAG_EXPOSE_LEGACY_SU_SHIM,
                        ttl_secs: dec.ttl_secs,
                        hardware_gate_confirmed: true,
                        landlock_paths: Vec::new(),
                    },
                );
            }
        }
        Ok(())
    }
}

impl MockKernelUapi {
    /// Enqueues a synthetic prompt request for tests and WASM demo (returns `None` for Zero-Touch / denied UIDs).
    pub fn simulate_prompt_request(
        &mut self,
        uid: u32,
        pid: u32,
        comm: &str,
        argv_preview: &str,
    ) -> Option<SuPromptRequest> {
        if self.prompt_config.mode != PromptMode::Interactive {
            return None;
        }
        if self.prompt_config.zero_touch_uids.contains(&uid)
            || self.prompt_config.denied_uids.contains(&uid)
        {
            return None;
        }
        let id = self.next_prompt_id;
        self.next_prompt_id = self.next_prompt_id.saturating_add(1).max(1);
        let req = SuPromptRequest {
            request_id: id,
            uid,
            pid,
            comm: comm.into(),
            argv_preview: argv_preview.into(),
        };
        self.pending_prompts.insert(id, req.clone());
        Some(req)
    }

    pub fn prompt_config(&self) -> &PromptConfig {
        &self.prompt_config
    }

    pub fn has_grant_for_uid(&self, uid: u32) -> bool {
        self.grants.contains_key(&uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn auth_mock(mock: &mut MockKernelUapi, key: &SigningKey) {
        let ch = mock.auth_challenge().unwrap();
        let req = sign_auth_challenge(key, &ch, 4242, [0xAB; 32]);
        mock.auth_verify(&req).unwrap();
    }

    #[test]
    fn mock_uapi_interactive_prompts_enforce_zero_touch_and_decisions() {
        let sk = test_signing_key();
        let mut mock =
            MockKernelUapi::new(sk.verifying_key(), "android14-6.1", TrustMode::AuraFull);
        auth_mock(&mut mock, &sk);

        mock.set_prompt_config(&PromptConfig {
            mode: PromptMode::Interactive,
            timeout_secs: 20,
            zero_touch_uids: vec![10150],
            denied_uids: vec![10299],
        })
        .unwrap();

        // Zero-Touch protected and permanently denied UIDs produce NO prompt.
        assert!(
            mock.simulate_prompt_request(10150, 100, "bank", "su")
                .is_none()
        );
        assert!(
            mock.simulate_prompt_request(10299, 101, "bad", "su")
                .is_none()
        );

        // Normal app receives prompt -> ALLOW_ONESHOT creates grant.
        let req = mock
            .simulate_prompt_request(10309, 200, "adaway", "su -c id")
            .unwrap();
        mock.submit_prompt_decision(&SuPromptDecision {
            request_id: req.request_id,
            decision: PromptDecisionKind::AllowOneShot,
            roles: ROLE_FULL_ROOT,
            flags: FLAG_EXPOSE_LEGACY_SU_SHIM,
            ttl_secs: 600,
        })
        .unwrap();
        assert!(mock.has_grant_for_uid(10309));

        // DENY_PERM records UID in denied_uids and hides future prompts.
        let req2 = mock
            .simulate_prompt_request(10311, 201, "termux", "su")
            .unwrap();
        mock.submit_prompt_decision(&SuPromptDecision {
            request_id: req2.request_id,
            decision: PromptDecisionKind::DenyPerm,
            roles: 0,
            flags: 0,
            ttl_secs: 0,
        })
        .unwrap();
        assert!(
            mock.simulate_prompt_request(10311, 202, "termux", "su")
                .is_none()
        );
    }

    #[test]
    fn ed25519_handshake_pins_and_rejects_bad_or_expired_challenges() {
        let sk = test_signing_key();
        let wrong_sk = SigningKey::from_bytes(&[9u8; 32]);
        let mut mock =
            MockKernelUapi::new(sk.verifying_key(), "android16-6.12", TrustMode::AuraVault);

        // Mutating calls fail before authentication.
        assert_eq!(mock.vfs_commit(), Err(UapiError::Unauthenticated));

        // Wrong signing key fails.
        let ch1 = mock.auth_challenge().unwrap();
        let bad_req = sign_auth_challenge(&wrong_sk, &ch1, 100, [0x11; 32]);
        assert_eq!(mock.auth_verify(&bad_req), Err(UapiError::AuthFailed));

        // Expired challenge fails.
        let ch2 = mock.auth_challenge().unwrap();
        mock.expire_pending_challenge();
        let exp_req = sign_auth_challenge(&sk, &ch2, 100, [0x11; 32]);
        assert_eq!(mock.auth_verify(&exp_req), Err(UapiError::ChallengeExpired));

        // Valid handshake succeeds and updates KernelInfo.
        auth_mock(&mut mock, &sk);
        let info = mock.get_info().unwrap();
        assert!(info.authenticated);
        assert_eq!(info.abi_version, AURA_SU_UAPI_VERSION);
        assert!(info.frp_guard_active);
    }

    #[test]
    fn grant_validation_enforces_ttl_and_hardware_gate() {
        let sk = test_signing_key();
        let mut mock =
            MockKernelUapi::new(sk.verifying_key(), "android15-6.6", TrustMode::AuraFull);
        auth_mock(&mut mock, &sk);

        // One-shot without TTL rejected.
        let bad_oneshot = GrantSpec {
            uid: 10200,
            roles: ROLE_ONE_SHOT,
            flags: 0,
            ttl_secs: 0,
            hardware_gate_confirmed: false,
            landlock_paths: vec![],
        };
        assert!(mock.grant_uid(&bad_oneshot).is_err());

        // Full root without physical Hardware-Gate rejected.
        let bad_full = GrantSpec {
            uid: 10201,
            roles: ROLE_FULL_ROOT,
            flags: 0,
            ttl_secs: 0,
            hardware_gate_confirmed: false,
            landlock_paths: vec![],
        };
        assert_eq!(
            mock.grant_uid(&bad_full),
            Err(UapiError::HardwareGateRequired("ROLE_FULL_ROOT".into()))
        );

        // Valid sysfs + landlock grant succeeds and can be revoked.
        let ok = GrantSpec {
            uid: 10202,
            roles: ROLE_SYSFS_HARDWARE | ROLE_ONE_SHOT,
            flags: FLAG_LANDLOCK_ENFORCE | FLAG_EXPOSE_LEGACY_SU_SHIM,
            ttl_secs: 60,
            hardware_gate_confirmed: false,
            landlock_paths: vec!["/sys/class/power_supply".into()],
        };
        mock.grant_uid(&ok).unwrap();
        assert!(mock.get_grant(10202).is_some());
        mock.revoke_uid(10202).unwrap();
        assert!(mock.get_grant(10202).is_none());
    }

    #[test]
    fn vfs_rcu_double_buffer_and_path_slot_validators() {
        let sk = test_signing_key();
        let mut mock =
            MockKernelUapi::new(sk.verifying_key(), "android16-6.12", TrustMode::AuraVault);
        auth_mock(&mut mock, &sk);

        // Traversal rejected.
        assert!(canonicalize_abs_path("/vendor/../system/bin/sh").is_err());
        assert_eq!(
            canonicalize_abs_path("/vendor//etc/mixer_paths.xml").unwrap(),
            "/vendor/etc/mixer_paths.xml"
        );

        // Slot mismatch rejected (active slot is `a`).
        let slot_b_rule = VfsRuleSpec {
            rule_id: 1,
            op: VfsOp::Replace,
            scope: VfsScope::SlotB,
            target_path: "/vendor/etc/mixer_paths.xml".into(),
            backing_path: Some("/data/vendor_de/aura/vfs/audio/mixer_paths.xml".into()),
            target_uids: vec![],
            selinux_ctx: "u:object_r:vendor_configs_file:s0".into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
        };
        assert!(matches!(
            mock.vfs_rule_add(&slot_b_rule),
            Err(UapiError::SlotMismatch { .. })
        ));

        // Valid staged rule is invisible until `vfs_commit`.
        let ok_rule = VfsRuleSpec {
            scope: VfsScope::System,
            ..slot_b_rule
        };
        mock.vfs_rule_add(&ok_rule).unwrap();
        assert_eq!(mock.staged_vfs_rule_count(), 1);
        assert_eq!(mock.active_vfs_rule_count(), 0);
        assert_eq!(mock.vfs_commit().unwrap(), 1);
        assert_eq!(mock.active_vfs_rule_count(), 1);

        // Delete + commit clears active table.
        mock.vfs_rule_del(1).unwrap();
        assert_eq!(mock.vfs_commit().unwrap(), 0);
    }

    #[test]
    fn frp_guard_and_sepolicy_guards_fail_closed() {
        let sk = test_signing_key();
        let mut mock =
            MockKernelUapi::new(sk.verifying_key(), "android16-6.12", TrustMode::AuraVault);
        auth_mock(&mut mock, &sk);

        assert_eq!(
            mock.set_frp_guard(false, false),
            Err(UapiError::FrpGuardLocked)
        );
        assert!(!mock.set_frp_guard(false, true).unwrap().enabled);

        let bad_pol = SepolicyRule {
            source_type: "aurad".into(),
            target_type: "permissive".into(),
            class: "file".into(),
            perms: vec!["read".into()],
        };
        assert!(mock.patch_sepolicy(&bad_pol).is_err());

        let good_pol = SepolicyRule {
            source_type: "aurad".into(),
            target_type: "system_file".into(),
            class: "file".into(),
            perms: vec!["read".into(), "open".into()],
        };
        mock.patch_sepolicy(&good_pol).unwrap();
        assert_eq!(mock.sepolicy_rule_count(), 1);
    }

    #[test]
    fn trust_mode_semantics_match_spec() {
        assert!(!TrustMode::GhostSession.allows_flash_writes());
        assert!(TrustMode::AuraVault.allows_flash_writes());
        assert!(TrustMode::AuraVault.requires_frp_guard());
        assert!(TrustMode::AuraFull.allows_flash_writes());
        assert!(!TrustMode::AuraFull.requires_frp_guard());
        assert_eq!(TrustMode::GhostSession.badge(), "GHOST SESSION");
        assert_eq!(TrustMode::AuraVault.badge(), "AURA VAULT");
        assert_eq!(TrustMode::AuraFull.badge(), "AURA FULL");
    }

    #[test]
    fn vfs_system_scope_allows_otacerts_zip_under_aura_vault_zero_touch() {
        let sk = test_signing_key();
        let mut mock =
            MockKernelUapi::new(sk.verifying_key(), "android14-6.1", TrustMode::AuraVault);
        auth_mock(&mut mock, &sk);

        let rule = VfsRuleSpec {
            rule_id: 42,
            op: VfsOp::Replace,
            scope: VfsScope::System,
            target_path: "/system/etc/security//otacerts.zip".into(),
            backing_path: Some("/data/adb/aura/vault/otacerts.zip".into()),
            target_uids: vec![],
            selinux_ctx: "u:object_r:system_file:s0".into(),
            uid: 0,
            gid: 0,
            mode: 0o644,
        };
        mock.vfs_rule_add(&rule).unwrap();
        assert_eq!(mock.vfs_commit().unwrap(), 1);
        let active = mock.list_active_vfs_rules();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].target_path, "/system/etc/security/otacerts.zip");
        assert!(active[0].target_uids.is_empty());

        // Non-empty target_uids is forbidden for VfsScope::System.
        let mut bad_uids = rule.clone();
        bad_uids.rule_id = 43;
        bad_uids.target_uids = vec![10200];
        assert!(mock.vfs_rule_add(&bad_uids).is_err());

        // Backing path outside /data/adb/aura/ or /data/vendor_de/aura/ is forbidden.
        let mut bad_backing = rule;
        bad_backing.rule_id = 44;
        bad_backing.backing_path = Some("/sdcard/otacerts.zip".into());
        assert!(mock.vfs_rule_add(&bad_backing).is_err());
    }
}
