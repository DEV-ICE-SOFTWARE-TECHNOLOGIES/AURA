//! Ed25519-signed Seamless Recovery handoff (`/metadata/aura/handoff.toml`),
//! strictly typed offline job queue (`/metadata/aura/queue.toml`),
//! monotonic anti-replay nonce counter, `Strict Mode` persistence, and
//! append-only synced Audit Log (`/data/adb/aura/audit.jsonl`).
//!
//! 100% OS-free and `wasm32-unknown-unknown`-compatible (file ops via `FsOps`).

use std::path::Path;

use aura_core::{AuditEntrySummary, KineticCheckpoint, RootFamily, SeamlessTier};
use aura_pkg::{sha256_hex, sign_ed25519, verify_ed25519};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::error::{RootError, RootResult};
use crate::superkey::ZeroizingSecret;
use crate::sys::FsOps;

pub const HANDOFF_SCHEMA_VERSION: u32 = 1;
pub const SEAMLESS_PRIVATE_KEY_PATH: &str = "/data/adb/aura/seamless.key";
pub const SEAMLESS_PUBLIC_KEY_PATH: &str = "/etc/aura/seamless.pub";
pub const SEAMLESS_NONCE_PATH: &str = "/data/adb/aura/seamless.nonce";
pub const SEAMLESS_HANDOFF_PATH: &str = "/metadata/aura/handoff.toml";
pub const SEAMLESS_QUEUE_PATH: &str = "/metadata/aura/queue.toml";
pub const SEAMLESS_STRICT_MODE_PATH: &str = "/data/adb/aura/strict_mode";
pub const AUDIT_LOG_PATH: &str = "/data/adb/aura/audit.jsonl";

/// Strictly typed offline operations allowed inside `/metadata/aura/queue.toml`
/// (zero arbitrary shell scripting permitted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OfflineJobKind {
    InstallModuleZip {
        zip_path: String,
        expected_sha256: String,
    },
    PatchBootSlot {
        method: RootFamily,
        target_slot: String,
        image_sha256: String,
    },
    RestoreSnapshot {
        snapshot_id: String,
    },
    SwitchActiveSlot {
        target_slot: String,
        try_once: bool,
    },
    DisableModule {
        module_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineJob {
    pub id: String,
    pub job: OfflineJobKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OfflineQueue {
    pub schema_version: u32,
    pub jobs: Vec<OfflineJob>,
}

fn validate_safe_path(label: &str, path: &str) -> RootResult<()> {
    if path.is_empty() || path.len() > 512 {
        return Err(RootError::Seamless(format!("{label} path length invalid")));
    }
    if !path.starts_with('/') {
        return Err(RootError::Seamless(format!(
            "{label} must be an absolute path: {path}"
        )));
    }
    if path.contains("..") {
        return Err(RootError::Seamless(format!(
            "{label} rejects path traversal (`..`): {path}"
        )));
    }
    if path.chars().any(|c| {
        matches!(
            c,
            ';' | '|' | '&' | '$' | '`' | '\n' | '\r' | '\0' | '<' | '>'
        )
    }) {
        return Err(RootError::Seamless(format!(
            "{label} contains forbidden shell metacharacter: {path}"
        )));
    }
    Ok(())
}

fn validate_safe_id(label: &str, id: &str) -> RootResult<()> {
    if id.is_empty() || id.len() > 96 {
        return Err(RootError::Seamless(format!("{label} length invalid")));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(RootError::Seamless(format!(
            "{label} must contain only [A-Za-z0-9._-]: {id}"
        )));
    }
    if id.contains("..") {
        return Err(RootError::Seamless(format!(
            "{label} must not contain `..`: {id}"
        )));
    }
    Ok(())
}

fn validate_sha256_hex(label: &str, digest: &str) -> RootResult<()> {
    let clean = digest.trim();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RootError::Seamless(format!(
            "{label} must be a 64-character hex SHA-256 digest"
        )));
    }
    Ok(())
}

fn validate_slot(slot: &str) -> RootResult<()> {
    if slot != "_a" && slot != "_b" {
        return Err(RootError::Seamless(format!(
            "invalid slot `{slot}` (expected `_a` or `_b`)"
        )));
    }
    Ok(())
}

impl OfflineQueue {
    pub fn new(jobs: Vec<OfflineJob>) -> Self {
        Self {
            schema_version: HANDOFF_SCHEMA_VERSION,
            jobs,
        }
    }

    pub fn validate(&self) -> RootResult<()> {
        if self.schema_version != HANDOFF_SCHEMA_VERSION {
            return Err(RootError::Seamless(format!(
                "unsupported queue schema version {} (expected {HANDOFF_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        for entry in &self.jobs {
            validate_safe_id("job.id", &entry.id)?;
            match &entry.job {
                OfflineJobKind::InstallModuleZip {
                    zip_path,
                    expected_sha256,
                } => {
                    validate_safe_path("zip_path", zip_path)?;
                    validate_sha256_hex("expected_sha256", expected_sha256)?;
                }
                OfflineJobKind::PatchBootSlot {
                    target_slot,
                    image_sha256,
                    ..
                } => {
                    validate_slot(target_slot)?;
                    validate_sha256_hex("image_sha256", image_sha256)?;
                }
                OfflineJobKind::RestoreSnapshot { snapshot_id } => {
                    validate_safe_id("snapshot_id", snapshot_id)?;
                }
                OfflineJobKind::SwitchActiveSlot { target_slot, .. } => {
                    validate_slot(target_slot)?;
                }
                OfflineJobKind::DisableModule { module_id } => {
                    validate_safe_id("module_id", module_id)?;
                }
            }
        }
        Ok(())
    }
}

/// Security mode for ephemeral Wi-Fi handoff credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WifiSecurityKind {
    Open,
    Wpa2Psk,
    Wpa3Sae,
    #[default]
    Wpa2Wpa3,
}

impl WifiSecurityKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Wpa2Psk => "wpa2_psk",
            Self::Wpa3Sae => "wpa3_sae",
            Self::Wpa2Wpa3 => "wpa2_wpa3",
        }
    }
}

/// Serialized `[wifi_ephemeral]` block inside `/metadata/aura/handoff.toml`.
/// `Debug` strictly redacts `psk`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralWifiTicket {
    pub ssid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
    #[serde(default)]
    pub security: WifiSecurityKind,
}

impl std::fmt::Debug for EphemeralWifiTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralWifiTicket")
            .field("ssid", &self.ssid)
            .field("psk", &self.psk.as_ref().map(|_| "[REDACTED]"))
            .field("security", &self.security)
            .finish()
    }
}

impl EphemeralWifiTicket {
    /// Domain-separated SHA-256 covered by the Ed25519 handoff signature.
    pub fn canonical_sha256(&self) -> String {
        let mut buf = Vec::with_capacity(64 + self.ssid.len());
        buf.extend_from_slice(b"AURA-WIFI-EPHEMERAL-V1\0");
        buf.extend_from_slice(self.ssid.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.security.as_str().as_bytes());
        buf.push(0);
        if let Some(ref psk) = self.psk {
            buf.extend_from_slice(psk.as_bytes());
        }
        sha256_hex(&buf)
    }

    pub fn validate(&self) -> RootResult<()> {
        if self.ssid.is_empty() || self.ssid.len() > 32 {
            return Err(RootError::Seamless(
                "wifi_ephemeral.ssid must be 1..=32 bytes".into(),
            ));
        }
        if self
            .ssid
            .bytes()
            .any(|b| b == 0 || b == b'\n' || b == b'\r')
        {
            return Err(RootError::Seamless(
                "wifi_ephemeral.ssid contains control characters".into(),
            ));
        }
        if self.security != WifiSecurityKind::Open {
            let psk = self.psk.as_deref().unwrap_or("");
            if psk.len() < 8 || psk.len() > 64 {
                return Err(RootError::Seamless(
                    "wifi_ephemeral.psk must be 8..=64 bytes for secured networks".into(),
                ));
            }
            if psk.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
                return Err(RootError::Seamless(
                    "wifi_ephemeral.psk contains control characters".into(),
                ));
            }
        }
        Ok(())
    }

    /// Moves any secret PSK into a `ZeroizingSecret` and wipes the source `String` buffer.
    pub fn into_credentials(mut self) -> EphemeralWifiCredentials {
        let psk = self.psk.take().map(ZeroizingSecret::from_string);
        EphemeralWifiCredentials {
            ssid: self.ssid,
            psk,
            security: self.security,
        }
    }
}

/// Verified in-memory ephemeral Wi-Fi credentials with `ZeroizingSecret` PSK.
pub struct EphemeralWifiCredentials {
    pub ssid: String,
    pub psk: Option<ZeroizingSecret>,
    pub security: WifiSecurityKind,
}

impl std::fmt::Debug for EphemeralWifiCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralWifiCredentials")
            .field("ssid", &self.ssid)
            .field("psk", &self.psk.as_ref().map(|_| "[REDACTED]"))
            .field("security", &self.security)
            .finish()
    }
}

/// Overwrites an ephemeral handoff file with zeros, syncs, and removes it.
pub fn wipe_ephemeral_handoff_file(sys: &dyn FsOps, path: &Path) {
    if let Ok(existing) = sys.read_to_string(path) {
        let zeros = "0".repeat(existing.len().max(64));
        let _ = sys.write_string(path, &zeros);
        let _ = sys.sync_file(path);
    }
    let _ = sys.remove_file(path);
}

/// Unsigned canonical payload covered by the Ed25519 handoff signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffPayload {
    pub schema_version: u32,
    pub nonce: u64,
    pub created_at_s: u64,
    pub target_tier: SeamlessTier,
    pub strict_mode: bool,
    pub queue_sha256: String,
    pub checkpoint: KineticCheckpoint,
    #[serde(default)]
    pub confirm_token_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_ephemeral_sha256: Option<String>,
}

impl HandoffPayload {
    /// Deterministic domain-separated canonical byte representation signed by Ed25519.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let confirm = self.confirm_token_digest.as_deref().unwrap_or("none");
        let mut s = format!(
            "AURA-SEAMLESS-HANDOFF-V1\nschema={}\nnonce={}\ncreated_at_s={}\ntier={}\nstrict={}\nqueue_sha256={}\nchapter={}\nt_phase_ms={}\nchapter_offset={}\ncp_nonce={}\nconfirm={}\n",
            self.schema_version,
            self.nonce,
            self.created_at_s,
            self.target_tier.slug(),
            self.strict_mode,
            self.queue_sha256.to_ascii_lowercase(),
            self.checkpoint.chapter_id,
            self.checkpoint.t_phase_ms,
            self.checkpoint.chapter_offset,
            self.checkpoint.nonce,
            confirm,
        );
        if let Some(ref wifi_sha) = self.wifi_ephemeral_sha256 {
            s.push_str(&format!(
                "wifi_ephemeral_sha256={}\n",
                wifi_sha.to_ascii_lowercase()
            ));
        }
        s.into_bytes()
    }
}

/// Persisted TOML envelope stored at `/metadata/aura/handoff.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHandoff {
    pub payload: HandoffPayload,
    pub pubkey_hex: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_ephemeral: Option<EphemeralWifiTicket>,
}

/// Generates a fresh Ed25519 keypair using the OS CSPRNG (`(ZeroizingSecret seed_hex, pubkey_hex)`).
#[cfg(unix)]
pub fn generate_seamless_keypair_hex() -> RootResult<(ZeroizingSecret, String)> {
    let mut seed = [0u8; 32];
    crate::superkey::fill_os_random(&mut seed)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let seed_hex = hex::encode(seed);
    // Zero local stack copy before returning ZeroizingSecret
    seed.fill(0);
    Ok((ZeroizingSecret::from_string(seed_hex), pubkey_hex))
}

#[cfg(not(unix))]
pub fn generate_seamless_keypair_hex() -> RootResult<(ZeroizingSecret, String)> {
    // Deterministic fallback only if called outside Unix; real devices use Linux `/dev/urandom`.
    let mut seed = [0u8; 32];
    #[cfg(not(target_arch = "wasm32"))]
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let bytes = now.to_le_bytes();
        for (i, slot) in seed.iter_mut().enumerate() {
            *slot = bytes[i % bytes.len()] ^ (i as u8).wrapping_mul(37);
        }
    }
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let seed_hex = hex::encode(seed);
    seed.fill(0);
    Ok((ZeroizingSecret::from_string(seed_hex), pubkey_hex))
}

/// Ensures an Ed25519 keypair exists (`priv_path` mode `0600`, `pub_path` mode `0644`).
/// Returns the pinned public key hex string.
pub fn ensure_seamless_keypair(
    sys: &dyn FsOps,
    priv_path: &Path,
    pub_path: &Path,
) -> RootResult<String> {
    if sys.is_file(priv_path) && sys.is_file(pub_path) {
        let existing_pub = sys.read_to_string(pub_path)?.trim().to_ascii_lowercase();
        validate_sha256_hex("seamless.pub", &existing_pub)?;
        return Ok(existing_pub);
    }
    let (seed_hex, pubkey_hex) = generate_seamless_keypair_hex()?;
    sys.write_string(priv_path, seed_hex.as_str()?)?;
    sys.set_permissions_mode(priv_path, 0o600)?;
    sys.sync_file(priv_path)?;

    sys.write_string(pub_path, &format!("{pubkey_hex}\n"))?;
    sys.set_permissions_mode(pub_path, 0o644)?;
    sys.sync_file(pub_path)?;
    Ok(pubkey_hex)
}

pub fn read_nonce_counter(sys: &dyn FsOps, path: &Path) -> u64 {
    sys.read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

pub fn write_nonce_counter(sys: &dyn FsOps, path: &Path, nonce: u64) -> RootResult<()> {
    sys.write_string(path, &format!("{nonce}\n"))?;
    sys.set_permissions_mode(path, 0o600)?;
    sys.sync_file(path)?;
    Ok(())
}

pub fn read_strict_mode(sys: &dyn FsOps, path: &Path) -> bool {
    sys.read_to_string(path)
        .ok()
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"))
        .unwrap_or(false)
}

pub fn write_strict_mode(sys: &dyn FsOps, path: &Path, enabled: bool) -> RootResult<()> {
    sys.write_string(path, if enabled { "1\n" } else { "0\n" })?;
    sys.set_permissions_mode(path, 0o600)?;
    sys.sync_file(path)?;
    Ok(())
}

/// Counts valid queued offline jobs in `/metadata/aura/queue.toml` (0 if missing/unparseable).
pub fn count_pending_offline_jobs(sys: &dyn FsOps, queue_path: &Path) -> usize {
    sys.read_to_string(queue_path)
        .ok()
        .and_then(|raw| toml::from_str::<OfflineQueue>(&raw).ok())
        .map_or(0, |q| q.jobs.len())
}

#[allow(clippy::too_many_arguments)]
/// Validates `queue`, increments the monotonic anti-replay nonce, writes `queue.toml`,
/// signs the canonical `HandoffPayload` with Ed25519, and persists `handoff.toml`.
pub fn create_signed_handoff(
    sys: &dyn FsOps,
    priv_key_path: &Path,
    nonce_path: &Path,
    handoff_path: &Path,
    queue_path: &Path,
    target_tier: SeamlessTier,
    strict_mode: bool,
    created_at_s: u64,
    checkpoint: KineticCheckpoint,
    queue: &OfflineQueue,
    confirm_token_digest: Option<String>,
) -> RootResult<SignedHandoff> {
    create_signed_handoff_with_wifi(
        sys,
        priv_key_path,
        nonce_path,
        handoff_path,
        queue_path,
        target_tier,
        strict_mode,
        created_at_s,
        checkpoint,
        queue,
        confirm_token_digest,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
/// Same as [`create_signed_handoff`] with an optional signed `[wifi_ephemeral]` block.
pub fn create_signed_handoff_with_wifi(
    sys: &dyn FsOps,
    priv_key_path: &Path,
    nonce_path: &Path,
    handoff_path: &Path,
    queue_path: &Path,
    target_tier: SeamlessTier,
    strict_mode: bool,
    created_at_s: u64,
    mut checkpoint: KineticCheckpoint,
    queue: &OfflineQueue,
    confirm_token_digest: Option<String>,
    wifi_ephemeral: Option<EphemeralWifiTicket>,
) -> RootResult<SignedHandoff> {
    queue.validate()?;
    if let Some(ref wifi) = wifi_ephemeral {
        wifi.validate()?;
    }
    let effective_tier = if strict_mode && target_tier == SeamlessTier::RamSoftRecovery {
        SeamlessTier::NativeRecovery
    } else {
        target_tier
    };

    let seed_raw = sys.read_to_string(priv_key_path)?;
    let secret = ZeroizingSecret::from_string(seed_raw.trim().to_string());

    let next_nonce = read_nonce_counter(sys, nonce_path).saturating_add(1);
    checkpoint.target_tier = effective_tier;
    checkpoint.nonce = next_nonce;

    let queue_toml = toml::to_string_pretty(queue)
        .map_err(|e| RootError::Seamless(format!("failed serializing queue.toml: {e}")))?;
    let queue_sha256 = sha256_hex(queue_toml.as_bytes());
    let wifi_ephemeral_sha256 = wifi_ephemeral
        .as_ref()
        .map(EphemeralWifiTicket::canonical_sha256);

    let payload = HandoffPayload {
        schema_version: HANDOFF_SCHEMA_VERSION,
        nonce: next_nonce,
        created_at_s,
        target_tier: effective_tier,
        strict_mode,
        queue_sha256,
        checkpoint,
        confirm_token_digest,
        wifi_ephemeral_sha256,
    };

    let canonical = payload.canonical_signing_bytes();
    let (pubkey_hex, signature_hex) = sign_ed25519(&canonical, secret.as_str()?)?;
    let signed = SignedHandoff {
        payload,
        pubkey_hex,
        signature_hex,
        wifi_ephemeral,
    };

    let handoff_toml = toml::to_string_pretty(&signed)
        .map_err(|e| RootError::Seamless(format!("failed serializing handoff.toml: {e}")))?;

    sys.write_string(queue_path, &queue_toml)?;
    sys.set_permissions_mode(queue_path, 0o600)?;
    sys.sync_file(queue_path)?;

    sys.write_string(handoff_path, &handoff_toml)?;
    sys.set_permissions_mode(handoff_path, 0o600)?;
    sys.sync_file(handoff_path)?;

    write_nonce_counter(sys, nonce_path, next_nonce)?;
    Ok(signed)
}

/// Validates that `payload.wifi_ephemeral_sha256` strictly matches the optional `[wifi_ephemeral]` block.
pub fn verify_wifi_ephemeral_binding(
    payload: &HandoffPayload,
    wifi: Option<&EphemeralWifiTicket>,
) -> RootResult<()> {
    match (&payload.wifi_ephemeral_sha256, wifi) {
        (None, None) => Ok(()),
        (Some(expected), Some(ticket)) => {
            ticket.validate()?;
            let actual = ticket.canonical_sha256();
            if actual != expected.trim().to_ascii_lowercase() {
                return Err(RootError::ArtifactVerificationFailed(
                    "wifi_ephemeral SHA-256 mismatch".into(),
                ));
            }
            Ok(())
        }
        (Some(_), None) => Err(RootError::ArtifactVerificationFailed(
            "handoff declares wifi_ephemeral_sha256 but [wifi_ephemeral] block is missing".into(),
        )),
        (None, Some(_)) => Err(RootError::ArtifactVerificationFailed(
            "unsigned [wifi_ephemeral] block rejected".into(),
        )),
    }
}

/// Verifies `handoff.toml` and `queue.toml` against the pinned Ed25519 public key and
/// anti-replay nonce counter, then **immediately deletes both files** on success.
pub fn verify_and_consume_handoff(
    sys: &dyn FsOps,
    pub_key_path: &Path,
    seen_nonce_path: &Path,
    handoff_path: &Path,
    queue_path: &Path,
) -> RootResult<(HandoffPayload, OfflineQueue)> {
    let (payload, queue, _) = verify_and_consume_handoff_with_wifi(
        sys,
        pub_key_path,
        seen_nonce_path,
        handoff_path,
        queue_path,
    )?;
    Ok((payload, queue))
}

/// Verifies `handoff.toml`, `queue.toml`, and any signed `[wifi_ephemeral]` block, moving
/// any PSK into `ZeroizingSecret` and wiping `handoff.toml` from disk immediately.
pub fn verify_and_consume_handoff_with_wifi(
    sys: &dyn FsOps,
    pub_key_path: &Path,
    seen_nonce_path: &Path,
    handoff_path: &Path,
    queue_path: &Path,
) -> RootResult<(
    HandoffPayload,
    OfflineQueue,
    Option<EphemeralWifiCredentials>,
)> {
    let pinned_pub = sys
        .read_to_string(pub_key_path)?
        .trim()
        .to_ascii_lowercase();
    validate_sha256_hex("seamless.pub", &pinned_pub)?;

    let handoff_raw = sys.read_to_string(handoff_path)?;
    let signed: SignedHandoff = toml::from_str(&handoff_raw)
        .map_err(|e| RootError::Seamless(format!("invalid handoff.toml: {e}")))?;

    if signed.payload.schema_version != HANDOFF_SCHEMA_VERSION {
        return Err(RootError::Seamless(format!(
            "unsupported handoff schema version {}",
            signed.payload.schema_version
        )));
    }

    if signed.pubkey_hex.trim().to_ascii_lowercase() != pinned_pub {
        return Err(RootError::PermissionDenied(
            "handoff public key does not match pinned /etc/aura/seamless.pub".into(),
        ));
    }

    let canonical = signed.payload.canonical_signing_bytes();
    verify_ed25519(&canonical, &pinned_pub, &signed.signature_hex)?;
    verify_wifi_ephemeral_binding(&signed.payload, signed.wifi_ephemeral.as_ref())?;

    let last_seen = read_nonce_counter(sys, seen_nonce_path);
    if signed.payload.nonce <= last_seen {
        return Err(RootError::PermissionDenied(format!(
            "handoff replay rejected (nonce {} <= last_seen {last_seen})",
            signed.payload.nonce
        )));
    }

    let queue_raw = sys.read_to_string(queue_path)?;
    let actual_queue_sha = sha256_hex(queue_raw.as_bytes());
    if actual_queue_sha != signed.payload.queue_sha256.trim().to_ascii_lowercase() {
        return Err(RootError::ArtifactVerificationFailed(format!(
            "queue.toml SHA-256 mismatch (expected {}, got {actual_queue_sha})",
            signed.payload.queue_sha256
        )));
    }

    let queue: OfflineQueue = toml::from_str(&queue_raw)
        .map_err(|e| RootError::Seamless(format!("invalid queue.toml: {e}")))?;
    queue.validate()?;

    let wifi_creds = signed
        .wifi_ephemeral
        .map(EphemeralWifiTicket::into_credentials);

    // Commit anti-replay counter BEFORE securely wiping one-time handoff artifacts.
    write_nonce_counter(sys, seen_nonce_path, signed.payload.nonce)?;
    wipe_ephemeral_handoff_file(sys, handoff_path);
    let _ = sys.remove_file(queue_path);

    Ok((signed.payload, queue, wifi_creds))
}

/// Structured audit event categories written to `/data/adb/aura/audit.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    StrictModeChanged,
    HandoffCreated,
    HandoffVerified,
    HandoffRejected,
    SeamlessTransition,
    HardwareKillSwitch,
    SnapshotRestored,
    TakeoverExecuted,
    WebUiChanged,
    SoftRebootTriggered,
}

impl AuditEventKind {
    pub fn slug(self) -> &'static str {
        match self {
            Self::StrictModeChanged => "strict_mode_changed",
            Self::HandoffCreated => "handoff_created",
            Self::HandoffVerified => "handoff_verified",
            Self::HandoffRejected => "handoff_rejected",
            Self::SeamlessTransition => "seamless_transition",
            Self::HardwareKillSwitch => "hardware_kill_switch",
            Self::SnapshotRestored => "snapshot_restored",
            Self::TakeoverExecuted => "takeover_executed",
            Self::WebUiChanged => "webui_changed",
            Self::SoftRebootTriggered => "soft_reboot_triggered",
        }
    }
}

/// Single JSONL record in `/data/adb/aura/audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp_s: u64,
    pub event: AuditEventKind,
    pub tier: String,
    pub outcome: String,
    pub detail: String,
}

impl AuditEntry {
    pub fn to_summary(&self) -> AuditEntrySummary {
        AuditEntrySummary {
            timestamp_s: self.timestamp_s,
            event: self.event.slug().into(),
            tier: self.tier.clone(),
            outcome: self.outcome.clone(),
            detail: self.detail.clone(),
        }
    }
}

/// Appends one JSONL record to `path` with mode `0600` and calls `sync_data()`.
pub fn append_audit_entry(sys: &dyn FsOps, path: &Path, entry: &AuditEntry) -> RootResult<()> {
    let line = serde_json::to_string(entry)?;
    sys.append_line_synced(path, &line)?;
    let _ = sys.set_permissions_mode(path, 0o600);
    Ok(())
}

/// Reads the most recent `limit` audit entries (newest first).
pub fn read_audit_entries(sys: &dyn FsOps, path: &Path, limit: usize) -> Vec<AuditEntry> {
    let Ok(raw) = sys.read_to_string(path) else {
        return Vec::new();
    };
    let mut entries: Vec<AuditEntry> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<AuditEntry>(l).ok())
        .collect();
    entries.reverse();
    if limit > 0 && entries.len() > limit {
        entries.truncate(limit);
    }
    entries
}

pub fn read_audit_summaries(sys: &dyn FsOps, path: &Path, limit: usize) -> Vec<AuditEntrySummary> {
    read_audit_entries(sys, path, limit)
        .into_iter()
        .map(|e| e.to_summary())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::MockSys;

    fn sample_queue() -> OfflineQueue {
        OfflineQueue::new(vec![
            OfflineJob {
                id: "job-01".into(),
                job: OfflineJobKind::DisableModule {
                    module_id: "sample_mod".into(),
                },
            },
            OfflineJob {
                id: "job-02".into(),
                job: OfflineJobKind::SwitchActiveSlot {
                    target_slot: "_b".into(),
                    try_once: true,
                },
            },
        ])
    }

    fn sample_checkpoint() -> KineticCheckpoint {
        KineticCheckpoint {
            chapter_id: 2,
            t_phase_ms: 5120,
            chapter_offset: 1,
            target_tier: SeamlessTier::NativeRecovery,
            nonce: 0,
        }
    }

    #[test]
    fn ed25519_handoff_sign_verify_consume_and_block_replay() {
        let sys = MockSys::new();
        let priv_p = Path::new(SEAMLESS_PRIVATE_KEY_PATH);
        let pub_p = Path::new(SEAMLESS_PUBLIC_KEY_PATH);
        let nonce_p = Path::new(SEAMLESS_NONCE_PATH);
        let rec_nonce_p = Path::new("/metadata/aura/seen.nonce");
        let ho_p = Path::new(SEAMLESS_HANDOFF_PATH);
        let q_p = Path::new(SEAMLESS_QUEUE_PATH);

        let pub_hex = ensure_seamless_keypair(&sys, priv_p, pub_p).unwrap();
        assert_eq!(pub_hex.len(), 64);
        assert_eq!(sys.get_permissions_mode(priv_p).unwrap(), 0o600);

        let q = sample_queue();
        let signed = create_signed_handoff(
            &sys,
            priv_p,
            nonce_p,
            ho_p,
            q_p,
            SeamlessTier::NativeRecovery,
            true,
            1_766_188_999,
            sample_checkpoint(),
            &q,
            Some("deadbeef".repeat(8)),
        )
        .unwrap();
        assert_eq!(signed.payload.nonce, 1);

        // Save copies to test replay after consumption
        let ho_copy = sys.read_to_string(ho_p).unwrap();
        let q_copy = sys.read_to_string(q_p).unwrap();

        let (verified_payload, verified_queue) =
            verify_and_consume_handoff(&sys, pub_p, rec_nonce_p, ho_p, q_p).unwrap();
        assert_eq!(verified_payload.nonce, 1);
        assert_eq!(verified_payload.checkpoint.chapter_id, 2);
        assert_eq!(verified_queue, q);

        // One-time deletion check
        assert!(!sys.is_file(ho_p));
        assert!(!sys.is_file(q_p));

        // Replay attack using identical files MUST fail!
        sys.write_string(ho_p, &ho_copy).unwrap();
        sys.write_string(q_p, &q_copy).unwrap();
        let err = verify_and_consume_handoff(&sys, pub_p, rec_nonce_p, ho_p, q_p).unwrap_err();
        assert!(err.to_string().contains("replay rejected"));
    }

    #[test]
    fn tampered_handoff_or_queue_or_unpinned_key_is_rejected() {
        let sys = MockSys::new();
        let priv_p = Path::new(SEAMLESS_PRIVATE_KEY_PATH);
        let pub_p = Path::new(SEAMLESS_PUBLIC_KEY_PATH);
        let nonce_p = Path::new(SEAMLESS_NONCE_PATH);
        let rec_nonce_p = Path::new("/metadata/aura/seen.nonce");
        let ho_p = Path::new(SEAMLESS_HANDOFF_PATH);
        let q_p = Path::new(SEAMLESS_QUEUE_PATH);

        ensure_seamless_keypair(&sys, priv_p, pub_p).unwrap();
        let q = sample_queue();
        create_signed_handoff(
            &sys,
            priv_p,
            nonce_p,
            ho_p,
            q_p,
            SeamlessTier::NativeRecovery,
            false,
            1_766_189_000,
            sample_checkpoint(),
            &q,
            None,
        )
        .unwrap();

        let orig_ho = sys.read_to_string(ho_p).unwrap();
        let orig_q = sys.read_to_string(q_p).unwrap();

        // 1. Tamper queue.toml
        sys.write_string(q_p, &orig_q.replace("sample_mod", "evil_mod"))
            .unwrap();
        assert!(verify_and_consume_handoff(&sys, pub_p, rec_nonce_p, ho_p, q_p).is_err());

        // 2. Restore queue, tamper handoff payload
        sys.write_string(q_p, &orig_q).unwrap();
        sys.write_string(ho_p, &orig_ho.replace("chapter_id = 2", "chapter_id = 7"))
            .unwrap();
        assert!(verify_and_consume_handoff(&sys, pub_p, rec_nonce_p, ho_p, q_p).is_err());

        // 3. Restore handoff, swap pinned public key to attacker's key
        sys.write_string(ho_p, &orig_ho).unwrap();
        sys.write_string(pub_p, &format!("{}\n", "ab".repeat(32)))
            .unwrap();
        assert!(verify_and_consume_handoff(&sys, pub_p, rec_nonce_p, ho_p, q_p).is_err());
    }

    #[test]
    fn offline_queue_rejects_shell_injection_and_path_traversal() {
        let bad_traversal = OfflineQueue::new(vec![OfflineJob {
            id: "bad1".into(),
            job: OfflineJobKind::InstallModuleZip {
                zip_path: "/sdcard/../etc/passwd".into(),
                expected_sha256: "aa".repeat(32),
            },
        }]);
        assert!(bad_traversal.validate().is_err());

        let bad_shell = OfflineQueue::new(vec![OfflineJob {
            id: "bad2".into(),
            job: OfflineJobKind::InstallModuleZip {
                zip_path: "/sdcard/mod.zip; rm -rf /".into(),
                expected_sha256: "aa".repeat(32),
            },
        }]);
        assert!(bad_shell.validate().is_err());

        let bad_slot = OfflineQueue::new(vec![OfflineJob {
            id: "bad3".into(),
            job: OfflineJobKind::SwitchActiveSlot {
                target_slot: "_c".into(),
                try_once: false,
            },
        }]);
        assert!(bad_slot.validate().is_err());
    }

    #[test]
    fn audit_log_appends_and_returns_newest_first() {
        let sys = MockSys::new();
        let path = Path::new(AUDIT_LOG_PATH);
        append_audit_entry(
            &sys,
            path,
            &AuditEntry {
                timestamp_s: 100,
                event: AuditEventKind::StrictModeChanged,
                tier: "live_ab".into(),
                outcome: "ok".into(),
                detail: "strict_mode=true".into(),
            },
        )
        .unwrap();
        append_audit_entry(
            &sys,
            path,
            &AuditEntry {
                timestamp_s: 200,
                event: AuditEventKind::HandoffCreated,
                tier: "native_recovery".into(),
                outcome: "ok".into(),
                detail: "nonce=1".into(),
            },
        )
        .unwrap();

        let entries = read_audit_entries(&sys, path, 10);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].timestamp_s, 200);
        assert_eq!(entries[1].timestamp_s, 100);
        assert_eq!(sys.get_permissions_mode(path).unwrap(), 0o600);
    }
}
