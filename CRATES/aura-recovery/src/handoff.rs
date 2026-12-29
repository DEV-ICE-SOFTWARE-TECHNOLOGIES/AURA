//! OS-free Ed25519 handoff verification & consumption for `/metadata/aura/handoff.toml`
//! and `/metadata/aura/queue.toml`. Reuses `CRATES/aura-su`'s canonical schema and verifier.

#![forbid(unsafe_code)]

use std::path::Path;

use aura_pkg::{sha256_hex, verify_ed25519};
use aura_su::FsOps;
pub use aura_su::seamless::{
    EphemeralWifiCredentials, EphemeralWifiTicket, HANDOFF_SCHEMA_VERSION, HandoffPayload,
    OfflineQueue, SEAMLESS_HANDOFF_PATH, SEAMLESS_NONCE_PATH, SEAMLESS_PUBLIC_KEY_PATH,
    SEAMLESS_QUEUE_PATH, SignedHandoff, WifiSecurityKind, verify_and_consume_handoff,
    verify_and_consume_handoff_with_wifi, verify_wifi_ephemeral_binding,
    wipe_ephemeral_handoff_file,
};

use crate::converter::{RecoveryError, RecoveryResult};

/// Validated handoff payload + offline job queue + optional ephemeral Wi-Fi ticket.
#[derive(Debug)]
pub struct VerifiedHandoff {
    pub payload: HandoffPayload,
    pub queue: OfflineQueue,
    pub wifi_ephemeral: Option<EphemeralWifiCredentials>,
}

/// Pure OS-free Ed25519 + SHA-256 + anti-replay nonce verifier for `/metadata/aura/handoff.toml`
/// and `/metadata/aura/queue.toml`.
pub fn verify_handoff_bytes(
    pinned_pub_hex: &str,
    handoff_toml: &str,
    queue_toml: &str,
    last_seen_nonce: u64,
) -> RecoveryResult<VerifiedHandoff> {
    let pinned = pinned_pub_hex.trim().to_ascii_lowercase();
    if pinned.len() != 64 || !pinned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RecoveryError::InvalidPublicKey(
            "pinned seamless.pub must be 64-character hex".into(),
        ));
    }

    let signed: SignedHandoff = toml::from_str(handoff_toml)
        .map_err(|e| RecoveryError::Serde(format!("invalid handoff.toml: {e}")))?;

    if signed.payload.schema_version != HANDOFF_SCHEMA_VERSION {
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "unsupported handoff schema version {}",
            signed.payload.schema_version
        )));
    }
    if signed.pubkey_hex.trim().to_ascii_lowercase() != pinned {
        return Err(RecoveryError::Root(aura_su::RootError::PermissionDenied(
            "handoff public key does not match pinned /etc/aura/seamless.pub".into(),
        )));
    }

    let canonical = signed.payload.canonical_signing_bytes();
    verify_ed25519(&canonical, &pinned, &signed.signature_hex).map_err(|e| {
        RecoveryError::Root(aura_su::RootError::PermissionDenied(format!(
            "ed25519 handoff verify failed: {e}"
        )))
    })?;
    verify_wifi_ephemeral_binding(&signed.payload, signed.wifi_ephemeral.as_ref())?;

    if signed.payload.nonce <= last_seen_nonce {
        return Err(RecoveryError::Root(aura_su::RootError::PermissionDenied(
            format!(
                "handoff replay rejected (nonce {} <= last_seen {last_seen_nonce})",
                signed.payload.nonce
            ),
        )));
    }

    let actual_queue_sha = sha256_hex(queue_toml.as_bytes());
    if actual_queue_sha != signed.payload.queue_sha256.trim().to_ascii_lowercase() {
        return Err(RecoveryError::Root(
            aura_su::RootError::ArtifactVerificationFailed(format!(
                "queue.toml SHA-256 mismatch (expected {}, got {actual_queue_sha})",
                signed.payload.queue_sha256
            )),
        ));
    }

    let queue: OfflineQueue = toml::from_str(queue_toml)
        .map_err(|e| RecoveryError::Serde(format!("invalid queue.toml: {e}")))?;
    queue.validate()?;

    let wifi_ephemeral = signed
        .wifi_ephemeral
        .map(EphemeralWifiTicket::into_credentials);

    Ok(VerifiedHandoff {
        payload: signed.payload,
        queue,
        wifi_ephemeral,
    })
}

/// Verifies and immediately consumes `/metadata/aura/handoff.toml` and `queue.toml` via `FsOps`.
pub fn consume_recovery_handoff(
    fs: &dyn FsOps,
    pub_key_path: &Path,
    seen_nonce_path: &Path,
    handoff_path: &Path,
    queue_path: &Path,
) -> RecoveryResult<VerifiedHandoff> {
    let (payload, queue, wifi_ephemeral) = verify_and_consume_handoff_with_wifi(
        fs,
        pub_key_path,
        seen_nonce_path,
        handoff_path,
        queue_path,
    )?;
    Ok(VerifiedHandoff {
        payload,
        queue,
        wifi_ephemeral,
    })
}
