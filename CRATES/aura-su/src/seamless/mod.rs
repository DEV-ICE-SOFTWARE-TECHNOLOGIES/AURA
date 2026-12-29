//! AURA Seamless & Zero-Trust handoff, typed offline queue, anti-replay, and audit log.

pub mod handoff;

pub use handoff::{
    AUDIT_LOG_PATH, AuditEntry, AuditEventKind, EphemeralWifiCredentials, EphemeralWifiTicket,
    HANDOFF_SCHEMA_VERSION, HandoffPayload, OfflineJob, OfflineJobKind, OfflineQueue,
    SEAMLESS_HANDOFF_PATH, SEAMLESS_NONCE_PATH, SEAMLESS_PRIVATE_KEY_PATH,
    SEAMLESS_PUBLIC_KEY_PATH, SEAMLESS_QUEUE_PATH, SEAMLESS_STRICT_MODE_PATH, SignedHandoff,
    WifiSecurityKind, append_audit_entry, count_pending_offline_jobs, create_signed_handoff,
    create_signed_handoff_with_wifi, ensure_seamless_keypair, generate_seamless_keypair_hex,
    read_audit_entries, read_audit_summaries, read_nonce_counter, read_strict_mode,
    verify_and_consume_handoff, verify_and_consume_handoff_with_wifi,
    verify_wifi_ephemeral_binding, wipe_ephemeral_handoff_file, write_nonce_counter,
    write_strict_mode,
};
