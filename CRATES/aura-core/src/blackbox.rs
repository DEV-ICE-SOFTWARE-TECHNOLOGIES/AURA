//! AURA Blackbox Flight Recorder — Crash timeline correlator & zero-leak Privacy Scrubber.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub timestamp: String,
    pub category: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashTimeline {
    pub panic_signature: Option<String>,
    pub events: Vec<TimelineEvent>,
}

/// Correlates recent audit events with `pstore`/`last_kmsg` kernel panic markers.
pub fn build_crash_timeline(audit_lines: &[String], pstore_text: &str) -> CrashTimeline {
    let mut events = Vec::new();
    for line in audit_lines.iter().rev().take(8).rev() {
        events.push(TimelineEvent {
            timestamp: "audit".into(),
            category: "action".into(),
            summary: scrub_privacy(line),
        });
    }

    let panic_signature = pstore_text
        .lines()
        .find(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("kernel panic") || low.contains("unable to handle kernel")
        })
        .map(scrub_privacy);

    if let Some(ref sig) = panic_signature {
        events.push(TimelineEvent {
            timestamp: "pstore".into(),
            category: "panic".into(),
            summary: sig.clone(),
        });
    }

    CrashTimeline {
        panic_signature,
        events,
    }
}

/// Strictly deterministic privacy scrubber redacting IMEIs (15 digits), IPv4 (incl. `:port`),
/// MAC addresses, serial keys (`serial=`, `ro.serialno=`, `androidboot.serialno=`),
/// and `/data/user/<n>/` & `/data/media/<n>/` paths while preserving line breaks.
pub fn scrub_privacy(input: &str) -> String {
    let mut lines_out = Vec::new();
    for line in input.lines() {
        let mut out = String::with_capacity(line.len());
        for token in line.split_whitespace() {
            if !out.is_empty() {
                out.push(' ');
            }
            let clean =
                token.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '(' | '"' | '\''));
            let low = clean.to_ascii_lowercase();
            if is_imei(clean) {
                out.push_str("[REDACTED_IMEI]");
            } else if is_ipv4_or_hostport(clean) {
                out.push_str("[REDACTED_IP]");
            } else if is_mac(clean) {
                out.push_str("[REDACTED_MAC]");
            } else if clean.starts_with("/data/user/") {
                out.push_str("/data/user/[REDACTED]/");
            } else if clean.starts_with("/data/media/") {
                out.push_str("/data/media/[REDACTED]/");
            } else if clean.starts_with("/data/adb/aura/attest")
                || clean.starts_with("/data/adb/aura/su.key")
                || clean.contains("vault-keys.enc")
                || clean.contains("handoff.toml")
            {
                out.push_str("/data/adb/aura/[REDACTED_SECRET]");
            } else if let Some((k, v)) = clean.split_once('=') {
                let kl = k.to_ascii_lowercase();
                if kl == "serial"
                    || kl == "serialno"
                    || kl == "ro.serialno"
                    || kl == "androidboot.serialno"
                    || kl == "ro.boot.serialno"
                {
                    out.push_str(&format!("{k}=[REDACTED_SERIAL]"));
                } else if kl == "psk"
                    || kl == "sae_password"
                    || kl == "wifi_psk"
                    || kl == "passphrase"
                {
                    out.push_str(&format!("{k}=[REDACTED_SECRET]"));
                } else if kl == "imei" || is_imei(v) {
                    out.push_str(&format!("{k}=[REDACTED_IMEI]"));
                } else if kl == "ip" || is_ipv4_or_hostport(v) {
                    out.push_str(&format!("{k}=[REDACTED_IP]"));
                } else if kl == "mac" || is_mac(v) {
                    out.push_str(&format!("{k}=[REDACTED_MAC]"));
                } else {
                    out.push_str(token);
                }
            } else if low.starts_with("serial=") {
                out.push_str("serial=[REDACTED_SERIAL]");
            } else {
                out.push_str(token);
            }
        }
        lines_out.push(out);
    }
    lines_out.join("\n")
}

fn is_imei(s: &str) -> bool {
    s.len() == 15 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_ipv4_or_hostport(s: &str) -> bool {
    let host = match s.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => s,
    };
    is_ipv4(host)
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn format_bug_report_markdown(timeline: &CrashTimeline) -> String {
    let mut md = String::from("# AURA Blackbox Anonymized Crash Report\n\n");
    if let Some(ref sig) = timeline.panic_signature {
        md.push_str(&format!("**Panic Signature:** `{sig}`\n\n"));
    }
    md.push_str("## Timeline\n");
    for ev in &timeline.events {
        md.push_str(&format!(
            "- **[{}]** ({}): {}\n",
            ev.timestamp, ev.category, ev.summary
        ));
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_scrubber_redacts_imei_ip_mac_serial_and_user_paths() {
        let raw = "imei 356938035643809 ip 192.168.1.42 mac aa:bb:cc:dd:ee:ff serial=ZX98765 path /data/user/0/com.app/files\nandroidboot.serialno=ABCD1234 ip=10.0.0.9:8484 /data/media/0/DCIM/photo.jpg";
        let scrubbed = scrub_privacy(raw);
        assert!(scrubbed.contains('\n'));
        assert!(!scrubbed.contains("356938035643809"));
        assert!(!scrubbed.contains("192.168.1.42"));
        assert!(!scrubbed.contains("aa:bb:cc:dd:ee:ff"));
        assert!(!scrubbed.contains("ZX98765"));
        assert!(!scrubbed.contains("ABCD1234"));
        assert!(!scrubbed.contains("10.0.0.9"));
        assert!(!scrubbed.contains("/data/user/0/com.app"));
        assert!(!scrubbed.contains("/data/media/0/DCIM"));
        assert!(scrubbed.contains("[REDACTED_IMEI]"));
        assert!(scrubbed.contains("[REDACTED_IP]"));
        assert!(scrubbed.contains("[REDACTED_MAC]"));
        assert!(scrubbed.contains("[REDACTED_SERIAL]"));
    }

    #[test]
    fn builds_crash_timeline_and_markdown_report() {
        let audit = vec!["14:02 module mod_x updated".to_string()];
        let pstore = "Kernel panic - not syncing: fault at 10.0.0.5";
        let tl = build_crash_timeline(&audit, pstore);
        assert!(tl.panic_signature.is_some());
        let md = format_bug_report_markdown(&tl);
        assert!(md.contains("AURA Blackbox"));
        assert!(!md.contains("10.0.0.5"));
    }

    #[test]
    fn privacy_scrubber_redacts_attest_and_su_key_paths() {
        let raw = "leak /data/adb/aura/attest/keybox.pem and /data/adb/aura/su.key and key=/data/adb/aura/vault-keys.enc";
        let scrubbed = scrub_privacy(raw);
        assert!(!scrubbed.contains("keybox.pem"));
        assert!(!scrubbed.contains("su.key"));
        assert!(!scrubbed.contains("vault-keys.enc"));
        assert!(scrubbed.contains("[REDACTED_SECRET]"));
    }

    #[test]
    fn privacy_scrubber_redacts_wifi_psks_and_handoff_path() {
        let raw = "wifi psk=SuperSecretPass123 sae_password=MySaeValue wifi_psk=Other99 passphrase=vaultpw /metadata/aura/handoff.toml";
        let scrubbed = scrub_privacy(raw);
        assert!(!scrubbed.contains("SuperSecretPass123"));
        assert!(!scrubbed.contains("MySaeValue"));
        assert!(!scrubbed.contains("Other99"));
        assert!(!scrubbed.contains("vaultpw"));
        assert!(!scrubbed.contains("handoff.toml"));
        assert!(scrubbed.contains("psk=[REDACTED_SECRET]"));
        assert!(scrubbed.contains("sae_password=[REDACTED_SECRET]"));
        assert!(scrubbed.contains("wifi_psk=[REDACTED_SECRET]"));
        assert!(scrubbed.contains("passphrase=[REDACTED_SECRET]"));
    }
}
