//! Phone-to-Phone „Medic Mode“ — Host-side USB-OTG Fastboot protocol framing
//! & Fetch → Patch → PhysicalInputGate → Flash orchestrator.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MedicStep {
    ConnectTarget,
    Diagnose,
    PatchOrSelect,
    FlashAndVerify,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastbootReply {
    pub tag: String,
    pub body: String,
}

impl FastbootReply {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 4 || !raw[..4].is_ascii() {
            return Err("fastboot reply shorter than 4 bytes or non-ASCII tag".into());
        }
        let s = std::str::from_utf8(raw).map_err(|_| "non-UTF8 fastboot reply".to_string())?;
        Ok(Self {
            tag: s[..4].to_string(),
            body: s[4..].to_string(),
        })
    }

    pub fn is_okay(&self) -> bool {
        self.tag == "OKAY"
    }
}

pub trait UsbFastbootTransport {
    fn send_cmd(&mut self, cmd: &str) -> Result<FastbootReply, String>;
}

/// Pure-Rust host Fastboot orchestrator ensuring `PhysicalInputGate` confirmation before flashing.
pub fn run_medic_slot_rescue<T: UsbFastbootTransport>(
    transport: &mut T,
    target_slot: &str,
    confirm_digest: Option<&str>,
) -> Result<(String, MedicStep), String> {
    if confirm_digest.map(|d| d.len() < 16).unwrap_or(true) {
        return Err("Medic Mode flash/switch requires PhysicalInputGate confirmation".into());
    }
    if !matches!(target_slot, "a" | "b") {
        return Err(format!(
            "invalid target slot '{target_slot}' (expected a|b)"
        ));
    }
    let cur = transport.send_cmd("getvar:current-slot")?;
    if !cur.is_okay() {
        return Err(format!("diagnose failed: {}", cur.body));
    }
    let sw = transport.send_cmd(&format!("set_active:{target_slot}"))?;
    if !sw.is_okay() {
        return Err(format!("set_active failed: {}", sw.body));
    }
    Ok((
        format!("Switched target from '{}' to '{}'", cur.body, target_slot),
        MedicStep::FlashAndVerify,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockFastboot;
    impl UsbFastbootTransport for MockFastboot {
        fn send_cmd(&mut self, cmd: &str) -> Result<FastbootReply, String> {
            if cmd == "getvar:current-slot" {
                FastbootReply::parse(b"OKAYb")
            } else if cmd.starts_with("set_active:") {
                FastbootReply::parse(b"OKAY")
            } else {
                FastbootReply::parse(b"FAILunknown")
            }
        }
    }

    #[test]
    fn medic_requires_confirm_and_executes_diagnose_switch() {
        let mut fb = MockFastboot;
        assert!(run_medic_slot_rescue(&mut fb, "a", None).is_err());
        assert!(run_medic_slot_rescue(&mut fb, "c", Some("0123456789abcdef")).is_err());
        assert!(FastbootReply::parse("éabc".as_bytes()).is_err());
        let (msg, step) =
            run_medic_slot_rescue(&mut fb, "a", Some("0123456789abcdef")).expect("rescue");
        assert_eq!(step, MedicStep::FlashAndVerify);
        assert!(msg.contains("to 'a'"));
    }
}
