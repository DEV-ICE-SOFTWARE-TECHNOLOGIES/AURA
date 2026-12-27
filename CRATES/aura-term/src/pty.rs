//! Mockable PTY backend trait and session manager (real `/dev/ptmx` lives behind Linux cfg).

use serde::{Deserialize, Serialize};

#[cfg(any(test, target_arch = "wasm32"))]
use std::collections::BTreeMap;

use crate::profile::PrivilegeProfile;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySessionInfo {
    pub id: String,
    pub profile: PrivilegeProfile,
    pub cols: u16,
    pub rows: u16,
    pub alive: bool,
}

pub trait PtyBackend {
    fn spawn(
        &mut self,
        id: &str,
        profile: PrivilegeProfile,
        cols: u16,
        rows: u16,
    ) -> Result<(), String>;
    fn write_input(&mut self, id: &str, data: &[u8]) -> Result<(), String>;
    fn read_output(&mut self, id: &str) -> Result<Vec<u8>, String>;
    fn kill(&mut self, id: &str) -> Result<(), String>;
    fn list(&self) -> Vec<PtySessionInfo>;
}

/// Deterministic in-memory PTY mock for Zero-Root CI tests & WASM simulator.
#[cfg(any(test, target_arch = "wasm32"))]
#[derive(Debug, Default)]
pub struct MockPtyBackend {
    sessions: BTreeMap<String, (PtySessionInfo, Vec<u8>)>,
}

#[cfg(any(test, target_arch = "wasm32"))]
impl PtyBackend for MockPtyBackend {
    fn spawn(
        &mut self,
        id: &str,
        profile: PrivilegeProfile,
        cols: u16,
        rows: u16,
    ) -> Result<(), String> {
        let info = PtySessionInfo {
            id: id.to_string(),
            profile,
            cols,
            rows,
            alive: true,
        };
        let banner = format!("[aura-term] session={id} profile={}\r\n$ ", profile.label());
        self.sessions
            .insert(id.to_string(), (info, banner.into_bytes()));
        Ok(())
    }

    fn write_input(&mut self, id: &str, data: &[u8]) -> Result<(), String> {
        let (_info, buf) = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| format!("unknown session '{id}'"))?;
        buf.extend_from_slice(data);
        Ok(())
    }

    fn read_output(&mut self, id: &str) -> Result<Vec<u8>, String> {
        let (_info, buf) = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| format!("unknown session '{id}'"))?;
        Ok(std::mem::take(buf))
    }

    fn kill(&mut self, id: &str) -> Result<(), String> {
        self.sessions
            .remove(id)
            .map(|_| ())
            .ok_or_else(|| format!("unknown session '{id}'"))
    }

    fn list(&self) -> Vec<PtySessionInfo> {
        self.sessions.values().map(|(i, _)| i.clone()).collect()
    }
}
