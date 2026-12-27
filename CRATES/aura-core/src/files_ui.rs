//! OS-free IBM Carbon UI state model for AURA Files live directory browsing,
//! preview/container inspection, and 1-Tap HTTP server control.
//!
//! Strictly `#![forbid(unsafe_code)]` and `wasm32-unknown-unknown`-compatible.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Interactive storage worlds exposed inside `Files -> Storage Worlds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesWorld {
    #[default]
    User,
    Android,
    System,
    Linux,
    Remote,
}

impl FilesWorld {
    pub const ALL: [Self; 5] = [
        Self::User,
        Self::Android,
        Self::System,
        Self::Linux,
        Self::Remote,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::Android => "Android",
            Self::System => "System",
            Self::Linux => "Linux",
            Self::Remote => "Remote",
        }
    }

    pub const fn root_uri(self) -> &'static str {
        match self {
            Self::User => "user://",
            Self::Android => "android://",
            Self::System => "system://",
            Self::Linux => "linux://",
            Self::Remote => "remote://",
        }
    }
}

/// Single directory entry returned by `aurad`'s `LinuxVfsProvider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntryUi {
    pub name: String,
    pub uri: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub mode_octal: String,
    pub selinux_ctx: Option<String>,
}

/// Inline preview/container inspection payload for a selected file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePreviewUi {
    pub uri: String,
    pub viewer_kind: String,
    pub byte_len: usize,
    pub text_lines: Vec<String>,
    pub container_entries: Vec<String>,
}

/// Live `Files -> Storage Worlds` state stored in `AuraApp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesUiState {
    pub active_world: FilesWorld,
    pub current_uri: String,
    pub path_history: Vec<String>,
    pub entries: Vec<FileEntryUi>,
    pub selected_idx: Option<usize>,
    pub preview: Option<FilePreviewUi>,
    pub clipboard_copy_uri: Option<String>,
    pub one_tap_server_running: bool,
    pub one_tap_server_addr: Option<String>,
    pub one_tap_server_token: Option<String>,
    pub last_error: Option<String>,
    pub live_loaded: bool,
}

impl Default for FilesUiState {
    fn default() -> Self {
        Self {
            active_world: FilesWorld::User,
            current_uri: FilesWorld::User.root_uri().into(),
            path_history: Vec::new(),
            entries: Vec::new(),
            selected_idx: None,
            preview: None,
            clipboard_copy_uri: None,
            one_tap_server_running: false,
            one_tap_server_addr: None,
            one_tap_server_token: None,
            last_error: None,
            live_loaded: false,
        }
    }
}

impl FilesUiState {
    pub fn select_world(&mut self, world: FilesWorld) {
        self.active_world = world;
        self.current_uri = world.root_uri().into();
        self.path_history.clear();
        self.selected_idx = None;
        self.preview = None;
        self.last_error = None;
    }

    pub fn push_and_navigate(&mut self, next_uri: String) {
        if next_uri != self.current_uri {
            self.path_history.push(self.current_uri.clone());
            self.current_uri = next_uri;
            self.selected_idx = None;
            self.preview = None;
            self.last_error = None;
        }
    }

    pub fn pop_history(&mut self) -> Option<String> {
        if let Some(prev) = self.path_history.pop() {
            self.current_uri = prev.clone();
            self.selected_idx = None;
            self.preview = None;
            return Some(prev);
        }
        None
    }

    pub fn selected_entry(&self) -> Option<&FileEntryUi> {
        self.selected_idx.and_then(|i| self.entries.get(i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn world_switch_and_history_navigation_work() {
        let mut st = FilesUiState::default();
        assert_eq!(st.current_uri, "user://");
        st.push_and_navigate("user://Download".into());
        assert_eq!(st.path_history.len(), 1);
        assert_eq!(st.pop_history().as_deref(), Some("user://"));
        st.select_world(FilesWorld::System);
        assert_eq!(st.current_uri, "system://");
        assert!(st.path_history.is_empty());
    }
}
