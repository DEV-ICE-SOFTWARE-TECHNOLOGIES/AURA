//! Remote protocol specs, Pure-Rust cloud HTTP transport, Google Drive v3 provider & OAuth2 vault.

pub mod gdrive;
pub mod http;
pub mod oauth;
pub mod server;
pub mod webdav;

use serde::{Deserialize, Serialize};

pub use gdrive::{
    DEFAULT_UPLOAD_CHUNK_BYTES, DRIVE_API_BASE, DRIVE_UPLOAD_BASE, DriveError, DriveFileMeta,
    GDriveProvider, MockGDriveTransport, RateLimitPolicy,
};
#[cfg(feature = "remote-cloud")]
pub use http::RustlsCloudHttpTransport;
pub use http::{CloudHttpRequest, CloudHttpResponse, CloudHttpTransport, HttpMethod};
pub use oauth::{
    CLOUD_AUTH_PATH, CloudAccountRecord, CloudAuthVault, DRIVE_SCOPE_FILE, DRIVE_SCOPE_FULL,
    DeviceCodeResponse, DevicePollOutcome, GOOGLE_AUTH_ENDPOINT, GOOGLE_DEVICE_CODE_ENDPOINT,
    GOOGLE_TOKEN_ENDPOINT, OAuthScope, PkcePair, build_loopback_auth_url, exchange_auth_code,
    poll_device_token, refresh_access_token_if_needed, render_ascii_qr_box, resolve_client_id,
    start_device_flow,
};
pub use server::OneTapHttpServer;
pub use webdav::{AuraPeerClient, WebDavClient, probe_tcp_endpoint};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteProtocol {
    Sftp,
    Smb3,
    WebDav,
    AuraPeer,
    GDrive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerScope {
    #[default]
    UserOnly,
    AuraLinux,
    FullRoot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTapServerSession {
    pub protocol: RemoteProtocol,
    pub scope: ServerScope,
    pub bind_addr: String,
    pub one_time_pin: String,
    pub qr_payload: String,
}

/// Pure-Rust format inspector summary (`XML`, `JSON`, `TOML`, `SQLite`, `Text`, `Hex`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewerKind {
    Json,
    Toml,
    Xml,
    Sqlite,
    Text,
    Hex,
}

pub fn detect_viewer_kind(name: &str, head: &[u8]) -> ViewerKind {
    if head.starts_with(b"SQLite format 3\0") {
        return ViewerKind::Sqlite;
    }
    let low = name.to_ascii_lowercase();
    if low.ends_with(".json") {
        ViewerKind::Json
    } else if low.ends_with(".toml") {
        ViewerKind::Toml
    } else if low.ends_with(".xml") {
        ViewerKind::Xml
    } else if head.iter().take(64).any(|&b| b == 0) {
        ViewerKind::Hex
    } else {
        ViewerKind::Text
    }
}
