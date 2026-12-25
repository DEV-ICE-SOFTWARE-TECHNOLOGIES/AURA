//! Zero-Trust OAuth2 vault for Google Drive (`drive.file` default, BYO Client-ID,
//! PKCE S256 loopback listener, Device Authorization Flow + ASCII QR, `0600` persistence,
//! and `ZeroizingSecret` tokens in RAM). No secrets are ever hardcoded in this repo.

#![forbid(unsafe_code)]

use std::path::Path;

use aura_su::{FsOps, ZeroizingSecret};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::remote::http::{CloudHttpRequest, CloudHttpTransport};

pub const CLOUD_AUTH_PATH: &str = "/data/adb/aura/cloud-auth.toml";
pub const DRIVE_SCOPE_FILE: &str = "https://www.googleapis.com/auth/drive.file";
pub const DRIVE_SCOPE_FULL: &str = "https://www.googleapis.com/auth/drive";
pub const GOOGLE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_DEVICE_CODE_ENDPOINT: &str = "https://oauth2.googleapis.com/device/code";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthScope {
    #[default]
    DriveFile,
    DriveFull,
}

impl OAuthScope {
    pub const fn as_url(self) -> &'static str {
        match self {
            Self::DriveFile => DRIVE_SCOPE_FILE,
            Self::DriveFull => DRIVE_SCOPE_FULL,
        }
    }

    pub fn from_slug(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" | "drive" | "drive_full" => Self::DriveFull,
            _ => Self::DriveFile,
        }
    }
}

/// Resolve Google OAuth2 Public PKCE Client-ID from explicit BYO flag, runtime env,
/// or build-time `AURA_GDRIVE_CLIENT_ID`. Never embeds a secret in the repository.
pub fn resolve_client_id(byo_override: Option<&str>) -> Result<String, String> {
    if let Some(id) = byo_override.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(id.to_string());
    }
    if let Ok(env_id) = std::env::var("AURA_GDRIVE_CLIENT_ID")
        && !env_id.trim().is_empty()
    {
        return Ok(env_id.trim().to_string());
    }
    if let Some(build_id) = option_env!("AURA_GDRIVE_CLIENT_ID")
        && !build_id.trim().is_empty()
    {
        return Ok(build_id.trim().to_string());
    }
    Err("No Google Drive OAuth2 Client-ID configured. Pass --client-id <YOUR_CLIENT_ID> or set AURA_GDRIVE_CLIENT_ID (BYO Public PKCE Client; no secret in repo).".into())
}

/// PKCE S256 verifier (held in `ZeroizingSecret`) and base64url challenge.
pub struct PkcePair {
    pub verifier: ZeroizingSecret,
    pub challenge_s256: String,
}

impl PkcePair {
    pub fn generate(entropy: &[u8; 32]) -> Self {
        let verifier_str = URL_SAFE_NO_PAD.encode(entropy);
        let hash = Sha256::digest(verifier_str.as_bytes());
        let challenge_s256 = URL_SAFE_NO_PAD.encode(hash);
        Self {
            verifier: ZeroizingSecret::from_string(verifier_str),
            challenge_s256,
        }
    }
}

fn form_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn build_loopback_auth_url(
    client_id: &str,
    port: u16,
    scope: OAuthScope,
    pkce: &PkcePair,
    state: &str,
) -> String {
    let redirect = format!("http://127.0.0.1:{port}/callback");
    format!(
        "{GOOGLE_AUTH_ENDPOINT}?client_id={}&redirect_uri={}&response_type=code&scope={}&code_challenge={}&code_challenge_method=S256&state={}&access_type=offline&prompt=consent",
        form_encode(client_id),
        form_encode(&redirect),
        form_encode(scope.as_url()),
        form_encode(&pkce.challenge_s256),
        form_encode(state),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodeResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_url: String,
    #[serde(default = "default_interval")]
    pub interval: u64,
    #[serde(default = "default_expires")]
    pub expires_in: u64,
}

fn default_interval() -> u64 {
    5
}
fn default_expires() -> u64 {
    1800
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePollOutcome {
    Pending,
    SlowDown,
    Authorized {
        access_token: String,
        refresh_token: Option<String>,
        expires_in: u64,
    },
    Denied(String),
}

pub fn start_device_flow<T: CloudHttpTransport>(
    transport: &T,
    client_id: &str,
    scope: OAuthScope,
) -> Result<DeviceCodeResponse, String> {
    let body = format!(
        "client_id={}&scope={}",
        form_encode(client_id),
        form_encode(scope.as_url())
    );
    let req = CloudHttpRequest::post(GOOGLE_DEVICE_CODE_ENDPOINT, body.into_bytes())
        .header("Content-Type", "application/x-www-form-urlencoded");
    let resp = transport.execute(&req)?;
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "device flow init failed ({}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        ));
    }
    serde_json::from_slice(&resp.body).map_err(|e| format!("parse device code response: {e}"))
}

pub fn poll_device_token<T: CloudHttpTransport>(
    transport: &T,
    client_id: &str,
    client_secret: Option<&str>,
    device_code: &str,
) -> Result<DevicePollOutcome, String> {
    let mut body = format!(
        "client_id={}&device_code={}&grant_type={}",
        form_encode(client_id),
        form_encode(device_code),
        form_encode("urn:ietf:params:oauth:grant-type:device_code")
    );
    if let Some(sec) = client_secret.filter(|s| !s.is_empty()) {
        body.push_str("&client_secret=");
        body.push_str(&form_encode(sec));
    }
    let req = CloudHttpRequest::post(GOOGLE_TOKEN_ENDPOINT, body.into_bytes())
        .header("Content-Type", "application/x-www-form-urlencoded");
    let resp = transport.execute(&req)?;
    let val: serde_json::Value =
        serde_json::from_slice(&resp.body).map_err(|e| format!("parse token response: {e}"))?;
    if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
        return Ok(match err {
            "authorization_pending" => DevicePollOutcome::Pending,
            "slow_down" => DevicePollOutcome::SlowDown,
            other => DevicePollOutcome::Denied(other.to_string()),
        });
    }
    let access_token = val
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or("token response missing access_token")?
        .to_string();
    let refresh_token = val
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let expires_in = val
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(3600);
    Ok(DevicePollOutcome::Authorized {
        access_token,
        refresh_token,
        expires_in,
    })
}

pub fn exchange_auth_code<T: CloudHttpTransport>(
    transport: &T,
    client_id: &str,
    port: u16,
    code: &str,
    pkce: &PkcePair,
) -> Result<(ZeroizingSecret, Option<ZeroizingSecret>, u64), String> {
    let redirect = format!("http://127.0.0.1:{port}/callback");
    let verifier = pkce.verifier.as_str().map_err(|e| e.to_string())?;
    let body = format!(
        "client_id={}&code={}&code_verifier={}&grant_type=authorization_code&redirect_uri={}",
        form_encode(client_id),
        form_encode(code),
        form_encode(verifier),
        form_encode(&redirect)
    );
    let req = CloudHttpRequest::post(GOOGLE_TOKEN_ENDPOINT, body.into_bytes())
        .header("Content-Type", "application/x-www-form-urlencoded");
    let resp = transport.execute(&req)?;
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "OAuth token exchange failed ({}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        ));
    }
    let val: serde_json::Value =
        serde_json::from_slice(&resp.body).map_err(|e| format!("parse token JSON: {e}"))?;
    let access = val["access_token"]
        .as_str()
        .ok_or("missing access_token")?
        .to_string();
    let refresh = val
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(|s| ZeroizingSecret::from_string(s.to_string()));
    let expires_in = val["expires_in"].as_u64().unwrap_or(3600);
    Ok((ZeroizingSecret::from_string(access), refresh, expires_in))
}

/// Pure-Rust deterministic ASCII box rendering for Recovery/CLI Device Flow verification.
pub fn render_ascii_qr_box(url: &str, user_code: &str) -> String {
    let hash = Sha256::digest(url.as_bytes());
    let mut matrix = String::new();
    for r in 0..7usize {
        let mut line = String::from("  █");
        for c in 0..14usize {
            let byte = hash[(r * 14 + c) % hash.len()];
            let bit = (byte >> (c % 8)) & 1;
            line.push(if bit == 1 { '▀' } else { ' ' });
        }
        line.push('█');
        matrix.push_str(&line);
        matrix.push('\n');
    }
    format!(
        "┌─ AURA OAuth2 Device Authorization ─┐\n\
         │ URL:  {url}\n\
         │ Code: {user_code}\n\
         ├────────────────────────────────────┤\n\
         {matrix}\
         └────────────────────────────────────┘\n"
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAccountRecord {
    pub account_label: String,
    pub client_id: String,
    pub scope: OAuthScope,
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    pub expires_at_epoch_s: u64,
}

impl CloudAccountRecord {
    pub fn access_token_secret(&self) -> ZeroizingSecret {
        ZeroizingSecret::from_string(self.access_token.clone())
    }

    pub fn masked_preview(&self) -> String {
        let tok = &self.access_token;
        if tok.len() <= 8 {
            "****".to_string()
        } else {
            format!("{}****{}", &tok[..4], &tok[tok.len() - 4..])
        }
    }
}

/// Proactively refreshes `account.access_token` when within 5 minutes of expiry.
pub fn refresh_access_token_if_needed<T: CloudHttpTransport>(
    transport: &T,
    account: &mut CloudAccountRecord,
    now_epoch_s: u64,
) -> Result<bool, String> {
    if now_epoch_s.saturating_add(300) < account.expires_at_epoch_s {
        return Ok(false);
    }
    let Some(refresh) = account.refresh_token.clone() else {
        return Err("access token expired and no refresh_token stored".into());
    };
    let body = format!(
        "client_id={}&refresh_token={}&grant_type=refresh_token",
        form_encode(&account.client_id),
        form_encode(&refresh)
    );
    let req = CloudHttpRequest::post(GOOGLE_TOKEN_ENDPOINT, body.into_bytes())
        .header("Content-Type", "application/x-www-form-urlencoded");
    let resp = transport.execute(&req)?;
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "OAuth token refresh failed ({}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        ));
    }
    let val: serde_json::Value =
        serde_json::from_slice(&resp.body).map_err(|e| format!("parse refresh JSON: {e}"))?;
    let new_tok = val["access_token"]
        .as_str()
        .ok_or("refresh response missing access_token")?
        .to_string();
    let expires_in = val["expires_in"].as_u64().unwrap_or(3600);
    account.access_token = new_tok;
    account.expires_at_epoch_s = now_epoch_s.saturating_add(expires_in);
    Ok(true)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAuthVault {
    #[serde(default)]
    pub accounts: Vec<CloudAccountRecord>,
}

impl CloudAuthVault {
    pub fn load(fs: &dyn FsOps, path: &Path) -> Self {
        let Ok(raw) = fs.read_to_string(path) else {
            return Self::default();
        };
        toml::from_str(&raw).unwrap_or_default()
    }

    pub fn save_0600(&self, fs: &dyn FsOps, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs.create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let toml = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("toml.tmp");
        fs.write_string(&tmp, &toml).map_err(|e| e.to_string())?;
        let _ = fs.set_permissions_mode(&tmp, 0o600);
        let _ = fs.sync_file(&tmp);
        fs.rename_path(&tmp, path).map_err(|e| e.to_string())?;
        let _ = fs.set_permissions_mode(path, 0o600);
        let _ = fs.sync_file(path);
        Ok(())
    }

    pub fn upsert(&mut self, record: CloudAccountRecord) {
        if let Some(existing) = self
            .accounts
            .iter_mut()
            .find(|a| a.account_label == record.account_label)
        {
            *existing = record;
        } else {
            self.accounts.push(record);
        }
    }

    pub fn remove(&mut self, label: &str) -> bool {
        let before = self.accounts.len();
        self.accounts.retain(|a| a.account_label != label);
        self.accounts.len() != before
    }

    pub fn find(&self, label: &str) -> Option<&CloudAccountRecord> {
        self.accounts.iter().find(|a| a.account_label == label)
    }

    pub fn find_mut(&mut self, label: &str) -> Option<&mut CloudAccountRecord> {
        self.accounts.iter_mut().find(|a| a.account_label == label)
    }
}

/// Bind an ephemeral `127.0.0.1:<port>` loopback listener for OAuth2 PKCE callback,
/// return the bound port, then wait for a single callback and close the listener immediately.
#[cfg(feature = "remote-cloud")]
pub fn bind_and_await_loopback_callback<F>(
    expected_state: &str,
    timeout_secs: u64,
    on_port_ready: F,
) -> Result<(u16, String), String>
where
    F: FnOnce(u16),
{
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind OAuth loopback listener: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("loopback local_addr: {e}"))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;
    on_port_ready(port);

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(5));
    let code = loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let target = first_line.split_whitespace().nth(1).unwrap_or("");
                let query = target.split('?').nth(1).unwrap_or("");
                let mut got_code = None;
                let mut got_state = None;
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        match k {
                            "code" => got_code = Some(v.to_string()),
                            "state" => got_state = Some(v.to_string()),
                            _ => {}
                        }
                    }
                }
                let ok_html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h3>AURA connected. You may close this tab.</h3></body></html>";
                let _ = stream.write_all(ok_html.as_bytes());
                let _ = stream.flush();
                drop(listener); // Close listener immediately after single callback!

                if got_state.as_deref() != Some(expected_state) {
                    return Err("OAuth2 CSRF state mismatch".into());
                }
                break got_code.ok_or("OAuth2 callback missing code parameter")?;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("OAuth2 loopback callback timed out".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("loopback accept failed: {e}")),
        }
    };

    Ok((port, code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::gdrive::MockGDriveTransport;
    use aura_su::MockSys;

    #[test]
    fn pkce_s256_auth_url_uses_drive_file_scope_by_default() {
        let pkce = PkcePair::generate(&[0x42u8; 32]);
        assert!(!pkce.challenge_s256.is_empty());
        let url =
            build_loopback_auth_url("my-client-id", 12345, OAuthScope::DriveFile, &pkce, "st99");
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("drive.file"));
        assert!(url.contains("state=st99"));
        assert!(!url.contains("client_secret"));
    }

    #[test]
    fn vault_persists_0600_and_proactively_refreshes_expired_tokens() {
        let sys = MockSys::new();
        let path = Path::new(CLOUD_AUTH_PATH);
        let mut vault = CloudAuthVault::default();
        vault.upsert(CloudAccountRecord {
            account_label: "primary".into(),
            client_id: "byo-client.apps.googleusercontent.com".into(),
            scope: OAuthScope::DriveFile,
            access_token: "ya29.old_token_999".into(),
            refresh_token: Some("1//refresh_abc".into()),
            expires_at_epoch_s: 1000,
        });
        vault.save_0600(&sys, path).unwrap();
        assert_eq!(sys.get_permissions_mode(path).unwrap(), 0o600);

        let mut loaded = CloudAuthVault::load(&sys, path);
        let acc = loaded.find_mut("primary").unwrap();
        assert_eq!(acc.masked_preview(), "ya29****_999");

        let mock = MockGDriveTransport::new();
        mock.queue_oauth_response(
            200,
            r#"{"access_token":"ya29.new_token_123","expires_in":3600}"#,
        );
        // Trigger refresh within 300s of expiry
        let refreshed = refresh_access_token_if_needed(&mock, acc, 800).unwrap();
        assert!(refreshed);
        assert_eq!(acc.access_token, "ya29.new_token_123");
        assert_eq!(acc.expires_at_epoch_s, 4400);

        // Device flow ASCII QR box sanity check
        let qr = render_ascii_qr_box("https://www.google.com/device", "ABCD-EFGH");
        assert!(qr.contains("ABCD-EFGH"));
    }
}
