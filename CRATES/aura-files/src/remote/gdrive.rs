//! Pure-Rust Google Drive v3 provider implementing `VfsProvider`, resumable chunked uploads
//! (`308 Resume Incomplete` offset recovery), adaptive rate-limit backoff, quota detection,
//! live MD5 verification, and an OS-free `MockGDriveTransport` for CI & WASM.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::sync::{Arc, Mutex};

use aura_su::ZeroizingSecret;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use thiserror_stub::DriveErrorBase;

use crate::remote::http::{CloudHttpRequest, CloudHttpResponse, CloudHttpTransport, HttpMethod};
use crate::uri::{VfsScheme, VfsUri};
use crate::vfs::{VfsEntry, VfsProvider};

pub const DRIVE_API_BASE: &str = "https://www.googleapis.com/drive/v3";
pub const DRIVE_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";
pub const DRIVE_FOLDER_MIME: &str = "application/vnd.google-apps.folder";
pub const DEFAULT_UPLOAD_CHUNK_BYTES: usize = 8 * 1024 * 1024; // 8 MiB (256-KiB aligned)
const MIN_UPLOAD_CHUNK_BYTES: usize = 256 * 1024;
const MAX_UPLOAD_CHUNK_BYTES: usize = 32 * 1024 * 1024;

// Simple local error enum (avoids extra dep in aura-files).
mod thiserror_stub {
    use core::fmt;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DriveErrorBase {
        RateLimited { retry_after_ms: u64, detail: String },
        QuotaExceeded(String),
        DailyLimit750Gb(String),
        AuthExpired(String),
        ChecksumMismatch { expected: String, actual: String },
        Http { status: u16, body: String },
        Other(String),
    }

    impl fmt::Display for DriveErrorBase {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::RateLimited {
                    retry_after_ms,
                    detail,
                } => write!(f, "rate limited (retry in {retry_after_ms}ms): {detail}"),
                Self::QuotaExceeded(m) => write!(f, "Google Drive storageQuotaExceeded: {m}"),
                Self::DailyLimit750Gb(m) => write!(f, "Google Drive 750 GB daily limit: {m}"),
                Self::AuthExpired(m) => write!(f, "Google Drive auth expired/invalid: {m}"),
                Self::ChecksumMismatch { expected, actual } => {
                    write!(f, "MD5 mismatch: expected {expected}, got {actual}")
                }
                Self::Http { status, body } => write!(f, "Google Drive HTTP {status}: {body}"),
                Self::Other(m) => write!(f, "{m}"),
            }
        }
    }

    impl std::error::Error for DriveErrorBase {}
}

pub type DriveError = DriveErrorBase;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveFileMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub mime_type: String,
    #[serde(default)]
    pub size: Option<String>,
    #[serde(default)]
    pub md5_checksum: Option<String>,
    #[serde(default)]
    pub parents: Vec<String>,
}

impl DriveFileMeta {
    pub fn size_bytes(&self) -> u64 {
        self.size
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
    }

    pub fn is_folder(&self) -> bool {
        self.mime_type == DRIVE_FOLDER_MIME
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPolicy {
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub sleep_enabled: bool,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            max_retries: 4,
            base_backoff_ms: 400,
            max_backoff_ms: 16_000,
            sleep_enabled: true,
        }
    }
}

impl RateLimitPolicy {
    pub const fn for_tests() -> Self {
        Self {
            max_retries: 3,
            base_backoff_ms: 1,
            max_backoff_ms: 8,
            sleep_enabled: false,
        }
    }

    fn backoff_ms(&self, attempt: u32) -> u64 {
        let factor = 1u64.checked_shl(attempt.min(10)).unwrap_or(1024);
        (self.base_backoff_ms.saturating_mul(factor)).min(self.max_backoff_ms)
    }
}

fn classify_drive_error(status: u16, body_bytes: &[u8]) -> DriveError {
    let body = String::from_utf8_lossy(body_bytes).to_string();
    let low = body.to_ascii_lowercase();
    if status == 401 {
        return DriveError::AuthExpired(body);
    }
    if low.contains("storagequotaexceeded") {
        return DriveError::QuotaExceeded(body);
    }
    if low.contains("dailylimitexceeded")
        || low.contains("userratelimitexceeded") && low.contains("750")
    {
        return DriveError::DailyLimit750Gb(body);
    }
    if status == 429
        || status == 500
        || status == 502
        || status == 503
        || status == 504
        || low.contains("ratelimitexceeded")
        || low.contains("userratelimitexceeded")
    {
        return DriveError::RateLimited {
            retry_after_ms: 1000,
            detail: body,
        };
    }
    DriveError::Http { status, body }
}

fn parse_range_confirmed_end(range_hdr: &str) -> Option<u64> {
    // Google returns e.g. `bytes=0-8388607`
    let after_bytes = range_hdr.trim().strip_prefix("bytes=")?;
    let (_start, end_str) = after_bytes.split_once('-')?;
    end_str.trim().parse::<u64>().ok().map(|end| end + 1)
}

fn percent_encode_query(raw: &str) -> String {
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

/// Pure-Rust Google Drive v3 client supporting `gdrive://<account>/<path>` VFS access
/// and resumable chunked uploads with live MD5 verification.
pub struct GDriveProvider<T: CloudHttpTransport> {
    pub account_id: String,
    access_token: ZeroizingSecret,
    transport: Arc<T>,
    pub chunk_size_bytes: usize,
    pub policy: RateLimitPolicy,
}

impl<T: CloudHttpTransport> GDriveProvider<T> {
    pub fn new(
        account_id: impl Into<String>,
        access_token: ZeroizingSecret,
        transport: Arc<T>,
    ) -> Self {
        Self {
            account_id: account_id.into(),
            access_token,
            transport,
            chunk_size_bytes: DEFAULT_UPLOAD_CHUNK_BYTES,
            policy: RateLimitPolicy::default(),
        }
    }

    pub fn with_chunk_size(mut self, bytes: usize) -> Self {
        let clamped = bytes.clamp(MIN_UPLOAD_CHUNK_BYTES, MAX_UPLOAD_CHUNK_BYTES);
        // Align down to 256 KiB multiple per Google Drive resumable upload spec.
        self.chunk_size_bytes = (clamped / MIN_UPLOAD_CHUNK_BYTES) * MIN_UPLOAD_CHUNK_BYTES;
        self
    }

    pub fn with_policy(mut self, policy: RateLimitPolicy) -> Self {
        self.policy = policy;
        self
    }

    fn auth_header(&self) -> Result<String, DriveError> {
        let tok = self
            .access_token
            .as_str()
            .map_err(|e| DriveError::AuthExpired(e.to_string()))?;
        Ok(format!("Bearer {tok}"))
    }

    fn execute_with_retry(&self, req: &CloudHttpRequest) -> Result<CloudHttpResponse, DriveError> {
        let mut attempt = 0u32;
        loop {
            let resp = self.transport.execute(req).map_err(DriveError::Other)?;
            if matches!(resp.status, 200 | 201 | 204 | 308) {
                return Ok(resp);
            }
            let err = classify_drive_error(resp.status, &resp.body);
            let retryable = matches!(err, DriveError::RateLimited { .. });
            if retryable && attempt < self.policy.max_retries {
                let _wait_ms = self.policy.backoff_ms(attempt);
                if self.policy.sleep_enabled {
                    #[cfg(not(target_arch = "wasm32"))]
                    std::thread::sleep(std::time::Duration::from_millis(_wait_ms));
                }
                attempt += 1;
                continue;
            }
            return Err(err);
        }
    }

    pub fn list_children(&self, folder_id: &str) -> Result<Vec<DriveFileMeta>, DriveError> {
        let auth = self.auth_header()?;
        let q = format!("'{folder_id}' in parents and trashed = false");
        let url = format!(
            "{DRIVE_API_BASE}/files?q={}&fields=files(id,name,mimeType,size,md5Checksum,parents)&pageSize=1000",
            percent_encode_query(&q)
        );
        let req = CloudHttpRequest::get(url).header("Authorization", auth);
        let resp = self.execute_with_retry(&req)?;
        #[derive(Deserialize)]
        struct ListResp {
            #[serde(default)]
            files: Vec<DriveFileMeta>,
        }
        let parsed: ListResp =
            serde_json::from_slice(&resp.body).map_err(|e| DriveError::Other(e.to_string()))?;
        Ok(parsed.files)
    }

    pub fn ensure_folder(&self, parent_id: &str, name: &str) -> Result<String, DriveError> {
        if let Some(existing) = self
            .list_children(parent_id)?
            .into_iter()
            .find(|f| f.is_folder() && f.name == name)
        {
            return Ok(existing.id);
        }
        let auth = self.auth_header()?;
        let body = serde_json::to_vec(&serde_json::json!({
            "name": name,
            "mimeType": DRIVE_FOLDER_MIME,
            "parents": [parent_id],
        }))
        .map_err(|e| DriveError::Other(e.to_string()))?;
        let req = CloudHttpRequest::post(
            format!("{DRIVE_API_BASE}/files?fields=id,name,mimeType"),
            body,
        )
        .header("Authorization", auth)
        .header("Content-Type", "application/json; charset=UTF-8");
        let resp = self.execute_with_retry(&req)?;
        let meta: DriveFileMeta =
            serde_json::from_slice(&resp.body).map_err(|e| DriveError::Other(e.to_string()))?;
        Ok(meta.id)
    }

    pub fn get_metadata(&self, file_id: &str) -> Result<DriveFileMeta, DriveError> {
        let auth = self.auth_header()?;
        let url = format!(
            "{DRIVE_API_BASE}/files/{file_id}?fields=id,name,mimeType,size,md5Checksum,parents"
        );
        let req = CloudHttpRequest::get(url).header("Authorization", auth);
        let resp = self.execute_with_retry(&req)?;
        serde_json::from_slice(&resp.body).map_err(|e| DriveError::Other(e.to_string()))
    }

    pub fn download_bytes(&self, file_id: &str) -> Result<Vec<u8>, DriveError> {
        let auth = self.auth_header()?;
        let url = format!("{DRIVE_API_BASE}/files/{file_id}?alt=media");
        let req = CloudHttpRequest::get(url).header("Authorization", auth);
        let resp = self.execute_with_retry(&req)?;
        Ok(resp.body)
    }

    fn resolve_path_id(&self, path: &str) -> Result<DriveFileMeta, DriveError> {
        let segs: Vec<&str> = path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if segs.is_empty() {
            return Ok(DriveFileMeta {
                id: "root".into(),
                name: "root".into(),
                mime_type: DRIVE_FOLDER_MIME.into(),
                size: None,
                md5_checksum: None,
                parents: vec![],
            });
        }
        let mut cur_id = "root".to_string();
        let mut last_meta = None;
        for seg in segs {
            let children = self.list_children(&cur_id)?;
            let found = children
                .into_iter()
                .find(|c| c.name == seg)
                .ok_or_else(|| DriveError::Other(format!("Drive path segment not found: {seg}")))?;
            cur_id = found.id.clone();
            last_meta = Some(found);
        }
        last_meta.ok_or_else(|| DriveError::Other("empty path".into()))
    }

    /// Perform a zero-scratch chunked resumable upload with `308 Resume Incomplete` offset
    /// recovery, checkpoint callback, and final `md5Checksum` verification.
    #[allow(clippy::too_many_arguments)]
    pub fn resumable_upload<R: Read, F>(
        &self,
        parent_id: &str,
        name: &str,
        mime_type: &str,
        total_size: Option<u64>,
        resume_uri: Option<&str>,
        reader: &mut R,
        mut on_chunk_confirmed: F,
    ) -> Result<(DriveFileMeta, String), DriveError>
    where
        F: FnMut(&str, u64),
    {
        let auth = self.auth_header()?;
        let (upload_uri, mut offset) = if let Some(uri) = resume_uri {
            // Query server for confirmed byte offset.
            let probe = CloudHttpRequest::put(uri, Vec::new())
                .header("Authorization", &auth)
                .header(
                    "Content-Range",
                    total_size
                        .map(|t| format!("bytes */{t}"))
                        .unwrap_or_else(|| "bytes */*".to_string()),
                );
            let resp = self.execute_with_retry(&probe)?;
            if resp.status == 200 || resp.status == 201 {
                let meta: DriveFileMeta = serde_json::from_slice(&resp.body)
                    .map_err(|e| DriveError::Other(e.to_string()))?;
                let md5 = meta.md5_checksum.clone().unwrap_or_default();
                return Ok((meta, md5));
            }
            let confirmed = resp
                .header_ci("range")
                .and_then(parse_range_confirmed_end)
                .unwrap_or(0);
            (uri.to_string(), confirmed)
        } else {
            let meta_body = serde_json::to_vec(&serde_json::json!({
                "name": name,
                "mimeType": mime_type,
                "parents": [parent_id],
            }))
            .map_err(|e| DriveError::Other(e.to_string()))?;
            let init_url = format!(
                "{DRIVE_UPLOAD_BASE}/files?uploadType=resumable&fields=id,name,mimeType,size,md5Checksum,parents"
            );
            let init_req = CloudHttpRequest::post(init_url, meta_body)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json; charset=UTF-8")
                .header("X-Upload-Content-Type", mime_type);
            let init_resp = self.execute_with_retry(&init_req)?;
            let uri = init_resp
                .header_ci("location")
                .ok_or_else(|| DriveError::Other("resumable init missing Location header".into()))?
                .to_string();
            (uri, 0u64)
        };

        // Hash already-confirmed prefix (and skip it) if resuming.
        let mut md5 = Md5::new();
        let mut skipped = 0u64;
        let mut scratch = vec![0u8; 64 * 1024];
        while skipped < offset {
            let want = ((offset - skipped) as usize).min(scratch.len());
            let n = reader
                .read(&mut scratch[..want])
                .map_err(|e| DriveError::Other(e.to_string()))?;
            if n == 0 {
                break;
            }
            md5.update(&scratch[..n]);
            skipped += n as u64;
        }

        let mut chunk = vec![0u8; self.chunk_size_bytes];
        let mut next_chunk = vec![0u8; self.chunk_size_bytes];
        let mut cur_len = read_chunk(reader, &mut chunk).map_err(DriveError::Other)?;

        loop {
            let next_len = read_chunk(reader, &mut next_chunk).map_err(DriveError::Other)?;
            let is_final = next_len == 0;
            let known_total = if is_final {
                Some(offset + cur_len as u64)
            } else {
                total_size
            };
            md5.update(&chunk[..cur_len]);

            let range_hdr = if cur_len == 0 && is_final {
                format!("bytes */{}", offset)
            } else {
                let end = offset + cur_len as u64 - 1;
                match known_total {
                    Some(t) => format!("bytes {offset}-{end}/{t}"),
                    None => format!("bytes {offset}-{end}/*"),
                }
            };

            let req = CloudHttpRequest::put(&upload_uri, chunk[..cur_len].to_vec())
                .header("Authorization", &auth)
                .header("Content-Range", range_hdr);
            let resp = self.execute_with_retry(&req)?;

            if resp.status == 308 {
                let confirmed = resp
                    .header_ci("range")
                    .and_then(parse_range_confirmed_end)
                    .unwrap_or(offset + cur_len as u64);
                offset = confirmed;
                on_chunk_confirmed(&upload_uri, offset);
            } else if resp.status == 200 || resp.status == 201 {
                let meta: DriveFileMeta = serde_json::from_slice(&resp.body)
                    .map_err(|e| DriveError::Other(e.to_string()))?;
                let local_md5 = hex::encode(md5.finalize());
                if let Some(remote_md5) = &meta.md5_checksum
                    && !remote_md5.eq_ignore_ascii_case(&local_md5)
                {
                    return Err(DriveError::ChecksumMismatch {
                        expected: local_md5,
                        actual: remote_md5.clone(),
                    });
                }
                on_chunk_confirmed(&upload_uri, offset + cur_len as u64);
                return Ok((meta, local_md5));
            } else {
                return Err(classify_drive_error(resp.status, &resp.body));
            }

            if is_final {
                return Err(DriveError::Other(
                    "resumable upload ended with 308 instead of 200/201".into(),
                ));
            }
            std::mem::swap(&mut chunk, &mut next_chunk);
            cur_len = next_len;
        }
    }
}

fn read_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, String> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(filled)
}

impl<T: CloudHttpTransport> VfsProvider for GDriveProvider<T> {
    fn list_dir(&self, uri: &VfsUri) -> Result<Vec<VfsEntry>, String> {
        if uri.scheme != VfsScheme::GDrive {
            return Err("GDriveProvider only serves gdrive:// URIs".into());
        }
        // Strip leading `<account>/` segment when present.
        let path = uri.path.split_once('/').map(|(_, rest)| rest).unwrap_or("");
        let folder = self.resolve_path_id(path).map_err(|e| e.to_string())?;
        let children = self.list_children(&folder.id).map_err(|e| e.to_string())?;
        Ok(children
            .into_iter()
            .map(|f| VfsEntry {
                name: f.name.clone(),
                is_dir: f.is_folder(),
                size_bytes: f.size_bytes(),
                mode: if f.is_folder() { 0o755 } else { 0o644 },
                selinux_ctx: None,
            })
            .collect())
    }

    fn read_bytes(&self, uri: &VfsUri) -> Result<Vec<u8>, String> {
        if uri.scheme != VfsScheme::GDrive {
            return Err("GDriveProvider only serves gdrive:// URIs".into());
        }
        let path = uri
            .path
            .split_once('/')
            .map(|(_, rest)| rest)
            .unwrap_or(&uri.path);
        let meta = self.resolve_path_id(path).map_err(|e| e.to_string())?;
        self.download_bytes(&meta.id).map_err(|e| e.to_string())
    }

    fn write_bytes(&mut self, uri: &VfsUri, data: &[u8]) -> Result<(), String> {
        if uri.scheme != VfsScheme::GDrive {
            return Err("GDriveProvider only serves gdrive:// URIs".into());
        }
        let path = uri
            .path
            .split_once('/')
            .map(|(_, rest)| rest)
            .unwrap_or(&uri.path)
            .trim_matches('/');
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let mut parent = "root".to_string();
        for seg in dir.split('/').filter(|s| !s.is_empty()) {
            parent = self
                .ensure_folder(&parent, seg)
                .map_err(|e| e.to_string())?;
        }
        let mut cursor = std::io::Cursor::new(data);
        self.resumable_upload(
            &parent,
            name,
            "application/octet-stream",
            Some(data.len() as u64),
            None,
            &mut cursor,
            |_, _| {},
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}

// ── OS-Free In-Memory Mock Google Drive v3 Transport ──────────────────────────────────────

#[derive(Debug)]
struct MockUploadSession {
    name: String,
    mime_type: String,
    parent_id: String,
    data: Vec<u8>,
}

#[derive(Debug, Default)]
struct MockDriveState {
    next_id: u64,
    files: BTreeMap<String, (DriveFileMeta, Vec<u8>)>,
    sessions: BTreeMap<String, MockUploadSession>,
    injected_faults: VecDeque<(u16, String)>,
    oauth_responses: VecDeque<(u16, String)>,
}

/// Deterministic, OS-free Google Drive v3 simulator supporting folders, queries, `alt=media`,
/// resumable uploads, `308 Resume Incomplete`, fault injection (`429`, `503`, quota), and MD5.
#[derive(Debug, Clone, Default)]
pub struct MockGDriveTransport {
    state: Arc<Mutex<MockDriveState>>,
}

impl MockGDriveTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inject_fault(&self, status: u16, body: impl Into<String>) {
        self.state
            .lock()
            .expect("mock drive lock")
            .injected_faults
            .push_back((status, body.into()));
    }

    pub fn queue_oauth_response(&self, status: u16, json_body: impl Into<String>) {
        self.state
            .lock()
            .expect("mock drive lock")
            .oauth_responses
            .push_back((status, json_body.into()));
    }

    pub fn tamper_remote_md5(&self, file_id: &str, bad_md5: &str) {
        if let Some((meta, _)) = self
            .state
            .lock()
            .expect("mock drive lock")
            .files
            .get_mut(file_id)
        {
            meta.md5_checksum = Some(bad_md5.to_string());
        }
    }

    pub fn stored_file_count(&self) -> usize {
        self.state
            .lock()
            .expect("mock drive lock")
            .files
            .values()
            .filter(|(m, _)| !m.is_folder())
            .count()
    }

    fn alloc_id(st: &mut MockDriveState, prefix: &str) -> String {
        st.next_id += 1;
        format!("{prefix}-{}", st.next_id)
    }
}

impl CloudHttpTransport for MockGDriveTransport {
    fn execute(&self, req: &CloudHttpRequest) -> Result<CloudHttpResponse, String> {
        let mut st = self.state.lock().expect("mock drive lock");

        if req.url.contains("oauth2.googleapis.com")
            && let Some((status, body)) = st.oauth_responses.pop_front()
        {
            return Ok(CloudHttpResponse {
                status,
                headers: BTreeMap::new(),
                body: body.into_bytes(),
            });
        }

        if let Some((status, body)) = st.injected_faults.pop_front() {
            return Ok(CloudHttpResponse {
                status,
                headers: BTreeMap::new(),
                body: body.into_bytes(),
            });
        }

        // Resumable upload initiation
        if req.method == HttpMethod::Post && req.url.contains("uploadType=resumable") {
            let meta_val: serde_json::Value =
                serde_json::from_slice(&req.body).map_err(|e| e.to_string())?;
            let name = meta_val
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unnamed")
                .to_string();
            let mime_type = meta_val
                .get("mimeType")
                .and_then(|v| v.as_str())
                .unwrap_or("application/octet-stream")
                .to_string();
            let parent_id = meta_val
                .get("parents")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or("root")
                .to_string();
            let sess_id = Self::alloc_id(&mut st, "sess");
            let uri = format!("https://mock.drive.invalid/upload/{sess_id}");
            st.sessions.insert(
                uri.clone(),
                MockUploadSession {
                    name,
                    mime_type,
                    parent_id,
                    data: Vec::new(),
                },
            );
            let mut headers = BTreeMap::new();
            headers.insert("location".into(), uri);
            return Ok(CloudHttpResponse {
                status: 200,
                headers,
                body: Vec::new(),
            });
        }

        // Resumable chunk upload or offset query
        if req.method == HttpMethod::Put
            && req.url.starts_with("https://mock.drive.invalid/upload/")
        {
            let range = req.header_ci("content-range").unwrap_or("").to_string();
            let Some(sess) = st.sessions.get_mut(&req.url) else {
                return Ok(CloudHttpResponse {
                    status: 404,
                    headers: BTreeMap::new(),
                    body: b"session not found".to_vec(),
                });
            };
            if range.starts_with("bytes */")
                && req.body.is_empty()
                && !range.ends_with(&format!("/{}", sess.data.len()))
            {
                let mut headers = BTreeMap::new();
                if !sess.data.is_empty() {
                    headers.insert("range".into(), format!("bytes=0-{}", sess.data.len() - 1));
                }
                return Ok(CloudHttpResponse {
                    status: 308,
                    headers,
                    body: Vec::new(),
                });
            }
            let total_opt = range
                .split('/')
                .nth(1)
                .and_then(|s| s.trim().parse::<usize>().ok());
            if let Some(byte_part) = range
                .strip_prefix("bytes ")
                .and_then(|s| s.split('/').next())
                && let Some((start_s, _)) = byte_part.split_once('-')
                && let Ok(start) = start_s.parse::<usize>()
                && start <= sess.data.len()
            {
                sess.data.truncate(start);
            }
            sess.data.extend_from_slice(&req.body);
            let cur_len = sess.data.len();

            if let Some(total) = total_opt
                && cur_len >= total
            {
                let finished = st.sessions.remove(&req.url).expect("session exists");
                let id = Self::alloc_id(&mut st, "drv");
                let md5 = hex::encode(Md5::digest(&finished.data));
                let meta = DriveFileMeta {
                    id: id.clone(),
                    name: finished.name,
                    mime_type: finished.mime_type,
                    size: Some(finished.data.len().to_string()),
                    md5_checksum: Some(md5),
                    parents: vec![finished.parent_id],
                };
                st.files.insert(id, (meta.clone(), finished.data));
                return Ok(CloudHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: serde_json::to_vec(&meta).unwrap_or_default(),
                });
            }

            let mut headers = BTreeMap::new();
            if cur_len > 0 {
                headers.insert("range".into(), format!("bytes=0-{}", cur_len - 1));
            }
            return Ok(CloudHttpResponse {
                status: 308,
                headers,
                body: Vec::new(),
            });
        }

        // Folder creation
        if req.method == HttpMethod::Post && req.url.contains("/drive/v3/files") {
            let meta_val: serde_json::Value =
                serde_json::from_slice(&req.body).map_err(|e| e.to_string())?;
            let id = Self::alloc_id(&mut st, "fld");
            let meta = DriveFileMeta {
                id: id.clone(),
                name: meta_val["name"].as_str().unwrap_or("folder").to_string(),
                mime_type: meta_val["mimeType"]
                    .as_str()
                    .unwrap_or(DRIVE_FOLDER_MIME)
                    .to_string(),
                size: None,
                md5_checksum: None,
                parents: meta_val["parents"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
            };
            st.files.insert(id, (meta.clone(), Vec::new()));
            return Ok(CloudHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&meta).unwrap_or_default(),
            });
        }

        // List children
        if req.method == HttpMethod::Get && req.url.contains("/drive/v3/files?q=") {
            let parent_token = req
                .url
                .split("q=")
                .nth(1)
                .and_then(|s| s.split('&').next())
                .unwrap_or("");
            let decoded = percent_decode(parent_token);
            let parent_id = decoded.split('\'').nth(1).unwrap_or("root");
            let files: Vec<DriveFileMeta> = st
                .files
                .values()
                .filter(|(m, _)| m.parents.iter().any(|p| p == parent_id))
                .map(|(m, _)| m.clone())
                .collect();
            let body =
                serde_json::to_vec(&serde_json::json!({ "files": files })).unwrap_or_default();
            return Ok(CloudHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body,
            });
        }

        // Download or metadata by ID
        if req.method == HttpMethod::Get && req.url.contains("/drive/v3/files/") {
            let after = req.url.split("/drive/v3/files/").nth(1).unwrap_or("");
            let file_id = after.split('?').next().unwrap_or("");
            let Some((meta, data)) = st.files.get(file_id) else {
                return Ok(CloudHttpResponse {
                    status: 404,
                    headers: BTreeMap::new(),
                    body: b"not found".to_vec(),
                });
            };
            if after.contains("alt=media") {
                return Ok(CloudHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: data.clone(),
                });
            }
            return Ok(CloudHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: serde_json::to_vec(meta).unwrap_or_default(),
            });
        }

        Err(format!(
            "MockGDriveTransport unhandled request: {:?} {}",
            req.method, req.url
        ))
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("00"),
                16,
            )
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resumable_upload_handles_308_chunks_429_retry_and_md5_verify() {
        let mock = Arc::new(MockGDriveTransport::new());
        mock.inject_fault(
            429,
            r#"{"error":{"errors":[{"reason":"rateLimitExceeded"}]}}"#,
        );
        let drive = GDriveProvider::new(
            "primary",
            ZeroizingSecret::from_string("ya29.test".into()),
            mock.clone(),
        )
        .with_chunk_size(256 * 1024)
        .with_policy(RateLimitPolicy::for_tests());

        let folder = drive.ensure_folder("root", "MYRON-BACKUP-261220").unwrap();
        let payload = vec![0x5Au8; 600 * 1024]; // spans 3 chunks (256k + 256k + 88k)
        let mut checkpoints = Vec::new();
        let (meta, md5) = drive
            .resumable_upload(
                &folder,
                "video.mp4",
                "video/mp4",
                Some(payload.len() as u64),
                None,
                &mut std::io::Cursor::new(&payload),
                |_uri, offset| checkpoints.push(offset),
            )
            .unwrap();
        assert!(checkpoints.len() >= 2);
        assert_eq!(meta.size_bytes(), payload.len() as u64);
        assert_eq!(meta.md5_checksum.as_deref(), Some(md5.as_str()));
        assert_eq!(drive.download_bytes(&meta.id).unwrap(), payload);

        // Quota error is mapped cleanly (non-retryable).
        mock.inject_fault(
            403,
            r#"{"error":{"errors":[{"reason":"storageQuotaExceeded"}]}}"#,
        );
        let err = drive.ensure_folder(&folder, "sub").unwrap_err();
        assert!(matches!(err, DriveError::QuotaExceeded(_)));
    }
}
