//! `aura-webui` — Optional loopback-only (`127.0.0.1`) Zero-Trust Localhost WebUI server
//! and typed `/api/v1/rpc` bridge to `aurad`.
//!
//! Security guarantees:
//! - Default OFF (`aura.webui.enabled = false`).
//! - Binds strictly to `Ipv4Addr::LOCALHOST` (`127.0.0.1:<port>`), never `0.0.0.0`.
//! - Requires a 256-bit CSPRNG `Authorization: Bearer <token>` (`0600 root:root`) on `/api/v1/rpc`.
//! - Enforces strict `Host`, `Origin`, and `Sec-Fetch-Site` validation against DNS rebinding & CSRF.

pub mod assets;
pub mod auth;
pub mod rpc_bridge;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use thiserror::Error;

pub use auth::{
    DEFAULT_WEBUI_PORT, TokenStore, WEBUI_TOKEN_BYTES, WEBUI_TOKEN_PATH, generate_token_256,
    mask_webui_token, validate_host_header, validate_origin_and_fetch_site,
};
pub use rpc_bridge::{RpcDispatcher, handle_rpc_json};

pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_RPC_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum WebUiError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("WebUI auth error: {0}")]
    Auth(String),
    #[error("WebUI server error: {0}")]
    Server(String),
}

pub type WebUiResult<T> = Result<T, WebUiError>;

/// Configuration for the loopback-only `aura-webui` HTTP/1.1 server.
#[derive(Debug, Clone)]
pub struct WebUiConfig {
    /// Loopback port on `127.0.0.1` (use `0` in tests for an OS-assigned ephemeral port).
    pub port: u16,
    /// Optional path to a compiled `aura_wasm.wasm` bundle served at `/aura_wasm.wasm`.
    pub wasm_path: Option<PathBuf>,
    /// Maximum accepted HTTP body size for `/api/v1/rpc`.
    pub max_body_bytes: usize,
}

impl Default for WebUiConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_WEBUI_PORT,
            wasm_path: None,
            max_body_bytes: MAX_RPC_BODY_BYTES,
        }
    }
}

/// Running handle for a background `aura-webui` loopback HTTP server.
pub struct WebUiHandle {
    local_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    token_store: Arc<TokenStore>,
    thread: Option<JoinHandle<()>>,
}

impl WebUiHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn bind_display(&self) -> String {
        format!("127.0.0.1:{}", self.port())
    }

    pub fn token_store(&self) -> Arc<TokenStore> {
        Arc::clone(&self.token_store)
    }

    pub fn is_running(&self) -> bool {
        !self.stop_flag.load(Ordering::SeqCst)
            && self.thread.as_ref().is_some_and(|h| !h.is_finished())
    }

    /// Cleanly stops the background HTTP listener thread.
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(50));
            let _ = handle.join();
        }
    }
}

impl Drop for WebUiHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Loopback-only pure-Rust HTTP/1.1 server (`127.0.0.1:<port>`).
pub struct WebUiServer;

impl WebUiServer {
    /// Starts the `aura-webui` server strictly bound to `127.0.0.1:<config.port>`.
    pub fn start(
        config: WebUiConfig,
        token_store: Arc<TokenStore>,
        dispatcher: Arc<dyn RpcDispatcher>,
    ) -> WebUiResult<WebUiHandle> {
        let bind_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, config.port);
        let listener = TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        debug_assert!(local_addr.ip().is_loopback());
        listener.set_nonblocking(true)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let tokens_bg = Arc::clone(&token_store);
        let bound_port = local_addr.port();
        let max_body = config.max_body_bytes.clamp(1024, MAX_RPC_BODY_BYTES);
        let wasm_path = config.wasm_path.clone();

        let thread = thread::Builder::new()
            .name("aura-webui".into())
            .spawn(move || {
                while !stop_bg.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            if !peer.ip().is_loopback() {
                                continue;
                            }
                            let tokens = Arc::clone(&tokens_bg);
                            let disp = Arc::clone(&dispatcher);
                            let wp = wasm_path.clone();
                            let _ = handle_connection(
                                stream,
                                bound_port,
                                max_body,
                                &tokens,
                                disp.as_ref(),
                                wp.as_deref(),
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => {
                            if stop_bg.load(Ordering::SeqCst) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(25));
                        }
                    }
                }
            })?;

        Ok(WebUiHandle {
            local_addr,
            stop_flag,
            token_store,
            thread: Some(thread),
        })
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request(stream: &TcpStream, max_body: usize) -> Result<HttpRequest, (u16, String)> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = (&mut reader)
        .take((MAX_HTTP_HEADER_BYTES + 1) as u64)
        .read_line(&mut request_line)
        .map_err(|_| (400, "failed reading request line".into()))?;
    if n == 0 {
        return Err((400, "empty request".into()));
    }
    if n > MAX_HTTP_HEADER_BYTES {
        return Err((431, "request line too large".into()));
    }

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP method".into()))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| (400, "missing request target".into()))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = HashMap::new();
    let mut total_header_bytes = request_line.len();
    loop {
        let mut line = String::new();
        let read = (&mut reader)
            .take((MAX_HTTP_HEADER_BYTES + 1) as u64)
            .read_line(&mut line)
            .map_err(|_| (400, "failed reading HTTP headers".into()))?;
        if read == 0 {
            break;
        }
        total_header_bytes += read;
        if total_header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err((431, "request headers too large".into()));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > max_body {
        return Err((413, format!("payload exceeds limit ({max_body} bytes)")));
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|_| (400, "incomplete HTTP request body".into()))?;
    }

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn handle_connection(
    mut stream: TcpStream,
    bound_port: u16,
    max_body: usize,
    tokens: &TokenStore,
    dispatcher: &dyn RpcDispatcher,
    wasm_path: Option<&std::path::Path>,
) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req = match read_http_request(&stream, max_body) {
        Ok(r) => r,
        Err((status, msg)) => {
            let body = serde_json::json!({ "status": "err", "code": "HTTP_ERROR", "message": msg })
                .to_string();
            return write_http_response(&mut stream, status, "application/json", body.as_bytes());
        }
    };

    // 1. Strict DNS-rebinding & CSRF protection on EVERY route
    let host_hdr = req.headers.get("host").map(String::as_str);
    if let Err(reason) = validate_host_header(host_hdr, bound_port) {
        let body = serde_json::json!({
            "status": "err",
            "code": "FORBIDDEN_HOST",
            "message": reason,
        })
        .to_string();
        return write_http_response(&mut stream, 403, "application/json", body.as_bytes());
    }

    let origin_hdr = req.headers.get("origin").map(String::as_str);
    let fetch_site_hdr = req.headers.get("sec-fetch-site").map(String::as_str);
    if let Err(reason) = validate_origin_and_fetch_site(origin_hdr, fetch_site_hdr, bound_port) {
        let body = serde_json::json!({
            "status": "err",
            "code": "FORBIDDEN_ORIGIN",
            "message": reason,
        })
        .to_string();
        return write_http_response(&mut stream, 403, "application/json", body.as_bytes());
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => write_http_response(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            assets::INDEX_HTML.as_bytes(),
        ),
        ("GET", "/app.js") => write_http_response(
            &mut stream,
            200,
            "application/javascript; charset=utf-8",
            assets::APP_JS.as_bytes(),
        ),
        ("GET", "/aura_wasm.wasm") => match assets::load_wasm_asset(wasm_path) {
            Some(bytes) => write_http_response(&mut stream, 200, "application/wasm", &bytes),
            None => write_http_response(
                &mut stream,
                404,
                "application/json",
                br#"{"status":"err","code":"NOT_FOUND","message":"aura_wasm.wasm not staged"}"#,
            ),
        },
        ("GET", "/health") => {
            let body = serde_json::json!({
                "ok": true,
                "service": "aura-webui",
                "bind": format!("127.0.0.1:{bound_port}"),
            })
            .to_string();
            write_http_response(&mut stream, 200, "application/json", body.as_bytes())
        }
        ("POST", "/api/v1/rpc") => {
            let auth_hdr = req.headers.get("authorization").map(String::as_str);
            if !tokens.verify_bearer(auth_hdr) {
                let body = serde_json::json!({
                    "status": "err",
                    "code": "UNAUTHORIZED",
                    "message": "missing or invalid Authorization: Bearer <token>",
                })
                .to_string();
                return write_http_response(&mut stream, 401, "application/json", body.as_bytes());
            }
            let (status, json) = handle_rpc_json(dispatcher, &req.body);
            write_http_response(&mut stream, status, "application/json", json.as_bytes())
        }
        (_, "/api/v1/rpc") => write_http_response(
            &mut stream,
            405,
            "application/json",
            br#"{"status":"err","code":"METHOD_NOT_ALLOWED","message":"use POST /api/v1/rpc"}"#,
        ),
        _ => write_http_response(
            &mut stream,
            404,
            "application/json",
            br#"{"status":"err","code":"NOT_FOUND","message":"route not found"}"#,
        ),
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = reason_phrase(status);
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use aura_core::{ExecutionContext, SettingSchema};
    use aura_su::{FsOps, IpcRequest, IpcResponse, MockSys};

    use super::*;

    struct MockAurad;

    impl RpcDispatcher for MockAurad {
        fn dispatch(&self, req: IpcRequest) -> IpcResponse {
            match req {
                IpcRequest::Ping => IpcResponse::ok(serde_json::json!({ "pong": true, "euid": 0 })),
                IpcRequest::GetSettingsSchema { .. } => {
                    IpcResponse::ok_serialize(&SettingSchema::simulated_demo()).unwrap()
                }
                other => IpcResponse::err("UNHANDLED", format!("{other:?}"), true),
            }
        }
    }

    fn send_raw_http(addr: SocketAddr, request: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let status = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body = raw
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    #[test]
    fn loopback_server_enforces_host_origin_bearer_and_completes_rpc_roundtrip() {
        let sys = MockSys::new();
        let token_path = std::path::Path::new(WEBUI_TOKEN_PATH);
        let tokens = Arc::new(TokenStore::load_or_create(&sys, token_path).unwrap());
        let raw_token = sys.read_to_string(token_path).unwrap();

        let cfg = WebUiConfig {
            port: 0,
            wasm_path: None,
            max_body_bytes: MAX_RPC_BODY_BYTES,
        };
        let mut handle = WebUiServer::start(cfg, Arc::clone(&tokens), Arc::new(MockAurad)).unwrap();
        let addr = handle.local_addr();
        let port = addr.port();
        assert!(addr.ip().is_loopback());
        assert!(handle.is_running());

        // 1. GET / serves IBM Carbon WebUI shell on valid Host
        let (st, html) = send_raw_http(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(st, 200);
        assert!(html.contains("AURA — Localhost WebUI"));

        // 2. DNS-rebinding Host rejected with 403
        let (st_host, body_host) = send_raw_http(
            addr,
            &format!(
                "GET /health HTTP/1.1\r\nHost: evil.attacker:{port}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(st_host, 403);
        assert!(body_host.contains("FORBIDDEN_HOST"));

        // 3. Untrusted Origin rejected with 403
        let ping_body = r#"{"op":"ping"}"#;
        let (st_origin, body_origin) = send_raw_http(
            addr,
            &format!(
                "POST /api/v1/rpc HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Origin: https://evil.example\r\n\
                 Authorization: Bearer {raw_token}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        );
        assert_eq!(st_origin, 403);
        assert!(body_origin.contains("FORBIDDEN_ORIGIN"));

        // 4. Missing or wrong Bearer token rejected with 401
        let (st_no_auth, _) = send_raw_http(
            addr,
            &format!(
                "POST /api/v1/rpc HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        );
        assert_eq!(st_no_auth, 401);

        let (st_bad_auth, _) = send_raw_http(
            addr,
            &format!(
                "POST /api/v1/rpc HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Authorization: Bearer 0000000000000000000000000000000000000000000000000000000000000000\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        );
        assert_eq!(st_bad_auth, 401);

        // 5. Authenticated RPC Ping & GetSettingsSchema succeed
        let (st_ping, body_ping) = send_raw_http(
            addr,
            &format!(
                "POST /api/v1/rpc HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Origin: http://127.0.0.1:{port}\r\n\
                 Authorization: Bearer {raw_token}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        );
        assert_eq!(st_ping, 200);
        let decoded: IpcResponse = serde_json::from_str(&body_ping).unwrap();
        assert_eq!(
            decoded,
            IpcResponse::ok(serde_json::json!({ "pong": true, "euid": 0 }))
        );

        let schema_req = serde_json::to_string(&IpcRequest::GetSettingsSchema {
            context: ExecutionContext::LocalhostWebUi,
        })
        .unwrap();
        let (st_schema, body_schema) = send_raw_http(
            addr,
            &format!(
                "POST /api/v1/rpc HTTP/1.1\r\n\
                 Host: localhost:{port}\r\n\
                 Origin: http://localhost:{port}\r\n\
                 Authorization: Bearer {raw_token}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{schema_req}",
                schema_req.len()
            ),
        );
        assert_eq!(st_schema, 200);
        assert!(body_schema.contains("ksu.default_unmount"));

        // 6. Token rotation immediately invalidates old token & accepts new token
        let _preview = tokens.rotate(&sys, token_path).unwrap();
        let new_token = sys.read_to_string(token_path).unwrap();
        let (st_old, _) = send_raw_http(
            addr,
            &format!(
                "POST /api/v1/rpc HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Authorization: Bearer {raw_token}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        );
        assert_eq!(st_old, 401);

        let (st_new, _) = send_raw_http(
            addr,
            &format!(
                "POST /api/v1/rpc HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Authorization: Bearer {new_token}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        );
        assert_eq!(st_new, 200);

        handle.stop();
        assert!(!handle.is_running());
    }
}
