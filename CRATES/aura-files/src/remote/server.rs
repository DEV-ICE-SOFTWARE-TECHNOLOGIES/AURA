//! Real 1-Tap HTTP file server (`127.0.0.1` / LAN) with strict bearer-token authentication
//! and canonical root path containment (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Running 1-Tap HTTP/WebDAV loopback file server handle (stops cleanly on drop).
pub struct OneTapHttpServer {
    pub bind_addr: String,
    pub bearer_token: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl OneTapHttpServer {
    /// Starts a 1-Tap HTTP file server serving `root_dir` on `bind_addr` (e.g. `"127.0.0.1:0"`).
    /// Requires `Authorization: Bearer <bearer_token>` on every request.
    pub fn start(
        bind_addr: &str,
        root_dir: PathBuf,
        bearer_token: impl Into<String>,
    ) -> Result<Self, String> {
        let token = bearer_token.into();
        if token.len() < 16 {
            return Err("bearer token must be at least 16 characters".into());
        }
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let token_bg = token.clone();
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_client(stream, &root_dir, &token_bg);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            bearer_token: token,
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for OneTapHttpServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn safe_join(root: &Path, req_path: &str) -> Option<PathBuf> {
    let clean = req_path
        .split('?')
        .next()
        .unwrap_or("")
        .trim_start_matches('/');
    let mut out = root.to_path_buf();
    for comp in Path::new(clean).components() {
        match comp {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn send_resp(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, root: &Path, expected_token: &str) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");

    let mut auth_ok = false;
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                let want = format!("Bearer {expected_token}");
                auth_ok = v.trim() == want;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }

    if !auth_ok {
        send_resp(
            &mut stream,
            "401 Unauthorized",
            "text/plain",
            b"unauthorized",
        );
        return Ok(());
    }
    let Some(target) = safe_join(root, raw_path) else {
        send_resp(&mut stream, "403 Forbidden", "text/plain", b"forbidden");
        return Ok(());
    };

    match method {
        "GET" => match fs::read(&target) {
            Ok(bytes) => send_resp(&mut stream, "200 OK", "application/octet-stream", &bytes),
            Err(_) => send_resp(&mut stream, "404 Not Found", "text/plain", b"not found"),
        },
        "PUT" => {
            let capped = content_len.min(64 * 1024 * 1024);
            let mut body = vec![0u8; capped];
            reader.read_exact(&mut body)?;
            if let Some(parent) = target.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match fs::write(&target, &body) {
                Ok(()) => send_resp(&mut stream, "201 Created", "text/plain", b"created"),
                Err(_) => send_resp(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain",
                    b"write error",
                ),
            }
        }
        _ => send_resp(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            b"method not allowed",
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onetap_server_enforces_bearer_auth_and_containment() {
        let dir = std::env::temp_dir().join(format!("aura-onetap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("note.txt"), b"HELLO_PEER").unwrap();

        let token = "0123456789abcdef0123456789abcdef";
        let mut srv = OneTapHttpServer::start("127.0.0.1:0", dir.clone(), token).unwrap();
        let addr = srv.bind_addr.clone();

        // Missing auth -> 401
        let mut s = TcpStream::connect(&addr).unwrap();
        s.write_all(b"GET /note.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 401"));

        // Valid auth -> 200
        let mut s = TcpStream::connect(&addr).unwrap();
        let req = format!(
            "GET /note.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(resp.ends_with("HELLO_PEER"));

        // Traversal -> 403
        let mut s = TcpStream::connect(&addr).unwrap();
        let req = format!(
            "GET /../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"));

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
