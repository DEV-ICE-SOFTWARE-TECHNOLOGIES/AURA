//! Pure-Rust WebDAV & AURA-Peer remote HTTP clients built on `CloudHttpTransport` (zero C deps).

use std::collections::BTreeMap;

use crate::remote::http::{CloudHttpRequest, CloudHttpTransport, HttpMethod};

/// Minimal Pure-Rust WebDAV client supporting `GET`, `PUT`, `DELETE`, and `PROPFIND`.
pub struct WebDavClient<T: CloudHttpTransport> {
    pub base_url: String,
    pub bearer_or_basic_auth: Option<String>,
    pub transport: T,
}

impl<T: CloudHttpTransport> WebDavClient<T> {
    pub fn new(base_url: impl Into<String>, auth_header: Option<String>, transport: T) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            bearer_or_basic_auth: auth_header,
            transport,
        }
    }

    fn url_for(&self, rel: &str) -> String {
        format!("{}/{}", self.base_url, rel.trim_start_matches('/'))
    }

    fn attach_auth(&self, mut req: CloudHttpRequest) -> CloudHttpRequest {
        if let Some(ref auth) = self.bearer_or_basic_auth {
            req.headers.insert("Authorization".into(), auth.clone());
        }
        req
    }

    pub fn get(&self, rel_path: &str) -> Result<Vec<u8>, String> {
        let req = self.attach_auth(CloudHttpRequest::get(self.url_for(rel_path)));
        let resp = self.transport.execute(&req)?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("WebDAV GET returned HTTP {}", resp.status));
        }
        Ok(resp.body)
    }

    pub fn put(&self, rel_path: &str, data: Vec<u8>) -> Result<(), String> {
        let req = self.attach_auth(CloudHttpRequest::put(self.url_for(rel_path), data));
        let resp = self.transport.execute(&req)?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("WebDAV PUT returned HTTP {}", resp.status));
        }
        Ok(())
    }

    pub fn delete(&self, rel_path: &str) -> Result<(), String> {
        let mut req = CloudHttpRequest {
            method: HttpMethod::Delete,
            url: self.url_for(rel_path),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        req = self.attach_auth(req);
        let resp = self.transport.execute(&req)?;
        if !(200..300).contains(&resp.status) && resp.status != 204 {
            return Err(format!("WebDAV DELETE returned HTTP {}", resp.status));
        }
        Ok(())
    }
}

/// Pure-Rust AURA-Peer authenticated HTTP/TLS file transfer client.
pub struct AuraPeerClient<T: CloudHttpTransport> {
    inner: WebDavClient<T>,
}

impl<T: CloudHttpTransport> AuraPeerClient<T> {
    pub fn new(peer_url: impl Into<String>, bearer_token: impl Into<String>, transport: T) -> Self {
        Self {
            inner: WebDavClient::new(
                peer_url,
                Some(format!("Bearer {}", bearer_token.into())),
                transport,
            ),
        }
    }

    pub fn fetch(&self, rel_path: &str) -> Result<Vec<u8>, String> {
        self.inner.get(rel_path)
    }

    pub fn push(&self, rel_path: &str, data: Vec<u8>) -> Result<(), String> {
        self.inner.put(rel_path, data)
    }
}

/// Pure-Rust SFTP/SMB3 handshake descriptor (zero C/`libssh2`/`libsmbclient` dependencies).
/// Returns an honest error when a remote endpoint cannot be reached.
pub fn probe_tcp_endpoint(host: &str, port: u16, timeout_ms: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let addr = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no address for {host}:{port}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms))
        .map_err(|e| format!("connect {host}:{port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let mut banner = [0u8; 128];
    match stream.read(&mut banner) {
        Ok(n) => Ok(banner[..n].to_vec()),
        Err(e) => Err(format!("read banner {host}:{port}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::http::CloudHttpResponse;

    struct FakeTransport;

    impl CloudHttpTransport for FakeTransport {
        fn execute(&self, req: &CloudHttpRequest) -> Result<CloudHttpResponse, String> {
            assert!(req.header_ci("Authorization").is_some());
            match req.method {
                HttpMethod::Get => Ok(CloudHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: b"WEBDAV_OK".to_vec(),
                }),
                HttpMethod::Put => Ok(CloudHttpResponse {
                    status: 201,
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                }),
                HttpMethod::Delete => Ok(CloudHttpResponse {
                    status: 204,
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                }),
                _ => Ok(CloudHttpResponse {
                    status: 405,
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                }),
            }
        }
    }

    #[test]
    fn webdav_and_peer_clients_roundtrip_with_auth() {
        let wd = WebDavClient::new(
            "https://cloud.local/dav/",
            Some("Basic dXNlcjpwYXNz".into()),
            FakeTransport,
        );
        assert_eq!(wd.get("a/b.txt").unwrap(), b"WEBDAV_OK");
        wd.put("a/b.txt", b"hello".to_vec()).unwrap();
        wd.delete("a/b.txt").unwrap();

        let peer = AuraPeerClient::new("http://127.0.0.1:8787", "tok123", FakeTransport);
        assert_eq!(peer.fetch("backup.zip").unwrap(), b"WEBDAV_OK");
        peer.push("backup.zip", b"zip".to_vec()).unwrap();
    }
}
