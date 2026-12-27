//! 100% Pure-Rust HTTPS client backed by `rustls` + `rustls-rustcrypto`.
//!
//! Uses the Android system CA-store (`/system/etc/security/cacerts` and
//! `/apex/com.android.conscrypt/cacerts`) with automatic `webpki-roots` fallback
//! so TLS works identically on booted Android, Custom Recovery, Linux, and Windows
//! with zero C dependencies (`no openssl-sys`, `no curl-sys`, `no aws-lc-sys`, `no ring`).

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use ureq::ResponseExt;
use ureq::config::Config as UreqConfig;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ArrayVec, DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

pub const ANDROID_CA_DIRS: &[&str] = &[
    "/system/etc/security/cacerts",
    "/apex/com.android.conscrypt/cacerts",
];

static CRYPTO_INSTALLED: OnceLock<()> = OnceLock::new();

/// Installs the pure-Rust `rustls-rustcrypto` provider as the process-wide default once.
pub fn ensure_rustls_provider_installed() {
    CRYPTO_INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::CryptoProvider::install_default(rustls_rustcrypto::provider());
    });
}

/// Pure-Rust PEM certificate parser extracting all `CERTIFICATE` blocks as DER bytes.
pub fn extract_pem_certs_der(pem: &str) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            break;
        };
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Ok(der) = BASE64_STD.decode(b64)
            && !der.is_empty()
        {
            out.push(der);
        }
        rest = &after_begin[end + END.len()..];
    }
    out
}

/// Load DER certificates from Android system CA directories if present.
pub fn load_android_ca_certs_der() -> Vec<Vec<u8>> {
    let mut certs = Vec::new();
    for dir_str in ANDROID_CA_DIRS {
        let dir = Path::new(dir_str);
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&path) {
                certs.extend(extract_pem_certs_der(&content));
            }
        }
    }
    certs
}

/// Build a `rustls::RootCertStore` combining Android CA certs + `webpki-roots` fallback.
pub fn build_combined_root_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in load_android_ca_certs_der() {
        let _ = store.add(CertificateDer::from(der));
    }
    store
}

/// Parses default IPv4 gateways from `/proc/net/route` (Linux little-endian hex format).
pub fn parse_proc_net_route_gateways(route_text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in route_text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        if dest == "00000000"
            && (flags & 0x0003) == 0x0003
            && gw_hex.len() == 8
            && let Ok(raw) = u32::from_str_radix(gw_hex, 16)
            && raw != 0
        {
            let octets = raw.to_ne_bytes();
            let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Builds a minimal RFC 1035 DNS `A` query packet for `host` with transaction id `txid`.
pub fn build_dns_query(host: &str, txid: u16) -> Result<Vec<u8>, String> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("invalid DNS host '{host}'"));
    }
    let mut pkt = Vec::with_capacity(trimmed.len() + 18);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in '{host}'"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        let step = (len as usize) + 1;
        pos = pos.checked_add(step)?;
    }
    None
}

/// Extracts IPv4 `A` records from an RFC 1035 DNS response packet (handling compression pointers).
pub fn parse_dns_a_records(pkt: &[u8], expected_txid: u16) -> Vec<Ipv4Addr> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return Vec::new();
        };
        pos = next.saturating_add(4);
        if pos > pkt.len() {
            return Vec::new();
        }
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.saturating_add(rdlen);
        if rdata_end > pkt.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(
                pkt[rdata_start],
                pkt[rdata_start + 1],
                pkt[rdata_start + 2],
                pkt[rdata_start + 3],
            ));
        }
        pos = rdata_end;
    }
    out
}

fn udp_dns_lookup_ipv4(host: &str) -> Vec<Ipv4Addr> {
    let mut servers = Vec::new();
    if let Ok(route_text) = std::fs::read_to_string("/proc/net/route") {
        servers.extend(parse_proc_net_route_gateways(&route_text));
    }
    for fallback in [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(9, 9, 9, 9),
    ] {
        if !servers.contains(&fallback) {
            servers.push(fallback);
        }
    }

    let txid = (std::process::id() as u16) ^ 0x4155;
    let Ok(query) = build_dns_query(host, txid) else {
        return Vec::new();
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));

    let mut buf = [0u8; 1500];
    for server in servers {
        let addr = SocketAddr::new(IpAddr::V4(server), 53);
        if sock.send_to(&query, addr).is_err() {
            continue;
        }
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            let addrs = parse_dns_a_records(&buf[..n], txid);
            if !addrs.is_empty() {
                return addrs;
            }
        }
    }
    Vec::new()
}

/// Pure-Rust DNS resolver that tries `DefaultResolver` first and falls back to
/// direct RFC 1035 UDP queries (default gateway + public resolvers) so static
/// `musl` binaries resolve hostnames cleanly on Android without `/etc/resolv.conf`.
#[derive(Debug, Default)]
pub struct AndroidDnsResolver;

impl Resolver for AndroidDnsResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &UreqConfig,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        if let Ok(addrs) = DefaultResolver::default().resolve(uri, config, timeout)
            && !addrs.is_empty()
        {
            return Ok(addrs);
        }

        let host = uri
            .host()
            .ok_or(ureq::Error::HostNotFound)?
            .trim_matches(|c| c == '[' || c == ']');
        let port = uri
            .port_u16()
            .or_else(|| match uri.scheme_str() {
                Some("https") => Some(443),
                Some("http") => Some(80),
                _ => None,
            })
            .ok_or(ureq::Error::HostNotFound)?;

        let mut out: ResolvedSocketAddrs =
            ArrayVec::from_fn(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));

        if let Ok(ip) = host.parse::<IpAddr>() {
            out.push(SocketAddr::new(ip, port));
            return Ok(out);
        }

        for ip in udp_dns_lookup_ipv4(host) {
            if out.len() < 16 {
                out.push(SocketAddr::new(IpAddr::V4(ip), port));
            }
        }
        if out.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(out)
    }
}

/// Build a `ureq::Agent` configured strictly with Pure-Rust `rustls-rustcrypto`
/// and [`AndroidDnsResolver`].
/// When `use_android_store` is true and Android CA certs exist, trusts the system CA store;
/// otherwise trusts `webpki-roots`.
pub fn build_ureq_agent(
    timeout_secs: u64,
    http_status_as_error: bool,
    use_android_store: bool,
) -> ureq::Agent {
    ensure_rustls_provider_installed();

    let provider = Arc::new(rustls_rustcrypto::provider());
    let android_certs: Vec<ureq::tls::Certificate<'static>> = if use_android_store {
        load_android_ca_certs_der()
            .into_iter()
            .map(|der| ureq::tls::Certificate::from_der(&der).to_owned())
            .collect()
    } else {
        Vec::new()
    };

    let roots = if !android_certs.is_empty() {
        ureq::tls::RootCerts::new_with_certs(&android_certs)
    } else {
        ureq::tls::RootCerts::WebPki
    };

    let tls_config = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider)
        .root_certs(roots)
        .build();

    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs.max(1))))
        .http_status_as_error(http_status_as_error)
        .max_redirects(8)
        .tls_config(tls_config)
        .build();
    ureq::Agent::with_parts(config, DefaultConnector::default(), AndroidDnsResolver)
}

/// Perform a strict HTTPS-only GET request using Pure-Rust `rustls`
/// (trying Android CA-store first if present, falling back to `webpki-roots`).
pub fn https_get_bytes(
    url: &str,
    extra_headers: &[(&str, &str)],
    timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err(format!("refusing non-HTTPS URL: {url}"));
    }

    let has_android_cas = ANDROID_CA_DIRS.iter().any(|d| Path::new(d).is_dir());
    let attempts: &[bool] = if has_android_cas {
        &[true, false]
    } else {
        &[false]
    };

    let ua = format!(
        "AURA-Updater/{} (Pure-Rust; rustls)",
        aura_core::aura_build_version()
    );
    let mut last_err = String::new();

    for &use_android in attempts {
        let agent = build_ureq_agent(timeout_secs, false, use_android);
        let mut req = agent.get(url).header("User-Agent", &ua);
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        if let Ok(tok) = std::env::var("AURA_GITHUB_TOKEN") {
            let trimmed = tok.trim();
            if !trimmed.is_empty() && url.contains("api.github.com") {
                req = req.header("Authorization", &format!("Bearer {trimmed}"));
            }
        }

        let mut resp = match req.call() {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("HTTPS GET {url} failed: {e}");
                continue;
            }
        };
        let status = resp.status().as_u16();
        let final_uri = resp.get_uri().to_string();
        if !final_uri.starts_with("https://") {
            return Err(format!("refusing insecure redirect target: {final_uri}"));
        }

        let mut body = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(256 * 1024 * 1024)
            .read_to_end(&mut body)
            .map_err(|e| format!("read HTTPS response from {url}: {e}"))?;

        if !(200..300).contains(&status) {
            let snippet = String::from_utf8_lossy(&body[..body.len().min(256)]);
            return Err(format!("HTTP {status} from {url}: {}", snippet.trim()));
        }
        return Ok(body);
    }

    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_parser_extracts_valid_der_blocks() {
        let sample = "\
-----BEGIN CERTIFICATE-----
AQIDBA==
-----END CERTIFICATE-----
noise
-----BEGIN CERTIFICATE-----
BQYHCA==
-----END CERTIFICATE-----
";
        let certs = extract_pem_certs_der(sample);
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0], vec![1, 2, 3, 4]);
        assert_eq!(certs[1], vec![5, 6, 7, 8]);
    }

    #[test]
    fn rejects_non_https_urls_before_network() {
        let err = https_get_bytes("http://example.com/file.zip", &[], 5).unwrap_err();
        assert!(err.contains("non-HTTPS"));
    }

    #[test]
    fn combined_root_store_contains_webpki_roots() {
        let store = build_combined_root_store();
        assert!(!store.is_empty());
    }

    #[test]
    fn dns_query_builder_and_a_record_parser_handle_cname_and_pointers() {
        let q = build_dns_query("api.github.com", 0x1234).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert!(q.ends_with(&[0x00, 0x00, 0x01, 0x00, 0x01]));

        // Build synthetic DNS response echoing question + 1 CNAME + 1 A record with 0xC00C pointer.
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
        // Answer 1: CNAME (type 5), name ptr 0xC00C, rdlen=2 (ptr to 0xC00C)
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x02, 0xC0, 0x0C,
        ]);
        // Answer 2: A (type 1), name ptr 0xC00C, rdlen=4 (140.82.121.6)
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 140, 82, 121, 6,
        ]);
        let addrs = parse_dns_a_records(&resp, 0x1234);
        assert_eq!(addrs, vec![Ipv4Addr::new(140, 82, 121, 6)]);
    }

    #[test]
    fn proc_net_route_parser_extracts_default_ipv4_gateway() {
        let gw_hex = format!("{:08x}", u32::from_ne_bytes([192, 168, 1, 1]));
        let sample = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
             wlan0\t00000000\t{gw_hex}\t0003\t0\t0\t0\t00000000\n\
             wlan0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"
        );
        assert_eq!(
            parse_proc_net_route_gateways(&sample),
            vec![Ipv4Addr::new(192, 168, 1, 1)]
        );
    }
}
