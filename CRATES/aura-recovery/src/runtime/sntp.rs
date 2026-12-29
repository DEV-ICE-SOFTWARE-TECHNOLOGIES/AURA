//! Pure-Rust SNTPv4 client (UDP port 123) with HTTP `Date:` header fallback.
//! Fixes recovery RTC clocks stuck at 1970 so `rustls` + `webpki-roots` TLS succeeds.
//! Strictly `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::converter::{RecoveryError, RecoveryResult};
use crate::runtime::sys;

pub const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;
/// 2024-01-01T00:00:00Z
pub const MIN_VALID_UNIX_SECS: i64 = 1_704_067_200;
/// 2100-01-01T00:00:00Z
pub const MAX_VALID_UNIX_SECS: i64 = 4_102_444_800;

pub const DEFAULT_NTP_SERVERS: &[&str] = &[
    "time.cloudflare.com:123",
    "pool.ntp.org:123",
    "time.google.com:123",
];
pub const DEFAULT_HTTP_DATE_FALLBACK: &str = "connectivitycheck.gstatic.com:80";

/// Decoded SNTP timestamp converted to Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntpTimestamp {
    pub unix_secs: i64,
    pub subsec_nanos: u32,
}

/// Summary returned after RTC synchronization check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcSyncReport {
    pub synced: bool,
    pub source: String,
    pub unix_secs: i64,
}

/// Builds a 48-byte SNTPv4 client request packet (`LI=0, VN=4, Mode=3` => `0x23`).
pub fn build_sntp_request() -> [u8; 48] {
    let mut pkt = [0u8; 48];
    pkt[0] = 0x23;
    pkt
}

/// Decodes and validates a 48-byte SNTPv4 server response packet.
pub fn parse_sntp_response(pkt: &[u8]) -> RecoveryResult<SntpTimestamp> {
    if pkt.len() < 48 {
        return Err(RecoveryError::UnsupportedRamdisk(
            "SNTP response shorter than 48 bytes".into(),
        ));
    }
    let li = (pkt[0] >> 6) & 0x03;
    let mode = pkt[0] & 0x07;
    let stratum = pkt[1];
    if li == 3 {
        return Err(RecoveryError::UnsupportedRamdisk(
            "SNTP server clock unsynchronized (LI=3)".into(),
        ));
    }
    if mode != 4 && mode != 5 {
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "SNTP unexpected mode {mode}"
        )));
    }
    if stratum == 0 || stratum > 15 {
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "SNTP invalid stratum {stratum} (KoD/unspecified)"
        )));
    }
    let ntp_secs = u32::from_be_bytes([pkt[40], pkt[41], pkt[42], pkt[43]]) as u64;
    let ntp_frac = u32::from_be_bytes([pkt[44], pkt[45], pkt[46], pkt[47]]) as u64;
    if ntp_secs < NTP_UNIX_EPOCH_DELTA {
        return Err(RecoveryError::UnsupportedRamdisk(
            "SNTP timestamp precedes Unix epoch".into(),
        ));
    }
    let unix_secs = (ntp_secs - NTP_UNIX_EPOCH_DELTA) as i64;
    if !(MIN_VALID_UNIX_SECS..=MAX_VALID_UNIX_SECS).contains(&unix_secs) {
        return Err(RecoveryError::UnsupportedRamdisk(format!(
            "SNTP timestamp out of sanity bounds: {unix_secs}"
        )));
    }
    let subsec_nanos = ((ntp_frac * 1_000_000_000u64) >> 32) as u32;
    Ok(SntpTimestamp {
        unix_secs,
        subsec_nanos,
    })
}

/// Parses an RFC 7231 HTTP `Date:` header (e.g. `Tue, 29 Dec 2026 11:37:10 GMT`)
/// into Unix epoch seconds using Howard Hinnant's civil-from-days formula.
pub fn parse_http_date_rfc7231(header_val: &str) -> Option<i64> {
    let after_comma = header_val
        .split_once(',')
        .map(|(_, r)| r)
        .unwrap_or(header_val)
        .trim();
    let mut parts = after_comma.split_whitespace();
    let day: u32 = parts.next()?.parse().ok()?;
    let month_s = parts.next()?;
    let year: i64 = parts.next()?.parse().ok()?;
    let hms = parts.next()?;
    let tz = parts.next()?;
    if !tz.eq_ignore_ascii_case("GMT") && !tz.eq_ignore_ascii_case("UTC") {
        return None;
    }
    let month: u32 = match month_s {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    if !(1..=31).contains(&day) {
        return None;
    }
    let mut t_parts = hms.split(':');
    let hour: i64 = t_parts.next()?.parse().ok()?;
    let min: i64 = t_parts.next()?.parse().ok()?;
    let sec: i64 = t_parts.next()?.parse().ok()?;
    if hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let unix_secs = days * 86_400 + hour * 3600 + min * 60 + sec;
    if (MIN_VALID_UNIX_SECS..=MAX_VALID_UNIX_SECS).contains(&unix_secs) {
        Some(unix_secs)
    } else {
        None
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || d == 0 || d > 31 {
        return None;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let m_adj = m as i64;
    let doy = (153 * (if m_adj > 2 { m_adj - 3 } else { m_adj + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Fetches a wall-clock timestamp via an unencrypted HTTP `HEAD /` `Date:` header fallback.
pub fn fetch_http_date_fallback(addr: &str) -> RecoveryResult<i64> {
    let host = addr.split(':').next().unwrap_or(addr);
    let sock_addr = addr
        .to_socket_addrs()
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("http date resolve: {e}")))?
        .next()
        .ok_or_else(|| RecoveryError::UnsupportedRamdisk("http date no address".into()))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3))
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("http date connect: {e}")))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("http date write: {e}")))?;
    let mut resp = [0u8; 2048];
    let n = stream
        .read(&mut resp)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("http date read: {e}")))?;
    let text = String::from_utf8_lossy(&resp[..n]);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("date")
            && let Some(secs) = parse_http_date_rfc7231(v.trim())
        {
            return Ok(secs);
        }
    }
    Err(RecoveryError::UnsupportedRamdisk(
        "HTTP Date header missing or out of bounds".into(),
    ))
}

fn query_sntp_server(addr: &str) -> RecoveryResult<SntpTimestamp> {
    let sock_addr = addr
        .to_socket_addrs()
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("sntp resolve {addr}: {e}")))?
        .next()
        .ok_or_else(|| RecoveryError::UnsupportedRamdisk(format!("sntp no addr for {addr}")))?;
    let sock = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("sntp bind: {e}")))?;
    sock.set_read_timeout(Some(Duration::from_millis(1800)))
        .ok();
    let req = build_sntp_request();
    sock.send_to(&req, sock_addr)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("sntp send: {e}")))?;
    let mut buf = [0u8; 128];
    let (n, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("sntp recv: {e}")))?;
    parse_sntp_response(&buf[..n])
}

/// Syncs `CLOCK_REALTIME` if the RTC is pre-2024 (or `force == true`).
pub fn sync_rtc_if_needed(ntp_servers: &[&str], force: bool) -> RecoveryResult<RtcSyncReport> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if !force && (MIN_VALID_UNIX_SECS..=MAX_VALID_UNIX_SECS).contains(&now_secs) {
        return Ok(RtcSyncReport {
            synced: false,
            source: "rtc_valid".into(),
            unix_secs: now_secs,
        });
    }

    let servers = if ntp_servers.is_empty() {
        DEFAULT_NTP_SERVERS
    } else {
        ntp_servers
    };
    for srv in servers {
        if let Ok(ts) = query_sntp_server(srv) {
            sys::set_realtime_clock(ts.unix_secs, ts.subsec_nanos as i64)
                .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("clock_settime: {e}")))?;
            return Ok(RtcSyncReport {
                synced: true,
                source: format!("sntp:{srv}"),
                unix_secs: ts.unix_secs,
            });
        }
    }

    let http_secs = fetch_http_date_fallback(DEFAULT_HTTP_DATE_FALLBACK)?;
    sys::set_realtime_clock(http_secs, 0)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("clock_settime(http): {e}")))?;
    Ok(RtcSyncReport {
        synced: true,
        source: format!("http_date:{DEFAULT_HTTP_DATE_FALLBACK}"),
        unix_secs: http_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sntp_resp(first_byte: u8, stratum: u8, unix_secs: i64, frac: u32) -> [u8; 48] {
        let mut p = [0u8; 48];
        p[0] = first_byte;
        p[1] = stratum;
        let ntp = (unix_secs as u64 + NTP_UNIX_EPOCH_DELTA) as u32;
        p[40..44].copy_from_slice(&ntp.to_be_bytes());
        p[44..48].copy_from_slice(&frac.to_be_bytes());
        p
    }

    #[test]
    fn sntp_decode_and_rejects_bad_packets() {
        let req = build_sntp_request();
        assert_eq!(req[0], 0x23);

        // 2026-12-29T10:37:10Z = 1798540630
        let ts = parse_sntp_response(&make_sntp_resp(0x24, 2, 1_798_540_630, 0x8000_0000)).unwrap();
        assert_eq!(ts.unix_secs, 1_798_540_630);
        assert_eq!(ts.subsec_nanos, 500_000_000);

        // LI=3 unsynchronized
        assert!(parse_sntp_response(&make_sntp_resp(0xe4, 2, 1_798_540_630, 0)).is_err());
        // Stratum=0 (KoD)
        assert!(parse_sntp_response(&make_sntp_resp(0x24, 0, 1_798_540_630, 0)).is_err());
        // Pre-2024
        assert!(parse_sntp_response(&make_sntp_resp(0x24, 2, 1_000_000_000, 0)).is_err());
        // Post-2100
        assert!(parse_sntp_response(&make_sntp_resp(0x24, 2, 4_200_000_000, 0)).is_err());
        // Truncated
        assert!(parse_sntp_response(&[0u8; 16]).is_err());
    }

    #[test]
    fn http_date_rfc7231_parses_normal_and_leap_dates() {
        assert_eq!(
            parse_http_date_rfc7231("Tue, 29 Dec 2026 10:37:10 GMT"),
            Some(1_798_540_630)
        );
        // Leap day 2024-02-29T00:00:00Z = 1709164800
        assert_eq!(
            parse_http_date_rfc7231("Thu, 29 Feb 2024 00:00:00 GMT"),
            Some(1_709_164_800)
        );
        assert!(parse_http_date_rfc7231("Thu, 01 Jan 1970 00:00:00 GMT").is_none());
        assert!(parse_http_date_rfc7231("garbage").is_none());
    }
}
