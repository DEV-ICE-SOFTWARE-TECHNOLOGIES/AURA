//! Pure-Rust DHCPv4 client (`DISCOVER -> OFFER -> REQUEST -> ACK`),
//! RTNETLINK IPv4 address/default-route packet builders, and `/tmp/resolv.conf` writer.
//! Strictly `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::fs;
use std::net::{SocketAddrV4, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::converter::{RecoveryError, RecoveryResult};
use crate::runtime::sys;

const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;

// RTNETLINK constants (linux/netlink.h, linux/rtnetlink.h)
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_EXCL: u16 = 0x0200;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const AF_INET: u8 = 2;
const IFF_UP: u32 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpMessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Ack = 5,
    Nak = 6,
}

/// Verified IPv4 lease parsed from a DHCPv4 `OFFER` or `ACK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpLease {
    pub yiaddr: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub prefix_len: u8,
    pub router: Option<[u8; 4]>,
    pub dns_servers: Vec<[u8; 4]>,
    pub server_id: [u8; 4],
    pub lease_secs: u32,
}

impl DhcpLease {
    pub fn ipv4_string(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.yiaddr[0], self.yiaddr[1], self.yiaddr[2], self.yiaddr[3]
        )
    }

    pub fn gateway_string(&self) -> Option<String> {
        self.router
            .map(|r| format!("{}.{}.{}.{}", r[0], r[1], r[2], r[3]))
    }

    pub fn dns_strings(&self) -> Vec<String> {
        if self.dns_servers.is_empty() {
            return vec!["1.1.1.1".into(), "9.9.9.9".into()];
        }
        self.dns_servers
            .iter()
            .map(|d| format!("{}.{}.{}.{}", d[0], d[1], d[2], d[3]))
            .collect()
    }
}

fn build_dhcp_base(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = BOOTREQUEST;
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // MAC length
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // BROADCAST flag
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    pkt
}

/// Builds a DHCPv4 `DISCOVER` packet requesting subnet mask, router, and DNS options.
pub fn build_dhcp_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = build_dhcp_base(xid, mac);
    pkt.extend_from_slice(&[53, 1, DhcpMessageType::Discover as u8]);
    pkt.extend_from_slice(&[55, 3, 1, 3, 6]); // subnet, router, DNS
    pkt.push(255);
    pkt
}

/// Builds a DHCPv4 `REQUEST` packet for `requested_ip` from `server_id`.
pub fn build_dhcp_request(
    xid: u32,
    mac: [u8; 6],
    requested_ip: [u8; 4],
    server_id: [u8; 4],
) -> Vec<u8> {
    let mut pkt = build_dhcp_base(xid, mac);
    pkt.extend_from_slice(&[53, 1, DhcpMessageType::Request as u8]);
    pkt.extend_from_slice(&[50, 4]);
    pkt.extend_from_slice(&requested_ip);
    pkt.extend_from_slice(&[54, 4]);
    pkt.extend_from_slice(&server_id);
    pkt.extend_from_slice(&[55, 3, 1, 3, 6]);
    pkt.push(255);
    pkt
}

/// Parses and validates a DHCPv4 reply packet (`OFFER`, `ACK`, or `NAK`).
pub fn parse_dhcp_reply(
    packet: &[u8],
    expected_xid: u32,
) -> RecoveryResult<(DhcpMessageType, DhcpLease)> {
    if packet.len() < 240 {
        return Err(RecoveryError::UnsupportedRamdisk(
            "DHCP reply shorter than 240 bytes".into(),
        ));
    }
    if packet[0] != BOOTREPLY {
        return Err(RecoveryError::UnsupportedRamdisk(
            "DHCP packet is not BOOTREPLY".into(),
        ));
    }
    let xid = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if xid != expected_xid {
        return Err(RecoveryError::UnsupportedRamdisk(
            "DHCP transaction ID mismatch".into(),
        ));
    }
    if packet[236..240] != DHCP_MAGIC_COOKIE {
        return Err(RecoveryError::UnsupportedRamdisk(
            "DHCP magic cookie mismatch".into(),
        ));
    }

    let mut yiaddr = [0u8; 4];
    yiaddr.copy_from_slice(&packet[16..20]);
    let mut server_id = [0u8; 4];
    server_id.copy_from_slice(&packet[20..24]);

    let mut msg_type: Option<DhcpMessageType> = None;
    let mut subnet_mask = [255, 255, 255, 0];
    let mut router: Option<[u8; 4]> = None;
    let mut dns_servers = Vec::new();
    let mut lease_secs = 3600u32;

    let mut i = 240usize;
    while i < packet.len() {
        let opt = packet[i];
        i += 1;
        if opt == 0 {
            continue;
        }
        if opt == 255 {
            break;
        }
        if i >= packet.len() {
            break;
        }
        let len = packet[i] as usize;
        i += 1;
        if i + len > packet.len() {
            return Err(RecoveryError::UnsupportedRamdisk(
                "truncated DHCP option payload".into(),
            ));
        }
        let val = &packet[i..i + len];
        i += len;

        match opt {
            53 if len == 1 => {
                msg_type = match val[0] {
                    2 => Some(DhcpMessageType::Offer),
                    5 => Some(DhcpMessageType::Ack),
                    6 => Some(DhcpMessageType::Nak),
                    _ => None,
                };
            }
            1 if len == 4 => subnet_mask.copy_from_slice(val),
            3 if len >= 4 => {
                let mut r = [0u8; 4];
                r.copy_from_slice(&val[..4]);
                router = Some(r);
            }
            6 if len >= 4 && len % 4 == 0 => {
                for &chunk in val.as_chunks::<4>().0 {
                    dns_servers.push(chunk);
                }
            }
            51 if len == 4 => {
                lease_secs = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            54 if len == 4 => server_id.copy_from_slice(val),
            _ => {}
        }
    }

    let mtype = msg_type.ok_or_else(|| {
        RecoveryError::UnsupportedRamdisk("DHCP reply missing supported message type".into())
    })?;
    if mtype == DhcpMessageType::Nak {
        return Err(RecoveryError::UnsupportedRamdisk(
            "DHCP server returned NAK".into(),
        ));
    }
    let prefix_len = u32::from_be_bytes(subnet_mask).leading_ones() as u8;
    Ok((
        mtype,
        DhcpLease {
            yiaddr,
            subnet_mask,
            prefix_len,
            router,
            dns_servers,
            server_id,
            lease_secs,
        },
    ))
}

/// Formats `/tmp/resolv.conf` with DHCP Option 6 DNS servers or fallback `1.1.1.1` / `9.9.9.9`.
pub fn format_resolv_conf(dns_servers: &[[u8; 4]]) -> String {
    let list: &[[u8; 4]] = if dns_servers.is_empty() {
        &[[1, 1, 1, 1], [9, 9, 9, 9]]
    } else {
        dns_servers
    };
    let mut out = String::new();
    for d in list {
        out.push_str(&format!("nameserver {}.{}.{}.{}\n", d[0], d[1], d[2], d[3]));
    }
    out
}

fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // patched at end
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // pid = kernel
}

fn push_rta(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = (4 - (payload.len() % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
}

fn finish_nlmsg(buf: &mut [u8]) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
}

/// Builds an `RTM_NEWLINK` message bringing `ifindex` UP (`IFF_UP`).
pub fn build_rtm_newlink_up(ifindex: u32, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    push_nlmsghdr(&mut buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    // struct ifinfomsg (16 bytes)
    buf.push(0); // ifi_family = AF_UNSPEC
    buf.push(0); // pad
    buf.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    buf.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    buf.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
    buf.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
    finish_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_NEWADDR` message assigning an IPv4 CIDR address to `ifindex`.
pub fn build_rtm_newaddr_v4(ifindex: u32, ip: [u8; 4], prefix_len: u8, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    push_nlmsghdr(
        &mut buf,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    // struct ifaddrmsg (8 bytes)
    buf.push(AF_INET);
    buf.push(prefix_len);
    buf.push(0); // ifa_flags
    buf.push(RT_SCOPE_UNIVERSE);
    buf.extend_from_slice(&ifindex.to_ne_bytes());
    push_rta(&mut buf, IFA_LOCAL, &ip);
    push_rta(&mut buf, IFA_ADDRESS, &ip);
    finish_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_NEWROUTE` message installing a default IPv4 route via `gateway`.
pub fn build_rtm_newroute_default_v4(ifindex: u32, gateway: [u8; 4], seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    push_nlmsghdr(
        &mut buf,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    // struct rtmsg (12 bytes)
    buf.extend_from_slice(&[
        AF_INET,           // rtm_family
        0,                 // rtm_dst_len (0 = default route)
        0,                 // rtm_src_len
        0,                 // rtm_tos
        RT_TABLE_MAIN,     // rtm_table
        RTPROT_BOOT,       // rtm_protocol
        RT_SCOPE_UNIVERSE, // rtm_scope
        RTN_UNICAST,       // rtm_type
    ]);
    buf.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags
    push_rta(&mut buf, RTA_GATEWAY, &gateway);
    push_rta(&mut buf, RTA_OIF, &ifindex.to_ne_bytes());
    finish_nlmsg(&mut buf);
    buf
}

/// Executes DHCPv4 `DISCOVER -> OFFER -> REQUEST -> ACK` on `iface`, configures IPv4 & default
/// route via `RTNETLINK`, and writes `resolv_conf_path`.
pub fn acquire_ipv4_and_configure(
    iface: &str,
    resolv_conf_path: &Path,
) -> RecoveryResult<DhcpLease> {
    let (ifindex, mac) = sys::get_iface_index_and_mac(iface)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("iface {iface}: {e}")))?;
    let _ = sys::rtnetlink_send_ack(&build_rtm_newlink_up(ifindex, 1));

    let sock = UdpSocket::bind(SocketAddrV4::new([0, 0, 0, 0].into(), DHCP_CLIENT_PORT))
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("dhcp bind: {e}")))?;
    sock.set_broadcast(true)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("dhcp broadcast: {e}")))?;
    sock.set_read_timeout(Some(Duration::from_millis(1200)))
        .ok();
    sys::bind_udp_to_device(&sock, iface)
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("dhcp bindtodevice: {e}")))?;

    let xid = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos())
        ^ 0xA51A_D4C9;
    let bcast = SocketAddrV4::new([255, 255, 255, 255].into(), DHCP_SERVER_PORT);

    let discover = build_dhcp_discover(xid, mac);
    let mut offer: Option<DhcpLease> = None;
    let mut rx = [0u8; 1500];
    let disc_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < disc_deadline {
        let _ = sock.send_to(&discover, bcast);
        if let Ok((n, _)) = sock.recv_from(&mut rx)
            && let Ok((DhcpMessageType::Offer, lease)) = parse_dhcp_reply(&rx[..n], xid)
        {
            offer = Some(lease);
            break;
        }
    }
    let offer = offer.ok_or_else(|| {
        RecoveryError::UnsupportedRamdisk("DHCPv4 DISCOVER timed out (no OFFER)".into())
    })?;

    let request = build_dhcp_request(xid, mac, offer.yiaddr, offer.server_id);
    let mut ack: Option<DhcpLease> = None;
    let req_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < req_deadline {
        let _ = sock.send_to(&request, bcast);
        if let Ok((n, _)) = sock.recv_from(&mut rx)
            && let Ok((DhcpMessageType::Ack, lease)) = parse_dhcp_reply(&rx[..n], xid)
        {
            ack = Some(lease);
            break;
        }
    }
    let lease = ack.ok_or_else(|| {
        RecoveryError::UnsupportedRamdisk("DHCPv4 REQUEST timed out (no ACK)".into())
    })?;

    sys::rtnetlink_send_ack(&build_rtm_newaddr_v4(
        ifindex,
        lease.yiaddr,
        lease.prefix_len,
        2,
    ))
    .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("rtnetlink newaddr: {e}")))?;

    if let Some(gw) = lease.router {
        // Ignore EEXIST if route is already present.
        match sys::rtnetlink_send_ack(&build_rtm_newroute_default_v4(ifindex, gw, 3)) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
            Err(e) => {
                return Err(RecoveryError::UnsupportedRamdisk(format!(
                    "rtnetlink newroute: {e}"
                )));
            }
        }
    }

    if let Some(parent) = resolv_conf_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(resolv_conf_path, format_resolv_conf(&lease.dns_servers))
        .map_err(|e| RecoveryError::UnsupportedRamdisk(format!("write resolv.conf: {e}")))?;

    Ok(lease)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_mock_reply(
        xid: u32,
        mtype: u8,
        yiaddr: [u8; 4],
        mask: [u8; 4],
        router: [u8; 4],
        dns: &[[u8; 4]],
        server: [u8; 4],
    ) -> Vec<u8> {
        let mut p = vec![0u8; 240];
        p[0] = BOOTREPLY;
        p[4..8].copy_from_slice(&xid.to_be_bytes());
        p[16..20].copy_from_slice(&yiaddr);
        p[20..24].copy_from_slice(&server);
        p[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        p.extend_from_slice(&[53, 1, mtype]);
        p.extend_from_slice(&[1, 4]);
        p.extend_from_slice(&mask);
        p.extend_from_slice(&[3, 4]);
        p.extend_from_slice(&router);
        if !dns.is_empty() {
            p.extend_from_slice(&[6, (dns.len() * 4) as u8]);
            for d in dns {
                p.extend_from_slice(d);
            }
        }
        p.extend_from_slice(&[51, 4, 0, 0, 0x0e, 0x10]); // 3600s
        p.extend_from_slice(&[54, 4]);
        p.extend_from_slice(&server);
        p.push(255);
        p
    }

    #[test]
    fn dhcp_discover_offer_request_ack_and_rejections() {
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let xid = 0x1234_5678;
        let disc = build_dhcp_discover(xid, mac);
        assert_eq!(disc[0], BOOTREQUEST);
        assert_eq!(&disc[236..240], &DHCP_MAGIC_COOKIE);
        assert_eq!(&disc[240..243], &[53, 1, 1]);

        let offer_pkt = build_mock_reply(
            xid,
            2,
            [192, 168, 1, 44],
            [255, 255, 255, 0],
            [192, 168, 1, 1],
            &[[192, 168, 1, 1], [8, 8, 8, 8]],
            [192, 168, 1, 1],
        );
        let (t, offer) = parse_dhcp_reply(&offer_pkt, xid).unwrap();
        assert_eq!(t, DhcpMessageType::Offer);
        assert_eq!(offer.ipv4_string(), "192.168.1.44");
        assert_eq!(offer.prefix_len, 24);
        assert_eq!(offer.dns_servers.len(), 2);

        let req = build_dhcp_request(xid, mac, offer.yiaddr, offer.server_id);
        assert_eq!(&req[240..243], &[53, 1, 3]);
        assert_eq!(&req[243..249], &[50, 4, 192, 168, 1, 44]);

        let ack_pkt = build_mock_reply(
            xid,
            5,
            [192, 168, 1, 44],
            [255, 255, 255, 0],
            [192, 168, 1, 1],
            &[],
            [192, 168, 1, 1],
        );
        let (t2, ack) = parse_dhcp_reply(&ack_pkt, xid).unwrap();
        assert_eq!(t2, DhcpMessageType::Ack);
        assert_eq!(ack.lease_secs, 3600);
        // Wrong XID rejected
        assert!(parse_dhcp_reply(&ack_pkt, 0xdead_beef).is_err());
        // NAK rejected
        let nak = build_mock_reply(
            xid,
            6,
            [0, 0, 0, 0],
            [255, 255, 255, 0],
            [0, 0, 0, 0],
            &[],
            [192, 168, 1, 1],
        );
        assert!(parse_dhcp_reply(&nak, xid).is_err());

        // resolv.conf uses DHCP DNS or falls back to 1.1.1.1 & 9.9.9.9
        assert_eq!(
            format_resolv_conf(&offer.dns_servers),
            "nameserver 192.168.1.1\nnameserver 8.8.8.8\n"
        );
        assert_eq!(
            format_resolv_conf(&[]),
            "nameserver 1.1.1.1\nnameserver 9.9.9.9\n"
        );
    }

    #[test]
    fn rtnetlink_builders_encode_expected_headers_and_attrs() {
        let link = build_rtm_newlink_up(7, 1);
        assert_eq!(
            u32::from_ne_bytes(link[0..4].try_into().unwrap()) as usize,
            link.len()
        );
        assert_eq!(
            u16::from_ne_bytes(link[4..6].try_into().unwrap()),
            RTM_NEWLINK
        );

        let addr = build_rtm_newaddr_v4(7, [10, 0, 0, 42], 24, 2);
        assert_eq!(
            u32::from_ne_bytes(addr[0..4].try_into().unwrap()) as usize,
            addr.len()
        );
        assert_eq!(
            u16::from_ne_bytes(addr[4..6].try_into().unwrap()),
            RTM_NEWADDR
        );
        assert_eq!(addr[16], AF_INET);
        assert_eq!(addr[17], 24);
        assert!(addr.windows(4).any(|w| w == [10, 0, 0, 42]));

        let route = build_rtm_newroute_default_v4(7, [10, 0, 0, 1], 3);
        assert_eq!(
            u32::from_ne_bytes(route[0..4].try_into().unwrap()) as usize,
            route.len()
        );
        assert_eq!(
            u16::from_ne_bytes(route[4..6].try_into().unwrap()),
            RTM_NEWROUTE
        );
        assert_eq!(route[16], AF_INET);
        assert_eq!(route[17], 0); // default route /0
        assert!(route.windows(4).any(|w| w == [10, 0, 0, 1]));
    }
}
