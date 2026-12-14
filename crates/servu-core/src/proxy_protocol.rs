//! HAProxy PROXY Protocol v1 (text) and v2 (binary) parser and encoder shared across
//! L7 HTTP listeners (`servu-proxy`) and L4 TCP stream proxies (`servu-stream`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Binary 12-byte magic signature for PROXY protocol v2.
pub const PP_V2_SIG: &[u8; 12] = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A";

/// Parsed PROXY protocol header result: `(override_client_addr, override_dest_addr, bytes_consumed)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedProxyHeader {
    pub client_addr: Option<SocketAddr>,
    pub dest_addr: Option<SocketAddr>,
    pub consumed: usize,
}

/// Attempt to parse a PROXY protocol v1 or v2 header from the beginning of `buf`.
/// Returns `Ok(None)` if more bytes are needed, `Ok(Some(...))` on valid header, or `Err` on malformed data.
pub fn parse_proxy_protocol(
    buf: &[u8],
) -> std::result::Result<Option<ParsedProxyHeader>, &'static str> {
    if buf.len() >= 12 && &buf[..12] == PP_V2_SIG {
        if buf.len() < 16 {
            return Ok(None);
        }
        let ver_cmd = buf[12];
        if (ver_cmd & 0xF0) != 0x20 {
            return Err("unsupported PROXY v2 version");
        }
        let cmd = ver_cmd & 0x0F;
        if cmd > 0x01 {
            return Err("unsupported PROXY v2 command");
        }
        let fam_proto = buf[13];
        let payload_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
        let total_len = 16 + payload_len;
        if buf.len() < total_len {
            return Ok(None);
        }
        if cmd == 0x00 {
            // LOCAL command (health check): keep socket addresses unchanged
            return Ok(Some(ParsedProxyHeader {
                client_addr: None,
                dest_addr: None,
                consumed: total_len,
            }));
        }
        let addr_slice = &buf[16..total_len];
        match fam_proto & 0xF0 {
            0x10 => {
                if addr_slice.len() < 12 {
                    return Err("truncated PROXY v2 IPv4 address");
                }
                // AF_INET (IPv4)
                let src_ip =
                    Ipv4Addr::new(addr_slice[0], addr_slice[1], addr_slice[2], addr_slice[3]);
                let dst_ip =
                    Ipv4Addr::new(addr_slice[4], addr_slice[5], addr_slice[6], addr_slice[7]);
                let src_port = u16::from_be_bytes([addr_slice[8], addr_slice[9]]);
                let dst_port = u16::from_be_bytes([addr_slice[10], addr_slice[11]]);
                Ok(Some(ParsedProxyHeader {
                    client_addr: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                    dest_addr: Some(SocketAddr::new(IpAddr::V4(dst_ip), dst_port)),
                    consumed: total_len,
                }))
            }
            0x20 => {
                if addr_slice.len() < 36 {
                    return Err("truncated PROXY v2 IPv6 address");
                }
                // AF_INET6 (IPv6)
                let mut src_oct = [0_u8; 16];
                let mut dst_oct = [0_u8; 16];
                src_oct.copy_from_slice(&addr_slice[0..16]);
                dst_oct.copy_from_slice(&addr_slice[16..32]);
                let src_port = u16::from_be_bytes([addr_slice[32], addr_slice[33]]);
                let dst_port = u16::from_be_bytes([addr_slice[34], addr_slice[35]]);
                Ok(Some(ParsedProxyHeader {
                    client_addr: Some(SocketAddr::new(
                        IpAddr::V6(Ipv6Addr::from(src_oct)),
                        src_port,
                    )),
                    dest_addr: Some(SocketAddr::new(
                        IpAddr::V6(Ipv6Addr::from(dst_oct)),
                        dst_port,
                    )),
                    consumed: total_len,
                }))
            }
            0x00 | 0x30 => Ok(Some(ParsedProxyHeader {
                client_addr: None,
                dest_addr: None,
                consumed: total_len,
            })),
            _ => Err("unsupported PROXY v2 address family"),
        }
    } else if buf.starts_with(b"PROXY ") {
        let Some(lf_pos) = buf.iter().position(|&b| b == b'\n') else {
            if buf.len() > 108 {
                return Err("PROXY v1 line exceeds 108-byte limit");
            }
            return Ok(None);
        };
        if lf_pos >= 108 {
            return Err("PROXY v1 line exceeds 108-byte limit");
        }
        if lf_pos == 0 || buf[lf_pos - 1] != b'\r' {
            return Err("PROXY v1 header must end with CRLF");
        }
        let line = std::str::from_utf8(&buf[..lf_pos - 1])
            .map_err(|_| "invalid UTF-8 in PROXY v1 header")?;
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() >= 2 && parts[1] == "UNKNOWN" {
            return Ok(Some(ParsedProxyHeader {
                client_addr: None,
                dest_addr: None,
                consumed: lf_pos + 1,
            }));
        }
        if parts.len() != 6 {
            return Err("malformed PROXY v1 header fields");
        }
        let (src_ip, dst_ip) = match parts[1] {
            "TCP4" => {
                let s: Ipv4Addr = parts[2]
                    .parse()
                    .map_err(|_| "invalid PROXY v1 TCP4 src IP")?;
                let d: Ipv4Addr = parts[3]
                    .parse()
                    .map_err(|_| "invalid PROXY v1 TCP4 dst IP")?;
                (IpAddr::V4(s), IpAddr::V4(d))
            }
            "TCP6" => {
                let s: Ipv6Addr = parts[2]
                    .parse()
                    .map_err(|_| "invalid PROXY v1 TCP6 src IP")?;
                let d: Ipv6Addr = parts[3]
                    .parse()
                    .map_err(|_| "invalid PROXY v1 TCP6 dst IP")?;
                (IpAddr::V6(s), IpAddr::V6(d))
            }
            _ => return Err("unsupported PROXY v1 protocol"),
        };
        let src_port: u16 = parts[4].parse().map_err(|_| "invalid PROXY v1 src port")?;
        let dst_port: u16 = parts[5].parse().map_err(|_| "invalid PROXY v1 dst port")?;
        Ok(Some(ParsedProxyHeader {
            client_addr: Some(SocketAddr::new(src_ip, src_port)),
            dest_addr: Some(SocketAddr::new(dst_ip, dst_port)),
            consumed: lf_pos + 1,
        }))
    } else if (buf.len() < 6 && b"PROXY ".starts_with(buf))
        || (buf.len() < 12 && PP_V2_SIG.starts_with(buf))
    {
        Ok(None)
    } else {
        Err("missing expected PROXY protocol v1/v2 preamble")
    }
}

/// Encode an outbound PROXY protocol v1 text header (`PROXY TCP4 ... \r\n`).
pub fn encode_proxy_v1(client: SocketAddr, dest: SocketAddr) -> Vec<u8> {
    match (servu_normalize(client), servu_normalize(dest)) {
        (SocketAddr::V4(c), SocketAddr::V4(d)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            c.ip(),
            d.ip(),
            c.port(),
            d.port()
        )
        .into_bytes(),
        (c, d) => {
            let c6 = to_v6(c);
            let d6 = to_v6(d);
            format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                c6.ip(),
                d6.ip(),
                c6.port(),
                d6.port()
            )
            .into_bytes()
        }
    }
}

/// Encode an outbound PROXY protocol v2 binary header.
pub fn encode_proxy_v2(client: SocketAddr, dest: SocketAddr, is_udp: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(PP_V2_SIG);
    out.push(0x21); // Version 2, PROXY command
    let transport_nibble = if is_udp { 0x02 } else { 0x01 };

    match (servu_normalize(client), servu_normalize(dest)) {
        (SocketAddr::V4(c), SocketAddr::V4(d)) => {
            out.push(0x10 | transport_nibble); // AF_INET
            out.extend_from_slice(&12_u16.to_be_bytes());
            out.extend_from_slice(&c.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&c.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        (c, d) => {
            let c6 = to_v6(c);
            let d6 = to_v6(d);
            out.push(0x20 | transport_nibble); // AF_INET6
            out.extend_from_slice(&36_u16.to_be_bytes());
            out.extend_from_slice(&c6.ip().octets());
            out.extend_from_slice(&d6.ip().octets());
            out.extend_from_slice(&c6.port().to_be_bytes());
            out.extend_from_slice(&d6.port().to_be_bytes());
        }
    }
    out
}

fn servu_normalize(sa: SocketAddr) -> SocketAddr {
    SocketAddr::new(crate::net::normalize_ip(sa.ip()), sa.port())
}

fn to_v6(sa: SocketAddr) -> std::net::SocketAddrV6 {
    match sa {
        SocketAddr::V6(v6) => v6,
        SocketAddr::V4(v4) => {
            std::net::SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)
        }
    }
}
