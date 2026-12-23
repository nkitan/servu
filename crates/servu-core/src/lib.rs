//! Core primitives, error definitions, network helpers, variable interpolation,
//! and cache-line padded lock-free telemetry for the Servu engine.

pub mod error;
pub mod net;
pub mod proxy_protocol;
pub mod telemetry;
pub mod variables;

pub use error::{Result, ServuError};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};

    use http::{HeaderMap, HeaderValue, Method, Uri, Version, header};

    use crate::net::{AccessTarget, parse_duration, parse_rate_per_sec};
    use crate::proxy_protocol::{
        PP_V2_SIG, encode_proxy_v1, encode_proxy_v2, parse_proxy_protocol,
    };
    use crate::variables::{RequestContext, generate_trace_ids, strip_host_port};

    #[test]
    fn trace_ids_validate_incoming_headers() {
        let (req_id, tp) = generate_trace_ids(Some("bad\r\nid"), Some("00-nothex-1234-01"));
        assert_ne!(req_id, "bad\r\nid");
        assert!(!req_id.contains('\r'));
        assert!(tp.starts_with("00-"));
        assert_eq!(tp.len(), 55);

        let (req_quoted, _) = generate_trace_ids(Some("bad\"id"), None);
        assert_ne!(req_quoted, "bad\"id");

        let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let (req2, tp2) = generate_trace_ids(Some("req-123_ok"), Some(valid_tp));
        assert_eq!(req2, "req-123_ok");
        assert!(tp2.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
    }

    #[test]
    fn host_and_cookie_variables_handle_ipv6_and_multi_headers() {
        assert_eq!(strip_host_port("[::1]:8080"), "[::1]");
        assert_eq!(strip_host_port("Example.COM:443"), "Example.COM");

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("[::1]:8443"));
        headers.append(header::COOKIE, HeaderValue::from_static("a=1"));
        headers.append(header::COOKIE, HeaderValue::from_static("b=2"));

        let ctx = RequestContext {
            request_id: "id".into(),
            traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into(),
            remote_addr: "127.0.0.1:1234".parse::<SocketAddr>().expect("sa"),
            local_addr: "127.0.0.1:80".parse::<SocketAddr>().expect("sa"),
            scheme: "https",
            server_name: "fallback".into(),
            method: Method::GET,
            uri: Uri::from_static("/test?x=1"),
            version: Version::HTTP_2,
            headers,
            ssl_protocol: None,
            ssl_cipher: None,
            status: 200,
            body_bytes_sent: 0,
            request_length: 0,
            request_time_secs: 0.0,
            upstream_addr: None,
            upstream_status: None,
            upstream_response_time_secs: None,
            cache_status: None,
            custom_vars: Default::default(),
        };
        assert_eq!(ctx.get_var("host"), "[::1]");
        assert_eq!(ctx.get_var("http_host"), "[::1]:8443");
        assert_eq!(ctx.get_var("cookie_a"), "1");
        assert_eq!(ctx.get_var("cookie_b"), "2");
    }

    #[test]
    fn proxy_protocol_rejects_malformed_v1_and_v2() {
        let c: SocketAddr = "198.51.100.10:50000".parse().expect("c");
        let d: SocketAddr = "203.0.113.20:443".parse().expect("d");
        let v1 = encode_proxy_v1(c, d);
        assert_eq!(
            parse_proxy_protocol(&v1)
                .expect("v1")
                .expect("some")
                .client_addr,
            Some(c)
        );
        let v2 = encode_proxy_v2(c, d, false);
        assert_eq!(
            parse_proxy_protocol(&v2)
                .expect("v2")
                .expect("some")
                .client_addr,
            Some(c)
        );

        // Bare LF without CR
        assert!(parse_proxy_protocol(b"PROXY TCP4 1.2.3.4 5.6.7.8 80 443\n").is_err());
        // Protocol / IP mismatch
        assert!(parse_proxy_protocol(b"PROXY TCP4 ::1 ::2 80 443\r\n").is_err());
        // Overlong v1 line with trailing \r\n
        let mut long_v1 = b"PROXY UNKNOWN ".to_vec();
        long_v1.extend(std::iter::repeat_n(b'a', 100));
        long_v1.extend_from_slice(b"\r\n");
        assert!(parse_proxy_protocol(&long_v1).is_err());

        // v2 invalid command 0x22
        let mut bad_cmd = PP_V2_SIG.to_vec();
        bad_cmd.extend_from_slice(&[0x22, 0x11, 0x00, 0x00]);
        assert!(parse_proxy_protocol(&bad_cmd).is_err());

        // v2 truncated AF_INET payload (<12 bytes)
        let mut trunc_v4 = PP_V2_SIG.to_vec();
        trunc_v4.extend_from_slice(&[0x21, 0x11, 0x00, 0x04, 1, 2, 3, 4]);
        assert!(parse_proxy_protocol(&trunc_v4).is_err());
    }

    #[test]
    fn net_parsers_reject_non_finite_and_match_mapped_ipv6() {
        assert!(parse_rate_per_sec("NaNr/s").is_err());
        assert!(parse_rate_per_sec("infr/s").is_err());
        assert!(parse_duration("9999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999s").is_err());

        let v6_mapped = IpAddr::V6("::ffff:10.0.0.5".parse::<Ipv6Addr>().expect("v6"));
        let net_v6 = AccessTarget::parse("::ffff:10.0.0.0/104").expect("v6 net");
        let net_v4 = AccessTarget::parse("10.0.0.0/8").expect("v4 net");
        assert!(net_v6.matches(v6_mapped));
        assert!(net_v4.matches(v6_mapped));
        let plain_v4 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5));
        assert!(net_v6.matches(plain_v4));
        assert!(net_v4.matches(plain_v4));
        assert!(!net_v6.matches(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 2))));
    }
}
