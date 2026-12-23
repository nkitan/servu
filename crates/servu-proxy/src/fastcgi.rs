//! Pure-Rust FastCGI 1.0 client (`fastcgi_pass`, `fastcgi_param`, `fastcgi_index`)
//! implementing the binary FastCGI record protocol (`FCGI_BEGIN_REQUEST`, `FCGI_PARAMS`,
//! `FCGI_STDIN`, `FCGI_STDOUT`, `FCGI_STDERR`, `FCGI_END_REQUEST`).

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Response, StatusCode, header};
use servu_config::LocationConfig;
use servu_core::variables::RequestContext;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const FCGI_VERSION_1: u8 = 1;
const FCGI_BEGIN_REQUEST: u8 = 1;
const FCGI_END_REQUEST: u8 = 3;
const FCGI_PARAMS: u8 = 4;
const FCGI_STDIN: u8 = 5;
const FCGI_STDOUT: u8 = 6;
const FCGI_STDERR: u8 = 7;
const FCGI_RESPONDER: u16 = 1;

fn write_record(out: &mut Vec<u8>, rec_type: u8, req_id: u16, payload: &[u8]) {
    let mut offset = 0;
    if payload.is_empty() {
        out.extend_from_slice(&[
            FCGI_VERSION_1,
            rec_type,
            (req_id >> 8) as u8,
            (req_id & 0xff) as u8,
            0,
            0,
            0,
            0,
        ]);
        return;
    }
    while offset < payload.len() {
        let chunk_len = (payload.len() - offset).min(65535);
        let chunk = &payload[offset..offset + chunk_len];
        let pad_len = (8 - (chunk_len % 8)) % 8;
        out.extend_from_slice(&[
            FCGI_VERSION_1,
            rec_type,
            (req_id >> 8) as u8,
            (req_id & 0xff) as u8,
            (chunk_len >> 8) as u8,
            (chunk_len & 0xff) as u8,
            pad_len as u8,
            0,
        ]);
        out.extend_from_slice(chunk);
        out.resize(out.len() + pad_len, 0);
        offset += chunk_len;
    }
}

fn encode_nv_pair(buf: &mut Vec<u8>, name: &str, val: &str) {
    encode_len(buf, name.len());
    encode_len(buf, val.len());
    buf.extend_from_slice(name.as_bytes());
    buf.extend_from_slice(val.as_bytes());
}

fn encode_len(buf: &mut Vec<u8>, len: usize) {
    if len < 128 {
        buf.push(len as u8);
    } else {
        let v = (len as u32) | 0x8000_0000;
        buf.extend_from_slice(&v.to_be_bytes());
    }
}

/// Execute a FastCGI 1.0 request against `addr` (`host:port`) and return the parsed HTTP response.
pub async fn execute_fastcgi(
    addr: &str,
    loc: &LocationConfig,
    ctx: &RequestContext,
    stdin_body: &[u8],
) -> std::result::Result<Response<Bytes>, StatusCode> {
    let mut stream = tokio::time::timeout(loc.proxy_connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let _ = stream.set_nodelay(true);

    let req_id: u16 = 1;
    let mut out = Vec::with_capacity(2048 + stdin_body.len());

    // 1. FCGI_BEGIN_REQUEST (role = FCGI_RESPONDER, flags = 0 since socket is not pooled)
    let flags = 0_u8;
    let begin_body = [
        (FCGI_RESPONDER >> 8) as u8,
        (FCGI_RESPONDER & 0xff) as u8,
        flags,
        0,
        0,
        0,
        0,
        0,
    ];
    write_record(&mut out, FCGI_BEGIN_REQUEST, req_id, &begin_body);

    // 2. FCGI_PARAMS (standard CGI/1.1 variables + HTTP_* headers + user `fastcgi_param`s)
    let mut params_buf = Vec::with_capacity(1024);
    let mut script_name = ctx.uri.path().to_owned();
    if script_name.ends_with('/')
        && let Some(ref idx) = loc.fastcgi_index
    {
        script_name.push_str(idx);
    }
    let root_str = loc
        .root
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let script_filename = if !root_str.is_empty() {
        format!("{}{}", root_str.trim_end_matches('/'), script_name)
    } else {
        script_name.clone()
    };

    let mut standard: Vec<(String, String)> = vec![
        ("GATEWAY_INTERFACE".into(), "CGI/1.1".into()),
        (
            "SERVER_SOFTWARE".into(),
            format!("servu/{}", env!("CARGO_PKG_VERSION")),
        ),
        ("SERVER_PROTOCOL".into(), format!("{:?}", ctx.version)),
        ("REQUEST_METHOD".into(), ctx.method.as_str().to_owned()),
        ("REQUEST_URI".into(), ctx.get_var("request_uri")),
        ("SCRIPT_NAME".into(), script_name),
        ("SCRIPT_FILENAME".into(), script_filename),
        ("DOCUMENT_ROOT".into(), root_str),
        (
            "QUERY_STRING".into(),
            ctx.uri.query().unwrap_or("").to_owned(),
        ),
        ("REMOTE_ADDR".into(), ctx.remote_addr.ip().to_string()),
        ("REMOTE_PORT".into(), ctx.remote_addr.port().to_string()),
        ("SERVER_ADDR".into(), ctx.local_addr.ip().to_string()),
        ("SERVER_PORT".into(), ctx.local_addr.port().to_string()),
        ("SERVER_NAME".into(), ctx.server_name.clone()),
        ("CONTENT_LENGTH".into(), stdin_body.len().to_string()),
        (
            "CONTENT_TYPE".into(),
            ctx.headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned(),
        ),
    ];

    for (hn, hv) in &ctx.headers {
        // Mitigate httpoxy (RFC 3875): never forward client `Proxy` header as `HTTP_PROXY`
        if hn.as_str().eq_ignore_ascii_case("proxy") {
            continue;
        }
        if let Ok(val) = hv.to_str() {
            let cgi_key = format!(
                "HTTP_{}",
                hn.as_str().to_ascii_uppercase().replace('-', "_")
            );
            if let Some(existing) = standard.iter_mut().find(|(k, _)| k == &cgi_key) {
                let sep = if cgi_key == "HTTP_COOKIE" { "; " } else { ", " };
                existing.1.push_str(sep);
                existing.1.push_str(val);
            } else {
                standard.push((cgi_key, val.to_owned()));
            }
        }
    }

    // User `fastcgi_param` directives override/extend standard CGI params
    for (k, v_tmpl) in &loc.fastcgi_params {
        let rendered = ctx.interpolate(v_tmpl);
        if let Some(existing) = standard.iter_mut().find(|(ek, _)| ek == k) {
            existing.1 = rendered;
        } else {
            standard.push((k.clone(), rendered));
        }
    }

    for (k, v) in &standard {
        encode_nv_pair(&mut params_buf, k, v);
    }
    write_record(&mut out, FCGI_PARAMS, req_id, &params_buf);
    write_record(&mut out, FCGI_PARAMS, req_id, &[]); // End-of-params marker

    // 3. FCGI_STDIN
    if !stdin_body.is_empty() {
        write_record(&mut out, FCGI_STDIN, req_id, stdin_body);
    }
    write_record(&mut out, FCGI_STDIN, req_id, &[]); // End-of-stdin marker

    tokio::time::timeout(loc.proxy_send_timeout, stream.write_all(&out))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    // 4. Read FastCGI response records until FCGI_END_REQUEST
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut hdr = [0_u8; 8];

    loop {
        let read_res = tokio::time::timeout(loc.proxy_read_timeout, stream.read_exact(&mut hdr))
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?;
        if read_res.is_err() {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let rec_type = hdr[1];
        let content_len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
        let pad_len = hdr[6] as usize;

        let mut payload = vec![0_u8; content_len + pad_len];
        if !payload.is_empty() {
            tokio::time::timeout(loc.proxy_read_timeout, stream.read_exact(&mut payload))
                .await
                .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
        }

        match rec_type {
            FCGI_STDOUT => {
                if stdout.len() + content_len > 64 * 1024 * 1024 {
                    return Err(StatusCode::BAD_GATEWAY);
                }
                stdout.extend_from_slice(&payload[..content_len]);
            }
            FCGI_STDERR => {
                let remaining = (64 * 1024_usize).saturating_sub(stderr.len());
                if remaining > 0 {
                    stderr.extend_from_slice(&payload[..content_len.min(remaining)]);
                }
            }
            FCGI_END_REQUEST => break,
            _ => {}
        }
    }

    if !stderr.is_empty() {
        tracing::warn!(
            fastcgi_stderr = %String::from_utf8_lossy(&stderr),
            "FastCGI upstream emitted stderr"
        );
    }

    parse_cgi_response(stdout)
}

fn parse_cgi_response(raw: Vec<u8>) -> std::result::Result<Response<Bytes>, StatusCode> {
    let crlf_pos = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let lf_pos = raw.windows(2).position(|w| w == b"\n\n");
    let split = match (crlf_pos, lf_pos) {
        (Some(c), Some(l)) => {
            if c <= l {
                Some((c, 4))
            } else {
                Some((l, 2))
            }
        }
        (Some(c), None) => Some((c, 4)),
        (None, Some(l)) => Some((l, 2)),
        (None, None) => None,
    };

    let Some((hdr_end, sep_len)) = split else {
        return Ok(Response::new(Bytes::from(raw)));
    };

    let hdr_text = String::from_utf8_lossy(&raw[..hdr_end]);
    let body_bytes = Bytes::copy_from_slice(&raw[hdr_end + sep_len..]);

    let mut status = StatusCode::OK;
    let mut builder = Response::builder();

    for line in hdr_text.lines() {
        let trimmed = line.trim_end_matches('\r');
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let k_trim = k.trim();
        let v_trim = v.trim();
        if k_trim.eq_ignore_ascii_case("Status") {
            if let Some(code_s) = v_trim.split_whitespace().next()
                && let Ok(code) = code_s.parse::<u16>()
                && let Ok(sc) = StatusCode::from_u16(code)
            {
                status = sc;
            }
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k_trim.as_bytes()),
            HeaderValue::from_str(v_trim),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    builder
        .status(status)
        .body(body_bytes)
        .map_err(|_| StatusCode::BAD_GATEWAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgi_status_and_headers() {
        let raw = b"Status: 201 Created\r\nContent-Type: text/plain\r\nX-Test: ok\r\n\r\nhello";
        let resp = parse_cgi_response(raw.to_vec()).expect("cgi response");
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain"
        );
        assert_eq!(resp.headers().get("x-test").unwrap(), "ok");
        assert_eq!(resp.body().as_ref(), b"hello");
    }

    #[test]
    fn raw_body_without_cgi_headers_defaults_to_ok() {
        let resp = parse_cgi_response(b"plain-body".to_vec()).expect("cgi response");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().as_ref(), b"plain-body");
    }

    #[test]
    fn invalid_header_values_are_ignored_not_injected() {
        let raw = b"Content-Type: text/plain\r\nX-Bad: a\rb\r\n\r\nbody";
        let resp = parse_cgi_response(raw.to_vec()).expect("cgi response");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("x-bad").is_none());
        assert_eq!(resp.body().as_ref(), b"body");
    }
}
