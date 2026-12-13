//! High-performance static file serving with `root`/`alias`, path-traversal protection,
//! `index`, `auto_redirect`, `ETag`/`304`, byte-range `206 Partial Content`, and `autoindex` (HTML & JSON).

use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{HeaderMap, Method, Response, StatusCode, header};
use percent_encoding::percent_decode_str;
use serde_json::json;
use servu_config::LocationConfig;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// Outcome of attempting to serve a static file or `try_files` candidate.
#[derive(Debug)]
pub enum StaticServeOutcome {
    Response(Response<Bytes>),
    InternalRedirect(String),
    NotFound,
}

/// Serve a static asset or directory listing for `loc`.
pub async fn serve_static_location(
    method: &Method,
    uri_path: &str,
    headers: &HeaderMap,
    loc: &LocationConfig,
    auto_redirect: bool,
    mime_types: &HashMap<String, String>,
    default_type: &str,
) -> StaticServeOutcome {
    if *method != Method::GET && *method != Method::HEAD {
        return StaticServeOutcome::Response(simple_status(StatusCode::METHOD_NOT_ALLOWED));
    }

    let decoded_path = percent_decode_str(uri_path)
        .decode_utf8_lossy()
        .into_owned();

    // Handle `try_files $uri $uri/ /index.html` or `=404` or `@named`
    if !loc.try_files.is_empty() {
        let base_root = loc
            .root
            .as_deref()
            .unwrap_or_else(|| Path::new("/usr/share/servu/html"));
        let last_idx = loc.try_files.len() - 1;
        for (i, candidate_raw) in loc.try_files.iter().enumerate() {
            let candidate = candidate_raw.replace("$uri", &decoded_path);
            if i == last_idx {
                if let Some(code_str) = candidate.strip_prefix('=')
                    && let Ok(code) = code_str.parse::<u16>()
                    && let Ok(sc) = StatusCode::from_u16(code)
                {
                    return StaticServeOutcome::Response(simple_status(sc));
                }
                if candidate.starts_with('@') || candidate != decoded_path {
                    return StaticServeOutcome::InternalRedirect(candidate);
                }
            }

            let is_dir_check = candidate.ends_with('/');
            if let Some(fs_path) = sanitize_join(base_root, &candidate)
                && let Ok(meta) = fs::metadata(&fs_path).await
            {
                if is_dir_check && meta.is_dir() {
                    if let Some(resp) = try_serve_directory(
                        &fs_path,
                        method,
                        headers,
                        loc,
                        mime_types,
                        default_type,
                    )
                    .await
                    {
                        return StaticServeOutcome::Response(resp);
                    }
                } else if !is_dir_check && meta.is_file() {
                    return StaticServeOutcome::Response(
                        serve_regular_file(
                            &fs_path,
                            &meta,
                            method,
                            headers,
                            loc,
                            mime_types,
                            default_type,
                        )
                        .await,
                    );
                }
            }
        }
        return StaticServeOutcome::NotFound;
    }

    // Standard `alias` or `root` resolution
    let target_fs_path = if let Some(ref alias_dir) = loc.alias {
        let stripped = decoded_path
            .strip_prefix(&loc.pattern)
            .unwrap_or(&decoded_path);
        sanitize_join(alias_dir, stripped)
    } else if let Some(ref root_dir) = loc.root {
        sanitize_join(root_dir, &decoded_path)
    } else {
        return StaticServeOutcome::NotFound;
    };

    let Some(fs_path) = target_fs_path else {
        return StaticServeOutcome::Response(simple_status(StatusCode::FORBIDDEN));
    };

    let Ok(meta) = fs::metadata(&fs_path).await else {
        return StaticServeOutcome::NotFound;
    };

    if meta.is_dir() {
        if !uri_path.ends_with('/') && auto_redirect {
            let redirect_to = format!("{uri_path}/");
            return StaticServeOutcome::Response(
                Response::builder()
                    .status(StatusCode::MOVED_PERMANENTLY)
                    .header(header::LOCATION, redirect_to)
                    .body(Bytes::new())
                    .expect("301"),
            );
        }
        if let Some(resp) =
            try_serve_directory(&fs_path, method, headers, loc, mime_types, default_type).await
        {
            return StaticServeOutcome::Response(resp);
        }
        if loc.autoindex {
            return StaticServeOutcome::Response(
                render_autoindex(&fs_path, uri_path, &loc.autoindex_format).await,
            );
        }
        return StaticServeOutcome::Response(simple_status(StatusCode::FORBIDDEN));
    }

    if meta.is_file() {
        return StaticServeOutcome::Response(
            serve_regular_file(
                &fs_path,
                &meta,
                method,
                headers,
                loc,
                mime_types,
                default_type,
            )
            .await,
        );
    }

    StaticServeOutcome::NotFound
}

async fn try_serve_directory(
    dir: &Path,
    method: &Method,
    headers: &HeaderMap,
    loc: &LocationConfig,
    mime_types: &HashMap<String, String>,
    default_type: &str,
) -> Option<Response<Bytes>> {
    let indexes = if loc.index.is_empty() {
        &["index.html".to_owned()][..]
    } else {
        &loc.index[..]
    };
    for idx_name in indexes {
        if let Some(candidate) = sanitize_join(dir, idx_name)
            && let Ok(meta) = fs::metadata(&candidate).await
            && meta.is_file()
        {
            return Some(
                serve_regular_file(
                    &candidate,
                    &meta,
                    method,
                    headers,
                    loc,
                    mime_types,
                    default_type,
                )
                .await,
            );
        }
    }
    None
}

async fn serve_regular_file(
    path: &Path,
    meta: &std::fs::Metadata,
    method: &Method,
    headers: &HeaderMap,
    loc: &LocationConfig,
    mime_types: &HashMap<String, String>,
    default_type: &str,
) -> Response<Bytes> {
    let file_len = meta.len();
    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let mtime_secs = mtime
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let etag_val = format!("\"{mtime_secs:x}-{file_len:x}\"");
    let last_mod_val = httpdate::fmt_http_date(mtime);

    if loc.etag
        && let Some(inm) = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
        && (inm.trim() == "*" || inm.contains(&etag_val))
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag_val)
            .header(header::LAST_MODIFIED, last_mod_val)
            .body(Bytes::new())
            .expect("304");
    }

    if let Some(ims_str) = headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(|v| v.to_str().ok())
        && let Ok(ims_time) = httpdate::parse_http_date(ims_str)
    {
        let ims_secs = ims_time
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if mtime_secs <= ims_secs {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::LAST_MODIFIED, last_mod_val)
                .body(Bytes::new())
                .expect("304");
        }
    }

    let content_type = path
        .extension()
        .and_then(|e| e.to_str())
        .and_then(|ext| mime_types.get(&ext.to_ascii_lowercase()))
        .map(String::as_str)
        .unwrap_or(default_type);

    // Byte-range `Range: bytes=start-end` support
    if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok())
        && file_len > 0
        && let Some((start, end)) = parse_byte_range(range_hdr, file_len)
    {
        let chunk_len = (end - start + 1) as usize;
        let mut body_bytes = Bytes::new();
        if *method == Method::GET {
            let Ok(mut file) = fs::File::open(path).await else {
                return simple_status(StatusCode::INTERNAL_SERVER_ERROR);
            };
            if file.seek(SeekFrom::Start(start)).await.is_err() {
                return simple_status(StatusCode::RANGE_NOT_SATISFIABLE);
            }
            let mut buf = vec![0_u8; chunk_len];
            if file.read_exact(&mut buf).await.is_err() {
                return simple_status(StatusCode::INTERNAL_SERVER_ERROR);
            }
            body_bytes = Bytes::from(buf);
        }

        let mut builder = Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_LENGTH, chunk_len)
            .header(
                header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{file_len}"),
            )
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::LAST_MODIFIED, last_mod_val);
        if loc.etag {
            builder = builder.header(header::ETAG, etag_val);
        }
        return builder.body(body_bytes).expect("206");
    }

    let body = if *method == Method::HEAD {
        Bytes::new()
    } else {
        match fs::read(path).await {
            Ok(vec) => Bytes::from(vec),
            Err(_) => return simple_status(StatusCode::INTERNAL_SERVER_ERROR),
        }
    };

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, file_len)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::LAST_MODIFIED, last_mod_val);
    if loc.etag {
        builder = builder.header(header::ETAG, etag_val);
    }
    builder.body(body).expect("200")
}

fn parse_byte_range(hdr: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = hdr.trim().strip_prefix("bytes=")?;
    let first_range = spec.split(',').next()?.trim();
    let (start_s, end_s) = first_range.split_once('-')?;

    if start_s.is_empty() {
        let suffix_len: u64 = end_s.parse().ok()?;
        if suffix_len == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix_len);
        Some((start, total_len - 1))
    } else {
        let start: u64 = start_s.parse().ok()?;
        if start >= total_len {
            return None;
        }
        let end = if end_s.is_empty() {
            total_len - 1
        } else {
            end_s.parse::<u64>().ok()?.min(total_len - 1)
        };
        if start <= end {
            Some((start, end))
        } else {
            None
        }
    }
}

async fn render_autoindex(dir: &Path, uri_path: &str, format: &str) -> Response<Bytes> {
    let Ok(mut rd) = fs::read_dir(dir).await else {
        return simple_status(StatusCode::FORBIDDEN);
    };

    let mut items = Vec::new();
    while let Ok(Some(entry)) = rd.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Ok(meta) = entry.metadata().await {
            let is_dir = meta.is_dir();
            let size = meta.len();
            let mtime: DateTime<Utc> = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH).into();
            items.push((name, is_dir, size, mtime));
        }
    }
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    if format.eq_ignore_ascii_case("json") {
        let arr: Vec<_> = items
            .into_iter()
            .map(|(name, is_dir, size, mtime)| {
                if is_dir {
                    json!({
                        "name": name,
                        "type": "directory",
                        "mtime": mtime.to_rfc3339(),
                    })
                } else {
                    json!({
                        "name": name,
                        "type": "file",
                        "mtime": mtime.to_rfc3339(),
                        "size": size,
                    })
                }
            })
            .collect();
        let payload = serde_json::to_vec_pretty(&arr).unwrap_or_else(|_| b"[]".to_vec());
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Bytes::from(payload))
            .expect("autoindex json");
    }

    let mut html = format!(
        "<html>\n<head><title>Index of {uri_path}</title></head>\n<body>\n<h1>Index of {uri_path}</h1><hr><pre><a href=\"../\">../</a>\n"
    );
    for (name, is_dir, size, mtime) in items {
        let display = if is_dir { format!("{name}/") } else { name };
        let ts = mtime.format("%d-%b-%Y %H:%M");
        let sz_str = if is_dir {
            "-".to_owned()
        } else {
            size.to_string()
        };
        html.push_str(&format!(
            "<a href=\"{display}\">{display}</a>{:width$}{ts} {:>12}\n",
            "",
            sz_str,
            width = 50_usize.saturating_sub(display.len()).max(2)
        ));
    }
    html.push_str("</pre><hr></body>\n</html>\n");

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Bytes::from(html))
        .expect("autoindex html")
}

/// Safely join `rel` onto `base`, rejecting any `..` traversal escaping `base`.
fn sanitize_join(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => normalized.push(seg),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::Prefix(_) => return None,
        }
    }
    Some(base.join(normalized))
}

fn simple_status(code: StatusCode) -> Response<Bytes> {
    let text = format!(
        "<html><head><title>{}</title></head><body><center><h1>{}</h1></center><hr><center>servu/{}</center></body></html>\n",
        code,
        code,
        env!("CARGO_PKG_VERSION")
    );
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Bytes::from(text))
        .expect("simple status")
}
