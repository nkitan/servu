//! High-performance streaming static file serving with symlink-safe root containment,
//! zero-TOCTOU open + `fstat`, single-syscall fast path for small assets (<= 64 KiB),
//! 64 KiB chunk streaming for large files, `ETag`/`304`, `Range` (`206`), and XSS-safe `autoindex`.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ahash::RandomState;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use http::header::HeaderValue;
use http::{HeaderMap, Method, Response, StatusCode, header};
use percent_encoding::percent_decode_str;
use serde_json::json;
use servu_config::LocationConfig;
use tokio::fs;

use crate::body::{ServuBody, empty_body, full_body, stream_reader_body};

/// Files up to 64 KiB are read in the same blocking syscall batch as `open` + `fstat`
/// (eliminating extra threadpool round-trips); larger files stream in 64 KiB chunks.
const SMALL_FILE_INLINE_CAP: u64 = 64 * 1024;
const OPEN_FILE_CACHE_MAX_ENTRIES: usize = 4_096;
const OPEN_FILE_CACHE_TTL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone)]
struct CachedSmallFile {
    data: Bytes,
    file_len: u64,
    mtime: SystemTime,
    etag: String,
    etag_hv: HeaderValue,
    last_mod_hv: HeaderValue,
    ext_lower: Option<String>,
    cached_at: Instant,
}

type OpenFileCacheKey = (PathBuf, String, Vec<String>);

fn open_file_cache() -> &'static DashMap<OpenFileCacheKey, CachedSmallFile, RandomState> {
    static CACHE: OnceLock<DashMap<OpenFileCacheKey, CachedSmallFile, RandomState>> =
        OnceLock::new();
    CACHE.get_or_init(DashMap::default)
}

/// Outcome of attempting to serve a static file or `try_files` candidate.
#[derive(Debug)]
pub enum StaticServeOutcome {
    Response(Response<ServuBody>),
    InternalRedirect(String),
    NotFound,
}

enum OpenedAsset {
    SmallFile {
        meta: std::fs::Metadata,
        data: Bytes,
        ext_lower: Option<String>,
    },
    StreamFile {
        meta: std::fs::Metadata,
        file: std::fs::File,
        ext_lower: Option<String>,
    },
    Directory(PathBuf),
    Forbidden,
    NotFound,
}

/// Serve a static asset or directory listing for `loc` with symlink containment & streaming.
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
    let is_head = *method == Method::HEAD;
    let has_range = headers.contains_key(header::RANGE);

    // Handle `try_files $uri $uri/ /index.html` or `=404` or `@named`
    if !loc.try_files.is_empty() {
        let base_root = loc
            .root
            .clone()
            .unwrap_or_else(|| PathBuf::from("/usr/share/servu/html"));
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
            match open_contained_asset(
                base_root.clone(),
                candidate,
                loc.index.clone(),
                is_head,
                has_range,
                is_dir_check,
            )
            .await
            {
                OpenedAsset::SmallFile {
                    meta,
                    data,
                    ext_lower,
                } => {
                    return StaticServeOutcome::Response(build_file_response(
                        &meta,
                        Some(data),
                        None,
                        ext_lower.as_deref(),
                        method,
                        headers,
                        loc,
                        mime_types,
                        default_type,
                    ));
                }
                OpenedAsset::StreamFile {
                    meta,
                    file,
                    ext_lower,
                } => {
                    return StaticServeOutcome::Response(build_file_response(
                        &meta,
                        None,
                        Some(file),
                        ext_lower.as_deref(),
                        method,
                        headers,
                        loc,
                        mime_types,
                        default_type,
                    ));
                }
                OpenedAsset::Directory(_) | OpenedAsset::NotFound | OpenedAsset::Forbidden => {}
            }
        }
        return StaticServeOutcome::NotFound;
    }

    let (base_dir, rel_path) = if let Some(ref alias_dir) = loc.alias {
        let stripped = decoded_path
            .strip_prefix(&loc.pattern)
            .unwrap_or(&decoded_path)
            .to_owned();
        (alias_dir.clone(), stripped)
    } else if let Some(ref root_dir) = loc.root {
        (root_dir.clone(), decoded_path)
    } else {
        return StaticServeOutcome::NotFound;
    };

    // Bounded 200ms open_file_cache fast path for small assets (<= 64 KiB): zero spawn_blocking!
    if !has_range {
        let cache = open_file_cache();
        let cache_key = (base_dir.clone(), rel_path.clone(), loc.index.clone());
        if let Some(entry) = cache.get(&cache_key) {
            if entry.cached_at.elapsed() < OPEN_FILE_CACHE_TTL {
                return StaticServeOutcome::Response(build_cached_file_response(
                    entry.value(),
                    method,
                    headers,
                    loc,
                    mime_types,
                    default_type,
                ));
            }
            drop(entry);
            cache.remove(&cache_key);
        }
    }

    match open_contained_asset(
        base_dir.clone(),
        rel_path.clone(),
        loc.index.clone(),
        is_head,
        has_range,
        false,
    )
    .await
    {
        OpenedAsset::SmallFile {
            meta,
            data,
            ext_lower,
        } => {
            if !is_head && !has_range {
                let cache = open_file_cache();
                if cache.len() >= OPEN_FILE_CACHE_MAX_ENTRIES {
                    // Evict expired entries first; if still full, evict oldest sampled entries
                    let expired: Vec<OpenFileCacheKey> = cache
                        .iter()
                        .filter(|e| e.value().cached_at.elapsed() >= OPEN_FILE_CACHE_TTL)
                        .take(128)
                        .map(|e| e.key().clone())
                        .collect();
                    let mut evicted = 0_usize;
                    for k in expired {
                        if cache.remove(&k).is_some() {
                            evicted += 1;
                        }
                    }
                    if evicted == 0 {
                        let mut sample: Vec<(Instant, OpenFileCacheKey)> = cache
                            .iter()
                            .take(64)
                            .map(|e| (e.value().cached_at, e.key().clone()))
                            .collect();
                        sample.sort_unstable_by_key(|(ts, _)| *ts);
                        for (_, k) in sample.into_iter().take(16) {
                            cache.remove(&k);
                        }
                    }
                }
                if cache.len() < OPEN_FILE_CACHE_MAX_ENTRIES {
                    let file_len = meta.len();
                    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    let mtime_secs = mtime
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let etag = format!("\"{mtime_secs:x}-{file_len:x}\"");
                    if let (Ok(etag_hv), Ok(last_mod_hv)) = (
                        HeaderValue::from_str(&etag),
                        HeaderValue::from_str(&httpdate::fmt_http_date(mtime)),
                    ) {
                        cache.insert(
                            (base_dir, rel_path, loc.index.clone()),
                            CachedSmallFile {
                                data: data.clone(),
                                file_len,
                                mtime,
                                etag,
                                etag_hv,
                                last_mod_hv,
                                ext_lower: ext_lower.clone(),
                                cached_at: Instant::now(),
                            },
                        );
                    }
                }
            }
            StaticServeOutcome::Response(build_file_response(
                &meta,
                Some(data),
                None,
                ext_lower.as_deref(),
                method,
                headers,
                loc,
                mime_types,
                default_type,
            ))
        }
        OpenedAsset::StreamFile {
            meta,
            file,
            ext_lower,
        } => StaticServeOutcome::Response(build_file_response(
            &meta,
            None,
            Some(file),
            ext_lower.as_deref(),
            method,
            headers,
            loc,
            mime_types,
            default_type,
        )),
        OpenedAsset::Directory(dir_path) => {
            if !uri_path.ends_with('/') && auto_redirect {
                // Collapse leading slashes to prevent protocol-relative open redirects (`//evil.com/`).
                let safe_path = uri_path.trim_start_matches('/');
                let redirect_to = format!("/{safe_path}/");
                if let Ok(hv) = HeaderValue::from_str(&redirect_to) {
                    return StaticServeOutcome::Response(
                        Response::builder()
                            .status(StatusCode::MOVED_PERMANENTLY)
                            .header(header::LOCATION, hv)
                            .body(empty_body())
                            .unwrap_or_else(|_| simple_status(StatusCode::BAD_REQUEST)),
                    );
                }
                return StaticServeOutcome::Response(simple_status(StatusCode::BAD_REQUEST));
            }
            if loc.autoindex {
                return StaticServeOutcome::Response(
                    render_autoindex(&dir_path, uri_path, &loc.autoindex_format).await,
                );
            }
            StaticServeOutcome::Response(simple_status(StatusCode::FORBIDDEN))
        }
        OpenedAsset::Forbidden => {
            StaticServeOutcome::Response(simple_status(StatusCode::FORBIDDEN))
        }
        OpenedAsset::NotFound => StaticServeOutcome::NotFound,
    }
}

/// Perform lexical sanitization, symlink-resolved containment check (`canonical_target.starts_with(canonical_root)`),
/// `open` + `fstat`, and inline read for small files (<= 64 KiB) in a single `spawn_blocking` call.
async fn open_contained_asset(
    base_root: PathBuf,
    rel_path: String,
    indexes: Vec<String>,
    is_head: bool,
    has_range: bool,
    require_dir: bool,
) -> OpenedAsset {
    tokio::task::spawn_blocking(move || {
        let Some(joined) = sanitize_join(&base_root, &rel_path) else {
            return OpenedAsset::Forbidden;
        };
        let Ok(canon_root) = std::fs::canonicalize(&base_root) else {
            return OpenedAsset::NotFound;
        };
        let Ok(canon_target) = std::fs::canonicalize(&joined) else {
            return OpenedAsset::NotFound;
        };
        if !canon_target.starts_with(&canon_root) {
            return OpenedAsset::Forbidden;
        }

        let Ok(meta) = std::fs::metadata(&canon_target) else {
            return OpenedAsset::NotFound;
        };

        if meta.is_dir() {
            let idx_list: &[String] = if indexes.is_empty() { &[] } else { &indexes };
            let default_idx = ["index.html".to_owned()];
            let candidates = if idx_list.is_empty() {
                &default_idx[..]
            } else {
                idx_list
            };
            for idx_name in candidates {
                if let Some(cand) = sanitize_join(&canon_target, idx_name)
                    && let Ok(canon_cand) = std::fs::canonicalize(&cand)
                    && canon_cand.starts_with(&canon_root)
                    && let Ok(f) = std::fs::File::open(&canon_cand)
                    && let Ok(fmeta) = f.metadata()
                    && fmeta.is_file()
                {
                    return finish_open_file(f, fmeta, &canon_cand, is_head, has_range);
                }
            }
            return OpenedAsset::Directory(canon_target);
        }

        if require_dir {
            return OpenedAsset::NotFound;
        }

        if meta.is_file()
            && let Ok(f) = std::fs::File::open(&canon_target)
            && let Ok(fmeta) = f.metadata()
            && fmeta.is_file()
        {
            return finish_open_file(f, fmeta, &canon_target, is_head, has_range);
        }

        OpenedAsset::NotFound
    })
    .await
    .unwrap_or(OpenedAsset::NotFound)
}

fn finish_open_file(
    mut file: std::fs::File,
    meta: std::fs::Metadata,
    path: &Path,
    is_head: bool,
    has_range: bool,
) -> OpenedAsset {
    let ext_lower = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    if is_head {
        return OpenedAsset::SmallFile {
            meta,
            data: Bytes::new(),
            ext_lower,
        };
    }

    let len = meta.len();
    if !has_range && len <= SMALL_FILE_INLINE_CAP {
        let mut buf = Vec::with_capacity(len as usize);
        if file.read_to_end(&mut buf).is_ok() {
            return OpenedAsset::SmallFile {
                meta,
                data: Bytes::from(buf),
                ext_lower,
            };
        }
        return OpenedAsset::NotFound;
    }

    OpenedAsset::StreamFile {
        meta,
        file,
        ext_lower,
    }
}

fn build_cached_file_response(
    cached: &CachedSmallFile,
    method: &Method,
    headers: &HeaderMap,
    loc: &LocationConfig,
    mime_types: &HashMap<String, String>,
    default_type: &str,
) -> Response<ServuBody> {
    if loc.etag
        && let Some(inm) = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
        && etag_matches(inm, &cached.etag)
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, cached.etag_hv.clone())
            .header(header::LAST_MODIFIED, cached.last_mod_hv.clone())
            .body(empty_body())
            .unwrap_or_else(|_| simple_status(StatusCode::NOT_MODIFIED));
    }

    if let Some(ims) = headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(|v| v.to_str().ok())
        && let Ok(ims_time) = httpdate::parse_http_date(ims)
    {
        let mtime_secs = cached
            .mtime
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if UNIX_EPOCH + Duration::from_secs(mtime_secs) <= ims_time {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::LAST_MODIFIED, cached.last_mod_hv.clone())
                .body(empty_body())
                .unwrap_or_else(|_| simple_status(StatusCode::NOT_MODIFIED));
        }
    }

    let content_type = cached
        .ext_lower
        .as_deref()
        .and_then(|ext| mime_types.get(ext))
        .map(String::as_str)
        .unwrap_or(default_type);

    let body = if *method == Method::HEAD {
        empty_body()
    } else {
        full_body(cached.data.clone())
    };

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, cached.file_len)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::LAST_MODIFIED, cached.last_mod_hv.clone());
    if loc.etag {
        builder = builder.header(header::ETAG, cached.etag_hv.clone());
    }
    builder
        .body(body)
        .unwrap_or_else(|_| simple_status(StatusCode::INTERNAL_SERVER_ERROR))
}

#[allow(clippy::too_many_arguments)]
fn build_file_response(
    meta: &std::fs::Metadata,
    inline_data: Option<Bytes>,
    stream_file: Option<std::fs::File>,
    ext_lower: Option<&str>,
    method: &Method,
    headers: &HeaderMap,
    loc: &LocationConfig,
    mime_types: &HashMap<String, String>,
    default_type: &str,
) -> Response<ServuBody> {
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
        && etag_matches(inm, &etag_val)
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag_val)
            .header(header::LAST_MODIFIED, last_mod_val)
            .body(empty_body())
            .unwrap_or_else(|_| simple_status(StatusCode::NOT_MODIFIED));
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
                .body(empty_body())
                .unwrap_or_else(|_| simple_status(StatusCode::NOT_MODIFIED));
        }
    }

    let content_type = ext_lower
        .and_then(|ext| mime_types.get(ext))
        .map(String::as_str)
        .unwrap_or(default_type);

    // Byte-range `Range: bytes=start-end` support (RFC 9110 §14.2)
    if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok())
        && range_hdr.trim().starts_with("bytes=")
    {
        let Some((start, end)) = (if file_len > 0 {
            parse_byte_range(range_hdr, file_len)
        } else {
            None
        }) else {
            return Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{file_len}"))
                .body(empty_body())
                .unwrap_or_else(|_| simple_status(StatusCode::RANGE_NOT_SATISFIABLE));
        };
        let chunk_len = end - start + 1;
        let body = if *method == Method::HEAD {
            empty_body()
        } else if let Some(mut std_file) = stream_file {
            if std_file.seek(SeekFrom::Start(start)).is_err() {
                return simple_status(StatusCode::RANGE_NOT_SATISFIABLE);
            }
            stream_reader_body(fs::File::from_std(std_file), Some(chunk_len))
        } else if let Some(bytes) = inline_data {
            let s = start as usize;
            let e = (end as usize + 1).min(bytes.len());
            if s <= e {
                full_body(bytes.slice(s..e))
            } else {
                return simple_status(StatusCode::RANGE_NOT_SATISFIABLE);
            }
        } else {
            return simple_status(StatusCode::INTERNAL_SERVER_ERROR);
        };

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
        return builder
            .body(body)
            .unwrap_or_else(|_| simple_status(StatusCode::INTERNAL_SERVER_ERROR));
    }

    let body = if *method == Method::HEAD {
        empty_body()
    } else if let Some(bytes) = inline_data {
        full_body(bytes)
    } else if let Some(std_file) = stream_file {
        stream_reader_body(fs::File::from_std(std_file), Some(file_len))
    } else {
        return simple_status(StatusCode::INTERNAL_SERVER_ERROR);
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
    builder
        .body(body)
        .unwrap_or_else(|_| simple_status(StatusCode::INTERNAL_SERVER_ERROR))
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

async fn render_autoindex(dir: &Path, uri_path: &str, format: &str) -> Response<ServuBody> {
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
            .body(full_body(payload))
            .unwrap_or_else(|_| simple_status(StatusCode::INTERNAL_SERVER_ERROR));
    }

    let safe_uri = html_escape(uri_path);
    let mut html = format!(
        "<html>\n<head><title>Index of {safe_uri}</title></head>\n<body>\n<h1>Index of {safe_uri}</h1><hr><pre><a href=\"../\">../</a>\n"
    );
    for (name, is_dir, size, mtime) in items {
        let display_raw = if is_dir { format!("{name}/") } else { name };
        let display_safe = html_escape(&display_raw);
        let href_encoded: String = percent_encoding::utf8_percent_encode(
            display_raw.trim_end_matches('/'),
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        let href = if is_dir {
            format!("{href_encoded}/")
        } else {
            href_encoded
        };
        let ts = mtime.format("%d-%b-%Y %H:%M");
        let sz_str = if is_dir {
            "-".to_owned()
        } else {
            size.to_string()
        };
        html.push_str(&format!(
            "<a href=\"{href}\">{display_safe}</a>{:width$}{ts} {:>12}\n",
            "",
            sz_str,
            width = 50_usize.saturating_sub(display_raw.len()).max(2)
        ));
    }
    html.push_str("</pre><hr></body>\n</html>\n");

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(full_body(html))
        .unwrap_or_else(|_| simple_status(StatusCode::INTERNAL_SERVER_ERROR))
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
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

fn etag_matches(header_value: &str, etag: &str) -> bool {
    let target = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    header_value.split(',').map(str::trim).any(|candidate| {
        candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == target
    })
}

fn simple_status(code: StatusCode) -> Response<ServuBody> {
    let text = format!(
        "<html><head><title>{}</title></head><body><center><h1>{}</h1></center><hr><center>servu/{}</center></body></html>\n",
        code,
        code,
        env!("CARGO_PKG_VERSION")
    );
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(full_body(text))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_matching_handles_lists_and_weak_tags() {
        assert!(etag_matches("\"abc\", W/\"def\"", "\"def\""));
        assert!(etag_matches("W/\"abc\"", "\"abc\""));
        assert!(etag_matches("*", "\"abc\""));
        assert!(!etag_matches("\"abcd\"", "\"abc\""));
        assert!(!etag_matches("", "\"abc\""));
    }

    #[test]
    fn byte_range_parser_handles_suffix_open_and_invalid_forms() {
        assert_eq!(parse_byte_range("bytes=0-9", 100), Some((0, 9)));
        assert_eq!(parse_byte_range("bytes=10-", 100), Some((10, 99)));
        assert_eq!(parse_byte_range("bytes=-10", 100), Some((90, 99)));
        assert_eq!(parse_byte_range("bytes=-999", 100), Some((0, 99)));
        assert_eq!(parse_byte_range("bytes=50-200", 100), Some((50, 99)));
        assert_eq!(parse_byte_range("bytes=50-10", 100), None);
        assert_eq!(parse_byte_range("bytes=100-", 100), None);
        assert_eq!(parse_byte_range("bytes=-0", 100), None);
        assert_eq!(parse_byte_range("items=0-1", 100), None);
        assert_eq!(parse_byte_range("bytes=abc-def", 100), None);
    }

    #[test]
    fn sanitize_join_confines_traversal_and_strips_absolute_prefix() {
        let base = Path::new("/srv/site");
        assert_eq!(
            sanitize_join(base, "assets/../index.html"),
            Some(base.join("index.html"))
        );
        assert_eq!(sanitize_join(base, "../etc/passwd"), None);
        assert_eq!(sanitize_join(base, "a/../../etc/passwd"), None);
        assert_eq!(
            sanitize_join(base, "/assets/app.js"),
            Some(base.join("assets/app.js"))
        );
    }
}
