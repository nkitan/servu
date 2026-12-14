//! Unified zero-copy streaming HTTP body helpers (`BoxBody<Bytes, io::Error>`).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body::{Body, Frame, SizeHint};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, Limited, StreamBody};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::io::ReaderStream;

/// Streaming body type shared across HTTP/1.1, HTTP/2, HTTP/3, static files, and reverse proxy.
pub type ServuBody = BoxBody<Bytes, io::Error>;

/// Wrap an in-memory `Bytes` buffer as a `ServuBody`.
#[inline]
pub fn full_body(data: impl Into<Bytes>) -> ServuBody {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Empty `ServuBody`.
#[inline]
pub fn empty_body() -> ServuBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

/// Stream any `AsyncRead` (e.g., `tokio::fs::File`) in 64 KiB chunks with constant memory.
pub fn stream_reader_body<R>(reader: R, exact_len: Option<u64>) -> ServuBody
where
    R: AsyncRead + Unpin + Send + Sync + 'static,
{
    let stream = match exact_len {
        Some(len) => ReaderStream::with_capacity(reader.take(len), 64 * 1024),
        None => ReaderStream::with_capacity(reader.take(u64::MAX), 64 * 1024),
    };
    let frame_stream = stream.map_ok(Frame::data);
    let inner = StreamBody::new(frame_stream);
    BoxBody::new(SizedStreamBody { inner, exact_len })
}

/// Wrap a `hyper::body::Incoming` directly into a streaming `ServuBody` with zero buffering.
pub fn incoming_to_servu_body(incoming: hyper::body::Incoming) -> ServuBody {
    incoming.map_err(io::Error::other).boxed()
}

/// Wrap a `hyper::body::Incoming` with a strict byte cap enforced while streaming.
pub fn limited_incoming_body(incoming: hyper::body::Incoming, max_bytes: usize) -> ServuBody {
    Limited::new(incoming, max_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
        .boxed()
}

/// Wrap any `ServuBody` with a strict byte cap enforced while streaming.
pub fn limit_servu_body(body: ServuBody, max_bytes: usize) -> ServuBody {
    Limited::new(body, max_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
        .boxed()
}

/// Collect a `ServuBody` into `Bytes` (only called on routes that require buffering,
/// such as `api write=on`, `proxy_cache`, `sub_filter`, or `gzip`).
pub async fn collect_body_bytes(body: ServuBody) -> io::Result<Bytes> {
    body.collect().await.map(|c| c.to_bytes())
}

/// Collect a `ServuBody` into `Bytes` with a strict maximum byte cap.
pub async fn collect_body_bytes_limited(body: ServuBody, max_bytes: usize) -> io::Result<Bytes> {
    Limited::new(body, max_bytes)
        .collect()
        .await
        .map(|c| c.to_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// Wrapper preserving exact `Content-Length` `SizeHint` on streamed file bodies.
struct SizedStreamBody<B> {
    inner: B,
    exact_len: Option<u64>,
}

impl<B> Body for SizedStreamBody<B>
where
    B: Body<Data = Bytes, Error = io::Error> + Unpin,
{
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn size_hint(&self) -> SizeHint {
        match self.exact_len {
            Some(n) => SizeHint::with_exact(n),
            None => self.inner.size_hint(),
        }
    }
}
