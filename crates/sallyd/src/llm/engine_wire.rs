//! One HTTP exchange with an inference engine (ARCHITECTURE §4.4): one request, one connection.
//! hyper frames it; the bounds are here (RT-INF-08). A reply's head is at most [`MAX_HEAD`] bytes,
//! and every byte read off the connection counts toward the exchange's cap before anything is
//! decoded: heads, chunk framing and body alike. The connection here is a pair in memory; the
//! engine's own is on its instance's thread (`sandbox/infer_thread.rs`), whose reads are plain reads,
//! so a descriptor sent along never becomes one of `sallyd`'s: the kernel closes it, on that thread
//! (THREAT_MODEL.md, section 6).
//! TODO(#550): refuse descriptors on the socket itself once rustix has `SO_PASSRIGHTS`.
//!
//! The connection is driven by whoever waits on the exchange, never by a task of its own: once
//! an [`Exchange`] is dropped the instance's thread is told to close the engine's stream.

use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1::{Builder, Connection};
use hyper::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING};
use hyper::{HeaderMap, Method, Request, StatusCode, Version};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::egress::response_head::{HeadWatch, Names};

/// Most bytes in the head of a reply.
pub const MAX_HEAD: usize = 16 * 1024;
/// Most header lines in it.
const MAX_HEADERS: usize = 64;

/// Why an exchange failed. Says nothing of the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WireFault {
    /// The connection ended, or broke, before the reply did.
    #[error("the engine's connection ended early")]
    EarlyEnd,
    /// Not the HTTP this broker accepts, or past a bound.
    #[error("malformed engine reply")]
    Malformed,
}

/// A `GET` of `path`, with the fixed head.
///
/// # Errors
/// hyper's, for a `path` that is none; the callers' are constants.
pub(super) fn get(path: &'static str) -> Result<Request<Full<Bytes>>, hyper::http::Error> {
    fixed(Method::GET, path).body(Full::default())
}

/// A `POST` of the JSON `body` to `path`, with the fixed head.
///
/// # Errors
/// As [`get`].
pub(super) fn post(
    path: &'static str,
    body: impl Into<Bytes>,
) -> Result<Request<Full<Bytes>>, hyper::http::Error> {
    let body = body.into();
    fixed(Method::POST, path)
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, body.len())
        .body(Full::new(body))
}

fn fixed(method: Method, path: &'static str) -> hyper::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, "localhost")
        .header(CONNECTION, "close")
}

/// Most bytes taken by one read: hyper offers all the room it has, and it is cleared first.
const READ: usize = 16_384;

/// Every byte read is counted; the one past the cap fails the read. A write that fails since the
/// engine has closed, or reads no more, counts as done: it may have answered before it had the whole
/// request, and the reads tell, by that answer or by the end of the stream. The instance's thread
/// reads on after the same two failures (`egress/carry.rs`, `FailedWrite`).
struct Counted<S> {
    inner: S,
    left: usize,
    /// Reads the names in the reply's head.
    head: HeadWatch,
}

/// The cap was passed.
#[derive(Debug, thiserror::Error)]
#[error("past the cap")]
struct PastCap;

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.left == 0 {
            // Only the end may follow.
            let mut byte = [0u8; 1];
            let mut one = ReadBuf::new(&mut byte);
            ready!(Pin::new(&mut me.inner).poll_read(cx, &mut one))?;
            return Poll::Ready(if one.filled().is_empty() {
                Ok(())
            } else {
                Err(io::Error::other(PastCap))
            });
        }
        let room = buf.remaining().min(me.left).min(READ);
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(room));
        ready!(Pin::new(&mut me.inner).poll_read(cx, &mut part))?;
        me.head.push(part.filled());
        let read = part.filled().len();
        buf.advance(read);
        me.left = me.left.saturating_sub(read);
        Poll::Ready(Ok(()))
    }
}

/// `wrote`, or all of `len` when the engine has closed. A close with bytes it had not read is a
/// reset.
fn unless_closed(wrote: io::Result<usize>, len: usize) -> io::Result<usize> {
    use io::ErrorKind::{BrokenPipe, ConnectionReset};
    match wrote {
        Err(e) if matches!(e.kind(), BrokenPipe | ConnectionReset) => Ok(len),
        other => other,
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let wrote = Pin::new(&mut self.get_mut().inner).poll_write(cx, buf);
        wrote.map(|w| unless_closed(w, buf.len()))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let wrote = Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs);
        wrote.map(|w| unless_closed(w, bufs.iter().map(|b| b.len()).sum()))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// hyper's side of the connection.
type Http<S> = Connection<TokioIo<Counted<S>>, Full<Bytes>>;

/// The connection, driven while something on it is awaited.
struct Driven<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// `None` once it has ended.
    conn: Option<Pin<Box<Http<S>>>>,
    /// Why it ended, if that was a failure: what waited on it learns only that it is gone.
    failed: Option<WireFault>,
}

impl<S> Driven<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Drives the connection until `wanted` is ready.
    async fn until<F: Future>(&mut self, wanted: F) -> F::Output {
        let mut wanted = pin!(wanted);
        std::future::poll_fn(|cx| {
            loop {
                if let Poll::Ready(out) = wanted.as_mut().poll(cx) {
                    return Poll::Ready(out);
                }
                let Some(conn) = self.conn.as_mut() else {
                    return Poll::Pending;
                };
                let ended = ready!(conn.as_mut().poll(cx));
                self.failed = ended.err().map(|e| fault(&e));
                self.conn = None;
            }
        })
        .await
    }

    /// The fault behind `e`: the connection's own, if that is what failed.
    fn fault(&self, e: &hyper::Error) -> WireFault {
        self.failed.unwrap_or_else(|| fault(e))
    }
}

/// What `e` says of the engine: a connection that ended or broke is an early end, and anything
/// else (bytes hyper refuses, bytes before the request, the cap) is malformed. Of a break the
/// instance's thread passes on the kind alone (`egress/pair.rs`): `ConnectionReset` is the engine's
/// close with bytes it had not read, `ConnectionAborted` a thread that let go of the connection.
fn fault(e: &hyper::Error) -> WireFault {
    use std::error::Error as _;
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    // A request that was never sent carries the reason inside.
    if let Some(inner) = e.source().and_then(|s| s.downcast_ref::<hyper::Error>()) {
        return fault(inner);
    }
    let ended = match e.source().and_then(|s| s.downcast_ref::<io::Error>()) {
        Some(io) => {
            io.raw_os_error().is_some()
                || matches!(
                    io.kind(),
                    UnexpectedEof | BrokenPipe | ConnectionReset | ConnectionAborted
                )
        }
        None => e.is_incomplete_message() || e.is_canceled(),
    };
    if ended {
        WireFault::EarlyEnd
    } else {
        WireFault::Malformed
    }
}

/// A reply whose head has been read.
pub(super) struct Exchange<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    status: StatusCode,
    body: Incoming,
    conn: Driven<S>,
}

impl<S> Exchange<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Sends `request` on `stream` and reads the head of the reply; at most `cap` bytes are read
    /// in all.
    ///
    /// # Errors
    /// [`WireFault`].
    pub(super) async fn begin(
        stream: S,
        request: Request<Full<Bytes>>,
        cap: usize,
    ) -> Result<Self, WireFault> {
        // Armed at once: a connection carries this one reply.
        let watch = HeadWatch::idle(MAX_HEAD);
        watch.arm();
        let io = TokioIo::new(Counted {
            inner: stream,
            left: cap,
            head: watch.clone(),
        });
        let (mut sender, conn) = Builder::new()
            .max_headers(MAX_HEADERS)
            .max_header_size(MAX_HEAD)
            .handshake(io)
            .await
            .map_err(|e| fault(&e))?;
        let mut conn = Driven {
            conn: Some(Box::pin(conn)),
            failed: None,
        };
        let reply = conn.until(sender.send_request(request)).await;
        let reply = reply.map_err(|e| conn.fault(&e))?;
        let (head, body) = reply.into_parts();
        if !accepted(head.version, head.status, &head.headers, watch.names()) {
            return Err(WireFault::Malformed);
        }
        Ok(Self {
            status: head.status,
            body,
            conn,
        })
    }

    /// The reply's status, 200 or more.
    pub(super) fn status(&self) -> u16 {
        self.status.as_u16()
    }

    /// The next bytes of the body; `None` at its end.
    ///
    /// # Errors
    /// [`WireFault`]; the exchange is then over.
    pub(super) async fn next(&mut self) -> Result<Option<Bytes>, WireFault> {
        loop {
            match self.conn.until(self.body.frame()).await {
                None => return Ok(None),
                Some(Err(e)) => return Err(self.conn.fault(&e)),
                // Trailers are dropped: nothing here has a use for one.
                Some(Ok(frame)) => {
                    if let Ok(bytes) = frame.into_data() {
                        return Ok(Some(bytes));
                    }
                }
            }
        }
    }
}

/// Whether a head is one this broker goes on from: HTTP/1.1, a final status and, for a 200, a
/// body whose end the engine marks: one `Content-Length`, or `chunked` and nothing else. A body
/// that ends with the connection cannot be told from one cut short. `names` is what the broker
/// itself read from the head's bytes, since from 1.13 on hyper drops a `Content-Length` beside
/// `Transfer-Encoding` from `headers`; without an answer there, nothing is accepted.
fn accepted(
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    names: Option<Names>,
) -> bool {
    let Some(names) = names else {
        return false;
    };
    let lengths = headers.get_all(CONTENT_LENGTH).iter().count();
    let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
    let framed = match (names, lengths, codings.next(), codings.next()) {
        (Names::NotBoth, 1, None, _) => true,
        (Names::NotBoth, 0, Some(coding), None) => {
            coding.as_bytes().eq_ignore_ascii_case(b"chunked")
        }
        _ => false,
    };
    version == Version::HTTP_11
        && !status.is_informational()
        && (framed || status != StatusCode::OK)
}

#[cfg(test)]
#[path = "engine_wire_tests.rs"]
mod tests;
