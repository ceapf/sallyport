//! The bytes of one client's connection between the thread that owns the client's stream and the
//! proxy on the daemon's thread: one buffer of a fixed size for each direction, in memory. Nothing
//! here makes a system call on a stream, so neither side can hold the other's thread in one.
//!
//! What the two sides tell each other beside the bytes:
//! - a side that ends its sending half (`shutdown`) ends what the other reads, and no more;
//! - the proxy's half, dropped, tells the thread that the proxy is done with the connection
//!   ([`Writer::reader_gone`], [`Reader::writer_gone`]), which a half-close does not;
//! - a read of the client's stream that failed reaches the proxy as that error ([`Writer::fail`]),
//!   behind the bytes that came before it, never as an end.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Bytes one direction holds at most. The buffer never grows past it: a connection's pair and the
/// thread's two copy buffers (`carry.rs`) are 12 KiB together (RT-NET-09).
pub const PIPE_BYTES: usize = 4 * 1024;

/// How a direction's writing side ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// It said that nothing more comes.
    Whole,
    /// It failed, or left without a word.
    Failed(io::ErrorKind),
}

/// One direction.
#[derive(Debug)]
struct Pipe {
    held: VecDeque<u8>,
    ended: Option<Ended>,
    writer_gone: bool,
    reader_gone: bool,
    /// The reader's task, while it waits for bytes, for the end or for the writer to be gone.
    reading: Option<Waker>,
    /// The writer's task, while it waits for room or for the reader to be gone.
    writing: Option<Waker>,
}

#[derive(Debug)]
struct Shared(Mutex<Pipe>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Pipe> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the pipe, then wakes whom `change` returns, with the lock released: a wake of a
    /// task on the other thread is a system call.
    fn change(&self, change: impl FnOnce(&mut Pipe) -> Option<Waker>) {
        let woken = change(&mut self.lock());
        if let Some(w) = woken {
            w.wake();
        }
    }
}

/// The side of a direction that takes its bytes out.
#[derive(Debug)]
pub struct Reader(Arc<Shared>);

/// The side of a direction that puts bytes in.
#[derive(Debug)]
pub struct Writer(Arc<Shared>);

/// One direction, empty.
fn pipe() -> (Writer, Reader) {
    let shared = Arc::new(Shared(Mutex::new(Pipe {
        held: VecDeque::with_capacity(PIPE_BYTES),
        ended: None,
        writer_gone: false,
        reader_gone: false,
        reading: None,
        writing: None,
    })));
    (Writer(Arc::clone(&shared)), Reader(shared))
}

impl Reader {
    /// Resolves once the writer is dropped; a writer that only ended is still there.
    pub async fn writer_gone(&mut self) {
        poll_fn(|cx| {
            let mut p = self.0.lock();
            if p.writer_gone {
                return Poll::Ready(());
            }
            p.reading = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut p = self.0.lock();
        if p.held.is_empty() {
            return match p.ended {
                Some(Ended::Whole) => Poll::Ready(Ok(())),
                Some(Ended::Failed(kind)) => Poll::Ready(Err(kind.into())),
                None => {
                    p.reading = Some(cx.waker().clone());
                    Poll::Pending
                }
            };
        }
        let n = buf.remaining().min(p.held.len());
        let (front, back) = p.held.as_slices();
        let front = front.get(..n).unwrap_or(front);
        buf.put_slice(front);
        buf.put_slice(back.get(..n - front.len()).unwrap_or_default());
        p.held.drain(..n);
        let woken = p.writing.take();
        drop(p);
        if let Some(w) = woken {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.0.change(|p| {
            p.reader_gone = true;
            p.held = VecDeque::new();
            p.writing.take()
        });
    }
}

impl Writer {
    /// Ends the direction with an error: the reader gets it behind the bytes already here. A
    /// direction that ended before keeps its first end.
    pub fn fail(&mut self, kind: io::ErrorKind) {
        self.end(Ended::Failed(kind));
    }

    /// Resolves once the reader is dropped.
    pub async fn reader_gone(&mut self) {
        poll_fn(|cx| {
            let mut p = self.0.lock();
            if p.reader_gone {
                return Poll::Ready(());
            }
            p.writing = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
    }

    fn end(&self, how: Ended) {
        self.0.change(|p| {
            p.ended.get_or_insert(how);
            p.reading.take()
        });
    }
}

impl AsyncWrite for Writer {
    /// `BrokenPipe` once the reader is gone or this side has ended.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut p = self.0.lock();
        if p.reader_gone || p.ended.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = bytes.len().min(PIPE_BYTES.saturating_sub(p.held.len()));
        if n == 0 && !bytes.is_empty() {
            p.writing = Some(cx.waker().clone());
            return Poll::Pending;
        }
        p.held.extend(bytes.get(..n).unwrap_or_default());
        let woken = p.reading.take();
        drop(p);
        if let Some(w) = woken {
            w.wake();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.end(Ended::Whole);
        Poll::Ready(Ok(()))
    }
}

impl Drop for Writer {
    /// A writer that leaves without an end is an error for the reader: what it read is not whole.
    fn drop(&mut self) {
        self.0.change(|p| {
            p.writer_gone = true;
            p.ended
                .get_or_insert(Ended::Failed(io::ErrorKind::ConnectionAborted));
            p.reading.take()
        });
    }
}

/// The proxy's half: a stream like any other to [`Proxy::serve`](super::server::Proxy::serve). Its
/// drop is what tells the thread that the proxy is done.
#[derive(Debug)]
pub struct ProxyHalf {
    from_client: Reader,
    to_client: Writer,
}

/// The thread's half, one side for each direction.
#[derive(Debug)]
pub struct ThreadHalf {
    /// What the client sent, on its way to the proxy.
    pub to_proxy: Writer,
    /// What the proxy sends, on its way to the client.
    pub from_proxy: Reader,
}

/// A connection's two halves.
#[must_use]
pub fn pair() -> (ProxyHalf, ThreadHalf) {
    let (to_proxy, from_client) = pipe();
    let (to_client, from_proxy) = pipe();
    (
        ProxyHalf {
            from_client,
            to_client,
        },
        ThreadHalf {
            to_proxy,
            from_proxy,
        },
    )
}

impl AsyncRead for ProxyHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.from_client).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.to_client).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.to_client).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.to_client).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "pair_tests.rs"]
mod tests;
