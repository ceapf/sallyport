//! The bytes of one client's connection between the thread that owns the client's stream and the
//! proxy on the daemon's thread: one buffer of a fixed size for each direction, in memory. Nothing
//! here makes a system call on a stream, so neither side can hold the other's thread in one.
//!
//! Nor can a side hold it by never letting the other wait: each read and each write draws on the
//! budget that tokio gives a task for one turn, as those of tokio's own streams do.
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
use std::task::{Context, Poll, Waker, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::coop::poll_proceed;

/// Bytes that the pair holds at most on their way from the client to the proxy: what a client that
/// never stops sending can have ready for the daemon's thread.
pub const UP_BYTES: usize = 4 * 1024;
/// Bytes that it holds at most on their way to the client. The more cross at once, the fewer times
/// one thread waits for the other, so this bounds how fast a download can be.
///
/// Neither buffer ever grows: 12 KiB for a connection. The thread holds bytes of its own beside them
/// only while they cannot go on, at most 6 KiB (`carry.rs`; RT-NET-09).
pub const DOWN_BYTES: usize = 8 * 1024;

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
    /// The most that `held` may hold.
    most: usize,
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

    /// Resolves once the reader is dropped.
    async fn reader_gone(&self) {
        poll_fn(|cx| {
            let mut p = self.lock();
            if p.reader_gone {
                return Poll::Ready(());
            }
            p.writing = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
    }
}

/// The side of a direction that takes its bytes out.
#[derive(Debug)]
pub struct Reader(Arc<Shared>);

/// The side of a direction that puts bytes in.
#[derive(Debug)]
pub struct Writer(Arc<Shared>);

/// One direction, empty, for at most `most` bytes at a time.
fn pipe(most: usize) -> (Writer, Reader) {
    let shared = Arc::new(Shared(Mutex::new(Pipe {
        held: VecDeque::with_capacity(most),
        most,
        ended: None,
        writer_gone: false,
        reader_gone: false,
        reading: None,
        writing: None,
    })));
    (Writer(Arc::clone(&shared)), Reader(shared))
}

/// One read or write, as part of what tokio lets a task do before others get their turn. Without it
/// a task that reads for as long as there are bytes would never wait here, because the other thread
/// may fill the buffer as fast as it is emptied, and would hold every other task of its runtime.
/// Whatever is ready counts, an end and an error too.
fn in_budget<T>(cx: &mut Context<'_>, io: impl FnOnce(&Context<'_>) -> Poll<T>) -> Poll<T> {
    let budget = ready!(poll_proceed(cx));
    let out = io(cx);
    if out.is_ready() {
        budget.made_progress();
    }
    out
}

impl Reader {
    /// Resolves once the writer is dropped; a writer that only ended is still there.
    pub async fn writer_gone(&self) {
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

    /// The bytes there are, or the end once there are none.
    fn take(&self, cx: &Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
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
        // Only then can the writer wait for room; otherwise it waits for this side's leave.
        let full = p.held.len() == p.most;
        let n = buf.remaining().min(p.held.len());
        let (front, back) = p.held.as_slices();
        let front = front.get(..n).unwrap_or(front);
        buf.put_slice(front);
        buf.put_slice(back.get(..n - front.len()).unwrap_or_default());
        p.held.drain(..n);
        let woken = if full { p.writing.take() } else { None };
        drop(p);
        if let Some(w) = woken {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }

    /// [`AsyncRead::poll_read`] for one who also waits for the writer's leave.
    pub fn poll_take(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        in_budget(cx, |cx| self.take(cx, buf))
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_take(cx, buf)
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
    pub async fn reader_gone(&self) {
        self.0.reader_gone().await;
    }

    fn end(&self, how: Ended) {
        self.0.change(|p| {
            p.ended.get_or_insert(how);
            p.reading.take()
        });
    }

    /// How many bytes there is room for, at least one; `BrokenPipe` once the reader is gone or this
    /// side has ended.
    fn room(&self, cx: &Context<'_>) -> Poll<io::Result<usize>> {
        let mut p = self.0.lock();
        if p.reader_gone || p.ended.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        match p.most.saturating_sub(p.held.len()) {
            0 => {
                p.writing = Some(cx.waker().clone());
                Poll::Pending
            }
            room => Poll::Ready(Ok(room)),
        }
    }

    /// Puts `bytes` in, for which [`Self::poll_room`] found room: nobody else fills it. A reader that
    /// is gone by now gets none. It never waits and draws on no budget: who has read bytes from the
    /// client and is told to wait here would lose them.
    pub fn put(&self, bytes: &[u8]) {
        self.0.change(|p| {
            if p.reader_gone {
                return None;
            }
            // Only then can the reader wait for bytes; otherwise it waits for this side's leave.
            let empty = p.held.is_empty();
            p.held.extend(bytes);
            if empty { p.reading.take() } else { None }
        });
    }

    /// How many bytes there is room for. With `wait` it waits until there is any; without, the
    /// answer may be none. It draws on the budget either way.
    pub fn poll_room(&self, cx: &mut Context<'_>, wait: bool) -> Poll<io::Result<usize>> {
        in_budget(cx, |cx| match self.room(cx) {
            Poll::Pending if !wait => Poll::Ready(Ok(0)),
            room => room,
        })
    }
}

impl AsyncWrite for Writer {
    /// `BrokenPipe` once the reader is gone or this side has ended.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let room = ready!(self.poll_room(cx, true))?;
        let n = bytes.len().min(room);
        self.put(bytes.get(..n).unwrap_or_default());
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

impl ThreadHalf {
    /// Resolves once the proxy's half is dropped, wherever the two sides of this one are by then.
    /// For the task that has them: a direction wakes one task of each side.
    pub fn proxy_gone(&self) -> impl Future<Output = ()> + Send + use<> {
        let pipe = Arc::clone(&self.to_proxy.0);
        async move { pipe.reader_gone().await }
    }
}

/// A connection's two halves.
#[must_use]
pub fn pair() -> (ProxyHalf, ThreadHalf) {
    let (to_proxy, from_client) = pipe(UP_BYTES);
    let (to_client, from_proxy) = pipe(DOWN_BYTES);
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
