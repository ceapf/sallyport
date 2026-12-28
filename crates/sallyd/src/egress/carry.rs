//! What a session's `net.sock` thread does with one admitted client: it copies the client's bytes
//! to the proxy's half of the pair (`pair.rs`) and the proxy's bytes back, and closes the stream.
//! It reads no meaning into any of them. It holds bytes of its own only while they cannot go on
//! ([`Rest`]): what it read from the client and the pair has no room for, and what it took out of the
//! pair and the client did not take. Until those are gone it reads or takes no more.
//!
//! The two directions end apart. A client that sent its last byte still gets its reply, and so
//! does one that the proxy refused while it goes on sending (#71). A write to the client that
//! fails ends both, since nobody reads a reply any more. The thread of an instance's `infer.sock`
//! copies the same way for the engine and its backend, but for that last point: an engine that
//! answered and closed is read to its end ([`FailedWrite`]).

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::pair::{Reader, ThreadHalf, Writer};

/// Bytes that one read of the client asks for, whether or not the pair has room for them: so the
/// next ones are here when the proxy has made room.
pub const READ_BYTES: usize = 2 * 1024;
/// Bytes that one write to the client takes out of the pair, less than it holds: so the proxy fills
/// it again while the client is written to.
pub const WRITE_BYTES: usize = 4 * 1024;

/// What a write to the stream that fails means for the bytes that come from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailedWrite {
    /// They end too: a client of `net.sock` that takes nothing reads no reply any more.
    EndsBoth,
    /// An engine may answer before it has the whole request, and close. So a write that fails since
    /// it has closed, or reads no more, ends its own direction alone, and what the engine sends is
    /// read to its end; one that is still there and silent is waited for until the backend's
    /// limits. Any other failure ends both: the engine may wait for the rest of a request then.
    ReadsWhatAClosedPeerSent,
}

impl FailedWrite {
    /// Whether the stream is read on after a write failed with `e`. A close with bytes that the
    /// peer had not read is a reset.
    fn reads_on(self, e: &io::Error) -> bool {
        use io::ErrorKind::{BrokenPipe, ConnectionReset};
        self == Self::ReadsWhatAClosedPeerSent && matches!(e.kind(), BrokenPipe | ConnectionReset)
    }
}

/// Copies both ways between `client` and `half` until both directions ended, or a write to the
/// client failed and `failed` ends them both, then drops `client`.
///
/// Once the proxy is done (its half is dropped) nothing more is read, and what it had written is
/// still delivered: a write of that rest which gets no byte out for `stall` gives it up. While the
/// proxy is there, its own limits hold.
pub async fn carry<S>(client: S, half: ThreadHalf, failed: FailedWrite, stall: Duration)
where
    S: AsyncRead + AsyncWrite,
{
    let (from_client, to_client) = tokio::io::split(client);
    let up = upward(from_client, half.to_proxy);
    let down = downward(half.from_proxy, to_client, stall);
    tokio::pin!(up, down);
    tokio::select! {
        () = &mut up => {
            let _ = down.await;
        }
        sent = &mut down => {
            if sent.map_or_else(|e| failed.reads_on(&e), |()| true) {
                up.await;
            }
        }
    }
}

/// The client's bytes to the proxy, until the client's end, its error or the proxy's leave.
async fn upward<R: AsyncRead + Unpin>(mut client: R, mut proxy: Writer) {
    let mut rest = Rest::default();
    loop {
        let more = tokio::select! {
            biased;
            () = proxy.reader_gone() => return,
            more = poll_fn(|cx| poll_up(cx, &proxy, &mut client, &mut rest)) => more,
        };
        match more {
            Ok(true) => {}
            Ok(false) => {
                let _ = proxy.shutdown().await;
                return;
            }
            // Of the client's read; one of the pair means that nobody is there to be told.
            Err(e) => {
                proxy.fail(e.kind());
                return;
            }
        }
    }
}

/// The proxy's bytes to the client, until the proxy's end, then the end of the client's reading
/// half.
async fn downward<W: AsyncWrite + Unpin>(
    proxy: Reader,
    mut client: W,
    stall: Duration,
) -> io::Result<()> {
    let mut rest = Rest::default();
    loop {
        let more = tokio::select! {
            biased;
            more = poll_fn(|cx| poll_down(cx, &proxy, &mut client, &mut rest)) => more?,
            () = given_up(&proxy, stall) => return Err(io::ErrorKind::TimedOut.into()),
        };
        if !more {
            return client.shutdown().await;
        }
    }
}

/// What cannot go on in one direction. It has a buffer only while there is any.
#[derive(Debug, Default)]
struct Rest {
    bytes: Vec<u8>,
    /// How many of them went on since.
    sent: usize,
}

impl Rest {
    fn left(&self) -> &[u8] {
        self.bytes.get(self.sent..).unwrap_or_default()
    }

    /// `n` more went on.
    fn went_on(&mut self, n: usize) {
        self.sent = self.sent.saturating_add(n);
        if self.left().is_empty() {
            *self = Self::default();
        }
    }

    /// Keeps a copy of `bytes`; there is no rest before.
    fn keep(&mut self, bytes: &[u8]) {
        *self = Self {
            bytes: bytes.to_vec(),
            sent: 0,
        };
    }
}

/// One step from the client to the pair: of the rest, if there is one, and else one read of the
/// client. Whether there may be more; not once the client has ended.
///
/// The bytes are on this function's stack, never in the future of the copy, and what the pair has no
/// room for is kept before this returns. Each step looks at the room, on the task's budget, and only
/// one with a rest waits for it.
fn poll_up<R: AsyncRead + Unpin>(
    cx: &mut Context<'_>,
    proxy: &Writer,
    client: &mut R,
    rest: &mut Rest,
) -> Poll<io::Result<bool>> {
    let kept = !rest.left().is_empty();
    let room = ready!(proxy.poll_room(cx, kept))?;
    if kept {
        let now = rest.left().get(..room).unwrap_or(rest.left());
        let n = now.len();
        proxy.put(now);
        rest.went_on(n);
        return Poll::Ready(Ok(true));
    }
    let mut bytes = [0u8; READ_BYTES];
    let mut bytes = ReadBuf::new(&mut bytes);
    ready!(Pin::new(client).poll_read(cx, &mut bytes))?;
    let bytes = bytes.filled();
    if bytes.is_empty() {
        return Poll::Ready(Ok(false));
    }
    let (now, later) = bytes.split_at_checked(room).unwrap_or((bytes, &[]));
    if !now.is_empty() {
        proxy.put(now);
    }
    rest.keep(later);
    Poll::Ready(Ok(true))
}

/// One write to the client: of the rest, if there is one, and of what the pair has if there is none.
/// Whether there may be more; not once the proxy has ended or left and all it had written went out.
///
/// The bytes leave the pair before the write, so that the proxy fills it again meanwhile. They are
/// on this function's stack, never in the future of the copy, and what the client does not take is
/// kept before this returns.
fn poll_down<W: AsyncWrite + Unpin>(
    cx: &mut Context<'_>,
    proxy: &Reader,
    client: &mut W,
    rest: &mut Rest,
) -> Poll<io::Result<bool>> {
    if !rest.left().is_empty() {
        let sent = ready!(Pin::new(client).poll_write(cx, rest.left()))?;
        if sent == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        rest.went_on(sent);
        return Poll::Ready(Ok(true));
    }
    let mut bytes = [0u8; WRITE_BYTES];
    let mut bytes = ReadBuf::new(&mut bytes);
    // An error here is the proxy's drop without an end of its own: the close that follows is what
    // the client saw of it before.
    if ready!(proxy.poll_take(cx, &mut bytes)).is_err() || bytes.filled().is_empty() {
        return Poll::Ready(Ok(false));
    }
    let bytes = bytes.filled();
    let Poll::Ready(sent) = Pin::new(client).poll_write(cx, bytes) else {
        rest.keep(bytes);
        return Poll::Pending;
    };
    let sent = sent?;
    if sent == 0 {
        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
    }
    rest.keep(bytes.get(sent..).unwrap_or_default());
    Poll::Ready(Ok(true))
}

/// Resolves `stall` after the proxy is gone, or after now if it is gone already.
async fn given_up(proxy: &Reader, stall: Duration) {
    proxy.writer_gone().await;
    tokio::time::sleep(stall).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "carry_tests.rs"]
mod tests;
