//! What a session's `net.sock` thread does with one admitted client: it copies the client's bytes
//! to the proxy's half of the pair (`pair.rs`) and the proxy's bytes back, and closes the stream.
//! It reads no meaning into any of them.
//!
//! The two directions end apart. A client that sent its last byte still gets its reply, and so
//! does one that the proxy refused while it goes on sending (#71). A write to the client that
//! fails ends both, since nobody reads a reply any more.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::pair::{Reader, ThreadHalf, Writer};

/// Bytes of one direction in the thread's hands, beside those in the pair.
pub const COPY_BYTES: usize = 2 * 1024;

/// Copies both ways between `client` and `half` until both directions ended or a write to the
/// client failed, then drops `client`.
///
/// Once the proxy is done (its half is dropped) nothing more is read, and what it had written is
/// still delivered: a write of that rest which gets no byte out for `stall` gives it up. While the
/// proxy is there, its own limits hold.
pub async fn carry<S>(client: S, half: ThreadHalf, stall: Duration)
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
            if sent.is_ok() {
                up.await;
            }
        }
    }
}

/// The client's bytes to the proxy, until the client's end, its error or the proxy's leave.
async fn upward<R: AsyncRead + Unpin>(mut client: R, mut proxy: Writer) {
    let mut buf = vec![0u8; COPY_BYTES];
    loop {
        let read = tokio::select! {
            biased;
            () = proxy.reader_gone() => return,
            read = client.read(&mut buf) => read,
        };
        let sent = match read {
            Ok(0) => {
                let _ = proxy.shutdown().await;
                return;
            }
            Ok(n) => proxy.write_all(buf.get(..n).unwrap_or_default()).await,
            Err(e) => {
                proxy.fail(e.kind());
                return;
            }
        };
        if sent.is_err() {
            return;
        }
    }
}

/// The proxy's bytes to the client, until the proxy's end, then the end of the client's reading
/// half.
async fn downward<W: AsyncWrite + Unpin>(
    mut proxy: Reader,
    mut client: W,
    stall: Duration,
) -> io::Result<()> {
    let mut buf = vec![0u8; COPY_BYTES];
    // An error here is the proxy's drop without an end of its own: the close that follows is what
    // the client saw of it before.
    while let Ok(n @ 1..) = proxy.read(&mut buf).await {
        let mut rest = buf.get(..n).unwrap_or_default();
        while !rest.is_empty() {
            let sent = tokio::select! {
                biased;
                sent = client.write(rest) => sent?,
                () = given_up(&mut proxy, stall) => return Err(io::ErrorKind::TimedOut.into()),
            };
            if sent == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = rest.get(sent..).unwrap_or_default();
        }
    }
    client.shutdown().await
}

/// Resolves `stall` after the proxy is gone, or after now if it is gone already.
async fn given_up(proxy: &mut Reader, stall: Duration) {
    proxy.writer_gone().await;
    tokio::time::sleep(stall).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "carry_tests.rs"]
mod tests;
