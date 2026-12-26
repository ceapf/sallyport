//! Tests of the copy between a client's stream and the proxy's half.

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{DuplexStream, ReadBuf, duplex};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::super::pair::{PIPE_BYTES, ProxyHalf, pair};
use super::*;

const STALL: Duration = Duration::from_secs(300);

/// A client over an in-memory stream of `room` bytes each way, the proxy's half, and the copy.
fn rig(room: usize) -> (DuplexStream, ProxyHalf, JoinHandle<()>) {
    let (client, stream) = duplex(room);
    let (proxy, half) = pair();
    (client, proxy, tokio::spawn(carry(stream, half, STALL)))
}

/// `n` bytes that do not repeat with a buffer's size.
fn bytes(n: usize) -> Vec<u8> {
    (0..=250u8).cycle().take(n).collect()
}

#[tokio::test]
async fn both_directions_are_carried_whole_and_end_apart() {
    let (mut client, mut proxy, copy) = rig(1 << 16);
    let up = bytes(5 * PIPE_BYTES + 3);
    client.write_all(&up).await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    proxy.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, up);
    // The client's end did not end the reply.
    let down = bytes(3 * PIPE_BYTES + 1);
    proxy.write_all(&down).await.unwrap();
    proxy.shutdown().await.unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, down);
    copy.await.unwrap();
}

/// The proxy's half-close ends the client's reading, and the client may still send.
#[tokio::test]
async fn a_client_may_send_on_after_the_proxys_end() {
    let (mut client, mut proxy, copy) = rig(1 << 16);
    proxy.write_all(b"refused").await.unwrap();
    proxy.shutdown().await.unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"refused");
    client.write_all(b"still sending").await.unwrap();
    let mut got = [0u8; 13];
    proxy.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"still sending");
    assert!(!copy.is_finished());
    drop(proxy);
    copy.await.unwrap();
}

/// A client that sends more than anyone reads still gets the whole reply of a proxy that has left.
#[tokio::test]
async fn a_client_that_goes_on_sending_gets_its_reply() {
    let (client, mut proxy, copy) = rig(1024);
    let (mut from, mut to) = tokio::io::split(client);
    let sender = tokio::spawn(async move { to.write_all(&bytes(1 << 20)).await });
    let mut some = [0u8; 100];
    proxy.read_exact(&mut some).await.unwrap();
    let reply = bytes(PIPE_BYTES);
    proxy.write_all(&reply).await.unwrap();
    drop(proxy);
    let mut got = Vec::new();
    from.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, reply);
    copy.await.unwrap();
    assert!(sender.await.unwrap().is_err());
}

/// The proxy's leave closes the stream of a client that says nothing, at once.
#[tokio::test(start_paused = true)]
async fn a_silent_client_is_closed_when_the_proxy_leaves() {
    let (mut client, proxy, copy) = rig(1024);
    tokio::task::yield_now().await;
    let from = Instant::now();
    drop(proxy);
    assert_eq!(client.read(&mut [0u8; 4]).await.unwrap(), 0);
    copy.await.unwrap();
    assert_eq!(from.elapsed(), Duration::ZERO);
}

/// A client that never reads what the proxy left behind is given up after the limit, which begins
/// with the proxy's leave: while the proxy is there, the copy waits as long as it does.
#[tokio::test(start_paused = true)]
async fn a_client_that_never_reads_is_given_up_once_the_proxy_has_left() {
    let (client, mut proxy, copy) = rig(16);
    proxy.write_all(&bytes(PIPE_BYTES)).await.unwrap();
    tokio::time::sleep(3 * STALL).await;
    assert!(!copy.is_finished());
    let from = Instant::now();
    drop(proxy);
    copy.await.unwrap();
    assert_eq!(from.elapsed(), STALL);
    drop(client);
}

/// One that reads slowly gets it all, however long that takes.
#[tokio::test(start_paused = true)]
async fn a_client_that_reads_slowly_gets_all_of_it() {
    let (mut client, mut proxy, copy) = rig(16);
    let reply = bytes(100);
    proxy.write_all(&reply).await.unwrap();
    drop(proxy);
    let from = Instant::now();
    let mut got = Vec::new();
    let mut buf = [0u8; 16];
    loop {
        tokio::time::sleep(STALL - Duration::from_secs(1)).await;
        match client.read(&mut buf).await.unwrap() {
            0 => break,
            n => got.extend_from_slice(buf.get(..n).unwrap()),
        }
    }
    assert_eq!(got, reply);
    assert!(from.elapsed() > 2 * STALL);
    copy.await.unwrap();
}

/// A client's stream that fails: its reads, or its writes with reads that never come.
struct Failing {
    reads: bool,
}

impl AsyncRead for Failing {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.reads {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Poll::Pending
    }
}

impl AsyncWrite for Failing {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.reads {
            return Poll::Ready(Ok(bytes.len()));
        }
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A failed read is an error for the proxy, never an end, and does not cut the reply.
#[tokio::test]
async fn a_failed_read_of_the_client_is_an_error_for_the_proxy() {
    let (mut proxy, half) = pair();
    let copy = tokio::spawn(carry(Failing { reads: true }, half, STALL));
    let e = proxy.read(&mut [0u8; 4]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    proxy.write_all(&bytes(3 * PIPE_BYTES)).await.unwrap();
    assert!(!copy.is_finished());
    drop(proxy);
    copy.await.unwrap();
}

/// A failed write ends both directions, though the client's reads never end.
#[tokio::test]
async fn a_failed_write_to_the_client_ends_both_directions() {
    let (mut proxy, half) = pair();
    let copy = tokio::spawn(carry(Failing { reads: false }, half, STALL));
    proxy.write_all(b"x").await.unwrap();
    copy.await.unwrap();
    let e = proxy.read(&mut [0u8; 4]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
    let e = proxy.write(b"x").await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
}

/// A client's stream that takes nothing and says so without an error.
struct Full;

impl AsyncRead for Full {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Full {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A write that takes no byte is a failed one, and is not tried for ever.
#[tokio::test]
async fn a_write_that_takes_nothing_ends_both_directions() {
    let (mut proxy, half) = pair();
    let copy = tokio::spawn(carry(Full, half, STALL));
    proxy.write_all(b"x").await.unwrap();
    copy.await.unwrap();
    let e = proxy.write(b"x").await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
}

/// The pair and the thread's buffers of one connection are 12 KiB (RT-NET-09).
#[test]
fn a_connections_buffers_are_bounded() {
    assert_eq!(2 * (PIPE_BYTES + COPY_BYTES), 12 * 1024);
}
