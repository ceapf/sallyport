//! Tests of the copy between a client's stream and the proxy's half.

use std::sync::{Arc, Mutex};
use std::task::Waker;

use tokio::io::{AsyncReadExt, DuplexStream, duplex};
use tokio::task::JoinHandle;
use tokio::task::coop::poll_proceed;
use tokio::time::Instant;

use super::super::pair::{DOWN_BYTES, ProxyHalf, UP_BYTES, pair};
use super::*;

const STALL: Duration = Duration::from_secs(300);

/// A client over an in-memory stream of `room` bytes each way, the proxy's half, and the copy.
fn rig(room: usize) -> (DuplexStream, ProxyHalf, JoinHandle<()>) {
    let (client, stream) = duplex(room);
    let (proxy, half) = pair();
    (
        client,
        proxy,
        tokio::spawn(carry(stream, half, FailedWrite::EndsBoth, STALL)),
    )
}

/// `n` bytes that do not repeat with a buffer's size.
fn bytes(n: usize) -> Vec<u8> {
    (0..=250u8).cycle().take(n).collect()
}

#[tokio::test]
async fn both_directions_are_carried_whole_and_end_apart() {
    let (mut client, mut proxy, copy) = rig(1 << 16);
    let up = bytes(5 * UP_BYTES + 3);
    client.write_all(&up).await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    proxy.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, up);
    // The client's end did not end the reply.
    let down = bytes(3 * DOWN_BYTES + 1);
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
    let reply = bytes(DOWN_BYTES);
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
    proxy.write_all(&bytes(DOWN_BYTES)).await.unwrap();
    tokio::time::sleep(3 * STALL).await;
    assert!(!copy.is_finished());
    let from = Instant::now();
    drop(proxy);
    let end = tokio::time::timeout(3 * STALL, copy).await;
    end.expect("it is given up").unwrap();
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

/// A client's stream that fails: its reads, or its writes in this way with reads that never come.
struct Failing {
    reads: bool,
    writes: io::ErrorKind,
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
        Poll::Ready(Err(self.writes.into()))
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
    let client = Failing {
        reads: true,
        writes: io::ErrorKind::BrokenPipe,
    };
    let copy = tokio::spawn(carry(client, half, FailedWrite::EndsBoth, STALL));
    let e = proxy.read(&mut [0u8; 4]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    proxy.write_all(&bytes(3 * DOWN_BYTES)).await.unwrap();
    assert!(!copy.is_finished());
    drop(proxy);
    copy.await.unwrap();
}

/// A failed write ends both directions, though the client's reads never end.
#[tokio::test]
async fn a_failed_write_to_the_client_ends_both_directions() {
    let (mut proxy, half) = pair();
    let client = Failing {
        reads: false,
        writes: io::ErrorKind::BrokenPipe,
    };
    let copy = tokio::spawn(carry(client, half, FailedWrite::EndsBoth, STALL));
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
    let copy = tokio::spawn(carry(Full, half, FailedWrite::EndsBoth, STALL));
    proxy.write_all(b"x").await.unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), copy).await;
    ended.expect("tried for ever").unwrap();
    let e = proxy.write(b"x").await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
}

/// An engine is read on only when the write failed since it has closed, or reads no more. After any
/// other failure it may wait for the rest of a request, with nothing to say: both directions end.
#[tokio::test]
async fn a_failed_write_to_an_engine_that_may_be_there_ends_both_directions() {
    let failed = FailedWrite::ReadsWhatAClosedPeerSent;
    for writes in [Some(io::ErrorKind::PermissionDenied), None] {
        let (mut proxy, half) = pair();
        let copy = match writes {
            Some(writes) => {
                let engine = Failing {
                    reads: false,
                    writes,
                };
                tokio::spawn(carry(engine, half, failed, STALL))
            }
            None => tokio::spawn(carry(Full, half, failed, STALL)),
        };
        proxy.write_all(b"x").await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), copy).await;
        ended.expect("the engine is read on").unwrap();
        let e = proxy.read(&mut [0u8; 4]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted, "{writes:?}");
    }
}

/// What a [`Counted`] client saw and what it lets through.
#[derive(Default)]
struct Seen {
    /// The size of each write it was offered and of each read it was asked for.
    offered: Vec<usize>,
    asked: Vec<usize>,
    got: Vec<u8>,
    /// How many more bytes it takes; without any it waits.
    takes: usize,
    waiting: Option<Waker>,
    /// What it still sends, `piece` bytes a read; nothing more is no end.
    sends: Vec<u8>,
    piece: usize,
    /// Whether each of its reads leaves the task no budget.
    spends: bool,
}

/// A client's stream that keeps count.
#[derive(Clone, Default)]
struct Counted(Arc<Mutex<Seen>>);

impl Counted {
    fn with(seen: Seen) -> Self {
        Self(Arc::new(Mutex::new(seen)))
    }

    /// It takes that many bytes more.
    fn allow(&self, more: usize) {
        let mut seen = self.0.lock().unwrap();
        seen.takes += more;
        if let Some(waiting) = seen.waiting.take() {
            waiting.wake();
        }
    }
}

impl AsyncRead for Counted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut seen = self.0.lock().unwrap();
        seen.asked.push(buf.remaining());
        let n = seen.piece.min(seen.sends.len()).min(buf.remaining());
        if n == 0 {
            return Poll::Pending;
        }
        buf.put_slice(&seen.sends[..n]);
        seen.sends.drain(..n);
        while seen.spends
            && let Poll::Ready(step) = poll_proceed(cx)
        {
            step.made_progress();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut seen = self.0.lock().unwrap();
        seen.offered.push(bytes.len());
        let n = seen.takes.min(bytes.len());
        if n == 0 {
            seen.waiting = Some(cx.waker().clone());
            return Poll::Pending;
        }
        seen.takes -= n;
        seen.got.extend_from_slice(&bytes[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Lets every other task of this test run until it waits.
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

/// All that the pair holds goes to the client in two writes.
#[tokio::test]
async fn a_full_pair_goes_out_in_two_writes() {
    let (mut proxy, half) = pair();
    let sent = bytes(DOWN_BYTES);
    proxy.write_all(&sent).await.unwrap();
    let client = Counted::default();
    client.allow(usize::MAX);
    let copy = tokio::spawn(carry(client.clone(), half, FailedWrite::EndsBoth, STALL));
    settle().await;
    {
        let seen = client.0.lock().unwrap();
        assert_eq!(seen.offered, [DOWN_BYTES / 2; 2]);
        assert_eq!(seen.got, sent);
    }
    drop(proxy);
    copy.await.unwrap();
}

/// A client that stops taking what it is offered, in between two writes or in the middle of one: the
/// proxy gets rid of what the client took before, of one write's bytes in the thread and of a full
/// pair behind them, and of no more. Once the client goes on it gets everything once, in order.
#[tokio::test]
async fn a_client_that_does_not_take_holds_back_the_proxy() {
    for taken in [100, 150] {
        let (mut proxy, half) = pair();
        let sent = bytes(4 * DOWN_BYTES);
        let client = Counted::default();
        client.allow(taken);
        let copy = tokio::spawn(carry(client.clone(), half, FailedWrite::EndsBoth, STALL));
        proxy.write_all(&sent[..100]).await.unwrap();
        settle().await;
        let mut gone = 100;
        while gone < sent.len() {
            tokio::select! {
                biased;
                n = proxy.write(&sent[gone..]) => gone += n.unwrap(),
                () = settle() => break,
            }
            settle().await;
        }
        assert_eq!(gone, 100 + WRITE_BYTES + DOWN_BYTES, "{taken} taken");
        assert_eq!(client.0.lock().unwrap().got, sent[..taken]);
        client.allow(sent.len());
        let end = async {
            proxy.write_all(&sent[gone..]).await.unwrap();
            drop(proxy);
            copy.await.unwrap();
        };
        let ended = tokio::time::timeout(Duration::from_secs(5), end).await;
        ended.expect("it goes on");
        assert!(client.0.lock().unwrap().got == sent, "lost or out of order");
    }
}

/// The thread has a buffer for what a client did not take only until that went out.
#[tokio::test]
async fn what_was_not_taken_is_freed_once_it_went_out() {
    let (mut proxy, half) = pair();
    let mut client = Counted::default();
    let mut rest = Rest::default();
    proxy.write_all(&bytes(WRITE_BYTES)).await.unwrap();
    for (allowed, left) in [(10, WRITE_BYTES - 10), (90, WRITE_BYTES - 100)] {
        client.allow(allowed);
        let more = poll_fn(|cx| poll_down(cx, &half.from_proxy, &mut client, &mut rest)).await;
        assert!(more.unwrap());
        assert_eq!(rest.left().len(), left);
        assert_eq!(rest.bytes.len(), WRITE_BYTES - 10);
    }
    client.allow(WRITE_BYTES);
    let more = poll_fn(|cx| poll_down(cx, &half.from_proxy, &mut client, &mut rest)).await;
    assert!(more.unwrap());
    assert_eq!(rest.bytes.capacity(), 0);
    assert!(client.0.lock().unwrap().got == bytes(WRITE_BYTES));
}

/// The client is read for one piece more than the pair has room for, and not again while the thread
/// still has any of that. However much it sends, the proxy finds no more than a full pair at once.
#[tokio::test]
async fn a_client_is_read_one_piece_ahead_of_the_proxy() {
    let (mut proxy, half) = pair();
    let sent = bytes(5 * UP_BYTES);
    let client = Counted::with(Seen {
        sends: sent.clone(),
        piece: usize::MAX,
        ..Seen::default()
    });
    let copy = tokio::spawn(carry(client.clone(), half, FailedWrite::EndsBoth, STALL));
    settle().await;
    let asked = || client.0.lock().unwrap().asked.clone();
    assert_eq!(asked(), [READ_BYTES; 3]);
    let mut got = vec![0; sent.len()];
    proxy.read_exact(&mut got[..10]).await.unwrap();
    settle().await;
    assert_eq!(asked(), [READ_BYTES; 3]);
    assert_eq!(proxy.read(&mut got[10..]).await.unwrap(), UP_BYTES);
    let rest = proxy.read_exact(&mut got[10 + UP_BYTES..]);
    let all = tokio::time::timeout(Duration::from_secs(5), rest).await;
    all.expect("bytes were lost").unwrap();
    assert!(got == sent, "lost or out of order");
    assert!(asked().iter().all(|n| *n == READ_BYTES));
    drop(proxy);
    copy.await.unwrap();
}

/// Bytes that were read from the client get into the pair also when that read used up what was left
/// of the task's budget.
#[tokio::test]
async fn a_read_that_uses_up_the_budget_loses_no_bytes() {
    let (mut proxy, half) = pair();
    let sent = bytes(3 * UP_BYTES);
    let client = Counted::with(Seen {
        sends: sent.clone(),
        piece: 100,
        spends: true,
        ..Seen::default()
    });
    let copy = tokio::spawn(carry(client, half, FailedWrite::EndsBoth, STALL));
    let mut got = vec![0; sent.len()];
    let all = tokio::time::timeout(Duration::from_secs(5), proxy.read_exact(&mut got)).await;
    all.expect("bytes were lost").unwrap();
    assert!(got == sent, "lost or out of order");
    drop(proxy);
    copy.await.unwrap();
}

/// A connection has 12 KiB in the pair, and with what cannot go on 18 KiB at most (RT-NET-09). What
/// crosses is never kept in the copy itself.
#[test]
fn a_connections_buffers_are_bounded() {
    assert_eq!(UP_BYTES + DOWN_BYTES, 12 * 1024);
    assert_eq!(READ_BYTES + WRITE_BYTES, 6 * 1024);
    let copy = carry(Counted::default(), pair().1, FailedWrite::EndsBoth, STALL);
    assert!(size_of_val(&copy) < 4096, "{}", size_of_val(&copy));
}
