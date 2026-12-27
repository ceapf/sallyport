//! Tests of the pair between a client's thread and the proxy.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::yield_now;

use super::*;

/// One direction of these tests, the client's.
const PIPE_BYTES: usize = UP_BYTES;

fn pipe() -> (Writer, Reader) {
    super::pipe(PIPE_BYTES)
}

/// `n` bytes that do not repeat with the buffer's size.
fn bytes(n: usize) -> Vec<u8> {
    (0..=250u8).cycle().take(n).collect()
}

/// Whether `f`, polled once, is still waiting.
async fn waits<F: Future>(f: &mut Pin<Box<F>>) -> bool {
    poll_fn(|cx| Poll::Ready(f.as_mut().poll(cx).is_pending())).await
}

/// What `f` gives, where a lost wake would keep it waiting for ever.
async fn woken<F: Future>(f: F) -> F::Output {
    let end = tokio::time::timeout(Duration::from_secs(20), f).await;
    end.expect("a wake was lost")
}

/// More than the buffer crosses whole and in order, in pieces that do not fit it, and the buffer
/// is as large at the end as it was made.
#[tokio::test]
async fn bytes_cross_in_order_through_a_buffer_that_does_not_grow() {
    let (mut w, mut r) = pipe();
    let room = w.0.lock().held.capacity();
    let sent = bytes(10 * PIPE_BYTES + 7);
    let want = sent.clone();
    let writer = tokio::spawn(async move {
        for piece in sent.chunks(1500) {
            w.write_all(piece).await.unwrap();
        }
        w.shutdown().await.unwrap();
        w
    });
    let mut got = Vec::new();
    let mut buf = [0u8; 701];
    loop {
        let n = woken(r.read(&mut buf)).await.unwrap();
        assert!(r.0.lock().held.len() <= PIPE_BYTES);
        if n == 0 {
            break;
        }
        got.extend_from_slice(buf.get(..n).unwrap());
        yield_now().await;
    }
    assert_eq!(got, want);
    let w = writer.await.unwrap();
    assert_eq!(w.0.lock().held.capacity(), room);
    assert_eq!(PIPE_BYTES, 4096);
}

#[tokio::test]
async fn a_full_buffer_takes_the_rest_only_once_it_is_read() {
    let (mut w, mut r) = pipe();
    assert_eq!(w.write(&bytes(PIPE_BYTES + 1)).await.unwrap(), PIPE_BYTES);
    let mut more = Box::pin(w.write(b"x"));
    assert!(waits(&mut more).await);
    let mut one = [0u8; 1];
    r.read_exact(&mut one).await.unwrap();
    assert_eq!(woken(more).await.unwrap(), 1);
}

/// A half-close ends one direction only, and tells nobody that the other side is gone.
#[tokio::test]
async fn a_half_close_is_an_end_and_not_a_leave() {
    let (mut proxy, mut thread) = pair();
    proxy.write_all(b"reply").await.unwrap();
    proxy.shutdown().await.unwrap();
    let mut got = Vec::new();
    thread.from_proxy.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"reply");
    assert!(waits(&mut Box::pin(thread.from_proxy.writer_gone())).await);
    assert!(waits(&mut Box::pin(thread.to_proxy.reader_gone())).await);
    thread.to_proxy.write_all(b"more").await.unwrap();
    thread.to_proxy.shutdown().await.unwrap();
    let mut got = Vec::new();
    proxy.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"more");
}

/// The proxy's drop is told to both of the thread's sides, also to one that already waits, and
/// what the proxy had written is still there to be delivered.
#[tokio::test]
async fn the_proxys_drop_is_told_and_leaves_its_bytes() {
    let (mut proxy, thread) = pair();
    proxy.write_all(b"last words").await.unwrap();
    let mut left = Box::pin(async {
        thread.to_proxy.reader_gone().await;
        thread.from_proxy.writer_gone().await;
        thread
    });
    assert!(waits(&mut left).await);
    drop(proxy);
    let mut thread = woken(left).await;
    let mut got = [0u8; 10];
    thread.from_proxy.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"last words");
}

/// A side that waits is woken by every event that ends its wait.
#[tokio::test]
async fn a_waiting_side_is_woken_by_the_others_leave() {
    let (w, mut r) = pipe();
    let reading = tokio::spawn(async move { r.read(&mut [0u8; 4]).await });
    yield_now().await;
    drop(w);
    let e = woken(reading).await.unwrap().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);

    let (mut w, r) = pipe();
    w.write_all(&bytes(PIPE_BYTES)).await.unwrap();
    let writing = tokio::spawn(async move { w.write(b"x").await });
    yield_now().await;
    drop(r);
    let e = woken(writing).await.unwrap().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);

    let (mut w, r) = pipe();
    let gone = tokio::spawn(async move { r.writer_gone().await });
    yield_now().await;
    w.shutdown().await.unwrap();
    yield_now().await;
    assert!(!gone.is_finished());
    drop(w);
    woken(gone).await.unwrap();
}

/// An error comes behind the bytes before it, and is no end.
#[tokio::test]
async fn an_error_reaches_the_proxy_as_one() {
    let (mut proxy, mut thread) = pair();
    thread.to_proxy.write_all(b"cut up").await.unwrap();
    thread.to_proxy.fail(io::ErrorKind::ConnectionReset);
    let mut got = Vec::new();
    let e = proxy.read_to_end(&mut got).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(got, b"cut up");
}

/// The first end stands: a later error does not make a whole upload look cut, nor the reverse.
#[tokio::test]
async fn the_first_end_stands() {
    let (mut w, mut r) = pipe();
    w.shutdown().await.unwrap();
    w.fail(io::ErrorKind::ConnectionReset);
    let e = w.write(b"x").await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    drop(w);
    assert_eq!(r.read(&mut [0u8; 4]).await.unwrap(), 0);

    let (mut w, mut r) = pipe();
    w.fail(io::ErrorKind::TimedOut);
    w.shutdown().await.unwrap();
    let e = r.read(&mut [0u8; 4]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
}

/// A flush of either half is done at once, without an error, and leaves the pair as it was, whatever
/// the buffer holds, whoever waits and whoever has left or ended: a write puts its bytes where the
/// reader takes them and wakes it. Two exclusions of the mutation run rest on this
/// (`.cargo/mutants.toml`).
#[test]
fn a_flush_is_done_at_once_in_every_state() {
    fn flushed(w: &mut (impl AsyncWrite + Unpin + std::fmt::Debug), state: &str) {
        let before = format!("{w:?}");
        let done = Pin::new(&mut *w).poll_flush(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(done, Poll::Ready(Ok(()))), "{state}: {done:?}");
        assert!(format!("{w:?}") == before, "{state}: the pair has changed");
    }
    /// A direction from empty to full, with either side waiting.
    fn filled(w: &mut (impl AsyncWrite + Unpin + std::fmt::Debug), r: &mut Reader, most: usize) {
        let cx = &mut Context::from_waker(Waker::noop());
        flushed(w, "empty");
        let mut byte = [0u8; 1];
        let read = Pin::new(&mut *r).poll_read(cx, &mut ReadBuf::new(&mut byte));
        assert!(read.is_pending(), "control: the reader waits");
        flushed(w, "empty, the reader waits");
        let one = Pin::new(&mut *w).poll_write(cx, &[7]);
        assert!(matches!(one, Poll::Ready(Ok(1))), "{one:?}");
        assert_eq!(r.0.lock().held, [7], "held before the flush");
        flushed(w, "one byte for a reader that waited");
        let rest = Pin::new(&mut *w).poll_write(cx, &bytes(most));
        assert!(
            matches!(rest, Poll::Ready(Ok(n)) if n == most - 1),
            "{rest:?}"
        );
        flushed(w, "full");
        let more = Pin::new(&mut *w).poll_write(cx, &[7]);
        assert!(more.is_pending(), "control: the writer waits");
        flushed(w, "full, the writer waits");
    }
    let (mut proxy, mut thread) = pair();
    filled(&mut proxy, &mut thread.from_proxy, DOWN_BYTES);
    filled(&mut thread.to_proxy, &mut proxy.from_client, UP_BYTES);
    proxy.to_client.end(Ended::Whole);
    thread.to_proxy.fail(io::ErrorKind::ConnectionReset);
    flushed(&mut proxy, "ended");
    flushed(&mut thread.to_proxy, "failed");

    let (mut proxy, thread) = pair();
    drop(thread);
    flushed(&mut proxy, "the reader has left");
    let (proxy, mut thread) = pair();
    drop(proxy);
    flushed(&mut thread.to_proxy, "the reader has left");
}

/// Far more turns than one poll of a task gets.
const TURNS: usize = 1_000;

/// How many times in a row `step` is ready within one poll of this task, at most [`TURNS`]. The
/// task has a whole budget again afterwards.
async fn turns(mut step: impl FnMut(&mut Context<'_>) -> bool) -> usize {
    let n = poll_fn(|cx| Poll::Ready((0..TURNS).take_while(|_| step(cx)).count())).await;
    yield_now().await;
    n
}

/// Whether a poll came to an end by itself, after some turns that were ready.
fn paused(turns: usize) -> bool {
    (1..TURNS).contains(&turns)
}

/// A reader whose buffer is never empty is told to wait all the same, so that a task which reads
/// for as long as there are bytes lets the others run. No other thread is needed for it: the test
/// fills the buffer itself before each read.
#[tokio::test]
async fn a_reader_with_bytes_waiting_pauses() {
    let (_w, mut r) = pipe();
    let n = turns(|cx| {
        r.0.lock().held.extend([7; 8]);
        let mut buf = [0u8; 8];
        let mut buf = ReadBuf::new(&mut buf);
        matches!(
            Pin::new(&mut r).poll_read(cx, &mut buf),
            Poll::Ready(Ok(()))
        )
    })
    .await;
    assert!(paused(n), "{n} reads in one poll");
    assert_eq!(r.0.lock().held.len(), 8, "a read that waits takes nothing");
}

/// So is a writer whose buffer always has room.
#[tokio::test]
async fn a_writer_with_room_pauses() {
    let (mut w, r) = pipe();
    let n = turns(|cx| {
        r.0.lock().held.clear();
        matches!(Pin::new(&mut w).poll_write(cx, &[7; 8]), Poll::Ready(Ok(8)))
    })
    .await;
    assert!(paused(n), "{n} writes in one poll");
    assert_eq!(r.0.lock().held.len(), 0, "a write that waits puts nothing");
}

/// And so is one who asks again and again at an end or at an error, on either side.
#[tokio::test]
async fn an_end_or_an_error_pauses_too() {
    for how in [Ended::Whole, Ended::Failed(io::ErrorKind::TimedOut)] {
        let (mut w, mut r) = pipe();
        w.end(how);
        let n = turns(|cx| {
            let mut buf = [0u8; 8];
            let mut buf = ReadBuf::new(&mut buf);
            Pin::new(&mut r).poll_read(cx, &mut buf).is_ready()
        })
        .await;
        assert!(paused(n), "{how:?}: {n} reads in one poll");
        let n = turns(|cx| Pin::new(&mut w).poll_write(cx, b"x").is_ready()).await;
        assert!(paused(n), "{how:?}: {n} writes in one poll");
    }
}

/// A side that was told to wait although it could go on is woken again: 1 MiB crosses whole and in
/// order in small pieces, and neither side ever gives way by itself.
#[tokio::test]
async fn a_pause_loses_no_wake() {
    let (mut w, mut r) = pipe();
    let sent = bytes(1 << 20);
    let want = sent.clone();
    let writer = tokio::spawn(async move {
        for piece in sent.chunks(13) {
            w.write_all(piece).await.unwrap();
        }
        w.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    let mut buf = [0u8; 7];
    let all = async {
        while let n @ 1.. = r.read(&mut buf).await.unwrap() {
            got.extend_from_slice(&buf[..n]);
        }
    };
    tokio::time::timeout(Duration::from_secs(20), all)
        .await
        .expect("a wake was lost");
    assert!(got == want, "{} of {} bytes", got.len(), want.len());
    writer.await.unwrap();
}

/// How often a task was woken.
#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A side that only waits for the other to leave is not woken by the bytes that pass meanwhile:
/// each of these wakes would cost a system call and a turn of the thread. Its leave wakes it.
#[tokio::test]
async fn bytes_that_pass_wake_nobody_who_waits_for_a_leave() {
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    let woken = || wakes.0.load(Ordering::SeqCst);

    let (mut w, mut r) = pipe();
    w.write_all(&bytes(PIPE_BYTES - 1)).await.unwrap();
    let mut gone = Box::pin(w.reader_gone());
    assert!(gone.as_mut().poll(&mut cx).is_pending());
    r.read_exact(&mut [0u8; 9]).await.unwrap();
    assert_eq!(woken(), 0, "woken by a read");
    drop(r);
    assert_eq!(woken(), 1);

    let (mut w, r) = pipe();
    w.write_all(b"held").await.unwrap();
    let mut gone = Box::pin(r.writer_gone());
    assert!(gone.as_mut().poll(&mut cx).is_pending());
    w.write_all(b"more").await.unwrap();
    assert_eq!(woken(), 1, "woken by a write");
    drop(w);
    assert_eq!(woken(), 2);
}

/// A reader that is gone holds nothing: its bytes are freed and no more are taken.
#[tokio::test]
async fn nothing_is_held_for_a_reader_that_is_gone() {
    let (mut w, r) = pipe();
    w.write_all(&bytes(PIPE_BYTES)).await.unwrap();
    drop(r);
    assert_eq!(w.0.lock().held.capacity(), 0);
    let e = w.write(b"x").await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
}
