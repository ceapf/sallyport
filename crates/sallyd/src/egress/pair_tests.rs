//! Tests of the pair between a client's thread and the proxy.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::yield_now;

use super::*;

/// `n` bytes that do not repeat with the buffer's size.
fn bytes(n: usize) -> Vec<u8> {
    (0..=250u8).cycle().take(n).collect()
}

/// Whether `f`, polled once, is still waiting.
async fn waits<F: Future>(f: &mut Pin<Box<F>>) -> bool {
    poll_fn(|cx| Poll::Ready(f.as_mut().poll(cx).is_pending())).await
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
        let n = r.read(&mut buf).await.unwrap();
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
    assert_eq!(more.await.unwrap(), 1);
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
    let (mut proxy, mut thread) = pair();
    proxy.write_all(b"last words").await.unwrap();
    let mut left = Box::pin(async {
        thread.to_proxy.reader_gone().await;
        thread.from_proxy.writer_gone().await;
        thread
    });
    assert!(waits(&mut left).await);
    drop(proxy);
    let mut thread = left.await;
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
    let e = reading.await.unwrap().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);

    let (mut w, r) = pipe();
    w.write_all(&bytes(PIPE_BYTES)).await.unwrap();
    let writing = tokio::spawn(async move { w.write(b"x").await });
    yield_now().await;
    drop(r);
    let e = writing.await.unwrap().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);

    let (mut w, mut r) = pipe();
    let gone = tokio::spawn(async move { r.writer_gone().await });
    yield_now().await;
    w.shutdown().await.unwrap();
    yield_now().await;
    assert!(!gone.is_finished());
    drop(w);
    gone.await.unwrap();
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
