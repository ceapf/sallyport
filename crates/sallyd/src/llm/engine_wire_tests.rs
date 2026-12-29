#![allow(clippy::unwrap_used)]

use std::future::poll_fn;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use super::*;
use crate::egress::pair::pair;
use crate::llm::engine_testkit::request;

/// The broker's end of a connection to an engine that writes `reply` once a request has begun,
/// and the task that then holds the engine's end.
fn engine_with(reply: &[u8]) -> (DuplexStream, tokio::task::JoinHandle<DuplexStream>) {
    let (mut engine, broker) = duplex(1024 * 1024);
    let reply = reply.to_vec();
    let engine = tokio::spawn(async move {
        engine.read_u8().await.unwrap();
        engine.write_all(&reply).await.unwrap();
        engine
    });
    (broker, engine)
}

/// What an engine that answers `reply` and closes gives: the status and the whole body.
async fn answered(reply: &[u8], cap: usize) -> Result<(u16, Vec<u8>), WireFault> {
    let (broker, engine) = engine_with(reply);
    let closing = tokio::spawn(async move { engine.await.unwrap().shutdown().await });
    let mut x = Exchange::begin(broker, get("/health").unwrap(), cap).await?;
    closing.await.unwrap().unwrap();
    let mut body = Vec::new();
    while let Some(bytes) = x.next().await? {
        body.extend_from_slice(&bytes);
    }
    Ok((x.status(), body))
}

const CAP: usize = 256 * 1024;

async fn read(reply: &str) -> Result<(u16, Vec<u8>), WireFault> {
    answered(reply.as_bytes(), CAP).await
}

#[tokio::test]
async fn the_requests_bytes_are_fixed() {
    for (sent, wanted) in [
        (
            get("/health").unwrap(),
            "GET /health HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        ),
        (
            post("/v1/chat/completions", b"{\"a\":1}".to_vec()).unwrap(),
            "POST /v1/chat/completions HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\
             content-type: application/json\r\ncontent-length: 7\r\n\r\n{\"a\":1}",
        ),
    ] {
        let (mut engine, broker) = duplex(4096);
        let engine = async move {
            let got = request(&mut engine).await;
            engine
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            got
        };
        let (got, x) = tokio::join!(engine, Exchange::begin(broker, sent, CAP));
        assert_eq!(got, wanted);
        assert_eq!(x.unwrap().status(), 200);
    }
}

#[tokio::test]
async fn a_framed_reply_is_read_to_its_end() {
    let length = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    assert_eq!(read(length).await, Ok((200, b"hello".to_vec())));
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n\
                   2\r\nhe\r\n3\r\nllo\r\n0\r\nx-trailer: 1\r\n\r\n";
    assert_eq!(read(chunked).await, Ok((200, b"hello".to_vec())));
}

#[tokio::test]
async fn any_final_status_is_given() {
    for (head, status) in [
        ("503 Service Unavailable\r\nContent-Length: 2", 503),
        ("400 Bad Request\r\nContent-Length: 2", 400),
        // No body is read for these, so its end does not matter.
        ("500 Oops", 500),
        ("302 Found\r\nLocation: http://localhost/", 302),
    ] {
        let got = read(&format!("HTTP/1.1 {head}\r\n\r\n{{}}")).await;
        assert_eq!(got.unwrap().0, status, "{head}");
    }
}

#[tokio::test]
async fn a_200_without_one_clear_end_is_malformed() {
    // Where the last coding is `chunked`, the body is good chunks: only the head is wrong.
    let chunks = "2\r\n{}\r\n0\r\n\r\n";
    for (framing, body) in [
        ("", "{}"),
        ("Content-Length: 2\r\nContent-Length: 2\r\n", "{}"),
        ("Content-Length: 2\r\nContent-Length: 3\r\n", "{}"),
        ("Content-Length: x\r\n", "{}"),
        (
            "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",
            chunks,
        ),
        (
            "Transfer-Encoding: chunked\r\nContent-Length: 2\r\n",
            chunks,
        ),
        ("Transfer-Encoding: gzip\r\n", "{}"),
        ("Transfer-Encoding: gzip, chunked\r\n", chunks),
        (
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            chunks,
        ),
    ] {
        let got = read(&format!("HTTP/1.1 200 OK\r\n{framing}\r\n{body}")).await;
        assert_eq!(got, Err(WireFault::Malformed), "{framing:?}");
    }
}

/// What the broker read from the head's bytes counts even where the parsed head shows nothing:
/// both framing names refuse a 200 only, as the head itself would, and no answer refuses any.
#[test]
fn a_head_that_named_both_or_was_not_read_is_not_accepted() {
    let mut chunked = HeaderMap::new();
    chunked.insert(TRANSFER_ENCODING, "chunked".parse().unwrap());
    let mut length = HeaderMap::new();
    length.insert(CONTENT_LENGTH, "2".parse().unwrap());
    let both = Some(Names::Both);
    for shown in [&chunked, &length] {
        for (status, names, wanted) in [
            (200, Some(Names::NotBoth), true),
            (200, both, false),
            (200, None, false),
            (400, Some(Names::NotBoth), true),
            (400, both, true),
            (400, None, false),
        ] {
            let code = StatusCode::from_u16(status).unwrap();
            let got = accepted(Version::HTTP_11, code, shown, names);
            assert_eq!(got, wanted, "{shown:?} {status} {names:?}");
        }
    }
}

#[tokio::test]
async fn what_is_not_an_http_1_1_reply_is_malformed() {
    for bad in [
        "garbage\r\n\r\n",
        "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
        "HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
        "HTTP/1.1 200 OK\r\nbad header\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
    ] {
        assert_eq!(read(bad).await, Err(WireFault::Malformed), "{bad:?}");
    }
}

#[tokio::test]
async fn a_connection_that_ends_before_the_reply_is_an_early_end() {
    for cut in [
        "",
        "HTTP/1.1 200 OK\r\nConte",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhell",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhell",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
    ] {
        assert_eq!(read(cut).await, Err(WireFault::EarlyEnd), "{cut:?}");
    }
}

/// A connection that breaks once its peer has gone.
#[tokio::test]
async fn a_connection_that_breaks_is_an_early_end() {
    let (engine, broker) = duplex(16);
    drop(engine);
    let body = vec![b'x'; 4096];
    let got = Exchange::begin(broker, post("/", body).unwrap(), CAP).await;
    assert_eq!(got.err(), Some(WireFault::EarlyEnd));
}

/// A 200 whose head is `len` bytes.
fn head_of(len: usize) -> String {
    let start = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ";
    let fill = "a".repeat(len - start.len() - 4);
    format!("{start}{fill}\r\n\r\n")
}

#[tokio::test]
async fn a_head_is_bounded_at_exactly_the_limit() {
    assert_eq!(MAX_HEAD, 16384);
    assert_eq!(read(&head_of(MAX_HEAD)).await, Ok((200, Vec::new())));
    let past = read(&head_of(MAX_HEAD + 1)).await;
    assert_eq!(past, Err(WireFault::Malformed));
    // Refused at the bound, not once it has ended.
    let endless = head_of(MAX_HEAD + 100);
    let (broker, _engine) = engine_with(&endless.as_bytes()[..=MAX_HEAD]);
    let got = Exchange::begin(broker, get("/").unwrap(), CAP);
    let got = tokio::time::timeout(Duration::from_secs(10), got).await;
    assert_eq!(got.unwrap().err(), Some(WireFault::Malformed));
}

#[tokio::test]
async fn the_heads_lines_are_bounded() {
    let with = |n: usize| {
        let lines = "X: 1\r\n".repeat(n - 1);
        format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{lines}\r\n")
    };
    assert_eq!(read(&with(MAX_HEADERS)).await, Ok((200, Vec::new())));
    let past = read(&with(MAX_HEADERS + 1)).await;
    assert_eq!(past, Err(WireFault::Malformed));
}

#[tokio::test]
async fn every_byte_counts_toward_the_cap() {
    let replies = [
        "HTTP/1.1 200 OK\r\nContent-Length: 300\r\n\r\n".to_owned() + &"x".repeat(300),
        // One byte of body for each six read.
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned()
            + &"1\r\nx\r\n".repeat(300)
            + "0\r\n\r\n",
    ];
    for reply in replies {
        let got = answered(reply.as_bytes(), reply.len()).await;
        assert_eq!(got, Ok((200, vec![b'x'; 300])));
        let past = answered(reply.as_bytes(), reply.len() - 1).await;
        assert_eq!(past, Err(WireFault::Malformed));
    }
    // Informational replies are skipped, and counted.
    let endless = "HTTP/1.1 100 Continue\r\n\r\n".repeat(1000);
    let got = answered(endless.as_bytes(), 1000).await;
    assert_eq!(got, Err(WireFault::Malformed));
}

#[tokio::test]
async fn a_reply_may_come_before_the_request_is_read() {
    let (mut engine, broker) = duplex(64);
    let begun = tokio::spawn(async move {
        let x = Exchange::begin(broker, post("/", vec![b'x'; 4096]).unwrap(), CAP).await;
        x.map(|x| x.status())
    });
    engine.read_u8().await.unwrap();
    engine
        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(begun.await.unwrap(), Ok(400));
}

/// An engine that answers and closes just as the request is written: its answer can be read, and
/// every write fails with `broken`.
struct Closing {
    reply: &'static [u8],
    written: bool,
    broken: io::ErrorKind,
    /// Whether it takes several slices at once, as a Unix socket does.
    vectored: bool,
}

impl Closing {
    fn with(reply: &'static [u8], broken: io::ErrorKind, vectored: bool) -> Self {
        Self {
            reply,
            written: false,
            broken,
            vectored,
        }
    }
}

impl AsyncRead for Closing {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.written {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        buf.put_slice(std::mem::take(&mut me.reply));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Closing {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        assert!(!self.vectored, "a plain write, though it takes slices");
        let me = self.get_mut();
        me.written = true;
        Poll::Ready(Err(me.broken.into()))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        me.written = true;
        Poll::Ready(Err(me.broken.into()))
    }

    fn is_write_vectored(&self) -> bool {
        self.vectored
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What the engine said before it closed counts, not that the rest of the request had nowhere to
/// go; an engine that said nothing ended early.
#[tokio::test]
async fn an_answer_given_before_the_connection_broke_is_read() {
    let answer = &b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"[..];
    let nothing = &b""[..];
    for vectored in [false, true] {
        for broken in [io::ErrorKind::BrokenPipe, io::ErrorKind::ConnectionReset] {
            for (reply, wanted) in [(answer, Ok(400)), (nothing, Err(WireFault::EarlyEnd))] {
                let sent = post("/", vec![b'x'; 4096]).unwrap();
                let engine = Closing::with(reply, broken, vectored);
                let got = Exchange::begin(engine, sent, CAP).await;
                let got = got.map(|x| x.status());
                assert_eq!(got, wanted, "{broken:?}, vectored: {vectored}");
            }
        }
    }
}

/// A connection that broke is an early end also by way of the pair, which passes on what kind of
/// error it was and no more: a reset that the engine's close gave, and a thread that left.
#[tokio::test]
async fn a_connection_that_broke_behind_the_pair_ended_early() {
    for reset in [true, false] {
        let (half, mut thread) = pair();
        let broken = tokio::spawn(async move {
            let mut first = [0u8; 1];
            let mut first = ReadBuf::new(&mut first);
            poll_fn(|cx| thread.from_proxy.poll_take(cx, &mut first))
                .await
                .unwrap();
            if reset {
                thread.to_proxy.fail(io::ErrorKind::ConnectionReset);
            }
        });
        let got = Exchange::begin(half, get("/health").unwrap(), CAP).await;
        let got = got.map(|x| x.status());
        assert_eq!(got, Err(WireFault::EarlyEnd), "reset: {reset}");
        broken.await.unwrap();
    }
}

/// Only a closed engine's failure is passed over.
#[tokio::test]
async fn another_failed_write_is_the_exchange_s_failure() {
    for vectored in [false, true] {
        let mut counted = Counted {
            inner: Closing::with(b"", io::ErrorKind::PermissionDenied, vectored),
            left: CAP,
            head: HeadWatch::idle(MAX_HEAD),
        };
        let failed = if vectored {
            counted.write_vectored(&[io::IoSlice::new(b"x")]).await
        } else {
            counted.write(b"x").await
        };
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}

/// A flush and a shutdown reach the stream: what it holds back goes out, and then its end.
#[tokio::test(start_paused = true)]
async fn a_flush_and_a_shutdown_are_the_streams_own() {
    let (mut engine, broker) = duplex(64);
    let mut counted = Counted {
        inner: tokio::io::BufWriter::new(broker),
        left: CAP,
        head: HeadWatch::idle(MAX_HEAD),
    };
    let soon = Duration::from_secs(1);
    counted.write_all(b"head").await.unwrap();
    counted.flush().await.unwrap();
    let mut got = [0; 4];
    let read = tokio::time::timeout(soon, engine.read_exact(&mut got)).await;
    read.expect("flushed").unwrap();
    assert_eq!(&got, b"head");
    counted.write_all(b"body").await.unwrap();
    counted.shutdown().await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(soon, engine.read_to_end(&mut rest)).await;
    read.expect("shut down").unwrap();
    assert_eq!(rest, b"body");
}

/// A read is bounded, however much room hyper offers: that room is cleared before each one.
#[tokio::test]
async fn one_read_takes_no_more_than_its_share() {
    let (mut engine, broker) = duplex(1024 * 1024);
    engine.write_all(&vec![b'x'; 256 * 1024]).await.unwrap();
    let mut counted = Counted {
        inner: broker,
        left: CAP,
        head: HeadWatch::idle(MAX_HEAD),
    };
    let mut room = vec![0; 256 * 1024];
    assert_eq!(counted.read(&mut room).await.unwrap(), 16 * 1024);
    assert_eq!(counted.left, CAP - 16 * 1024);
}

/// Several slices go out in one write, so that hyper need not copy a body behind its head.
#[tokio::test]
async fn slices_are_written_together() {
    let (mut engine, broker) = duplex(64);
    let mut counted = Counted {
        inner: broker,
        left: CAP,
        head: HeadWatch::idle(MAX_HEAD),
    };
    assert!(counted.is_write_vectored());
    let slices = [io::IoSlice::new(b"head"), io::IoSlice::new(b"body")];
    assert_eq!(counted.write_vectored(&slices).await.unwrap(), 8);
    let mut got = [0; 8];
    engine.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"headbody");
    // As the stream says of itself.
    let whole = Counted {
        inner: Closing::with(b"", io::ErrorKind::BrokenPipe, false),
        left: CAP,
        head: HeadWatch::idle(MAX_HEAD),
    };
    assert!(!whole.is_write_vectored());
}

#[tokio::test]
async fn an_engine_that_speaks_first_is_malformed() {
    let (mut engine, broker) = duplex(4096);
    engine
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    let got = Exchange::begin(broker, get("/").unwrap(), CAP).await;
    assert_eq!(got.err(), Some(WireFault::Malformed));
}

#[tokio::test]
async fn a_dropped_exchange_closes_its_connection() {
    let (broker, engine) = engine_with(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe");
    let mut x = Exchange::begin(broker, get("/").unwrap(), CAP)
        .await
        .unwrap();
    assert_eq!(x.next().await.unwrap().unwrap(), "he");
    let mut engine = engine.await.unwrap();
    drop(x);
    // No task has run since: the connection was the exchange's own.
    assert!(engine.write_all(b"llo").await.is_err());
}
