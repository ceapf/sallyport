#![allow(clippy::unwrap_used)]

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use super::*;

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

/// Reads one request: its head, and the body its `Content-Length` says.
async fn request(engine: &mut DuplexStream) -> String {
    let mut got = Vec::new();
    loop {
        let mut b = [0u8; 1];
        if engine.read(&mut b).await.unwrap() == 0 {
            break;
        }
        got.push(b[0]);
        let text = String::from_utf8_lossy(&got).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "));
            if body.len() == length.map_or(0, |n| n.parse().unwrap()) {
                break;
            }
        }
    }
    String::from_utf8(got).unwrap()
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
    for framing in [
        "",
        "Content-Length: 2\r\nContent-Length: 2\r\n",
        "Content-Length: 2\r\nContent-Length: 3\r\n",
        "Content-Length: x\r\n",
        "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: gzip\r\n",
        "Transfer-Encoding: gzip, chunked\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
    ] {
        let got = read(&format!("HTTP/1.1 200 OK\r\n{framing}\r\n{{}}")).await;
        assert_eq!(got, Err(WireFault::Malformed), "{framing:?}");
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
