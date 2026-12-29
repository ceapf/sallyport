//! What an intercepted tunnel rests on in hyper itself, asked again at each new version of it: that
//! its client and the proxy's own reader of a response head end at the same head, when its head
//! timer runs, and what it does with `Expect`.

use super::*;
use crate::egress::response_head::Names;

/// The status of the final head that hyper's client makes of `bytes`, and what the proxy's reader
/// says of the same bytes, both given `most` bytes a read.
async fn both_read(bytes: &str, most: usize) -> (Option<u16>, Option<Names>) {
    let (near, mut far) = duplex(1 << 20);
    let watch = HeadWatch::idle(RESPONSE_HEAD);
    let near = Meter::new(near, Vec::new(), Counts::default(), None)
        .max_read(most)
        .watched(watch.clone());
    let (mut sender, conn) = upstream_builder()
        .handshake::<_, http_body_util::Empty<Bytes>>(TokioIo::new(near))
        .await
        .unwrap();
    let conn = tokio::spawn(conn);
    watch.arm();
    let request = Request::builder().header("host", HOST);
    let request = request.body(http_body_util::Empty::new()).unwrap();
    let sent = sender.send_request(request);
    let upstream = async {
        // The request first: hyper refuses bytes that come before it.
        assert!(far.read(&mut [0; 1024]).await.unwrap() > 0);
        far.write_all(bytes.as_bytes()).await.unwrap();
        far.shutdown().await.unwrap();
    };
    let (got, ()) = bounded("a head or an error", async { tokio::join!(sent, upstream) }).await;
    conn.abort();
    (got.ok().map(|r| r.status().as_u16()), watch.names())
}

/// The proxy asks its own reader about the head that hyper goes on with, so the two have to find
/// the same one: the reader has an answer exactly where hyper's client gives a head.
#[tokio::test]
async fn hypers_client_and_the_proxys_reader_end_at_the_same_head() {
    let early = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
    let both = "Transfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n6\r\nSMUGGL\r\n0\r\n\r\n";
    let lines = |n: usize| format!("HTTP/1.1 204 No\r\n{}\r\n", "X: 1\r\n".repeat(n));
    let sized = |n: usize| sized_head("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", n);
    let clear = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    // The status that hyper's client gives, and the reader's answer.
    let one = |status: u16| (Some(status), Some(Names::NotBoth));
    let two = |status: u16| (Some(status), Some(Names::Both));
    let none = (None, None);
    for (bytes, expected) in [
        (clear.to_owned(), one(200)),
        (format!("HTTP/1.1 200 OK\r\n{both}"), two(200)),
        (
            format!("HTTP/1.1 200 OK\r\n{both}").replace("\r\n", "\n"),
            two(200),
        ),
        (format!("HTTP/1.1 304 Not Modified\r\n{both}"), two(304)),
        (clear.replace("/1.1", "/1.0"), one(200)),
        (format!("HTTP/1.0 304 Not Modified\r\n{both}"), two(304)),
        // Informational heads are passed over, whatever they name; a `101` is final.
        (format!("{early}{early}HTTP/1.1 200 OK\r\n{both}"), two(200)),
        (
            format!(
                "HTTP/1.1 199 Early\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n{clear}"
            ),
            one(200),
        ),
        (early.to_owned(), none),
        (
            "HTTP/1.1 101 Switching Protocols\r\n\r\n".to_owned(),
            one(101),
        ),
        // Empty lines before the head, and none for its reason.
        (
            "\r\n\r\nHTTP/1.1 200\r\nContent-Length: 0\r\n\r\n".to_owned(),
            one(200),
        ),
        // What the parser refuses, and a head without its end.
        ("NOT HTTP AT ALL\r\n\r\n".to_owned(), none),
        ("HTTP/1.1 200 OK\r\nX: a\r\n b\r\n\r\n".to_owned(), none),
        ("HTTP/1.1 200 OK\r\nX : a\r\n\r\n".to_owned(), none),
        ("HTTP/1.1 200 OK\r\nX: a\r\n".to_owned(), none),
        // The bounds: lines, and bytes for each head.
        (lines(MAX_HEADERS), one(204)),
        (lines(MAX_HEADERS + 1), none),
        (sized(RESPONSE_HEAD), one(200)),
        (sized(RESPONSE_HEAD + 1), none),
        (format!("{early}{}", sized(RESPONSE_HEAD)), one(200)),
        // The one difference, and the safe way round: where a body follows, hyper refuses a
        // `Transfer-Encoding` of this version after its own look at the head.
        (
            format!("HTTP/1.0 200 OK\r\n{both}"),
            (None, Some(Names::Both)),
        ),
    ] {
        for most in [7, 1000, RESPONSE_READ] {
            let shown = bytes.get(..60).unwrap_or(&bytes);
            let got = both_read(&bytes, most).await;
            assert_eq!(got, expected, "{shown:?}, {most} a read");
        }
    }
}

/// Reads one response with a `Content-Length`.
async fn one<S: AsyncRead + Unpin>(tls: &mut S) -> String {
    bounded("a response", async {
        let mut got = Vec::new();
        let mut byte = [0u8; 1];
        while !got.ends_with(b"\r\n\r\n") {
            assert_eq!(tls.read(&mut byte).await.unwrap(), 1, "ended early");
            got.push(byte[0]);
        }
        let head = String::from_utf8(got).unwrap().to_ascii_lowercase();
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "));
        let mut body = vec![0; len.map_or(0, |n| n.parse().unwrap())];
        tls.read_exact(&mut body).await.unwrap();
        head + &String::from_utf8(body).unwrap()
    })
    .await
}

/// The time for the next request's head begins once the exchange before it has ended: an exchange
/// that takes longer than that arrives whole, the next request on its connection is answered, and
/// the tunnel ends that time after the last one.
#[tokio::test]
async fn the_time_for_a_head_begins_when_the_last_exchange_has_ended() {
    let head = Duration::from_millis(600);
    let slow = "a".to_owned() + &format!("{PAUSE}a").repeat(15);
    let d = Opts::default();
    let r = rig(Opts {
        handler: Arc::new(move |_| {
            Some(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n{slow}"
            ))
        }),
        limits: Limits { head, ..d.limits },
        ..d
    });
    let (_, tls, task) = r.open(443).await;
    let mut tls = tls.unwrap();
    let mut last = tokio::time::Instant::now();
    for _ in 0..2 {
        last = tokio::time::Instant::now();
        tls.write_all(get("/", "").as_bytes()).await.unwrap();
        let got = one(&mut tls).await;
        assert!(got.ends_with(&"a".repeat(16)), "{got}");
        assert!(last.elapsed() > head, "control: longer than the limit");
        tokio::time::sleep(head / 3).await;
    }
    assert_eq!(drain(&mut tls).await, "");
    // From before the last request was sent: its fifteen pauses, then the whole limit. However late
    // this task runs, the time only grows.
    let least = Duration::from_millis(50) * 15 + head;
    let took = last.elapsed();
    assert!(took >= least, "ended {took:?} after the last request began");
    join(task).await;
    assert_eq!(r.sink.args("egress.close")["requests"], json!(2));
}

/// The upstream has closed before the proxy looks at either side, and the first request is there
/// too: it is neither audited nor counted, since nothing of it is sent. hyper's client says it is
/// ready before its connection was ever polled, so the proxy looks at that connection first. Some
/// rounds, since any other order would be a chance one.
#[tokio::test]
async fn a_first_request_beside_the_upstreams_close_is_not_audited() {
    for round in 0..20 {
        let hangup = Arc::new(tokio::sync::Notify::new());
        // Before the upstream waits for it: it hangs up as soon as its handshake is done.
        hangup.notify_one();
        let d = Opts::default();
        let r = rig(Opts {
            hangup: Some(hangup),
            // Not what is asked here, and twenty handshakes on a busy machine may take their time.
            limits: Limits {
                head: Duration::from_secs(30),
                ..d.limits
            },
            ..d
        });
        let (_, tls, task) = r.open(443).await;
        let mut tls = tls.unwrap();
        assert_eq!(*r.ended.lock().unwrap(), 1, "control: it hung up before");
        // No wait since the client's handshake ended, so the proxy has not run in between.
        tls.write_all(get("/echo", "").as_bytes()).await.unwrap();
        let out = drain(&mut tls).await;
        join(task).await;
        assert_eq!(
            r.sink.events(),
            ["egress.resolve", "egress.allow", "egress.close"],
            "round {round}: {out}"
        );
        // Read by nobody: the tunnel was open, and closed without a reply.
        let close = r.sink.args("egress.close");
        assert_eq!(
            (close["end"].clone(), close["requests"].clone(), out),
            (json!("closed"), json!(0), String::new()),
            "round {round}"
        );
    }
}

/// Bytes that the upstream sends before a tunnel's first request answer nothing: hyper fails the
/// connection for them. The tunnel ends, whether a request is there by then or not, and nothing of
/// them reaches the client.
#[tokio::test]
async fn bytes_sent_before_the_first_request_end_the_tunnel() {
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n";
    // A whole reply, and the start of one.
    for early in [format!("{head}\r\nSMUGGL"), head.to_owned()] {
        for request in [String::new(), get("/echo", "")] {
            let d = Opts::default();
            let r = rig(Opts {
                early: early.clone(),
                // Long, so that no limit ends the tunnel.
                limits: Limits {
                    head: Duration::from_secs(30),
                    idle: Duration::from_secs(30),
                    ..d.limits
                },
                ..d
            });
            let (_, tls, task) = r.open(443).await;
            let mut tls = tls.unwrap();
            // They were sent before this: were they not, the request would be forwarded.
            tls.write_all(request.as_bytes()).await.unwrap();
            let out = drain(&mut tls).await;
            join(task).await;
            let which = format!("{early:?}, {request:?}");
            assert_eq!(out, "", "{which}");
            assert_eq!(
                r.sink.events(),
                ["egress.resolve", "egress.allow", "egress.close"],
                "{which}"
            );
            assert!(r.seen().is_empty(), "{which}");
            let close = r.sink.args("egress.close");
            assert_eq!(
                (close["end"].clone(), close["requests"].clone()),
                (json!("closed"), json!(0)),
                "{which}"
            );
        }
    }
}

/// A client that waits for `100 Continue` gets one, before the final head, and none for a request
/// that is refused.
#[tokio::test]
async fn an_expected_continue_comes_once_and_never_with_a_refusal() {
    let waiting = |len: usize| {
        format!(
            "POST /echo HTTP/1.1\r\nHost: {HOST}\r\nExpect: 100-continue\r\n\
             Content-Length: {len}\r\n\r\n"
        )
    };
    let r = rig(Opts::default());
    let (_, tls, task) = r.open(443).await;
    let mut tls = tls.unwrap();
    tls.write_all(waiting(2).as_bytes()).await.unwrap();
    assert_eq!(one(&mut tls).await, "http/1.1 100 continue\r\n\r\n");
    tls.write_all(b"hi").await.unwrap();
    let _ = tls.shutdown().await;
    let rest = drain(&mut tls).await;
    assert!(rest.starts_with("HTTP/1.1 200 "), "{rest}");
    assert_eq!(rest.matches("HTTP/1.1 ").count(), 1, "{rest}");
    join(task).await;
    let seen = r.seen();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].ends_with("\r\n\r\nhi"), "{seen:?}");
    assert!(!seen[0].to_ascii_lowercase().contains("expect"), "{seen:?}");

    // One over the cap.
    let r = rig(Opts::default());
    let out = r.talk(&waiting(17)).await;
    assert!(out.starts_with("HTTP/1.1 413 "), "{out}");
    assert_eq!(out.matches("HTTP/1.1 ").count(), 1, "{out}");
    assert!(r.seen().is_empty());
}
