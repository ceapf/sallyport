#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Read as _;
use std::os::unix::net::UnixListener;
use std::time::Duration;

use super::*;

#[test]
fn only_this_users_socket_is_spoken_to() {
    assert!(check_owner(Some(1000), 1000).is_ok());
    assert!(matches!(
        check_owner(Some(0), 1000),
        Err(Error::Owner { owner: Some(0) })
    ));
    assert!(matches!(
        check_owner(None, 1000),
        Err(Error::Owner { owner: None })
    ));
}

#[test]
fn frames_are_read_up_to_the_cap_and_never_past_it() {
    let mut r = BufReader::with_capacity(4, &b"abc\nabcd\nabcde\n"[..]);
    assert_eq!(read_frame(&mut r, 4).unwrap(), Some(b"abc".to_vec()));
    assert_eq!(read_frame(&mut r, 4).unwrap(), Some(b"abcd".to_vec()));
    assert!(matches!(read_frame(&mut r, 4), Err(Error::TooLarge)));
    let mut end = &b""[..];
    assert_eq!(read_frame(&mut end, 4).unwrap(), None);
    let mut cut = &b"ab"[..];
    assert!(matches!(read_frame(&mut cut, 4), Err(Error::Closed)));
}

/// `sallyd` ending the connection while a request of ours is still unread in its socket (stdin
/// sent during an attach the daemon gives up on) is a close like any other: Linux reports that
/// end to the reader as a reset (`ECONNRESET`), after every byte the daemon sent. Control,
/// in-test: the same end, read raw, is a reset.
#[test]
fn a_close_with_our_request_unread_is_said_to_be_a_close() {
    let ended = || {
        let (ours, theirs) = UnixStream::pair().unwrap();
        (&ours).write_all(b"{\"unread\":true}\n").unwrap();
        (&theirs).write_all(b"{\"id\":1,\"result\":{}}\n").unwrap();
        drop(theirs);
        ours
    };
    let mut raw = ended();
    let mut sent = [0; 64];
    let n = raw.read(&mut sent).unwrap();
    assert_eq!(sent.get(..n), Some(&b"{\"id\":1,\"result\":{}}\n"[..]));
    let e = raw.read(&mut sent).unwrap_err();
    assert_eq!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset,
        "control: {e}"
    );

    let mut r = BufReader::new(ended());
    assert_eq!(
        read_frame(&mut r, MAX_FRAME).unwrap(),
        Some(b"{\"id\":1,\"result\":{}}".to_vec())
    );
    let end = read_frame(&mut r, MAX_FRAME);
    assert!(matches!(end, Err(Error::Closed)), "{end:?}");
}

/// A reader whose every read fails with one error kind.
struct Failing(std::io::ErrorKind);

impl std::io::Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(self.0.into())
    }
}

/// Only a reset is a close: any other read error is reported as it was.
#[test]
fn a_read_error_other_than_a_reset_is_not_a_close() {
    let mut r = BufReader::new(Failing(std::io::ErrorKind::PermissionDenied));
    let end = read_frame(&mut r, MAX_FRAME);
    assert!(
        matches!(&end, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "{end:?}"
    );
    let mut r = BufReader::new(Failing(std::io::ErrorKind::ConnectionReset));
    let end = read_frame(&mut r, MAX_FRAME);
    assert!(matches!(end, Err(Error::Closed)), "control: {end:?}");
}

#[test]
fn a_frame_is_a_reply_or_a_note_and_nothing_else() {
    let Decoded::Reply { id, result } = decode(json!({"id": 1, "result": {"a": 1}})).unwrap()
    else {
        panic!("not a reply")
    };
    assert_eq!((id, result.unwrap()), (json!(1), json!({"a": 1})));
    let refused = decode(json!({"id": 1, "error": {"code": -32000, "data": {"reason": "r"}}}));
    assert!(matches!(
        refused,
        Ok(Decoded::Reply { result: Err(Error::Refused(d)), .. }) if d.reason == "r"
    ));
    assert!(matches!(
        decode(json!({"id": 1})),
        Ok(Decoded::Reply {
            result: Err(Error::Unexpected),
            ..
        })
    ));
    assert!(matches!(
        decode(json!({"method": "m"})),
        Ok(Decoded::Note(_))
    ));
    assert!(matches!(
        decode(json!({"params": {}})),
        Err(Error::Unexpected)
    ));
    assert!(matches!(
        only_note(json!({"id": 1, "method": "m"})),
        Err(Error::Unexpected)
    ));
}

#[test]
fn the_socket_is_under_the_runtime_dir() {
    let with = |runtime: Option<&str>| {
        let p = sally_core::paths::Paths::from_lookup(|n| match n {
            "HOME" => Some("/h".into()),
            "XDG_RUNTIME_DIR" => runtime.map(Into::into),
            _ => None,
        })
        .unwrap();
        socket_path(&p)
    };
    assert_eq!(
        with(Some("/r")).unwrap(),
        std::path::Path::new("/r/sallyport/control.sock")
    );
    assert!(matches!(with(None), Err(Error::NoRuntimeDir)));
}

/// The bounds hold together: one largest note fits what a call holds, and so does everything
/// the reader can have queued.
#[test]
fn the_queue_bounds_fit_together() {
    assert_eq!((FRAME_QUEUE, NOTES_BYTES), (8, 16 << 20));
    const {
        assert!(MAX_FRAME < NOTES_BYTES);
        assert!((FRAME_QUEUE + 1) * MAX_FRAME <= NOTES_BYTES);
    }
}

fn listen(tag: &str) -> (UnixListener, PathBuf) {
    // Its own prefix: the approve tests' fakes use `sp-cli-<tag>`.
    let path = std::env::temp_dir().join(format!("sp-cli-c-{tag}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    (UnixListener::bind(&path).unwrap(), path)
}

/// The CLI's own peer check, through a real socket: a client that expects another UID than the
/// listener's (this test's own) is refused before it exists, so it sends nothing; the server
/// sees the connection end with no byte. Control: the same listener, expected as this user's,
/// is spoken to.
#[test]
fn a_socket_of_another_uid_is_refused_before_a_byte_is_sent() {
    let me = rustix::process::getuid().as_raw();
    let (listener, path) = listen("peer");
    let refused = Client::connect_as(&path, me.wrapping_add(1));
    assert!(
        matches!(refused, Err(Error::Owner { owner: Some(o) }) if o == me),
        "{:?}",
        refused.err()
    );
    let (mut server, _) = listener.accept().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).unwrap();
    assert!(got.is_empty(), "sent {got:?}");
    // Control: this user's socket is spoken to.
    let mut c = Client::connect_as(&path, me).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let _ = std::fs::remove_file(&path);
    c.send("m", json!({})).unwrap();
    let mut line = String::new();
    BufReader::new(&mut server).read_line(&mut line).unwrap();
    assert!(line.contains("\"method\":\"m\""), "{line}");
}

/// A request written after `sallyd` closed the connection is said to be a close, by the client
/// and by its writer, not a broken pipe. Control, in-test: the same write, raw, is a broken
/// pipe.
#[test]
fn a_request_after_the_daemon_closed_is_said_to_be_a_close() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    drop(theirs);
    let e = (&ours).write_all(b"x\n").unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "control: {e}");

    let (listener, path) = listen("closed-write");
    let mut c = Client::connect(&path).unwrap();
    let (server, _) = listener.accept().unwrap();
    let _ = std::fs::remove_file(&path);
    drop(server);
    let mut w = c.writer(1 << 40).unwrap();
    let sent = c.send("m", json!({}));
    assert!(matches!(sent, Err(Error::Closed)), "{sent:?}");
    let sent = w.send("m", json!({}));
    assert!(matches!(sent, Err(Error::Closed)), "{sent:?}");
}

#[test]
fn dropping_a_client_closes_its_connection() {
    let (listener, path) = listen("drop");
    let c = Client::connect(&path).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let _ = std::fs::remove_file(&path);
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    drop(c);
    let mut buf = [0u8; 1];
    assert_eq!(server.read(&mut buf).unwrap(), 0, "the server sees the end");
}

/// With nothing taken, the reader stops reading once its queue is full, so the
/// server's writes block; dropping the client lets it go.
#[test]
fn a_client_that_takes_nothing_stops_reading() {
    let (listener, path) = listen("full");
    let c = Client::connect(&path).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let _ = std::fs::remove_file(&path);
    server.set_nonblocking(true).unwrap();
    let frame = {
        let mut f =
            serde_json::to_vec(&json!({"method": "n", "params": "x".repeat(64 << 10)})).unwrap();
        f.push(b'\n');
        f
    };
    // Unbounded, the reader would take all 64 MiB; bounded, the writes stop for good well
    // before (the queue, one frame in hand, the reader's buffer and the kernel's). The 4 MiB
    // slack assumes a Unix socket buffer near Linux's default (`net.core.wmem_default`, about
    // 208 KiB); a host tuned above 4 MiB would fail this falsely.
    let limit = 64 << 20;
    let mut written = 0usize;
    let mut stalled = 0;
    while written < limit && stalled < 50 {
        match server.write(&frame[written % frame.len()..]) {
            Ok(n) => {
                written += n;
                stalled = 0;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                stalled += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert!(stalled >= 50, "the reader kept reading: {written} bytes");
    assert!(
        written < (FRAME_QUEUE + 2) * frame.len() + (4 << 20),
        "{written}"
    );
    drop(c);
    server.set_nonblocking(false).unwrap();
    server
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert!(
        server.write_all(&frame).is_err(),
        "the connection is shut down"
    );
}

/// Endless one-line notes, one byte per read, counting the lines handed out.
struct Endless {
    at: usize,
    lines: Arc<std::sync::atomic::AtomicUsize>,
}

impl std::io::Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        const LINE: &[u8] = b"{\"method\":\"n\"}\n";
        let (Some(b), Some(out)) = (LINE.get(self.at % LINE.len()), buf.first_mut()) else {
            return Ok(0);
        };
        *out = *b;
        self.at += 1;
        if *b == b'\n' {
            self.lines.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(1)
    }
}

/// While a question of `sally approve` is open the client takes no frame, so the frames it
/// holds are the reader's queue and the one in its hand: nine (`FRAME_QUEUE` 8, plus one), the
/// number the architecture and the threat model give. The reader then reads no further frame.
#[test]
fn while_nothing_is_taken_the_client_holds_nine_frames() {
    let lines = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let source = Endless {
        at: 0,
        lines: Arc::clone(&lines),
    };
    // The queue a connection gets.
    let (tx, rx) = frame_queue();
    let t = std::thread::spawn(move || read_frames(BufReader::with_capacity(1, source), &tx));
    let read = || lines.load(std::sync::atomic::Ordering::SeqCst);
    let start = std::time::Instant::now();
    let mut last = (read(), std::time::Instant::now());
    while last.1.elapsed() < Duration::from_millis(300) {
        assert!(start.elapsed() < Duration::from_secs(5), "never stopped");
        std::thread::sleep(Duration::from_millis(10));
        if read() != last.0 {
            last = (read(), std::time::Instant::now());
        }
    }
    assert_eq!(last.0, FRAME_QUEUE + 1);
    assert_eq!(last.0, 9, "the documents' count");
    drop(rx);
    t.join().unwrap();
}

/// The reader returns once the client is gone, even with frames still to read.
#[test]
fn the_reader_ends_when_its_client_is_gone() {
    let many = "{\"method\":\"n\"}\n".repeat(100);
    let (tx, rx) = mpsc::sync_channel(1);
    let t = std::thread::spawn(move || read_frames(BufReader::new(many.as_bytes()), &tx));
    drop(rx);
    t.join().unwrap();
}

/// The end of the stream is told as `Closed`, not only by the queue disconnecting, and nothing
/// follows it: the reader returns. It runs on its own thread and every wait is bounded, so a
/// reader that queues nothing, or keeps queuing after the end, fails here instead of hanging.
#[test]
fn the_end_of_the_stream_is_told() {
    let wait = Duration::from_secs(5);
    let (tx, rx) = mpsc::sync_channel(4);
    let reader =
        std::thread::spawn(move || read_frames(BufReader::new(&b"{\"method\":\"n\"}\n"[..]), &tx));
    assert!(matches!(rx.recv_timeout(wait).unwrap(), Ok((_, 14))));
    assert!(matches!(rx.recv_timeout(wait).unwrap(), Err(Error::Closed)));
    assert!(
        matches!(
            rx.recv_timeout(wait),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ),
        "nothing after the end, and the reader has returned"
    );
    reader.join().unwrap();
}

fn note_of(len: usize) -> Frame {
    Ok((json!({"jsonrpc": "2.0", "method": "approval.closed"}), len))
}

/// The params of a request are those that were given, not a copy of them: what is wiped is then
/// the one text that there was.
#[test]
fn the_params_of_a_request_are_not_copied() {
    let params = json!({"key": "a text"});
    let at = |v: &Value| v["key"].as_str().unwrap().as_ptr();
    let before = at(&params);
    let req = envelope(7, "m", params);
    assert_eq!(at(&req["params"]), before);
    let want = json!({"jsonrpc": "2.0", "id": 7, "method": "m", "params": {"key": "a text"}});
    assert_eq!(req, want);
}

/// Every text of a request's params is wiped, wherever it stands: a wiped text is empty. What is
/// no text stays as it is.
#[test]
fn the_texts_of_a_request_are_wiped() {
    let mut v = json!({"a": "x", "b": [1, "y", {"c": "z", "d": true}], "e": null});
    wipe(&mut v);
    let want = json!({"a": "", "b": [1, "", {"c": "", "d": true}], "e": null});
    assert_eq!(v, want);
}

/// A request `sallyd` would refuse as too large is not sent: up to `MAX_FRAME` bytes (its
/// newline not counted, as `sallyd` counts) it goes, one byte more and nothing is written.
#[test]
fn a_request_over_the_frame_cap_is_not_sent() {
    use std::io::Read;
    let size = |pad: &str| {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "m", "params": {"p": pad}});
        serde_json::to_vec(&req).unwrap().len()
    };
    let fill = MAX_FRAME - size("");
    for (extra, sent) in [(0, true), (1, false)] {
        let pad = "a".repeat(fill + extra);
        assert_eq!(size(&pad), MAX_FRAME + extra);
        let (w, mut peer) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::sync_channel(8);
        tx.send(Ok((json!({"jsonrpc": "2.0", "id": 1, "result": {}}), 40)))
            .unwrap();
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            peer.read_to_end(&mut got).unwrap();
            got.len()
        });
        let mut c = Client::from_parts(w, rx);
        let r = c.call("m", json!({"p": pad}));
        drop(c);
        let got = reader.join().unwrap();
        if sent {
            assert_eq!(r.unwrap(), json!({}));
            assert_eq!(got, MAX_FRAME + 1);
        } else {
            assert!(matches!(r, Err(Error::RequestTooLarge)), "{r:?}");
            assert_eq!(got, 0, "nothing is sent");
        }
    }
}

/// A reply to another request is not this call's; a held note is given back as it came.
#[test]
fn a_reply_must_carry_the_calls_id_and_notes_come_back_whole() {
    let (w, _peer) = UnixStream::pair().unwrap();
    let (tx, rx) = mpsc::sync_channel(8);
    let mut c = Client::from_parts(w, rx);
    let n = json!({"jsonrpc": "2.0", "method": "approval.closed", "params": {"id": "p1"}});
    tx.send(Ok((n.clone(), 10))).unwrap();
    tx.send(Ok((json!({"jsonrpc": "2.0", "id": 99, "result": {}}), 10)))
        .unwrap();
    assert!(matches!(
        c.call("sessions.list", json!({})),
        Err(Error::Unexpected)
    ));
    assert_eq!(c.next_note().unwrap(), n);
    tx.send(Ok((n.clone(), 10))).unwrap();
    assert_eq!(c.next_note().unwrap(), n, "one taken from the queue too");
}

/// A call holds the notifications before its reply up to `NOTES_BYTES`; one
/// byte more is fatal.
#[test]
fn a_call_holds_notes_up_to_the_byte_cap() {
    for (over, ok) in [(0, true), (1, false)] {
        let (w, _peer) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::sync_channel(8);
        let mut c = Client::from_parts(w, rx);
        let feeder = std::thread::spawn(move || {
            tx.send(note_of(NOTES_BYTES - 1)).unwrap();
            tx.send(note_of(1 + over)).unwrap();
            let _ = tx.send(Ok((json!({"jsonrpc": "2.0", "id": 1, "result": {}}), 40)));
        });
        let r = c.call("sessions.list", json!({}));
        feeder.join().unwrap();
        if ok {
            assert_eq!(r.unwrap(), json!({}));
            assert!(c.try_note().unwrap().is_some());
            assert!(c.try_note().unwrap().is_some());
            assert_eq!(c.notes_bytes, 0, "taking a note frees its bytes");
        } else {
            assert!(matches!(r, Err(Error::Behind)), "{r:?}");
        }
    }
}
