//! The engine here is a stand-in behind the dial seam: the other end of an in-memory connection.
#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf, duplex};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;

use super::*;
use crate::daemon::crash::CrashReceiver;
use crate::llm::body;
use crate::llm::engine_testkit::{
    DONE, STREAMED, event, piece, request, says, sized, stops, whole,
};
use crate::llm::schema::SchemaLimits;

/// Refuses as told, then connects; the engine's ends go to the test.
struct Door {
    refusals: Mutex<VecDeque<DialError>>,
    /// Refused every time, once `refusals` is empty.
    always: Option<DialError>,
    dials: Arc<AtomicUsize>,
    /// How many dials there had been each time it was told that the engine is ready.
    readied: Mutex<Vec<usize>>,
    conns: mpsc::UnboundedSender<DuplexStream>,
    /// Whether a read of any connection panics.
    breaks: Arc<AtomicBool>,
}

/// The broker's end of a connection.
struct Line {
    line: DuplexStream,
    breaks: Arc<AtomicBool>,
}

impl AsyncRead for Line {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        assert!(!self.breaks.load(Ordering::SeqCst), "reader bug");
        Pin::new(&mut self.line).poll_read(cx, buf)
    }
}

impl AsyncWrite for Line {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.line).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.line).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.line).poll_shutdown(cx)
    }
}

impl Dial for Door {
    type Stream = Line;

    async fn dial(&self) -> Result<Line, DialError> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        let next = self.refusals.lock().unwrap().pop_front().or(self.always);
        if let Some(refusal) = next {
            return Err(refusal);
        }
        let (engine, broker) = duplex(1024 * 1024);
        self.conns.send(engine).unwrap();
        Ok(Line {
            line: broker,
            breaks: Arc::clone(&self.breaks),
        })
    }

    fn ready(&self) {
        let dials = self.dials.load(Ordering::SeqCst);
        self.readied.lock().unwrap().push(dials);
    }
}

struct Rig {
    engine: Arc<Engine<Door>>,
    lost: mpsc::Receiver<Loss>,
    conns: UnboundedReceiver<DuplexStream>,
    dials: Arc<AtomicUsize>,
    breaks: Arc<AtomicBool>,
    crashes: CrashReceiver,
}

fn rig_with(limits: Limits, refusals: &[DialError], always: Option<DialError>) -> Rig {
    let (tx, conns) = mpsc::unbounded_channel();
    let dials = Arc::new(AtomicUsize::new(0));
    let breaks = Arc::new(AtomicBool::new(false));
    let (crash, crashes) = CrashReporter::channel();
    let door = Door {
        refusals: Mutex::new(refusals.iter().copied().collect()),
        always,
        dials: Arc::clone(&dials),
        readied: Mutex::default(),
        conns: tx,
        breaks: Arc::clone(&breaks),
    };
    let (engine, lost) = Engine::begin(door, "m".to_owned(), limits, crash);
    Rig {
        engine: Arc::new(engine),
        lost,
        conns,
        dials,
        breaks,
        crashes,
    }
}

fn rig() -> Rig {
    rig_with(Limits::default(), &[], None)
}

fn chat(stream: bool) -> Chat {
    let v = json!({"messages": [{"role": "user", "content": "hi"}], "stream": stream});
    body::check(v.to_string().as_bytes(), 9, SchemaLimits::default()).unwrap()
}

type Answer = Result<Reply, BackendError>;

impl Rig {
    fn ask(&self, stream: bool) -> JoinHandle<Answer> {
        let engine = Arc::clone(&self.engine);
        tokio::spawn(async move { engine.complete(chat(stream)).await })
    }

    /// The next connection, once its whole request is in, and that request.
    async fn asked(&mut self) -> (DuplexStream, String) {
        let mut conn = self.conns.recv().await.unwrap();
        let got = request(&mut conn).await;
        (conn, got)
    }

    /// Asks, and answers with `reply`; the engine's end stays open.
    async fn exchange(&mut self, stream: bool, reply: &str) -> (Answer, DuplexStream) {
        let asked = self.ask(stream);
        let (mut conn, _) = self.asked().await;
        conn.write_all(reply.as_bytes()).await.unwrap();
        (asked.await.unwrap(), conn)
    }

    /// The control: an honest chat completes on the same path, and nothing was lost.
    async fn serves(&mut self) {
        let (answer, _conn) = self.exchange(false, &whole("ok")).await;
        assert_eq!(text(answer), "ok");
        assert!(self.lost.try_recv().is_err(), "a loss was told");
    }

    /// The engine is lost, for `loss`: told once, and no chat connects again.
    async fn is_lost(&mut self, loss: Loss) {
        assert_eq!(self.lost.recv().await, Some(loss));
        let dials = self.dials.load(Ordering::SeqCst);
        for stream in [false, true] {
            let later = self.ask(stream).await.unwrap();
            assert_eq!(later.err(), Some(BackendError::Lost));
        }
        assert_eq!(self.dials.load(Ordering::SeqCst), dials);
        assert!(self.lost.try_recv().is_err(), "a second loss was told");
    }
}

fn text(answer: Answer) -> String {
    match answer.unwrap() {
        Reply::Whole(v) => v["choices"][0]["message"]["content"]
            .as_str()
            .unwrap()
            .to_owned(),
        Reply::Stream(_) => panic!("a stream"),
    }
}

fn events_of(answer: Answer) -> mpsc::Receiver<StreamItem> {
    match answer.unwrap() {
        Reply::Stream(rx) => rx,
        Reply::Whole(v) => panic!("{v}"),
    }
}

/// The content of the next chunk.
async fn said(rx: &mut mpsc::Receiver<StreamItem>) -> String {
    match rx.recv().await {
        Some(StreamItem::Event(v)) => v["choices"][0]["delta"]["content"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        other => panic!("{other:?}"),
    }
}

/// Whether the engine's end sees its connection closed at once.
async fn is_closed(conn: &mut DuplexStream) -> bool {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_millis(10), conn.read_to_end(&mut rest));
    read.await.is_ok()
}

#[test]
fn the_limits_are_the_ruled_values() {
    let l = Limits::default();
    let seconds = [l.connect, l.first, l.gap, l.total, l.ready, l.attempt].map(|d| d.as_secs());
    assert_eq!(seconds, [5, 300, 120, 1800, 300, 5]);
    assert_eq!(l.pause, Duration::from_millis(250));
    assert_eq!((l.reply, HEALTH_BODY), (16 * 1024 * 1024, 4096));
}

/// The reference harness's client waits longer than a chat can take here, so that these limits are
/// the ones that end one: the request's head and body arriving, the wait for the engine's one
/// place, the connect, and the chat itself. The sum is an upper bound (the chat's clock starts
/// before the connect), and what is left over covers a wait for the session's rate limit.
#[test]
fn the_reference_harness_waits_longer_than_a_chat_can_take() {
    use crate::llm::server::{BODY_TIMEOUT, HEAD_TIMEOUT};
    let program = include_str!("../../../../images/harness/harness");
    let set: Vec<&str> = program
        .lines()
        .filter_map(|l| l.strip_prefix("REPLY_LIMIT_S = "))
        .collect();
    let [waits] = set[..] else {
        panic!("REPLY_LIMIT_S is set {} times", set.len());
    };
    let waits = Duration::from_secs(waits.replace('_', "").parse().unwrap());
    let l = Limits::default();
    let longest = HEAD_TIMEOUT + BODY_TIMEOUT + l.total + l.connect + l.total;
    assert!(waits > longest, "{waits:?} is not over {longest:?}");
}

#[tokio::test(start_paused = true)]
async fn a_chat_is_sent_as_the_brokers_own_request() {
    for stream in [false, true] {
        let mut r = rig();
        let _asked = r.ask(stream);
        let (_, got) = r.asked().await;
        let body = format!(
            "{{\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":9,\
             \"stream\":{stream}}}"
        );
        let head = "POST /v1/chat/completions HTTP/1.1\r\nhost: localhost\r\n\
                    connection: close\r\ncontent-type: application/json\r\n";
        let length = body.len();
        assert_eq!(got, format!("{head}content-length: {length}\r\n\r\n{body}"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_whole_reply_is_read_and_the_next_chat_served() {
    let mut r = rig();
    r.serves().await;
    r.serves().await;
}

#[tokio::test(start_paused = true)]
async fn a_stream_is_passed_on_and_ends_when_the_engine_says_so() {
    let mut r = rig();
    let reply = [STREAMED, &says("a"), &says("b"), &stops(), DONE].concat();
    let (answer, mut conn) = r.exchange(true, &reply).await;
    let mut rx = events_of(answer);
    assert_eq!([said(&mut rx).await, said(&mut rx).await], ["a", "b"]);
    assert_eq!(said(&mut rx).await, "");
    assert_eq!(rx.recv().await, Some(StreamItem::End));
    assert_eq!(rx.recv().await, None);
    // Closed at the engine's mark, whatever the engine still sends.
    assert!(is_closed(&mut conn).await);
    r.serves().await;
}

/// A panic while a stream is passed on is one crash, reported before the stream's reader sees it
/// end; the stream ends without its last item, its connection is closed, the engine is not lost
/// and its place is free again. Control: the same chat without the panic ends whole, and nothing
/// is reported. The reader looks for the report in the very poll its wait ends in, and is parked
/// before the panic, so a report made in a later poll than the end would be missed.
#[tokio::test(start_paused = true)]
async fn a_panic_while_a_stream_is_passed_on_is_a_crash() {
    for breaks in [false, true] {
        let mut r = rig();
        let begun = [STREAMED, &says("a")].concat();
        let (answer, mut conn) = r.exchange(true, &begun).await;
        let mut rx = events_of(answer);
        assert_eq!(said(&mut rx).await, "a");
        let mut crashes = r.crashes;
        let reader = tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Some(StreamItem::Event(_)) => {}
                    last => return (last, crashes.try_recv().ok(), crashes),
                }
            }
        });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        r.breaks.store(breaks, Ordering::SeqCst);
        let rest = [stops(), DONE.to_owned()].concat();
        conn.write_all(rest.as_bytes()).await.unwrap();
        let (last, told, crashes) = reader.await.unwrap();
        assert_eq!(last, (!breaks).then_some(StreamItem::End));
        let wanted = breaks.then(|| ("engine.reply", "reader bug".to_owned()));
        assert_eq!(told.map(|c| (c.task, c.payload)), wanted);
        assert!(is_closed(&mut conn).await);
        r.breaks.store(false, Ordering::SeqCst);
        r.crashes = crashes;
        r.serves().await;
        assert!(r.crashes.try_recv().is_err(), "a second report");
    }
}

#[tokio::test(start_paused = true)]
async fn another_status_fails_that_chat_alone() {
    for stream in [false, true] {
        for status in [400u16, 500, 503, 302, 204] {
            let mut r = rig();
            // Its body never comes: only the head is read.
            let head = format!("HTTP/1.1 {status} X\r\nContent-Length: 9\r\n\r\n");
            let (answer, mut conn) = r.exchange(stream, &head).await;
            assert_eq!(answer.err(), Some(BackendError::Status(status)));
            assert!(is_closed(&mut conn).await);
            r.serves().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_error_event_fails_that_chat_alone() {
    let error = piece("data: {\"error\":{\"code\":500}}\n\n");
    let mut r = rig();
    let (answer, _conn) = r.exchange(true, &[STREAMED, &error].concat()).await;
    assert_eq!(answer.err(), Some(BackendError::Failed("engine-error")));
    r.serves().await;
    let reply = [STREAMED, &says("a"), &says("b"), &error].concat();
    let (answer, mut conn) = r.exchange(true, &reply).await;
    let mut rx = events_of(answer);
    assert_eq!([said(&mut rx).await, said(&mut rx).await], ["a", "b"]);
    assert_eq!(rx.recv().await, Some(StreamItem::Cut("engine-error")));
    assert!(is_closed(&mut conn).await);
    r.serves().await;
}

#[tokio::test(start_paused = true)]
async fn a_tool_call_that_could_not_come_back_fails_that_chat_alone() {
    let call = json!([{"index": 0, "id": "c", "type": "function",
        "function": {"name": "no spaces", "arguments": "{}"}}]);
    let message = json!({"role": "assistant", "tool_calls": call});
    let choice = json!({"message": message, "finish_reason": "tool_calls"});
    let mut r = rig();
    let reply = sized(&json!({"choices": [choice]}).to_string());
    let (answer, _conn) = r.exchange(false, &reply).await;
    assert_eq!(answer.err(), Some(BackendError::Failed("bad-tool-call")));
    r.serves().await;
    let bad = event(&json!({"tool_calls": call}), &Value::Null);
    let (answer, _conn) = r
        .exchange(true, &[STREAMED, &says("a"), &bad].concat())
        .await;
    let mut rx = events_of(answer);
    assert_eq!(said(&mut rx).await, "a");
    assert_eq!(rx.recv().await, Some(StreamItem::Cut("bad-tool-call")));
    r.serves().await;
}

#[tokio::test(start_paused = true)]
async fn a_malformed_answer_loses_the_engine() {
    let other_field = [STREAMED, &piece("event: x\n\n")].concat();
    let repeated = [STREAMED, &piece("data: {\"id\":\"a\",\"id\":\"a\"}\n\n")].concat();
    let unfinished = [STREAMED, DONE].concat();
    for (stream, reply) in [
        (false, sized("{}")),
        (false, sized("not json")),
        (false, "HTTP/1.1 200 OK\r\n\r\n{}".to_owned()),
        (true, other_field),
        (true, repeated),
        (true, unfinished),
    ] {
        let mut r = rig();
        r.serves().await;
        let (answer, mut conn) = r.exchange(stream, &reply).await;
        assert_eq!(answer.err(), Some(BackendError::Lost), "{reply:?}");
        assert!(is_closed(&mut conn).await);
        r.is_lost(Loss::Malformed).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_stream_lost_in_the_middle_is_cut() {
    // The engine's mark without a finish reason is no whole stream.
    let reply = [STREAMED, &says("a"), DONE].concat();
    let mut r = rig();
    let (answer, _conn) = r.exchange(true, &reply).await;
    let mut rx = events_of(answer);
    assert_eq!(said(&mut rx).await, "a");
    assert_eq!(rx.recv().await, Some(StreamItem::Cut("model-lost")));
    assert_eq!(rx.recv().await, None);
    r.is_lost(Loss::Malformed).await;
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_ends_early_loses_the_engine() {
    let half = whole("ok");
    let half = &half[..half.len() - 1];
    for (stream, reply) in [(false, half), (true, STREAMED), (true, "")] {
        let mut r = rig();
        let asked = r.ask(stream);
        let (mut conn, _) = r.asked().await;
        conn.write_all(reply.as_bytes()).await.unwrap();
        drop(conn);
        assert_eq!(asked.await.unwrap().err(), Some(BackendError::Lost));
        r.is_lost(Loss::EarlyEnd).await;
    }
    // Finished, even closed in good order, but without the engine's own mark.
    let mut r = rig();
    let reply = [STREAMED, &says("a"), &stops(), "0\r\n\r\n"].concat();
    let (answer, _conn) = r.exchange(true, &reply).await;
    let mut rx = events_of(answer);
    assert_eq!([said(&mut rx).await, said(&mut rx).await], ["a", ""]);
    assert_eq!(rx.recv().await, Some(StreamItem::Cut("model-lost")));
    r.is_lost(Loss::EarlyEnd).await;
}

#[tokio::test(start_paused = true)]
async fn a_replys_raw_bytes_are_bounded() {
    let streamed = [STREAMED, &says("a"), &stops(), DONE].concat();
    // A stream is whole at its mark: the line end that closes the mark's chunk is not needed.
    for (stream, reply, unneeded) in [(false, whole("ok"), 0), (true, streamed, 2)] {
        for (short, kept) in [(0, true), (1, false)] {
            let limits = Limits {
                reply: reply.len() - unneeded - short,
                ..Limits::default()
            };
            let mut r = rig_with(limits, &[], None);
            let (answer, _conn) = r.exchange(stream, &reply).await;
            if !stream {
                assert_eq!(answer.is_ok(), kept);
            } else if let Ok(answer) = answer {
                let mut rx = events_of(Ok(answer));
                let mut last = None;
                while let Some(item) = rx.recv().await {
                    last = Some(item);
                }
                assert_eq!(last == Some(StreamItem::End), kept, "{last:?}");
            } else {
                assert!(!kept);
            }
            if !kept {
                r.is_lost(Loss::Malformed).await;
            }
        }
    }
}

/// Seconds from `since`, which paused time makes exact.
fn seconds(since: Instant) -> u64 {
    since.elapsed().as_secs()
}

#[tokio::test(start_paused = true)]
async fn a_reply_that_never_comes_ends_at_its_limit() {
    // Nothing at all, and a head without an event: one limit for both.
    for (stream, head, limit) in [
        (false, "", 1800),
        (false, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{", 1800),
        (true, "", 300),
        (true, STREAMED, 300),
    ] {
        let mut r = rig();
        let began = Instant::now();
        let (answer, _conn) = r.exchange(stream, head).await;
        assert_eq!(answer.err(), Some(BackendError::Lost));
        assert_eq!(seconds(began), limit, "{stream} {head:?}");
        r.is_lost(Loss::Deadline).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_gap_between_events_ends_at_its_limit() {
    let mut r = rig();
    let (answer, mut conn) = r.exchange(true, &[STREAMED, &says("a")].concat()).await;
    let mut rx = events_of(answer);
    assert_eq!(said(&mut rx).await, "a");
    // An event inside the gap starts it again.
    sleep(Duration::from_secs(119)).await;
    conn.write_all(says("b").as_bytes()).await.unwrap();
    assert_eq!(said(&mut rx).await, "b");
    let began = Instant::now();
    // Comments do not.
    let comments = tokio::spawn(async move {
        while conn.write_all(piece(": here\n\n").as_bytes()).await.is_ok() {
            sleep(Duration::from_secs(10)).await;
        }
    });
    assert_eq!(rx.recv().await, Some(StreamItem::Cut("model-lost")));
    assert_eq!(seconds(began), 120);
    r.is_lost(Loss::Deadline).await;
    comments.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_event_with_nothing_for_the_harness_starts_the_gap_again() {
    let thinks = event(&json!({"reasoning_content": "hm"}), &Value::Null);
    let mut r = rig();
    let asked = r.ask(true);
    let (mut conn, _) = r.asked().await;
    conn.write_all(STREAMED.as_bytes()).await.unwrap();
    for _ in 0..5 {
        conn.write_all(thinks.as_bytes()).await.unwrap();
        sleep(Duration::from_secs(100)).await;
    }
    // Past the first event's limit and the gap; the harness has no answer yet.
    assert!(!asked.is_finished());
    conn.write_all([says("a"), stops(), DONE.to_owned()].concat().as_bytes())
        .await
        .unwrap();
    let mut rx = events_of(asked.await.unwrap());
    assert_eq!([said(&mut rx).await, said(&mut rx).await], ["a", ""]);
    assert_eq!(rx.recv().await, Some(StreamItem::End));
    // After the first event the gap holds, not the first event's longer limit.
    let began = Instant::now();
    let (answer, _conn) = r.exchange(true, &[STREAMED, &thinks].concat()).await;
    assert_eq!(answer.err(), Some(BackendError::Lost));
    assert_eq!(seconds(began), 120);
}

/// The reasoning an engine sends is counted on the chat it was asked: of a whole reply, and of a
/// stream, also what came before its first chunk.
#[tokio::test]
async fn reasoning_is_counted_on_its_chat() {
    let message = json!({"content": "ok", "reasoning_content": "hmm"});
    let choice = json!({"index": 0, "message": message, "finish_reason": "stop"});
    let one = sized(&json!({"choices": [choice]}).to_string());
    let thinks = event(&json!({"reasoning_content": "hm"}), &Value::Null);
    let many = [STREAMED, &thinks, &says("a"), &thinks, &stops(), DONE].concat();
    for (stream, reply, bytes) in [(false, one, 3), (true, many, 4)] {
        let mut r = rig();
        let (engine, asks) = (Arc::clone(&r.engine), chat(stream));
        let left = asks.left_out.clone();
        let asked = tokio::spawn(async move { engine.complete(asks).await });
        let (mut conn, _) = r.asked().await;
        assert_eq!(left.bytes(), None);
        conn.write_all(reply.as_bytes()).await.unwrap();
        match asked.await.unwrap().unwrap() {
            Reply::Whole(_) => assert!(!stream),
            Reply::Stream(mut rx) => {
                let mut last = None;
                while let Some(item) = rx.recv().await {
                    last = Some(item);
                }
                assert_eq!(last, Some(StreamItem::End));
            }
        }
        assert_eq!(left.bytes(), Some(bytes), "{stream}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_harness_does_not_use_up_the_engines_gap() {
    let mut r = rig();
    let many = says("a").repeat(BUFFER + 4);
    let reply = [STREAMED, &many, &stops(), DONE].concat();
    let (answer, _conn) = r.exchange(true, &reply).await;
    let mut rx = events_of(answer);
    sleep(Duration::from_secs(600)).await;
    for _ in 0..BUFFER + 4 {
        assert_eq!(said(&mut rx).await, "a");
    }
    assert_eq!(said(&mut rx).await, "");
    assert_eq!(rx.recv().await, Some(StreamItem::End));
    r.serves().await;
}

#[tokio::test(start_paused = true)]
async fn a_stream_ends_at_the_total_limit() {
    let mut r = rig();
    let began = Instant::now();
    let (answer, mut conn) = r.exchange(true, &[STREAMED, &says("a")].concat()).await;
    let mut rx = events_of(answer);
    let busy = tokio::spawn(async move {
        while conn.write_all(says("a").as_bytes()).await.is_ok() {
            sleep(Duration::from_secs(60)).await;
        }
    });
    let last = loop {
        match rx.recv().await.unwrap() {
            StreamItem::Event(_) => {}
            last => break last,
        }
    };
    assert_eq!(last, StreamItem::Cut("model-lost"));
    assert_eq!(seconds(began), 1800);
    r.is_lost(Loss::Deadline).await;
    busy.await.unwrap();
    // Also when it is the harness that does not read.
    let mut r = rig();
    let began = Instant::now();
    let reply = [STREAMED, &says("a").repeat(BUFFER + 4)].concat();
    let (answer, _conn) = r.exchange(true, &reply).await;
    let _rx = events_of(answer);
    assert_eq!(r.lost.recv().await, Some(Loss::Deadline));
    assert_eq!(seconds(began), 1800);
}

#[tokio::test(start_paused = true)]
async fn an_engine_that_does_not_accept_is_tried_until_the_limit() {
    let mut r = rig_with(Limits::default(), &[DialError::NotNow; 3], None);
    r.serves().await;
    assert_eq!(r.dials.load(Ordering::SeqCst), 4);
    let mut r = rig_with(Limits::default(), &[], Some(DialError::NotNow));
    let began = Instant::now();
    let answer = r.ask(false).await.unwrap();
    assert_eq!(answer.err(), Some(BackendError::Lost));
    assert_eq!(seconds(began), 5);
    // One at the start and one after each pause.
    assert_eq!(r.dials.load(Ordering::SeqCst), 21);
    r.is_lost(Loss::Connect).await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_socket_or_an_ended_instance_is_not_tried_again() {
    for (refusal, loss) in [
        (DialError::Refused, Loss::Connect),
        (DialError::Gone, Loss::Gone),
    ] {
        let mut r = rig_with(Limits::default(), &[refusal], None);
        let answer = r.ask(true).await.unwrap();
        assert_eq!(answer.err(), Some(BackendError::Lost));
        assert_eq!(r.dials.load(Ordering::SeqCst), 1);
        r.is_lost(loss).await;
    }
}

#[tokio::test(start_paused = true)]
async fn the_brokers_own_fault_fails_that_chat_alone() {
    let mut r = rig_with(Limits::default(), &[DialError::Broker], None);
    let answer = r.ask(false).await.unwrap();
    assert_eq!(answer.err(), Some(BackendError::Failed("backend-error")));
    r.serves().await;
}

/// The check and the request's writer disagree: that chat fails, under a reason of its own, and
/// the engine is not asked.
#[tokio::test(start_paused = true)]
async fn a_chat_that_cannot_be_written_fails_alone() {
    let mut r = rig();
    let mut unknown = chat(false);
    unknown.body.insert("logit_bias".into(), json!({}));
    let answer = r.engine.complete(unknown).await;
    let wanted = BackendError::Failed("request-not-written");
    assert_eq!(answer.err(), Some(wanted));
    assert_eq!(r.dials.load(Ordering::SeqCst), 0);
    r.serves().await;
}

#[tokio::test(start_paused = true)]
async fn one_chat_at_a_time_is_with_the_engine() {
    let mut r = rig();
    let first = r.ask(true);
    let (mut conn, _) = r.asked().await;
    let second = r.ask(false);
    conn.write_all([STREAMED, &says("a")].concat().as_bytes())
        .await
        .unwrap();
    let mut rx = events_of(first.await.unwrap());
    sleep(Duration::from_secs(100)).await;
    // The stream has begun, and still holds the place.
    assert_eq!(r.dials.load(Ordering::SeqCst), 1);
    conn.write_all([stops(), DONE.to_owned()].concat().as_bytes())
        .await
        .unwrap();
    let (mut next, _) = r.asked().await;
    assert!(is_closed(&mut conn).await);
    next.write_all(whole("ok").as_bytes()).await.unwrap();
    assert_eq!(text(second.await.unwrap()), "ok");
    assert_eq!([said(&mut rx).await, said(&mut rx).await], ["a", ""]);
    assert_eq!(rx.recv().await, Some(StreamItem::End));
}

/// RT-INF-08: a chat that waits longer than the limit for the one connection to the engine is told
/// busy, and the engine is not lost. Control: in-test, first, a chat is served.
#[tokio::test(start_paused = true)]
async fn rt_inf_08_a_chat_that_waits_too_long_is_told_busy() {
    let mut r = rig();
    r.serves().await;
    // Held by hand: one chat gives the place back within the limit, two in a row may not.
    let held = r.engine.0.place().await.unwrap();
    let began = Instant::now();
    let answer = r.ask(false).await.unwrap();
    assert_eq!(answer.err(), Some(BackendError::Busy));
    assert_eq!(seconds(began), 1800);
    drop(held);
    r.serves().await;
}

#[tokio::test(start_paused = true)]
async fn a_loss_fails_the_chats_that_wait_at_once() {
    let mut r = rig();
    let first = r.ask(false);
    let (mut conn, _) = r.asked().await;
    let waits = [r.ask(false), r.ask(true)];
    sleep(Duration::from_secs(1)).await;
    let began = Instant::now();
    conn.write_all(sized("{}").as_bytes()).await.unwrap();
    assert_eq!(first.await.unwrap().err(), Some(BackendError::Lost));
    for wait in waits {
        assert_eq!(wait.await.unwrap().err(), Some(BackendError::Lost));
    }
    assert_eq!(began.elapsed(), Duration::ZERO);
    r.is_lost(Loss::Malformed).await;
}

#[tokio::test(start_paused = true)]
async fn a_chat_nobody_waits_for_closes_its_connection() {
    // Before its answer, and in the middle of its stream.
    let mut r = rig();
    for stream in [false, true] {
        let asked = r.ask(stream);
        let (mut conn, _) = r.asked().await;
        asked.abort();
        assert!(asked.await.is_err());
        assert!(is_closed(&mut conn).await);
        r.serves().await;
    }
    let (answer, mut conn) = r.exchange(true, &[STREAMED, &says("a")].concat()).await;
    drop(events_of(answer));
    assert!(is_closed(&mut conn).await);
    r.serves().await;
    // While it waits, it leaves the wait.
    let held = r.engine.0.place().await.unwrap();
    let waits = r.ask(false);
    sleep(Duration::from_secs(1)).await;
    waits.abort();
    assert!(waits.await.is_err());
    drop(held);
    r.serves().await;
}

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}";
const LOADING: &str = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\n\r\n{}";

/// Waits for the engine beside a stand-in that answers each attempt with the next of `replies`,
/// then with nothing: the outcome, and how long it took.
async fn ready(r: &mut Rig, replies: &[&str]) -> (Result<(), Loss>, Duration) {
    let engine = Arc::clone(&r.engine);
    let began = Instant::now();
    let waits = tokio::spawn(async move { (engine.ready().await, began.elapsed()) });
    let mut held = Vec::new();
    for reply in replies {
        let (mut conn, got) = r.asked().await;
        let get = "GET /health HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
        assert_eq!(got, get);
        conn.write_all(reply.as_bytes()).await.unwrap();
        held.push(conn);
    }
    waits.await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_loading_engine_is_waited_for() {
    let mut r = rig_with(
        Limits::default(),
        &[DialError::NotNow, DialError::Refused, DialError::Broker],
        None,
    );
    let (got, took) = ready(&mut r, &[LOADING, LOADING, OK]).await;
    assert_eq!(got, Ok(()));
    // Three refusals and two answers, a pause after each.
    assert_eq!(took, Duration::from_millis(1250));
    r.serves().await;
    // Its socket is told once, at the answer that says so, and not while the engine loads.
    assert_eq!(*r.engine.0.dial.readied.lock().unwrap(), [6]);
}

#[tokio::test(start_paused = true)]
async fn an_attempt_without_an_answer_is_given_up_and_tried_again() {
    let mut r = rig();
    let (got, took) = ready(&mut r, &["", OK]).await;
    assert_eq!(got, Ok(()));
    assert_eq!(took, Duration::from_millis(5250));
}

#[tokio::test(start_paused = true)]
async fn an_engine_that_is_never_ready_fails_the_start_at_the_limit() {
    let mut r = rig_with(Limits::default(), &[], Some(DialError::NotNow));
    let (got, took) = ready(&mut r, &[]).await;
    assert_eq!((got, took.as_secs()), (Err(Loss::Deadline), 300));
    // An attempt under way at the limit does not outlast it.
    let limits = Limits {
        ready: Duration::from_secs(3),
        ..Limits::default()
    };
    let mut r = rig_with(limits, &[], None);
    let (got, took) = ready(&mut r, &[]).await;
    assert_eq!((got, took.as_secs()), (Err(Loss::Deadline), 3));
    assert!(r.engine.0.dial.readied.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_malformed_readiness_answer_fails_the_start_at_once() {
    let long = format!("HTTP/1.1 503 X\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
    for reply in ["garbage\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n", &long] {
        let mut r = rig();
        let (got, took) = ready(&mut r, &[reply]).await;
        assert_eq!((got, took), (Err(Loss::Malformed), Duration::ZERO));
        assert_eq!(r.dials.load(Ordering::SeqCst), 1);
        // The start's failure is its answer, not a loss in a session.
        assert!(r.lost.try_recv().is_err());
    }
}

/// A readiness answer is held to the head's bound, and all of it to little more.
#[tokio::test(start_paused = true)]
async fn a_readiness_answer_is_bounded() {
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: \r\n\r\n";
    let edge = head.replace("X: ", &format!("X: {}", "a".repeat(MAX_HEAD - head.len())));
    assert_eq!(edge.len(), MAX_HEAD);
    let mut r = rig();
    assert_eq!(ready(&mut r, &[&edge]).await.0, Ok(()));
    // Interim answers are no head's: only the cap on all of it ends them.
    let interim = "HTTP/1.1 100 Continue\r\n\r\n";
    let over = interim.repeat((MAX_HEAD + HEALTH_BODY) / interim.len() + 1);
    let mut r = rig();
    let (got, took) = ready(&mut r, &[&over]).await;
    assert_eq!((got, took), (Err(Loss::Malformed), Duration::ZERO));
}

#[tokio::test(start_paused = true)]
async fn an_instance_that_ends_while_it_loads_fails_the_start_at_once() {
    let mut r = rig_with(Limits::default(), &[DialError::Gone], None);
    let (got, took) = ready(&mut r, &[]).await;
    assert_eq!((got, took), (Err(Loss::Gone), Duration::ZERO));
    let mut r = rig();
    let engine = Arc::clone(&r.engine);
    let waits = tokio::spawn(async move { engine.ready().await });
    drop(r.asked().await);
    assert_eq!(waits.await.unwrap(), Err(Loss::EarlyEnd));
    assert_eq!(r.dials.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_wait_that_is_given_up_leaves_no_connection() {
    let mut r = rig();
    let engine = Arc::clone(&r.engine);
    let waits = tokio::spawn(async move { engine.ready().await });
    let (mut conn, _) = r.asked().await;
    waits.abort();
    assert!(waits.await.is_err());
    assert!(is_closed(&mut conn).await);
    sleep(Duration::from_secs(60)).await;
    assert_eq!(r.dials.load(Ordering::SeqCst), 1);
}
