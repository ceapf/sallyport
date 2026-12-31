//! RT-INF-08's memory clause: what one whole reply of an inference engine costs the broker, and
//! what the replies of all a session's chats at once do (ARCHITECTURE §4.4). Each shape is a reply
//! just under the reply cap, taken through the whole path (server, backend, a stand-in engine) in a
//! child process of its own (`common::peak`, sally-core's), by its peak resident memory: no
//! allocator, no `unsafe`. The stand-in makes its bytes as they are read and the harness's side
//! drops what it reads, so all that a child holds beyond the control, which answers a short reply on
//! the same path, is the broker's.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../sally-core/tests/common/peak.rs"]
mod peak;

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use sally_core::audit::{AuditError, NewEntry};
use sally_core::manifest::AuditLevel;
use sally_core::model::hash::Digest;
use sallyd::daemon::crash::CrashReporter;
use sallyd::daemon::startup::MMAP_THRESHOLD;
use sallyd::llm::body::MAX_BODY;
use sallyd::llm::engine::{Dial, DialError, Engine, Limits};
use sallyd::llm::engine_reply::MAX_REPLY_NODES;
use sallyd::llm::schema::SchemaLimits;
use sallyd::llm::server::{Llm, MAX_CONNECTIONS, MAX_RESPONSE, Settings};
use sallyd::oplog::Oplog;
use sallyd::recording::{Recording, RecordingStart, SessionKey};
use sallyd::rpc::record::Recorder;
use sallyd::sandbox::AuditSink;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Barrier, Semaphore};

/// The measuring child's entry: its own test, never the one that asserts.
const CHILD: &str = "peak_child_of_engine_replies";
/// The test that measures, run again with the child variable preset.
const TEST: &str = "rt_inf_08_a_whole_reply_is_read_in_bounded_memory";
/// The end of a batch's name when its child has written and freed a buffer of [`MAX_RESPONSE`]
/// bytes before, as a daemon that has read a whole reply has: the allocator then places large
/// buffers differently.
const USED: &str = "-used";
/// The end of a shape's name when the chat is recorded, and as long as one may be.
const RECORDED: &str = "-recorded";
/// A child's allocator settings: `sallyd`'s own, and one arena, since the daemon's one thread is
/// its first and a test's thread would get an arena of its own.
const SETTINGS: [(&str, &str); 2] = [MMAP_THRESHOLD, ("MALLOC_ARENA_MAX", "1")];
/// What a reply may add to the control's peak: less than the 4 × [`MAX_RESPONSE`] that ARCHITECTURE
/// allows, so that a reply written into a buffer that grows, and is copied as it does, fails here.
/// It does so without [`SETTINGS`] only: with them the kernel moves such a buffer.
const BOUND: usize = 7 * MAX_RESPONSE / 2;
/// What the meter must see of a reply near the cap, which was held at least once.
const SEEN: usize = MAX_RESPONSE / 2;

/// The batch of as many chats at once as a session has connections, each answered with "text".
const FOUR: &str = "four-text";
/// What the finished replies that wait may add to [`BOUND`]: each of them held once.
const WAITING: usize = (MAX_CONNECTIONS - 1) * MAX_RESPONSE;
/// The longest that a child which writes a recording may take: its disk can be slow.
const SYNCED: Duration = Duration::from_secs(60);
/// Longer than the log holds an entry back in a child that works.
const LONG: Duration = Duration::from_secs(10);

/// Takes every entry and keeps none.
struct NoLog;

impl AuditSink for NoLog {
    fn append(&self, _: NewEntry, _: AuditLevel) -> Result<(), AuditError> {
        Ok(())
    }
}

/// What makes the replies of [`FOUR`] wait together. The engine is reached only once the log has
/// every request: one that came later would wait behind the entry that is held.
struct Together {
    /// A permit for each `llm.request` in the log.
    asked: Semaphore,
    /// A permit for each reply that was given to its last byte.
    given: Semaphore,
    /// The first `llm.response` waits for this, and every entry after it for that one.
    held: Mutex<Option<mpsc::Receiver<()>>>,
}

impl AuditSink for Together {
    fn append(&self, entry: NewEntry, _: AuditLevel) -> Result<(), AuditError> {
        match entry.event() {
            "llm.request" => self.asked.add_permits(1),
            "llm.response" => {
                let held = self.held.lock().unwrap().take();
                if let Some(held) = held {
                    held.recv_timeout(LONG).expect("nobody lets the entry go");
                }
            }
            other => panic!("an entry {other}"),
        }
        Ok(())
    }
}

/// Pieces of one length, made one by one from their number.
struct Part {
    times: usize,
    make: Box<dyn Fn(usize) -> String + Send>,
}

/// `text`, `times` times.
fn times(text: &str, times: usize) -> Part {
    let text = text.to_owned();
    Part {
        times,
        make: Box::new(move |_| text.clone()),
    }
}

fn once(text: &str) -> Part {
    times(text, 1)
}

/// Bytes made as they are read, so that they never lie in memory together.
struct Parts {
    parts: Vec<Part>,
    part: usize,
    round: usize,
    piece: String,
    at: usize,
}

impl Parts {
    fn of(parts: Vec<Part>) -> Self {
        Self {
            parts,
            part: 0,
            round: 0,
            piece: String::new(),
            at: 0,
        }
    }

    fn len(&self) -> usize {
        let lengths = self.parts.iter().map(|p| (p.make)(0).len() * p.times);
        lengths.sum()
    }

    fn fill(&mut self, buf: &mut ReadBuf<'_>) {
        while buf.remaining() > 0 {
            if self.at == self.piece.len() {
                let Some(part) = self.parts.get(self.part) else {
                    return;
                };
                if self.round == part.times {
                    (self.part, self.round) = (self.part + 1, 0);
                    continue;
                }
                (self.piece, self.at) = ((part.make)(self.round), 0);
                self.round += 1;
            }
            let rest = &self.piece.as_bytes()[self.at..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            self.at += n;
        }
    }

    /// Whether every byte was given.
    fn given(&self) -> bool {
        let left = self.parts.get(self.part..).unwrap_or_default();
        let rounds: usize = left.iter().map(|p| p.times).sum();
        self.at == self.piece.len() && self.round == rounds
    }
}

/// The stand-in engine as a connection: it drops what it is sent, and answers after that.
struct Feed {
    parts: Parts,
    asked: bool,
    waits: Option<Waker>,
    /// Told once, when the last byte was given.
    together: Option<Arc<Together>>,
}

impl AsyncRead for Feed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.asked {
            self.waits = Some(cx.waker().clone());
            return Poll::Pending;
        }
        self.parts.fill(buf);
        if self.parts.given()
            && let Some(together) = self.together.take()
        {
            together.given.add_permits(1);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Feed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.asked = true;
        if let Some(waker) = self.waits.take() {
            waker.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Gives its connections in turn.
struct Feeds {
    feeds: Mutex<Vec<Feed>>,
    together: Option<Arc<Together>>,
}

impl Dial for Feeds {
    type Stream = Feed;

    async fn dial(&self) -> Result<Feed, DialError> {
        if let Some(together) = &self.together {
            let _all = together.asked.acquire_many(chats()).await.unwrap();
        }
        self.feeds.lock().unwrap().pop().ok_or(DialError::Gone)
    }
}

/// How many chats [`FOUR`] has.
fn chats() -> u32 {
    u32::try_from(MAX_CONNECTIONS).unwrap()
}

const OPEN: &str = r#"{"choices":[{"index":0,"message":{"role":"assistant","content":""#;
const CLOSE: &str = r#""},"finish_reason":"stop"}]"#;

/// Bytes left for the rest of a reply's body: room for the head and for what closes the body.
const ROOM: usize = MAX_RESPONSE - 1024;

/// A reply of `shape`, and the status the harness gets for it.
fn reply(shape: &str) -> (Parts, &'static str) {
    let (text, skipped, status) = match shape {
        "short" => (once("ok"), vec![], "200"),
        // An honest answer whose text fills the cap.
        "text" => (times(&"x".repeat(4096), ROOM / 4096), vec![], "200"),
        // The same text with an escape at its start: the parser unescapes such a string into a
        // buffer of its own first.
        "escaped" => {
            let text = Part {
                times: ROOM / 4096,
                make: Box::new(|i| match i {
                    0 => format!(r"\n{}", "x".repeat(4094)),
                    _ => "x".repeat(4096),
                }),
            };
            (text, vec![], "200")
        }
        // A long array of small values that is skipped: past the count of values.
        "array" => {
            let values = times(&",0".repeat(2048), ROOM / 4096);
            let array = vec![once(r#","x":[0"#), values, once("]")];
            (once("ok"), array, "502")
        }
        // A skipped object with as many long keys as fit: its keys are held, to refuse a repeat.
        "keys" => {
            let keys = MAX_REPLY_NODES - 64;
            let fill = "k".repeat(ROOM / keys - 12);
            let keys = Part {
                times: keys,
                make: Box::new(move |i| format!(",\"{i:05}{fill}\":0")),
            };
            let object = vec![once(r#","x":{"a":0"#), keys, once("}")];
            (once("ok"), object, "200")
        }
        other => panic!("unknown batch {other}"),
    };
    let mut body = vec![once(OPEN), text, once(CLOSE)];
    body.extend(skipped);
    body.push(once("}"));
    let mut parts = Parts::of(body);
    let length = parts.len();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
    parts.parts.insert(0, once(&head));
    let all = parts.len();
    assert!(all <= MAX_RESPONSE, "{shape}: {all} bytes");
    assert!(shape == "short" || all > MAX_RESPONSE - MAX_RESPONSE / 16);
    (parts, status)
}

/// A recording in a folder of its own, which is there for as long as the second value lives.
async fn recording() -> (Recording, Folder) {
    let name = format!("peak-recording-{}", std::process::id());
    let folder = Folder(std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name));
    std::fs::create_dir(&folder.0).unwrap();
    let start = RecordingStart {
        key: SessionKey::written(|key| {
            *key = [7; 32];
            Some(())
        })
        .unwrap(),
        locked: b"a locked key".to_vec(),
        configured: Digest::parse(&"c".repeat(64)).unwrap(),
    };
    let log = Oplog::new(io::sink());
    let begun = Recording::begin(folder.0.clone(), "sess-a".to_owned(), start, log).await;
    (begun.unwrap().0, folder)
}

struct Folder(std::path::PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Broker = Llm<Engine<Feeds>>;

/// The broker's side of a session whose engine answers with each of `replies`, and whose chats are
/// written to `recording`, if there is one.
fn broker(
    replies: Vec<Parts>,
    together: Option<Arc<Together>>,
    recording: Option<Recording>,
) -> Arc<Broker> {
    let feed = |parts| Feed {
        parts,
        asked: false,
        waits: None,
        together: together.clone(),
    };
    let feeds = Feeds {
        feeds: Mutex::new(replies.into_iter().map(feed).collect()),
        together: together.clone(),
    };
    let streams = recording.is_none();
    let (engine, _lost) = Engine::begin_recorded(
        feeds,
        "m".to_owned(),
        Limits::default(),
        CrashReporter::channel().0,
        recording,
    );
    let contents = sallyd::approvals::action::ContentKey::fresh().unwrap();
    let session = "sess-a".to_owned();
    let log: Arc<dyn AuditSink> = match together {
        Some(together) => together,
        None => Arc::new(NoLog),
    };
    let record = Recorder::of_session(log, session, contents, AuditLevel::Full);
    let settings = Settings {
        model: "m".to_owned(),
        context: 4096,
        schemas: SchemaLimits::default(),
        streams,
    };
    Arc::new(Llm::new(engine, record, settings))
}

/// One chat over the whole path; the start of what the harness receives. It reads on only once
/// each harness that `started` counts has its own. A `long` chat is as long as one may be.
async fn exchange(llm: Arc<Broker>, started: Arc<Barrier>, long: bool) -> String {
    let (mut harness, server) = tokio::io::duplex(64 * 1024);
    let served = tokio::spawn(llm.serve_stream(server));
    let [open, close] = [r#"{"messages":[{"role":"user","content":""#, r#""}]}"#];
    let mut parts = vec![once(open), once("hi"), once(close)];
    if long {
        let rest = MAX_BODY - Parts::of(parts).len();
        let text = times(&"x".repeat(1024), rest / 1024);
        parts = vec![
            once(open),
            text,
            once(&"y".repeat(2 + rest % 1024)),
            once(close),
        ];
    }
    let mut body = Parts::of(parts);
    let length = body.len();
    let head = format!("POST /v1/chat/completions HTTP/1.1\r\nContent-Length: {length}\r\n\r\n");
    harness.write_all(head.as_bytes()).await.unwrap();
    let mut piece = [0u8; 4096];
    loop {
        let mut buf = ReadBuf::new(&mut piece);
        body.fill(&mut buf);
        if buf.filled().is_empty() {
            break;
        }
        harness.write_all(buf.filled()).await.unwrap();
    }
    let mut start = [0u8; 12];
    harness.read_exact(&mut start).await.unwrap();
    started.wait().await;
    tokio::io::copy(&mut harness, &mut tokio::io::sink())
        .await
        .unwrap();
    served.await.unwrap();
    String::from_utf8(start.to_vec()).unwrap()
}

/// As many chats at once as a session has connections. Every reply waits for the entry of the
/// first, which the log takes only once the last reply was read whole and had its turn.
async fn four_at_once() {
    let (let_go, held) = mpsc::channel();
    let together = Arc::new(Together {
        asked: Semaphore::new(0),
        given: Semaphore::new(0),
        held: Mutex::new(Some(held)),
    });
    let replies = (0..MAX_CONNECTIONS).map(|_| reply("text").0).collect();
    let llm = broker(replies, Some(Arc::clone(&together)), None);
    let started = Arc::new(Barrier::new(MAX_CONNECTIONS));
    let harnesses: Vec<_> = (0..MAX_CONNECTIONS)
        .map(|_| tokio::spawn(exchange(Arc::clone(&llm), Arc::clone(&started), false)))
        .collect();
    let _all = together.given.acquire_many(chats()).await.unwrap();
    // Turns for every task that has the last reply in hand, until it waits for its entry too.
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    let_go.send(()).unwrap();
    for harness in harnesses {
        assert_eq!(harness.await.unwrap(), "HTTP/1.1 200");
    }
}

/// With [`peak::CHILD`] set: takes the batch's reply, or the four of [`FOUR`], over the whole path,
/// asserts how it ended and reports its peaks; otherwise nothing.
#[test]
fn peak_child_of_engine_replies() {
    let Some(batch) = peak::batch() else {
        return;
    };
    let shape = match batch.strip_suffix(USED) {
        Some(shape) => {
            let mut before = Vec::with_capacity(MAX_RESPONSE);
            before.resize(MAX_RESPONSE, b'x');
            drop(std::hint::black_box(before));
            shape
        }
        None => batch.as_str(),
    };
    let (shape, recorded) = match shape.strip_suffix(RECORDED) {
        Some(shape) => (shape, true),
        None => (shape, false),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    if shape == FOUR {
        // Within the child's own time, so that a chat that fails is not just a child cut short.
        let all = async { tokio::time::timeout(LONG + LONG / 5, four_at_once()).await };
        runtime.block_on(all).expect("the four chats never ended");
    } else {
        let (parts, status) = reply(shape);
        let one = async {
            let (recording, _folder) = if recorded {
                let (recording, folder) = recording().await;
                (Some(recording), Some(folder))
            } else {
                (None, None)
            };
            let llm = broker(vec![parts], None, recording);
            exchange(llm, Arc::new(Barrier::new(1)), recorded).await
        };
        assert_eq!(
            runtime.block_on(one),
            format!("HTTP/1.1 {status}"),
            "{shape}"
        );
    }
    peak::report();
}

#[test]
fn rt_inf_08_a_whole_reply_is_read_in_bounded_memory() {
    let [bound, seen] = [BOUND, SEEN].map(|bytes| u64::try_from(bytes / 1024).unwrap());
    // As `sallyd` runs, and with the allocator's own defaults, where a buffer that grows shows.
    for (how, settings) in [("sallyd's", &SETTINGS[..]), ("no", &[])] {
        let measure = |batch: &str| peak::measure_with(CHILD, batch, settings);
        let control = measure("short");
        for shape in ["text", "array", "keys", "escaped"] {
            // Both against the fresh control, so what an earlier buffer left behind counts too.
            for batch in [shape.to_owned(), format!("{shape}{USED}")] {
                let added = measure(&batch).saturating_sub(control);
                println!("{batch}, {how} settings: added {added} KiB of {bound} KiB");
                // In a fresh process only: a used one could hold the reply where the buffer was.
                assert!(
                    batch != shape || added >= seen,
                    "{batch}, {how} settings: only {added} KiB were seen"
                );
                assert!(
                    added <= bound,
                    "{batch}, {how} settings: {added} KiB over the control's {control} KiB; the \
                     bound is {bound} KiB"
                );
            }
        }
    }
}

/// The replies of all the chats that a session can have at once, each finished one waiting for its
/// entry and then for a harness that reads only its start.
#[test]
fn rt_inf_08_four_whole_replies_are_held_in_bounded_memory() {
    let kib = |bytes: usize| u64::try_from(bytes / 1024).unwrap();
    let measure = |batch: &str| peak::measure_with(CHILD, batch, &SETTINGS);
    let control = measure("short");
    let one = measure("text").saturating_sub(control);
    assert!(one <= kib(BOUND), "control: one reply added {one} KiB");
    let added = measure(FOUR).saturating_sub(control);
    let bound = kib(BOUND + WAITING);
    // One reply alone can add nearly as much as the three that wait.
    let seen = kib(WAITING).max(one + kib(2 * MAX_RESPONSE));
    println!("one added {one} KiB, {FOUR} {added} KiB of {bound} KiB, at least {seen} KiB");
    assert!(
        added >= seen,
        "not held at once: only {added} KiB were seen, not {seen} KiB"
    );
    assert!(
        added <= bound,
        "{added} KiB over the control's {control} KiB; the bound is {bound} KiB"
    );
}

/// Recording a chat as long as one may be, whose reply fills the cap, stays within the bound of a
/// reply that is not recorded, and so within what ARCHITECTURE allows: a frame's sealed copy is
/// freed before the reply is parsed. Measured: some 52 MiB of the 56, and 68 MiB with the sealed
/// copy of the reply kept until then. As `sallyd` runs only: with the allocator's own defaults a
/// process that has held a large buffer keeps what it frees, and a recorded chat adds 70 MiB there.
#[test]
fn rt_aud_08_a_recorded_chat_costs_no_more_memory_than_a_reply_may() {
    let [bound, seen] = [BOUND, SEEN].map(|bytes| u64::try_from(bytes / 1024).unwrap());
    let measure = |batch: &str| peak::measure_for(CHILD, batch, &SETTINGS, SYNCED);
    let control = measure("short");
    for shape in ["text", "escaped"] {
        for used in ["", USED] {
            let batch = format!("{shape}{RECORDED}{used}");
            let added = measure(&batch).saturating_sub(control);
            println!("{batch}: added {added} KiB of {bound} KiB");
            // In a fresh process only: a used one could hold the reply where the buffer was.
            assert!(
                used == USED || added >= seen,
                "{batch}: only {added} KiB were seen"
            );
            assert!(
                added <= bound,
                "{batch}: {added} KiB over the control's {control} KiB; the bound is {bound} KiB"
            );
        }
    }
}

/// With the child variable already set to a batch the child accepts, the memory test still
/// measures as the parent.
#[test]
fn the_memory_test_still_measures_with_the_child_variable_preset() {
    peak::assert_preset_child_still_measures(TEST, "short");
}
