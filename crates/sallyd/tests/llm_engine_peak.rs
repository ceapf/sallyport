//! RT-INF-08's memory clause: what one whole reply of an inference engine costs the broker
//! (ARCHITECTURE §4.4). Each shape is a reply just under the reply cap, taken through the whole
//! path (server, backend, a stand-in engine) in a child process of its own (`common::peak`,
//! sally-core's), by its peak resident memory: no allocator, no `unsafe`. The stand-in makes
//! its bytes as they are read and the harness's side drops what it reads, so all that a child
//! holds beyond the control, which answers a short reply on the same path, is the broker's.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../sally-core/tests/common/peak.rs"]
mod peak;

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use sally_core::audit::{AuditError, NewEntry};
use sally_core::manifest::AuditLevel;
use sallyd::daemon::crash::CrashReporter;
use sallyd::daemon::startup::MMAP_THRESHOLD;
use sallyd::llm::engine::{Dial, DialError, Engine, Limits};
use sallyd::llm::engine_reply::MAX_REPLY_NODES;
use sallyd::llm::schema::SchemaLimits;
use sallyd::llm::server::{Llm, MAX_RESPONSE, Settings};
use sallyd::rpc::record::Recorder;
use sallyd::sandbox::AuditSink;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// The measuring child's entry: its own test, never the one that asserts.
const CHILD: &str = "peak_child_of_one_engine_reply";
/// The test that measures, run again with the child variable preset.
const TEST: &str = "rt_inf_08_a_whole_reply_is_read_in_bounded_memory";
/// The end of a batch's name when its child has written and freed a buffer of [`MAX_RESPONSE`]
/// bytes before, as a daemon that has read a whole reply has: the allocator then places large
/// buffers differently.
const USED: &str = "-used";
/// A child's allocator settings: `sallyd`'s own, and one arena, since the daemon's one thread is
/// its first and a test's thread would get an arena of its own.
const SETTINGS: [(&str, &str); 2] = [MMAP_THRESHOLD, ("MALLOC_ARENA_MAX", "1")];
/// What a reply may add to the control's peak: less than the 4 × [`MAX_RESPONSE`] that ARCHITECTURE
/// allows, so that a reply written into a buffer that grows, and is copied as it does, fails here.
/// It does so without [`SETTINGS`] only: with them the kernel moves such a buffer.
const BOUND: usize = 7 * MAX_RESPONSE / 2;
/// What the meter must see of a reply near the cap, which was held at least once.
const SEEN: usize = MAX_RESPONSE / 2;

/// Takes every entry and keeps none.
struct NoLog;

impl AuditSink for NoLog {
    fn append(&self, _: NewEntry, _: AuditLevel) -> Result<(), AuditError> {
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
}

/// The stand-in engine as a connection: it drops what it is sent, and answers after that.
struct Feed {
    parts: Parts,
    asked: bool,
    waits: Option<Waker>,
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

/// Gives its one connection.
struct Once(Mutex<Option<Feed>>);

impl Dial for Once {
    type Stream = Feed;

    async fn dial(&self) -> Result<Feed, DialError> {
        self.0.lock().unwrap().take().ok_or(DialError::Gone)
    }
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

/// One chat over the whole path; the start of what the harness receives.
async fn exchange(parts: Parts) -> String {
    let feed = Feed {
        parts,
        asked: false,
        waits: None,
    };
    let (engine, _lost) = Engine::begin(
        Once(Mutex::new(Some(feed))),
        "m".to_owned(),
        Limits::default(),
        CrashReporter::channel().0,
    );
    let contents = sallyd::approvals::action::ContentKey::fresh().unwrap();
    let session = "sess-a".to_owned();
    let record = Recorder::of_session(Arc::new(NoLog), session, contents, AuditLevel::Full);
    let settings = Settings {
        model: "m".to_owned(),
        context: 4096,
        schemas: SchemaLimits::default(),
    };
    let llm = Arc::new(Llm::new(engine, record, settings));
    let (mut harness, server) = tokio::io::duplex(64 * 1024);
    let served = tokio::spawn(llm.serve_stream(server));
    let body = r#"{"messages":[{"role":"user","content":"hi"}]}"#;
    let length = body.len();
    let head = format!("POST /v1/chat/completions HTTP/1.1\r\nContent-Length: {length}\r\n\r\n");
    harness.write_all((head + body).as_bytes()).await.unwrap();
    let mut start = [0u8; 12];
    harness.read_exact(&mut start).await.unwrap();
    tokio::io::copy(&mut harness, &mut tokio::io::sink())
        .await
        .unwrap();
    served.await.unwrap();
    String::from_utf8(start.to_vec()).unwrap()
}

/// With [`peak::CHILD`] set: takes the batch's reply over the whole path, asserts how it ended
/// and reports its peaks; otherwise nothing.
#[test]
fn peak_child_of_one_engine_reply() {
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
    let (parts, status) = reply(shape);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let got = runtime.block_on(exchange(parts));
    assert_eq!(got, format!("HTTP/1.1 {status}"), "{shape}");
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

/// With the child variable already set to a batch the child accepts, the memory test still
/// measures as the parent.
#[test]
fn the_memory_test_still_measures_with_the_child_variable_preset() {
    peak::assert_preset_child_still_measures(TEST, "short");
}
