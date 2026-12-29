//! Test doubles shared by the socket servers' unit tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sally_core::audit::{AuditError, NewEntry};
use sally_core::config::GpuConfig;
use sally_core::manifest::{AuditLevel, ByteSize};
use sally_core::model::hash::Digest;
use serde_json::Value;

use sally_proto::Stream;
use tokio::sync::mpsc;

use super::record::Recorder;
use crate::approvals::action::ContentKey;
use crate::llm::body::Chat;
use crate::llm::schema::SchemaLimits;
use crate::llm::server::{Backend, BackendError, Llm, Reply, Settings, StreamItem};
use crate::sandbox::AuditSink;
use crate::tools::ops::DISCONNECT;
use crate::tools::shell::{AttachIo, Chunk, Ran, Status, Streamer};

/// `[gpu]` with this `memory` in bytes and these `models`.
pub fn gpu(memory: Option<u64>, models: &[&Digest]) -> GpuConfig {
    GpuConfig {
        memory: memory.map(ByteSize::from_bytes),
        models: models.iter().map(|m| (*m).clone()).collect(),
    }
}

/// How long a real-time test waits for something that comes within milliseconds when the code
/// is right: a spawned task's end, a reply frame, a step beginning. One that never comes (an asker
/// left waiting out the 300 s prompt timeout, a request no arm answers) then fails the test by an
/// assertion, well inside the mutation runs' 30 s per-test limit.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// `h`'s output, or a failure once [`WAIT`] passes. Under paused time an idle runtime jumps to
/// the bound at once, so a task that can never finish fails the test at once; tokio does not
/// auto-advance while a blocking task (an append) runs, so a slow append is not cut short.
pub async fn joined<T>(h: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(WAIT, h)
        .await
        .expect("the spawned task never finished")
        .unwrap()
}

/// Waits until `counter` reaches `n`; panics after 10 s of wall time. A call that is never
/// dispatched (say every append fails) fails the test instead of spinning for ever.
pub async fn reach(counter: &AtomicUsize, n: usize) {
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while counter.load(Ordering::SeqCst) < n {
        assert!(
            std::time::Instant::now() < end,
            "the counter never reached {n}"
        );
        tokio::task::yield_now().await;
    }
}

/// One recorded entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub event: String,
    pub decision: Option<String>,
    pub args: Value,
    /// The entry's `Debug` text (it names the session and the detail level).
    pub debug: String,
}

/// Records every entry; `fail` refuses every append.
#[derive(Default)]
pub struct Sink {
    rows: Mutex<Vec<Row>>,
    pub fail: std::sync::atomic::AtomicBool,
    /// Appends still to refuse before appends succeed again.
    pub fail_next: std::sync::atomic::AtomicUsize,
    /// When non-zero: every append fails once this many rows are recorded.
    pub fail_from: std::sync::atomic::AtomicUsize,
    /// When non-zero: the append of this number (counted from 1, every attempt) fails, and only
    /// that one.
    pub fail_at: std::sync::atomic::AtomicUsize,
    /// Appends attempted so far.
    attempts: std::sync::atomic::AtomicUsize,
    /// Appends that found the sink held, each counted once.
    pub waiting: std::sync::atomic::AtomicUsize,
    /// While set, appends wait (an audit write that takes a while).
    held: Mutex<bool>,
    unheld: std::sync::Condvar,
    /// Called with each entry's event as its append begins.
    pub on_append: Mutex<Option<OnAppend>>,
}

/// See [`Sink::on_append`].
pub type OnAppend = Box<dyn Fn(&str) + Send>;

impl AuditSink for Sink {
    fn append(&self, e: NewEntry, _: AuditLevel) -> Result<(), AuditError> {
        use std::sync::atomic::Ordering::SeqCst;
        if let Some(told) = self.on_append.lock().unwrap().as_ref() {
            told(e.event());
        }
        let once = self
            .fail_next
            .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
            .is_ok();
        let mut held = self.held.lock().unwrap();
        if *held {
            self.waiting.fetch_add(1, SeqCst);
        }
        while *held {
            held = self.unheld.wait(held).unwrap();
        }
        drop(held);
        let from = self.fail_from.load(SeqCst);
        let full = from > 0 && self.rows.lock().unwrap().len() >= from;
        let attempt = self.attempts.fetch_add(1, SeqCst) + 1;
        let at = self.fail_at.load(SeqCst) == attempt;
        if once || full || at || self.fail.load(SeqCst) {
            return Err(AuditError::InvalidEntry("fake failure"));
        }
        self.rows.lock().unwrap().push(Row {
            event: e.event().to_owned(),
            decision: e.decision_value().map(str::to_owned),
            args: e.resolved(&sally_core::audit::Redactor::default()),
            debug: format!("{e:?}"),
        });
        Ok(())
    }
}

impl Sink {
    pub fn rows(&self) -> Vec<Row> {
        self.rows.lock().unwrap().clone()
    }

    pub fn events(&self) -> Vec<String> {
        self.rows().into_iter().map(|r| r.event).collect()
    }

    /// The arguments of the last entry named `event`.
    pub fn last(&self, event: &str) -> Value {
        let rows = self.rows();
        rows.iter()
            .rev()
            .find(|r| r.event == event)
            .map_or(Value::Null, |r| r.args.clone())
    }

    /// Makes appends wait (`true`) or lets them through (`false`).
    pub fn hold(&self, on: bool) {
        *self.held.lock().unwrap() = on;
        self.unheld.notify_all();
    }

    pub fn set_failing(&self, fail: bool) {
        self.fail.store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    /// From now on, how many of `ops` have an effect as each entry's append begins, by event.
    pub fn effects(&self, ops: &crate::tools::ops::Ops) -> Arc<Mutex<Vec<(String, usize)>>> {
        let seen = Arc::<Mutex<Vec<_>>>::default();
        let (told, ops) = (Arc::clone(&seen), ops.clone());
        *self.on_append.lock().unwrap() = Some(Box::new(move |event| {
            let now = (event.to_owned(), ops.in_effect());
            told.lock().unwrap().push(now);
        }));
        seen
    }

    /// Holds appends until the guard is dropped, also when the test panics: a write blocked in
    /// the sink never outlives the test, whose runtime would wait for it.
    pub fn held(self: &Arc<Self>) -> Held {
        self.hold(true);
        Held(Arc::clone(self))
    }
}

/// See [`Sink::held`].
pub struct Held(Arc<Sink>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.hold(false);
    }
}

/// What the fake attached command does.
#[derive(Clone, Copy, Debug)]
pub enum Mode {
    /// Prints `hi\n` and exits with this code.
    Exit(i32),
    /// Echoes its input to stdout until the input ends, then exits 0.
    Echo,
    /// Never reads its input; runs until its connection is gone (`killed: disconnect`) or it
    /// is released (exits 0).
    Deaf,
    /// Prints `n` lines of 1 KiB, then exits 0.
    Lines(usize),
    /// Prints 1 KiB lines until its connection is gone (`killed: disconnect`); a full queue
    /// never delays that, as with the real runner.
    Flood,
    /// Takes one input and exits 0 at once, while its output and that input are still held
    /// for a moment (as by a reader or stdin writer not yet ended): `late\n` follows the exit
    /// and the input is never written.
    Late,
    /// `podman exec` could not be run.
    Fail,
    /// Panics once it is released.
    Panic,
}

/// A stand-in for the attached command's runner (`tools::exec::PodmanExec`).
pub struct FakeExec {
    pub mode: Mode,
    /// Each command's argv and directory.
    pub seen: Mutex<Vec<(Vec<String>, String)>>,
    /// Ends a [`Mode::Deaf`] command.
    pub release: tokio::sync::Notify,
}

impl FakeExec {
    pub fn new(mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            mode,
            seen: Mutex::default(),
            release: tokio::sync::Notify::new(),
        })
    }
}

impl Streamer for Arc<FakeExec> {
    async fn attach(&self, argv: &[String], cwd: &str, mut io: AttachIo) -> Ran {
        self.seen
            .lock()
            .unwrap()
            .push((argv.to_vec(), cwd.to_owned()));
        let ran = |status, stdin, stdout| Ran {
            status,
            stdin,
            stdout,
            stderr: 0,
        };
        let say = |text: String| Chunk {
            stream: Stream::Stdout,
            text,
        };
        match self.mode {
            Mode::Exit(code) => {
                let _ = io.output.send(say("hi\n".into())).await;
                ran(Status::Exited(code), 0, 3)
            }
            Mode::Echo => {
                let mut n = 0u64;
                while let Some(i) = io.input.recv().await {
                    n += i.data.len() as u64;
                    let _ = io
                        .output
                        .send(say(String::from_utf8(i.data).unwrap()))
                        .await;
                    let _ = i.done.send(true);
                    if i.eof {
                        break;
                    }
                }
                ran(Status::Exited(0), n, n)
            }
            Mode::Deaf => {
                let gone = tokio::select! {
                    r = io.disconnect.wait_for(|g| *g) => {
                        drop(r);
                        true
                    }
                    () = self.release.notified() => false,
                };
                if !gone {
                    return ran(Status::Exited(0), 0, 0);
                }
                // A kill takes a moment, so a caller that does not wait for the result sees
                // it late.
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                ran(Status::Killed(DISCONNECT), 0, 0)
            }
            Mode::Lines(n) => {
                for i in 0..n {
                    let line = format!("{i:04}{}\n", "x".repeat(1019));
                    if io.output.send(say(line)).await.is_err() {
                        break;
                    }
                }
                ran(Status::Exited(0), 0, (n * 1024) as u64)
            }
            Mode::Flood => {
                let mut sent = 0u64;
                loop {
                    let line = say(format!("{}\n", "y".repeat(1023)));
                    tokio::select! {
                        biased;
                        _ = io.disconnect.wait_for(|g| *g) => {
                            return ran(Status::Killed(DISCONNECT), 0, sent);
                        }
                        r = io.output.send(line) => {
                            if r.is_err() {
                                return ran(Status::Exited(0), 0, sent);
                            }
                            sent += 1024;
                        }
                    }
                }
            }
            Mode::Late => {
                let input = io.input.recv().await;
                let output = io.output;
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    let _ = output.send(say("late\n".into())).await;
                    drop(input);
                });
                ran(Status::Exited(0), 0, 0)
            }
            Mode::Fail => ran(Status::Failed("podman exec: gone".into()), 0, 0),
            Mode::Panic => {
                self.release.notified().await;
                panic!("the command panics");
            }
        }
    }
}

/// A session's model that answers each chat with what its test put here, or never without it,
/// and remembers the chats.
#[derive(Default)]
pub struct FakeModel {
    pub seen: Mutex<Vec<Chat>>,
    pub next: Mutex<Option<Result<Reply, BackendError>>>,
}

impl FakeModel {
    /// The next chat is answered with a stream, which the sender feeds.
    pub fn streams(&self) -> mpsc::Sender<StreamItem> {
        let (tx, rx) = mpsc::channel(16);
        *self.next.lock().unwrap() = Some(Ok(Reply::Stream(rx)));
        tx
    }

    /// Returns once `n` chats were asked.
    pub async fn asked(&self, n: usize) {
        let asked = async {
            while self.seen.lock().unwrap().len() < n {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(WAIT, asked)
            .await
            .expect("the model was not asked");
    }
}

impl Backend for Arc<FakeModel> {
    async fn complete(&self, chat: Chat) -> Result<Reply, BackendError> {
        self.seen.lock().unwrap().push(chat);
        let next = self.next.lock().unwrap().take();
        match next {
            Some(answer) => answer,
            None => std::future::pending().await,
        }
    }
}

/// The server of `model`, its entries for `record`.
pub fn llm_of(model: &Arc<FakeModel>, record: Recorder) -> Arc<Llm<Arc<FakeModel>>> {
    llm_with(model, record, true)
}

/// [`llm_of`], which serves streams only with `streams`.
pub fn llm_with(
    model: &Arc<FakeModel>,
    record: Recorder,
    streams: bool,
) -> Arc<Llm<Arc<FakeModel>>> {
    let settings = Settings {
        model: "local-model".into(),
        context: 4096,
        schemas: SchemaLimits::default(),
        streams,
    };
    Arc::new(Llm::new(Arc::clone(model), record, settings))
}

/// A streamed event with `content`, which may also be the last one.
pub fn event(content: &str, finish: Option<&str>) -> StreamItem {
    StreamItem::Event(serde_json::json!({"choices": [
        {"index": 0, "delta": {"content": content}, "finish_reason": finish}
    ]}))
}

/// A sink and a recorder for `session` writing into it (`""`: the recorder of no session).
pub fn recorder(session: &str) -> (Arc<Sink>, Recorder) {
    let sink = Arc::new(Sink::default());
    let (audit, level) = (Arc::clone(&sink) as Arc<dyn AuditSink>, AuditLevel::Full);
    let r = if session.is_empty() {
        Recorder::of_daemon(audit, level)
    } else {
        let key = ContentKey::repeated(CONTENT_KEY);
        Recorder::of_session(audit, session.to_owned(), key, level)
    };
    (sink, r)
}

/// Each byte of the content key of [`recorder`]'s sessions.
const CONTENT_KEY: u8 = 5;

/// What an entry of a [`recorder`]'s session must hold for `content`, worked out here with ring
/// and not with the code under test.
pub fn mac(content: &[u8]) -> String {
    use ring::hmac;
    use std::fmt::Write as _;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[CONTENT_KEY; 32]);
    let tag = hmac::sign(&key, content);
    tag.as_ref().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
