#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::PathBuf;
use std::time::Duration;

use rustix::fs::{Mode, OFlags};
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

use super::*;
use crate::daemon::crash::CrashReporter;
use crate::egress::thread::Kept;
use crate::llm::body::{self, Chat, MAX_BODY};
use crate::llm::engine::{Engine, Limits, Loss};
use crate::llm::engine_testkit::{request, whole};
use crate::llm::schema::SchemaLimits;
use crate::llm::server::{Backend as _, BackendError, Reply};
use crate::rpc::testkit::{Row, Sink, WAIT, joined};
use crate::sandbox::argv::INFER_SOCKET;
use crate::sandbox::infer_thread::{self, Way};
use crate::sandbox::overlap::RoleState;
use crate::sandbox::types::SessionId;

/// A log kept in memory.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// An instance's socket whose root is a directory of the test's, and what is written of it.
struct Rig {
    dir: PathBuf,
    /// Stands for the init's `/proc/<pid>`.
    proc_dir: OwnedFd,
    _way: Way,
    socket: Arc<InstanceSocket>,
    sink: Arc<Sink>,
    sessions: Arc<Sessions>,
    oplog: Oplog,
    lines: Lines,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Rig {
    fn new(name: &str) -> Self {
        // Short enough for a socket's path.
        let dir = std::env::temp_dir().join(format!("sp-refuse-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let at = dir.join("root").join(INFER_SOCKET.trim_start_matches('/'));
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        let fd = sally_core::fd::open(&dir, OFlags::PATH | OFlags::DIRECTORY, Mode::empty());
        let (sink, lines) = (Arc::new(Sink::default()), Lines::default());
        let (oplog, sessions) = (Oplog::new(lines.clone()), Arc::new(Sessions::new(1024, 4)));
        let refusals = Refusals::of(
            Arc::clone(&sink) as Arc<dyn AuditSink>,
            oplog.clone(),
            Arc::clone(&sessions),
            Subject(SessionId::parse("s-1").unwrap()),
            AuditLevel::Full,
        );
        let ids = UserIds {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        };
        let proc_dir = fd.unwrap();
        let kept = Kept {
            thread: sessions.thread_of("s-1"),
            crash: CrashReporter::channel().0,
            oplog: oplog.clone(),
            session: "s-1".to_owned(),
        };
        let way = infer_thread::start(proc_dir.try_clone().unwrap(), kept).unwrap();
        let socket = Arc::new(InstanceSocket {
            asks: Some(way.asks()),
            ids,
            refusals,
        });
        Self {
            dir,
            proc_dir,
            _way: way,
            socket,
            sink,
            sessions,
            oplog,
            lines,
        }
    }

    /// The socket's name.
    fn name(&self) -> PathBuf {
        self.dir
            .join("root")
            .join(INFER_SOCKET.trim_start_matches('/'))
    }

    /// The same name through the root's descriptor: short enough to bind a socket to, however
    /// long the temporary folder's path is (a mutation run's is).
    fn short_name(&self) -> PathBuf {
        let root = self.proc_dir.as_raw_fd();
        PathBuf::from(format!("/proc/self/fd/{root}/root{INFER_SOCKET}"))
    }

    async fn dial(&self) -> Result<(), DialError> {
        self.socket.dial().await.map(drop)
    }

    /// A dial in a task of its own.
    fn dialling(&self) -> tokio::task::JoinHandle<Result<(), DialError>> {
        let socket = Arc::clone(&self.socket);
        tokio::spawn(async move { socket.dial().await.map(drop) })
    }

    fn checks(&self) -> Vec<String> {
        let rows = self.sink.rows();
        rows.iter()
            .map(|r| r.args["check"].as_str().unwrap().to_owned())
            .collect()
    }

    /// How many lines of the operations log hold `text`.
    fn logged(&self, text: &str) -> usize {
        assert!(self.oplog.flush(WAIT));
        let log = String::from_utf8(self.lines.0.lock().unwrap().clone()).unwrap();
        log.lines().filter(|l| l.contains(text)).count()
    }

    /// Whether work on the instance is counted, which its session's stop waits for.
    fn at_work(&self) -> bool {
        self.sessions.role_state(Role::Inference, "s-1") == RoleState::Working
    }

    /// Waits until an entry is being written.
    async fn until_at_work(&self) {
        let begun = async {
            while !self.at_work() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let counted = tokio::time::timeout(WAIT, begun).await;
        assert!(counted.is_ok(), "the entry was never counted as work");
    }
}

const REFUSED: &str = "instance socket not reached";
const UNWRITTEN: &str = "audit entry not written";

/// RT-INF-06: each check that refuses is one `infer.refuse` entry and one line before the engine
/// was ready and one of each after, however often it refuses and whatever comes between,
/// connections included: an engine that listens while it loads does not use up the entry of what
/// it plants once it is served. What stands there and is no refusal of a check is a line only, and
/// a socket nobody listens on is neither.
#[tokio::test]
async fn each_check_is_one_entry_before_the_engine_is_ready_and_one_after() {
    let r = Rig::new("once");
    let name = r.short_name();
    for round in 0..4 {
        if round == 2 {
            assert_eq!(r.checks(), ["link", "type"]);
            r.socket.ready();
        }
        assert_eq!(r.dial().await, Err(DialError::Refused), "absent");
        symlink("/tmp", &name).unwrap();
        for _ in 0..3 {
            assert_eq!(r.dial().await, Err(DialError::Refused), "a link");
        }
        std::fs::remove_file(&name).unwrap();
        std::fs::write(&name, b"").unwrap();
        assert_eq!(r.dial().await, Err(DialError::Refused), "a file");
        std::fs::remove_file(&name).unwrap();
        // Control: the same way reaches a listener.
        let listener = UnixListener::bind(&name).unwrap();
        assert_eq!(r.dial().await, Ok(()), "control");
        // Ended and not only dropped: a process that a test beside this one is starting holds a
        // copy of every descriptor until its `exec`.
        rustix::net::shutdown(&listener, rustix::net::Shutdown::Both).unwrap();
        drop(listener);
        assert_eq!(r.dial().await, Err(DialError::NotNow), "nobody listens");
        std::fs::remove_file(&name).unwrap();
        // Of another kind: the kernel refuses the connect.
        let other = UnixDatagram::bind(&name).unwrap();
        assert_eq!(r.dial().await, Err(DialError::NotNow), "a datagram socket");
        drop(other);
        std::fs::remove_file(&name).unwrap();
    }
    assert_eq!(r.checks(), ["link", "type", "link", "type"]);
    let Row {
        event,
        decision,
        args,
        debug,
    } = r.sink.rows().remove(0);
    assert_eq!(event, REFUSE_EVENT);
    assert_eq!(decision.as_deref(), Some("deny"));
    assert_eq!(args, json!({"role": "inference", "check": "link"}));
    assert!(debug.contains("session: Some(\"s-1\")"), "{debug}");
    // Absent, a link, a file, a datagram socket: before and after.
    assert_eq!(r.logged(REFUSED), 8);
    assert_eq!(r.logged("symlink"), 2);
    assert_eq!(r.logged(UNWRITTEN), 0);
    assert!(!r.at_work());
}

/// SI-4: the attempt that met a refusal answers only once its entry is written.
#[tokio::test]
async fn the_entry_is_written_before_the_attempt_answers() {
    let r = Rig::new("before");
    symlink("/tmp", r.name()).unwrap();
    let held = r.sink.held();
    let mut dial = r.dialling();
    let early = tokio::time::timeout(Duration::from_millis(300), &mut dial).await;
    assert!(early.is_err(), "answered before its entry was written");
    assert!(r.sink.rows().is_empty());
    drop(held);
    assert_eq!(joined(dial).await, Err(DialError::Refused));
    assert_eq!(r.checks(), ["link"]);
}

/// RT-AUD-03: an attempt given up does not cut its entry short, and the entry is counted as the
/// instance's work until it is written, so nothing of it follows `session.closed`.
#[tokio::test]
async fn an_attempt_given_up_leaves_its_entry_to_be_written_and_waited_for() {
    let r = Rig::new("given-up");
    assert!(!r.at_work(), "control");
    symlink("/tmp", r.name()).unwrap();
    let held = r.sink.held();
    let dial = r.dialling();
    r.until_at_work().await;
    dial.abort();
    assert!(dial.await.unwrap_err().is_cancelled());
    let settled = r.sessions.role_settled(Role::Inference, "s-1");
    tokio::pin!(settled);
    let early = tokio::time::timeout(Duration::from_millis(300), &mut settled).await;
    assert!(early.is_err(), "not waited for");
    assert!(r.sink.rows().is_empty());
    drop(held);
    let settled = tokio::time::timeout(WAIT, settled).await;
    assert_eq!(settled.unwrap(), RoleState::Clear);
    assert_eq!(r.checks(), ["link"]);
}

/// A second attempt that the same check refuses while the first one's entry is being written
/// writes no other, and does not wait for it.
#[tokio::test]
async fn a_second_refusal_while_the_entry_is_written_adds_none() {
    let r = Rig::new("second");
    symlink("/tmp", r.name()).unwrap();
    let held = r.sink.held();
    let first = r.dialling();
    r.until_at_work().await;
    assert_eq!(joined(r.dialling()).await, Err(DialError::Refused));
    assert!(r.sink.rows().is_empty() && !first.is_finished(), "control");
    drop(held);
    assert_eq!(joined(first).await, Err(DialError::Refused));
    assert_eq!(r.checks(), ["link"]);
    assert_eq!(r.logged(REFUSED), 1);
}

/// SI-4: an entry whose first tries failed is written by the attempt that met the refusal: an
/// engine that is served may never be asked again. Control:
/// `an_entry_that_failed_is_tried_again_at_the_next_refusal`, where every try fails.
#[tokio::test]
async fn an_entry_is_tried_three_times_by_the_attempt_that_met_the_refusal() {
    let r = Rig::new("thrice");
    symlink("/tmp", r.name()).unwrap();
    let left = |n: usize| {
        r.sink
            .fail_next
            .swap(n, std::sync::atomic::Ordering::SeqCst)
    };
    left(2);
    assert_eq!(r.dial().await, Err(DialError::Refused));
    assert_eq!(r.checks(), ["link"]);
    assert_eq!((r.logged(REFUSED), r.logged(UNWRITTEN)), (1, 0));
    // No more than three: of ten failures, seven are left.
    std::fs::remove_file(r.name()).unwrap();
    std::fs::write(r.name(), b"").unwrap();
    left(10);
    assert_eq!(r.dial().await, Err(DialError::Refused));
    assert_eq!(left(0), 7);
    assert_eq!(r.checks(), ["link"]);
    assert_eq!(r.logged(UNWRITTEN), 1);
}

/// RT-AUD-03: between two tries there is a pause, and the entry is still the instance's work.
#[tokio::test]
async fn an_entry_between_two_tries_is_waited_for() {
    let r = Rig::new("pause");
    symlink("/tmp", r.name()).unwrap();
    let fail = &r.sink.fail_next;
    fail.store(1, std::sync::atomic::Ordering::SeqCst);
    let began = std::time::Instant::now();
    let dial = r.dialling();
    r.until_at_work().await;
    let settled = tokio::time::timeout(WAIT, r.sessions.role_settled(Role::Inference, "s-1")).await;
    assert_eq!(settled.unwrap(), RoleState::Clear);
    assert_eq!(r.checks(), ["link"]);
    assert!(began.elapsed() >= Duration::from_millis(100));
    assert_eq!(joined(dial).await, Err(DialError::Refused));
}

/// An entry whose every try failed is tried again when the check refuses again, and written
/// once; the log says once that it was not. The connect is refused all the same.
#[tokio::test]
async fn an_entry_that_failed_is_tried_again_at_the_next_refusal() {
    let r = Rig::new("again");
    symlink("/tmp", r.name()).unwrap();
    r.sink.set_failing(true);
    for _ in 0..3 {
        assert_eq!(r.dial().await, Err(DialError::Refused));
        assert!(!r.at_work());
    }
    assert!(r.sink.rows().is_empty());
    assert_eq!((r.logged(REFUSED), r.logged(UNWRITTEN)), (1, 1));
    r.sink.set_failing(false);
    for _ in 0..3 {
        assert_eq!(r.dial().await, Err(DialError::Refused));
    }
    assert_eq!(r.checks(), ["link"]);
    assert_eq!((r.logged(REFUSED), r.logged(UNWRITTEN)), (1, 1));
}

/// The instance's socket for each backend of a test.
struct Shared(Arc<InstanceSocket>);

impl Dial for Shared {
    type Stream = ProxyHalf;

    async fn dial(&self) -> Result<ProxyHalf, DialError> {
        self.0.dial().await
    }

    fn ready(&self) {
        self.0.ready();
    }
}

fn chat(text: &str, stream: bool) -> Chat {
    let v = json!({"messages": [{"role": "user", "content": text}], "stream": stream});
    body::check(v.to_string().as_bytes(), 9, SchemaLimits::default()).unwrap()
}

/// What `chat` gives at a new backend on `r`'s socket, whose engine reads the start of the request
/// alone, says `answer` and closes; and then the backend, with what tells of a loss.
async fn answered_early(
    r: &Rig,
    listener: &tokio::net::UnixListener,
    chat: Chat,
    answer: &str,
) -> (
    Result<Reply, BackendError>,
    Engine<Shared>,
    mpsc::Receiver<Loss>,
) {
    let crash = CrashReporter::channel().0;
    let socket = Shared(Arc::clone(&r.socket));
    let (backend, lost) = Engine::begin(socket, "m".to_owned(), Limits::default(), crash);
    let engine = async {
        let mut conn = listener.accept().await.unwrap().0;
        let read = conn.read(&mut [0u8; 1024]).await.unwrap();
        assert!(read > 0, "control: the request had begun");
        conn.write_all(answer.as_bytes()).await.unwrap();
        let unread = usize::try_from(rustix::io::ioctl_fionread(&conn).unwrap()).unwrap();
        assert!(read + unread < LONG_TEXT, "control: it has it all");
    };
    let both = async { tokio::join!(backend.complete(chat), engine).0 };
    let got = tokio::time::timeout(WAIT, both).await;
    (got.expect("no end"), backend, lost)
}

/// Bytes of the text of a request that is nearly as long as one may be, more than a socket holds.
const LONG_TEXT: usize = MAX_BODY - 1024;

/// Rounds of one test of an early answer. Without the control each loses the engine in about every
/// second one. A round prepares a request of 4 MiB, so 25 keep a test short, also in a mutation run
/// on a busy machine.
const ROUNDS: usize = 25;

/// An answer of 400 with nothing behind its head, and one with a body of its own.
const REFUSAL: &str = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
const REFUSAL_WITH_BODY: &str =
    "HTTP/1.1 400 Bad Request\r\nContent-Length: 20\r\n\r\n{\"error\":\"too long\"}";

fn engine_at(r: &Rig) -> tokio::net::UnixListener {
    let listener = UnixListener::bind(r.short_name()).unwrap();
    listener.set_nonblocking(true).unwrap();
    tokio::net::UnixListener::from_std(listener).unwrap()
}

/// Over a real socket and the instance's thread: an engine that says `refusal` and closes before it
/// has the whole of a large request fails that chat alone, and the next one is served, each round.
async fn an_early_answer_fails_its_chat_alone(name: &str, stream: bool, refusal: &str) {
    let r = Rig::new(name);
    let listener = engine_at(&r);
    let long = chat(&"x".repeat(LONG_TEXT), stream);
    let mut wrong = Vec::new();
    for _ in 0..ROUNDS {
        let (got, backend, mut lost) = answered_early(&r, &listener, long.clone(), refusal).await;
        let told = lost.try_recv();
        if !matches!(got, Err(BackendError::Status(400))) || told.is_ok() {
            wrong.push((got.map(drop), told));
            continue;
        }
        let engine = async {
            let mut conn = listener.accept().await.unwrap().0;
            request(&mut conn).await;
            conn.write_all(whole("ok").as_bytes()).await.unwrap();
        };
        let next = async { tokio::join!(backend.complete(chat("hi", false)), engine).0 };
        let next = tokio::time::timeout(WAIT, next).await;
        let next = next.expect("the next chat waits");
        assert!(matches!(next, Ok(Reply::Whole(_))), "{next:?}");
    }
    assert!(wrong.is_empty(), "{} of {ROUNDS}: {wrong:?}", wrong.len());
}

/// RT-INF-08, a chat that asks for a whole reply ([`an_early_answer_fails_its_chat_alone`]).
#[tokio::test]
async fn rt_inf_08_an_answer_before_the_whole_request_fails_that_chat_alone() {
    an_early_answer_fails_its_chat_alone("early", false, REFUSAL).await;
}

/// RT-INF-08, the same with an answer that has a body.
#[tokio::test]
async fn rt_inf_08_an_early_answer_with_a_body_fails_that_chat_alone() {
    an_early_answer_fails_its_chat_alone("early-body", false, REFUSAL_WITH_BODY).await;
}

/// RT-INF-08, the same for a chat that asks for a stream.
#[tokio::test]
async fn rt_inf_08_an_early_answer_to_a_streamed_chat_fails_that_chat_alone() {
    an_early_answer_fails_its_chat_alone("early-stream", true, REFUSAL).await;
}

/// RT-INF-08, a stream, and an answer that has a body.
#[tokio::test]
async fn rt_inf_08_an_early_answer_with_a_body_to_a_streamed_chat_fails_that_chat_alone() {
    an_early_answer_fails_its_chat_alone("early-stream-body", true, REFUSAL_WITH_BODY).await;
}

/// An engine that closes before it has the whole of a large request, and says nothing, has ended
/// early, and is lost: a close with bytes it had not read is a reset.
#[tokio::test]
async fn an_engine_that_closes_in_a_request_without_an_answer_has_ended_early() {
    let r = Rig::new("early-close");
    let listener = engine_at(&r);
    for stream in [false, true] {
        let long = chat(&"x".repeat(LONG_TEXT), stream);
        let (got, _, mut lost) = answered_early(&r, &listener, long, "").await;
        assert_eq!(got.unwrap_err(), BackendError::Lost, "stream: {stream}");
        assert_eq!(lost.try_recv(), Ok(Loss::EarlyEnd), "stream: {stream}");
    }
}

/// A handle of no instance, and one whose `Debug` names its session and nothing of the launcher.
#[tokio::test]
async fn a_handle_of_no_instance_is_gone() {
    let r = Rig::new("gone");
    let shown = format!("{:?}", r.socket.refusals);
    assert!(shown.contains("s-1"), "{shown}");
    let gone = dial(None, r.socket.ids).await;
    assert_eq!(gone.unwrap_err(), ConnectError::Gone);
    // Control: with its thread and a listener there, the same call connects.
    let _listener = UnixListener::bind(r.short_name()).unwrap();
    let asks = r.socket.asks.as_ref();
    assert!(dial(asks, r.socket.ids).await.is_ok());
}
