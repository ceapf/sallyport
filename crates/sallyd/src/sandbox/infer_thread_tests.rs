//! Tests of an instance's thread: over stand-in streams that close as slowly as a test says, and,
//! for RT-NET-15, over a real socket with a close that waits in the kernel. The runtime of each test
//! stands for the daemon's one thread.

use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixListener, UnixStream as StdUnix};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use rustix::fs::{Mode, OFlags};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, ReadBuf, duplex};

use super::*;
use crate::daemon::crash::{CrashReceiver, CrashReporter};
use crate::egress::held::{HELD, longest_pause};
use crate::egress::pair::UP_BYTES;
use crate::egress::slow::{Gate, Slow, gate, lingering, send_with};
use crate::oplog::Oplog;
use crate::sandbox::Sessions;

/// Longer than anything here takes.
const LONG: Duration = Duration::from_secs(20);
/// How long a socket's close waits in the kernel.
const LINGER: Duration = Duration::from_secs(3);
/// What a wait may be short of its time by the kernel's own clock.
const TICK: Duration = Duration::from_millis(50);
/// The session of these tests has all the descriptors there are.
const ALL_FDS: u64 = 10;

const IDS: UserIds = UserIds { uid: 7, gid: 8 };

/// The operational log's lines.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// How the thread of session `s-1`, which has [`ALL_FDS`], is counted and reported.
struct Counted {
    sessions: Arc<Sessions>,
    oplog: Oplog,
    lines: Lines,
    crashes: CrashReceiver,
}

fn counted() -> (Kept, Counted) {
    let sessions = Arc::new(Sessions::new(ALL_FDS, 9));
    sessions.reserve("s-1", vec![], ALL_FDS).unwrap();
    let (crash, crashes) = CrashReporter::channel();
    let lines = Lines::default();
    let oplog = Oplog::new(lines.clone());
    let kept = Kept {
        thread: sessions.thread_of("s-1"),
        crash,
        oplog: oplog.clone(),
        session: "s-1".to_owned(),
    };
    let counted = Counted {
        sessions,
        oplog,
        lines,
        crashes,
    };
    (kept, counted)
}

impl Counted {
    /// Resolves once the thread of the released session has ended: its descriptors are free then.
    async fn ended(&self) {
        self.sessions.release("s-1");
        let free = async {
            while self.sessions.reserve("next", vec![], 1).is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let ended = tokio::time::timeout(LONG, free).await;
        ended.expect("the thread to end");
    }

    fn log(&self) -> String {
        assert!(self.oplog.flush(LONG));
        String::from_utf8(self.lines.0.lock().unwrap().clone()).unwrap()
    }
}

/// A thread over the streams a test hands it, one for each connect; without one the engine is not
/// accepting.
struct Rig {
    way: Way,
    next: std_mpsc::Sender<Slow>,
    /// The ids each connect was asked for.
    asked: Arc<Mutex<Vec<UserIds>>>,
    counted: Counted,
}

fn rig() -> Rig {
    let (kept, counted) = counted();
    let (next, streams) = std_mpsc::channel();
    let asked = Arc::<Mutex<Vec<UserIds>>>::default();
    let seen = Arc::clone(&asked);
    let reach = move |ids| {
        seen.lock().unwrap().push(ids);
        streams.try_recv().map_err(|_| ConnectError::Busy)
    };
    Rig {
        way: start_with(reach, kept).unwrap(),
        next,
        asked,
        counted,
    }
}

impl Rig {
    /// The engine's side of the next connection; the broker's closes as `gate` says.
    fn engine(&self, gate: Option<Gate>) -> DuplexStream {
        let (engine, io) = duplex(64);
        let read = Arc::default();
        self.next.send(Slow { io, gate, read }).unwrap();
        engine
    }
}

/// `work`, which has to come to its end.
async fn soon<T>(work: impl Future<Output = T>) -> T {
    let done = tokio::time::timeout(LONG, work).await;
    done.expect("it does not end")
}

/// Waits for `closing` off the runtime, which goes on meanwhile.
async fn told(closing: std_mpsc::Receiver<()>) {
    let waited = tokio::task::spawn_blocking(move || closing.recv_timeout(LONG));
    waited.await.unwrap().expect("no close began");
}

/// A connection carries bytes both ways, its ends too, for the ids it was asked with; an engine
/// that does not accept is the caller's to see, and the next one is reached.
#[tokio::test]
async fn a_connection_is_carried_both_ways() {
    let r = rig();
    let asks = r.way.asks();
    let refused = asks.dial(IDS).await;
    assert_eq!(refused.unwrap_err(), ConnectError::Busy);
    let mut engine = r.engine(None);
    let mut half = asks.dial(IDS).await.unwrap();
    assert_eq!(*r.asked.lock().unwrap(), [IDS, IDS]);
    half.write_all(b"ask").await.unwrap();
    half.shutdown().await.unwrap();
    let mut got = Vec::new();
    soon(engine.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got, b"ask");
    engine.write_all(b"reply").await.unwrap();
    drop(engine);
    let mut got = Vec::new();
    soon(half.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got, b"reply");
}

/// A backend that drops its half is done: the stream is closed at once, though the engine has not
/// taken what was sent, and never does.
#[tokio::test]
async fn a_dropped_half_closes_the_stream_with_bytes_still_on_their_way() {
    let r = rig();
    let (gate, open, closing) = gate();
    let _engine = r.engine(Some(gate));
    let mut half = r.way.asks().dial(IDS).await.unwrap();
    // More than the engine's side holds, so some of it waits on the thread and in the pair.
    half.write_all(&[b'x'; 4096]).await.unwrap();
    let early = closing.recv_timeout(Duration::from_millis(100));
    assert!(early.is_err(), "control: it was closed before");
    drop(half);
    told(closing).await;
    drop(open);
}

/// An engine that takes no byte of a request: the write fails, and from then on its answer is there
/// to read, and what comes behind it.
struct Answered {
    /// How a write fails.
    refuses: io::ErrorKind,
    answer: Vec<u8>,
    behind: Behind,
    refused: bool,
    reading: Option<Waker>,
    /// Told as the stream is dropped.
    closed: std_mpsc::Sender<()>,
}

/// What an [`Answered`] engine gives once its answer is read.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Behind {
    /// The end of the stream.
    End,
    /// The error of a close with bytes it had not read.
    Reset,
    /// Nothing.
    Silence,
}

impl Drop for Answered {
    fn drop(&mut self) {
        let _ = self.closed.send(());
    }
}

/// The backend's half of a connection to an engine that refuses a write with `refuses`, and what
/// tells that its stream is closed.
async fn refused(
    refuses: io::ErrorKind,
    answer: &[u8],
    behind: Behind,
) -> (Way, ProxyHalf, std_mpsc::Receiver<()>) {
    let (closed, closing) = std_mpsc::channel();
    let stream = Mutex::new(Some(Answered {
        refuses,
        answer: answer.to_vec(),
        behind,
        refused: false,
        reading: None,
        closed,
    }));
    let reach = move |_| Ok(stream.lock().unwrap().take().unwrap());
    let way = start_with(reach, counted().0).unwrap();
    let mut half = way.asks().dial(IDS).await.unwrap();
    half.write_all(b"ask").await.unwrap();
    (way, half, closing)
}

impl AsyncRead for Answered {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.refused {
            self.reading = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.remaining().min(self.answer.len());
        if n == 0 {
            return match self.behind {
                Behind::End => Poll::Ready(Ok(())),
                Behind::Reset => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                Behind::Silence => Poll::Pending,
            };
        }
        buf.put_slice(&self.answer[..n]);
        self.answer.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Answered {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.refused = true;
        if let Some(w) = self.reading.take() {
            w.wake();
        }
        Poll::Ready(Err(self.refuses.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// An engine may answer before it has the whole request, and close. Its answer reaches the backend
/// whole, and then the end it gave, though it takes no more bytes: only that chat fails then, not
/// the engine.
#[tokio::test]
async fn an_answer_is_read_whole_after_a_write_that_failed() {
    // More than the pair holds and the thread reads ahead, so some of it is unread for long.
    let answer: Vec<u8> = (0..=255).cycle().take(3 * UP_BYTES).collect();
    for refuses in [io::ErrorKind::BrokenPipe, io::ErrorKind::ConnectionReset] {
        for behind in [Behind::End, Behind::Reset] {
            let (_way, mut half, _closing) = refused(refuses, &answer, behind).await;
            let mut got = vec![0; answer.len()];
            soon(half.read_exact(&mut got)).await.unwrap();
            assert!(got == answer, "{refuses:?}, {behind:?}");
            let end = soon(half.read(&mut [0u8; 4])).await.map_err(|e| e.kind());
            let wanted = match behind {
                Behind::End => Ok(0),
                _ => Err(io::ErrorKind::ConnectionReset),
            };
            assert_eq!(end, wanted, "{refuses:?}");
            let more = half.write(b"more").await.unwrap_err();
            assert_eq!(more.kind(), io::ErrorKind::BrokenPipe);
        }
    }
}

/// An engine that takes no more bytes and says nothing is read on for as long as the backend waits,
/// and no longer: its stream is closed at once when the backend drops its half.
#[tokio::test]
async fn a_silent_engine_is_read_on_until_the_backend_leaves() {
    let (_way, mut half, closing) = refused(io::ErrorKind::BrokenPipe, b"", Behind::Silence).await;
    // The stream has refused a write once the pair takes no more.
    let refusal = async {
        while half.write(b"more").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    soon(refusal).await;
    let early = closing.recv_timeout(Duration::from_millis(100));
    assert!(early.is_err(), "control: it was closed before");
    drop(half);
    told(closing).await;
}

/// While a stream closes for as long as it likes the daemon's thread goes on, and only a further
/// connect to the same engine waits.
#[tokio::test]
async fn a_slow_close_holds_no_other_thread() {
    let r = rig();
    let (gate, open, closing) = gate();
    let _engine = r.engine(Some(gate));
    let asks = r.way.asks();
    drop(asks.dial(IDS).await.unwrap());
    told(closing).await;
    let _next = r.engine(None);
    let again = asks.dial(IDS);
    tokio::pin!(again);
    let began = Instant::now();
    let early = tokio::time::timeout(Duration::from_millis(100), &mut again).await;
    assert!(early.is_err(), "control: the thread is not held");
    assert!(began.elapsed() < HELD, "{:?}", began.elapsed());
    open.send(()).unwrap();
    let served = tokio::time::timeout(LONG, again).await;
    assert!(served.unwrap().is_ok());
}

/// A connect given up is not made: a thread that was held meanwhile does not connect for nobody.
/// One that is under way closes on the thread, with the answer nobody takes.
#[tokio::test]
async fn a_connect_given_up_leaves_no_stream() {
    let r = rig();
    let (gate, open, closing) = gate();
    let _engine = r.engine(Some(gate));
    let asks = r.way.asks();
    drop(asks.dial(IDS).await.unwrap());
    told(closing).await;
    let given_up = tokio::time::timeout(Duration::from_millis(50), asks.dial(IDS)).await;
    assert!(given_up.is_err(), "control: the thread is not held");
    open.send(()).unwrap();
    let _engine = r.engine(None);
    assert!(asks.dial(IDS).await.is_ok());
    assert_eq!(r.asked.lock().unwrap().len(), 2, "the one given up is none");
}

/// An answer that nobody takes any more: the stream it had is closed, on the thread.
#[tokio::test]
async fn an_answer_nobody_takes_closes_its_stream() {
    let (kept, _counted) = counted();
    let (gate, _open, closing) = gate();
    let (_engine, io) = duplex(16);
    let stream = Mutex::new(Some(Slow {
        io,
        gate: Some(gate),
        read: Arc::default(),
    }));
    let (begun, connecting) = std_mpsc::channel();
    let (go, gone) = std_mpsc::channel::<()>();
    let reach = move |_| {
        begun.send(()).unwrap();
        gone.recv_timeout(LONG).expect("on the test's own thread");
        Ok(stream.lock().unwrap().take().unwrap())
    };
    let way = start_with(reach, kept).unwrap();
    let asks = way.asks();
    let dial = tokio::spawn(async move { asks.dial(IDS).await.map(drop) });
    told(connecting).await;
    dial.abort();
    assert!(dial.await.unwrap_err().is_cancelled());
    go.send(()).unwrap();
    told(closing).await;
}

/// Once the instance's handle lets go of its thread every connection is cut, further asks are told
/// that the instance is gone, and the thread ends, though its asks are still there.
#[tokio::test]
async fn a_thread_let_go_cuts_everything_and_ends() {
    let r = rig();
    let mut engine = r.engine(None);
    let asks = r.way.asks();
    let mut half = asks.dial(IDS).await.unwrap();
    drop(r.way);
    assert_eq!(soon(engine.read(&mut [0u8; 4])).await.unwrap(), 0);
    let cut = soon(half.read(&mut [0u8; 4])).await.unwrap_err();
    assert_eq!(cut.kind(), io::ErrorKind::ConnectionAborted);
    r.counted.ended().await;
    assert_eq!(asks.dial(IDS).await.unwrap_err(), ConnectError::Gone);
    assert_eq!(r.counted.sessions.threads_left(), 0);
}

/// Every thread ends a little after its container: only one that takes longer than that is a line
/// of the log.
#[test]
fn only_a_thread_that_ends_late_is_told() {
    assert_eq!(late(None), None, "never let go of");
    assert_eq!(late(Some(LATE)), None);
    let after = LATE + Duration::from_nanos(1);
    assert_eq!(late(Some(after)), Some(after));
}

/// A thread that is held when it is let go counts as left behind, and keeps its session's
/// descriptors, until it ends; the log says so once it does. Whoever lets go waits for nothing.
#[tokio::test]
async fn a_held_thread_is_counted_until_it_ends() {
    let r = rig();
    let (gate, open, closing) = gate();
    let _engine = r.engine(Some(gate));
    drop(r.way.asks().dial(IDS).await.unwrap());
    told(closing).await;
    let sessions = &r.counted.sessions;
    assert_eq!(sessions.threads_left(), 0, "its instance still has it");
    let began = Instant::now();
    drop(r.way);
    assert!(began.elapsed() < HELD, "{:?}", began.elapsed());
    assert_eq!(sessions.threads_left(), 1);
    sessions.release("s-1");
    assert!(sessions.reserve("next", vec![], 1).is_err());
    tokio::time::sleep(LATE + TICK).await;
    open.send(()).unwrap();
    r.counted.ended().await;
    assert_eq!(sessions.threads_left(), 0);
    // The thread writes its line after it is counted no more.
    let told = "an infer.sock thread that its instance had left behind has ended";
    let said = async {
        while !r.counted.log().contains(told) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let said = tokio::time::timeout(LONG, said).await;
    let log = r.counted.log();
    assert!(said.is_ok() && log.contains("s-1"), "{log}");
}

/// A panic on the thread is one crash, named after the socket; whoever asks is told that the
/// instance is gone, and the thread counts as ended.
#[tokio::test]
async fn a_panic_on_the_thread_is_reported_as_a_crash() {
    let (kept, mut counted) = counted();
    let reach = |_| -> Result<Slow, ConnectError> { panic!("thread bug") };
    let way = start_with(reach, kept).unwrap();
    let asks = way.asks();
    assert_eq!(asks.dial(IDS).await.unwrap_err(), ConnectError::Gone);
    counted.ended().await;
    let told = counted.crashes.try_recv().map(|c| (c.task, c.payload));
    assert_eq!(told.unwrap(), (NAME, "thread bug".to_owned()));
    assert!(counted.crashes.try_recv().is_err(), "one report");
}

/// An engine's real socket, in a directory that stands for its init's `/proc/<pid>`.
struct Socket {
    dir: PathBuf,
    listener: UnixListener,
    way: Way,
    _counted: Counted,
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn socket(name: &str) -> Socket {
    let dir = std::env::temp_dir().join(format!("sp-infer-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let at = dir.join("root").join(INFER_SOCKET.trim_start_matches('/'));
    std::fs::create_dir_all(at.parent().unwrap()).unwrap();
    let flags = OFlags::PATH | OFlags::DIRECTORY;
    let proc_dir = sally_core::fd::open(&dir, flags, Mode::empty()).unwrap();
    // Through the descriptor: short enough for a socket's path, however long the folder's is.
    let short = format!("/proc/self/fd/{}/root{INFER_SOCKET}", proc_dir.as_raw_fd());
    let listener = UnixListener::bind(short).unwrap();
    let (kept, counted) = counted();
    Socket {
        dir,
        listener,
        way: start(proc_dir, kept).unwrap(),
        _counted: counted,
    }
}

impl Socket {
    /// A connection, and the engine's side of it.
    async fn connected(&self) -> (ProxyHalf, StdUnix) {
        let ids = UserIds {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        };
        let half = self.way.asks().dial(ids).await.unwrap();
        (half, self.listener.accept().unwrap().0)
    }
}

/// RT-NET-15: a read of an engine's bytes that waits in the kernel, for the last close of what came
/// with them.
#[tokio::test]
async fn rt_net_15_a_read_of_an_engine_that_waits_does_not_hold_the_daemon() {
    let s = socket("read");
    let (mut half, engine) = s.connected().await;
    let (passed, _peer) = lingering(LINGER);
    let sent = Instant::now();
    send_with(&engine, b"reply", passed);
    let mut got = [0u8; 5];
    let (read, held) = longest_pause(soon(half.read_exact(&mut got))).await;
    read.unwrap();
    assert!(held < HELD, "the daemon's thread was held for {held:?}");
    assert_eq!(&got, b"reply");
    assert!(sent.elapsed() >= LINGER - TICK, "control: the read waited");
}

/// RT-NET-15: the close of an engine's connection with bytes that nobody read, once the backend is
/// done with it. A connect asked for once that close has begun waits for it, on the instance's
/// thread.
#[tokio::test]
async fn rt_net_15_a_close_of_an_engine_that_waits_does_not_hold_the_daemon() {
    let s = socket("close");
    let (half, engine) = s.connected().await;
    // More than the thread takes ahead of a backend that reads nothing.
    let ahead = [b'x'; 64 * 1024];
    let sent = rustix::net::send(&engine, &ahead, rustix::net::SendFlags::empty());
    assert_eq!(sent.unwrap(), ahead.len());
    let (passed, _peer) = lingering(LINGER);
    send_with(&engine, b"x", passed);
    engine.set_nonblocking(true).unwrap();
    let mut engine = UnixStream::from_std(engine).unwrap();
    let closed = Instant::now();
    let (again, held) = longest_pause(async {
        drop(half);
        // The engine sees the close, as an end or an error, before the wait in it begins. Asked for
        // sooner, the next connect may be the first thing that the thread does.
        let _ = soon(engine.read(&mut [0u8; 1])).await;
        tokio::time::timeout(LONG, s.connected()).await
    })
    .await;
    assert!(held < HELD, "the daemon's thread was held for {held:?}");
    assert!(again.is_ok(), "the engine is reached again");
    assert!(
        closed.elapsed() >= LINGER - TICK,
        "control: the close waited"
    );
}
