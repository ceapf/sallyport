//! Tests of a `net.sock` thread, over a stand-in listener whose streams close as slowly as a test
//! says, on a real clock.

use std::pin::Pin;
use std::sync::Mutex;
use std::sync::mpsc as std_mpsc;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf, duplex};

use super::*;
use crate::daemon::crash::CrashReceiver;
use crate::sandbox::Sessions;

/// Longer than anything here takes.
const LONG: Duration = Duration::from_secs(20);

/// What a stream's drop waits for.
struct Gate {
    /// Told as the drop begins.
    begun: std_mpsc::Sender<()>,
    open: std_mpsc::Receiver<()>,
}

/// A gate, the way to open it, and what tells that a drop waits at it.
fn gate() -> (Gate, std_mpsc::Sender<()>, std_mpsc::Receiver<()>) {
    let (begun, closing) = std_mpsc::channel();
    let (opens, open) = std_mpsc::channel();
    (Gate { begun, open }, opens, closing)
}

/// A stream whose drop waits until its gate is opened or gone, as a close in the kernel waits.
struct Slow {
    io: DuplexStream,
    gate: Option<Gate>,
    read: Arc<Mutex<usize>>,
}

impl Drop for Slow {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.take() {
            let _ = gate.begun.send(());
            let _ = gate.open.recv();
        }
    }
}

impl AsyncRead for Slow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        *self.read.lock().unwrap() += 1;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Slow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The streams a test connects, in order.
struct Queue(tokio::sync::Mutex<mpsc::UnboundedReceiver<(Slow, Option<u32>)>>);

impl Listen for Queue {
    type Stream = Slow;

    async fn accept(&self) -> io::Result<(Slow, Option<u32>)> {
        match self.0.lock().await.recv().await {
            Some(next) => Ok(next),
            None => std::future::pending().await,
        }
    }
}

/// The operational log's lines.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Lines {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A thread over some listener.
struct Started {
    callers: mpsc::Receiver<Caller>,
    door: Door,
    sessions: Arc<Sessions>,
    lines: Lines,
    crashes: CrashReceiver,
}

/// The thread of session `s-1`, which has 600 of 1000 descriptors.
fn started<L: Listen>(listener: L, in_flight: usize) -> Started {
    let sessions = Arc::new(Sessions::new(1000, 100));
    sessions.reserve("s-1", vec![], 600).unwrap();
    let (crash, crashes) = CrashReporter::channel();
    let lines = Lines::default();
    let kept = Kept {
        thread: sessions.thread_of("s-1"),
        crash,
        oplog: Oplog::new(lines.clone()),
        session: "s-1".to_owned(),
    };
    let (callers, door) = start_with(|| Ok(listener), in_flight, kept).unwrap();
    Started {
        callers,
        door,
        sessions,
        lines,
        crashes,
    }
}

struct Rig {
    connects: mpsc::UnboundedSender<(Slow, Option<u32>)>,
    callers: mpsc::Receiver<Caller>,
    door: Door,
    sessions: Arc<Sessions>,
    lines: Lines,
    /// Polls of any client's reading side.
    read: Arc<Mutex<usize>>,
}

fn rig(in_flight: usize) -> Rig {
    let (connects, queue) = mpsc::unbounded_channel();
    let queue = Queue(tokio::sync::Mutex::new(queue));
    let Started {
        callers,
        door,
        sessions,
        lines,
        ..
    } = started(queue, in_flight);
    Rig {
        connects,
        callers,
        door,
        sessions,
        lines,
        read: Arc::default(),
    }
}

impl Rig {
    /// A client that connects; its stream's close waits for `gate`, if there is one.
    fn connect(&self, gate: Option<Gate>) -> DuplexStream {
        let (client, io) = duplex(16);
        let read = Arc::clone(&self.read);
        self.connects.send((Slow { io, gate, read }, None)).unwrap();
        client
    }

    async fn caller(&mut self) -> Caller {
        let caller = tokio::time::timeout(LONG, self.callers.recv());
        caller.await.expect("no caller").unwrap()
    }

    /// Whether no further client is handed over for a while.
    async fn none_more(&mut self) -> bool {
        let more = tokio::time::timeout(Duration::from_millis(100), self.callers.recv());
        more.await.is_err()
    }

    /// Whether a session with 500 descriptors fits: not while the first one's are reserved.
    fn fits(&self) -> bool {
        let fits = self.sessions.reserve("s-2", vec![], 500).is_ok();
        if fits {
            self.sessions.release("s-2");
        }
        fits
    }
}

/// Nothing of a client is read before its admission; then it is served, both ways.
#[tokio::test]
async fn a_client_is_read_only_once_it_is_admitted() {
    let mut r = rig(4);
    let mut client = r.connect(None);
    client.write_all(b"hello").await.unwrap();
    let caller = r.caller().await;
    assert_eq!(caller.uid(), None);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(*r.read.lock().unwrap(), 0, "read before it was admitted");
    let mut half = caller.admit();
    let mut got = [0u8; 5];
    half.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello");
    half.write_all(b"back").await.unwrap();
    let mut got = [0u8; 4];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"back");
}

/// A client that is not admitted is closed unread.
#[tokio::test]
async fn a_client_that_is_not_admitted_is_closed_unread() {
    let mut r = rig(4);
    let mut client = r.connect(None);
    client.write_all(b"hello").await.unwrap();
    drop(r.caller().await);
    let mut got = [0u8; 4];
    let end = tokio::time::timeout(LONG, client.read(&mut got));
    assert_eq!(end.await.unwrap().unwrap(), 0);
    assert_eq!(*r.read.lock().unwrap(), 0);
}

/// While a stream closes for as long as it likes, whichever way it came to that, the daemon's
/// thread goes on: its timers fire on time and another session's client is served.
#[tokio::test]
async fn a_slow_close_holds_no_other_thread() {
    for admitted in [false, true] {
        let (mut stuck, mut other) = (rig(4), rig(4));
        let (gate, open, closing) = gate();
        let _client = stuck.connect(Some(gate));
        let caller = stuck.caller().await;
        if admitted {
            drop(caller.admit());
        } else {
            drop(caller);
        }
        closing.recv_timeout(LONG).unwrap();
        // Its thread is in the close now, and takes nobody else.
        let _second = stuck.connect(None);
        assert!(stuck.none_more().await, "control: the thread is not stuck");
        let began = Instant::now();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut client = other.connect(None);
        client.write_all(b"hi").await.unwrap();
        let mut half = other.caller().await.admit();
        half.read_exact(&mut [0u8; 2]).await.unwrap();
        assert!(began.elapsed() < Duration::from_secs(5));
        drop(open);
        stuck.caller().await;
    }
}

/// A place comes back only when its stream is closed, so the streams that are open never pass the
/// places: with two slots three clients are taken, and a fourth only once one of them is closed,
/// also when all three were left by the proxy and none of them reads what it was left.
#[tokio::test]
async fn clients_that_never_read_do_not_pile_up() {
    let mut r = rig(2);
    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(r.connect(None));
        let mut half = r.caller().await.admit();
        // More than the client's end holds.
        half.write_all(&[7; 100]).await.unwrap();
    }
    clients.push(r.connect(None));
    assert!(r.none_more().await, "a fourth stream is open");
    clients.remove(0);
    r.caller().await;
}

/// One client at most is taken ahead of a slot: nobody who waits for the next is accepted.
#[tokio::test]
async fn one_client_waits_ahead() {
    let r = rig(4);
    let _clients = [r.connect(None), r.connect(None), r.connect(None)];
    let deadline = Instant::now() + LONG;
    while r.callers.is_empty() {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(r.callers.len(), 1);
}

/// With its callers' receiver gone the thread takes no more, gives its clients what was left for
/// them, and ends; its session's descriptors are free then.
#[tokio::test]
async fn a_thread_ends_by_itself_once_nobody_takes_callers() {
    let mut r = rig(4);
    let mut client = r.connect(None);
    let mut half = r.caller().await.admit();
    let mut waits = r.connect(None);
    half.write_all(&[7; 100]).await.unwrap();
    drop(half);
    let Rig {
        callers,
        door,
        sessions,
        ..
    } = r;
    drop(callers);
    let reads = tokio::spawn(async move {
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        got
    });
    assert!(door.gone(LONG).await);
    assert_eq!(reads.await.unwrap(), [7; 100]);
    assert_eq!(waits.read(&mut [0u8; 4]).await.unwrap(), 0);
    sessions.release("s-1");
    sessions.reserve("s-2", vec![], 1000).unwrap();
}

/// A thread that is stuck is let go after the limit, and keeps its session's descriptors until it
/// has ended. Control: they are free then.
#[tokio::test]
async fn a_stuck_thread_is_left_behind_with_its_descriptors() {
    let mut r = rig(4);
    let (gate, open, closing) = gate();
    let _client = r.connect(Some(gate));
    drop(r.caller().await);
    closing.recv_timeout(LONG).unwrap();
    r.callers.close();
    let began = Instant::now();
    let grace = Duration::from_millis(200);
    let Rig {
        door,
        sessions,
        connects,
        callers,
        lines,
        read,
    } = r;
    assert!(!door.gone(grace).await, "control: the thread is not stuck");
    assert!(began.elapsed() < LONG);
    let ended = "a net.sock thread that its session had left behind has ended";
    assert!(!lines.text().contains(ended));
    sessions.release("s-1");
    let (_, spare) = sessions.thread_of("spare");
    let r = Rig {
        // Not a door of its own: only what `fits` needs is looked at from here on.
        door: Door {
            cut: Some(oneshot::channel().0),
            over: oneshot::channel().1,
            _held: spare,
        },
        sessions,
        connects,
        callers,
        lines,
        read,
    };
    assert!(!r.fits());
    drop(open);
    let deadline = Instant::now() + LONG;
    while !r.fits() || !r.lines.text().contains(ended) {
        assert!(Instant::now() < deadline, "its descriptors never came back");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let text = r.lines.text();
    assert!(text.contains("session=\"s-1\""), "{text}");
    assert_eq!(text.matches(ended).count(), 1, "{text}");
}

/// A thread that only waits for a client to read what is left for it is no stuck one: it is told
/// to close that client, does, and is not left behind.
#[tokio::test]
async fn a_thread_that_waits_for_a_slow_reader_is_not_left_behind() {
    let mut r = rig(4);
    let mut client = r.connect(None);
    let mut half = r.caller().await.admit();
    half.write_all(&[7; 100]).await.unwrap();
    drop(half);
    r.callers.close();
    let short = Duration::from_millis(50);
    let Rig {
        door,
        sessions,
        lines,
        ..
    } = r;
    assert!(door.let_go(short, LONG).await);
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert!(got.len() < 100, "control: it had ended before it was told");
    sessions.release("s-1");
    sessions.reserve("s-2", vec![], 1000).unwrap();
    assert_eq!(lines.text(), "");
}

/// The time to end after it is told is part of the grace, not beside it: a session that gives its
/// thread a grace never leaves one behind that only waits for a slow reader. A machine under load may
/// take longer than that to run the thread at all, so one try of several is enough; without the word
/// none ends.
#[tokio::test]
async fn a_thread_is_told_within_its_grace() {
    assert!(CUT_GRACE < super::super::net::THREAD_GRACE);
    let mut ended = false;
    for _ in 0..10 {
        let mut r = rig(4);
        let _client = r.connect(None);
        let mut half = r.caller().await.admit();
        half.write_all(&[7; 100]).await.unwrap();
        drop(half);
        r.callers.close();
        ended = r.door.gone(CUT_GRACE + Duration::from_millis(50)).await;
        if ended {
            break;
        }
    }
    assert!(ended, "it was left behind each time");
}

/// Hands one client over at the moment the test says, which is once nobody takes any more.
struct Late {
    /// Told as the accept begins.
    accepts: std_mpsc::Sender<()>,
    go: Mutex<std_mpsc::Receiver<()>>,
    client: Mutex<Option<Slow>>,
}

impl Listen for Late {
    type Stream = Slow;

    async fn accept(&self) -> io::Result<(Slow, Option<u32>)> {
        let Some(client) = self.client.lock().unwrap().take() else {
            return std::future::pending().await;
        };
        self.accepts.send(()).unwrap();
        let _ = self.go.lock().unwrap().recv();
        Ok((client, None))
    }
}

/// A client that is accepted while the loop that takes the callers goes away is closed unread, and
/// does not keep the thread: nobody is there who could admit it.
#[tokio::test]
async fn a_client_accepted_as_the_takers_leave_does_not_keep_the_thread() {
    let (accepts, accepting) = std_mpsc::channel();
    let (go, gone) = std_mpsc::channel();
    let (mut client, io) = duplex(16);
    client.write_all(b"hello").await.unwrap();
    let read = Arc::default();
    let s = started(
        Late {
            accepts,
            go: Mutex::new(gone),
            client: Mutex::new(Some(Slow {
                io,
                gate: None,
                read: Arc::clone(&read),
            })),
        },
        4,
    );
    accepting.recv_timeout(LONG).unwrap();
    drop(s.callers);
    go.send(()).unwrap();
    let grace = Duration::from_secs(5);
    assert!(s.door.let_go(grace, Duration::ZERO).await, "it was kept");
    assert_eq!(client.read(&mut [0u8; 4]).await.unwrap(), 0);
    assert_eq!(*read.lock().unwrap(), 0);
}

/// Gives the clients there are, then panics.
struct Falls(Mutex<Vec<Slow>>);

impl Listen for Falls {
    type Stream = Slow;

    async fn accept(&self) -> io::Result<(Slow, Option<u32>)> {
        let next = self.0.lock().unwrap().pop();
        Ok((next.expect("thread bug"), None))
    }
}

/// A panic on the thread is one crash, named after the socket. Its clients are closed, nobody takes
/// callers from it any more, and it counts as ended.
#[tokio::test]
async fn a_panic_on_the_thread_is_reported_as_a_crash() {
    let (mut client, io) = duplex(16);
    let slow = Slow {
        io,
        gate: None,
        read: Arc::default(),
    };
    let mut s = started(Falls(Mutex::new(vec![slow])), 4);
    // The second accept waits until this one is taken.
    let caller = tokio::time::timeout(LONG, s.callers.recv()).await.unwrap();
    let mut half = caller.unwrap().admit();
    assert!(
        tokio::time::timeout(LONG, s.callers.recv())
            .await
            .unwrap()
            .is_none()
    );
    assert!(s.door.gone(LONG).await);
    let told = s.crashes.try_recv().map(|c| (c.task, c.payload));
    assert_eq!(told.unwrap(), (NET_SOCK, "thread bug".to_owned()));
    assert!(s.crashes.try_recv().is_err(), "one report");
    assert_eq!(client.read(&mut [0u8; 4]).await.unwrap(), 0);
    let e = half.read(&mut [0u8; 4]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
    s.sessions.release("s-1");
    s.sessions.reserve("s-2", vec![], 1000).unwrap();
}

/// Fails as often as it says, then gives its client.
struct Refusing {
    left: Mutex<usize>,
    client: Mutex<Option<Slow>>,
}

impl Refusing {
    fn fails(&self) -> bool {
        let mut left = self.left.lock().unwrap();
        let fails = *left > 0;
        *left = left.saturating_sub(1);
        fails
    }
}

impl Listen for Refusing {
    type Stream = Slow;

    async fn accept(&self) -> io::Result<(Slow, Option<u32>)> {
        if self.fails() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        let next = self.client.lock().unwrap().take();
        match next {
            Some(client) => Ok((client, None)),
            None => std::future::pending().await,
        }
    }
}

/// An accept that fails is tried again, after a pause each time.
#[tokio::test]
async fn a_failed_accept_is_tried_again_after_a_pause() {
    let (_client, io) = duplex(16);
    let slow = Slow {
        io,
        gate: None,
        read: Arc::default(),
    };
    let began = Instant::now();
    let mut s = started(
        Refusing {
            left: Mutex::new(3),
            client: Mutex::new(Some(slow)),
        },
        4,
    );
    let caller = tokio::time::timeout(LONG, s.callers.recv()).await.unwrap();
    assert!(caller.is_some());
    assert!(began.elapsed() >= 3 * ACCEPT_BACKOFF);
}

/// What an ended client leaves is taken away while the thread goes on, so a session that lives for
/// long does not grow with each connection it ever had.
#[tokio::test]
async fn an_ended_clients_task_is_taken_away() {
    let (connects, queue) = mpsc::unbounded_channel();
    let (callers, mut taken) = mpsc::channel(1);
    let mut tasks = JoinSet::new();
    let served = attend(
        Queue(tokio::sync::Mutex::new(queue)),
        callers,
        4,
        &mut tasks,
    );
    let closed = async {
        for _ in 0..3 {
            let (mut client, io) = duplex(16);
            let read = Arc::default();
            let slow = Slow {
                io,
                gate: None,
                read,
            };
            connects.send((slow, None)).unwrap();
            drop(taken.recv().await.unwrap());
            assert_eq!(client.read(&mut [0u8; 4]).await.unwrap(), 0);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    tokio::select! {
        () = served => panic!("it ended"),
        () = closed => {}
    }
    assert_eq!(tasks.len(), 0);
}

/// A door that is dropped closes every client, whatever was left for it.
#[tokio::test]
async fn a_dropped_door_closes_every_client() {
    let mut r = rig(4);
    let mut client = r.connect(None);
    let mut half = r.caller().await.admit();
    half.write_all(&[7; 100]).await.unwrap();
    let Rig {
        door,
        callers: _callers,
        ..
    } = r;
    drop(door);
    // First the close: a client that reads before it may still get all.
    let mut four = [0u8; 4];
    let cut = tokio::time::timeout(LONG, half.read(&mut four));
    let e = cut.await.unwrap().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
    let mut got = Vec::new();
    let end = tokio::time::timeout(LONG, client.read_to_end(&mut got));
    end.await.unwrap().unwrap();
    assert!(got.len() < 100, "{}", got.len());
}

/// A listener that cannot be registered refuses the start, also within a runtime, and leaves
/// nothing counted.
#[tokio::test]
async fn a_thread_that_cannot_start_is_no_thread() {
    let sessions = Arc::new(Sessions::new(1000, 100));
    sessions.reserve("s-1", vec![], 1000).unwrap();
    let kept = Kept {
        thread: sessions.thread_of("s-1"),
        crash: CrashReporter::channel().0,
        oplog: Oplog::new(io::sink()),
        session: "s-1".to_owned(),
    };
    let e = start_with::<Queue>(|| Err(io::ErrorKind::Other.into()), 4, kept).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::Other);
    sessions.release("s-1");
    sessions.reserve("s-2", vec![], 1000).unwrap();
}
