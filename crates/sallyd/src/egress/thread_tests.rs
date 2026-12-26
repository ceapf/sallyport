//! Tests of a `net.sock` thread, over a stand-in listener whose streams close as slowly as a test
//! says, on a real clock.

use std::pin::Pin;
use std::sync::Mutex;
use std::sync::mpsc as std_mpsc;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf, duplex};

use super::*;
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

struct Rig {
    connects: mpsc::UnboundedSender<(Slow, Option<u32>)>,
    callers: mpsc::Receiver<Caller>,
    door: Door,
    sessions: Arc<Sessions>,
    /// Polls of any client's reading side.
    read: Arc<Mutex<usize>>,
}

fn rig(in_flight: usize) -> Rig {
    let sessions = Arc::new(Sessions::new(1000, 100));
    sessions.reserve("s-1", vec![], 600).unwrap();
    let (connects, queue) = mpsc::unbounded_channel();
    let kept = Kept {
        thread: sessions.thread_of("s-1"),
        crash: CrashReporter::channel().0,
        oplog: Oplog::new(io::sink()),
        session: "s-1".to_owned(),
    };
    let listen = || Ok(Queue(tokio::sync::Mutex::new(queue)));
    let (callers, door) = start_with(listen, in_flight, kept).unwrap();
    Rig {
        connects,
        callers,
        door,
        sessions,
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
        read,
    } = r;
    assert!(!door.gone(grace).await, "control: the thread is not stuck");
    assert!(began.elapsed() < LONG);
    sessions.release("s-1");
    let (_, spare) = sessions.thread_of("spare");
    let r = Rig {
        // Not a door of its own: only what `fits` needs is looked at from here on.
        door: Door {
            _cut: oneshot::channel().0,
            over: oneshot::channel().1,
            _held: spare,
        },
        sessions,
        connects,
        callers,
        read,
    };
    assert!(!r.fits());
    drop(open);
    let deadline = Instant::now() + LONG;
    while !r.fits() {
        assert!(Instant::now() < deadline, "its descriptors never came back");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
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
    let mut got = Vec::new();
    let end = tokio::time::timeout(LONG, client.read_to_end(&mut got));
    end.await.unwrap().unwrap();
    assert!(got.len() < 100, "{}", got.len());
    let e = half.read(&mut [0u8; 4]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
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
