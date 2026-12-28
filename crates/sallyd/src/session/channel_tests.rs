use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sally_core::audit::{AuditError, NewEntry, Redactor};
use sally_core::manifest::AuditLevel;
use sally_proto::Stream;
use serde_json::Value;
use tokio::io::AsyncWriteExt as _;
use tokio::net::UnixStream;

use super::*;
use crate::approvals::action::ContentKey;
use crate::egress::scratch::{Scratch, scratch_for_sockets as scratch};
use crate::sandbox::AuditSink;
use crate::sandbox::harness_output::{End, OutputRead, output_link};
use crate::sandbox::harness_report::Report;

/// Longer than anything here takes.
const LONG: Duration = Duration::from_secs(20);

/// The entries: event, decision and arguments.
#[derive(Default)]
struct Sink(Mutex<Vec<(String, Option<String>, Value)>>);

impl AuditSink for Sink {
    fn append(&self, entry: NewEntry, _: AuditLevel) -> Result<(), AuditError> {
        self.0.lock().unwrap().push((
            entry.event().to_owned(),
            entry.decision_value().map(str::to_owned),
            entry.resolved(&Redactor::default()),
        ));
        Ok(())
    }
}

struct Rig {
    _dir: Scratch,
    path: PathBuf,
    sink: Arc<Sink>,
    ops: Ops,
    end: watch::Sender<Option<End>>,
    read: watch::Receiver<Option<OutputRead>>,
    taking: Taking,
    channelled: Channelled,
    /// The client's side of the text, with room for one chunk.
    text: mpsc::Receiver<Chunk>,
    task: tokio::task::JoinHandle<()>,
}

fn rig(name: &str, uid: u32) -> Rig {
    let dir = scratch("channel", name);
    let path = dir.join("o");
    let listener = UnixListener::bind(&path).unwrap();
    let sink = Arc::new(Sink::default());
    let audit = Arc::clone(&sink) as Arc<dyn AuditSink>;
    let key = ContentKey::repeated(1);
    let record = Recorder::of_session(audit, "s-1".to_owned(), key, AuditLevel::Full);
    let ops = Ops::new();
    let (end, ends) = watch::channel(None);
    let (reads, read) = watch::channel(None);
    let side = OutputSide {
        end: ends,
        read: reads,
    };
    let (to, text) = mpsc::channel(1);
    let (channel, taking, channelled) = channel(listener, uid, side, to, record, ops.clone());
    Rig {
        text,
        _dir: dir,
        path,
        sink,
        ops,
        end,
        read,
        taking,
        channelled,
        task: tokio::spawn(channel.run()),
    }
}

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

async fn says(path: &Path, bytes: &[u8]) -> UnixStream {
    let mut c = UnixStream::connect(path).await.unwrap();
    c.write_all(bytes).await.unwrap();
    c
}

/// The entry was quicker than the start, and its harness has ended by then: the three are taken
/// all the same, and what it wrote and reported is there for its observer.
#[tokio::test]
async fn a_harness_that_has_ended_with_its_connections_named_is_a_start() {
    let mut r = rig("ended", me());
    for bytes in [&b"1hello"[..], b"2no", b"re\x03"] {
        says(&r.path, bytes).await;
    }
    r.end.send_replace(Some(End::Itself));
    assert!(matches!(r.taking.taken().await, Some(Ok(()))));
    r.channelled.taken().await;
    let want = OutputRead {
        stdout: 5,
        stderr: 2,
        cut: false,
        report: Some(Report::Failed),
    };
    // The client has taken nothing yet, and has no room for both: the observer waits for neither.
    let read = tokio::time::timeout(LONG, r.read.wait_for(Option::is_some));
    assert_eq!(*read.await.unwrap().unwrap(), Some(want));
    assert!(!r.task.is_finished());
    for (stream, said) in [(Stream::Stdout, "hello"), (Stream::Stderr, "no")] {
        let text = said.to_owned();
        assert_eq!(r.text.recv().await, Some(Chunk { stream, text }));
    }
    assert_eq!(r.text.recv().await, None);
    r.task.await.unwrap();
    assert!(r.sink.0.lock().unwrap().is_empty());
}

/// Nothing is taken before the launch is over, whatever has connected, and nothing at all when
/// there was none.
#[tokio::test]
async fn nothing_is_taken_without_a_launch() {
    let r = rig("unlaunched", me());
    let _three = (
        says(&r.path, b"1").await,
        says(&r.path, b"2").await,
        says(&r.path, b"r").await,
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!*r.channelled.0.borrow());
    drop(r.taking);
    r.task.await.unwrap();
    assert!(!*r.channelled.0.borrow());
}

/// A taking that fails tells the start why, and the supervisor nothing: the harness's end is then
/// never one of its own.
#[tokio::test]
async fn a_failed_taking_is_the_starts_to_tell() {
    let mut r = rig("failed", me());
    says(&r.path, b"x").await;
    let e = r.taking.taken().await.unwrap().unwrap_err();
    assert!(matches!(e, NotTaken::Unnamed), "{e}");
    r.task.await.unwrap();
    let told = tokio::time::timeout(Duration::from_millis(50), r.channelled.taken()).await;
    assert!(told.is_err());
    assert_eq!(*r.read.borrow(), None);
    assert!(r.sink.0.lock().unwrap().is_empty());
}

/// RT-AG-19, a harness's `out.sock`: another uid's connection is refused with an entry, written
/// before the start hears of it.
#[tokio::test]
async fn rt_ag_19_another_uid_is_audited() {
    let r = rig("uid", me().wrapping_add(1));
    let _c = says(&r.path, b"1").await;
    let e = r.taking.taken().await.unwrap().unwrap_err();
    assert!(matches!(e, NotTaken::Peer(_)), "{e}");
    let want = (
        "rpc.deny".to_owned(),
        Some("deny".to_owned()),
        json!({"reason": "peer-uid", "uid": me()}),
    );
    assert_eq!(*r.sink.0.lock().unwrap(), [want]);
}

/// A log that hangs at that entry holds no stop up: the harness's observer finds no reader to wait
/// for, though the channel's task still waits for its entry.
#[tokio::test]
// The lock is the log that hangs: the entry is written on another thread.
#[allow(clippy::await_holding_lock)]
async fn a_refused_connection_and_a_log_that_hangs_hold_no_stop_up() {
    let mut r = rig("uid-held", me().wrapping_add(1));
    let sink = Arc::clone(&r.sink);
    let held = sink.0.lock().unwrap();
    let _c = says(&r.path, b"1").await;
    let start = tokio::spawn(r.taking.taken());
    let read = tokio::time::timeout(Duration::from_secs(5), r.read.wait_for(Option::is_some));
    let gone = read.await.expect("the reader neither answers nor leaves");
    assert!(gone.is_err());
    assert!(!r.task.is_finished() && !start.is_finished());
    drop(held);
    r.task.await.unwrap();
    let e = start.await.unwrap().unwrap().unwrap_err();
    assert!(matches!(e, NotTaken::Peer(_)), "{e}");
    assert_eq!(sink.0.lock().unwrap().len(), 1);
}

/// The session's stop ends the wait at once, long before its limit.
#[tokio::test]
async fn a_stop_ends_the_taking() {
    let r = rig("stop", me());
    let _one = says(&r.path, b"1").await;
    let ops = r.ops.clone();
    let stop = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        ops.close();
        ops.stop();
    };
    let started = Instant::now();
    let (taken, ()) = tokio::join!(r.taking.taken(), stop);
    assert!(taken.is_none());
    assert!(started.elapsed() < TAKING_TIMEOUT / 2);
    tokio::time::timeout(LONG, r.task).await.unwrap().unwrap();
}

/// Once the three are taken the session's stop does not end the reading: that goes on until the
/// observer tells of the end.
#[tokio::test]
async fn reading_goes_on_while_the_session_stops() {
    let mut r = rig("drain", me());
    let mut out = says(&r.path, b"1").await;
    let _others = (says(&r.path, b"2").await, says(&r.path, b"r").await);
    assert!(matches!(r.taking.taken().await, Some(Ok(()))));
    // A client that takes all of it.
    tokio::spawn(async move { while r.text.recv().await.is_some() {} });
    r.ops.close();
    r.ops.stop();
    // More than the kernel holds of it (208 KiB): once it is written, the rest was read.
    let written = tokio::time::timeout(LONG, out.write_all(&[b'x'; 400 * 1024])).await;
    written.unwrap().unwrap();
    assert!(!r.task.is_finished());
    r.end.send_replace(Some(End::Stopped));
    r.task.await.unwrap();
    let read = r.read.borrow_and_update().unwrap();
    assert!(read.stdout >= 192 * 1024, "{read:?}");
    assert_eq!((read.cut, read.report), (false, None));
}

/// The link's two sides and the channel together, started as a session starts it, as the observer
/// uses them.
#[tokio::test]
async fn the_observers_side_gets_what_was_read() {
    let dir = scratch("channel", "link");
    let path = dir.join("o");
    let listener = UnixListener::bind(&path).unwrap();
    let audit = Arc::new(Sink::default()) as Arc<dyn AuditSink>;
    let key = ContentKey::repeated(1);
    let record = Recorder::of_session(audit, "s-1".to_owned(), key, AuditLevel::Full);
    let (link, side) = output_link();
    // Its client is gone.
    let (to, _) = mpsc::channel(1);
    let (channel, taking, _channelled) = channel(listener, me(), side, to, record, Ops::new());
    let (crash, _crashes) = CrashReporter::channel();
    channel.spawn(&crash);
    for bytes in [&b"1"[..], b"2x", b"rl"] {
        says(&path, bytes).await;
    }
    assert!(matches!(taking.taken().await, Some(Ok(()))));
    let want = OutputRead {
        stdout: 0,
        stderr: 1,
        cut: false,
        report: Some(Report::Relay),
    };
    assert_eq!(link.ended(End::Itself).await, Some(want));
}

/// A panic of the channel's task is reported before its start hears that there is no channel, so
/// that the session ends for it. Control: a task that ends without one reports nothing.
#[tokio::test]
async fn a_panic_is_reported_before_the_start_hears_of_it() {
    for panics in [true, false] {
        let dir = scratch("channel", "panic");
        let listener = UnixListener::bind(dir.join("o")).unwrap();
        let audit = Arc::new(Sink::default()) as Arc<dyn AuditSink>;
        let key = ContentKey::repeated(1);
        let record = Recorder::of_session(audit, "s-1".to_owned(), key, AuditLevel::Full);
        let (_link, side) = output_link();
        let (to, _text) = mpsc::channel(1);
        let (channel, taking, _channelled) = channel(listener, me(), side, to, record, Ops::new());
        let (crash, mut crashes) = CrashReporter::channel();
        let start = tokio::spawn(async move {
            assert!(taking.taken().await.is_none());
            crashes.try_recv().ok().map(|c| c.task)
        });
        channel.spawn_as(&crash, move |channel| async move {
            let _held = channel;
            // The start and the task that reports wait by then; what the panic lets go of first
            // wakes the start first.
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(!panics, "the channel's task");
        });
        let reported = start.await.unwrap();
        assert_eq!(reported, panics.then_some("harness-output"));
    }
}
