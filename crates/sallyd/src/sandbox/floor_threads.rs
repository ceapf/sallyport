//! A session's running floor (RT-AG-09): starts the two threads of `floor.rs` and turns a breach
//! into its `session.resource_limit` entry.
//!
//! It runs from before `podman start` until the container is confirmed gone: a launch holds it
//! while it can still fail, the watchdog from then on. The entry is handed to the session's writer
//! (`ending.rs`) by whoever takes the breach out of the slot, in the same moment: the watchdog's
//! floor task, a failed launch, the task of [`Floor::keep`], or [`Floor::close`]. So a breach has
//! its entry whatever became of the task that waited for it.
//!
//! The reader is counted with the threads that own a sandbox's streams (`threads.rs`): a filesystem
//! that does not answer holds it, and with it the watched descriptors, for as long as it likes.

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sally_core::audit::NewEntry;
use sally_core::manifest::AuditLevel;
use serde_json::json;
use tokio::sync::oneshot;

use super::disk::{DiskFloor, Watched};
use super::ending::Ending;
use super::entries::resource_limit_entry;
use super::floor::{
    Breach, Held, Seen, Slot, TIMES, Tell, Why, judge, look, read_on, without_a_judge,
};
use super::freezer::{Freezer, Hold};
use super::gauge::Gauge;
use super::launch::{Handed, LaunchError, Scribe};
use super::overlap::{ThreadHeld, ThreadRuns};
use crate::daemon::crash::CrashReporter;
use crate::oplog::Oplog;

/// Why the floor ends a session (`session.resource_limit`).
pub(super) const DISK_FLOOR: &str = "disk-floor";
const EVENT: &str = "session.resource_limit";
/// How long a failed launch waits for the judge to say what it did: well over the time it has.
const ACT_WAIT: Duration = Duration::from_secs(1);
/// How long a stop waits, its container gone, for the end of the reader: one that a filesystem holds
/// is left behind then. Beside the proxy's end, so it adds nothing to the time a stop may take.
pub(crate) const READER_GRACE: Duration = Duration::from_secs(1);
/// A reader that ends later than this after it was let go has a line, though nobody said that it
/// was left behind: one that a filesystem held, of a launch that failed.
const LATE: Duration = Duration::from_secs(1);

/// The session a floor belongs to.
#[derive(Debug)]
pub(super) struct Floored {
    pub sid: String,
    pub level: AuditLevel,
    /// The session's writer of the entries its end waits for.
    pub ending: Ending,
}

/// What a removal needs of a session's floor.
#[derive(Clone)]
pub(super) struct Grip {
    slot: Arc<Slot>,
    freezer: Arc<Freezer>,
}

impl Grip {
    /// Kills the container through its cgroup, frozen or not, if the floor has ended the session.
    /// Whether it has: such a container is never thawed, also when the kernel refuses the kill.
    /// Blocking.
    pub(super) fn kill_condemned(&self) -> bool {
        if !self.slot.breached() {
            return false;
        }
        // Refused or gone: the next removal says what is left.
        let _ = self.freezer.kill();
        true
    }
}

/// What a session holds of its floor's reader. Dropped, it lets go of the thread, which counts as
/// left behind from then on, unless it has ended.
struct Reader {
    /// Closed once it has ended and is counted no more.
    over: oneshot::Receiver<()>,
    /// Set for one that is said to be left behind: its end is told too.
    said: Arc<AtomicBool>,
    held: ThreadHeld,
}

impl Reader {
    /// Starts the thread, which hands what `read` sees to the receiver until the sender is used or
    /// dropped. `read` is dropped on the thread.
    fn start(
        read: impl FnMut() -> Seen + Send + 'static,
        (runs, held): (ThreadRuns, ThreadHeld),
        (oplog, sid): (Oplog, String),
        report: CrashReporter,
    ) -> Result<(Self, Sender<()>, Receiver<Seen>), LaunchError> {
        let (seen, readings) = channel();
        let (stop, stopped) = channel();
        let (ended, over) = oneshot::channel::<()>();
        let said = Arc::new(AtomicBool::new(false));
        let end = ReaderEnd {
            said: Arc::clone(&said),
            oplog,
            sid,
        };
        thread("floor-read", move || {
            reader(read, seen, &stopped, &report);
            // What it read with, the watched descriptors too, is dropped by now.
            end.tell(runs.ended());
            drop(ended);
        })?;
        Ok((Self { over, said, held }, stop, readings))
    }

    /// Waits up to `grace` for the end of the thread, which was told to end, and lets go of it:
    /// whether it had ended. The caller says so of one that had not.
    async fn gone(mut self, grace: Duration) -> bool {
        if tokio::time::timeout(grace, &mut self.over).await.is_ok() {
            return true;
        }
        // Before it is let go: its end reads this only after that.
        self.said.store(true, Ordering::SeqCst);
        !self.held.let_go()
    }
}

/// The floor of one session. Dropped, it is closed.
pub(super) struct Floor {
    slot: Arc<Slot>,
    grip: Grip,
    gauge: Option<Arc<Gauge>>,
    /// Ends the reader.
    stop: Sender<()>,
    /// Until [`Floor::end`] takes it, to wait for it.
    reader: Mutex<Option<Reader>>,
    scribe: Scribe,
    of: Floored,
}

impl std::fmt::Debug for Floor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Floor")
            .field("sid", &self.of.sid)
            .finish_non_exhaustive()
    }
}

impl Floor {
    /// Starts watching: `watched` is read from now on, and the container of `freezer` is frozen
    /// when one of them is below `floor`. A panic in either thread is reported to `crash` as the
    /// watchdog's. The reader is counted as `counted`.
    ///
    /// # Errors
    /// [`LaunchError::Internal`] when a thread cannot be started; a reader that had started is told
    /// to end then, and is counted until it has.
    pub(super) fn start(
        scribe: Scribe,
        of: Floored,
        (watched, floor): (Vec<Watched>, DiskFloor),
        gauge: Option<Arc<Gauge>>,
        freezer: Freezer,
        crash: &CrashReporter,
        counted: (ThreadRuns, ThreadHeld),
    ) -> Result<Self, LaunchError> {
        let stage = gauge.clone();
        let read = move || {
            let used = |bytes| {
                if let Some(stage) = &stage {
                    stage.note_used(bytes);
                }
            };
            look(&watched, &floor, Watched::space, used)
        };
        Self::start_with(read, scribe, of, gauge, freezer, crash, counted)
    }

    /// [`Self::start`] over what `read` sees, called on the reader's thread and dropped there.
    fn start_with(
        read: impl FnMut() -> Seen + Send + 'static,
        scribe: Scribe,
        of: Floored,
        gauge: Option<Arc<Gauge>>,
        freezer: Freezer,
        crash: &CrashReporter,
        counted: (ThreadRuns, ThreadHeld),
    ) -> Result<Self, LaunchError> {
        let (slot, freezer) = (Arc::new(Slot::default()), Arc::new(freezer));
        // The reader first: it ends by itself when there is no judge to hear it.
        let said_by = (scribe.oplog.clone(), of.sid.clone());
        let (reader, stop, readings) = Reader::start(read, counted, said_by, crash.clone())?;
        let tell = Voice {
            oplog: scribe.oplog.clone(),
            sid: of.sid.clone(),
            ending: of.ending.clone(),
        };
        let (judged, hold, report) = (Arc::clone(&slot), Arc::clone(&freezer), crash.clone());
        thread("floor-judge", move || {
            watcher(&readings, &*hold, &judged, &tell, &report);
        })?;
        let grip = Grip {
            slot: Arc::clone(&slot),
            freezer,
        };
        Ok(Self {
            slot,
            grip,
            gauge,
            stop,
            reader: Mutex::new(Some(reader)),
            scribe,
            of,
        })
    }

    /// Closes the floor, before this returns, for a stop whose container is gone. What it returns
    /// waits up to `grace` for the reader's end: whether it had ended, or was left behind, which
    /// the stop then says. A floor that is only dropped lets go of its reader at once.
    pub(super) fn end(&self, grace: Duration) -> impl Future<Output = bool> + use<> {
        self.close();
        let mut reader = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        let reader = reader.take();
        async move {
            match reader {
                Some(reader) => reader.gone(grace).await,
                None => true,
            }
        }
    }

    /// The hold on the session's container, for its removal.
    pub(super) fn grip(&self) -> &Grip {
        &self.grip
    }

    /// The session's stage areas, if it has any.
    pub(super) fn gauge(&self) -> Option<&Arc<Gauge>> {
        self.gauge.as_ref()
    }

    /// Whether the floor has ended the session.
    pub(super) fn breached(&self) -> bool {
        self.slot.breached()
    }

    /// Resolves once the judge has acted.
    pub(super) async fn told(&self) {
        self.slot.told().await;
    }

    /// The entry of the breach that nobody has taken yet, handed over before this returns.
    /// Within the runtime.
    pub(super) fn hand_breach(&self) -> Option<Handed> {
        self.slot.take().map(|breach| self.hand(&breach))
    }

    /// For a launch that failed with its container maybe left: the entry of a breach is handed
    /// over, if what was done is known in time. The container stays watched.
    pub(super) async fn hand_late(&self) {
        if self.slot.waits()
            && tokio::time::timeout(ACT_WAIT, self.slot.told())
                .await
                .is_ok()
        {
            drop(self.hand_breach());
        }
    }

    /// For a container that nobody could confirm gone and nobody tries to remove any more: it stays
    /// watched for as long as this runs, and a breach has its entry. Never ends, also when the
    /// container goes by itself: a breach after that has an entry that says it was gone.
    pub(super) async fn keep(self) {
        loop {
            self.told().await;
            drop(self.hand_breach());
        }
    }

    fn hand(&self, breach: &Breach) -> Handed {
        let Floored { sid, level, ending } = &self.of;
        ending.because(DISK_FLOOR);
        let owing = ending.clone();
        let paid = move |written| owing.paid(written);
        self.scribe
            .entrust(ending, sid, entry(sid, breach), *level, paid)
    }

    /// Nothing is watched any more. A breach that nobody has taken has its entry handed over; with
    /// no runtime left it is a line in the operational log, and the note for the next start stays.
    pub(super) fn close(&self) {
        // Before the reader is told to end, which a judge would take for one that is lost.
        let left = self.slot.close();
        // A reader that has ended is told in vain.
        let _ = self.stop.send(());
        let Some(breach) = left else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            drop(self.hand(&breach));
        } else {
            self.scribe.unaudited(EVENT, &self.of.sid);
        }
    }
}

impl Drop for Floor {
    fn drop(&mut self) {
        self.close();
    }
}

/// The word at the end of a reader that was left behind: said by a stop, or, as a launch that
/// failed says nothing, for longer than [`LATE`].
struct ReaderEnd {
    said: Arc<AtomicBool>,
    oplog: Oplog,
    sid: String,
}

impl ReaderEnd {
    /// The reader has ended, `left` after its session had let go of it, if it had.
    fn tell(&self, left: Option<Duration>) {
        let said = self.said.load(Ordering::SeqCst);
        let Some(after) = left.filter(|after| said || *after > LATE) else {
            return;
        };
        self.oplog.warn(
            "sandbox",
            "a reader of the free space that its session had left behind has ended",
            &[
                ("session", &self.sid),
                ("after_ms", &after.as_millis().to_string()),
            ],
        );
    }
}

/// The reader's thread: a panic in it is reported, and is the end of `seen`, on which the judge
/// acts.
fn reader(
    look: impl FnMut() -> Seen,
    seen: Sender<Seen>,
    stopped: &Receiver<()>,
    report: &CrashReporter,
) {
    let read = || read_on(look, &seen, stopped, TIMES.poll);
    if let Err(panic) = catch_unwind(AssertUnwindSafe(read)) {
        report.panicked("watchdog", panic.as_ref());
    }
}

/// The judge's thread: a panic in it is reported, and the container is killed.
fn watcher(
    readings: &Receiver<Seen>,
    hold: &impl Hold,
    slot: &Slot,
    tell: &impl Tell,
    report: &CrashReporter,
) {
    let watch = || judge(readings, hold, slot, tell, &TIMES);
    if let Err(panic) = catch_unwind(AssertUnwindSafe(watch)) {
        report.panicked("watchdog", panic.as_ref());
        without_a_judge(hold, slot, tell, &TIMES);
    }
}

/// A thread of its own that nobody waits for.
fn thread(name: &str, run: impl FnOnce() + Send + 'static) -> Result<(), LaunchError> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(run)
        .map(drop)
        .map_err(|e| LaunchError::Internal(format!("the thread {name} did not start: {e}")))
}

/// The entry of `breach`.
fn entry(sid: &str, breach: &Breach) -> NewEntry {
    let mut args = json!({"role": "workspace", "resource": "disk", "reason": DISK_FLOOR,
        "held": breach.held().as_str()});
    let detail = match &breach.why {
        Why::Below {
            filesystem,
            free,
            floor,
        } => {
            args["filesystem"] = json!(filesystem);
            args["free"] = json!(free);
            args["floor"] = json!(floor);
            None
        }
        Why::Unread(detail) => Some(detail.as_str()),
    };
    resource_limit_entry(sid, args, detail)
}

/// The judge's word to the operational log, and the note for the next start.
struct Voice {
    oplog: Oplog,
    sid: String,
    ending: Ending,
}

impl Tell for Voice {
    fn acted(&self, held: Held) {
        self.oplog.warn(
            "sandbox",
            "the free-space floor ended a session",
            &[("session", &self.sid), ("held", held.as_str())],
        );
        // The note is a file, on a disk that may be the one that hangs: not on the judge's thread,
        // which has yet to see the session end.
        let ending = self.ending.clone();
        let noted = thread("floor-note", move || ending.owe(EVENT, DISK_FLOOR));
        if let Err(e) = noted {
            self.oplog.error(
                "sandbox",
                "no note of a session that the free-space floor ended",
                &[("session", &self.sid), ("error", &e.to_string())],
            );
        }
    }

    fn again(&self, held: Held, kills: u32) {
        self.oplog.error(
            "sandbox",
            "a session ended by the free-space floor was still there and is killed again",
            &[
                ("session", &self.sid),
                ("held", held.as_str()),
                ("kills", &kills.to_string()),
            ],
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Instant;

    use sally_core::audit::Redactor;

    use super::super::cgroup::ReadError;
    use super::super::disk::watch;
    use super::super::freezer::tests::Tree;
    use super::super::limit::tests::{Site, bounded};
    use super::super::overlap::Sessions;
    use super::super::watchdog::StageWatch;
    use super::*;
    use crate::rpc::testkit::Sink;

    /// A floor over this crate's own filesystem, with a scope of plain files that reads as frozen
    /// or not, and logs of the test's own.
    struct Rig {
        tree: Tree,
        site: Site,
        sink: Arc<Sink>,
        crashes: tokio::sync::mpsc::UnboundedReceiver<crate::daemon::crash::Crash>,
        report: CrashReporter,
        /// Where the reader is counted, for 1000 descriptors.
        sessions: Arc<Sessions>,
    }

    impl Rig {
        fn make(name: &str, frozen: bool) -> Self {
            let tree = Tree::make(name);
            let events = format!("populated 1\nfrozen {}\n", u8::from(frozen));
            std::fs::write(tree.file("cgroup.events"), events).unwrap();
            let (report, crashes) = CrashReporter::channel();
            Self {
                tree,
                site: Site::make(name),
                sink: Arc::default(),
                crashes,
                report,
                sessions: Arc::new(Sessions::new(1000, 64)),
            }
        }

        /// What a floor of session `s-1` is started with.
        fn parts(&self) -> (Scribe, Floored, Freezer, (ThreadRuns, ThreadHeld)) {
            let scribe = Scribe {
                audit: Arc::clone(&self.sink) as _,
                oplog: self.site.oplog(),
            };
            let of = Floored {
                sid: "s-1".into(),
                level: AuditLevel::Full,
                ending: self.site.ending(),
            };
            let freezer = self.tree.open().unwrap();
            (scribe, of, freezer, self.sessions.thread_of("s-1"))
        }

        /// Starts it with a floor of `min_bytes`.
        fn floor(&self, min_bytes: u64, gauge: Option<Arc<Gauge>>) -> Floor {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
            let watched = watch(dir, gauge.is_some(), &[], dir).unwrap();
            let floor = DiskFloor {
                min_bytes,
                percent: 0,
            };
            let (scribe, of, freezer, counted) = self.parts();
            let watched = (watched, floor);
            Floor::start(scribe, of, watched, gauge, freezer, &self.report, counted).unwrap()
        }

        /// Starts it over what `read` sees.
        fn over(&self, read: impl FnMut() -> Seen + Send + 'static) -> Floor {
            let (scribe, of, freezer, counted) = self.parts();
            Floor::start_with(read, scribe, of, None, freezer, &self.report, counted).unwrap()
        }

        fn held(&self) -> Vec<serde_json::Value> {
            let rows = self.sink.rows();
            assert!(rows.iter().all(|r| r.event == EVENT), "{rows:?}");
            rows.iter().map(|r| r.args["held"].clone()).collect()
        }

        /// Until the operational log has the line of the act, without a turn of the loop.
        fn acted(&self) {
            let end = Instant::now() + Duration::from_secs(20);
            while !self
                .site
                .logged()
                .iter()
                .any(|l| l.contains("ended a session"))
            {
                assert!(Instant::now() < end, "the judge did not act");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    const NEVER: u64 = u64::MAX;

    /// Below the floor the container is frozen, and the loop is told and has the breach. The note
    /// for the next start goes with the entry.
    #[tokio::test]
    async fn a_breach_freezes_and_has_its_entry() {
        let mut rig = Rig::make("floor-freezes", true);
        let floor = rig.floor(NEVER, None);
        bounded(floor.told()).await;
        assert!(floor.breached());
        assert_eq!(rig.tree.read("cgroup.freeze"), "1\n");
        assert_eq!(rig.tree.read("cgroup.kill"), "");
        let entry = floor.hand_breach().expect("the breach");
        assert!(floor.hand_breach().is_none(), "once");
        bounded(entry.ended()).await.unwrap();
        assert_eq!(rig.held(), ["frozen"]);
        bounded(async {
            while rig.site.note().is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        floor.close();
        bounded(rig.site.ending().ended()).await;
        assert_eq!(rig.held().len(), 1);
        assert!(rig.crashes.try_recv().is_err());
    }

    /// A freeze that is not confirmed is a kill.
    #[tokio::test]
    async fn a_freeze_that_is_not_seen_is_a_kill() {
        let rig = Rig::make("floor-kills", false);
        let floor = rig.floor(NEVER, None);
        bounded(floor.told()).await;
        assert_eq!(rig.tree.read("cgroup.kill"), "1");
        drop(floor);
        bounded(rig.site.ending().ended()).await;
        assert_eq!(rig.held(), ["killed"]);
    }

    /// A failed launch whose container may be left asks for the entry of a breach once what was
    /// done is known, and goes on being watched. With no breach it waits for nothing.
    #[tokio::test]
    async fn a_failed_launch_has_the_breachs_entry_while_it_is_watched() {
        let rig = Rig::make("floor-late", true);
        let floor = rig.floor(NEVER, None);
        rig.acted();
        bounded(floor.hand_late()).await;
        bounded(rig.site.ending().ended()).await;
        assert_eq!(rig.held(), ["frozen"], "before the floor is closed");
        drop(floor);
        let rig = Rig::make("floor-not-late", true);
        let floor = rig.floor(0, None);
        // Would wait for as long as this if there were a breach that nobody told of.
        let asked = Instant::now();
        bounded(floor.hand_late()).await;
        assert!(asked.elapsed() < ACT_WAIT);
    }

    /// A breach that nobody has told of yet stays where it is: its entry says what was done, or it
    /// is not asked for.
    #[tokio::test]
    async fn a_breach_is_not_taken_before_the_act() {
        let rig = Rig::make("floor-untold", true);
        let floor = rig.floor(NEVER, None);
        bounded(floor.told()).await;
        // Its word is used up, as if it had not come yet.
        bounded(floor.hand_late()).await;
        assert!(floor.slot.waits(), "taken with nothing known");
    }

    /// A container that is given up on stays watched, and its breach has its entry.
    #[tokio::test]
    async fn a_kept_floor_goes_on() {
        let rig = Rig::make("floor-kept", true);
        let kept = tokio::spawn(rig.floor(NEVER, None).keep());
        bounded(async {
            while rig.sink.rows().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert_eq!(rig.held(), ["frozen"]);
        assert!(!kept.is_finished(), "it holds the container for good");
        kept.abort();
    }

    /// A panic in the reader is reported, and the judge acts, since it is the end of the readings.
    /// One in the judge is reported, and the container is killed.
    #[test]
    fn a_panic_in_either_thread_ends_the_session() {
        struct Quiet;
        impl Tell for Quiet {
            fn acted(&self, _: Held) {}
            fn again(&self, _: Held, _: u32) {}
        }
        /// Panics at the freeze, and is gone at the kill. Counts the kills.
        struct Bad(std::sync::Mutex<u32>);
        impl Hold for Bad {
            fn freeze(&self) -> Result<(), ReadError> {
                panic!("no freeze")
            }
            fn frozen(&self) -> Result<bool, ReadError> {
                Ok(false)
            }
            fn kill(&self) -> Result<(), ReadError> {
                *self.0.lock().unwrap() += 1;
                Err(ReadError::Gone)
            }
        }
        let (report, mut crashes) = CrashReporter::channel();
        let (seen, readings) = channel();
        let (_stop, stopped) = channel();
        reader(|| panic!("no reading"), seen, &stopped, &report);
        assert_eq!(crashes.try_recv().unwrap().payload, "no reading");
        assert!(readings.recv().is_err(), "the end of the readings");

        let slot = Slot::default();
        let bad = Bad(std::sync::Mutex::default());
        watcher(&readings, &bad, &slot, &Quiet, &report);
        let crash = crashes.try_recv().unwrap();
        assert_eq!(
            (crash.task, crash.payload.as_str()),
            ("watchdog", "no freeze")
        );
        assert_eq!(*bad.0.lock().unwrap(), 1, "killed");
        assert!(slot.breached() && slot.waits());
    }

    /// The judge's word at a kill after the act: one line, with the number of such kills so far.
    #[test]
    fn each_kill_after_the_act_is_a_line() {
        let site = Site::make("floor-voice");
        let voice = Voice {
            oplog: site.oplog(),
            sid: "s-1".into(),
            ending: site.ending(),
        };
        voice.again(Held::Failed, 40);
        let lines = site.logged();
        assert_eq!(lines.len(), 1, "{lines:?}");
        for part in [
            "killed again",
            "session=\"s-1\"",
            "held=\"failed\"",
            "kills=\"40\"",
        ] {
            assert!(lines[0].contains(part), "{lines:?}");
        }
    }

    #[tokio::test]
    async fn a_floor_is_shown_by_its_session_alone() {
        let rig = Rig::make("floor-debug", true);
        let shown = format!("{:?}", rig.floor(0, None));
        assert_eq!(shown, r#"Floor { sid: "s-1", .. }"#);
    }

    /// A breach that the loop never came to has its entry all the same: handed over when the floor
    /// is dropped, before whatever the session's end asks for next. The loop has no turn between
    /// the act and the drop.
    #[tokio::test]
    async fn a_breach_still_in_the_slot_has_its_entry_before_the_sessions_last() {
        let rig = Rig::make("floor-dropped", true);
        let floor = rig.floor(NEVER, None);
        rig.acted();
        assert!(rig.sink.rows().is_empty(), "control: nobody took it");
        drop(floor);
        let ending = rig.site.ending();
        assert_eq!(ending.waiting(), 1, "asked for by the drop itself");
        bounded(ending.ended()).await;
        assert_eq!(rig.held(), ["frozen"]);
    }

    /// With no runtime left there is no entry: a line says so, and the note stays for the next
    /// start.
    #[test]
    fn a_breach_with_no_runtime_left_is_a_line_and_a_note() {
        let rig = Rig::make("floor-no-runtime", true);
        let floor = rig.floor(NEVER, None);
        rig.acted();
        drop(floor);
        let end = Instant::now() + Duration::from_secs(20);
        while rig.site.note().is_none() {
            assert!(Instant::now() < end, "no note");
            std::thread::sleep(Duration::from_millis(5));
        }
        let note = rig.site.note().unwrap();
        assert!(note.contains(EVENT) && note.contains(DISK_FLOOR), "{note}");
        let lines = rig.site.logged();
        let left = lines.iter().filter(|l| l.contains("entry not written"));
        assert_eq!(left.count(), 1, "{lines:?}");
        assert!(rig.sink.rows().is_empty());
    }

    /// A removal kills through the cgroup only what the floor has ended.
    #[tokio::test]
    async fn a_removal_kills_only_what_the_floor_ended() {
        let rig = Rig::make("floor-grip-above", true);
        let floor = rig.floor(0, None);
        assert!(!floor.grip().kill_condemned());
        assert_eq!(rig.tree.read("cgroup.kill"), "");
        let rig = Rig::make("floor-grip-below", true);
        let floor = rig.floor(NEVER, None);
        bounded(floor.told()).await;
        assert_eq!(rig.tree.read("cgroup.kill"), "", "control: only frozen");
        assert!(floor.grip().kill_condemned());
        assert_eq!(rig.tree.read("cgroup.kill"), "1");
    }

    /// The end of the watch ends the reader, and a judge would take that for a reader that is lost.
    /// So the slot is closed first: while the slot is kept from the end of the watch, the reader
    /// goes on. It holds the stage's account as long as it runs.
    #[test]
    fn the_end_of_the_watch_is_no_breach() {
        let rig = Rig::make("floor-ends", true);
        let gauge = Arc::new(Gauge::of(StageWatch::with_limit(u64::MAX), 0));
        let floor = rig.floor(0, Some(Arc::clone(&gauge)));
        let reads = || Arc::strong_count(&gauge) == 3;
        assert!(reads(), "control: this test, the floor and its reader");
        std::thread::scope(|s| {
            let kept = floor.slot.hold();
            s.spawn(|| floor.close());
            // Less than the reader's own wait, and long for one that is told to end.
            std::thread::sleep(Duration::from_millis(100));
            assert!(reads(), "told to end before the slot was closed");
            drop(kept);
        });
        let end = Instant::now() + Duration::from_secs(20);
        while reads() {
            assert!(Instant::now() < end, "the reader goes on");
            std::thread::sleep(Duration::from_millis(1));
        }
        // Whatever a judge would still do comes well within this.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(rig.tree.read("cgroup.freeze"), "0\n");
        assert_eq!(rig.tree.read("cgroup.kill"), "");
        assert!(rig.sink.rows().is_empty() && rig.site.logged().is_empty());
    }

    /// A reader that a filesystem holds is left behind by its session's stop, counted, and the
    /// session's descriptors stay reserved until it has ended, which is a line then. Control: one
    /// whose filesystem answers has ended at once, and leaves nothing.
    #[tokio::test]
    async fn a_reader_that_hangs_is_left_behind_with_its_sessions_descriptors() {
        let told = "a reader of the free space that its session had left behind has ended";
        for hangs in [false, true] {
            let rig = Rig::make(&format!("floor-reader-{hangs}"), true);
            rig.sessions.reserve("s-1", vec![], 600).unwrap();
            let (looks, looked) = channel();
            let (answer, disk) = channel::<()>();
            let floor = rig.over(move || {
                let _ = looks.send(());
                if hangs {
                    let _ = disk.recv();
                }
                Seen::Enough
            });
            looked.recv_timeout(Duration::from_secs(20)).unwrap();
            let grace = Duration::from_millis(if hangs { 100 } else { 20_000 });
            let ended = floor.end(grace);
            assert_eq!(rig.sessions.threads_left(), 0, "the stop still has it");
            assert_eq!(ended.await, !hangs);
            // Only now: its drop would end the reader too.
            drop(floor);
            rig.sessions.release("s-1");
            assert_eq!(rig.sessions.threads_left(), usize::from(hangs));
            assert_eq!(rig.sessions.reserve("s-2", vec![], 1000).is_err(), hangs);
            assert!(rig.site.logged().is_empty(), "{:?}", rig.site.logged());
            drop(answer);
            if !hangs {
                continue;
            }
            bounded(async {
                while !rig.site.logged().iter().any(|l| l.contains(told)) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
            assert_eq!(rig.sessions.threads_left(), 0);
            rig.sessions.reserve("s-2", vec![], 1000).unwrap();
            assert_eq!(rig.site.logged().len(), 1);
        }
    }

    /// A reader that ends after the limit and before it is let go is not said to be left behind.
    /// Control: one that has not ended by then is.
    #[tokio::test]
    async fn a_reader_that_ends_at_the_limit_is_not_left_behind() {
        for ends in [true, false] {
            let rig = Rig::make(&format!("floor-reader-limit-{ends}"), true);
            let (runs, held) = rig.sessions.thread_of("s-1");
            // Kept: the wait does not hear of the end.
            let (_not_heard, over) = oneshot::channel();
            let said = Arc::new(AtomicBool::new(false));
            let runs = if ends {
                assert_eq!(runs.ended(), None);
                None
            } else {
                Some(runs)
            };
            let reader = Reader { over, said, held };
            assert_eq!(reader.gone(Duration::ZERO).await, ends);
            assert_eq!(rig.sessions.threads_left(), usize::from(!ends));
            drop(runs);
        }
    }

    /// What the reader read with, the watched descriptors, is closed before the session's own are
    /// free, also after a panic in the reader, which is counted no more either.
    #[test]
    fn the_descriptors_are_free_only_once_what_was_read_is_closed() {
        /// Stands for the watched descriptors: says at its drop whether the session's are free.
        struct Open(Arc<Sessions>, Sender<bool>);
        impl Drop for Open {
            fn drop(&mut self) {
                let free = self.0.reserve("s-2", vec![], 1000).is_ok();
                let _ = self.1.send(free);
            }
        }
        for panics in [false, true] {
            let mut rig = Rig::make(&format!("floor-reader-closes-{panics}"), true);
            rig.sessions.reserve("s-1", vec![], 600).unwrap();
            let (answer, disk) = channel::<()>();
            let (tell, told) = channel();
            let open = Open(Arc::clone(&rig.sessions), tell);
            let floor = rig.over(move || {
                let _open = &open;
                let _ = disk.recv();
                assert!(!panics, "a reading that panics");
                Seen::Enough
            });
            drop(floor);
            rig.sessions.release("s-1");
            drop(answer);
            let free = told.recv_timeout(Duration::from_secs(20)).unwrap();
            assert!(!free, "free while it was still open, panics: {panics}");
            let end = Instant::now() + Duration::from_secs(20);
            while rig.sessions.threads_left() > 0 {
                assert!(Instant::now() < end, "still counted, panics: {panics}");
                std::thread::sleep(Duration::from_millis(1));
            }
            rig.sessions.reserve("s-2", vec![], 1000).unwrap();
            assert_eq!(rig.crashes.try_recv().is_ok(), panics);
        }
    }

    /// A floor that is dropped lets go of its reader at once, as a failed launch does.
    #[test]
    fn a_dropped_floor_lets_go_of_its_reader() {
        let rig = Rig::make("floor-reader-dropped", true);
        let (answer, disk) = channel::<()>();
        let floor = rig.over(move || {
            let _ = disk.recv();
            Seen::Enough
        });
        drop(floor);
        assert_eq!(rig.sessions.threads_left(), 1);
        drop(answer);
        let end = Instant::now() + Duration::from_secs(20);
        while rig.sessions.threads_left() > 0 {
            assert!(Instant::now() < end, "it is still counted");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The end of a reader is a line when it was let go before that, and was said to be left behind
    /// or ends more than 1 s later: a launch that failed says nothing of a reader, and one that
    /// ends at once is none.
    #[test]
    fn the_end_of_a_reader_is_told_if_it_was_left_behind() {
        let ms = |ms| Some(Duration::from_millis(ms));
        for (said, left, lines) in [
            (false, None, 0),
            (true, None, 0),
            (false, ms(1000), 0),
            (false, ms(1001), 1),
            (true, ms(1), 1),
        ] {
            let site = Site::make("floor-reader-told");
            let end = ReaderEnd {
                said: Arc::new(AtomicBool::new(said)),
                oplog: site.oplog(),
                sid: "s-1".into(),
            };
            end.tell(left);
            let logged = site.logged();
            assert_eq!(logged.len(), lines, "{said} {left:?}: {logged:?}");
            let after = format!("after_ms=\"{}\"", left.unwrap_or_default().as_millis());
            let whole = |l: &String| l.contains("session=\"s-1\"") && l.contains(&after);
            assert!(logged.iter().all(whole), "{logged:?}");
        }
    }

    /// Above the floor nothing is done, the stage's account hears of the used bytes, and the end
    /// of the watch is no breach.
    #[tokio::test]
    async fn above_the_floor_nothing_is_done() {
        let mut rig = Rig::make("floor-above", true);
        // Nothing is left of the limit, and the state filesystem held one byte at the launch: so
        // the lowest reading is that byte, and the first one is growth.
        let gauge = Arc::new(Gauge::of(StageWatch::with_limit(0), 1));
        let floor = rig.floor(0, Some(gauge));
        bounded(floor.gauge().unwrap().due()).await;
        assert!(!floor.breached());
        drop(floor);
        bounded(rig.site.ending().ended()).await;
        assert_eq!(rig.tree.read("cgroup.freeze"), "0\n");
        assert_eq!(rig.tree.read("cgroup.kill"), "");
        assert!(rig.sink.rows().is_empty());
        assert!(rig.site.logged().is_empty());
        assert!(rig.crashes.try_recv().is_err());
    }

    /// The entry names the filesystem and its figures, or why there is no reading, and always
    /// what was done to the container.
    #[test]
    fn the_entry_says_why_and_what_was_done() {
        let of = |why| {
            let v = entry("s-1", &Breach::held_as(why, Held::Killed)).resolved(&Redactor::new([]));
            assert_eq!(v["reason"], "disk-floor", "{v}");
            assert_eq!(v["resource"], "disk", "{v}");
            assert_eq!(v["role"], "workspace", "{v}");
            assert_eq!(v["held"], "killed", "{v}");
            v
        };
        let v = of(Why::Below {
            filesystem: "state".into(),
            free: 1,
            floor: 2,
        });
        assert_eq!(
            (&v["filesystem"], &v["free"], &v["floor"]),
            (&json!("state"), &json!(1), &json!(2))
        );
        assert!(v.get("detail").is_none(), "{v}");
        let v = of(Why::Unread("state: no".into()));
        assert_eq!(v["detail"], "state: no", "{v}");
        assert!(v.get("filesystem").is_none(), "{v}");
    }
}
