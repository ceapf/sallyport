//! A session's running floor: starts the two threads of `floor.rs` and turns a breach into its
//! `session.resource_limit` entry.
//!
//! It runs from before `podman start` until the container is confirmed gone: a launch holds it
//! while it can still fail, the watchdog from then on. The entry is handed to the session's writer
//! (`ending.rs`) by whoever takes the breach out of the slot, in the same moment: the watchdog's
//! floor task, a failed launch, the task of [`Floor::keep`], or [`Floor::close`]. So a breach has
//! its entry whatever became of the task that waited for it.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use sally_core::audit::NewEntry;
use sally_core::manifest::AuditLevel;
use serde_json::json;

use super::disk::{DiskFloor, Watched};
use super::ending::Ending;
use super::entries::resource_limit_entry;
use super::floor::{
    Breach, Held, Seen, Slot, TIMES, Tell, Why, judge, look, read_on, without_a_judge,
};
use super::freezer::{Freezer, Hold};
use super::gauge::Gauge;
use super::launch::{Handed, LaunchError, Scribe};
use crate::daemon::crash::CrashReporter;
use crate::oplog::Oplog;

/// Why the floor ends a session (`session.resource_limit`).
pub(super) const DISK_FLOOR: &str = "disk-floor";
const EVENT: &str = "session.resource_limit";
/// How long a failed launch waits for the judge to say what it did: well over the time it has.
const ACT_WAIT: Duration = Duration::from_secs(1);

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

/// The floor of one session. Dropped, it is closed.
pub(super) struct Floor {
    slot: Arc<Slot>,
    grip: Grip,
    gauge: Option<Arc<Gauge>>,
    /// Ends the reader.
    stop: Sender<()>,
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
    /// watchdog's.
    ///
    /// # Errors
    /// [`LaunchError::Internal`] when a thread cannot be started; none is left then.
    pub(super) fn start(
        scribe: Scribe,
        of: Floored,
        (watched, floor): (Vec<Watched>, DiskFloor),
        gauge: Option<Arc<Gauge>>,
        freezer: Freezer,
        crash: &CrashReporter,
    ) -> Result<Self, LaunchError> {
        let (slot, freezer) = (Arc::new(Slot::default()), Arc::new(freezer));
        let (seen, readings) = channel();
        let (stop, stopped) = channel();
        // The reader first: it ends by itself when there is no judge to hear it.
        let (stage, report) = (gauge.clone(), crash.clone());
        thread("floor-read", move || {
            let used = |bytes| {
                if let Some(stage) = &stage {
                    stage.note_used(bytes);
                }
            };
            let read = || look(&watched, &floor, Watched::space, used);
            reader(read, seen, &stopped, &report);
        })?;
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
            scribe,
            of,
        })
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
            }
        }

        /// Starts it with a floor of `min_bytes`.
        fn floor(&self, min_bytes: u64, gauge: Option<Arc<Gauge>>) -> Floor {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
            let watched = watch(dir, gauge.is_some(), &[], dir).unwrap();
            let floor = DiskFloor {
                min_bytes,
                percent: 0,
            };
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
            Floor::start(scribe, of, (watched, floor), gauge, freezer, &self.report).unwrap()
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
        for part in ["killed again", "s-1", "failed", "40"] {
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
