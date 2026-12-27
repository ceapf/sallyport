//! A stop's wait for its entries, through the writer that uses the limit. In real time: a paused
//! clock does not move while a blocking write is held.

use std::io::Write;
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use sally_core::audit::Wait;

use super::super::ending::{Ending, Endings, Heard, Stand};
use super::super::unwaited::tests::Folder;
use super::*;

/// The writers of sessions whose notes and operational log are the test's own.
pub(crate) struct Site {
    folder: Folder,
    lines: Lines,
    oplog: Oplog,
    pub(crate) endings: Endings,
}

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Site {
    pub(crate) fn make(name: &str) -> Self {
        let (folder, notes) = Folder::notes(name);
        let lines = Lines::default();
        let oplog = Oplog::new(lines.clone());
        let endings = Endings::with(notes, oplog.clone());
        Self {
            folder,
            lines,
            oplog,
            endings,
        }
    }

    /// The writer of session `s-1`.
    pub(crate) fn ending(&self) -> Ending {
        self.endings.of("s-1")
    }

    /// The note of session `s-1`.
    pub(crate) fn note(&self) -> Option<String> {
        self.folder.note()
    }

    /// The same, once it is there: on a loaded machine that takes longer than a stop waits for it.
    pub(crate) async fn noted(&self) -> String {
        for _ in 0..1000 {
            if let Some(note) = self.note() {
                return note;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("no note");
    }

    /// The operational log of the writers.
    pub(crate) fn oplog(&self) -> Oplog {
        self.oplog.clone()
    }

    /// The lines of the operational log so far.
    pub(crate) fn logged(&self) -> Vec<String> {
        assert!(self.oplog.flush(Duration::from_secs(5)));
        let text = String::from_utf8(self.lines.0.lock().unwrap().clone()).unwrap();
        text.lines().map(str::to_owned).collect()
    }

    /// Those lines without the one of a note that was made too late for the stop to know.
    fn went_on(&self) -> Vec<String> {
        let mut lines = self.logged();
        lines.retain(|l| !l.contains("took too long"));
        lines
    }
}

/// `what`, which a stop without its limit would never end: a failure then, not a hang.
pub(crate) async fn bounded<F: Future>(what: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), what)
        .await
        .expect("a stop that goes on")
}

/// A write that waits until the sender is used or dropped, then returns `written`.
fn held(written: bool) -> (mpsc::Sender<()>, impl FnOnce(&Wait) -> bool + Send) {
    let (go, wait) = mpsc::channel();
    (go, move |_: &Wait| {
        let _ = wait.recv();
        written
    })
}

/// Hands `write` over as a stop's `event`; what was heard, and after how long. `told` gets what
/// nobody waited for.
async fn stop<W: FnOnce(&Wait) -> bool + Send + 'static>(
    ending: &Ending,
    event: &str,
    write: W,
    told: &mpsc::Sender<Result<bool, String>>,
) -> (Heard<bool>, Duration) {
    let (began, told) = (Instant::now(), told.clone());
    let unheard = move |got| told.send(got).unwrap();
    let heard = bounded(ending.entrust(event, write, |w| *w, unheard).within()).await;
    (heard, began.elapsed())
}

/// Less than the time a stop has for its entries: what takes no longer had none of it anew.
const SOON: Duration = Duration::from_millis(800);
/// Room for a loaded machine beside the whole of that time: a stop without a limit hangs.
const ROOM: Duration = Duration::from_secs(5);

/// An entry that is written, or refused, in time is heard, and leaves neither a line nor a note.
#[tokio::test]
async fn an_entry_that_ends_in_time_is_heard() {
    let site = Site::make("in-time");
    let (told, unheard) = mpsc::channel();
    for written in [true, false] {
        let (heard, _) = stop(&site.ending(), "sandbox.stop", move |_| written, &told).await;
        assert!(
            matches!(heard, Heard::Ended(Ok(w)) if w == written),
            "{heard:?}"
        );
    }
    let (heard, _) = stop(&site.ending(), "sandbox.stop", |_| panic!("x"), &told).await;
    assert!(matches!(heard, Heard::Ended(Err(_))), "{heard:?}");
    assert!(unheard.try_recv().is_err());
    assert_eq!((site.note(), site.logged().len()), (None, 0));
}

/// The log hangs: the first entry is waited for, the second, asked for with nothing left, is not.
/// Both are written once it answers, in their order. The operational log has one line, the note
/// names the first entry and the reason, and goes with the last.
#[tokio::test]
async fn a_stop_goes_on_after_the_limit_and_its_entries_are_still_written() {
    let site = Site::make("goes-on");
    let ending = site.ending();
    ending.because("disk-floor");
    ending.because("relay-lost");
    let (told, unheard) = mpsc::channel();
    let (go, first) = held(true);
    let (heard, took) = stop(&ending, "session.resource_limit", first, &told).await;
    assert!(
        matches!(&heard, Heard::Left(e) if !e.refused()),
        "{heard:?}"
    );
    let all = ENTRIES_WAIT - NOTE_WAIT;
    assert!(took >= all && took < all + ROOM, "{took:?}");
    let note = site.noted().await;
    assert!(
        note.contains("session.resource_limit") && note.contains("disk-floor"),
        "{note}"
    );
    let (order, wrote) = mpsc::channel();
    let second = move |_: &Wait| order.send("second").is_ok();
    let (heard, took) = stop(&ending, "sandbox.stop", second, &told).await;
    assert!(matches!(heard, Heard::Left(_)), "{heard:?}");
    assert!(took < SOON, "{took:?}");
    assert_eq!(site.note().unwrap(), note, "it names the first");
    assert!(wrote.try_recv().is_err(), "it waits for its turn");
    go.send(()).unwrap();
    ending.ended().await;
    assert_eq!(wrote.try_recv().unwrap(), "second");
    assert_eq!(unheard.try_iter().collect::<Vec<_>>(), [Ok(true), Ok(true)]);
    assert_eq!(site.note(), None);
    let lines = site.went_on();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("did not wait") && lines[0].contains("session.resource_limit"),
        "{lines:?}"
    );
    // The time is not given back: another hang is not waited for.
    let (go, third) = held(true);
    let (heard, took) = stop(&ending, "sandbox.stop_failed", third, &told).await;
    assert!(matches!(heard, Heard::Left(_)) && took < SOON, "{took:?}");
    drop(go);
}

/// A late entry that the log refuses is told, may be tried again, and keeps the note.
#[tokio::test]
async fn a_late_entry_that_is_refused_is_told_and_keeps_the_note() {
    let site = Site::make("late-refused");
    let ending = site.ending();
    let (told, unheard) = mpsc::channel();
    let (go, write) = held(false);
    let (heard, _) = stop(&ending, "session.stop", write, &told).await;
    let Heard::Left(entry) = heard else {
        panic!("{heard:?}");
    };
    let stand = Stand::Handed(entry);
    assert!(!stand.is_due(), "it is on its way");
    drop(go);
    ending.ended().await;
    assert_eq!(unheard.try_recv().unwrap(), Ok(false));
    assert!(stand.is_due());
    assert!(site.noted().await.contains("unheld"), "nobody said why");
}

/// A lock held across an entry draws on the same time.
#[tokio::test]
async fn a_lock_and_an_entry_share_the_time() {
    let site = Site::make("lock");
    let ending = site.ending();
    let lock = tokio::sync::Mutex::new(());
    assert!(ending.within(lock.lock()).await.is_some());
    let kept = lock.lock().await;
    let began = Instant::now();
    assert!(ending.within(lock.lock()).await.is_none());
    assert!(began.elapsed() >= ENTRIES_WAIT - NOTE_WAIT);
    let (told, _unheard) = mpsc::channel();
    let (go, write) = held(true);
    let (heard, took) = stop(&ending, "infer.unload", write, &told).await;
    assert!(matches!(heard, Heard::Left(_)) && took < SOON, "{took:?}");
    drop((kept, go));
    assert!(ending.within(lock.lock()).await.is_some(), "a free one");
    // Another session's time is its own.
    let other = site.endings.of("s-2");
    let (heard, _) = stop(&other, "session.stop", |_| true, &told).await;
    assert!(matches!(heard, Heard::Ended(Ok(true))), "{heard:?}");
}

/// An observer's entry that a stop finds on its way is waited for like one of its own, and left
/// like one, while the observer still hears how it ended.
#[tokio::test]
async fn a_stop_waits_for_an_entry_of_somebody_else() {
    let site = Site::make("others");
    let ending = site.ending();
    let in_time = ending.entrust("infer.unload", |_: &Wait| true, |w| *w, |_| ());
    ending.wait_for(&in_time.entry(), "infer.unload").await;
    assert_eq!(site.note(), None);
    let (go, write) = held(false);
    let observers = ending.entrust("infer.unload", write, |w| *w, |_| ());
    let entry = observers.entry();
    let began = Instant::now();
    bounded(ending.wait_for(&entry, "infer.unload")).await;
    assert!(began.elapsed() < ENTRIES_WAIT + ROOM);
    assert!(site.noted().await.contains("infer.unload"));
    go.send(()).unwrap();
    assert_eq!(observers.ended().await, Ok(false));
    assert!(entry.refused());
    assert_eq!(site.went_on().len(), 1);
}

/// An entry that one part of the stop has gone on without is not waited for by another, and
/// counts once: the note goes when it is written.
#[tokio::test]
async fn an_entry_that_was_left_is_not_waited_for_again() {
    let site = Site::make("left-twice");
    let ending = site.ending();
    let (go, write) = held(true);
    let handed = ending.entrust("infer.unload", write, |w| *w, |_| ());
    let entry = handed.entry();
    bounded(ending.wait_for(&entry, "infer.unload")).await;
    site.noted().await;
    let began = Instant::now();
    let heard = bounded(handed.within()).await;
    assert!(matches!(heard, Heard::Left(_)), "{heard:?}");
    bounded(ending.wait_for(&entry, "infer.unload")).await;
    assert!(began.elapsed() < SOON);
    go.send(()).unwrap();
    ending.ended().await;
    assert_eq!(site.note(), None);
    assert_eq!(site.went_on().len(), 1);
}

/// A note that cannot be made holds nothing back, and is one line however many entries follow.
#[tokio::test]
async fn a_note_that_cannot_be_made_is_a_line() {
    let site = Site::make("no-note");
    std::fs::remove_dir(site.folder.path()).unwrap();
    let ending = site.ending();
    let (told, _unheard) = mpsc::channel();
    let (go, write) = held(true);
    let (heard, took) = stop(&ending, "session.stop", write, &told).await;
    assert!(matches!(heard, Heard::Left(_)), "{heard:?}");
    assert!(took < ENTRIES_WAIT + ROOM, "{took:?}");
    let _ = stop(&ending, "sandbox.stop", |_| true, &told).await;
    drop(go);
    ending.ended().await;
    let lines = site.logged();
    let not_made = lines.iter().filter(|l| l.contains("is not confirmed"));
    let not_made: Vec<&String> = not_made.collect();
    assert_eq!((lines.len(), not_made.len()), (2, 1), "{lines:?}");
    // Said at once, not when the next entry finds that there is no note.
    assert!(not_made[0].contains("session.stop"), "{lines:?}");
}

/// An act before its entry has a note at once, with its own reason, and none once the entry is
/// written. One that cannot be made is a line.
#[tokio::test]
async fn an_act_leaves_its_note_until_its_entry_is_written() {
    let site = Site::make("owed");
    let ending = site.ending();
    ending.owe("session.resource_limit", "disk-floor");
    let note = site.note().unwrap();
    assert!(
        note.contains("session.resource_limit") && note.contains("disk-floor"),
        "{note}"
    );
    ending.paid(true);
    assert_eq!((site.note(), site.logged().len()), (None, 0));
    let site = Site::make("owed-no-folder");
    std::fs::remove_dir(site.folder.path()).unwrap();
    site.ending().owe("session.resource_limit", "disk-floor");
    let lines = site.logged();
    assert!(
        lines.len() == 1 && lines[0].contains("is not confirmed"),
        "{lines:?}"
    );
}

/// A note that cannot be removed once its entry is written is a line, since the next start then
/// writes an entry too many. Here a folder stands in the note's place. Control: the test above, in
/// which the note goes and no line is written.
#[tokio::test]
async fn a_note_that_cannot_be_removed_is_a_line() {
    let site = Site::make("kept");
    let ending = site.ending();
    ending.owe("session.resource_limit", "disk-floor");
    let note = site.folder.path().join("s-1");
    std::fs::remove_file(&note).unwrap();
    std::fs::create_dir(&note).unwrap();
    ending.paid(true);
    let lines = site.logged();
    assert!(
        lines.len() == 1 && lines[0].contains("was not removed") && lines[0].contains("s-1"),
        "{lines:?}"
    );
}

/// A writer without a launcher has no limit: it waits as long as the entry takes.
#[tokio::test]
async fn a_writer_without_a_limit_waits() {
    let ending = Ending::default();
    let (told, unheard) = mpsc::channel();
    let (go, write) = held(true);
    let mut waits = std::pin::pin!(stop(&ending, "session.stop", write, &told));
    let more = ENTRIES_WAIT + Duration::from_millis(200);
    assert!(tokio::time::timeout(more, &mut waits).await.is_err());
    go.send(()).unwrap();
    assert!(matches!(waits.await.0, Heard::Ended(Ok(true))));
    assert!(unheard.try_recv().is_err());
    assert!(ending.within(std::future::ready(())).await.is_some());
}
