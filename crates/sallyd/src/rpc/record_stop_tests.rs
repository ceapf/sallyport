//! The entries of a session's stop, through the session's own recorder and writer, when the log
//! answers and when it hangs. In real time: a paused clock does not move while a write is held.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};

use sally_core::audit::Actor;

use super::*;
use crate::rpc::testkit::{Sink, recorder};
use crate::sandbox::limit_kit::{Site, bounded};
use crate::tools::ops::STOP_DRAIN;

/// What a stop may take beside its limit of 1 s, on a loaded machine too. Both together stay
/// under [`STOP_DRAIN`], which a seal that does not draw on the limit takes.
const SLACK: Duration = Duration::from_secs(3);
const LIMIT: Duration = Duration::from_secs(1);
/// The seal's wait for writes in flight.
const DRAIN: Duration = Duration::from_millis(50);

/// The recorder of session `s-1`, whose stop has the limit of `site`.
fn limited(site: &Site) -> (Arc<Sink>, Recorder) {
    let (sink, rec) = recorder("s-1");
    (sink, rec.ending_in(site.ending()).logging(site.oplog()))
}

fn note(rec: &Recorder, event: &str) -> NewEntry {
    rec.entry(Actor::Sallyd, event, None)
}

/// A log that answers: each entry's outcome is heard, and nothing says that a stop went on.
#[tokio::test]
async fn a_stop_hears_of_an_entry_that_ends_in_time() {
    let site = Site::make("record-in-time");
    let (sink, rec) = limited(&site);
    assert!(rec.append_stop(note(&rec, "session.timeout")).await);
    sink.set_failing(true);
    assert!(!rec.append_stop(note(&rec, "session.crash")).await);
    sink.set_failing(false);
    assert!(rec.seal(note(&rec, "session.stop"), DRAIN).await.written);
    assert!(!rec.append_stop(note(&rec, "approval.withdraw")).await);
    assert_eq!(sink.events(), ["session.timeout", "session.stop"]);
    let lines = site.logged();
    assert_eq!((site.note(), lines.len()), (None, 1), "{lines:?}");
    assert!(lines[0].contains("entry refused after session.stop"));
}

/// The log hangs: a stop's entries and its last one take the limit together and no longer, and
/// all of them are written once it answers, in the order they were asked for. The note names the
/// first, and the stop's reason, and is gone with the last.
#[tokio::test]
async fn a_stop_and_its_seal_go_on_while_the_log_hangs() {
    let site = Site::make("record-goes-on");
    let (sink, rec) = limited(&site);
    rec.ends_for("timeout");
    let held = sink.held();
    let began = Instant::now();
    assert!(rec.append_stop(note(&rec, "session.timeout")).await);
    assert!(rec.append_stop(note(&rec, "approval.withdraw")).await);
    let sealed = rec.seal(note(&rec, "session.stop"), DRAIN).await;
    let took = began.elapsed();
    assert!(took < LIMIT + DRAIN + SLACK, "{took:?}");
    let on_its_way = Sealed {
        written: true,
        late: 2,
    };
    assert_eq!(sealed, on_its_way);
    assert!(sink.events().is_empty(), "control: the log still hangs");
    let left = site.noted().await;
    assert!(
        left.contains("session.timeout") && left.contains(r#""reason":"timeout""#),
        "{left}"
    );
    drop(held);
    site.ending().ended().await;
    assert_eq!(
        sink.events(),
        ["session.timeout", "approval.withdraw", "session.stop"]
    );
    assert_eq!(site.note(), None);
    assert!(!rec.append(note(&rec, "tool.result")).await, "sealed");
    assert_eq!(sink.events().len(), 3);
}

/// The seal with the bound a session's stop gives it, [`STOP_DRAIN`]: how long all of it took
/// since `began`, and what it said. Bounded, so that a seal that waits for ever is a failure.
async fn sealed_since(began: Instant, rec: &Recorder) -> (Duration, Sealed) {
    let sealed = bounded(rec.seal(note(rec, "session.stop"), STOP_DRAIN)).await;
    (began.elapsed(), sealed)
}

/// An entry the stop went on without still counts as in flight, and the seal's drain waits for it
/// no longer than the stop's limit lets it: with that used up, not at all.
#[tokio::test]
async fn the_seals_drain_waits_for_no_entry_the_stop_has_left() {
    let site = Site::make("record-drain-left");
    let (sink, rec) = limited(&site);
    let held = sink.held();
    let began = Instant::now();
    assert!(bounded(rec.append_stop(note(&rec, "session.timeout"))).await);
    let (took, sealed) = sealed_since(began, &rec).await;
    assert!(took < LIMIT + SLACK, "{took:?}");
    let on_its_way = Sealed {
        written: true,
        late: 1,
    };
    assert_eq!(sealed, on_its_way);
    assert!(sink.events().is_empty(), "control: the log still hangs");
    drop(held);
    site.ending().ended().await;
    assert_eq!(sink.events(), ["session.timeout", "session.stop"]);
}

/// The same for an entry that is no stop's and hangs in the log: the drain takes what is left of
/// the limit. The entry is written before the last one all the same.
#[tokio::test]
async fn the_seals_drain_waits_for_a_hung_write_within_the_limit() {
    let site = Site::make("record-drain-hung");
    let (sink, rec) = limited(&site);
    let held = sink.held();
    let write = in_the_log(&sink, &rec).await;
    let (took, sealed) = sealed_since(Instant::now(), &rec).await;
    assert!(took < LIMIT + SLACK, "{took:?}");
    let on_its_way = Sealed {
        written: true,
        late: 1,
    };
    assert_eq!(sealed, on_its_way);
    assert!(sink.events().is_empty(), "control: the log still hangs");
    drop(held);
    assert!(bounded(write).await.unwrap());
    site.ending().ended().await;
    assert_eq!(sink.events(), ["approval.decide", "session.stop"]);
}

/// Control: a write that is slow, not hung, is waited for.
#[tokio::test]
async fn the_seals_drain_waits_for_a_slow_write() {
    let site = Site::make("record-drain-slow");
    let (sink, rec) = limited(&site);
    let held = sink.held();
    let write = in_the_log(&sink, &rec).await;
    let slow = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(held);
    };
    let ((), (_, sealed)) = tokio::join!(slow, sealed_since(Instant::now(), &rec));
    let heard = Sealed {
        written: true,
        late: 0,
    };
    assert_eq!(sealed, heard);
    assert!(bounded(write).await.unwrap());
    assert_eq!(sink.events(), ["approval.decide", "session.stop"]);
    assert_eq!(site.note(), None, "nothing went on");
}

/// A plain entry of `rec` that has reached the held `sink`.
async fn in_the_log(sink: &Arc<Sink>, rec: &Recorder) -> tokio::task::JoinHandle<bool> {
    let (rec, entry) = (rec.clone(), note(rec, "approval.decide"));
    let write = tokio::spawn(async move { rec.append(entry).await });
    bounded(async {
        while sink.waiting.load(SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    write
}

/// The log refuses, after the stop went on, what the stop took to be on its way: a line for each,
/// the last entry's too, and the note stays for the next start. The handle is closed all the same.
#[tokio::test]
async fn a_late_refusal_is_a_line_and_the_note_stays() {
    let site = Site::make("record-late-refusal");
    let (sink, rec) = limited(&site);
    let held = sink.held();
    assert!(rec.append_stop(note(&rec, "session.crash")).await);
    assert!(rec.seal(note(&rec, "session.stop"), DRAIN).await.written);
    let refused = || {
        let lines = site.logged().into_iter();
        lines
            .filter(|l| l.contains("late audit entry not written"))
            .collect::<Vec<_>>()
    };
    assert!(refused().is_empty(), "control: nothing is refused yet");
    sink.set_failing(true);
    drop(held);
    site.ending().ended().await;
    let lines = refused();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("session.crash") && lines[1].contains("session.stop"));
    assert!(site.noted().await.contains("session.crash"));
    sink.set_failing(false);
    assert!(!rec.append(note(&rec, "tool.run")).await);
    assert!(sink.events().is_empty());
}

/// The time is the stop's alone: an entry that is no stop's waits for a log that hangs as long as
/// it does, also once the stop has used its time up.
#[tokio::test]
async fn an_entry_that_is_not_the_stops_waits() {
    let site = Site::make("record-waits");
    let (sink, rec) = limited(&site);
    let held = sink.held();
    let mut waits = std::pin::pin!(rec.append_ending(note(&rec, "approval.withdraw")));
    let more = tokio::time::timeout(LIMIT + Duration::from_millis(200), &mut waits);
    assert!(more.await.is_err());
    assert_eq!(site.note(), None, "nothing went on");
    assert!(rec.append_stop(note(&rec, "session.timeout")).await);
    assert!(tokio::time::timeout(DRAIN, &mut waits).await.is_err());
    drop(held);
    assert!(waits.await);
    site.ending().ended().await;
    assert_eq!(sink.events(), ["approval.withdraw", "session.timeout"]);
}

/// `session.stop` with arguments, as a session's supervisor asks for it.
fn stop(rec: &Recorder) -> NewEntry {
    note(rec, "session.stop").args(serde_json::json!({"reason": "request", "in_flight": 2}))
}

/// A last entry that the log refused is tried once more when it is asked for, with the arguments
/// it had, and is written once however often that is asked. The handle stays closed throughout.
#[tokio::test]
async fn a_refused_last_entry_is_written_when_it_is_tried_again() {
    let (sink, rec) = recorder("s-1");
    sink.set_failing(true);
    assert!(!rec.seal(stop(&rec), DRAIN).await.written);
    sink.set_failing(false);
    assert!(!rec.append(note(&rec, "tool.result")).await, "sealed");
    assert!(!rec.seal(stop(&rec), DRAIN).await.written, "sealed once");
    assert!(sink.events().is_empty(), "control: refused");
    rec.last_again().await;
    rec.clone().last_again().await;
    assert_eq!(sink.events(), ["session.stop"]);
    let args = sink.last("session.stop");
    assert_eq!(
        args,
        serde_json::json!({"reason": "request", "in_flight": 2})
    );
    assert!(!rec.append(note(&rec, "tool.result")).await, "sealed");
    assert_eq!(sink.events().len(), 1);
}

/// One more try and no third, also when the log refuses that one too.
#[tokio::test]
async fn a_last_entry_refused_twice_is_not_tried_a_third_time() {
    let (sink, rec) = recorder("s-1");
    sink.fail_next.store(2, SeqCst);
    assert!(!rec.seal(stop(&rec), DRAIN).await.written);
    rec.last_again().await;
    assert_eq!(sink.fail_next.load(SeqCst), 0, "control: tried twice");
    rec.last_again().await;
    assert!(sink.events().is_empty());
}

/// Without a seal there is nothing to try again, and the handle stays open.
#[tokio::test]
async fn nothing_is_tried_again_before_the_seal() {
    let (sink, rec) = recorder("s-1");
    rec.last_again().await;
    assert!(rec.append(note(&rec, "tool.run")).await);
    assert!(rec.seal(stop(&rec), DRAIN).await.written);
    rec.last_again().await;
    assert_eq!(sink.events(), ["tool.run", "session.stop"]);
}

/// A last entry that the stop went on without: the second try waits for what became of it. One the
/// log then takes is not written again, one it then refuses is.
#[tokio::test]
async fn a_late_last_entry_is_tried_again_only_if_it_was_refused() {
    for refused in [false, true] {
        let site = Site::make("record-again-late");
        let (sink, rec) = limited(&site);
        let held = sink.held();
        assert!(rec.seal(stop(&rec), DRAIN).await.written, "on its way");
        // Refuses the append that waits now, and none after it.
        sink.fail_at.store(usize::from(refused), SeqCst);
        let mut again = std::pin::pin!(rec.last_again());
        assert!(tokio::time::timeout(DRAIN, &mut again).await.is_err());
        assert!(sink.events().is_empty(), "control: the log still hangs");
        drop(held);
        bounded(again).await;
        assert_eq!(sink.events(), ["session.stop"], "refused: {refused}");
        let lines = site.logged().into_iter();
        let late = lines.filter(|l| l.contains("late audit entry not written"));
        assert_eq!(late.count(), usize::from(refused));
    }
}

/// The second try takes its place in the session's one writer: while the first has not even begun,
/// behind an entry that somebody else handed over, it waits, and then finds that one refused.
#[tokio::test]
async fn a_second_try_waits_for_the_first_ones_turn() {
    let site = Site::make("record-again-turn");
    let (sink, rec) = limited(&site);
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let before = site.ending().hand(move || {
        let _ = wait.recv();
    });
    sink.fail_at.store(1, SeqCst);
    assert!(rec.seal(stop(&rec), DRAIN).await.written, "on its way");
    let mut again = std::pin::pin!(rec.last_again());
    assert!(tokio::time::timeout(DRAIN, &mut again).await.is_err());
    drop(go);
    bounded(again).await;
    assert!(before.await.is_ok());
    assert_eq!(sink.events(), ["session.stop"]);
}

/// Refuses its first entry and keeps the next.
#[derive(Default)]
struct Keeps(std::sync::atomic::AtomicUsize, Mutex<Option<NewEntry>>);

impl AuditSink for Keeps {
    fn append(&self, e: NewEntry, _: AuditLevel) -> Result<(), sally_core::audit::AuditError> {
        if self.0.fetch_add(1, SeqCst) == 0 {
            return Err(sally_core::audit::AuditError::InvalidEntry("fake failure"));
        }
        *self.1.lock().unwrap() = Some(e);
        Ok(())
    }
}

/// An entry that the stop went on without says that it is late at its second try too. Control: one
/// that the stop still waited for when it was refused does not.
#[test]
fn a_late_last_entry_says_so_at_its_second_try() {
    for (wait, late) in [(Wait::left(), true), (Wait::begin(), false)] {
        let (log, seal) = (Keeps::default(), Seal::new());
        let last = NewEntry::new(Actor::Sallyd, "session.stop").waited_for(&wait);
        assert!(!seal.last(&log, last, AuditLevel::Full));
        seal.again(&log, AuditLevel::Full);
        let line = crate::written::written(log.1.lock().unwrap().take().unwrap());
        assert_eq!(line["args"].get("late").is_some(), late, "{line}");
        assert_eq!(line["args"].get("waited_ms").is_some(), late, "{line}");
    }
}

/// A log of which nobody knows whether it has the entry (its write panicked), and one that has it
/// but could not say that it is late.
struct Unsure {
    panics: bool,
    asked: std::sync::atomic::AtomicUsize,
}

impl AuditSink for Unsure {
    fn append(&self, _: NewEntry, _: AuditLevel) -> Result<(), sally_core::audit::AuditError> {
        use sally_core::audit::AuditError;
        self.asked.fetch_add(1, SeqCst);
        assert!(!self.panics, "a write that panics");
        Err(AuditError::LateUnsaid {
            seq: 1,
            source: Box::new(AuditError::InvalidEntry("fake failure")),
        })
    }
}

/// An entry that is in the log, or may be, is not written a second time.
#[tokio::test]
async fn a_last_entry_that_may_be_in_the_log_is_not_tried_again() {
    for panics in [false, true] {
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let log = Arc::new(Unsure { panics, asked });
        let key = ContentKey::repeated(1);
        let rec = Recorder::of_session(log.clone(), "s-1".into(), key, AuditLevel::Full);
        assert_eq!(rec.seal(stop(&rec), DRAIN).await.written, !panics);
        assert!(!rec.seal(stop(&rec), DRAIN).await.written, "sealed once");
        rec.last_again().await;
        assert_eq!(log.asked.load(SeqCst), 1, "panics: {panics}");
    }
}
