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
