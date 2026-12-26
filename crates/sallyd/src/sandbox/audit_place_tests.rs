//! A session's place on the blocking pool (RT-AUD-06), on the daemon's own runtime. Each wait is
//! bounded, so work that gets no thread fails the test and does not hang it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sally_core::audit::{Actor, AuditError, Redactor};
use serde_json::json;

use super::*;
use crate::daemon::{MAX_BLOCKING_THREADS, runtime};
use crate::egress::net::MAX_LOOKUPS;
use crate::sandbox::budget::MAX_LIVE_SESSIONS;

/// How long a step may take on a busy machine before the test fails.
const LONG: Duration = Duration::from_secs(20);

/// An audit log at which the entries of session `held` wait until the test lets them through.
#[derive(Default)]
pub(crate) struct HoldsOne {
    gate: Mutex<()>,
    marks: Mutex<Vec<u64>>,
}

impl AuditSink for HoldsOne {
    fn append(&self, entry: NewEntry, _: AuditLevel) -> Result<(), AuditError> {
        if entry.session_value() == Some("held") {
            drop(self.gate.lock().unwrap());
        }
        let args = entry.resolved(&Redactor::default());
        let mark = args
            .get("mark")
            .and_then(serde_json::Value::as_u64)
            .unwrap();
        self.marks.lock().unwrap().push(mark);
        Ok(())
    }
}

/// An entry of `session` with the number `mark`.
fn marked(session: &str, mark: usize) -> NewEntry {
    let entry = NewEntry::new(Actor::Sallyd, "tool.run").session(session);
    entry.args(json!({ "mark": mark }))
}

/// RT-AUD-06's part on the threads, for a session's appends through `append`: with more of them
/// waiting at the log than the daemon's runtime has threads, another session's entry is written
/// and plain work runs. The session's own are all written afterwards, in the order they came.
pub(crate) fn leaves_the_pool_free<A, F>(append: impl Fn(Arc<HoldsOne>) -> A)
where
    A: Fn(NewEntry) -> F,
    F: Future<Output = bool> + Send + 'static,
{
    let log = Arc::new(HoldsOne::default());
    let append = append(Arc::clone(&log));
    let count = MAX_BLOCKING_THREADS + 88;
    let rt = runtime().unwrap();
    let held = log.gate.lock().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let waiting: Vec<_> = {
        let _in = rt.enter();
        let asks = |i| {
            let (append, asked) = (append(marked("held", i)), Arc::clone(&asked));
            async move {
                asked.fetch_add(1, Ordering::SeqCst);
                append.await
            }
        };
        (0..count).map(|i| tokio::spawn(asks(i))).collect()
    };
    let got = rt.block_on(async {
        // Each of them is asked for before the other session's entry is.
        while asked.load(Ordering::SeqCst) < count {
            tokio::task::yield_now().await;
        }
        let other = PlacedLog::over(Arc::clone(&log) as Arc<dyn AuditSink>, &Place::default());
        let other = other.append(marked("other", count), AuditLevel::Full);
        let plain = tokio::task::spawn_blocking(|| ());
        tokio::time::timeout(LONG, async { (other.await, plain.await.is_ok()) }).await
    });
    let first = log.marks.lock().unwrap().clone();
    drop(held);
    assert_eq!(got.ok(), Some((true, true)), "no thread was left");
    assert_eq!(first, [count as u64]);
    let written = rt.block_on(async {
        let mut written = 0;
        for w in waiting {
            written += usize::from(tokio::time::timeout(LONG, w).await.unwrap().unwrap());
        }
        written
    });
    assert_eq!(written, count);
    let marks = log.marks.lock().unwrap();
    let own = marks.iter().skip(1).copied();
    let moved = own.zip(0..).find(|(mark, place)| mark != place);
    assert_eq!(
        (marks.len(), moved),
        (count + 1, None),
        "(entry, its place)"
    );
}

/// Every session's proxy and recorder waiting at once, a thread each
/// (`work_that_waits_for_its_place_holds_no_thread`), with every lookup, take less than half of
/// the pool.
#[test]
fn the_places_of_every_session_leave_most_of_the_pool_free() {
    const { assert!(2 * MAX_LIVE_SESSIONS + MAX_LOOKUPS <= MAX_BLOCKING_THREADS / 2) };
}

/// More work than the pool has threads waits in one place: it holds one thread, plain work beside
/// it runs, and it ends in the order it came.
#[test]
fn work_that_waits_for_its_place_holds_no_thread() {
    let (place, order) = (Place::default(), Arc::new(Mutex::new(vec![])));
    let (running, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let gate = Arc::new(Mutex::new(()));
    let count = MAX_BLOCKING_THREADS + 88;
    let rt = runtime().unwrap();
    let held = gate.lock().unwrap();
    let work: Vec<_> = rt.block_on(async {
        (0..count)
            .map(|i| {
                let (gate, order) = (Arc::clone(&gate), Arc::clone(&order));
                let (running, most) = (Arc::clone(&running), Arc::clone(&most));
                place.run(move || {
                    most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    drop(gate.lock().unwrap());
                    order.lock().unwrap().push(i);
                    running.fetch_sub(1, Ordering::SeqCst);
                })
            })
            .collect()
    });
    rt.block_on(async {
        let plain = tokio::task::spawn_blocking(|| ());
        let plain = tokio::time::timeout(LONG, plain).await;
        plain.expect("no thread for plain work").unwrap();
    });
    drop(held);
    rt.block_on(async {
        for w in work {
            tokio::time::timeout(LONG, w).await.unwrap().unwrap();
        }
    });
    assert_eq!(most.load(Ordering::SeqCst), 1);
    assert_eq!(*order.lock().unwrap(), (0..count).collect::<Vec<_>>());
}

/// Work goes on when its caller goes away, a panic is the caller's error, and both pass the place
/// on.
#[tokio::test]
async fn dropped_and_panicking_work_passes_the_place_on() {
    let (place, ran) = (Place::default(), Arc::new(AtomicUsize::new(0)));
    let count = Arc::clone(&ran);
    drop(place.run(move || count.fetch_add(1, Ordering::SeqCst)));
    let panics = place.run(|| panic!("in the work"));
    let last = place.run(|| 7);
    let last = tokio::time::timeout(LONG, last).await;
    assert_eq!(last.expect("the place was not passed on").unwrap(), 7);
    assert_eq!(panics.await.unwrap_err(), NoResult);
    assert_eq!(ran.load(Ordering::SeqCst), 1, "the dropped work ran");
}

/// What waits in a place when the runtime is shut down is still done, within the time the
/// shutdown gives a blocking call: nobody needs to run the runtime's tasks for it.
#[test]
fn work_that_waits_at_the_runtimes_end_is_still_done() {
    let (place, done) = (Place::default(), Arc::new(AtomicUsize::new(0)));
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let rt = runtime().unwrap();
    {
        let _in = rt.enter();
        drop(place.run(move || wait.recv()));
        for _ in 0..5 {
            let done = Arc::clone(&done);
            drop(place.run(move || done.fetch_add(1, Ordering::SeqCst)));
        }
    }
    assert_eq!(place.asked(), 6);
    assert_eq!(format!("{place:?}"), "Place(6 asked for)");
    go.send(()).unwrap();
    rt.shutdown_timeout(LONG);
    assert_eq!(done.load(Ordering::SeqCst), 5);
    assert_eq!(place.asked(), 0);
}

/// Work given to a place whose runtime is gone has an answer, an error, and does not hold up what
/// is given to it on a runtime that lives.
#[test]
fn work_on_a_runtime_that_is_gone_is_an_error_at_once() {
    let (place, ran) = (Place::default(), Arc::new(AtomicUsize::new(0)));
    let gone = runtime().unwrap();
    let handle = gone.handle().clone();
    gone.shutdown_timeout(LONG);
    let count = Arc::clone(&ran);
    let lost = {
        let _in = handle.enter();
        place.run(move || count.fetch_add(1, Ordering::SeqCst))
    };
    assert_eq!(place.asked(), 0);
    let rt = runtime().unwrap();
    rt.block_on(async {
        let lost = tokio::time::timeout(LONG, lost).await;
        assert_eq!(lost.expect("no answer").unwrap_err(), NoResult);
        let next = tokio::time::timeout(LONG, place.run(|| 7)).await;
        assert_eq!(next.expect("the place is held").unwrap(), 7);
    });
    assert_eq!(ran.load(Ordering::SeqCst), 0);
}
