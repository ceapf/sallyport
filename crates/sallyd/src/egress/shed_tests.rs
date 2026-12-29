//! Tests of the count alone; `net_tests.rs` has those through the listener.

use std::time::Duration;

use super::*;

fn shedding(rate: u32, burst: u32) -> Shedding {
    Shedding::of(&Limits {
        admission_rate: rate,
        admission_burst: burst,
        ..Limits::new(4)
    })
}

#[tokio::test(start_paused = true)]
async fn shedding_admits_the_burst_then_counts_closes_from_the_first() {
    let mut s = shedding(2, 3);
    let t0 = tokio::time::Instant::now();
    for _ in 0..3 {
        assert!(s.admit(t0));
    }
    assert_eq!(
        (s.due(), s.report(t0)),
        (None, None),
        "nothing closed, nothing owed"
    );
    assert!(!s.admit(t0));
    tokio::time::advance(Duration::from_millis(100)).await;
    let t1 = tokio::time::Instant::now();
    assert!(!s.admit(t1));
    assert_eq!(
        s.due(),
        Some(t0 + SHED_INTERVAL),
        "due an interval after the first close"
    );
    assert_eq!(s.report(t1), Some((2, 100)));
    // Half a second at 2/s gives one connection back.
    tokio::time::advance(Duration::from_millis(400)).await;
    let t2 = tokio::time::Instant::now();
    assert!(s.admit(t2));
    assert_eq!(s.report(t2), Some((2, 500)));
    s.written();
    assert_eq!(
        (s.due(), s.report(t2)),
        (None, None),
        "written: nothing owed"
    );
    assert!(!s.admit(t2));
    assert_eq!(
        s.due(),
        Some(t2 + SHED_INTERVAL),
        "the next close opens a new window"
    );
    assert_eq!(s.report(t2), Some((1, 0)));
}

#[tokio::test(start_paused = true)]
async fn a_failed_shed_keeps_count_and_window_and_is_due_an_interval_later() {
    let mut s = shedding(1, 1);
    s.failed(tokio::time::Instant::now());
    assert_eq!(s.due(), None, "nothing owed: a failure arms nothing");
    let t0 = tokio::time::Instant::now();
    assert!(s.admit(t0));
    assert!(!s.admit(t0));
    tokio::time::advance(SHED_INTERVAL).await;
    let t1 = tokio::time::Instant::now();
    s.failed(t1);
    assert_eq!(s.due(), Some(t1 + SHED_INTERVAL));
    assert!(s.admit(t1), "one second at 1/s gives one back");
    assert!(!s.admit(t1));
    assert_eq!(
        s.due(),
        Some(t1 + SHED_INTERVAL),
        "a later close does not move it"
    );
    assert_eq!(
        s.report(t1),
        Some((2, 1000)),
        "the window runs from the first close"
    );
    s.closed = u64::MAX;
    assert!(!s.admit(t1));
    assert_eq!(s.report(t1), Some((u64::MAX, 1000)), "the count saturates");
}
