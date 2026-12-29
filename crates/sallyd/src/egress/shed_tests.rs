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

/// The interval ends by the clock. The runtime's timers fire only when its driver has run, and a
/// client handed over by the socket's own thread may wake the loop before that; here the clock moves
/// and the driver does not run.
#[tokio::test(start_paused = true)]
async fn an_interval_ends_by_the_clock_before_its_timer_fires() {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let at = Instant::now() + SHED_INTERVAL;
    let mut waiting = std::pin::pin!(reached(at));
    let mut poll = || waiting.as_mut().poll(&mut cx).is_ready();
    let move_clock = |by: Duration| {
        // One poll moves the clock; the rest of it would let the driver run.
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let moved = std::pin::pin!(tokio::time::advance(by)).poll(&mut cx);
        assert!(moved.is_pending(), "control: it yields after the clock");
    };
    assert!(!poll(), "the interval has only begun");
    move_clock(SHED_INTERVAL - Duration::from_millis(1));
    assert!(!poll(), "1 ms before its end");
    move_clock(Duration::from_millis(1));
    assert_eq!(Instant::now(), at, "control: the clock is at the end");
    assert!(poll(), "at its end, with the timer not fired");
    move_clock(Duration::from_millis(1));
    let late = std::pin::pin!(reached(at))
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
    assert!(
        late.is_ready(),
        "a new wait past its end, as the loop makes one each turn"
    );
}

/// The timer still ends it when nobody else wakes the loop.
#[tokio::test(start_paused = true)]
async fn an_interval_ends_by_its_timer_when_nothing_else_wakes_the_loop() {
    let t0 = Instant::now();
    // Bounded, so that a wait without its timer fails and does not hang.
    let ended = tokio::time::timeout(SHED_INTERVAL * 2, reached(t0 + SHED_INTERVAL)).await;
    assert!(ended.is_ok(), "it never ended");
    assert_eq!(Instant::now(), t0 + SHED_INTERVAL, "no timer woke it");
}
