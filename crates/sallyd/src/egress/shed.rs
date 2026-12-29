//! The admission rate of a session's `net.sock` and the count of the connections closed over it,
//! which the accept loop (`net.rs`) writes as one `egress.shed` for each interval.

use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use tokio::time::Instant;

use super::net::SHED_INTERVAL;
use super::server::{Dialer, HostAddrs, Limits, Proxy, Resolver};
use crate::rpc::rate::Rate;

/// The admission rate of one session's `net.sock` and the connections it closed since the last
/// `egress.shed`. Owned by the accept task.
pub(super) struct Shedding {
    rate: Rate,
    /// Connections closed over the rate and not yet in an entry.
    closed: u64,
    /// When the first of them was closed.
    first: Option<Instant>,
    /// When their entry is next due.
    due: Option<Instant>,
}

impl Shedding {
    /// Nothing closed yet, the burst whole.
    pub(super) fn of(limits: &Limits) -> Self {
        Self {
            rate: Rate::new(limits.admission_rate, limits.admission_burst),
            closed: 0,
            first: None,
            due: None,
        }
    }

    /// Whether a connection accepted at `now` is admitted; one that is not is counted, and the
    /// first of an interval sets when its entry is due.
    pub(super) fn admit(&mut self, now: Instant) -> bool {
        if self.rate.take().is_ok() {
            return true;
        }
        self.closed = self.closed.saturating_add(1);
        if self.first.is_none() {
            self.first = Some(now);
            self.due = Some(now + SHED_INTERVAL);
        }
        false
    }

    /// When an entry is due, while one is owed.
    pub(super) fn due(&self) -> Option<Instant> {
        self.due
    }

    /// The owed entry's `(closed, window_ms)` at `now`: the count and the milliseconds since the
    /// first close it counts.
    fn report(&self, now: Instant) -> Option<(u64, u64)> {
        let first = self.first?;
        let ms = now.saturating_duration_since(first).as_millis();
        Some((self.closed, u64::try_from(ms).unwrap_or(u64::MAX)))
    }

    /// The entry was written: the next close opens a new interval.
    fn written(&mut self) {
        self.closed = 0;
        self.first = None;
        self.due = None;
    }

    /// The entry was not written: the count and its window stay, and the next try is one
    /// interval after `now`. Only at the stop, with no next try, does a failed entry lose its
    /// count.
    fn failed(&mut self, now: Instant) {
        if self.first.is_some() {
            self.due = Some(now + SHED_INTERVAL);
        }
    }
}

/// Ends once it is `at`: the clock is asked at every poll, before the timer. The timer fires only
/// when the runtime's driver has run, and the clients that the socket's own thread hands over may
/// wake the accept loop before that.
pub(super) async fn reached(at: Instant) {
    let mut timer = pin!(tokio::time::sleep_until(at));
    poll_fn(|cx| {
        if at <= Instant::now() {
            Poll::Ready(())
        } else {
            timer.as_mut().poll(cx)
        }
    })
    .await;
}

/// Writes the `egress.shed` owed, if any, and records whether it was written.
pub(super) async fn write_shed<R, D, H>(proxy: &Proxy<R, D, H>, shedding: &mut Shedding)
where
    R: Resolver,
    D: Dialer,
    H: HostAddrs,
{
    let now = Instant::now();
    if let Some((closed, window_ms)) = shedding.report(now) {
        if proxy.shed(closed, window_ms).await {
            shedding.written();
        } else {
            // From the end of the append: counted from its start, a slow one is due again at once.
            shedding.failed(Instant::now());
        }
    }
}

#[cfg(test)]
#[path = "shed_tests.rs"]
mod tests;
