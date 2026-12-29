//! What the free-space floor's reader (`floor.rs`) and the stage task (`watchdog.rs`) share: how
//! far the state filesystem has grown since the session's staged data was last measured.
//!
//! `runtime.stage_size` has no periodic walk. The reader tells of the state filesystem's used
//! bytes at every reading, and only when they have grown past what the session has left does the
//! stage task wake and measure. Beside the watched descriptors the reader holds only this of the
//! session, so one that hangs in a reading for good keeps little.

use std::sync::{Mutex, MutexGuard, PoisonError};

use super::watchdog::StageWatch;

/// Bytes accounted at the last accurate measurement.
#[derive(Debug)]
struct Account {
    /// The state filesystem's used bytes then (lowered when it shrinks: conservative).
    baseline: u64,
    /// The session's measured bytes then.
    measured: u64,
}

/// One session's stage areas and their account.
#[derive(Debug)]
pub(super) struct Gauge {
    watch: StageWatch,
    account: Mutex<Account>,
    wake: tokio::sync::Notify,
}

impl Gauge {
    /// Of a session about to start: nothing is staged, and the state filesystem has `used` bytes
    /// in use.
    pub(super) fn of(watch: StageWatch, used: u64) -> Self {
        Self {
            watch,
            account: Mutex::new(Account {
                baseline: used,
                measured: 0,
            }),
            wake: tokio::sync::Notify::new(),
        }
    }

    pub(super) fn watch(&self) -> &StageWatch {
        &self.watch
    }

    fn account(&self) -> MutexGuard<'_, Account> {
        self.account.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state filesystem was seen with `used` bytes in use: wakes the stage task when the
    /// growth since the last measurement exceeds what the session has left. From any thread.
    pub(super) fn note_used(&self, used: u64) {
        let mut a = self.account();
        a.baseline = a.baseline.min(used);
        let grown = used.saturating_sub(a.baseline);
        if grown > self.watch.limit().saturating_sub(a.measured) {
            self.wake.notify_one();
        }
    }

    /// The session was measured at `measured` bytes, with `used` in use on the state filesystem.
    pub(super) fn measured(&self, measured: u64, used: u64) {
        *self.account() = Account {
            baseline: used,
            measured,
        };
    }

    /// Resolves once a measurement is due.
    pub(super) async fn due(&self) {
        self.wake.notified().await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Whether a measurement is due now; asking takes the wake.
    async fn is_due(g: &Gauge) -> bool {
        tokio::time::timeout(std::time::Duration::ZERO, g.due())
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn growth_past_what_is_left_wakes_the_stage_task() {
        let g = Gauge::of(StageWatch::with_limit(100), 1000);
        g.note_used(1100);
        assert!(!is_due(&g).await, "all of the limit, not more");
        g.note_used(1101);
        assert!(is_due(&g).await);
        // 40 are the session's: 60 are left.
        g.measured(40, 1101);
        g.note_used(1161);
        assert!(!is_due(&g).await);
        g.note_used(1162);
        assert!(is_due(&g).await);
        // Over the limit already: any growth.
        g.measured(101, 1162);
        g.note_used(1162);
        assert!(!is_due(&g).await);
        g.note_used(1163);
        assert!(is_due(&g).await);
    }

    /// Space that is freed lowers the baseline, so growth counts from the lowest reading.
    #[tokio::test]
    async fn growth_counts_from_the_lowest_reading() {
        let g = Gauge::of(StageWatch::with_limit(100), 1000);
        g.note_used(500);
        g.note_used(600);
        assert!(!is_due(&g).await);
        g.note_used(601);
        assert!(is_due(&g).await);
        assert_eq!(g.watch().limit(), 100);
    }
}
