//! How long the end of a session may wait for its audit entries, in all.
//!
//! A log that hangs must not keep a container running. So everything a stop waits for before it
//! tells a container to end draws on the session's one [`Patience`]: the watchdog's kill and the
//! supervisor's stop share it, and it is never filled up again. Once it is used up, nothing is
//! waited for any more, only looked at.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// What a session's end waits for its entries in all, and for the note that it did not
/// ([`NOTE_WAIT`]) within that. Long beside the fsync of a slow disk, short beside what a
/// sandbox that is being ended could still do.
pub(crate) const ENTRIES_WAIT: Duration = Duration::from_secs(1);
/// The end of [`ENTRIES_WAIT`] that is kept for the note.
pub(crate) const NOTE_WAIT: Duration = Duration::from_millis(100);

/// Time that several waits share. Each takes off what it used; two at the same moment both take
/// off theirs, so no caller waits longer than there was, and what is left never grows.
#[derive(Debug)]
pub(crate) struct Patience(Mutex<Duration>);

impl Patience {
    pub(crate) fn of(all: Duration) -> Self {
        Self(Mutex::new(all))
    }

    /// `what`'s answer if it comes in what is left. With nothing left `what` is asked once and
    /// not waited for, so a lock that is free is still taken.
    pub(crate) async fn wait<F: Future>(&self, what: F) -> Option<F::Output> {
        let began = Instant::now();
        let answer = tokio::time::timeout(self.left(), what).await.ok();
        let mut left = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *left = left.saturating_sub(began.elapsed());
        answer
    }

    /// What is left.
    pub(crate) fn left(&self) -> Duration {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn the_times_are_pinned() {
        assert_eq!((ENTRIES_WAIT, NOTE_WAIT), (ms(1_000), ms(100)));
    }

    /// Two waits after each other share it: the second gets what the first left.
    #[tokio::test(start_paused = true)]
    async fn waits_after_each_other_share_it() {
        let p = Patience::of(ms(900));
        let answer = p.wait(async {
            tokio::time::sleep(ms(600)).await;
            7
        });
        assert_eq!(answer.await, Some(7));
        assert_eq!(p.left(), ms(300));
        let began = Instant::now();
        assert_eq!(p.wait(tokio::time::sleep(ms(400))).await, None);
        assert_eq!(began.elapsed(), ms(300));
        assert_eq!(p.left(), Duration::ZERO);
    }

    /// With nothing left a wait takes no time: what is ready is answered, the rest is not.
    #[tokio::test(start_paused = true)]
    async fn with_nothing_left_it_only_looks() {
        let p = Patience::of(Duration::ZERO);
        let began = Instant::now();
        assert_eq!(p.wait(std::future::ready(7)).await, Some(7));
        assert_eq!(p.wait(std::future::pending::<()>()).await, None);
        let lock = tokio::sync::Mutex::new(());
        let held = p.wait(lock.lock()).await;
        assert!(held.is_some());
        assert!(p.wait(lock.lock()).await.is_none());
        assert_eq!(began.elapsed(), Duration::ZERO);
    }

    /// Two at the same moment: neither waits longer than there was, and nothing is left.
    #[tokio::test(start_paused = true)]
    async fn waits_at_once_never_add_up() {
        let p = Patience::of(ms(900));
        let began = Instant::now();
        let never = std::future::pending::<()>;
        let both = tokio::join!(p.wait(never()), p.wait(never()));
        assert_eq!(both, (None, None));
        assert_eq!(began.elapsed(), ms(900));
        assert_eq!(p.left(), Duration::ZERO);
    }
}
