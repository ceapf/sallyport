//! What ends a session's start before it is answered: its client left, `sallyd` stops, or
//! `runtime.timeout` ran out. The start looks at them between its steps (`registry.rs`); once the
//! session is listed, each reaches its supervisor instead, and the start looks itself only once
//! more, right before a harness's launch (`model.rs`).

use tokio::sync::watch;
use tokio::time::Instant;

use super::types::StopReason;

/// Told to a session's start when its client left before the start was answered. Every clone is
/// the same signal. Only [`tell`](Self::tell) gives it: a dropped handle, such as the one of a
/// create that a shutdown aborts, says nothing.
#[derive(Debug, Clone, Default)]
pub struct ClientLeft(watch::Sender<Option<Instant>>);

impl ClientLeft {
    /// The client left now. A second call changes nothing.
    pub fn tell(&self) {
        self.0.send_if_modified(|at| {
            let first = at.is_none();
            if first {
                *at = Some(Instant::now());
            }
            first
        });
    }

    /// When the client left, if it did.
    #[must_use]
    pub fn at(&self) -> Option<Instant> {
        *self.0.borrow()
    }

    /// Resolves once the client left.
    pub async fn told(&self) {
        let mut rx = self.0.subscribe();
        // The sender lives as long as `self`, so this only ends by the condition.
        let _ = rx.wait_for(Option::is_some).await;
    }
}

/// The reason a start that looks at `now` has to end, the earliest cause's: its client left at
/// `left`, `sallyd` began to stop at `closing`, or the session's time runs out at `deadline`.
/// `None`: it goes on.
pub(super) fn ended_by(
    now: Instant,
    left: Option<Instant>,
    closing: Option<Instant>,
    deadline: Option<Instant>,
) -> Option<StopReason> {
    [
        (left, StopReason::Disconnect),
        (closing, StopReason::Shutdown),
        (deadline, StopReason::Timeout),
    ]
    .into_iter()
    .filter_map(|(at, reason)| at.filter(|at| *at <= now).map(|at| (at, reason)))
    .min_by_key(|(at, _)| *at)
    .map(|(_, reason)| reason)
}

/// The reason a launched workspace is stopped for before its `session.start`, when its start has
/// to end for `cause`. None when its time ran out: that session is started and then ended by its
/// supervisor, whose audit handle writes `session.timeout`.
pub(super) fn ends_unstarted(cause: Option<StopReason>) -> Option<StopReason> {
    cause.filter(|reason| *reason != StopReason::Timeout)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_start_with_no_cause_goes_on() {
        let now = Instant::now();
        assert_eq!(ended_by(now, None, None, None), None);
        // A deadline still to come is none.
        let later = now + Duration::from_nanos(1);
        assert_eq!(ended_by(now, None, None, Some(later)), None);
    }

    #[test]
    fn each_cause_ends_a_start_with_its_own_reason() {
        let now = Instant::now();
        let at = Some(now);
        assert_eq!(
            ended_by(now, at, None, None),
            Some(StopReason::Disconnect),
            "left"
        );
        assert_eq!(
            ended_by(now, None, at, None),
            Some(StopReason::Shutdown),
            "closing"
        );
        assert_eq!(
            ended_by(now, None, None, at),
            Some(StopReason::Timeout),
            "deadline"
        );
    }

    /// Whichever came first, in every order of the three.
    #[test]
    fn the_first_cause_wins() {
        let base = Instant::now();
        let at = |s| Some(base + Duration::from_secs(s));
        let now = base + Duration::from_secs(9);
        for (left, closing, deadline, first) in [
            (1, 2, 3, StopReason::Disconnect),
            (1, 3, 2, StopReason::Disconnect),
            (2, 1, 3, StopReason::Shutdown),
            (3, 1, 2, StopReason::Shutdown),
            (2, 3, 1, StopReason::Timeout),
            (3, 2, 1, StopReason::Timeout),
        ] {
            assert_eq!(
                ended_by(now, at(left), at(closing), at(deadline)),
                Some(first),
                "{left} {closing} {deadline}"
            );
        }
    }

    /// A session whose time ran out during its launch is started all the same, so that its
    /// `session.timeout` is written.
    #[test]
    fn only_a_timeout_waits_for_the_session_to_start() {
        for reason in [StopReason::Disconnect, StopReason::Shutdown] {
            assert_eq!(ends_unstarted(Some(reason)), Some(reason));
        }
        assert_eq!(ends_unstarted(Some(StopReason::Timeout)), None);
        assert_eq!(ends_unstarted(None), None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_signal_keeps_its_first_time_and_reaches_every_clone() {
        let left = ClientLeft::default();
        let other = left.clone();
        assert_eq!(other.at(), None);
        left.tell();
        let first = other.at().unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        other.tell();
        assert_eq!(left.at(), Some(first));
        other.told().await;
    }

    /// A create that is dropped did not lose its client.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_handle_is_no_signal() {
        let left = ClientLeft::default();
        drop(left.clone());
        let told = tokio::time::timeout(Duration::from_secs(60), left.told());
        assert!(told.await.is_err());
        assert_eq!(left.at(), None);
    }
}
