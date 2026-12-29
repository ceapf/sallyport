//! A recorded session lives alone: it does not start beside another session, and none starts beside
//! it, so that no other sandbox runs while its key is in memory. A session counts from before
//! anything of it exists until nothing of it is left, one whose start fails too.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Why a session may not start beside those that live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotAlone {
    /// It is to be recorded, and there is another one.
    #[error("a recorded session runs alone, and another session is there: stop it first")]
    Others,
    /// The one that lives is recorded.
    #[error("a recorded session is there, which runs alone: stop it first")]
    Recorded,
}

impl NotAlone {
    /// The reason in the refusal and its entry.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Others => "recording-not-alone",
            Self::Recorded => "recorded-session-live",
        }
    }
}

#[derive(Debug, Default)]
struct Held {
    sessions: usize,
    recorded: bool,
}

/// The sessions that count now.
#[derive(Debug, Clone, Default)]
pub(super) struct Claims(Arc<Mutex<Held>>);

impl Claims {
    /// Counts one more session, `recorded` or not, looked at and taken in one step.
    ///
    /// # Errors
    /// [`NotAlone`]; nothing is counted.
    pub(super) fn take(&self, recorded: bool) -> Result<Claimed, NotAlone> {
        let mut held = self.held();
        if held.recorded {
            return Err(NotAlone::Recorded);
        }
        if recorded && held.sessions > 0 {
            return Err(NotAlone::Others);
        }
        held.sessions = held.sessions.saturating_add(1);
        held.recorded = recorded;
        Ok(Claimed(self.clone()))
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One session's place among them, given back when it is dropped.
#[derive(Debug)]
pub(super) struct Claimed(Claims);

impl Drop for Claimed {
    fn drop(&mut self) {
        let mut held = self.0.held();
        held.sessions = held.sessions.saturating_sub(1);
        // A recorded one was the only one.
        held.recorded = false;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_recorded_session_is_alone_and_the_others_are_not() {
        let claims = Claims::default();
        let (first, second) = (claims.take(false).unwrap(), claims.take(false).unwrap());
        assert_eq!(claims.take(true).unwrap_err(), NotAlone::Others);
        drop(first);
        assert_eq!(claims.take(true).unwrap_err(), NotAlone::Others);
        drop(second);
        let recorded = claims.take(true).unwrap();
        assert_eq!(claims.take(true).unwrap_err(), NotAlone::Recorded);
        assert_eq!(claims.take(false).unwrap_err(), NotAlone::Recorded);
        drop(recorded);
        // A refused one has left nothing behind.
        drop(claims.take(false).unwrap());
        drop(claims.take(true).unwrap());
    }

    /// Of many that ask at one moment, one recorded session gets in, or others and no recorded one.
    #[test]
    fn two_that_ask_at_one_moment_are_never_both_there_with_one_recorded() {
        for _ in 0..200 {
            let claims = Claims::default();
            let barrier = std::sync::Barrier::new(4);
            let got: Vec<_> = std::thread::scope(|s| {
                let asked = [true, false, true, false].map(|recorded| {
                    let (claims, barrier) = (&claims, &barrier);
                    s.spawn(move || {
                        barrier.wait();
                        (recorded, claims.take(recorded))
                    })
                });
                asked.map(|t| t.join().unwrap()).into()
            });
            let there: Vec<bool> = got
                .iter()
                .filter_map(|(recorded, got)| got.is_ok().then_some(*recorded))
                .collect();
            assert!(
                there == [true] || !there.is_empty() && !there.contains(&true),
                "{there:?}"
            );
        }
    }

    #[test]
    fn each_refusal_has_its_reason() {
        assert_eq!(NotAlone::Others.reason(), "recording-not-alone");
        assert_eq!(NotAlone::Recorded.reason(), "recorded-session-live");
    }
}
