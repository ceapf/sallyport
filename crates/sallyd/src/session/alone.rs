//! A recorded session lives alone: it does not start beside another session, and none starts beside
//! it, so that no other session's sandbox runs while its key is in use. A session counts from
//! before anything of it exists until it is listed no more. What a failed start may have left
//! behind counts too, for as long as the launcher has not seen its containers go.
//!
//! Two things are not held. A closing that a disk hangs up keeps the key past its session's end.
//! And when a fault in `sallyd` ends the task that supervises a session, a stop takes the session
//! off the list though its containers may still be there. `sallyd` ends itself after such a fault;
//! until it refuses every start, one that is not to be recorded can come beside them.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Why a session may not start beside those that live.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotAlone {
    /// It is to be recorded, and there is another one. One whose engine hangs on the graphics card
    /// stays listed, so it is among these and not in `Leftover`.
    #[error(
        "a recorded session runs alone, and another session is there: stop it first; if it stays \
         and used the graphics card, restart WSL"
    )]
    Others,
    /// It is to be recorded, and containers of these sessions may still be there.
    #[error(
        "a recorded session runs alone, and containers of a start that failed may still be there \
         ({0}): try again in some minutes, and if this stays, restart sallyd"
    )]
    Leftover(String),
    /// The one that lives is recorded, also while its engine hangs.
    #[error(
        "a recorded session is there, which runs alone: stop it first; if it stays and used the \
         graphics card, restart WSL"
    )]
    Recorded,
}

impl NotAlone {
    /// The reason in the refusal and its entry.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Others | Self::Leftover(_) => "recording-not-alone",
            Self::Recorded => "recorded-session-live",
        }
    }
}

#[derive(Debug, Default)]
struct Held {
    sessions: usize,
    recorded: bool,
}

impl Held {
    /// Whether one more, `recorded` or not, may stand beside these.
    const fn admits(&self, recorded: bool) -> Result<(), NotAlone> {
        if self.recorded {
            return Err(NotAlone::Recorded);
        }
        if recorded && self.sessions > 0 {
            return Err(NotAlone::Others);
        }
        Ok(())
    }
}

/// Whether a session, `recorded` or not, may start while the containers of `unconfirmed` may still
/// be there: the ids that the launcher has.
///
/// # Errors
/// [`NotAlone::Leftover`].
pub(super) fn beside(unconfirmed: &[String], recorded: bool) -> Result<(), NotAlone> {
    if recorded && !unconfirmed.is_empty() {
        return Err(NotAlone::Leftover(unconfirmed.join(", ")));
    }
    Ok(())
}

/// The sessions that count now.
#[derive(Debug, Clone, Default)]
pub(super) struct Claims(Arc<Mutex<Held>>);

impl Claims {
    /// Whether one more session, `recorded` or not, may start now. It may be otherwise by the time
    /// it starts: [`take`](Self::take) decides.
    ///
    /// # Errors
    /// [`NotAlone`].
    pub(super) fn look(&self, recorded: bool) -> Result<(), NotAlone> {
        self.held().admits(recorded)
    }

    /// Counts one more session, `recorded` or not, looked at and taken in one step.
    ///
    /// # Errors
    /// [`NotAlone`]; nothing is counted.
    pub(super) fn take(&self, recorded: bool) -> Result<Claimed, NotAlone> {
        let mut held = self.held();
        held.admits(recorded)?;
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

    /// A look says what a claim would, and counts nothing.
    #[test]
    fn a_look_claims_nothing() {
        let claims = Claims::default();
        claims.look(true).unwrap();
        let plain = claims.take(false).unwrap();
        claims.look(false).unwrap();
        assert_eq!(claims.look(true), Err(NotAlone::Others));
        drop(plain);
        claims.look(true).unwrap();
        let _recorded = claims.take(true).unwrap();
        assert_eq!(claims.look(false), Err(NotAlone::Recorded));
    }

    /// A session whose engine hangs on the graphics card is listed until its container is gone, so
    /// the refusals beside a listed one name what helps then, and the one beside a failed start's
    /// containers does not.
    #[test]
    fn the_refusals_beside_a_listed_session_name_the_restart_of_wsl() {
        for refused in [NotAlone::Others, NotAlone::Recorded] {
            let said = refused.to_string();
            assert!(said.contains("stop it first"), "{said}");
            assert!(said.contains("restart WSL"), "{said}");
        }
        let said = NotAlone::Leftover("s-1".to_owned()).to_string();
        assert!(said.contains("restart sallyd"), "{said}");
        assert!(!said.contains("WSL"), "{said}");
    }

    /// Only a recorded one waits for what a failed start left behind, and is told whose it is.
    #[test]
    fn a_recorded_session_does_not_start_beside_what_was_left_behind() {
        let left = ["s-1".to_owned(), "s-2".to_owned()];
        beside(&[], true).unwrap();
        beside(&left, false).unwrap();
        let refused = beside(&left, true).unwrap_err();
        assert_eq!(refused.reason(), "recording-not-alone");
        assert!(refused.to_string().contains("s-1, s-2"), "{refused}");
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
