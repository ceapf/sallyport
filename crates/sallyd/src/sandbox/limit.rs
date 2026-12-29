//! How long one session's end waits for its audit entries, and what happens once it stops waiting.
//!
//! A log that hangs must not keep a container running. So everything a stop waits for before it
//! tells a container to end, its entries and the locks held across them, draws on the session's
//! one [`Limit`]: [`ENTRIES_WAIT`] in all, shared by the watchdog's kill and the supervisor's
//! stop, never filled up again. When it is used up, a stop goes on: it says so once in the
//! operational log and leaves a note for the next start (`daemon::unaudited`), within the last
//! [`NOTE_WAIT`] of that time. The entry is written all the same once the log answers, and says
//! that it is late.
//!
//! Only stops draw on it. Every other effect waits for its entry however long that takes.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use sally_core::audit::Unaudited;

use super::patience::{ENTRIES_WAIT, NOTE_WAIT, Patience};
use super::unwaited::{Entrusted, Unwaited};
use crate::daemon::crash::join_text;
use crate::daemon::unaudited::Notes;
use crate::oplog::Oplog;

/// The reason a note gives when nobody said why the session ends: its container has no holder
/// any more (a launch nobody received, a handle that was dropped).
const UNHELD: &str = "unheld";

/// The limit of one session's end.
#[derive(Debug)]
pub(super) struct Limit {
    session: String,
    entries: Patience,
    note: Patience,
    unwaited: Arc<Unwaited>,
    reason: OnceLock<&'static str>,
    oplog: Oplog,
    /// The operational log has the line of the stop that went on.
    said: AtomicBool,
    /// And the one of a note that was not made, or not in time to know.
    unnoted: AtomicBool,
}

impl Limit {
    pub(super) fn of(session: &str, notes: Arc<Notes>, oplog: Oplog) -> Self {
        Self {
            session: session.to_owned(),
            entries: Patience::of(ENTRIES_WAIT.saturating_sub(NOTE_WAIT)),
            note: Patience::of(NOTE_WAIT),
            unwaited: Arc::new(Unwaited::of(session, notes)),
            reason: OnceLock::new(),
            oplog,
            said: AtomicBool::new(false),
            unnoted: AtomicBool::new(false),
        }
    }

    /// Why the session ends. The first one counts: what comes after it finds a session that is
    /// ending.
    pub(super) fn because(&self, reason: &'static str) {
        let _ = self.reason.set(reason);
    }

    /// `what`'s answer if it comes in what is left ([`Patience::wait`]).
    pub(super) async fn wait<F: Future>(&self, what: F) -> Option<F::Output> {
        self.entries.wait(what).await
    }

    /// The stop goes on without `entry`, an `event`. `false`: it has ended, and its answer is to
    /// be taken.
    pub(super) fn leave(&self, entry: &Entrusted, event: &str) -> bool {
        if !self.unwaited.leave(entry) {
            return false;
        }
        if !self.said.swap(true, Ordering::Relaxed) {
            self.oplog.warn(
                "sandbox",
                "a stop did not wait for its audit entries",
                &[("session", &self.session), ("event", event)],
            );
        }
        true
    }

    /// Leaves the note that `event` was not waited for, when there is none. A note that cannot
    /// be made, or not in the time that is left for it, holds nothing back.
    pub(super) async fn note(&self, event: &str) {
        if self.unwaited.noted() {
            return;
        }
        let reason = self.reason.get().copied().unwrap_or(UNHELD);
        let why = match Unaudited::now(&self.session, event, reason) {
            Ok(note) => {
                let unwaited = Arc::clone(&self.unwaited);
                let made = tokio::task::spawn_blocking(move || unwaited.note(&note));
                match self.note.wait(made).await {
                    Some(Ok(Ok(()))) => return,
                    Some(Ok(Err(e))) => e.to_string(),
                    Some(Err(e)) => join_text(&e).into(),
                    None => "it took too long".into(),
                }
            }
            Err(e) => e.into(),
        };
        self.not_noted(event, &why);
    }

    /// The session was held, for `reason`, before the `event` that says so could be asked for:
    /// leaves the note of it until [`Self::paid`]. Takes nothing of the time a stop has. Blocking.
    pub(super) fn owe(&self, event: &str, reason: &'static str) {
        self.because(reason);
        let note = Unaudited::now(&self.session, event, reason).map_err(str::to_owned);
        let made = note.and_then(|n| self.unwaited.owe(&n).map_err(|e| e.to_string()));
        if let Err(why) = made {
            self.not_noted(event, &why);
        }
    }

    /// That entry ended, `written` or not. Blocking.
    pub(super) fn paid(&self, written: bool) {
        self.removed(self.unwaited.paid(written));
    }

    /// Says once in the operational log that there is no note, or that nobody knows.
    fn not_noted(&self, event: &str, why: &str) {
        if !self.unnoted.swap(true, Ordering::Relaxed) {
            self.oplog.error(
                "sandbox",
                "the note for the next start, of a stop without its audit entries, is not confirmed",
                &[
                    ("session", &self.session),
                    ("event", event),
                    ("error", why),
                ],
            );
        }
    }

    /// `entry` ended, `written` or not. Blocking.
    fn ended(&self, entry: &Entrusted, written: bool) {
        self.removed(self.unwaited.ended(entry, written));
    }

    /// What became of a note that is no longer needed.
    fn removed(&self, done: std::io::Result<()>) {
        if let Err(e) = done {
            self.oplog.error(
                "sandbox",
                "the note of a stop whose audit entries are written was not removed",
                &[("session", &self.session), ("error", &e.to_string())],
            );
        }
    }
}

/// An entry on its way to the log under a [`Limit`], which hears how it ended when this is
/// dropped: not written, unless [`Carried::wrote`] said so. So one whose write panicked, or never
/// ran, has ended too.
pub(super) struct Carried {
    limit: Arc<Limit>,
    entry: Entrusted,
    written: bool,
}

impl Carried {
    pub(super) fn of(limit: &Arc<Limit>, entry: &Entrusted) -> Self {
        Self {
            limit: Arc::clone(limit),
            entry: entry.clone(),
            written: false,
        }
    }

    pub(super) fn wrote(&mut self, written: bool) {
        self.written = written;
    }
}

impl Drop for Carried {
    fn drop(&mut self) {
        self.limit.ended(&self.entry, self.written);
    }
}

#[cfg(test)]
#[path = "limit_tests.rs"]
pub(crate) mod tests;
