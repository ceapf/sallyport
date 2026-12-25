//! The engine's end: one `infer.unload` entry per inference instance, with a reason from a
//! closed list, written once. The instance's observer writes the end it sees (the engine ended
//! on its own), and the reason of a loss the engine's backend told of (`llm/engine.rs`):
//! `deadline`, `malformed` or `connect`, unless the engine turns out to have ended; the stop path
//! writes `stopped` if nothing has. Pure: the reasons and the write-once rule, tested without a
//! container.

use std::time::Duration;

use super::cgroup::{Resource, memory_killed};
use super::ending::Stand;
use super::unwaited::Entrusted;
use crate::llm::engine::Loss;

/// The audit event of an engine's end.
pub const UNLOAD_EVENT: &str = "infer.unload";

/// Why an engine ended: the closed list of `infer.unload`'s `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnloadReason {
    /// A stop ended it.
    Stopped,
    /// It ended on its own, read after its end, with no memory kill counted in its life.
    Exited,
    /// It ended on its own, and a reading before its cgroup went counted a memory kill in its
    /// life (the kernel killed a process of it at its memory limit; counted from its launch, so
    /// an earlier kill followed by a clean exit is `oom` too).
    Oom,
    /// It ended on its own, its counters could not be read after its end, and no reading
    /// before counted a memory kill.
    Killed,
    /// It did not answer in time.
    Deadline,
    /// It answered with bytes that are not a reply, or ended one in the middle and ran on.
    Malformed,
    /// Its socket could not be reached.
    Connect,
}

impl UnloadReason {
    /// Every reason, in the order the list names them.
    pub const ALL: [Self; 7] = [
        Self::Stopped,
        Self::Exited,
        Self::Oom,
        Self::Killed,
        Self::Deadline,
        Self::Malformed,
        Self::Connect,
    ];

    /// The entry's `reason`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Exited => "exited",
            Self::Oom => "oom",
            Self::Killed => "killed",
            Self::Deadline => "deadline",
            Self::Malformed => "malformed",
            Self::Connect => "connect",
        }
    }
}

/// The reason of an end the observer saw, against `launched`, the counters at launch: `seen`,
/// the last counts read while the engine ran, and `after`, the counters read once it had
/// ended, if that read came before the cgroup went. `oom` when either counted a memory kill;
/// otherwise `exited` when read after the end, `killed` when not.
pub(super) fn ended(
    launched: &[(Resource, u64)],
    seen: &[(Resource, u64)],
    after: Option<&[(Resource, u64)]>,
) -> UnloadReason {
    let oom = |now: &[(Resource, u64)]| memory_killed(launched, now);
    if oom(seen) || after.is_some_and(oom) {
        UnloadReason::Oom
    } else if after.is_some() {
        UnloadReason::Exited
    } else {
        UnloadReason::Killed
    }
}

/// What a stop offers: `Stop`, unless the engine had already ended (`ended_first`: its init
/// had ended, or the stop's own reading found the cgroup gone): then that end is offered, as
/// [`ended`] gives it from the stop's reading `after` and the counts `seen` before.
pub(super) fn at_stop(
    launched: &[(Resource, u64)],
    seen: &[(Resource, u64)],
    after: Option<&[(Resource, u64)]>,
    ended_first: bool,
) -> Offer {
    if ended_first {
        Offer::Ended(ended(launched, seen, after))
    } else {
        Offer::Stop
    }
}

/// How long an engine's own end is waited for once a chat's connection to it failed: an engine
/// that exits or is killed closes its connections first, and is seen to end a moment later.
pub(crate) const END_WAIT: Duration = Duration::from_secs(2);

/// What a loss the backend told of says of the engine: how long to wait for its own end, whose
/// reason is then the entry's, and the reason if it is still running after that.
pub(super) fn lost(loss: Loss) -> (Duration, UnloadReason) {
    match loss {
        // Its container runs, yet it ended a reply in the middle.
        Loss::EarlyEnd => (END_WAIT, UnloadReason::Malformed),
        Loss::Connect | Loss::Gone => (END_WAIT, UnloadReason::Connect),
        Loss::Malformed => (Duration::ZERO, UnloadReason::Malformed),
        Loss::Deadline => (Duration::ZERO, UnloadReason::Deadline),
    }
}

/// What a loss offers after its wait: `reason`, unless the engine had ended by then (as
/// [`at_stop`] tells it).
pub(super) fn at_loss(
    reason: UnloadReason,
    launched: &[(Resource, u64)],
    seen: &[(Resource, u64)],
    after: Option<&[(Resource, u64)]>,
    ended_first: bool,
) -> Offer {
    match at_stop(launched, seen, after, ended_first) {
        Offer::Stop => Offer::Lost(reason),
        ended => ended,
    }
}

/// What is offered for the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Offer {
    /// The observer saw the engine end on its own, for this reason.
    Ended(UnloadReason),
    /// The backend lost the engine, for this reason; a stop follows.
    Lost(UnloadReason),
    /// A stop is about to remove the container.
    Stop,
}

/// The write-once rule of the entry on a container's end: an instance's `infer.unload`, or a
/// harness's `harness.exit`.
#[derive(Debug)]
pub(super) struct Once<R> {
    /// Where the entry is.
    entry: Stand,
    /// The first reason kept, also for a retry when its entry failed.
    first: Option<R>,
}

impl<R> Default for Once<R> {
    fn default() -> Self {
        Self {
            entry: Stand::Due,
            first: None,
        }
    }
}

impl<R: Copy> Once<R> {
    /// The reason to write now: the first one kept, which is `reason` if there was none, or
    /// `None` when the entry was written or is on its way.
    pub(super) fn keep(&mut self, reason: R) -> Option<R> {
        if !self.entry.is_due() {
            return None;
        }
        Some(*self.first.get_or_insert(reason))
    }

    /// Whether a reason is kept, its entry written or not: no other is taken any more.
    pub(super) fn is_kept(&self) -> bool {
        self.first.is_some()
    }

    /// The entry that was handed over, while it has not ended.
    pub(super) fn on_its_way(&self) -> Option<Entrusted> {
        match &self.entry {
            Stand::Handed(entry) if !entry.is_over() => Some(entry.clone()),
            _ => None,
        }
    }

    /// Where the entry is now. Nothing is kept again, unless one on its way is refused.
    pub(super) fn stands(&mut self, entry: Stand) {
        self.entry = entry;
    }
}

impl Once<UnloadReason> {
    /// The reason to write now for `offer`, as [`Self::keep`].
    pub(super) fn offer(&mut self, offer: Offer) -> Option<UnloadReason> {
        self.keep(match offer {
            Offer::Ended(r) | Offer::Lost(r) => r,
            Offer::Stop => UnloadReason::Stopped,
        })
    }
}

#[cfg(test)]
#[path = "unload_tests.rs"]
mod tests;
