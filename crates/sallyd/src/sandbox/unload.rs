//! The engine's end: one `infer.unload` entry per inference instance, with a reason from a
//! closed list, written once. The instance's observer writes the end it sees (the engine ended
//! on its own); the stop path writes `stopped` if nothing has. Pure: the reason and the
//! write-once rule, tested without a container. `deadline`, `malformed` and `connect` are
//! defined now and written once sallyd's requests to the engine have a deadline and their
//! replies are checked.

use super::cgroup::{Resource, risen};

/// The audit event of an engine's end.
pub const UNLOAD_EVENT: &str = "infer.unload";

/// Why an engine ended: the closed list of `infer.unload`'s `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnloadReason {
    /// A stop ended it.
    Stopped,
    /// It ended on its own, with no memory kill counted.
    Exited,
    /// It ended on its own after the kernel killed a process of it at its memory limit.
    Oom,
    /// It ended on its own and its counters could not be read before its cgroup went.
    Killed,
    /// It did not answer in time.
    Deadline,
    /// It answered with bytes that are not a reply.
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

/// The reason of an end the observer saw: `after`, the counters read once the engine had
/// ended, against `launched`, the counters at launch. Not read in time: `killed`.
pub(super) fn ended(
    launched: &[(Resource, u64)],
    after: Option<&[(Resource, u64)]>,
) -> UnloadReason {
    let Some(after) = after else {
        return UnloadReason::Killed;
    };
    if risen(launched, after)
        .iter()
        .any(|(r, _)| *r == Resource::Memory)
    {
        UnloadReason::Oom
    } else {
        UnloadReason::Exited
    }
}

/// What a stop offers: `Stop`, unless its own reading found the cgroup already gone
/// (`gone`): then the engine had ended before the stop, unread, and the end is offered.
pub(super) fn at_stop(launched: &[(Resource, u64)], gone: bool) -> Offer {
    if gone {
        Offer::Ended(ended(launched, None))
    } else {
        Offer::Stop
    }
}

/// What is offered for the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Offer {
    /// The observer saw the engine end on its own, for this reason.
    Ended(UnloadReason),
    /// A stop is about to remove the container.
    Stop,
}

/// The write-once rule of an instance's `infer.unload`.
#[derive(Debug, Default)]
pub(super) struct Once {
    /// The entry was written.
    done: bool,
    /// The first reason offered, kept for a retry when its entry failed.
    first: Option<UnloadReason>,
}

impl Once {
    /// The reason to write now for `offer`, or `None` when the entry was written.
    pub(super) fn offer(&mut self, offer: Offer) -> Option<UnloadReason> {
        if self.done {
            return None;
        }
        let reason = match offer {
            Offer::Ended(r) => r,
            Offer::Stop => UnloadReason::Stopped,
        };
        Some(*self.first.get_or_insert(reason))
    }

    /// The entry was written: nothing is offered again.
    pub(super) fn written(&mut self) {
        self.done = true;
    }
}

#[cfg(test)]
#[path = "unload_tests.rs"]
mod tests;
