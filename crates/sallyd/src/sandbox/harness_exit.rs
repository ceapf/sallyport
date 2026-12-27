//! A harness's end: one `harness.exit` entry per harness, with a reason from a closed list. What
//! decides is whether `sallyd` ended the harness: it did when the harness still ran at the first
//! step of its session's stop, or of a kill by the session's watchdog. Such a harness is marked
//! then ([`HarnessInit`]), and its end is `stopped`, whatever its counters say: a memory kill of
//! one of its processes has an entry of its own. An end without the mark is the harness's own:
//! `oom` when a memory kill was counted since its launch, else `unknown`.
//!
//! The reason is pure and the mark needs only a pidfd, so both are tested without a container.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fd::OwnedFd;
use rustix::io::Errno;
use rustix::process::{Signal, pidfd_send_signal};

use super::cgroup::{Resource, memory_killed};
use super::observer::has_ended;

/// The audit event of a harness's end.
pub const HARNESS_EXIT_EVENT: &str = "harness.exit";

/// Why a harness ended: the closed list of `harness.exit`'s `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessExit {
    /// It still ran when `sallyd` began to end it.
    Stopped,
    /// It ended on its own, and a reading of its counters had counted a memory kill since its
    /// launch.
    Oom,
    /// It ended on its own, and nothing says why. A memory kill that no reading saw before the
    /// container's cgroup went is one of these.
    Unknown,
}

impl HarnessExit {
    /// The entry's `reason`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Oom => "oom",
            Self::Unknown => "unknown",
        }
    }
}

/// The reason of a harness's end: `stopped` when `sallyd` ended it; otherwise `oom` when `seen`,
/// the last counts read while it ran, or `after`, those read once it had ended, counts a memory
/// kill since `launched`; otherwise `unknown`.
pub(super) fn exit_reason(
    stopped: bool,
    launched: &[(Resource, u64)],
    seen: &[(Resource, u64)],
    after: Option<&[(Resource, u64)]>,
) -> HarnessExit {
    let killed = |now: &[(Resource, u64)]| memory_killed(launched, now);
    if stopped {
        HarnessExit::Stopped
    } else if killed(seen) || after.is_some_and(killed) {
        HarnessExit::Oom
    } else {
        HarnessExit::Unknown
    }
}

/// The init of a harness's container, by its pidfd, and whether `sallyd` ended it. Opened before
/// the container's `podman start`, so whoever holds it can end the harness without podman.
#[derive(Debug)]
pub(crate) struct HarnessInit {
    pidfd: Arc<OwnedFd>,
    stopped: AtomicBool,
}

impl HarnessInit {
    /// The init `pidfd` names, not ended by `sallyd` yet.
    pub(super) fn of(pidfd: OwnedFd) -> Self {
        Self {
            pidfd: Arc::new(pidfd),
            stopped: AtomicBool::new(false),
        }
    }

    /// The pidfd, for the thread that waits on it.
    pub(super) fn pidfd(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.pidfd)
    }

    /// `sallyd` begins to end the harness: marked, unless it had ended by itself. Does not wait.
    pub(super) fn stopping(&self) {
        if !has_ended(&self.pidfd) {
            self.stopped.store(true, Ordering::Release);
        }
    }

    /// Whether the harness was marked as ended by `sallyd`.
    pub(super) fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Marks the harness ([`Self::stopping`]), then kills its init, and with it every process of
    /// the container. One that had ended already is no failure.
    ///
    /// # Errors
    /// The signal could not be sent.
    pub(super) fn kill(&self) -> rustix::io::Result<()> {
        self.stopping();
        match pidfd_send_signal(&self.pidfd, Signal::KILL) {
            Err(Errno::SRCH) => Ok(()),
            sent => sent,
        }
    }
}

#[cfg(test)]
#[path = "harness_exit_tests.rs"]
mod tests;
