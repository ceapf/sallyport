//! How long past its session's `runtime.timeout` a container may live when no `sallyd` is there to
//! stop it: the conmon backstop (`--timeout`, #92, RT-AG-16), and the timed waits it must outlast.

use std::time::Duration;

use sally_core::manifest::Duration as ManifestDuration;

use super::commands::{PODMAN_TIMEOUT, RM_ATTEMPTS, RM_RETRY};
use super::launch::START_GRACE;
use super::types::{ArgvError, input};
use super::unload::END_WAIT;
use super::watchdog::EVENTS_TIMEOUT;
use crate::session::exit::EXIT_POLL;
use crate::session::{INSTANCE_WAIT, STOP_ATTEMPTS, STOP_RETRY};
use crate::tools::ops::STOP_DRAIN;

/// One reading of an engine's counters, at its longest: its own, and one of its observer's before
/// each of the two times it takes the observer's lock.
const READING: Duration = EVENTS_TIMEOUT.saturating_mul(3);
/// The timed waits of a timeout stop before its first removal: the launch's last grace and the
/// exit check that may run first, the drain, then a lost engine's own end and two readings. Two
/// waits are not among them: the one for the stop's audit entries (`ENTRIES_WAIT`), and the one
/// for the observer of a harness that ended by itself ([`EVENTS_TIMEOUT`]). They fit in what a
/// workspace's stop and a harness's leave of [`LONGEST_STOP`], as the relation test checks.
const BEFORE_REMOVALS: Duration = START_GRACE
    .saturating_add(EXIT_POLL)
    .saturating_add(STOP_DRAIN)
    .saturating_add(END_WAIT)
    .saturating_add(READING.saturating_mul(2));
/// The longest stop of one container, its retries included: a podman budget, a reading in each
/// attempt, the pauses within and between the attempts, and one wait for work on the container
/// that is not the stop's own.
pub(crate) const LONGEST_STOP: Duration = PODMAN_TIMEOUT
    .saturating_add(READING.saturating_mul(STOP_ATTEMPTS))
    .saturating_add(RM_RETRY.saturating_mul((RM_ATTEMPTS - 1) * STOP_ATTEMPTS))
    .saturating_add(STOP_RETRY.saturating_mul(STOP_ATTEMPTS - 1))
    .saturating_add(INSTANCE_WAIT);
/// The containers a session has at most, one of each role.
const SESSION_CONTAINERS: u32 = 3;

/// How long past `runtime.timeout` conmon kills a session's container by itself (`--timeout`,
/// #92): the bound on a container, the instance's included, whose `sallyd` was killed outright.
/// Counted from `podman init`. Longer than the supervisor's whole timeout stop, so
/// `session.timeout` comes first (the relation test in `session/supervise.rs`): the waits before
/// the removals, then the stops of a session's containers as if one followed the other, in whole
/// seconds. One value for every session, whichever containers it has.
pub(crate) const BACKSTOP_GRACE: Duration = Duration::from_secs(
    BEFORE_REMOVALS
        .saturating_add(LONGEST_STOP.saturating_mul(SESSION_CONTAINERS))
        .as_secs()
        + 1,
);

/// The `--timeout` of a session's container, in seconds: `runtime.timeout` +
/// [`BACKSTOP_GRACE`]. The manifest's duration has whole-second resolution, so nothing is
/// rounded and the backstop never fires before that.
///
/// # Errors
/// [`ArgvError::Input`] naming `runtime.timeout` when the sum overflows.
pub(super) fn backstop_secs(timeout: ManifestDuration) -> Result<u64, ArgvError> {
    match timeout.as_secs().checked_add(BACKSTOP_GRACE.as_secs()) {
        Some(s) => Ok(s),
        None => input("runtime.timeout: too long for the conmon backstop"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// RT-AG-16 (#92): the grace is pinned as a literal, and the backstop is
    /// `runtime.timeout` + grace, with overflow refused.
    #[test]
    fn the_backstop_is_the_timeout_plus_689_s() {
        assert_eq!(BACKSTOP_GRACE, Duration::from_secs(689));
        let at = |secs| backstop_secs(ManifestDuration::from_secs(secs));
        assert_eq!(at(60).unwrap(), 749);
        assert_eq!(at(7200).unwrap(), 7889);
        assert_eq!(at(0).unwrap(), 689);
        assert_eq!(at(u64::MAX - 689).unwrap(), u64::MAX);
        for secs in [u64::MAX - 688, u64::MAX] {
            let r = at(secs);
            assert!(
                matches!(&r, Err(ArgvError::Input(m)) if m.starts_with("runtime.timeout")),
                "{secs}: {r:?}"
            );
        }
    }
}
