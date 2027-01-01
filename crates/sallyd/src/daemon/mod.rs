//! The `sallyd` process itself (Task 12): startup hardening, the single-instance
//! lock, the crash reporter and the runtime.

pub mod bundled;
pub mod crash;
pub mod helper;
pub mod install;
pub(crate) mod library;
pub mod process;
pub mod serve;
pub mod stale;
pub mod startup;
pub mod sweep;
pub mod unaudited;

/// tokio's blocking-pool size for the daemon. Stuck name lookups take at most
/// [`crate::egress::net::MAX_LOOKUPS`] of these threads, and the waiting audit entries of a
/// session's connections, calls and chats at most one for its proxy and one for its recorder
/// (`sandbox::audit_place`); the daemon's own few entries about a session, file walks and the rest
/// share the remainder, so the pool stays well above both.
pub const MAX_BLOCKING_THREADS: usize = 512;

/// Shutdown's verdict (#239): the ids whose containers were not confirmed gone, from the
/// sessions' stops and from the launcher's removals not finished at that moment (a failed
/// launch's cleanup, the stop of a container nobody holds), merged, sorted and each once.
/// Empty: a clean stop.
#[must_use]
pub fn not_stopped_cleanly(sessions: Vec<String>, cleanups: Vec<String>) -> Vec<String> {
    let all: std::collections::BTreeSet<String> = sessions.into_iter().chain(cleanups).collect();
    all.into_iter().collect()
}

/// What may keep this process after its end, a line of the log for each: the threads that ended
/// sessions left behind (`sandbox::threads`), with their number, and a look at the graphics
/// driver's files that has not ended (`sandbox::look`), which is none of a session's threads. None of
/// them has a lock of `sallyd`'s, so none of them holds up the next start.
#[must_use]
pub(crate) fn what_stays(
    threads_left: usize,
    look_hangs: bool,
) -> Vec<(&'static str, Option<String>)> {
    let threads = (threads_left > 0).then(|| {
        (
            "threads of ended sessions wait for the kernel: this process may stay until they end",
            Some(threads_left.to_string()),
        )
    });
    let look = look_hangs.then_some((
        "a look at the graphics driver's files has not ended: this process may stay until it does; \
         if it stays, restart WSL, which ends everything that runs in it",
        None,
    ));
    threads.into_iter().chain(look).collect()
}

/// The crash that a shutdown ends with: the one that began it, or else one that was reported to
/// `crashes` since, by a task that panicked in the stop itself. `None`: no crash.
#[must_use]
pub fn crash_of_the_stop(
    began: Option<crash::Crash>,
    crashes: &mut crash::CrashReceiver,
) -> Option<crash::Crash> {
    began.or_else(|| crashes.try_recv().ok())
}

/// The daemon's runtime: one scheduler thread, I/O and timers, and [`MAX_BLOCKING_THREADS`].
///
/// # Errors
/// The runtime's build error.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::net::MAX_LOOKUPS;

    /// A panic that is reported during the stop fails a stop that a signal began; the crash that
    /// began a stop stays the one that is named.
    #[tokio::test]
    async fn a_crash_reported_during_the_stop_counts() {
        let (reporter, mut crashes) = crash::CrashReporter::channel();
        let named = |c: Option<crash::Crash>| c.map(|c| c.task);
        assert_eq!(named(crash_of_the_stop(None, &mut crashes)), None);
        for task in ["first", "second"] {
            let failed = tokio::spawn(async { panic!("bug") }).await;
            reporter.joined(task, failed.unwrap_err());
        }
        let began = crashes.recv().await;
        assert_eq!(named(crash_of_the_stop(began, &mut crashes)), Some("first"));
        assert_eq!(named(crash_of_the_stop(None, &mut crashes)), Some("second"));
    }

    #[test]
    fn the_blocking_pool_stays_well_above_the_lookup_cap() {
        const { assert!(MAX_BLOCKING_THREADS >= 4 * MAX_LOOKUPS) };
        assert_eq!(MAX_BLOCKING_THREADS, 512);
    }

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    /// Allow: nothing left from either source is a clean stop.
    #[test]
    fn nothing_left_is_a_clean_stop() {
        assert!(not_stopped_cleanly(Vec::new(), Vec::new()).is_empty());
    }

    /// Deny: a failed launch's unfinished cleanup alone makes the stop unclean, as a session
    /// whose stop failed does; both lists are kept, sorted, each id once.
    #[test]
    fn a_failed_launch_left_alone_makes_the_stop_unclean() {
        assert_eq!(not_stopped_cleanly(Vec::new(), ids(&["f"])), ids(&["f"]));
        assert_eq!(not_stopped_cleanly(ids(&["s"]), Vec::new()), ids(&["s"]));
        assert_eq!(
            not_stopped_cleanly(ids(&["z", "b"]), ids(&["c", "b", "a"])),
            ids(&["a", "b", "c", "z"])
        );
    }

    /// Each thing that may keep the process has a line of its own, with the other and without it,
    /// and an end that leaves nothing has none.
    #[test]
    fn the_end_says_what_may_keep_the_process() {
        let threads = "threads of ended sessions wait for the kernel: this process may stay until \
                       they end";
        let look = "a look at the graphics driver's files has not ended: this process may stay \
                    until it does; if it stays, restart WSL, which ends everything that runs in it";
        let counted = |n: &str| (threads, Some(n.to_owned()));
        assert_eq!(what_stays(0, false), []);
        assert_eq!(what_stays(1, false), [counted("1")]);
        assert_eq!(what_stays(0, true), [(look, None)]);
        assert_eq!(what_stays(8, true), [counted("8"), (look, None)]);
    }

    /// The unclean exit names every kind of id it can carry: a session's, a failed launch's,
    /// and that of a launch nobody holds (RT-AG-08b).
    #[test]
    fn the_unclean_exit_names_what_it_covers() {
        let e = serve::DaemonError::Unconfirmed(ids(&["s-1", "i-2"]));
        assert_eq!(
            e.to_string(),
            "containers not confirmed gone (sessions, failed launches or launches nobody \
             holds): [\"s-1\", \"i-2\"]"
        );
    }
}
