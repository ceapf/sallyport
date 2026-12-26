//! The threads that own a sandbox's streams (`egress::thread`), counted until each has ended.
//!
//! A thread can wait in the kernel for as long as the close of something a sandbox sent it takes,
//! and nothing can end it then. So a session lets go of its thread after a limit, and the thread
//! stays behind: counted from that moment, and with it the session's descriptors, some of which it
//! may still hold. With [`MAX_STUCK_THREADS`] of them no session that needs such a thread starts.
//! The live sessions are left alone: ending them would only add to the number.
//!
//! Pure bookkeeping, under the lock of [`super::Sessions`].

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Threads left behind at which no further session with one starts. Together with the threads of
/// the live sessions (`budget::MAX_LIVE_SESSIONS`) there are at most 71.
pub const MAX_STUCK_THREADS: usize = 8;

/// A session refused because too many threads were left behind
/// (`sandbox.refuse reason "stuck-threads"`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{left} threads of ended sessions still wait for the kernel to close what their sandboxes had \
     sent, and at {MAX_STUCK_THREADS} no session with network access starts (wait for them; if a \
     disk hangs, restart the machine)"
)]
pub struct StuckThreads {
    /// The threads left behind.
    pub left: usize,
}

#[derive(Debug)]
struct Thread {
    session: String,
    /// When its session let go of it.
    left: Option<Instant>,
    /// The session's descriptors, once it is released.
    fds: u64,
}

/// The threads that have not ended.
#[derive(Debug, Default)]
pub(crate) struct Threads {
    next: u64,
    running: BTreeMap<u64, Thread>,
}

/// What the end of a thread gives back.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Freed {
    /// Descriptors it kept reserved.
    pub(crate) fds: u64,
    /// For how long it was left behind; `None` when its session still had it.
    pub(crate) after: Option<Duration>,
}

impl Threads {
    /// Whether one more session with a thread may start.
    ///
    /// # Errors
    /// [`StuckThreads`] when [`MAX_STUCK_THREADS`] are left behind.
    pub(crate) fn admit(&self) -> Result<(), StuckThreads> {
        let left = self.left();
        if left < MAX_STUCK_THREADS {
            Ok(())
        } else {
            Err(StuckThreads { left })
        }
    }

    /// The threads left behind.
    pub(crate) fn left(&self) -> usize {
        self.running.values().filter(|t| t.left.is_some()).count()
    }

    /// A thread of `session`, from before it starts; its number.
    pub(crate) fn begin(&mut self, session: &str) -> u64 {
        let n = self.next;
        self.next = self.next.saturating_add(1);
        let thread = Thread {
            session: session.to_owned(),
            left: None,
            fds: 0,
        };
        self.running.insert(n, thread);
        n
    }

    /// Its session lets go of thread `n` at `now`: it is left behind, unless it has ended.
    pub(crate) fn leave(&mut self, n: u64, now: Instant) {
        if let Some(t) = self.running.get_mut(&n) {
            t.left.get_or_insert(now);
        }
    }

    /// `session` is released with `fds` descriptors: how many of them are free now. All, unless a
    /// thread of it has not ended, which then keeps them until it has.
    pub(crate) fn released(&mut self, session: &str, fds: u64) -> u64 {
        match self.running.values_mut().find(|t| t.session == session) {
            Some(t) => {
                t.fds = t.fds.saturating_add(fds);
                0
            }
            None => fds,
        }
    }

    /// Thread `n` has ended, at `now`.
    pub(crate) fn end(&mut self, n: u64, now: Instant) -> Freed {
        let Some(t) = self.running.remove(&n) else {
            return Freed::default();
        };
        Freed {
            fds: t.fds,
            after: t.left.map(|left| now.saturating_duration_since(left)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Seven left behind admit a session with a thread, eight do not, and the end of one of them
    /// admits it again. A thread its session still has is not counted.
    #[test]
    fn eight_left_behind_admit_no_further_session() {
        let now = Instant::now();
        let mut t = Threads::default();
        let all: Vec<u64> = (0..MAX_STUCK_THREADS).map(|_| t.begin("s")).collect();
        assert_eq!((t.left(), t.admit()), (0, Ok(())));
        for n in &all[1..] {
            t.leave(*n, now);
        }
        assert_eq!((t.left(), t.admit()), (7, Ok(())));
        t.leave(all[0], now);
        t.leave(all[0], now);
        assert_eq!((t.left(), t.admit()), (8, Err(StuckThreads { left: 8 })));
        t.end(all[3], now);
        assert_eq!((t.left(), t.admit()), (7, Ok(())));
    }

    /// The descriptors of a released session come back with its release when its thread has ended
    /// by then, and with the thread's end when it has not; another session's thread keeps none.
    #[test]
    fn a_thread_keeps_its_sessions_descriptors_until_it_ends() {
        let now = Instant::now();
        let mut t = Threads::default();
        let (a, b) = (t.begin("a"), t.begin("b"));
        assert_eq!(t.end(a, now), Freed::default());
        assert_eq!(t.released("a", 100), 100);
        assert_eq!(t.released("b", 30), 0);
        t.leave(b, now);
        let later = now + Duration::from_secs(9);
        let freed = Freed {
            fds: 30,
            after: Some(Duration::from_secs(9)),
        };
        assert_eq!(t.end(b, later), freed);
        assert_eq!(t.end(b, later), Freed::default());
        assert_eq!(t.left(), 0);
    }

    /// How long a thread was left behind counts from the first time it was let go.
    #[test]
    fn the_time_left_behind_counts_from_the_first_leave() {
        let now = Instant::now();
        let mut t = Threads::default();
        let n = t.begin("s");
        t.leave(n, now);
        t.leave(n, now + Duration::from_secs(5));
        let freed = t.end(n, now + Duration::from_secs(7));
        assert_eq!(freed.after, Some(Duration::from_secs(7)));
        t.leave(n, now);
        assert_eq!(t.left(), 0, "one that ended is not left behind");
    }

    #[test]
    fn the_refusal_says_what_to_do() {
        let text = StuckThreads { left: 8 }.to_string();
        assert!(text.starts_with("8 threads "), "{text}");
        assert!(text.contains("wait for them"), "{text}");
        assert!(text.contains("restart the machine"), "{text}");
        assert_eq!(MAX_STUCK_THREADS, 8);
    }
}
