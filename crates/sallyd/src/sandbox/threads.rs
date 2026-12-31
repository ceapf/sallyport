//! Threads that the kernel can hold, counted until each has ended: those that own a sandbox's
//! streams (`egress::thread` for a workspace's, `infer_thread.rs` for an inference instance's), and
//! the reader of every session's floor (`floor_threads.rs`). The one that writes the note of a
//! floor's act can wait for a disk too, and is not counted (TODO(#651)). Nor is a look at the
//! graphics driver's files that hangs: there is never more than one (`look.rs`).
//!
//! The first two can wait in the kernel for as long as the close of something a sandbox sent them
//! takes, the reader for as long as a filesystem does not answer, and nothing can end them then. So
//! a session lets go of its workspace's thread and of its floor's reader after a limit, and of its
//! instance's once that container is gone, and the thread stays behind: counted from that moment,
//! and with it the session's descriptors, some of which it may still hold. With
//! [`MAX_STUCK_THREADS`] of them no session starts, since each has a floor, and no instance. The
//! live sessions are left alone: ending them would only add to the number.
//!
//! Nobody waits for the end of an instance's thread, nor for that of the reader of a launch that
//! failed, so one that nothing holds counts too, for the moment its end takes: a session can be
//! refused then with one less really held, and the thread's session keeps its descriptors as long.
//!
//! Pure bookkeeping, under the lock of [`super::Sessions`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Threads left behind at which no further session starts. Together with those of the live sessions
/// (`budget::MAX_LIVE_SESSIONS`), two each and the instance's of one, there are at most 136.
pub const MAX_STUCK_THREADS: usize = 8;

/// A session refused because too many threads were left behind (reason `stuck-threads`): in
/// `sandbox.refuse` by its reservation or its instance's claim, in `session.refuse` before anything
/// of a session with a model exists.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{left} threads of ended sessions still wait for the kernel, and at {MAX_STUCK_THREADS} no \
     session starts (wait for them; if a disk hangs, restart the machine); they are of {}",
    .sessions.join(", ")
)]
pub struct StuckThreads {
    /// The threads left behind.
    pub left: usize,
    /// The sessions they were of, each once. An instance's thread that waits for good, or the
    /// reader of a launch that failed, is told nowhere else. Last in the text, which its entry cuts
    /// at a fixed length.
    pub sessions: Vec<String>,
}

/// The refusal for eight threads that `session` left behind.
#[cfg(test)]
pub(crate) fn stuck(session: &str) -> StuckThreads {
    StuckThreads {
        left: 8,
        sessions: vec![session.to_owned()],
    }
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
    /// Whether one more session, or an instance, may start.
    ///
    /// # Errors
    /// [`StuckThreads`] when [`MAX_STUCK_THREADS`] are left behind.
    pub(crate) fn admit(&self) -> Result<(), StuckThreads> {
        let left = self.left();
        if left < MAX_STUCK_THREADS {
            Ok(())
        } else {
            let sessions: BTreeSet<&String> = self.left_behind().map(|t| &t.session).collect();
            Err(StuckThreads {
                left,
                sessions: sessions.into_iter().cloned().collect(),
            })
        }
    }

    /// The threads left behind.
    pub(crate) fn left(&self) -> usize {
        self.left_behind().count()
    }

    fn left_behind(&self) -> impl Iterator<Item = &Thread> {
        self.running.values().filter(|t| t.left.is_some())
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

    /// Its session lets go of thread `n` at `now`: whether it is left behind, or has ended.
    pub(crate) fn leave(&mut self, n: u64, now: Instant) -> bool {
        let Some(t) = self.running.get_mut(&n) else {
            return false;
        };
        t.left.get_or_insert(now);
        true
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

    /// Thread `n` has ended, at `now`. Another thread of its session that has not ended keeps the
    /// descriptors in its place.
    pub(crate) fn end(&mut self, n: u64, now: Instant) -> Freed {
        let Some(t) = self.running.remove(&n) else {
            return Freed::default();
        };
        Freed {
            fds: self.released(&t.session, t.fds),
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
        assert_eq!((t.left(), t.admit()), (8, Err(stuck("s"))));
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

    /// A session may have more than one thread, its workspace's and its floor's: whichever ends last
    /// gives the descriptors back, and all of them.
    #[test]
    fn the_last_of_a_sessions_threads_gives_its_descriptors_back() {
        let now = Instant::now();
        for first in [0, 1] {
            let mut t = Threads::default();
            let both = [t.begin("a"), t.begin("a")];
            let _other = t.begin("b");
            assert_eq!(t.released("a", 100), 0);
            assert_eq!(t.end(both[first], now).fds, 0, "{first} first");
            assert_eq!(t.end(both[1 - first], now).fds, 100, "{first} first");
        }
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
        let now = Instant::now();
        let mut t = Threads::default();
        // Two of them are of `s-0`: its workspace's and its instance's.
        for n in 0..MAX_STUCK_THREADS {
            let thread = t.begin(&format!("s-{}", n % 7));
            t.leave(thread, now);
        }
        let _ = t.begin("live");
        let refused = t.admit().unwrap_err();
        let all = ["s-0", "s-1", "s-2", "s-3", "s-4", "s-5", "s-6"];
        assert_eq!(
            (refused.left, &refused.sessions[..]),
            (8, &all.map(str::to_owned)[..])
        );
        let text = refused.to_string();
        assert!(text.starts_with("8 threads "), "{text}");
        assert!(
            text.ends_with("are of s-0, s-1, s-2, s-3, s-4, s-5, s-6"),
            "{text}"
        );
        assert!(text.contains("at 8 no session starts"), "{text}");
        assert!(text.contains("wait for them"), "{text}");
        assert!(text.contains("restart the machine"), "{text}");
        assert_eq!(MAX_STUCK_THREADS, 8);
    }
}
