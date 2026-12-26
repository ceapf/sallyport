//! An entry whose asker may stop waiting for it, and how the log says so.
//!
//! The asker and the writer share one [`Wait`], a small state each changes by compare-and-set, so
//! exactly one of these happens:
//!
//! - The asker left before the entry's line was built: the entry carries `late: true` and
//!   `waited_ms`, the time from asking to building the line.
//! - The asker left after that: the entry is as it would have been, and `audit.late {event, seq,
//!   waited_ms}` follows it directly, `waited_ms` counted to the building of that line.
//! - The entry ended first: nothing is added.
//!
//! Both args are the writer's own. No builder may use their keys ([`LATE_KEY`], [`WAITED_KEY`]).

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

use serde_json::{Map, Value};

/// The key that says an entry is late.
pub const LATE_KEY: &str = "late";
/// The key of the milliseconds between asking for a late entry and building its line.
pub const WAITED_KEY: &str = "waited_ms";
/// The entry that follows one whose asker left while it was being written.
pub const LATE_EVENT: &str = "audit.late";

/// The asker waits and the line is not built.
const ASKED: u8 = 0;
/// The asker waits and the line is built.
const BUILT: u8 = 1;
/// The asker left before the line was built.
const LEFT: u8 = 2;
/// The asker left after the line was built.
const LEFT_BUILT: u8 = 3;
/// The entry was written while the asker waited.
const WRITTEN: u8 = 4;

/// Whether whoever asked for an entry still waits for it. Clones share one state. It serves one
/// entry, and further tries at that one: another entry given the same `Wait` would never be late
/// once the first is written.
#[derive(Debug, Clone)]
pub struct Wait(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    state: AtomicU8,
    asked: Instant,
}

impl Wait {
    /// Asks now, and waits.
    #[must_use]
    pub fn begin() -> Self {
        Self::since(Instant::now(), ASKED)
    }

    /// Asks now, and does not wait: the entry is late from the start.
    #[must_use]
    pub fn left() -> Self {
        Self::since(Instant::now(), LEFT)
    }

    fn since(asked: Instant, state: u8) -> Self {
        Self(Arc::new(Shared {
            state: AtomicU8::new(state),
            asked,
        }))
    }

    /// The asker stops waiting. `false` when the entry had been written before: it is not late,
    /// and the writer's answer is on its way.
    #[must_use]
    pub fn leave(&self) -> bool {
        self.step(|s| match s {
            ASKED => Some(LEFT),
            BUILT => Some(LEFT_BUILT),
            _ => None,
        }) != WRITTEN
    }

    /// The writer builds the line now. How long the asker had waited, when it has left.
    pub(super) fn built(&self) -> Option<u64> {
        let before = self.step(|s| match s {
            ASKED => Some(BUILT),
            // A second try at an entry whose first failed after the asker had left: this line
            // says it, so nothing needs to follow.
            LEFT_BUILT => Some(LEFT),
            _ => None,
        });
        matches!(before, LEFT | LEFT_BUILT).then(|| self.waited_ms())
    }

    /// The entry is written. The time since it was asked for, when the asker left in between and
    /// the entry does not say so itself.
    pub(super) fn written(&self) -> Option<u64> {
        let before = self.step(|s| (s == BUILT).then_some(WRITTEN));
        (before == LEFT_BUILT).then(|| self.waited_ms())
    }

    /// Changes the state by `next`, if it gives one; the state before.
    fn step(&self, next: impl Fn(u8) -> Option<u8>) -> u8 {
        self.0
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, next)
            .unwrap_or_else(|unchanged| unchanged)
    }

    /// Whether the line is built, for a test that leaves during the write.
    #[cfg(test)]
    pub(super) fn is_built(&self) -> bool {
        self.0.state.load(Ordering::Acquire) != ASKED
    }

    fn waited_ms(&self) -> u64 {
        u64::try_from(self.0.asked.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// The args the writer adds to an entry that is late by `waited_ms`; none for one that is not.
pub(super) fn mark(waited_ms: Option<u64>) -> Map<String, Value> {
    waited_ms.map_or_else(Map::new, |ms| {
        Map::from_iter([
            (LATE_KEY.to_owned(), Value::from(true)),
            (WAITED_KEY.to_owned(), Value::from(ms)),
        ])
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// A wait that began `secs` ago.
    fn asked_ago(secs: u64) -> Wait {
        let asked = Instant::now()
            .checked_sub(Duration::from_secs(secs))
            .unwrap();
        Wait::since(asked, ASKED)
    }

    /// About `secs` seconds, in milliseconds.
    fn about(ms: Option<u64>, secs: u64) -> bool {
        ms.is_some_and(|ms| (secs * 1000..(secs + 60) * 1000).contains(&ms))
    }

    #[test]
    fn an_entry_written_while_its_asker_waits_is_not_late() {
        let w = asked_ago(5);
        assert_eq!(w.built(), None);
        assert_eq!(w.written(), None);
        assert!(!w.leave(), "the answer is on its way");
        assert!(!w.leave());
    }

    #[test]
    fn an_asker_that_left_before_the_line_is_told_in_it_and_nowhere_else() {
        let w = asked_ago(5);
        assert!(w.leave());
        assert!(w.leave(), "leaving twice changes nothing");
        assert!(about(w.built(), 5));
        assert_eq!(w.written(), None);
    }

    #[test]
    fn an_asker_that_left_during_the_write_is_told_after_it_once() {
        let w = asked_ago(5);
        assert_eq!(w.built(), None);
        assert!(w.leave());
        assert!(about(w.written(), 5));
    }

    /// The first try failed after its line was built, and the asker left meanwhile: the second
    /// says so in its line, and nothing follows it.
    #[test]
    fn a_second_try_says_in_its_line_that_the_asker_left_during_the_first() {
        let w = asked_ago(5);
        assert_eq!(w.built(), None);
        assert!(w.leave());
        assert!(about(w.built(), 5));
        assert_eq!(w.written(), None);
    }

    #[test]
    fn an_entry_nobody_waits_for_is_late_from_the_start() {
        let w = Wait::left();
        assert!(w.built().is_some());
        assert_eq!(w.written(), None);
        let w = Wait::begin();
        assert_eq!(w.built(), None);
    }

    /// The asker leaves on one thread while the writer goes through its two steps on another, both
    /// let go at once and one of them held up a little, by more and more: whichever way it falls,
    /// the lateness is told exactly once, or the asker hears that the entry was written in time.
    #[test]
    fn a_race_tells_the_lateness_exactly_once() {
        const TRIES: u32 = 4_000;
        let spin = |n: u32| (0..n).for_each(|_| std::hint::spin_loop());
        let go = std::sync::Barrier::new(2);
        let (waits, mut lates) = (Vec::from_iter((0..TRIES).map(|_| Wait::begin())), 0);
        std::thread::scope(|s| {
            let asker = s.spawn(|| {
                let leave = |(w, n): (&Wait, u32)| {
                    go.wait();
                    spin(if n % 2 == 0 { n } else { 0 });
                    w.leave()
                };
                Vec::from_iter(waits.iter().zip(0..).map(leave))
            });
            let told = Vec::from_iter(waits.iter().zip(0..).map(|(w, n): (&Wait, u32)| {
                go.wait();
                spin(if n % 2 == 1 { n } else { 0 });
                [w.built(), w.written()].into_iter().flatten().count()
            }));
            for (told, left) in told.into_iter().zip(asker.join().unwrap()) {
                assert_eq!(told, usize::from(left));
                lates += told;
            }
        });
        assert!((1..TRIES as usize).contains(&lates), "{lates}: no race");
    }

    #[test]
    fn the_mark_is_two_args_or_none() {
        assert!(mark(None).is_empty());
        assert_eq!(
            Value::Object(mark(Some(1_250))),
            serde_json::json!({"late": true, "waited_ms": 1_250})
        );
    }
}
