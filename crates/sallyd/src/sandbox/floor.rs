//! The free-space floor's own threads (RT-AG-09, #14): what reads the free space of a session's
//! filesystems, and what freezes the session when one is below the floor (`disk.rs`).
//!
//! Neither waits for the daemon's loop, so no stall of it delays them. A session has two:
//!
//! - The **reader** ([`read_on`]) looks at every watched filesystem, hands on what it saw and
//!   waits [`Times::poll`]. A `statfs` can hang (a network filesystem under an `rw` mount), and
//!   then this thread hangs with it: of the session it holds the watched descriptors and the
//!   stage's account, and nothing of its container. So it is counted (`threads.rs`).
//! - The **judge** ([`judge`]) waits for the reader. Below the floor, on a reading that failed, and
//!   when none came for 5 s, it acts: it freezes the container through its scope cgroup
//!   (`freezer.rs`) and, when that is refused or not confirmed within [`Times::confirm`], kills
//!   it there. A freeze waits for calls the kernel is already in, so on a saturated disk the kill
//!   is the common case; it cuts a long write short (PROBE_NOTES).
//!
//! The entry and the ordinary kill follow on the loop (`watchdog.rs`). The breach waits for it in
//! the [`Slot`], put there before the container is touched, so its entry is late at most and never
//! lost: whoever closes the slot takes what is still in it. For a `sallyd` that ends before the
//! entry is written, the judge leaves the note the next start reads (`limit.rs`). A session that
//! has not ended [`Times::again`] after the act is killed by the judge, again and again until its
//! cgroup is gone or the slot is closed, which it is when the container is confirmed gone: what was
//! frozen always ends.

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::cgroup::ReadError;
use super::disk::{DiskFloor, Space, Watched, below};
use super::freezer::Hold;
use super::launch::logs_failed_stop_attempt;

/// The waits of a session's floor.
#[derive(Debug, Clone, Copy)]
pub(super) struct Times {
    /// Between two readings.
    pub poll: Duration,
    /// How long no reading is still nothing to act on, counted from the last one.
    pub quiet: Duration,
    /// A second wait after `quiet`. Only its end is a breach: when all of `sallyd` was stopped for
    /// a while (`SIGSTOP`), both threads wake late, and the reader gets to its reading first.
    pub last: Duration,
    /// How long a freeze may take to be confirmed.
    pub confirm: Duration,
    /// Between two looks at whether it is.
    pub look: Duration,
    /// How long after the act the session may still be there, then between two kills.
    pub again: Duration,
}

/// The product's.
pub(super) const TIMES: Times = Times {
    poll: Duration::from_millis(250),
    quiet: Duration::from_millis(4750),
    last: Duration::from_millis(250),
    confirm: Duration::from_millis(100),
    look: Duration::from_millis(1),
    again: Duration::from_secs(10),
};

/// `detail` of a breach without a reading: [`Times::quiet`] and [`Times::last`] in one.
const NO_READING: &str = "no reading of the free space for 5 s";
const NO_READER: &str = "the reader of the free space has ended";

/// Why the floor ends a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Why {
    /// A filesystem is below the floor.
    Below {
        filesystem: String,
        free: u64,
        floor: u64,
    },
    /// The free space could not be read: why. It fails closed.
    Unread(String),
}

/// What the judge did to the container, as the entry's `held` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Held {
    /// It was seen frozen in time.
    Frozen,
    /// The kernel took the kill.
    Killed,
    /// Neither worked: only the ordinary kill is left.
    Failed,
    /// It had ended already.
    Gone,
}

impl Held {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Frozen => "frozen",
            Self::Killed => "killed",
            Self::Failed => "failed",
            Self::Gone => "gone",
        }
    }
}

/// One session's breach of the floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Breach {
    pub why: Why,
    held: Option<Held>,
}

impl Breach {
    /// What was done to the container. A breach is taken before that is known only when the watch
    /// ends with the container confirmed gone: it had ended by itself or by another's kill. (Or
    /// when the task that holds the watch panics in that moment, which is a crash of its own.)
    pub(super) fn held(&self) -> Held {
        self.held.unwrap_or(Held::Gone)
    }

    #[cfg(test)]
    pub(super) fn held_as(why: Why, held: Held) -> Self {
        let held = Some(held);
        Self { why, held }
    }
}

/// Where the judge leaves a session's breach for the loop.
#[derive(Debug, Default)]
pub(super) struct Slot {
    state: Mutex<State>,
    closed: Condvar,
    told: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct State {
    /// The breach, until somebody takes it.
    breach: Option<Breach>,
    /// There was one.
    breached: bool,
    /// The session is over, or nobody watches it any more.
    closed: bool,
}

impl Slot {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The session's breach, before anything is done to the container. `false` when there is
    /// nothing to do any more: the slot is closed. A second one adds nothing to the first.
    fn put(&self, why: Why) -> bool {
        let mut state = self.state();
        if state.closed {
            return false;
        }
        if !state.breached {
            state.breached = true;
            state.breach = Some(Breach { why, held: None });
        }
        true
    }

    /// What was done, for a breach that nobody has taken yet.
    fn outcome(&self, held: Held) {
        if let Some(breach) = &mut self.state().breach {
            breach.held = Some(held);
        }
    }

    /// Whether the floor has ended the session: nothing may thaw it or begin to measure it.
    pub(super) fn breached(&self) -> bool {
        self.state().breached
    }

    /// Keeps everybody else out of the slot until it is dropped.
    #[cfg(test)]
    pub(super) fn hold(&self) -> impl Sized + '_ {
        self.state()
    }

    /// Whether there is a breach that nobody has taken.
    pub(super) fn waits(&self) -> bool {
        self.state().breach.is_some()
    }

    /// Resolves once the judge has acted.
    pub(super) async fn told(&self) {
        self.told.notified().await;
    }

    pub(super) fn take(&self) -> Option<Breach> {
        self.state().breach.take()
    }

    /// Nothing is watched any more. The breach that nobody has taken.
    pub(super) fn close(&self) -> Option<Breach> {
        let mut state = self.state();
        state.closed = true;
        let left = state.breach.take();
        drop(state);
        self.closed.notify_all();
        left
    }

    /// Waits for `at_most`. Whether the slot is closed then.
    fn closed_within(&self, at_most: Duration) -> bool {
        let state = self.state();
        let (state, _) = self
            .closed
            .wait_timeout_while(state, at_most, |s| !s.closed)
            .unwrap_or_else(PoisonError::into_inner);
        state.closed
    }
}

/// What the reader saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Seen {
    Enough,
    Breach(Why),
}

/// One look with `read` at every filesystem of `watched`: the first that cannot be read or is below
/// `floor`. Each is judged before the next is read, so one that is slow to answer holds back no
/// breach that was read before it. `used` hears the used bytes of the state filesystem unless that
/// or one before it ends the session. Blocking.
pub(super) fn look(
    watched: &[Watched],
    floor: &DiskFloor,
    read: impl Fn(&Watched) -> std::io::Result<Space>,
    used: impl Fn(u64),
) -> Seen {
    for w in watched {
        let space = match read(w) {
            Ok(space) => space,
            Err(e) => return Seen::Breach(Why::Unread(format!("{}: {e}", w.label))),
        };
        if below(space, floor) {
            return Seen::Breach(Why::Below {
                filesystem: w.label.clone(),
                free: space.free,
                floor: floor.bytes(space.total),
            });
        }
        if w.state {
            used(space.used);
        }
    }
    Seen::Enough
}

/// The reader: `look` every `poll`, handed to the judge, until there is a breach, the judge is
/// gone, or `stop` says so or is dropped.
pub(super) fn read_on(
    mut look: impl FnMut() -> Seen,
    seen: &Sender<Seen>,
    stop: &Receiver<()>,
    poll: Duration,
) {
    loop {
        let now = look();
        let last = now != Seen::Enough;
        if seen.send(now).is_err() || last {
            return;
        }
        if stop.recv_timeout(poll) != Err(RecvTimeoutError::Timeout) {
            return;
        }
    }
}

/// Who hears what the judge did.
pub(super) trait Tell {
    /// It acted. It has yet to see the session end, so this waits for nothing.
    fn acted(&self, held: Held);
    /// The session was still there, and it killed it again, for the `kills`th time: whether the
    /// kernel took that. Not told of each one ([`logs_failed_stop_attempt`]).
    fn again(&self, held: Held, kills: u32);
}

/// The judge: waits for the reader's readings, and acts on the first breach.
pub(super) fn judge(
    seen: &Receiver<Seen>,
    hold: &impl Hold,
    slot: &Slot,
    tell: &impl Tell,
    times: &Times,
) {
    let why = verdict(seen, times);
    if !slot.put(why) {
        return;
    }
    after(act(hold, times), hold, slot, tell, times);
}

/// The judge has panicked: the container is killed at once and until it is gone, unless nobody
/// watches it any more.
pub(super) fn without_a_judge(hold: &impl Hold, slot: &Slot, tell: &impl Tell, times: &Times) {
    if !slot.put(Why::Unread("the judge of the free space has ended".into())) {
        return;
    }
    after(kill(hold), hold, slot, tell, times);
}

/// What follows the act: the loop hears of it before anything else can go wrong.
fn after(held: Held, hold: &impl Hold, slot: &Slot, tell: &impl Tell, times: &Times) {
    slot.outcome(held);
    slot.told.notify_one();
    tell.acted(held);
    if held != Held::Gone {
        see_it_end(hold, slot, tell, times);
    }
}

/// Blocks until there is a breach. A reader that is gone is one too: at a session's end the slot
/// is closed first.
fn verdict(seen: &Receiver<Seen>, times: &Times) -> Why {
    loop {
        let got = match seen.recv_timeout(times.quiet) {
            Err(RecvTimeoutError::Timeout) => seen.recv_timeout(times.last),
            got => got,
        };
        match got {
            Ok(Seen::Enough) => {}
            Ok(Seen::Breach(why)) => return why,
            Err(RecvTimeoutError::Timeout) => return Why::Unread(NO_READING.into()),
            Err(RecvTimeoutError::Disconnected) => return Why::Unread(NO_READER.into()),
        }
    }
}

/// Freezes the container, or kills it when the freeze is refused or not seen in time.
fn act(hold: &impl Hold, times: &Times) -> Held {
    match hold.freeze() {
        Ok(()) => {}
        Err(ReadError::Gone) => return Held::Gone,
        Err(ReadError::Failed(_)) => return kill(hold),
    }
    let asked = Instant::now();
    loop {
        // Asked for before it is looked at, so the last look comes after all of the time.
        let over = asked.elapsed() >= times.confirm;
        match hold.frozen() {
            Ok(true) => return Held::Frozen,
            Err(ReadError::Gone) => return Held::Gone,
            Ok(false) | Err(ReadError::Failed(_)) => {}
        }
        if over {
            return kill(hold);
        }
        std::thread::sleep(times.look);
    }
}

fn kill(hold: &impl Hold) -> Held {
    match hold.kill() {
        Ok(()) => Held::Killed,
        Err(ReadError::Gone) => Held::Gone,
        Err(ReadError::Failed(_)) => Held::Failed,
    }
}

/// Kills the container every [`Times::again`] until it is gone or the slot is closed. The kills are
/// never capped; what is told of them is ([`logs_failed_stop_attempt`]).
fn see_it_end(hold: &impl Hold, slot: &Slot, tell: &impl Tell, times: &Times) {
    let mut kills: u32 = 0;
    while !slot.closed_within(times.again) {
        let held = kill(hold);
        match held {
            Held::Gone => return,
            Held::Killed => slot.outcome(held),
            // What the act did still stands.
            Held::Failed | Held::Frozen => {}
        }
        kills = kills.saturating_add(1);
        if logs_failed_stop_attempt(kills) {
            tell.again(held, kills);
        }
    }
}

#[cfg(test)]
#[path = "floor_tests.rs"]
mod tests;
