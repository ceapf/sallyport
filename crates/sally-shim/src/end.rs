//! How a serving relay ends: whatever of its own ends it, one reserved status ([`RESERVED`]) and
//! one path.
//!
//! The relay's own ends, a closed list, go through an [`Ender`]: a lost listener, accept errors
//! past their bound, a connect to the server's socket stalled past its bound, a thread a
//! connection needs that cannot start, a panic in any thread. [`Ender::end`] hands the
//! [`Cause`] to the main thread, which in `run` mode ends the child first, writes one line and
//! exits with [`RESERVED`]. Should the main thread not do so within the ender's wait, the ender
//! exits by itself with the same status (the child then ends with the container, PROBE_NOTES
//! "The relay as the container's entry"). A panic on the main thread exits at once, the same way.

use std::cell::Cell;
use std::error::Error;
use std::fmt;
use std::io;
use std::panic;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

/// The status of each of the relay's own ends ([`Cause`]), in every mode (`run` mode passes its
/// child's own status through, so it is a diagnostic, never evidence). A relay that never came
/// up exits 1, but for `run` mode whose connect to its output socket stayed pending; so does `run`
/// mode whose command's status could not be read, and stdio mode for its other errors; a usage
/// error exits 2 (the crate docs' table).
pub const RESERVED: u8 = 70;

/// Longest wait for a last line on the way out ([`crate::say_last`]): a stderr that stopped
/// draining must not keep a relay that has to exit alive.
pub const LAST_LINE_WAIT: Duration = Duration::from_secs(1);

/// How long [`Ender::end`] waits for the main thread to end the process before it exits itself.
/// Longer than [`LAST_LINE_WAIT`], so a live main thread ends the child and writes its line
/// first.
pub const END_WAIT: Duration = Duration::from_secs(2);

/// Why a serving relay ends. A closed set: the line names the cause and never a payload, a
/// socket path or anything a client sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// A listener's accept failed past its bound, or with an error that cannot pass; the OS
    /// error number, if there was one.
    ListenerFailed(Option<i32>),
    /// A listener's loop returned without an error.
    ListenerReturned,
    /// A connect to the server's socket was still pending after this wait.
    StalledConnect(Duration),
    /// A thread a connection needs could not be started.
    NoThread,
    /// A thread panicked.
    Panic,
}

impl Cause {
    /// The cause for what an accept loop returned: a thread that could not start (by its
    /// [`NoThread`] type), any other error, or a return without one.
    #[must_use]
    pub fn of_listener(end: &io::Result<()>) -> Self {
        match end {
            Ok(()) => Self::ListenerReturned,
            Err(e) if is_no_thread(e) => Self::NoThread,
            Err(e) => Self::ListenerFailed(e.raw_os_error()),
        }
    }
}

/// The line written on the way out for `cause`; `child_ended` when `run` mode ended its
/// command first.
#[must_use]
pub fn line(cause: Cause, child_ended: bool) -> String {
    let what = match cause {
        Cause::ListenerFailed(Some(n)) => format!("a listener failed (os error {n})"),
        Cause::ListenerFailed(None) => "a listener failed".to_owned(),
        Cause::ListenerReturned => "a listener stopped".to_owned(),
        Cause::StalledConnect(waited) => {
            format!("a connect to the server's socket is still pending after {waited:.1?}")
        }
        Cause::NoThread => "a thread could not be started".to_owned(),
        Cause::Panic => "a thread panicked".to_owned(),
    };
    let then = if child_ended {
        "the command was ended; exiting"
    } else {
        "exiting"
    };
    format!("sally-shim: {what}; {then}")
}

/// A thread a connection needed could not be started: the error's type, so it is told apart
/// from any other error by type, never by its kind or text.
#[derive(Debug)]
pub struct NoThread;

impl fmt::Display for NoThread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a thread could not be started")
    }
}

impl Error for NoThread {}

/// The error for a thread that could not be started.
#[must_use]
pub fn no_thread() -> io::Error {
    io::Error::other(NoThread)
}

/// Whether `e` is a thread that could not be started ([`no_thread`]).
#[must_use]
pub fn is_no_thread(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<NoThread>())
}

/// How the process exits with a status: `std::process::exit` in the binary, a recorder in tests.
pub type Exit = Arc<dyn Fn(i32) + Send + Sync>;

/// The one way a serving relay ends (module docs). Cloned into every thread that can end it.
#[derive(Clone)]
pub struct Ender {
    causes: Sender<Cause>,
    wait: Duration,
    exit: Exit,
}

impl fmt::Debug for Ender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ender").field("wait", &self.wait).finish()
    }
}

/// An ender that waits `wait` for the main thread before calling `exit` itself, and the
/// receiver the main thread reads the causes from.
#[must_use]
pub fn ender(wait: Duration, exit: Exit) -> (Ender, Receiver<Cause>) {
    let (causes, rx) = mpsc::channel();
    (Ender { causes, wait, exit }, rx)
}

impl Ender {
    /// Hands `cause` to the main thread, then waits at most the ender's wait and exits with
    /// [`RESERVED`] itself: the main thread normally ends the process first. A failed send (no
    /// reader) is ignored; the exit still comes.
    pub fn end(&self, cause: Cause) {
        let _ = self.causes.send(cause);
        thread::sleep(self.wait);
        self.exit_now();
    }

    /// Exits with [`RESERVED`] at once, with no line.
    pub fn exit_now(&self) {
        (self.exit)(i32::from(RESERVED));
    }
}

thread_local! {
    /// Set on the thread that installed the panic hook ([`mark_main`]).
    static MAIN: Cell<bool> = const { Cell::new(false) };
}

/// Marks the calling thread as the main one, the thread [`on_main_thread`] answers `true` on.
pub fn mark_main() {
    let _ = MAIN.try_with(|main| main.set(true));
}

/// Whether the calling thread was marked by [`mark_main`]. Never panics, so a panic hook can ask
/// it on a thread whose thread-locals are being torn down (`thread::current` may panic there):
/// the mark has no destructor, so it stays readable, and an unmarked thread answers `false`, so
/// its panic still ends the process, through the main thread. A failed read would answer `false`
/// too.
#[must_use]
pub fn on_main_thread() -> bool {
    MAIN.try_with(Cell::get).unwrap_or(false)
}

/// What a panic does: on the main thread (`on_main`, the one that installed the hook) the
/// process exits at once, since nothing else would read the cause; on any other thread the cause
/// goes to the main thread through [`Ender::end`]. It writes nothing itself.
pub fn on_panic(ender: &Ender, on_main: bool) {
    if on_main {
        ender.exit_now();
    } else {
        ender.end(Cause::Panic);
    }
}

/// Makes a panic in any thread end the process ([`on_panic`]), with the calling thread as the
/// main one. A hook, because the `panic = "abort"` setting belongs to a whole build profile and
/// cannot be set for one crate. Replaces the default hook, which would write the panic's message.
pub fn install_panic_end(ender: Ender) {
    mark_main();
    panic::set_hook(Box::new(move |_| {
        on_panic(&ender, on_main_thread());
    }));
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "end_tests.rs"]
mod tests;
