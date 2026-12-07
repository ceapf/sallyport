//! The entry modes' endings: why a relay whose listener stopped exits, and the `run` mode's
//! child, started by its absolute path, waited for alongside the listeners and ended first when
//! a listener stops.

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use crate::args::is_absolute_file;

/// How `run` mode ended.
#[derive(Debug)]
pub enum RunEnd {
    /// The child exited first, with this status.
    Exited(ExitStatus),
    /// A listener stopped first, for this reason; the child was ended and reaped before this
    /// was returned.
    ListenerLost(io::Error),
}

/// Why the relay ends when an accept loop has: `end` is what the loop returned, `None` when
/// every loop's sender is gone. Any listener ending takes the whole process down, because half
/// a service is worse than a visible failure the broker can see; a loop that returned without
/// an error has stopped all the same.
#[must_use]
pub fn lost(end: Option<io::Result<()>>) -> io::Error {
    match end {
        Some(Err(e)) => e,
        Some(Ok(())) => io::Error::other("a listener stopped"),
        None => io::Error::other("listener threads vanished"),
    }
}

/// Starts `command` (`[absolute path, args...]`, never looked up in `PATH`) with an empty
/// standard input, this process's standard output and error, and its environment, then waits for whichever comes first: the child's exit, or
/// an accept loop's end on `ends`, which ends the child (SIGKILL) and reaps it first. With no
/// listeners (`ends` is `None`) it waits for the child alone. `poll` is how often the child is
/// looked at while the listeners are waited on (std alone has no way to wait on a child and a
/// channel at once: a pidfd would need libc).
///
/// # Errors
/// An empty command, a command that is not an absolute path, or the spawn's or the wait's error.
pub fn run_child(
    command: &[String],
    ends: Option<&Receiver<io::Result<()>>>,
    poll: Duration,
) -> io::Result<RunEnd> {
    let Some((path, args)) = command.split_first() else {
        return Err(io::Error::other("run has no command"));
    };
    if !is_absolute_file(path) {
        return Err(io::Error::other("run's command must be an absolute path"));
    }
    // The error names the step and its kind, never the command itself.
    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("run's command did not start: {}", e.kind()),
            )
        })?;
    let Some(ends) = ends else {
        return Ok(RunEnd::Exited(child.wait()?));
    };
    loop {
        let end = match ends.recv_timeout(poll) {
            Err(RecvTimeoutError::Timeout) => {
                if let Some(status) = child.try_wait()? {
                    return Ok(RunEnd::Exited(status));
                }
                continue;
            }
            Ok(end) => Some(end),
            Err(RecvTimeoutError::Disconnected) => None,
        };
        // An already-exited child makes kill fail; the wait then reaps it all the same.
        let _ = child.kill();
        child.wait()?;
        return Ok(RunEnd::ListenerLost(lost(end)));
    }
}

/// The shim's exit status for its child's: the child's exit code, or 128 plus the signal that
/// ended it, as a shell reports it.
#[must_use]
pub fn status_code(status: ExitStatus) -> u8 {
    status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1)
}

#[cfg(test)]
#[path = "entry_tests.rs"]
mod tests;
