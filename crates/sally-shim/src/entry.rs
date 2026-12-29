//! The entry: the binary's arguments, its three modes (idle, run, stdio) and how each ends.
//!
//! [`main`] is all the binary does, with what [`Wiring`] gives it. Each of the relay's own ends
//! (the crate docs' closed list) goes through one [`Ender`](crate::end::Ender) and exits with
//! [`RESERVED`](crate::end::RESERVED); in `run` mode every end the main thread receives kills
//! the child and reaps it first, if it has started (the ender's own exit, and a panic on the main
//! thread, leave it to the container's end: crate docs).

use std::ffi::OsString;
use std::io::{self, Write, stderr, stdin, stdout};
use std::net::TcpListener;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use crate::args::{ArgError, Listeners, Mode, USAGE, is_absolute_file, parse_args};
use crate::end::{self, Cause, Ender, Exit, RESERVED};
use crate::output::{self, Report};
use crate::relay::{self, Limiter};

/// The status of a relay that never came up (a bind, the logger, the watchdog or an accept loop
/// that could not start, `run`'s output socket that could not be opened (one whose connect stays
/// pending ends with [`RESERVED`]), or `run`'s command that did not start: it comes up once its
/// start has finished), of `run`'s command whose status could not be read, and of stdio mode's
/// errors (its stdin thread that cannot start among them).
pub const NOT_UP: u8 = 1;

/// The status of a usage error.
pub const USAGE_ERROR: u8 = 2;

/// How often `run` mode looks at its child while it waits on the relay's ends.
pub const CHILD_POLL: Duration = Duration::from_millis(50);

/// An accept loop: [`relay::serve`] in the binary.
pub type Serve = fn(TcpListener, &Path, &Arc<Limiter>) -> io::Result<()>;

/// What the binary wires into [`main`], so a test binary can differ from it in one argument.
#[derive(Clone)]
pub struct Wiring {
    /// Each listener's accept loop.
    pub serve: Serve,
    /// How the process exits: `std::process::exit` in the binary.
    pub exit: Exit,
    /// [`end::END_WAIT`] in the binary.
    pub end_wait: Duration,
    /// [`end::LAST_LINE_WAIT`] in the binary.
    pub last_line_wait: Duration,
    /// [`CHILD_POLL`] in the binary.
    pub poll: Duration,
    /// `run` mode's output socket: [`output::OUT_SOCKET`] in the binary.
    pub out: PathBuf,
}

/// How `run` mode ended.
#[derive(Debug)]
pub enum RunEnd {
    /// The child exited first, with this status.
    Exited(ExitStatus),
    /// The relay was ended first, for this cause; the child was ended and reaped before this
    /// was returned (or, with SIGCHLD ignored, reaped by the kernel: the reap's error is not the
    /// run's, the cause decides the end).
    Ended(Cause),
}

/// The binary: parses `args` (without the program name), then runs the mode they name. Returns
/// the process's status: [`USAGE_ERROR`] for bad usage, [`NOT_UP`] for a relay that never came
/// up (and the other ends the crate docs' table gives it), [`RESERVED`] for each of the relay's
/// own ends, the child's status in `run` mode, 0 for a stdio relay whose server closed.
#[must_use]
pub fn main(args: impl Iterator<Item = OsString>, wiring: &Wiring) -> u8 {
    // Non-UTF-8 arguments are a usage error, not a panic.
    let args: Option<Vec<String>> = args.map(|a| a.into_string().ok()).collect();
    let parsed = args
        .ok_or_else(|| ArgError("argument is not valid UTF-8".to_owned()))
        .and_then(parse_args);
    match parsed {
        Ok(mode) => entry(mode, wiring),
        Err(e) => {
            // RT-NET-10 (shim clause): rt_net_10_the_binary_rejects_bad_usage_with_exit_code_2.
            say(&format!("sally-shim: {e}\n{USAGE}"));
            USAGE_ERROR
        }
    }
}

/// Runs `mode` with a panic in any thread ending the process ([`end::install_panic_end`]).
fn entry(mode: Mode, wiring: &Wiring) -> u8 {
    let (ender, causes) = end::ender(wiring.end_wait, Arc::clone(&wiring.exit));
    end::install_panic_end(ender.clone());
    let ended = match mode {
        Mode::Stdio(socket) => stdio_mode(&socket, &ender, wiring),
        Mode::Idle(listeners) => idle(listeners, &ender, &causes, wiring),
        Mode::Run { listeners, command } => run(listeners, &command, &ender, &causes, wiring),
    };
    ended.unwrap_or_else(|e| {
        say_last(wiring, format!("sally-shim: {e}"));
        NOT_UP
    })
}

/// `idle`: serves the listeners until something ends the relay; with none, waits for ever.
fn idle(
    listeners: Listeners,
    ender: &Ender,
    causes: &Receiver<Cause>,
    wiring: &Wiring,
) -> io::Result<u8> {
    if listeners.specs.is_empty() {
        // No listener: nothing starts, and nothing can end it (a park may wake by itself).
        loop {
            thread::park();
        }
    }
    let limiter = watched(listeners.max_connections, ender)?;
    start(listeners, &limiter, ender, wiring)?;
    // The ender holds a sender, so the channel stays open.
    let cause = causes.recv().unwrap_or(Cause::ListenerReturned);
    say_last(wiring, end::line(cause, false));
    Ok(RESERVED)
}

/// `run`: the output connections, the listeners, then the command; its status is the relay's
/// unless the relay is ended first, which ends the command first ([`run_child`]). How the command
/// ended is reported once it is reaped, before the relay's own last line; one that did not start,
/// as after an end that came while the output opened, or whose status could not be read, has no
/// report.
fn run(
    listeners: Listeners,
    command: &[String],
    ender: &Ender,
    causes: &Receiver<Cause>,
    wiring: &Wiring,
) -> io::Result<u8> {
    let limiter = watched(listeners.max_connections, ender)?;
    // This thread waits for these connects, so the ender exits for it when one stays pending. One
    // that comes through or fails before that exit has ended the relay all the same. (A cause sent
    // after this look ends the command, in `run_child`.)
    let opened = output::open(&limiter, &wiring.out);
    if let Ok(cause) = causes.try_recv() {
        say_last(wiring, end::line(cause, false));
        return Ok(RESERVED);
    }
    let (streams, reporter) = opened?;
    start(listeners, &limiter, ender, wiring)?;
    match run_child(command, streams.into_stdio(), causes, wiring.poll)? {
        RunEnd::Exited(status) => {
            if let Some(report) = Report::of(status) {
                reporter.send(report);
            }
            Ok(status_code(status))
        }
        RunEnd::Ended(cause) => {
            reporter.send(Report::Relay);
            say_last(wiring, end::line(cause, true));
            Ok(RESERVED)
        }
    }
}

/// `--stdio`: one connect, through a limiter the watchdog bounds, then the bytes both ways. A
/// stalled connect writes its line and exits [`RESERVED`]: nothing else would read the cause.
fn stdio_mode(socket: &Path, ender: &Ender, wiring: &Wiring) -> io::Result<u8> {
    // No logger thread: stdio mode writes no diagnostics, so its log has no reader.
    let limiter = Limiter::new(1, mpsc::sync_channel(0).0);
    let (on_stall, wait) = (ender.clone(), wiring.last_line_wait);
    relay::watchdog(&limiter, move |waited| {
        let line = end::line(Cause::StalledConnect(waited), false);
        let _ = relay::say_last(stderr(), line, wait);
        on_stall.exit_now();
    })?;
    relay::stdio(&limiter, socket, stdin(), stdout().lock())?;
    Ok(0)
}

/// The limiter of a listening mode, its logger and watchdog started: a connect made through it
/// that stays pending past its bound ends the relay through `ender`.
fn watched(max: usize, ender: &Ender) -> io::Result<Arc<Limiter>> {
    // The one logger thread, before the accept loops: from here on no accept loop or
    // connection writes to stderr itself.
    let log = relay::logger(stderr())?;
    let limiter = Limiter::new(max, log);
    limiter.end_with(ender.clone());
    // #313: a connect to the server's socket still pending past its bound means the relay can
    // serve no one (`relay::CONNECT_BOUND`).
    let on_stall = ender.clone();
    relay::watchdog(&limiter, move |waited| {
        on_stall.end(Cause::StalledConnect(waited));
    })?;
    Ok(limiter)
}

/// Binds every listener and starts one accept loop per listener over `limiter` ([`watched`]),
/// then writes the readiness lines: only once everything has started.
fn start(
    listeners: Listeners,
    limiter: &Arc<Limiter>,
    ender: &Ender,
    wiring: &Wiring,
) -> io::Result<()> {
    // Bind everything first so a bad port fails the whole start, not one listener.
    let mut bound = Vec::new();
    for spec in listeners.specs {
        bound.push((relay::bind(&spec)?, spec.socket));
    }
    let addrs = bound
        .iter()
        .map(|(listener, _)| listener.local_addr())
        .collect::<io::Result<Vec<_>>>()?;
    for (listener, socket) in bound {
        let (limiter, ender, serve) = (Arc::clone(limiter), ender.clone(), wiring.serve);
        // Any listener ending ends the relay: half a service is worse than a visible failure
        // the broker can see.
        thread::Builder::new()
            .name("accept".into())
            .spawn(move || {
                let end = serve(listener, &socket, &limiter);
                ender.end(Cause::of_listener(&end));
            })?;
    }
    // Readiness, part of the binary's contract (crate docs): one line per listener, only after
    // everything started, giving the bound address and never the socket path. On stderr in
    // every mode: `run` mode writes nothing to stdout.
    for addr in addrs {
        say(&format!("sally-shim: listening on {addr}"));
    }
    Ok(())
}

/// Starts `command` (`[absolute path, args...]`, never looked up in `PATH`) with an empty
/// standard input, `out` and `err` as its standard output and error (this process keeps neither
/// once the child has started), and this process's environment, then waits for whichever comes
/// first: the child's exit, or a cause on `causes`, which ends the child (SIGKILL) and reaps it
/// first. With every sender gone it waits for the child alone. `poll` is
/// how often the child is looked at meanwhile (std alone has no way to wait on a child and a
/// channel at once: a pidfd would need libc).
///
/// # Errors
/// An empty command, a command that is not an absolute path, the spawn's error, or the wait's
/// error before any cause: with SIGCHLD ignored the kernel reaps the child itself, so its status
/// cannot be read (ECHILD) once it has ended; a wait on a live child only waits for its end
/// (PROBE_NOTES "An ignored SIGCHLD"), so no child is left running.
///
/// No stop signal is passed on to the child: std cannot catch one, and the child ends with its
/// container. TODO(#439): the issue records why.
pub fn run_child(
    command: &[String],
    (out, err): (Stdio, Stdio),
    causes: &Receiver<Cause>,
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
        .stdout(out)
        .stderr(err)
        .spawn()
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("run's command did not start: {}", e.kind()),
            )
        })?;
    loop {
        match causes.recv_timeout(poll) {
            Err(RecvTimeoutError::Timeout) => {
                if let Some(status) = child.try_wait().map_err(unread)? {
                    return Ok(RunEnd::Exited(status));
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Ok(RunEnd::Exited(child.wait().map_err(unread)?));
            }
            Ok(cause) => {
                // An already-exited child makes kill fail; the wait then reaps it all the same.
                // The cause decides the end: a reap that fails (ECHILD, with SIGCHLD ignored the
                // kernel reaped it) still ends the run for it. With SIGCHLD ignored a child that
                // already ended has freed its pid, so this kill could reach whatever reused it
                // inside the sandbox; closing that needs a pidfd, which std alone does not give
                // (PROBE_NOTES "An ignored SIGCHLD"). TODO(#440).
                let _ = child.kill();
                let _ = child.wait();
                return Ok(RunEnd::Ended(cause));
            }
        }
    }
}

/// The wait's error, naming its step (never the command): with SIGCHLD ignored, ECHILD.
fn unread(e: io::Error) -> io::Error {
    io::Error::new(
        e.kind(),
        format!("run's command's status could not be read: {e}"),
    )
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

/// Writes a line to stderr, ignoring failure: `eprintln!` panics on a closed stderr.
fn say(msg: &str) {
    let _ = writeln!(stderr(), "{msg}");
}

/// The line written just before the process exits, once the logger may hold stderr: on a thread
/// of its own, waited for at most the wiring's last-line wait ([`relay::say_last`] says why).
fn say_last(wiring: &Wiring, line: String) {
    let _ = relay::say_last(stderr(), line, wiring.last_line_wait);
}

#[cfg(test)]
#[path = "entry_tests.rs"]
mod tests;
