//! `sally-shim` binary: see the library docs.
#![forbid(unsafe_code)]

use std::io::{self, Write, stderr, stdin, stdout};
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use sally_shim::args::USAGE;
use sally_shim::{
    Limiter, Listeners, Mode, RunEnd, bind, logger, lost, parse_args, run_child, serve,
    status_code, stdio, watchdog,
};

/// Longest wait for a last line on the way out: a stderr that stopped draining must not keep a
/// relay that has to exit alive.
const LAST_LINE_WAIT: Duration = Duration::from_secs(1);

/// `run` mode's exit status when a listener stops and the child is ended for it. A diagnostic
/// only: the child may exit with this status too, so nothing outside reads it as proof.
const LISTENER_LOST: u8 = 70;

/// How often `run` mode looks at its child while it waits on the listeners.
const CHILD_POLL: Duration = Duration::from_millis(50);

/// Writes a line to stderr, ignoring failure: `eprintln!` panics on a closed stderr.
fn say(msg: &str) {
    let _ = writeln!(stderr(), "{msg}");
}

/// The line written just before the process exits, once the logger may hold stderr: on a thread
/// of its own, waited for at most [`LAST_LINE_WAIT`] ([`sally_shim::say_last`] says why).
fn say_last(msg: String) {
    let _ = sally_shim::say_last(stderr(), msg, LAST_LINE_WAIT);
}

fn main() -> ExitCode {
    // Non-UTF-8 arguments are a usage error (exit 2), not a panic.
    let args: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string().ok())
        .collect();
    let parsed = args
        .ok_or_else(|| sally_shim::ArgError("argument is not valid UTF-8".to_owned()))
        .and_then(parse_args);
    let mode = match parsed {
        Ok(m) => m,
        Err(e) => {
            // RT-NET-10 (shim clause): rt_net_10_the_binary_rejects_bad_usage_with_exit_code_2.
            say(&format!("sally-shim: {e}\n{USAGE}"));
            return ExitCode::from(2);
        }
    };
    match entry(mode) {
        Ok(code) => code,
        Err(e) => {
            say_last(format!("sally-shim: {e}"));
            ExitCode::from(1)
        }
    }
}

fn entry(mode: Mode) -> io::Result<ExitCode> {
    match mode {
        Mode::Stdio(socket) => {
            stdio(&socket, stdin(), stdout().lock())?;
            Ok(ExitCode::SUCCESS)
        }
        // An idle entry never ends while its listeners live: only an error returns.
        Mode::Idle(listeners) => match start(listeners)? {
            Some(ends) => Err(lost(ends.recv().ok())),
            // No listener: nothing can end, so wait for ever (a park may wake by itself).
            None => loop {
                thread::park();
            },
        },
        Mode::Run { listeners, command } => {
            let ends = start(listeners)?;
            run(&command, ends.as_ref())
        }
    }
}

/// Binds every listener, starts the logger, the connect watchdog and one accept loop per
/// listener, and writes the readiness lines. The receiver gets each accept loop's end; `None`
/// when there are no listeners (nothing then starts).
fn start(listeners: Listeners) -> io::Result<Option<Receiver<io::Result<()>>>> {
    let Listeners {
        specs,
        max_connections,
    } = listeners;
    if specs.is_empty() {
        return Ok(None);
    }
    // Bind everything first so a bad port fails the whole start, not one listener.
    let mut bound = Vec::new();
    for spec in specs {
        bound.push((bind(&spec)?, spec.socket));
    }
    // The one logger thread, before readiness: from here on no accept loop or connection writes
    // to stderr itself. A logger that cannot start fails the start (exit 1).
    let log = logger(stderr())?;
    let limiter = Limiter::new(max_connections, log);
    // #313: a connect to the server's socket still pending past its bound means the relay can
    // serve no one (see `CONNECT_BOUND`): one line saying why, then exit 1. In `run` mode the
    // child goes with the container: the relay is its main process (PROBE_NOTES).
    // TODO(#426): this exit takes its reserved status, and `run` mode ends the child first.
    watchdog(&limiter, |waited| {
        say_last(format!(
            "sally-shim: a connect to the server's socket is still pending after \
             {waited:.1?}; exiting"
        ));
        std::process::exit(1);
    })?;
    // Readiness, part of the binary's contract (crate docs): one line per listener, only after
    // every bind succeeded, giving the bound address and never the socket path. On stderr in
    // every mode: `run` mode writes nothing to stdout.
    for (listener, _) in &bound {
        say(&format!(
            "sally-shim: listening on {}",
            listener.local_addr()?
        ));
    }
    let (tx, rx) = mpsc::channel();
    for (listener, socket) in bound {
        let (tx, limiter) = (tx.clone(), limiter.clone());
        thread::spawn(move || {
            let _ = tx.send(serve(listener, &socket, &limiter));
        });
    }
    Ok(Some(rx))
}

/// `run` mode ([`run_child`]): the child's status becomes the shim's; a listener's end ends the
/// child first, then the shim with [`LISTENER_LOST`] and one line saying why.
fn run(command: &[String], ends: Option<&Receiver<io::Result<()>>>) -> io::Result<ExitCode> {
    match run_child(command, ends, CHILD_POLL)? {
        RunEnd::Exited(status) => Ok(ExitCode::from(status_code(status))),
        RunEnd::ListenerLost(why) => {
            say_last(format!("sally-shim: {why}; the command was ended"));
            Ok(ExitCode::from(LISTENER_LOST))
        }
    }
}
