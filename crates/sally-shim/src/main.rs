//! `sally-shim` binary: see the library docs.
#![forbid(unsafe_code)]

use std::io::{Write, stderr, stdin, stdout};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use sally_shim::args::USAGE;
use sally_shim::{Limiter, Mode, bind, logger, parse_args, serve, stdio, watchdog};

/// Longest wait for a last line on the way out: a stderr that stopped draining must not keep a
/// relay that has to exit alive.
const LAST_LINE_WAIT: Duration = Duration::from_secs(1);

/// Writes a line to stderr, ignoring failure: `eprintln!` panics on a closed stderr.
fn say(msg: &str) {
    let _ = writeln!(stderr(), "{msg}");
}

/// [`say`] on a thread of its own, waiting at most [`LAST_LINE_WAIT`] for it: for the line
/// written just before the process exits, once the logger may hold stderr. A line that cannot
/// be written in time (or whose thread cannot start) is lost; the exit is not. No direct write
/// stands in when the thread cannot start (at the sandbox's `pids` limit): stderr is a blocking
/// descriptor, so any write to a pipe that stopped draining blocks for ever (in stdio mode too,
/// where no logger runs), and in listen mode the logger may also hold stderr's lock in such a
/// write. A direct write could keep a relay that has to exit alive
/// (`a_stalled_connect_ends_the_relay_while_its_stderr_is_stalled_too`).
fn say_last(msg: String) {
    let (done, written) = mpsc::channel();
    let writer = thread::Builder::new().spawn(move || {
        say(&msg);
        let _ = done.send(());
    });
    if writer.is_ok() {
        let _ = written.recv_timeout(LAST_LINE_WAIT);
    }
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
    match run(mode) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            say_last(format!("sally-shim: {e}"));
            ExitCode::from(1)
        }
    }
}

fn run(mode: Mode) -> std::io::Result<()> {
    match mode {
        Mode::Stdio(socket) => stdio(&socket, stdin(), stdout().lock()),
        Mode::Listen {
            specs,
            max_connections,
        } => {
            // Bind everything first so a bad port fails the whole start, not one listener.
            let mut bound = Vec::new();
            for spec in specs {
                bound.push((bind(&spec)?, spec.socket));
            }
            // The one logger thread, before readiness: from here on no accept loop or connection
            // writes to stderr itself. A logger that cannot start fails the start (exit 1).
            let log = logger(stderr())?;
            let limiter = Limiter::new(max_connections, log);
            // #313: a connect to the server's socket still pending past its bound means the
            // relay can serve no one (see `CONNECT_BOUND`): one line saying why, then exit 1.
            watchdog(&limiter, |waited| {
                say_last(format!(
                    "sally-shim: a connect to the server's socket is still pending after \
                     {waited:.1?}; exiting"
                ));
                std::process::exit(1);
            })?;
            // Readiness, part of the binary's contract (crate docs): one line per listener, only
            // after every bind succeeded, giving the bound address and never the socket path.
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
            drop(tx);
            // Any listener ending takes the whole process down: half a service is worse than a
            // visible failure the broker can see and act on.
            match rx.recv() {
                Ok(result) => result,
                Err(_) => Err(std::io::Error::other("listener threads vanished")),
            }
        }
    }
}
