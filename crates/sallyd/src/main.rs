//! `sallyd` daemon entry point: the daemon's life is `sallyd::daemon::serve` (Task 12), in a
//! process that has its own allocator settings (`daemon::process::with_allocator_settings`).
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

use sallyd::daemon::process;
use sallyd::daemon::serve::{self, DaemonError};
use sallyd::daemon::startup::StartError;
use sallyd::oplog::Oplog;

/// How long the last log lines may take to reach stderr before the process exits.
const LOG_FLUSH: Duration = Duration::from_secs(2);

/// The daemon's life, when this process is `ready` for it.
fn run(log: &Oplog, ready: Result<(), StartError>) -> Result<(), DaemonError> {
    ready?;
    serve::run(log)
}

fn main() -> ExitCode {
    // Before the log, which starts a thread: this may start the binary again in place. The ids are
    // checked first, and again by the `sallyd` that serves.
    let ready = process::check_own_ids().and_then(|()| process::with_allocator_settings());
    let log = Oplog::stderr();
    // A panic on this thread still flushes the log (the panic hook wrote its line).
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&log, ready)));
    let code = match ran {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(e)) => {
            log.error("daemon", "sallyd stopped", &[("error", &e.to_string())]);
            ExitCode::FAILURE
        }
        Err(_) => ExitCode::FAILURE,
    };
    log.flush(LOG_FLUSH);
    code
}
