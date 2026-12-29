//! `sally-keys`: started by `sally`, one step each time ([`sally_keys`]).
#![forbid(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::process::ExitCode;

fn main() -> ExitCode {
    // First of all: from here on it leaves no core dump, and no other process of the user opens it.
    if let Err(e) = sally_keys::harden() {
        eprintln!("sally-keys: core dumps could not be turned off: {e}");
        return ExitCode::FAILURE;
    }
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sally-keys: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The step, over the two pipes themselves: the standard library's own stdin and stdout have
/// buffers that nothing wipes.
fn serve() -> io::Result<()> {
    let mut from = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut to = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    sally_keys::serve(std::env::args_os().skip(1), &mut from, &mut to)
}
