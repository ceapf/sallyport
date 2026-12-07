//! `sally-shim` binary: see the library docs. It only wires the library's entry together.
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use sally_shim::entry::{self, CHILD_POLL, Wiring};
use sally_shim::{END_WAIT, LAST_LINE_WAIT, serve};

fn main() -> ExitCode {
    let wiring = Wiring {
        serve,
        exit: Arc::new(|code| std::process::exit(code)),
        end_wait: END_WAIT,
        last_line_wait: LAST_LINE_WAIT,
        poll: CHILD_POLL,
    };
    ExitCode::from(entry::main(std::env::args_os().skip(1), &wiring))
}
