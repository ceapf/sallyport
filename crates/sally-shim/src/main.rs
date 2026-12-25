//! `sally-shim` binary: see the library docs. It only wires the library's entry together.
#![forbid(unsafe_code)]

use std::sync::Arc;

use sally_shim::entry::{self, CHILD_POLL, Wiring};
use sally_shim::output::OUT_SOCKET;
use sally_shim::{END_WAIT, LAST_LINE_WAIT, serve};

fn main() {
    let wiring = Wiring {
        serve,
        exit: Arc::new(|code| std::process::exit(code)),
        end_wait: END_WAIT,
        last_line_wait: LAST_LINE_WAIT,
        poll: CHILD_POLL,
        out: OUT_SOCKET.into(),
    };
    // The same exit path as the ender's, never a return from main: an ender thread may be
    // exiting at the same moment, and one path keeps the two exits alike.
    std::process::exit(i32::from(entry::main(std::env::args_os().skip(1), &wiring)));
}
