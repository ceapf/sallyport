//! `sally`'s own two standard streams. A write to a terminal can fail half way: one that another
//! program left in non-blocking mode takes only a part of a long output. What `sally` writes next
//! must not go on in the row that was cut there, and nobody who writes it has to remember that:
//! a stream here starts a new row by itself, whatever is written and on whichever of the two.
//!
//! On a terminal nothing is held back either. Standard output as the library has it keeps what a
//! write did not get out and sends it with a later one, when the cursor may be behind a row of
//! standard error's.

use std::cell::Cell;
use std::io::{self, IsTerminal, Stderr, Stdout, Write};
use std::os::fd::AsFd;
use std::rc::Rc;

use crate::approve::{Size, terminal_size};
use crate::marked::Sink;

/// Two streams that may be one terminal.
pub struct Both<A, B> {
    /// The one for results.
    pub out: Stdio<A>,
    /// The one for everything else.
    pub err: Stdio<B>,
}

/// Standard output and standard error, for one command.
#[must_use]
pub fn both() -> Both<Direct<Stdout>, Direct<Stderr>> {
    Both::of(Direct::on(io::stdout()), Direct::on(io::stderr()))
}

impl<A: Sink, B: Sink> Both<A, B> {
    pub(crate) fn of(out: A, err: B) -> Self {
        let (cut_out, cut_err) = <(Rc<Cell<bool>>, Rc<Cell<bool>>)>::default();
        Self {
            out: Stdio {
                terminal: out.terminal().is_some(),
                w: out,
                cut: Rc::clone(&cut_out),
                others: Rc::clone(&cut_err),
            },
            err: Stdio {
                terminal: err.terminal().is_some(),
                w: err,
                cut: cut_err,
                others: cut_out,
            },
        }
    }
}

/// One of the two.
pub struct Stdio<W> {
    w: W,
    terminal: bool,
    /// The terminal did not take a write, and this stream wrote nothing there since: the cursor can
    /// be anywhere in a row.
    cut: Rc<Cell<bool>>,
    /// The same of the other stream. A write that fails on one cuts both, as the two may share the
    /// terminal; the other one can get an empty row by it, where they do not or where the cut row
    /// has ended since. So while one has a row open that it goes on with, nothing is written on the
    /// other.
    others: Rc<Cell<bool>>,
}

impl<W: Write> Stdio<W> {
    /// Writes some of `buf`, which is not empty, on the terminal. An interrupted write has written
    /// nothing, and whoever writes tries it again.
    fn send(&mut self, buf: &[u8]) -> io::Result<usize> {
        let sent = self.w.write(buf);
        match &sent {
            Ok(1..) => self.cut.set(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(0) | Err(_) => {
                self.cut.set(true);
                self.others.set(true);
            }
        }
        sent
    }
}

impl<W: Write> Write for Stdio<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.terminal {
            return self.w.write(buf);
        }
        let Some(first) = buf.first() else {
            return Ok(0);
        };
        // A newline of the text's own ends the cut row as well. One that is not taken is a write
        // that failed: nothing of the text goes on in that row.
        if self.cut.get() && *first != b'\n' && self.send(b"\n")? == 0 {
            return Ok(0);
        }
        self.send(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

impl<W: Sink> Sink for Stdio<W> {
    fn terminal(&self) -> Option<Size> {
        self.w.terminal()
    }
}

/// A standard stream that is written past its buffer where it is a terminal: what a write there did
/// not take is lost, and never comes later.
pub struct Direct<T> {
    stream: T,
    terminal: bool,
}

impl<T: IsTerminal> Direct<T> {
    fn on(stream: T) -> Self {
        Self {
            terminal: stream.is_terminal(),
            stream,
        }
    }
}

impl<T: Write + AsFd> Write for Direct<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.terminal {
            return Ok(rustix::io::write(&self.stream, buf)?);
        }
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl<T: Write + AsFd> Sink for Direct<T> {
    fn terminal(&self) -> Option<Size> {
        self.terminal.then(|| terminal_size(&self.stream))
    }
}

#[cfg(test)]
#[path = "stdio_tests.rs"]
mod tests;
