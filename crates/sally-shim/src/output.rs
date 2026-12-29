//! `run` mode's output: three connections to the server's output socket, opened before the
//! command starts. Each sends one byte that names it, first: the command's standard output, its
//! standard error, and the report of how it ended.
//!
//! The command is given the first two as its descriptors 1 and 2 and nothing of the third: all
//! three are close-on-exec, and this process keeps no copy of the first two, so each ends with
//! the last process of the command that holds it. The relay's own lines never travel here; they
//! go to its standard error.

use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{ExitStatus, Stdio};

use crate::relay::Limiter;

/// The output socket in a harness's container. Fixed here: no argument or variable names it.
pub const OUT_SOCKET: &str = "/run/sallyport/out.sock";

/// The first byte of the connection that carries the command's standard output.
pub const STDOUT: u8 = b'1';
/// The first byte of the connection that carries the command's standard error.
pub const STDERR: u8 = b'2';
/// The first byte of the connection that carries the report.
pub const REPORT: u8 = b'r';

/// The command's two output connections, for it alone.
#[derive(Debug)]
pub struct Streams {
    out: UnixStream,
    err: UnixStream,
}

impl Streams {
    /// The command's standard output and error.
    #[must_use]
    pub fn into_stdio(self) -> (Stdio, Stdio) {
        (
            OwnedFd::from(self.out).into(),
            OwnedFd::from(self.err).into(),
        )
    }
}

/// How the command ended, for the server: the sandbox's own word, never evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    /// It exited with this status.
    Exited(u8),
    /// This signal ended it.
    Signalled(u8),
    /// The relay was ended first, and ended it.
    Relay,
}

impl Report {
    /// The report of a command that ended with `status`; `None` for one that says neither a
    /// status nor a signal of one byte.
    #[must_use]
    pub fn of(status: ExitStatus) -> Option<Self> {
        let byte = |n: i32| u8::try_from(n).ok();
        match (status.code(), status.signal()) {
            (Some(code), _) => byte(code).map(Self::Exited),
            (None, signal) => signal.and_then(byte).map(Self::Signalled),
        }
    }

    /// Its bytes on the wire: `e` and the status, `s` and the signal, or `l`.
    #[must_use]
    pub fn bytes(self) -> Vec<u8> {
        match self {
            Self::Exited(status) => vec![b'e', status],
            Self::Signalled(signal) => vec![b's', signal],
            Self::Relay => vec![b'l'],
        }
    }
}

/// The connection for the report. Dropped without one, it says nothing.
#[derive(Debug)]
pub struct Reporter(UnixStream);

impl Reporter {
    /// Sends `report` and closes the connection. A failed write is ignored: it changes no exit
    /// status. A few bytes into a connection that holds none never wait.
    pub fn send(mut self, report: Report) {
        let _ = self.0.write_all(&report.bytes());
    }
}

/// Opens the three connections to `socket`, each named by its first byte. The connects are made
/// through `limiter`, so its watchdog sees one that stays pending ([`Limiter::connect`]).
///
/// # Errors
/// A connection that could not be made or named; the error names the step, never the path.
pub fn open(limiter: &Limiter, socket: &Path) -> io::Result<(Streams, Reporter)> {
    let named = |name: u8| {
        let mut stream = limiter.connect(socket)?;
        stream.write_all(&[name])?;
        Ok(stream)
    };
    let step = |e: io::Error| {
        let kind = e.kind();
        io::Error::new(
            kind,
            format!("the output socket could not be opened: {kind}"),
        )
    };
    let out = named(STDOUT).map_err(step)?;
    let err = named(STDERR).map_err(step)?;
    let report = named(REPORT).map_err(step)?;
    Ok((Streams { out, err }, Reporter(report)))
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
