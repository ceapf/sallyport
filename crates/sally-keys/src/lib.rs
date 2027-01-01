//! The keys for recording a session's conversation, in a program of its own: neither `sally` nor
//! `sallyd` holds the `age` library. `sally` starts this program from its own folder for one step
//! (`Step`) and talks to it over two pipes (`wire`). No secret is in an argument, in the
//! environment, in a file or on stderr.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{self, Read, Write};

use rustix::process::{DumpableBehavior, Resource, Rlimit};
use zeroize::Zeroizing;

mod keys;
mod wire;

use keys::{KeyError, PrivateHalf, PublicHalf, WORK};

/// The one step that this program was started for: its only argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// `make`: a new pair. Takes the passphrase; gives the public half and the private half's file.
    Make,
    /// `lock`: takes a public half and a session's key; gives the key locked to it.
    Lock,
    /// `open`: takes the passphrase, the private half's file and a locked session's key; gives the
    /// key.
    Open,
}

impl Step {
    /// The step that `args` ask for: exactly one, by its name.
    fn of(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let (Some(name), None) = (args.next(), args.next()) else {
            return None;
        };
        match name.to_str()? {
            "make" => Some(Self::Make),
            "lock" => Some(Self::Lock),
            "open" => Some(Self::Open),
            _ => None,
        }
    }
}

/// No core dumps ([`core_limit`]), and a process that no other one of the same user can open from
/// now on. One that opened it before keeps what it has.
///
/// # Errors
/// The kernel's error.
pub fn harden() -> rustix::io::Result<()> {
    let limit = core_limit(rustix::process::getrlimit(Resource::Core).maximum);
    let least = Rlimit {
        current: Some(limit),
        maximum: Some(limit),
    };
    rustix::process::setrlimit(Resource::Core, least)?;
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)
}

/// The limit for core dumps, soft and hard, under the `hard` one that the program was started with
/// (`None`: there is none): 1, or 0 where that is the most it may be. It stands beside the other
/// half of [`harden`], not in its place: a program that is not dumpable leaves no dump.
fn core_limit(hard: Option<u64>) -> u64 {
    hard.map_or(1, |most| most.min(1))
}

/// Does the step that `args` name: greets, which says that the process is hardened and that the
/// secrets may come, reads the request to its end and writes the answer.
///
/// # Errors
/// No such step, or a pipe that failed. A request that is refused is an answer, not an error.
pub fn serve(
    args: impl Iterator<Item = OsString>,
    from: &mut dyn Read,
    to: &mut dyn Write,
) -> io::Result<()> {
    let Some(step) = Step::of(args) else {
        return Err(io::Error::other(
            "it is started by `sally recording`, not by hand",
        ));
    };
    to.write_all(wire::GREETING)?;
    to.flush()?;
    // One byte of room past the bound: the buffer never grows and leaves no copy behind.
    let mut request = Zeroizing::new(Vec::with_capacity(wire::MAX_REQUEST + 1));
    let most = u64::try_from(wire::MAX_REQUEST + 1).unwrap_or(u64::MAX);
    from.take(most).read_to_end(&mut request)?;
    to.write_all(&wire::answer(&answer(step, &request, WORK)))?;
    to.flush()
}

/// What `step` makes of `request`, a passphrase at the cost of `work` ([`WORK`]).
fn answer(step: Step, request: &[u8], work: u8) -> Result<Vec<Zeroizing<Vec<u8>>>, KeyError> {
    if request.len() > wire::MAX_REQUEST {
        return Err(KeyError::Request);
    }
    match step {
        Step::Make => {
            let [passphrase] = wire::fields(request)?;
            let private = PrivateHalf::generate();
            let file = private.lock(text(passphrase)?, work)?;
            Ok(vec![
                private.public().to_string().into_bytes().into(),
                file.into(),
            ])
        }
        Step::Lock => {
            let [public, key] = wire::fields(request)?;
            let locked = PublicHalf::parse(text(public)?)?.lock(key)?;
            Ok(vec![locked.into()])
        }
        Step::Open => {
            let [passphrase, file, locked] = wire::fields(request)?;
            let private = PrivateHalf::open(file, text(passphrase)?)?;
            Ok(vec![private.unlock(locked)?])
        }
    }
}

/// `field` as a text that is not empty.
fn text(field: &[u8]) -> Result<&str, KeyError> {
    match std::str::from_utf8(field) {
        Ok(t) if !t.is_empty() => Ok(t),
        _ => Err(KeyError::Request),
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
