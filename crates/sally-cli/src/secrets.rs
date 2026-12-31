//! `sally secrets set|list|rm`: the CLI edits the 0600 store directly,
//! through [`SecretStore`] only, holding the writers' lock across open, change and save.
//!
//! A value never comes from argv or the environment (SI-3). Piped stdin is one bounded read
//! with one trailing newline removed; a terminal gets a prompt with echo off, restored on every
//! return, Ctrl-C included: it cancels the prompt instead of killing the process. A signal
//! from outside the terminal (SIGTERM, SIGHUP) still ends it with echo and the signal keys off, and
//! line editing too while input is discarded; `stty echo isig icanon` turns them back on. The value
//! is read before the lock is taken, so no lock is held across a prompt. Messages never name the
//! secret or show its value.

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::termios::{
    LocalModes, OptionalActions, QueueSelector, SpecialCodeIndex, Termios, tcflush, tcgetattr,
    tcsetattr,
};
use sally_core::secrets::{MAX_VALUE_BYTES, SecretStore, SecretsError, SetOutcome, is_secret_name};
use zeroize::Zeroizing;

use crate::commands::Out;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED, clean};

/// Printed after a secrets command line that was not understood, or that gave an illegal name
/// (maintainer ruling, 2026-11-14). It repeats no argument: a value typed where it does not
/// belong is already in argv and may be in shell history, and must not reach the terminal or a
/// log too.
pub const ARGV_WARNING: &str = "\
If a secret value was on that command line, it may now be in your shell history: rotate the \
secret.\nA value is never an argument. Run `sally secrets set NAME` and type it at the prompt \
(not shown), or pipe it on stdin: `sally secrets set NAME < file`.\nusage: sally secrets set \
NAME | sally secrets list | sally secrets rm NAME";

/// Whether a command line that did not parse also gets [`ARGV_WARNING`] after the fixed parse
/// error ([`crate::usage::parse_error`]): any argument holding `secret` or `token` in any
/// case, so `secret` and `Secrets` typos count too, and a value typed after
/// `--use-hub-token`. A false match only adds the warning.
#[must_use]
pub fn names_secrets(args: &[std::ffi::OsString]) -> bool {
    let holds = |arg: &[u8], word: &[u8]| {
        arg.windows(word.len())
            .any(|w| w.eq_ignore_ascii_case(word))
    };
    args.iter().any(|a| {
        let arg = a.as_encoded_bytes();
        holds(arg, b"secret") || holds(arg, b"token")
    })
}

/// The longest value typed at the prompt. A canonical-mode terminal line holds
/// at most 4095 bytes and the kernel drops the rest without an error, so a line of 4095 cannot
/// be told from a cut one (probed: PROBE_NOTES). Longer values come on stdin.
pub const TTY_MAX_VALUE_BYTES: usize = 4094;

/// Why no value was read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ValueError {
    /// Over [`MAX_VALUE_BYTES`].
    #[error("the value is longer than {MAX_VALUE_BYTES} bytes")]
    TooLong,
    /// Not UTF-8.
    #[error("the value is not UTF-8")]
    NotUtf8,
    /// Nothing was entered.
    #[error("no value was given")]
    Empty,
    /// The terminal could not be set up or read; nothing was read with echo on.
    #[error("the terminal: {0}")]
    Terminal(String),
    /// What was typed or pasted could not be discarded to its end, before the prompt or after it.
    #[error(
        "the terminal: {0}; no value was taken, and the rest of what was typed or pasted may reach \
         the shell"
    )]
    Unquiet(String),
    /// Reading stdin failed.
    #[error("stdin: {0}")]
    Read(String),
    /// The interrupt character (Ctrl-C) was typed at the prompt.
    #[error("cancelled; nothing stored")]
    Cancelled,
    /// Over [`TTY_MAX_VALUE_BYTES`] at the prompt.
    #[error(
        "the value is too long to type at the prompt (over {TTY_MAX_VALUE_BYTES} bytes); pipe it \
         on stdin: `sally secrets set NAME < file`"
    )]
    TooLongForTerminal,
}

impl ValueError {
    /// The exit code: 2 when the terminal or stdin could not be read, 1 when
    /// what was given was refused or the prompt was cancelled.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Terminal(_) | Self::Unquiet(_) | Self::Read(_) => EXIT_FAILED,
            Self::TooLong
            | Self::NotUtf8
            | Self::Empty
            | Self::Cancelled
            | Self::TooLongForTerminal => EXIT_REFUSED,
        }
    }
}

/// Piped input: everything up to EOF (at most [`MAX_VALUE_BYTES`] plus a newline), with one
/// trailing `\n` removed.
///
/// # Errors
/// [`ValueError`].
pub fn read_piped(r: &mut dyn Read) -> Result<Zeroizing<String>, ValueError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_VALUE_BYTES.saturating_add(2)));
    let cap = u64::try_from(MAX_VALUE_BYTES.saturating_add(2)).unwrap_or(u64::MAX);
    r.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| ValueError::Read(e.to_string()))?;
    finish(buf)
}

/// One line typed at a terminal, read a byte at a time into wiped
/// buffers: up to `\n` (removed) or EOF. The `cancel` byte ends it with
/// [`ValueError::Cancelled`]; more than [`TTY_MAX_VALUE_BYTES`] is
/// [`ValueError::TooLongForTerminal`], since the kernel would have cut the line silently.
///
/// # Errors
/// [`ValueError`].
pub fn read_line(r: &mut dyn Read, cancel: Option<u8>) -> Result<Zeroizing<String>, ValueError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(TTY_MAX_VALUE_BYTES.saturating_add(1)));
    let mut byte = Zeroizing::new([0_u8; 1]);
    loop {
        match r.read(&mut *byte) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ValueError::Read(e.to_string())),
        }
        let [b] = *byte;
        if Some(b) == cancel {
            return Err(ValueError::Cancelled);
        }
        if b == b'\n' {
            break;
        }
        buf.push(b);
        if buf.len() > TTY_MAX_VALUE_BYTES {
            return Err(ValueError::TooLongForTerminal);
        }
    }
    finish(buf)
}

fn finish(mut buf: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, ValueError> {
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.len() > MAX_VALUE_BYTES {
        return Err(ValueError::TooLong);
    }
    if buf.is_empty() {
        return Err(ValueError::Empty);
    }
    let bytes = std::mem::take(&mut *buf);
    match String::from_utf8(bytes) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            // The rejected bytes are wiped too.
            drop(Zeroizing::new(e.into_bytes()));
            Err(ValueError::NotUtf8)
        }
    }
}

/// Discards the unread input of `tty` and gives it `settings`, which it gets even if the input could
/// not be discarded. The call that sets them empties the line buffer alone, which holds 4095 bytes:
/// what waits behind a full one would come after it, as if typed then. So all is discarded first.
fn discard_and_set(tty: &std::fs::File, settings: &Termios) -> rustix::io::Result<()> {
    // No `?` here: a terminal left without echo is worse than an error told one call later.
    let discarded = tcflush(tty, QueueSelector::IFlush);
    tcsetattr(tty, OptionalActions::Flush, settings).and(discarded)
}

/// How a drain waits.
#[derive(Debug, Clone, Copy)]
struct Drain {
    /// With nothing typed for this long, a paste has ended. Measured: under 1 ms pass between two
    /// parts of one, 64 KiB or 1 MiB, also through a terminal multiplexer (PROBE_NOTES).
    quiet: Duration,
    /// Input that goes on for this long is an error.
    most: Duration,
}

const DRAIN: Drain = Drain {
    quiet: Duration::from_millis(100),
    most: Duration::from_secs(5),
};

/// Discards the input of `tty` until none has come for a while, so to the end of a paste that is
/// still arriving, and gives it `settings`, which it gets after an error too. Nothing is read.
/// Meanwhile echo and the signal keys are off, and so is line mode: with it the terminal would tell
/// of a paste without a newline only at its end.
fn drain_and_set(tty: &std::fs::File, settings: &Termios, times: Drain) -> io::Result<()> {
    let drained = drain(tty, times);
    // No `?` here either ([`discard_and_set`]).
    let set = discard_and_set(tty, settings);
    drained.and(set.map_err(Into::into))
}

fn drain(tty: &std::fs::File, times: Drain) -> io::Result<()> {
    let mut raw = tcgetattr(tty)?;
    let off = LocalModes::ECHO.union(LocalModes::ISIG.union(LocalModes::ICANON));
    raw.local_modes.remove(off);
    // One byte is input, at once.
    raw.special_codes[SpecialCodeIndex::VMIN] = 1;
    raw.special_codes[SpecialCodeIndex::VTIME] = 0;
    tcsetattr(tty, OptionalActions::Now, &raw)?;
    let began = Instant::now();
    until_quiet(
        times,
        || began.elapsed(),
        |time| {
            let time = Timespec::try_from(time).map_err(|_| Errno::INVAL)?;
            let mut asked = [PollFd::new(tty, PollFlags::IN)];
            Ok(poll(&mut asked, Some(&time))? > 0)
        },
        || tcflush(tty, QueueSelector::IFlush),
    )
}

/// Asks `comes` whether something comes within the time given, and calls `discard` if so, until
/// nothing does. A wait that a signal cut short begins again; `since` goes on counting.
fn until_quiet(
    times: Drain,
    since: impl Fn() -> Duration,
    mut comes: impl FnMut(Duration) -> Result<bool, Errno>,
    mut discard: impl FnMut() -> Result<(), Errno>,
) -> io::Result<()> {
    while since() < times.most {
        match comes(times.quiet) {
            Ok(true) => discard()?,
            Ok(false) => return Ok(()),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::other("input kept coming"))
}

/// A terminal with other settings for a while: [`Quiet::back`], or letting go of it, puts back those
/// it had. That is tried once.
pub(crate) struct Quiet<'a> {
    tty: &'a std::fs::File,
    /// The settings read just before the change; `None` once putting them back was tried.
    saved: Option<Termios>,
    /// The settings that it has now.
    quiet: Termios,
}

impl<'a> Quiet<'a> {
    /// `tty` with its settings changed by `change`, its unread input discarded.
    pub(crate) fn set(
        tty: &'a std::fs::File,
        change: impl FnOnce(&mut Termios),
    ) -> rustix::io::Result<Self> {
        // In the background the kernel stops the process at this call, which changes no setting:
        // what is read next is what the terminal has once the process is in front.
        tcflush(tty, QueueSelector::IFlush)?;
        let saved = tcgetattr(tty)?;
        let mut quiet = saved.clone();
        change(&mut quiet);
        // Before the change: a discard that fails may leave the terminal changed.
        let changed = Self {
            tty,
            saved: Some(saved),
            quiet,
        };
        discard_and_set(tty, &changed.quiet)?;
        Ok(changed)
    }

    /// Discards the input until none has come for a while; the terminal keeps its changed settings.
    fn drained(&self, times: Drain) -> io::Result<()> {
        drain_and_set(self.tty, &self.quiet, times)
    }

    /// Discards the input until none has come for a while, then puts the settings back: nothing
    /// that was typed meanwhile, or pasted and still arriving, is shown or read. An error says that
    /// some of it may still come.
    pub(crate) fn back(self) -> io::Result<()> {
        self.back_within(DRAIN)
    }

    fn back_within(mut self, times: Drain) -> io::Result<()> {
        match self.saved.take() {
            Some(saved) => drain_and_set(self.tty, &saved, times),
            None => Ok(()),
        }
    }
}

/// The way out of a panic, or behind an error: what has arrived is discarded, with no wait.
impl Drop for Quiet<'_> {
    fn drop(&mut self) {
        if let Some(saved) = self.saved.take() {
            let _ = discard_and_set(self.tty, &saved);
        }
    }
}

/// One line from the terminal `tty` with echo off, after `prompt` on `err`. Line editing stays
/// on. The terminal's interrupt character (Ctrl-C) ends the line as a cancel instead of a
/// signal, so echo comes back after it too. On every return the saved settings are restored and the
/// input is discarded until none has come for a while: the rest of a paste of several lines does not
/// reach the shell, unless it pauses for longer than that. Input that never pauses is an error, and
/// no value then. If the terminal cannot be set up, nothing is read.
///
/// # Errors
/// [`ValueError`].
pub fn read_terminal(
    tty: &std::fs::File,
    prompt: &str,
    err: &mut dyn Write,
) -> Result<Zeroizing<String>, ValueError> {
    read_terminal_within(tty, prompt, err, DRAIN)
}

fn read_terminal_within(
    tty: &std::fs::File,
    prompt: &str,
    err: &mut dyn Write,
    times: Drain,
) -> Result<Zeroizing<String>, ValueError> {
    let mut cancel = None;
    let quiet = Quiet::set(tty, |modes| {
        modes.local_modes.remove(LocalModes::ECHO);
        // 0 is `_POSIX_VDISABLE` on Linux: no interrupt character, so signals stay as they are.
        cancel = Some(modes.special_codes[SpecialCodeIndex::VINTR]).filter(|c| *c != 0);
        if let Some(c) = cancel {
            modes.local_modes.remove(LocalModes::ISIG);
            modes.special_codes[SpecialCodeIndex::VEOL] = c;
        }
    })
    .map_err(|e| ValueError::Terminal(e.to_string()))?;
    let unquiet = |e: io::Error| ValueError::Unquiet(e.to_string());
    // Input typed before the prompt (already shown with echo on), or pasted and still arriving, is
    // discarded, not taken as the value (as glibc's getpass). Before the prompt is written, since
    // a person types as soon as it shows.
    quiet.drained(times).map_err(unquiet)?;
    let _ = write!(err, "{prompt}");
    let _ = err.flush();
    let mut reader = tty;
    let value = read_line(&mut reader, cancel);
    let _ = writeln!(err);
    quiet.back_within(times).map_err(unquiet)?;
    value
}

/// Core dumps off ([`core_limit`]) and the process non-dumpable, before a command does anything (as
/// `sallyd`'s `process::harden`).
///
/// # Errors
/// The `errno` of the call that failed.
pub fn harden() -> rustix::io::Result<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit};
    let limit = core_limit(rustix::process::getrlimit(Resource::Core).maximum);
    let least = Rlimit {
        current: Some(limit),
        maximum: Some(limit),
    };
    rustix::process::setrlimit(Resource::Core, least)?;
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)
}

/// The core limit, soft and hard, under the `hard` one that the process was started with (`None`:
/// unlimited): 1, for which the kernel starts no crash program of the host's, or 0 where no more
/// is allowed. With either, a process that is not dumpable leaves no dump.
fn core_limit(hard: Option<u64>) -> u64 {
    hard.map_or(1, |most| most.min(1))
}

/// `sally secrets set NAME`: `read` supplies the value (it is called only for a legal name).
pub fn set(
    path: &Path,
    name: &str,
    read: &mut dyn FnMut() -> Result<Zeroizing<String>, ValueError>,
    o: &mut Out<'_>,
) -> u8 {
    if !is_secret_name(name) {
        return usage(o, &SecretsError::InvalidName.to_string());
    }
    let mut value = match read() {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(o.err, "sally: {}", clean::line(&e.to_string()).text);
            return e.exit_code();
        }
    };
    let mut edit = || -> Result<SetOutcome, SecretsError> {
        let _lock = SecretStore::lock(path)?;
        let mut store = SecretStore::open(path)?;
        // Moved, not copied: the store owns (and wipes) the one plaintext copy from here.
        let done = store.set(name, std::mem::take(&mut *value))?;
        store.save()?;
        Ok(done)
    };
    match edit() {
        Ok(done) => {
            if done.short {
                let _ = writeln!(
                    o.err,
                    "warning: the value is short; a short value is redacted from responses less \
                     reliably"
                );
            }
            if done.escaped {
                let _ = writeln!(
                    o.err,
                    "warning: the value looks like escaped text, as in a URL or a JSON string; if \
                     it was copied from one, set it again unescaped; if it is right as it is, keep \
                     it: in rare cases such a value causes a log text to be withheld or a response \
                     to be refused or cut short"
                );
            }
            EXIT_OK
        }
        Err(e) => store_error(o, &e),
    }
}

/// `sally secrets list`: the names, one per line. Takes no lock.
pub fn list(path: &Path, o: &mut Out<'_>) -> u8 {
    match SecretStore::open(path) {
        Ok(store) => {
            for n in store.names() {
                let _ = writeln!(o.out, "{}", clean::line(n).text);
            }
            EXIT_OK
        }
        Err(e) => store_error(o, &e),
    }
}

/// `sally secrets rm NAME`: an absent name is exit 1 with nothing saved.
pub fn rm(path: &Path, name: &str, o: &mut Out<'_>) -> u8 {
    if !is_secret_name(name) {
        return usage(o, &SecretsError::InvalidName.to_string());
    }
    let edit = || -> Result<bool, SecretsError> {
        let _lock = SecretStore::lock(path)?;
        let mut store = SecretStore::open(path)?;
        if !store.remove(name) {
            return Ok(false);
        }
        store.save()?;
        Ok(true)
    };
    match edit() {
        Ok(true) => EXIT_OK,
        Ok(false) => refused(o, "no secret by that name"),
        Err(e) => store_error(o, &e),
    }
}

/// An illegal name may be a value typed where the name goes: the shell-history warning too.
fn usage(o: &mut Out<'_>, msg: &str) -> u8 {
    let _ = writeln!(o.err, "sally: {}\n{ARGV_WARNING}", clean::line(msg).text);
    EXIT_FAILED
}

fn refused(o: &mut Out<'_>, msg: &str) -> u8 {
    let _ = writeln!(o.err, "sally: {}", clean::line(msg).text);
    EXIT_REFUSED
}

/// An invalid value is refused (1); a store that cannot be read or written fails (2).
fn store_error(o: &mut Out<'_>, e: &SecretsError) -> u8 {
    let refusal = matches!(
        e,
        SecretsError::InvalidName | SecretsError::InvalidValue(_) | SecretsError::TooMany
    );
    let _ = writeln!(o.err, "sally: {}", clean::line(&e.to_string()).text);
    if refusal { EXIT_REFUSED } else { EXIT_FAILED }
}

#[cfg(test)]
#[path = "secrets_tests.rs"]
pub(crate) mod tests;
