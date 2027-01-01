//! `sally recording setup`: has `sally-keys` make the owner's key pair for recordings of a session's
//! conversation ([`program`]), puts the public half into `config.toml` and the private half, locked
//! with a passphrase, into a new file that the user names. What a recorded session's create takes
//! from it is in [`session`].
//!
//! It leaves both halves or neither. The private half is written first and tried, by opening a
//! sample with its file; only a pair that works is configured, and when it cannot be, the file goes
//! too. A kill between the two, Ctrl-C included, leaves the locked file alone, which nothing uses.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use sally_core::config::{MAX_CONFIG_BYTES, parse_config, read_config, with_recording_key};
use sally_core::trusted::{ChangeError, change_trusted};
use zeroize::Zeroizing;

use crate::commands::Out;
use crate::consent::digest;
use crate::secrets::{TTY_MAX_VALUE_BYTES, ValueError};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED, clean};

pub mod keys;
pub mod program;
pub mod session;

use keys::{PublicKey, SessionKey};
use program::{MAX_FILE_BYTES, Pair, Program, ProgramError};

/// Asks for a line that is not shown, after the prompt it is given.
pub type AskHidden<'a> = &'a mut dyn FnMut(&str) -> Result<Zeroizing<String>, ValueError>;

/// What [`setup`] is given.
pub struct Setup<'a> {
    /// `config.toml`.
    pub config: &'a Path,
    /// The new file for the private half.
    pub key_file: &'a Path,
    /// The passphrase's prompt.
    pub ask: AskHidden<'a>,
    /// What makes the pair and tries it.
    pub program: &'a Program,
}

/// `sally recording setup FILE`.
pub fn setup(s: Setup<'_>, o: &mut Out<'_>) -> u8 {
    let (config, key_file) = (s.config, s.key_file);
    let public = match make(s) {
        Ok(public) => public,
        Err(stop) => {
            let _ = writeln!(o.err, "sally: {}", clean::line(&stop.text).text);
            return stop.code;
        }
    };
    let shown = |path: &Path| clean::line(&path.display().to_string()).text;
    let said = writeln!(
        o.out,
        "Made a key pair for recordings.\n\
         public key: SHA-256 {}, in {}\n\
         private key: {}, locked with your passphrase\n\
         Write the SHA-256 down, and keep this file off this computer: a lost key means lost \
         recordings, and so does a lost passphrase.\n\
         A run is recorded when its manifest has `audit.record: conversation`. No command opens a \
         recording yet.",
        public.fingerprint(),
        shown(config),
        shown(key_file),
    );
    if said.and_then(|()| o.out.flush()).is_err() {
        let _ = writeln!(
            o.err,
            "sally: the pair is made and configured, but this could not all be shown; the same \
             command prints the public key's SHA-256 again"
        );
        return EXIT_FAILED;
    }
    EXIT_OK
}

/// The steps of [`setup`]: a key that is configured, a name that is taken and a program that is not
/// to be trusted are refused before anything is asked, and again when it matters.
fn make(s: Setup<'_>) -> Result<PublicKey, Stop> {
    let now = read_config(s.config).map_err(|e| Stop::failed(e.to_string()))?;
    if let Some(key) = now.recording.public_key {
        return Err(Stop::configured(s.config, &key));
    }
    if s.key_file.symlink_metadata().is_ok() {
        return Err(Stop::taken(s.key_file));
    }
    if same_folder(s.config, s.key_file) {
        return Err(Stop::refused(format!(
            "{}: the folder of config.toml is for Sallyport's own files, which it replaces. Name a \
             file elsewhere; nothing was made",
            s.key_file.display()
        )));
    }
    let nothing = |e: ProgramError| Stop::failed(format!("{e}; nothing was made"));
    s.program.checked().map_err(nothing)?;
    let passphrase = passphrase(s.ask)?;
    let Pair { public, file } = s.program.make(&passphrase).map_err(nothing)?;
    let made = Made::write(s.key_file, &file)?;
    made.tried(s.program, &passphrase, public)
        .and_then(|tried| configure(s.config, tried))
        .map_err(|stop| stop.after(s.key_file))
}

/// Whether `a` and `b` are names in the same folder, however each is spelled. A folder that is not
/// there yet is no other one's.
fn same_folder(a: &Path, b: &Path) -> bool {
    let folder = |path: &Path| {
        let whole = std::path::absolute(path).ok()?;
        std::fs::canonicalize(whole.parent()?).ok()
    };
    folder(a).is_some_and(|a| folder(b) == Some(a))
}

/// The passphrase, asked twice.
fn passphrase(ask: AskHidden<'_>) -> Result<Zeroizing<String>, Stop> {
    let mut asked = |prompt: &str| {
        ask(prompt).map_err(|e| {
            let why = match &e {
                ValueError::Empty => "no passphrase was given".to_owned(),
                ValueError::Cancelled => "cancelled".to_owned(),
                ValueError::TooLongForTerminal => {
                    format!("the passphrase is too long (over {TTY_MAX_VALUE_BYTES} bytes)")
                }
                e => e.to_string(),
            };
            Stop {
                code: e.exit_code(),
                text: format!("{why}; nothing was made"),
            }
        })
    };
    let first = asked("passphrase for the private key (not shown): ")?;
    let again = asked("the same passphrase again: ")?;
    if *first != *again {
        return Err(Stop::refused(
            "the two passphrases differ; nothing was made".to_owned(),
        ));
    }
    Ok(first)
}

/// Puts the public half of `tried` into `config`, whose file is read again under its lock: a key
/// that came meanwhile stays. The private half's file is kept only then.
fn configure(config: &Path, mut tried: Tried<'_>) -> Result<PublicKey, Stop> {
    let failed =
        |why: String| Stop::failed(format!("{}: {why}; nothing was made", config.display()));
    let key = tried.public.to_string();
    let max = u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX);
    let changed = change_trusted(config, max, |old| {
        let old = String::from_utf8(old.unwrap_or_default())
            .map_err(|_| failed("is not UTF-8 text".to_owned()))?;
        let now = parse_config(&old).map_err(|e| failed(e.to_string()))?;
        if let Some(key) = now.recording.public_key {
            return Err(Stop::configured(config, &key));
        }
        with_recording_key(&old, &key)
            .map(String::into_bytes)
            .map_err(|e| failed(e.to_string()))
    });
    match changed {
        Ok(()) => {
            tried.made.kept = true;
            Ok(tried.public)
        }
        Err(ChangeError::Unchanged(stop)) => Err(stop),
        Err(ChangeError::File(e)) => Err(Stop::failed(format!("{e}; nothing was made"))),
    }
}

/// Why nothing was made: the exit code and what to say.
#[derive(Debug)]
struct Stop {
    code: u8,
    text: String,
}

impl Stop {
    fn refused(text: String) -> Self {
        Self {
            code: EXIT_REFUSED,
            text,
        }
    }

    fn failed(text: String) -> Self {
        Self {
            code: EXIT_FAILED,
            text,
        }
    }

    /// This, once the private half's file `path` was removed: it is said when that failed.
    fn after(self, path: &Path) -> Self {
        if path.symlink_metadata().is_err() {
            return self;
        }
        let text = format!(
            "{}; but {} could not be removed again: it is of no use",
            self.text,
            path.display()
        );
        Self { text, ..self }
    }

    /// Something has the name `path`.
    fn taken(path: &Path) -> Self {
        Self::refused(format!(
            "{}: exists already; it was not touched. Name a new file. If a setup that was stopped \
             half way left this one, it is of no use",
            path.display()
        ))
    }

    /// `config` holds the key `key` already.
    fn configured(config: &Path, key: &str) -> Self {
        Self::refused(format!(
            "{} has a recording key already (SHA-256 {}); nothing was changed. It is `public_key` \
             under [recording] there. If another key takes its place, the recordings made until \
             then still open only with the private key of now, and later ones only with the new \
             one. To make a new pair, take that table out first",
            config.display(),
            digest(key)
        ))
    }
}

/// The private half's new file. It is removed again unless it is kept.
struct Made<'a> {
    path: &'a Path,
    kept: bool,
}

impl<'a> Made<'a> {
    /// `bytes` in the new file `path`, 0600 whatever the umask, and on the disk.
    fn write(path: &'a Path, bytes: &[u8]) -> Result<Self, Stop> {
        let failed = |e: std::io::Error| Stop::failed(format!("{}: {e}", path.display()));
        let opened = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
        let mut file = match opened {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(Stop::taken(path)),
            Err(e) => return Err(failed(e)),
        };
        // From here on the file is this command's own, so an error removes it.
        let made = Self { path, kept: false };
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        let mode = file.metadata().map_err(failed)?.permissions().mode();
        if !is_private(mode) {
            return Err(Stop::failed(format!(
                "{}: this file system cannot keep the file to you alone (mode {:04o}). Name one \
                 elsewhere, and move it then",
                path.display(),
                mode & 0o7777
            )));
        }
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(failed)?;
        // The name too. A failure only makes that less sure over a power loss.
        let _ = std::path::absolute(path).map(|p| p.parent().map(|d| File::open(d)?.sync_all()));
        Ok(made)
    }

    /// The file, once `program` opened with it, as it is on the disk, and with `passphrase` a
    /// sample that it had locked to `public`.
    fn tried(
        self,
        program: &Program,
        passphrase: &str,
        public: PublicKey,
    ) -> Result<Tried<'a>, Stop> {
        let wrong = |why: &str| {
            Stop::failed(format!(
                "the new key does not work: {why}; nothing was made"
            ))
        };
        let sample = SessionKey::generate().map_err(|e| wrong(&e))?;
        let locked = program
            .lock(&public, &sample)
            .map_err(|e| wrong(&e.to_string()))?;
        match open_with(program, self.path, passphrase, &locked) {
            Ok(back) if back.is(&sample) => Ok(Tried { made: self, public }),
            Ok(_) => Err(wrong("it opens something else")),
            Err(e) => Err(wrong(&e)),
        }
    }
}

impl Drop for Made<'_> {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

/// A private half's file that works, and the public half that goes with it. Only this is ever
/// configured.
struct Tried<'a> {
    made: Made<'a>,
    public: PublicKey,
}

/// Whether only the file's owner can read or write it, and nobody can run it.
fn is_private(mode: u32) -> bool {
    mode & 0o7777 == 0o600
}

/// The session's key in `locked`, opened by `program` with the private key's file `path` and its
/// `passphrase`.
///
/// # Errors
/// What is wrong, and the file if it is the file.
pub fn open_with(
    program: &Program,
    path: &Path,
    passphrase: &str,
    locked: &[u8],
) -> Result<SessionKey, String> {
    let named = |why: &dyn std::fmt::Display| format!("{}: {why}", path.display());
    let file = read_key_file(path).map_err(|why| named(&why))?;
    program
        .open(passphrase, &file, locked)
        .map_err(|e| match e {
            ProgramError::Passphrase | ProgramError::File => named(&e),
            e => e.to_string(),
        })
}

/// The bytes of the regular file `path`, no link followed, at most [`MAX_FILE_BYTES`].
fn read_key_file(path: &Path) -> Result<Vec<u8>, String> {
    // NONBLOCK: a FIFO is refused below instead of waited for.
    let flags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK);
    let fd = sally_core::fd::open(path, flags, Mode::empty()).map_err(|e| match e {
        rustix::io::Errno::LOOP => "a symlink is not followed".to_owned(),
        e => e.to_string(),
    })?;
    let file = File::from(fd);
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("not a regular file".to_owned());
    }
    let mut bytes = Vec::new();
    let max = u64::try_from(MAX_FILE_BYTES).unwrap_or(u64::MAX);
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(format!("is larger than {MAX_FILE_BYTES} bytes"));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "recording_tests.rs"]
pub(crate) mod tests;
