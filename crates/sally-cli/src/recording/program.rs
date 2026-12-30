//! `sally-keys`, the program that makes a key pair, locks a session's key and opens it again. The
//! `age` library is in it and not in `sally`. It is started for one step each time, from the folder
//! that `sally` itself runs from and by its full path: never from `PATH` or the working folder, and
//! not when somebody else could have written it.
//!
//! Secrets go to it and come back over two pipes. Its one argument is the step's name, its
//! environment is empty, and what it says on stderr goes nowhere. It greets once it is hardened,
//! and only then the request is written. Its answer is bounded, and whatever is not in the form
//! below is no answer: a request and an answer are fields, each a length (4 bytes, the highest
//! first) and as many bytes; before an answer's fields stands a 0, and a refusal is one other byte.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use sally_core::config::check_trusted_binary;
use zeroize::Zeroizing;

use super::keys::{PublicKey, SESSION_KEY_BYTES, SessionKey};

/// The program's file name, beside `sally`.
const NAME: &str = "sally-keys";
/// What the program says once it is hardened and may be given a secret.
const GREETING: &[u8] = b"sally-keys 1\n";
/// The most bytes of an answer.
const MAX_ANSWER: usize = 16 * 1024;
/// The largest private-key file. One is under 4 KiB.
pub const MAX_FILE_BYTES: usize = 8 * 1024;
/// The largest locked session's key. One is under 2 KiB.
pub const MAX_LOCKED_BYTES: usize = 4 * 1024;
/// The bytes of a field's length.
const LENGTH: usize = size_of::<u32>();

/// Why a step gave nothing. No secret and nothing that the program said is in it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProgramError {
    /// The program was not started: missing, not to be trusted, or the system did not start it.
    #[error("{0}")]
    NotStarted(String),
    /// It was started and did not answer in its form.
    #[error("{NAME} did not answer: {0}")]
    NoAnswer(&'static str),
    /// It says that the request is not in its form.
    #[error("{NAME} did not take the request")]
    Request,
    /// The passphrase is another one, or the part of the file that it opens was changed.
    #[error("the passphrase does not open it (or its first part was changed)")]
    Passphrase,
    /// The private key's file is cut, changed, or not one of this kind.
    #[error("it was cut or changed, or it is no private key for recordings")]
    File,
    /// The locked session's key is cut, changed, or for another pair.
    #[error("the locked key was cut or changed, or it is for another private key")]
    Locked,
    /// The configured text is no key.
    #[error("the public key is no key for recordings")]
    Public,
    /// The library could not lock it.
    #[error("it could not be locked")]
    Lock,
}

/// What a new pair is: the public half, and the private half's file, locked with the passphrase.
#[derive(Debug)]
pub struct Pair {
    /// For `config.toml`.
    pub public: PublicKey,
    /// The bytes of the private half's file.
    pub file: Vec<u8>,
}

/// Where the program is.
#[derive(Debug, Clone)]
pub struct Program {
    folder: PathBuf,
}

impl Program {
    /// The one beside this process's own executable.
    ///
    /// # Errors
    /// [`ProgramError::NotStarted`]: the system does not say where that is.
    pub fn beside_sally() -> Result<Self, ProgramError> {
        let own = std::env::current_exe().map_err(|e| {
            ProgramError::NotStarted(format!("the folder that sally runs from is not known: {e}"))
        })?;
        Ok(Self::in_folder(own.parent().unwrap_or(Path::new("/"))))
    }

    /// The one in `folder`.
    #[must_use]
    pub fn in_folder(folder: &Path) -> Self {
        Self {
            folder: folder.to_owned(),
        }
    }

    /// The program's full path, once nobody but the user and root could have written it, its folder
    /// or one above, and it is in that folder itself and not behind a link to another one.
    ///
    /// # Errors
    /// [`ProgramError::NotStarted`], naming the path and what is wrong.
    pub(super) fn checked(&self) -> Result<PathBuf, ProgramError> {
        let path = self.folder.join(NAME);
        let real = check_trusted_binary(&path, NAME)
            .map_err(|e| ProgramError::NotStarted(e.to_string()))?;
        let folder = std::fs::canonicalize(&self.folder);
        if folder.is_ok_and(|f| f.join(NAME) == real) {
            return Ok(real);
        }
        Err(ProgramError::NotStarted(format!(
            "{NAME}: {}: is a link; the program itself has to be there",
            path.display()
        )))
    }

    /// A new pair, its private half locked with `passphrase`.
    ///
    /// # Errors
    /// [`ProgramError`].
    pub fn make(&self, passphrase: &str) -> Result<Pair, ProgramError> {
        let answer = self.step("make", &[passphrase.as_bytes()])?;
        let [public, file] = fields(&answer)?;
        let public = std::str::from_utf8(public)
            .ok()
            .and_then(PublicKey::parse)
            .ok_or(ProgramError::NoAnswer("its public key is none"))?;
        Ok(Pair {
            public,
            file: within(file, MAX_FILE_BYTES)?.to_vec(),
        })
    }

    /// `key` locked to `public`: only the private half opens it.
    ///
    /// # Errors
    /// [`ProgramError`].
    pub fn lock(&self, public: &PublicKey, key: &SessionKey) -> Result<Vec<u8>, ProgramError> {
        let answer = self.step("lock", &[public.as_str().as_bytes(), key.expose()])?;
        let [locked] = fields(&answer)?;
        Ok(within(locked, MAX_LOCKED_BYTES)?.to_vec())
    }

    /// The session's key in `locked`, opened with the private key in `file`, the bytes of its file,
    /// and its `passphrase`.
    ///
    /// # Errors
    /// [`ProgramError`].
    pub fn open(
        &self,
        passphrase: &str,
        file: &[u8],
        locked: &[u8],
    ) -> Result<SessionKey, ProgramError> {
        if locked.len() > MAX_LOCKED_BYTES {
            return Err(ProgramError::Locked);
        }
        let answer = self.step("open", &[passphrase.as_bytes(), file, locked])?;
        let [key] = fields(&answer)?;
        let key = <&[u8; SESSION_KEY_BYTES]>::try_from(key)
            .map_err(|_| ProgramError::NoAnswer("its key has not the length of one"))?;
        Ok(SessionKey::of(key))
    }

    /// Starts the program for `step`, gives it `fields` and takes its answer's.
    fn step(&self, step: &str, fields: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>, ProgramError> {
        let path = self.checked()?;
        let child = Command::new(&path)
            .arg(step)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| ProgramError::NotStarted(format!("{NAME}: {}: {e}", path.display())))?;
        let mut child = Started(child);
        let answer = child.talk(&request(fields))?;
        let ended = child.0.wait();
        if !ended.is_ok_and(|s| s.success()) {
            return Err(ProgramError::NoAnswer("it failed"));
        }
        done(answer)
    }
}

/// The running program. It is killed, if it still runs, and waited for.
struct Started(Child);

impl Started {
    /// Its greeting, then `request`, then its answer to the end, at most [`MAX_ANSWER`] bytes.
    fn talk(&mut self, request: &[u8]) -> Result<Zeroizing<Vec<u8>>, ProgramError> {
        let (Some(mut to), Some(mut from)) = (self.0.stdin.take(), self.0.stdout.take()) else {
            return Err(ProgramError::NoAnswer("it has no pipes"));
        };
        let mut greeting = [0; GREETING.len()];
        if from.read_exact(&mut greeting).is_err() || greeting != GREETING {
            return Err(ProgramError::NoAnswer("it is another program or version"));
        }
        // It may answer before it has read everything, so a write that fails decides nothing: a
        // program that was given a part of its request refuses that, or gives no answer.
        let _ = to.write_all(request);
        drop(to);
        // Room for one byte past the bound, so that the buffer never grows and leaves a copy.
        let mut answer = Zeroizing::new(Vec::with_capacity(MAX_ANSWER + 1));
        let most = u64::try_from(MAX_ANSWER + 1).unwrap_or(u64::MAX);
        let read = from.take(most).read_to_end(&mut answer);
        if read.is_err() {
            return Err(ProgramError::NoAnswer("its answer could not be read"));
        }
        if answer.len() > MAX_ANSWER {
            return Err(ProgramError::NoAnswer("its answer is too long"));
        }
        Ok(answer)
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The bytes of a request with `fields`.
fn request(fields: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let room = fields.iter().map(|f| LENGTH + f.len()).sum();
    let mut all = Zeroizing::new(Vec::with_capacity(room));
    for field in fields {
        // The program refuses a request far below the bound of a length.
        let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
        all.extend_from_slice(&length.to_be_bytes());
        all.extend_from_slice(field);
    }
    all
}

/// `answer` if it is no refusal.
fn done(answer: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, ProgramError> {
    match answer[..] {
        [0, ..] => Ok(answer),
        [1] => Err(ProgramError::Request),
        [2] => Err(ProgramError::Passphrase),
        [3] => Err(ProgramError::File),
        [4] => Err(ProgramError::Locked),
        [5] => Err(ProgramError::Public),
        [6] => Err(ProgramError::Lock),
        _ => Err(ProgramError::NoAnswer("its answer is not in its form")),
    }
}

/// The `N` fields of an answer that [`done`] passed.
fn fields<const N: usize>(answer: &[u8]) -> Result<[&[u8]; N], ProgramError> {
    let wrong = ProgramError::NoAnswer("its answer is not in its form");
    let mut found = [&[][..]; N];
    let Some((_, mut rest)) = answer.split_first() else {
        return Err(wrong);
    };
    for field in &mut found {
        let Some((length, after)) = rest.split_first_chunk::<LENGTH>() else {
            return Err(wrong);
        };
        let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
        let Some(split) = after.split_at_checked(length) else {
            return Err(wrong);
        };
        (*field, rest) = split;
    }
    if rest.is_empty() {
        Ok(found)
    } else {
        Err(wrong)
    }
}

/// `field` if it is not empty and at most `max` bytes.
fn within(field: &[u8], max: usize) -> Result<&[u8], ProgramError> {
    if field.is_empty() || field.len() > max {
        return Err(ProgramError::NoAnswer(
            "a part of its answer has no fitting length",
        ));
    }
    Ok(field)
}

#[cfg(test)]
#[path = "program_tests.rs"]
mod tests;
