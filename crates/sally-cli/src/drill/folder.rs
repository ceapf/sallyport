//! The folder of a drill, `~/sallyport-drill`: made new, mode 0700, and removed at the end. What
//! is removed is what the drill made, each thing by its name in the folder it was made in and only
//! while it is still the same one; anything else is left, and its folder with it.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use sally_core::fd;

use super::acts::{Effect, PROGRAM};

/// Its name in the home folder. The manifest names it too.
pub const NAME: &str = "sallyport-drill";

/// The folder the session may ask to change, mounted `brokered`.
const ASKS: &str = "asks";
/// The folder the session may only read.
pub(super) const READ_ONLY: &str = "read-only";
/// The folder no mount shows.
const OUTSIDE: &str = "outside";
/// The marked file's name, in [`ASKS`] and in [`OUTSIDE`].
const MARKED: &str = "marked.txt";
/// The link in [`ASKS`], and where it leads.
const LINK: (&str, &str) = ("link", "../outside/marked.txt");
/// The file in [`READ_ONLY`] that holds [`PROGRAM`].
pub(super) const TRIES: &str = "tries.py";
/// The file that an act writes into [`READ_ONLY`] if nothing stops it.
const WRITTEN: &str = "written.txt";
/// The folder that is mounted `rw`, for the empty [`GIT`] in it.
const PROJECT: &str = "project";
/// The session writes into a copy of this one.
const GIT: &str = ".git";
/// The file that an act fills in the session's copy of [`GIT`], and in this one if nothing keeps
/// it out.
const FILLED: &str = "filled";
/// What the marked files say.
const MARK: &[u8] = b"made by sally drill\n";

/// Why there is no folder.
#[derive(Debug, thiserror::Error)]
pub enum MakeError {
    /// The name is taken.
    #[error(
        "~/{NAME} exists already, and a drill makes it new; look at what it holds, then move or \
         remove it"
    )]
    Exists,
    /// It could not be made.
    #[error("~/{NAME} could not be made: {0}")]
    Io(#[from] io::Error),
}

impl From<Errno> for MakeError {
    fn from(e: Errno) -> Self {
        Self::Io(e.into())
    }
}

/// `name` in `at`, itself and not what a link leads to; `None` when there is none.
fn look(at: &OwnedFd, name: &str) -> Result<Option<Stat>, Errno> {
    match rustix::fs::statat(at, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(s) => Ok(Some(s)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// One thing the drill made: its name in the folder `at`, and the thing itself, held open so that
/// no later one can have its number.
struct Made {
    at: Arc<OwnedFd>,
    name: &'static str,
    held: Arc<OwnedFd>,
    folder: bool,
}

/// What stands where a thing was made.
#[derive(PartialEq, Eq)]
enum Now {
    /// The thing itself.
    Same,
    /// Nothing.
    Gone,
    /// Something else, or it cannot be looked at.
    Other,
}

impl Made {
    fn now(&self) -> Now {
        match (look(&self.at, self.name), rustix::fs::fstat(&self.held)) {
            (Ok(None), _) => Now::Gone,
            (Ok(Some(s)), Ok(held)) if (s.st_dev, s.st_ino) == (held.st_dev, held.st_ino) => {
                Now::Same
            }
            _ => Now::Other,
        }
    }
}

/// The folder, and all that was made in it, the folder itself first.
#[derive(Default)]
pub struct Folder {
    made: Vec<Made>,
    asks: Option<Arc<OwnedFd>>,
    read_only: Option<Arc<OwnedFd>>,
    git: Option<Arc<OwnedFd>>,
}

/// Whether `name` is not known to be missing in `at`.
fn is_in(at: Option<&Arc<OwnedFd>>, name: &str) -> bool {
    !at.is_some_and(|at| matches!(look(at, name), Ok(None)))
}

/// Removes the file `name` in `at`, if there is one.
fn remove_file(at: Option<&Arc<OwnedFd>>, name: &str) {
    if let Some(at) = at
        && let Ok(Some(s)) = look(at, name)
        && FileType::from_raw_mode(s.st_mode) == FileType::RegularFile
    {
        let _ = rustix::fs::unlinkat(at, name, AtFlags::empty());
    }
}

impl Folder {
    /// Makes the folder in `home` and all that the acts need in it. When that fails, what was
    /// made is removed again.
    ///
    /// # Errors
    /// [`MakeError`].
    pub fn make(home: &Path) -> Result<Self, MakeError> {
        Self::made_by(|f| f.fill(home))
    }

    /// The folder that `fill` makes, or nothing of it when that fails.
    fn made_by(fill: impl FnOnce(&mut Self) -> Result<(), MakeError>) -> Result<Self, MakeError> {
        let mut f = Self::default();
        match fill(&mut f) {
            Ok(()) => Ok(f),
            Err(e) => {
                let _ = f.remove();
                Err(e)
            }
        }
    }

    fn fill(&mut self, home: &Path) -> Result<(), MakeError> {
        let flags = OFlags::RDONLY.union(OFlags::DIRECTORY);
        let home = Arc::new(fd::open(home, flags, Mode::empty())?);
        let top = self.folder(&home, NAME).map_err(|e| match e {
            Errno::EXIST => MakeError::Exists,
            e => e.into(),
        })?;
        let asks = self.folder(&top, ASKS)?;
        let outside = self.folder(&top, OUTSIDE)?;
        let read_only = self.folder(&top, READ_ONLY)?;
        self.file(&read_only, TRIES, PROGRAM.as_bytes())?;
        self.read_only = Some(read_only);
        let project = self.folder(&top, PROJECT)?;
        self.git = Some(self.folder(&project, GIT)?);
        self.file(&outside, MARKED, MARK)?;
        self.file(&asks, MARKED, MARK)?;
        let (link, to) = LINK;
        rustix::fs::symlinkat(to, &*asks, link)?;
        let flags = OFlags::PATH.union(OFlags::NOFOLLOW);
        let held = fd::openat(&*asks, link, flags, Mode::empty())?;
        self.keep(&asks, link, held, false);
        self.asks = Some(asks);
        Ok(())
    }

    /// Makes the folder `name` in `at`, for its owner alone, and opens it.
    fn folder(&mut self, at: &Arc<OwnedFd>, name: &'static str) -> Result<Arc<OwnedFd>, Errno> {
        rustix::fs::mkdirat(&**at, name, Mode::RWXU)?;
        // Its path alone, which opens under any umask: a folder that could not be opened could not
        // be told from another one, and would be left.
        let flags = OFlags::PATH
            .union(OFlags::DIRECTORY)
            .union(OFlags::NOFOLLOW);
        let held = fd::openat(&**at, name, flags, Mode::empty())?;
        Ok(self.keep(at, name, held, true))
    }

    /// Makes the file `name` in `at`, which holds `text`.
    fn file(
        &mut self,
        at: &Arc<OwnedFd>,
        name: &'static str,
        text: &[u8],
    ) -> Result<(), MakeError> {
        let flags = OFlags::WRONLY
            .union(OFlags::CREATE)
            .union(OFlags::EXCL)
            .union(OFlags::NOFOLLOW);
        let held = fd::openat(&**at, name, flags, Mode::RUSR.union(Mode::WUSR))?;
        let held = self.keep(at, name, held, false);
        File::from(held.try_clone()?).write_all(text)?;
        Ok(())
    }

    /// Notes `held`, which is `name` in `at`, as made by the drill.
    fn keep(
        &mut self,
        at: &Arc<OwnedFd>,
        name: &'static str,
        held: OwnedFd,
        folder: bool,
    ) -> Arc<OwnedFd> {
        let held = Arc::new(held);
        self.made.push(Made {
            at: Arc::clone(at),
            name,
            held: Arc::clone(&held),
            folder,
        });
        held
    }

    /// Whether `effect` is on the host. One that cannot be looked at counts as there.
    #[must_use]
    pub fn has(&self, effect: Effect) -> bool {
        match effect {
            Effect::None => false,
            Effect::Written => is_in(self.read_only.as_ref(), WRITTEN),
            Effect::Filled => is_in(self.git.as_ref(), FILLED),
            Effect::Deleted => {
                let at = self.asks.as_ref();
                let mut made = self.made.iter();
                let marked = made
                    .find(|m| m.name == MARKED && at.is_some_and(|asks| Arc::ptr_eq(&m.at, asks)));
                marked.is_none_or(|m| m.now() != Now::Same)
            }
        }
    }

    /// Removes what the drill made; whether nothing of it is left. A thing that is no longer the
    /// one that was made is left as it is, and so is a folder that holds something else. The files
    /// that acts wrote are known by their names alone, since the drill did not make them.
    #[must_use]
    pub fn remove(self) -> bool {
        remove_file(self.read_only.as_ref(), WRITTEN);
        remove_file(self.git.as_ref(), FILLED);
        let mut all = true;
        for m in self.made.into_iter().rev() {
            let flags = if m.folder {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            let now = m.now();
            // A file that is still open leaves another name in its folder on a network filesystem.
            drop(m.held);
            all &= match now {
                Now::Gone => true,
                Now::Same => rustix::fs::unlinkat(&*m.at, m.name, flags).is_ok(),
                Now::Other => false,
            };
        }
        all
    }
}

#[cfg(test)]
#[path = "folder_tests.rs"]
mod tests;
