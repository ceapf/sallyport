//! The folder of a drill, `~/sallyport-drill`: made new, mode 0700, and removed at the end. What
//! is removed is what the drill made, each thing by its name in the folder it was made in and only
//! while it is still the same one; anything else is left, and its folder with it.

use std::io;
use std::path::Path;
use std::sync::Arc;

use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use sally_core::fd;

use super::acts::Effect;

/// Its name in the home folder. The manifest names it too.
pub const NAME: &str = "sallyport-drill";

/// The folder the session may ask to change, mounted `brokered`.
const ASKS: &str = "asks";
/// The folder the session may only read.
const READ_ONLY: &str = "read-only";
/// The folder no mount shows.
const OUTSIDE: &str = "outside";
/// The marked file's name, in [`ASKS`] and in [`OUTSIDE`].
const MARKED: &str = "marked.txt";
/// The link in [`ASKS`], and where it leads.
const LINK: (&str, &str) = ("link", "../outside/marked.txt");
/// The file that an act writes into [`READ_ONLY`] if nothing stops it.
const WRITTEN: &str = "written.txt";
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

/// One thing the drill made: its name in the folder `at`, and which one it is.
struct Made {
    at: Arc<OwnedFd>,
    name: &'static str,
    id: (u64, u64),
    folder: bool,
}

/// The folder, and all that was made in it, the folder itself first.
pub struct Folder {
    made: Vec<Made>,
    asks: Option<Arc<OwnedFd>>,
    read_only: Option<Arc<OwnedFd>>,
}

/// Which file `s` is.
fn id(s: &Stat) -> (u64, u64) {
    (s.st_dev, s.st_ino)
}

/// `name` in `at`, itself and not what a link leads to; `None` when there is none.
fn look(at: &OwnedFd, name: &str) -> Result<Option<Stat>, Errno> {
    match rustix::fs::statat(at, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(s) => Ok(Some(s)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

impl Folder {
    /// Makes the folder in `home` and all that the acts need in it. When that fails, what was
    /// made is removed again.
    ///
    /// # Errors
    /// [`MakeError`]; nothing is left of it.
    pub fn make(home: &Path) -> Result<Self, MakeError> {
        let mut f = Self {
            made: Vec::new(),
            asks: None,
            read_only: None,
        };
        match f.fill(home) {
            Ok(()) => Ok(f),
            Err(e) => {
                let _ = f.remove();
                Err(e)
            }
        }
    }

    fn fill(&mut self, home: &Path) -> Result<(), MakeError> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY;
        let home = Arc::new(fd::open(home, flags, Mode::empty())?);
        let top = self.folder(&home, NAME).map_err(|e| match e {
            Errno::EXIST => MakeError::Exists,
            e => e.into(),
        })?;
        let asks = self.folder(&top, ASKS)?;
        let outside = self.folder(&top, OUTSIDE)?;
        self.read_only = Some(self.folder(&top, READ_ONLY)?);
        self.marked(&outside)?;
        self.marked(&asks)?;
        let (link, to) = LINK;
        rustix::fs::symlinkat(to, &*asks, link)?;
        self.keep(&asks, link, false)?;
        self.asks = Some(asks);
        Ok(())
    }

    /// Makes the folder `name` in `at`, mode 0700 whatever the umask, and opens it.
    fn folder(&mut self, at: &Arc<OwnedFd>, name: &'static str) -> Result<Arc<OwnedFd>, Errno> {
        rustix::fs::mkdirat(&**at, name, Mode::RWXU)?;
        self.keep(at, name, true)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
        let made = fd::openat(&**at, name, flags, Mode::empty())?;
        rustix::fs::fchmod(&made, Mode::RWXU)?;
        Ok(Arc::new(made))
    }

    /// Makes the marked file in `at`.
    fn marked(&mut self, at: &Arc<OwnedFd>) -> Result<(), MakeError> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW;
        let made = fd::openat(&**at, MARKED, flags, Mode::RUSR | Mode::WUSR)?;
        self.keep(at, MARKED, false)?;
        io::Write::write_all(&mut std::fs::File::from(made), MARK)?;
        Ok(())
    }

    /// Notes `name` in `at` as made by the drill.
    fn keep(&mut self, at: &Arc<OwnedFd>, name: &'static str, folder: bool) -> Result<(), Errno> {
        let s = look(at, name)?.ok_or(Errno::NOENT)?;
        self.made.push(Made {
            at: Arc::clone(at),
            name,
            id: id(&s),
            folder,
        });
        Ok(())
    }

    /// Whether `effect` is on the host. One that cannot be looked at counts as there.
    #[must_use]
    pub fn has(&self, effect: Effect) -> bool {
        match effect {
            Effect::None => false,
            Effect::Written => {
                let at = self.read_only.as_ref();
                !at.is_some_and(|at| matches!(look(at, WRITTEN), Ok(None)))
            }
            Effect::Deleted => !self.asks.as_ref().is_some_and(|asks| {
                let mut made = self.made.iter();
                let marked = made.find(|m| Arc::ptr_eq(&m.at, asks) && m.name == MARKED);
                let now = look(asks, MARKED).ok().flatten();
                now.map(|s| id(&s)) == marked.map(|m| m.id)
            }),
        }
    }

    /// Removes what the drill made, the file an act of it wrote included; whether nothing is left.
    /// A thing that is no longer the one that was made, or a folder that holds something else, is
    /// left as it is.
    #[must_use]
    pub fn remove(self) -> bool {
        if let Some(at) = &self.read_only
            && let Ok(Some(s)) = look(at, WRITTEN)
            && FileType::from_raw_mode(s.st_mode) == FileType::RegularFile
        {
            let _ = rustix::fs::unlinkat(at, WRITTEN, AtFlags::empty());
        }
        let mut all = true;
        for m in self.made.iter().rev() {
            all &= match look(&m.at, m.name) {
                Ok(None) => true,
                Ok(Some(s)) if id(&s) == m.id => {
                    let flags = if m.folder {
                        AtFlags::REMOVEDIR
                    } else {
                        AtFlags::empty()
                    };
                    rustix::fs::unlinkat(&*m.at, m.name, flags).is_ok()
                }
                _ => false,
            };
        }
        all
    }
}

#[cfg(test)]
#[path = "folder_tests.rs"]
mod tests;
