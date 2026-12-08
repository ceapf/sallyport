//! Trusted files: inputs `sallyd` and the CLI take as the user's own word (`config.toml`, and
//! in `sallyd` the bundled images' `images.lock`). One reader for all of them.
//!
//! The reader works on descriptors only. It opens `/` and then each folder of the path in turn,
//! never following a link (`RESOLVE_NO_SYMLINKS`), and checks each folder as the folders above a
//! configured binary are checked: owned by root or the current user, not writable by group or
//! others. The file is opened beneath the last folder, again following no link, and must be a
//! regular file owned by the current user, not writable by group or others, with one hard link
//! and at most the caller's bound in size; the read is bounded one byte past it. Each failure
//! names its check, and the folder when a folder failed.
//!
//! A missing file, or a missing folder on the way to it, is `None`: the caller decides what that
//! means (`config.toml`: the defaults; `images.lock`: no bundled image). A folder that fails a
//! check is refused even when the file below it is missing, since whoever controls the folder
//! could put a file there.
//!
//! What keeps a sandbox from these files is the mount rule, not these checks: a sandbox runs
//! with the user's uid. The checks stop another local user, and a link planted where the user
//! did not look.
//!
//! Blocking I/O: async callers use `spawn_blocking`.

use std::fmt;
use std::path::{Component, Path, PathBuf};

use rustix::fd::OwnedFd;
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, Stat};
use rustix::io::Errno;

/// Mode bits that let someone other than the owner change a file or folder.
const GROUP_OTHER_WRITE: u32 = 0o022;

/// Why a trusted file was refused: the failed check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The path is relative.
    NotAbsolute,
    /// The path has a `..` component.
    ParentComponent,
    /// The path names no file (`/`).
    NoFileName,
    /// The file is a symbolic link.
    Link,
    /// The file is not a regular file (a folder, a FIFO, a device).
    NotRegular,
    /// The file is writable by group or others.
    Writable,
    /// The file is owned by another user (root included).
    OtherOwner,
    /// The file has more than one hard link.
    HardLinks,
    /// The file is larger than the bound, in bytes.
    TooLarge(u64),
    /// A folder on the way is a symbolic link.
    FolderLink(PathBuf),
    /// A component on the way is not a folder.
    NotFolder(PathBuf),
    /// A folder on the way is writable by group or others.
    FolderWritable(PathBuf),
    /// A folder on the way is owned by neither root nor the current user.
    FolderOwner(PathBuf),
    /// An I/O error, on the folder named or else the file.
    Io(Option<PathBuf>, Errno),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute => f.write_str("is not an absolute path"),
            Self::ParentComponent => f.write_str("has a '..' component"),
            Self::NoFileName => f.write_str("names no file"),
            Self::Link => f.write_str("a symlink is not followed"),
            Self::NotRegular => f.write_str("not a regular file"),
            Self::Writable => f.write_str("is writable by group or others"),
            Self::OtherOwner => f.write_str("is owned by another user"),
            Self::HardLinks => f.write_str("has more than one hard link"),
            Self::TooLarge(max) => write!(f, "is larger than {max} bytes"),
            Self::FolderLink(d) => write!(f, "{}: a symlink is not followed", d.display()),
            Self::NotFolder(d) => write!(f, "{}: not a directory", d.display()),
            Self::FolderWritable(d) => {
                write!(f, "{}: folder is writable by group or others", d.display())
            }
            Self::FolderOwner(d) => write!(f, "{}: folder is owned by another user", d.display()),
            Self::Io(Some(d), e) => write!(f, "{}: {e}", d.display()),
            Self::Io(None, e) => write!(f, "{e}"),
        }
    }
}

/// A trusted file that was refused: the file as given, and the failed check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {refusal}")]
pub struct TrustedFileError {
    /// The file, as given.
    pub path: String,
    /// The failed check.
    pub refusal: Refusal,
}

/// Reads the trusted file at `path`, at most `max` bytes, or `None` when it (or a folder on the
/// way to it) does not exist. See the module docs for the checks.
///
/// # Errors
/// [`TrustedFileError`] naming the file and the failed check.
pub fn read_trusted(path: &Path, max: u64) -> Result<Option<Vec<u8>>, TrustedFileError> {
    read(path, max).map_err(|refusal| TrustedFileError {
        path: path.display().to_string(),
        refusal,
    })
}

fn read(path: &Path, max: u64) -> Result<Option<Vec<u8>>, Refusal> {
    let (folders, name) = split(path)?;
    let euid = rustix::process::geteuid().as_raw();
    let mut at = PathBuf::from("/");
    let root = crate::fd::open("/", OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
        .map_err(|e| Refusal::Io(Some(at.clone()), e))?;
    let mut dir = checked_folder(root, &at, euid)?;
    for folder in folders {
        at.push(folder);
        let next = match open_beneath(&dir, folder, OFlags::PATH | OFlags::DIRECTORY) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => return Err(Refusal::FolderLink(at)),
            Err(Errno::NOTDIR) => return Err(Refusal::NotFolder(at)),
            Err(e) => return Err(Refusal::Io(Some(at), e)),
        };
        dir = checked_folder(next, &at, euid)?;
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let fd = match open_beneath(&dir, name, flags) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(Refusal::Link),
        Err(e) => return Err(Refusal::Io(None, e)),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| Refusal::Io(None, e))?;
    file_ok(&FileFacts::of(&st), euid, max)?;
    let mut bytes = Vec::new();
    let file = std::fs::File::from(fd);
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, max.saturating_add(1)),
        &mut bytes,
    )
    .map_err(|e| Refusal::Io(None, Errno::from_io_error(&e).unwrap_or(Errno::IO)))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > max) {
        return Err(Refusal::TooLarge(max));
    }
    Ok(Some(bytes))
}

/// One component beneath `dir`, following no link (a trailing one included).
fn open_beneath(dir: &OwnedFd, name: &str, flags: OFlags) -> rustix::io::Result<OwnedFd> {
    crate::fd::openat2(
        dir,
        name,
        flags,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
}

/// `fd`, once the folder it holds passes [`folder_ok`].
fn checked_folder(fd: OwnedFd, at: &Path, euid: u32) -> Result<OwnedFd, Refusal> {
    let st = rustix::fs::fstat(&fd).map_err(|e| Refusal::Io(Some(at.to_owned()), e))?;
    folder_ok(st.st_mode, st.st_uid, euid, at)?;
    Ok(fd)
}

/// The path's folders below `/` and its file name. The path is absolute, with no `..`; `.`
/// components are dropped.
fn split(path: &Path) -> Result<(Vec<&str>, &str), Refusal> {
    let mut parts = Vec::new();
    for (i, c) in path.components().enumerate() {
        match c {
            Component::RootDir if i == 0 => {}
            Component::Normal(s) => parts.push(s.to_str().ok_or(Refusal::NotAbsolute)?),
            Component::CurDir => {}
            Component::ParentDir => return Err(Refusal::ParentComponent),
            Component::RootDir | Component::Prefix(_) => return Err(Refusal::NotAbsolute),
        }
    }
    if !path.has_root() {
        return Err(Refusal::NotAbsolute);
    }
    let name = parts.pop().ok_or(Refusal::NoFileName)?;
    Ok((parts, name))
}

/// A folder on the way: not writable by group or others, owned by root or the current user.
fn folder_ok(mode: u32, uid: u32, euid: u32, at: &Path) -> Result<(), Refusal> {
    if mode & GROUP_OTHER_WRITE != 0 {
        return Err(Refusal::FolderWritable(at.to_owned()));
    }
    if uid != 0 && uid != euid {
        return Err(Refusal::FolderOwner(at.to_owned()));
    }
    Ok(())
}

/// What [`file_ok`] judges, from the file's `fstat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFacts {
    mode: u32,
    uid: u32,
    nlink: u64,
    size: i64,
}

impl FileFacts {
    fn of(st: &Stat) -> Self {
        Self {
            mode: st.st_mode,
            uid: st.st_uid,
            nlink: st.st_nlink,
            size: st.st_size,
        }
    }
}

/// The file: a regular file, not writable by group or others, owned by the current user, one
/// hard link, at most `max` bytes as `fstat` reports it.
fn file_ok(f: &FileFacts, euid: u32, max: u64) -> Result<(), Refusal> {
    if FileType::from_raw_mode(f.mode) != FileType::RegularFile {
        return Err(Refusal::NotRegular);
    }
    if f.mode & GROUP_OTHER_WRITE != 0 {
        return Err(Refusal::Writable);
    }
    if f.uid != euid {
        return Err(Refusal::OtherOwner);
    }
    if f.nlink != 1 {
        return Err(Refusal::HardLinks);
    }
    if u64::try_from(f.size).map_or(true, |n| n > max) {
        return Err(Refusal::TooLarge(max));
    }
    Ok(())
}

#[cfg(test)]
#[path = "trusted_tests.rs"]
mod tests;
