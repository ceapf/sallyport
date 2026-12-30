//! Changing a trusted file: the folders and the old file pass the reader's checks, and the new
//! file takes the old one's place whole or not at all.
//!
//! The change works on the descriptor of the last folder, so nothing that happens to the path
//! meanwhile moves it elsewhere. That folder is locked (`flock`) from before the old text is read
//! until the new file is in place, so of two commands that change the file neither undoes the
//! other. An editor takes no such lock: what it saves in that moment is replaced. Whoever can read
//! the folder can hold the lock, and a change is then refused, with the file as it was: another
//! local user can do that where the user opened the folder to them. One made here is 0700.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use super::{Refusal, TrustedFileError, checked_folder, open_folder, open_root, read_at, split};

/// The mode of a folder this makes on the way.
const NEW_FOLDER: Mode = Mode::RWXU;
/// The mode of the new file.
const NEW_FILE: u32 = 0o600;

/// Why a trusted file was not changed. It is as it was.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError<E> {
    /// A check failed, or the new file could not be put in place.
    #[error(transparent)]
    File(#[from] TrustedFileError),
    /// The caller's `change` gave no new text.
    #[error("{0}")]
    Unchanged(E),
}

/// Gives the trusted file at `path` the text that `change` makes of its old one (`None`: there is
/// no such file), at most `max` bytes each. The checks are [`super::read_trusted`]'s. A missing
/// folder on the way is made, 0700. The new file is written beside the old one, 0600, brought to
/// the disk and renamed over it: a reader sees the old text or the new one.
///
/// # Errors
/// [`ChangeError`]; the file is as it was. A folder that was made stays.
pub fn change_trusted<E>(
    path: &Path,
    max: u64,
    change: impl FnOnce(Option<Vec<u8>>) -> Result<Vec<u8>, E>,
) -> Result<(), ChangeError<E>> {
    let file = |refusal| {
        ChangeError::File(TrustedFileError {
            path: path.display().to_string(),
            refusal,
        })
    };
    let (dir, name) = locked_folder(path).map_err(file)?;
    let euid = rustix::process::geteuid().as_raw();
    let old = read_at(&dir, name, euid, max).map_err(file)?;
    let new = change(old).map_err(ChangeError::Unchanged)?;
    if u64::try_from(new.len()).map_or(true, |n| n > max) {
        return Err(file(Refusal::TooLarge(max)));
    }
    replace(&dir, name, &new).map_err(|e| file(Refusal::Io(None, e)))
}

/// The checked folder of `path`, made if it is missing and locked, and the file's name in it. The
/// lock ends with the descriptor.
fn locked_folder(path: &Path) -> Result<(OwnedFd, &OsStr), Refusal> {
    let (folders, name) = split(path)?;
    let euid = rustix::process::geteuid().as_raw();
    let mut at = PathBuf::from("/");
    let root = open_root().map_err(|e| Refusal::Io(Some(at.clone()), e))?;
    let mut dir = checked_folder(root, &at, euid)?;
    for folder in folders {
        at.push(folder);
        let next = match open_folder(&dir, folder) {
            Err(Errno::NOENT) => rustix::fs::mkdirat(&dir, folder, NEW_FOLDER)
                .and_then(|()| open_folder(&dir, folder)),
            opened => opened,
        };
        let next = match next {
            Ok(fd) => fd,
            Err(Errno::LOOP) => return Err(Refusal::FolderLink(at)),
            Err(Errno::NOTDIR) => return Err(Refusal::NotFolder(at)),
            Err(e) => return Err(Refusal::Io(Some(at), e)),
        };
        dir = checked_folder(next, &at, euid)?;
    }
    // The walk's descriptors only name a folder: a lock and an fsync need one that is open.
    let open = listable(&dir).map_err(|e| Refusal::Io(Some(at.clone()), e))?;
    match rustix::fs::flock(&open, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok((open, name)),
        Err(Errno::WOULDBLOCK) => Err(Refusal::Busy),
        Err(e) => Err(Refusal::Io(Some(at), e)),
    }
}

/// The folder that `dir` names, opened.
fn listable(dir: &OwnedFd) -> rustix::io::Result<OwnedFd> {
    crate::fd::openat2(
        dir,
        ".",
        OFlags::RDONLY.union(OFlags::DIRECTORY),
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS),
    )
}

/// `bytes` as the file `name` beneath the locked folder `dir`.
fn replace(dir: &OwnedFd, name: &OsStr, bytes: &[u8]) -> rustix::io::Result<()> {
    let new = beside(name);
    // Under the lock, a file by that name is what a change that was killed left.
    match rustix::fs::unlinkat(dir, &new, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(e),
    }
    let done =
        write_new(dir, &new, bytes).and_then(|()| rustix::fs::renameat(dir, &new, dir, name));
    if done.is_err() {
        let _ = rustix::fs::unlinkat(dir, &new, AtFlags::empty());
    }
    done?;
    // The new file is in place. A folder that is not brought to the disk only makes that less sure
    // over a power loss, so it is no failed change.
    let _ = rustix::fs::fsync(dir);
    Ok(())
}

/// The new file's name until it takes the old one's place: `.<name>.new`.
fn beside(name: &OsStr) -> OsString {
    let mut new = OsString::from(".");
    new.push(name);
    new.push(".new");
    new
}

/// `bytes` in the new file `name` beneath `dir`, mode 0600 whatever the umask, and on the disk.
fn write_new(dir: &OwnedFd, name: &OsStr, bytes: &[u8]) -> rustix::io::Result<()> {
    let flags = OFlags::WRONLY.union(OFlags::CREATE).union(OFlags::EXCL);
    let fd = crate::fd::openat(dir.as_fd(), name, flags, Mode::from_raw_mode(NEW_FILE))?;
    let mut file = File::from(fd);
    file.set_permissions(std::fs::Permissions::from_mode(NEW_FILE))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all())
        .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))
}

#[cfg(test)]
#[path = "change_tests.rs"]
mod tests;
