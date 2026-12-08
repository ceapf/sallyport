//! The start sweep: what a killed import or an ended download left behind. Run by sallyd at
//! start, before any import or pull (it takes the library by `&mut`, so none of this process
//! runs meanwhile). Each leftover is recorded through the caller's function before it is
//! removed (SI-4); a refusal stops the sweep and leaves that leftover and the rest as found.
//!
//! - `quarantine/<pid>-<n>` (an import's directory) whose process is gone: its `blob`, then the
//!   directory. A live process's directory is never touched. One carrying this process's pid
//!   goes too: the sweep runs before this process imports anything, so it is an earlier
//!   process's whose pid came round again.
//! - `downloads/<hex>.part` that no download holds: taken under the same non-blocking lock a
//!   download takes, so a partial another process holds is skipped. Every free partial goes, a
//!   0444 one included: a pull that was stopped or outlived ends with the sweep's entry for its
//!   partial, and the next pull starts it again.
//! - `blobs/sha256/<hex>` with no row: nothing lists or resolves it.
//!
//! Only entries of exactly those names and shapes are considered: a partial and a blob are
//! regular files, a quarantine directory is a directory holding nothing but a regular `blob`.
//! Anything else is left as found and never recorded. Nothing is followed: every open resolves
//! beneath the library's own directory descriptors. An entry that changes shape between the
//! listing and its removal (only another process of this user can do that) is kept and reported
//! in [`Swept::kept`]; it never stops the sweep.

use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use super::quarantine::BLOB;
use super::{Library, LibraryError, RESOLVE};
use crate::model::hash::Digest;

/// One leftover the sweep removes, recorded before it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leftover {
    /// An import's quarantine directory, named `<pid>-<n>`, whose process is gone.
    Quarantine {
        /// The process that made it.
        pid: u32,
        /// Its counter.
        n: u32,
    },
    /// A download's partial that no download holds.
    Partial(Digest),
    /// A blob no row lists.
    Orphan(Digest),
}

impl Leftover {
    /// A stable name for the kind, for the audit entry.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Quarantine { .. } => "quarantine",
            Self::Partial(_) => "partial",
            Self::Orphan(_) => "orphan_blob",
        }
    }
}

/// What a sweep did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Swept {
    /// The leftovers removed, in the order they went.
    pub removed: Vec<Leftover>,
    /// The leftovers recorded but kept: their entry changed shape between the listing and the
    /// removal, and is left as it now is.
    pub kept: Vec<Leftover>,
    /// Whether a refused record stopped the sweep (the rest is left as found).
    pub stopped: bool,
}

/// [`Library::sweep`].
pub(super) fn run(
    lib: &mut Library,
    mut record: impl FnMut(&Leftover) -> bool,
) -> Result<Swept, LibraryError> {
    let mut swept = Swept::default();
    let found = found(lib)?;
    for (leftover, hold) in found {
        if !record(&leftover) {
            swept.stopped = true;
            break;
        }
        let removal = remove(lib, &leftover)?;
        drop(hold);
        match removal {
            Removal::Gone => swept.removed.push(leftover),
            Removal::Kept => swept.kept.push(leftover),
        }
    }
    Ok(swept)
}

/// Every leftover, with the lock held on each free partial until it is removed.
fn found(lib: &Library) -> Result<Vec<(Leftover, Option<OwnedFd>)>, LibraryError> {
    let mut out = Vec::new();
    for name in names(&lib.dirs.quarantine)? {
        if let Some((pid, n)) = quarantine_name(&name)
            && (pid == std::process::id() || !alive(pid))
            && quarantine_shaped(&lib.dirs.quarantine, &name)?
        {
            out.push((Leftover::Quarantine { pid, n }, None));
        }
    }
    for name in names(&lib.dirs.downloads)? {
        let Some(digest) = partial_digest(&name) else {
            continue;
        };
        if !is_file(&lib.dirs.downloads, &name)? {
            continue;
        }
        match hold(&lib.dirs.downloads, &name)? {
            Held::Busy => {}
            Held::Free(fd) => out.push((Leftover::Partial(digest), Some(fd))),
        }
    }
    for name in names(&lib.dirs.blobs)? {
        if let Some(digest) = canonical_digest(&name)
            && is_file(&lib.dirs.blobs, &name)?
            && lib.index.get(&digest)?.is_none()
        {
            out.push((Leftover::Orphan(digest), None));
        }
    }
    Ok(out)
}

/// Whether `name` in `dir` is a regular file, not following a symlink (gone: not one).
fn is_file(dir: &OwnedFd, name: &str) -> Result<bool, LibraryError> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(FileType::from_raw_mode(st.st_mode) == FileType::RegularFile),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(LibraryError::io("stat a library entry", e)),
    }
}

/// Whether quarantine entry `name` is a directory holding nothing, or only a regular `blob`.
fn quarantine_shaped(quarantine: &OwnedFd, name: &str) -> Result<bool, LibraryError> {
    let flags = OFlags::RDONLY.union(OFlags::DIRECTORY);
    let dir = match crate::fd::openat2(quarantine, name, flags, Mode::empty(), RESOLVE) {
        Ok(dir) => dir,
        Err(e) if changed(e) => return Ok(false),
        Err(e) => return Err(LibraryError::io("open a quarantine directory", e)),
    };
    let inside = names(&dir)?;
    match inside.as_slice() {
        [] => Ok(true),
        [only] if only == BLOB => is_file(&dir, BLOB),
        _ => Ok(false),
    }
}

/// What a removal did.
#[derive(Debug, PartialEq, Eq)]
enum Removal {
    /// The leftover is gone (or was already).
    Gone,
    /// Its entry changed shape since the listing; it is left as it now is.
    Kept,
}

/// Whether an error says the entry is not of the shape the listing found: gone, a directory
/// where a file was or the other way round, a directory no longer empty, or a symlink.
const fn changed(e: Errno) -> bool {
    matches!(
        e,
        Errno::NOENT | Errno::ISDIR | Errno::NOTDIR | Errno::NOTEMPTY | Errno::LOOP | Errno::NXIO
    )
}

/// Removes one leftover by name beneath its directory. A name already gone is gone; one whose
/// entry changed shape since the listing is kept.
fn remove(lib: &Library, leftover: &Leftover) -> Result<Removal, LibraryError> {
    let unlink = |dir: &OwnedFd, name: &str, flags, op| match rustix::fs::unlinkat(dir, name, flags)
    {
        Ok(()) | Err(Errno::NOENT) => Ok(Removal::Gone),
        Err(e) if changed(e) => Ok(Removal::Kept),
        Err(e) => Err(LibraryError::io(op, e)),
    };
    match leftover {
        Leftover::Quarantine { pid, n } => {
            let name = super::quarantine::name(*pid, *n);
            let flags = OFlags::RDONLY.union(OFlags::DIRECTORY);
            let dir = match crate::fd::openat2(
                &lib.dirs.quarantine,
                &name,
                flags,
                Mode::empty(),
                RESOLVE,
            ) {
                Ok(dir) => dir,
                Err(Errno::NOENT) => return Ok(Removal::Gone),
                Err(e) if changed(e) => return Ok(Removal::Kept),
                Err(e) => return Err(LibraryError::io("open a quarantine directory", e)),
            };
            let copy = unlink(&dir, BLOB, AtFlags::empty(), "remove a quarantine copy")?;
            if copy == Removal::Kept {
                return Ok(Removal::Kept);
            }
            unlink(
                &lib.dirs.quarantine,
                &name,
                AtFlags::REMOVEDIR,
                "remove a quarantine directory",
            )
        }
        Leftover::Partial(digest) => unlink(
            &lib.dirs.downloads,
            &part_name(digest),
            AtFlags::empty(),
            "remove a partial",
        ),
        Leftover::Orphan(digest) => unlink(
            &lib.dirs.blobs,
            digest.as_hex(),
            AtFlags::empty(),
            "remove an orphan blob",
        ),
    }
}

/// A partial's lock, as the sweep found it.
enum Held {
    /// Another download holds it, or its entry is no longer a file it could hold: left as is.
    Busy,
    /// Nobody holds it: its lock, held until the partial is removed.
    Free(OwnedFd),
}

/// Takes `name`'s lock without waiting, read-only (a 0444 partial included).
fn hold(dir: &OwnedFd, name: &str) -> Result<Held, LibraryError> {
    let flags = OFlags::RDONLY.union(OFlags::NONBLOCK);
    let fd = match crate::fd::openat2(dir, name, flags, Mode::empty(), RESOLVE) {
        Ok(fd) => fd,
        Err(e) if changed(e) => return Ok(Held::Busy),
        Err(e) => return Err(LibraryError::io("open a partial", e)),
    };
    match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Held::Free(fd)),
        Err(Errno::WOULDBLOCK) => Ok(Held::Busy),
        Err(e) => Err(LibraryError::io("lock a partial", e)),
    }
}

/// The names in `dir`, `.` and `..` left out (a quarantine directory's shape depends on it); a
/// name that is not UTF-8 is skipped (none of the library's own names is).
fn names(dir: &OwnedFd) -> Result<Vec<String>, LibraryError> {
    let list = |e| LibraryError::io("list a library directory", e);
    let mut out = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir).map_err(list)? {
        let entry = entry.map_err(list)?;
        if let Ok(name) = entry.file_name().to_str()
            && name != "."
            && name != ".."
        {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

/// `(pid, n)` for a name of exactly the form [`super::quarantine::name`] makes.
fn quarantine_name(name: &str) -> Option<(u32, u32)> {
    let (pid, n) = name.split_once('-')?;
    let (pid, n) = (pid.parse().ok()?, n.parse().ok()?);
    (super::quarantine::name(pid, n) == name).then_some((pid, n))
}

/// Whether process `pid` exists (this one included). A pid the kernel cannot name is not alive.
fn alive(pid: u32) -> bool {
    let Some(pid) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    else {
        return false;
    };
    !matches!(rustix::process::test_kill_process(pid), Err(Errno::SRCH))
}

/// The digest a name of exactly 64 lowercase hex digits spells.
fn canonical_digest(name: &str) -> Option<Digest> {
    Digest::parse(name).ok().filter(|d| d.as_hex() == name)
}

/// A partial's name for `digest`.
fn part_name(digest: &Digest) -> String {
    format!("{}.part", digest.as_hex())
}

/// The digest a partial's name spells (`<64 lowercase hex>.part`).
fn partial_digest(name: &str) -> Option<Digest> {
    name.strip_suffix(".part").and_then(canonical_digest)
}

#[cfg(test)]
#[path = "sweep_tests.rs"]
mod tests;
