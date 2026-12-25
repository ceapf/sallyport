//! Blobs: `blobs/sha256/<hex>`, read-only files named by their SHA-256. A blob is linked in from
//! a verified quarantine copy and never replaced; it is checked again whenever it is opened.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::{Entry, LibraryError, RESOLVE};
use crate::model::hash::{Digest, Hasher};

/// Any write bit.
const WRITE_BITS: u32 = 0o222;

/// Bytes read per hash step.
const HASH_BUFFER: usize = 65_536;

/// Links the verified file `name` in `dir` (a quarantine copy or a promoted download, both
/// files the library created) into `blobs` as `<hex>`, never replacing a blob already there, and
/// syncs the directory. Whether this call created the blob. A blob found already there is not
/// checked here: the caller checks it with [`open_checked`] before it writes a row. If the sync
/// fails, a blob this call created is unlinked again.
pub(super) fn link(
    dir: &OwnedFd,
    name: &str,
    blobs: &OwnedFd,
    digest: &Digest,
) -> Result<bool, LibraryError> {
    let created = match rustix::fs::linkat(dir, name, blobs, digest.as_hex(), AtFlags::empty()) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(LibraryError::io("store the blob", e)),
    };
    if let Err(e) = rustix::fs::fsync(blobs) {
        if created {
            let _ = rustix::fs::unlinkat(blobs, digest.as_hex(), AtFlags::empty());
        }
        return Err(LibraryError::io("sync the blobs directory", e));
    }
    Ok(created)
}

/// Whether the blob `<hex>` that [`link`] just created is `file` itself (the same device and
/// inode, the name not followed). [`link`] links by name while every check ran on the
/// descriptor, so a name replaced in between links another file; the caller then removes the
/// new blob with [`unlink_new`] and refuses ([`LibraryError::BlobChanged`]). A blob gone again
/// is not `file`.
pub(super) fn is_file(blobs: &OwnedFd, digest: &Digest, file: &File) -> Result<bool, LibraryError> {
    let own = rustix::fs::fstat(file).map_err(|e| LibraryError::io("stat the verified file", e))?;
    match rustix::fs::statat(blobs, digest.as_hex(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok((st.st_dev, st.st_ino) == (own.st_dev, own.st_ino)),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(LibraryError::io("stat the blob", e)),
    }
}

/// Removes the blob `<hex>` this store created and syncs the directory. Best effort: the
/// refusal is the answer, and a blob left behind has no row, so nothing lists or resolves it.
pub(super) fn unlink_new(blobs: &OwnedFd, digest: &Digest) {
    let _ = rustix::fs::unlinkat(blobs, digest.as_hex(), AtFlags::empty());
    let _ = rustix::fs::fsync(blobs);
}

/// Opens `entry`'s blob beneath `blobs` and checks it on the descriptor: a regular file of the
/// current user, no write bit, the row's size.
pub(super) fn open_checked(blobs: &OwnedFd, entry: &Entry) -> Result<File, LibraryError> {
    let mismatch = || LibraryError::BlobMismatch(entry.digest.clone());
    let flags = OFlags::RDONLY.union(OFlags::NONBLOCK);
    let fd = match crate::fd::openat2(blobs, entry.digest.as_hex(), flags, Mode::empty(), RESOLVE) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::LOOP) => return Err(mismatch()),
        Err(e) => return Err(LibraryError::io("open the blob", e)),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| LibraryError::io("stat the blob", e))?;
    let size = u64::try_from(st.st_size).map_err(|_| mismatch())?;
    let euid = rustix::process::geteuid().as_raw();
    if blob_ok(st.st_mode, st.st_uid, euid, size, entry.size) {
        Ok(File::from(fd))
    } else {
        Err(mismatch())
    }
}

/// Whether `entry`'s blob is in place: `false` when nothing has its name beneath `blobs`. What
/// has the name (a link is not followed) must pass [`open_checked`], whose refusal is answered.
pub(super) fn in_place(blobs: &OwnedFd, entry: &Entry) -> Result<bool, LibraryError> {
    match rustix::fs::statat(blobs, entry.digest.as_hex(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => open_checked(blobs, entry).map(|_| true),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(LibraryError::io("stat the blob", e)),
    }
}

/// The SHA-256 of `file`'s first `size` bytes, read from byte 0, and how many bytes it read
/// (fewer than `size` when the file ends early). `op` names the read in an I/O error. `stop` is
/// asked before each block of [`HASH_BUFFER`] bytes: once it says so, [`LibraryError::Stopped`].
pub(super) fn hash_prefix(
    file: &mut File,
    size: u64,
    op: &'static str,
    stop: impl Fn() -> bool,
) -> Result<(Digest, u64), LibraryError> {
    let read_err = |e| LibraryError::io(op, e);
    file.seek(SeekFrom::Start(0)).map_err(read_err)?;
    let mut reader = BufReader::with_capacity(HASH_BUFFER, (&*file).take(size));
    let mut hasher = Hasher::default();
    loop {
        if stop() {
            return Err(LibraryError::Stopped);
        }
        let chunk = reader.fill_buf().map_err(read_err)?;
        if chunk.is_empty() {
            break;
        }
        hasher.update(chunk);
        let used = chunk.len();
        reader.consume(used);
    }
    let read = hasher.bytes();
    Ok((hasher.finish(), read))
}

/// A regular file of `euid` with no write bit, `size` bytes long where `want` were stored.
///
/// The link count is not checked here, for inspect and a pull's look-up: another import of the
/// same bytes holds a second link until its quarantine is removed. Nothing here rehashes the
/// blob. The hand-off to an engine (`handoff`) checks both on its own descriptor.
pub(super) fn blob_ok(st_mode: u32, uid: u32, euid: u32, size: u64, want: u64) -> bool {
    FileType::from_raw_mode(st_mode) == FileType::RegularFile
        && uid == euid
        && st_mode & WRITE_BITS == 0
        && size == want
}

#[cfg(test)]
#[path = "blob_tests.rs"]
mod tests;
