//! The one door from the library to an engine (SI-6): [`Library::hand_off`].
//!
//! The row first; then the blob opened once beneath `blobs/`, never following a link; then
//! every check on that one descriptor, in this order: a regular file of the current user with
//! no write bit and the row's size; exactly one link; the SHA-256 of every byte equal to the
//! blob's name; the header parsed again under the parser's current rules; the chat templates'
//! digest equal to the one the caller was shown, when it gives one. The pin is that
//! descriptor's device and inode. No step opens the name a second time, so a name replaced
//! after the open cannot lend its identity to bytes that were checked under another.
//!
//! The [`HandOff`] keeps the descriptor open, so the pinned inode cannot be freed and its
//! number reused while it lives, and it holds a loan on the model: [`Library::remove`] refuses
//! a model while any of its hand-offs is alive.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use super::{Entry, Library, LibraryError, RESOLVE, blob, templates};
use crate::model::detect::Format;
use crate::model::gguf;
use crate::model::hash::{Digest, Hasher};

/// Bytes read per hash step.
const HASH_BUFFER: usize = 65_536;

/// A model checked for an engine: its row, its open blob and that blob's identity. Only
/// [`Library::hand_off`] makes one.
#[derive(Debug)]
pub struct HandOff {
    entry: Entry,
    templates: Digest,
    file: File,
    dev: u64,
    ino: u64,
    path: PathBuf,
    /// The loan on the model: while any clone beyond the library's own is alive, the model is
    /// in use and [`Library::remove`] refuses it.
    _loan: Arc<()>,
}

impl HandOff {
    /// The model's row.
    #[must_use]
    pub const fn entry(&self) -> &Entry {
        &self.entry
    }

    /// The digest of the model's chat templates, from this hand-off's own parse (see
    /// [`super::Inspected::templates_digest`]).
    #[must_use]
    pub const fn templates_digest(&self) -> &Digest {
        &self.templates
    }

    /// The blob's path, for a read-only bind. The bind resolves this name again, so whoever binds
    /// it compares the bound file's identity with [`HandOff::identity`].
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `(st_dev, st_ino)` of the descriptor every check ran on.
    #[must_use]
    pub const fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    /// The open blob every check ran on.
    #[must_use]
    pub const fn file(&self) -> &File {
        &self.file
    }
}

/// What the checks on one descriptor found.
#[derive(Debug)]
pub(super) struct Checked {
    pub(super) templates: Digest,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

/// [`Library::hand_off`].
pub(super) fn run(
    lib: &mut Library,
    digest: &Digest,
    templates: Option<&Digest>,
) -> Result<HandOff, LibraryError> {
    let entry = lib
        .index
        .get(digest)?
        .ok_or_else(|| LibraryError::NotFound(digest.clone()))?;
    let flags = OFlags::RDONLY.union(OFlags::NONBLOCK);
    let fd = match crate::fd::openat2(
        &lib.dirs.blobs,
        digest.as_hex(),
        flags,
        Mode::empty(),
        RESOLVE,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::LOOP) => return Err(LibraryError::BlobMismatch(digest.clone())),
        Err(e) => return Err(LibraryError::io("open the blob", e)),
    };
    let mut file = File::from(fd);
    let checked = check(&mut file, &entry, templates)?;
    let loan = Arc::clone(lib.loans.entry(digest.clone()).or_default());
    Ok(HandOff {
        path: lib.blobs_path.join(digest.as_hex()),
        entry,
        templates: checked.templates,
        file,
        dev: checked.dev,
        ino: checked.ino,
        _loan: loan,
    })
}

/// Every check of the module docs on `file`, taken as `entry`'s blob, in order.
pub(super) fn check(
    file: &mut File,
    entry: &Entry,
    templates: Option<&Digest>,
) -> Result<Checked, LibraryError> {
    let digest = &entry.digest;
    let st = rustix::fs::fstat(&*file).map_err(|e| LibraryError::io("stat the blob", e))?;
    let size = u64::try_from(st.st_size).map_err(|_| LibraryError::BlobMismatch(digest.clone()))?;
    let euid = rustix::process::geteuid().as_raw();
    if !blob::blob_ok(st.st_mode, st.st_uid, euid, size, entry.size) {
        return Err(LibraryError::BlobMismatch(digest.clone()));
    }
    // A second name, anywhere on the filesystem, could be a way to the bytes that the library
    // does not guard; while an import of the same bytes runs, its quarantine copy is one.
    if st.st_nlink != 1 {
        return Err(LibraryError::BlobLinked {
            digest: digest.clone(),
            links: st.st_nlink,
        });
    }
    if hash(file, entry.size)? != *digest {
        return Err(LibraryError::BlobHashMismatch(digest.clone()));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| LibraryError::io("read the blob", e))?;
    let header = match entry.format {
        Format::Gguf => gguf::parse(&*file, entry.size)?,
    };
    let got = templates::digest(&templates::of(&header));
    if templates.is_some_and(|want| *want != got) {
        return Err(LibraryError::TemplatesMismatch(digest.clone()));
    }
    Ok(Checked {
        templates: got,
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

/// The SHA-256 of `file`'s first `size` bytes, read from byte 0. A file that ends early hashes
/// what it holds, which is not its name.
fn hash(file: &mut File, size: u64) -> Result<Digest, LibraryError> {
    let read_err = |e| LibraryError::io("read the blob", e);
    file.seek(SeekFrom::Start(0)).map_err(read_err)?;
    let mut reader = BufReader::with_capacity(HASH_BUFFER, (&*file).take(size));
    let mut hasher = Hasher::default();
    loop {
        let chunk = reader.fill_buf().map_err(read_err)?;
        if chunk.is_empty() {
            break;
        }
        hasher.update(chunk);
        let used = chunk.len();
        reader.consume(used);
    }
    Ok(hasher.finish())
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod tests;
