//! The one door from the library to an engine (SI-6): [`Library::begin_hand_off`], then
//! [`PendingHandOff::check`] ([`Library::hand_off`] runs both).
//!
//! The row first; then the blob opened once beneath `blobs/`, never following a link; then
//! every check on that one descriptor, in this order: a regular file of the current user with
//! no write bit and the row's size; exactly one link; the SHA-256 of every byte equal to the
//! blob's name; the header parsed again under the parser's current rules; the chat templates'
//! digest equal to the one the caller was shown, when it gives one. The pin is that
//! descriptor's device and inode. No step opens the name a second time, so a name replaced
//! after the open cannot lend its identity to bytes that were checked under another.
//!
//! The begin takes the model's loan, so [`Library::remove`] refuses the model from then on,
//! while the checks run (outside the library, without its lock) and while the [`HandOff`]
//! lives. The [`HandOff`] keeps the descriptor open, so the pinned inode cannot be freed and
//! its number reused while it lives.

use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use super::{Entry, Library, LibraryError, RESOLVE, blob, templates};
use crate::model::detect::Format;
use crate::model::fit::EngineNeeds;
use crate::model::gguf;
use crate::model::hash::Digest;

/// A model checked for an engine: its row, its open blob and that blob's identity. Only
/// [`PendingHandOff::check`] makes one.
#[derive(Debug)]
pub struct HandOff {
    entry: Entry,
    templates: Digest,
    needs: EngineNeeds,
    /// The descriptor every check ran on, never read again: kept open for the pin.
    _file: File,
    dev: u64,
    ino: u64,
    path: PathBuf,
    /// The model's loan: while it is alive, the model is in use.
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

    /// What an engine needs for the model, from this hand-off's own parse.
    #[must_use]
    pub const fn needs(&self) -> &EngineNeeds {
        &self.needs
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
}

/// A model's row and its blob, opened once, with the model's loan taken: the checks are still
/// to run. Only [`Library::begin_hand_off`] makes one; [`PendingHandOff::check`] needs no
/// library, so it runs without the library's lock.
#[derive(Debug)]
pub struct PendingHandOff {
    entry: Entry,
    file: File,
    path: PathBuf,
    loan: Arc<()>,
}

impl PendingHandOff {
    /// Runs every check of the module docs on the opened blob, in order, and pins it. Performs
    /// blocking I/O and hashes the whole file. When `templates` is given, the parse must give
    /// that templates digest.
    ///
    /// # Errors
    /// [`LibraryError::BlobMismatch`] for a blob that fails its type, owner, mode or size;
    /// [`LibraryError::BlobLinked`] for a blob with other than one name;
    /// [`LibraryError::BlobHashMismatch`] for bytes that are not the name's;
    /// [`LibraryError::Gguf`] for a header the parser refuses today;
    /// [`LibraryError::TemplatesMismatch`]; [`LibraryError::Unfit`] for a header that does not say
    /// what an engine needs; or an I/O error. The loan ends with the refusal.
    pub fn check(self, templates: Option<&Digest>) -> Result<HandOff, LibraryError> {
        self.check_until(templates, &AtomicBool::new(false))
    }

    /// [`check`](Self::check) that another thread can end by setting `stop`, which is looked at
    /// before each block the hash reads.
    ///
    /// # Errors
    /// As [`check`](Self::check), and [`LibraryError::Stopped`] once `stop` is set. The loan ends
    /// with it too.
    pub fn check_until(
        mut self,
        templates: Option<&Digest>,
        stop: &AtomicBool,
    ) -> Result<HandOff, LibraryError> {
        let checked = check(&mut self.file, &self.entry, templates, stop)?;
        Ok(HandOff {
            entry: self.entry,
            templates: checked.templates,
            needs: checked.needs,
            _file: self.file,
            dev: checked.dev,
            ino: checked.ino,
            path: self.path,
            _loan: self.loan,
        })
    }
}

/// What the checks on one descriptor found.
#[derive(Debug)]
pub(super) struct Checked {
    pub(super) templates: Digest,
    pub(super) needs: EngineNeeds,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

/// [`Library::begin_hand_off`].
pub(super) fn begin(lib: &mut Library, digest: &Digest) -> Result<PendingHandOff, LibraryError> {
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
        // Gone, a link at the name, or a blob made unreadable: not the blob the row lists.
        Err(Errno::NOENT | Errno::LOOP | Errno::ACCESS) => {
            return Err(LibraryError::BlobMismatch(digest.clone()));
        }
        Err(e) => return Err(LibraryError::io("open the blob", e)),
    };
    Ok(PendingHandOff {
        path: lib.blobs_path.join(digest.as_hex()),
        loan: lend(&mut lib.loans, digest),
        entry,
        file: File::from(fd),
    })
}

/// A loan on `digest`: the live one shared, or a new one recorded; loans no hand-off holds any
/// more are dropped from `loans`.
fn lend(loans: &mut std::collections::BTreeMap<Digest, Weak<()>>, digest: &Digest) -> Arc<()> {
    loans.retain(|_, w| w.strong_count() > 0);
    if let Some(live) = loans.get(digest).and_then(Weak::upgrade) {
        return live;
    }
    let loan = Arc::new(());
    loans.insert(digest.clone(), Arc::downgrade(&loan));
    loan
}

/// Every check of the module docs on `file`, taken as `entry`'s blob, in order. `stop` ends the
/// hash.
pub(super) fn check(
    file: &mut File,
    entry: &Entry,
    templates: Option<&Digest>,
    stop: &AtomicBool,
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
    // A file that ends early hashes what it holds, which is not its name.
    let stopped = || stop.load(Ordering::SeqCst);
    let (hashed, _) = blob::hash_prefix(file, entry.size, "read the blob", stopped)?;
    if hashed != *digest {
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
        needs: EngineNeeds::of(&header)?,
        templates: got,
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod tests;
