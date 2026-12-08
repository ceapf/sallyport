//! The model library (SI-6, SI-11): content-addressed, read-only model files and their index.
//!
//! ```text
//! <data>/library/                 0700
//!   library.db                    0600  the index: one row per model, never proof of content
//!   blobs/sha256/<hex>            0444  the model files, named by their SHA-256
//!   quarantine/<pid>-<n>/blob     0600  an import in progress
//!   downloads/<hex>.part          0600  a download in progress, named by its publisher's hash
//! ```
//!
//! Bytes enter `blobs/` two ways, and both end in the same tail: the file made read-only and
//! linked under its digest, the row written last. Only a file the library created itself is
//! ever linked; no entry point takes an arbitrary path and links it.
//!
//! - [`Library::import_file`] runs the whole SI-6 chain itself on a private copy: the name's
//!   allowlist before any open, the magic on the first bytes copied, the strict header parse of
//!   the copy, and the SHA-256 of the very bytes copied. A refusal leaves no blob, no row and no
//!   quarantine directory. The source is only ever read, never linked or renamed.
//! - [`Library::begin_download`] creates the partial beneath the library's own directory and
//!   hands out a [`Download`], which has no constructor from a path; the caller only appends
//!   bytes to it. [`Download::verify`] then checks the publisher's SHA-256 over every byte on
//!   disk before anything else reads them, and only on a match the magic and the strict parse;
//!   it needs no library, so it runs without the library's lock. Only it makes a [`Verified`],
//!   which [`Library::promote`] takes for the tail. A refusal from the hash on deletes the
//!   partial and leaves no blob and no row.
//!
//! The tail links by name while the checks ran on the descriptor: a blob it created that is
//! not the checked file itself is removed again and refused ([`LibraryError::BlobChanged`]).
//!
//! The blob directory decides what a model's bytes are; the index only lists them. Add writes
//! the blob first, then the row; remove deletes the row first, then the blob. A crash leaves at
//! most a blob without a row, which nothing lists or resolves.
//!
//! Neither inspect nor an import that finds its blob already stored hashes the blob again: a
//! blob rewritten in place at the same size by the owner's own uid is not detected there. The
//! content control is [`Library::hand_off`], the one door from the library to an engine: on one
//! descriptor it checks the link count, the SHA-256 of every byte and the header again, at
//! every load (SI-6).
//!
//! Every open beneath the library goes through [`crate::fd::openat2`] from a pinned directory
//! descriptor with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`; the index is
//! the one path-based open, inside the checked 0700 directory.
//!
//! The API is synchronous: async callers use `spawn_blocking`.

// TODO(#209): the models.* RPC methods and the model.import / model.remove / model.refuse audit
// entries land with the first sallyd caller, with the audit-before-effect ordering tested there.
// TODO(#210): library:// name resolution.

mod blob;
mod dirs;
mod download;
mod error;
mod handoff;
mod import;
mod index;
mod name;
mod quarantine;
mod sweep;
mod templates;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Weak;

use rustix::fs::{AtFlags, ResolveFlags};

pub use download::{Download, Verified};
pub use error::LibraryError;
pub use handoff::{HandOff, PendingHandOff};
pub use name::SourceName;
pub use sweep::{Leftover, Swept};
pub use templates::Template;

use crate::model::detect::Format;
use crate::model::gguf::{self, GgufHeader};
use crate::model::hash::Digest;

/// How every open beneath the library resolves its path.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// Asked once before a change to the library becomes visible, with the entry it is about to
/// store (before the blob is linked and the row inserted) or remove (before the row is
/// deleted). `false` refuses the change: nothing is changed and the call answers
/// [`LibraryError::NotRecorded`]. sallyd's gate appends the change's audit entry, so a change is
/// recorded before it is visible and a failed append changes nothing (SI-4). Every library
/// change takes one; there is no ungated form. An import or promote of a digest already listed,
/// its blob in place, changes nothing and does not ask it. A closure passed as a gate names its
/// argument's type (`|e: &Entry| ...`) so the compiler can take it for one.
pub trait Gate: FnOnce(&Entry) -> bool {}

impl<F: FnOnce(&Entry) -> bool> Gate for F {}

/// One model in the library: one row of the index. Its `Debug` shows the source name escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    digest: Digest,
    size: u64,
    format: Format,
    source_name: SourceName,
    imported_at: jiff::Timestamp,
}

impl Entry {
    /// The SHA-256 of the model's bytes, and its blob's name.
    #[must_use]
    pub const fn digest(&self) -> &Digest {
        &self.digest
    }

    /// Bytes in the blob.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// The model format.
    #[must_use]
    pub const fn format(&self) -> Format {
        self.format
    }

    /// The name of the file it was imported from, chosen by whoever named the file; its
    /// `Display` escapes it.
    #[must_use]
    pub const fn source_name(&self) -> &SourceName {
        &self.source_name
    }

    /// When it was imported, to the second.
    #[must_use]
    pub const fn imported_at(&self) -> jiff::Timestamp {
        self.imported_at
    }
}

/// A model's row and the header parsed again from its blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspected {
    entry: Entry,
    header: GgufHeader,
}

impl Inspected {
    /// The row.
    #[must_use]
    pub const fn entry(&self) -> &Entry {
        &self.entry
    }

    /// The header, parsed from the blob by this call.
    #[must_use]
    pub const fn header(&self) -> &GgufHeader {
        &self.header
    }

    /// Every chat template of the model, the named ones included, in key order, each with the
    /// SHA-256 of its text.
    #[must_use]
    pub fn templates(&self) -> Vec<Template<'_>> {
        templates::of(&self.header)
    }

    /// One digest over every chat template, keys and texts (see [`Inspected::templates`]): a
    /// file with one more named template does not have the digest of the file without it.
    #[must_use]
    pub fn templates_digest(&self) -> Digest {
        templates::digest(&self.templates())
    }
}

/// The model library under one data directory.
///
/// One process opens a library at a time: `sallyd` is one per user and holds its runtime lock
/// for life. Two processes importing and removing the same bytes at once could leave a row
/// whose blob the other removed; every later inspect of it answers
/// [`LibraryError::BlobMismatch`], so it fails closed.
pub struct Library {
    dirs: dirs::Dirs,
    index: index::Index,
    /// The next quarantine counter to try (`<pid>-<n>`).
    next_quarantine: u32,
    /// Bytes an import must leave free on the library's filesystem.
    reserve: u64,
    /// `library/blobs/sha256`, for the path a hand-off names (the bind's source).
    blobs_path: PathBuf,
    /// The loan of each model with a hand-off begun: every [`PendingHandOff`] and [`HandOff`]
    /// holds it, so a live one means the model is in use. Dead entries are dropped at the next
    /// begin.
    loans: BTreeMap<Digest, Weak<()>>,
}

impl Library {
    /// Opens the library under `data_dir` (an absolute path to a directory that must exist and
    /// be private), creating `library/`, `blobs/sha256/`, `quarantine/` at 0700 and the index at
    /// 0600 when missing. An import is refused when the file would leave less than `reserve`
    /// bytes free on the library's filesystem.
    ///
    /// A umask that clears owner bits makes a fresh directory or index fail its own mode check;
    /// `sallyd` runs with umask 077.
    ///
    /// # Errors
    /// [`LibraryError::NotPrivate`] for a relative `data_dir` or a directory that is not the
    /// current user's at exactly 0700 (never repaired), [`LibraryError::IndexNotPrivate`] for
    /// an index that is not a regular 0600 file of the current user,
    /// [`LibraryError::UnknownIndexVersion`] for an index of another schema,
    /// [`LibraryError::IndexCorrupt`] for an index holding anything but this library's table,
    /// [`LibraryError::Io`] and [`LibraryError::Index`] otherwise.
    // TODO(#209): sallyd passes the state filesystem's free-space floor as `reserve`.
    pub fn open(data_dir: &Path, reserve: u64) -> Result<Self, LibraryError> {
        let (dirs, lib_path) = dirs::open(data_dir)?;
        let index = index::Index::open(&dirs.lib, &lib_path)?;
        Ok(Self {
            dirs,
            index,
            next_quarantine: 0,
            reserve,
            blobs_path: lib_path.join("blobs").join("sha256"),
            loans: BTreeMap::new(),
        })
    }

    /// Begins handing the model `digest` to an engine, the one door from the library to a load
    /// (SI-6): its row, and its blob opened once beneath `blobs/`, never following a link. The
    /// model is in use from here on: [`Library::remove`] refuses it while the returned
    /// [`PendingHandOff`], or the [`HandOff`] its [`PendingHandOff::check`] makes, lives. The
    /// check hashes the whole file and needs no library, so a caller sharing the library behind
    /// a lock releases the lock before it. Every load runs both again; nothing is cached.
    ///
    /// Loans live in this `Library` value: the in-use refusal holds for hand-offs of the same
    /// value (sallyd opens one per daemon), not across processes or restarts.
    ///
    /// # Errors
    /// [`LibraryError::NotFound`] for a digest with no row; [`LibraryError::BlobMismatch`] for a
    /// blob that is missing, reached through a link at its name, or not readable; or an I/O or
    /// index error.
    pub fn begin_hand_off(&mut self, digest: &Digest) -> Result<PendingHandOff, LibraryError> {
        handoff::begin(self, digest)
    }

    /// [`Library::begin_hand_off`] then [`PendingHandOff::check`] with `templates` (the chat
    /// templates' digest the caller showed the user, if it gives one), holding `self` throughout.
    ///
    /// # Errors
    /// As [`Library::begin_hand_off`], then as [`PendingHandOff::check`].
    pub fn hand_off(
        &mut self,
        digest: &Digest,
        templates: Option<&Digest>,
    ) -> Result<HandOff, LibraryError> {
        self.begin_hand_off(digest)?.check(templates)
    }

    /// Whether a hand-off of `digest`, begun or checked, is alive.
    fn in_use(&self, digest: &Digest) -> bool {
        self.loans
            .get(digest)
            .is_some_and(|loan| loan.strong_count() > 0)
    }

    /// Imports the model file at `source`: the whole SI-6 chain on a private copy, then the copy
    /// is stored read-only under its SHA-256 and listed. Importing bytes already in the library
    /// returns their existing row (without asking `gate` when their blob is in place).
    ///
    /// # Errors
    /// The first check that failed: [`LibraryError::Detect`] (name or magic),
    /// [`LibraryError::SourceNameNotAllowed`], [`LibraryError::SymlinkInImport`],
    /// [`LibraryError::NotRegularFile`], [`LibraryError::InsufficientDisk`],
    /// [`LibraryError::QuarantineBusy`], [`LibraryError::SourceChanged`], [`LibraryError::Gguf`],
    /// [`LibraryError::HashMismatch`] when `expected` is given and differs, or an I/O error. Only
    /// the mismatch names the file's digest.
    ///
    /// Once every check has passed: [`LibraryError::NotRecorded`] when `gate` refuses, and for
    /// anything else [`LibraryError::NotStored`], which names the digest and holds the reason: a
    /// blob already stored under it that fails its checks ([`LibraryError::BlobMismatch`]), or an
    /// I/O or index error. [`Library::promote`] answers those reasons as they are: its caller
    /// knows the digest.
    ///
    /// A refusal leaves no blob, no row and no quarantine directory.
    ///
    /// `gate` is asked once, with the verified entry, before the blob is linked and the row
    /// inserted (see [`Gate`]).
    pub fn import_file(
        &mut self,
        source: &Path,
        expected: Option<&Digest>,
        gate: impl Gate,
    ) -> Result<Entry, LibraryError> {
        import::run(self, source, expected, gate)
    }

    /// Begins (or resumes) the download of a file the publisher lists as `file_name`, `size`
    /// bytes with SHA-256 `expected`. The name goes through the same allowlist and name check
    /// as an import before anything is created; the partial `downloads/<hex>.part` is created
    /// at 0600 or, if one is there, checked and resumed from its length (emptied when longer
    /// than `size`), and locked for the life of the returned [`Download`].
    ///
    /// # Errors
    /// [`LibraryError::Detect`] or [`LibraryError::SourceNameNotAllowed`] for the name,
    /// [`LibraryError::InsufficientDisk`] when the rest of the file plus a twentieth of its size
    /// would leave less than the reserve free, [`LibraryError::DownloadNotPrivate`] for a
    /// partial that is not a regular 0600 file of the current user (left as found),
    /// [`LibraryError::DownloadBusy`] when another download holds it, or an I/O error.
    pub fn begin_download(
        &mut self,
        file_name: &str,
        expected: &Digest,
        size: u64,
    ) -> Result<Download, LibraryError> {
        download::begin(self, file_name, expected, size)
    }

    /// Promotes a verified download (see [`Download::verify`]) through the tail shared with
    /// import: read-only, synced, linked under its digest, the row; then the partial's name is
    /// removed. Bytes already in the library return their existing row (without asking `gate`
    /// when their blob is in place).
    ///
    /// # Errors
    /// [`LibraryError::BlobChanged`] when the partial's name no longer names the verified file
    /// (the name is left as found); [`LibraryError::NotRecorded`] when `gate` refuses (the
    /// partial is kept as it was, for the next pull to verify again); otherwise the partial is
    /// deleted and the error is [`LibraryError::BlobMismatch`] for a blob already stored under
    /// the digest that fails its checks, or an I/O or index error. No refusal writes a row, and
    /// a blob the tail created is removed again; that removal is best effort, and a blob it
    /// leaves has no row, so nothing lists or resolves it.
    ///
    /// `gate` is asked once, with the verified entry, before the blob is linked and the row
    /// inserted (see [`Gate`]).
    pub fn promote(&mut self, verified: Verified, gate: impl Gate) -> Result<Entry, LibraryError> {
        download::promote(self, verified, gate)
    }

    /// The row stored under `digest`, if any, with its blob checked as inspect checks it (a
    /// regular file of the current user, no write bit, the row's size). It neither parses nor
    /// hashes the blob. A pull asks this before it downloads anything.
    ///
    /// # Errors
    /// [`LibraryError::BlobMismatch`] for a row whose blob is missing or fails the checks
    /// (refused, never repaired), or an I/O or index error.
    pub fn stored(&self, digest: &Digest) -> Result<Option<Entry>, LibraryError> {
        let Some(entry) = self.index.get(digest)? else {
            return Ok(None);
        };
        drop(blob::open_checked(&self.dirs.blobs, &entry)?);
        Ok(Some(entry))
    }

    /// Every model, in digest order.
    ///
    /// # Errors
    /// [`LibraryError::IndexCorrupt`] for a row this library would not have written,
    /// [`LibraryError::Index`] otherwise.
    pub fn list(&self) -> Result<Vec<Entry>, LibraryError> {
        self.index.list()
    }

    /// A model's row, with its blob checked (a regular file of the current user, no write bit,
    /// the row's size) and its header parsed again. It does not hash the blob again.
    ///
    /// # Errors
    /// [`LibraryError::NotFound`] for a digest with no row, [`LibraryError::BlobMismatch`] for a
    /// blob that is missing or fails the checks, [`LibraryError::Gguf`] for a header the parser
    /// refuses, or an I/O or index error.
    pub fn inspect(&self, digest: &Digest) -> Result<Inspected, LibraryError> {
        let entry = self
            .index
            .get(digest)?
            .ok_or_else(|| LibraryError::NotFound(digest.clone()))?;
        let file = blob::open_checked(&self.dirs.blobs, &entry)?;
        let header = match entry.format {
            Format::Gguf => gguf::parse(&file, entry.size)?,
        };
        Ok(Inspected { entry, header })
    }

    /// The start sweep: removes the quarantine directories of processes that are gone, the
    /// partials no download holds, and the blobs no row lists, each recorded through `record`
    /// before it goes (see the module `sweep`'s rules). Run it before any import or pull; a
    /// `false` from `record` stops the sweep and leaves that leftover and the rest as found.
    ///
    /// # Errors
    /// An I/O or index error; what was removed before it stays removed.
    pub fn sweep(&mut self, record: impl FnMut(&Leftover) -> bool) -> Result<Swept, LibraryError> {
        sweep::run(self, record)
    }

    /// Removes a model: `gate` is asked with its row (see [`Gate`]), then the row goes, then the
    /// blob. Returns the row removed.
    ///
    /// The row's delete is the point of no return: once it is gone the removal stands, and no
    /// error follows it. The blob's unlink is best effort; a blob it leaves has no row, so
    /// nothing lists or resolves it, and the start sweep removes it.
    ///
    /// # Errors
    /// [`LibraryError::NotFound`] for a digest with no row; [`LibraryError::InUse`] while a
    /// [`HandOff`] of it lives (`gate` is not asked; row and blob stay);
    /// [`LibraryError::NotRecorded`] when `gate` refuses (row and blob stay); an index error
    /// before the row is deleted.
    pub fn remove(&self, digest: &Digest, gate: impl Gate) -> Result<Entry, LibraryError> {
        let entry = self
            .index
            .get(digest)?
            .ok_or_else(|| LibraryError::NotFound(digest.clone()))?;
        if self.in_use(digest) {
            return Err(LibraryError::InUse(entry.digest));
        }
        // The caller records the removal first (SI-4): nothing below is visible until it has.
        if !gate(&entry) {
            return Err(LibraryError::NotRecorded(entry.digest));
        }
        if !self.index.delete(digest)? {
            return Err(LibraryError::NotFound(digest.clone()));
        }
        let _ = rustix::fs::unlinkat(&self.dirs.blobs, digest.as_hex(), AtFlags::empty());
        // The removal is already visible; a failed directory fsync only weakens durability.
        let _ = rustix::fs::fsync(&self.dirs.blobs);
        Ok(entry)
    }
}

#[cfg(test)]
#[path = "testkit.rs"]
pub(crate) mod testkit;

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
