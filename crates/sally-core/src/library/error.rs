//! Why a library operation failed. Each variant has a stable [`LibraryError::code`] for the
//! `model.refuse` reason; the message text may change, the codes may not.
//!
//! No variant holds raw text the imported file or its name chose: digests are code-made hex,
//! paths are the library's own directories, and the source path an import was given is never
//! echoed. The two exceptions are [`GgufError`], whose duplicate-key and duplicate-tensor-name
//! refusals quote the file's key or name, escaped to printable ASCII and capped at 64 bytes by
//! [`crate::text::escape_quoted_capped`], and [`ModelUnfit`], which names a key under the file's
//! architecture name: printable ASCII of at most 64 bytes.

use std::io;

use crate::model::detect::DetectError;
use crate::model::fit::ModelUnfit;
use crate::model::gguf::GgufError;
use crate::model::hash::Digest;

/// Why a library operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LibraryError {
    /// The file name is not on the allowlist, or the first bytes are not the format's magic.
    #[error(transparent)]
    Detect(#[from] DetectError),
    /// The strict header parse refused the file.
    #[error(transparent)]
    Gguf(#[from] GgufError),
    /// The source path names a symlink; the library imports only the file itself.
    #[error("the file to import is a symlink; import the file it points to")]
    SymlinkInImport,
    /// The source is not a regular file (a directory, a FIFO, a device).
    #[error("the file to import is not a regular file")]
    NotRegularFile,
    /// The file name has an allowed extension but holds a control character or is longer than
    /// 255 bytes, so the library will not keep it.
    #[error("the file name holds a control character or is over 255 bytes; rename the file")]
    SourceNameNotAllowed,
    /// The file is larger than the space the library may use on its filesystem.
    #[error("not enough free disk space for this model ({size} bytes)")]
    InsufficientDisk {
        /// The file's size.
        size: u64,
    },
    /// The file grew while it was copied.
    #[error("the file to import grew while it was copied")]
    SourceChanged,
    /// The file's SHA-256 is not the one expected.
    #[error("the file's SHA-256 is {actual}, not the expected {expected}")]
    HashMismatch {
        /// The digest the caller expected.
        expected: Digest,
        /// The digest of the bytes read.
        actual: Digest,
    },
    /// No model with this digest is in the library.
    #[error("no model {0} in the library")]
    NotFound(Digest),
    /// The caller's gate refused the change before it became visible (its entry could not be
    /// recorded); nothing was changed.
    #[error("the change to model {0} could not be recorded; nothing was changed")]
    NotRecorded(Digest),
    /// An import or a promote failed while its file was being stored, after every check on the
    /// file passed; no row was written. The reason is the error it holds, whose code and text are
    /// this one's, so that error is not its `source` as well (a chain would print it twice). Its
    /// caller can name the digest.
    #[error("{1}")]
    NotStored(Digest, Box<LibraryError>),
    /// The model's blob is missing or no longer matches its row (type, owner, write bits, size).
    #[error("the blob of model {0} is missing or does not match the library index")]
    BlobMismatch(Digest),
    /// The model's blob has more than one name, so something outside the library may hold a
    /// name for it; it is not handed to an engine.
    #[error(
        "the blob of model {digest} has {links} names, not one; another import of the same bytes \
         may be running: try again when it has ended"
    )]
    BlobLinked {
        /// The model.
        digest: Digest,
        /// Its blob's link count.
        links: u64,
    },
    /// The bytes of the model's blob no longer have the SHA-256 that names them: the blob was
    /// changed after its import.
    #[error("the blob of model {0} no longer has that SHA-256: it was changed after its import")]
    BlobHashMismatch(Digest),
    /// The model's chat templates are not the ones the caller showed.
    #[error("the chat templates of model {0} are not the ones that were shown")]
    TemplatesMismatch(Digest),
    /// The model's header does not say what an engine needs, or an engine for it needs more than
    /// it may have.
    #[error(transparent)]
    Unfit(#[from] ModelUnfit),
    /// Its caller stopped the check of a model's blob before the whole file was read; nothing
    /// was found wrong with it.
    #[error("the check of the model's file was stopped")]
    Stopped,
    /// The model is handed to an engine, so it cannot be removed.
    #[error("model {0} is in use by an engine; stop it first")]
    InUse(Digest),
    /// The name the verified file was linked by named another file by then; the new blob was
    /// removed and no row written.
    #[error("the verified file was replaced before it was stored; nothing was stored")]
    BlobChanged,
    /// The quarantine copy's length on disk is not the number of bytes copied into it.
    #[error("the quarantine copy changed while it was written")]
    QuarantineChanged,
    /// Every quarantine name this import tried was taken.
    #[error("no free quarantine directory name; remove stale ones under library/quarantine")]
    QuarantineBusy,
    /// Another download of the same file holds its partial.
    #[error("this model is already being downloaded")]
    DownloadBusy,
    /// The partial holds fewer bytes than the file's size; it is kept for a resume.
    #[error("the download is incomplete ({have} of {size} bytes)")]
    DownloadIncomplete {
        /// Bytes on disk.
        have: u64,
        /// The file's listed size.
        size: u64,
    },
    /// More bytes arrived than the file's listed size.
    #[error("the download is longer than the file's listed size")]
    DownloadTooLong,
    /// The partial under `library/downloads` is not a regular 0600 file of the current user; it
    /// is left as it was.
    #[error(
        "a partial download under library/downloads is not a regular file owned by the current \
         user with mode 0600; remove it"
    )]
    DownloadNotPrivate,
    /// A library directory (or the data directory) is not private.
    #[error("{path}: {msg}")]
    NotPrivate {
        /// Host path of the directory.
        path: String,
        /// What is wrong and how to fix it.
        msg: String,
    },
    /// The index file is not a regular 0600 file of the current user.
    #[error(
        "{path}: the library index must be a regular file owned by the current user with mode \
         0600 (chmod 600)"
    )]
    IndexNotPrivate {
        /// Host path of the index.
        path: String,
    },
    /// The index's schema version is not this library's.
    #[error("the library index has schema version {0}, which this version does not read")]
    UnknownIndexVersion(i64),
    /// A row holds a value the library would not have written.
    #[error("the library index holds a row this library did not write")]
    IndexCorrupt,
    /// SQLite failed.
    #[error("the library index failed: {0}")]
    Index(#[from] rusqlite::Error),
    /// A filesystem operation failed.
    #[error("{op}: {source}")]
    Io {
        /// What was being done.
        op: &'static str,
        /// The underlying error.
        source: io::Error,
    },
}

impl LibraryError {
    /// The stable reason code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Detect(e) => e.code(),
            Self::Gguf(e) => e.code(),
            Self::NotStored(_, e) => e.code(),
            Self::SymlinkInImport => "symlink_in_import",
            Self::NotRegularFile => "not_regular_file",
            Self::SourceNameNotAllowed => "source_name_not_allowed",
            Self::InsufficientDisk { .. } => "insufficient_disk",
            Self::SourceChanged => "source_changed",
            Self::HashMismatch { .. } => "hash_mismatch",
            Self::NotFound(_) => "not_found",
            Self::NotRecorded(_) => "not_recorded",
            Self::BlobMismatch(_) => "blob_mismatch",
            Self::BlobLinked { .. } => "blob_linked",
            Self::BlobHashMismatch(_) => "blob_hash_mismatch",
            Self::TemplatesMismatch(_) => "templates_mismatch",
            // `ModelUnfit::CODE`, written out: a test of sallyd's reads the codes from this text.
            Self::Unfit(_) => "model-unfit",
            Self::Stopped => "stopped",
            Self::InUse(_) => "model_in_use",
            Self::BlobChanged => "blob_changed",
            Self::QuarantineChanged => "quarantine_changed",
            Self::QuarantineBusy => "quarantine_busy",
            Self::DownloadBusy => "download_busy",
            Self::DownloadIncomplete { .. } => "download_incomplete",
            Self::DownloadTooLong => "download_too_long",
            Self::DownloadNotPrivate => "download_not_private",
            Self::NotPrivate { .. } => "not_private",
            Self::IndexNotPrivate { .. } => "index_not_private",
            Self::UnknownIndexVersion(_) => "unknown_index_version",
            Self::IndexCorrupt => "index_corrupt",
            Self::Index(_) => "index_error",
            Self::Io { .. } => "io_error",
        }
    }

    /// An I/O failure of `op`.
    pub(crate) fn io(op: &'static str, e: impl Into<io::Error>) -> Self {
        Self::Io {
            op,
            source: e.into(),
        }
    }
}

#[cfg(test)]
#[path = "error_tests.rs"]
mod tests;
