//! The file of a recording, `sessions/<id>/record`: made once, only ever added to, and looked at
//! before and after each addition. Everything here blocks.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, Stat, fstat, lstat};
use sally_core::fd;

/// Its name in the session's folder.
pub(crate) const FILE: &str = "record";

/// Why the file cannot be gone on with.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// A call failed.
    #[error("{0}: {1}")]
    Io(&'static str, #[source] io::Error),
    /// The file under its name is not as this wrote it: it is gone, another one stands there, it
    /// has a second name, or another length.
    #[error("the recording's file is not as it was written")]
    Changed,
}

/// `what` failed, as `e` says.
fn io(what: &'static str) -> impl Fn(io::Error) -> FileError {
    move |e| FileError::Io(what, e)
}

/// The open file.
#[derive(Debug)]
pub(super) struct RecordFile {
    file: File,
    path: PathBuf,
    /// Bytes this wrote.
    written: u64,
}

impl RecordFile {
    /// A new file in the folder `session` that begins with `header`, there also after a power loss:
    /// the file is synced, the session's folder, and the one above it, which nothing has synced
    /// since the session's was made in it.
    ///
    /// # Errors
    /// [`FileError`]; a name that is taken, by a link too, is one.
    pub(super) fn create(session: &Path, header: &[u8]) -> Result<Self, FileError> {
        let path = session.join(FILE);
        let flags = OFlags::WRONLY
            .union(OFlags::CREATE)
            .union(OFlags::EXCL)
            .union(OFlags::NOFOLLOW);
        let file = fd::open(&path, flags, Mode::RUSR.union(Mode::WUSR))
            .map_err(|e| FileError::Io("the recording's file could not be made", e.into()))?;
        let mut made = Self {
            file: File::from(file),
            path,
            written: 0,
        };
        made.add(header)?;
        let above = session.parent().ok_or(FileError::Changed)?;
        for folder in [session, above] {
            File::open(folder)
                .and_then(|f| f.sync_all())
                .map_err(io("the recording's folder could not be synced"))?;
        }
        Ok(made)
    }

    /// Adds `bytes` at the end and syncs them. After an error nothing more may be written: part of
    /// them may stand there.
    ///
    /// # Errors
    /// [`FileError`].
    pub(super) fn add(&mut self, bytes: &[u8]) -> Result<(), FileError> {
        self.check()?;
        self.file
            .write_all(bytes)
            .map_err(io("the recording could not be written"))?;
        self.file
            .sync_data()
            .map_err(io("the recording could not be synced"))?;
        let more = u64::try_from(bytes.len()).map_err(|_| FileError::Changed)?;
        self.written = self.written.checked_add(more).ok_or(FileError::Changed)?;
        self.check()
    }

    /// Looks whether the file under its name is this one, with no other name, and as long as what
    /// was written.
    ///
    /// # Errors
    /// [`FileError`].
    pub(super) fn check(&self) -> Result<(), FileError> {
        let open = fstat(&self.file)
            .map_err(|e| FileError::Io("the recording's file could not be looked at", e.into()))?;
        let named = lstat(&self.path).map_err(|_| FileError::Changed)?;
        if as_written(&open, &named, self.written) {
            Ok(())
        } else {
            Err(FileError::Changed)
        }
    }

    /// Bytes written so far.
    pub(super) const fn written(&self) -> u64 {
        self.written
    }
}

/// Whether the `open` file is the `named` one, has one name and `written` bytes.
fn as_written(open: &Stat, named: &Stat, written: u64) -> bool {
    open.st_dev == named.st_dev
        && open.st_ino == named.st_ino
        && open.st_nlink == 1
        && u64::try_from(open.st_size) == Ok(written)
}

#[cfg(test)]
#[path = "file_tests.rs"]
mod tests;
