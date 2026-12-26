//! The notes of stops that went on without their entries: `unaudited/<session id>` in the locked
//! runtime directory, beside `sessions/` and never inside it, so no sandbox sees them.
//!
//! A stop that no longer waits for its entries leaves a note ([`Notes::write`]) and takes it away
//! once they are written ([`Notes::remove`]). A note still there at the next start means that
//! `sallyd` ended in between: [`Notes::settle`] writes the entry it stands for
//! (`session.unaudited_stop`), then removes it. A `sallyd` that ends between those two writes the
//! entry again at its next start.
//!
//! Everything is reached relative to the locked directory's fd and follows no link. A note is
//! made under a temporary name and renamed. A temporary file found at the start is of a note that
//! was never made: its stop had not gone on, or had said so in the operational log, and it is
//! removed. Anything else that is not a note refuses the start, named, before any entry is
//! written.

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use sally_core::audit::{MAX_NOTE_BYTES, NewEntry, Unaudited};

use super::startup::check_state_dir;

/// The notes' folder, under the locked directory.
pub const UNAUDITED: &CStr = c"unaudited";
/// Files in it at most when `sallyd` starts.
pub const MAX_NOTES: usize = 1024;

/// Why a note, or their folder, stops the start.
#[derive(Debug, thiserror::Error)]
#[error("unaudited/{name}: {why}; look at it, then remove it by hand")]
pub struct NoteError {
    name: String,
    why: String,
}

impl NoteError {
    fn of(name: &str, why: impl std::fmt::Display) -> Self {
        Self {
            name: name.escape_debug().to_string(),
            why: why.to_string(),
        }
    }
}

/// The opened folder.
#[derive(Debug)]
pub struct Notes {
    dir: OwnedFd,
}

impl Notes {
    /// Opens the folder in `state`, the locked directory, and makes it when it is not there.
    ///
    /// # Errors
    /// An I/O error, or a folder that others can reach.
    pub fn open(state: &impl AsFd) -> io::Result<Self> {
        if let Err(e) = rustix::fs::mkdirat(state, UNAUDITED, Mode::RWXU)
            && e != Errno::EXIST
        {
            return Err(e.into());
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
        let dir = sally_core::fd::openat(state, UNAUDITED, flags, Mode::empty())?;
        let st = rustix::fs::fstat(&dir)?;
        let me = rustix::process::geteuid().as_raw();
        check_state_dir(st.st_mode, st.st_uid, me).map_err(io::Error::other)?;
        Ok(Self { dir })
    }

    /// Makes `note` its session's, in place of one that is there.
    ///
    /// # Errors
    /// An I/O error; the session's note is then as it was.
    pub fn write(&self, note: &Unaudited) -> io::Result<()> {
        let being = temporary(note.session());
        self.unlink(&being)?;
        // Exclusive, so never through a link either.
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
        let fd = sally_core::fd::openat(&self.dir, &being, flags, Mode::RUSR | Mode::WUSR)?;
        File::from(fd).write_all(note.to_json().as_bytes())?;
        Ok(rustix::fs::renameat(
            &self.dir,
            &being,
            &self.dir,
            note.session(),
        )?)
    }

    /// Removes `session`'s note, if there is one.
    ///
    /// # Errors
    /// An I/O error.
    pub fn remove(&self, session: &str) -> io::Result<()> {
        self.unlink(session)
    }

    fn unlink(&self, name: &str) -> io::Result<()> {
        match rustix::fs::unlinkat(&self.dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// At the start: hands the entry of each note to `append`, then removes the note. How many
    /// there were.
    ///
    /// # Errors
    /// What refuses the start: a file that is not a note or too many of them, before anything is
    /// appended; an entry that `append` refused, whose note is kept.
    pub fn settle<E: std::fmt::Display>(
        &self,
        mut append: impl FnMut(NewEntry) -> Result<(), E>,
    ) -> Result<usize, NoteError> {
        let notes = self.left()?;
        for note in &notes {
            let named = |why: String| NoteError::of(note.session(), why);
            append(note.entry()).map_err(|e| named(format!("its entry was not written: {e}")))?;
            self.remove(note.session())
                .map_err(|e| named(e.to_string()))?;
        }
        Ok(notes.len())
    }

    /// The notes there are, in the order of their names.
    fn left(&self) -> Result<Vec<Unaudited>, NoteError> {
        let folder = |e: Errno| NoteError::of("", e);
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(&self.dir).map_err(folder)? {
            let name = entry.map_err(folder)?.file_name().to_owned();
            if name.as_c_str() == c"." || name.as_c_str() == c".." {
                continue;
            }
            if names.len() >= MAX_NOTES {
                let why = format!("holds more than {MAX_NOTES} files");
                return Err(NoteError::of("", why));
            }
            names.push(name.to_string_lossy().into_owned());
        }
        names.sort_unstable();
        let mut notes = Vec::new();
        for name in &names {
            if name.starts_with('.') {
                self.unlink(name).map_err(|e| NoteError::of(name, e))?;
            } else {
                notes.push(self.read(name).map_err(|e| NoteError::of(name, e))?);
            }
        }
        Ok(notes)
    }

    fn read(&self, name: &str) -> io::Result<Unaudited> {
        // Never blocks on a FIFO.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let fd = sally_core::fd::openat(&self.dir, name, flags, Mode::empty())?;
        if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
            return Err(io::Error::other("is not a file"));
        }
        let mut bytes = Vec::new();
        let most = u64::try_from(MAX_NOTE_BYTES).unwrap_or(u64::MAX);
        File::from(fd)
            .take(most.saturating_add(1))
            .read_to_end(&mut bytes)?;
        let note = Unaudited::parse(&bytes).map_err(io::Error::other)?;
        if note.session() != name {
            return Err(io::Error::other("is the note of another session"));
        }
        Ok(note)
    }
}

/// The name a note has while it is written. No session's id begins with a dot.
fn temporary(session: &str) -> String {
    format!(".{session}")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "unaudited_tests.rs"]
mod tests;
