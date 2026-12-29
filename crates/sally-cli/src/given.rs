//! The task of `sally run` and the prompt of `sally chat`: typed on the command line, where the
//! process list and a shell's history show it, or read from a file.
//!
//! A file is opened once, without following a link and without waiting: a session that can write
//! its folder could put a link to a private file of the host in its place, or a pipe that nobody
//! writes to. (A link among the folders before it is followed.) Its type is looked at and its text
//! read through that one descriptor. The text is taken byte for byte, its last line end included.
//! No line printed here holds any of it.

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::{EXIT_FAILED, clean};

/// A text as the command line gives it.
#[derive(Debug, Clone, Copy)]
pub enum Given<'a> {
    /// Typed there.
    Typed(&'a str),
    /// The file that holds it.
    File(&'a Path),
}

impl<'a> Given<'a> {
    /// The one of the two that the command line has. (The parser refuses both and neither; an
    /// empty text stands for neither, and no command takes one.)
    #[must_use]
    pub fn one_of(typed: Option<&'a str>, file: Option<&'a Path>) -> Self {
        file.map_or(Self::Typed(typed.unwrap_or_default()), Self::File)
    }

    /// The text; `None` for a file that holds more than `max` bytes or bytes that are not UTF-8.
    /// A typed one is given as it is: whether a text is one that `sallyd` takes is the caller's to
    /// ask.
    ///
    /// # Errors
    /// [`EXIT_FAILED`] for a file that cannot be read, why printed on `err`.
    pub fn text(self, max: usize, err: &mut dyn Write) -> Result<Option<Cow<'a, str>>, u8> {
        let path = match self {
            Self::Typed(text) => return Ok(Some(Cow::Borrowed(text))),
            Self::File(path) => path,
        };
        let bytes = read(path, max).map_err(|why| {
            let line = clean::line(&format!("{}: {why}", path.display())).text;
            let _ = writeln!(err, "sally: {line}");
            EXIT_FAILED
        })?;
        let text = String::from_utf8(bytes).ok().filter(|t| t.len() <= max);
        Ok(text.map(Cow::Owned))
    }
}

/// The bytes of the regular file `path`: at most `max` and one more, which tells a longer file.
fn read(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let flags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOCTTY);
    let fd = match sally_core::fd::open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        // Also for links among its folders that lead back to each other.
        Err(Errno::LOOP) => return Err("a link is not followed; name the file itself".to_owned()),
        Err(e) => return Err(io::Error::from(e).to_string()),
    };
    let stat = rustix::fs::fstat(&fd).map_err(|e| io::Error::from(e).to_string())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err("not a regular file".to_owned());
    }
    let most = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    let read = File::from(fd).take(most).read_to_end(&mut bytes);
    read.map_err(|e| e.to_string())?;
    Ok(bytes)
}

#[cfg(test)]
#[path = "given_tests.rs"]
mod tests;
