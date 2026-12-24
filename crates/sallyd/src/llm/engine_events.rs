//! The lines of an inference engine's event stream (ARCHITECTURE §4.4), read as hostile input:
//! bytes in, as they come off the connection; the data of one event out (RT-INF-08). Nothing here
//! looks into the data ([`super::engine_reply`] does).
//!
//! Only `data` lines are taken; an event's lines are joined by a line feed, as the format says.
//! Comment lines are skipped without being kept. Any other field is refused: the engine has no
//! use for one. An event's data is at most [`MAX_EVENT`] bytes, and so is what a line adds to it:
//! no more than the two together are ever held.
#![deny(clippy::indexing_slicing)]

use super::engine_reply::{Fault, MAX_EVENT};

/// What a `data` line may hold beside its data: `data: ` and a carriage return.
const AROUND: usize = 7;

/// The data that ends a whole stream.
const DONE: &[u8] = b"[DONE]";

/// One event of the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// An event with this data.
    Data(Vec<u8>),
    /// The engine's own mark that the stream is whole.
    Done,
}

/// Reads a stream's bytes, in whatever pieces they come.
#[derive(Debug, Default)]
pub struct Lines {
    /// The current line so far, unless it is a comment.
    line: Vec<u8>,
    /// The current line is a comment: its bytes are dropped.
    comment: bool,
    /// The current event's data; `None` before its first `data` line.
    data: Option<Vec<u8>>,
}

impl Lines {
    /// Reads `input` up to the end of the next event: how many of its bytes were taken, and the
    /// event. Without one, all of `input` was taken.
    ///
    /// # Errors
    /// [`Fault::Malformed`]: an event past its bound, or a field that is not `data`. The stream
    /// is then over.
    pub fn read(&mut self, input: &[u8]) -> Result<(usize, Option<Frame>), Fault> {
        let mut taken = 0usize;
        for piece in input.split_inclusive(|b| *b == b'\n') {
            taken = taken.saturating_add(piece.len());
            let (text, ended) = match piece.strip_suffix(b"\n") {
                Some(text) => (text, true),
                None => (piece, false),
            };
            self.extend(text)?;
            if ended && let Some(frame) = self.end_line()? {
                return Ok((taken, Some(frame)));
            }
        }
        Ok((taken, None))
    }

    /// More of the current line.
    fn extend(&mut self, text: &[u8]) -> Result<(), Fault> {
        if self.line.is_empty() && text.starts_with(b":") {
            self.comment = true;
        }
        if self.comment {
            return Ok(());
        }
        if self.line.len().saturating_add(text.len()) > MAX_EVENT.saturating_add(AROUND) {
            return Err(Fault::Malformed);
        }
        self.line.extend_from_slice(text);
        Ok(())
    }

    /// The current line is complete; an empty one ends the event.
    fn end_line(&mut self) -> Result<Option<Frame>, Fault> {
        if std::mem::take(&mut self.comment) {
            return Ok(None);
        }
        let line = std::mem::take(&mut self.line);
        let line = line.strip_suffix(b"\r").unwrap_or(&line);
        if line.is_empty() {
            let data = self.data.take();
            return Ok(data.map(|d| {
                if d == DONE {
                    Frame::Done
                } else {
                    Frame::Data(d)
                }
            }));
        }
        let value = match line.strip_prefix(b"data") {
            Some([]) => &[][..],
            Some([b':', b' ', value @ ..] | [b':', value @ ..]) => value,
            _ => return Err(Fault::Malformed),
        };
        // Checked before the line is added: the two together are never held past the bound.
        let held = self.data.as_ref().map_or(0, |d| d.len().saturating_add(1));
        if held.saturating_add(value.len()) > MAX_EVENT {
            return Err(Fault::Malformed);
        }
        match &mut self.data {
            None => self.data = Some(value.to_vec()),
            Some(data) => {
                data.push(b'\n');
                data.extend_from_slice(value);
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
#[path = "engine_events_tests.rs"]
mod tests;
