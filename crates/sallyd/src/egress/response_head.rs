//! Whether a response head names both framing headers, read from the bytes hyper's client gets.
//!
//! A head with `Transfer-Encoding` beside `Content-Length` is refused, on an intercepted tunnel
//! ([`super::rewrite::response`]) and on an engine's connection (`llm/engine_wire.rs`). From 1.13
//! on, hyper's client drops the `Content-Length` of such a head before its caller sees it, so the
//! parsed head no longer tells. This reader is given the same bytes, uses the same parser
//! (`httparse`, default settings) and the same bound, and decides that one thing: are both names
//! there. hyper still frames the body, and every other check still reads hyper's head.
//!
//! No complete final head means no answer ([`HeadWatch::names`] is `None`), and both callers
//! refuse that. The bytes held may include a secret the peer echoes, so they are wiped as they
//! are let go.
#![deny(clippy::indexing_slicing)]

use std::sync::{Arc, Mutex};

use hyper::http::header;
use zeroize::Zeroizing;

use super::redact::append_wiped;

/// Header lines a head may have: hyper's own default, and the most either caller allows.
const HEADER_SLOTS: usize = 100;

/// How many bytes before a new piece can belong to the end of a head that the piece completes.
const BEFORE: usize = 3;

/// Which framing headers a final head names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Names {
    /// Not both: one of them, or neither.
    NotBoth,
    /// `Transfer-Encoding` and `Content-Length`: framed two ways.
    Both,
}

/// The reader of one connection, shared by the stream that feeds it and the one who asks.
#[derive(Clone)]
pub struct HeadWatch(Arc<Mutex<Reader>>);

impl HeadWatch {
    /// A reader that ignores every byte until [`Self::arm`]. A head passes up to `bound` bytes, as
    /// with hyper's `max_header_size`.
    #[must_use]
    pub fn idle(bound: usize) -> Self {
        Self(Arc::new(Mutex::new(Reader {
            bound,
            held: Zeroizing::default(),
            reading: false,
            names: None,
        })))
    }

    /// Reads the next final head from here on; the answer about an earlier one is dropped.
    pub fn arm(&self) {
        if let Ok(mut reader) = self.0.lock() {
            reader.end(None);
            reader.reading = true;
        }
    }

    /// Takes the bytes of one read, in the order hyper gets them.
    pub fn push(&self, piece: &[u8]) {
        if let Ok(mut reader) = self.0.lock() {
            reader.push(piece);
        }
    }

    /// What the final head names. `None` when there is no complete one: not yet, one the parser
    /// refuses, or one over the bound. `None` too once the lock is poisoned, so [`Self::arm`] and
    /// [`Self::push`] may leave such a reader alone.
    #[must_use]
    pub fn names(&self) -> Option<Names> {
        self.0.lock().ok()?.names
    }
}

struct Reader {
    bound: usize,
    /// The bytes of a head that is not complete: at most the bound and one read.
    held: Zeroizing<Vec<u8>>,
    reading: bool,
    names: Option<Names>,
}

impl Reader {
    fn push(&mut self, piece: &[u8]) {
        if !self.reading {
            return;
        }
        let new = self.held.len().saturating_sub(BEFORE);
        append_wiped(&mut self.held, piece);
        // Looked for once in each read. What is behind a head passed over is parsed at once, as
        // hyper does: a look through all of it for every small head would cost the square of the
        // read's length.
        if may_end(self.held.get(new..).unwrap_or_default()) {
            let mut passed = 0_usize;
            loop {
                match front(self.held.get(passed..).unwrap_or_default(), self.bound) {
                    Front::Partial => break,
                    Front::Informational(len) => passed = passed.saturating_add(len),
                    Front::Final(names) => return self.end(Some(names)),
                    Front::Refused => return self.end(None),
                }
            }
            drop(self.held.drain(..passed));
        }
        if self.held.len() >= self.bound {
            self.end(None);
        }
    }

    /// Stops reading with this answer; what was held is wiped and freed.
    fn end(&mut self, names: Option<Names>) {
        self.held = Zeroizing::default();
        self.reading = false;
        self.names = names;
    }
}

/// Whether `bytes` hold an empty line, so that a head can end in them. hyper asks the same before
/// it parses, which keeps a head that comes byte by byte from being parsed at each byte.
fn may_end(bytes: &[u8]) -> bool {
    bytes.windows(2).any(|w| w == b"\n\n") || bytes.windows(3).any(|w| w == b"\n\r\n")
}

/// What stands at the front of the bytes received.
enum Front {
    /// No complete head yet.
    Partial,
    /// A complete `1xx` of this many bytes, other than a `101`: the final head comes after it.
    Informational(usize),
    /// A complete final head.
    Final(Names),
    /// Nothing hyper goes on from: not a response head, too many lines, or over the bound.
    Refused,
}

fn front(bytes: &[u8], bound: usize) -> Front {
    let mut slots = [httparse::EMPTY_HEADER; HEADER_SLOTS];
    let mut head = httparse::Response::new(&mut slots);
    let len = match head.parse(bytes) {
        Ok(httparse::Status::Complete(len)) => len,
        Ok(httparse::Status::Partial) => return Front::Partial,
        Err(_) => return Front::Refused,
    };
    if len > bound {
        return Front::Refused;
    }
    if matches!(head.code, Some(100 | 102..=199)) {
        return Front::Informational(len);
    }
    let named = |name: &header::HeaderName| {
        let mut lines = head.headers.iter();
        lines.any(|h| h.name.eq_ignore_ascii_case(name.as_str()))
    };
    if named(&header::TRANSFER_ENCODING) && named(&header::CONTENT_LENGTH) {
        Front::Final(Names::Both)
    } else {
        Front::Final(Names::NotBoth)
    }
}

#[cfg(test)]
#[path = "response_head_tests.rs"]
mod tests;
