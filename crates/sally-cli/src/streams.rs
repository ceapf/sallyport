//! What a sandbox prints on its two streams, drawn on `sally`'s own two. On a terminal every row
//! of it is marked ([`crate::marked`]), so none can be taken for a line of `sally`'s; a stream
//! that goes anywhere else is written as it came.
//!
//! The two may be one terminal. Then a row belongs to one stream: text of the other ends it first,
//! and begins a marked row of its own.

use std::io::{self, Write};

use sally_proto::{Output, Source, Stream, notification};
use serde_json::{Value, json};

use crate::approve::Size;
use crate::clean;
use crate::client::Error;
use crate::commands::Out;
use crate::marked::Rows;

/// How the size of a terminal is read, each time anew.
pub type Sized<'s> = &'s mut dyn FnMut() -> Size;

/// The sizes of `sally`'s two streams: `None` for one that is not a terminal.
#[derive(Default)]
pub struct Sizes<'s> {
    /// Standard output's.
    pub out: Option<Sized<'s>>,
    /// Standard error's.
    pub err: Option<Sized<'s>>,
}

/// One of the two streams.
enum Side<'w, 's> {
    /// A terminal.
    Marked(Rows<'w, 's>),
    /// Anything else; `open`: its last text did not end its line.
    Plain { w: &'w mut dyn Write, open: bool },
}

impl<'w, 's> Side<'w, 's> {
    fn on(w: &'w mut dyn Write, size: Option<Sized<'s>>) -> Self {
        match size {
            Some(_) => Self::Marked(Rows::on(w, size)),
            None => Self::Plain { w, open: false },
        }
    }
}

impl Sizes<'_> {
    /// The same sizes, for a drawing that ends before this one's next.
    pub fn again(&mut self) -> Sizes<'_> {
        fn one<'a>(size: &'a mut Option<Sized<'_>>) -> Option<Sized<'a>> {
            match size {
                Some(size) => Some(&mut **size),
                None => None,
            }
        }
        Sizes {
            out: one(&mut self.out),
            err: one(&mut self.err),
        }
    }
}

/// What was shown of a sandbox's output, once nothing more of it comes.
#[derive(Debug)]
pub struct Shown {
    /// Some of it failed the clean-check.
    pub dirty: bool,
    /// A stream that is no terminal was left with a line open.
    pub open: bool,
    /// Why some of it was not written out, the first time.
    pub unwritten: Option<io::Error>,
}

/// `sally`'s own lines on standard error after a sandbox's output: when that output left a line
/// open on either stream (the two may share one terminal), a newline goes first, written only once
/// a line of `sally`'s follows.
pub(crate) struct OwnLines<'a> {
    w: &'a mut dyn Write,
    open: bool,
}

impl<'a> OwnLines<'a> {
    /// On `w`, after what was `shown`.
    pub(crate) fn after(shown: &Shown, w: &'a mut dyn Write) -> Self {
        Self {
            w,
            open: shown.open,
        }
    }
}

impl Write for OwnLines<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.open {
            self.w.write_all(b"\n")?;
            self.open = false;
        }
        self.w.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

/// The two streams of one sandbox's output.
pub struct Streams<'w, 's> {
    out: Side<'w, 's>,
    err: Side<'w, 's>,
    dirty: bool,
    unwritten: Option<io::Error>,
}

impl<'w, 's> Streams<'w, 's> {
    /// Drawn on `o`, whose streams have the `sizes`.
    pub fn on(o: &'w mut Out<'_>, sizes: Sizes<'s>) -> Self {
        Self {
            out: Side::on(&mut *o.out, sizes.out),
            err: Side::on(&mut *o.err, sizes.err),
            dirty: false,
            unwritten: None,
        }
    }

    /// Shows the `session.output` `note` of what `source` printed in session `id`, checked again
    /// here: nobody else has an output to show in a run of one, so any other notification is out of
    /// turn. What could not be written is kept ([`Self::is_whole`], [`Shown::unwritten`]).
    ///
    /// # Errors
    /// [`Error::Unexpected`] for anything but such an output; nothing of it is shown.
    pub fn output(&mut self, note: &Value, id: &str, source: Source) -> Result<(), Error> {
        let named = note.get("method") == Some(&json!(notification::SESSION_OUTPUT));
        let out = note
            .get("params")
            .filter(|_| named)
            .and_then(|p| serde_json::from_value::<Output>(p.clone()).ok())
            .filter(|out| out.source == source && out.id == id)
            .ok_or(Error::Unexpected)?;
        self.checked(out.stream, &clean::text(&out.text));
        Ok(())
    }

    /// Shows `line`, a line of a third party's text, on `stream`; checked here too.
    pub(crate) fn line(&mut self, stream: Stream, line: &str) {
        let mut checked = clean::line(line);
        checked.text.push('\n');
        self.checked(stream, &checked);
    }

    /// Whether everything so far was written out.
    pub(crate) const fn is_whole(&self) -> bool {
        self.unwritten.is_none()
    }

    fn checked(&mut self, stream: Stream, checked: &clean::Checked) {
        self.dirty |= !checked.clean;
        let written = self.text(stream, &checked.text);
        self.keep(written);
    }

    /// Keeps why something was not written, the first time.
    fn keep(&mut self, written: io::Result<()>) {
        if let Err(e) = written {
            self.unwritten.get_or_insert(e);
        }
    }

    /// Writes `text` of `stream`, which passed the clean-check (printable ASCII and newlines).
    fn text(&mut self, stream: Stream, text: &str) -> io::Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        let (side, other) = match stream {
            Stream::Stdout => (&mut self.out, &mut self.err),
            Stream::Stderr => (&mut self.err, &mut self.out),
        };
        match side {
            // TODO(#581): Enter typed on the terminal while a row is open moves its cursor, and
            // what comes next of that row then stands on one without the mark.
            Side::Marked(rows) => {
                let ended = match other {
                    Side::Marked(other) => other.end(),
                    Side::Plain { .. } => Ok(()),
                };
                // A stream that failed is no reason to lose the other one's text.
                rows.text(text).and(ended)
            }
            Side::Plain { w, open } => {
                *open = !text.ends_with('\n');
                w.write_all(text.as_bytes())?;
                w.flush()
            }
        }
    }

    /// Ends the marked rows. A line left open on a stream that is no terminal is the sandbox's, and
    /// is not ended here.
    pub fn end(self) -> Shown {
        let (mut open, mut unwritten) = (false, self.unwritten);
        for side in [self.out, self.err] {
            match side {
                Side::Marked(mut rows) => {
                    if let Err(e) = rows.end() {
                        unwritten.get_or_insert(e);
                    }
                }
                Side::Plain { open: left, .. } => open |= left,
            }
        }
        Shown {
            dirty: self.dirty,
            open,
            unwritten,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    use Stream::{Stderr, Stdout};

    /// What standard output and standard error hold after `pieces`, and whether a line was left
    /// open; `out` and `err` say which of the two is a terminal, of 10 columns.
    fn drawn(out: bool, err: bool, pieces: &[(Stream, &str)]) -> (String, String, bool) {
        let ten = || Size {
            columns: 10,
            rows: 24,
        };
        let (mut a, mut b) = (ten, ten);
        let sizes = Sizes {
            out: out.then_some(&mut a),
            err: err.then_some(&mut b),
        };
        let (mut to_out, mut to_err) = (Vec::new(), Vec::new());
        let mut o = Out {
            out: &mut to_out,
            err: &mut to_err,
        };
        let mut streams = Streams::on(&mut o, sizes);
        for (stream, text) in pieces {
            streams.text(*stream, text).unwrap();
        }
        let open = streams.end().open;
        let text = |b| String::from_utf8(b).unwrap();
        (text(to_out), text(to_err), open)
    }

    #[test]
    fn a_stream_that_is_no_terminal_is_written_as_it_came() {
        let pieces = [(Stdout, "one\ntw"), (Stderr, "bad\n"), (Stdout, "o")];
        let whole = ("one\ntwo".to_owned(), "bad\n".to_owned(), true);
        assert_eq!(drawn(false, false, &pieces), whole);
        let ended = drawn(false, false, &[(Stderr, "x"), (Stderr, "\n")]);
        assert_eq!(ended, (String::new(), "x\n".to_owned(), false));
        let open = drawn(
            false,
            false,
            &[(Stdout, "a\n"), (Stderr, "x"), (Stderr, "")],
        );
        assert!(open.2, "an empty text ends nothing");
    }

    #[test]
    fn every_row_on_a_terminal_is_marked_and_ended() {
        let (out, err, open) = drawn(true, true, &[(Stdout, "one\ntwo"), (Stderr, "x")]);
        assert_eq!(
            (out.as_str(), err.as_str()),
            ("  | one\n  | two\n", "  | x\n")
        );
        assert!(!open);
        assert_eq!(
            drawn(true, true, &[(Stderr, "1234567")]).1,
            "  | 12345\n  | 67\n"
        );
    }

    /// Two streams on one terminal, seen as the terminal shows them: in the order written.
    #[test]
    fn a_row_belongs_to_one_stream() {
        use std::cell::RefCell;

        struct Screen<'a>(&'a RefCell<Vec<u8>>);
        impl Write for Screen<'_> {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let screen = RefCell::new(Vec::new());
        let (mut out, mut err) = (Screen(&screen), Screen(&screen));
        let wide = || Size {
            columns: 80,
            rows: 24,
        };
        let (mut a, mut b) = (wide, wide);
        let sizes = Sizes {
            out: Some(&mut a),
            err: Some(&mut b),
        };
        let mut o = Out {
            out: &mut out,
            err: &mut err,
        };
        let mut streams = Streams::on(&mut o, sizes);
        let pieces = [
            (Stdout, "ab"),
            (Stderr, ""),
            (Stdout, "c"),
            (Stderr, "sally: "),
            (Stdout, "d\n"),
        ];
        for (stream, text) in pieces {
            streams.text(stream, text).unwrap();
        }
        assert!(!streams.end().open);
        let shown = String::from_utf8(screen.take()).unwrap();
        assert_eq!(shown, "  | abc\n  | sally: \n  | d\n");
    }

    /// The mark stands wherever a terminal is, and a file beside it holds the text alone.
    #[test]
    fn a_terminal_beside_a_file() {
        let pieces = [(Stdout, "a"), (Stderr, "b"), (Stdout, "c\n"), (Stderr, "d")];
        let (out, err, open) = drawn(false, true, &pieces);
        assert_eq!(
            (out.as_str(), err.as_str(), open),
            ("ac\n", "  | bd\n", false)
        );
        let (out, err, open) = drawn(true, false, &pieces);
        assert_eq!((out.as_str(), err.as_str(), open), ("  | ac\n", "bd", true));
    }

    #[test]
    fn a_stream_that_takes_no_more_is_an_error() {
        struct Shut;
        impl Write for Shut {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut to_err = Vec::new();
        let (mut shut, mut size) = (Shut, || Size {
            columns: 80,
            rows: 24,
        });
        let mut o = Out {
            out: &mut shut,
            err: &mut to_err,
        };
        let sizes = Sizes {
            err: Some(&mut size),
            ..Sizes::default()
        };
        let mut streams = Streams::on(&mut o, sizes);
        streams.line(Stderr, "a");
        assert!(streams.is_whole());
        streams.line(Stdout, "b");
        assert!(!streams.is_whole());
        streams.line(Stderr, "c");
        assert!(!streams.is_whole(), "the first failure is kept");
        let shown = streams.end();
        assert!(!shown.dirty && shown.unwritten.is_some());
        assert_eq!(to_err, b"  | a\n  | c\n", "the other goes on");
    }

    /// The end of an open row is written too: a terminal that takes no more is seen there, whether
    /// the row ends for the other stream's text or since nothing more comes.
    #[test]
    fn the_end_of_a_row_that_cannot_be_written_is_an_error() {
        /// Takes `left` bytes, then none.
        struct Full(usize);
        impl Write for Full {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                let taken = b.len().min(self.0);
                self.0 -= taken;
                if taken == 0 {
                    return Err(io::ErrorKind::StorageFull.into());
                }
                Ok(taken)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for other in [None, Some("x")] {
            let eighty = || Size {
                columns: 80,
                rows: 24,
            };
            let (mut a, mut b) = (eighty, eighty);
            let (mut full, mut to_err) = (Full("  | a".len()), Vec::new());
            let mut o = Out {
                out: &mut full,
                err: &mut to_err,
            };
            let sizes = Sizes {
                out: Some(&mut a),
                err: Some(&mut b),
            };
            let mut streams = Streams::on(&mut o, sizes);
            streams.text(Stdout, "a").unwrap();
            if let Some(text) = other {
                assert!(streams.text(Stderr, text).is_err());
            } else {
                assert!(streams.end().unwritten.is_some());
                continue;
            }
            streams.end();
            assert_eq!(to_err, b"  | x\n");
        }
    }

    /// An output is one of the session's own, from the source that was asked for.
    #[test]
    fn an_output_of_another_is_out_of_turn() {
        let note = json!({"method": "session.output",
            "params": {"id": "s-1", "source": "harness", "stream": "stdout", "text": "a"}});
        let (mut to_out, mut to_err) = (Vec::new(), Vec::new());
        let mut o = Out {
            out: &mut to_out,
            err: &mut to_err,
        };
        let mut streams = Streams::on(&mut o, Sizes::default());
        assert!(streams.output(&note, "s-2", Source::Harness).is_err());
        assert!(streams.output(&note, "s-1", Source::Command).is_err());
        assert!(streams.output(&note, "s-1", Source::Harness).is_ok());
        let mut other = note.clone();
        other["method"] = json!("session.reply");
        assert!(streams.output(&other, "s-1", Source::Harness).is_err());
        streams.end();
        assert_eq!((to_out, to_err), (b"a".to_vec(), vec![]));
    }
}
