//! What a sandbox prints on its two streams, drawn on `sally`'s own two. On a terminal each row of
//! it is marked as it is printed ([`crate::marked`]). A row can lack the mark where anything but
//! `sally` moves the cursor (a key typed there included, #581), on a terminal made narrower, on one
//! that tells a greater width than it has, and on one that does not tell its width and has under 40
//! columns (THREAT_MODEL §6). A stream that goes anywhere else is written as it came, with no mark,
//! so a pipe that ends on a screen shows none.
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
use crate::marked::{Rows, Sink, SizeOf, check_width};

/// `sally`'s last line after a sandbox's output that failed the clean-check.
pub(crate) const NOT_CLEAN: &str = "sally: some output was not clean; it is shown escaped";

/// The sizes of `sally`'s two streams: `None` for one that is not a terminal.
#[derive(Clone, Copy, Default)]
pub struct Sizes<'s> {
    /// Standard output's.
    pub out: Option<SizeOf<'s>>,
    /// Standard error's.
    pub err: Option<SizeOf<'s>>,
}

impl Sizes<'_> {
    /// Whether each stream that is a terminal holds marked rows; if one does not, says so on
    /// `err`. A terminal that does not tell its width passes ([`check_width`]).
    ///
    /// # Errors
    /// The exit code of a refusal.
    pub fn check(&self, err: &mut dyn Write) -> Result<(), u8> {
        for size in [self.out, self.err].into_iter().flatten() {
            check_width(size(), err)?;
        }
        Ok(())
    }
}

/// One of the two streams.
enum Side<'w, 's> {
    /// A terminal.
    Marked(Rows<'w, 's>),
    /// Anything else; `open`: its last text did not end its line.
    Plain { w: &'w mut dyn Write, open: bool },
}

impl<'w, 's> Side<'w, 's> {
    fn on(w: &'w mut dyn Write, size: Option<SizeOf<'s>>) -> Self {
        match size {
            Some(_) => Self::Marked(Rows::on(w, size)),
            None => Self::Plain { w, open: false },
        }
    }

    /// Ends its open row, before text of the other stream's `rows`: the two may share one terminal,
    /// so where the row could not be ended those start with one of their own. So they do where they
    /// have a row open too, which is so only after an end that was not taken: the one written now
    /// takes the cursor off their row. A line open off a terminal is left as it is.
    fn end_row_before(&mut self, rows: &mut Rows<'_, '_>) -> io::Result<()> {
        let Self::Marked(own) = self else {
            return Ok(());
        };
        let both = own.is_open() && rows.is_open();
        let ended = own.end();
        if both || ended.is_err() {
            rows.begin_anew();
        }
        ended
    }
}

/// What was shown of a sandbox's output, once nothing more of it comes.
#[derive(Debug)]
pub(crate) struct Shown {
    /// Some of it failed the clean-check.
    pub(crate) dirty: bool,
    /// A stream that is no terminal was left with a line open.
    pub(crate) open: bool,
    /// Why some of it was not written out, the first time.
    pub(crate) unwritten: Option<io::Error>,
}

/// `sally`'s own lines on standard error after a sandbox's output: when that output left a line
/// open on either stream (the two may share one terminal), a newline goes first, written only once
/// a line of `sally`'s follows.
pub(crate) struct OwnLines<'a> {
    w: &'a mut dyn Sink,
    open: bool,
}

impl<'a> OwnLines<'a> {
    /// On `w`, after what was `shown`.
    pub(crate) fn after(shown: &Shown, w: &'a mut dyn Sink) -> Self {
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

impl Sink for OwnLines<'_> {
    fn terminal(&self) -> Option<Size> {
        self.w.terminal()
    }
}

/// The two streams of one sandbox's output.
pub(crate) struct Streams<'w, 's> {
    out: Side<'w, 's>,
    err: Side<'w, 's>,
    dirty: bool,
    unwritten: Option<io::Error>,
}

impl<'w, 's> Streams<'w, 's> {
    /// Drawn on `o`, whose streams have the `sizes`.
    pub(crate) fn on(o: &'w mut Out<'_>, sizes: Sizes<'s>) -> Self {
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
    pub(crate) fn output(&mut self, note: &Value, id: &str, source: Source) -> Result<(), Error> {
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

    /// Shows `line`, a line of a third party's text, on `stream`; checked here too. On a terminal
    /// its rows are one item's ([`Rows::item`]).
    pub(crate) fn line(&mut self, stream: Stream, line: &str) {
        let checked = clean::line(line);
        self.dirty |= !checked.clean;
        let (side, other) = self.sides(stream);
        let written = match side {
            Side::Marked(rows) => {
                let ended = other.end_row_before(rows);
                rows.item(&checked.text).and(ended)
            }
            Side::Plain { .. } => self.text(stream, &(checked.text + "\n")),
        };
        self.keep(written);
    }

    /// The side of `stream`, and the other one.
    fn sides(&mut self, stream: Stream) -> (&mut Side<'w, 's>, &mut Side<'w, 's>) {
        match stream {
            Stream::Stdout => (&mut self.out, &mut self.err),
            Stream::Stderr => (&mut self.err, &mut self.out),
        }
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
        let (side, other) = self.sides(stream);
        match side {
            // TODO(#581): anything but `sally` that moves the terminal's cursor (a key typed there,
            // between two rows too; another program; Ctrl-Z and then `fg`) is not seen here, and
            // what comes next can then stand on a row without the mark.
            Side::Marked(rows) => {
                let ended = other.end_row_before(rows);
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
    pub(crate) fn end(self) -> Shown {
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

    use crate::approve::Size;
    use crate::testkit::{FailsOnce, Full};

    use Stream::{Stderr, Stdout};

    fn eighty() -> Size {
        Size {
            columns: 80,
            rows: 24,
        }
    }

    /// What standard output and standard error hold after `pieces`, and whether a line was left
    /// open; `out` and `err` say which of the two is a terminal, of 10 columns.
    fn drawn(out: bool, err: bool, pieces: &[(Stream, &str)]) -> (String, String, bool) {
        let ten = || Size {
            columns: 10,
            rows: 24,
        };
        let sizes = Sizes {
            out: out.then_some(&ten),
            err: err.then_some(&ten),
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
        let both = drawn(false, false, &[(Stdout, "a"), (Stderr, "b")]);
        assert!(both.2, "both are open");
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
        impl Sink for Screen<'_> {
            fn terminal(&self) -> Option<Size> {
                Some(eighty())
            }
        }

        let screen = RefCell::new(Vec::new());
        let (mut out, mut err) = (Screen(&screen), Screen(&screen));
        let sizes = Sizes {
            out: Some(&eighty),
            err: Some(&eighty),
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
        streams.text(Stdout, "e").unwrap();
        streams.line(Stderr, "f");
        assert!(!streams.end().open);
        let shown = String::from_utf8(screen.take()).unwrap();
        assert_eq!(shown, "  | abc\n  | sally: \n  | d\n  | e\n  | f\n");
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
        let (mut shut, mut to_err) = (Full(0), Vec::new());
        let mut o = Out {
            out: &mut shut,
            err: &mut to_err,
        };
        let sizes = Sizes {
            err: Some(&eighty),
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
        for other in [None, Some("x")] {
            let (mut full, mut to_err) = (Full("  | a".len()), Vec::new());
            let mut o = Out {
                out: &mut full,
                err: &mut to_err,
            };
            let sizes = Sizes {
                out: Some(&eighty),
                err: Some(&eighty),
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
            assert_eq!(to_err, b"\n  | x\n");
        }
    }

    /// The same, where the row ends for a line of the other stream, which is written all the same.
    #[test]
    fn a_row_that_cannot_be_ended_for_a_line_is_an_error() {
        let (mut full, mut to_err) = (Full("  | a".len()), Vec::new());
        let mut o = Out {
            out: &mut full,
            err: &mut to_err,
        };
        let sizes = Sizes {
            out: Some(&eighty),
            err: Some(&eighty),
        };
        let mut streams = Streams::on(&mut o, sizes);
        streams.text(Stdout, "a").unwrap();
        streams.line(Stderr, "x");
        assert!(!streams.is_whole());
        streams.end();
        assert_eq!(to_err, b"\n  | x\n");
    }

    /// Two streams on one terminal that did not take the end of the one's row: the other's text and
    /// its lines start a row of their own all the same. Control: in-test, the terminal takes the row
    /// and fails at its end.
    #[test]
    fn a_row_that_was_not_ended_is_not_gone_on_with_by_the_other_stream() {
        let ten = || FailsOnce::SIZE;
        for as_line in [false, true] {
            let screen = FailsOnce::after("  | ab".len());
            let (mut out, mut err) = (&screen, &screen);
            let mut o = Out {
                out: &mut out,
                err: &mut err,
            };
            let sizes = Sizes {
                out: Some(&ten),
                err: Some(&ten),
            };
            let mut streams = Streams::on(&mut o, sizes);
            streams.text(Stdout, "ab").unwrap();
            if as_line {
                streams.line(Stderr, "cdefg");
                assert!(!streams.is_whole());
            } else {
                assert!(streams.text(Stderr, "cdefg").is_err());
            }
            streams.end();
            let shown = screen.shown();
            assert!(shown.starts_with("  | ab\n  | cdefg\n"), "{shown}");
        }
    }

    /// The end that was not taken is written before the next piece, behind a row that the other
    /// stream has open by then: that piece starts a row of its own, and not in the first column
    /// with no mark. Control: in-test, the end is taken only then.
    #[test]
    fn a_row_end_that_comes_late_leaves_no_text_without_a_mark() {
        let ten = || FailsOnce::SIZE;
        let screen = FailsOnce::after("  | ab".len());
        let (mut out, mut err) = (&screen, &screen);
        let mut o = Out {
            out: &mut out,
            err: &mut err,
        };
        let sizes = Sizes {
            out: Some(&ten),
            err: Some(&ten),
        };
        let mut streams = Streams::on(&mut o, sizes);
        streams.text(Stdout, "ab").unwrap();
        assert!(streams.text(Stderr, "cd").is_err());
        streams.text(Stderr, "ef").unwrap();
        streams.end();
        assert_eq!(screen.shown(), "  | ab\n  | cd\n\n  | ef\n");
    }

    /// Once some of the output was not clean, all of it is so, whatever comes after.
    #[test]
    fn two_pieces_that_are_not_clean_are_not_clean() {
        let (mut to_out, mut to_err) = (Vec::new(), Vec::new());
        let mut o = Out {
            out: &mut to_out,
            err: &mut to_err,
        };
        let mut streams = Streams::on(&mut o, Sizes::default());
        for line in ["a\u{1b}[2J", "b\u{1b}[2J", "c"] {
            streams.line(Stdout, line);
            assert!(streams.dirty, "{line:?}");
        }
        assert!(streams.end().dirty);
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
