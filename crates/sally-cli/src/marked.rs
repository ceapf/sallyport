//! Text of a model or a sandbox on the user's terminal, drawn to be told from `sally`'s own: each
//! row is printed with a mark before it, [`GUTTER`] or, for the later rows of one item, `  : `.
//! None of `sally`'s lines starts with either. A row is broken here before a terminal that tells its
//! width would break it, so a long line puts no row without a mark on its screen.
//! [`crate::streams`] says where a row can lack it all the same.

use std::io::{self, IsTerminal as _, Write};

use sally_core::text::escaped_rows;

use crate::EXIT_REFUSED;
use crate::approve::{GUTTER, MIN_COLUMNS, Size, terminal_size};

/// The mark of an item's rows after its first, as long as [`GUTTER`]. A third party can choose
/// where a row ends and what the next one says, so one item is told from two by the mark alone,
/// which no text can print. None of `sally`'s lines starts with it.
const MORE: &str = "  : ";

/// A stream that `sally` writes its own lines on, which knows whether it is a terminal: a third
/// party's words in such a line go on marked rows there ([`Rows::item`]), and stay in the line
/// anywhere else.
pub trait Sink: Write {
    /// Its size, if it is a terminal.
    fn terminal(&self) -> Option<Size>;
}

impl Sink for io::Stdout {
    fn terminal(&self) -> Option<Size> {
        self.is_terminal().then(|| terminal_size(self))
    }
}

impl Sink for io::Stderr {
    fn terminal(&self) -> Option<Size> {
        self.is_terminal().then(|| terminal_size(self))
    }
}

/// Text kept in memory is no terminal.
impl Sink for Vec<u8> {
    fn terminal(&self) -> Option<Size> {
        None
    }
}

/// `escaped`, printable ASCII that a third party chose, as whole rows behind the mark, each
/// short enough for the narrowest terminal a question is asked on: no part of it can fill a row
/// and stand on the next one as a line of `sally`'s. No row ends inside an escape, so each can be
/// held to a launch's check of its lines by itself.
#[must_use]
pub fn rows_of(escaped: &str) -> Vec<String> {
    // At least `text::LONGEST_UNIT`, as `escaped_rows` asks (`approve_layout_tests.rs`).
    let held = MIN_COLUMNS.saturating_sub(GUTTER.len().saturating_add(1));
    let rows = escaped_rows(escaped, held);
    rows.iter().map(|r| format!("{GUTTER}{r}")).collect()
}

/// Whether a terminal of `size` holds marked rows, those of a model's name above a question or
/// those of a third party's text; if not, says so on `err`. One narrower than a question may be
/// asked on is refused, as it would break them itself, and what it put on the next row had no mark.
/// One whose size is not known is taken for the narrowest that is allowed.
///
/// # Errors
/// [`EXIT_REFUSED`].
pub(crate) fn check_width(size: Size, err: &mut dyn Write) -> Result<(), u8> {
    let columns = usize::from(size.columns);
    if columns == 0 || columns >= MIN_COLUMNS {
        return Ok(());
    }
    let _ = writeln!(
        err,
        "sally: the terminal is narrower than {MIN_COLUMNS} columns; not started"
    );
    Err(EXIT_REFUSED)
}

/// Writes `escaped`, one line that passed the clean-check and holds a third party's words, on `w`:
/// as an item on marked rows on a terminal ([`Rows::item`]), and as the line it is anywhere else.
/// Where the terminal did not take it whole, its row is ended by itself, so that the next item does
/// not go on with it.
///
/// # Errors
/// The stream takes no more.
pub(crate) fn item(w: &mut dyn Sink, escaped: &str) -> io::Result<()> {
    let Some(size) = w.terminal() else {
        return writeln!(w, "{escaped}");
    };
    let size = || size;
    let mut rows = Rows::on(w, Some(&size));
    let done = rows.item(escaped);
    done.and(rows.end())
}

/// `row` in pieces of at most `width` characters: an escape that is longer than a row of a very
/// narrow terminal is cut here and not by the terminal.
fn cut(row: &str, width: usize) -> Vec<String> {
    let characters: Vec<char> = row.chars().collect();
    characters.chunks(width).map(String::from_iter).collect()
}

/// How the size of a terminal is read, each time anew.
pub type SizeOf<'s> = &'s dyn Fn() -> Size;

/// Rows of marked text on one stream, written as the text comes.
pub struct Rows<'w, 's> {
    w: &'w mut dyn Write,
    /// The terminal's size, read again for each piece of text and for each row in one that has
    /// text; `None`: not a terminal, and rows are left whole.
    size: Option<SizeOf<'s>>,
    /// The characters after the mark on the row being written, the most there are when a write
    /// failed and nobody knows; `None`: no row is open.
    open: Option<usize>,
}

impl<'w, 's> Rows<'w, 's> {
    /// Rows on `w`, broken to the terminal's `size`, or left whole without one.
    pub fn on(w: &'w mut dyn Write, size: Option<SizeOf<'s>>) -> Self {
        Self {
            w,
            size,
            open: None,
        }
    }

    /// The most characters a row holds after its mark: with it one fewer than the terminal's
    /// columns, as a terminal that wraps eagerly moves to the next row on the last one. A terminal
    /// whose size is not known is taken for a narrow one.
    fn width(&self) -> usize {
        let Some(size) = self.size else {
            return usize::MAX;
        };
        let columns = match usize::from(size().columns) {
            0 => MIN_COLUMNS,
            known => known,
        };
        columns
            .saturating_sub(GUTTER.len().saturating_add(1))
            .max(1)
    }

    /// Writes `text`, which passed the clean-check (printable ASCII and newlines), after what is
    /// already on the open row. On a terminal all that comes before a row with text is written before
    /// that row is cut, to the size of then: one made narrower meanwhile breaks no later row. The
    /// row it was made narrower in, between the reading and the end of its own write, is broken as
    /// one that was there before.
    ///
    /// # Errors
    /// The stream takes no more: what it was not given is lost, so the text is not whole there.
    pub fn text(&mut self, text: &str) -> io::Result<()> {
        let mut width = self.width();
        let mut shown = String::new();
        for c in text.chars() {
            let has_text = c != '\n';
            if has_text && self.open.is_some_and(|n| n >= width) {
                shown.push('\n');
                self.open = None;
            }
            let starts = has_text && self.open.is_none();
            if self.size.is_some() && starts && !shown.is_empty() {
                self.put(&shown)?;
                shown.clear();
                width = self.width();
            }
            let held = self.open.unwrap_or_else(|| {
                shown.push_str(GUTTER);
                0
            });
            shown.push(c);
            self.open = has_text.then(|| held.saturating_add(1));
        }
        self.put(&shown)
    }

    /// Writes `shown`. After a write that failed the stream can hold any part of it, so what comes
    /// next begins anew.
    fn put(&mut self, shown: &str) -> io::Result<()> {
        let done = self.w.write_all(shown.as_bytes());
        let done = done.and_then(|()| self.w.flush());
        if done.is_err() {
            self.begin_anew();
        }
        done
    }

    /// What comes next starts a row of its own, whatever stands on the terminal's: a row is taken
    /// for open that nothing more fits on.
    pub(crate) fn begin_anew(&mut self) {
        self.open = Some(usize::MAX);
    }

    /// Writes `escaped`, one line that passed the clean-check, as an item of its own: its first row
    /// behind [`GUTTER`], each later one behind [`MORE`], and no row ends inside an escape that a
    /// row can hold. An empty one is an empty row. The size is read once for the whole item, so a
    /// terminal made narrower while it is written can break its later rows.
    ///
    /// # Errors
    /// As [`Self::text`].
    pub(crate) fn item(&mut self, escaped: &str) -> io::Result<()> {
        let ended = self.open.take().map_or("", |_| "\n");
        let width = self.width();
        let rows: Vec<String> = escaped_rows(escaped, width)
            .iter()
            .flat_map(|row| cut(row, width))
            .collect();
        self.put(&format!(
            "{ended}{GUTTER}{}\n",
            rows.join(&format!("\n{MORE}"))
        ))
    }

    /// Ends the open row, if there is one: what follows is not the text's.
    ///
    /// # Errors
    /// As [`Self::text`].
    pub fn end(&mut self) -> io::Result<()> {
        if self.open.take().is_none() {
            return Ok(());
        }
        self.put("\n")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    use crate::testkit::{FailsOnce, Full};

    /// What `pieces` look like on a terminal of `columns` (`None`: not a terminal).
    fn drawn(columns: Option<u16>, pieces: &[&str]) -> String {
        let mut out = Vec::new();
        let size = || Size {
            columns: columns.unwrap_or_default(),
            rows: 24,
        };
        let size: SizeOf<'_> = &size;
        let mut rows = Rows::on(&mut out, columns.map(|_| size));
        for p in pieces {
            rows.text(p).unwrap();
        }
        rows.end().unwrap();
        rows.end().unwrap();
        String::from_utf8(out).unwrap()
    }

    /// A stream that holds what it is given and takes none of it: only its flush says so.
    struct Held;

    impl Write for Held {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::StorageFull.into())
        }
    }

    /// Standard output holds a row until its end: what only the flush finds out is an error too.
    #[test]
    fn a_stream_that_fails_at_its_flush_is_an_error() {
        let mut held = Held;
        let mut rows = Rows::on(&mut held, None);
        assert!(rows.text("a").is_err());
        assert!(rows.end().is_err());
    }

    /// A stream that takes no more is an error, for the text and for the end of its row.
    #[test]
    fn a_stream_that_takes_no_more_is_an_error() {
        let mut full = Full(6);
        let mut rows = Rows::on(&mut full, None);
        rows.text("a").unwrap();
        rows.text("b").unwrap();
        assert!(rows.text("c").is_err());
        assert!(rows.end().is_err());
        assert!(rows.end().is_err(), "the row is open still");
    }

    /// A third party's text is cut into marked rows that the narrowest terminal holds whole, and
    /// nothing of it is lost.
    #[test]
    fn a_name_is_cut_into_marked_rows() {
        assert_eq!(rows_of("\"m.gguf\""), ["  | \"m.gguf\""]);
        assert_eq!(rows_of(""), Vec::<String>::new());
        let long = format!("{}{}", "x".repeat(35), "y".repeat(36));
        let rows = rows_of(&long);
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|r| r.len() < MIN_COLUMNS));
        let joined: String = rows.iter().map(|r| &r[GUTTER.len()..]).collect();
        assert_eq!(joined, long);
        // An escape that would run over the end of a row starts the next one.
        for escape in ["\\x22", "\\u{4e2d}", "\\u{301}\\{2}"] {
            let (before, after) = ("x".repeat(33), format!("{escape}y"));
            let rows = rows_of(&format!("{before}{after}"));
            assert_eq!(rows, [format!("  | {before}"), format!("  | {after}")]);
        }
    }

    #[test]
    fn every_row_is_marked_however_the_text_is_cut_into_pieces() {
        let whole = "  | one\n  | \n  | two\n";
        assert_eq!(drawn(None, &["one\n\ntwo\n"]), whole);
        assert_eq!(drawn(None, &["on", "e\n", "\ntwo", ""]), whole);
        assert_eq!(drawn(None, &["", ""]), "");
        assert_eq!(drawn(None, &["\n"]), "  | \n");
    }

    /// A row with its mark is at most one fewer than the terminal's columns, and a text that fills
    /// one exactly has no empty row after it.
    #[test]
    fn a_long_line_is_broken_before_the_terminal_breaks_it() {
        assert_eq!(drawn(Some(10), &["12345"]), "  | 12345\n");
        assert_eq!(drawn(Some(10), &["12345\n6"]), "  | 12345\n  | 6\n");
        assert_eq!(drawn(Some(10), &["123", "456"]), "  | 12345\n  | 6\n");
        let long = "x".repeat(200);
        assert_eq!(drawn(None, &[&long]), format!("  | {long}\n"));
        for (columns, held) in [(0, 35), (40, 35), (80, 75), (5, 1), (1, 1)] {
            let out = drawn(Some(columns), &[&long]);
            let first = out.lines().next().unwrap();
            assert_eq!(first.len(), GUTTER.len() + held, "{columns}");
            assert!(out.lines().all(|l| l.starts_with(GUTTER)), "{columns}");
        }
    }

    /// What `escaped` looks like as an item on a terminal of `columns` (`None`: not a terminal),
    /// behind an open row.
    fn as_item(columns: Option<u16>, escaped: &str) -> String {
        let mut out = Vec::new();
        let size = || Size {
            columns: columns.unwrap_or_default(),
            rows: 24,
        };
        let size: SizeOf<'_> = &size;
        let mut rows = Rows::on(&mut out, columns.map(|_| size));
        rows.text("o").unwrap();
        rows.item(escaped).unwrap();
        let out = String::from_utf8(out).unwrap();
        out.strip_prefix("  | o\n").unwrap().to_owned()
    }

    /// The rows of one item cannot be read as two: those after its first have a mark of their own
    /// at every width, which no text can print there, and an escape is cut only where no row holds
    /// it.
    #[test]
    fn the_rows_of_an_item_after_its_first_have_a_mark_of_their_own() {
        for (columns, text, rows) in [
            (None, "123456 78", "  | 123456 78\n"),
            (Some(10), "", "  | \n"),
            (Some(10), "12345", "  | 12345\n"),
            (Some(10), "123456", "  | 12345\n  : 6\n"),
            (Some(10), "  x", "  |   x\n"),
            (Some(10), "ab\\x1bcd", "  | ab\n  : \\x1bc\n  : d\n"),
            (Some(8), "a\\x1bb", "  | a\n  : \\x1\n  : b\n  : b\n"),
            (Some(7), "a\\x1bb", "  | a\n  : \\x\n  : 1b\n  : b\n"),
            (Some(6), "abc", "  | a\n  : b\n  : c\n"),
            (Some(1), "ab", "  | a\n  : b\n"),
        ] {
            assert_eq!(as_item(columns, text), rows, "{columns:?} {text}");
        }
        // Of an unknown size: as on the narrowest terminal a question is asked on.
        let long = "x".repeat(36);
        let rows = format!("  | {}\n  : x\n", "x".repeat(35));
        assert_eq!(as_item(Some(0), &long), rows);
    }

    /// An item that the stream does not take whole is an error.
    #[test]
    fn an_item_that_is_not_taken_is_an_error() {
        let mut full = Full(5);
        assert!(Rows::on(&mut full, None).item("ab").is_err());
        let mut held = Held;
        let mut rows = Rows::on(&mut held, None);
        assert!(rows.item("a").is_err());
        assert!(rows.end().is_err(), "its row can be open");
    }

    /// The size is read again for each piece: a terminal made narrower breaks the open row at its
    /// new width.
    #[test]
    fn a_resized_terminal_changes_the_width() {
        let mut out = Vec::new();
        let columns = std::cell::Cell::new(80);
        let size = || Size {
            columns: columns.get(),
            rows: 24,
        };
        let mut rows = Rows::on(&mut out, Some(&size));
        rows.text("12345678").unwrap();
        columns.set(10);
        rows.text("abcdef").unwrap();
        rows.end().unwrap();
        assert_eq!(out, b"  | 12345678\n  | abcde\n  | f\n");
    }

    /// The size is read again for each row of one piece too: a terminal made narrower while a row
    /// is written breaks none of the later ones, however often it is. Rows with no text go out before
    /// the next one that has some is cut, all at once.
    /// Control: in-test, on a terminal that stays as it is, every row but the last is full.
    #[test]
    fn a_terminal_made_narrower_during_a_write_changes_the_width() {
        /// A terminal of 80 columns that has the next of `then` from each write on, and the last of
        /// them from there.
        struct Narrowed<'c> {
            columns: &'c std::cell::Cell<u16>,
            then: &'c [u16],
            written: Vec<String>,
        }
        impl Write for Narrowed<'_> {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                let at = self.written.len().min(self.then.len() - 1);
                self.columns.set(self.then[at]);
                self.written.push(String::from_utf8(b.to_vec()).unwrap());
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let written = |then: &[u16], terminal: bool, text: &str| {
            let columns = std::cell::Cell::new(80);
            let size = || Size {
                columns: columns.get(),
                rows: 24,
            };
            let size: SizeOf<'_> = &size;
            let mut out = Narrowed {
                columns: &columns,
                then,
                written: Vec::new(),
            };
            let mut rows = Rows::on(&mut out, terminal.then_some(size));
            rows.text(text).unwrap();
            rows.end().unwrap();
            out.written
        };
        let long = "x".repeat(200);
        let lengths = |then: &[u16]| -> Vec<usize> {
            let shown = written(then, true, &long).concat();
            assert!(shown.lines().all(|l| l.starts_with(GUTTER)), "{shown}");
            let held: String = shown.lines().map(|l| &l[GUTTER.len()..]).collect();
            assert_eq!(held, long);
            shown.lines().map(str::len).collect()
        };
        assert_eq!(lengths(&[80]), [79, 79, 54], "control");
        let narrowed = lengths(&[20, 10]);
        assert_eq!((&narrowed[..2], narrowed.len()), (&[79, 19][..], 24));
        assert!(narrowed[2..].iter().all(|n| *n == 9), "{narrowed:?}");

        // Rows with no text can take as long to write as any: what follows is cut after them.
        let blank = "\n".repeat(3);
        let rows = written(&[10], true, &format!("{blank}{}", "x".repeat(75)));
        assert_eq!(rows[0], "  | \n".repeat(3));
        assert_eq!(rows.len(), 17, "{rows:?}");
        assert!(rows[1..16].iter().all(|r| r.trim_end().len() == 9));

        let rows = written(&[80], true, "\n\naa\n\nb");
        assert_eq!(rows, ["  | \n  | \n", "  | aa\n  | \n", "  | b", "\n"]);
        let rows = written(&[80], false, "\n\naa\n\nb");
        assert_eq!(rows, ["  | \n  | \n  | aa\n  | \n  | b", "\n"]);
    }

    /// After a write that failed nobody knows how much of a row the stream took: what comes next
    /// starts on a row of its own, and none is longer than the terminal's. Control: in-test, the
    /// failure is one that the stream recovers from, at each place of the text once.
    #[test]
    fn what_follows_a_failed_write_starts_a_row_of_its_own() {
        type Step = fn(&mut Rows<'_, '_>) -> io::Result<()>;
        let first: [(&str, Step, usize); 3] = [
            ("text", |rows| rows.text("1234567890ab"), 26),
            ("item", |rows| rows.item("1234567890ab"), 27),
            ("end", |rows| rows.text("ab").and_then(|()| rows.end()), 7),
        ];
        let after: [(&str, Step); 2] = [
            ("text", |rows| rows.text("cdefg")),
            ("item", |rows| rows.item("cdefg")),
        ];
        let size = || FailsOnce::SIZE;
        for (what, step, whole) in first {
            for (next, then) in after {
                for left in 0..whole {
                    let out = FailsOnce::after(left);
                    let mut w = &out;
                    let mut rows = Rows::on(&mut w, Some(&size));
                    assert!(step(&mut rows).is_err(), "{what} {left}");
                    then(&mut rows).unwrap();
                    rows.end().unwrap();
                    let shown = out.shown();
                    let at = format!("{what}, {next}, {left}: {shown}");
                    assert_eq!(shown.lines().last(), Some("  | cdefg"), "{at}");
                    assert!(shown.ends_with('\n') && !shown.ends_with("\n\n"), "{at}");
                    assert!(shown.lines().all(|l| l.len() <= 9), "{at}");
                }
            }
            // The end alone closes the row that was open.
            let out = FailsOnce::after(whole - 1);
            let mut w = &out;
            let mut rows = Rows::on(&mut w, Some(&size));
            assert!(step(&mut rows).is_err(), "{what}");
            rows.end().unwrap();
            assert!(out.shown().ends_with('\n'), "{what}");
        }
    }

    /// The same for items that are written one by one ([`item`]), which know nothing of each other.
    #[test]
    fn an_item_after_one_that_failed_starts_a_row_of_its_own() {
        for left in 0.."  | 12345\n  : 67\n".len() {
            let out = FailsOnce::after(left);
            let mut w = &out;
            assert!(item(&mut w, "1234567").is_err(), "{left}");
            item(&mut w, "cdefg").unwrap();
            let shown = out.shown();
            assert_eq!(shown.lines().last(), Some("  | cdefg"), "{left}: {shown}");
        }
    }
}
