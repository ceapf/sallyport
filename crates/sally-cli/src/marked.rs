//! Text that a third party chose on the user's terminal, drawn to be told from `sally`'s own. The
//! first row of an item or a line says whose it is: behind [`GUTTER`] it is a third party's, a
//! model's or a sandbox's for one; without a mark it is `sally`'s own. A row behind `  : ` goes on
//! with the one above it, in both.
//!
//! So a line of `sally`'s own that quotes a manifest ([`own`]) begins with words of `sally`'s, and
//! no text of the manifest begins a row that has no mark. A row is broken here before a terminal
//! as wide as it tells would break it, so a long line puts no row without a mark on its screen.
//! Before more of a row is written the row is drawn again, since typing there or another program can
//! have moved the cursor. [`crate::streams`] says where a row can lack the mark all the same.

use std::io::{self, Write};

use sally_core::text::escaped_rows;

use crate::approve::{GUTTER, MIN_COLUMNS, Size};
use crate::{EXIT_REFUSED, clean};

/// The mark of a row that goes on with the one above it, as long as [`GUTTER`]: the rows after the
/// first of an item, and of a line of `sally`'s own that quotes a manifest ([`own`]). A third party
/// can choose where a row ends and what the next one says, so one item is told from two by the mark
/// alone, which no text can print. No line of `sally`'s starts with it.
const MORE: &str = "  : ";

/// A stream that `sally` writes its own lines on, which knows whether it is a terminal: a third
/// party's words in such a line go on marked rows there ([`Rows::item`]), and stay in the line
/// anywhere else. `sally`'s two are in [`crate::stdio`].
pub trait Sink: Write {
    /// Its size, if it is a terminal.
    fn terminal(&self) -> Option<Size>;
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
    let rows = escaped_rows(escaped, room(MIN_COLUMNS));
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

/// Writes `line`, one of `sally`'s own that passed the clean-check and can quote a manifest, on
/// `w`: as [`own_lines`] does it for the terminal that `w` is, and as it is anywhere else.
///
/// # Errors
/// The stream takes no more.
pub(crate) fn own(w: &mut dyn Sink, line: &str) -> io::Result<()> {
    let size = w.terminal();
    own_lines(w, size, &[line])
}

/// Says `line`, one of `sally`'s own that can quote a manifest or a path, on `err`: checked, and
/// as [`own`] writes it. What `err` does not take is lost, as every line there.
pub(crate) fn tell(err: &mut dyn Sink, line: &str) {
    let _ = own(err, &clean::line(line).text);
}

/// Writes `lines`, each one of `sally`'s own as in [`own`], on `w`. On a terminal of `size` each is
/// broken before the terminal would break it, and its rows after the first stand behind [`MORE`].
/// A line that is a marked row already ([`rows_of`]) keeps its mark, and is broken after it. The
/// first begins in the first column, whatever was typed there before. With no `size` each is
/// written as it is. On a terminal this keeps a manifest's text from starting a row without a mark
/// (RT-MAN-05).
///
/// # Errors
/// The stream takes no more.
pub(crate) fn own_lines(
    w: &mut dyn Write,
    size: Option<Size>,
    lines: &[impl AsRef<str>],
) -> io::Result<()> {
    let mut shown = String::from(size.map_or("", |_| "\r"));
    for line in lines.iter().map(AsRef::as_ref) {
        match size.map(|s| room(usize::from(s.columns))) {
            Some(width) => {
                let (mark, rest) = line
                    .strip_prefix(GUTTER)
                    .map_or(("", line), |rest| (GUTTER, rest));
                shown.push_str(mark);
                shown.push_str(&broken(rest, width));
            }
            None => shown.push_str(line),
        }
        shown.push('\n');
    }
    let done = w.write_all(shown.as_bytes()).and_then(|()| w.flush());
    if done.is_err() && size.is_some() {
        // A part of a line may be there: what comes next starts a row of its own. `sally`'s two
        // streams see to that by themselves (`stdio.rs`), `/dev/tty`, where a launch asks, does not.
        let _ = w.write_all(b"\n").and_then(|()| w.flush());
    }
    done
}

/// The most characters a row holds beside a mark on a terminal of `columns`: with it one fewer than
/// those, as a terminal that wraps eagerly moves to the next row on the last one. A terminal whose
/// size is not known, 0, is taken for the narrowest a question is asked on.
fn room(columns: usize) -> usize {
    let columns = match columns {
        0 => MIN_COLUMNS,
        known => known,
    };
    columns
        .saturating_sub(GUTTER.len().saturating_add(1))
        .max(1)
}

/// `escaped` in rows of at most `width` characters, those after the first behind [`MORE`]. No row
/// ends inside an escape that a row can hold.
fn broken(escaped: &str, width: usize) -> String {
    let rows: Vec<String> = escaped_rows(escaped, width)
        .iter()
        .flat_map(|row| cut(row, width))
        .collect();
    rows.join(&format!("\n{MORE}"))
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
    /// On a terminal the text of the row that was opened last, no longer than a row can be there:
    /// what stands on the open row, unless a write failed.
    row: String,
}

impl<'w, 's> Rows<'w, 's> {
    /// Rows on `w`, broken to the terminal's `size`, or left whole without one.
    pub fn on(w: &'w mut dyn Write, size: Option<SizeOf<'s>>) -> Self {
        Self {
            w,
            size,
            open: None,
            row: String::new(),
        }
    }

    /// What goes before more text on a terminal of `width`: the open row once more, from the first
    /// column. Nobody knows where the cursor is by now: what is typed there moves it, and so does
    /// another program. A row is shorter than the terminal is wide, so it fits wherever that is.
    /// Nothing for one that a terminal made narrower would break: what comes next starts a new one.
    fn again(&self, width: usize) -> String {
        match (self.size, self.open) {
            (Some(_), Some(held)) if held <= width => format!("\r{GUTTER}{}", self.row),
            _ => String::new(),
        }
    }

    /// The most characters a row holds after its mark ([`room`]), with the size read now.
    fn width(&self) -> usize {
        let room_now = |size: SizeOf<'_>| room(usize::from(size().columns));
        self.size.map_or(usize::MAX, room_now)
    }

    /// Writes `text`, which passed the clean-check (printable ASCII and newlines), after what is
    /// already on the open row. On a terminal all that comes before a row with text is written before
    /// that row is cut, to the size of then: one made narrower meanwhile breaks no later row. The
    /// row it was made narrower in, between the reading and the end of its own write, is broken as
    /// one that was there before. Each write there starts in the first column, with the open row
    /// drawn again if there is one ([`Self::again`]), or ends a row that nothing more goes on.
    ///
    /// # Errors
    /// The stream takes no more: what it was not given is lost, so the text is not whole there.
    pub fn text(&mut self, text: &str) -> io::Result<()> {
        if text.is_empty() {
            return self.put("");
        }
        let mut width = self.width();
        let mut shown = self.again(width);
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
                if self.size.is_some() && shown.is_empty() {
                    shown.push('\r');
                }
                shown.push_str(GUTTER);
                self.row.clear();
                0
            });
            shown.push(c);
            if self.size.is_some() && has_text {
                self.row.push(c);
            }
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

    /// Whether a row is open, or taken for it after a failed write.
    pub(crate) const fn is_open(&self) -> bool {
        self.open.is_some()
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
        // A key typed where no row is open moves the cursor too.
        let first = self.size.map_or("", |_| "\r");
        let rows = broken(escaped, self.width());
        self.put(&format!("{ended}{first}{GUTTER}{rows}\n"))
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

    use crate::testkit::{FailsOnce, Full, Screen, on_screen};

    /// What `pieces` look like on a terminal of `columns` (`None`: not a terminal).
    fn drawn(columns: Option<u16>, pieces: &[&str]) -> String {
        on_screen(written(columns, pieces).as_bytes())
    }

    /// What is written of `pieces` on a terminal of `columns` (`None`: not a terminal).
    fn written(columns: Option<u16>, pieces: &[&str]) -> String {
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

    /// Each piece on a terminal starts in the first column, and the open row is drawn again before
    /// it, a full one too. Not one that a terminal made narrower would break: the piece starts a row
    /// of its own. Control: in-test, off a terminal the same pieces are written as they come, and
    /// nothing of them is kept.
    #[test]
    fn the_open_row_is_drawn_again_before_each_piece() {
        let pieces = ["123", "45", "", "\n6", "7", "\n", "\n"];
        assert_eq!(
            written(Some(10), &pieces),
            "\r  | 123\r  | 12345\r  | 12345\n\r  | 6\r  | 67\r  | 67\n\r  | \n"
        );
        assert_eq!(written(None, &pieces), "  | 12345\n  | 67\n  | \n");
        let mut out = Vec::new();
        let mut rows = Rows::on(&mut out, None);
        rows.text("12").unwrap();
        assert_eq!(rows.row, "");

        let columns = std::cell::Cell::new(80);
        let size = || Size {
            columns: columns.get(),
            rows: 24,
        };
        let mut out = Vec::new();
        let mut rows = Rows::on(&mut out, Some(&size));
        rows.text("123456").unwrap();
        columns.set(10);
        rows.text("7").unwrap();
        assert_eq!(out, b"\r  | 123456\n\r  | 7");
    }

    /// An item and a line of `sally`'s own start in the first column of a terminal too, whatever
    /// was typed there before: broken for its width, a line that began further right would be
    /// broken by the terminal. Control: in-test, off a terminal nothing is added.
    #[test]
    fn an_item_and_a_line_of_sallys_own_start_in_the_first_column() {
        let ten = Size {
            columns: 10,
            rows: 24,
        };
        for (size, item, own) in [
            (Some(ten), "\r  | 12\n", "\rown: \n  : 1\nb\n"),
            (None, "  | 12\n", "own: 1\nb\n"),
        ] {
            let read = move || ten;
            let read: Option<SizeOf<'_>> = size.map(|_| &read as SizeOf<'_>);
            let mut out = Vec::new();
            Rows::on(&mut out, read).item("12").unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), item);
            let mut out = Vec::new();
            own_lines(&mut out, size, &["own: 1", "b"]).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), own);
        }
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
        let out = on_screen(&out);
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

    /// What `lines` of `sally`'s own look like on a terminal of `columns` (`None`: not a terminal).
    fn as_own(columns: Option<u16>, lines: &[&str]) -> String {
        let mut out = Vec::new();
        let size = columns.map(|columns| Size { columns, rows: 24 });
        own_lines(&mut out, size, lines).unwrap();
        on_screen(&out)
    }

    /// A line of `sally`'s own begins without a mark, and each later row of it has the second one,
    /// at every width. Off a terminal it is one line.
    #[test]
    fn the_rows_of_a_line_of_sallys_own_after_its_first_are_marked() {
        for (columns, line, rows) in [
            (None, "own: \"123456 78\"", "own: \"123456 78\"\n"),
            (Some(10), "", "\n"),
            (Some(10), "own: ", "own: \n"),
            (Some(10), "own: Recap", "own: \n  : Recap\n"),
            (Some(10), "own\\x1bcd", "own\n  : \\x1bc\n  : d\n"),
            // A row that has a mark already keeps it, and no line is broken inside it.
            (Some(10), "  | 12345", "  | 12345\n"),
            (Some(10), "  | 123456", "  | 12345\n  : 6\n"),
            (Some(6), "  | 12", "  | 1\n  : 2\n"),
            (Some(8), "a\\x1bb", "a\n  : \\x1\n  : b\n  : b\n"),
            (Some(1), "ab", "a\n  : b\n"),
        ] {
            assert_eq!(as_own(columns, &[line]), rows, "{columns:?} {line}");
        }
        assert_eq!(
            as_own(Some(10), &["one", "own: two"]),
            "one\nown: \n  : two\n"
        );
        // Of an unknown size: as on the narrowest terminal a question is asked on.
        for columns in [0, 40] {
            let rows = format!("{}\n  : x\n", "x".repeat(35));
            assert_eq!(as_own(Some(columns), &[&"x".repeat(36)]), rows);
        }
    }

    /// [`own`] breaks a line for the terminal that its stream is, and leaves it whole on one that
    /// is none; what the stream does not take is an error, its flush included.
    #[test]
    fn a_line_of_sallys_own_is_broken_for_the_stream_it_is_written_on() {
        let long = "x".repeat(46);
        let mut screen = Screen::default();
        own(&mut screen, &long).unwrap();
        let rows = format!("{}\n  : x\n", "x".repeat(45));
        assert_eq!(screen.shown(), rows);
        let mut plain = Vec::new();
        own(&mut plain, &long).unwrap();
        assert_eq!(String::from_utf8(plain).unwrap(), format!("{long}\n"));
        assert!(own(&mut Full(5), &long).is_err());
        assert!(own_lines(&mut Held, None, &["a"]).is_err());
    }

    /// A line of `sally`'s own that the terminal did not take whole is ended by itself, so that the
    /// next one does not run past the width. Off a terminal nothing is added.
    #[test]
    fn a_line_of_sallys_own_after_one_that_failed_starts_a_row_of_its_own() {
        for left in 0.."\rown: \n  : 1234\n".len() {
            let out = FailsOnce::after(left);
            let mut w = &out;
            assert!(own(&mut w, "own: 1234").is_err(), "{left}");
            own(&mut w, "own: 5678").unwrap();
            let taken = out.taken();
            assert!(
                taken.ends_with("\n\rown: \n  : 5678\n"),
                "{left}: {taken:?}"
            );
        }
        let out = FailsOnce::after(3);
        assert!(own_lines(&mut &out, None, &["1234"]).is_err());
        assert_eq!(out.shown(), "123");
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
        assert_eq!(on_screen(&out), "  | 12345678\n  | abcde\n  | f\n");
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
                self.written.push(on_screen(b));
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
            ("text", |rows| rows.text("1234567890ab"), 29),
            ("item", |rows| rows.item("1234567890ab"), 28),
            ("end", |rows| rows.text("ab").and_then(|()| rows.end()), 8),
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
                    let taken = out.taken();
                    let shown = on_screen(taken.as_bytes());
                    let at = format!("{what}, {next}, {left}: {taken:?}");
                    assert!(taken.ends_with("\n\r  | cdefg\n"), "{at}");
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
        for left in 0.."\r  | 12345\n  : 67\n".len() {
            let out = FailsOnce::after(left);
            let mut w = &out;
            assert!(item(&mut w, "1234567").is_err(), "{left}");
            item(&mut w, "cdefg").unwrap();
            let taken = out.taken();
            assert!(taken.ends_with("\n\r  | cdefg\n"), "{left}: {taken:?}");
        }
    }
}
