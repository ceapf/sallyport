//! Text of a model or a sandbox on the user's terminal, drawn so that no row of it can be taken
//! for one of `sally`'s own: every row starts with [`GUTTER`], which none of `sally`'s lines
//! starts with, and is broken here before the terminal would break it, so a long line cannot
//! put a row without the mark on the screen.

use std::io::{self, Write};

use sally_core::text::escaped_rows;

use crate::EXIT_REFUSED;
use crate::approve::{GUTTER, MIN_COLUMNS, Size};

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

/// Rows of marked text on one stream, written as the text comes.
pub struct Rows<'w, 's> {
    w: &'w mut dyn Write,
    /// The terminal's size, read again for each piece of text; `None`: not a terminal, and rows
    /// are left whole.
    size: Option<&'s mut dyn FnMut() -> Size>,
    /// The characters after the mark on the row being written; `None`: no row is open.
    open: Option<usize>,
}

impl<'w, 's> Rows<'w, 's> {
    /// Rows on `w`, broken to the terminal's `size`, or left whole without one.
    pub fn on(w: &'w mut dyn Write, size: Option<&'s mut dyn FnMut() -> Size>) -> Self {
        Self {
            w,
            size,
            open: None,
        }
    }

    /// The most characters a row holds after its mark: with it one fewer than the terminal's
    /// columns, as a terminal that wraps eagerly moves to the next row on the last one. A terminal
    /// whose size is not known is taken for a narrow one.
    fn width(&mut self) -> usize {
        let Some(size) = self.size.as_mut() else {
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
    /// already on the open row.
    ///
    /// # Errors
    /// The stream takes no more: what it was not given is lost, so the text is not whole there.
    pub fn text(&mut self, text: &str) -> io::Result<()> {
        let width = self.width();
        let mut shown = String::new();
        for c in text.chars() {
            if c != '\n' && self.open.is_some_and(|n| n >= width) {
                shown.push('\n');
                self.open = None;
            }
            let held = self.open.unwrap_or_else(|| {
                shown.push_str(GUTTER);
                0
            });
            shown.push(c);
            self.open = (c != '\n').then(|| held.saturating_add(1));
        }
        self.w.write_all(shown.as_bytes())?;
        self.w.flush()
    }

    /// Ends the open row, if there is one: what follows is not the text's.
    ///
    /// # Errors
    /// As [`Self::text`].
    pub fn end(&mut self) -> io::Result<()> {
        if self.open.take().is_none() {
            return Ok(());
        }
        self.w.write_all(b"\n")?;
        self.w.flush()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// What `pieces` look like on a terminal of `columns` (`None`: not a terminal).
    fn drawn(columns: Option<u16>, pieces: &[&str]) -> String {
        let mut out = Vec::new();
        let mut size = || Size {
            columns: columns.unwrap_or_default(),
            rows: 24,
        };
        let size: Option<&mut dyn FnMut() -> Size> = match columns {
            Some(_) => Some(&mut size),
            None => None,
        };
        let mut rows = Rows::on(&mut out, size);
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

    /// A stream that takes `left` bytes and then none.
    struct Full {
        left: usize,
    }

    impl Write for Full {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let taken = b.len().min(self.left);
            self.left -= taken;
            if taken == 0 {
                return Err(io::ErrorKind::StorageFull.into());
            }
            Ok(taken)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A stream that takes no more is an error, for the text and for the end of its row.
    #[test]
    fn a_stream_that_takes_no_more_is_an_error() {
        let mut full = Full { left: 6 };
        let mut rows = Rows::on(&mut full, None);
        rows.text("a").unwrap();
        rows.text("b").unwrap();
        assert!(rows.text("c").is_err());
        assert!(rows.end().is_err());
        assert!(rows.end().is_ok(), "no row is open");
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

    /// The size is read again for each piece: a terminal made narrower breaks the open row at its
    /// new width.
    #[test]
    fn a_resized_terminal_changes_the_width() {
        let mut out = Vec::new();
        let mut columns = [80, 10].into_iter();
        let mut size = || Size {
            columns: columns.next().unwrap(),
            rows: 24,
        };
        let mut rows = Rows::on(&mut out, Some(&mut size));
        rows.text("12345678").unwrap();
        rows.text("abcdef").unwrap();
        rows.end().unwrap();
        assert_eq!(out, b"  | 12345678\n  | abcde\n  | f\n");
    }
}
