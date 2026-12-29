#![allow(clippy::unwrap_used)]

use sally_proto::ErrorData;

use super::{Out, Printer, failed};
use crate::client::Error;
use crate::marked::Sink;
use crate::streams::{OwnLines, Shown};
use crate::testkit::Screen;
use crate::{EXIT_OK, EXIT_REFUSED};

/// What `failed` prints of a refusal with `detail` and `errors` on `err`.
fn refused(detail: Option<&str>, errors: &[&str], err: &mut dyn Sink) {
    let data = ErrorData {
        reason: "podman".to_owned(),
        detail: detail.map(str::to_owned),
        errors: errors.iter().map(|e| (*e).to_owned()).collect(),
    };
    assert_eq!(failed(&Error::Refused(data), err), EXIT_REFUSED);
}

/// On a terminal the detail and each error stand on marked rows, escaped, also behind the newline
/// that ends an open line of a sandbox's; elsewhere they are lines as they were.
#[test]
fn a_refusal_quotes_on_marked_rows_on_a_terminal_only() {
    // 50 columns: the mark, 45 characters, and one left free.
    let long = "x".repeat(47);
    let whole = format!("  | {}\n  : xx\n", "x".repeat(45));
    let cases = [
        (None, vec![], "sally: refused: podman\n".to_owned()),
        (Some(""), vec![""], "sally: refused: podman\n".to_owned()),
        (
            Some("a\x1b"),
            vec![],
            "sally: refused: podman:\n  | a\\x1b\n".to_owned(),
        ),
        (
            Some("a"),
            vec![long.as_str(), "b"],
            format!("sally: refused: podman:\n  | a\n{whole}  | b\n"),
        ),
        (
            None,
            vec!["b"],
            "sally: refused: podman:\n  | b\n".to_owned(),
        ),
    ];
    for (detail, errors, rows) in cases {
        let mut err = Screen::default();
        refused(detail, &errors, &mut err);
        assert_eq!(String::from_utf8(err.0).unwrap(), rows);
        let mut err = Screen::default();
        let shown = Shown {
            dirty: false,
            open: true,
            unwritten: None,
        };
        refused(detail, &errors, &mut OwnLines::after(&shown, &mut err));
        assert_eq!(String::from_utf8(err.0).unwrap(), format!("\n{rows}"));
    }
    let line = format!("sally: refused: podman: a\n  {long}\n");
    let mut err = Vec::new();
    refused(Some("a"), &[&long], &mut err);
    assert_eq!(String::from_utf8(err).unwrap(), line);
    let mut err = Vec::new();
    let shown = Shown {
        dirty: false,
        open: false,
        unwritten: None,
    };
    refused(Some("a"), &[&long], &mut OwnLines::after(&shown, &mut err));
    assert_eq!(String::from_utf8(err).unwrap(), line);
}

/// A line of `sally`'s with a third party's words in it: whole off a terminal, and on one the words
/// stand below it, a text's lines each as an item. Not clean once is not clean for good.
#[test]
fn quoted_words_stand_below_their_line_on_a_terminal() {
    let print = |out: &mut dyn Sink| {
        let mut err = Vec::new();
        let mut o = Out { out, err: &mut err };
        let mut p = Printer::new(&mut o);
        p.quoted(&["name ", "of "], &["a", " b"], &["  ", "end"]);
        p.quoted(&[], &["c"], &[]);
        p.quoted_text("d\n\ne\n");
        assert_eq!(p.code(), EXIT_OK);
        // Each part is checked by itself: a clean one stays as it is beside one that is not.
        p.quoted(&[], &["\\\\", "\x1b"], &[]);
        assert_eq!(p.code(), EXIT_REFUSED);
        p.quoted_text("f");
        assert_eq!(p.code(), EXIT_REFUSED);
        let mut p = Printer::new(&mut o);
        p.quoted_text("\x1b");
        p.quoted_text("\x1b");
        p.quoted_text("g");
        assert_eq!(p.code(), EXIT_REFUSED);
        let mut p = Printer::new(&mut o);
        p.quoted(&[], &["\x1b"], &[]);
        p.quoted(&[], &["\x1b"], &[]);
        assert_eq!(p.code(), EXIT_REFUSED);
    };
    let mut out = Vec::new();
    print(&mut out);
    let lines = "name of a b  end\nc\nd\n\ne\n\\\\\\x1b\nf\n\\x1b\n\\x1b\ng\n\\x1b\n\\x1b\n";
    assert_eq!(String::from_utf8(out).unwrap(), lines);
    let mut out = Screen::default();
    print(&mut out);
    let rows = "name of  end\n  | a b\n  | c\n  | d\n  | \n  | e\n  | \\\\\\x1b\n  | f\n  | \\x1b\n  \
                | \\x1b\n  | g\n  | \\x1b\n  | \\x1b\n";
    assert_eq!(String::from_utf8(out.0).unwrap(), rows);
}

/// A text with a byte that cannot be shown makes the printer's code refused, and stays so after
/// a clean text; a clean text alone leaves it ok. Each text is printed escaped, ending with a
/// newline.
#[test]
fn a_text_that_cannot_be_shown_makes_the_code_refused_for_good() {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut o = Out {
        out: &mut out,
        err: &mut err,
    };
    let mut p = Printer::new(&mut o);
    p.text("clean\n");
    assert_eq!(p.code(), EXIT_OK, "a clean text");
    p.text("bad\x1b[2J");
    assert_eq!(p.code(), EXIT_REFUSED, "a text with an escape byte");
    p.text("clean again");
    assert_eq!(p.code(), EXIT_REFUSED, "a clean text after a dirty one");
    let shown = String::from_utf8(out).unwrap();
    assert!(shown.starts_with("clean\n"), "{shown}");
    assert!(!shown.contains('\x1b'), "{shown}");
    assert!(shown.ends_with("clean again\n"), "{shown}");
}
