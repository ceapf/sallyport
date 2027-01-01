#![allow(clippy::unwrap_used)]

use std::io;

use sally_proto::ErrorData;
use serde_json::json;

use super::{Out, Printer, failed, session_line, session_start};
use crate::client::{Client, Error};
use crate::marked::Sink;
use crate::streams::{OwnLines, Shown};
use crate::testkit::{FailsOnce, Screen, daemon, same_on_terminals};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED};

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

/// The lines of a text that quotes a manifest are written as they are off a terminal, an empty one
/// among them, and are broken on one. One byte that cannot be shown is told for good.
#[test]
fn a_text_that_quotes_a_manifest_is_the_same_off_a_terminal() {
    let long = "x".repeat(46);
    let print = |out: &mut dyn Sink| {
        let mut err = Vec::new();
        let mut o = Out { out, err: &mut err };
        let mut p = Printer::new(&mut o);
        p.own_text(&format!("a\n\n{long}\n"));
        assert_eq!(p.code(), EXIT_OK);
        p.own_text("b\x1b");
        assert_eq!(p.code(), EXIT_REFUSED);
        p.own_text("\x1b");
        p.own_text("c");
        assert_eq!(p.code(), EXIT_REFUSED);
    };
    let mut out = Vec::new();
    print(&mut out);
    let lines = format!("a\n\n{long}\nb\\x1b\n\\x1b\nc\n");
    assert_eq!(String::from_utf8(out).unwrap(), lines);
    let mut out = Screen::default();
    print(&mut out);
    let rows = lines.replace(&long, &format!("{}\n  : x", "x".repeat(45)));
    assert_eq!(String::from_utf8(out.0).unwrap(), rows);
}

/// The value that accepts a launch ends what was shown whole. Cut anywhere, the rest of the review
/// is not printed, its value least of all, and the exit is a failure; so it is when what went to
/// standard error before was not taken.
#[test]
fn a_value_ends_only_a_review_that_was_shown_whole() {
    let print = |out: &mut dyn Sink, reviewed: &io::Result<()>| {
        let mut err = Vec::new();
        let mut o = Out { out, err: &mut err };
        let mut p = Printer::new(&mut o);
        p.own_text("abc\ndef");
        let code = p.value(reviewed, &[&["it"], &["ok ", "12"]]);
        (code, String::from_utf8(err).unwrap())
    };
    let whole = "abc\ndef\nit\nok 12\n";
    let said = "sally: this could not all be shown; do not accept a launch by it\n";
    for left in 0..whole.len() {
        let out = FailsOnce::after(left);
        let (code, err) = print(&mut &out, &Ok(()));
        assert_eq!((code, err.as_str()), (EXIT_FAILED, said), "{left}");
        // The last cut takes the end of the last line alone.
        let shown = out.shown();
        let last = left == whole.len() - 1;
        assert_eq!(shown.contains("ok 12"), last, "{left}: {shown}");
        assert!(shown.len() <= left + 1, "{left}: {shown}");
    }
    let mut out = Screen::default();
    assert_eq!(print(&mut out, &Ok(())), (EXIT_OK, String::new()));
    assert_eq!(String::from_utf8(out.0).unwrap(), whole);
    let mut out = Vec::new();
    let lost = Err(io::ErrorKind::StorageFull.into());
    assert_eq!(print(&mut out, &lost), (EXIT_FAILED, said.to_owned()));
    assert_eq!(String::from_utf8(out).unwrap(), "abc\ndef\n");
}

/// A session's line holds the name that its manifest gives it: it is broken like every line that
/// quotes one, whichever model the session has.
#[test]
fn a_sessions_line_is_broken_on_a_terminal() {
    let none = json!({"kind": "none", "driven": false});
    let library = json!({"kind": "library", "driven": false, "sha256": "ab".repeat(32)});
    let scripted = json!({"kind": "scripted", "driven": true, "sha256": "cd".repeat(32),
                          "turns": 2});
    for model in [none, library, scripted] {
        let s = json!({"id": "s-1", "manifest": "a".repeat(64), "container": "sp-w-s-1",
                       "state": "running", "model": model});
        let s = serde_json::from_value(s).unwrap();
        let ([whole, _], [rows, _]) = same_on_terminals(|o| {
            session_line(&mut Printer::new(o), &s);
        });
        assert_eq!(whole.lines().count(), 1, "{whole}");
        assert!(rows.contains("\n  : "), "{rows}");
    }
}

/// The path of a script that cannot be read can be a name that somebody else chose: it begins no
/// row of its own, and nothing is sent.
#[test]
fn a_scripts_path_is_broken_on_a_terminal() {
    let script = std::env::temp_dir().join(format!("sp-cli-no-{}", "x".repeat(50)));
    let ([_, whole], [_, rows]) = same_on_terminals(|o| {
        // It would answer, so that it notes a request if one came.
        let mut fake = daemon("script-path", vec![Ok(json!({}))]);
        let mut c = Client::connect(&fake.path).unwrap();
        assert_eq!(session_start(&mut c, "", Some(&script), o), EXIT_FAILED);
        drop(c);
        assert!(fake.requests().is_empty());
    });
    assert!(whole.starts_with("sally: "), "{whole}");
    assert_eq!(whole.lines().count(), 1, "{whole}");
    assert!(rows.contains("\n  : "), "{rows}");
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
