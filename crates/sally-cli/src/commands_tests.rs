#![allow(clippy::unwrap_used)]

use super::{Out, Printer};
use crate::{EXIT_OK, EXIT_REFUSED};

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
