//! Tests of what a launch may show (RT-MAN-05): the refused class, the reader of escaped lines and
//! the quoted path.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use proptest::prelude::*;

use super::*;

/// Whether `raw` holds a refused character or a byte that is not UTF-8.
fn raw_refused(raw: &[u8]) -> bool {
    raw.utf8_chunks()
        .any(|c| !c.invalid().is_empty() || c.valid().chars().any(is_refused))
}

fn ch(n: u32) -> char {
    char::from_u32(n).unwrap()
}

/// The table holds the nine bidirectional embedding, override and isolate controls, written out:
/// LRE, RLE, PDF, LRO, RLO and LRI, RLI, FSI, PDI.
#[test]
fn the_bidi_table_is_the_nine_embedding_override_and_isolate_controls() {
    let listed: Vec<u32> = BIDI_CONTROLS.iter().flat_map(|&(lo, hi)| lo..=hi).collect();
    assert_eq!(
        listed,
        [
            0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069
        ]
    );
}

/// Of every character, exactly these refuse: the 65 controls (U+0000..=U+001F, U+007F,
/// U+0080..=U+009F) and the nine bidirectional controls. The ranges are literals here, not
/// std's class or the table.
#[test]
fn exactly_the_controls_and_the_nine_bidi_controls_refuse() {
    let refused: Vec<u32> = (0..=0x10_ffff_u32)
        .filter_map(char::from_u32)
        .filter(|&c| is_refused(c))
        .map(u32::from)
        .collect();
    let want: Vec<u32> = (0..0x20)
        .chain([0x7f])
        .chain(0x80..0xa0)
        .chain(0x202a..=0x202e)
        .chain(0x2066..=0x2069)
        .collect();
    assert_eq!(refused, want);
}

/// Zero-width joiners, U+FE0F, the soft hyphen, the non-breaking space and U+3000 are named by
/// the rule as shown and consentable; so are direction marks, other format and default-ignorable
/// characters, separators and noncharacters.
#[test]
fn named_characters_refuse_or_pass() {
    for n in [
        0x202a, 0x202e, 0x2066, 0x2069, 0x00, 0x1b, 0x7f, 0x09, 0x0a, 0x0d, 0x0085, 0x009f,
    ] {
        assert!(is_refused(ch(n)), "{n:x} refuses");
    }
    for n in [
        0x20, 0x41, 0x7e, 0xe9, 0x4e2d, 0x0301, 0x1f600, 0xe000, 0xfdcf, 0xfdf0, 0xfffd, 0x1fffd,
        0x2800, 0xfffc, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x061c, 0x00ad, 0xfe0f, 0xfeff,
        0x00a0, 0x3000, 0x2028, 0x2029, 0x2065, 0x206a, 0xe0001, 0xfdd0, 0xfffe, 0x10ffff, 0xfff9,
        0x13430,
    ] {
        assert!(!is_refused(ch(n)), "{n:x} passes");
    }
}

#[test]
fn the_reader_passes_every_escape_of_a_shown_character() {
    for line in [
        "",
        "plain text, (at /w).",
        "a\\\\b",
        "say \\\"hi\\\"",
        "\\x22 and \\x60 and \\x20 and \\x7e",
        "caf\\u{e9} \\u{4e2d} \\u{1f600} \\u{e000} \\u{10fffd} \\u{0041}",
        "\\u{a0} \\u{200b} \\u{200d} \\u{fe0f} \\u{ad} \\u{3000} \\u{200f} \\u{fffe} \\u{e0fff}",
    ] {
        assert_eq!(refused_escape(line), None, "{line}");
    }
}

#[test]
fn the_reader_names_the_first_refused_escape() {
    for (line, first) in [
        ("a\\u{202e}b \\u{200b}", "\\u{202e}"),
        ("ok \\u{e9} then \\x1b[2J", "\\x1b"),
        ("\\x7f", "\\x7f"),
        ("\\x1f", "\\x1f"),
        ("byte \\xff", "\\xff"),
        ("byte \\x80", "\\x80"),
        ("\\u{a0} \\u{85}", "\\u{85}"),
        ("\\u{200b}\\u{2066}", "\\u{2066}"),
        ("\\u{2069}x", "\\u{2069}"),
    ] {
        assert_eq!(refused_escape(line), Some(first), "{line}");
    }
}

/// Fails closed: a backslash that starts no escape an escaper writes refuses.
#[test]
fn the_reader_refuses_what_no_escaper_writes() {
    for (line, first) in [
        ("end \\", "\\"),
        ("\\n", "\\n"),
        ("\\t", "\\t"),
        ("\\x", "\\x"),
        ("\\x4", "\\x4"),
        ("\\x4g", "\\x4g"),
        ("\\x4A", "\\x4A"),
        ("\\X41", "\\X"),
        ("\\u", "\\u"),
        ("\\u41", "\\u"),
        ("\\u{}", "\\u{}"),
        ("\\u{e9", "\\u{e9"),
        ("\\u{E9}", "\\u{E9}"),
        ("\\u{d800}", "\\u{d800}"),
        ("\\u{110000}", "\\u{110000}"),
        ("\\u{0000041}", "\\u{0000041"),
        ("\\u{-1}", "\\u{-1}"),
    ] {
        assert_eq!(refused_escape(line), Some(first), "{line}");
    }
}

/// One to six lowercase hex digits, and nothing else; the longest escape holds six.
#[test]
fn hex_values_are_one_to_six_lowercase_digits() {
    assert_eq!(hex_value(b"0"), Some(0));
    assert_eq!(hex_value(b"10ffff"), Some(0x10_ffff));
    assert_eq!(hex_value(b"abcdef"), Some(0xab_cdef));
    for bad in [&b""[..], b"1000000", b"A", b"g", b"-1", b" 1"] {
        assert_eq!(hex_value(bad), None, "{bad:?}");
    }
    assert_eq!("\\u{10ffff}".len(), LONGEST_ESCAPE);
}

#[test]
fn a_quoted_path_is_its_bytes_escaped_between_quotes() {
    assert_eq!(quoted_path(b"/home/u/p"), "\"/home/u/p\"");
    assert_eq!(
        quoted_path(b"/h/a \"b\"\\c, d (at e)"),
        "\"/h/a \\\"b\\\"\\\\c, d (at e)\""
    );
    assert_eq!(quoted_path("/h/caf\u{e9}".as_bytes()), "\"/h/caf\\u{e9}\"");
    assert_eq!(quoted_path(b"/h/\xff\xfe"), "\"/h/\\xff\\xfe\"");
    assert_eq!(refused_escape(&quoted_path(b"/h/\xff")), Some("\\xff"));
}

proptest! {
    #[test]
    fn the_reader_never_panics(s in any::<String>()) {
        let _ = refused_escape(&s);
    }

    #[test]
    fn the_reader_refuses_an_escape_exactly_when_the_text_held_a_refused_character(
        raw in proptest::collection::vec(any::<u8>(), 0..64),
        text in any::<String>(),
    ) {
        for bytes in [raw.as_slice(), text.as_bytes()] {
            let refused = raw_refused(bytes);
            prop_assert_eq!(refused_escape(&escape(bytes)).is_some(), refused);
            prop_assert_eq!(refused_escape(&escape_backslash_quoted(bytes)).is_some(), refused);
            prop_assert_eq!(refused_escape(&quoted_path(bytes)).is_some(), refused);
        }
    }

    /// A cut never leaves an escape the reader cannot read: arguments with nothing refused read
    /// clean at every bound, and uncut the reader refuses exactly when one held a refused character.
    #[test]
    fn quoted_arguments_read_alike_cut_or_whole(
        list in proptest::collection::vec(any::<String>(), 0..5),
        max in 0usize..300,
    ) {
        let refused = list.iter().any(|a| raw_refused(a.as_bytes()));
        let (cut, _) = quoted_args_capped(&list, max);
        if !refused {
            prop_assert_eq!(refused_escape(&cut), None);
        }
        let (whole, at) = quoted_args_capped(&list, usize::MAX);
        prop_assert!(at.is_none());
        prop_assert_eq!(refused_escape(&whole).is_some(), refused);
    }
}
