//! Unit tests of `image_contract.rs`: the reader's form, every refusal, and the constant against
//! `images/contract` read again at run time by a second writing.
#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn the_constant_equals_the_file_read_again() {
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../images/contract");
    let text = std::fs::read_to_string(&file).unwrap();
    let digits = text.strip_suffix('\n').unwrap();
    assert!(!digits.contains('\n'), "{text:?}");
    assert_eq!(IMAGE_CONTRACT, digits.parse::<u32>().unwrap());
    assert_eq!(parse(text.as_bytes()), Some(IMAGE_CONTRACT));
}

#[test]
fn a_decimal_and_one_newline_is_read() {
    for (text, want) in [
        (&b"1\n"[..], 1),
        (b"7\n", 7),
        (b"10\n", 10),
        (b"42\n", 42),
        (b"905\n", 905),
        (b"1000000000\n", 1_000_000_000),
        (b"4294967295\n", u32::MAX),
        (b"4294967294\n", u32::MAX - 1),
    ] {
        assert_eq!(
            parse(text),
            Some(want),
            "{:?}",
            String::from_utf8_lossy(text)
        );
    }
}

#[test]
fn every_other_form_is_refused() {
    for text in [
        &b""[..],
        b"\n",
        b"0\n",
        b"00\n",
        b"01\n",
        b"007\n",
        b"+1\n",
        b"-1\n",
        b" 1\n",
        b"1 \n",
        b"1",
        b"12",
        b"1\n\n",
        b"\n1\n",
        b"1\n2\n",
        b"1\r\n",
        b"1\0\n",
        b"1a\n",
        b"a1\n",
        b"/\n",
        b":\n",
        b"4294967296\n",
        b"4294967300\n",
        b"9999999999\n",
        b"10000000000\n",
        b"42949672950\n",
        b"18446744073709551617\n",
        "\u{0661}\n".as_bytes(),
    ] {
        assert_eq!(parse(text), None, "{:?}", String::from_utf8_lossy(text));
    }
}
