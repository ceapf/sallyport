#![allow(clippy::unwrap_used)]

use super::*;

/// `fields` in the form of a request.
fn request(fields: &[&[u8]]) -> Vec<u8> {
    let mut all = Vec::new();
    for f in fields {
        all.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
        all.extend_from_slice(f);
    }
    all
}

#[test]
fn a_request_is_its_fields() {
    assert_eq!(fields::<0>(b""), Ok([]));
    assert_eq!(fields::<1>(&request(&[b""])), Ok([&b""[..]]));
    let two = request(&[b"one", b"\x00\xff"]);
    assert_eq!(two, b"\x00\x00\x00\x03one\x00\x00\x00\x02\x00\xff");
    assert_eq!(fields::<2>(&two), Ok([&b"one"[..], &b"\x00\xff"[..]]));
}

/// Fewer or more fields, a length past the end, the largest length there is, and a cut at each
/// byte.
#[test]
fn bytes_that_are_not_the_fields_are_refused() {
    let two = request(&[b"one", b"two"]);
    assert_eq!(fields::<1>(&two), Err(KeyError::Request));
    assert_eq!(fields::<3>(&two), Err(KeyError::Request));
    assert_eq!(fields::<0>(b"x"), Err(KeyError::Request));
    for n in 0..two.len() {
        assert_eq!(fields::<2>(&two[..n]), Err(KeyError::Request), "{n}");
    }
    let past = [&[0xff; 4][..], &[7; 64]].concat();
    assert_eq!(fields::<1>(&past), Err(KeyError::Request));
}

#[test]
fn an_answer_is_its_fields_or_a_reason_alone() {
    let done = Ok(vec![
        Zeroizing::new(b"one half".to_vec()),
        Zeroizing::new(vec![]),
    ]);
    let said = answer(&done);
    assert_eq!(
        said[..],
        b"\x00\x00\x00\x00\x08one half\x00\x00\x00\x00"[..]
    );
    assert_eq!(said.capacity(), said.len(), "it never grew");
    assert_eq!(answer(&Ok(vec![]))[..], [0]);
    let all = [
        KeyError::Request,
        KeyError::Passphrase,
        KeyError::File,
        KeyError::Locked,
        KeyError::Public,
        KeyError::Lock,
    ];
    for (e, code) in all.into_iter().zip(1..) {
        assert_eq!(answer(&Err(e))[..], [code], "{e}");
    }
}
