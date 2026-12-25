//! Fuzz target: the search for a secret in every spelling of its bytes (`audit::spelling`), held to
//! a reference that tries every reading of the text from every place.
//!
//! The input gives a family, a secret over letters whose spellings interfere (or any bytes), a
//! split and a text, with the secret or a beginning of it spelled in at input-chosen places.
//! Invariants, for the bound the product uses and for a lower one: never panics; what is covered is
//! what the reference covers; the text is refused only where more beginnings of the secret end at
//! one place than the search keeps; every split has the outcome of one piece, a refusal included,
//! and a refused search refuses every later piece.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sally_core::audit::spelling::{Borders, Family, KEPT, Search, TooMany};

#[path = "../../crates/sally-core/src/audit/spelling_reference.rs"]
mod slow;
use slow::{plain, reference, spell};

/// The letters a secret and the text between its spellings are made of, per kind of case.
const LETTERS: [(Family, &[u8]); 9] = [
    (Family::Percent, b"%2534+ "),
    (Family::Percent, b"%23xB"),
    (Family::Percent, b""),
    (Family::Json, b"\\u005cC"),
    (Family::Json, b"\\\"/n"),
    (Family::Json, b""),
    (Family::Percent, b"xy"),
    (Family::Json, b"xy"),
    // An escape that spells a character of an escape: `\u0030`, `\u0033`, `\u0075`.
    (Family::Json, b"\\u0375"),
];

/// `b` as one of `letters`, or as it is when there are none.
fn letter(letters: &[u8], b: u8) -> u8 {
    match letters.len() {
        0 => b,
        n => letters[usize::from(b) % n],
    }
}

/// What a search that keeps `N` states covers, `text` cut into pieces whose lengths follow `seed`
/// (one piece without it).
fn searched<const N: usize>(
    family: Family,
    secret: &[u8],
    text: &[u8],
    seed: Option<u8>,
) -> Result<Vec<bool>, TooMany> {
    let borders = Borders::of(secret);
    let mut search = Search::<N>::of(family);
    let mut covered = vec![false; text.len()];
    let (mut rest, mut k) = (text, usize::from(seed.unwrap_or(0)) | 1);
    while !rest.is_empty() {
        let step = if seed.is_some() { k % 11 } else { rest.len() };
        let (piece, later) = rest.split_at(step.min(rest.len()));
        let mut found = Vec::new();
        if search.push(&borders, secret, piece, &mut found).is_err() {
            assert_eq!(search.push(&borders, secret, b"later", &mut found), Err(TooMany));
            return Err(TooMany);
        }
        for (from, to) in found {
            covered[from as usize..to as usize].fill(true);
        }
        rest = later;
        k = k.wrapping_mul(31).wrapping_add(7);
    }
    Ok(covered)
}

fn held_to<const N: usize>(family: Family, secret: &[u8], text: &[u8], seed: u8) {
    let (want, most) = reference(family, secret, text);
    let whole = searched::<N>(family, secret, text, None);
    match &whole {
        Ok(got) => assert_eq!(got, &want, "not what the reference covers"),
        Err(TooMany) => {
            assert!(most > N, "refused with {most} beginnings, bound {N}");
            assert!(!plain(family, secret), "refused for a plain secret");
        }
    }
    assert_eq!(searched::<N>(family, secret, text, Some(seed)), whole, "the split matters");
}

fuzz_target!(|data: &[u8]| {
    let [kind, len, seed, rest @ ..] = data else {
        return;
    };
    let (family, letters) = LETTERS[usize::from(*kind) % LETTERS.len()];
    let (secret, rest) = rest.split_at((usize::from(*len % 24) + 1).min(rest.len()));
    let secret: Vec<u8> = secret.iter().map(|b| letter(letters, *b)).collect();
    if secret.is_empty() {
        return;
    }
    let mut text = Vec::new();
    for chunk in rest.chunks(6).take(160) {
        match chunk {
            [pick, n, how @ ..] if pick % 4 < 3 => {
                let how = how.iter().fold(0u32, |h, b| h << 8 | u32::from(*b));
                let n = usize::from(*n) % secret.len();
                match pick % 4 {
                    0 => spell(family, &secret, how, &mut text),
                    1 => spell(family, &secret[..n], how, &mut text),
                    _ => text.extend_from_slice(&secret[n..]),
                }
            }
            _ => text.extend(chunk.iter().map(|b| letter(letters, *b))),
        }
    }
    held_to::<KEPT>(family, &secret, &text, *seed);
    held_to::<2>(family, &secret, &text, *seed);
});
