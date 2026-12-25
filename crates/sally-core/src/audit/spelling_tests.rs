//! The search held to a reference that tries every reading from every place.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use proptest::prelude::*;

use super::*;

#[path = "spelling_reference.rs"]
mod slow;
use slow::{reference, spell};

/// What the search covers when `text` arrives in pieces of the lengths `cuts` gives in turn.
fn searched<const N: usize>(
    family: Family,
    secret: &[u8],
    text: &[u8],
    cuts: &[usize],
) -> Result<Vec<bool>, TooMany> {
    let borders = Borders::of(secret);
    let mut search = Search::<N>::of(family);
    let mut covered = vec![false; text.len()];
    let mut rest = text;
    for cut in cuts.iter().cycle() {
        if rest.is_empty() {
            break;
        }
        let (piece, later) = rest.split_at((*cut).clamp(1, rest.len()));
        let mut found = Vec::new();
        search.push(&borders, secret, piece, &mut found)?;
        for (from, to) in found {
            covered[usize::try_from(from).unwrap()..usize::try_from(to).unwrap()].fill(true);
        }
        rest = later;
    }
    Ok(covered)
}

/// Texts whose readings interfere, each with the bytes an occurrence covers marked `#`.
#[test]
fn texts_that_can_be_read_in_several_ways() {
    use Family::{Json, Percent};
    for (family, secret, text, want) in [
        // A `+` that is itself in one occurrence is a space in the next.
        (Percent, "x+x y", "x+x+x+y", "..#####"),
        // The earlier beginning wins, and on a tie the path whose newest byte began earlier.
        (Json, r"\Z\\W", r"\Z\\\Z\\W", "...######"),
        // The digits of an escape begin the secret too.
        (Percent, "33333", "%33%33%33%33%33%33", "##################"),
        (Percent, "1A1B", "1%411B", "######"),
        (Percent, "1A1B", "1%41", "...."),
        (Percent, "%%%", "%25%25%25", "#########"),
        (Percent, "%25%25", "%25%2525", "########"),
        (Json, r"a\nb", r"a\nb a\\nb", "####.#####"),
        // An escape cut short, or with a digit that is none, stands for itself.
        (Percent, "A-", "%4-%4g-%41-", ".......####"),
        (Json, "A-", r"\u004-\u0041-\u0141-", "......#######......."),
        (Json, "", "abc", "..."),
        (Percent, "a", "a%61b", "####."),
    ] {
        let want: Vec<bool> = want.bytes().map(|b| b == b'#').collect();
        let (secret, text) = (secret.as_bytes(), text.as_bytes());
        assert_eq!(reference(family, secret, text).0, want, "reference");
        for cut in 1..=text.len() {
            let got = searched::<16>(family, secret, text, &[cut]).unwrap();
            assert_eq!(got, want, "{} by {cut}", String::from_utf8_lossy(text));
        }
    }
}

/// Exactly the bound passes and one more is refused, at every later piece too.
#[test]
fn the_bound_is_met_and_not_passed() {
    // After n times %34, the first 2 to n + 1 bytes of the secret all end there: n lengths.
    let secret = format!("3{}", "4".repeat(20));
    let borders = Borders::of(secret.as_bytes());
    for (n, fits) in [(KEPT, true), (KEPT + 1, false)] {
        let text = "%34".repeat(n);
        let mut search = Search::<KEPT>::of(Family::Percent);
        let mut found = Vec::new();
        let got = search.push(&borders, secret.as_bytes(), text.as_bytes(), &mut found);
        assert_eq!(got.is_ok(), fits, "{n}");
        assert!(found.is_empty());
        let later = search.push(&borders, secret.as_bytes(), b"plain", &mut found);
        assert_eq!(later.is_ok(), fits, "{n}, later");
    }
}

/// The largest value the store takes, of one byte, over a long text of that byte in each
/// spelling: one range. A search whose work follows the matches takes minutes here.
#[test]
fn a_long_value_of_one_byte_is_one_range_in_every_spelling() {
    let secret = vec![b'/'; 8 * 1024];
    let borders = Borders::of(&secret);
    for (family, unit) in [
        (Family::Json, "/"),
        (Family::Json, "\\/"),
        (Family::Json, "\\u002f/"),
        (Family::Percent, "%2F"),
        (Family::Percent, "/%2f"),
    ] {
        let text = unit.repeat(256 * 1024 / unit.len());
        let found = occurrences_of(family, &borders, &secret, text.as_bytes()).unwrap();
        // A backslash of the text stands before the `/` it escapes, so nothing is left out.
        assert_eq!(
            found.as_slice(),
            std::slice::from_ref(&(0..text.len())),
            "{unit}"
        );
    }
}

fn case() -> impl Strategy<Value = (Family, Vec<u8>, Vec<u8>)> {
    let family = prop_oneof![
        (Just(Family::Percent), Just(&b"%2534+ "[..])),
        (Just(Family::Percent), Just(&b"%23x"[..])),
        (Just(Family::Json), Just(&b"\\u005c"[..])),
        (Just(Family::Json), Just(&b"\\\"/n"[..])),
    ];
    family.prop_flat_map(|(family, letters)| {
        let secret = proptest::collection::vec(proptest::sample::select(letters), 1..8);
        let parts = proptest::collection::vec((0u8..5, 0usize..8, any::<u32>()), 1..10);
        (secret, parts).prop_map(move |(secret, parts)| {
            let mut text = Vec::new();
            for (kind, n, how) in parts {
                let n = n % secret.len();
                match kind {
                    0 | 1 => spell(family, &secret, how, &mut text),
                    2 => spell(family, &secret[..n], how, &mut text),
                    3 => text.extend(&secret[n..]),
                    _ => text.push(letters[n % letters.len()]),
                }
            }
            (family, secret, text)
        })
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Whatever the split, the search covers what the reference covers and nothing else, and it
    /// refuses only where more beginnings of the secret end at one place than it keeps.
    #[test]
    fn the_search_covers_what_the_reference_covers(
        (family, secret, text) in case(),
        cuts in proptest::collection::vec(1usize..9, 1..4),
    ) {
        let (want, most) = reference(family, &secret, &text);
        prop_assert_eq!(searched::<16>(family, &secret, &text, &cuts), Ok(want.clone()));
        let few = searched::<2>(family, &secret, &text, &cuts);
        match &few {
            Ok(got) => prop_assert_eq!(got, &want),
            Err(TooMany) => prop_assert!(most > 2, "refused with {}", most),
        }
        let whole = searched::<2>(family, &secret, &text, &[text.len()]);
        prop_assert_eq!(few, whole, "the split changes the outcome");
    }
}
