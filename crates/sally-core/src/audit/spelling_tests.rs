//! The search held to a reference that tries every reading from every place.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use proptest::prelude::*;

use super::*;

#[path = "spelling_reference.rs"]
mod slow;
use slow::{plain, reference, spell};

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

/// A body can be longer than 4 GiB, and a run keeps the low half of where it ends: the ranges are
/// right wherever in the text that half comes round.
#[test]
fn an_occurrence_across_the_first_4_gib_is_covered_whole() {
    let secret = br#"a/b-c"d e/f"#;
    let borders = Borders::of(secret);
    for family in FAMILIES {
        let mut text = Vec::new();
        for how in [0x1b1b_1b1b, 0, 0xe4e4_e4e4, 0x5555_5555, 0x3131_3131] {
            text.extend(b"--");
            spell(family, secret, how, &mut text);
        }
        let want = reference(family, secret, &text).0;
        assert!(want.contains(&true) && want.contains(&false));
        for before in 0..=text.len() {
            let first = (1 << 32) - before as u64;
            let mut search = Search::<KEPT>::of(family);
            search.trail.pos = first;
            let mut covered = vec![false; text.len()];
            for piece in text.chunks(7) {
                let mut found = Vec::new();
                search.push(&borders, secret, piece, &mut found).unwrap();
                for (from, to) in found {
                    let at = |n: u64| usize::try_from(n - first).unwrap();
                    covered[at(from)..at(to)].fill(true);
                }
            }
            assert_eq!(covered, want, "{family:?}, {before} bytes before 4 GiB");
        }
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

/// The pairs of a value and a text that cost the search most, of all that a search over pairs
/// found: short and long values that look like escaped text, each on text built against it. The
/// bytes covered are the reference's (for a value of the same shape and at most 256 bytes, since
/// the reference is slow), and over a long text the paths kept stay within 8 MiB. A search that
/// walks its paths at each byte, or that keeps a run per state and byte, fails here on time or on
/// size.
#[test]
fn the_dearest_values_stay_bounded_and_right() {
    // A value of `len` bytes, and the text before it with the whole value after that, each byte
    // spelled as `how` says in turn.
    let pair = |(prefix, unit, suffix): (&str, &str, &str), before: &str, how: &[u32], len| {
        let mid = len - prefix.len() - suffix.len();
        let unit: String = unit.chars().cycle().take(mid).collect();
        let secret = format!("{prefix}{unit}{suffix}").into_bytes();
        let mut text = before.as_bytes().to_vec();
        if !how.is_empty() {
            for (byte, how) in secret.iter().zip(how.iter().cycle()) {
                spell(Family::Json, &[*byte], *how, &mut text);
            }
        }
        (secret, text)
    };
    for (shape, len, before, how) in [
        (
            (r"\\\\\\", r#"\"/"\/""#, r#""c"#),
            64,
            r"u\\\\\\\\\\\\",
            &[][..],
        ),
        (
            ("", r#""5/\"#, r"\"),
            4096,
            r#""\u0035\/\"\u0035\/\"\u0035\/\\u0022\u0035\/\u005c"#,
            &[0, 1, 1],
        ),
        (
            (r"\\", r"\5\\\\\\", "\"u"),
            8192,
            r"\/5\\/\u05c\\\\\u005c\u0035\u005c\u/005c\\\u005c\u005c\\",
            &[1, 0],
        ),
    ] {
        let (secret, unit) = pair(shape, before, how, len.min(256));
        let short = unit.repeat(2048 / unit.len() + 1);
        let got = searched::<KEPT>(Family::Json, &secret, &short, &[4096]);
        let want = reference(Family::Json, &secret, &short).0;
        assert!(
            how.is_empty() || want.contains(&true),
            "{len}: nothing to find"
        );
        assert!(got == Ok(want), "{len}");

        let (secret, unit) = pair(shape, before, how, len);
        let secret = secret.as_slice();
        let borders = Borders::of(secret);
        let mut search = Search::<KEPT>::of(Family::Json);
        for _ in 0..512 * 1024 / unit.len() {
            let mut found = Vec::new();
            search
                .push(&borders, secret, &unit, &mut found)
                .expect("no more readings than are kept");
        }
        // The most for the largest value, 8 KiB: each of the 4 states of a place stores at most one
        // run, over the 6 × (8192 + 8) places a state can reach back and the 1024 between two
        // looks for dead runs. That is 200 896 runs of 24 bytes, in a buffer that doubles to
        // 262 144 of them: 6 MiB.
        let held = search.trail.nodes.capacity() * size_of::<Node>();
        assert!(held <= 8 * 1024 * 1024, "{held} bytes of paths");
    }
}

fn case() -> impl Strategy<Value = (Family, Vec<u8>, Vec<u8>)> {
    let family = prop_oneof![
        (Just(Family::Percent), Just(&b"%2534+ "[..]), Just(8)),
        (Just(Family::Percent), Just(&b"%23x"[..]), Just(8)),
        (Just(Family::Json), Just(&b"\\u005c"[..]), Just(8)),
        (Just(Family::Json), Just(&b"\\\"/n"[..]), Just(8)),
        (Just(Family::Percent), Just(&b"xyx"[..]), Just(8)),
        (Just(Family::Json), Just(&b"xyx"[..]), Just(8)),
        // An escape that spells a character of an escape: `\u0030`, `\u0033`, `\u0075`.
        (Just(Family::Json), Just(&b"\\u0375"[..]), Just(24)),
    ];
    family.prop_flat_map(|(family, letters, most)| {
        let secret = proptest::collection::vec(proptest::sample::select(letters), 1..most);
        let parts = proptest::collection::vec((0u8..5, 0..most, any::<u32>()), 1..10);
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
    /// refuses only where more beginnings of the secret end at one place than it keeps, and never
    /// for a secret without an escape's characters, however often it repeats itself.
    #[test]
    fn the_search_covers_what_the_reference_covers(
        (family, secret, text) in case(),
        cuts in proptest::collection::vec(1usize..9, 1..4),
    ) {
        let (want, most) = reference(family, &secret, &text);
        prop_assert_eq!(searched::<32>(family, &secret, &text, &cuts), Ok(want.clone()));
        let few = searched::<2>(family, &secret, &text, &cuts);
        match &few {
            Ok(got) => prop_assert_eq!(got, &want),
            Err(TooMany) => {
                prop_assert!(most > 2, "refused with {}", most);
                prop_assert!(!plain(family, &secret), "refused for a plain secret");
            }
        }
        let whole = searched::<2>(family, &secret, &text, &[text.len()]);
        prop_assert_eq!(few, whole, "the split changes the outcome");
    }
}
