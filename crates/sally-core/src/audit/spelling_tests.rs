//! The search held to a reference that tries every reading from every place.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use proptest::prelude::*;

use super::*;

#[path = "spelling_reference.rs"]
mod slow;
use slow::{plain, readings, reference, spell};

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

/// ARCHITECTURE §7: a value that holds eight backslashes in a row and anything after them has its
/// honest echo refused, as it is and in a JSON string. With fewer, or with eight at its end, the
/// echo is covered whole; so is a run of any other character an escape is made of. One that mixes
/// pluses and spaces can have its echo refused too.
#[test]
fn an_honest_echo_is_refused_from_eight_backslashes_and_one_more_character_on() {
    for run in (1..=12).chain([64]) {
        for (before, after) in [
            ("", ""),
            ("pass", ""),
            ("", "word"),
            ("pass", "n"),
            ("", "\""),
        ] {
            let secret = format!("{before}{}{after}", "\\".repeat(run));
            let string = serde_json::to_string(&secret).unwrap();
            let string = &string[1..string.len() - 1];
            let fits = run < 8 || run == 8 && after.is_empty();
            for echo in [secret.as_str(), string] {
                let got = searched::<KEPT>(Family::Json, secret.as_bytes(), echo.as_bytes(), &[5]);
                let want = fits.then(|| vec![true; echo.len()]);
                assert_eq!(got.ok(), want, "{run} between {before:?} and {after:?}");
            }
        }
    }
    // A `+` is itself and a space, so a value with both can match its echo in many ways too.
    let mixed = b"+  + ++ ++++++++";
    let got = searched::<KEPT>(Family::Percent, mixed, mixed, &[5]);
    assert_eq!(got.ok(), None, "a plus and a space");
    for c in ["%", "+", "2", "3", "4", "5", "0", "u"] {
        let secret = c.repeat(64);
        for family in FAMILIES {
            let got = searched::<KEPT>(family, secret.as_bytes(), secret.as_bytes(), &[5]);
            assert_eq!(got.ok(), Some(vec![true; 64]), "64 times {c}");
        }
    }
}

/// A value holds an escape when a part of it can be read as another byte, by the search's own
/// rule: one escape is enough, wherever it stands. A `+` alone is none.
#[test]
fn a_value_that_holds_a_whole_escape_is_told_from_one_that_does_not() {
    for escaped in [
        "%2F",
        "pass%2bword",
        "a\\/b",
        "\\\"",
        "line\\n",
        "x\\b",
        "x\\f",
        "x\\r",
        "x\\t",
        "\\u002b",
        "tail\\u007F",
        "\\\\\\\\\\\\\\\\\\",
    ] {
        assert!(holds_escape(escaped.as_bytes()), "{escaped}");
    }
    for plain in [
        "",
        "q+Zz/9A+==",
        "100%",
        "%zz",
        "%2",
        "a\\",
        "a\\x",
        "\\u0080",
        "\\u01",
        "\\u002",
        "344444444444",
        "+    x",
    ] {
        assert!(!holds_escape(plain.as_bytes()), "{plain}");
    }
}

/// Two kinds of value that hold no whole escape can have a text refused too: one that begins as an
/// escape ends, and one that holds both a plus and a space. The echo of each is found.
#[test]
fn a_value_that_holds_no_escape_can_have_a_text_refused() {
    for (family, secret, text) in [
        (Family::Percent, "344444444444", "%34".repeat(5)),
        (Family::Json, "u0061aaaaaaaa", "\\u0061".repeat(5)),
        (Family::Json, "u0075uuuuuuuu", "\\u0075".repeat(5)),
        (Family::Percent, "+    x", "+".repeat(5)),
    ] {
        assert!(!holds_escape(secret.as_bytes()), "{secret}");
        let on = |text: &str| searched::<KEPT>(family, secret.as_bytes(), text.as_bytes(), &[5]);
        assert_eq!(on(&text), Err(TooMany), "{secret} on {text}");
        assert_eq!(on(secret), Ok(vec![true; secret.len()]), "{secret}");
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

/// Every end of a text that could be an escape is read as the reference reads it: each short escape,
/// every pair of characters where two digits stand, and none else.
#[test]
fn every_escape_is_read_as_the_reference_reads_it() {
    for family in FAMILIES {
        for before in [&b"-----\\"[..], b"--\\u00", b"--\\u01", b"-----%"] {
            for pair in 0..=u16::MAX {
                let mut tail = before.to_vec();
                tail.extend(pair.to_be_bytes());
                let newest = u64::from_be_bytes(*tail.last_chunk().unwrap());
                let want = readings(family, &tail).get(1).map(|(n, b)| (*n as u8, *b));
                assert_eq!(family.escape(newest), want, "{family:?}, {tail:?}");
            }
        }
    }
    assert_eq!(readings(Family::Json, b"\\n").get(1), Some(&(2, b'\n')));
    assert_eq!(readings(Family::Percent, b"%2f").get(1), Some(&(3, b'/')));
}

/// Stores the path that reads bytes of the lengths `steps`, the newest last, up to where the trail
/// is, after the run `parent`: all its runs but the newest, which it gives back.
fn path(trail: &mut Trail, mut parent: u64, steps: &[u8]) -> Run {
    let mut end = trail.pos - steps.iter().map(|s| u64::from(*s)).sum::<u64>();
    let mut run = NO_RUN;
    for same in steps.chunk_by(|a, b| a == b) {
        if run != NO_RUN {
            parent = trail.push(run.end, (run.count as u32, run.step as u8), parent);
        }
        let (count, step) = (same.len() as u64, u64::from(same[0]));
        end += count * step;
        run = Run {
            end,
            count,
            parent,
            step,
        };
    }
    run
}

fn an_empty_trail(pos: u64) -> Trail {
    Trail {
        nodes: VecDeque::new(),
        base: 0,
        pos,
    }
}

/// Each run's `jump` goes back 2^rank - 1 runs, in the order that makes every walk short.
#[test]
fn a_run_names_a_run_further_back() {
    let mut trail = an_empty_trail(100);
    let mut parent = ROOT;
    for i in 0..16 {
        parent = trail.push(i + 1, (1, 1), parent);
    }
    let jumps: Vec<u32> = trail.nodes.iter().map(|n| n.jump).collect();
    assert_eq!(jumps, [0, 1, 1, 3, 1, 1, 3, 7, 1, 1, 3, 1, 1, 3, 7, 15]);
    for n in &trail.nodes {
        assert_eq!(n.jump, (1 << n.rank) - 1);
    }
}

/// The beginning of any byte of a path of 5000 runs is found in at most 36 looks (three times the
/// logarithm of that number), each at a run that `k` reaches past.
#[test]
fn a_long_path_is_walked_in_few_looks() {
    let steps = [1, 2].repeat(2500);
    let mut trail = an_empty_trail(10_000);
    let run = path(&mut trail, ROOT, &steps);
    for k in 2..=steps.len() as u64 {
        let (mut id, mut newer, mut looks) = (run.parent, run.count, 0);
        while let Some(n) = trail.get(id).filter(|n| k > newer + u64::from(n.count)) {
            (id, newer) = trail.further(id, n, newer, k);
            assert!(newer < k, "{newer} bytes read past the {k}th");
            looks += 1;
        }
        assert!(looks <= 36, "{looks} looks for the {k}th byte");
    }
}

/// Runs are dropped only when there are many, now and then, and only those that ended before the
/// oldest place asked for; what is left keeps its number.
#[test]
fn old_runs_are_dropped_now_and_then() {
    let now = 4 * RUNS_KEPT as u64;
    for (have, pos, alive, left) in [
        (RUNS_KEPT, now, true, RUNS_KEPT),
        (RUNS_KEPT + 1, now + 1, true, RUNS_KEPT + 1),
        (RUNS_KEPT + 1, now, true, RUNS_KEPT + 1 - 99),
        (3, now + 1, false, 0),
    ] {
        let mut trail = an_empty_trail(pos);
        for i in 0..have as u64 {
            trail.push(i + 1, (1, 1), ROOT);
        }
        trail.forget(alive, 100);
        assert_eq!(trail.nodes.len(), left, "{have} runs at {pos}");
        assert_eq!(trail.base, (have - left) as u64);
        let last = trail.get(have as u64 - 1).map(|n| trail.end(n));
        assert_eq!(last, (left > 0).then_some(have as u64));
    }
}

/// Two states lie alike without a walk only when one run of the same step holds all that is asked.
#[test]
fn states_of_one_run_each_are_compared_without_a_walk() {
    let state = |count, step| State {
        count,
        step,
        ..DEAD
    };
    assert!(state(5, 2).alike(&state(9, 2), 5));
    assert!(!state(5, 2).alike(&state(9, 1), 5));
    assert!(!state(4, 2).alike(&state(9, 2), 5));
    assert!(!state(9, 2).alike(&state(4, 2), 5));
}

/// A run is counted no further than the secret is long, however long the text goes on in one
/// spelling: the count of a body of one byte cannot overflow.
#[test]
fn a_run_is_counted_no_further_than_the_secret_is_long() {
    for unit in ["/", "\\/", "\\u002f"] {
        let secret = b"////";
        let borders = Borders::of(secret);
        let mut search = Search::<KEPT>::of(Family::Json);
        let mut found = Vec::new();
        let text = unit.repeat(64);
        search
            .push(&borders, secret, text.as_bytes(), &mut found)
            .unwrap();
        let states = search.places.iter_mut().flat_map(Place::live_mut);
        let counts: Vec<u32> = states.map(|s| s.count).collect();
        assert_eq!(counts.iter().max(), Some(&4), "{unit}: {counts:?}");
    }
}

/// The longest length of a secret is one below the mark for "no length".
#[test]
fn no_length_of_a_secret_reads_as_none() {
    assert_eq!(LONGEST_SECRET + 1, NONE);
}

/// Four stretches of two paths are compared, and a fifth is not: each byte of one path begins
/// earlier than the other's, which is said of the newest four only.
#[test]
fn four_stretches_of_two_paths_are_compared() {
    let mut trail = an_empty_trail(100);
    let long = path(&mut trail, ROOT, &[2, 3, 2, 3, 2, 3]);
    let short = path(&mut trail, ROOT, &[1, 2, 1, 2, 1, 2]);
    let told = [1, 2, 3, 4, 5].map(|k| trail.no_later(long, short, k));
    assert_eq!(told, [true, true, true, true, false]);
    assert!(!trail.no_later(short, long, 1));
}

/// Two things that only cost time: the search skips again once six bytes were read after one that
/// can begin an escape, and a state that never fell back knows where it began without a walk.
#[test]
fn a_search_skips_and_remembers_where_a_state_began() {
    let secret = b"abcdefgh";
    let borders = Borders::of(secret);
    let mut search = Search::<KEPT>::of(Family::Json);
    let mut found = Vec::new();
    let mut quiet = |text: &[u8]| {
        search.push(&borders, secret, text, &mut found).unwrap();
        search.quiet
    };
    assert_eq!([quiet(b"zz\\"), quiet(b"zzz"), quiet(b"zzz")], [0, 3, 6]);
    assert_eq!(quiet(b"zzzz"), 6, "read one by one");

    let mut search = Search::<KEPT>::of(Family::Json);
    search.push(&borders, secret, b"zz", &mut found).unwrap();
    for (piece, k) in [(&b"a"[..], 1), (b"\\u0062", 2), (b"cd", 4)] {
        search.push(&borders, secret, piece, &mut found).unwrap();
        let states = search.places.iter_mut().flat_map(Place::live_mut);
        let newest = states.max_by_key(|s| s.k).map(|s| (s.k, s.begin));
        assert_eq!(newest, Some((k, 2)));
    }
    assert!(!search.trail.nodes.is_empty());
    search
        .push(&borders, secret, b"zzzzzzzz", &mut found)
        .unwrap();
    assert_eq!((search.live, search.trail.nodes.len()), (0, 0));
    assert!(found.is_empty());
}

/// A state that begins at a place counts against the bound like one that goes on: `%33` is a `3`,
/// and its digits are two.
#[test]
fn a_new_beginning_is_refused_when_there_is_no_room() {
    let (secret, text) = (b"334", b"%33");
    assert_eq!(reference(Family::Percent, secret, text).1, 2);
    let got = searched::<1>(Family::Percent, secret, text, &[1]);
    assert_eq!(got, Err(TooMany));
    let got = searched::<2>(Family::Percent, secret, text, &[1]);
    assert_eq!(got, Ok(vec![false; 3]));
}

/// The runs of a long secret are kept for as long as its beginning can be asked for: here the last
/// bytes make it begin later than it first seemed, in a text of more than 4096 runs, and in one
/// that takes nearly six bytes for each of the secret's, the most there can be.
#[test]
fn the_beginning_of_a_long_secret_is_found_across_all_its_runs() {
    for (escaped, times) in [(1, 2047), (7, 1024)] {
        let part = format!("a{}", "b".repeat(escaped));
        let spelled = format!("a{}", "\\u0062".repeat(escaped));
        let secret = [part.repeat(times), "ac".to_owned()].concat();
        let text = format!("zz{}a\\u0063zz", spelled.repeat(times + 3));
        let borders = Borders::of(secret.as_bytes());
        let found = occurrences_of(Family::Json, &borders, secret.as_bytes(), text.as_bytes());
        // Two characters, then three of the parts that are not the secret's.
        let whole = 2 + 3 * spelled.len()..text.len() - 2;
        assert_eq!(found.unwrap().as_slice(), std::slice::from_ref(&whole));
    }
}

/// The search of one text a redaction looks for: a value in both families' spellings, any other
/// text only as it is, with the same places for every split.
#[test]
fn a_finder_gives_the_places_of_one_text() {
    let needle = b"a/a";
    let text = br"--a/a/a-a\/a-a%2Fa--a/a";
    for (value, want) in [
        (false, vec![2..7, 20..23]),
        (true, vec![2..7, 8..12, 13..18, 20..23]),
    ] {
        let mut marks = vec![false; text.len()];
        for range in want {
            marks[range].fill(true);
        }
        for cut in 1..=text.len() {
            let borders = Borders::of(needle);
            let mut finder = Finder::of(value);
            let mut covered = vec![false; text.len()];
            for piece in text.chunks(cut) {
                let mut found = Vec::new();
                finder.push(&borders, needle, piece, &mut found).unwrap();
                for (from, to) in found {
                    covered[from as usize..to as usize].fill(true);
                }
            }
            assert_eq!(covered, marks, "a value: {value}, by {cut}");
        }
    }
}

/// An occurrence that must begin in the range covered last is joined to it without a walk: its
/// beginning is given as a byte of that range.
#[test]
fn an_occurrence_in_the_range_covered_last_is_joined_to_it() {
    let trail = an_empty_trail(102);
    let covered = |first, last| Covered { first, last };
    let start = |covered: Covered, mut x: State| covered.start(&mut x, 4, Family::Json, &trail);
    let fresh = State { begin: 90, ..DEAD };
    // The last four bytes take 4 to 24 text bytes: all in 78..102, and past 98 at the least.
    assert_eq!(start(covered(78, 99), fresh), 98);
    assert_eq!(start(covered(79, 99), fresh), 90, "it can begin before");
    assert_eq!(start(covered(78, 98), fresh), 90, "it can begin after");
    // The path's own last match ended three bytes ago, inside this one.
    let again = |since| State {
        hit: 97,
        since,
        ..fresh
    };
    assert_eq!(start(covered(79, 97), again(3)), 96);
    assert_eq!(start(covered(79, 97), again(4)), 90, "it only touches");
}

/// The lengths of the bytes of a path, in runs.
fn steps(runs: std::ops::Range<usize>) -> impl Strategy<Value = Vec<u8>> {
    let run = (proptest::sample::select(&[1u8, 2, 3, 6][..]), 1usize..4);
    proptest::collection::vec(run, runs)
        .prop_map(|runs| runs.iter().flat_map(|(s, n)| vec![*s; *n]).collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// What is asked of two paths that end at one place and may share their older runs: where a
    /// byte begins, a path without its newest bytes, and the two comparisons, each against the
    /// places of all bytes written out.
    #[test]
    fn paths_are_compared_byte_by_byte(
        shared in steps(0..6),
        mut a in steps(1..5),
        mut b in steps(1..5),
    ) {
        // Both take as many text bytes, so the shared runs end at one place.
        let sum = |s: &[u8]| s.iter().map(|x| usize::from(*x)).sum::<usize>();
        let most = sum(&a).max(sum(&b));
        for p in [&mut a, &mut b] {
            let short = most - sum(p);
            p.splice(0..0, vec![1; short]);
        }
        let mut trail = an_empty_trail(1000);
        let mut parent = ROOT;
        if !shared.is_empty() {
            let run = path(&mut trail, ROOT, &shared);
            parent = trail.push(run.end, (run.count as u32, run.step as u8), run.parent);
        }
        trail.pos += most as u64;
        let paths = [&a, &b].map(|p| (path(&mut trail, parent, p), [&shared[..], p].concat()));
        // Where each byte begins, the newest first.
        let places = paths.each_ref().map(|(_, steps)| {
            let mut at = trail.pos;
            let back = |s: &u8| { at -= u64::from(*s); at };
            steps.iter().rev().map(back).collect::<Vec<u64>>()
        });
        for ((run, _), places) in paths.iter().zip(&places) {
            for (i, want) in places.iter().enumerate() {
                prop_assert_eq!(trail.start(*run, i as u64 + 1), *want);
            }
            prop_assert_eq!(trail.start(*run, places.len() as u64 + 1), 0);
            for n in 1..=run.count {
                let rest = trail.back(*run, n);
                let older = &places[n as usize..];
                prop_assert_eq!(rest.end, if older.is_empty() { 0 } else { places[n as usize - 1] });
                prop_assert!(n == run.count || rest.count == run.count - n);
                if let Some(want) = older.first() {
                    prop_assert_eq!(trail.start(rest, 1), *want);
                }
            }
        }
        let [(x, _), (y, _)] = paths;
        for k in 1..=places[0].len().min(places[1].len()) {
            let pairs = || places[0].iter().zip(&places[1]).take(k);
            let first = pairs().find(|(a, b)| a != b);
            prop_assert_eq!(trail.earlier(x, y, k as u64), first.is_some_and(|(a, b)| a < b));
            // How many stretches the first k bytes fall into, each of one step on either path.
            let step = |i: usize| paths.each_ref().map(|(_, s)| s[s.len() - 1 - i]);
            let stretches = 1 + (1..k).filter(|i| step(*i) != step(i - 1)).count();
            let want = pairs().all(|(a, b)| a <= b);
            let got = trail.no_later(x, y, k as u64);
            prop_assert!(want || !got, "{} bytes", k);
            // Runs that follow each other with one step are two to the walk: at most one such place
            // on each path, where the shared runs begin.
            if stretches + 2 <= RUNS_COMPARED as usize {
                prop_assert_eq!(got, want, "{} bytes", k);
            }
        }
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
