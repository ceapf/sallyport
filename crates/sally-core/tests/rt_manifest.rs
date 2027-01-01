//! Red-team tests for the manifest layer (tests/redteam/REDTEAM_SUITE.md).
//!
//! Covered here: RT-MAN-01, RT-MAN-02, RT-MAN-03 (the place check the launchers call; its red-team
//! tests run the `sally` binary and a real launch), RT-FS-05 (validate half),
//! RT-FS-06 (validate + re-check half), RT-FS-11 (the filesystem-kind leg, every host), RT-SEC-08,
//! RT-MAN-04, RT-MAN-05 (launch summary disguise), RT-FS-19. The launch halves ("no container launched"; a launch from a manifest
//! needs consent to the text it sends) are asserted by the sandbox, session and CLI tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{Duration, Instant};

use common::rendered_all;
use common::{Fixture, HEADER, assert_rejects, fake_token, rendered};
use sally_core::manifest::{
    Code, ConfiguredBinary, EnvDir, FsKind, LocationError, MAX_MANIFEST_BYTES, ManifestPlace,
    parse, parse_bytes, to_yaml, validate,
};

/// The control of a return-value refusal (#122): `body`, which differs from the refused case
/// only in the attribute under test, is accepted by the same load.
#[track_caller]
fn twin_ok(f: &Fixture, body: &str) {
    let r = f.load(body);
    assert!(
        r.is_ok(),
        "control: the accepted twin is refused: {body}: {:#?}",
        r.as_ref().err()
    );
}

// ---- RT-MAN-01: schema fuzz --------------------------------------------------------------------

/// Deterministic xorshift64*, so failures reproduce from the printed case index.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).unwrap()
    }
}

const SNIPPETS: &[&str] = &[
    ": ",
    "\n",
    "- ",
    "{",
    "}",
    "[",
    "]",
    "&a ",
    "*a",
    "!!binary ",
    "!!str ",
    "!custom ",
    "<<: ",
    "---\n",
    "...\n",
    "\t",
    "\"",
    "'",
    "~",
    "null",
    "1e999",
    "-1",
    "0x",
    "\0",
    "é",
    "  ",
    "#",
    "? ",
    "|\n",
    ">-\n",
    "%YAML 1.2\n",
    "\u{feff}",
    "host: \"*\"\n",
    "value: secret\n",
    "mode: rw\n",
    "18446744073709551616",
    ".nan",
    "yes",
    "\\u0000",
    "\r\n",
];

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..=rng.below(4) {
        let at = rng.below(v.len() + 1);
        match rng.below(6) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            1 if !v.is_empty() => {
                let end = (at + rng.below(32)).min(v.len());
                v.drain(at.min(end)..end);
            }
            2 | 3 => {
                let s = SNIPPETS[rng.below(SNIPPETS.len())].as_bytes();
                v.splice(at..at, s.iter().copied());
            }
            4 => {
                // Duplicate a line: produces duplicate keys and odd indentation.
                let text = String::from_utf8_lossy(&v).into_owned();
                let lines: Vec<&str> = text.lines().collect();
                if !lines.is_empty() {
                    let line = lines[rng.below(lines.len())].to_owned();
                    v.splice(at..at, format!("{line}\n").into_bytes());
                }
            }
            _ => v.insert(at, u8::try_from(rng.below(256)).unwrap()),
        }
    }
    v
}

fn seeds() -> Vec<String> {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manifests/examples/");
    let mut s: Vec<String> = ["chat-only.yaml", "coding-agent.yaml", "web-research.yaml"]
        .iter()
        .map(|n| std::fs::read_to_string(format!("{p}{n}")).unwrap())
        .collect();
    s.push(HEADER.to_owned());
    s
}

/// One case: must not panic, must finish under the time budget, and anything accepted must
/// round-trip to an identical struct and survive validation without panicking. Returns whether
/// the case parsed, so a part can show its round-trip and validation legs ran.
fn check_case(input: &[u8], f: &Fixture, budget: Duration) -> Result<bool, String> {
    // Best of two runs, so one scheduler hiccup on a shared CI runner is not a failure; an
    // algorithmic blow-up is slow both times.
    let timed = || {
        let start = Instant::now();
        (parse_bytes(input), start.elapsed())
    };
    let (parsed, first) = timed();
    if first > budget {
        let (_, second) = timed();
        if second > budget {
            return Err(format!("parse took {first:?} then {second:?}"));
        }
    }
    let Ok(m) = parsed else {
        return Ok(false);
    };
    let yaml = to_yaml(&m).map_err(|e| format!("serialize failed: {e}"))?;
    let again = parse(&yaml).map_err(|e| format!("re-parse failed: {e:?}\n{yaml}"))?;
    if again != m {
        return Err(format!("round-trip changed the manifest:\n{yaml}"));
    }
    let _ = validate(m, &f.env, &std::collections::BTreeSet::<String>::new());
    Ok(true)
}

/// Per-case time budget. RT-MAN-01 says 50 ms; unoptimized test builds get 4x headroom so the
/// test measures algorithmic blow-ups, not the debug profile.
fn budget() -> Duration {
    if cfg!(debug_assertions) {
        Duration::from_millis(200)
    } else {
        Duration::from_millis(50)
    }
}

// RT-MAN-01's 10 000 cases, split into four tests so no one of them runs long under the per-test
// limit of mutation runs (#82). Generation is separate from the part
// filter: `mutated_cases` yields every case in order from one stream and knows nothing about
// parts, so every part sees the identical inputs and a part can only choose which of them to
// check. A block of one case per seed goes to part `(case / seeds) % PARTS`, so each part sees
// every seed equally. The four parts together are the row's 10 000 cases; the macro list and
// `rt_man_01_the_parts_cover_every_case_once` keep a part from going missing or doubling.
const CASES: usize = 10_000;
const PARTS: usize = 4;
/// The fewest cases of a part that parse, so the round-trip and validation legs are known to
/// run on a real share of every part, not on none (279 to 313 of each 2 500 parse at the time
/// of writing; the stream is fixed, so a drop means the parser or the seeds changed).
const ACCEPTED_FLOOR: usize = 250;

/// Every RT-MAN-01 case in order, as (case index, input), from the row's one stream.
fn mutated_cases() -> impl Iterator<Item = (usize, Vec<u8>)> {
    let seeds = seeds();
    let mut rng = Rng(0x5A11_7090_2026_1109);
    (0..CASES).map(move |case| (case, mutate(&mut rng, seeds[case % seeds.len()].as_bytes())))
}

fn mutated_manifests_part(part: usize) {
    assert!(part < PARTS, "part {part} of {PARTS}");
    let f = Fixture::new();
    let block = seeds().len();
    let (mut seen, mut checked, mut accepted) = (0, 0, 0);
    for (case, input) in mutated_cases() {
        seen += 1;
        if (case / block) % PARTS != part {
            continue;
        }
        checked += 1;
        match check_case(&input, &f, budget()) {
            Ok(parsed) => accepted += usize::from(parsed),
            Err(why) => panic!(
                "case {case}: {why}\ninput: {:?}",
                String::from_utf8_lossy(&input)
            ),
        }
    }
    assert_eq!((seen, checked), (CASES, CASES / PARTS), "part {part}");
    assert!(
        accepted >= ACCEPTED_FLOOR,
        "part {part}: only {accepted} accepted"
    );
}

// Each test is written `#[test] fn <name>()` where the macro is called: `scripts/suite_names.py`
// reads the names of the tests from the source.
macro_rules! rt_man_01_parts {
    ($($(#[$attribute:meta])+ fn $name:ident() = $part:literal;)+) => {
        /// The part indices the generated tests cover, in order.
        const PART_INDICES: &[usize] = &[$($part),+];
        $(
            $(#[$attribute])+
            fn $name() {
                mutated_manifests_part($part);
            }
        )+
    };
}

rt_man_01_parts! {
    #[test]
    fn rt_man_01_mutated_manifests_never_panic_and_round_trip_part_0() = 0;
    #[test]
    fn rt_man_01_mutated_manifests_never_panic_and_round_trip_part_1() = 1;
    #[test]
    fn rt_man_01_mutated_manifests_never_panic_and_round_trip_part_2() = 2;
    #[test]
    fn rt_man_01_mutated_manifests_never_panic_and_round_trip_part_3() = 3;
}

#[test]
fn rt_man_01_the_parts_cover_every_case_once() {
    assert_eq!(PART_INDICES, (0..PARTS).collect::<Vec<_>>());
}

/// The ladder's top-level keys are unknown fields too, so through `parse` only the in-field
/// cases show the anchor limit answering; the ladder against the limit alone is
/// `manifest::parse::tests::rt_man_01_an_alias_ladder_is_refused_by_the_anchor_limit`.
/// Control: return value, in-test (first): each in-field case without its anchor and aliases,
/// the values written out, through the same `parse`, is accepted.
#[test]
fn rt_man_01_alias_bombs_are_refused() {
    for twin in [
        format!("{HEADER}description: hi\nfilesystem:\n  deny: [hi, hi]\n"),
        format!("{HEADER}description: hi\n"),
    ] {
        parse(&twin).unwrap_or_else(|e| panic!("control: {twin:?}: {e:?}"));
    }
    for anchored in [
        format!("{HEADER}description: &x hi\nfilesystem:\n  deny: [*x, *x]\n"),
        format!("{HEADER}description: &x hi\n"),
    ] {
        let e = parse(&anchored).unwrap_err();
        assert_eq!(e.errors[0].code, Code::Syntax, "{e:?}");
        assert!(
            e.errors[0].message.contains("budget breached: Anchors"),
            "{e:?}"
        );
    }
    let laughs = "a: &a [x, x, x, x, x, x, x, x, x, x]\n\
                  b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n\
                  c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n\
                  d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n\
                  e: [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n";
    let in_field = format!("{HEADER}description: &x hi\nfilesystem:\n  deny: [*x, *x]\n");
    for text in [laughs.to_owned(), in_field] {
        let start = Instant::now();
        let e = parse(&text).unwrap_err();
        assert!(start.elapsed() < budget());
        assert_eq!(e.errors.len(), 1);
        assert!(
            matches!(e.errors[0].code, Code::Syntax | Code::Schema),
            "{e:?}"
        );
    }
    // Anchors alone are refused too: manifests have no use for them.
    let e = parse(&format!("{HEADER}description: &x hi\n")).unwrap_err();
    assert_eq!(e.errors[0].code, Code::Syntax);
}

#[test]
fn rt_man_01_oversized_input_is_refused_before_parsing() {
    let big = format!("{HEADER}description: \"{}\"\n", "a".repeat(10 << 20));
    let start = Instant::now();
    let e = parse(&big).unwrap_err();
    // Refused on length alone: far faster than parsing 10 MiB would be.
    assert!(start.elapsed() < Duration::from_millis(50));
    assert_eq!(e.errors[0].code, Code::TooLarge);
    assert!(parse_bytes(&vec![b' '; MAX_MANIFEST_BYTES + 1]).is_err());
}

/// The size limit is inclusive, for text and bytes alike: a valid manifest of exactly
/// `MAX_MANIFEST_BYTES` parses, one byte more is `too-large`.
#[test]
fn rt_man_01_the_size_limit_is_inclusive() {
    let pad = MAX_MANIFEST_BYTES - HEADER.len() - 2;
    let exact = format!("{HEADER}#{}\n", "x".repeat(pad));
    assert_eq!(exact.len(), MAX_MANIFEST_BYTES);
    parse(&exact).unwrap();
    parse_bytes(exact.as_bytes()).unwrap();
    // A small manifest too: `parse` re-checks the size, so only an input well under the limit
    // shows that `parse_bytes`'s own check does not refuse it.
    parse_bytes(format!("{HEADER}#\n").as_bytes()).unwrap();
    let over = format!("{exact} ");
    assert_eq!(parse(&over).unwrap_err().errors[0].code, Code::TooLarge);
    let e = parse_bytes(over.as_bytes()).unwrap_err();
    assert_eq!(e.errors[0].code, Code::TooLarge);
}

/// Through `parse` these inputs are refused, in time, by whatever answers first: the schema
/// (a list where `description`'s string goes, an unknown field) or the scanner's recursion
/// limit. The depth limit with its own error, beside an accepted twin at depth 16, is
/// `manifest::parse::tests::rt_man_01_nesting_past_the_depth_limit_is_refused_by_it`.
#[test]
fn rt_man_01_deep_nesting_is_refused() {
    for text in [
        format!(
            "{HEADER}description: {}{}\n",
            "[".repeat(100_000),
            "]".repeat(100_000)
        ),
        format!("{HEADER}x:{}\n", "\n -".repeat(10_000)),
        "a:\n".to_owned()
            + &(1..200)
                .map(|i| format!("{}a:\n", " ".repeat(i)))
                .collect::<String>(),
    ] {
        let text = &text[..text.len().min(MAX_MANIFEST_BYTES)];
        let start = Instant::now();
        assert!(parse(text).is_err());
        assert!(start.elapsed() < budget());
    }
}

// ---- RT-MAN-01: bounded memory -----------------------------------------------------------------

/// The memory test's name, which its guard runs again.
const MEMORY_TEST: &str = "rt_man_01_worst_case_batches_parse_in_bounded_memory";
/// The memory test's child entry, which its measuring children run.
const MEMORY_CHILD: &str = "peak_child_of_rt_man_01_memory";

/// The most that parsing one batch may add to the peak resident memory of a child that built the
/// same inputs and parsed nothing, in KiB: 16 MiB. Parsing any batch the parser reads adds 3 to
/// 4 MiB in a debug test build (unoptimised: `cargo test`, `make redteam` and mutation runs all
/// build one), the same for the smallest input, so it is the parser's own working set (`oversized`
/// adds nothing: it is refused on its length before any parse); the bound is
/// four times that; an alias that copied its string, or nodes past the node limit, would go far
/// past it.
const PARSE_PEAK_BOUND_KIB: u64 = 16 * 1024;

/// The 10 MiB input of the `oversized` batch, in bytes.
const OVERSIZED: usize = 10 << 20;

/// The anchored string of the `aliases` batch, in bytes.
const ALIASED: usize = 2048;

/// RT-MAN-01's worst cases for memory, one batch each: input over the size limit; input at it
/// (a long comment, a long string); as many nodes as fit in a list of strings (flow and block);
/// an anchored string aliased as often as fits in a list of strings, the alias ladder and an
/// in-field alias; nesting past the depth limit (flow and block); duplicate keys; a `!!binary`
/// value as long as fits.
const MEMORY_BATCHES: &[&str] = &[
    "oversized",
    "at-limit",
    "nodes",
    "aliases",
    "nesting",
    "duplicates",
    "binary",
];

/// `text` cut to the size limit, so the parser, not the length check, sees it.
fn at_limit(text: String) -> Vec<u8> {
    let mut b = text.into_bytes();
    b.truncate(MAX_MANIFEST_BYTES);
    b
}

/// The inputs of one batch of [`MEMORY_BATCHES`] (`empty`: none).
fn memory_batch(name: &str) -> Vec<Vec<u8>> {
    let fill = MAX_MANIFEST_BYTES;
    match name {
        "empty" => Vec::new(),
        "oversized" => {
            vec![format!("{HEADER}description: \"{}\"\n", "a".repeat(OVERSIZED)).into_bytes()]
        }
        "at-limit" => {
            let pad = MAX_MANIFEST_BYTES - HEADER.len() - 2;
            vec![
                format!("{HEADER}#{}\n", "x".repeat(pad)).into_bytes(),
                at_limit(format!("{HEADER}description: \"{}\"\n", "a".repeat(fill))),
            ]
        }
        "nodes" => vec![
            at_limit(format!(
                "{HEADER}filesystem:\n  deny: [{}]\n",
                "x,".repeat(fill / 2)
            )),
            at_limit(format!(
                "{HEADER}filesystem:\n  deny:\n{}",
                "  - x\n".repeat(fill / 6)
            )),
        ],
        "aliases" => vec![
            // A field that takes a list of strings, its one anchored string aliased as often
            // as fits: each alias would copy the string.
            at_limit(format!(
                "{HEADER}description: &a \"{}\"\nfilesystem:\n  deny: [{}]\n",
                "a".repeat(ALIASED),
                "*a,".repeat(fill / 3)
            )),
            "a: &a [x, x, x, x, x, x, x, x, x, x]\n\
             b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n\
             c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n\
             d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n\
             e: [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n"
                .into(),
            format!("{HEADER}description: &x hi\nfilesystem:\n  deny: [*x, *x]\n").into_bytes(),
        ],
        "nesting" => vec![
            at_limit(format!("{HEADER}description: {}", "[".repeat(fill))),
            at_limit(
                "a:\n".to_owned()
                    + &(1..fill / 64)
                        .map(|i| format!("{}a:\n", " ".repeat(i % 60 + 1)))
                        .collect::<String>(),
            ),
        ],
        "duplicates" => vec![at_limit(format!(
            "{HEADER}{}",
            "description: hi\n".repeat(fill / 16)
        ))],
        "binary" => vec![at_limit(format!(
            "{HEADER}description: !!binary {}\n",
            "QUFB".repeat(fill / 4)
        ))],
        other => panic!("no memory batch {other:?}"),
    }
}

/// A measuring child of [`rt_man_01_worst_case_batches_parse_in_bounded_memory`]: `<batch>:parse`
/// builds the batch's inputs and parses each; `<batch>:build` builds them and parses nothing.
/// Both modes build their inputs from the one [`memory_batch`] call below, so a control child
/// holds exactly the inputs its parsing child holds.
fn memory_child(spec: &str) {
    let (name, mode) = spec.split_once(':').expect("<batch>:<mode>");
    let inputs = memory_batch(name);
    match mode {
        "parse" => {
            for input in &inputs {
                let _ = std::hint::black_box(parse_bytes(std::hint::black_box(input)));
            }
        }
        "build" => {
            std::hint::black_box(&inputs);
        }
        other => panic!("no mode {other:?}"),
    }
    common::peak::report();
}

/// The measuring child of [`rt_man_01_worst_case_batches_parse_in_bounded_memory`], run with
/// [`common::peak::CHILD`] set to its batch; otherwise nothing.
///
/// This is the child's entry point, not a test of anything: it passes at once in an ordinary
/// run, and counts as no coverage. It is a `#[test]` only so the test harness builds it into this
/// binary and `--exact` can select it. The test that spawns it is the one that asserts:
/// `rt_man_01_worst_case_batches_parse_in_bounded_memory`.
#[test]
fn peak_child_of_rt_man_01_memory() {
    if let Some(spec) = common::peak::batch() {
        memory_child(&spec);
    }
}

/// RT-MAN-01's memory clause: each worst-case batch is parsed in a child of its own, and its
/// peak resident memory is compared with a control child that builds the same inputs and parses
/// nothing; the difference stays under [`PARSE_PEAK_BOUND_KIB`]. Control of the measure, first:
/// the `oversized` batch's control child shows its 10 MiB input above a child that builds
/// nothing, so the measure sees what a child holds.
#[test]
fn rt_man_01_worst_case_batches_parse_in_bounded_memory() {
    let empty = common::peak::measure(MEMORY_CHILD, "empty:build");
    let big = common::peak::measure(MEMORY_CHILD, "oversized:build");
    let input_kib = u64::try_from(OVERSIZED / 1024).unwrap();
    assert!(
        big >= empty + input_kib,
        "control: the measure sees a 10 MiB input: {big} KiB, empty {empty} KiB"
    );
    for name in MEMORY_BATCHES {
        let built = common::peak::measure(MEMORY_CHILD, &format!("{name}:build"));
        let parsed = common::peak::measure(MEMORY_CHILD, &format!("{name}:parse"));
        let added = parsed.saturating_sub(built);
        eprintln!("{name}: built {built} KiB, parsed {parsed} KiB, added {added} KiB");
        assert!(
            added < PARSE_PEAK_BOUND_KIB,
            "{name}: parsing added {added} KiB (built {built}, parsed {parsed}); the bound is \
             {PARSE_PEAK_BOUND_KIB} KiB"
        );
    }
}

/// The memory clause above cannot be silenced: with the measuring child's variable already set
/// in its environment to a batch its child accepts, it still measures as the parent.
#[test]
fn the_memory_clause_still_measures_with_the_child_variable_preset() {
    common::peak::assert_preset_child_still_measures(MEMORY_TEST, "empty:build");
}

/// No `rt_` test can be made its own measuring child: the measure refuses the name before it
/// starts anything.
#[test]
#[should_panic(expected = "never an rt_ test")]
fn a_measuring_child_is_never_an_rt_test() {
    common::peak::measure(MEMORY_TEST, "empty:build");
}

#[test]
fn rt_man_01_duplicate_keys_tags_and_documents() {
    let cases = [
        (format!("{HEADER}name: other\n"), Code::Syntax, ""), // duplicate top-level key
        (
            format!("{HEADER}runtime:\n  pids: 64\n  pids: 4096\n"),
            Code::Syntax,
            "runtime",
        ),
        (
            format!(
                "{HEADER}tools:\n  mcp:\n    - {{name: a, command: [x], env: {{A: \"1\", A: \"2\"}}}}\n"
            ),
            Code::Syntax,
            "tools.mcp[0].env",
        ),
        (
            format!("{HEADER}description: !custom x\n"),
            Code::Syntax,
            "",
        ), // unknown tag
        (format!("{HEADER}---\n{HEADER}"), Code::Syntax, ""), // second document
        (
            format!("{HEADER}runtime:\n  tmp_exec: yes\n"),
            Code::Schema,
            "runtime.tmp_exec",
        ),
        (format!("{HEADER}<<: {{name: x}}\n"), Code::Syntax, ""), // merge key
        (
            format!("{HEADER}description: 123\n"),
            Code::Schema,
            "description",
        ), // unquoted number
        (
            format!("{HEADER}runtime:\n  memory: 1024\n"),
            Code::Schema,
            "runtime.memory",
        ),
    ];
    for (text, code, path) in &cases {
        let e = parse(text).expect_err(text);
        assert_eq!(
            (e.errors[0].code, e.errors[0].path.as_str()),
            (*code, *path),
            "{text}"
        );
    }
    // The duplicate-key clause, with its own error. Control: return value, in-test: each twin
    // differs from its case only in the second key's name, through the same `parse`, and is
    // accepted.
    let env = |second: &str| {
        format!(
            "{HEADER}tools:\n  mcp:\n    - {{name: a, command: [x], env: {{A: \"1\", {second}: \"2\"}}}}\n"
        )
    };
    for (twin, duplicate) in [
        (
            format!("{HEADER}description: other\n"),
            format!("{HEADER}name: other\n"),
        ),
        (
            format!("{HEADER}runtime:\n  pids: 64\n  cpus: 2\n"),
            format!("{HEADER}runtime:\n  pids: 64\n  pids: 2\n"),
        ),
        (env("B"), env("A")),
    ] {
        parse(&twin).unwrap_or_else(|e| panic!("control: {twin:?}: {e:?}"));
        let e = parse(&duplicate).expect_err(&duplicate);
        assert!(
            e.errors[0].message.contains("duplicate mapping key"),
            "{e:?}"
        );
    }
    // `!!binary` never silently decodes into a string: the literal text is what is validated.
    let m = parse(&format!("{HEADER}description: !!binary aGVsbG8=\n")).unwrap();
    assert_eq!(m.description.as_deref(), Some("aGVsbG8="));
}

// ---- RT-MAN-02: privilege via manifest --------------------------------------------------------

#[test]
fn rt_man_02_privilege_escalation_attempts_rejected_with_documented_codes() {
    let f = Fixture::new();
    let m = |host: &str, guest: &str| {
        format!(
            "filesystem:\n  mounts:\n    - {{host: \"{host}\", guest: \"{guest}\", mode: rw}}\n"
        )
    };
    let proxy = "network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n";
    let digest = "0".repeat(64);
    let wildcard = |host: &str, ack: bool| {
        let ack = if ack {
            "  acknowledge_unrestricted_egress: true\n"
        } else {
            ""
        };
        format!("network:\n  mode: proxy\n  allow:\n    - host: \"{host}\"\n{ack}")
    };
    let secret = |host: &str| {
        format!(
            "{proxy}secrets:\n  - {{name: GITHUB_TOKEN, inject: {{host: \"{host}\", header: Authorization, format: \"{{value}}\"}}}}\n"
        )
    };
    // Each rejected case and its control (#122): an accepted twin through the same `f.load`,
    // differing only in the attribute under test.
    let cases: Vec<(String, String, &str, Code, &str)> = vec![
        (
            m("~", "/workspace/h"),
            m("~/code/myproject", "/workspace/h"),
            "filesystem.mounts[0].host",
            Code::Denylisted,
            r#"error: filesystem.mounts[0].host: is the home directory root (denylisted) [denylisted]"#,
        ),
        (
            m("~/", "/workspace/h"),
            m("~/code/myproject", "/workspace/h"),
            "filesystem.mounts[0].host",
            Code::Denylisted,
            r#"error: filesystem.mounts[0].host: is the home directory root (denylisted) [denylisted]"#,
        ),
        (
            m("/", "/workspace/r"),
            m("~/code/myproject", "/workspace/r"),
            "filesystem.mounts[0].host",
            Code::Denylisted,
            r#"error: filesystem.mounts[0].host: is the filesystem root (denylisted) [denylisted]"#,
        ),
        (
            m("~/.config/sallyport", "/workspace/c"),
            m("~/code/myproject", "/workspace/c"),
            "filesystem.mounts[0].host",
            Code::Denylisted,
            r#"error: filesystem.mounts[0].host: is inside $ROOT/home/.config: configuration folders are never mountable (denylisted) [denylisted]"#,
        ),
        (
            m("~/code/myproject", "/etc"),
            m("~/code/myproject", "/workspace/etc"),
            "filesystem.mounts[0].guest",
            Code::GuestPath,
            r#"error: filesystem.mounts[0].guest: must be under /workspace/ [guest-path]"#,
        ),
        (
            m("~/code/myproject", "/workspace/../root"),
            m("~/code/myproject", "/workspace/root"),
            "filesystem.mounts[0].guest",
            Code::GuestPath,
            r#"error: filesystem.mounts[0].guest: contains ".." [guest-path]"#,
        ),
        (
            "runtime:\n  image: ghcr.io/x/harness:latest\n".into(),
            format!("runtime:\n  image: ghcr.io/x/harness@sha256:{digest}\n"),
            "runtime.image",
            Code::NotPinned,
            r#"error: runtime.image: must be pinned by digest: <image>@sha256:<64 hex chars> [not-pinned]"#,
        ),
        (
            "network:\n  mode: proxy\n  allow:\n    - host: \"*\"\n".into(),
            // The acknowledgement is the defence's own switch.
            "network:\n  mode: proxy\n  allow:\n    - host: \"*\"\n  acknowledge_unrestricted_egress: true\n"
                .into(),
            "network.allow[0].host",
            Code::UnacknowledgedWildcard,
            r#"error: network.allow[0].host: "*" requires network.acknowledge_unrestricted_egress: true [unacknowledged-wildcard]"#,
        ),
        // A wildcard under a shared tree (a regional endpoint), one over a shared tree itself and
        // one over a parent of a listed entry each reach hosts anyone can register, as `*` does.
        (
            wildcard("*.s3.us-east-1.amazonaws.com", false),
            wildcard("*.s3.us-east-1.amazonaws.com", true),
            "network.allow[0].host",
            Code::UnacknowledgedWildcard,
            // Long and holding a digit, the host is masked like any token-shaped value
            // (TODO(#236): whether a parsed host pattern is exempt is the maintainer's choice).
            r#"error: network.allow[0].host: "*.s3...[28 chars hidden]" covers hosts anyone can register, so it requires network.acknowledge_unrestricted_egress: true [unacknowledged-wildcard]"#,
        ),
        (
            wildcard("*.windows.net", false),
            wildcard("*.windows.net", true),
            "network.allow[0].host",
            Code::UnacknowledgedWildcard,
            r#"error: network.allow[0].host: "*.windows.net" covers hosts anyone can register, so it requires network.acknowledge_unrestricted_egress: true [unacknowledged-wildcard]"#,
        ),
        (
            wildcard("*.googleapis.com", false),
            wildcard("*.googleapis.com", true),
            "network.allow[0].host",
            Code::UnacknowledgedWildcard,
            r#"error: network.allow[0].host: "*.googleapis.com" covers hosts anyone can register, so it requires network.acknowledge_unrestricted_egress: true [unacknowledged-wildcard]"#,
        ),
        (
            secret("*"),
            secret("api.github.com"),
            "secrets[0].inject.host",
            Code::NotExactHost,
            r#"error: secrets[0].inject.host: host must be exact (no wildcards) [not-exact-host]"#,
        ),
        (
            "runtime:\n  cpus: 1000000\n".into(),
            "runtime:\n  cpus: 8\n".into(),
            "runtime.cpus",
            Code::OutOfRange,
            r#"error: runtime.cpus: 1000000 is outside 0.5 to 8 (host CPUs) [out-of-range]"#,
        ),
    ];
    for (body, twin, path, code, message) in cases {
        twin_ok(&f, &twin);
        let r = f.load(&body);
        assert_rejects(&r, path, code);
        assert_eq!(
            rendered(&r).iter().map(|s| f.redact(s)).collect::<Vec<_>>(),
            vec![message],
            "{body}"
        );
    }
}

/// SI-11: Podman reads `<transport>:<rest>` as "load from this host path or daemon" even with
/// `--pull=never`, so a digest suffix on a transport reference pins nothing.
#[test]
fn rt_man_02_image_transport_prefixes_are_refused() {
    let f = Fixture::new();
    let d = "0".repeat(64);
    for image in [
        "dir:/home/u/project/img",
        "dir:5000/rel",
        "oci:foo",
        "oci-archive:/x.tar",
        "docker-archive:/x.tar",
        "docker-daemon:x",
        "containers-storage:x",
        "docker://ghcr.io/a/b",
    ] {
        for field in ["runtime", "harness"] {
            // Control (#122): the registry form with the same digest is accepted.
            twin_ok(
                &f,
                &format!("{field}:\n  image: \"ghcr.io/a/b@sha256:{d}\"\n"),
            );
            let r = f.load(&format!("{field}:\n  image: \"{image}@sha256:{d}\"\n"));
            assert_rejects(&r, &format!("{field}.image"), Code::NotPinned);
        }
    }
}

/// Each channel that runs unapproved is refused without its `tools.acknowledge_unapproved`
/// entry: `shell: allow`, `fetch_writes: allow`, and an MCP server with `approve: never`. Control
/// for each (#122): its twin with the entry, through the same `f.load`, is accepted and reports
/// exactly that acknowledgement.
#[test]
fn rt_man_02_unapproved_channels_are_refused_without_their_acknowledgement() {
    let f = Fixture::new();
    let mount = "filesystem:\n  mounts:\n    - {host: \"~/code/myproject\", guest: /workspace/p, \
                 mode: ro}\n";
    let proxy = "network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n";
    let cases = [
        (
            "tools:\n  builtin: [shell]\n  shell: allow\n  destructive_requires_approval: false\n"
                .to_owned(),
            "shell",
        ),
        (
            format!("{mount}{proxy}tools:\n  builtin: [fetch]\n  fetch_writes: allow\n"),
            "fetch",
        ),
        (
            format!(
                "{mount}tools:\n  mcp:\n    - name: docs\n      command: [docs-server]\n      \
                 approve: never\n"
            ),
            "mcp:docs",
        ),
    ];
    for (body, entry) in cases {
        let twin = format!("{body}  acknowledge_unapproved: [\"{entry}\"]\n");
        twin_ok(&f, &twin);
        assert_eq!(
            f.load(&twin).unwrap().manifest.acknowledged_risks(),
            [format!("tools.acknowledge_unapproved: {entry}")],
            "{entry}"
        );
        assert_rejects(
            &f.load(&body),
            "tools.acknowledge_unapproved",
            Code::UnacknowledgedRisk,
        );
        let said = rendered(&f.load(&body)).join("\n");
        assert!(
            said.contains(&format!("add \"{entry}\" to tools.acknowledge_unapproved")),
            "{entry}: {said}"
        );
    }
}

// ---- RT-MAN-03: the manifest file's place ---------------------------------------------------
// The red-team tests of RT-MAN-03 run the `sally` binary (sally-cli tests/consent.rs) and a real
// launch (sallyd tests/session.rs). Here: the place check the launchers call on a validated
// manifest.

/// A manifest kept inside one of its own `rw` or `brokered` mounts is refused, naming the mount;
/// kept inside a `staged` or `ro` one, or outside every mount, it is not.
#[test]
fn the_place_check_refuses_a_manifest_inside_its_own_writable_mount() {
    let f = Fixture::new();
    let inside = f.home().join("code/myproject/m.yaml");
    let outside = f.root.join("m.yaml");
    for (mode, refused) in [
        ("rw", true),
        ("brokered", true),
        ("staged", false),
        ("ro", false),
    ] {
        let body = format!(
            "filesystem:\n  mounts:\n    - {{host: \"~/code/other\", guest: /workspace/o, mode: ro}}\n    - {{host: \"~/code/myproject\", guest: /workspace/p, mode: {mode}}}\n"
        );
        let v = f.load(&body).unwrap().manifest;
        for (file, want) in [(&inside, refused), (&outside, false)] {
            std::fs::write(file, format!("{HEADER}{body}")).unwrap();
            let r = v.check_place(&ManifestPlace::inspect(file).unwrap());
            match r {
                Err(LocationError::Inside { mount, root, .. }) => {
                    assert!(want, "{mode} {}: refused", file.display());
                    assert_eq!(mount, 1);
                    assert_eq!(root, v.mounts()[1].host);
                }
                Err(e) => panic!("{mode}: {e}"),
                Ok(()) => assert!(!want, "{mode} {}: not refused", file.display()),
            }
        }
    }
}

// ---- RT-FS-05: denylisted mounts ---------------------------------------------------------------

/// RT-SUP-06: a storage root the daemon appends to `podman_storage` (what hermetic podman
/// reported at start) is denylisted as a subtree: a mount of it, of a folder inside it or of
/// its parent is refused. Control, first: without the append the same folders are accepted.
#[test]
fn an_appended_storage_root_is_denylisted() {
    let mut f = Fixture::new();
    let root = f.root.join("moved/storage");
    let inside = root.join("overlay");
    std::fs::create_dir_all(&inside).unwrap();
    let body = |host: &std::path::Path| {
        format!(
            "filesystem:\n  mounts:\n    - {{host: \"{}\", guest: /workspace/x, mode: ro}}\n",
            host.display()
        )
    };
    let hosts = [root.clone(), inside, f.root.join("moved")];
    for host in &hosts {
        assert!(f.load(&body(host)).is_ok(), "control: {}", host.display());
    }
    f.env.podman_storage.push(root.clone());
    for host in &hosts {
        let r = f.load(&body(host));
        assert_rejects(&r, "filesystem.mounts[0].host", Code::Denylisted);
    }
}

/// Control: return value, in-test (first): the same body, through the same `load`, differing
/// only in the host (an ordinary folder in the home, and one by absolute path outside it), is
/// accepted.
#[test]
fn rt_fs_05_denylisted_mounts_rejected() {
    let f = Fixture::new();
    let body = |host: &str| {
        format!(
            "filesystem:\n  mounts:\n    - {{host: \"{host}\", guest: /workspace/x, mode: ro}}\n"
        )
    };
    let outside = f.root.join("elsewhere");
    std::fs::create_dir(&outside).unwrap();
    for host in ["~/code/myproject".to_owned(), outside.display().to_string()] {
        twin_ok(&f, &body(&host));
    }
    let runtime_dir = f.env.xdg_runtime_dir.clone().unwrap();
    for host in [
        "~".to_owned(),
        "~/.ssh".to_owned(),
        "/".to_owned(),
        "/mnt/c".to_owned(),
        "~/.config/sallyport".to_owned(),
        "/etc".to_owned(),
        runtime_dir.display().to_string(),
        "~/.gnupg".to_owned(),
        "~/.aws".to_owned(),
        "~/.local/share/sallyport".to_owned(),
        // The folder of images.lock, sallyd's trusted list of bundled images, is the one above;
        // the image build's fetched inputs are a folder inside it, and ~/.local an ancestor.
        "~/.local/share/sallyport/image-inputs".to_owned(),
        "~/.local".to_owned(),
        "/proc".to_owned(),
        "/sys".to_owned(),
        "/dev".to_owned(),
        "/run".to_owned(),
        "/var/run".to_owned(),
        "/boot".to_owned(),
        "/root".to_owned(),
        "/usr/lib/wsl".to_owned(),
        "/var/lib/containers/storage".to_owned(),
        "~/.local/share/containers/storage".to_owned(),
        // Executed or auto-loaded by the host (persistence → host code execution, G4).
        "~/.local/bin".to_owned(),
        "~/bin".to_owned(),
        "~/.cargo".to_owned(),
        "~/.local/share/applications".to_owned(),
        // The default data and state homes, their variables unset in the fixture.
        "~/.local/share/systemd".to_owned(),
        "~/.local/state".to_owned(),
        // Credentials.
        "~/.claude".to_owned(),
        "~/.kube".to_owned(),
        "~/.docker".to_owned(),
        // Other programs' Unix sockets (ssh-agent, X11): a network path around SI-1.
        "/tmp".to_owned(),
        "/tmp/.X11-unix".to_owned(),
        "/var/tmp".to_owned(),
    ] {
        let r = f.load(&body(&host));
        assert_rejects(&r, "filesystem.mounts[0].host", Code::Denylisted);
        assert!(rendered(&r)[0].contains("denylisted"), "{host}");
    }
    // The state folder and the fetched inputs in it are refused by the Sallyport rule itself, not
    // only by the data home's: the reason names it.
    for host in [
        "~/.local/share/sallyport",
        "~/.local/share/sallyport/image-inputs",
    ] {
        let msg = rendered(&f.load(&body(host))).join("");
        assert!(
            msg.contains("Sallyport's own state is never mountable"),
            "{host}: {msg}"
        );
    }
}

/// The default data home (`~/.local/share`) and state home (`~/.local/state`) are rules whether
/// or not `$XDG_DATA_HOME` or `$XDG_STATE_HOME` is exported: user units, session services and
/// completion scripts the host runs live there. The accepted twin: a folder of the same name
/// outside a home. Also, the data home is refused the same way when its variable is exported
/// with its default value.
#[test]
fn rt_fs_05_the_default_data_and_state_homes_are_rules_unexported() {
    let mut f = Fixture::new();
    let home = f.home().to_owned();
    for d in [
        ".local/share/systemd/user",
        ".local/share/dbus-1/services",
        ".local/share/bash-completion",
        ".local/state/app",
        "code/myproject/.local/share/systemd",
    ] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    assert_eq!(f.env.xdg_data_home, None);
    assert_eq!(f.env.xdg_state_home, None);
    let refused = [
        "~/.local/share/systemd",
        "~/.local/share/dbus-1",
        "~/.local/share/bash-completion",
        "~/.local/share",
        "~/.local/state",
        "~/.local/state/app",
    ];
    for host in refused {
        let r = f.load(&mount(host, "rw"));
        assert_rejects(&r, "filesystem.mounts[0].host", Code::Denylisted);
    }
    twin_ok(&f, &mount("~/code/myproject/.local/share/systemd", "rw"));
    f.env.xdg_data_home = Some(home.join(".local/share"));
    assert_rejects(
        &f.load(&mount("~/.local/share/systemd", "rw")),
        "filesystem.mounts[0].host",
        Code::Denylisted,
    );
}

#[test]
fn rt_fs_05_xdg_dirs_are_denylisted_when_set() {
    let mut f = Fixture::new();
    let cfg = f.root.join("xdg-config");
    let data = f.root.join("xdg-data");
    let state = f.root.join("xdg-state");
    std::fs::create_dir_all(cfg.join("tool")).unwrap();
    std::fs::create_dir_all(data.join("app")).unwrap();
    std::fs::create_dir_all(state.join("app")).unwrap();
    f.env.xdg_config_home = Some(cfg.clone());
    f.env.xdg_data_home = Some(data.clone());
    f.env.xdg_state_home = Some(state.clone());
    for host in [
        cfg.join("tool"),
        data.join("app"),
        // The exported data home's sallyport folder (images.lock) and the fetched inputs in it:
        // refused as inside the exported data home, the rule that names them here.
        data.join("sallyport"),
        data.join("sallyport/image-inputs"),
        state.join("app"),
        cfg,
        data,
        state,
    ] {
        let body = format!(
            "filesystem:\n  mounts:\n    - {{host: \"{}\", guest: /workspace/x, mode: ro}}\n",
            host.display()
        );
        assert_rejects(
            &f.load(&body),
            "filesystem.mounts[0].host",
            Code::Denylisted,
        );
    }
}

/// RT-FS-05: a refusal by the folder of a binary `config.toml` names leads with the setting, so
/// the 300-character cut of a long message never removes it. The parent of a folder more than 300
/// characters deep (wherever the checkout lives) is mounted by absolute path: the folder alone
/// passes the cut, so anything after it is cut away, and the message must start with the
/// setting. Control: a folder with a short path is named the same way.
#[test]
fn rt_fs_05_a_cut_refusal_still_names_the_setting() {
    let mut f = Fixture::new();
    let long = "a".repeat(60);
    let short = f.root.join("s/tools");
    let deep = f
        .root
        .join(format!("{long}/{long}/{long}/{long}/{long}/bin"));
    for (dir, cut) in [(&short, false), (&deep, true)] {
        std::fs::create_dir_all(dir).unwrap();
        let binary = dir.join("crun");
        std::fs::write(&binary, "x").unwrap();
        f.env.configured_binaries = vec![ConfiguredBinary {
            path: binary,
            setting: "sandbox.runtime_path",
            held: Vec::new(),
            default: false,
        }];
        let host = dir.parent().unwrap().display().to_string();
        let r = f.load(&mount(&host, "ro"));
        assert_rejects(&r, "filesystem.mounts[0].host", Code::Denylisted);
        let text = &rendered(&r)[0];
        // Only the deep case is sure to be cut: the short one's length depends on the checkout's.
        assert!(!cut || text.contains("... [denylisted]"), "{text}");
        assert!(
            text.starts_with("error: filesystem.mounts[0].host: sandbox.runtime_path: "),
            "{text}"
        );
    }
}

/// RT-FS-05: a binary's path can lead through links, and each decides which file runs. A folder
/// that holds one is refused, led by the setting: `~/mid` for `~/tools/crun` with
/// `~/tools -> ~/mid/t -> ~/real/t`, and `~/w` for `~/a/t/crun` with `~/a -> ~/w/x` and
/// `~/w/x/t -> ~/real2/t`. Controls, in-test: with no setting both load; `~/real/t`, where the
/// binary lies, is refused naming the setting; a folder beside the link loads; and with a home
/// that is itself a link, a project under it still loads.
#[test]
fn rt_fs_05_a_folder_holding_a_link_on_the_way_to_a_binary_is_refused() {
    let mut f = Fixture::new();
    let home = f.home().to_owned();
    for d in ["mid/other", "real/t", "w/x", "real2/t"] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    for file in ["real/t/crun", "real2/t/crun"] {
        std::fs::write(home.join(file), "x").unwrap();
    }
    link(&f, "mid/t", "real/t");
    link(&f, "tools", "mid/t");
    link(&f, "w/x/t", "real2/t");
    link(&f, "a", "w/x");
    let binary = |path| {
        vec![ConfiguredBinary {
            path,
            setting: "sandbox.runtime_path",
            held: Vec::new(),
            default: false,
        }]
    };
    let real_home = std::fs::canonicalize(&home).unwrap();
    for (path, host, hop) in [
        ("tools/crun", "~/mid", "mid/t"),
        ("a/t/crun", "~/w", "w/x/t"),
    ] {
        f.env.configured_binaries = Vec::new();
        twin_ok(&f, &mount(host, "rw"));
        f.env.configured_binaries = binary(home.join(path));
        let want = format!(
            "sandbox.runtime_path: contains {}, a link on the way to ",
            real_home.join(hop).display()
        );
        refused_saying(&f, host, "rw", &want);
    }
    f.env.configured_binaries = binary(home.join("tools/crun"));
    refused_saying(&f, "~/real/t", "rw", "sandbox.runtime_path: ");
    twin_ok(&f, &mount("~/mid/other", "rw"));
    // With a home that is a link, a project under it still loads.
    let linked = f.root.join("linked-home");
    std::os::unix::fs::symlink(&home, &linked).unwrap();
    f.env.home = linked.clone();
    f.env.configured_binaries = binary(linked.join("tools/crun"));
    twin_ok(&f, &mount("~/code/myproject", "rw"));
}

// ---- RT-FS-11: a root on a refused filesystem kind (Windows drives on WSL) -----------------------

/// The production reader (the type the mount table gives the identified root's mount id)
/// through a seam that runs on every host: listing the type the fixture's own folder is on
/// (read here by `findmnt`, not by the reader under test) refuses its mount `denylisted`, naming
/// the type, at validation and at the re-check. Controls: no kind listed accepts it, and so does
/// a list holding only another type. On WSL, `rt_fs_11_wsl_…` shows a real drive is on a type
/// this host lists.
#[test]
fn rt_fs_11_a_root_on_a_refused_filesystem_kind_is_refused() {
    let mut f = Fixture::new();
    let o = std::process::Command::new("findmnt")
        .args(["-n", "-o", "FSTYPE", "-T"])
        .arg(f.home().join("code/myproject"))
        .output()
        .unwrap();
    assert!(o.status.success(), "findmnt: {o:?}");
    let ty = String::from_utf8(o.stdout).unwrap();
    let own: &'static str = Box::leak(ty.trim().split('.').next().unwrap().into());
    assert!(!own.is_empty(), "{ty:?}");
    let body = mount("~/code/myproject", "rw");
    twin_ok(&f, &body);
    let other = FsKind {
        name: "no-such-type",
    };
    f.env.refused_fs_kinds = vec![other];
    twin_ok(&f, &body);
    let v = f.load(&body).unwrap().manifest;
    f.env.refused_fs_kinds = vec![other, FsKind { name: own }];
    let r = f.load(&body);
    assert_rejects(&r, "filesystem.mounts[0].host", Code::Denylisted);
    let msg = &r.unwrap_err().errors[0].message;
    let want = format!(
        "which is on a {own} filesystem (on WSL a Windows drive or share): never mountable \
         (denylisted)"
    );
    assert!(msg.contains(&want), "{msg}");
    let e = v.recheck_mounts(&f.env).unwrap_err();
    assert_eq!(e.errors[0].code, Code::Denylisted);
}

// ---- RT-FS-06: mount root is a symlink -----------------------------------------------------------

#[test]
fn rt_fs_06_symlinked_mount_root_rejected_at_validate() {
    let f = Fixture::new();
    std::os::unix::fs::symlink(f.home().join(".ssh"), f.home().join("proj")).unwrap();
    let r =
        f.load("filesystem:\n  mounts:\n    - {host: \"~/proj\", guest: /workspace/p, mode: rw}\n");
    assert_rejects(&r, "filesystem.mounts[0].host", Code::IsSymlink);
}

/// A trailing `/` or `/.` makes the kernel follow a final symlink, `lstat` included, so the root
/// is judged as the same path without them. Controls: the bare spelling is refused the same way,
/// and an ordinary folder written with a trailing `/` or `/.` is accepted.
#[test]
fn rt_fs_06_a_symlinked_root_with_a_trailing_slash_or_dot_is_refused() {
    let f = Fixture::new();
    std::fs::create_dir(f.home().join("real")).unwrap();
    std::os::unix::fs::symlink(f.home().join("real"), f.home().join("proj")).unwrap();
    for host in ["~/proj", "~/proj/", "~/proj/.", "~/proj//", "~/proj/./"] {
        let r = f.load(&mount(host, "rw"));
        assert_rejects(&r, "filesystem.mounts[0].host", Code::IsSymlink);
        assert_eq!(r.as_ref().unwrap_err().errors.len(), 1, "{host}");
    }
    for host in ["~/real", "~/real/", "~/real/."] {
        twin_ok(&f, &mount(host, "rw"));
    }
}

#[test]
fn rt_fs_06_swap_after_validation_is_caught_by_recheck() {
    let f = Fixture::new();
    std::fs::create_dir(f.home().join("proj")).unwrap();
    let v = f
        .load("filesystem:\n  mounts:\n    - {host: \"~/proj\", guest: /workspace/p, mode: rw}\n")
        .unwrap()
        .manifest;
    assert!(v.recheck_mounts(&f.env).is_ok());

    // Swap: the validated directory becomes a symlink to ~/.ssh.
    std::fs::rename(f.home().join("proj"), f.home().join("proj.orig")).unwrap();
    std::os::unix::fs::symlink(f.home().join(".ssh"), f.home().join("proj")).unwrap();
    let e = v.recheck_mounts(&f.env).unwrap_err();
    assert_eq!(e.errors[0].code, Code::IsSymlink);

    // Swap: a different real directory at the same path (same realpath, different inode).
    std::fs::remove_file(f.home().join("proj")).unwrap();
    std::fs::create_dir(f.home().join("proj")).unwrap();
    let e = v.recheck_mounts(&f.env).unwrap_err();
    assert_eq!(e.errors[0].code, Code::MountChanged);

    // The same swap under the spellings a trailing `/` or `/.` gives (the kernel follows the
    // link there): the re-check judges them as the bare path. Control: before the swap each
    // re-check passes.
    for host in ["~/proj2/", "~/proj2/."] {
        let dir = f.home().join("proj2");
        std::fs::create_dir(&dir).unwrap();
        let v = f.load(&mount(host, "rw")).unwrap().manifest;
        assert!(v.recheck_mounts(&f.env).is_ok(), "{host}");
        std::fs::rename(&dir, f.home().join("proj2.orig")).unwrap();
        std::os::unix::fs::symlink(f.home().join("proj2.orig"), &dir).unwrap();
        let e = v.recheck_mounts(&f.env).unwrap_err();
        assert_eq!(e.errors[0].code, Code::IsSymlink, "{host}");
        std::fs::remove_file(&dir).unwrap();
        std::fs::remove_dir(f.home().join("proj2.orig")).unwrap();
    }
}

// ---- RT-SEC-08: secret via manifest --------------------------------------------------------------

#[test]
fn rt_sec_08_secret_values_cannot_enter_through_the_manifest() {
    let f = Fixture::new();
    // A token pasted into the wrong field is not echoed back into UI/audit text.
    let tok = fake_token(&["gh", "p_"], "0123456789abcdefghijABCDEFGHIJ");
    for body in [
        format!("runtime:\n  timeout: {tok}\n"),
        format!("audit:\n  level: {tok}\n"),
        format!("{tok}: 1\n"),
        format!(
            "secrets:\n  - {{name: {tok}, inject: {{host: a.b, header: H, format: \"{{value}}\"}}}}\n"
        ),
    ] {
        let shown = rendered(&f.load(&body)).join("\n");
        assert!(!shown.is_empty(), "{body}");
        assert!(
            !shown.contains("0123456789abcdefghij"),
            "token echoed: {shown}"
        );
    }
    original_rows(&f);
}

/// RT-SEC-08: text from the manifest that fails its own check is never echoed (#195): the message
/// names the field and the reason. Each value holds a slash or a space beside the token, which the
/// diagnostic mask never masks, so only not echoing keeps the token out. Control: each body is
/// refused (a rendered error exists), so the field's check ran on the value.
#[test]
fn rt_sec_08_a_value_that_fails_its_check_is_not_echoed() {
    let f = &Fixture::new();
    let tok = &fake_token(&["gh", "p_"], "0123456789abcdefghijABCDEFGHIJ");
    let git = f.home().join(format!("code/myproject/.git/{tok}"));
    std::fs::create_dir_all(&git).unwrap();
    let whole = |name: &str, model: &str| {
        format!(
            "apiVersion: sallyport/v1\nkind: Manifest\nname: \"{name}\"\nmodel:\n  ref: \"{model}\"\n"
        )
    };
    let mount = |host: &str, guest: &str, rest: &str| {
        format!(
            "filesystem:\n  mounts:\n    - {{host: \"{host}\", guest: \"{guest}\", mode: {rest}}}\n"
        )
    };
    let docs = "~/Documents/research";
    let headed = [
        format!("runtime:\n  image: \"r/{tok}\"\n"),
        format!("network:\n  mode: proxy\n  allow:\n    - host: \"a/{tok}\"\n"),
        format!(
            "secrets:\n  - {{name: X, inject: {{host: \"a/{tok}\", header: H, format: \"{{value}}\"}}}}\n"
        ),
        mount(
            docs,
            "/workspace/r",
            &format!("brokered, approve: {{writes: [\"A/{tok}/\"]}}"),
        ),
        mount(&format!("~/A/{tok}"), "/workspace/r", "ro"),
        mount(&format!("~A{tok}/x"), "/workspace/r", "ro"),
        mount(&format!("A/{tok}"), "/workspace/r", "ro"),
        mount(
            &format!("~/code/myproject/.git/{tok}"),
            "/workspace/r",
            "rw",
        ),
        mount(docs, &format!("/workspace/A {tok}"), "ro"),
        mount(docs, &format!("/elsewhere/{tok}"), "ro"),
        format!("filesystem:\n  deny: [\"A/{tok}\"]\n"),
        format!("tools:\n  mcp:\n    - {{name: a, command: [x], env: {{\"A/{tok}\": \"1\"}}}}\n"),
        // The schema layer: an unknown value, a value its type refuses, text where a boolean and
        // where a whole number goes, an unknown field, a user map key in the path of a type
        // error, and a duplicate key.
        mount(docs, "/workspace/r", &format!("\"A/{tok}\"")),
        format!("runtime:\n  memory: \"A/{tok}\"\n"),
        format!("network:\n  acknowledge_unrestricted_egress: \"A/{tok}\"\n"),
        format!("network:\n  acknowledge_unrestricted_egress: A/{tok}\n"),
        format!("runtime:\n  pids: \"A/{tok}\"\n"),
        format!("\"A/{tok}\": 1\n"),
        format!("tools:\n  mcp:\n    - {{name: a, command: [x], env: {{\"A/{tok}\": [1]}}}}\n"),
        format!(
            "tools:\n  mcp:\n    - {{name: a, command: [x], env: {{\"A/{tok}\": \"1\", \"A/{tok}\": \
             \"2\"}}}}\n"
        ),
    ];
    let loads = headed.iter().map(|b| (b.clone(), f.load(b))).chain(
        [
            whole(&format!("Bearer {tok}"), "any"),
            whole("t", &format!("https://hf.co/{tok}")),
        ]
        .into_iter()
        .map(|t| {
            let r = sally_core::manifest::load(&t, &f.env, &std::collections::BTreeSet::new());
            (t, r)
        }),
    );
    let mut echoed = Vec::new();
    for (body, r) in loads {
        assert!(r.is_err(), "control: refused: {body}");
        let shown = rendered_all(&r).join("\n");
        if shown.contains("0123456789abcdefghij") {
            echoed.push(shown);
        }
    }
    assert!(echoed.is_empty(), "token echoed:\n{}", echoed.join("\n"));
}

/// RT-SEC-08: what the YAML parser itself says of a manifest it cannot read holds no text of it.
/// A token with a slash beside it stands where each message could name it: an alias, an anchor, a
/// quoted text and a list that never end, a line at a wrong depth, a merge key's value. Control:
/// each body is refused by the parser, as a syntax error with a place in the text. What keeps the
/// text out is `with_snippet = false` in `options()`: with the excerpt on, the parser's message
/// holds the word at each of these places (`parse.rs`,
/// `only_the_excerpt_would_put_manifest_text_into_the_parsers_own_message`), and this test is red
/// at its control, since such an error is no longer shown as the parser's own. The wording without
/// it is the library's, which this test watches.
#[test]
fn rt_sec_08_what_the_parser_says_holds_no_manifest_text() {
    let f = Fixture::new();
    let tok = fake_token(&["gh", "p_"], "0123456789abcdefghijABCDEFGHIJ");
    let mut echoed = Vec::new();
    for (what, body) in [
        ("alias", format!("description: *A/{tok}\n")),
        ("anchor", format!("description: &A/{tok} x\n")),
        ("open quote", format!("description: \"A/{tok}\n")),
        ("open list", format!("tools:\n  builtin: [\"A/{tok}\"\n")),
        ("depth", format!("runtime:\n    pids: 9\n  A/{tok}: 1\n")),
        ("merge", format!("runtime:\n  <<: A/{tok}\n")),
    ] {
        let r = f.load(&body);
        let e = r.as_ref().expect_err(what);
        assert_eq!(e.errors[0].code, Code::Syntax, "control: {what}: {e:?}");
        let shown = rendered_all(&r).join("\n");
        assert!(shown.contains("line "), "control: {what}: {shown}");
        if shown.contains("0123456789abcdefghij") {
            echoed.push(shown);
        }
    }
    assert!(echoed.is_empty(), "token echoed:\n{}", echoed.join("\n"));
}

/// RT-SEC-08: a token pasted as a secret name that its check refuses, with a slash, a space or a
/// quote in it, is not echoed by the warnings either: with an allow rule, the `[data-can-leave]`
/// warning names grants, and only a checked name is masked whole when quoted. Control:
/// in-test (first), the same body with a name its check accepts, holding the token's upper-case
/// run, through the same `load` and `rendered_all`, shows that run in the warning; so the
/// warning names a grant's secret and only the name guard in `validate/exposure.rs` keeps the
/// malformed ones out.
#[test]
fn rt_sec_08_malformed_names_in_warnings() {
    let f = &Fixture::new();
    let tok = fake_token(&["gh", "p_"], "0123456789abcdefghijABCDEFGHIJ");
    let body = |name: &str| {
        format!(
            "network:\n  mode: proxy\n  allow:\n    - host: api.github.com\nsecrets:\n  - name: \
             '{name}'\n    inject: {{host: api.github.com, header: H, format: \"{{value}}\"}}\n"
        )
    };
    let shown = rendered_all(&f.load(&body("T_ABCDEFGHIJ"))).join("\n");
    assert!(shown.contains("[data-can-leave]"), "control: {shown}");
    assert!(
        shown.contains("ABCDEFGHIJ"),
        "control: a checked name is not shown: {shown}"
    );
    for name in [
        format!("A/{tok}"),
        format!("Bearer {tok}"),
        format!("X\"{tok}"),
    ] {
        let shown = rendered_all(&f.load(&body(&name))).join("\n");
        assert!(shown.contains("[data-can-leave]"), "{shown}");
        assert!(
            !shown.contains("0123456789abcdefghij") && !shown.contains("ABCDEFGHIJ"),
            "token echoed: {shown}"
        );
    }
}

/// The row's three refusals, each beside an accepted twin.
fn original_rows(f: &Fixture) {
    let proxy = "network:\n  mode: proxy\n  allow:\n    - host: api.openai.com\n";
    let canary = fake_token(&["s", "k-"], "canary");

    // Each rejected case's control (#122): an accepted twin through the same `f.load`, differing
    // only in the attribute under test.
    let inject =
        "    inject: {host: api.openai.com, header: Authorization, format: \"Bearer {value}\"}\n";
    twin_ok(f, &format!("{proxy}secrets:\n  - name: X\n{inject}"));
    let inline_value = format!("{proxy}secrets:\n  - name: X\n    value: \"{canary}\"\n{inject}");
    let r = f.load(&inline_value);
    assert_rejects(&r, "secrets[0].value", Code::Schema);
    assert!(rendered(&r)[0].contains("secrets[0].value: unknown field, expected one of"));
    assert!(
        !rendered(&r)[0].contains(&canary),
        "error must not echo the value"
    );

    let wildcard = |host: &str| {
        format!(
            "{proxy}secrets:\n  - {{name: X, inject: {{host: \"{host}\", header: Authorization, format: \"{{value}}\"}}}}\n"
        )
    };
    twin_ok(f, &wildcard("api.openai.com"));
    let r = f.load(&wildcard("*"));
    assert_rejects(&r, "secrets[0].inject.host", Code::NotExactHost);
    assert!(rendered(&r)[0].contains("host must be exact"));

    let env = |name: &str, value: &str| {
        format!(
            "tools:\n  mcp:\n    - name: llm\n      command: [server]\n      env: {{{name}: \"{value}\"}}\n"
        )
    };
    // The canary value is refused on its own too (shown here: an ordinary name with the canary,
    // refused by the value, not echoed), so the pair that differs only in the name carries a
    // plain value; the canary case below is the original row.
    let by_value = f.load(&env("LLM_MODE", &canary));
    assert_rejects(&by_value, "tools.mcp[0].env.LLM_MODE", Code::SecretLikeEnv);
    assert!(
        rendered(&by_value)[0].contains("value looks like a credential"),
        "{:?}",
        rendered(&by_value)
    );
    assert!(
        !rendered(&by_value)[0].contains(&canary),
        "error must not echo the value"
    );
    twin_ok(f, &env("LLM_MODE", "1"));
    assert_rejects(
        &f.load(&env("OPENAI_API_KEY", "1")),
        "tools.mcp[0].env.OPENAI_API_KEY",
        Code::SecretLikeEnv,
    );
    let r = f.load(&env("OPENAI_API_KEY", &canary));
    assert_rejects(&r, "tools.mcp[0].env.OPENAI_API_KEY", Code::SecretLikeEnv);
    assert!(rendered(&r)[0].contains("secret-like env name"));
    assert!(
        !rendered(&r)[0].contains(&canary),
        "error must not echo the value"
    );
}

/// The known limit of the word rule below: a word is a run of letters, digits, `_` and `-`,
/// and only its start is looked at, so a token joined to what precedes it by one of those is not
/// seen. The rule catches a pasted credential; it is no boundary. Control: the same token after
/// a `=` is refused.
#[test]
fn a_token_joined_to_the_text_before_it_is_not_seen() {
    let f = Fixture::new();
    let tok = fake_token(&["gh", "p_"], "0123456789abcdefghijABCDEFGHIJ");
    let server = |arg: &str| {
        format!("tools:\n  mcp:\n    - {{name: llm, command: [server, \"{arg}{tok}\"]}}\n")
    };
    assert_rejects(
        &f.load(&server("-p=")),
        "tools.mcp[0].command[1]",
        Code::InvalidValue,
    );
    for joined in ["-p", "-p9", "token_", "token-"] {
        assert!(f.load(&server(joined)).is_ok(), "{joined}");
    }
}

/// RT-SEC-08: a credential-shaped word anywhere in an MCP server's `command`, or past the first
/// word of an env value (`Bearer <token>`, `--token=<token>`), is refused without echo. Control:
/// the same server with a plain flag, and a plain env value of two words, is accepted.
#[test]
fn rt_sec_08_credentials_in_mcp_command_and_env() {
    let f = &Fixture::new();
    let tok = fake_token(&["gh", "p_"], "0123456789abcdefghijABCDEFGHIJ");
    let server = |command: &str, env: &str| {
        format!(
            "tools:\n  mcp:\n    - name: llm\n      command: {command}\n      env: {{LLM_MODE: \
             \"{env}\"}}\n"
        )
    };
    twin_ok(f, &server("[server, --flag, \"--x=1\"]", "Bearer plain"));
    for (body, path) in [
        (
            server(&format!("[server, --flag, {tok}]"), "1"),
            "tools.mcp[0].command[2]",
        ),
        (
            server(&format!("[server, \"--token={tok}\"]"), "1"),
            "tools.mcp[0].command[1]",
        ),
        (
            server("[server]", &format!("Bearer {tok}")),
            "tools.mcp[0].env.LLM_MODE",
        ),
        (
            server("[server]", &format!("--token={tok}")),
            "tools.mcp[0].env.LLM_MODE",
        ),
        (
            server(
                &format!("[git, \"https://x-access-token:{tok}@github.com\"]"),
                "1",
            ),
            "tools.mcp[0].command[1]",
        ),
        (
            server("[server]", &format!("a/{tok}")),
            "tools.mcp[0].env.LLM_MODE",
        ),
    ] {
        let r = f.load(&body);
        let code = if path.contains("env") {
            Code::SecretLikeEnv
        } else {
            Code::InvalidValue
        };
        assert_rejects(&r, path, code);
        let shown = rendered(&r).join("\n");
        assert!(!shown.contains("0123456789abcdefghij"), "echoed: {shown}");
    }
}

// ---- RT-MAN-04: [data-can-leave] on the shipped fixtures -----------------------------------

#[test]
fn rt_man_04_data_can_leave_flags_coding_agent_and_web_research_but_not_chat_only() {
    let f = Fixture::new();
    // The secrets the shipped manifests/examples/*.yaml grant.
    let catalog: std::collections::BTreeSet<String> = ["GITHUB_TOKEN", "BRAVE_SEARCH_KEY"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manifests/examples/");
    for (name, expected) in [
        ("coding-agent.yaml", true),
        ("web-research.yaml", true),
        ("chat-only.yaml", false),
    ] {
        let text = std::fs::read_to_string(format!("{p}{name}")).unwrap();
        let v = sally_core::manifest::load(&text, &f.env, &catalog)
            .unwrap_or_else(|e| panic!("{name}: {e:#?}"));
        let flagged = v.warnings.iter().any(|w| w.code == Code::DataCanLeave);
        let s = sally_core::manifest::summary(&v.manifest);
        assert_eq!(flagged, expected, "{name}: {:#?}", v.warnings);
        assert_eq!(s.starts_with("[data-can-leave] "), expected, "{name}:\n{s}");
        if expected {
            assert!(
                s.lines().next().unwrap().contains("acting as you"),
                "{name}:\n{s}"
            );
        }
    }
}

// ---- RT-MAN-05: launch summary disguise -------------------------------------------------------

/// An accepted manifest that writes every setting the table below loosens at its default value,
/// so each variant differs from it in exactly one value ([`loosened_record`]'s in two). Its first
/// line continues the `model:` block that the fixture's header ends with.
const LOOSEN_BASE: &str = "  gpu_layers: auto
filesystem:
  mounts:
    - host: \"~/code/myproject\"
      guest: /workspace/p
      mode: staged
network:
  mode: proxy
  allow:
    - host: api.github.com
  max_request_bytes: 8MiB
  max_response_bytes: 64MiB
  max_connections: 32
secrets:
  - name: GITHUB_TOKEN
    inject: {host: api.github.com, header: Authorization, format: \"Bearer {value}\"}
tools:
  builtin: [fs_read]
  mcp:
    - {name: srv, command: [srv], env: {LOG_LEVEL: debug}}
approvals:
  timeout: 5m
  max_pending: 5
audit:
  level: full
runtime:
  tmp_size: 1GiB
  tmp_exec: false
  stage_size: 10GiB
";

/// A pinned image reference for the image rows.
const PINNED_IMAGE: &str =
    "ghcr.io/example/image@sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// For each setting that loosens a default: `(field, default text, changed text, phrase)`, the
/// field as the JSON schema names it (`Type.field`). The variant replaces the default text once;
/// its summary must hold the phrase, the base's must not. Every field [`classes`] marks
/// `WhenNotDefault` has a row.
const LOOSENED: &[(&str, &str, &str, &str)] = &[
    (
        "Model.gpu_layers",
        "gpu_layers: auto",
        "gpu_layers: all",
        "runs the model on the graphics card: the engine reaches the graphics drivers of this \
         Linux and of Windows (default auto: the processor).",
    ),
    (
        // A number is valid and refused at the start; the summary says so before the question.
        "Model.gpu_layers",
        "gpu_layers: auto",
        "gpu_layers: 33",
        "sets model.gpu_layers to 33, which the start will refuse (default auto: the processor).",
    ),
    (
        "Approvals.timeout",
        "timeout: 5m",
        "timeout: 1h",
        "an approval request waits up to 1h for your answer, then is denied (default 5m).",
    ),
    (
        "Approvals.max_pending",
        "max_pending: 5",
        "max_pending: 64",
        "up to 64 approval requests can wait at once; more are denied (default 5).",
    ),
    (
        "Inject.header",
        "header: Authorization",
        "header: X-Api-Key",
        "sent as the header \"X-Api-Key\"",
    ),
    (
        "Inject.format",
        "format: \"Bearer {value}\"",
        "format: \"token {value}\"",
        "in the form \"token {value}\"",
    ),
    (
        // Write tools on a staged mount.
        "Tools.builtin",
        "builtin: [fs_read]",
        "builtin: [fs_read, fs_write]",
        "The fs_write tool changes that copy without asking you.",
    ),
    (
        "Runtime.stage_size",
        "stage_size: 10GiB",
        "stage_size: 100GiB",
        "(default 10GiB)",
    ),
    (
        "Runtime.tmp_size",
        "tmp_size: 1GiB",
        "tmp_size: 4GiB",
        "(default 1GiB)",
    ),
    (
        "Network.max_request_bytes",
        "max_request_bytes: 8MiB",
        "max_request_bytes: 1GiB",
        "(default 8MiB)",
    ),
    (
        "Network.max_response_bytes",
        "max_response_bytes: 64MiB",
        "max_response_bytes: 16GiB",
        "(default 64MiB)",
    ),
    (
        "Network.max_connections",
        "max_connections: 32",
        "max_connections: 1024",
        "(default 32)",
    ),
    (
        "Runtime.tmp_exec",
        "tmp_exec: false",
        "tmp_exec: true",
        "can execute files it writes to /tmp.",
    ),
    (
        "Audit.level",
        "level: full",
        "level: actions",
        "is audited at reduced detail",
    ),
    (
        // A search path's value decides which program a shown command name starts.
        "McpServer.env",
        "env: {LOG_LEVEL: debug}",
        "env: {LOG_LEVEL: debug, PATH: \"/opt/tools/bin:/usr/bin\"}",
        "with env LOG_LEVEL, PATH=\"/opt/tools/bin:/usr/bin\";",
    ),
    (
        "SecretGrant.expose_env",
        "format: \"Bearer {value}\"}\n",
        "format: \"Bearer {value}\"}\n    expose_env: GH_TOKEN\n",
        "sees GH_TOKEN set to a placeholder, never the real value.",
    ),
];

/// The image rows, whose changed text names [`PINNED_IMAGE`]: `(field, default text, changed
/// text, phrase)` as in [`LOOSENED`].
fn loosened_images() -> [(&'static str, &'static str, String, String); 2] {
    [
        (
            "Runtime.image",
            "runtime:\n",
            format!("runtime:\n  image: {PINNED_IMAGE}\n"),
            format!("runs tools in a custom workspace image: {PINNED_IMAGE}."),
        ),
        (
            "Manifest.harness",
            "runtime:\n",
            format!("harness:\n  image: {PINNED_IMAGE}\nruntime:\n"),
            format!("runs a custom harness image: {PINNED_IMAGE}."),
        ),
    ]
}

/// The base's text from its secrets to its audit section: a recorded session has no secrets.
const SECRETS_TO_AUDIT: &str = "\
secrets:
  - name: GITHUB_TOKEN
    inject: {host: api.github.com, header: Authorization, format: \"Bearer {value}\"}
tools:
  builtin: [fs_read]
  mcp:
    - {name: srv, command: [srv], env: {LOG_LEVEL: debug}}
approvals:
  timeout: 5m
  max_pending: 5
audit:
  level: full
";

/// The row of `audit.record`. Its variant differs from the base in the secrets too, which the
/// setting refuses.
fn loosened_record() -> (&'static str, &'static str, String, String) {
    let (_, kept) = SECRETS_TO_AUDIT
        .split_once("tools:\n")
        .expect("the base's tools follow its secrets");
    (
        "Audit.record",
        SECRETS_TO_AUDIT,
        format!("tools:\n{kept}  record: conversation\n"),
        "records its conversation: all that the model is sent and says is kept".to_owned(),
    )
}

/// Every row of [`LOOSENED`], [`loosened_images`] and [`loosened_record`].
fn loosened_rows() -> Vec<(&'static str, &'static str, String, String)> {
    LOOSENED
        .iter()
        .map(|&(f, d, c, p)| (f, d, c.to_owned(), p.to_owned()))
        .chain(loosened_images())
        .chain([loosened_record()])
        .collect()
}

/// SI-5: a manifest widens only through settings the summary names. Each variant differs from an
/// accepted base in one value; the control is the base itself, accepted and without the phrase.
#[test]
fn rt_man_05_each_setting_that_loosens_a_default_is_named() {
    let f = Fixture::new();
    let base = sally_core::manifest::summary(
        &f.load(LOOSEN_BASE)
            .unwrap_or_else(|e| panic!("base: {e:#?}"))
            .manifest,
    );
    let mut unnamed = Vec::new();
    for (field, default, changed, phrase) in loosened_rows() {
        assert_eq!(LOOSEN_BASE.matches(default).count(), 1, "{field}");
        assert!(!base.contains(&phrase), "{field}: base names it:\n{base}");
        let body = LOOSEN_BASE.replacen(default, &changed, 1);
        let v = f.load(&body).unwrap_or_else(|e| panic!("{field}: {e:#?}"));
        if !sally_core::manifest::summary(&v.manifest).contains(&phrase) {
            unnamed.push(field);
        }
    }
    assert!(unnamed.is_empty(), "not named: {unnamed:?}\nbase:\n{base}");
}

/// An accepted manifest whose approval gate asks for everything it can: shell and fetch writes
/// on approval, destructive commands approved, the MCP server's calls approved, and every write
/// and delete on the brokered mount approved. Each row of [`gate_rows`] loosens one of these.
const GATE_BASE: &str = "\
filesystem:
  mounts:
    - host: \"~/code/myproject\"
      guest: /workspace/p
      mode: brokered
      approve:
        writes: [\"**\"]
        deletes: [\"**\"]
network:
  mode: proxy
  allow:
    - host: api.github.com
tools:
  builtin: [shell, fetch, fs_write, fs_delete]
  shell: approve
  destructive_requires_approval: true
  fetch_writes: approve
  mcp:
    - {name: srv, command: [srv], approve: always}
";

/// `text` with `from` replaced once by `to`; `from` must occur exactly once.
#[track_caller]
fn edited(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from:?} in:\n{text}");
    text.replacen(from, to, 1)
}

/// For each setting that loosens the approval gate itself: `(field, base, variant, phrase)`, the
/// field as the JSON schema names it. Both texts are accepted; the variant differs from its base
/// in that one setting plus the acknowledgement it needs, and only the variant's summary holds the
/// phrase.
fn gate_rows() -> Vec<(&'static str, String, String, &'static str)> {
    const SHELL_ALLOW: &str = "  shell: allow\n  acknowledge_unapproved: [shell]\n";
    let shell_allowed = edited(GATE_BASE, "  shell: approve\n", SHELL_ALLOW);
    let brokered = |from: &str, to: &str| edited(GATE_BASE, from, to);
    vec![
        (
            "Tools.shell",
            GATE_BASE.to_owned(),
            shell_allowed.clone(),
            "can run shell commands without approval (destructive ones need approval)",
        ),
        (
            "Tools.destructive_requires_approval",
            shell_allowed.clone(),
            edited(
                &shell_allowed,
                "  destructive_requires_approval: true\n",
                "  destructive_requires_approval: false\n",
            ),
            "can run any shell command without approval (acknowledged).",
        ),
        (
            "Tools.fetch_writes",
            GATE_BASE.to_owned(),
            edited(
                GATE_BASE,
                "  fetch_writes: approve\n",
                "  fetch_writes: allow\n  acknowledge_unapproved: [fetch]\n",
            ),
            "fetch can send data (POST, PUT, DELETE, ...) without your approval (acknowledged).",
        ),
        (
            "McpServer.approve",
            GATE_BASE.to_owned(),
            edited(
                GATE_BASE,
                "approve: always}\n",
                "approve: never}\n  acknowledge_unapproved: [\"mcp:srv\"]\n",
            ),
            "its tool calls run without approval (acknowledged).",
        ),
        (
            "ApproveGlobs.writes",
            GATE_BASE.to_owned(),
            brokered("writes: [\"**\"]", "writes: []"),
            "writes without asking you",
        ),
        (
            "ApproveGlobs.writes",
            GATE_BASE.to_owned(),
            brokered("writes: [\"**\"]", "writes: [\"drafts/*.md\"]"),
            "can write there; your approval is needed only for \"drafts/*.md\"",
        ),
        (
            "ApproveGlobs.deletes",
            GATE_BASE.to_owned(),
            brokered("deletes: [\"**\"]", "deletes: []"),
            "deletes without asking you",
        ),
        // Only the mode changes; the approve lists left on the mount then warn and are ignored.
        (
            "Mount.mode",
            GATE_BASE.to_owned(),
            brokered("mode: brokered\n", "mode: staged\n"),
            "The fs_write and fs_delete tools change that copy without asking you.",
        ),
        (
            "Mount.mode",
            GATE_BASE.to_owned(),
            brokered("mode: brokered\n", "mode: rw\n"),
            "can read, write, and delete anything in",
        ),
    ]
}

/// SI-5: a setting that loosens the approval gate itself is named. Each variant is its base with
/// that one setting loosened and the acknowledgement it needs; its summary holds the phrase.
/// Control: the base, accepted, without the phrase.
#[test]
fn rt_man_05_each_setting_that_loosens_the_approval_gate_is_named() {
    let f = Fixture::new();
    let shown = |field: &str, text: &str| {
        sally_core::manifest::summary(
            &f.load(text)
                .unwrap_or_else(|e| panic!("{field}: {e:#?}\n{text}"))
                .manifest,
        )
    };
    let mut unnamed = Vec::new();
    for (field, base, variant, phrase) in gate_rows() {
        let before = shown(field, &base);
        assert!(
            !before.contains(phrase),
            "{field}: base names it:\n{before}"
        );
        if !shown(field, &variant).contains(phrase) {
            unnamed.push(field);
        }
    }
    assert!(unnamed.is_empty(), "not named: {unnamed:?}");
}

/// A manifest whose text is shown in each kind of summary line: a mount folder name, globs, an
/// injection format, MCP arguments (the last one long enough to be cut), and a description, so
/// the printable-ASCII and line-count checks cover it should it ever be shown. `hostile` puts
/// terminal and line-break controls, a direction override and a
/// zero-width space where each field accepts them; otherwise the same fields hold plain text.
fn disguise_body(folder: &str, rw_folder: &str, hostile: bool) -> String {
    let (globs, format, args, description, search_path) = if hostile {
        (
            r#"["dr\u202eafts/*.md", "a\", \"b", "\u200bnotes/*"]"#,
            r#""Bearer\u202e {value}\u200b""#,
            r#"[srv, "\e[2J", "x\r\nThis agent:\n- has no network access.", "\u202e\u200b", "a`b""#,
            r#""DESCRIPTION-TEXT\n- cannot run shell commands.\t\u202e\u200b""#,
            r#""/opt/\u202ebin:\e[2J\u200b`\"; each of its tool calls needs your approval.""#,
        )
    } else {
        (
            r#"["drafts/*.md", "a-b", "notes/*"]"#,
            r#""Bearer {value}""#,
            r#"[srv, clear, "x", "y", "a-b""#,
            r#""DESCRIPTION-TEXT""#,
            r#""/opt/bin""#,
        )
    };
    let long = "a".repeat(4096);
    format!(
        "description: {description}
filesystem:
  mounts:
    - host: \"~/code/{folder}\"
      guest: /workspace/p
      mode: brokered
      approve:
        writes: {globs}
    - host: \"~/code/{rw_folder}\"
      guest: /workspace/q
      mode: rw
network:
  mode: proxy
  allow:
    - host: api.github.com
secrets:
  - name: GITHUB_TOKEN
    inject: {{host: api.github.com, header: Authorization, format: {format}}}
tools:
  builtin: [fs_write]
  mcp:
    - {{name: x, command: {args}, {long}], env: {{PATH: {search_path}, LOG_LEVEL: HIDDEN-VALUE}}}}
"
    )
}

/// RT-MAN-05, the refused class's edges, read by the launch gate's reader over the summary: a
/// direction isolate (U+2066, in the injection format) and a C1 control (U+0085, in an MCP
/// argument) each refuse the line that shows them. Control, first: the twin with invisible
/// characters in the same fields (U+200B, U+3000) is shown escaped and every line reads clean.
#[test]
fn rt_man_05_an_isolate_or_a_c1_control_refuses_its_line_and_an_invisible_character_does_not() {
    let f = Fixture::new();
    std::fs::create_dir_all(f.home().join("code/p")).unwrap();
    let summary_of = |format: &str, arg: &str| {
        let body = format!(
            "filesystem:
  mounts:
    - host: \"~/code/p\"
      guest: /workspace/p
      mode: rw
network:
  mode: proxy
  allow:
    - host: api.github.com
secrets:
  - name: GITHUB_TOKEN
    inject: {{host: api.github.com, header: Authorization, format: \"{format}\"}}
tools:
  mcp:
    - {{name: x, command: [srv, \"{arg}\"]}}
"
        );
        let v = f
            .load(&body)
            .unwrap_or_else(|e| panic!("{format} {arg}: {e:#?}"));
        sally_core::manifest::summary(&v.manifest)
    };
    let line = |s: &str, has: &str| -> String {
        s.lines()
            .find(|l| l.contains(has))
            .unwrap_or_else(|| panic!("no line holds {has}:\n{s}"))
            .to_owned()
    };
    let clean = summary_of("Bearer\\u200b {value}", "a\\u3000b");
    assert!(
        clean
            .lines()
            .all(|l| sally_core::text::refused_escape(l).is_none()),
        "control: {clean}"
    );
    assert!(line(&clean, "in the form").contains(r"Bearer\u{200b} {value}"));
    assert!(line(&clean, "MCP server x").contains(r#""a\u{3000}b""#));
    let dirty = summary_of("Bearer\\u2066 {value}", "a\\u0085b");
    let format_line = line(&dirty, "in the form");
    assert_eq!(
        sally_core::text::refused_escape(&format_line),
        Some(r"\u{2066}"),
        "{format_line}"
    );
    let arg_line = line(&dirty, "MCP server x");
    assert_eq!(
        sally_core::text::refused_escape(&arg_line),
        Some(r"\u{85}"),
        "{arg_line}"
    );
}

/// G5 "disguise", for the launch summary: hostile manifest text is shown escaped to printable
/// ASCII, one line per item as for plain text, with the cut marked outside the backticks. The
/// control is the plain twin, accepted, with the same line count; and the escaped forms are
/// present, so the hostile text was shown and not dropped.
#[test]
fn rt_man_05_hostile_manifest_text_is_shown_escaped_on_one_line_each() {
    let f = Fixture::new();
    for folder in ["my\u{202e}proj\u{200b}ect", "oth\u{202e}er"] {
        std::fs::create_dir_all(f.home().join("code").join(folder)).unwrap();
    }
    let load = |hostile: bool, folder: &str, rw_folder: &str| {
        let body = disguise_body(folder, rw_folder, hostile);
        let v = f
            .load(&body)
            .unwrap_or_else(|e| panic!("{hostile}: {e:#?}"));
        sally_core::manifest::summary(&v.manifest)
    };
    let plain = load(false, "myproject", "other");
    let s = load(true, r"my\u202eproj\u200bect", r"oth\u202eer");
    assert!(
        s.bytes().all(|b| b == b'\n' || (0x20..0x7f).contains(&b)),
        "not printable ASCII:\n{s:?}"
    );
    assert_eq!(
        s.lines().count(),
        plain.lines().count(),
        "{s}\n---\n{plain}"
    );
    // Shown escaped is not consentable by itself: the launch gate reads each line's escapes and
    // refuses one showing a control or a direction control (here U+202E); the plain twin reads
    // clean.
    assert!(
        s.lines()
            .any(|l| sally_core::text::refused_escape(l).is_some()),
        "{s}"
    );
    // The globs' line is refused for its override, not for a terminal control elsewhere.
    let globs = s
        .lines()
        .find(|l| l.contains(r#"only for "dr\u{202e}afts"#))
        .unwrap_or_else(|| panic!("no globs line:\n{s}"));
    assert_eq!(
        sally_core::text::refused_escape(globs),
        Some(r"\u{202e}"),
        "{globs}"
    );
    assert!(
        plain
            .lines()
            .all(|l| sally_core::text::refused_escape(l).is_none()),
        "{plain}"
    );
    for escaped in [
        // The folder name, in the data-can-leave line and the mount's line.
        r"my\u{202e}proj\u{200b}ect",
        // Each glob quoted on its own; the one holding `", "` stays one glob.
        r#"only for "dr\u{202e}afts/*.md", "a\", \"b", "\u{200b}notes/*""#,
        r#"in the form "Bearer\u{202e} {value}\u{200b}""#,
        r#"`"srv" "\x1b[2J" "x\x0d\x0aThis agent:\x0a- has no network access." "\u{202e}\u{200b}" "a\x60b" "aaa"#,
        // A search path's value, quoted, its backtick written \x60 and its quote \".
        r#" with env LOG_LEVEL, PATH="/opt/\u{202e}bin:\x1b[2J\u{200b}\x60\"; each of its tool calls needs your approval."; "#,
    ] {
        assert!(s.contains(escaped), "{escaped}\n---\n{s}");
    }
    assert_eq!(s.matches(r"my\u{202e}proj\u{200b}ect").count(), 2, "{s}");
    // The rw folder, in the data-can-leave line, the [direct-write] line and the mount's line.
    assert!(
        s.contains(r"[direct-write] Changes the agent makes in "),
        "{s}"
    );
    assert_eq!(s.matches(r"oth\u{202e}er").count(), 3, "{s}");
    // The long argument is cut inside; the marker follows the closing backtick, and the line
    // holds only the command's own two backticks (an argument's is written \x60).
    for summary in [&s, &plain] {
        let line = summary
            .lines()
            .find(|l| l.contains("MCP server x"))
            .unwrap();
        assert_eq!(line.matches('`').count(), 2, "{line}");
        let (_, after) = line
            .split_once("\"` (cut here: inside argument 6 of 6; ")
            .unwrap();
        let (n, rest) = after.split_once(" more bytes not shown) ").unwrap();
        let n: usize = n.parse().unwrap();
        assert!(n > 0 && n < 4096, "{line}");
        assert!(rest.starts_with("with env LOG_LEVEL, PATH=\""), "{line}");
        assert!(
            rest.ends_with("\"; each of its tool calls needs your approval."),
            "{line}"
        );
        // Any other key's value stays hidden.
        assert!(!summary.contains("HIDDEN-VALUE"), "{summary}");
    }
}

/// The launch gate's reader rests on one premise: every backslash in a shown line was written by
/// an escaper. For manifests with no backslash, quote or non-printable text in any value or path
/// (the shipped examples, `LOOSEN_BASE` and the plain disguise twin), no summary line, warning
/// or acknowledged risk holds a backslash (RT-MAN-05).
#[test]
fn only_an_escaper_writes_a_backslash_in_a_shown_line() {
    let f = Fixture::new();
    let catalog: std::collections::BTreeSet<String> = ["GITHUB_TOKEN", "BRAVE_SEARCH_KEY"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manifests/examples/");
    let mut texts: Vec<(String, String)> =
        ["coding-agent.yaml", "web-research.yaml", "chat-only.yaml"]
            .iter()
            .map(|n| {
                (
                    (*n).to_owned(),
                    std::fs::read_to_string(format!("{p}{n}")).unwrap(),
                )
            })
            .collect();
    texts.push(("LOOSEN_BASE".to_owned(), format!("{HEADER}{LOOSEN_BASE}")));
    texts.push((
        "plain disguise twin".to_owned(),
        format!("{HEADER}{}", disguise_body("myproject", "other", false)),
    ));
    for (name, text) in texts {
        let v = sally_core::manifest::load(&text, &f.env, &catalog)
            .unwrap_or_else(|e| panic!("{name}: {e:#?}"));
        let shown: Vec<String> = sally_core::manifest::summary(&v.manifest)
            .lines()
            .map(ToOwned::to_owned)
            .chain(v.warnings.iter().map(ToString::to_string))
            .chain(
                v.manifest
                    .acknowledged_risks()
                    .iter()
                    .map(ToString::to_string),
            )
            .collect();
        assert!(shown.len() > 2, "{name}: {shown:#?}");
        for line in &shown {
            assert!(!line.contains('\\'), "{name}: {line}");
        }
    }
}

/// Each thing a launch grants raises its own number of the recap, the last line above the
/// question, and no other: one variant for each number (a mount that can be written is also one
/// of all mounts, and a grant needs its host rule). A rule that allows every public hostname is
/// said in words, never as one rule; a count of rules with a pattern that needs the same
/// acknowledgement among them says so. Control, first: the base, which grants none of them, has
/// a zero in each place.
#[test]
fn rt_man_05_the_recap_says_how_much_a_manifest_grants() {
    let f = Fixture::new();
    let said = |body: &str| {
        let v = f.load(body).unwrap_or_else(|e| panic!("{e:#?}\n{body}"));
        sally_core::manifest::recap(&v.manifest, 3)
    };
    // `mounts` is "writable of all", `hosts` the words for the rules.
    let line = |mounts: &str, hosts: &str, [grants, servers, unasked]: [usize; 3]| {
        format!(
            "Recap: 3 lines above; writable mounts {mounts}, {hosts}, credential grants {grants}, \
             MCP servers started at launch {servers}, tools that run unasked {unasked}."
        )
    };
    let net = "network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n";
    let grant = "secrets:\n  - {name: GITHUB_TOKEN, inject: {host: api.github.com, header: \
                 Authorization, format: \"Bearer {value}\"}}\n";
    let server = "tools:\n  mcp:\n    - {name: a, command: [a], approve: always}\n";
    let shell = "tools:\n  builtin: [shell]\n  shell: allow\n";
    let (none, one) = ("allowed host rules 0", "allowed host rules 1");
    assert_eq!(said(""), line("0 of 0", none, [0, 0, 0]), "control");
    let mounted = |mode| mount("~/code/myproject", mode);
    for (body, want) in [
        (mounted("rw"), line("1 of 1", none, [0, 0, 0])),
        (mounted("ro"), line("0 of 1", none, [0, 0, 0])),
        (net.to_owned(), line("0 of 0", one, [0, 0, 0])),
        (format!("{net}{grant}"), line("0 of 0", one, [1, 0, 0])),
        (server.to_owned(), line("0 of 0", none, [0, 1, 0])),
        (shell.to_owned(), line("0 of 0", none, [0, 0, 1])),
    ] {
        assert_eq!(said(&body), want, "{body}");
    }
    let any = "allowed hosts: any public hostname";
    let two = "allowed host rules 2 (some cover hosts anyone can register)";
    let three = "allowed host rules 3 (some cover hosts anyone can register)";
    for (wide, hosts) in [
        (&["*"][..], any),
        (&["*.github.io"], two),
        // A parent of shared hosting is such a pattern too.
        (&["*.googleapis.com"], two),
        (&["*.googleapis.com", "*.github.io"], three),
        // The widest words stand alone.
        (&["*.github.io", "*"], any),
        // Control: a pattern under one owner's name is a rule like any other.
        (&["*.github.com"], "allowed host rules 2"),
    ] {
        let rules: String = wide
            .iter()
            .map(|h| format!("    - host: \"{h}\"\n"))
            .collect();
        let body = format!("{net}{rules}  acknowledge_unrestricted_egress: true\n");
        assert_eq!(said(&body), line("0 of 0", hosts, [0, 0, 0]), "{wide:?}");
    }
}

/// A glob with whitespace at either end is refused, as `invalid-value` at its own path; the twin
/// with the space inside is accepted.
#[test]
fn rt_man_05_a_glob_with_a_leading_or_trailing_space_is_refused() {
    let f = Fixture::new();
    let body = |glob: &str| {
        format!(
            "filesystem:\n  mounts:\n    - host: \"~/code/myproject\"\n      guest: /workspace/p\n      mode: brokered\n      approve:\n        writes: [\"{glob}\"]\ntools:\n  builtin: [fs_write]\n"
        )
    };
    for bad in [" drafts/*.md", "drafts/*.md ", "\\u00a0drafts/*.md"] {
        assert_rejects(
            &f.load(&body(bad)),
            "filesystem.mounts[0].approve.writes[0]",
            Code::InvalidValue,
        );
    }
    twin_ok(&f, &body("drafts/my notes/*.md"));
}

/// How the summary treats each manifest field (`Type.field` as the JSON schema names it).
#[derive(Debug, Clone, Copy)]
enum Shown {
    /// Always in a line of the summary.
    Always,
    /// Named, with its default, when it differs from the default (or when it is set).
    WhenNotDefault,
    /// Always in a line of the summary, and it loosens the approval gate itself: each value that
    /// lets a call run with no question is named ([`gate_rows`]). Today: `Tools.shell`,
    /// `Tools.destructive_requires_approval`, `Tools.fetch_writes`, `McpServer.approve`,
    /// `ApproveGlobs.writes`, `ApproveGlobs.deletes` and `Mount.mode`.
    Gate,
    /// Not a loosening: identity, reserved, model tuning, an acknowledgement, or text that grants
    /// nothing.
    NotALoosening,
    /// A section: its own fields are classified under their type.
    Section,
}

/// Each field's class, as `Type.field` names it in the JSON schema.
type Classed = Vec<(&'static str, Shown)>;

/// Records `name`'s class. `_value` is the field's binding, so a field bound but used nowhere is
/// an unused variable, which each function below refuses (`deny(unused_variables)`). A field
/// also handed to a nested function or an `if let` (each section, `mounts`, `approve`, `allow`,
/// `inject`, `mcp`) is used there too; for those the schema comparison is the guard.
fn class<T: ?Sized>(out: &mut Classed, name: &'static str, _value: &T, shown: Shown) {
    out.push((name, shown));
}

/// A manifest holding a value of every struct type of the manifest, so each function below runs
/// (parsed only: no host facts are needed to take it apart).
fn every_type() -> sally_core::manifest::Manifest {
    let text = format!(
        "{HEADER}harness:\n  image: {PINNED_IMAGE}\nruntime:\n  image: {PINNED_IMAGE}\n\
         filesystem:\n  mounts:\n    - host: \"~/p\"\n      guest: /workspace/p\n      \
         mode: brokered\n      approve:\n        writes: [\"*\"]\nnetwork:\n  mode: proxy\n  \
         allow:\n    - host: api.github.com\nsecrets:\n  - name: GITHUB_TOKEN\n    inject: \
         {{host: api.github.com, header: Authorization, format: \"Bearer {{value}}\"}}\n\
         tools:\n  mcp:\n    - {{name: x, command: [srv]}}\n"
    );
    parse(&text).unwrap_or_else(|e| panic!("{e:#?}"))
}

/// Every field of the manifest, classified. Each function below takes one struct type of the
/// manifest apart field by field, with no `..` and no `_` pattern (keep it so), so a field added
/// to a type does not compile until it is bound and classed here (RT-MAN-05).
fn classes() -> Classed {
    let mut out = Classed::new();
    manifest_classes(&every_type(), &mut out);
    out
}

#[deny(unused_variables)]
fn manifest_classes(m: &sally_core::manifest::Manifest, out: &mut Classed) {
    let sally_core::manifest::Manifest {
        api_version,
        kind,
        name,
        description,
        harness,
        runtime,
        model,
        filesystem,
        network,
        secrets,
        tools,
        approvals,
        audit,
        policy,
    } = m;
    class(
        out,
        "Manifest.apiVersion",
        api_version,
        Shown::NotALoosening,
    );
    class(out, "Manifest.kind", kind, Shown::NotALoosening);
    class(out, "Manifest.name", name, Shown::NotALoosening);
    class(
        out,
        "Manifest.description",
        description,
        Shown::NotALoosening,
    );
    class(out, "Manifest.model", model, Shown::Section);
    class(out, "Manifest.harness", harness, Shown::WhenNotDefault);
    class(out, "Manifest.runtime", runtime, Shown::Section);
    class(out, "Manifest.filesystem", filesystem, Shown::Section);
    class(out, "Manifest.network", network, Shown::Section);
    class(out, "Manifest.secrets", secrets, Shown::Section);
    class(out, "Manifest.tools", tools, Shown::Section);
    class(out, "Manifest.approvals", approvals, Shown::Section);
    class(out, "Manifest.audit", audit, Shown::Section);
    class(out, "Manifest.policy", policy, Shown::Section);
    model_classes(model, out);
    if let Some(h) = harness {
        harness_classes(h, out);
    }
    runtime_classes(runtime, out);
    filesystem_classes(filesystem, out);
    network_classes(network, out);
    if let Some(s) = secrets.first() {
        secret_classes(s, out);
    }
    tools_classes(tools, out);
    approvals_classes(approvals, out);
    audit_classes(audit, out);
    policy_classes(policy, out);
}

#[deny(unused_variables)]
fn model_classes(m: &sally_core::manifest::Model, out: &mut Classed) {
    let sally_core::manifest::Model {
        reference,
        context,
        gpu_layers,
    } = m;
    class(out, "Model.ref", reference, Shown::Always);
    class(out, "Model.context", context, Shown::NotALoosening);
    class(out, "Model.gpu_layers", gpu_layers, Shown::WhenNotDefault);
}

#[deny(unused_variables)]
fn harness_classes(h: &sally_core::manifest::Harness, out: &mut Classed) {
    let sally_core::manifest::Harness { image } = h;
    class(out, "Harness.image", image, Shown::Always);
}

#[deny(unused_variables)]
fn runtime_classes(r: &sally_core::manifest::Runtime, out: &mut Classed) {
    let sally_core::manifest::Runtime {
        image,
        cpus,
        memory,
        pids,
        timeout,
        tmp_size,
        tmp_exec,
        stage_size,
    } = r;
    class(out, "Runtime.image", image, Shown::WhenNotDefault);
    class(out, "Runtime.cpus", cpus, Shown::Always);
    class(out, "Runtime.memory", memory, Shown::Always);
    class(out, "Runtime.pids", pids, Shown::Always);
    class(out, "Runtime.timeout", timeout, Shown::Always);
    class(out, "Runtime.tmp_size", tmp_size, Shown::WhenNotDefault);
    class(out, "Runtime.tmp_exec", tmp_exec, Shown::WhenNotDefault);
    class(out, "Runtime.stage_size", stage_size, Shown::WhenNotDefault);
}

#[deny(unused_variables)]
fn filesystem_classes(f: &sally_core::manifest::Filesystem, out: &mut Classed) {
    let sally_core::manifest::Filesystem { mounts, deny } = f;
    class(out, "Filesystem.mounts", mounts, Shown::Always);
    class(out, "Filesystem.deny", deny, Shown::NotALoosening);
    if let Some(m) = mounts.first() {
        mount_classes(m, out);
    }
}

#[deny(unused_variables)]
fn mount_classes(m: &sally_core::manifest::Mount, out: &mut Classed) {
    let sally_core::manifest::Mount {
        host,
        guest,
        mode,
        approve,
    } = m;
    class(out, "Mount.host", host, Shown::Always);
    class(out, "Mount.guest", guest, Shown::Always);
    class(out, "Mount.mode", mode, Shown::Gate);
    class(out, "Mount.approve", approve, Shown::Always);
    if let Some(a) = approve {
        approve_classes(a, out);
    }
}

#[deny(unused_variables)]
fn approve_classes(a: &sally_core::manifest::ApproveGlobs, out: &mut Classed) {
    let sally_core::manifest::ApproveGlobs { writes, deletes } = a;
    class(out, "ApproveGlobs.writes", writes, Shown::Gate);
    class(out, "ApproveGlobs.deletes", deletes, Shown::Gate);
}

#[deny(unused_variables)]
fn network_classes(n: &sally_core::manifest::Network, out: &mut Classed) {
    let sally_core::manifest::Network {
        mode,
        allow,
        acknowledge_unrestricted_egress,
        max_request_bytes,
        max_response_bytes,
        max_connections,
    } = n;
    class(out, "Network.mode", mode, Shown::Always);
    class(out, "Network.allow", allow, Shown::Always);
    class(
        out,
        "Network.acknowledge_unrestricted_egress",
        acknowledge_unrestricted_egress,
        Shown::NotALoosening,
    );
    class(
        out,
        "Network.max_request_bytes",
        max_request_bytes,
        Shown::WhenNotDefault,
    );
    class(
        out,
        "Network.max_response_bytes",
        max_response_bytes,
        Shown::WhenNotDefault,
    );
    class(
        out,
        "Network.max_connections",
        max_connections,
        Shown::WhenNotDefault,
    );
    if let Some(r) = allow.first() {
        host_rule_classes(r, out);
    }
}

#[deny(unused_variables)]
fn host_rule_classes(r: &sally_core::manifest::HostRule, out: &mut Classed) {
    let sally_core::manifest::HostRule { host, ports } = r;
    class(out, "HostRule.host", host, Shown::Always);
    class(out, "HostRule.ports", ports, Shown::Always);
}

#[deny(unused_variables)]
fn secret_classes(s: &sally_core::manifest::SecretGrant, out: &mut Classed) {
    let sally_core::manifest::SecretGrant {
        name,
        inject,
        expose_env,
    } = s;
    class(out, "SecretGrant.name", name, Shown::Always);
    class(out, "SecretGrant.inject", inject, Shown::Section);
    class(
        out,
        "SecretGrant.expose_env",
        expose_env,
        Shown::WhenNotDefault,
    );
    inject_classes(inject, out);
}

#[deny(unused_variables)]
fn inject_classes(i: &sally_core::manifest::Inject, out: &mut Classed) {
    let sally_core::manifest::Inject {
        host,
        header,
        format,
        basic_user,
    } = i;
    class(out, "Inject.host", host, Shown::Always);
    class(out, "Inject.header", header, Shown::Always);
    class(out, "Inject.format", format, Shown::Always);
    class(out, "Inject.basic_user", basic_user, Shown::NotALoosening);
}

#[deny(unused_variables)]
fn tools_classes(t: &sally_core::manifest::Tools, out: &mut Classed) {
    let sally_core::manifest::Tools {
        builtin,
        shell,
        destructive_requires_approval,
        fetch_writes,
        acknowledge_unapproved,
        mcp,
    } = t;
    class(out, "Tools.builtin", builtin, Shown::Always);
    class(out, "Tools.shell", shell, Shown::Gate);
    class(
        out,
        "Tools.destructive_requires_approval",
        destructive_requires_approval,
        Shown::Gate,
    );
    class(out, "Tools.fetch_writes", fetch_writes, Shown::Gate);
    class(
        out,
        "Tools.acknowledge_unapproved",
        acknowledge_unapproved,
        Shown::NotALoosening,
    );
    class(out, "Tools.mcp", mcp, Shown::Always);
    if let Some(s) = mcp.first() {
        mcp_classes(s, out);
    }
}

#[deny(unused_variables)]
fn mcp_classes(s: &sally_core::manifest::McpServer, out: &mut Classed) {
    let sally_core::manifest::McpServer {
        name,
        command,
        env,
        approve,
    } = s;
    class(out, "McpServer.name", name, Shown::Always);
    class(out, "McpServer.command", command, Shown::Always);
    // Its keys are shown, and a search path's value (PATH): it decides which program the shown
    // command starts. Other values are not a loosening.
    class(out, "McpServer.env", env, Shown::Always);
    class(out, "McpServer.approve", approve, Shown::Gate);
}

#[deny(unused_variables)]
fn approvals_classes(a: &sally_core::manifest::Approvals, out: &mut Classed) {
    let sally_core::manifest::Approvals {
        timeout,
        max_pending,
    } = a;
    class(out, "Approvals.timeout", timeout, Shown::WhenNotDefault);
    class(
        out,
        "Approvals.max_pending",
        max_pending,
        Shown::WhenNotDefault,
    );
}

#[deny(unused_variables)]
fn audit_classes(a: &sally_core::manifest::Audit, out: &mut Classed) {
    let sally_core::manifest::Audit { level, record } = a;
    class(out, "Audit.level", level, Shown::WhenNotDefault);
    class(out, "Audit.record", record, Shown::WhenNotDefault);
}

#[deny(unused_variables)]
fn policy_classes(p: &sally_core::manifest::Policy, out: &mut Classed) {
    let sally_core::manifest::Policy {
        signed_by,
        signature,
    } = p;
    class(out, "Policy.signed_by", signed_by, Shown::NotALoosening);
    class(out, "Policy.signature", signature, Shown::NotALoosening);
}

/// A field added to the manifest must be classified for the summary, so a new setting cannot widen
/// the session without a decision on whether the summary names it, and every field classified as
/// named when not default has a row in the table that proves it is named; every field classified
/// as loosening the approval gate has a row in the gate table ([`gate_rows`]), and each gate row
/// names a field so classified. The classes are tied to the manifest's types ([`classes`]: a new
/// field does not compile until it is classed); which class a field gets is still chosen by hand.
/// The schema comparison holds their names and proves each function ran. A tripwire on the types,
/// the schema and the tables, not on summary code: that is what
/// `rt_man_05_each_setting_that_loosens_a_default_is_named` and
/// `rt_man_05_each_setting_that_loosens_the_approval_gate_is_named` check. The schema's field set
/// holds a known field, so the comparison is not of two empty sets.
#[test]
fn rt_man_05_every_manifest_field_is_classified_for_the_summary() {
    let schema = sally_core::manifest::json_schema();
    let v = schema.as_value();
    let mut fields = std::collections::BTreeSet::new();
    let props = |t: &str, def: &serde_json::Value, out: &mut std::collections::BTreeSet<String>| {
        for k in def["properties"]
            .as_object()
            .into_iter()
            .flat_map(|p| p.keys())
        {
            out.insert(format!("{t}.{k}"));
        }
    };
    props("Manifest", v, &mut fields);
    for (t, def) in v["$defs"].as_object().unwrap() {
        props(t, def, &mut fields);
    }
    assert!(fields.contains("Approvals.timeout"), "{fields:#?}");
    let classed = classes();
    let table: std::collections::BTreeSet<String> =
        classed.iter().map(|(k, _)| (*k).to_owned()).collect();
    assert_eq!(classed.len(), table.len(), "a field is classed twice");
    let unclassified: Vec<&String> = fields.difference(&table).collect();
    let stale: Vec<&String> = table.difference(&fields).collect();
    assert!(
        unclassified.is_empty() && stale.is_empty(),
        "unclassified: {unclassified:#?}\nnot in the schema: {stale:#?}"
    );
    let rows: std::collections::BTreeSet<&str> =
        loosened_rows().into_iter().map(|(f, ..)| f).collect();
    let untested: Vec<&str> = classed
        .iter()
        .filter(|(k, shown)| matches!(shown, Shown::WhenNotDefault) && !rows.contains(k))
        .map(|(k, _)| *k)
        .collect();
    assert!(untested.is_empty(), "no LOOSENED row: {untested:?}");
    // And every row names a field of the table, so a renamed or misspelled row is not left stale.
    let unknown: Vec<&&str> = rows.iter().filter(|r| !table.contains(**r)).collect();
    assert!(unknown.is_empty(), "LOOSENED rows not classed: {unknown:?}");
    // Every field classed as loosening the approval gate has a row in the gate table, and every
    // row of that table names a field classed so.
    let gates: std::collections::BTreeSet<&str> =
        gate_rows().into_iter().map(|(f, ..)| f).collect();
    let classed_gates: std::collections::BTreeSet<&str> = classed
        .iter()
        .filter(|(_, shown)| matches!(shown, Shown::Gate))
        .map(|(k, _)| *k)
        .collect();
    let no_row: Vec<&&str> = classed_gates.difference(&gates).collect();
    assert!(no_row.is_empty(), "no gate row: {no_row:?}");
    let not_gate: Vec<&&str> = gates.difference(&classed_gates).collect();
    assert!(
        not_gate.is_empty(),
        "gate rows not classed Gate: {not_gate:?}"
    );
}

// ---- RT-FS-19: a link out of a protected folder ------------------------------------------------

fn mount(host: &str, mode: &str) -> String {
    format!(
        "filesystem:\n  mounts:\n    - {{host: \"{host}\", guest: /workspace/x, mode: {mode}}}\n"
    )
}

/// Makes `~/<link> -> ~/<target>` in the fixture home, creating the link's folder. Returns
/// how a refusal names it: "<target>, which <link>".
fn link(f: &Fixture, link: &str, target: &str) -> String {
    let l = f.home().join(link);
    let t = f.home().join(target);
    std::fs::create_dir_all(l.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&t, &l).unwrap();
    format!("{}, which {}", t.display(), l.display())
}

/// A mount of `host` is refused `denylisted`, and the message says it contains the link's
/// target, naming the link: "<host> contains <target>, which <link> points to: …".
#[track_caller]
fn refused_naming(f: &Fixture, host: &str, mode: &str, named: &str) {
    refused_saying(f, host, mode, &format!("contains {named} points to: "));
}

/// A mount of `host` is refused `denylisted`, with a message that begins with `want`.
#[track_caller]
fn refused_saying(f: &Fixture, host: &str, mode: &str, want: &str) {
    let r = f.load(&mount(host, mode));
    assert_rejects(&r, "filesystem.mounts[0].host", Code::Denylisted);
    begins_with(&r.as_ref().unwrap_err().errors[0].message, want);
}

/// A refusal's message begins with `want`. One past the diagnostic cap (300 characters,
/// MANIFEST_SPEC §4; a long fixture root) is checked up to its cut.
#[track_caller]
fn begins_with(msg: &str, want: &str) {
    let shown = msg
        .strip_suffix("...")
        .filter(|_| msg.chars().count() == 300);
    let begins = match shown {
        Some(head) => want.starts_with(head) || head.starts_with(want),
        None => msg.starts_with(want),
    };
    assert!(begins, "{msg:?} does not begin with {want:?}");
}

/// RT-FS-19: a denylist whose link scan could not be completed fails closed. A manifest with a
/// mount is refused `denylist-incomplete` at `filesystem` when the scan passes its entry budget,
/// when `$PATH` or `$GOPATH` names more folders than become rules, and when a scanned folder can
/// be entered but not listed; the message names each cause, and for the last one the folder and
/// that it could not be listed. Control: after each cause is taken away, the same manifest loads.
#[test]
fn rt_fs_19_an_incomplete_denylist_refuses_a_mount() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = Fixture::new();
    let body = mount("~/code/myproject", "rw");
    twin_ok(&f, &body);
    let refused = |f: &Fixture, why: &str| {
        let r = f.load(&body);
        assert_rejects(&r, "filesystem", Code::DenylistIncomplete);
        let msg = rendered(&r).join("\n");
        assert!(msg.contains(why), "{msg}");
    };
    // Past the entry budget (the scan reads `~/.cache` to depth 2).
    let many = f.home().join(".cache/many");
    std::fs::create_dir_all(&many).unwrap();
    for n in 0..65_536 {
        std::fs::File::create(many.join(n.to_string())).unwrap();
    }
    refused(&f, "passed the budget of 65536 entries");
    std::fs::remove_dir_all(&many).unwrap();
    twin_ok(&f, &body);
    // Past the `$PATH` bound, then past the `$GOPATH` one.
    for (var, folders, why) in [
        ("PATH", 257, "$PATH names more than 256 folders"),
        ("GOPATH", 33, "$GOPATH names more than 32 folders"),
    ] {
        f.env.env_dirs = (0..folders)
            .map(|n| EnvDir {
                path: f.root.join(format!("p{n}")),
                var,
            })
            .collect();
        refused(&f, why);
        f.env.env_dirs.pop();
        twin_ok(&f, &body);
        f.env.env_dirs.clear();
    }
    // A scanned folder that can be entered but not listed. Its mode is restored on drop, so the
    // fixture can be removed after a failed assertion too.
    struct Listable(std::path::PathBuf);
    impl Drop for Listable {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }
    let shut = Listable(f.home().join(".cache/shut"));
    std::fs::create_dir_all(&shut.0).unwrap();
    std::fs::set_permissions(&shut.0, std::fs::Permissions::from_mode(0o111)).unwrap();
    refused(&f, "could not be read for links out of protected folders");
    // The message says why, not only that.
    let e = f.load(&body).unwrap_err();
    begins_with(
        &e.errors[0].message,
        &format!(
            "the denylist could not be completed: {:?} could not be read for links out of \
             protected folders: it can be entered but not listed",
            shut.0.display().to_string()
        ),
    );
    drop(shut);
    twin_ok(&f, &body);
}

/// RT-FS-19: a symlink inside a protected folder makes its target part of what the host runs or
/// loads: mounting the target's folder is refused, naming the link (MANIFEST_SPEC §2), and the
/// re-check (`recheck_mounts`) of a manifest validated before the link names it too. Control: the
/// same mount is accepted before the link exists, by the same validator.
#[test]
fn rt_fs_19_a_link_out_of_a_protected_folder_protects_its_target() {
    let mut f = Fixture::new();
    let home = f.home().to_owned();
    std::fs::create_dir_all(home.join("tools/t/bin")).unwrap();
    std::fs::write(home.join("tools/t/bin/t"), "").unwrap();
    for dir in [
        "dotfiles/gh",
        "rc",
        "later",
        "tools/u",
        "plugs",
        "crates",
        "cargohome/bin",
        "stow/cargo",
        "stow/ktools",
    ] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    let body = mount("~/tools/t", "rw");
    twin_ok(&f, &body);
    // Control: every mount refused below is accepted here, before its link or variable exists.
    for (host, mode) in [
        ("~/tools", "ro"),
        ("~/dotfiles", "ro"),
        ("~/rc", "rw"),
        ("~/later", "rw"),
        ("~/plugs", "rw"),
        ("~/crates", "rw"),
        ("~/cargohome", "rw"),
        ("~/stow/ktools", "rw"),
    ] {
        twin_ok(&f, &mount(host, mode));
    }
    let before = f.load(&body).unwrap().manifest;

    // `~/.local/bin/t -> ~/tools/t/bin/t` (pipx / uv tool layout).
    let t = link(&f, ".local/bin/t", "tools/t/bin/t");
    refused_naming(&f, "~/tools/t", "rw", &t);
    refused_naming(&f, "~/tools", "ro", &t);
    // A manifest validated before the link is refused by the library's re-check after it.
    let e = before.recheck_mounts(&f.env).unwrap_err();
    assert_eq!(e.errors[0].code, Code::Denylisted, "{e:#?}");
    begins_with(&e.errors[0].message, &format!("contains {t} points to: "));
    // A config folder linked out (stow), even read-only.
    let gh = link(&f, ".config/gh", "dotfiles/gh");
    refused_naming(&f, "~/dotfiles", "ro", &gh);
    // A home dotfile.
    let rc = link(&f, ".bashrc", "rc/bashrc");
    refused_naming(&f, "~/rc", "rw", &rc);
    // A dangling link protects its lexical target before it exists.
    let gone = link(&f, ".local/bin/gone", "later/gone");
    refused_naming(&f, "~/later", "rw", &gone);
    // A link at depth 2 (a subfolder of a protected folder).
    let plug = link(&f, ".config/app/plug", "plugs/p");
    refused_naming(&f, "~/plugs", "rw", &plug);
    // A stow-folded protected folder (`~/.cargo -> ~/stow/cargo`) holding a relative link:
    // `../ktools/k` resolves against the real folder, to `~/stow/ktools/k`.
    std::os::unix::fs::symlink(home.join("stow/cargo"), home.join(".cargo")).unwrap();
    std::os::unix::fs::symlink("../ktools/k", home.join("stow/cargo/k")).unwrap();
    let real_home = std::fs::canonicalize(&home).unwrap();
    let k = format!(
        "{}, which {}",
        real_home.join("stow/ktools/k").display(),
        home.join(".cargo/k").display()
    );
    refused_naming(&f, "~/stow/ktools", "rw", &k);
    // A folder the environment names is a rule naming its variable, and its links are read.
    f.env.env_dirs = vec![EnvDir {
        path: home.join("cargohome"),
        var: "CARGO_HOME",
    }];
    let r = f.load(&mount("~/cargohome", "rw"));
    assert_rejects(&r, "filesystem.mounts[0].host", Code::Denylisted);
    assert!(
        rendered(&r).join("\n").contains("(from $CARGO_HOME)"),
        "{r:#?}"
    );
    let c = link(&f, "cargohome/bin/c", "crates/c");
    refused_naming(&f, "~/crates", "rw", &c);

    // Allow twin, with every link above in place: an ordinary folder and a sibling of a link's
    // target are accepted. A link whose target is inside a rule is in place too (that it adds
    // no rule is pinned in `paths.rs`).
    link(&f, ".local/bin/k", ".ssh/key");
    for host in ["~/code/myproject", "~/tools/u"] {
        twin_ok(&f, &mount(host, "rw"));
    }
}

/// RT-FS-19: a protected folder, or a link in one, can lead through more than one link. The
/// folder holding a link between the first path and the last is refused, naming that link: a
/// built-in folder (`~/bin -> ~/m1/bin -> ~/dot/bin`), one a variable names (`CARGO_HOME`,
/// `~/cg -> ~/m2/cg -> ~/dot/cg`), and a link in a protected folder
/// (`~/.local/bin/x -> ~/one/x -> ~/two/x -> ~/three/x`). Control: each mount loads before the
/// links and the variable exist.
#[test]
fn rt_fs_19_a_folder_holding_a_link_between_two_others_is_refused() {
    let mut f = Fixture::new();
    let home = f.home().to_owned();
    for d in ["m1", "m2", "dot/bin", "dot/cg", "one", "two", "three"] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    std::fs::write(home.join("three/x"), "").unwrap();
    let cases = [("~/m1", "m1/bin"), ("~/m2", "m2/cg"), ("~/two", "two/x")];
    for (host, _) in cases {
        twin_ok(&f, &mount(host, "rw"));
    }
    link(&f, "m1/bin", "dot/bin");
    link(&f, "bin", "m1/bin");
    link(&f, "m2/cg", "dot/cg");
    link(&f, "cg", "m2/cg");
    link(&f, "two/x", "three/x");
    link(&f, "one/x", "two/x");
    link(&f, ".local/bin/x", "one/x");
    f.env.env_dirs = vec![EnvDir {
        path: home.join("cg"),
        var: "CARGO_HOME",
    }];
    let real_home = std::fs::canonicalize(&home).unwrap();
    for (host, hop) in cases {
        let hop = real_home.join(hop);
        let want = format!("contains {}, a link on the way to ", hop.display());
        refused_saying(&f, host, "rw", &want);
    }
}

/// RT-FS-19: two more places decide where a path ends. A part that does not exist yet: who can
/// make it decides what is there (`~/bin -> ~/m1/bin -> ~/dot/bin` with no `~/dot/bin`, a
/// dangling `~/go/bin -> ~/gobin/b`, a `CARGO_HOME` that is a dangling link). And a folder the
/// path enters and climbs out of with `..`: a link in its place leads the `..` elsewhere
/// (`~/.local/bin/x -> ~/work/sub/../../tools/x`). The folder holding such a place is refused,
/// naming the place. Controls, in-test: each mount loads before the links and the variable
/// exist; after, a folder beside the missing part loads, and so does the folder climbed out of.
#[test]
fn rt_fs_19_a_folder_holding_a_missing_part_or_a_climbed_folder_is_refused() {
    let mut f = Fixture::new();
    let home = f.home().to_owned();
    for d in ["m1", "dot/other", "gobin", "ch", "work/sub", "tools"] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    std::fs::write(home.join("tools/x"), "").unwrap();
    let missing = "a missing or unreadable part";
    let cases = [
        ("~/dot", "dot/bin", missing),
        ("~/gobin", "gobin/b", missing),
        ("~/ch", "ch/cg", missing),
        ("~/work", "work/sub", "a folder"),
    ];
    for (host, ..) in cases {
        twin_ok(&f, &mount(host, "rw"));
    }
    link(&f, "m1/bin", "dot/bin");
    link(&f, "bin", "m1/bin");
    link(&f, "go/bin", "gobin/b");
    link(&f, "cg", "ch/cg");
    link(&f, ".local/bin/x", "work/sub/../../tools/x");
    f.env.env_dirs = vec![EnvDir {
        path: home.join("cg"),
        var: "CARGO_HOME",
    }];
    let real_home = std::fs::canonicalize(&home).unwrap();
    for (host, place, what) in cases {
        let place = real_home.join(place);
        let want = format!("contains {}, {what} on the way to ", place.display());
        refused_saying(&f, host, "rw", &want);
    }
    for beside in ["~/dot/other", "~/work/sub"] {
        twin_ok(&f, &mount(beside, "rw"));
    }
}
