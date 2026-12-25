#![allow(clippy::unwrap_used)]

use std::path::Path;

/// The files whose `code()` gives a pull's refusal its reason: a pull answers the codes of every
/// one of them, so no two may share one.
const CODE_FILES: [&str; 5] = [
    "crates/sallyd/src/hf/error.rs",
    "crates/sally-core/src/hf/error.rs",
    "crates/sally-core/src/library/error.rs",
    "crates/sally-core/src/model/detect.rs",
    "crates/sally-core/src/model/gguf/error.rs",
];

/// The body of the first `fn code(` in `src`, through its matching closing brace.
fn code_body<'a>(src: &'a str, file: &str) -> &'a str {
    let start = src
        .find("fn code(")
        .unwrap_or_else(|| panic!("{file}: no fn code"));
    let rest = &src[start..];
    let open = rest.find('{').unwrap();
    let mut depth = 0_i32;
    for (i, c) in rest[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &rest[open..=open + i];
                }
            }
            _ => {}
        }
    }
    panic!("{file}: unbalanced fn code");
}

/// What a `code()` body answers: the literal of each arm, and the variant of each arm that hands
/// off to the wrapped error's own `code()`.
#[derive(Debug, PartialEq)]
struct Scan {
    codes: Vec<String>,
    delegated: Vec<String>,
}

/// Reads `body` arm by arm. `//` comments are dropped first, so a quoted word in one is not read
/// as a code, and every arm (`=>`) must be a literal or a `Self::Variant(e) => e.code()` hand-off,
/// so an arm of any other shape (a constant, a helper call) fails the scan instead of hiding.
fn scan(body: &str, file: &str) -> Scan {
    let text = body
        .lines()
        .map(|l| l.split("//").next().unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n");
    let codes: Vec<String> = text
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    let delegated: Vec<String> = text
        .lines()
        .filter(|l| l.contains(".code()"))
        .map(|l| {
            l.trim()
                .strip_prefix("Self::")
                .and_then(|r| r.split_once('('))
                .map(|(v, _)| v.to_owned())
                .unwrap_or_else(|| panic!("{file}: a hand-off of another shape: {l}"))
        })
        .collect();
    let arms = text.matches("=>").count();
    assert_eq!(
        codes.len() + delegated.len(),
        arms,
        "{file}: an arm is neither a literal nor a hand-off"
    );
    Scan { codes, delegated }
}

/// Every arm that hands off to a wrapped error's own `code()`, by file and variant, with the file
/// of [`CODE_FILES`] that holds the wrapped error's codes. A new wrapped error fails the scan
/// until it is listed here and its file is read.
const DELEGATED: [(&str, &str, &str); 5] = [
    (
        "crates/sallyd/src/hf/error.rs",
        "Hf",
        "crates/sally-core/src/hf/error.rs",
    ),
    (
        "crates/sallyd/src/hf/error.rs",
        "Library",
        "crates/sally-core/src/library/error.rs",
    ),
    (
        "crates/sally-core/src/library/error.rs",
        "Detect",
        "crates/sally-core/src/model/detect.rs",
    ),
    (
        "crates/sally-core/src/library/error.rs",
        "Gguf",
        "crates/sally-core/src/model/gguf/error.rs",
    ),
    (
        "crates/sally-core/src/library/error.rs",
        "NotStored",
        "crates/sally-core/src/library/error.rs",
    ),
];

/// Every code of the five lists, with the file it is in, after checking each hand-off against
/// [`DELEGATED`].
fn all_codes() -> Vec<(&'static str, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut out = Vec::new();
    let mut handoffs = Vec::new();
    for file in CODE_FILES {
        let src = std::fs::read_to_string(root.join(file)).unwrap();
        let Scan { codes, delegated } = scan(code_body(&src, file), file);
        assert!(!codes.is_empty(), "{file}: no codes found");
        out.extend(codes.into_iter().map(|c| (file, c)));
        handoffs.extend(delegated.into_iter().map(|v| (file, v)));
    }
    let listed: Vec<(&str, String)> = DELEGATED
        .iter()
        .map(|(file, variant, _)| (*file, (*variant).to_owned()))
        .collect();
    assert_eq!(handoffs, listed, "hand-offs to a wrapped error's code()");
    for (_, _, target) in DELEGATED {
        assert!(CODE_FILES.contains(&target), "{target} is not read");
    }
    out
}

/// The only codes two of the files share, each because it means the same in both: a code means
/// one thing wherever a pull answers it. In the order the scan finds them (by [`CODE_FILES`]).
const SHARED: [(&str, [&str; 2]); 2] = [
    // An I/O failure: a library operation's, and the parser's read of the file.
    (
        "io_error",
        [
            "crates/sally-core/src/library/error.rs",
            "crates/sally-core/src/model/gguf/error.rs",
        ],
    ),
    // The first bytes are not the format's magic: the detect step, and the parser reading them
    // again (model/mod_tests.rs pins the same share).
    (
        "magic_mismatch",
        [
            "crates/sally-core/src/model/detect.rs",
            "crates/sally-core/src/model/gguf/error.rs",
        ],
    ),
];

/// The one code written with a `-`, as a create's other reasons are: that of a model whose engine
/// cannot be sized. No pull answers it.
const UNFIT: &str = "model-unfit";

/// Every reason code of every variant of `PullError`, `HfError`, `LibraryError`, `DetectError`
/// and `GgufError` is distinct from every other but for [`SHARED`], exactly: a new share fails,
/// and so does a listed one that is no longer shared. The codes are read from each `code()`
/// itself, so a new variant with its own code is covered without a change here, and a new
/// wrapped error fails until [`DELEGATED`] lists it. Codes are lowercase letters and
/// digits joined by `_`, but for [`UNFIT`], and the `hf_` prefix is the pull's own.
#[test]
fn every_pull_reason_code_is_distinct() {
    let all = all_codes();
    let mut shared = Vec::new();
    for (i, (fa, a)) in all.iter().enumerate() {
        assert!(
            a == UNFIT
                || !a.is_empty()
                    && a.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{fa}: {a:?}"
        );
        let hf = fa.ends_with("hf/error.rs");
        assert_eq!(a.starts_with("hf_"), hf, "{fa}: {a}");
        for (fb, b) in &all[i + 1..] {
            if a == b {
                shared.push((a.as_str(), [*fa, *fb]));
            }
        }
    }
    assert_eq!(shared, SHARED, "codes shared between the files");
    let unfit: Vec<&str> = all.iter().filter(|c| c.1 == UNFIT).map(|c| c.0).collect();
    assert_eq!(unfit, ["crates/sally-core/src/library/error.rs"]);
    // The lists were all read: a few codes from each, by name.
    for want in [
        "hf_resolve_failed",
        "hf_not_found",
        "insufficient_disk",
        "magic_mismatch",
        "truncated",
    ] {
        assert!(all.iter().any(|(_, c)| c == want), "{want} not read");
    }
}

/// Control: the scan finds a planted duplicate and a hand-off, passes over a quoted word in a
/// comment, and the body ends at the function's own brace.
#[test]
fn the_scan_finds_a_shared_code() {
    let src = "fn other() { \"x\" }\nfn code(&self) -> &str { match self {\n\
               A => \"a\", // not \"c\"\n\
               B => { \"b\" }\n\
               Self::W(e) => e.code(),\n\
               C => \"a\" } }\nfn after() { \"z\" }";
    let found = scan(code_body(src, "planted"), "planted");
    assert_eq!(found.codes, ["a", "b", "a"]);
    assert_eq!(found.delegated, ["W"]);
}

/// Control: an arm that is neither a literal nor a hand-off fails the scan.
#[test]
#[should_panic(expected = "an arm is neither a literal nor a hand-off")]
fn the_scan_refuses_an_arm_of_another_shape() {
    let src = "fn code(&self) -> &str { match self {\nA => \"a\",\nB => CODE_B,\n} }";
    scan(code_body(src, "planted"), "planted");
}
