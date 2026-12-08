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

/// Every string literal in `body`: each arm of a `code()` match is one, or a delegation to a
/// wrapped error's own `code()`, which another file of the list covers.
fn literals(body: &str) -> Vec<&str> {
    body.split('"').skip(1).step_by(2).collect()
}

/// Every code of the five lists, with the file it is in.
fn all_codes() -> Vec<(&'static str, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut out = Vec::new();
    for file in CODE_FILES {
        let src = std::fs::read_to_string(root.join(file)).unwrap();
        let codes = literals(code_body(&src, file));
        assert!(!codes.is_empty(), "{file}: no codes found");
        out.extend(codes.into_iter().map(|c| (file, c.to_owned())));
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

/// Every reason code of every variant of `PullError`, `HfError`, `LibraryError`, `DetectError`
/// and `GgufError` is distinct from every other but for [`SHARED`], exactly: a new share fails,
/// and so does a listed one that is no longer shared. The codes are read from each `code()`
/// itself, so a new variant is covered without a change here. Codes are lowercase letters and
/// digits joined by `_`, and the `hf_` prefix is the pull's own.
#[test]
fn every_pull_reason_code_is_distinct() {
    let all = all_codes();
    let mut shared = Vec::new();
    for (i, (fa, a)) in all.iter().enumerate() {
        assert!(
            !a.is_empty()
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

/// Control: the scan finds a planted duplicate, and the body ends at the function's own brace.
#[test]
fn the_scan_finds_a_shared_code() {
    let src = "fn other() { \"x\" }\nfn code(&self) -> &str { match self { A => \"a\", \
               B => { \"b\" } C => \"a\" } }\nfn after() { \"z\" }";
    let codes = literals(code_body(src, "planted"));
    assert_eq!(codes, ["a", "b", "a"]);
}
