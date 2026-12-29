//! The mutation scope as the Makefile lists it, and two guards on what cargo-mutants reads: the
//! version the nightly pins, and that no source of a mutated crate names `mutants::skip`.
use std::path::{Path, PathBuf};

use super::{config_text, root, strip_literals};

/// The files in mutation scope: the `--file` lists of the Makefile's mutation targets
/// (`MUTANTS_FILES` and the five `MUTANTS_WIDE_*`), with `$(addprefix …)` and `dir/*.rs`
/// expanded, so a file added to a list is covered at once. Read as text: that cargo-mutants
/// reaches each one is held by three scripts. `scripts/mutants-paths.sh`: it lies in the package
/// its list's run mutates. `scripts/mutants-reach.sh`: cargo-mutants follows a `mod` chain to it.
/// `scripts/nightly-shards.sh`: every shard of its set has a row in the nightly.
pub(super) fn mutation_scope() -> Vec<String> {
    let make = std::fs::read_to_string(root().join("Makefile")).unwrap();
    let vars = [
        "MUTANTS_FILES",
        "MUTANTS_WIDE_CORE",
        "MUTANTS_WIDE_SALLYD",
        "MUTANTS_WIDE_SHIM",
        "MUTANTS_WIDE_CLI",
        "MUTANTS_WIDE_KEYS",
    ];
    let files: Vec<String> = vars.iter().flat_map(|v| make_list(&make, v)).collect();
    assert!(files.len() >= 60, "the Makefile lists moved: {files:?}");
    files
}

/// The paths `var := …` and every later `var += …` name in `make` (continuation lines joined,
/// `dir/*.rs` expanded). Any other assignment of `var` (a second `:=`, `=`, `?=`) fails: it
/// would replace the list.
fn make_list(make: &str, var: &str) -> Vec<String> {
    let mut defs = 0;
    let mut out = Vec::new();
    let mut offset = 0;
    for line in make.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        let Some(rest) = line.strip_prefix(var) else {
            continue;
        };
        let rest = rest.trim_start();
        let (op, value) = match ["+=", "::=", ":=", "?=", "="]
            .iter()
            .find_map(|op| rest.strip_prefix(op).map(|v| (*op, v)))
        {
            Some(found) => found,
            None => continue, // another variable that starts with `var`
        };
        if op != "+=" {
            defs += 1;
            assert!(
                op == ":=" && defs == 1,
                "Makefile: `{var}` is defined more than once or not with `:=`"
            );
        }
        let at = start + line.len() - value.len();
        out.extend(make_words(&make[at..]));
    }
    assert_eq!(defs, 1, "Makefile: no `{var} := `");
    out.into_iter().flat_map(expand_rs_glob).collect()
}

/// The words of the make value starting `text` (its continuation lines joined), with
/// `$(addprefix p,a b)` expanded.
fn make_words(text: &str) -> Vec<String> {
    let mut def = String::new();
    for line in text.lines() {
        if let Some(more) = line.strip_suffix('\\') {
            def.push_str(more);
            def.push(' ');
        } else {
            def.push_str(line);
            break;
        }
    }
    let mut out = Vec::new();
    let mut rest = def.trim_start();
    while !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix("$(addprefix ") {
            let close = inner.find(')').expect("addprefix: no `)`");
            let (prefix, list) = inner[..close].split_once(',').expect("addprefix: no `,`");
            out.extend(list.split_whitespace().map(|f| format!("{prefix}{f}")));
            rest = inner[close + 1..].trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            out.push(rest[..end].to_owned());
            rest = rest[end..].trim_start();
        }
    }
    out
}

/// `dir/*.rs` as the sorted `.rs` files of `dir`; any other path as itself.
fn expand_rs_glob(path: String) -> Vec<String> {
    let Some(dir) = path.strip_suffix("/*.rs") else {
        return vec![path];
    };
    let mut files: Vec<String> = std::fs::read_dir(root().join(dir))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".rs"))
        .map(|n| format!("{dir}/{n}"))
        .collect();
    files.sort();
    files
}

#[test]
fn the_guard_reads_the_makefile_lists_and_their_globs() {
    let make = "A := x/y.rs \\\n     $(addprefix p/,a.rs b.rs) \\\n     z.rs\nB := q.rs\n";
    assert_eq!(make_list(make, "A"), ["x/y.rs", "p/a.rs", "p/b.rs", "z.rs"]);
    assert_eq!(make_list(make, "B"), ["q.rs"]);
    let scope = mutation_scope();
    assert!(
        scope
            .iter()
            .any(|f| f.ends_with("manifest/validate/mod.rs")),
        "glob"
    );
    assert!(scope.contains(&"crates/sallyd/src/egress/redact.rs".to_owned()));
}

/// G4: `VAR += …` lines extend the list.
#[test]
fn the_guard_reads_appended_makefile_lists() {
    let make = "A := x.rs \\\n     y.rs\nB := q.rs\nA += $(addprefix p/,a.rs) \\\n     z.rs\n";
    assert_eq!(make_list(make, "A"), ["x.rs", "y.rs", "p/a.rs", "z.rs"]);
}

#[test]
#[should_panic(expected = "defined more than once")]
fn the_guard_refuses_a_redefined_makefile_list() {
    make_list("A := x.rs\nA := y.rs\n", "A");
}

/// The cargo-mutants version whose src/visit.rs and src/config.rs the skip-rule guards (this
/// file and new_and_default.rs) and the known-keys check (mutants_config.rs) were read against.
const CARGO_MUTANTS_READ_AT: &str = "27.1.0";

/// The nightly runs the version the guards were read at, and the public sentence in
/// `.cargo/mutants.toml` names it. A bump fails here until the re-read is done.
#[test]
fn the_nightly_pins_the_cargo_mutants_version_the_guards_were_read_at() {
    let reread = "before changing CARGO_MUTANTS_READ_AT, re-read cargo-mutants src/visit.rs \
                  (visit_impl_item_fn, visit_trait_item_fn, visit_item_impl, attrs_excluded, \
                  fn_sig_excluded) and the config keys in src/config.rs";
    let nightly = std::fs::read_to_string(root().join(".github/workflows/nightly.yml")).unwrap();
    let pins: Vec<&str> = nightly
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("CARGO_MUTANTS_VERSION:"))
        .map(|v| v.trim().trim_matches('"'))
        .collect();
    assert_eq!(pins, [CARGO_MUTANTS_READ_AT], "nightly.yml: {reread}");
    let named = format!("cargo-mutants ({CARGO_MUTANTS_READ_AT},");
    assert!(
        config_text().contains(&named),
        ".cargo/mutants.toml must say `{named}`: {reread}"
    );
}

/// `text` names the attribute `mutants::skip`, with any whitespace between its tokens (checked on
/// the raw text and with comments blanked, so a comment between the tokens does not hide it).
fn names_mutants_skip(text: &str) -> bool {
    let squeezed = |t: &str| t.split_whitespace().collect::<String>();
    squeezed(text).contains("mutants::skip")
        || squeezed(&strip_literals(text)).contains("mutants::skip")
}

/// Every `.rs` file under `dir`, recursively. A symlink fails the walk by name: it could loop or
/// lead out of the tree, and the crates hold none.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .path();
        let kind = std::fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .file_type();
        assert!(
            !kind.is_symlink(),
            "{}: a symlink in a crate's src/",
            path.display()
        );
        if kind.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// cargo-mutants skips an item, a `mod foo;` and with it a whole file, or a file through
/// its inner attributes, when it carries `mutants::skip`, even inside a `cfg_attr` whose
/// predicate is false (`#[cfg_attr(miri, mutants::skip)]` needs no dependency and never
/// expands). So no source file of a crate with a file in mutation scope names it, listed or not.
#[test]
fn no_source_of_a_mutated_crate_names_mutants_skip() {
    let scope = mutation_scope();
    let mut crates: Vec<&str> = scope
        .iter()
        .filter_map(|f| f.find("/src/").map(|i| &f[..i + "/src".len()]))
        .collect();
    crates.sort_unstable();
    crates.dedup();
    let mut files = Vec::new();
    for dir in &crates {
        rust_files(&root().join(dir), &mut files);
    }
    let read: Vec<String> = files
        .iter()
        .map(|p| {
            p.strip_prefix(root())
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let unread: Vec<&String> = scope.iter().filter(|f| !read.contains(f)).collect();
    assert!(unread.is_empty(), "the walk missed scope files: {unread:?}");
    let named: Vec<&String> = read
        .iter()
        .zip(&files)
        .filter(|(_, p)| {
            let text =
                std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            names_mutants_skip(&text)
        })
        .map(|(f, _)| f)
        .collect();
    assert!(
        named.is_empty(),
        "mutants::skip hides code from the nightly: {named:?}"
    );
}

#[test]
fn the_skip_scan_sees_every_spelling_and_nothing_else() {
    for text in [
        "#[mutants::skip]\nfn f() {}",
        "#[cfg_attr(miri, mutants::skip)]\nfn f() {}",
        "#![cfg_attr(miri, mutants :: skip)]",
        "#[cfg_attr(miri, mutants\n    ::\n    skip)]",
        "#[cfg_attr(miri, mutants /* hidden */ :: skip)]",
        "#[cfg_attr(miri, mutants /* /* nested */ */ :: skip)]",
    ] {
        assert!(names_mutants_skip(text), "{text}");
    }
    for text in [
        "fn mutants() { skip(); }",
        "use crate::mutants;\nlet skip = 1;",
    ] {
        assert!(!names_mutants_skip(text), "{text}");
    }
}
