//! What Cargo.toml's profile for mutation runs must say, and that nothing wins over it.
use std::path::Path;

use crate::{config_text, root};

/// One key of the profile that `.cargo/mutants.toml` names.
fn profile_key(key: &str) -> Option<toml::Value> {
    let config: toml::Value = toml::from_str(&config_text()).unwrap();
    let name = config["profile"].as_str().expect("a profile's name");
    let text = std::fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let cargo: toml::Value = toml::from_str(&text).unwrap();
    cargo["profile"][name].get(key).cloned()
}

/// Whether a file sets the incremental cache: by a variable of cargo's (`CARGO_INCREMENTAL`,
/// `CARGO_PROFILE_MUTANTS_INCREMENTAL`), or by the key `incremental`, in a configuration file or
/// after `--config`. Words on the cache do neither.
fn sets_the_cache(text: &str) -> bool {
    text.contains("INCREMENTAL")
        || text.split("incremental").skip(1).any(|after| {
            after
                .trim_start_matches([' ', '\t', '"', '\''])
                .starts_with('=')
        })
}

/// The files that start the mutation runs, or that cargo reads in them, and that set the cache:
/// each of these ways wins over the profile in Cargo.toml.
fn cache_overrides(root: &Path) -> Vec<String> {
    let started_by = ["Makefile", ".github/workflows/nightly.yml"].map(str::to_owned);
    let scripts = std::fs::read_dir(root.join("scripts"))
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| format!("scripts/{}", entry.file_name().to_str().unwrap()));
    let cargo_reads = [".cargo/config.toml", ".cargo/config"]
        .into_iter()
        .filter(|file| root.join(file).exists())
        .map(str::to_owned);
    started_by
        .into_iter()
        .chain(scripts)
        .chain(cargo_reads)
        .filter(|file| sets_the_cache(&std::fs::read_to_string(root.join(file)).unwrap()))
        .collect()
}

/// The profile that every mutant is built with has the incremental cache off: a mutant on which
/// the compiler crashes over that cache is counted as one that does not build, and is not tested.
#[test]
fn a_mutant_is_built_without_the_incremental_cache() {
    let cache = profile_key("incremental");
    assert_eq!(cache.and_then(|v| v.as_bool()), Some(false));
    assert_eq!(cache_overrides(&root()), Vec::<String>::new());
}

/// Each way to switch the cache on over the profile is found, in each place it could stand.
#[test]
fn a_file_that_sets_the_incremental_cache_is_named() {
    let words = "# without cargo's incremental cache\n";
    let cases = [
        ("Makefile", "export CARGO_INCREMENTAL := 1\n"),
        (
            ".github/workflows/nightly.yml",
            "env:\n  CARGO_PROFILE_MUTANTS_INCREMENTAL: true\n",
        ),
        ("scripts/run.sh", "CARGO_INCREMENTAL=1 cargo mutants\n"),
        (
            "scripts/run.sh",
            "cargo --config profile.mutants.incremental=true mutants\n",
        ),
        (".cargo/config.toml", "[build]\nincremental = true\n"),
        (
            ".cargo/config.toml",
            "[profile.mutants]\n\"incremental\" = true\n",
        ),
        (".cargo/config", "[env]\nCARGO_INCREMENTAL = \"1\"\n"),
    ];
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cache-overrides");
    for (i, (file, text)) in cases.into_iter().enumerate() {
        let case = dir.join(i.to_string());
        for folder in [".github/workflows", "scripts/folder", ".cargo"] {
            std::fs::create_dir_all(case.join(folder)).unwrap();
        }
        // Files that only speak of the cache are not named.
        for plain in [
            "Makefile",
            ".github/workflows/nightly.yml",
            "scripts/gate.sh",
        ] {
            std::fs::write(case.join(plain), words).unwrap();
        }
        assert_eq!(cache_overrides(&case), Vec::<String>::new(), "case {i}");
        std::fs::write(case.join(file), format!("{words}{text}")).unwrap();
        let found = cache_overrides(&case);
        std::fs::remove_dir_all(&case).unwrap();
        assert_eq!(found, [file], "case {i}: {text}");
    }
}

/// The profile that every mutant is built with leaves the symbol tables out of the programs that
/// each mutant links anew: they are about two fifths of what that writes, and no test reads them.
#[test]
fn a_mutants_programs_have_no_symbol_tables() {
    let strip = profile_key("strip");
    assert_eq!(strip.as_ref().and_then(|v| v.as_str()), Some("symbols"));
}
