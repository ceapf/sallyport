//! The `age` library is in this program and in nothing else of ours: neither `sally` nor `sallyd`
//! has it in its tree, nor any other crate of the workspace. Read from `Cargo.lock`, which has
//! every dependency of every kind and with every feature that is on: no build of theirs has more.
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Each package's dependencies, by name. Two versions of one package count as one, which can only
/// add to a tree.
fn dependencies() -> BTreeMap<String, BTreeSet<String>> {
    let lock = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
    let lock: toml::Table = std::fs::read_to_string(lock).unwrap().parse().unwrap();
    let mut all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for package in lock["package"].as_array().unwrap() {
        let name = package["name"].as_str().unwrap().to_owned();
        let its = package.get("dependencies").and_then(|d| d.as_array());
        let its = its.into_iter().flatten().map(|d| {
            let named = d.as_str().unwrap();
            named.split(' ').next().unwrap().to_owned()
        });
        all.entry(name).or_default().extend(its);
    }
    all
}

/// Everything that `root` depends on, however far down.
fn tree(root: &str, all: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut left = vec![root.to_owned()];
    while let Some(name) = left.pop() {
        for next in &all[&name] {
            if seen.insert(next.clone()) {
                left.push(next.clone());
            }
        }
    }
    seen
}

/// Every crate of ours.
const OURS: [&str; 6] = [
    "sally-cli",
    "sally-core",
    "sally-keys",
    "sally-proto",
    "sally-shim",
    "sallyd",
];

#[test]
fn neither_sally_nor_sallyd_has_the_library_in_its_tree() {
    let all = dependencies();
    let has = |root: &str| {
        let tree = tree(root, &all);
        tree.iter().any(|n| n == "age" || n.starts_with("age-"))
    };
    // Control: this program has it, and a tree is followed further than one step.
    assert!(all["sally-keys"].contains("age"));
    assert!(has("sally-keys"));
    assert!(!all["sally-keys"].contains("age-core"));
    assert!(tree("sally-keys", &all).contains("age-core"));
    for ours in OURS.into_iter().filter(|name| *name != "sally-keys") {
        assert!(!has(ours), "{ours} has the library");
        assert!(!tree(ours, &all).contains("sally-keys"), "{ours} links it");
    }
}

/// The list above is every crate of ours: a new one is asked too.
#[test]
fn every_crate_of_ours_is_asked() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut names: Vec<_> = std::fs::read_dir(crates)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().join("Cargo.toml").exists())
        .map(|e| e.file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, OURS);
}
