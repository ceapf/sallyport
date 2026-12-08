#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::library::testkit::{TmpRoot, allow, chmod, gguf, names, sha};

/// A pid no process can have (above the kernel's largest pid), so its directory is a leftover.
const GONE_PID: u32 = 2_000_000_000;

fn quarantine_dir(root: &TmpRoot, name: &str) {
    let dir = root.quarantine().join(name);
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("blob"), b"partial copy").unwrap();
}

/// A gone process's quarantine directory goes, its copy first, recorded first; this process's
/// and names of any other form stay.
#[test]
fn the_sweep_removes_only_the_quarantine_of_a_gone_process() {
    let root = TmpRoot::new("sweep-q");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let own = format!("{}-7", std::process::id());
    let gone = format!("{GONE_PID}-3");
    for name in [own.as_str(), gone.as_str(), "x-1", "01-2", "5-6-7"] {
        quarantine_dir(&root, name);
    }
    let q = root.quarantine();
    let swept = lib
        .sweep(|l| {
            assert!(names(&q).contains(&gone), "recorded after it went: {l:?}");
            true
        })
        .unwrap();
    assert_eq!(
        swept.removed,
        [Leftover::Quarantine {
            pid: GONE_PID,
            n: 3
        }]
    );
    let mut kept = vec!["01-2".to_owned(), "5-6-7".to_owned(), own, "x-1".to_owned()];
    kept.sort();
    assert_eq!(names(&root.quarantine()), kept);
}

/// A partial nobody holds goes (a 0444 one too); one a download holds stays, and so do names of
/// any other form.
#[test]
fn the_sweep_removes_free_partials_and_skips_a_held_one() {
    let root = TmpRoot::new("sweep-p");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let held_bytes = gguf("sweep-held");
    let held = lib
        .begin_download("m.gguf", &sha(&held_bytes), held_bytes.len() as u64)
        .unwrap();
    let free = sha(b"free");
    let ro = sha(b"read-only");
    let dl = root.downloads();
    std::fs::write(dl.join(format!("{}.part", free.as_hex())), b"x").unwrap();
    let ro_path = dl.join(format!("{}.part", ro.as_hex()));
    std::fs::write(&ro_path, b"y").unwrap();
    chmod(&ro_path, 0o444);
    let upper = format!("{}.part", free.as_hex().to_uppercase());
    std::fs::write(dl.join(&upper), b"z").unwrap();
    std::fs::write(dl.join("notes.txt"), b"z").unwrap();
    // The held partial is another download's: the sweep runs in a second library on the same
    // directories, as a second process would.
    let mut other = Library::open(root.path(), 0).unwrap();
    let swept = other.sweep(|_| true).unwrap();
    let mut removed = swept.removed.clone();
    removed.sort_by_key(|l| format!("{l:?}"));
    let mut want = vec![Leftover::Partial(free), Leftover::Partial(ro)];
    want.sort_by_key(|l| format!("{l:?}"));
    assert_eq!(removed, want);
    let mut kept = vec![
        format!("{}.part", sha(&held_bytes).as_hex()),
        upper,
        "notes.txt".to_owned(),
    ];
    kept.sort();
    assert_eq!(names(&root.downloads()), kept);
    drop(held);
}

/// A blob no row lists goes; a listed one stays, and so does a name that is not a digest.
#[test]
fn the_sweep_removes_a_blob_with_no_row() {
    let root = TmpRoot::new("sweep-o");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let source = root.source("m.gguf", &gguf("sweep-listed"));
    let listed = lib.import_file(&source, None, allow).unwrap();
    let orphan = sha(b"orphan");
    std::fs::write(root.blobs().join(orphan.as_hex()), b"orphan").unwrap();
    std::fs::write(root.blobs().join("README"), b"x").unwrap();
    let swept = lib.sweep(|_| true).unwrap();
    assert_eq!(swept.removed, [Leftover::Orphan(orphan)]);
    assert!(!swept.stopped);
    assert_eq!(
        names(&root.blobs()),
        [listed.digest().as_hex().to_owned(), "README".to_owned()]
    );
}

/// A refused record stops the sweep: nothing is removed, and record was asked once.
#[test]
fn a_refused_record_stops_the_sweep_and_removes_nothing() {
    let root = TmpRoot::new("sweep-stop");
    let mut lib = Library::open(root.path(), 0).unwrap();
    quarantine_dir(&root, &format!("{GONE_PID}-1"));
    std::fs::write(root.blobs().join(sha(b"o").as_hex()), b"o").unwrap();
    let mut asked = 0;
    let swept = lib
        .sweep(|_| {
            asked += 1;
            false
        })
        .unwrap();
    assert_eq!(asked, 1);
    assert!(swept.stopped);
    assert!(swept.removed.is_empty());
    assert_eq!(names(&root.quarantine()).len(), 1);
    assert_eq!(names(&root.blobs()).len(), 1);
}

/// The kind names are stable: they are the audit entry's.
#[test]
fn leftover_kinds_are_stable() {
    assert_eq!(Leftover::Quarantine { pid: 1, n: 2 }.kind(), "quarantine");
    assert_eq!(Leftover::Partial(sha(b"a")).kind(), "partial");
    assert_eq!(Leftover::Orphan(sha(b"a")).kind(), "orphan_blob");
}

/// Only `<pid>-<n>` in the form the library writes is a quarantine name.
#[test]
fn quarantine_names_are_exact() {
    assert_eq!(quarantine_name("12-3"), Some((12, 3)));
    for bad in [
        "012-3", "12-03", "+12-3", "12-", "-3", "12-3-4", "a-3", "12_3",
    ] {
        assert_eq!(quarantine_name(bad), None, "{bad}");
    }
}

/// This process is alive; a pid above any the kernel gives, or one it cannot name, is not.
#[test]
fn alive_tells_this_process_from_a_gone_one() {
    assert!(alive(std::process::id()));
    assert!(!alive(GONE_PID));
    assert!(!alive(u32::MAX));
    assert!(!alive(0));
}
