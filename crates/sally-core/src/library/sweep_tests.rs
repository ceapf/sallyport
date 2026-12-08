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

/// A pid that is alive and not this process's: the test runner's parent.
fn live_other_pid() -> u32 {
    let pid = rustix::process::getppid().map_or(1, |p| p.as_raw_nonzero().get().unsigned_abs());
    assert!(alive(pid) && pid != std::process::id());
    pid
}

/// A gone process's quarantine directory goes, its copy first, recorded first, and so does one
/// carrying this process's pid (the sweep runs before this process imports anything, so such a
/// directory is an earlier process's whose pid came round again); a live process's and names of
/// any other form stay.
#[test]
fn the_sweep_removes_only_the_quarantine_of_a_gone_process() {
    let root = TmpRoot::new("sweep-q");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let own = format!("{}-7", std::process::id());
    let live = format!("{}-8", live_other_pid());
    let gone = format!("{GONE_PID}-3");
    for name in [&own, &live, &gone, "x-1", "01-2", "5-6-7"] {
        quarantine_dir(&root, name);
    }
    let q = root.quarantine();
    let swept = lib
        .sweep(|l| {
            let name = match l {
                Leftover::Quarantine { pid, n } => crate::library::quarantine::name(*pid, *n),
                other => panic!("not a quarantine: {other:?}"),
            };
            assert!(names(&q).contains(&name), "recorded after it went: {l:?}");
            true
        })
        .unwrap();
    let mut removed = swept.removed.clone();
    removed.sort_by_key(|l| format!("{l:?}"));
    let mut want = vec![
        Leftover::Quarantine {
            pid: GONE_PID,
            n: 3,
        },
        Leftover::Quarantine {
            pid: std::process::id(),
            n: 7,
        },
    ];
    want.sort_by_key(|l| format!("{l:?}"));
    assert_eq!(removed, want);
    assert!(swept.kept.is_empty());
    let mut kept = vec![
        "01-2".to_owned(),
        "5-6-7".to_owned(),
        live,
        "x-1".to_owned(),
    ];
    kept.sort();
    assert_eq!(names(&root.quarantine()), kept);
}

/// An entry of a leftover's name but not its shape is left as found and never recorded: a
/// directory or a symlink where a partial or a blob goes, a file or a symlink where a quarantine
/// directory goes, and a quarantine directory holding more than its copy, or a copy that is not
/// a file. None of them stops the sweep.
#[test]
fn entries_of_another_shape_are_left_as_found_and_not_recorded() {
    let root = TmpRoot::new("sweep-shape");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let outside = root.source("target.gguf", b"not the library's");
    let (dl, blobs, q) = (root.downloads(), root.blobs(), root.quarantine());
    std::fs::create_dir(dl.join(format!("{}.part", sha(b"dir-part").as_hex()))).unwrap();
    let link_part = format!("{}.part", sha(b"link-part").as_hex());
    std::os::unix::fs::symlink(&outside, dl.join(&link_part)).unwrap();
    std::fs::create_dir(blobs.join(sha(b"dir-blob").as_hex())).unwrap();
    std::os::unix::fs::symlink(&outside, blobs.join(sha(b"link-blob").as_hex())).unwrap();
    std::fs::write(q.join(format!("{GONE_PID}-1")), b"a file").unwrap();
    std::os::unix::fs::symlink(root.path(), q.join(format!("{GONE_PID}-2"))).unwrap();
    quarantine_dir(&root, &format!("{GONE_PID}-3"));
    std::fs::write(q.join(format!("{GONE_PID}-3")).join("extra"), b"x").unwrap();
    std::fs::create_dir_all(q.join(format!("{GONE_PID}-4")).join("blob")).unwrap();
    let before = [names(&dl), names(&blobs), names(&q)];
    let swept = lib
        .sweep(|l| panic!("recorded a leftover of another shape: {l:?}"))
        .unwrap();
    assert_eq!(swept, Swept::default());
    assert_eq!([names(&dl), names(&blobs), names(&q)], before);
    assert_eq!(std::fs::read(&outside).unwrap(), b"not the library's");
    assert_eq!(
        names(&q.join(format!("{GONE_PID}-3"))),
        ["blob".to_owned(), "extra".to_owned()]
    );
}

/// A gone process's empty quarantine directory (killed before its copy was made) goes.
#[test]
fn an_empty_quarantine_of_a_gone_process_goes() {
    let root = TmpRoot::new("sweep-q-empty");
    let mut lib = Library::open(root.path(), 0).unwrap();
    std::fs::create_dir(root.quarantine().join(format!("{GONE_PID}-5"))).unwrap();
    let swept = lib.sweep(|_| true).unwrap();
    assert_eq!(
        swept.removed,
        [Leftover::Quarantine {
            pid: GONE_PID,
            n: 5
        }]
    );
    assert!(names(&root.quarantine()).is_empty());
}

/// A leftover whose entry changed shape between the listing and its removal is kept, reported
/// as kept, and is not an error; one already gone counts as removed.
#[test]
fn a_leftover_changed_before_its_removal_is_kept() {
    let root = TmpRoot::new("sweep-race");
    let lib = Library::open(root.path(), 0).unwrap();
    let part = sha(b"raced-part");
    std::fs::create_dir(root.downloads().join(format!("{}.part", part.as_hex()))).unwrap();
    let blob = sha(b"raced-blob");
    std::fs::create_dir(root.blobs().join(blob.as_hex())).unwrap();
    let q = root.quarantine();
    std::fs::write(q.join(format!("{GONE_PID}-1")), b"a file").unwrap();
    quarantine_dir(&root, &format!("{GONE_PID}-2"));
    std::fs::write(q.join(format!("{GONE_PID}-2")).join("extra"), b"x").unwrap();
    std::fs::create_dir_all(q.join(format!("{GONE_PID}-3")).join("blob")).unwrap();
    let quarantine = |n| Leftover::Quarantine { pid: GONE_PID, n };
    for leftover in [
        Leftover::Partial(part),
        Leftover::Orphan(blob),
        quarantine(1),
        quarantine(2),
        quarantine(3),
    ] {
        assert_eq!(
            remove(&lib, &leftover).unwrap(),
            Removal::Kept,
            "{leftover:?}"
        );
    }
    assert_eq!(
        remove(&lib, &Leftover::Orphan(sha(b"never there"))).unwrap(),
        Removal::Gone
    );
    assert_eq!(remove(&lib, &quarantine(9)).unwrap(), Removal::Gone);
    assert_eq!(names(&q).len(), 3);
}

/// A partial replaced after the listing by a symlink or by nothing is skipped as a held one is
/// (one whose mode refuses reading: `entries_it_cannot_read_are_left_as_found`). The control,
/// a plain partial, is held free. (No socket leg: under a long temporary directory its path can
/// pass the socket address limit.)
#[test]
fn a_partial_that_cannot_be_opened_as_a_file_is_not_held_free() {
    let root = TmpRoot::new("sweep-hold");
    let lib = Library::open(root.path(), 0).unwrap();
    let dl = root.downloads();
    let outside = root.source("target.gguf", b"x");
    std::os::unix::fs::symlink(&outside, dl.join("link.part")).unwrap();
    std::fs::write(dl.join("plain.part"), b"x").unwrap();
    assert!(matches!(
        hold(&lib.dirs.downloads, "plain.part"),
        Held::Free(_)
    ));
    for name in ["link.part", "absent.part"] {
        assert!(
            matches!(hold(&lib.dirs.downloads, name), Held::Busy),
            "{name}"
        );
    }
}

/// The owner can read any mode, so the mode legs below need a user other than root.
fn not_root() -> bool {
    !rustix::process::geteuid().is_root()
}

/// Entries the sweep cannot read to tell their shape (a gone process's quarantine directory and
/// a partial, each mode 0000) are left as found and never recorded; they do not stop the sweep,
/// which still removes the leftover beside them.
#[test]
fn entries_it_cannot_read_are_left_as_found() {
    if !not_root() {
        return;
    }
    let root = TmpRoot::new("sweep-mode");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let locked_q = root.quarantine().join(format!("{GONE_PID}-1"));
    std::fs::create_dir(&locked_q).unwrap();
    chmod(&locked_q, 0o000);
    let locked_part = root
        .downloads()
        .join(format!("{}.part", sha(b"locked").as_hex()));
    std::fs::write(&locked_part, b"x").unwrap();
    chmod(&locked_part, 0o000);
    let orphan = sha(b"beside");
    std::fs::write(root.blobs().join(orphan.as_hex()), b"o").unwrap();
    let swept = lib.sweep(|_| true);
    chmod(&locked_q, 0o700);
    chmod(&locked_part, 0o600);
    assert_eq!(swept.unwrap().removed, [Leftover::Orphan(orphan)]);
    assert!(locked_q.is_dir() && locked_part.is_file());
}

/// A removal that fails for a reason other than a changed entry (a library directory made
/// read-only, a quarantine directory that cannot be opened) is an error, not a kept leftover.
#[test]
fn a_removal_that_fails_otherwise_is_an_error() {
    if !not_root() {
        return;
    }
    let root = TmpRoot::new("sweep-rm-err");
    let lib = Library::open(root.path(), 0).unwrap();
    let orphan = sha(b"stuck");
    std::fs::write(root.blobs().join(orphan.as_hex()), b"o").unwrap();
    chmod(&root.blobs(), 0o500);
    let blob = remove(&lib, &Leftover::Orphan(orphan));
    chmod(&root.blobs(), 0o700);
    assert_eq!(blob.unwrap_err().code(), "io_error");
    let q = root.quarantine().join(format!("{GONE_PID}-1"));
    std::fs::create_dir(&q).unwrap();
    chmod(&q, 0o000);
    let dir = remove(
        &lib,
        &Leftover::Quarantine {
            pid: GONE_PID,
            n: 1,
        },
    );
    chmod(&q, 0o700);
    assert_eq!(dir.unwrap_err().code(), "io_error");
}

/// A name that is not UTF-8 counts in a quarantine directory's shape: beside the copy, it makes
/// the directory one of another shape, left as found.
#[test]
fn a_quarantine_holding_a_name_that_is_not_utf8_is_left_as_found() {
    use std::os::unix::ffi::OsStrExt as _;
    let root = TmpRoot::new("sweep-q-bytes");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let name = format!("{GONE_PID}-4");
    quarantine_dir(&root, &name);
    let odd = std::ffi::OsStr::from_bytes(b"\xff\xfe");
    std::fs::write(root.quarantine().join(&name).join(odd), b"x").unwrap();
    let swept = lib.sweep(|l| panic!("recorded a leftover of another shape: {l:?}"));
    assert_eq!(swept.unwrap(), Swept::default());
    assert!(root.quarantine().join(&name).join("blob").is_file());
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
