#![allow(clippy::unwrap_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::super::tests::Scratch;
use super::{ChangeError, Refusal, change_trusted};

const MAX: u64 = 64;

/// Adds `more` to the old text.
fn adding(more: &str) -> impl FnOnce(Option<Vec<u8>>) -> Result<Vec<u8>, &'static str> {
    move |old| Ok([old.unwrap_or_default(), more.as_bytes().to_vec()].concat())
}

fn refusal(e: ChangeError<&'static str>) -> Refusal {
    match e {
        ChangeError::File(e) => e.refusal,
        ChangeError::Unchanged(e) => panic!("the change itself failed: {e}"),
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn names(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| PathBuf::from(e.unwrap().file_name()))
        .collect()
}

/// The old text reaches the change, the new one replaces the file whole, 0600 and nothing beside
/// it.
#[test]
fn a_change_replaces_the_file_whole() {
    let s = Scratch::new("ch-whole");
    let f = s.0.join("f");
    s.file(&f, "old");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let before = std::fs::metadata(&f).unwrap().ino();
    change_trusted(&f, MAX, adding(" new")).unwrap();
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "old new");
    assert_eq!(mode(&f), 0o600);
    assert_ne!(std::fs::metadata(&f).unwrap().ino(), before, "a new file");
    assert_eq!(names(&s.0), [PathBuf::from("f")]);
}

/// A missing file is made, and the folders on the way, 0700.
#[test]
fn a_missing_file_is_made_with_its_folders() {
    let s = Scratch::new("ch-made");
    let f = s.0.join("a/b/f");
    change_trusted(&f, MAX, |old| {
        assert_eq!(old, None);
        Ok::<_, &str>(b"first".to_vec())
    })
    .unwrap();
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "first");
    assert_eq!(
        (mode(&s.0.join("a")), mode(&s.0.join("a/b"))),
        (0o700, 0o700)
    );
}

/// A change that gives no text leaves the file, the same one, and nothing beside it.
#[test]
fn a_change_that_fails_leaves_the_file() {
    let s = Scratch::new("ch-kept");
    let f = s.0.join("f");
    s.file(&f, "old");
    let before = std::fs::metadata(&f).unwrap().ino();
    let e = change_trusted(&f, MAX, |_| Err::<Vec<u8>, _>("no")).unwrap_err();
    assert_eq!(e.to_string(), "no");
    assert!(matches!(e, ChangeError::Unchanged("no")));
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "old");
    assert_eq!(std::fs::metadata(&f).unwrap().ino(), before);
    assert_eq!(names(&s.0), [PathBuf::from("f")]);
}

/// The bound is exact, for the old text and for the new one.
#[test]
fn neither_text_is_over_the_bound() {
    let s = Scratch::new("ch-max");
    let f = s.0.join("f");
    s.file(&f, "1234");
    let e = change_trusted(&f, 5, adding("56")).unwrap_err();
    assert_eq!(refusal(e), Refusal::TooLarge(5));
    let e = change_trusted(&f, 3, |_| Ok::<_, &str>(vec![])).unwrap_err();
    assert_eq!(refusal(e), Refusal::TooLarge(3));
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "1234");
    // Control: a text of exactly the bound.
    change_trusted(&f, 5, adding("5")).unwrap();
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "12345");
}

/// The reader's checks hold for a change too: a link as the file or on the way, a folder or a
/// file that others may write, a component that is no folder, a relative path. Nothing is written
/// anywhere.
#[test]
fn a_change_needs_the_readers_checks() {
    let s = Scratch::new("ch-checks");
    let real = s.0.join("real");
    s.file(&real, "old");
    let link = s.0.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let to_folder = s.0.join("to-folder");
    std::os::unix::fs::symlink(s.dir("folder", 0o700), &to_folder).unwrap();
    let open = s.dir("open", 0o770);
    let shared = s.0.join("shared");
    s.file(&shared, "old");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o620)).unwrap();
    for (path, why) in [
        (link, Refusal::Link),
        (to_folder.join("f"), Refusal::FolderLink(to_folder)),
        (open.join("f"), Refusal::FolderWritable(open.clone())),
        (real.join("f"), Refusal::NotFolder(real.clone())),
        (shared.clone(), Refusal::Writable),
        (PathBuf::from("f"), Refusal::NotAbsolute),
    ] {
        let e = change_trusted(&path, MAX, adding("x")).unwrap_err();
        assert_eq!(refusal(e), why, "{}", path.display());
    }
    assert_eq!(std::fs::read_to_string(&real).unwrap(), "old");
    assert_eq!(std::fs::read_to_string(&shared).unwrap(), "old");
    assert!(names(&s.0.join("folder")).is_empty() && names(&open).is_empty());
}

/// A folder that cannot be written changes nothing, and the error names the file.
#[test]
fn a_folder_that_cannot_be_written_leaves_the_file() {
    let s = Scratch::new("ch-ro");
    let d = s.dir("d", 0o700);
    let f = d.join("f");
    s.file(&f, "old");
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o500)).unwrap();
    let e = change_trusted(&f, MAX, adding("x")).unwrap_err();
    assert!(e.to_string().starts_with(&f.display().to_string()), "{e}");
    assert_eq!(refusal(e), Refusal::Io(None, rustix::io::Errno::ACCESS));
    let below = d.join("sub/f");
    let e = change_trusted(&below, MAX, adding("x")).unwrap_err();
    let sub = Some(d.join("sub"));
    assert_eq!(refusal(e), Refusal::Io(sub, rustix::io::Errno::ACCESS));
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "old");
    assert_eq!(names(&d), [PathBuf::from("f")]);
}

/// One change at a time: while one runs, another is refused and changes nothing; after it, the
/// folder is free again.
#[test]
fn a_second_change_waits_for_no_one_and_undoes_nothing() {
    let s = Scratch::new("ch-lock");
    let f = s.0.join("f");
    s.file(&f, "old");
    change_trusted(&f, MAX, |old| {
        let e = change_trusted(&f, MAX, adding(" second")).unwrap_err();
        assert_eq!(refusal(e), Refusal::Busy);
        Ok::<_, &str>([old.unwrap(), b" first".to_vec()].concat())
    })
    .unwrap();
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "old first");
    change_trusted(&f, MAX, adding(" third")).unwrap();
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "old first third");
}

/// What a killed change left beside the file is not in the way; a folder by that name is, and is
/// left alone.
#[test]
fn what_a_killed_change_left_is_not_in_the_way() {
    let s = Scratch::new("ch-stale");
    let f = s.0.join("f");
    s.file(&f, "old");
    s.file(&s.0.join(".f.new"), "half");
    change_trusted(&f, MAX, adding("!")).unwrap();
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "old!");
    assert_eq!(names(&s.0), [PathBuf::from("f")]);
    let taken = s.dir(".f.new", 0o700);
    let e = change_trusted(&f, MAX, adding("!")).unwrap_err();
    assert_eq!(refusal(e), Refusal::Io(None, rustix::io::Errno::ISDIR));
    assert!(taken.is_dir());
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "old!");
}

/// A name that a rename cannot replace (a folder): the new file does not stay beside it.
#[test]
fn a_change_that_cannot_be_put_in_place_leaves_nothing_beside() {
    let s = Scratch::new("ch-dir");
    let d = s.dir("f", 0o700);
    let e = change_trusted(&d, MAX, adding("x")).unwrap_err();
    assert_eq!(refusal(e), Refusal::NotRegular);
    // The reader's check refuses it first, so the step is called by itself.
    let (dir, name) = super::locked_folder(&d).unwrap();
    assert_eq!(
        super::replace(&dir, name, b"x"),
        Err(rustix::io::Errno::ISDIR)
    );
    assert_eq!(names(&s.0), [PathBuf::from("f")]);
}
