#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::egress::scratch::{Scratch, scratch};

/// A session's folder in one of its own.
fn folder() -> (Scratch, PathBuf) {
    static MADE: AtomicUsize = AtomicUsize::new(0);
    let name = MADE.fetch_add(1, Ordering::Relaxed).to_string();
    let above = scratch("record-file-tests", &name);
    let session = above.join("s-1");
    fs::create_dir(&session).unwrap();
    (above, session)
}

/// The file is new, the user's alone, and has what was added in its order.
#[test]
fn a_file_is_made_for_the_user_alone_and_grows_by_what_is_added() {
    let (_above, session) = folder();
    let mut file = RecordFile::create(&session, b"head").unwrap();
    assert_eq!(file.written(), 4);
    file.add(b"one").unwrap();
    file.add(b"").unwrap();
    file.add(b"two").unwrap();
    assert_eq!(file.written(), 10);
    file.check().unwrap();
    let path = session.join("record");
    assert_eq!(fs::read(&path).unwrap(), b"headonetwo");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
}

/// A name that is taken is refused and what stands there is left as it is, a link's target too.
#[test]
fn a_taken_name_is_refused_and_not_written() {
    let (_above, session) = folder();
    let path = session.join("record");
    fs::write(&path, "mine").unwrap();
    let e = RecordFile::create(&session, b"head").unwrap_err();
    assert!(
        e.to_string()
            .starts_with("the recording's file could not be made: "),
        "{e}"
    );
    assert_eq!(fs::read(&path).unwrap(), b"mine");
    fs::remove_file(&path).unwrap();
    let elsewhere = session.join("elsewhere");
    symlink(&elsewhere, &path).unwrap();
    RecordFile::create(&session, b"head").unwrap_err();
    assert!(!elsewhere.exists());
    fs::remove_file(&path).unwrap();
    RecordFile::create(&session, b"head").unwrap();
}

/// A session's folder that is not there makes no file.
#[test]
fn no_folder_no_file() {
    let (_above, session) = folder();
    let e = RecordFile::create(&session.join("none"), b"head").unwrap_err();
    assert!(matches!(e, FileError::Io(..)), "{e}");
}

/// Whatever is done to the file under its name, nothing more is added, and the look that a close
/// takes finds it too. Control: the same file with nothing done to it.
#[test]
fn a_file_that_is_not_as_written_gets_nothing_more() {
    type Harm = fn(&Path);
    let harms: [(&str, Harm); 6] = [
        ("gone", |p| fs::remove_file(p).unwrap()),
        ("moved", |p| fs::rename(p, p.with_extension("old")).unwrap()),
        ("a second name", |p| {
            fs::hard_link(p, p.with_extension("two")).unwrap();
        }),
        ("another file of the same bytes", |p| {
            let bytes = fs::read(p).unwrap();
            fs::write(p.with_extension("new"), bytes).unwrap();
            fs::rename(p.with_extension("new"), p).unwrap();
        }),
        ("cut", |p| {
            fs::OpenOptions::new()
                .write(true)
                .open(p)
                .unwrap()
                .set_len(5)
                .unwrap();
        }),
        ("longer", |p| {
            use std::io::Write as _;
            let mut f = fs::OpenOptions::new().append(true).open(p).unwrap();
            f.write_all(b"x").unwrap();
        }),
    ];
    for (what, harm) in harms {
        let (_above, session) = folder();
        let mut file = RecordFile::create(&session, b"head").unwrap();
        file.add(b"one").unwrap();
        harm(&session.join("record"));
        let before = file.file.metadata().unwrap().len();
        assert!(matches!(file.check(), Err(FileError::Changed)), "{what}");
        assert!(
            matches!(file.add(b"two"), Err(FileError::Changed)),
            "{what}"
        );
        assert_eq!(file.file.metadata().unwrap().len(), before, "{what}");
        assert_eq!(file.written(), 7, "{what}");
    }
    let (_above, session) = folder();
    let mut file = RecordFile::create(&session, b"head").unwrap();
    file.add(b"one").unwrap();
    file.check().unwrap();
    file.add(b"two").unwrap();
}

/// Each part of the comparison counts by itself.
#[test]
fn a_file_is_as_written_only_when_every_part_agrees() {
    let (_above, session) = folder();
    let file = RecordFile::create(&session, b"head").unwrap();
    let stat = fstat(&file.file).unwrap();
    assert_eq!(stat.st_ino, file.file.metadata().unwrap().ino());
    assert!(as_written(&stat, &stat, 4));
    assert!(!as_written(&stat, &stat, 3));
    let mut other = stat;
    other.st_dev += 1;
    assert!(!as_written(&stat, &other, 4));
    let mut other = stat;
    other.st_ino += 1;
    assert!(!as_written(&stat, &other, 4));
    let mut two = stat;
    two.st_nlink = 2;
    assert!(!as_written(&two, &two, 4));
    let mut odd = stat;
    odd.st_size = -1;
    assert!(!as_written(&odd, &odd, 4));
}
