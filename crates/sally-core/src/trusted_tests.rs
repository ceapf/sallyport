#![allow(clippy::unwrap_used)]

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rustix::io::Errno;

use super::{FileFacts, Refusal, file_ok, folder_ok, read_trusted, split};

const ME: u32 = 1000;
const REG: u32 = 0o100_000;
const DIR: u32 = 0o040_000;

fn file(mode: u32) -> FileFacts {
    FileFacts {
        mode: REG | mode,
        uid: ME,
        nlink: 1,
        size: 10,
    }
}

/// The control first: a private regular file of the user, one link, within the bound.
#[test]
fn a_private_file_of_the_user_passes() {
    for mode in [0o600, 0o644, 0o400, 0o755] {
        assert_eq!(file_ok(&file(mode), ME, 10), Ok(()), "{mode:o}");
    }
}

#[test]
fn each_file_check_refuses_on_its_own() {
    let dir = FileFacts {
        mode: DIR | 0o700,
        ..file(0)
    };
    assert_eq!(file_ok(&dir, ME, 10), Err(Refusal::NotRegular));
    let fifo = FileFacts {
        mode: 0o010_000 | 0o600,
        ..file(0)
    };
    assert_eq!(file_ok(&fifo, ME, 10), Err(Refusal::NotRegular));
    for mode in [0o620, 0o602, 0o020, 0o002] {
        assert_eq!(
            file_ok(&file(mode), ME, 10),
            Err(Refusal::Writable),
            "{mode:o}"
        );
    }
    for uid in [0, ME + 1, ME - 1] {
        let f = FileFacts { uid, ..file(0o600) };
        assert_eq!(file_ok(&f, ME, 10), Err(Refusal::OtherOwner), "{uid}");
    }
    for nlink in [2, 3] {
        let f = FileFacts {
            nlink,
            ..file(0o600)
        };
        assert_eq!(file_ok(&f, ME, 10), Err(Refusal::HardLinks), "{nlink}");
    }
    // Removed or replaced after the open (an install renaming a new lock over it).
    let gone = FileFacts {
        nlink: 0,
        ..file(0o600)
    };
    assert_eq!(file_ok(&gone, ME, 10), Err(Refusal::Unlinked));
}

/// The size bound is exact: `max` bytes pass, one more is refused, and a negative size (never
/// from a regular file) is refused too.
#[test]
fn the_size_bound_is_exact() {
    let sized = |size| FileFacts {
        size,
        ..file(0o600)
    };
    assert_eq!(file_ok(&sized(10), ME, 10), Ok(()));
    assert_eq!(file_ok(&sized(0), ME, 10), Ok(()));
    assert_eq!(file_ok(&sized(11), ME, 10), Err(Refusal::TooLarge(10)));
    assert_eq!(file_ok(&sized(-1), ME, 10), Err(Refusal::TooLarge(10)));
}

#[test]
fn a_folder_is_root_s_or_the_user_s_and_private_to_writes() {
    let at = Path::new("/x");
    for (mode, uid) in [(0o755, 0), (0o700, ME), (0o555, ME), (0o711, 0)] {
        assert_eq!(folder_ok(DIR | mode, uid, ME, at), Ok(()), "{mode:o} {uid}");
    }
    for mode in [0o775, 0o757, 0o1777, 0o770, 0o702] {
        assert_eq!(
            folder_ok(DIR | mode, ME, ME, at),
            Err(Refusal::FolderWritable(at.to_owned())),
            "{mode:o}"
        );
    }
    for uid in [1, ME + 1, ME - 1] {
        assert_eq!(
            folder_ok(DIR | 0o755, uid, ME, at),
            Err(Refusal::FolderOwner(at.to_owned())),
            "{uid}"
        );
    }
}

#[test]
fn the_path_splits_into_its_folders_and_its_file() {
    let os = OsStr::new;
    assert_eq!(
        split(Path::new("/a/b/c.toml")).unwrap(),
        (vec![os("a"), os("b")], os("c.toml"))
    );
    assert_eq!(split(Path::new("/c")).unwrap(), (vec![], os("c")));
    assert_eq!(
        split(Path::new("/a/./c")).unwrap(),
        (vec![os("a")], os("c"))
    );
    assert_eq!(
        split(Path::new("/a//c/")).unwrap(),
        (vec![os("a")], os("c"))
    );
    assert_eq!(split(Path::new("a/c")), Err(Refusal::NotAbsolute));
    assert_eq!(split(Path::new("./c")), Err(Refusal::NotAbsolute));
    assert_eq!(split(Path::new("c")), Err(Refusal::NotAbsolute));
    assert_eq!(split(Path::new("/a/../c")), Err(Refusal::ParentComponent));
    assert_eq!(split(Path::new("/")), Err(Refusal::NoFileName));
    assert_eq!(split(Path::new("")), Err(Refusal::NotAbsolute));
}

/// Every refusal says its check; a folder's names the folder.
#[test]
fn each_refusal_names_its_check() {
    let d = PathBuf::from("/h/x");
    let cases = [
        (Refusal::NotAbsolute, "is not an absolute path"),
        (Refusal::ParentComponent, "has a '..' component"),
        (Refusal::NoFileName, "names no file"),
        (Refusal::Link, "a symlink is not followed"),
        (Refusal::NotRegular, "not a regular file"),
        (Refusal::Writable, "is writable by group or others"),
        (Refusal::OtherOwner, "is owned by another user"),
        (Refusal::HardLinks, "has more than one hard link"),
        (
            Refusal::Unlinked,
            "was removed or replaced while it was read",
        ),
        (Refusal::TooLarge(7), "is larger than 7 bytes"),
        (
            Refusal::FolderLink(d.clone()),
            "/h/x: a symlink is not followed",
        ),
        (Refusal::NotFolder(d.clone()), "/h/x: not a directory"),
        (
            Refusal::FolderWritable(d.clone()),
            "/h/x: folder is writable by group or others",
        ),
        (
            Refusal::FolderOwner(d.clone()),
            "/h/x: folder is owned by another user",
        ),
        (
            Refusal::Busy,
            "another command is changing it or a file beside it",
        ),
        (
            Refusal::Io(Some(d), Errno::ACCESS),
            "/h/x: Permission denied (os error 13)",
        ),
        (
            Refusal::Io(None, Errno::ACCESS),
            "Permission denied (os error 13)",
        ),
    ];
    for (r, text) in cases {
        assert_eq!(r.to_string(), text);
    }
}

/// The reader's own refusals reach the caller naming the file: a relative path is never
/// resolved against the working directory.
#[test]
fn a_relative_path_is_refused_by_the_reader() {
    let e = read_trusted(Path::new("config.toml"), 10).unwrap_err();
    assert_eq!(e.path, "config.toml");
    assert_eq!(e.refusal, Refusal::NotAbsolute);
    assert_eq!(e.to_string(), "config.toml: is not an absolute path");
}

/// A private folder under the target folder (its own modes set, whatever the umask), removed on
/// drop, a failing test included.
pub(super) struct Scratch(pub(super) PathBuf);

impl Scratch {
    pub(super) fn new(tag: &str) -> Self {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/trusted-unit");
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let d = base.join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(d)
    }

    pub(super) fn dir(&self, rel: impl AsRef<Path>, mode: u32) -> PathBuf {
        let d = self.0.join(rel);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
        d
    }

    pub(super) fn file(&self, path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        for d in std::fs::read_dir(&self.0).into_iter().flatten().flatten() {
            let _ = std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A folder on the way needs only search permission: it is opened as a path, never read.
#[test]
fn a_search_only_folder_on_the_way_is_enough() {
    let s = Scratch::new("so");
    let x = s.dir("x", 0o700);
    s.file(&x.join("f"), "ok");
    std::fs::set_permissions(&x, std::fs::Permissions::from_mode(0o311)).unwrap();
    // Control: the folder cannot be listed.
    assert!(std::fs::read_dir(&x).is_err());
    assert_eq!(
        read_trusted(&x.join("f"), 10).unwrap(),
        Some(b"ok".to_vec())
    );
}

/// A file below a regular file: the component on the way is not a folder.
#[test]
fn a_file_on_the_way_is_not_a_folder() {
    let s = Scratch::new("nf");
    let f = s.0.join("plain");
    s.file(&f, "x");
    let e = read_trusted(&f.join("below"), 10).unwrap_err();
    assert_eq!(e.refusal, Refusal::NotFolder(f.clone()));
    // Control: the plain file itself is read.
    assert_eq!(read_trusted(&f, 10).unwrap(), Some(b"x".to_vec()));
}

/// Names are bytes: a folder and a file whose names are not UTF-8 are walked and read like any
/// other, never refused or read under another spelling.
#[test]
fn a_name_that_is_not_utf8_is_walked() {
    use std::os::unix::ffi::OsStrExt;
    let s = Scratch::new("nu");
    let d = s.dir(OsStr::from_bytes(b"d\xff"), 0o700);
    let f = d.join(OsStr::from_bytes(b"f\xfe"));
    s.file(&f, "bytes");
    assert_eq!(read_trusted(&f, 10).unwrap(), Some(b"bytes".to_vec()));
    // Control: a sibling spelled with the replacement character is not the same file.
    let lossy = d.join(f.file_name().unwrap().to_string_lossy().as_ref());
    assert_eq!(read_trusted(&lossy, 10).unwrap(), None);
}
