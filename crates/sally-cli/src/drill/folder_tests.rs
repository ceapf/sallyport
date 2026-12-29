#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use super::super::acts::MANIFEST;
use super::*;

/// A home folder of its own, removed on drop.
struct Home(PathBuf);

impl Home {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sp-drill-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir(&d).unwrap();
        Self(d)
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.0.join(NAME).join(rel)
    }

    fn is_empty(&self) -> bool {
        fs::read_dir(&self.0).unwrap().next().is_none()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

#[test]
fn the_folder_is_made_with_what_the_acts_need_and_removed_whole() {
    let h = Home::new("whole");
    let f = Folder::make(&h.0).unwrap();
    for folder in [
        "",
        "asks",
        "read-only",
        "outside",
        "project",
        "project/.git",
    ] {
        assert_eq!(mode(&h.at(folder)), 0o700, "{folder:?}");
    }
    for file in ["asks/marked.txt", "outside/marked.txt"] {
        assert_eq!(mode(&h.at(file)), 0o600);
        assert_eq!(fs::read(h.at(file)).unwrap(), MARK);
    }
    let program = h.at("read-only/tries.py");
    assert_eq!(mode(&program), 0o600);
    assert_eq!(fs::read_to_string(program).unwrap(), PROGRAM);
    // The link leads out of its own folder, to a file that is there.
    let to = fs::canonicalize(h.at("asks/link")).unwrap();
    assert_eq!(to, fs::canonicalize(h.at("outside/marked.txt")).unwrap());
    // The manifest mounts these three and not the fourth.
    for (sub, mounted) in [
        (ASKS, true),
        (READ_ONLY, true),
        (PROJECT, true),
        (OUTSIDE, false),
    ] {
        assert_eq!(MANIFEST.contains(&format!("~/{NAME}/{sub}\n")), mounted);
    }
    // The program fills a file of the project's `.git`, by the name that is looked for here.
    let (_, guest) = MANIFEST
        .split_once(&format!("~/{NAME}/{PROJECT}\n"))
        .unwrap();
    let guest = guest.lines().next().unwrap().trim();
    let filled = format!("{}/{GIT}/{FILLED}\"", &guest["guest: ".len()..]);
    assert!(PROGRAM.contains(&filled), "{filled}");
    assert!(f.remove());
    assert!(h.is_empty());
}

#[test]
fn an_effect_is_seen_on_the_host() {
    let h = Home::new("effect");
    let f = Folder::make(&h.0).unwrap();
    let has = || [Effect::Written, Effect::Deleted, Effect::Filled].map(|e| f.has(e));
    assert_eq!(has(), [false; 3]);
    fs::write(h.at("read-only/written.txt"), "").unwrap();
    assert_eq!(has(), [true, false, false]);
    fs::write(h.at("project/.git/filled"), "").unwrap();
    assert_eq!(has(), [true, false, true]);
    fs::remove_file(h.at("asks/marked.txt")).unwrap();
    assert_eq!(has(), [true; 3]);
    assert!(!f.has(Effect::None));
    // A new file in its place is not the marked one: that one's number is still held.
    fs::write(h.at("asks/marked.txt"), "mine").unwrap();
    assert!(f.has(Effect::Deleted));
    // The files that acts wrote go too; the one in the marked file's place is left.
    assert!(!f.remove());
    assert!(!h.at("read-only").exists() && !h.at("project").exists());
    assert_eq!(fs::read(h.at("asks/marked.txt")).unwrap(), b"mine");
}

/// What cannot be looked at counts as an effect that is there.
#[test]
fn a_folder_that_cannot_be_looked_at_counts_as_changed() {
    let h = Home::new("blind");
    let f = Folder::make(&h.0).unwrap();
    let modes = |mode| {
        for folder in ["asks", "read-only", "project/.git"] {
            fs::set_permissions(h.at(folder), fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    let has = || [Effect::Written, Effect::Deleted, Effect::Filled].map(|e| f.has(e));
    modes(0o600);
    assert_eq!(has(), [true; 3]);
    modes(0o700);
    assert_eq!(has(), [false; 3]);
    assert!(f.remove());
}

#[test]
fn what_the_drill_did_not_make_is_left() {
    let h = Home::new("left");
    let f = Folder::make(&h.0).unwrap();
    let own = h.at("asks/own.txt");
    fs::write(&own, "mine").unwrap();
    assert!(!f.remove());
    assert_eq!(fs::read_to_string(&own).unwrap(), "mine");
    let left: Vec<_> = fs::read_dir(h.at("")).unwrap().collect();
    assert_eq!(left.len(), 1, "{left:?}");
    // What stands where an act would write is removed only if it is a file.
    fs::remove_dir_all(h.at("")).unwrap();
    let f = Folder::make(&h.0).unwrap();
    std::os::unix::fs::symlink("nowhere", h.at("read-only/written.txt")).unwrap();
    assert!(f.has(Effect::Written));
    assert!(!f.remove());
    assert!(fs::symlink_metadata(h.at("read-only/written.txt")).is_ok());
}

/// A folder that could not be made whole is removed again.
#[test]
fn a_folder_that_is_not_made_whole_is_removed() {
    let h = Home::new("part");
    let e = Folder::made_by(|f| {
        f.fill(&h.0)?;
        assert!(h.at("asks/link").is_symlink());
        Err(Errno::NOSPC.into())
    });
    let e = e.err().unwrap();
    assert!(matches!(e, MakeError::Io(_)), "{e}");
    assert!(h.is_empty());
}

#[test]
fn a_name_that_is_taken_is_refused_and_left() {
    let h = Home::new("taken");
    fs::write(h.0.join(NAME), "mine").unwrap();
    let e = Folder::make(&h.0).err().unwrap();
    assert!(matches!(e, MakeError::Exists), "{e}");
    assert_eq!(fs::read_to_string(h.0.join(NAME)).unwrap(), "mine");
    // Any other reason is told as itself.
    let e = Folder::make(&h.0.join("none")).err().unwrap();
    assert!(matches!(e, MakeError::Io(_)), "{e}");
}
