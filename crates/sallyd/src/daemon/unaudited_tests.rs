//! Unit tests of the notes of unaudited stops, on real folders.

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use super::*;

/// A folder in the locked directory's place, removed at the end.
struct State(PathBuf, OwnedFd);

impl State {
    fn make(name: &str) -> Self {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/unaudited-tests")
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY;
        let fd = sally_core::fd::open(d.as_path(), flags, Mode::empty()).unwrap();
        Self(d, fd)
    }

    fn notes(&self) -> Notes {
        Notes::open(&self.1).unwrap()
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join("unaudited").join(name)
    }

    /// The names in the folder, sorted.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.0.join("unaudited"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort_unstable();
        names
    }
}

impl Drop for State {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn note(session: &str) -> Unaudited {
    Unaudited::now(session, "sandbox.stop", "request").unwrap()
}

/// [`Notes::settle`] with an append that takes everything, and what it was given.
fn settled(notes: &Notes) -> (Result<usize, NoteError>, Vec<String>) {
    let mut given = Vec::new();
    let got = notes.settle(|e| {
        given.push(format!("{e:?}"));
        Ok::<(), &str>(())
    });
    (got, given)
}

#[test]
fn the_names_and_bounds_are_pinned() {
    assert_eq!((UNAUDITED, MAX_NOTES), (c"unaudited", 1024));
}

/// Its folder and its file are the user's alone, and the file holds the note and no more.
#[test]
fn a_note_is_a_private_file_named_after_its_session() {
    let s = State::make("private");
    let n = s.notes();
    n.write(&note("s-1")).unwrap();
    assert_eq!(s.names(), ["s-1"]);
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
        (mode(s.0.join("unaudited")), mode(s.file("s-1"))),
        (0o700, 0o600)
    );
    let bytes = std::fs::read(s.file("s-1")).unwrap();
    assert!(Unaudited::parse(&bytes).is_ok());
    // One already there, and the rest of a write that was cut off, make no difference.
    std::fs::write(s.file(".s-1"), b"half").unwrap();
    let again = note("s-1");
    n.write(&again).unwrap();
    assert_eq!(s.names(), ["s-1"]);
    let bytes = std::fs::read(s.file("s-1")).unwrap();
    assert_eq!(Unaudited::parse(&bytes).unwrap(), again);
    n.remove("s-1").unwrap();
    assert!(s.names().is_empty());
    n.remove("s-1").unwrap();
}

/// A link in the place of the temporary file is not written through.
#[test]
fn a_note_is_never_written_through_a_link() {
    let s = State::make("link-out");
    let n = s.notes();
    let other = s.0.join("other");
    std::fs::write(&other, b"kept").unwrap();
    symlink(&other, s.file(".s-1")).unwrap();
    symlink(&other, s.file("s-1")).unwrap();
    n.write(&note("s-1")).unwrap();
    assert_eq!(std::fs::read(&other).unwrap(), b"kept");
    assert!(s.file("s-1").symlink_metadata().unwrap().is_file());
}

#[test]
fn the_folder_must_be_the_users_own() {
    let s = State::make("folder");
    drop(s.notes());
    std::fs::set_permissions(
        s.0.join("unaudited"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    let why = Notes::open(&s.1).unwrap_err().to_string();
    assert!(why.contains("0700"), "{why}");
    std::fs::remove_dir(s.0.join("unaudited")).unwrap();
    let elsewhere = s.0.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&elsewhere, s.0.join("unaudited")).unwrap();
    assert!(Notes::open(&s.1).is_err());
    // What is no folder is not even opened: a FIFO there would hold the start.
    std::fs::remove_file(s.0.join("unaudited")).unwrap();
    std::fs::write(s.0.join("unaudited"), b"").unwrap();
    let e = Notes::open(&s.1).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(Errno::NOTDIR.raw_os_error()), "{e}");
}

/// The next start writes one entry for each note, in its session's name, and removes it. What
/// is left of a note that was never made is removed without one.
#[test]
fn the_next_start_writes_an_entry_for_each_note() {
    let s = State::make("settle");
    s.notes().write(&note("s-2")).unwrap();
    s.notes().write(&note("s-1")).unwrap();
    std::fs::write(s.file(".s-3"), b"{\"sess").unwrap();
    let (got, given) = settled(&s.notes());
    assert_eq!(got.unwrap(), 2);
    assert_eq!(given.len(), 2);
    for (entry, id) in given.iter().zip(["s-1", "s-2"]) {
        assert!(entry.contains("session.unaudited_stop"), "{entry}");
        assert!(entry.contains(id), "{entry}");
    }
    assert!(s.names().is_empty());
    let (got, given) = settled(&s.notes());
    assert_eq!((got.unwrap(), given.len()), (0, 0));
}

/// The log refuses the second of three: the start is refused, the first is done, and the second
/// and the third are there for the next start.
#[test]
fn a_refused_entry_keeps_its_note_and_refuses_the_start() {
    let s = State::make("refused");
    for id in ["s-1", "s-2", "s-3"] {
        s.notes().write(&note(id)).unwrap();
    }
    let mut asked = 0;
    let got = s.notes().settle(|_| {
        asked += 1;
        if asked == 2 {
            Err("the disk is full")
        } else {
            Ok(())
        }
    });
    let why = got.unwrap_err().to_string();
    assert!(why.contains("unaudited/s-2"), "{why}");
    assert!(why.contains("the disk is full"), "{why}");
    assert_eq!(asked, 2);
    assert_eq!(s.names(), ["s-2", "s-3"]);
}

/// One file that is not a note refuses the start and is named, and no entry is written for the
/// good note beside it.
#[test]
fn a_file_that_is_no_note_refuses_the_start() {
    type Plant = fn(&State);
    let whole = |s: &str| note(s).to_json();
    let plants: [(&str, Plant); 6] = [
        ("is not a note", |s| {
            std::fs::write(s.file("s-2"), b"{}").unwrap();
        }),
        ("another session", |s| {
            std::fs::write(s.file("s-2"), note("s-9").to_json()).unwrap();
        }),
        ("too long", |s| {
            let long = format!("{:<300}", note("s-2").to_json());
            std::fs::write(s.file("s-2"), long).unwrap();
        }),
        ("symbolic link", |s| {
            let other = s.0.join("other");
            std::fs::write(&other, note("s-2").to_json()).unwrap();
            symlink(other, s.file("s-2")).unwrap();
        }),
        ("is not a file", |s| {
            std::fs::create_dir(s.file("s-2")).unwrap();
        }),
        ("is not a file", |s| {
            let mode = Mode::RUSR | Mode::WUSR;
            let path = s.file("s-2");
            rustix::fs::mknodat(rustix::fs::CWD, &path, FileType::Fifo, mode, 0).unwrap();
        }),
    ];
    for (i, (why, plant)) in plants.into_iter().enumerate() {
        let s = State::make(&format!("no-note-{i}"));
        s.notes().write(&note("s-1")).unwrap();
        plant(&s);
        let (got, given) = settled(&s.notes());
        let text = got.unwrap_err().to_string();
        assert!(text.contains("unaudited/s-2"), "{text}");
        assert!(text.contains(why), "{text}");
        assert!(given.is_empty(), "{given:?}");
        assert_eq!(s.names(), ["s-1", "s-2"]);
    }
    assert_ne!(whole("s-1"), whole("s-2"));
}

/// The bound on files is inclusive.
#[test]
fn too_many_notes_refuse_the_start() {
    let s = State::make("many");
    drop(s.notes());
    let one = note("s-0").to_json();
    for i in 0..=MAX_NOTES {
        let id = format!("s-{i}");
        std::fs::write(s.file(&id), one.replace("s-0", &id)).unwrap();
    }
    let (got, given) = settled(&s.notes());
    let why = got.unwrap_err().to_string();
    assert!(why.contains("more than 1024"), "{why}");
    assert!(given.is_empty());
    std::fs::remove_file(s.file("s-0")).unwrap();
    assert_eq!(settled(&s.notes()).0.unwrap(), MAX_NOTES);
}
