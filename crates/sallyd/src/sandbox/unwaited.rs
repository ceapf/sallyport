//! The entries of one session's end that its stop did not wait for, and the note that says so.
//!
//! Whoever stops waiting for an entry says it here ([`Unwaited::leave`]), whoever wrote it says
//! how that ended ([`Unwaited::ended`]). While one of them is still to be written, or was refused,
//! the session has a note outside the log (`daemon::unaudited`), from which the next start writes
//! that the stop has no entry. Once all of them are written the note goes.
//!
//! The two sides run on different threads. The counts are under one lock and the file under
//! another, which is taken for longer: every change to the file looks at the counts again, so
//! whichever side comes last leaves the file as they say.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sally_core::audit::{Unaudited, Wait};

use crate::daemon::unaudited::Notes;

/// One entry on its way to the log.
#[derive(Debug, Clone)]
pub(crate) struct Entrusted {
    wait: Wait,
    state: Arc<Mutex<State>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Its asker waits.
    Awaited,
    /// Its asker left before it had ended.
    Left,
    /// It ended, written or not.
    Ended,
}

impl Entrusted {
    /// An entry asked for now.
    pub(crate) fn begin() -> Self {
        Self {
            wait: Wait::begin(),
            state: Arc::new(Mutex::new(State::Awaited)),
        }
    }

    /// What the entry carries, so that the log says when it is late.
    pub(crate) fn wait(&self) -> &Wait {
        &self.wait
    }
}

#[derive(Debug, Default)]
struct Counts {
    /// Entries left by their askers that have not ended.
    late: usize,
    /// Whether one that was left could not be written. It stays so: no later entry makes up
    /// for it.
    refused: bool,
}

/// The entries one session's end did not wait for.
#[derive(Debug)]
pub(crate) struct Unwaited {
    session: String,
    notes: Arc<Notes>,
    counts: Mutex<Counts>,
    /// Whether the note is there. Held while the file changes.
    file: Mutex<bool>,
}

fn lock<V>(m: &Mutex<V>) -> MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Unwaited {
    pub(crate) fn of(session: &str, notes: Arc<Notes>) -> Self {
        Self {
            session: session.to_owned(),
            notes,
            counts: Mutex::default(),
            file: Mutex::new(false),
        }
    }

    /// `entry`'s asker stops waiting. `false` when the entry has ended: its answer is there or on
    /// its way, and is to be taken.
    pub(crate) fn leave(&self, entry: &Entrusted) -> bool {
        let mut state = lock(&entry.state);
        if *state != State::Awaited || !entry.wait.leave() {
            return false;
        }
        *state = State::Left;
        lock(&self.counts).late += 1;
        true
    }

    /// Leaves `note` for the next start, unless everything it would speak of has been written
    /// meanwhile, or one is there. Blocking.
    ///
    /// # Errors
    /// The note could not be written.
    pub(crate) fn note(&self, note: &Unaudited) -> io::Result<()> {
        let mut there = lock(&self.file);
        if !*there && self.needs_note() {
            self.notes.write(note)?;
            *there = true;
        }
        Ok(())
    }

    /// `entry` ended, `written` or not. Takes the note away when it was the last one it spoke
    /// of. Blocking.
    ///
    /// # Errors
    /// The note could not be removed: the next start then writes an entry too many.
    pub(crate) fn ended(&self, entry: &Entrusted, written: bool) -> io::Result<()> {
        let was = std::mem::replace(&mut *lock(&entry.state), State::Ended);
        if was != State::Left {
            return Ok(());
        }
        {
            let mut counts = lock(&self.counts);
            counts.late = counts.late.saturating_sub(1);
            counts.refused |= !written;
        }
        let mut there = lock(&self.file);
        if *there && !self.needs_note() {
            self.notes.remove(&self.session)?;
            *there = false;
        }
        Ok(())
    }

    fn needs_note(&self) -> bool {
        let counts = lock(&self.counts);
        counts.late > 0 || counts.refused
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use rustix::fs::{Mode, OFlags};

    use super::*;

    /// The notes' folder in a place of its own, removed at the end.
    struct Folder(PathBuf);

    impl Folder {
        fn make(name: &str) -> (Self, Unwaited) {
            let d = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/unwaited-tests")
                .join(format!("{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            let flags = OFlags::RDONLY | OFlags::DIRECTORY;
            let fd = sally_core::fd::open(d.as_path(), flags, Mode::empty()).unwrap();
            let notes = Arc::new(Notes::open(&fd).unwrap());
            (Self(d), Unwaited::of("s-1", notes))
        }

        fn note(&self) -> Option<String> {
            std::fs::read_to_string(self.0.join("unaudited/s-1")).ok()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn of(event: &str) -> Unaudited {
        Unaudited::now("s-1", event, "request").unwrap()
    }

    #[test]
    fn an_entry_that_ends_while_its_asker_waits_leaves_no_note() {
        let (folder, u) = Folder::make("waits");
        let e = Entrusted::begin();
        u.ended(&e, true).unwrap();
        assert!(!u.leave(&e), "its answer is there");
        u.note(&of("sandbox.stop")).unwrap();
        assert_eq!(folder.note(), None);
        // One that was refused has told its asker so.
        let e = Entrusted::begin();
        u.ended(&e, false).unwrap();
        assert!(!u.leave(&e));
        u.note(&of("sandbox.stop")).unwrap();
        assert_eq!(folder.note(), None);
    }

    /// The note is of the first entry that was left, and goes with the last.
    #[test]
    fn the_note_stays_until_the_last_entry_is_written() {
        let (folder, u) = Folder::make("last");
        let (a, b) = (Entrusted::begin(), Entrusted::begin());
        assert!(u.leave(&a));
        assert!(!u.leave(&a), "once");
        u.note(&of("session.stop")).unwrap();
        assert!(u.leave(&b));
        u.note(&of("sandbox.stop")).unwrap();
        u.ended(&a, true).unwrap();
        assert!(folder.note().unwrap().contains("session.stop"));
        u.ended(&b, true).unwrap();
        assert_eq!(folder.note(), None);
        // A later one is noted again.
        let c = Entrusted::begin();
        assert!(u.leave(&c));
        u.note(&of("sandbox.stop_failed")).unwrap();
        assert!(folder.note().unwrap().contains("sandbox.stop_failed"));
    }

    #[test]
    fn an_entry_that_is_refused_keeps_the_note() {
        let (folder, u) = Folder::make("refused");
        let (a, b) = (Entrusted::begin(), Entrusted::begin());
        assert!(u.leave(&a) && u.leave(&b));
        u.note(&of("session.stop")).unwrap();
        u.ended(&a, false).unwrap();
        u.ended(&b, true).unwrap();
        assert!(folder.note().is_some());
    }

    /// The entry ends between its asker's leaving and the note: none is left behind.
    #[test]
    fn a_note_that_comes_too_late_is_not_made() {
        let (folder, u) = Folder::make("too-late");
        let e = Entrusted::begin();
        assert!(u.leave(&e));
        u.ended(&e, true).unwrap();
        u.note(&of("session.stop")).unwrap();
        assert_eq!(folder.note(), None);
    }

    /// The asker leaves and makes the note on one thread while the entry ends on another: at the
    /// end there is no note, whichever way it falls.
    #[test]
    fn a_race_leaves_no_note_behind() {
        let (folder, u) = Folder::make("race");
        for _ in 0..500 {
            let e = Entrusted::begin();
            let go = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    go.wait();
                    if u.leave(&e) {
                        u.note(&of("session.stop")).unwrap();
                    }
                });
                go.wait();
                u.ended(&e, true).unwrap();
            });
            assert_eq!(folder.note(), None);
        }
    }
}
