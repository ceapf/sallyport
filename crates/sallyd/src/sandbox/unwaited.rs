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
    Ended {
        written: bool,
    },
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

    /// Whether it ended, written or not.
    pub(crate) fn is_over(&self) -> bool {
        matches!(*lock(&self.state), State::Ended { .. })
    }

    /// Whether it ended and was not written: another try may then write it.
    pub(crate) fn refused(&self) -> bool {
        *lock(&self.state) == State::Ended { written: false }
    }
}

#[derive(Debug, Default)]
struct Counts {
    /// Entries left by their askers that have not ended.
    late: usize,
    /// Whether one that was left could not be written. It stays so: no later entry makes up
    /// for it, and neither does the second try of a `session.stop`, whose note then stays too.
    refused: bool,
    debt: Debt,
}

/// The entry of an act that came first: the free-space floor freezes a session before anybody
/// can ask for the entry. A session has at most one.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Debt {
    #[default]
    None,
    /// The act is done and its entry has not ended.
    Owed,
    /// Its entry has ended. It can have before the act is said to be done.
    Paid,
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

    /// Somebody stops waiting for `entry`, which counts once however many do. `false` when the
    /// entry has ended: its answer is there or on its way, and is to be taken.
    pub(crate) fn leave(&self, entry: &Entrusted) -> bool {
        let mut state = lock(&entry.state);
        match *state {
            State::Left => return true,
            State::Ended { .. } => return false,
            State::Awaited => {}
        }
        if !entry.wait.leave() {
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

    /// Whether the note is there, without waiting: `false` also while the file changes.
    pub(crate) fn noted(&self) -> bool {
        self.file.try_lock().is_ok_and(|there| *there)
    }

    /// `entry` ended, `written` or not. Takes the note away when it was the last one it spoke
    /// of. Blocking.
    ///
    /// # Errors
    /// The note could not be removed: the next start then writes an entry too many.
    pub(crate) fn ended(&self, entry: &Entrusted, written: bool) -> io::Result<()> {
        let was = std::mem::replace(&mut *lock(&entry.state), State::Ended { written });
        if was != State::Left {
            return Ok(());
        }
        {
            let mut counts = lock(&self.counts);
            counts.late = counts.late.saturating_sub(1);
            counts.refused |= !written;
        }
        self.tidy()
    }

    /// An act came before its entry: leaves `note` for the next start until [`Self::paid`],
    /// unless that was said already. Blocking.
    ///
    /// # Errors
    /// The note could not be written.
    pub(crate) fn owe(&self, note: &Unaudited) -> io::Result<()> {
        {
            let mut counts = lock(&self.counts);
            if counts.debt == Debt::None {
                counts.debt = Debt::Owed;
            }
        }
        self.note(note)
    }

    /// The entry of that act ended, `written` or not. Takes the note away as [`Self::ended`]
    /// does. Blocking.
    ///
    /// # Errors
    /// As [`Self::ended`].
    pub(crate) fn paid(&self, written: bool) -> io::Result<()> {
        {
            let mut counts = lock(&self.counts);
            counts.debt = Debt::Paid;
            counts.refused |= !written;
        }
        self.tidy()
    }

    /// Removes the note once nothing needs it.
    fn tidy(&self) -> io::Result<()> {
        let mut there = lock(&self.file);
        if *there && !self.needs_note() {
            self.notes.remove(&self.session)?;
            *there = false;
        }
        Ok(())
    }

    fn needs_note(&self) -> bool {
        let counts = lock(&self.counts);
        counts.late > 0 || counts.refused || counts.debt == Debt::Owed
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::{Path, PathBuf};

    use rustix::fs::{Mode, OFlags};

    use super::*;

    /// The notes' folder in a place of its own, removed at the end.
    pub(in crate::sandbox) struct Folder(PathBuf);

    impl Folder {
        /// With what its session `s-1` did not wait for.
        fn make(name: &str) -> (Self, Unwaited) {
            let (folder, notes) = Self::notes(name);
            (folder, Unwaited::of("s-1", notes))
        }

        pub(in crate::sandbox) fn notes(name: &str) -> (Self, Arc<Notes>) {
            let d = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/unwaited-tests")
                .join(format!("{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            let flags = OFlags::RDONLY | OFlags::DIRECTORY;
            let fd = sally_core::fd::open(d.as_path(), flags, Mode::empty()).unwrap();
            let notes = Arc::new(Notes::open(&fd).unwrap());
            (Self(d), notes)
        }

        /// The note of session `s-1`.
        pub(in crate::sandbox) fn note(&self) -> Option<String> {
            std::fs::read_to_string(self.path().join("s-1")).ok()
        }

        pub(in crate::sandbox) fn path(&self) -> PathBuf {
            self.0.join("unaudited")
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

    /// The note is of the first entry that was left, and goes with the last. One that two left
    /// counts once: were it counted twice, the note would stay.
    #[test]
    fn the_note_stays_until_the_last_entry_is_written() {
        let (folder, u) = Folder::make("last");
        let (a, b) = (Entrusted::begin(), Entrusted::begin());
        assert!(u.leave(&a));
        assert!(u.leave(&a), "another who waited for it goes on too");
        assert!(!u.noted());
        u.note(&of("session.stop")).unwrap();
        assert!(u.noted());
        assert!(u.leave(&b));
        u.note(&of("sandbox.stop")).unwrap();
        u.ended(&a, true).unwrap();
        assert!(folder.note().unwrap().contains("session.stop"));
        u.ended(&b, true).unwrap();
        assert_eq!(folder.note(), None);
        assert!(!u.noted());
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
        assert!(!a.refused() && !a.is_over(), "it has not ended");
        u.ended(&a, false).unwrap();
        u.ended(&b, true).unwrap();
        assert!(a.is_over() && b.is_over());
        assert!(folder.note().is_some());
        assert!(a.refused() && !b.refused());
    }

    /// An act before its entry has a note from then on, until the entry is written: also when a
    /// stop's own entry ends in between, and not when the act's entry ended first.
    #[test]
    fn an_act_before_its_entry_has_a_note_until_that_is_written() {
        let act = of("session.resource_limit");
        let (folder, u) = Folder::make("owed");
        u.owe(&act).unwrap();
        assert!(folder.note().unwrap().contains("session.resource_limit"));
        let e = Entrusted::begin();
        assert!(u.leave(&e));
        u.ended(&e, true).unwrap();
        assert!(folder.note().is_some(), "the act's entry is still to come");
        u.paid(true).unwrap();
        assert_eq!(folder.note(), None);
        // Said to be done after its entry was written.
        let (folder, u) = Folder::make("paid-first");
        u.paid(true).unwrap();
        u.owe(&act).unwrap();
        assert_eq!(folder.note(), None);
        // Refused: the note stays.
        let (folder, u) = Folder::make("owed-refused");
        u.owe(&act).unwrap();
        u.paid(false).unwrap();
        assert!(folder.note().is_some());
        // While a stop's entry is late the note stays, whatever was paid.
        let (folder, u) = Folder::make("owed-late");
        u.owe(&act).unwrap();
        let e = Entrusted::begin();
        assert!(u.leave(&e));
        u.paid(true).unwrap();
        assert!(folder.note().is_some());
        u.ended(&e, true).unwrap();
        assert_eq!(folder.note(), None);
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
