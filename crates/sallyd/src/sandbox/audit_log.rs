//! The one audit log of the broker, shared by every session (SI-4; RT-AUD-06; ARCHITECTURE §7).
//!
//! One session must not be able to hold up the entries of another. Two rules see to it:
//!
//! - an entry is masked and fitted before it asks for the writer ([`NewEntry::prepare`]), so a
//!   long text costs its own session time. If the secrets change while it waits, it gives its turn
//!   back and is masked again, [`ROUNDS`] times at most; only an entry that is overtaken by a
//!   change each time is masked once more by the writer, while the others wait;
//! - each session has one place in the line for the writer: its entries go one at a time through
//!   masking and writing, in the order they came here. Between sessions the writer is taken first
//!   come, first served, and a change of the secrets waits in the same line.
//!
//! So an entry that has a thread waits for the earlier ones of its own line, and at the writer for
//! what is there already: at most one entry of each other line, and one change of the secrets. An
//! entry that a change overtakes waits at the writer again, three times in all at most. It keeps
//! its place in its own line meanwhile. Each masking searches for every set the entry has met.
//! An entry stays masked with the secrets that were live when it came here, also when they leave
//! while it waits. What it waited for before that, its place (`audit_place.rs`), a thread or its
//! recorder, does not count.
//! Nothing is refused, dropped or timed here. The entries that name no session form one line.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use sally_core::audit::{AuditError, AuditWriter, NewEntry, Prepared, Redactor};
use sally_core::manifest::AuditLevel;

use super::launch::AuditSink;
use crate::session::secrets::RedactorTarget;

/// How often an entry whose secrets changed while it waited gives its turn at the writer back.
const ROUNDS: usize = 2;

/// The audit log shared by the broker: the writer, the lines before it, and the redactor to mask
/// an entry with. That is a copy of the writer's own, read without the writer. It is a hint: the
/// writer compares it with its own and masks again if they differ, so a stale one costs time and
/// shows nothing.
#[derive(Debug)]
pub struct SharedAudit(pub(crate) Mutex<AuditWriter>, Lines, Mutex<Arc<Redactor>>);

impl SharedAudit {
    /// `writer`, shared.
    #[must_use]
    pub fn over(writer: AuditWriter) -> Self {
        let redactor = Arc::clone(writer.redactor());
        Self(Mutex::new(writer), Lines::default(), Mutex::new(redactor))
    }

    fn redactor(&self) -> Arc<Redactor> {
        Arc::clone(&lock(&self.2))
    }

    /// Everything of an append that needs no writer, in the session's turn: `None` for an entry
    /// that `level` filters.
    fn ready(&self, entry: NewEntry, level: AuditLevel) -> Result<Option<Ready<'_>>, AuditError> {
        let asked = self.redactor();
        let session = entry.session_value().map(str::to_owned);
        let turn = self.1.turn(Line::Session(session));
        let now = self.redactor();
        // A session that ended while this entry stood in line: its secrets stay masked in it.
        let entry = if Arc::ptr_eq(&asked, &now) {
            entry
        } else {
            entry.redacted(asked)
        };
        Ok(entry.prepare(level, &now)?.map(|entry| Ready {
            log: self,
            entry,
            _session: turn,
        }))
    }
}

/// A masked entry, for the writer. It holds its session's turn.
struct Ready<'a> {
    log: &'a SharedAudit,
    entry: Prepared,
    _session: Turn<'a>,
}

impl Ready<'_> {
    /// Waits for the writer and writes the entry.
    fn write(self) -> Result<(), AuditError> {
        let (log, mut entry) = (self.log, self.entry);
        let mut writer = log.1.turn(Line::Writer);
        for _ in 0..ROUNDS {
            // Only a caller at the writer changes it, so it is the writer's own.
            let now = log.redactor();
            if entry.is_masked_with(&now) {
                break;
            }
            drop(writer);
            entry = entry.masked_with(&now);
            writer = log.1.turn(Line::Writer);
        }
        let written = lock(&log.0).commit(entry).map(|_| ());
        drop(writer);
        written
    }
}

impl AuditSink for SharedAudit {
    fn append(&self, entry: NewEntry, level: AuditLevel) -> Result<(), AuditError> {
        self.ready(entry, level)?.map_or(Ok(()), Ready::write)
    }
}

impl RedactorTarget for SharedAudit {
    fn set_redactor(&self, redactor: Redactor) {
        let redactor = Arc::new(redactor);
        let _writer = self.1.turn(Line::Writer);
        let mut writer = lock(&self.0);
        writer.set_redactor(Arc::clone(&redactor));
        *lock(&self.2) = redactor;
    }
}

/// What `m` guards, poisoned or not: a panic elsewhere must not end the log.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a caller waits in line for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Line {
    /// Its session's one place; `None` for the entries that name no session.
    Session(Option<String>),
    /// The writer.
    Writer,
}

/// The callers in each line, in the order they came; the first has the turn. A line with nobody in
/// it is not kept. Each caller waits on a signal of its own, so a turn that ends wakes one.
type Callers = BTreeMap<Line, VecDeque<Arc<Condvar>>>;

#[derive(Debug, Default)]
struct Lines(Mutex<Callers>);

impl Lines {
    /// Waits in `line` until every caller that came before has had its turn.
    fn turn(&self, line: Line) -> Turn<'_> {
        let me = Arc::new(Condvar::new());
        let mut callers = lock(&self.0);
        callers
            .entry(line.clone())
            .or_default()
            .push_back(Arc::clone(&me));
        let first = |callers: &Callers| {
            let front = callers.get(&line).and_then(VecDeque::front);
            front.is_some_and(|f| Arc::ptr_eq(f, &me))
        };
        while !first(&callers) {
            callers = me.wait(callers).unwrap_or_else(PoisonError::into_inner);
        }
        drop(callers);
        Turn { lines: self, line }
    }

    /// How many callers are in `line`, the one whose turn it is included.
    #[cfg(test)]
    fn waiting(&self, line: &Line) -> usize {
        lock(&self.0).get(line).map_or(0, VecDeque::len)
    }
}

/// A caller's turn; it ends on drop, after a panic too, and the next one in the line has it.
struct Turn<'a> {
    lines: &'a Lines,
    line: Line,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut callers = lock(&self.lines.0);
        if let Some(line) = callers.get_mut(&self.line) {
            line.pop_front();
            match line.front() {
                Some(next) => next.notify_one(),
                None => {
                    callers.remove(&self.line);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "audit_log_tests.rs"]
mod tests;
