//! The one audit log of the broker, shared by every session (SI-4; RT-AUD-06; ARCHITECTURE §7).
//!
//! One session must not be able to hold up the entries of another. Two rules see to it:
//!
//! - an entry is masked and fitted before it asks for the writer ([`NewEntry::prepare`]), so a
//!   long text costs its own session time and no other;
//! - each session has one place in the line for the writer: its entries go one at a time through
//!   masking and writing, in the order they came. Between sessions the writer is taken first come,
//!   first served, and a change of the redactor waits in the same line.
//!
//! So an entry waits for the earlier ones of its own session, for the write that is under way and
//! for at most one write of each other session. Nothing is refused, dropped or timed here. The
//! entries that name no session form one line of their own.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use sally_core::audit::{AuditError, AuditWriter, NewEntry, Redactor};
use sally_core::manifest::AuditLevel;

use super::launch::AuditSink;
use crate::session::secrets::RedactorTarget;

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
}

impl AuditSink for SharedAudit {
    fn append(&self, entry: NewEntry, level: AuditLevel) -> Result<(), AuditError> {
        let session = entry.session_value().map(str::to_owned);
        let _session = self.1.turn(Line::Session(session));        let redactor = Arc::clone(&lock(&self.2));
        let Some(ready) = entry.prepare(level, &redactor)? else {
            return Ok(());
        };
        let _writer = self.1.turn(Line::Writer);
        lock(&self.0).commit(ready).map(|_| ())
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
#[derive(Debug, Default)]
struct Lines(Mutex<BTreeMap<Line, VecDeque<Arc<Condvar>>>>);

impl Lines {
    /// Waits in `line` until every caller that came before has had its turn.
    fn turn(&self, line: Line) -> Turn<'_> {
        let me = Arc::new(Condvar::new());
        let mut lines = lock(&self.0);
        lines
            .entry(line.clone())
            .or_default()
            .push_back(Arc::clone(&me));
        let first = |lines: &BTreeMap<Line, VecDeque<Arc<Condvar>>>| {
            let front = lines.get(&line).and_then(VecDeque::front);
            front.is_some_and(|f| Arc::ptr_eq(f, &me))
        };
        while !first(&lines) {
            lines = me.wait(lines).unwrap_or_else(PoisonError::into_inner);
        }
        drop(lines);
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
        let mut lines = lock(&self.lines.0);
        if let Some(line) = lines.get_mut(&self.line) {
            line.pop_front();
            match line.front() {
                Some(next) => next.notify_one(),
                None => {
                    lines.remove(&self.line);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "audit_log_tests.rs"]
mod tests;
