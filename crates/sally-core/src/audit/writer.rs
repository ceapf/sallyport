//! The audit writer: single-writer, fsynced before it returns (SI-4), hash-chained, monthly
//! files, a head file for tail-deletion detection, redaction before anything touches disk.
//!
//! **Fail closed:** if [`AuditWriter::append`] returns an error the caller must not perform the
//! action the entry describes. An entry is durable before `append` returns, and an entry for an
//! action that then does not happen is harmless. `append` blocks on `fsync`; async callers run
//! it in `spawn_blocking`.
//!
//! **Two halves:** what an append costs grows with the entry's text and the secrets it is masked
//! for, and that half ([`NewEntry::prepare`]) needs no writer. The other half
//! ([`AuditWriter::commit`]) gives the entry its number and writes it. A caller that shares the
//! writer masks before it asks for it, so that one long entry does not hold up the others. The
//! writer trusts no redactor but its own: an entry masked with another is masked again.
//!
//! **Residuals** (all need the access that could rewrite `audit.head` too): deleting entries
//! 2..N together with the head leaves a one-entry log that verifies; a forged entry appended
//! right after the head is adopted as a crash leftover. Rotation only moves forward, so a
//! wrong-clock future month stays the current file until restart.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::Timestamp;
use rustix::fs::{FlockOperation, Mode, OFlags};
use serde_json::{Map, Value, json};

use super::declared::{self, Declared, Piece, Shape};
use super::entry::{
    Actor, Entry, GENESIS_HASH, MAX_LINE_BYTES, TS_FORMAT, is_decision, is_event, is_session,
    parse_line,
};
use super::fit;
use super::late::{self, LATE_EVENT, WAITED_KEY, Wait};
use super::layout::{HEAD_FILE, HEAD_TMP, Head, LOCK_FILE, list_log_files, log_file_name};
use super::redact::Redactor;
use crate::fsutil::{FsIssue, check_private_dir};
use crate::manifest::AuditLevel;
use crate::text::Style;

/// Source of time. Tests inject a fixed one.
pub trait Clock: Send {
    /// The current instant.
    fn now(&self) -> Timestamp;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// Whether an entry is a decision record (always kept) or per-request detail (kept only at
/// `audit.level: full`). Levels control detail, never coverage (SI-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Detail {
    /// A decision, launch, approval, import: written at every level.
    #[default]
    Decision,
    /// Inference response metadata (`llm.response`, the only such entry): dropped at `actions`.
    /// The writer refuses the mark on any other event ([`AuditError::InvalidEntry`]).
    Full,
}

/// An entry to append; the writer adds `seq`, `ts`, hashes and redaction.
///
/// `Debug` omits the arguments: they are unredacted until the writer processes them, and a
/// `tracing` call that formats an entry must not put a secret in a log (SI-3).
#[derive(Clone)]
pub struct NewEntry {
    actor: Actor,
    event: String,
    session: Option<String>,
    decision: Option<String>,
    args: Value,
    texts: Vec<Declared>,
    /// The patterns of the entry's session, attached by [`Self::redacted`]: the writer masks
    /// with them and its own in one pass.
    own: Vec<Arc<Redactor>>,
    detail: Detail,
    /// Whether the asker still waits for the entry; `None` for one whose asker always does.
    wait: Option<Wait>,
}

/// `Debug` omits the declared texts and the carried patterns as it omits the args.
impl std::fmt::Debug for NewEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewEntry")
            .field("actor", &self.actor)
            .field("event", &self.event)
            .field("session", &self.session)
            .field("decision", &self.decision)
            .field("args", &"<omitted>")
            .field("detail", &self.detail)
            .finish()
    }
}

impl NewEntry {
    /// A decision-level entry with no session, decision or args.
    #[must_use]
    pub fn new(actor: Actor, event: impl Into<String>) -> Self {
        Self {
            actor,
            event: event.into(),
            session: None,
            decision: None,
            args: Value::Null,
            texts: Vec::new(),
            own: Vec::new(),
            detail: Detail::Decision,
            wait: None,
        }
    }

    /// The entry with `wait`, by which its asker says that it stopped waiting: the log then says
    /// that the entry is late ([`Wait`]). Its args must be an object, or none.
    #[must_use]
    pub fn waited_for(mut self, wait: &Wait) -> Self {
        self.wait = Some(wait.clone());
        self
    }

    /// The event name (`noun.verb`).
    #[must_use]
    pub fn event(&self) -> &str {
        &self.event
    }

    /// The arguments as given, **before redaction** (they are redacted when written). Declared
    /// texts are not in them: [`Self::resolved`] gives the args before the fit. For audit
    /// sinks and tests; never log or display them (CONTRIBUTING.md: no secret values in logs).
    #[must_use]
    pub fn arguments(&self) -> &Value {
        &self.args
    }

    /// The args before the fit: each declared text masked
    /// whole by `redactor` and the patterns the entry carries ([`Self::redacted`]) in one pass,
    /// then cut and escaped in its style and put under its key, then the whole redacted by the
    /// same set. The writer stores these args at or under `MAX_ARGS_BYTES`, and fits them over it; a
    /// test sink calls it with [`Redactor::default`] to record what a writer with no secrets would write
    /// (the entry's own patterns still apply). A declared key wins over an arg of the same name,
    /// but the writer refuses such an entry before this runs.
    #[must_use]
    pub fn resolved(&self, redactor: &Redactor) -> Value {
        declared::resolve(&self.args, &self.texts, &redactor.with_own(&self.own))
    }

    /// Declares `raw`, text the sandbox chose, as the arg `key`, written in `style` once masked.
    #[must_use]
    pub fn text(self, key: &'static str, raw: impl Into<Arc<str>>, style: Style) -> Self {
        self.declare(key, raw.into(), style, None)
    }

    /// [`Self::text`], with the boolean arg `cut_key` saying whether the masked text was cut.
    #[must_use]
    pub fn text_and_cut(
        self,
        key: &'static str,
        cut_key: &'static str,
        raw: impl Into<Arc<str>>,
        style: Style,
    ) -> Self {
        self.declare(key, raw.into(), style, Some(cut_key))
    }

    fn declare(
        mut self,
        key: &'static str,
        raw: Arc<str>,
        style: Style,
        cut_key: Option<&'static str>,
    ) -> Self {
        self.texts.push(Declared {
            key,
            shape: Shape::Styled {
                raw,
                style,
                cut_key,
            },
        });
        self
    }

    /// Declares a list of raw texts as the arg `key`, a JSON array in order, each element masked
    /// whole and then written in `style` on its own. An empty list is `[]`.
    #[must_use]
    pub fn texts(mut self, key: &'static str, raws: Vec<Arc<str>>, style: Style) -> Self {
        self.texts.push(Declared {
            key,
            shape: Shape::List { raws, style },
        });
        self
    }

    /// Declares a composite text as the arg `key`: `pieces` assembled once each raw piece is
    /// masked and escaped, then cut at `max` bytes ([`crate::text::cut_escaped`]).
    #[must_use]
    pub fn pieces(mut self, key: &'static str, pieces: Vec<Piece>, max: usize) -> Self {
        self.texts.push(Declared {
            key,
            shape: Shape::Pieces { pieces, max },
        });
        self
    }

    /// The decision as given (`allow`, `deny`, …), if any.
    #[must_use]
    pub fn decision_value(&self) -> Option<&str> {
        self.decision.as_deref()
    }

    /// The session id as given, if any.
    #[must_use]
    pub fn session_value(&self) -> Option<&str> {
        self.session.as_deref()
    }

    /// Sets the session id.
    #[must_use]
    pub fn session(mut self, session: impl Into<String>) -> Self {
        self.session = Some(session.into());
        self
    }

    /// Sets the decision (`allow`, `deny`, …).
    #[must_use]
    pub fn decision(mut self, decision: impl Into<String>) -> Self {
        self.decision = Some(decision.into());
        self
    }

    /// Sets the arguments. They are redacted and size-limited before being written.
    #[must_use]
    pub fn args(mut self, args: Value) -> Self {
        self.args = args;
        self
    }

    /// The entry carrying `own`, its session's patterns: an entry that may be written after its
    /// session's forms left the writer's redactor is still masked with them.
    /// Nothing is replaced now: the writer masks the args and every declared text once, with its
    /// own patterns and every carried set together, in the original text, so no pass can eat
    /// part of a form of another live session's secret.
    #[must_use]
    pub fn redacted(mut self, own: Arc<Redactor>) -> Self {
        // Every attached set is carried, none deduplicated or replaced: a set attached twice
        // (a builder and the session's sink both attach it) adds hits on the same ranges, which
        // the one merge folds into one placeholder.
        self.own.push(own);
        self
    }

    /// How many sets of patterns this entry carries.
    #[cfg(test)]
    pub(crate) fn carried(&self) -> usize {
        self.own.len()
    }

    /// Marks the entry as decision-level or detail.
    #[must_use]
    pub const fn detail(mut self, detail: Detail) -> Self {
        self.detail = detail;
        self
    }

    fn validate(&self) -> Result<(), AuditError> {
        let bad = |m| Err(AuditError::InvalidEntry(m));
        if !is_event(&self.event) {
            return bad("event must be lowercase noun.verb, at most 64 bytes");
        }
        if self.session.as_deref().is_some_and(|s| !is_session(s)) {
            return bad("session must be 1-64 characters of A-Z a-z 0-9 _ . : -");
        }
        if self.decision.as_deref().is_some_and(|d| !is_decision(d)) {
            return bad("decision must be lowercase, at most 32 bytes");
        }
        // Fail closed: a declared text never silently replaces an arg.
        if declared::collides(&self.args, &self.texts) {
            return bad(
                "a declared text's key is used twice, the args are not an object, or a key is \
                 one of the writer's own (\"fitted\", \"late\", \"waited_ms\")",
            );
        }
        if self.wait.is_some() && !(self.args.is_null() || self.args.is_object()) {
            return bad("args that are not an object cannot say that the entry is late");
        }
        // The level sets detail, never coverage (SI-4): only the listed events may be dropped.
        if self.detail == Detail::Full && !DETAIL_EVENTS.contains(&self.event.as_str()) {
            return bad("only inference response metadata may be marked detail");
        }
        Ok(())
    }

    /// The first half of an append, which needs no writer: the entry checked, its args masked
    /// with `redactor` and the patterns it carries, and fitted. `None` when `level` filters it.
    /// `redactor` should be the writer's own ([`AuditWriter::redactor`]); with another, or once
    /// the writer's has changed, [`AuditWriter::commit`] masks the entry again.
    ///
    /// # Errors
    /// [`AuditError::InvalidEntry`]: nothing can be written.
    pub fn prepare(
        self,
        level: AuditLevel,
        redactor: &Arc<Redactor>,
    ) -> Result<Option<Prepared>, AuditError> {
        self.validate()?;
        if self.detail == Detail::Full && level == AuditLevel::Actions {
            return Ok(None);
        }
        Ok(Some(Prepared {
            stored: self.masked(redactor),
            entry: self,
            by: Arc::clone(redactor),
        }))
    }

    /// The args as stored: masked by `redactor` and the carried patterns in one pass, and fitted.
    fn masked(&self, redactor: &Redactor) -> fit::Stored {
        self.marked(redactor, &Map::new())
    }

    /// [`Self::masked`], with the writer's own args of a late entry (`super::late`).
    fn marked(&self, redactor: &Redactor, mark: &Map<String, Value>) -> fit::Stored {
        fit::stored(&self.args, &self.texts, &redactor.with_own(&self.own), mark)
    }
}

/// An entry with its args masked and fitted, for [`AuditWriter::commit`]. It holds the args as
/// given too, for a writer whose set of secrets is another by then.
#[must_use = "the entry is not written until it is committed"]
pub struct Prepared {
    entry: NewEntry,
    /// The set `stored` was masked with, beside the patterns the entry carries.
    by: Arc<Redactor>,
    stored: fit::Stored,
}

impl Prepared {
    /// Whether `redactor` is the very set the entry was masked with, so that a writer that has it
    /// writes the entry as it is.
    #[must_use]
    pub fn is_masked_with(&self, redactor: &Arc<Redactor>) -> bool {
        // The set is held here, so no other can stand at its address.
        Arc::ptr_eq(&self.by, redactor)
    }

    /// The entry masked with `redactor`: as it is when it was masked with that set, else masked
    /// again from the args as given. That is one pass with both sets and the patterns the entry
    /// carries, so a secret that left the set in between stays masked.
    pub fn masked_with(self, redactor: &Arc<Redactor>) -> Self {
        if self.is_masked_with(redactor) {
            return self;
        }
        let entry = self.entry.redacted(self.by);
        Self {
            stored: entry.masked(redactor),
            entry,
            by: Arc::clone(redactor),
        }
    }
}

/// `Debug` omits the args, as the entry's own does.
impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Prepared").field(&self.entry).finish()
    }
}

/// The only events that may be marked [`Detail::Full`] and so dropped at `audit.level: actions`.
const DETAIL_EVENTS: &[&str] = &["llm.response"];

/// What [`AuditWriter::append`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Appended {
    /// Written and fsynced.
    Written {
        /// The entry's sequence number.
        seq: u64,
    },
    /// A detail entry dropped by `audit.level: actions`.
    Filtered,
}

impl Appended {
    /// The sequence number, if an entry was written.
    #[must_use]
    pub const fn seq(self) -> Option<u64> {
        match self {
            Self::Written { seq } => Some(seq),
            Self::Filtered => None,
        }
    }
}

/// Why the audit log could not be opened or written. Messages never include entry contents.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuditError {
    /// Another writer holds the log.
    #[error("{path}: the audit log is in use by another writer")]
    Locked {
        /// The lock file.
        path: String,
    },
    /// The directory or a file is not private enough.
    #[error("{path}: {msg}")]
    Permissions {
        /// Host path.
        path: String,
        /// What is wrong.
        msg: String,
    },
    /// An I/O error.
    #[error("{path}: {source}")]
    Io {
        /// Host path.
        path: String,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The entry is not acceptable. Nothing was written.
    #[error("invalid audit entry: {0}")]
    InvalidEntry(&'static str),
    /// The log is shorter than its head file records: the newest entries were removed.
    #[error(
        "the audit log is missing entries that audit.head records (truncated or deleted); \
         run `sally audit verify`, and to start a new log move the audit directory aside"
    )]
    TailMissing,
    /// The log has entries but no head file.
    #[error(
        "audit.head is missing from a log with several entries; move the audit directory aside to start a new log"
    )]
    HeadMissing,
    /// The log or head file is damaged.
    #[error("{path}: {msg}")]
    Corrupt {
        /// Host path.
        path: String,
        /// What is wrong.
        msg: &'static str,
    },
    /// An earlier write failed and could not be rolled back; the writer refuses further use.
    #[error("the audit writer failed earlier and cannot be trusted; restart")]
    Poisoned,
    /// Entry `seq` is in the log, but its asker left while it was being written and the append of
    /// the `audit.late` that says so failed. Writing the entry again would make a second one.
    #[error("audit entry {seq} is written, but maybe not that it is late: {source}")]
    LateUnsaid {
        /// The entry that is in the log.
        seq: u64,
        /// Why `audit.late` is not.
        #[source]
        source: Box<AuditError>,
    },
}

impl From<FsIssue> for AuditError {
    fn from(issue: FsIssue) -> Self {
        match issue {
            FsIssue::Permissions { path, msg } => Self::Permissions { path, msg },
            FsIssue::Io { path, source } => Self::Io { path, source },
        }
    }
}

fn io_at(path: &Path) -> impl Fn(std::io::Error) -> AuditError + '_ {
    move |source| AuditError::Io {
        path: path.display().to_string(),
        source,
    }
}

struct Current {
    file: File,
    month: String,
    len: u64,
}

/// The single writer of an audit directory.
pub struct AuditWriter {
    dir: PathBuf,
    clock: Box<dyn Clock>,
    redactor: Arc<Redactor>,
    _lock: File,
    current: Option<Current>,
    tip_seq: u64,
    tip_hash: String,
    poisoned: bool,
}

impl std::fmt::Debug for AuditWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditWriter")
            .field("dir", &self.dir)
            .field("tip_seq", &self.tip_seq)
            .finish_non_exhaustive()
    }
}

/// The end of the chain as found on disk, before any repair.
struct Loaded {
    tip: Option<Entry>,
    current: Option<Current>,
    /// Torn bytes after the last complete line of the newest file, and where to cut them.
    torn: Option<(u64, u64)>,
}

impl AuditWriter {
    /// Opens (creating if needed, mode 0700) the audit directory, takes the writer lock, finds
    /// the end of the chain, checks it against the head file, and only then drops a torn final
    /// line left by a crash (recording `audit.recovered`).
    ///
    /// # Errors
    /// [`AuditError`]: another writer, a directory that is not private, damage, or a missing
    /// tail ([`AuditError::TailMissing`]: the log is shorter than its head records).
    pub fn open(dir: &Path, clock: Box<dyn Clock>) -> Result<Self, AuditError> {
        if !dir.exists() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(io_at(dir))?;
        }
        check_private_dir(dir)?;
        let lock = take_lock(dir)?;
        let files = list_log_files(dir).map_err(io_at(dir))?;
        let mut loaded = load_tip(&files)?;
        // Reconcile before cutting anything: a "torn" tail that the head says should be a whole
        // entry is evidence of tampering, and must survive.
        reconcile_head(dir, loaded.tip.as_ref())?;
        let mut dropped = 0;
        if let (Some((cut, torn_bytes)), Some(cur)) = (loaded.torn, loaded.current.as_mut()) {
            cur.file
                .set_len(cut)
                .and_then(|()| cur.file.sync_all())
                .map_err(io_at(dir))?;
            cur.len = cut;
            dropped = torn_bytes;
        }
        let (tip_seq, tip_hash) = loaded
            .tip
            .as_ref()
            .map_or((0, GENESIS_HASH.to_owned()), |e| (e.seq, e.hash.clone()));
        let mut writer = Self {
            dir: dir.to_owned(),
            clock,
            redactor: Arc::new(Redactor::default()),
            _lock: lock,
            current: loaded.current,
            tip_seq,
            tip_hash,
            poisoned: false,
        };
        if dropped > 0 {
            writer.append(
                NewEntry::new(Actor::Sallyd, "audit.recovered")
                    .args(json!({ "dropped_bytes": dropped })),
                AuditLevel::Full,
            )?;
        }
        Ok(writer)
    }

    /// Replaces the set of secrets redacted from every following entry. `sallyd` passes the
    /// union of the secrets of all live sessions.
    pub fn set_redactor(&mut self, redactor: impl Into<Arc<Redactor>>) {
        self.redactor = redactor.into();
    }

    /// The set of secrets redacted from every following entry: what [`NewEntry::prepare`] is
    /// given, so that [`Self::commit`] need not mask the entry again.
    #[must_use]
    pub const fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    /// `(seq, hash)` of the newest entry; `(0, GENESIS_HASH)` for an empty log.
    #[must_use]
    pub fn tip(&self) -> (u64, &str) {
        (self.tip_seq, &self.tip_hash)
    }

    /// Appends an entry unless `level` filters it. Durable (fsynced) when it returns `Written`.
    ///
    /// # Errors
    /// [`AuditError::InvalidEntry`] (nothing written) or an I/O error. **On any error the
    /// caller must not perform the action** (SI-4). [`AuditError::LateUnsaid`] is for an entry that
    /// is in the log, and whose asker had left.
    pub fn append(&mut self, entry: NewEntry, level: AuditLevel) -> Result<Appended, AuditError> {
        match entry.prepare(level, &self.redactor)? {
            Some(ready) => self.commit(ready).map(|seq| Appended::Written { seq }),
            None => Ok(Appended::Filtered),
        }
    }

    /// Writes an entry that [`NewEntry::prepare`] masked, and gives its sequence number. Durable
    /// (fsynced) when it returns. An entry that was masked with another set of secrets than the
    /// writer has now is masked again first, so no line is written that this set would change; so
    /// is one whose asker has left, to say so. When its asker leaves while it is being written,
    /// [`LATE_EVENT`] follows it before this returns.
    ///
    /// # Errors
    /// As [`Self::append`]'s: on any error the caller must not perform the action (SI-4).
    pub fn commit(&mut self, ready: Prepared) -> Result<u64, AuditError> {
        let (wait, session) = (ready.entry.wait.clone(), ready.entry.session.clone());
        let event = ready.entry.event.clone();
        let seq = self.write(ready)?;
        if let Some(ms) = wait.as_ref().and_then(Wait::written) {
            let late = NewEntry {
                session,
                args: json!({ "event": event, "seq": seq, WAITED_KEY: ms }),
                ..NewEntry::new(Actor::Sallyd, LATE_EVENT)
            };
            let by = Arc::clone(&self.redactor);
            let late = Prepared {
                stored: late.masked(&by),
                entry: late,
                by,
            };
            self.write(late).map_err(|e| AuditError::LateUnsaid {
                seq,
                source: Box::new(e),
            })?;
        }
        Ok(seq)
    }

    /// One line of [`Self::commit`].
    fn write(&mut self, ready: Prepared) -> Result<u64, AuditError> {
        if self.poisoned {
            return Err(AuditError::Poisoned);
        }
        let now = self.clock.now();
        let month = now.strftime("%Y%m").to_string();
        self.ensure_file(&month)?;
        let entry = self.build_entry(ready, now);
        let mut line = entry.to_line();
        check_line_len(&line)?;
        line.push('\n');
        self.write_line(&line)?;
        self.tip_seq = entry.seq;
        self.tip_hash = entry.hash.clone();
        // The entry is durable. If the head cannot be brought up to date the writer must not
        // go on appending past a stale head, so it stops.
        if let Err(e) = write_head(
            &self.dir,
            &Head {
                seq: entry.seq,
                hash: entry.hash,
            },
        ) {
            self.poisoned = true;
            return Err(e);
        }
        Ok(self.tip_seq)
    }

    /// The entry as it is stored. Its asker is asked here, with the writer's lock held, whether
    /// it still waits, so an entry that waited for the lock says how long. Its args are then
    /// masked and fitted once more, with the two that say so: only a late entry costs that here.
    fn build_entry(&self, ready: Prepared, now: Timestamp) -> Entry {
        let ready = ready.masked_with(&self.redactor);
        let new = ready.entry;
        let fit::Stored {
            args,
            sha256: args_sha256,
        } = match new.wait.as_ref().and_then(Wait::built) {
            None => ready.stored,
            late => new.marked(&self.redactor, &late::mark(late)),
        };
        let mut entry = Entry {
            seq: self.tip_seq.saturating_add(1),
            ts: now.strftime(TS_FORMAT).to_string(),
            session: new.session,
            actor: new.actor,
            event: new.event,
            decision: new.decision,
            args,
            args_sha256,
            prev_hash: self.tip_hash.clone(),
            hash: String::new(),
        };
        entry.hash = entry.compute_hash();
        entry
    }

    fn write_line(&mut self, line: &str) -> Result<(), AuditError> {
        let Some(cur) = self.current.as_mut() else {
            return Err(AuditError::Poisoned);
        };
        if let Err(e) = cur
            .file
            .write_all(line.as_bytes())
            .and_then(|()| cur.file.sync_data())
        {
            // Roll back a partial line so the next append does not land after garbage.
            if cur.file.set_len(cur.len).is_err() {
                self.poisoned = true;
            }
            return Err(io_at(&self.dir.join(log_file_name(&cur.month)))(e));
        }
        cur.len = cur
            .len
            .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    /// Makes sure the current file is the one for `month`, or a later one if the clock stepped
    /// back: files only ever rotate forward.
    fn ensure_file(&mut self, month: &str) -> Result<(), AuditError> {
        if self
            .current
            .as_ref()
            .is_some_and(|c| c.month.as_str() >= month)
        {
            return Ok(());
        }
        let path = self.dir.join(log_file_name(month));
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(io_at(&path))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(io_at(&path))?;
        sync_dir(&self.dir)?;
        self.current = Some(Current {
            file,
            month: month.to_owned(),
            len: 0,
        });
        Ok(())
    }
}

/// Refuses a serialized line (newline excluded) longer than [`MAX_LINE_BYTES`]. No entry the
/// field validators accept reaches the limit today (`tests::largest_possible_entry_fits`); this
/// stays as the backstop for a field added later, since readers refuse longer lines.
fn check_line_len(line: &str) -> Result<(), AuditError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(AuditError::InvalidEntry("entry is too large"));
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), AuditError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_at(dir))
}

fn take_lock(dir: &Path) -> Result<File, AuditError> {
    let path = dir.join(LOCK_FILE);
    let fd = crate::fd::open(
        &path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| io_at(&path)(e.into()))?;
    let file = File::from(fd);
    match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(file),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(AuditError::Locked {
            path: path.display().to_string(),
        }),
        Err(e) => Err(io_at(&path)(e.into())),
    }
}

/// Opens a log file refusing symlinks, non-regular files, other owners and group/other access.
fn open_log(path: &Path, writable: bool) -> Result<File, AuditError> {
    let access = if writable {
        OFlags::RDWR | OFlags::APPEND
    } else {
        OFlags::RDONLY
    };
    let fd = crate::fd::open(
        path,
        access | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| io_at(path)(e.into()))?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(io_at(path))?;
    if !meta.is_file() {
        return Err(AuditError::Corrupt {
            path: path.display().to_string(),
            msg: "is not a regular file",
        });
    }
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.permissions().mode() & 0o077 != 0 {
        return Err(AuditError::Permissions {
            path: path.display().to_string(),
            msg: "must be owned by the current user and not accessible to group or others (chmod 600)".to_owned(),
        });
    }
    Ok(file)
}

/// Finds the end of the chain: the last complete entry of the newest non-empty file. Reads
/// only; a torn final line of the newest file is reported, not cut.
fn load_tip(files: &[(String, PathBuf)]) -> Result<Loaded, AuditError> {
    let mut loaded = Loaded {
        tip: None,
        current: None,
        torn: None,
    };
    for (i, (month, path)) in files.iter().enumerate().rev() {
        let newest = i + 1 == files.len();
        let file = open_log(path, newest)?;
        let found = last_entry(&file, path, newest)?;
        if newest {
            loaded.torn = (found.dropped > 0).then_some((found.keep, found.dropped));
            loaded.current = Some(Current {
                file,
                month: month.clone(),
                len: found.keep,
            });
        }
        if found.entry.is_some() {
            loaded.tip = found.entry;
            break;
        }
    }
    Ok(loaded)
}

struct LastEntry {
    entry: Option<Entry>,
    /// Length of the file up to and including the last complete line.
    keep: u64,
    /// Torn bytes after it.
    dropped: u64,
}

/// The last complete entry of `file`. If the file does not end in a newline, the partial final
/// line is a torn write (only the newest file may have one): it is excluded, not removed.
fn last_entry(file: &File, path: &Path, may_be_torn: bool) -> Result<LastEntry, AuditError> {
    let corrupt = |msg| AuditError::Corrupt {
        path: path.display().to_string(),
        msg,
    };
    let chunk_max = u64::try_from(2 * MAX_LINE_BYTES + 2).unwrap_or(u64::MAX);
    let total = file.metadata().map_err(io_at(path))?.len();
    let mut end = total;
    loop {
        if end == 0 {
            return Ok(LastEntry {
                entry: None,
                keep: 0,
                dropped: total,
            });
        }
        let n = end.min(chunk_max);
        let mut buf = vec![0u8; usize::try_from(n).map_err(|_| corrupt("is too large"))?];
        file.read_exact_at(&mut buf, end - n).map_err(io_at(path))?;
        if buf.last() == Some(&b'\n') {
            let body = buf.get(..buf.len().saturating_sub(1)).unwrap_or_default();
            let start = body.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
            if start == 0 && n < end {
                return Err(corrupt("has a line longer than the limit"));
            }
            let line = body.get(start..).unwrap_or_default();
            let entry = parse_line(line)
                .map_err(|_| corrupt("its last entry is damaged; run `sally audit verify`"))?;
            return Ok(LastEntry {
                entry: Some(entry),
                keep: end,
                dropped: total - end,
            });
        }
        if !may_be_torn || end != total {
            return Err(corrupt("does not end with a complete entry"));
        }
        end = match buf.iter().rposition(|b| *b == b'\n') {
            Some(p) => end - n + u64::try_from(p + 1).unwrap_or(0),
            None if n == end => 0,
            None => return Err(corrupt("has a torn line longer than the limit")),
        };
    }
}

fn reconcile_head(dir: &Path, tip: Option<&Entry>) -> Result<(), AuditError> {
    let head_path = dir.join(HEAD_FILE);
    let head = Head::read(dir).map_err(|_| AuditError::Corrupt {
        path: head_path.display().to_string(),
        msg: "is unreadable or malformed",
    })?;
    match (tip, head) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(AuditError::TailMissing),
        (Some(t), None) if t.seq == 1 && t.prev_hash == GENESIS_HASH => write_head(
            dir,
            &Head {
                seq: t.seq,
                hash: t.hash.clone(),
            },
        ),
        (Some(_), None) => Err(AuditError::HeadMissing),
        (Some(t), Some(h)) if h.seq == t.seq && h.hash == t.hash => Ok(()),
        (Some(t), Some(h)) if h.seq.saturating_add(1) == t.seq && h.hash == t.prev_hash => {
            // Crash between the entry write and the head update: the entry is valid.
            write_head(
                dir,
                &Head {
                    seq: t.seq,
                    hash: t.hash.clone(),
                },
            )
        }
        (Some(t), Some(h)) if h.seq > t.seq => Err(AuditError::TailMissing),
        (Some(_), Some(_)) => Err(AuditError::Corrupt {
            path: head_path.display().to_string(),
            msg: "does not match the log",
        }),
    }
}

/// Replaces `audit.head` durably: exclusive-create a 0600 temporary file (a planted symlink or
/// stale file is removed first, never followed), fsync it, rename it over the head, fsync the
/// directory.
fn write_head(dir: &Path, head: &Head) -> Result<(), AuditError> {
    let tmp = dir.join(HEAD_TMP);
    let target = dir.join(HEAD_FILE);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_at(&tmp)(e)),
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io_at(&tmp))?;
    f.write_all(head.line().as_bytes())
        .and_then(|()| f.sync_data())
        .map_err(io_at(&tmp))?;
    std::fs::rename(&tmp, &target).map_err(io_at(&target))?;
    sync_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::MAX_ARGS_BYTES;

    /// The limit is inclusive: a line of exactly `MAX_LINE_BYTES` is written, one byte more is
    /// refused.
    #[test]
    fn the_line_limit_is_inclusive() {
        for (len, ok) in [(MAX_LINE_BYTES, true), (MAX_LINE_BYTES + 1, false)] {
            let got = check_line_len(&"x".repeat(len));
            assert_eq!(got.is_ok(), ok, "{len} bytes");
            if !ok {
                assert!(matches!(got, Err(AuditError::InvalidEntry(_))));
            }
        }
    }

    /// Appends `sandbox.stop` with an asker on another thread that leaves as soon as the line is
    /// built, after `before`; again while the write was faster. How many appends it took, and the
    /// answer of the last, the one its asker left.
    fn left_during_the_write(
        w: &mut AuditWriter,
        before: impl Fn(),
    ) -> (u64, Result<Appended, AuditError>) {
        for tries in 1..1_000 {
            before();
            let wait = Wait::begin();
            let asker = std::thread::spawn({
                let wait = wait.clone();
                move || {
                    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
                    while !wait.is_built() && std::time::Instant::now() < end {
                        std::hint::spin_loop();
                    }
                    wait.leave()
                }
            });
            let e = NewEntry::new(Actor::Sallyd, "sandbox.stop")
                .session("s1")
                .args(json!({"role": "harness"}))
                .waited_for(&wait);
            let got = w.append(e, AuditLevel::Actions);
            if asker.join().unwrap() {
                return (tries, got);
            }
            assert_eq!(got.unwrap().seq(), Some(tries));
        }
        panic!("the asker never left during a write");
    }

    /// The entries of the one log file of `dir`, a log that verifies.
    fn entries_of(dir: &Path) -> Vec<Entry> {
        assert!(crate::audit::verify(dir).is_ok());
        let (_, log) = list_log_files(dir).unwrap().pop().unwrap();
        let text = std::fs::read_to_string(log).unwrap();
        text.lines()
            .map(|l| parse_line(l.as_bytes()).unwrap())
            .collect()
    }

    /// An entry whose asker leaves while its line is being written stays as it is, and
    /// `audit.late` follows it directly, in its session's name.
    #[test]
    fn an_asker_that_leaves_during_the_write_is_told_in_the_next_entry() {
        let dir = std::env::temp_dir().join(format!("sally-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut w = AuditWriter::open(&dir, Box::new(SystemClock)).unwrap();
        let (seq, got) = left_during_the_write(&mut w, || ());
        assert_eq!(got.unwrap().seq(), Some(seq), "the entry's own number");
        drop(w);
        let entries = entries_of(&dir);
        let [.., entry, late] = entries.as_slice() else {
            panic!("{entries:?}");
        };
        assert_eq!(entries.len() as u64, seq + 1, "one entry more, once");
        assert_eq!(entry.args, json!({"role": "harness"}));
        assert_eq!((late.event.as_str(), late.seq), ("audit.late", seq + 1));
        assert_eq!(late.session.as_deref(), Some("s1"));
        assert!(matches!(late.actor, Actor::Sallyd));
        assert_eq!(late.args["event"], "sandbox.stop");
        assert_eq!(late.args["seq"], seq);
        assert!(late.args["waited_ms"].is_u64());
        assert_eq!(late.args.as_object().unwrap().len(), 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An asker is not told that its entry is written while the head cannot be: with the line
    /// there and no new head, the append is an error and the asker can still leave. Control:
    /// in-test, first, with nothing in the way the append succeeds and it is too late to leave.
    #[test]
    fn an_entry_does_not_count_as_written_while_its_head_cannot_be() {
        for blocked in [false, true] {
            let tag = format!("sally-head-{blocked}-{}", std::process::id());
            let dir = std::env::temp_dir().join(tag);
            let _ = std::fs::remove_dir_all(&dir);
            let mut w = AuditWriter::open(&dir, Box::new(SystemClock)).unwrap();
            if blocked {
                std::fs::create_dir(dir.join(HEAD_TMP)).unwrap();
            }
            let wait = Wait::begin();
            let e = NewEntry::new(Actor::Sallyd, "sandbox.stop").waited_for(&wait);
            let got = w.append(e, AuditLevel::Actions);
            assert_eq!(got.is_err(), blocked, "{got:?}");
            let (_, log) = list_log_files(&dir).unwrap().pop().unwrap();
            let lines = std::fs::read_to_string(log).unwrap();
            assert_eq!(lines.lines().count(), 1, "control: the line is there");
            assert_eq!(wait.leave(), blocked, "blocked: {blocked}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A clock that gives January for the first entry after `calls` is set to 0 and February for
    /// the next one, whose file cannot be made: a folder has its name.
    struct SecondFails {
        dir: PathBuf,
        calls: Arc<std::sync::atomic::AtomicU32>,
    }

    impl Clock for SecondFails {
        fn now(&self) -> Timestamp {
            use std::sync::atomic::Ordering::Relaxed;
            if self.calls.fetch_add(1, Relaxed) == 0 {
                return "2026-01-31T10:00:00Z".parse().unwrap();
            }
            std::fs::create_dir(self.dir.join(log_file_name("202602"))).unwrap();
            "2026-02-01T10:00:00Z".parse().unwrap()
        }
    }

    /// An entry that is in the log although nothing could say after it that its asker left: the
    /// error names it, so that nobody takes it for one that was not written. The log goes on.
    #[test]
    fn an_entry_whose_lateness_cannot_be_written_is_named_by_the_error() {
        use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
        let dir = std::env::temp_dir().join(format!("sally-unsaid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let calls = Arc::new(AtomicU32::new(0));
        let clock = SecondFails {
            dir: dir.clone(),
            calls: Arc::clone(&calls),
        };
        let mut w = AuditWriter::open(&dir, Box::new(clock)).unwrap();
        let (written, got) = left_during_the_write(&mut w, || calls.store(0, Relaxed));
        let Err(AuditError::LateUnsaid { seq, source }) = got else {
            panic!("{got:?}");
        };
        assert_eq!(seq, written);
        assert!(matches!(*source, AuditError::Io { .. }), "{source:?}");
        calls.store(0, Relaxed);
        let next = NewEntry::new(Actor::Sallyd, "session.closed").session("s1");
        let next = w.append(next, AuditLevel::Actions).unwrap();
        assert_eq!(next.seq(), Some(seq + 1));
        drop(w);
        std::fs::remove_dir(dir.join(log_file_name("202602"))).unwrap();
        let entries = entries_of(&dir);
        assert_eq!(entries.len() as u64, seq + 1);
        let last = entries.iter().rev().take(2).map(|e| e.event.as_str());
        assert!(last.eq(["session.closed", "sandbox.stop"]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Every attached set is carried, the same one attached twice included (nothing is
    /// deduplicated or replaced), and the one merge still writes one placeholder per occurrence.
    #[test]
    fn redacted_carries_every_set_it_is_given() {
        let a = Arc::new(Redactor::new([("A", "value-a-123456")]));
        let b = Arc::new(Redactor::new([("A", "value-a-123456")]));
        let e = NewEntry::new(Actor::Sallyd, "egress.request")
            .args(serde_json::json!({"t": "x value-a-123456 y value-a-123456"}))
            .redacted(Arc::clone(&a))
            .redacted(Arc::clone(&a));
        assert_eq!(e.carried(), 2);
        let e = e.redacted(b);
        assert_eq!(e.carried(), 3);
        assert_eq!(
            e.resolved(&Redactor::default()),
            serde_json::json!({"t": "x [REDACTED:A] y [REDACTED:A]"})
        );
    }

    /// The patterns `redacted` attaches redact the args as the writer's own
    /// redactor would (strings, object keys, numbers) when the entry is resolved, even by a
    /// writer with no secrets, and change nothing else of the entry: the given args stay as
    /// given until then.
    #[test]
    fn redacted_redacts_the_args_as_redact_value_does() {
        let word = "plum7".repeat(5);
        let digits = "1357924680".repeat(2);
        let r = Redactor::new([("WORD", word.as_str()), ("DIGITS", digits.as_str())]);
        let args = serde_json::json!({
            "target": format!("/x?t={word}"),
            word.clone(): "a key",
            "n": digits.parse::<u128>().unwrap(),
            "list": [format!("pre{word}post"), 3],
        });
        let e = NewEntry::new(Actor::Sallyd, "egress.request")
            .session("s1")
            .decision("allow")
            .args(args.clone());
        let before = format!("{e:?}");
        let expected = r.redact_value(&args);
        let out = e.redacted(Arc::new(r));
        let resolved = out.resolved(&Redactor::default());
        assert_eq!(resolved, expected);
        let text = resolved.to_string();
        assert!(!text.contains(&word) && !text.contains(&digits), "{text}");
        assert!(text.contains("[REDACTED:WORD]") && text.contains("[REDACTED:DIGITS]"));
        assert_eq!(
            out.arguments(),
            &args,
            "nothing is replaced before the writer's pass"
        );
        assert_eq!(format!("{out:?}"), before, "Debug shows no carried pattern");
        // Control: an empty redactor leaves the args as they were.
        let plain = NewEntry::new(Actor::Sallyd, "egress.request").args(args.clone());
        assert_eq!(
            plain
                .redacted(Arc::new(Redactor::default()))
                .resolved(&Redactor::default()),
            args
        );
    }

    #[test]
    fn the_decision_reads_back_as_given() {
        let e = NewEntry::new(Actor::Sallyd, "egress.close");
        assert_eq!(e.decision_value(), None);
        assert_eq!(e.decision("deny").decision_value(), Some("deny"));
    }

    #[test]
    fn the_session_reads_back_as_given() {
        let e = NewEntry::new(Actor::Sallyd, "egress.close");
        assert_eq!(e.session_value(), None);
        assert_eq!(e.session("s1").session_value(), Some("s1"));
    }

    /// An entry is masked again only when the set is another one: with the same set the args
    /// masked before are kept as they are, which a mark put in their place shows.
    #[test]
    fn an_entry_is_masked_once_for_one_set() {
        let set = || Arc::new(Redactor::new([("A", "value-a-123456")]));
        let (first, second) = (set(), set());
        for (now, kept) in [(&first, true), (&second, false)] {
            let entry = NewEntry::new(Actor::Sallyd, "tool.run").args(json!(["value-a-123456"]));
            let mut ready = entry.prepare(AuditLevel::Full, &first).unwrap().unwrap();
            assert_eq!(ready.stored.args, json!(["[REDACTED:A]"]));
            ready.stored.args = json!("a mark");
            assert_eq!(ready.is_masked_with(now), kept);
            let ready = ready.masked_with(now);
            assert!(ready.is_masked_with(now));
            let want = if kept {
                json!("a mark")
            } else {
                json!(["[REDACTED:A]"])
            };
            assert_eq!(ready.stored.args, want);
        }
    }

    /// Documents the bound: the largest entry the field validators accept serializes to well
    /// under `MAX_LINE_BYTES` (about 4.7 KiB of 8 KiB), so `check_line_len` cannot fire today.
    /// The token fields need no JSON escaping, and `args` re-serializes to the same bytes the
    /// `MAX_ARGS_BYTES` cap measured. A field added later must keep this test green.
    #[test]
    fn largest_possible_entry_fits() {
        let event = format!("a{}", "b".repeat(63));
        let session = "S".repeat(64);
        let decision = "d".repeat(32);
        assert!(is_event(&event) && is_session(&session) && is_decision(&decision));
        // Each is the longest its validator accepts.
        assert!(!is_event(&format!("{event}b")));
        assert!(!is_session(&format!("{session}S")));
        assert!(!is_decision(&format!("{decision}d")));
        let args = Value::String("a".repeat(MAX_ARGS_BYTES - 2));
        assert_eq!(serde_json::to_string(&args).unwrap().len(), MAX_ARGS_BYTES);
        let hash = "f".repeat(64);
        let entry = Entry {
            seq: u64::MAX,
            ts: "9999-12-31T23:59:59.999Z".into(),
            session: Some(session),
            actor: Actor::Harness, // the longest actor name
            event,
            decision: Some(decision),
            args,
            args_sha256: hash.clone(),
            prev_hash: hash.clone(),
            hash,
        };
        let line = entry.to_line();
        assert!(check_line_len(&line).is_ok());
        assert!(line.len() < MAX_LINE_BYTES * 3 / 5, "{} bytes", line.len());
    }
}
