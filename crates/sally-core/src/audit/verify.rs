//! `sally audit verify`: walk every log file in order and check each entry's canonical form,
//! hash, link to its predecessor and sequence number, then compare the chain with `audit.head`.
//! Reports the first bad `seq`. Memory is bounded by the line limit and [`MAX_OPEN_SESSIONS`].
//!
//! A good log's report also names the sessions with a start and no end: a `session.start` and no
//! `session.closed`. That entry alone ends a session, since it is written once the containers are
//! confirmed gone. A `session.stop` does not: it mostly comes before that. Such a session may
//! still be running. Or nothing wrote its end, and nothing ever will: its `sallyd` was killed, the
//! machine restarted, the task that runs the session crashed, a shutdown could not confirm its
//! container gone, or the entry could not be written (the operational log tells of the last three).
//!
//! Safe to run beside a live writer: the head is read **first**, and the log may run one entry
//! past it (the writer appends an entry and then updates the head), while a log that ends before
//! the head is tail deletion. A log more than one entry past that head has the head read again
//! after the walk (a writer may have appended during it) and fails if it is still more than one
//! entry past (RT-AUD-01: entries appended by something other than the writer). An unterminated
//! final line is treated as an append in flight (or a crash-torn tail), not as damage; the head
//! comparison still catches a removed entry.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use super::entry::{Entry, GENESIS_HASH, MAX_LINE_BYTES, VerifyErrorKind, parse_line};
use super::layout::{HEAD_FILE, Head, list_log_files};

/// The most sessions without an end that a report names, the newest ones. More than the sessions
/// one `sallyd` keeps live (64), so what falls out is in practice an ended daemon's.
pub const MAX_OPEN_SESSIONS: usize = 256;

/// The entry that starts a session.
const START: &str = "session.start";
/// The entry that ends one: its last, once its teardown is confirmed.
const CLOSED: &str = "session.closed";

/// A failed verification: the first bad entry and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("audit verification failed at seq {seq} ({location}{}): {kind}", line_suffix(*.line))]
pub struct VerifyError {
    /// The sequence number the first bad entry should have had (0 when the problem is the head
    /// file alone and no entry is involved).
    pub seq: u64,
    /// What is wrong.
    pub kind: VerifyErrorKind,
    /// File name (or `audit.head`).
    pub location: String,
    /// 1-based line within the file, when the problem is on a line.
    pub line: Option<u64>,
}

fn line_suffix(line: Option<u64>) -> String {
    line.map_or_else(String::new, |n| format!(" line {n}"))
}

/// How the head file relates to the end of the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadStatus {
    /// `audit.head` names the newest entry walked (or, read again after the walk, one a running
    /// writer appended since).
    Current,
    /// The log runs one entry past the head: a writer is mid-append, or crashed between the
    /// entry and the head update. Harmless; the writer repairs a one-entry lag on open.
    LogAhead,
    /// No head and at most one entry (nothing written yet, or a crash during the very first
    /// write).
    Absent,
}

/// A successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// Entries checked.
    pub entries: u64,
    /// Log files read.
    pub files: usize,
    /// `seq` of the newest entry (0 if none).
    pub last_seq: u64,
    /// Hash of the newest entry ([`GENESIS_HASH`] if none).
    pub last_hash: String,
    /// State of the head file.
    pub head: HeadStatus,
    /// The newest file ends with an unterminated line (an append in flight or a crash-torn
    /// tail); it was ignored.
    pub torn_tail: bool,
    /// The sessions with a start and no end, the newest first; at most [`MAX_OPEN_SESSIONS`].
    pub open: Vec<OpenSession>,
    /// How many older ones were dropped at that bound. One that ended after it was dropped still
    /// counts.
    pub open_unnamed: u64,
}

/// A session with a `session.start` and no `session.closed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSession {
    /// Its id.
    pub id: String,
    /// The time of its `session.start`.
    pub started: String,
}

/// The sessions open at one place of the walk, the oldest first.
#[derive(Debug, Default)]
struct OpenSessions {
    held: VecDeque<OpenSession>,
    /// Those dropped for a newer one.
    dropped: u64,
}

impl OpenSessions {
    /// Takes `entry` into account: a start opens its session, unless it is open already, and an
    /// end closes it, unless it is not held. When too many are open the oldest is dropped and
    /// counted; its end, if one follows, no longer lowers the count.
    fn see(&mut self, entry: &Entry) {
        let Some(id) = entry.session.as_deref() else {
            return;
        };
        let at = |held: &VecDeque<OpenSession>| held.iter().position(|s| s.id == id);
        match entry.event.as_str() {
            START if at(&self.held).is_none() => {
                if self.held.len() >= MAX_OPEN_SESSIONS {
                    self.held.pop_front();
                    self.dropped = self.dropped.saturating_add(1);
                }
                self.held.push_back(OpenSession {
                    id: id.to_owned(),
                    started: entry.ts.clone(),
                });
            }
            CLOSED => {
                if let Some(i) = at(&self.held) {
                    self.held.remove(i);
                }
            }
            _ => {}
        }
    }
}

fn fail(seq: u64, kind: VerifyErrorKind, location: &str, line: Option<u64>) -> VerifyError {
    VerifyError {
        seq,
        kind,
        location: location.to_owned(),
        line,
    }
}

/// Where the walk currently is.
struct Chain {
    next_seq: u64,
    prev_hash: String,
    /// The hash before `prev_hash`: the second newest entry's ([`GENESIS_HASH`] until there is
    /// one).
    before: String,
    torn: bool,
    open: OpenSessions,
}

/// Verifies the audit directory `dir`.
///
/// A directory with no entries (nothing written yet, or every file and the head removed) is
/// `Ok` with `entries: 0`: the caller decides whether that is acceptable. `sally audit verify`
/// refuses it unless `--allow-empty` (RT-AUD-01).
///
/// # Errors
/// [`VerifyError`] naming the first bad `seq`; never includes log text.
pub fn verify(dir: &Path) -> Result<VerifyReport, VerifyError> {
    verify_seeing(dir, &mut |_| {})
}

/// [`verify`], which gives each entry to `see` once its own hash and its place in the chain are
/// right. What was seen counts only if the whole verifies: what comes after an entry can still
/// show that the log was changed.
///
/// # Errors
/// As for [`verify`].
pub fn verify_seeing(dir: &Path, see: &mut dyn FnMut(&Entry)) -> Result<VerifyReport, VerifyError> {
    verify_with(dir, see, || read_head(dir))
}

/// The head file of `dir`, its errors as [`VerifyError`]s.
fn read_head(dir: &Path) -> Result<Option<Head>, VerifyError> {
    Head::read(dir).map_err(|k| fail(0, k, HEAD_FILE, None))
}

/// [`verify_seeing`], with the head read again after the walk taken from `reread`: a test moves the
/// head there, as a writer appending during the walk would.
fn verify_with(
    dir: &Path,
    see: &mut dyn FnMut(&Entry),
    reread: impl FnOnce() -> Result<Option<Head>, VerifyError>,
) -> Result<VerifyReport, VerifyError> {
    let head = read_head(dir)?;
    let files = list_log_files(dir).map_err(|_| {
        fail(
            1,
            VerifyErrorKind::Unreadable,
            &dir.display().to_string(),
            None,
        )
    })?;
    let mut chain = Chain {
        next_seq: 1,
        prev_hash: GENESIS_HASH.to_owned(),
        before: GENESIS_HASH.to_owned(),
        torn: false,
        open: OpenSessions::default(),
    };
    for (i, (_, path)) in files.iter().enumerate() {
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let last_file = i + 1 == files.len();
        walk_file(path, &name, last_file, head.as_ref(), &mut chain, see)?;
    }
    let last_seq = chain.next_seq.saturating_sub(1);
    let end = End {
        seq: last_seq,
        last: &chain.prev_hash,
        before: &chain.before,
    };
    let status = check_head(head.as_ref(), &end, reread)?;
    Ok(VerifyReport {
        entries: last_seq,
        files: files.len(),
        last_seq,
        last_hash: chain.prev_hash,
        head: status,
        torn_tail: chain.torn,
        open: chain.open.held.into_iter().rev().collect(),
        open_unnamed: chain.open.dropped,
    })
}

fn walk_file(
    path: &Path,
    name: &str,
    last_file: bool,
    head: Option<&Head>,
    chain: &mut Chain,
    see: &mut dyn FnMut(&Entry),
) -> Result<(), VerifyError> {
    let is_file = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file());
    let Some(file) = is_file.then(|| File::open(path).ok()).flatten() else {
        return Err(fail(
            chain.next_seq,
            VerifyErrorKind::Unreadable,
            name,
            None,
        ));
    };
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut line_no = 0u64;
    loop {
        line_no += 1;
        let at = |kind| fail(chain.next_seq, kind, name, Some(line_no));
        match read_line(&mut reader, &mut buf).map_err(|_| at(VerifyErrorKind::Unreadable))? {
            Line::Eof => return Ok(()),
            Line::TooLong { .. } => return Err(at(VerifyErrorKind::LineTooLong)),
            Line::Unterminated if last_file => {
                chain.torn = true;
                return Ok(());
            }
            Line::Unterminated => return Err(at(VerifyErrorKind::Malformed)),
            Line::Complete => {}
        }
        let entry = parse_line(&buf).map_err(at)?;
        if entry.seq != chain.next_seq {
            return Err(at(VerifyErrorKind::SeqGap));
        }
        if entry.prev_hash != chain.prev_hash {
            return Err(at(VerifyErrorKind::ChainBroken));
        }
        if head.is_some_and(|h| h.seq == entry.seq && h.hash != entry.hash) {
            return Err(fail(
                entry.seq,
                VerifyErrorKind::HeadMismatch,
                HEAD_FILE,
                None,
            ));
        }
        chain.open.see(&entry);
        see(&entry);
        chain.before = std::mem::replace(&mut chain.prev_hash, entry.hash);
        chain.next_seq = chain.next_seq.saturating_add(1);
    }
}

/// The end of the verified chain: its last `seq` and the hashes of its last two entries.
struct End<'a> {
    seq: u64,
    last: &'a str,
    before: &'a str,
}

/// Compares the head read before the walk with the end of the verified chain. A head naming an
/// entry that exists with the same hash was already confirmed during the walk. A log more than
/// one entry past it is judged by the head `reread` returns (see [`recheck`]).
fn check_head(
    head: Option<&Head>,
    end: &End<'_>,
    reread: impl FnOnce() -> Result<Option<Head>, VerifyError>,
) -> Result<HeadStatus, VerifyError> {
    let Some(head) = head else {
        return if end.seq <= 1 {
            Ok(HeadStatus::Absent)
        } else {
            Err(fail(end.seq, VerifyErrorKind::HeadMissing, HEAD_FILE, None))
        };
    };
    match head.seq.cmp(&end.seq) {
        std::cmp::Ordering::Greater => Err(fail(
            end.seq.saturating_add(1),
            VerifyErrorKind::TailMissing,
            HEAD_FILE,
            None,
        )),
        std::cmp::Ordering::Equal => Ok(HeadStatus::Current),
        std::cmp::Ordering::Less if head.seq.saturating_add(1) == end.seq => {
            Ok(HeadStatus::LogAhead)
        }
        std::cmp::Ordering::Less => recheck(reread()?.as_ref(), end),
    }
}

/// Judges a log that ran more than one entry past the first head by the head read again after
/// the walk. Every entry walked was written before that read, and the writer moves the head
/// after each entry, so the writer's head is now at most one entry behind the walk's end, and
/// names a walked entry by its hash when it is not past the end. Anything else is refused:
/// entries chained past the head by something other than the writer (`PastHead`, at the first
/// entry the head does not allow), a head that disagrees with the walked entry it names, or a
/// head gone since.
///
/// Two cases are accepted as they are. A head past the walk's end names an entry a running
/// writer appended after the walk, which this run did not read; the next run reads it. And an
/// entry the writer rolled back after a failed sync, then wrote again differently under the
/// same `seq`, makes a false `HeadMismatch` if the walk read the first copy; that fails closed,
/// and a run after it passes.
fn recheck(head: Option<&Head>, end: &End<'_>) -> Result<HeadStatus, VerifyError> {
    let Some(head) = head else {
        return Err(fail(end.seq, VerifyErrorKind::HeadMissing, HEAD_FILE, None));
    };
    let (named, status) = match end.seq.checked_sub(head.seq) {
        None => return Ok(HeadStatus::Current),
        Some(0) => (end.last, HeadStatus::Current),
        Some(1) => (end.before, HeadStatus::LogAhead),
        Some(_) => {
            return Err(fail(
                head.seq.saturating_add(2),
                VerifyErrorKind::PastHead,
                HEAD_FILE,
                None,
            ));
        }
    };
    if named == head.hash {
        Ok(status)
    } else {
        Err(fail(
            head.seq,
            VerifyErrorKind::HeadMismatch,
            HEAD_FILE,
            None,
        ))
    }
}

pub(super) enum Line {
    Complete,
    Unterminated,
    /// Over `MAX_LINE_BYTES`; `ended` when its newline was read too (else the rest is unread).
    TooLong {
        ended: bool,
    },
    Eof,
}

/// Reads one line into `buf` (newline stripped), never buffering more than the limit.
pub(super) fn read_line(r: &mut impl BufRead, buf: &mut Vec<u8>) -> std::io::Result<Line> {
    buf.clear();
    let limit = u64::try_from(MAX_LINE_BYTES + 2).unwrap_or(u64::MAX);
    let n = r.by_ref().take(limit).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(Line::Eof);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        return Ok(if buf.len() > MAX_LINE_BYTES {
            Line::TooLong { ended: true }
        } else {
            Line::Complete
        });
    }
    Ok(if u64::try_from(n).unwrap_or(u64::MAX) >= limit {
        Line::TooLong { ended: false }
    } else {
        Line::Unterminated
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Actor, AuditWriter, NewEntry, SystemClock};
    use crate::manifest::AuditLevel;

    /// A folder removed when dropped, so a failing assertion leaves nothing behind.
    struct Gone(std::path::PathBuf);

    impl Drop for Gone {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A real log of five entries whose head names the second, as if a writer appended three
    /// during the walk; the hashes of the entries, in order.
    fn lagging_log(tag: &str) -> (Gone, Vec<String>) {
        let dir = std::env::temp_dir().join(format!("sp-verify-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dir = Gone(dir);
        let mut w = AuditWriter::open(&dir.0, Box::new(SystemClock)).unwrap();
        for _ in 0..5 {
            w.append(NewEntry::new(Actor::Sallyd, "tool.run"), AuditLevel::Full)
                .unwrap();
        }
        drop(w);
        let mut hashes = Vec::new();
        for (_, path) in list_log_files(&dir.0).unwrap() {
            for line in std::fs::read_to_string(path).unwrap().lines() {
                hashes.push(parse_line(line.as_bytes()).unwrap().hash);
            }
        }
        let second = head(2, &hashes[1]);
        std::fs::write(dir.0.join(HEAD_FILE), second.line()).unwrap();
        (dir, hashes)
    }

    /// The walk's own hashes reach the second head: the entry before the end and the end are
    /// matched by hash, so a regression in how the walk keeps them fails here.
    #[test]
    fn a_real_log_is_judged_by_the_head_read_after_its_walk() {
        let (gone, h) = lagging_log("real");
        let dir = &gone.0;
        let again = |seq: u64, hash: &str| {
            let moved = head(seq, hash);
            verify_with(dir, &mut |_| {}, move || Ok(Some(moved)))
        };
        assert_eq!(again(4, &h[3]).unwrap().head, HeadStatus::LogAhead);
        assert_eq!(again(5, &h[4]).unwrap().head, HeadStatus::Current);
        assert_eq!(kind_at(again(4, &h[4])), (VerifyErrorKind::HeadMismatch, 4));
        assert_eq!(kind_at(again(5, &h[3])), (VerifyErrorKind::HeadMismatch, 5));
        assert_eq!(kind_at(again(3, &h[2])), (VerifyErrorKind::PastHead, 5));
        // Read for real, the head still names the second entry.
        let e = verify(dir).unwrap_err();
        assert_eq!((e.kind, e.seq), (VerifyErrorKind::PastHead, 4));
    }

    /// Each entry is given in its order, and none that is not in the chain: a changed one ends the
    /// walk before it is.
    #[test]
    fn what_is_seen_is_in_the_chain() {
        let (gone, h) = lagging_log("seen");
        let last = head(5, &h[4]);
        std::fs::write(gone.0.join(HEAD_FILE), last.line()).unwrap();
        let seen = || {
            let mut seen = Vec::new();
            let r = verify_seeing(&gone.0, &mut |e| seen.push(e.hash.clone()));
            (r.is_ok(), seen)
        };
        assert_eq!(seen(), (true, h.clone()));
        let (_, path) = list_log_files(&gone.0).unwrap().pop().unwrap();
        let log = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<_> = log.lines().map(str::to_owned).collect();
        // One gone: the next one is right in itself, and not in its place.
        let without = [&lines[..2], &lines[3..]].concat();
        std::fs::write(&path, without.join("\n") + "\n").unwrap();
        assert_eq!(seen(), (false, h[..2].to_vec()));
        lines[3] = lines[3].replace("tool.run", "tool.ran");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        assert_eq!(seen(), (false, h[..3].to_vec()));
    }

    /// `event` of session `n`, as the walk sees it: only the fields it reads for this are real.
    fn event(n: usize, event: &str) -> Entry {
        Entry {
            seq: 0,
            ts: format!("time-{n}"),
            session: Some(format!("s-{n}")),
            actor: Actor::Sallyd,
            event: event.to_owned(),
            decision: None,
            args: serde_json::Value::Null,
            args_sha256: String::new(),
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    fn started(n: usize) -> OpenSession {
        OpenSession {
            id: format!("s-{n}"),
            started: format!("time-{n}"),
        }
    }

    #[test]
    fn the_oldest_open_session_is_dropped_and_counted_past_the_bound() {
        let mut open = OpenSessions::default();
        for n in 0..MAX_OPEN_SESSIONS {
            open.see(&event(n, START));
        }
        assert_eq!((open.held.len(), open.dropped), (MAX_OPEN_SESSIONS, 0));
        assert_eq!(open.held.front(), Some(&started(0)));
        open.see(&event(MAX_OPEN_SESSIONS, START));
        assert_eq!((open.held.len(), open.dropped), (MAX_OPEN_SESSIONS, 1));
        assert_eq!(open.held.front(), Some(&started(1)));
        assert_eq!(open.held.back(), Some(&started(MAX_OPEN_SESSIONS)));
        // The end of the dropped one changes nothing; that of a held one makes room.
        open.see(&event(0, CLOSED));
        assert_eq!((open.held.len(), open.dropped), (MAX_OPEN_SESSIONS, 1));
        open.see(&event(7, CLOSED));
        open.see(&event(MAX_OPEN_SESSIONS + 1, START));
        assert_eq!((open.held.len(), open.dropped), (MAX_OPEN_SESSIONS, 1));
        assert!(!open.held.contains(&started(7)));
    }

    /// A start seen twice opens one session, with the time of the first.
    #[test]
    fn a_second_start_of_an_open_session_adds_nothing() {
        let mut open = OpenSessions::default();
        open.see(&event(1, START));
        let mut again = event(1, START);
        again.ts = "later".to_owned();
        open.see(&again);
        assert_eq!(open.held, [started(1)]);
        open.see(&event(1, CLOSED));
        assert!(open.held.is_empty());
    }

    const LAST: &str = "hash-of-5";
    const BEFORE: &str = "hash-of-4";

    fn end() -> End<'static> {
        End {
            seq: 5,
            last: LAST,
            before: BEFORE,
        }
    }

    fn head(seq: u64, hash: &str) -> Head {
        Head {
            seq,
            hash: hash.to_owned(),
        }
    }

    fn kind_at<T: std::fmt::Debug>(r: Result<T, VerifyError>) -> (VerifyErrorKind, u64) {
        let e = r.unwrap_err();
        assert_eq!(e.location, HEAD_FILE);
        (e.kind, e.seq)
    }

    #[test]
    fn a_head_within_one_entry_is_judged_without_reading_it_again() {
        let never = || -> Result<Option<Head>, VerifyError> { panic!("read again") };
        let first = head(4, BEFORE);
        assert_eq!(
            check_head(Some(&first), &end(), never).unwrap(),
            HeadStatus::LogAhead
        );
        let first = head(5, LAST);
        assert_eq!(
            check_head(Some(&first), &end(), never).unwrap(),
            HeadStatus::Current
        );
    }

    /// A writer appending during the walk: the first head lags by three, the head read after
    /// it names the walked end or the entry before it, or one appended since.
    #[test]
    fn a_head_moved_by_a_writer_during_the_walk_is_accepted() {
        let first = head(2, "hash-of-2");
        for (again, status) in [
            (head(4, BEFORE), HeadStatus::LogAhead),
            (head(5, LAST), HeadStatus::Current),
            (head(7, "hash-of-7"), HeadStatus::Current),
        ] {
            let got = check_head(Some(&first), &end(), || Ok(Some(again.clone())));
            assert_eq!(got.unwrap(), status, "{again:?}");
        }
    }

    #[test]
    fn a_log_still_past_the_head_read_again_is_refused_at_its_second_extra_entry() {
        let first = head(2, "hash-of-2");
        let got = check_head(Some(&first), &end(), || Ok(Some(head(3, "hash-of-3"))));
        assert_eq!(kind_at(got), (VerifyErrorKind::PastHead, 5));
        let got = check_head(Some(&first), &end(), || Ok(Some(first.clone())));
        assert_eq!(kind_at(got), (VerifyErrorKind::PastHead, 4));
    }

    #[test]
    fn a_head_read_again_that_disagrees_with_the_walk_or_is_gone_is_refused() {
        let first = head(2, "hash-of-2");
        let got = check_head(Some(&first), &end(), || Ok(Some(head(4, LAST))));
        assert_eq!(kind_at(got), (VerifyErrorKind::HeadMismatch, 4));
        let got = check_head(Some(&first), &end(), || Ok(Some(head(5, BEFORE))));
        assert_eq!(kind_at(got), (VerifyErrorKind::HeadMismatch, 5));
        let got = check_head(Some(&first), &end(), || Ok(None));
        assert_eq!(kind_at(got), (VerifyErrorKind::HeadMissing, 5));
    }

    #[test]
    fn a_head_that_cannot_be_read_again_fails_as_its_read_does() {
        let first = head(2, "hash-of-2");
        let got = check_head(Some(&first), &end(), || {
            Err(fail(0, VerifyErrorKind::HeadInvalid, HEAD_FILE, None))
        });
        assert_eq!(kind_at(got), (VerifyErrorKind::HeadInvalid, 0));
    }
}
