//! The lines before the audit writer (RT-AUD-06). Every wait here is bounded, so a turn that is
//! never passed on fails a test and does not hang it.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use sally_core::audit::{Actor, SystemClock, verify};
use sally_core::text::Style;
use serde_json::{Value, json};

use super::*;
use crate::egress::scratch::scratch_in_memory;

/// How long a step may take on a busy machine before the test fails.
const LONG: Duration = Duration::from_secs(20);

fn log_in(dir: &Path) -> Arc<SharedAudit> {
    let writer = AuditWriter::open(&dir.join("audit"), Box::new(SystemClock)).unwrap();
    Arc::new(SharedAudit::over(writer))
}

fn session(id: &str) -> Line {
    Line::Session(Some(id.to_owned()))
}

/// Appends an entry of `session` marked `mark` on a thread of its own; its answer.
fn appends(log: &Arc<SharedAudit>, session: &str, mark: &str) -> Receiver<Result<(), AuditError>> {
    let entry = NewEntry::new(Actor::Sallyd, "tool.run").session(session);
    let entry = entry.args(json!({ "mark": mark }));
    let (log, (tx, rx)) = (Arc::clone(log), channel());
    std::thread::spawn(move || tx.send(log.append(entry, AuditLevel::Full)));
    rx
}

/// Waits until `count` callers are in `line`, the one whose turn it is included.
fn until(log: &SharedAudit, line: &Line, count: usize) {
    let end = Instant::now() + LONG;
    while log.1.waiting(line) != count {
        let have = log.1.waiting(line);
        assert!(Instant::now() < end, "{have} in {line:?}, not {count}");
        std::thread::yield_now();
    }
}

/// The args of the entries in `dir`'s log, in order; the log verifies.
fn stored(dir: &Path) -> Vec<Value> {
    let dir = dir.join("audit");
    verify(&dir).unwrap();
    let files = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path());
    let mut logs: Vec<_> = files
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    logs.sort();
    let text: String = logs
        .iter()
        .map(|p| std::fs::read_to_string(p).unwrap())
        .collect();
    let args = |l: &str| serde_json::from_str::<Value>(l).unwrap()["args"].clone();
    text.lines().map(args).collect()
}

fn marks(dir: &Path) -> Vec<String> {
    let mark = |v: &Value| v["mark"].as_str().unwrap().to_owned();
    stored(dir).iter().map(mark).collect()
}

/// RT-AUD-06: a session's largest tool call, against so many live secrets that masking it is slow,
/// does not keep a short entry of another session waiting: that one, asked for later, is in the
/// log first. The order is what counts, not the time.
#[test]
fn rt_aud_06_a_slow_entry_does_not_hold_up_another_sessions() {
    let dir = scratch_in_memory("rt-aud-06-slow");
    let log = log_in(&dir);
    let secrets: Vec<(String, String)> = (0..64)
        .map(|i| (format!("S{i}"), format!("sp-{i}-{}", "v".repeat(40))))
        .collect();
    log.set_redactor(Redactor::new(
        secrets.iter().map(|(n, v)| (n.as_str(), v.as_str())),
    ));
    let frame = format!("{} {}", "sp-1-vvvv ".repeat(26_000), secrets[1].1);
    let slow = NewEntry::new(Actor::Harness, "rpc.request").session("a");
    let slow = slow
        .args(json!({"mark": "slow"}))
        .text("text", frame, Style::Hex { max: 100 });
    let (a, (tx, slow_done)) = (Arc::clone(&log), channel());
    std::thread::spawn(move || tx.send(a.append(slow, AuditLevel::Full)));
    until(&log, &session("a"), 1);
    appends(&log, "b", "short")
        .recv_timeout(LONG)
        .unwrap()
        .unwrap();
    slow_done.recv_timeout(LONG).unwrap().unwrap();
    assert_eq!(marks(&dir), ["short", "slow"]);
}

/// RT-AUD-06: a session with 40 entries waiting gives way to another session after one of them,
/// and its own stay in the order they came.
#[test]
fn rt_aud_06_a_session_with_forty_entries_waiting_gives_way_after_one() {
    let dir = scratch_in_memory("rt-aud-06-forty");
    let log = log_in(&dir);
    let held = log.0.lock().unwrap();
    let mut answers = Vec::new();
    for i in 1..=40 {
        answers.push(appends(&log, "a", &format!("a{i}")));
        until(&log, &session("a"), i);
    }
    // The first is at the writer, which the test holds; the others wait behind it.
    until(&log, &Line::Writer, 1);
    answers.push(appends(&log, "b", "b"));
    until(&log, &Line::Writer, 2);
    drop(held);
    for a in answers {
        a.recv_timeout(LONG).unwrap().unwrap();
    }
    let mut want: Vec<String> = (1..=40).map(|i| format!("a{i}")).collect();
    want.insert(1, "b".to_owned());
    assert_eq!(marks(&dir), want);
}

/// A change of the redactor waits for the write under way and for what is at the writer before
/// it, not for a session's line; what is written after it is masked with the new set, also an
/// entry that was masked before with the old one.
#[test]
fn a_change_of_the_redactor_takes_its_turn_at_the_writer() {
    let dir = scratch_in_memory("audit-swap");
    let log = log_in(&dir);
    let secret = format!("sp-swap-{}", "v".repeat(20));
    let held = log.0.lock().unwrap();
    let first = appends(&log, "a", &format!("1 {secret}"));
    until(&log, &Line::Writer, 1);
    let second = appends(&log, "a", &format!("2 {secret}"));
    until(&log, &session("a"), 2);
    let (swapper, value, (tx, swapped)) = (Arc::clone(&log), secret.clone(), channel());
    std::thread::spawn(move || {
        swapper.set_redactor(Redactor::new([("SWAP", value.as_str())]));
        tx.send(())
    });
    until(&log, &Line::Writer, 2);
    // Masked with the old set by now, and behind the change.
    let other = appends(&log, "b", &format!("3 {secret}"));
    until(&log, &Line::Writer, 3);
    drop(held);
    swapped.recv_timeout(LONG).unwrap();
    for answer in [first, second, other] {
        answer.recv_timeout(LONG).unwrap().unwrap();
    }
    let mut marks = marks(&dir);
    assert_eq!(marks.remove(0), format!("1 {secret}"), "before the change");
    marks.sort();
    assert_eq!(marks, ["2 [REDACTED:SWAP]", "3 [REDACTED:SWAP]"]);
}

/// The redactor kept outside the writer is the writer's own at the start and after a change, so
/// an entry is masked once.
#[test]
fn an_entry_is_masked_with_the_writers_own_redactor() {
    let dir = scratch_in_memory("audit-hint");
    let writer = AuditWriter::open(&dir.join("audit"), Box::new(SystemClock)).unwrap();
    let log = SharedAudit::over(writer);
    let same = || Arc::ptr_eq(&lock(&log.2), lock(&log.0).redactor());
    assert!(same());
    log.set_redactor(Redactor::new([("A", "a-value-of-its-own")]));
    assert!(same());
    assert!(format!("{:?}", lock(&log.2)).contains("secrets: 1"));
}

/// A panic during a write passes the turn on: the entries that wait behind it, of its own session
/// and of another, are written.
#[test]
fn a_panic_during_a_write_passes_the_turn_on() {
    let dir = scratch_in_memory("audit-panic");
    let log = log_in(&dir);
    // What an append holds while it writes, on a thread that panics once it is told to.
    let (writing, (go, wait)) = (Arc::clone(&log), channel::<()>());
    let lost = std::thread::spawn(move || {
        let _session = writing.1.turn(session("a"));
        let _writer = writing.1.turn(Line::Writer);
        let _held = lock(&writing.0);
        let _ = wait.recv_timeout(LONG);
        panic!("in the middle of a write");
    });
    until(&log, &Line::Writer, 1);
    let own = appends(&log, "a", "own");
    until(&log, &session("a"), 2);
    let other = appends(&log, "b", "other");
    until(&log, &Line::Writer, 2);
    go.send(()).unwrap();
    assert!(lost.join().is_err());
    for answer in [own, other] {
        answer.recv_timeout(LONG).unwrap().unwrap();
    }
    assert!(log.0.is_poisoned());
    assert_eq!(marks(&dir), ["other", "own"]);
}

/// A line that nobody is in is forgotten, after an entry that is written, one that the level
/// drops and one that is refused.
#[test]
fn an_empty_line_is_not_kept() {
    let dir = scratch_in_memory("audit-empty");
    let log = log_in(&dir);
    let detail = NewEntry::new(Actor::Sallyd, "llm.response").session("a");
    let detail = detail.detail(sally_core::audit::Detail::Full);
    log.append(
        detail.clone().args(json!({"mark": "kept"})),
        AuditLevel::Full,
    )
    .unwrap();
    log.append(detail, AuditLevel::Actions).unwrap();
    let refused = NewEntry::new(Actor::Sallyd, "Bad").session("a");
    let refused = log.append(refused, AuditLevel::Full);
    assert!(matches!(refused, Err(AuditError::InvalidEntry(_))));
    log.append(
        NewEntry::new(Actor::Sallyd, "tool.run").args(json!({"mark": "no session"})),
        AuditLevel::Full,
    )
    .unwrap();
    assert!(lock(&log.1.0).is_empty());
    assert_eq!(marks(&dir), ["kept", "no session"]);
}

/// The entries that name no session form one line, apart from every session's.
#[test]
fn entries_without_a_session_wait_in_a_line_of_their_own() {
    let dir = scratch_in_memory("audit-nobody");
    let log = log_in(&dir);
    let held = log.0.lock().unwrap();
    for i in 1..=2 {
        let log = Arc::clone(&log);
        let entry = NewEntry::new(Actor::User, "control.request").args(json!({"mark": "u"}));
        std::thread::spawn({
            let log = Arc::clone(&log);
            move || log.append(entry, AuditLevel::Full)
        });
        until(&log, &Line::Session(None), i);
    }
    until(&log, &Line::Writer, 1);
    let own = appends(&log, "a", "a");
    until(&log, &Line::Writer, 2);
    drop(held);
    own.recv_timeout(LONG).unwrap().unwrap();
    until(&log, &Line::Session(None), 0);
    assert_eq!(marks(&dir), ["u", "a", "u"]);
}
