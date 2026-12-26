//! The lines before the audit writer (RT-AUD-06). Where a test has two callers, each wait for the
//! other is bounded, so a turn that is not passed on fails it and does not hang it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use sally_core::audit::{Actor, Clock, SystemClock, Timestamp, verify};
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

/// Takes `entry` through the first of an append's two steps on a thread of its own, all it does
/// before it asks for the writer; its second step begins at the word, and its answer follows.
fn masked_first(log: &Arc<SharedAudit>, entry: NewEntry) -> (Sender<()>, Receiver<()>) {
    let (log, (go, word), (tx, answer)) = (Arc::clone(log), channel(), channel());
    let (masked, first) = channel();
    std::thread::spawn(move || {
        let ready = log.ready(entry, AuditLevel::Full).unwrap().unwrap();
        masked.send(()).unwrap();
        word.recv_timeout(LONG).unwrap();
        ready.write().unwrap();
        tx.send(())
    });
    first.recv_timeout(LONG).unwrap();
    (go, answer)
}

/// RT-AUD-06: a session's largest tool call does not keep a short entry of another session
/// waiting while it is masked: that one, asked for when the first is masked and not yet at the
/// writer, is in the log first.
#[test]
fn rt_aud_06_a_slow_entry_does_not_hold_up_another_sessions() {
    let dir = scratch_in_memory("rt-aud-06-slow");
    let log = log_in(&dir);
    let secret = format!("sp-slow-{}", "v".repeat(20));
    log.set_redactor(Redactor::new([("SLOW", secret.as_str())]));
    let frame = format!("{} {secret}", "sp-slow-vvvv ".repeat(20_000));
    let slow = NewEntry::new(Actor::Harness, "rpc.request").session("a");
    let slow = slow
        .args(json!({"mark": "slow"}))
        .text("text", frame, Style::Hex { max: 100 });
    let (go, answer) = masked_first(&log, slow);
    let short = appends(&log, "b", "short").recv_timeout(LONG);
    short.expect("held up by the slow entry").unwrap();
    go.send(()).unwrap();
    answer.recv_timeout(LONG).unwrap();
    assert_eq!(marks(&dir), ["short", "slow"]);
    // An append takes the same first step: one that the step refuses, as it does before it masks,
    // has its answer while another caller is at the writer.
    let held = log.1.turn(Line::Writer);
    let (refused, (tx, answer)) = (Arc::clone(&log), channel());
    std::thread::spawn(move || {
        let bad = NewEntry::new(Actor::Harness, "Bad").session("a");
        tx.send(refused.append(bad, AuditLevel::Full))
    });
    let answer = answer.recv_timeout(LONG).expect("it asked for the writer");
    assert!(matches!(answer, Err(AuditError::InvalidEntry(_))));
    drop(held);
}

/// Takes the writer's turn on a thread of its own and keeps it until the word: the receiver
/// hears when it has it.
fn holds(log: &Arc<SharedAudit>) -> (Sender<()>, Receiver<()>) {
    let (log, (go, word), (tx, has)) = (Arc::clone(log), channel(), channel());
    std::thread::spawn(move || {
        let _turn = log.1.turn(Line::Writer);
        tx.send(()).unwrap();
        word.recv_timeout(LONG)
    });
    (go, has)
}

/// An entry that a change of the secrets overtakes gives its turn back twice and no more: the
/// third time the writer masks it, and it is written ahead of the entry behind it. It keeps its
/// session's turn all the while, so the next entry of its session is written after it.
#[test]
fn an_entry_overtaken_three_times_is_masked_by_the_writer() {
    let dir = scratch_in_memory("audit-rounds");
    let log = log_in(&dir);
    let secret = format!("sp-third-{}", "v".repeat(20));
    let old = NewEntry::new(Actor::Harness, "rpc.request").session("a");
    let (go, answer) = masked_first(&log, old.args(json!({ "mark": secret })));
    let second = appends(&log, "a", "second");
    until(&log, &session("a"), 2);
    log.set_redactor(Redactor::new([("FIRST", "sp-first-value-of-its-own")]));
    let (mut release, has) = holds(&log);
    has.recv_timeout(LONG).unwrap();
    go.send(()).unwrap();
    until(&log, &Line::Writer, 2);
    for (name, value) in [("SECOND", "sp-second-value-of-its-own"), ("THIRD", &secret)] {
        // Behind the entry: this change, then a caller that keeps the writer until the entry is
        // masked again and back in the line.
        let (changes, redactor) = (Arc::clone(&log), Redactor::new([(name, value)]));
        std::thread::spawn(move || changes.set_redactor(redactor));
        until(&log, &Line::Writer, 3);
        let (next, has) = holds(&log);
        until(&log, &Line::Writer, 4);
        release.send(()).unwrap();
        has.recv_timeout(LONG).unwrap();
        until(&log, &Line::Writer, 2);
        let own = log.1.waiting(&session("a"));
        assert_eq!(own, 2, "the entry gave up its session's place");
        release = next;
    }
    let behind = appends(&log, "b", "behind");
    until(&log, &Line::Writer, 3);
    release.send(()).unwrap();
    answer.recv_timeout(LONG).unwrap();
    behind.recv_timeout(LONG).unwrap().unwrap();
    second.recv_timeout(LONG).unwrap().unwrap();
    assert_eq!(marks(&dir), ["[REDACTED:THIRD]", "behind", "second"]);
}

/// An entry whose secrets changed after it was masked gives its turn at the writer back while it
/// is masked again: the entry behind it is written first.
#[test]
fn an_entry_to_be_masked_again_lets_the_next_one_write() {
    let dir = scratch_in_memory("audit-again");
    let log = log_in(&dir);
    let secret = format!("sp-again-{}", "v".repeat(20));
    let old = NewEntry::new(Actor::Harness, "rpc.request").session("a");
    let (go, answer) = masked_first(&log, old.args(json!({ "mark": secret })));
    log.set_redactor(Redactor::new([("AGAIN", secret.as_str())]));
    let held = log.1.turn(Line::Writer);
    go.send(()).unwrap();
    until(&log, &Line::Writer, 2);
    let next = appends(&log, "b", "next");
    until(&log, &Line::Writer, 3);
    drop(held);
    next.recv_timeout(LONG).unwrap().unwrap();
    answer.recv_timeout(LONG).unwrap();
    assert_eq!(marks(&dir), ["next", "[REDACTED:AGAIN]"]);
}

/// An entry that reached the log while a session was live stays masked with that session's
/// secrets, although they have left the log by the time its turn comes. Control: one that comes
/// later is in the clear.
#[test]
fn an_entry_that_waits_keeps_the_secrets_of_when_it_came() {
    let dir = scratch_in_memory("audit-asked");
    let log = log_in(&dir);
    let secret = format!("sp-asked-{}", "v".repeat(20));
    log.set_redactor(Redactor::new([("ASKED", secret.as_str())]));
    let held = log.0.lock().unwrap();
    let (leaving, (tx, left)) = (Arc::clone(&log), channel());
    std::thread::spawn(move || {
        leaving.set_redactor(Redactor::default());
        tx.send(())
    });
    until(&log, &Line::Writer, 1);
    let first = appends(&log, "b", "first");
    until(&log, &Line::Writer, 2);
    // Its turn comes once the first is written, after the change.
    let waits = appends(&log, "b", &secret);
    until(&log, &session("b"), 2);
    drop(held);
    left.recv_timeout(LONG).unwrap();
    for answer in [first, waits] {
        answer.recv_timeout(LONG).unwrap().unwrap();
    }
    let later = appends(&log, "b", &secret);
    later.recv_timeout(LONG).unwrap().unwrap();
    assert_eq!(marks(&dir), ["first", "[REDACTED:ASKED]", secret.as_str()]);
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

/// A clock whose first reading panics: in the middle of a write, with the writer held.
struct PanicsOnce(AtomicBool);

impl Clock for PanicsOnce {
    fn now(&self) -> Timestamp {
        assert!(!self.0.swap(false, Ordering::SeqCst), "the first reading");
        SystemClock.now()
    }
}

/// A panic during a write passes the turn on: the entries that wait behind it, of its own session
/// and of another, are written.
#[test]
fn a_panic_during_a_write_passes_the_turn_on() {
    let dir = scratch_in_memory("audit-panic");
    let clock = Box::new(PanicsOnce(AtomicBool::new(true)));
    let writer = AuditWriter::open(&dir.join("audit"), clock).unwrap();
    let log = Arc::new(SharedAudit::over(writer));
    let held = log.0.lock().unwrap();
    let lost = appends(&log, "a", "lost");
    until(&log, &Line::Writer, 1);
    let own = appends(&log, "a", "own");
    until(&log, &session("a"), 2);
    let other = appends(&log, "b", "other");
    until(&log, &Line::Writer, 2);
    drop(held);
    let lost = lost.recv_timeout(LONG);
    assert_eq!(lost.unwrap_err(), RecvTimeoutError::Disconnected);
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
