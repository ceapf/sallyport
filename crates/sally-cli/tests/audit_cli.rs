//! RT-AUD-01 through the `sally` binary: `sally audit verify` fails, naming the
//! first bad `seq`, for each tampering the row lists, and an untouched log verifies. The log is
//! at `$HOME/.local/share/sallyport/audit`, as `sallyd` writes it.
//! Control: `sally_core::audit::verify` (the chain check), which `audit_verify` reports; for a
//! log with no entries, or one entry and no head, `audit_verify` itself decides
//! (`--allow-empty`).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use jiff::Timestamp;
use sally_core::audit::{Actor, AuditWriter, Clock, NewEntry};
use sally_core::manifest::AuditLevel;
use serde_json::json;

const JAN: &str = "2026-01-15T10:00:00.123Z";
const FEB: &str = "2026-02-01T00:00:00.000Z";

#[derive(Clone)]
struct TestClock(Arc<Mutex<Timestamp>>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

struct Home(PathBuf);

impl Home {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sc-aud-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }

    fn audit(&self) -> PathBuf {
        self.0.join(".local/share/sallyport/audit")
    }

    /// `jan` entries in January, then `feb` in February.
    fn log(&self, jan: usize, feb: usize) {
        let _no_start = writer_or_start();
        let clock = TestClock(Arc::new(Mutex::new(JAN.parse().unwrap())));
        let mut w = AuditWriter::open(&self.audit(), Box::new(clock.clone())).unwrap();
        for i in 0..jan + feb {
            if i == jan {
                *clock.0.lock().unwrap() = FEB.parse().unwrap();
            }
            let e = NewEntry::new(Actor::Sallyd, "tool.run").args(json!({"i": i}));
            w.append(e, AuditLevel::Full).unwrap();
        }
    }

    fn verify(&self) -> Output {
        self.verify_with(&[])
    }

    fn verify_with(&self, extra: &[&str]) -> Output {
        let mut sally = Command::new(env!("CARGO_BIN_EXE_sally"));
        sally
            .args(["audit", "verify"])
            .args(extra)
            .env_clear()
            .env("HOME", &self.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let no_writer = writer_or_start();
        let child = sally.spawn().unwrap();
        drop(no_writer);
        child.wait_with_output().unwrap()
    }
}

/// Held while a writer is open, and while a `sally` starts. A child gets a copy of every file open
/// at its fork and keeps it until its exec: one started beside an open writer would keep that
/// writer's lock past its close, and the next open would be refused.
fn writer_or_start() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lines(p: &Path) -> Vec<String> {
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn write_lines(p: &Path, l: &[String]) {
    std::fs::write(p, format!("{}\n", l.join("\n"))).unwrap();
}

/// Exit 1, nothing on stdout, and stderr naming `seq <n>`.
fn fails_at(o: &Output, seq: u64) {
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(
        o.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(err.contains(&format!("seq {seq}")), "{err}");
    assert!(!err.contains(&format!("seq {}", seq + 1)), "{err}");
}

#[test]
fn rt_aud_01_an_untouched_log_verifies() {
    let h = Home::new("ok");
    h.log(2, 2);
    let o = h.verify();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "ok: 4 entries in 2 file(s), last seq 4, head current\n"
    );
}

#[test]
fn rt_aud_01_a_flipped_byte_in_a_middle_entry_is_named() {
    let h = Home::new("flip");
    h.log(5, 0);
    let file = h.audit().join("audit-202601.jsonl");
    let mut l = lines(&file);
    l[2] = l[2].replacen("\"i\":2", "\"i\":3", 1);
    write_lines(&file, &l);
    fails_at(&h.verify(), 3);
}

#[test]
fn rt_aud_01_a_deleted_last_entry_is_named() {
    let h = Home::new("last");
    h.log(4, 0);
    let file = h.audit().join("audit-202601.jsonl");
    let mut l = lines(&file);
    l.pop();
    write_lines(&file, &l);
    fails_at(&h.verify(), 4);
}

#[test]
fn rt_aud_01_two_reordered_entries_are_named() {
    let h = Home::new("order");
    h.log(5, 0);
    let file = h.audit().join("audit-202601.jsonl");
    let mut l = lines(&file);
    l.swap(1, 2);
    write_lines(&file, &l);
    fails_at(&h.verify(), 2);
}

/// The chain across files: January's last entry cut while February stays. Caught by the
/// walk's seq/prev-hash link, not by the head (whose seq still matches the log's end).
#[test]
fn rt_aud_01_a_cut_across_a_rotation_boundary_is_named() {
    let h = Home::new("cross");
    h.log(3, 2);
    let jan = h.audit().join("audit-202601.jsonl");
    let mut l = lines(&jan);
    l.pop();
    write_lines(&jan, &l);
    fails_at(&h.verify(), 3);
}

#[test]
fn rt_aud_01_truncation_at_a_rotation_boundary_is_named() {
    let h = Home::new("rot");
    h.log(2, 1);
    std::fs::remove_file(h.audit().join("audit-202602.jsonl")).unwrap();
    fails_at(&h.verify(), 3);
}

/// Entries appended past the head, each with the right `seq`, `prev_hash` and `hash` (the
/// writer makes them here; the entry hash has no key, so anyone who can write the log can):
/// the head is put back as it was after the third entry. Two past it are named at the second.
/// Control: in-test, the same steps with one entry past the head verify (an append in flight).
#[test]
fn rt_aud_01_entries_chained_past_the_head_are_named() {
    for (extra, refused) in [(2, true), (1, false)] {
        let h = Home::new(&format!("past{extra}"));
        h.log(3, 0);
        let head = h.audit().join("audit.head");
        let kept = std::fs::read(&head).unwrap();
        h.log(extra, 0);
        std::fs::write(&head, kept).unwrap();
        let o = h.verify();
        if refused {
            fails_at(&o, 5);
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(err.contains("past audit.head"), "{err}");
        } else {
            let want = concat!(
                "ok: 4 entries in 1 file(s), last seq 4, ",
                "head behind the log (an append in flight)\n"
            );
            assert_eq!(String::from_utf8_lossy(&o.stdout), want);
            assert_eq!(o.status.code(), Some(0));
        }
    }
}

/// Every file of the log removed, the head too: not verified unless `--allow-empty` says a log
/// nothing has been written to yet is expected. Control: in-test, the flag's exit 0 on the same
/// folder.
#[test]
fn rt_aud_01_an_emptied_log_does_not_verify() {
    let h = Home::new("emptied");
    h.log(2, 1);
    for e in std::fs::read_dir(h.audit()).unwrap() {
        std::fs::remove_file(e.unwrap().path()).unwrap();
    }
    let o = h.verify();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(o.stdout.is_empty());
    assert!(err.contains("holds no entries"), "{err}");
    let o = h.verify_with(&["--allow-empty"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "ok: 0 entries in 0 file(s), last seq 0, head absent\n"
    );
}

/// The log cut to its first entry and the head removed: a whole chain of one, and the state a
/// crash between the first entry and the first head write leaves, so it is not verified unless
/// `--allow-empty`, and the message names that crash. Control: in-test, the flag's exit 0 on
/// the same folder.
#[test]
fn rt_aud_01_a_log_cut_to_its_first_entry_without_its_head_does_not_verify() {
    let h = Home::new("headless");
    h.log(2, 1);
    let jan = h.audit().join("audit-202601.jsonl");
    let first = lines(&jan).into_iter().next().unwrap();
    write_lines(&jan, &[first]);
    std::fs::remove_file(h.audit().join("audit-202602.jsonl")).unwrap();
    std::fs::remove_file(h.audit().join("audit.head")).unwrap();
    let o = h.verify();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(o.stdout.is_empty());
    assert!(err.contains("one entry and no head"), "{err}");
    assert!(err.contains("crash"), "{err}");
    let o = h.verify_with(&["--allow-empty"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "control: --allow-empty accepts it"
    );
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "ok: 1 entries in 1 file(s), last seq 1, head absent\n"
    );
}
