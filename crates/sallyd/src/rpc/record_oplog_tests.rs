//! What the operational log says of an entry that was not written.

use super::tests::{note, writing};
use super::*;

/// An oplog writer the test reads back.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_refused_write_is_an_oplog_line_naming_only_the_session_and_event() {
    let (_, rec) = crate::rpc::testkit::recorder("sess-a");
    let lines = Lines::default();
    let log = Oplog::new(lines.clone());
    let rec = rec.logging(log.clone());
    let bound = std::time::Duration::from_secs(1);
    assert!(rec.seal(note(&rec, "session.stop"), bound).await.written);
    let late = note(&rec, "tool.result").args(serde_json::json!({"secret-ish": "canary-77"}));
    assert!(!rec.append(late).await);
    assert!(log.flush(std::time::Duration::from_secs(5)));
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("entry refused after session.stop"), "{text}");
    assert!(
        text.contains("sess-a") && text.contains("tool.result"),
        "{text}"
    );
    assert!(!text.contains("canary-77"), "{text}");
}

/// A write admitted before the seal that reaches the sink after it: refused and noted.
// The test holds `order` while the write waits for it on the blocking pool, on purpose.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_write_overtaken_by_the_seal_is_refused_and_noted() {
    let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
    let lines = Lines::default();
    let log = Oplog::new(lines.clone());
    let rec = rec.logging(log.clone());
    let mut held = rec.seal.order.lock().unwrap();
    let write = tokio::spawn({
        let rec = rec.clone();
        async move { rec.append(note(&rec, "approval.decide")).await }
    });
    writing(&rec, 1).await;
    *held = Last::Sealed;
    drop(held);
    assert!(!write.await.unwrap());
    assert!(sink.events().is_empty());
    assert!(log.flush(std::time::Duration::from_secs(5)));
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("approval.decide"), "{text}");
}

/// The note is written by the blocking write itself: a caller aborted while its write waits
/// (the #91 case) still leaves the line when the seal refuses that write.
// The test holds `order` while the write waits for it on the blocking pool, on purpose.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn an_aborted_callers_refused_write_is_still_noted() {
    let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
    let lines = Lines::default();
    let log = Oplog::new(lines.clone());
    let rec = rec.logging(log.clone());
    let mut held = rec.seal.order.lock().unwrap();
    let caller = tokio::spawn({
        let rec = rec.clone();
        async move { rec.append(note(&rec, "approval.decide")).await }
    });
    writing(&rec, 1).await;
    caller.abort();
    let _ = caller.await;
    *held = Last::Sealed;
    drop(held);
    writing(&rec, 0).await;
    assert!(sink.events().is_empty());
    assert!(log.flush(std::time::Duration::from_secs(5)));
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("entry refused after session.stop"), "{text}");
    assert!(text.contains("approval.decide"), "{text}");
}

/// A sink write that panics is a failed write with a note of its own (the next write then
/// reads the poisoned order).
#[tokio::test]
async fn a_panicking_sink_write_is_noted() {
    struct Panics;
    impl AuditSink for Panics {
        fn append(&self, _: NewEntry, _: AuditLevel) -> Result<(), sally_core::audit::AuditError> {
            panic!("the sink panicked")
        }
    }
    let lines = Lines::default();
    let log = Oplog::new(lines.clone());
    let key = ContentKey::repeated(1);
    let rec = Recorder::of_session(Arc::new(Panics), "sess-a".into(), key, AuditLevel::Full)
        .logging(log.clone());
    assert!(!rec.append(note(&rec, "tool.run")).await);
    assert!(log.flush(std::time::Duration::from_secs(5)));
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("audit write panicked"), "{text}");
    assert!(text.contains("sess-a"), "{text}");
}

/// A poisoned `order` refuses the write too, but its note says so: it is not a stop.
#[tokio::test]
async fn a_poisoned_order_is_noted_as_such() {
    let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
    let lines = Lines::default();
    let log = Oplog::new(lines.clone());
    let rec = rec.logging(log.clone());
    let seal = Arc::clone(&rec.seal);
    let _ = std::thread::spawn(move || {
        let _held = seal.order.lock().unwrap();
        panic!("a write panicked");
    })
    .join();
    assert!(!rec.append(note(&rec, "tool.run")).await);
    assert!(sink.events().is_empty());
    assert!(log.flush(std::time::Duration::from_secs(5)));
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("entry refused: audit order lock poisoned"),
        "{text}"
    );
    assert!(!text.contains("after session.stop"), "{text}");
    assert!(
        text.contains("tool.run") && text.contains("sess-a"),
        "{text}"
    );
}
