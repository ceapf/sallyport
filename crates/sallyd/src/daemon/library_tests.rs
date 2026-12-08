#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use sally_core::manifest::AuditLevel;
use sally_core::model::hash::Hasher;

use super::*;
use crate::rpc::testkit::Sink;

/// A private scratch state directory, removed on drop.
struct State(std::path::PathBuf);

impl State {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sallyd-lib-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        Self(dir)
    }
}

impl Drop for State {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn orphan(state: &State) -> String {
    let mut h = Hasher::default();
    h.update(b"orphan");
    let hex = h.finish().as_hex().to_owned();
    let blobs = state.0.join("library/blobs/sha256");
    std::fs::write(blobs.join(&hex), b"orphan").unwrap();
    hex
}

async fn sweep(state: &State, sink: &Arc<Sink>) -> Swept {
    let rec = Recorder::new(sink.clone(), String::new(), AuditLevel::default());
    let path = state.0.clone();
    tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Handle::current();
        open_and_sweep(&path, DiskFloor::default(), &rec, &rt)
    })
    .await
    .unwrap()
    .unwrap()
    .1
}

/// Each leftover removed is a `model.sweep` entry naming its kind and digest. (That the entry
/// comes first is the library's sweep tests' to show: their record asks while it is still
/// there.)
#[tokio::test]
async fn each_leftover_removed_is_a_sweep_entry_naming_it() {
    let state = State::new("audit");
    let sink = Arc::new(Sink::default());
    drop(sweep(&state, &sink).await); // creates the library
    let hex = orphan(&state);
    let swept = sweep(&state, &sink).await;
    assert_eq!(swept.removed.len(), 1);
    assert_eq!(sink.events(), [SWEEP_EVENT]);
    let args = sink.last(SWEEP_EVENT);
    assert_eq!(args, json!({ "kind": "orphan_blob", "digest": hex }));
    assert!(!state.0.join("library/blobs/sha256").join(&hex).exists());
}

/// An entry that cannot be written stops the sweep: the leftover stays.
#[tokio::test]
async fn a_failed_entry_removes_nothing() {
    let state = State::new("fail");
    let sink = Arc::new(Sink::default());
    drop(sweep(&state, &sink).await);
    let hex = orphan(&state);
    sink.fail.store(true, Ordering::SeqCst);
    let swept = sweep(&state, &sink).await;
    assert!(swept.stopped);
    assert!(swept.removed.is_empty());
    assert!(state.0.join("library/blobs/sha256").join(&hex).exists());
}

/// A state directory that cannot be opened is sallyd's own I/O error, saying what it was for;
/// nothing is written.
#[tokio::test]
async fn a_missing_state_directory_is_an_io_error_naming_it() {
    let state = State::new("missing");
    let path = state.0.join("absent");
    let sink = Arc::new(Sink::default());
    let rec = Recorder::new(sink.clone(), String::new(), AuditLevel::default());
    let err = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Handle::current();
        open_and_sweep(&path, DiskFloor::default(), &rec, &rt).map(|_| ())
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(
        matches!(&err, DaemonError::Io { what, .. } if what.contains("state directory")),
        "{err:?}"
    );
    assert!(sink.events().is_empty());
}

/// The args name a quarantine directory by its pid and counter.
#[test]
fn quarantine_args_name_pid_and_counter() {
    let args = sweep_args(&Leftover::Quarantine { pid: 12, n: 3 });
    assert_eq!(args, json!({ "kind": "quarantine", "pid": 12, "n": 3 }));
}
