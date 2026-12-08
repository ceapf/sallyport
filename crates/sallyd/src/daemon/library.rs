//! The model library at start: opened under the state directory, with the state filesystem's
//! free-space floor as its reserve, then swept. Each leftover the sweep removes is a
//! `model.sweep` entry first (SI-4); an entry that cannot be written stops the sweep and leaves
//! the rest as found.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sally_core::audit::Actor;
use sally_core::library::{Leftover, Library, Swept};
use sally_core::manifest::AuditLevel;
use serde_json::{Value, json};

use super::serve::DaemonError;
use crate::oplog::Oplog;
use crate::rpc::record::Recorder;
use crate::sandbox::AuditSink;
use crate::sandbox::disk::{DiskFloor, space};

/// The audit event of one leftover the start sweep removes.
pub(crate) const SWEEP_EVENT: &str = "model.sweep";

/// The operations log's component for the library at start.
const LOG: &str = "library";

/// Opens and sweeps the library under `state` at sallyd's start, on a blocking thread, its
/// entries through `audit` (a refused write logged on `log`), and logs what the sweep did.
///
/// # Errors
/// As [`open_and_sweep`], or the blocking thread failed.
pub(crate) async fn start(
    state: PathBuf,
    floor: DiskFloor,
    audit: Arc<dyn AuditSink>,
    log: &Oplog,
) -> Result<Library, DaemonError> {
    let rec = Recorder::new(audit, String::new(), AuditLevel::default()).logging(log.clone());
    let (library, swept) = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Handle::current();
        open_and_sweep(&state, floor, &rec, &rt)
    })
    .await
    .map_err(|e| DaemonError::Io {
        what: "sweeping the model library",
        source: std::io::Error::other(super::crash::join_text(&e)),
    })??;
    log.info(
        LOG,
        "library swept",
        &[
            ("removed", &swept.removed.len().to_string()),
            ("kept", &swept.kept.len().to_string()),
            ("stopped", &swept.stopped.to_string()),
        ],
    );
    Ok(library)
}

/// The args of `leftover`'s entry: its kind and what names it.
pub(crate) fn sweep_args(leftover: &Leftover) -> Value {
    match leftover {
        Leftover::Quarantine { pid, n } => json!({ "kind": leftover.kind(), "pid": pid, "n": n }),
        Leftover::Partial(d) | Leftover::Orphan(d) => {
            json!({ "kind": leftover.kind(), "digest": d.as_hex() })
        }
    }
}

/// Opens the library under `state` with `floor` of the state filesystem as its reserve and
/// sweeps it, writing each entry through `rec` on `rt`. Runs on a blocking thread of `rt`.
///
/// # Errors
/// [`DaemonError::Io`] when the state directory cannot be opened or its filesystem's size read;
/// [`DaemonError::Library`] for the library's open or sweep error.
pub(crate) fn open_and_sweep(
    state: &Path,
    floor: DiskFloor,
    rec: &Recorder,
    rt: &tokio::runtime::Handle,
) -> Result<(Library, Swept), DaemonError> {
    let dir = std::fs::File::open(state).map_err(|source| DaemonError::Io {
        what: "opening sallyd's state directory for the model library",
        source,
    })?;
    let total = space(&dir)
        .map_err(|e| DaemonError::Io {
            what: "reading the state filesystem's size for the model library",
            source: e.into(),
        })?
        .total;
    let mut lib = Library::open(state, floor.bytes(total)).map_err(DaemonError::Library)?;
    let swept = lib
        .sweep(|l| {
            let entry = rec
                .entry(Actor::Sallyd, SWEEP_EVENT, None)
                .args(sweep_args(l));
            rt.block_on(rec.append(entry))
        })
        .map_err(DaemonError::Library)?;
    Ok((lib, swept))
}

#[cfg(test)]
#[path = "library_tests.rs"]
mod tests;
