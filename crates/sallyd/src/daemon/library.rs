//! The model library at start: opened under the state directory, with the state filesystem's
//! free-space floor as its reserve, then swept. Each leftover the sweep removes is a
//! `model.sweep` entry first (SI-4); an entry that cannot be written stops the sweep and leaves
//! the rest as found.

use std::path::Path;

use sally_core::audit::Actor;
use sally_core::library::{Leftover, Library, LibraryError, Swept};
use serde_json::{Value, json};

use crate::rpc::record::Recorder;
use crate::sandbox::disk::{DiskFloor, space};

/// The audit event of one leftover the start sweep removes.
pub(crate) const SWEEP_EVENT: &str = "model.sweep";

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
/// The library's open or sweep error, or the state filesystem's size could not be read.
pub(crate) fn open_and_sweep(
    state: &Path,
    floor: DiskFloor,
    rec: &Recorder,
    rt: &tokio::runtime::Handle,
) -> Result<(Library, Swept), LibraryError> {
    let dir = std::fs::File::open(state).map_err(|e| LibraryError::Io {
        op: "open the state directory",
        source: e,
    })?;
    let total = space(&dir)
        .map_err(|e| LibraryError::Io {
            op: "read the state filesystem's size",
            source: e.into(),
        })?
        .total;
    let mut lib = Library::open(state, floor.bytes(total))?;
    let swept = lib.sweep(|l| {
        let entry = rec
            .entry(Actor::Sallyd, SWEEP_EVENT, None)
            .args(sweep_args(l));
        rt.block_on(rec.append(entry))
    })?;
    Ok((lib, swept))
}

#[cfg(test)]
#[path = "library_tests.rs"]
mod tests;
