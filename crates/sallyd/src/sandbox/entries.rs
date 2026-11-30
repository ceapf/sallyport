//! Audit entries the watchdog built inline, now pure functions, so each builder's largest entry
//! is tested through the real writer. RT-AUD-05 covers these with the other declaring builders
//! (`launch/parts.rs`, `orphans.rs`, `daemon/crash.rs`).

use sally_core::audit::{Actor, NewEntry};
use serde_json::{Value, json};

use super::launch::DETAIL_STYLE;

/// `session.resource_limit` for session `sid` with `args` and, if given, a `detail` declared
/// raw in [`DETAIL_STYLE`] (it can name what the sandbox wrote).
#[must_use]
pub(crate) fn resource_limit_entry(sid: &str, args: Value, detail: Option<&str>) -> NewEntry {
    let entry = NewEntry::new(Actor::Sallyd, "session.resource_limit")
        .session(sid)
        .decision("deny")
        .args(args);
    match detail {
        Some(d) => entry.text("detail", d, DETAIL_STYLE),
        None => entry,
    }
}

/// `session.kill_failed` for session `sid`'s `container`, with podman's errors as `detail`.
#[must_use]
pub(crate) fn kill_failed_entry(sid: &str, container: &str, detail: String) -> NewEntry {
    NewEntry::new(Actor::Sallyd, "session.kill_failed")
        .session(sid)
        .decision("deny")
        .args(json!({ "container": container }))
        .text("detail", detail, DETAIL_STYLE)
}

#[cfg(test)]
#[path = "entries_tests.rs"]
mod tests;
