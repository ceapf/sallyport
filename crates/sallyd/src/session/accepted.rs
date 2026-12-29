//! What a launch records of what its manifest's validation accepted (SI-4, SI-5): one
//! `manifest.acknowledged_risk` per acknowledgement in effect, in the validator's order, and one
//! `manifest.warn` listing the validator's warnings by code and field. The registry writes them
//! in the session's log after the session id exists and before anything is launched, so they
//! precede `sandbox.launch` and `session.start`. A warning's message text is never recorded:
//! only the code and the field path the validator produced.
//!
//! A failed append, or an append whose task failed, refuses the start with nothing launched.
//! The session's log then holds the entries written before the failure and no `sandbox.launch`
//! or `sandbox.refuse` after them: a refused start. The control log's `session.refuse`
//! (`start-failed`) names the session (`id`) and, in its detail, the entry that failed.
//!
//! [`started`] makes `session.start` itself, once the workspace runs.

use sally_core::audit::{Actor, NewEntry};
use sally_core::manifest::Validated;
use serde_json::{Value, json};

use crate::rpc::record::Recorder;
use crate::sandbox::Task;

/// The most warnings one `manifest.warn` lists; its `count` is always the total.
pub const MAX_LISTED_WARNINGS: usize = 32;

/// The entries for session `session` started from `v`, in the order they are written: the
/// acknowledged risks (decision `allow`), then the warnings, if any (no decision).
#[must_use]
pub fn entries(session: &str, v: &Validated) -> Vec<NewEntry> {
    let risks = v.manifest.acknowledged_risks().iter().map(|risk| {
        NewEntry::new(Actor::Sallyd, "manifest.acknowledged_risk")
            .session(session)
            .decision("allow")
            .args(json!({ "risk": risk }))
    });
    let warn = (!v.warnings.is_empty()).then(|| {
        let listed: Vec<Value> = v
            .warnings
            .iter()
            .take(MAX_LISTED_WARNINGS)
            .map(|w| json!({"code": w.code.to_string(), "path": w.path}))
            .collect();
        NewEntry::new(Actor::Sallyd, "manifest.warn")
            .session(session)
            .args(json!({"count": v.warnings.len(), "warnings": listed}))
    });
    risks.chain(warn).collect()
}

/// The field of a harness's task under the session's key.
const TASK_MAC: &str = "task_mac";

/// `session.start` of the session `record` writes for: the manifest's name, the workspace's
/// container, what is recorded of the `model`, whether the conversation is and for whose key
/// (`recording`), and of a harness that there is one, with its task's size and value under the
/// session's key, never the text or a plain hash of it (RT-SEC-07).
pub(crate) fn started(
    record: &Recorder,
    manifest: &str,
    container: &str,
    model: &Value,
    recording: &Value,
    task: Option<&Task>,
) -> NewEntry {
    let mut args = json!({
        "manifest": manifest, "container": container, "model": model, "recording": recording,
    });
    if let (Some(task), Some(a)) = (task, args.as_object_mut()) {
        task.record(a);
        record.name_content(&mut args, TASK_MAC, task.text().as_bytes());
    }
    record
        .entry(Actor::Sallyd, "session.start", Some("allow"))
        .args(args)
}

#[cfg(test)]
#[path = "accepted_tests.rs"]
mod tests;
