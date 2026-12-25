//! Audit entries the watchdog built inline, now pure functions, so each builder's largest entry
//! is tested through the real writer. RT-AUD-05 covers these with the other declaring builders
//! (`launch/parts.rs`, `orphans.rs`, `daemon/crash.rs`).

use sally_core::audit::{Actor, NewEntry};
use serde_json::{Value, json};

use super::cgroup::Resource;
use super::connect::Check;
use super::harness_exit::{HARNESS_EXIT_EVENT, HarnessExit};
use super::harness_output::OutputRead;
use super::launch::{DETAIL_STYLE, Subject};
use super::types::Role;
use super::unload::{UNLOAD_EVENT, UnloadReason};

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

/// `session.resource_limit` for the counter `resource` of an inference instance or a harness
/// (`role`) that rose to `count`: the workspace's entry, with the role named (#132).
#[must_use]
pub(crate) fn role_limit_entry(
    subject: &Subject,
    role: Role,
    resource: Resource,
    count: u64,
) -> NewEntry {
    subject
        .entry(
            "session.resource_limit",
            role,
            [
                ("resource", resource.name().into()),
                ("reason", resource.reason().into()),
                ("count", count.into()),
            ],
        )
        .decision("deny")
}

/// `infer.unload` for an inference instance's engine that ended for `reason`.
#[must_use]
pub(crate) fn unload_entry(subject: &Subject, reason: UnloadReason) -> NewEntry {
    subject.entry(
        UNLOAD_EVENT,
        Role::Inference,
        [("reason", reason.as_str().into())],
    )
}

/// `harness.exit` for a harness that ended for `reason`, with the bytes `read` of its output if
/// there was a reader of it, and `output_cut` if that did not get to the end of both streams.
#[must_use]
pub(crate) fn harness_exit_entry(
    subject: &Subject,
    reason: HarnessExit,
    read: Option<OutputRead>,
) -> NewEntry {
    let bytes = read.map(|r| [("stdout_bytes", r.stdout), ("stderr_bytes", r.stderr)]);
    let bytes = bytes.into_iter().flatten().map(|(k, n)| (k, n.into()));
    let cut = read.is_some_and(|r| r.cut);
    let cut = cut.then(|| ("output_cut", true.into()));
    let reason = [("reason", reason.as_str().into())];
    subject.entry(
        HARNESS_EXIT_EVENT,
        Role::Harness,
        reason.into_iter().chain(bytes).chain(cut),
    )
}

/// The audit event of an engine's socket that a check refused, so that the broker did not talk
/// to what stands there.
pub(crate) const REFUSE_EVENT: &str = "infer.refuse";

/// `infer.refuse` for an inference instance whose socket `check` refused (RT-INF-06).
#[must_use]
pub(crate) fn socket_refused_entry(subject: &Subject, check: Check) -> NewEntry {
    let args = [("check", check.as_str().into())];
    subject
        .entry(REFUSE_EVENT, Role::Inference, args)
        .decision("deny")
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
