//! The `egress.response` entry of an intercepted exchange (Task 9a-3; the maintainer approved
//! the label's removal): which secrets the response's redaction covered and
//! how many bytes, names and counts only. One entry per response whose head is forwarded,
//! `redacted: []` when nothing was covered. It is written before the body's end reaches the
//! client; a failed append turns that end into an error and the tunnel ends `error`; a body
//! dropped before its end still gets its entry, with the counts so far. Every way the entry can
//! fail to be written fails closed: the append's own task marks the tunnel `error`, whether or
//! not anybody still waits for it (re-review H1, M1).

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use hyper::http::StatusCode;
use sally_core::audit::NewEntry;
use sally_core::manifest::AuditLevel;
use serde_json::{Value, json};

use super::State;
use crate::egress::authority::{Authority, with_target};
use crate::egress::redact::{Ending, OnRedacted, Redaction, Report, Tally};
use crate::egress::tunnel::End;
use crate::sandbox::audit_place::PlacedLog;

/// Appends one response's `egress.response` entry, once, when its body ends.
pub(super) struct ResponseReport {
    pub(super) state: Arc<State>,
    /// The entry, taken by the first end reported.
    pub(super) entry: Mutex<Option<NewEntry>>,
    pub(super) target: String,
    pub(super) status: StatusCode,
    pub(super) redaction: Arc<Redaction>,
    pub(super) sink: PlacedLog,
    pub(super) level: AuditLevel,
}

impl ResponseReport {
    /// The append of the entry for an end `how` that redacted `tally`. `None` only when the end
    /// was reported already; a lock or runtime that cannot run it fails (marks the tunnel).
    fn start(&self, how: Ending, tally: &Tally) -> Option<Report> {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return Some(self.failed());
        };
        let Ok(mut slot) = self.entry.lock() else {
            return Some(self.failed());
        };
        let entry = slot.take()?;
        drop(slot);
        let end = match how {
            Ending::Complete => "complete",
            Ending::Cut => self.state.end().map_or("error", End::as_str),
            Ending::TooMany => {
                // The tunnel ends with it, also if the idle limit comes while this is written.
                self.state.set_end(End::Error);
                "too-many-readings"
            }
            Ending::Dropped => "dropped",
        };
        let entry = response_entry(
            entry,
            &self.state.auth,
            &self.target,
            self.status,
            end,
            &self.redaction,
            tally,
        );
        let st = Arc::clone(&self.state);
        // TODO(#72): a dropped body's entry may land after `egress.close`.
        let written = self.sink.append(entry, self.level);
        // A task of its own: a dropped body has nobody to wait for the answer.
        let h = runtime.spawn(async move {
            let ok = written.await;
            if !ok {
                // TODO(#49): log an entry that could not be written; the tunnel ends `error`.
                st.held_failed.store(true, Ordering::Relaxed);
            }
            ok
        });
        Some(Box::pin(async move { matches!(h.await, Ok(true)) }))
    }

    /// The tunnel ends `error`; the end waiting for this report does not go out.
    fn failed(&self) -> Report {
        self.state.held_failed.store(true, Ordering::Relaxed);
        Box::pin(async { false })
    }
}

impl OnRedacted for ResponseReport {
    fn ended(&self, how: Ending, tally: Tally) -> Option<Report> {
        let work = self.start(how, &tally)?;
        // A dropped body has nobody to wait: the append is in the place, its answer on a task.
        (how != Ending::Dropped).then_some(work)
    }
}

/// `egress.response`: the exchange (the target declared as [`with_target`] does, masked before
/// it is cut), how its body ended, and per secret (in grant order,
/// `secret:NAME` as in `injected`) the bytes its forms covered, with the total.
pub(super) fn response_entry(
    e: NewEntry,
    a: &Authority,
    target: &str,
    status: StatusCode,
    end: &str,
    r: &Redaction,
    tally: &Tally,
) -> NewEntry {
    let redacted: Vec<Value> = r
        .named(tally)
        .into_iter()
        .map(|(name, n)| json!({"secret": format!("secret:{name}"), "bytes": n}))
        .collect();
    let args = json!({
        "host": a.host,
        "port": a.port,
        "status": status.as_u16(),
        "end": end,
        "redacted_bytes": tally.total(),
        "redacted": redacted,
    });
    with_target(e, args, target, Some(r.audit()))
}
