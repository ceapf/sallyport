//! Test-only: an entry as the audit log stores it, written through a real
//! [`sally_core::audit::AuditWriter`] and read back, so a builder's test sees what the writer
//! keeps (fitted under the cap) and not only what [`NewEntry::resolved`] gives.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicUsize, Ordering};

use sally_core::audit::{AuditWriter, NewEntry, Redactor, SystemClock, verify};
use sally_core::manifest::AuditLevel;
use serde_json::Value;

use crate::egress::scratch::scratch;

/// `entry` written by a writer holding `redactor`; the stored line, parsed. The log verifies.
pub(crate) fn written_with(entry: NewEntry, redactor: Redactor) -> Value {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = scratch(
        "audit-written",
        &N.fetch_add(1, Ordering::SeqCst).to_string(),
    );
    let mut w = AuditWriter::open(&dir, Box::new(SystemClock)).unwrap();
    w.set_redactor(redactor);
    w.append(entry, AuditLevel::Full).unwrap();
    drop(w);
    verify(&dir).unwrap();
    let mut lines = Vec::new();
    for e in std::fs::read_dir(&*dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "jsonl") {
            lines.extend(
                std::fs::read_to_string(&p)
                    .unwrap()
                    .lines()
                    .map(str::to_owned),
            );
        }
    }
    assert_eq!(lines.len(), 1, "{lines:?}");
    serde_json::from_str(&lines[0]).unwrap()
}

/// `entry` written by a writer with no secrets; the stored line, parsed.
pub(crate) fn written(entry: NewEntry) -> Value {
    written_with(entry, Redactor::default())
}

/// The args a writer holding `redactor()` stores for `entry()` equal what
/// [`NewEntry::resolved`] gives with the same redactor: a builder's largest entry under the cap
/// is stored as resolved, not fitted. Gives those args back, so a test that reads them too does not
/// resolve a large entry once more.
pub(crate) fn assert_stored_as_resolved(
    entry: impl Fn() -> NewEntry,
    redactor: impl Fn() -> Redactor,
) -> Value {
    let resolved = entry().resolved(&redactor());
    let line = written_with(entry(), redactor());
    assert_eq!(line["args"], resolved);
    assert!(line["args"].get("fitted").is_none(), "{line}");
    resolved
}
