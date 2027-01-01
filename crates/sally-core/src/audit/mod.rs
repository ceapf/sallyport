//! The tamper-evident audit log (SI-4): hash-chained NDJSON, monthly files, redaction of secret
//! values, a head file that makes deleting the newest entries detectable, and a verifier.
//!
//! **Entry:** `{seq, ts, session, actor, event, decision, args, args_sha256, prev_hash, hash}`,
//! with `hash = sha256(prev_hash ‖ canonical_json(entry without hash))`. `args` is redacted and
//! at most [`MAX_ARGS_BYTES`]; larger ones are fitted under it (`fit`): declared texts cut
//! lower, then the largest undeclared values replaced by `{"truncated":true,"bytes":N}` of
//! their own, with `"fitted": {"bytes": N, "sha256": H}` naming the whole args; only args that
//! cannot be fitted are stored as that marker whole. `args_sha256` hashes the **redacted**
//! stored args (the full ones under the whole marker), never the raw ones: a hash of the raw
//! value would let someone brute-force a short secret.
//!
//! **Late entries:** an entry whose asker stopped waiting ([`Wait`]) carries `late` and
//! `waited_ms`, or is followed by [`LATE_EVENT`] when its line was being written by then. The
//! whole marker of a late entry has `fitted` beside the two, and `args_sha256` hashes them all as
//! stored.
//!
//! **Files:** `audit-YYYYMM.jsonl` (UTC month), `audit.head` (`{seq, hash}` of the newest entry,
//! written after every entry), `audit.lock` (single writer). The chain continues across files
//! through the first entry's `prev_hash`; files only ever rotate forward.
//!
//! **Tail deletion:** a prefix of a valid hash chain is itself a valid chain, so removing the
//! newest entries is caught only through `audit.head`. A crash can leave the log one entry ahead
//! of the head; that is accepted and repaired. A crash can also leave a torn final line; the
//! writer drops it on open (SI-4 writes before the effect, so the action never happened) and
//! records `audit.recovered`.
//!
//! **Verification beside a writer:** `verify` reads the head first and accepts a log that runs
//! past it; a log that ends before the head is tail deletion.
//!
//! **Residual:** whoever can rewrite the whole directory, head included, can rewrite the whole
//! chain (THREAT_MODEL, "whole audit chain can be rewritten by the user"). The directory is never
//! mounted into a sandbox.

mod declared;
mod entry;
mod fit;
mod late;
mod layout;
mod redact;
pub mod spelling;
mod tail;
mod unaudited;
mod verify;
mod writer;

pub use declared::{Piece, assembled};
/// The instant a [`Clock`] gives.
pub use jiff::Timestamp;

pub use entry::{
    Actor, Entry, GENESIS_HASH, MAX_ARGS_BYTES, MAX_LINE_BYTES, VerifyErrorKind, parse_line,
};
pub use late::{LATE_EVENT, LATE_KEY, WAITED_KEY, Wait};
pub use redact::{
    Form, MIN_BASE64_PATTERN, Redactor, SessionForms, basic_credential, secret_forms,
};
/// Strict parse of the bytes of an `audit.head` file: `(seq, hash)`. Bounded and canonical-only;
/// the fuzz entry point for the head parser.
///
/// # Errors
/// [`VerifyErrorKind::HeadInvalid`].
pub fn parse_head(bytes: &[u8]) -> Result<(u64, String), VerifyErrorKind> {
    layout::Head::parse(bytes).map(|h| (h.seq, h.hash))
}

pub use tail::{MAX_TAIL, Tail, TailError, tail};
pub use unaudited::{MAX_NOTE_BYTES, UNAUDITED_EVENT, Unaudited};
pub use verify::{
    HeadStatus, MAX_OPEN_SESSIONS, OpenSession, VerifyError, VerifyReport, verify, verify_seeing,
};
pub use writer::{
    Appended, AuditError, AuditWriter, Clock, Detail, NewEntry, Prepared, SystemClock,
};
