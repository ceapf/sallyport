//! Audit entries of the broker sockets (SI-4). Every entry is appended off
//! the runtime before the reply it covers; a failed append means no effect and no reply. Strings
//! the peer chose (a method, a path, a field name, an id) are escaped and cut before they are
//! written.

use std::sync::{Arc, Mutex, PoisonError};

use sally_core::audit::{Actor, NewEntry};
use sally_core::manifest::AuditLevel;
use sally_core::text::Style;
use serde_json::Value;
use tokio::sync::watch;

use crate::approvals::action::{ContentKey, Signing};
use crate::oplog::Oplog;
use crate::sandbox::audit_place::Place;
use crate::sandbox::{AuditSink, Ending};

/// The field that names a whole content by its value under the session's key.
pub(crate) const CONTENT_MAC: &str = "content_mac";

/// Bytes of a peer-chosen string kept in an entry.
pub const LOGGED_BYTES: usize = 64;

/// Where one session's socket entries go. Clones share one [`seal`](Recorder::seal): once it
/// has written the handle's last entry (`session.stop`), no clone writes again. The teardown's
/// entries and `session.closed` follow it through the launcher, never through this handle.
#[derive(Clone)]
pub struct Recorder {
    audit: Arc<dyn AuditSink>,
    session: String,
    /// The session's key for whole contents; none for the recorders of no session.
    contents: Option<Arc<ContentKey>>,
    level: AuditLevel,
    seal: Arc<Seal>,
    /// The place of all clones on the blocking pool (RT-AUD-06).
    place: Place,
    /// Where a write the seal refused is noted (session and event name only).
    log: Option<Oplog>,
    /// Who the entries of the socket's peer are written as.
    driven: bool,
    /// Writes the entries the session's end waits for, one after the other.
    ending: Ending,
}

/// What [`Recorder::seal`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed {
    /// Whether the last entry was written.
    pub written: bool,
    /// Writes still in flight when the bound ran out: each lands before the last entry or
    /// fails.
    pub late: usize,
}

/// A session's audit handle state: `closing` refuses new
/// writes and `writing` counts those in flight; `order` is held across each write to the sink,
/// and is `true` once the last entry has been written.
struct Seal {
    state: watch::Sender<Count>,
    order: Mutex<bool>,
}

#[derive(Debug, Default, Clone, Copy)]
struct Count {
    closing: bool,
    writing: usize,
}

/// One write in flight; ending it (or dropping it) takes it off the count.
struct Writing(Arc<Seal>);

impl Drop for Writing {
    fn drop(&mut self) {
        self.0
            .state
            .send_modify(|c| c.writing = c.writing.saturating_sub(1));
    }
}

impl Seal {
    fn new() -> Self {
        Self {
            state: watch::Sender::new(Count::default()),
            order: Mutex::new(false),
        }
    }

    /// A write may begin, unless the handle is closing.
    fn begin(self: &Arc<Self>) -> Option<Writing> {
        let mut admitted = false;
        self.state.send_modify(|c| {
            if !c.closing {
                c.writing += 1;
                admitted = true;
            }
        });
        admitted.then(|| Writing(Arc::clone(self)))
    }

    /// Appends under `order`, unless the last entry is already written. A poisoned `order`
    /// refuses too. Each refusal is passed to `refused` (event, why) here, on the blocking
    /// call, so a caller that went away does not lose it.
    fn write(
        &self,
        sink: &dyn AuditSink,
        entry: NewEntry,
        level: AuditLevel,
        refused: impl FnOnce(&str, &str),
    ) -> Wrote {
        let Ok(sealed) = self.order.lock() else {
            refused(entry.event(), "entry refused: audit order lock poisoned");
            return Wrote::Poisoned;
        };
        if *sealed {
            refused(entry.event(), "entry refused after session.stop");
            Wrote::Sealed
        } else if sink.append(entry, level).is_ok() {
            Wrote::Yes
        } else {
            Wrote::Failed
        }
    }

    /// Writes `last` under `order` and seals, unless already sealed (then nothing is written).
    fn last(&self, sink: &dyn AuditSink, last: NewEntry, level: AuditLevel) -> bool {
        let mut sealed = self.order.lock().unwrap_or_else(PoisonError::into_inner);
        if *sealed {
            return false;
        }
        *sealed = true;
        sink.append(last, level).is_ok()
    }
}

/// How one write ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wrote {
    Yes,
    Failed,
    /// Refused: the session's last entry is written.
    Sealed,
    /// Refused: a write panicked while holding `order`.
    Poisoned,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder")
            .field("session", &self.session)
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl Recorder {
    /// A recorder for `session` at `level`; `contents` is that session's own key, drawn for it.
    #[must_use]
    pub fn of_session(
        audit: Arc<dyn AuditSink>,
        session: String,
        contents: ContentKey,
        level: AuditLevel,
    ) -> Self {
        Self {
            session,
            contents: Some(Arc::new(contents)),
            ..Self::of_daemon(audit, level)
        }
    }

    /// A recorder for the entries of no session, which name no content.
    #[must_use]
    pub fn of_daemon(audit: Arc<dyn AuditSink>, level: AuditLevel) -> Self {
        Self {
            audit,
            session: String::new(),
            contents: None,
            level,
            seal: Arc::new(Seal::new()),
            place: Place::default(),
            log: None,
            driven: false,
            ending: Ending::default(),
        }
    }

    /// Begins the value of a content that comes in pieces, under the session's key; `None`
    /// without a session: there is no key, and never a plain hash in its place.
    #[must_use]
    pub(crate) fn signing(&self) -> Option<Signing> {
        self.contents.as_ref().map(|k| k.begin())
    }

    /// Puts the value of the whole `content` in `args` as `field` ([`CONTENT_MAC`], or `note_mac`
    /// for an agent's note), so that the field confirms no guess of it (RT-SEC-07); without a
    /// session it is left out.
    pub(crate) fn name_content(&self, args: &mut Value, field: &str, content: &[u8]) {
        if let (Some(mut s), Some(o)) = (self.signing(), args.as_object_mut()) {
            s.update(content);
            o.insert(field.to_owned(), Value::from(s.finish().as_str()));
        }
    }

    /// This recorder with `ending`, the session's writer of the entries its end waits for, which
    /// the launcher hands its own entries too.
    #[must_use]
    pub(crate) fn ending_in(self, ending: Ending) -> Self {
        Self { ending, ..self }
    }

    /// This recorder for a driven session: every entry that would be the harness's is the
    /// driver's. Fixed here, where the registry picks the transport, so that no request field,
    /// script line or flag can choose it.
    #[must_use]
    pub fn driven(self) -> Self {
        Self {
            driven: true,
            ..self
        }
    }

    /// A new entry of this session (none for an empty session id: the control socket's).
    #[must_use]
    pub fn entry(&self, actor: Actor, event: &str, decision: Option<&str>) -> NewEntry {
        let actor = match actor {
            Actor::Harness if self.driven => Actor::Driver,
            other => other,
        };
        let e = NewEntry::new(actor, event);
        let e = if self.session.is_empty() {
            e
        } else {
            e.session(self.session.clone())
        };
        match decision {
            Some(d) => e.decision(d),
            None => e,
        }
    }

    /// Appends off the runtime, in the recorder's place; whether the entry was written. Never
    /// once the session's last entry is (or is being) written: the caller then has no effect. A
    /// caller that goes away leaves its write running, still counted by [`seal`](Self::seal).
    pub async fn append(&self, entry: NewEntry) -> bool {
        let Some(writing) = self.seal.begin() else {
            self.refused(entry.event(), "entry refused after session.stop");
            return false;
        };
        let wrote = self.place.run(self.write(writing, entry)).await;
        if wrote.is_err() {
            self.refused("", "audit write panicked, or the exit cut it off");
        }
        matches!(wrote, Ok(Wrote::Yes))
    }

    /// [`Self::append`] for an entry that the session's end waits for: written after those the
    /// session's [`Ending`] was handed before it, and before the last entry
    /// ([`seal`](Self::seal)), which goes the same way.
    pub async fn append_ending(&self, entry: NewEntry) -> bool {
        let Some(writing) = self.seal.begin() else {
            self.refused(entry.event(), "entry refused after session.stop");
            return false;
        };
        let wrote = self.ending.hand(self.write(writing, entry)).await;
        if wrote.is_err() {
            self.refused("", "audit write panicked");
        }
        matches!(wrote, Ok(Wrote::Yes))
    }

    /// The blocking write of `entry`, counted as `writing` until it has ended.
    fn write(&self, writing: Writing, entry: NewEntry) -> impl FnOnce() -> Wrote + Send + use<> {
        let rec = self.clone();
        move || {
            let w = writing;
            w.0.write(rec.audit.as_ref(), entry, rec.level, |event, why| {
                rec.refused(event, why);
            })
        }
    }

    /// The oplog line of a refused write: why, the session and the event, nothing else.
    fn refused(&self, event: &str, why: &str) {
        if let Some(log) = &self.log {
            log.error(
                "audit",
                why,
                &[("session", &self.session), ("event", event)],
            );
        }
    }

    /// The session id (empty for the control socket's).
    #[must_use]
    pub fn session(&self) -> &str {
        &self.session
    }

    /// Notes each write the seal refuses on `log`.
    #[must_use]
    pub fn logging(self, log: Oplog) -> Self {
        Self {
            log: Some(log),
            ..self
        }
    }

    /// Writes the handle's last entry (`session.stop`) and closes the handle: no new write
    /// begins; those in flight get up to `bound` to end; then `last` is written, and every
    /// write after it fails, in this recorder and all its clones. A write still in flight at
    /// the bound either landed before `last` or fails, except those handed to the session's
    /// [`Ending`] ([`append_ending`](Self::append_ending)): `last` goes the same way, so it is
    /// written after them and never refuses one. Sealed even when `last` is not written.
    /// A second seal writes nothing; so does the control socket's recorder (no session), which
    /// is never sealed. `bound` covers only the drain: writing `last` then waits for `order`,
    /// which a write stuck inside the sink holds: an entry of this session that is masked, waits
    /// behind the session's other entries, or is at the audit writer, whose stall stops every
    /// session's entries anyway.
    pub async fn seal(&self, last: NewEntry, bound: std::time::Duration) -> Sealed {
        if self.session.is_empty() {
            return Sealed {
                written: false,
                late: 0,
            };
        }
        self.seal.state.send_modify(|c| c.closing = true);
        let mut count = self.seal.state.subscribe();
        let drained = tokio::time::timeout(bound, count.wait_for(|c| c.writing == 0))
            .await
            .is_ok();
        let late = if drained { 0 } else { count.borrow().writing };
        let (seal, sink, level) = (Arc::clone(&self.seal), Arc::clone(&self.audit), self.level);
        // Not in the recorder's place: there it would wait, past `bound`, behind every late write.
        let write = move || seal.last(sink.as_ref(), last, level);
        let written = self.ending.hand(write).await;
        Sealed {
            written: matches!(written, Ok(true)),
            late,
        }
    }
}

/// How a short text a sandbox chose (a method, a tool name, an id) is logged: printable ASCII
/// other than `\` and `"` as is, every other byte as `\xNN`; at most [`LOGGED_BYTES`] input
/// bytes, then `…(+N)` with the number left out (the counted hex format). A builder
/// declares such a text on its entry ([`sally_core::audit::NewEntry::text`]), so the writer masks
/// it whole before it is cut and escaped.
///
/// The texts declared in it, and their largest raw length:
/// - `rpc.deny`'s method and id, a tool call's tool name and each argument key, and an
///   approval's tool name, under [`crate::rpc::agent::MAX_FRAME`], the largest. Tested at that
///   size in `rpc/agent_tests.rs` (`the_largest_deny_entry_is_masked_and_stored_as_resolved`).
/// - `llm.deny`'s field, the path of a refused member, at most
///   [`crate::llm::server::MAX_LOGGED_FIELD`]: of a longer one the entry gives the length only.
///   Tested at that size in `llm/server_tests.rs`
///   (`a_refused_key_at_the_logged_cap_is_masked_before_its_cut`).
/// - `llm.deny`'s method and path, under [`crate::llm::head::MAX_HEAD`].
pub const SHORT_STYLE: Style = Style::HexCounted { max: LOGGED_BYTES };

/// `raw` in [`SHORT_STYLE`], for text the daemon chose or that is never logged.
#[must_use]
pub fn escape(raw: &[u8]) -> String {
    sally_core::text::hex_counted(raw, LOGGED_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_names_the_session_and_level_only() {
        let (_, rec) = crate::rpc::testkit::recorder("sess-a");
        assert_eq!(
            format!("{rec:?}"),
            r#"Recorder { session: "sess-a", level: Full, .. }"#
        );
        assert_eq!(rec.session(), "sess-a");
    }

    fn actor_of(e: &NewEntry) -> &'static str {
        let d = format!("{e:?}");
        ["Harness", "Driver", "Sallyd", "User"]
            .into_iter()
            .find(|a| d.contains(&format!("actor: {a}")))
            .unwrap_or("?")
    }

    #[test]
    fn a_driven_recorder_writes_the_harness_as_the_driver_and_no_one_else_changes() {
        let (_, agent) = crate::rpc::testkit::recorder("sess-a");
        let driven = agent.clone().driven();
        assert_eq!(
            actor_of(&agent.entry(Actor::Harness, "tool.run", None)),
            "Harness"
        );
        assert_eq!(
            actor_of(&driven.entry(Actor::Harness, "tool.run", None)),
            "Driver"
        );
        for (actor, name) in [(Actor::Sallyd, "Sallyd"), (Actor::User, "User")] {
            assert_eq!(actor_of(&driven.entry(actor, "x.y", None)), name);
            assert_eq!(actor_of(&agent.entry(actor, "x.y", None)), name);
        }
        assert_eq!(
            actor_of(&driven.entry(Actor::Driver, "drive.turn", None)),
            "Driver"
        );
    }

    /// A session's recorder and its clones name a content under the session's key; the recorder
    /// of no session names none, and gives no plain hash instead.
    #[test]
    fn a_content_is_named_under_the_sessions_key_or_not_at_all() {
        use crate::rpc::testkit::{mac, recorder};
        let (_, rec) = recorder("sess-a");
        for r in [rec.clone(), rec.driven()] {
            let mut args = serde_json::json!({"bytes": 8});
            r.name_content(&mut args, "content_mac", b"pin 4821");
            assert_eq!(
                args,
                serde_json::json!({"bytes": 8, "content_mac": mac(b"pin 4821")})
            );
            let mut pieces = r.signing().unwrap();
            pieces.update(b"pin ");
            pieces.update(b"4821");
            assert_eq!(pieces.finish().as_str(), mac(b"pin 4821"));
        }
        let (_, none) = recorder("");
        let mut args = serde_json::json!({"bytes": 8});
        none.name_content(&mut args, "content_mac", b"pin 4821");
        assert_eq!(args, serde_json::json!({"bytes": 8}));
        assert!(none.signing().is_none());
    }

    fn note(rec: &Recorder, event: &str) -> NewEntry {
        rec.entry(Actor::Sallyd, event, None)
    }

    /// Waits until `n` writes of `rec` are in flight.
    async fn writing(rec: &Recorder, n: usize) {
        let mut seen = rec.seal.state.subscribe();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            seen.wait_for(|s| s.writing == n),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[tokio::test]
    async fn after_the_seal_no_entry_of_the_session_is_written() {
        let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
        assert!(rec.append(note(&rec, "tool.run")).await);
        let sealed = rec
            .seal(
                note(&rec, "session.stop"),
                std::time::Duration::from_secs(1),
            )
            .await;
        assert_eq!(
            sealed,
            Sealed {
                written: true,
                late: 0
            }
        );
        assert!(!rec.append(note(&rec, "tool.result")).await);
        assert!(!rec.clone().append(note(&rec, "approval.decide")).await);
        assert_eq!(sink.events(), ["tool.run", "session.stop"]);
    }

    #[tokio::test]
    async fn a_write_in_flight_at_the_seal_lands_before_the_last_entry() {
        let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
        let held = sink.held();
        let slow = tokio::spawn({
            let rec = rec.clone();
            async move { rec.append(note(&rec, "approval.withdraw")).await }
        });
        writing(&rec, 1).await;
        let seal = tokio::spawn({
            let rec = rec.clone();
            async move {
                rec.seal(
                    note(&rec, "session.stop"),
                    std::time::Duration::from_secs(5),
                )
                .await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !seal.is_finished(),
            "the seal waits for the write in flight"
        );
        drop(held);
        assert!(slow.await.unwrap());
        assert_eq!(
            seal.await.unwrap(),
            Sealed {
                written: true,
                late: 0
            }
        );
        assert_eq!(sink.events(), ["approval.withdraw", "session.stop"]);
    }

    #[tokio::test]
    async fn a_dropped_caller_still_counts_until_its_write_ends() {
        let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
        let held = sink.held();
        let caller = tokio::spawn({
            let rec = rec.clone();
            async move { rec.append(note(&rec, "tool.result")).await }
        });
        writing(&rec, 1).await;
        caller.abort();
        let _ = caller.await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(
            rec.seal.state.borrow().writing,
            1,
            "the write is still running"
        );
        drop(held);
        writing(&rec, 0).await;
        assert_eq!(sink.events(), ["tool.result"]);
    }

    /// Entries the session's end waits for are written in the order they were handed over and
    /// before the last one, also when the seal's bound ran out with all of them still waiting,
    /// and also those the launcher hands the same [`Ending`]. Many, so that a lock taken in any
    /// other order shows.
    #[tokio::test]
    async fn entries_of_the_end_are_never_refused_for_the_last_one() {
        let ending = Ending::default();
        let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
        let rec = rec.ending_in(ending.clone());
        let held = sink.held();
        let mut writes = Vec::new();
        for i in 0..8 {
            let entry = note(&rec, "approval.withdraw").args(serde_json::json!({"i": i}));
            writes.push(tokio::spawn({
                let rec = rec.clone();
                async move { rec.append_ending(entry).await }
            }));
            writing(&rec, i + 1).await;
        }
        let (launchers, entry) = (Arc::clone(&sink), note(&rec, "session.resource_limit"));
        let kill = ending.hand(move || launchers.append(entry, AuditLevel::Full).is_ok());
        let seal = tokio::spawn({
            let rec = rec.clone();
            async move {
                let stop = note(&rec, "session.stop");
                rec.seal(stop, std::time::Duration::from_millis(50)).await
            }
        });
        // The last entry is handed over once the bound has run out: the tenth.
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while ending.waiting() < 10 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(sink.events().is_empty());
        drop(held);
        let sealed = seal.await.unwrap();
        assert!(sealed.written);
        assert_eq!(sealed.late, 8, "all were waiting at the bound");
        for w in writes {
            assert!(w.await.unwrap(), "none was refused");
        }
        assert!(kill.await.unwrap());
        let rows = sink.rows();
        let order: Vec<_> = rows.iter().filter_map(|r| r.args["i"].as_u64()).collect();
        assert_eq!(order, [0, 1, 2, 3, 4, 5, 6, 7]);
        let events = sink.events();
        assert_eq!(events[8..], ["session.resource_limit", "session.stop"]);
        assert!(!rec.append_ending(note(&rec, "session.crash")).await);
    }

    #[tokio::test]
    async fn past_the_bound_a_write_not_yet_begun_fails_and_never_follows_the_last_entry() {
        let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
        // One write waits inside the sink holding the order; a second waits behind it.
        let held = sink.held();
        let first = tokio::spawn({
            let rec = rec.clone();
            async move { rec.append(note(&rec, "tool.run")).await }
        });
        writing(&rec, 1).await;
        let second = tokio::spawn({
            let rec = rec.clone();
            async move { rec.append(note(&rec, "tool.result")).await }
        });
        writing(&rec, 2).await;
        let seal = tokio::spawn({
            let rec = rec.clone();
            async move {
                rec.seal(
                    note(&rec, "session.stop"),
                    std::time::Duration::from_millis(50),
                )
                .await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        drop(held);
        let sealed = seal.await.unwrap();
        assert!(sealed.written);
        assert_eq!(sealed.late, 2, "both were still in flight at the bound");
        assert!(first.await.unwrap(), "a write already in the sink lands");
        let second = second.await.unwrap();
        let events = sink.events();
        assert_eq!(
            events.last().map(String::as_str),
            Some("session.stop"),
            "{events:?}"
        );
        assert_eq!(
            second,
            events.contains(&"tool.result".to_owned()),
            "{events:?}"
        );
    }

    #[test]
    fn a_write_that_began_before_the_seal_but_runs_after_it_fails() {
        let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
        let seal = Seal::new();
        let e = || NewEntry::new(Actor::Sallyd, "tool.result");
        let notes = Mutex::new(Vec::new());
        let note = |ev: &str, why: &str| notes.lock().unwrap().push(format!("{ev}: {why}"));
        let w = |e| seal.write(sink.as_ref(), e, AuditLevel::Full, note);
        assert_eq!(w(e()), Wrote::Yes);
        sink.set_failing(true);
        assert_eq!(w(e()), Wrote::Failed);
        sink.set_failing(false);
        *seal.order.lock().unwrap() = true;
        assert_eq!(w(e()), Wrote::Sealed);
        assert_eq!(sink.events(), ["tool.result"]);
        assert_eq!(
            *notes.lock().unwrap(),
            ["tool.result: entry refused after session.stop"],
            "only the refusal is noted"
        );
        drop(rec);
    }

    #[test]
    fn a_poisoned_order_refuses_the_write() {
        let (sink, _) = crate::rpc::testkit::recorder("sess-a");
        let seal = Arc::new(Seal::new());
        let s = Arc::clone(&seal);
        let _ = std::thread::spawn(move || {
            let _held = s.order.lock().unwrap();
            panic!("a write panicked");
        })
        .join();
        let e = NewEntry::new(Actor::Sallyd, "tool.result");
        assert_eq!(
            seal.write(sink.as_ref(), e, AuditLevel::Full, |_, _| {}),
            Wrote::Poisoned
        );
        assert!(sink.events().is_empty());
    }

    #[tokio::test]
    async fn a_second_seal_writes_nothing() {
        let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
        let bound = std::time::Duration::from_secs(1);
        assert!(rec.seal(note(&rec, "session.stop"), bound).await.written);
        let again = rec.clone().seal(note(&rec, "session.stop"), bound).await;
        assert_eq!(
            again,
            Sealed {
                written: false,
                late: 0
            }
        );
        assert_eq!(sink.events(), ["session.stop"]);
    }

    #[tokio::test]
    async fn the_control_recorder_is_never_sealed() {
        let (sink, rec) = crate::rpc::testkit::recorder("");
        let bound = std::time::Duration::from_secs(1);
        let sealed = rec.seal(note(&rec, "session.stop"), bound).await;
        assert_eq!(
            sealed,
            Sealed {
                written: false,
                late: 0
            }
        );
        assert!(rec.append(note(&rec, "control.request")).await);
        assert_eq!(sink.events(), ["control.request"]);
    }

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

    /// RT-AUD-06: the entries of a session's calls and chats that wait at the audit log leave the
    /// daemon's threads to the others. Clones of the recorder share its place.
    #[test]
    fn rt_aud_06_a_recorders_waiting_entries_leave_the_blocking_pool_free() {
        crate::sandbox::audit_place::tests::leaves_the_pool_free(|log| {
            let key = ContentKey::repeated(1);
            let rec = Recorder::of_session(log, "held".into(), key, AuditLevel::Full);
            move |entry| {
                let rec = rec.clone();
                async move { rec.append(entry).await }
            }
        });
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
        *held = true;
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
        *held = true;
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
            fn append(
                &self,
                _: NewEntry,
                _: AuditLevel,
            ) -> Result<(), sally_core::audit::AuditError> {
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

    #[tokio::test]
    async fn a_failed_last_entry_still_seals() {
        let (sink, rec) = crate::rpc::testkit::recorder("sess-a");
        sink.set_failing(true);
        let sealed = rec
            .seal(
                note(&rec, "session.stop"),
                std::time::Duration::from_secs(1),
            )
            .await;
        assert_eq!(
            sealed,
            Sealed {
                written: false,
                late: 0
            }
        );
        sink.set_failing(false);
        assert!(!rec.append(note(&rec, "tool.run")).await);
        assert!(sink.events().is_empty());
    }

    #[test]
    fn printable_text_is_kept() {
        assert_eq!(escape(b"tools/list"), "tools/list");
        assert_eq!(escape(b""), "");
    }

    #[test]
    fn controls_quotes_backslashes_and_high_bytes_are_escaped() {
        assert_eq!(
            escape(b"a\x1b[2J\r\n\"\\\x7f\xe2\x80\xae"),
            "a\\x1b[2J\\x0d\\x0a\\x22\\x5c\\x7f\\xe2\\x80\\xae"
        );
    }

    #[test]
    fn long_input_is_cut_with_a_count() {
        let exact = vec![b'a'; LOGGED_BYTES];
        assert_eq!(escape(&exact), "a".repeat(LOGGED_BYTES));
        let long = vec![b'a'; LOGGED_BYTES + 3];
        assert_eq!(escape(&long), format!("{}…(+3)", "a".repeat(LOGGED_BYTES)));
    }
}
