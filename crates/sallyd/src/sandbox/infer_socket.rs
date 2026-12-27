//! How the engine's backend reaches its inference instance, and what is written when the broker
//! does not talk to what stands at the socket's name (RT-INF-06). The connect itself, its checks
//! and what each refusal is called are `connect.rs`'s; the thread it runs on, which keeps the
//! stream, is `infer_thread.rs`'s.
//!
//! An engine is asked four times a second while it loads, so each cause is written once before the
//! engine is ready and once after, whatever comes between: what an engine plants once it is served
//! leaves its own trace, and one that listens and plants something in turns gets no more than two
//! entries for each check. An entry that could not be written is tried twice more by the
//! same attempt, since a served engine may never be asked again, and anew when the same check
//! refuses again.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use sally_core::manifest::AuditLevel;

use super::connect::{Cause, Check, ConnectError};
use super::entries::{REFUSE_EVENT, socket_refused_entry};
use super::infer_thread::Asks;
use super::launch::{AuditSink, Subject};
use super::overlap::Sessions;
use super::types::{Role, UserIds};
use crate::egress::pair::ProxyHalf;
use crate::llm::engine::{Dial, DialError};
use crate::oplog::Oplog;

/// How often an attempt tries to write its refusal's entry.
const TRIES: u32 = 3;
/// The pause between two tries.
const PAUSE: Duration = Duration::from_millis(100);

/// One connection to the socket of the instance whose thread is asked through `asks`
/// (`Launcher::connect_instance`); without one there is no instance.
pub(super) async fn dial(asks: Option<&Asks>, ids: UserIds) -> Result<ProxyHalf, ConnectError> {
    asks.ok_or(ConnectError::Gone)?.dial(ids).await
}

/// How the engine's backend reaches its instance: the connect of `Launcher::connect_instance`,
/// for as long as the instance runs. It holds nothing of the container: once the init has ended,
/// every connect says so, or waits while the instance's thread is held; the backend bounds that.
#[derive(Debug)]
pub struct InstanceSocket {
    /// How the instance's thread is asked; none for a handle of no instance.
    pub(super) asks: Option<Asks>,
    /// The engine's uid and gid.
    pub(super) ids: UserIds,
    /// What is written of its refusals.
    pub(super) refusals: Refusals,
}

impl Dial for InstanceSocket {
    type Stream = ProxyHalf;

    /// The attempt that a check refuses answers once its entry is written, or was given up
    /// ([`Refusals::write`]); it does not wait while another attempt writes the same entry, or once
    /// that is written. The backend and `infer.unload` say `connect` only, or `deadline` for an
    /// engine that never got ready.
    async fn dial(&self) -> Result<ProxyHalf, DialError> {
        match dial(self.asks.as_ref(), self.ids).await {
            Ok(s) => Ok(s),
            Err(e) => {
                self.refusals.write(&e).await;
                Err(DialError::from(&e))
            }
        }
    }

    /// What refuses from now on is written anew.
    fn ready(&self) {
        self.refusals.0.ready.store(true, Ordering::Relaxed);
    }
}

/// What is written of one instance's failed connects: a line in the operations log for each
/// cause, with the connect's own words, and an `infer.refuse` entry for each check, which names
/// the check only.
pub(super) struct Refusals(Arc<Log>);

struct Log {
    audit: Arc<dyn AuditSink>,
    oplog: Oplog,
    sessions: Arc<Sessions>,
    subject: Subject,
    level: AuditLevel,
    /// Whether the engine was ever ready; never taken back.
    ready: AtomicBool,
    told: Mutex<HashMap<Key, Told>>,
}

/// A cause, and whether the engine had been ready before it.
type Key = (Cause, bool);

/// What was written of a cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Told {
    /// All that is to be written of it, or its entry is being written.
    Whole,
    /// Its line; its entry could not be written.
    Line,
}

impl Refusals {
    /// Those of `subject`'s instance, none written yet.
    pub(super) fn of(
        audit: Arc<dyn AuditSink>,
        oplog: Oplog,
        sessions: Arc<Sessions>,
        subject: Subject,
        level: AuditLevel,
    ) -> Self {
        Self(Arc::new(Log {
            audit,
            oplog,
            sessions,
            subject,
            level,
            ready: AtomicBool::new(false),
            told: Mutex::default(),
        }))
    }

    /// Writes what is still to be written of the failed connect `e`, and waits for it. The entry
    /// is written in a task of its own, counted as the instance's work: a caller that gives up
    /// does not cut it short, and `session.closed` waits for it.
    async fn write(&self, e: &ConnectError) {
        let Some(cause) = Cause::of(e) else {
            return;
        };
        let key = (cause, self.0.ready.load(Ordering::Relaxed));
        let before = self.0.told().insert(key, Told::Whole);
        if before == Some(Told::Whole) {
            return;
        }
        let first = before.is_none();
        if first {
            self.0.not_reached(&e.to_string());
        }
        let Cause::Refused(check) = cause else {
            return;
        };
        let work = self.0.sessions.role_work(Role::Inference, self.0.session());
        let log = Arc::clone(&self.0);
        let written = tokio::spawn(async move {
            if !log.write(check).await {
                log.told().insert(key, Told::Line);
                // Once: the attempts that follow come four times a second.
                if first {
                    log.unaudited();
                }
            }
            drop(work);
        });
        // A panic in the append is caught in it: the task has nothing else that could.
        let _ = written.await;
    }
}

impl Log {
    fn session(&self) -> &str {
        self.subject.id().as_str()
    }

    fn told(&self) -> MutexGuard<'_, HashMap<Key, Told>> {
        self.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes the entry for `check`, in [`TRIES`] tries at most; whether it was written.
    async fn write(&self, check: Check) -> bool {
        for _ in 1..TRIES {
            if self.append(check).await {
                return true;
            }
            tokio::time::sleep(PAUSE).await;
        }
        self.append(check).await
    }

    /// One try at the `infer.refuse` entry for `check`; whether it was written.
    async fn append(&self, check: Check) -> bool {
        let (sink, level) = (Arc::clone(&self.audit), self.level);
        let entry = socket_refused_entry(&self.subject, check);
        let appended = tokio::task::spawn_blocking(move || sink.append(entry, level)).await;
        matches!(appended, Ok(Ok(())))
    }

    fn not_reached(&self, detail: &str) {
        let fields = [("session", self.session()), ("detail", detail)];
        self.oplog
            .warn("sandbox", "instance socket not reached", &fields);
    }

    fn unaudited(&self) {
        let fields = [("event", REFUSE_EVENT), ("session", self.session())];
        self.oplog
            .error("sandbox", "audit entry not written", &fields);
    }
}

impl std::fmt::Debug for Refusals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Refusals").field(&self.0.subject).finish()
    }
}

#[cfg(test)]
#[path = "infer_socket_tests.rs"]
mod tests;
