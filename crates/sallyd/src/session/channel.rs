//! The output channel of a session's harness: the task that takes the entry's three connections
//! (`taking.rs`) once the harness is launched, then reads what it writes (`output.rs`) until its
//! end and hands it to the session's client (`run.rs`), and what the start of the session and its
//! supervisor see of that.
//!
//! The start waits for the taking, and fails when there is no channel. The supervisor takes no
//! notice of a harness's end before the taking is over: an end before it is its start's to tell,
//! as an engine's is that never got ready.

use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use sally_core::audit::Actor;
use serde_json::json;

use super::byte_rate::{ByteRate, OUTPUT_BURST_BYTES, OUTPUT_BYTES_PER_SECOND};
use super::output::read;
use super::taking::{NotTaken, TAKING_TIMEOUT, take};
use crate::daemon::crash::CrashReporter;
use crate::rpc::record::Recorder;
use crate::sandbox::harness_output::OutputSide;
use crate::tools::ops::Ops;
use crate::tools::shell::Chunk;

/// The channel before its harness: bound, with nothing taken from it.
pub(super) struct Channel {
    listener: UnixListener,
    /// Whose connections are taken.
    uid: u32,
    /// To the harness's observer.
    side: OutputSide,
    /// Where the text goes: the client of the session.
    to: mpsc::Sender<Chunk>,
    record: Recorder,
    /// Their stop ends the taking.
    ops: Ops,
    launched: oneshot::Receiver<()>,
    outcome: oneshot::Sender<Result<(), NotTaken>>,
    taken: watch::Sender<bool>,
    /// Let go when the task has ended, after the report of its panic.
    over: Option<oneshot::Sender<()>>,
}

/// The start's side of it.
pub(super) struct Taking {
    launched: oneshot::Sender<()>,
    outcome: oneshot::Receiver<Result<(), NotTaken>>,
    over: oneshot::Receiver<()>,
}

/// The supervisor's side of it.
pub(super) struct Channelled(watch::Receiver<bool>);

/// The channel of `listener`, whose peers have to be `uid`, for the harness whose observer has the
/// other side of `side`; its text goes to `to`.
pub(super) fn channel(
    listener: UnixListener,
    uid: u32,
    side: OutputSide,
    to: mpsc::Sender<Chunk>,
    record: Recorder,
    ops: Ops,
) -> (Channel, Taking, Channelled) {
    let (launch, launched) = oneshot::channel();
    let (tell, outcome) = oneshot::channel();
    let (taken, takes) = watch::channel(false);
    let (going, over) = oneshot::channel();
    let channel = Channel {
        listener,
        uid,
        side,
        to,
        record,
        ops,
        launched,
        outcome: tell,
        taken,
        over: Some(going),
    };
    let taking = Taking {
        launched: launch,
        outcome,
        over,
    };
    (channel, taking, Channelled(takes))
}

impl Taking {
    /// The harness is launched: the three connections are due. `None` when the session is ending,
    /// which ends the wait at once.
    pub(super) async fn taken(self) -> Option<Result<(), NotTaken>> {
        let _ = self.launched.send(());
        // The channel's task drops its side when the session's operations are stopped, and when it
        // panics: that is reported first, so that the session ends for its crash and not for this
        // start's failure.
        let outcome = self.outcome.await.ok();
        if outcome.is_none() {
            let _ = self.over.await;
        }
        outcome
    }
}

impl Channelled {
    /// Resolves once the three connections are taken; never when they were not.
    pub(super) async fn taken(&mut self) {
        if self.0.wait_for(|taken| *taken).await.is_err() {
            std::future::pending().await
        }
    }
}

impl Channel {
    /// Starts the channel's task ([`Self::run`]); a panic in it is reported to `crash` before its
    /// start hears that there is no channel.
    pub(super) fn spawn(self, crash: &CrashReporter) {
        self.spawn_as(crash, Self::run);
    }

    /// [`Self::spawn`] whose task is `work`.
    fn spawn_as<F>(mut self, crash: &CrashReporter, work: impl FnOnce(Self) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let over = self.over.take();
        crash.spawn_then("harness-output", work(self), move |_| drop(over));
    }

    /// The channel's task: over with the harness, or without a launch, or when the taking fails or
    /// the session ends meanwhile.
    pub(super) async fn run(self) {
        let Self {
            listener,
            uid,
            side,
            to,
            record,
            ops,
            launched,
            outcome,
            taken,
            over: _,
        } = self;
        let taking = async {
            launched.await.ok()?;
            // The connections of an entry that was quicker wait in the listener's queue.
            Some(take(listener, uid, TAKING_TIMEOUT).await)
        };
        let three = tokio::select! {
            biased;
            three = taking => three,
            () = ops.stopped() => None,
        };
        let three = match three {
            None => return,
            Some(Err(error)) => {
                // Nothing is read any more: a stop finds nobody to wait for while the entry waits
                // for its log.
                drop(side);
                if let NotTaken::Peer(uid) = error {
                    let entry = record
                        .entry(Actor::Sallyd, "rpc.deny", Some("deny"))
                        .args(json!({"reason": "peer-uid", "uid": uid}));
                    let _ = record.append(entry).await;
                }
                let _ = outcome.send(Err(error));
                return;
            }
            Some(Ok(three)) => three,
        };
        // Before the start hears of it: a session whose create was answered ends with its harness.
        taken.send_replace(true);
        let _ = outcome.send(Ok(()));
        // Not kept while a slow client takes what is left: the recorder has the session's key.
        drop((record, ops));
        let OutputSide { end, read: answer } = side;
        let rate = ByteRate::starting(OUTPUT_BYTES_PER_SECOND, OUTPUT_BURST_BYTES, Instant::now());
        let rest = read(three, rate, &to, end).await;
        // Before the client takes what is left, at its own pace: the session's end waits for the
        // answer, and never for the client.
        answer.send_replace(Some(rest.read()));
        rest.send(&to).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "channel_tests.rs"]
mod tests;
