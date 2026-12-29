//! One session's life after its start.
//!
//! The supervisor waits for the first reason (a request, the timeout, a crash, the container's
//! exit, the harness's, the loss of the engine of a served model), meanwhile taking the session's
//! inference instance and its harness when it is handed them (`instance.rs`; an attach moves no
//! clock) and its agent's and model's servers (`model.rs`), and ends the session once:
//! 1. the session's door shuts to new instances and harnesses, and a harness that still runs is
//!    marked as ended by this stop, before anything can end it; then the session's operations
//!    close: a call arriving from now on is denied `session-stopping`, and nothing new starts;
//! 2. `session.timeout` (timeout) or `session.crash` (crash);
//! 3. every pending approval is withdrawn (`approval.withdraw`, `session-stop`);
//! 4. the stop signal: a running shell is killed, a write or delete that has not begun aborts;
//!    the agent listener and the model's server shut down meanwhile, a chat under way with its
//!    `llm.response` (within the listener's grace, after which it is aborted);
//! 5. at most [`STOP_DRAIN`] for the operations in flight to end, each with its `tool.result`;
//!    a panic reported meanwhile is audited `session.crash`. Then, for the containers the session
//!    was handed, the harness's end, `harness.exit`, and the engine's, `infer.unload`, with the
//!    reason of its loss if it was lost (a refused entry is an oplog line, and that container's
//!    stop writes it). The client of a harness's session is told the stop's reason and the
//!    harness's then, and is answered with the stops (`run.rs`);
//! 6. a recorded session's recording is closed, on the time that the stop has for its entries
//!    (below); then the seal: the session's audit handle stops admitting writes, those in
//!    flight get what is left of the same deadline and of the stop's limit (below), then the one
//!    `session.stop {reason, in_flight}` is written, with what a recording that closed in time holds, and every later write of the handle fails
//!    (an oplog line names its session and event);
//! 7. the containers, each in rounds of its own of a bounded number of attempts, until every one
//!    is confirmed gone (`retry_stop`, `rounds.rs`). The stops begin in order, the harness's, the
//!    instance's, the workspace's, and none waits for another to end: one try at the harness's
//!    entries (`harness.exit` if unwritten, `sandbox.stop`) and one at the instance's
//!    (`infer.unload` if unwritten, `sandbox.stop`) come first, so theirs precede the workspace's;
//!    then all removals run side by side, the workspace's once no operation past the drain does
//!    more than wait for an entry of its own;
//! 8. once they succeeded, the session's end (`Launcher::confirm`, in rounds too: nothing of an
//!    instance or a harness left, the socket directory removed; its `Confirmed` token): one more
//!    try at a `session.stop` that the log refused in step 6, `session.closed {reason}`, the
//!    session's last entry, then its secrets leave the logs' redactors
//!    (`Launcher::close`, #94); only then is it removed from the live set and are the stops
//!    answered.
//!
//! Step 1 also lists the session closing, with the containers it waits for. One the supervisor was
//! not handed (still launching, cleaned up, or held by someone else) is waited for in step 7, on
//! its role's side (`instance.rs`).
//!
//! So after `session.stop` no tool, approval or rpc entry of the session is written, whatever
//! its `in_flight`: a write in flight at the deadline lands before it or fails, and a failed
//! write means no effect. Teardown entries (`sandbox.*`, the watchdog's, an `infer.refuse` that
//! was being written, egress closes) follow it, or stand before one written at its second try
//! (step 8), and `session.closed` follows them, except entries
//! of the session's proxy still outstanding at teardown (TODO(#156)): an append that still waited
//! or ran when the egress stop's second bound ran out (`egress::net::ENTRY_GRACE`; an oplog line
//! says how many), a dropped body's `egress.response` included (#72). Such an entry holds the
//! sandbox's own request text (host, target), redacted with the session's own forms whenever it
//! lands, plus counts and secret names.
//! The entries this stop waits for, the watchdog's and the observers' too, are written one after
//! the other in the order they were asked for (`sandbox/ending.rs`, with what it leaves open), and
//! `session.closed` waits for them also when their asker is gone. Steps 2 to 7 wait for them one
//! second in all, and then go on (`sandbox/limit.rs`): a log that hangs keeps no container. A
//! refused `session.closed` append is an oplog line, and the stop still answers `Stopped`. A shell
//! is killed and a fetch's exchange dropped at the stop signal, so an operation still running past
//! the bound waits for an entry of its own, which holds no container, or is a file operation inside
//! its blocking call, which is never cut: the stop then
//! answers `Failed`, the session keeps its claims and its watchdog, and the
//! supervisor removes the container by itself once the operation returns (its `tool.result` is
//! refused by the seal). A container that cannot be confirmed gone keeps its session closing too,
//! whoever began the stop: `sandbox.stop_failed` is written at most once for each container, and
//! none when the strict probe finds it gone after a failed round; the supervisor retries by
//! itself, its pauses backed off and capped, its rounds not, until the container is confirmed
//! gone; a stop request meanwhile retries at once (RT-AUD-03). An instance and a harness are
//! retried so also while an operation still runs. A stop is answered `Failed` only when each container is gone or
//! has had a full round since the request (or, the workspace, waits for an operation): a shutdown
//! takes that answer for the end of the attempts, and cuts a later round that runs by then.

use std::time::Duration;

use sally_core::audit::{Actor, NewEntry};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::exit::Exit;
use super::instance::{Message, RoleLeft};
use super::model::{Ended, Model, told};
use super::registry::{LOG, Registry, Reply, StopOutcome};
use super::rounds::{Containers, Round, Rounds, last_requests};
use super::types::StopReason;
use crate::approvals::queue::Desk;
use crate::daemon::crash::{Crash, CrashReceiver};
use crate::llm::engine::Loss;
use crate::recording::{Closed, Recording};
use crate::rpc::listen::Handle;
use crate::rpc::record::Recorder;
use crate::sandbox::{
    Confirmed, Role, Running, Stand, StopError, WorkspaceGone, logs_a_failed_round,
    logs_failed_stop_attempt,
};
use crate::tools::ops::{Ops, STOP_DRAIN};

/// Attempts per round for each container (`Launcher::stop`, the others' `stop_role`) and for
/// the session's end, before the pause or the request that starts the next one.
pub(crate) const STOP_ATTEMPTS: u32 = 3;
/// Pause between two attempts of a round, any container's.
pub(crate) const STOP_RETRY: Duration = Duration::from_secs(2);

/// A workspace whose stop has not succeeded yet: its container may be there, or only what follows
/// the removal is left.
pub(super) struct WorkspaceLeft {
    pub(super) running: Box<Running>,
    /// The stop's rounds that already failed.
    pub(super) failed: u32,
    /// Where this stop's `sandbox.stop_failed` is (RT-AUD-03).
    pub(super) reported: Stand,
}

impl WorkspaceLeft {
    /// A workspace no round of a stop has tried yet.
    pub(super) fn untried(running: Running) -> Self {
        Self {
            running: Box::new(running),
            failed: 0,
            reported: Stand::Due,
        }
    }
}

/// A session whose containers are gone and whose end `Launcher::confirm` has not confirmed yet.
pub(super) struct EndLeft {
    pub(super) gone: WorkspaceGone,
    /// The rounds of it that already failed.
    pub(super) failed: u32,
}

/// Where a stop still has to begin: a failed start's discard may have got past the workspace.
pub(super) enum StopLeft {
    /// The workspace's stop has not succeeded.
    Workspace(WorkspaceLeft),
    /// It has; the session's end is not confirmed.
    End(EndLeft),
}

/// A session whose stop still has something to end (`retry_stop`).
pub(super) struct Stopping {
    pub(super) sid: String,
    /// The session's operations: none enters any more.
    pub(super) ops: Ops,
    /// Those in flight when the drain ended.
    pub(super) in_flight: usize,
    /// The session's workspace, or its end (a failed start's discard ran one round, unless the
    /// session has an instance or a harness).
    pub(super) left: StopLeft,
    /// What is left of the session's harness, if anything.
    pub(super) harness: Option<RoleLeft>,
    /// What is left of the session's instance, if anything.
    pub(super) instance: Option<RoleLeft>,
    /// Where the stop's requests so far are answered.
    pub(super) replies: Vec<Reply>,
    pub(super) requests: mpsc::Receiver<Message>,
    pub(super) reason: StopReason,
    /// The sealed audit handle of a supervised session, whose `session.stop` gets one more try if
    /// the log refused it. None for a failed start, whose best-effort one is not tried again.
    pub(super) record: Option<Recorder>,
    /// A supervised session's crash reports, logged before its secrets are released.
    pub(super) crashes: Option<CrashReceiver>,
}

/// What a session's supervisor owns.
pub(super) struct Supervised {
    pub(super) sid: String,
    /// The session's audit handle, shared with its tools, desk and agent server.
    pub(super) record: Recorder,
    /// The recording of its conversation, if it is recorded: closed by the stop.
    pub(super) recording: Option<Recording>,
    pub(super) timeout: Duration,
    /// When `timeout` runs out: counted from the workspace's `podman init`, so the start is
    /// inside it.
    pub(super) deadline: tokio::time::Instant,
    /// The workspace, with the session's operations ([`Running::ops`]): should this supervisor
    /// panic, dropping it closes them and hands the container to the launcher.
    pub(super) running: Running,
    /// The listener of `agent.sock`; a session with a model gets it with its model's server.
    pub(super) agent: Option<Handle>,
    pub(super) desk: Desk,
    pub(super) exit: Exit,
    /// What the tasks of the session report.
    pub(super) crashes: CrashReceiver,
    pub(super) requests: mpsc::Receiver<Message>,
    /// Set when the session must end at once: `start-failed`, or what ended its start.
    pub(super) first: Option<StopReason>,
}

/// What `session.stop` says.
struct Stop {
    reason: StopReason,
    /// Operations past the drain.
    in_flight: usize,
    /// The session's recording, if it was closed in time.
    recorded: Option<Closed>,
}

impl Stop {
    fn args(&self) -> Value {
        let mut args = json!({"reason": self.reason.as_str(), "in_flight": self.in_flight});
        if let (Some(closed), Some(o)) = (self.recorded, args.as_object_mut()) {
            o.insert("recorded".into(), closed.told());
        }
        args
    }
}

/// What ended the wait.
enum Why {
    Asked(StopReason, Option<Reply>),
    Crashed(Crash),
    /// The engine never got ready; its start waits for the answer.
    Unready(Loss, Reply),
    /// The engine of a served model was lost.
    Lost(Loss),
    Other(StopReason),
}

impl Why {
    /// The first of: a request (or the registry gone: shutdown), the `deadline`, a crash, the
    /// container's exit, the loss of the session's engine, the harness's own end. An instance or
    /// a harness attached meanwhile, and the session's servers, go into `model`.
    async fn first(
        requests: &mut mpsc::Receiver<Message>,
        deadline: tokio::time::Instant,
        crashes: &mut CrashReceiver,
        exit: &Exit,
        model: &mut Model,
    ) -> Self {
        // One clock for the whole wait: an attach does not start it again (RT-AG-09).
        let timeout = tokio::time::sleep_until(deadline);
        tokio::pin!(timeout);
        loop {
            tokio::select! {
                m = requests.recv() => match m {
                    Some(Message::Stop((r, reply))) => return Self::Asked(r, reply),
                    // An engine that ends before its model is served ends no session: its start
                    // tells of it. Until the stop the session keeps the handle, and with it the
                    // model slot.
                    Some(Message::Attach(a)) => a.take(model),
                    Some(Message::Serve(s)) => model.serve(*s),
                    Some(Message::Unready(loss, reply)) => return Self::Unready(loss, reply),
                    None => return Self::Other(StopReason::Shutdown),
                },
                () = &mut timeout => return Self::Other(StopReason::Timeout),
                Some(c) = crashes.recv() => return Self::Crashed(c),
                () = exit.exited() => return Self::Other(StopReason::RelayLost),
                end = model.ended() => return match end {
                    Ended::Lost(loss) => Self::Lost(loss),
                    Ended::Record(fault) => Self::Other(fault.into()),
                    Ended::Harness => Self::Other(StopReason::HarnessExit),
                },
            }
        }
    }

    /// The loss that ended it, if one did.
    fn loss(&self) -> Option<Loss> {
        match self {
            Self::Unready(loss, _) | Self::Lost(loss) => Some(*loss),
            Self::Asked(..) | Self::Crashed(_) | Self::Other(_) => None,
        }
    }
}

/// The rounds of session `sid`'s containers.
struct SessionContainers<'a> {
    registry: &'a Registry,
    sid: &'a str,
}

impl Containers for SessionContainers<'_> {
    type Beside = RoleLeft;
    type Workspace = WorkspaceLeft;
    type Done = WorkspaceGone;

    async fn beside_round(&self, left: RoleLeft) -> Round<RoleLeft, ()> {
        self.registry.stop_role(left).await
    }

    async fn workspace_round(&self, left: WorkspaceLeft) -> Round<WorkspaceLeft, WorkspaceGone> {
        self.registry.stop_workspace(self.sid, left).await
    }

    fn waits_for_work(left: &RoleLeft) -> bool {
        left.waits_for_work()
    }

    async fn work_ended(&self, role: Role) {
        let launcher = &self.registry.p.launcher;
        launcher.role_settled(role, self.sid).await;
    }

    fn pause(&self, failed: u32) -> Duration {
        self.registry.p.launcher.stop_pause(failed)
    }

    fn waiting_for(&self) -> Vec<String> {
        self.registry.waiting_for(self.sid)
    }
}

/// The rounds of session `sid`'s end, once its containers are gone: the "workspace" is what
/// `Launcher::confirm` still has to do.
struct SessionEnd<'a> {
    registry: &'a Registry,
    sid: &'a str,
}

impl Containers for SessionEnd<'_> {
    /// There is none any more.
    type Beside = std::convert::Infallible;
    type Workspace = EndLeft;
    type Done = Confirmed;

    async fn beside_round(&self, left: Self::Beside) -> Round<Self::Beside, ()> {
        match left {}
    }

    async fn workspace_round(&self, left: EndLeft) -> Round<EndLeft, Confirmed> {
        let EndLeft { gone, failed } = left;
        match self.registry.end_bounded(&gone, failed).await {
            Some(done) => Round::Gone(done),
            None => Round::Left(EndLeft {
                gone,
                failed: failed.saturating_add(1),
            }),
        }
    }

    fn waits_for_work(left: &Self::Beside) -> bool {
        match *left {}
    }

    async fn work_ended(&self, _: Role) {}

    fn pause(&self, failed: u32) -> Duration {
        self.registry.p.launcher.stop_pause(failed)
    }

    fn waiting_for(&self) -> Vec<String> {
        self.registry.waiting_for(self.sid)
    }
}

/// Steps 3, 4 and 5: prompts withdrawn, the stop signal, then at most [`STOP_DRAIN`] for the
/// operations in flight while the agent listener and the model's server (`model`) shut down. One
/// deadline covers the drain and the seal's wait, which draws on the stop's limit too; it is
/// returned with the operations still in flight.
async fn drain(
    desk: Desk,
    ops: &Ops,
    agent: Option<Handle>,
    model: Option<Handle>,
) -> (tokio::time::Instant, usize) {
    desk.stop().await;
    ops.stop();
    let deadline = tokio::time::Instant::now() + STOP_DRAIN;
    let shut = |listener: Option<Handle>| async {
        if let Some(h) = listener {
            h.shutdown().await;
        }
    };
    let ((), (), in_flight) = tokio::join!(shut(agent), shut(model), ops.drained(STOP_DRAIN));
    (deadline, in_flight)
}

impl Registry {
    pub(super) async fn supervise(self: std::sync::Arc<Self>, s: Supervised) {
        let Supervised {
            sid,
            record,
            recording,
            timeout,
            deadline,
            running,
            agent,
            desk,
            exit,
            mut crashes,
            mut requests,
            first,
        } = s;
        let ops = running.ops();
        let mut model = Model {
            agent,
            ..Model::default()
        };
        let why = match first {
            Some(r) => Why::Other(r),
            None => Why::first(&mut requests, deadline, &mut crashes, &exit, &mut model).await,
        };
        // 1. Before any await. The door and the harness first: none starts from now on, and one that
        // still runs is ended by this stop, also if it exits in the drain because its sockets close.
        self.p.launcher.harness_stopping(&sid);
        ops.close();
        let state = self.p.launcher.shut(&sid);
        let Model {
            agent,
            instance,
            harness,
            output: _,
            client,
            serving,
        } = model;
        let loss = why.loss();
        let (server, mut lost) = serving.map(|s| s.ending(loss)).unzip();
        let mut harness = RoleLeft::of(Role::Harness, harness, state.harness, &running);
        let mut instance = RoleLeft::of(Role::Inference, instance, state.instance, &running);
        let containers = harness.iter().chain(&instance);
        let containers = containers.flat_map(RoleLeft::containers);
        let containers = containers.chain([running.name().to_owned()]).collect();
        self.begins_closing(&sid, containers);
        let mut replies = Vec::new();
        let reason = self.reason(why, &record, timeout, &mut replies).await;
        let (deadline, in_flight) = drain(desk, &ops, agent, server).await;
        // After the drain, whose calls the harness made and the engine still served. The seal keeps
        // its deadline: a slow read of either's counters, or the wait for the end of an engine that
        // was lost, shortens the wait for late writes only.
        if let Some(h) = harness.as_mut().and_then(RoleLeft::running) {
            h.ending().await;
            // Its client is answered as a stop asked for now, and asks for none.
            if let (Some(client), Some(end)) = (client, h.harness_end().await) {
                replies.extend(client.ending(reason, end));
            }
        }
        if let Some(i) = instance.as_mut().and_then(RoleLeft::running) {
            match loss.or_else(|| told(lost.as_mut())) {
                Some(loss) => i.engine_lost(loss).await,
                None => i.ending().await,
            }
        }
        // The chats are answered, or given up: no frame begins from here on. On the time that the
        // stop has for its entries, so a disk that hangs keeps no container; late, `session.stop`
        // has no count and the recording reads as cut.
        let recorded = match recording {
            Some(r) => record.within(r.close()).await.flatten(),
            None => None,
        };
        let stop = Stop {
            reason,
            in_flight,
            recorded,
        };
        self.seal_session(&record, &mut crashes, stop, deadline)
            .await;
        // 7. The harness's stop begins first, then the instance's: their entries before the
        // workspace's. A refused one is written by its next attempt.
        for left in [&mut harness, &mut instance] {
            if let Some(r) = left.as_mut().and_then(RoleLeft::running) {
                let _ = self.p.launcher.stop_role_entries(r).await;
            }
        }
        self.past_the_drain(&sid, in_flight);
        // A crash reported after the reason was chosen is not lost: `retry_stop` logs it
        // before the session's secrets leave the oplog's redactor.
        self.retry_stop(Stopping {
            sid,
            ops,
            in_flight,
            left: StopLeft::Workspace(WorkspaceLeft::untried(running)),
            harness,
            instance,
            replies,
            requests,
            reason,
            record: Some(record),
            crashes: Some(crashes),
        })
        .await;
    }

    /// The oplog line of each crash reported after the session's reason was chosen. With the
    /// panic's payload only while the session's secrets are still redacted (`payload`); after
    /// their release, the task's name alone.
    fn late_crashes(&self, crashes: &mut CrashReceiver, payload: bool) {
        while let Ok(c) = crashes.try_recv() {
            let shown = if payload {
                c.payload.as_str()
            } else {
                "withheld"
            };
            self.p.oplog.error(
                LOG,
                "session task panicked during its stop",
                &[("task", c.task), ("payload", shown)],
            );
        }
    }

    /// Step 2: the stop's reason, with its entry (`session.crash`, `session.timeout`). A
    /// request's reply joins `replies`.
    async fn reason(
        &self,
        why: Why,
        record: &Recorder,
        timeout: Duration,
        replies: &mut Vec<Reply>,
    ) -> StopReason {
        let (reason, crash) = match why {
            Why::Asked(r, reply) => {
                replies.extend(reply);
                (r, None)
            }
            Why::Crashed(c) => (StopReason::Crash, Some(c)),
            Why::Unready(_, reply) => {
                replies.push(reply);
                (StopReason::StartFailed, None)
            }
            Why::Lost(_) => (StopReason::ModelLost, None),
            Why::Other(r) => (r, None),
        };
        // Before the first entry that the stop may not wait for.
        record.ends_for(reason.as_str());
        if let Some(c) = crash {
            self.crashed(record, &c).await;
        }
        if reason == StopReason::Timeout {
            self.note(
                record,
                "session.timeout",
                json!({"timeout_secs": timeout.as_secs()}),
            )
            .await;
        }
        reason
    }

    /// The end of step 5 and step 6. A panic reported during the drain is audited
    /// `session.crash` (the reason stays), then the seal writes `session.stop {reason,
    /// in_flight}` once the writes in flight have ended, or what is left of `deadline` or of the
    /// stop's limit is used up, after which no entry of the session's handle is written. A panic
    /// reported after this check (during the seal's wait, or later) cannot follow `session.stop`,
    /// so it is an oplog line only, written once the container is stopped (from a security
    /// review).
    async fn seal_session(
        &self,
        record: &Recorder,
        crashes: &mut CrashReceiver,
        stop: Stop,
        deadline: tokio::time::Instant,
    ) {
        while let Ok(c) = crashes.try_recv() {
            self.crashed(record, &c).await;
        }
        let stop = record
            .entry(Actor::Sallyd, "session.stop", None)
            .args(stop.args());
        let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
        let sealed = record.seal(stop, wait).await;
        let sid = record.session();
        if !sealed.written {
            self.p.oplog.error(
                LOG,
                "session entry not audited",
                &[("session", sid), ("event", "session.stop")],
            );
        }
        if sealed.late > 0 {
            self.p.oplog.error(
                LOG,
                "session entries still being written at session.stop",
                &[("session", sid), ("late", &sealed.late.to_string())],
            );
        }
    }

    /// A session with `in_flight` operations past the drain gets an oplog line and stays closing:
    /// its workspace's rounds wait until the last one that does more than wait for an entry of its
    /// own returns, and a request meanwhile is answered `Failed`, with an instance or a harness
    /// once each is gone or has had its round (`rounds.rs`).
    /// TODO(#96): a Shutdown request is answered `Failed` too,
    /// so the container outlives `sallyd` until the next startup sweep, or until conmon's
    /// backstop ends it `runtime.timeout` + 689 s after its `podman init` (#92; a bound from
    /// `init`, not from the stop).
    fn past_the_drain(&self, sid: &str, in_flight: usize) {
        if in_flight == 0 {
            return;
        }
        self.p.oplog.error(
            LOG,
            "session operations still running after the drain",
            &[("session", sid), ("in_flight", &in_flight.to_string())],
        );
    }

    /// The session's containers stopped until each is confirmed gone, side by side, each in
    /// rounds of its own (`rounds.rs`): the harness's and the instance's
    /// ([`Registry::stop_role`]) and, once no operation does more than wait for an entry of its
    /// own, the workspace's ([`Registry::stop_workspace`]). After a round that leaves its
    /// container unconfirmed, that container's next one starts at a stop request or after the
    /// launcher's pause (`Launcher::stop_pause`: backed off and
    /// capped), whichever comes first, with no cap on rounds. Then, in rounds too, the session's
    /// end ([`Registry::end_bounded`]): the one token `session.closed` takes. Answers every
    /// request it has.
    pub(super) async fn retry_stop(&self, stopping: Stopping) {
        let Stopping {
            sid,
            ops,
            in_flight,
            left,
            harness,
            instance,
            mut replies,
            mut requests,
            reason,
            record,
            mut crashes,
        } = stopping;
        let end = match left {
            StopLeft::End(end) => end,
            StopLeft::Workspace(workspace) => {
                let containers = SessionContainers {
                    registry: self,
                    sid: &sid,
                };
                let rounds = Rounds {
                    sid: &sid,
                    ops: &ops,
                    in_flight,
                    replies: &mut replies,
                    requests: &mut requests,
                };
                let failed = workspace.failed;
                let gone = rounds
                    .run(&containers, harness, instance, workspace, failed)
                    .await;
                EndLeft { gone, failed: 0 }
            }
        };
        let last = Rounds {
            sid: &sid,
            ops: &ops,
            in_flight: 0,
            replies: &mut replies,
            requests: &mut requests,
        };
        let failed = end.failed;
        // No `session.closed` until nothing of the session is left.
        let done = last
            .run(
                &SessionEnd {
                    registry: self,
                    sid: &sid,
                },
                None,
                None,
                end,
                failed,
            )
            .await;
        if let Some(c) = crashes.as_mut() {
            // Before the release, so a payload is still redacted (see
            // tests/redactors.rs `a_crash_reported_during_a_stop_is_logged_redacted`).
            self.late_crashes(c, true);
        }
        if let Some(record) = record {
            // Only now, so that a log that hangs at it keeps no container.
            record.last_again().await;
        }
        // After `session.stop` (or a failed start's last entry), the teardown and the late
        // crashes' lines: `session.closed`, then the session's secrets leave the logs'
        // redactors, before any stop is answered (#94).
        self.p.launcher.close(done, reason).await;
        // Listed until its last entry is written, so a shutdown asking meanwhile waits for it;
        // removed before the requests close, so an ask in between is still answered here.
        self.live().remove(&sid);
        last_requests(&mut requests, &mut replies).await;
        for r in replies.drain(..) {
            let _ = r.send(StopOutcome::Stopped);
        }
        self.p.oplog.info(
            LOG,
            "session stopped",
            &[("session", &sid), ("reason", reason.as_str())],
        );
        if let Some(c) = crashes.as_mut() {
            self.late_crashes(c, false);
        }
    }

    /// One round of the workspace's stop: `Launcher::stop`, at most [`STOP_ATTEMPTS`] attempts.
    /// The first round whose container the strict probe does not find gone writes
    /// `sandbox.stop_failed`, whoever began the stop: asked for before any reply, which waits for
    /// it within the session's limit (the next such round, while the log refuses it). A round
    /// that failed with the container gone writes none (RT-AUD-03). The closing session is listed with the
    /// container's name until the end of the round that confirms it gone, whichever that is.
    /// TODO(#157): after a round that failed only once the container was gone (the scratch
    /// removal), the oplog's lines and a shutdown's error still say "not confirmed gone", and the
    /// rounds are not bounded.
    async fn stop_workspace(
        &self,
        sid: &str,
        left: WorkspaceLeft,
    ) -> Round<WorkspaceLeft, WorkspaceGone> {
        // Every failed round made `STOP_ATTEMPTS` attempts.
        let before = left.failed.saturating_mul(STOP_ATTEMPTS);
        let name = [left.running.name().to_owned()];
        let e = match self.stop_bounded(*left.running, before).await {
            Ok(gone) => {
                self.containers_gone(sid, &name);
                return Round::Gone(gone);
            }
            Err(e) => e,
        };
        let StopError { running, error } = *e;
        let launcher = &self.p.launcher;
        let logs = logs_a_failed_round(before, STOP_ATTEMPTS);
        let mut reported = left.reported;
        // Asked after every failed round, also once the entry is written: a later round can
        // remove the container and fail after that. An unknown answer is logged with the round,
        // and always when it writes the entry.
        if !launcher
            .workspace_may_be_there(&running, logs || reported.is_due())
            .await
        {
            self.containers_gone(sid, &name);
        } else if reported.is_due() {
            // The stop's tries so far: a first entry written in a later round (an earlier one
            // failed with the container gone) counts them all.
            let tries = before.saturating_add(STOP_ATTEMPTS);
            // A refused append is tried again at the next failed round.
            reported = launcher
                .report_workspace_stop_failed(&running, tries, &error)
                .await;
        }
        if logs {
            self.p.oplog.error(
                LOG,
                "session container not confirmed gone",
                &[("session", sid), ("detail", &error.to_string())],
            );
        }
        Round::Left(WorkspaceLeft {
            running: Box::new(running),
            failed: left.failed.saturating_add(1),
            reported,
        })
    }

    /// `Launcher::stop`, at most [`STOP_ATTEMPTS`] times; the token of the one that succeeded,
    /// or the handle back with the last attempt's error. `before`: the stop's attempts that
    /// already failed, in earlier rounds. A failed attempt is an oplog warning carrying the
    /// stop's count so far when [`logs_failed_stop_attempt`] says so: each up to the tenth, then
    /// each doubling, so a stop that retries for days writes a few dozen of these lines.
    pub(super) async fn stop_bounded(
        &self,
        running: Running,
        before: u32,
    ) -> Result<WorkspaceGone, Box<StopError>> {
        let mut r = running;
        let mut attempt = 1;
        loop {
            let e = match self.p.launcher.stop(r).await {
                Ok(done) => return Ok(done),
                Err(e) => e,
            };
            let count = before.saturating_add(attempt);
            if logs_failed_stop_attempt(count) {
                let detail = e.error.to_string();
                self.p.oplog.warn(
                    LOG,
                    "workspace stop failed",
                    &[
                        ("session", e.running.paths().id().as_str()),
                        ("attempt", &count.to_string()),
                        ("detail", &detail),
                    ],
                );
            }
            if attempt >= STOP_ATTEMPTS {
                return Err(e);
            }
            attempt += 1;
            r = e.running;
            tokio::time::sleep(STOP_RETRY).await;
        }
    }

    /// `Launcher::confirm`, at most [`STOP_ATTEMPTS`] times, after `failed` rounds of it that
    /// failed; `None` when none succeeded. Its failures are oplog lines under the stop's bound.
    /// TODO(#135): one loop with the other stops.
    pub(super) async fn end_bounded(&self, gone: &WorkspaceGone, failed: u32) -> Option<Confirmed> {
        let before = failed.saturating_mul(STOP_ATTEMPTS);
        let mut attempt = 1;
        loop {
            let e = match self.p.launcher.confirm(gone).await {
                Ok(done) => return Some(done),
                Err(e) => e,
            };
            let count = before.saturating_add(attempt);
            if logs_failed_stop_attempt(count) {
                self.p.oplog.warn(
                    LOG,
                    "session end not confirmed",
                    &[
                        ("session", gone.id()),
                        ("attempt", &count.to_string()),
                        ("detail", &e.to_string()),
                    ],
                );
            }
            if attempt >= STOP_ATTEMPTS {
                return None;
            }
            attempt += 1;
            tokio::time::sleep(STOP_RETRY).await;
        }
    }

    /// The oplog line, then `session.crash`. A failed append still ends the session.
    async fn crashed(&self, record: &Recorder, c: &Crash) {
        self.p.oplog.error(
            LOG,
            "session task panicked",
            &[
                ("session", record.session()),
                ("task", c.task),
                ("payload", &c.payload),
            ],
        );
        let entry = record.entry(Actor::Sallyd, "session.crash", Some("deny"));
        self.noted(
            record,
            "session.crash",
            crate::daemon::crash::crash_entry(entry, c),
        )
        .await;
    }

    /// A `deny` session entry of sallyd's, through the session's handle; a failed append is an
    /// oplog line and changes nothing else.
    async fn note(&self, record: &Recorder, event: &'static str, args: serde_json::Value) {
        let entry = record.entry(Actor::Sallyd, event, Some("deny")).args(args);
        self.noted(record, event, entry).await;
    }

    /// [`Self::note`] of a built `entry`, waited for within the session's limit.
    async fn noted(&self, record: &Recorder, event: &'static str, entry: NewEntry) {
        if !record.append_stop(entry).await {
            self.p.oplog.error(
                LOG,
                "session entry not audited",
                &[("session", record.session()), ("event", event)],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{STOP_ATTEMPTS, STOP_RETRY};
    use crate::egress::net::{
        ENTRY_GRACE as EGRESS_ENTRY_GRACE, STOP_GRACE as EGRESS_STOP_GRACE, THREAD_GRACE,
    };
    use crate::rpc::listen::STOP_GRACE as LISTENER_STOP_GRACE;
    use crate::sandbox::{
        BACKSTOP_GRACE, END_WAIT, ENTRIES_WAIT, EVENTS_TIMEOUT, LONGEST_STOP, PODMAN_TIMEOUT,
        READER_GRACE, RM_ATTEMPTS, RM_RETRY, START_GRACE, WALK_DEADLINE,
    };
    use crate::session::exit::EXIT_POLL;
    use crate::session::instance::INSTANCE_WAIT;
    use crate::tools::ops::STOP_DRAIN;

    /// RT-AG-16 (#92): conmon's backstop (`--timeout`, counted
    /// from `podman init`) outlasts every **timed** wait `sallyd` itself adds between the
    /// workspace's `init` and the end of a timeout stop, plus one [`PODMAN_TIMEOUT`] for each
    /// container the session stops, as the budget for all real podman time of that stop, so
    /// `session.timeout` is written and the stop done before conmon fires. This holds for every
    /// combination of roles with a workspace, their stops taken one after the other: they run
    /// side by side, but inside podman they can still queue on its own locks. `runtime.timeout`
    /// counts from the same `init`. The timed waits:
    /// - [`START_GRACE`]: after `podman start`, before the launch returns, should the time run out
    ///   during the launch, whose other podman commands share the workspace's budget;
    /// - [`EXIT_POLL`]: the exit check that may run first;
    /// - [`ENTRIES_WAIT`]: all that a session's end waits for its audit entries, from
    ///   `session.timeout` to the last `sandbox.stop`, for the locks held across them, and for
    ///   the writes in flight at the seal;
    /// - [`STOP_DRAIN`]: the drain and the seal (`session.stop`) share one deadline; the agent
    ///   listener's shutdown and the model server's are joined with the drain (`drain`), so their
    ///   grace ([`LISTENER_STOP_GRACE`]) adds no term while it is at most [`STOP_DRAIN`], which the
    ///   test asserts;
    /// - per [`STOP_ATTEMPTS`]: the watchdog's last reading (up to two [`EVENTS_TIMEOUT`] reads,
    ///   one behind the event observer's lock), the exec gate behind a stage walk
    ///   ([`WALK_DEADLINE`]), and `remove_container`'s `RM_ATTEMPTS - 1` pauses of [`RM_RETRY`];
    /// - `STOP_ATTEMPTS - 1` pauses of [`STOP_RETRY`];
    /// - the egress server's stop grace, then its wait for the entries still asked for, both after
    ///   the container is gone. The wait for the thread of `net.sock` ([`THREAD_GRACE`]) runs beside
    ///   the second and adds no term while it is at most that, which the test asserts; and so does
    ///   the wait for the floor's reader ([`READER_GRACE`]), beside both.
    ///
    /// A session with an inference instance reads its engine's counters twice before either
    /// removal begins: before the seal, and with the try at the instance's entries after it. One
    /// reading is up to three [`EVENTS_TIMEOUT`] reads: its own, and one of its observer's before
    /// each of the two times it takes the observer's lock. An engine whose loss was told while the
    /// session ended is given [`END_WAIT`] to end by itself. The instance's stop has one more
    /// reading in each of its [`STOP_ATTEMPTS`], the same pauses, and one [`INSTANCE_WAIT`] for
    /// work on it that is not the stop's own.
    ///
    /// A harness that had ended by itself is waited for once in all, before any removal begins, at
    /// most [`EVENTS_TIMEOUT`], for its observer's reading at that end and, beside it, what is left
    /// of its output (`HarnessObserver::stopping`, whose look at a kept reason makes it once; no
    /// test needs that look). One that `sallyd` ends needs none: the reader of its output waits for
    /// nothing once it is told, and one that is gone is not waited for. Its stop has a last reading
    /// in each of its [`STOP_ATTEMPTS`] (up to two [`EVENTS_TIMEOUT`] reads: its own, and one of
    /// its observer's before the lock), and the same pauses and [`INSTANCE_WAIT`].
    ///
    /// Untimed waits are outside the relation and fail closed: the launch's own audit appends and
    /// `session.start`, the wait for operations in flight past the drain that do more than wait
    /// for an entry of theirs, and a file-system call blocked inside a stage walk or `statvfs`.
    /// Podman hanging past the budget does too. Conmon then fires first: the session ends `relay-lost`, or
    /// the stop finds the container gone (accepted by design).
    #[test]
    fn the_backstop_grace_outlasts_the_timeout_stop_path() {
        assert!(
            LISTENER_STOP_GRACE <= STOP_DRAIN,
            "{LISTENER_STOP_GRACE:?} > {STOP_DRAIN:?}"
        );
        assert!(
            THREAD_GRACE <= EGRESS_ENTRY_GRACE,
            "{THREAD_GRACE:?} > {EGRESS_ENTRY_GRACE:?}"
        );
        // Also for a session without a proxy, whose sum counts the proxy's waits all the same.
        assert!(
            READER_GRACE <= EGRESS_STOP_GRACE,
            "{READER_GRACE:?} > {EGRESS_STOP_GRACE:?}"
        );
        let reading = EVENTS_TIMEOUT * 3;
        // Before any removal begins.
        let before = START_GRACE
            + EXIT_POLL
            + ENTRIES_WAIT
            + STOP_DRAIN
            + END_WAIT
            + reading * 2
            + EVENTS_TIMEOUT;
        // The pauses of one container's round.
        let pauses =
            RM_RETRY * (RM_ATTEMPTS - 1) * STOP_ATTEMPTS + STOP_RETRY * (STOP_ATTEMPTS - 1);
        let workspace = PODMAN_TIMEOUT
            + (EVENTS_TIMEOUT * 2 + WALK_DEADLINE) * STOP_ATTEMPTS
            + pauses
            + EGRESS_STOP_GRACE
            + EGRESS_ENTRY_GRACE;
        let instance = PODMAN_TIMEOUT + reading * STOP_ATTEMPTS + pauses + INSTANCE_WAIT;
        let harness = PODMAN_TIMEOUT + EVENTS_TIMEOUT * 2 * STOP_ATTEMPTS + pauses + INSTANCE_WAIT;
        for (roles, stops) in [
            ("workspace", workspace),
            ("workspace, instance", workspace + instance),
            ("workspace, harness", workspace + harness),
            ("all three", workspace + instance + harness),
        ] {
            assert!(
                BACKSTOP_GRACE > before + stops,
                "{roles}: {BACKSTOP_GRACE:?} <= {before:?} + {stops:?}"
            );
        }
        // Each on its own too, so one that grew is not covered by what another leaves.
        for (role, stop) in [
            ("workspace", workspace),
            ("instance", instance),
            ("harness", harness),
        ] {
            assert!(stop <= LONGEST_STOP, "{role}: {stop:?} > {LONGEST_STOP:?}");
        }
        // Nor is it sized for a fourth stop: a `sallyd` that is gone leaves its containers this
        // long.
        assert!(BACKSTOP_GRACE < before + (workspace + instance + harness) + workspace);
    }
}
