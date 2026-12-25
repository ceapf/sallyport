//! A session's inference instance and its harness: how its supervisor is handed each, and the
//! rounds that stop them, the same for both. Where these come in the session's stop is
//! `supervise.rs`'s.
//!
//! The supervisor's channel carries stop requests, attaches and what the start of the session's
//! model tells it (`model.rs`). Only the supervisor's first wait takes an instance, a harness or
//! the session's servers; every other place that reads the channel refuses them
//! ([`Message::request`]), and none counts as a stop request.
//!
//! The handle has one owner at every step: the caller, the message in the channel, then the
//! supervisor. Whoever drops it hands its container to a launcher stop (RT-AG-08b), so a caller
//! that goes away in the middle leaves no container without an owner.
//!
//! A stop also ends a container its supervisor was never handed: one still launching, one whose
//! failed launch is being cleaned up, or one whose handle someone else holds. It waits for that
//! work and its last entry, and removes by name only what an abandoned cleanup left. Meanwhile
//! the session is listed closing, with the containers it waits for.

use std::time::Duration;

use sally_core::manifest::AuditLevel;
use tokio::sync::oneshot;

use super::model::{Model, Serve};
use super::registry::{LOG, Registry, Reply};
use super::rounds::Round;
use super::supervise::{STOP_ATTEMPTS, STOP_RETRY};
use super::types::StopReason;
use crate::llm::engine::Loss;
use crate::sandbox::{
    LaunchError, Role, RoleRunning, RoleState, RoleStopError, Running, SessionId, Stand,
    logs_a_failed_round, logs_failed_stop_attempt, role_containers,
};

/// Why a session did not take an instance or a harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttachRefusal {
    /// No session of the handle's id is live.
    #[error("no such session")]
    NoSession,
    /// The session is ending.
    #[error("the session is closing")]
    Closing,
    /// The session already has one. The claim (the one model slot, the session's harness) keeps a
    /// second from being launched while the first is held, so this is a second line of defence.
    #[error("the session already has a container of this role")]
    Attached,
    /// [`Registry::attach_instance`] was given another role's handle.
    #[error("not an inference instance")]
    NotInference,
    /// [`Registry::attach_harness`] was given another role's handle.
    #[error("not a harness")]
    NotHarness,
}

/// [`Registry::attach_instance`] or [`Registry::attach_harness`] refused: the handle comes back.
#[derive(Debug, thiserror::Error)]
#[error("attach: {reason}")]
pub struct AttachError {
    /// Why.
    pub reason: AttachRefusal,
    /// The caller's handle; dropping it stops the container. `None` when the session's supervisor
    /// ended while it held the handle: the launcher stops the container then.
    pub instance: Option<RoleRunning>,
}

impl AttachError {
    fn refused(reason: AttachRefusal, instance: Option<RoleRunning>) -> Box<Self> {
        Box::new(Self { reason, instance })
    }
}

/// A stop request and where to answer it.
pub(super) type Request = (StopReason, Option<Reply>);

/// An instance or a harness on its way to its session's supervisor, and where to answer.
pub(super) struct Attach {
    handle: RoleRunning,
    reply: oneshot::Sender<Result<(), Box<AttachError>>>,
}

impl Attach {
    /// The supervisor takes the handle into its role's place in `model`, or refuses it when there
    /// is one. A caller that went away changes nothing: the session owns it either way.
    pub(super) fn take(self, model: &mut Model) {
        let held = if self.handle.role() == Role::Harness {
            &mut model.harness
        } else {
            &mut model.instance
        };
        if held.is_some() {
            return self.refuse(AttachRefusal::Attached);
        }
        *held = Some(self.handle);
        let _ = self.reply.send(Ok(()));
    }

    /// The handle goes back with `reason`; when the caller went away it is dropped here, which
    /// stops its container.
    fn refuse(self, reason: AttachRefusal) {
        let _ = self
            .reply
            .send(Err(AttachError::refused(reason, Some(self.handle))));
    }
}

/// What a session's supervisor is sent.
pub(super) enum Message {
    /// End the session.
    Stop(Request),
    /// Own this instance or harness.
    Attach(Attach),
    /// Its engine is ready: serve the session's tools and its model (`model.rs`).
    Serve(Box<Serve>),
    /// Its engine never got ready: end the session `start-failed`.
    Unready(Loss, Reply),
}

impl Message {
    /// The stop request of a message read once the session is ending. An attach is refused and
    /// is none; so are the two servers, whose drop closes their sockets and tells their start.
    pub(super) fn request(self) -> Option<Request> {
        match self {
            Self::Stop(r) => Some(r),
            Self::Attach(a) => {
                a.refuse(AttachRefusal::Closing);
                None
            }
            Self::Serve(_) => None,
            // The engine's end is written by now, or by the instance's stop.
            Self::Unready(_, reply) => Some((StopReason::StartFailed, Some(reply))),
        }
    }
}

/// The longest one round of a session's stop waits for work on its instance, or on its harness,
/// that is not the stop's own: a launch, a failed launch's cleanup, a handle someone else holds,
/// the entry of a refused connect.
pub(crate) const INSTANCE_WAIT: Duration = Duration::from_secs(30);

/// The oplog's texts on the stop of a role's container.
struct Texts {
    working: &'static str,
    failed: &'static str,
    left: &'static str,
}

/// The [`Texts`] for `role`: an instance's, or a harness's.
fn texts(role: Role) -> Texts {
    if role == Role::Harness {
        Texts {
            working: "session harness still launching, cleaned up or held",
            failed: "harness stop failed",
            left: "session harness not confirmed gone",
        }
    } else {
        Texts {
            working: "session instance still launching, cleaned up, held or being audited",
            failed: "instance stop failed",
            left: "session instance not confirmed gone",
        }
    }
}

/// What a session's stop has not confirmed gone yet of its inference instance, or of its harness.
pub(super) struct RoleLeft {
    /// Which of the two.
    role: Role,
    /// The handle the session's supervisor was given, until its container is gone and its
    /// entries are written or given up.
    running: Option<RoleRunning>,
    session: SessionId,
    /// The session's audit level.
    level: AuditLevel,
    /// The stop's attempts that already failed, in earlier rounds.
    attempts: u32,
    /// Where this stop's `sandbox.stop_failed` is (RT-AUD-03).
    reported: Stand,
    /// The rounds that ended with work not the stop's own still running.
    waits: u32,
    /// Whether the last round was one of those.
    working: bool,
}

/// The names of session `sid`'s containers its stop waits for: those already `listed`, and both
/// of its `role`'s. The harness's come first, then the instance's, then the workspace's.
pub(super) fn in_stop_order(role: Role, sid: &str, listed: Vec<String>) -> Vec<String> {
    let both = role_containers(role, sid);
    let mut rest: Vec<String> = listed.into_iter().filter(|c| !both.contains(c)).collect();
    let harness = role_containers(Role::Harness, sid);
    let before = if role == Role::Harness {
        Vec::new()
    } else {
        rest.extract_if(.., |c| harness.contains(c)).collect()
    };
    before.into_iter().chain(both).chain(rest).collect()
}

impl RoleLeft {
    /// What the stop of `workspace`'s session has to end of `role`: the handle `running` its
    /// supervisor has, and what `state` says was left when the stop shut the door to new ones.
    /// `None`: nothing.
    pub(super) fn of(
        role: Role,
        running: Option<RoleRunning>,
        state: RoleState,
        workspace: &Running,
    ) -> Option<Self> {
        if running.is_none() && state == RoleState::Clear {
            return None;
        }
        Some(Self {
            role,
            running,
            session: workspace.paths().id().clone(),
            level: workspace.level(),
            attempts: 0,
            reported: Stand::Due,
            waits: 0,
            working: false,
        })
    }

    /// The handle the session's supervisor was given.
    pub(super) fn running(&mut self) -> Option<&mut RoleRunning> {
        self.running.as_mut()
    }

    /// Whether the next round waits for work that is not the stop's own.
    pub(super) fn waits_for_work(&self) -> bool {
        self.working
    }

    /// The containers the stop waits for. A handle has its role's alone: its launch's probe is
    /// gone. Work the stop does not own, or an abandoned cleanup, may have left both.
    pub(super) fn containers(&self) -> Vec<String> {
        match &self.running {
            Some(r) => vec![r.name().to_owned()],
            None => self.both().into(),
        }
    }

    /// The role's probe and container.
    fn both(&self) -> [String; 2] {
        role_containers(self.role, self.session.as_str())
    }
}

impl Registry {
    /// One round of the stop of an instance or a harness, [`Round::Gone`] once nothing of it is
    /// left: the handle the supervisor was given is stopped ([`Registry::stop_owned`]), then the
    /// round waits, at most [`INSTANCE_WAIT`], for the work on the role that is not the stop's
    /// own. That work removes its containers and writes its last entry itself; what an abandoned
    /// cleanup left is removed by name ([`Registry::take_over`]).
    pub(super) async fn stop_role(&self, mut left: RoleLeft) -> Round<RoleLeft, ()> {
        left.working = false;
        if let Some(running) = left.running.take() {
            left.running = self.stop_owned(running, &mut left).await;
            if left.running.is_some() {
                return Round::Left(left);
            }
        }
        let (role, sid) = (left.role, left.session.as_str());
        if self.p.launcher.role_state(role, sid) != RoleState::Clear {
            // The stop's own handle may have just ended, and its name with it.
            self.waits_for(role, sid);
        }
        let settled = self.p.launcher.role_settled(role, sid);
        match tokio::time::timeout(INSTANCE_WAIT, settled).await {
            Ok(RoleState::Clear) => {
                self.containers_gone(sid, &left.both());
                Round::Gone(())
            }
            Ok(RoleState::Left) => self.take_over(left).await,
            Ok(RoleState::Working) | Err(_) => {
                left.waits = left.waits.saturating_add(1);
                left.working = true;
                if logs_failed_stop_attempt(left.waits) {
                    self.p.oplog.warn(
                        LOG,
                        texts(role).working,
                        &[("session", sid), ("waits", &left.waits.to_string())],
                    );
                }
                Round::Left(left)
            }
        }
    }

    /// At most [`STOP_ATTEMPTS`] attempts to stop the supervisor's own handle; `None` once its
    /// container is confirmed gone. Every attempt tries the entries still unwritten; one that
    /// each attempt of the round failed to write is given up when the container is gone (the
    /// oplog names it), so the stop writes nothing of the role after the session's last
    /// entry. With the container not found gone the handle comes back for the next round, and
    /// the first such round writes `sandbox.stop_failed`, the next one while the log refuses it
    /// (RT-AUD-03).
    async fn stop_owned(&self, running: RoleRunning, left: &mut RoleLeft) -> Option<RoleRunning> {
        let before = left.attempts;
        let (e, gone) = self.stop_role_bounded(running, before).await?;
        let RoleStopError { running, error } = *e;
        if gone {
            running.give_up_entries();
            return None;
        }
        left.attempts = before.saturating_add(STOP_ATTEMPTS);
        if left.reported.is_due() {
            // A refused append is tried again at the next failed round.
            left.reported = self
                .p
                .launcher
                .report_role_stop_failed(&running, left.attempts, &error)
                .await;
        }
        self.round_left(left, before, &error);
        Some(running)
    }

    /// At most [`STOP_ATTEMPTS`] attempts to remove what an abandoned cleanup left of the
    /// role; the first round that cannot writes `sandbox.stop_failed`, as
    /// [`Registry::stop_owned`]. TODO(#135): one loop with the other stops.
    async fn take_over(&self, mut left: RoleLeft) -> Round<RoleLeft, ()> {
        let launcher = &self.p.launcher;
        let (role, sid) = (left.role, left.session.as_str());
        let before = left.attempts;
        let mut attempt = 1_u32;
        let error = loop {
            let count = before.saturating_add(attempt);
            let taken = launcher.take_over(role, &left.session, left.level, count);
            let Err(e) = taken.await else {
                self.containers_gone(sid, &left.both());
                return Round::Gone(());
            };
            self.attempt_failed(role, sid, count, &e.1);
            if attempt >= STOP_ATTEMPTS {
                break e;
            }
            attempt += 1;
            tokio::time::sleep(STOP_RETRY).await;
        };
        left.attempts = before.saturating_add(STOP_ATTEMPTS);
        if left.reported.is_due() {
            left.reported = launcher
                .report_take_over_failed(role, &left.session, left.level, left.attempts, &error)
                .await;
        }
        self.round_left(&left, before, &error.1);
        Round::Left(left)
    }

    /// The oplog line of a failed attempt, `count` the stop's so far, when
    /// [`logs_failed_stop_attempt`] says so.
    fn attempt_failed(&self, role: Role, sid: &str, count: u32, error: &LaunchError) {
        if logs_failed_stop_attempt(count) {
            self.p.oplog.warn(
                LOG,
                texts(role).failed,
                &[
                    ("session", sid),
                    ("attempt", &count.to_string()),
                    ("detail", &error.to_string()),
                ],
            );
        }
    }

    /// The oplog line of a round whose attempts all failed, after `before` earlier ones.
    fn round_left(&self, left: &RoleLeft, before: u32, error: &LaunchError) {
        if logs_a_failed_round(before, STOP_ATTEMPTS) {
            self.p.oplog.error(
                LOG,
                texts(left.role).left,
                &[
                    ("session", left.session.as_str()),
                    ("detail", &error.to_string()),
                ],
            );
        }
    }

    /// `Launcher::stop_role`, at most [`STOP_ATTEMPTS`] times. `None` once one succeeded, else
    /// the last attempt's error, with the handle, and whether the container is gone all the
    /// same. `before`: the stop's attempts that already failed, in earlier rounds. A failed
    /// attempt is an oplog warning when [`logs_failed_stop_attempt`] says so, as the workspace's
    /// (`Registry::stop_bounded`). TODO(#135): one loop with the launcher's own.
    async fn stop_role_bounded(
        &self,
        mut running: RoleRunning,
        before: u32,
    ) -> Option<(Box<RoleStopError>, bool)> {
        let launcher = &self.p.launcher;
        let mut attempt = 1_u32;
        loop {
            let mut e = launcher.stop_role(running).await.err()?;
            let count = before.saturating_add(attempt);
            self.attempt_failed(e.running.role(), e.running.id(), count, &e.error);
            let logs = logs_failed_stop_attempt(count);
            let gone = launcher.role_is_gone(&mut e.running, logs).await;
            if gone {
                // Only its entries are left to write.
                self.containers_gone(e.running.id(), &[e.running.name().to_owned()]);
            }
            if attempt >= STOP_ATTEMPTS {
                return Some((e, gone));
            }
            attempt += 1;
            running = e.running;
            tokio::time::sleep(STOP_RETRY).await;
        }
    }

    /// Hands the live session `instance` was launched for (the handle's own id) its instance: its
    /// supervisor owns it from then on, and its stop begins before the workspace's.
    ///
    /// # Errors
    /// [`AttachError`] with the handle: no such session, the session is closing or has an
    /// instance, or the handle is a harness's.
    pub async fn attach_instance(&self, instance: RoleRunning) -> Result<(), Box<AttachError>> {
        if instance.role() != Role::Inference {
            return Err(AttachError::refused(
                AttachRefusal::NotInference,
                Some(instance),
            ));
        }
        self.attach(instance).await
    }

    /// Hands the live session `harness` was launched for its harness, as
    /// [`Registry::attach_instance`] does an instance: its stop begins before the instance's and
    /// the workspace's.
    ///
    /// # Errors
    /// [`AttachError`] with the handle: no such session, the session is closing or has a harness,
    /// or the handle is another role's.
    pub async fn attach_harness(&self, harness: RoleRunning) -> Result<(), Box<AttachError>> {
        if harness.role() != Role::Harness {
            return Err(AttachError::refused(
                AttachRefusal::NotHarness,
                Some(harness),
            ));
        }
        self.attach(harness).await
    }

    /// Sends the handle to the supervisor of the session it was launched for.
    async fn attach(&self, instance: RoleRunning) -> Result<(), Box<AttachError>> {
        let Some(requests) = self.requests(instance.id()) else {
            return Err(AttachError::refused(
                AttachRefusal::NoSession,
                Some(instance),
            ));
        };
        let (reply, taken) = oneshot::channel();
        match requests.reserve().await {
            Ok(place) => place.send(Message::Attach(Attach {
                handle: instance,
                reply,
            })),
            // The session ended meanwhile.
            Err(_) => {
                return Err(AttachError::refused(
                    AttachRefusal::NoSession,
                    Some(instance),
                ));
            }
        }
        // A supervisor that panicked at this moment may leave the message unread. The channel frees
        // it, which drops the handle and ends the wait below, only once no sender is left: not
        // this one, and the registry's own goes at the session's next stop, at the latest the
        // shutdown that a supervisor's panic begins.
        drop(requests);
        taken
            .await
            .unwrap_or_else(|_| Err(AttachError::refused(AttachRefusal::NoSession, None)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whichever role's work is found first, and whatever is listed already, the harness's names
    /// come first, then the instance's, then the workspace's, each once.
    #[test]
    fn a_closing_session_lists_its_containers_in_the_order_of_their_stops() {
        let listed = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let (h, i) = (
            ["sp-probe-h-s", "sp-h-s"],
            ["sp-probe-infer-s", "sp-infer-s"],
        );
        let all = [h[0], h[1], i[0], i[1], "sp-ws-s"];
        for (role, before, after) in [
            (
                Role::Harness,
                &["sp-ws-s"][..],
                &[h[0], h[1], "sp-ws-s"][..],
            ),
            (Role::Harness, &[h[1], i[0], i[1], "sp-ws-s"], &all),
            (Role::Inference, &["sp-ws-s"], &[i[0], i[1], "sp-ws-s"]),
            (Role::Inference, &[h[0], h[1], i[1], "sp-ws-s"], &all),
            (
                Role::Inference,
                &[h[1], "sp-ws-s"],
                &[h[1], i[0], i[1], "sp-ws-s"],
            ),
        ] {
            let got = in_stop_order(role, "s", listed(before));
            assert_eq!(got, after, "{role:?} {before:?}");
        }
    }
}
