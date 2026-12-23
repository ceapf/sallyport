//! A session's inference instance: how its supervisor is handed one, and the rounds that stop
//! it. Where these come in the session's stop is `supervise.rs`'s.
//!
//! The supervisor's channel carries two kinds of message, a stop request and an attach. Only the
//! supervisor's first wait takes an instance; every other place that reads the channel refuses it
//! ([`Message::request`]), and an attach never counts as a stop request.
//!
//! The handle has one owner at every step: the caller, the message in the channel, then the
//! supervisor. Whoever drops it hands its container to a launcher stop (RT-AG-08b), so a caller
//! that goes away in the middle leaves no container without an owner.

use tokio::sync::oneshot;

use super::registry::{LOG, Registry, Reply};
use super::rounds::Round;
use super::supervise::{STOP_ATTEMPTS, STOP_RETRY};
use super::types::StopReason;
use crate::sandbox::{
    Role, RoleRunning, RoleStopError, logs_a_failed_round, logs_failed_stop_attempt,
};

/// Why a session did not take an instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttachRefusal {
    /// No session of the instance's id is live.
    #[error("no such session")]
    NoSession,
    /// The session is ending.
    #[error("the session is closing")]
    Closing,
    /// The session already has an instance. The one model slot keeps a second from being
    /// launched while the first is held, so this is a second line of defence.
    #[error("the session already has an inference instance")]
    Attached,
    /// The handle is another role's.
    #[error("not an inference instance")]
    NotInference,
}

/// [`Registry::attach_instance`] refused: the handle comes back.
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

/// An instance on its way to its session's supervisor, and where to answer.
pub(super) struct Attach {
    instance: RoleRunning,
    reply: oneshot::Sender<Result<(), Box<AttachError>>>,
}

impl Attach {
    /// The supervisor takes the instance into `held`, or refuses it when it has one. A caller
    /// that went away changes nothing: the session owns its instance either way.
    pub(super) fn take(self, held: &mut Option<RoleRunning>) {
        if held.is_some() {
            return self.refuse(AttachRefusal::Attached);
        }
        *held = Some(self.instance);
        let _ = self.reply.send(Ok(()));
    }

    /// The handle goes back with `reason`; when the caller went away it is dropped here, which
    /// stops its container.
    fn refuse(self, reason: AttachRefusal) {
        let _ = self
            .reply
            .send(Err(AttachError::refused(reason, Some(self.instance))));
    }
}

/// What a session's supervisor is sent.
pub(super) enum Message {
    /// End the session.
    Stop(Request),
    /// Own this instance.
    Attach(Attach),
}

impl Message {
    /// The stop request of a message read once the session is ending; an attach is refused and
    /// is none.
    pub(super) fn request(self) -> Option<Request> {
        match self {
            Self::Stop(r) => Some(r),
            Self::Attach(a) => {
                a.refuse(AttachRefusal::Closing);
                None
            }
        }
    }
}

/// An instance its session's stop has not confirmed gone yet.
pub(super) struct InstanceLeft {
    running: RoleRunning,
    /// The stop's attempts that already failed, in earlier rounds.
    attempts: u32,
    /// Whether this stop's `sandbox.stop_failed` was written (RT-AUD-03).
    reported: bool,
}

impl InstanceLeft {
    /// An instance no round of a stop has tried yet.
    pub(super) fn untried(running: RoleRunning) -> Self {
        Self {
            running,
            attempts: 0,
            reported: false,
        }
    }
}

impl Registry {
    /// One round of the instance's stop, at most [`STOP_ATTEMPTS`] attempts, [`Round::Gone`] once
    /// its container is confirmed gone. Every attempt tries the entries still unwritten; one that
    /// each attempt of the round failed to write is given up when the container is gone (the
    /// oplog names it), so the stop writes nothing of the instance after the session's last
    /// entry. A round that ends with the container not found gone gives the instance back for
    /// the next one, and the first such round writes `sandbox.stop_failed` (RT-AUD-03).
    pub(super) async fn stop_instance(&self, left: InstanceLeft) -> Round<InstanceLeft, ()> {
        let launcher = &self.p.launcher;
        let (before, reported) = (left.attempts, left.reported);
        let Some((e, gone)) = self.stop_instance_bounded(left.running, before).await else {
            return Round::Gone(());
        };
        let RoleStopError { running, error } = *e;
        if gone {
            running.give_up_entries();
            return Round::Gone(());
        }
        let attempts = before.saturating_add(STOP_ATTEMPTS);
        if !reported {
            launcher
                .report_role_stop_failed(&running, attempts, &error)
                .await;
        }
        if logs_a_failed_round(before, STOP_ATTEMPTS) {
            self.p.oplog.error(
                LOG,
                "session instance not confirmed gone",
                &[("session", running.id()), ("detail", &error.to_string())],
            );
        }
        Round::Left(InstanceLeft {
            running,
            attempts,
            reported: true,
        })
    }

    /// `Launcher::stop_role`, at most [`STOP_ATTEMPTS`] times. `None` once one succeeded, else
    /// the last attempt's error, with the handle, and whether the container is gone all the
    /// same. `before`: the stop's attempts that already failed, in earlier rounds. A failed
    /// attempt is an oplog warning when [`logs_failed_stop_attempt`] says so, as the workspace's
    /// (`Registry::stop_bounded`). TODO(#135): one loop with the launcher's own.
    async fn stop_instance_bounded(
        &self,
        mut running: RoleRunning,
        before: u32,
    ) -> Option<(Box<RoleStopError>, bool)> {
        let launcher = &self.p.launcher;
        let mut attempt = 1_u32;
        loop {
            let mut e = launcher.stop_role(running).await.err()?;
            let count = before.saturating_add(attempt);
            let logs = logs_failed_stop_attempt(count);
            if logs {
                self.p.oplog.warn(
                    LOG,
                    "instance stop failed",
                    &[
                        ("session", e.running.id()),
                        ("attempt", &count.to_string()),
                        ("detail", &e.error.to_string()),
                    ],
                );
            }
            let gone = launcher.role_is_gone(&mut e.running, logs).await;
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
        let Some(requests) = self.requests(instance.id()) else {
            return Err(AttachError::refused(
                AttachRefusal::NoSession,
                Some(instance),
            ));
        };
        let (reply, taken) = oneshot::channel();
        match requests.reserve().await {
            Ok(place) => place.send(Message::Attach(Attach { instance, reply })),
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
