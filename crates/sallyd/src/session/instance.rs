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
use super::supervise::{STOP_ATTEMPTS, STOP_RETRY};
use super::types::StopReason;
use crate::sandbox::{Role, RoleRunning, logs_a_failed_round, logs_failed_stop_attempt};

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
    failed: u32,
    /// Whether this stop's `sandbox.stop_failed` was written (RT-AUD-03).
    reported: bool,
}

impl InstanceLeft {
    /// An instance no round of a stop has tried yet.
    pub(super) fn untried(running: RoleRunning) -> Self {
        Self {
            running,
            failed: 0,
            reported: false,
        }
    }
}

impl Registry {
    /// One round of the instance's stop, at most [`STOP_ATTEMPTS`] attempts. `None` once its
    /// container is confirmed gone. Every attempt tries the entries still unwritten; one that
    /// each attempt of the round failed to write is given up when the container is gone (an
    /// oplog line each time names it), so nothing of the instance follows the session's last
    /// entry. A round that ends with the container not found gone gives the instance back for
    /// the next one, and the first such round writes `sandbox.stop_failed` (RT-AUD-03).
    pub(super) async fn stop_instance(&self, left: InstanceLeft) -> Option<InstanceLeft> {
        let InstanceLeft {
            mut running,
            failed,
            reported,
        } = left;
        let launcher = &self.p.launcher;
        let mut attempt = 0_u32;
        loop {
            let mut e = match launcher.stop_role(running).await {
                Ok(()) => return None,
                Err(e) => e,
            };
            attempt += 1;
            let count = failed.saturating_add(attempt);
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
                if gone {
                    e.running.give_up_entries();
                    return None;
                }
                if !reported {
                    launcher
                        .report_role_stop_failed(&e.running, count, &e.error)
                        .await;
                }
                if logs_a_failed_round(failed, STOP_ATTEMPTS) {
                    self.p.oplog.error(
                        LOG,
                        "session instance not confirmed gone",
                        &[
                            ("session", e.running.id()),
                            ("detail", &e.error.to_string()),
                        ],
                    );
                }
                return Some(InstanceLeft {
                    running: e.running,
                    failed: count,
                    reported: true,
                });
            }
            running = e.running;
            tokio::time::sleep(STOP_RETRY).await;
        }
    }

    /// Hands the live session `instance` was launched for (the handle's own id) its instance: its
    /// supervisor owns it from then on, and stops it before the workspace.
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
        let message = Message::Attach(Attach { instance, reply });
        if let Err(e) = requests.send(message).await {
            // The session ended meanwhile.
            let instance = match e.0 {
                Message::Attach(a) => Some(a.instance),
                Message::Stop(_) => None,
            };
            return Err(AttachError::refused(AttachRefusal::NoSession, instance));
        }
        taken
            .await
            .unwrap_or_else(|_| Err(AttachError::refused(AttachRefusal::NoSession, None)))
    }
}
