//! The rounds that remove a session's containers once it is sealed: its harness's, its inference
//! instance's and its workspace's, begun in that order, side by side (RT-AG-08b). Each container
//! has its own rounds, failed count and pauses, and no round, pause or retry of one waits for
//! another, so a removal that hangs holds back only its own container. The workspace's rounds also
//! wait for the operations the drain left in flight that are still inside their effect, which has
//! no bound; not for one that only waits for an entry of its own (`Ops::in_effect`), as a log that
//! hangs must not keep the container: once the entry is written, such an operation finds the
//! session closed and has no effect. The others' rounds wait for neither, so no operation holds
//! the harness or the one model slot. A harness's or an instance's pause also ends when the work
//! it waits for does.
//!
//! The session's last step, once all are gone, is a second run with one side only: its
//! "workspace" is then what [`crate::sandbox::Launcher::confirm`] still has to end.
//!
//! One loop owns it all and is the channel's only reader. A round is kept by that loop and
//! polled to its end: nothing in this file cuts one, only the end of `sallyd` does, and none has
//! a task of its own.
//!
//! What a round does is the caller's ([`Containers`]), so this file starts no container and its
//! tests need none.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use super::instance::Message;
use super::registry::{Reply, StopOutcome};
use crate::sandbox::Role;
use crate::tools::ops::Ops;

/// What a round left.
pub(super) enum Round<T, D> {
    /// The container, not confirmed gone, for the next round. A round that only waited for work
    /// that is not the stop's counts as failed too, for the pause and for an answer.
    Left(T),
    /// Nothing: the container is confirmed gone.
    Gone(D),
}

/// The rounds of a session's containers.
pub(super) trait Containers {
    /// The harness, or the instance, between two rounds.
    type Beside;
    /// The workspace between two rounds.
    type Workspace;
    /// What the workspace's last round gives.
    type Done;

    /// One round of the harness's stop, or of the instance's.
    fn beside_round(
        &self,
        left: Self::Beside,
    ) -> impl Future<Output = Round<Self::Beside, ()>> + Send;

    /// One round of the workspace's stop.
    fn workspace_round(
        &self,
        left: Self::Workspace,
    ) -> impl Future<Output = Round<Self::Workspace, Self::Done>> + Send;

    /// Whether `left` waits for work on it that is not this stop's (a launch, someone else's
    /// handle): its pause then ends with that work.
    fn waits_for_work(left: &Self::Beside) -> bool;

    /// Resolves once no such work on the container of `role` is left.
    fn work_ended(&self, role: Role) -> impl Future<Output = ()> + Send;

    /// The pause after a container's `failed`th failed round.
    fn pause(&self, failed: u32) -> Duration;

    /// The containers not yet confirmed gone, for an answer.
    fn waiting_for(&self) -> Vec<String>;
}

/// A container's rounds so far.
#[derive(Debug, Clone, Copy, Default)]
struct Count {
    begun: u64,
    /// Those that ended with the container left.
    failed: u64,
    gone: bool,
}

impl Count {
    /// Of a container that is there or not.
    fn of(there: bool) -> Self {
        Self {
            gone: !there,
            ..Self::default()
        }
    }

    /// Whether the container is gone, or a round that began after a request has left it: `begun`
    /// had begun when the request came. Rounds of one container follow each other, so once more
    /// of them failed than that, one that began after it has.
    fn tried(self, begun: u64) -> bool {
        self.gone || self.failed > begun
    }
}

/// A stop request not answered yet, with the rounds each container had begun when it came.
struct Asked<R> {
    /// `None`: nobody waits for the answer. The request still gets its rounds.
    reply: Option<R>,
    harness: u64,
    instance: u64,
    workspace: u64,
}

/// When a stop request is answered `Failed`, and when it starts a round.
///
/// A request is answered `Failed` only once each container is gone, or a round of it that began
/// after the request has left it, or (the workspace) operations still run: never on one
/// container's result alone. A shutdown takes that answer for the end of the attempts and
/// `sallyd` then exits, so the rule protects each container's first full round after the request
/// (a workspace held by operations may have none, #96). A later one, begun after its container's
/// own pause, does not delay the answer: it may still run then, and a shutdown cuts it. Once
/// all are gone no request is answered here: those are the caller's to answer `Stopped`.
struct Answers<R> {
    harness: Count,
    instance: Count,
    workspace: Count,
    waiting: Vec<Asked<R>>,
}

impl<R> Answers<R> {
    fn count(&mut self, which: Role) -> &mut Count {
        match which {
            Role::Harness => &mut self.harness,
            Role::Inference => &mut self.instance,
            Role::Workspace => &mut self.workspace,
        }
    }

    /// A stop request came.
    fn asked(&mut self, reply: Option<R>) {
        self.waiting.push(Asked {
            reply,
            harness: self.harness.begun,
            instance: self.instance.begun,
            workspace: self.workspace.begun,
        });
    }

    /// A round of `which` begins.
    fn begins(&mut self, which: Role) {
        let c = self.count(which);
        c.begun = c.begun.saturating_add(1);
    }

    /// The round of `which` ended with its container `gone` or left.
    fn ended(&mut self, which: Role, gone: bool) {
        let c = self.count(which);
        if gone {
            c.gone = true;
        } else {
            c.failed = c.failed.saturating_add(1);
        }
    }

    /// Whether a request waits for a round of `which` that has not begun: the next one then
    /// starts without its pause.
    fn wants(&self, which: Role) -> bool {
        self.waiting.iter().any(|a| match which {
            Role::Harness => a.harness == self.harness.begun,
            Role::Inference => a.instance == self.instance.begun,
            Role::Workspace => a.workspace == self.workspace.begun,
        })
    }

    /// Takes the requests to be answered `Failed` now, `running` saying whether operations run;
    /// their replies.
    fn failed(&mut self, running: bool) -> Vec<R> {
        let (h, i, w) = (self.harness, self.instance, self.workspace);
        if h.gone && i.gone && w.gone {
            return Vec::new();
        }
        self.waiting
            .extract_if(.., |a| {
                h.tried(a.harness) && i.tried(a.instance) && (running || w.tried(a.workspace))
            })
            .filter_map(|a| a.reply)
            .collect()
    }
}

/// One container's rounds: at any time it is between two of them, in one, or gone.
struct Side<T, D, F> {
    left: Option<T>,
    round: Option<Pin<Box<F>>>,
    gone: Option<D>,
    failed: u32,
    /// When the next round starts by itself.
    due: Instant,
}

impl<T, D, F: Future<Output = Round<T, D>>> Side<T, D, F> {
    /// `left` after `failed` failed rounds, the last of them just now.
    fn after(left: Option<T>, failed: u32, pause: impl Fn(u32) -> Duration) -> Self {
        let wait = if failed == 0 {
            Duration::ZERO
        } else {
            pause(failed)
        };
        Self {
            left,
            round: None,
            gone: None,
            failed,
            due: Instant::now() + wait,
        }
    }

    /// Takes the container for a round when one is to start now: its pause is over, or it is
    /// `wanted`.
    fn take_due(&mut self, wanted: bool) -> Option<T> {
        if wanted || Instant::now() >= self.due {
            self.left.take()
        } else {
            None
        }
    }

    /// When the pause ends; `None` while no container waits for its next round.
    fn pause_end(&self) -> Option<Instant> {
        self.left.as_ref().map(|_| self.due)
    }

    /// Resolves at the end of the round, never while none runs; whether the container is gone.
    /// Dropping this future leaves the round where it is.
    async fn ended(&mut self, pause: impl Fn(u32) -> Duration) -> bool {
        let Some(round) = self.round.as_mut() else {
            return std::future::pending().await;
        };
        let left = round.as_mut().await;
        self.round = None;
        match left {
            Round::Gone(d) => {
                self.gone = Some(d);
                true
            }
            Round::Left(t) => {
                self.left = Some(t);
                self.failed = self.failed.saturating_add(1);
                self.due = Instant::now() + pause(self.failed);
                false
            }
        }
    }
}

/// A sealed session whose containers are to be removed.
pub(super) struct Rounds<'a> {
    pub(super) sid: &'a str,
    /// Its operations, closed: none enters any more.
    pub(super) ops: &'a Ops,
    /// Those in flight when the drain ended.
    pub(super) in_flight: usize,
    /// Where the stop's requests so far are answered.
    pub(super) replies: &'a mut Vec<Reply>,
    pub(super) requests: &'a mut mpsc::Receiver<Message>,
}

impl Rounds<'_> {
    /// Rounds of `harness`, `instance` and `workspace` until all are confirmed gone, with no cap:
    /// the first of each at once, in that order (the workspace's once no operation has an effect,
    /// and after a pause when `failed` of its rounds failed already), the next after its
    /// container's pause or at a request.
    ///
    /// A request is answered `Failed` by the rule of [`Answers`]; one still open at the end stays
    /// in `replies`. An attach is refused and starts nothing.
    pub(super) async fn run<C: Containers>(
        self,
        c: &C,
        harness: Option<C::Beside>,
        instance: Option<C::Beside>,
        workspace: C::Workspace,
        failed: u32,
    ) -> C::Done {
        let pause = |n| c.pause(n);
        let mut answers = Answers {
            harness: Count::of(harness.is_some()),
            instance: Count::of(instance.is_some()),
            workspace: Count::of(true),
            waiting: Vec::new(),
        };
        for r in self.replies.drain(..) {
            answers.asked(Some(r));
        }
        let mut harness = Side::after(harness, 0, pause);
        let mut instance = Side::after(instance, 0, pause);
        let mut workspace = Side::after(Some(workspace), failed, pause);
        // The drain's count at first: a stop that ran past its drain says so, although the
        // operations may have ended since (RT-AG-15, RT-DRV-03).
        let mut running = self.in_flight;
        // Those of them that hold the workspace's rounds.
        let mut in_effect = self.ops.in_effect();
        // Whether the registry still holds the channel; without it the pauses alone pace the
        // rounds.
        let mut open = true;
        loop {
            for r in answers.failed(running > 0) {
                let why = why(running, self.sid, &c.waiting_for());
                let _ = r.send(StopOutcome::Failed(why));
            }
            if let Some(t) = harness.take_due(answers.wants(Role::Harness)) {
                answers.begins(Role::Harness);
                harness.round = Some(Box::pin(c.beside_round(t)));
            }
            if let Some(t) = instance.take_due(answers.wants(Role::Inference)) {
                answers.begins(Role::Inference);
                instance.round = Some(Box::pin(c.beside_round(t)));
            }
            if in_effect == 0
                && let Some(t) = workspace.take_due(answers.wants(Role::Workspace))
            {
                answers.begins(Role::Workspace);
                workspace.round = Some(Box::pin(c.workspace_round(t)));
            }
            if answers.harness.gone
                && answers.instance.gone
                && let Some(done) = workspace.gone.take()
            {
                self.replies
                    .extend(answers.waiting.into_iter().filter_map(|a| a.reply));
                return done;
            }
            let pauses = [
                harness.pause_end(),
                instance.pause_end(),
                // Operations hold the workspace's rounds, not its pause.
                workspace.pause_end().filter(|_| in_effect == 0),
            ];
            let harness_waits = harness.left.as_ref().is_some_and(C::waits_for_work);
            let instance_waits = instance.left.as_ref().is_some_and(C::waits_for_work);
            let ended = tokio::select! {
                // The harness's round is polled first, then the instance's, so their removals
                // begin in that order; and no flood of requests keeps an end from being seen.
                biased;
                gone = harness.ended(pause) => Some((Role::Harness, gone)),
                gone = instance.ended(pause) => Some((Role::Inference, gone)),
                gone = workspace.ended(pause) => Some((Role::Workspace, gone)),
                () = c.work_ended(Role::Harness), if harness_waits => {
                    harness.due = Instant::now();
                    None
                }
                () = c.work_ended(Role::Inference), if instance_waits => {
                    instance.due = Instant::now();
                    None
                }
                () = self.ops.idle(), if running > 0 => None,
                () = self.ops.quiet(), if in_effect > 0 => None,
                m = self.requests.recv(), if open => {
                    open = m.is_some();
                    // Those queued with it share its rounds.
                    let queued = std::iter::from_fn(|| self.requests.try_recv().ok());
                    for (_, reply) in m.into_iter().chain(queued).filter_map(Message::request) {
                        answers.asked(reply);
                    }
                    None
                }
                () = first_of(pauses) => None,
            };
            if let Some((which, gone)) = ended {
                answers.ended(which, gone);
            }
            // None enters any more, so this only falls.
            running = self.ops.in_flight();
            // This can rise: one whose entry was answered no longer only waits for it.
            in_effect = self.ops.in_effect();
        }
    }
}

/// Resolves at the first of `ends`; never when there is none.
async fn first_of(ends: [Option<Instant>; 3]) {
    match ends.into_iter().flatten().min() {
        Some(end) => tokio::time::sleep_until(end).await,
        None => std::future::pending().await,
    }
}

/// Closes the channel of a session that has ended and adds the replies of its last requests to
/// `replies`; an attach is refused.
pub(super) async fn last_requests(
    requests: &mut mpsc::Receiver<Message>,
    replies: &mut Vec<Reply>,
) {
    requests.close();
    // `recv`, not `try_recv`: it also waits for a sender that has its place in the channel and
    // has not put its message there yet.
    while let Some(m) = requests.recv().await {
        replies.extend(m.request().and_then(|(_, reply)| reply));
    }
}

/// Why a stop request of session `sid` is answered `Failed`: `running` operations in flight, the
/// containers it waits for. With neither, only the last removal (its socket directory) or a late
/// refusal's entry is still to come.
pub(crate) fn why(running: usize, sid: &str, waiting_for: &[String]) -> String {
    let names = waiting_for.join(", ");
    if running > 0 {
        format!("{running} operations of session {sid} still running; not confirmed gone: {names}")
    } else if names.is_empty() {
        format!("session {sid} is still closing; its containers are gone")
    } else {
        format!("session {sid} is still closing; not confirmed gone: {names}")
    }
}

#[cfg(test)]
#[path = "rounds_tests.rs"]
mod tests;
