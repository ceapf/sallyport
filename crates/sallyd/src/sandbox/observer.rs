//! The cgroup observer of an inference instance (#132). It records the instance's memory and
//! pids events as they change, not at its end, since the cgroup goes with the container: every
//! [`EVENTS_POLL`] it reads the counters and audits `session.resource_limit` (role `inference`)
//! for each that grew, as the workspace's observer does. It only observes.
//!
//! It also writes the engine's end, `infer.unload`, once (`unload.rs`). A pidfd of the
//! container's init, polled on a blocking thread (tokio's fd registration is `unsafe`), wakes
//! it when the init ends; it then reads the counters at once. The reason is `oom` when that
//! reading, or the last one before it, counts a memory kill since launch; otherwise `exited`
//! when the reading came before the cgroup went, `killed` when it did not. Whether it does is a
//! race with the cgroup's removal (PROBE_NOTES, "An inference instance's end").
//!
//! A stop takes the write-once lock, reads the counters once more and writes `stopped` if
//! nothing was written and the engine was still running (its init had not ended and its cgroup
//! was there); else the end it finds. It does so before it removes the container. A failed
//! entry does not hold the removal back: the stop's retry writes it. The observer ends with the
//! handle. The stop of a session that owns its instance takes the same step before
//! `session.stop`, and the instance's own stop finds the entry written. When what ends the
//! session is the loss of its engine, that step offers the loss instead (`InstanceObserver::lost`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fd::OwnedFd;
use rustix::io::Errno;
use sally_core::manifest::AuditLevel;

use super::cgroup::{ReadError, Resource};
use super::ending::Ending;
use super::entries::{instance_limit_entry, unload_entry};
use super::launch::{Handed, LaunchError, Launcher, Subject};
use super::unload::{Offer, Once, UNLOAD_EVENT, at_loss, at_stop, ended, lost};
use super::watchdog::{EVENTS_POLL, Observed, Reader, Reading};
use crate::daemon::crash::{CrashReporter, join_text};
use crate::llm::engine::Loss;

/// What an inference launch hands its observer: a pidfd of the container's init, opened before
/// its mount check, and the cgroup's event files, opened after that check.
#[derive(Debug)]
pub(super) struct InstanceWatch {
    pub observed: Observed,
    pub pidfd: OwnedFd,
}

/// Blocking: a pidfd of `pid`, which becomes readable when that process ends.
///
/// # Errors
/// What failed, named.
pub(super) fn open_pidfd(pid: u32) -> Result<OwnedFd, String> {
    let raw = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| format!("pid {pid} is out of range"))?;
    rustix::process::pidfd_open(raw, rustix::process::PidfdFlags::NONBLOCK)
        .map_err(|e| format!("cannot open a pidfd of {pid}: {e}"))
}

/// Whose instance it is, and where its entries go.
pub(super) struct Observing {
    pub subject: Subject,
    pub level: AuditLevel,
    /// The session's writer of the entries its end waits for.
    pub ending: Ending,
}

struct Shared {
    launcher: Arc<Launcher>,
    of: Observing,
    observed: Observed,
    /// The init's pidfd, also held by the waiter's thread.
    pidfd: Arc<OwnedFd>,
    /// Held across the end's reading until its entry is handed over, and across a stop's.
    once: tokio::sync::Mutex<Once>,
    /// Whether the observer has seen the end and handed its entry over.
    over: tokio::sync::watch::Sender<bool>,
}

impl Shared {
    /// Reads the counters; the entry of each rise is handed over.
    async fn observe(&self) -> Result<Reading, ReadError> {
        let Observing {
            subject,
            level,
            ending,
        } = &self.of;
        let entry = |resource, count| instance_limit_entry(subject, resource, count);
        self.observed
            .observe(&self.launcher, ending, *level, self.id(), entry)
            .await
    }

    /// The counters read once more: the reading, or `None` when the read failed (a failure
    /// other than a gone cgroup is logged); and whether the cgroup was gone.
    async fn last_read(&self) -> (Option<Reading>, bool) {
        match self.observe().await {
            Ok(now) => (Some(now), false),
            Err(ReadError::Gone) => (None, true),
            Err(ReadError::Failed(detail)) => {
                self.unreadable(&detail);
                (None, false)
            }
        }
    }

    /// Hands `infer.unload` over for `offer`, unless one was written or is on its way. One that
    /// is refused is left for the next offer (a stop's) to write.
    fn hand(&self, once: &mut Once, offer: Offer) -> Option<Handed> {
        let reason = once.offer(offer)?;
        let Observing {
            subject,
            level,
            ending,
        } = &self.of;
        let entry = unload_entry(subject, reason);
        let handed = self.launcher.entrust(ending, self.id(), entry, *level);
        once.stands(handed.stand());
        Some(handed)
    }

    /// The write-once lock, for a stop. An `infer.unload` that the observer has handed over is
    /// waited for first, within the session's limit, so that a refused one is due again. The lock
    /// itself is held across a reading, for a stop with the wait for that reading's entries within
    /// the same limit, and never across an `infer.unload`.
    async fn once_for_stop(&self) -> tokio::sync::MutexGuard<'_, Once> {
        let once = self.once.lock().await;
        let Some(entry) = once.on_its_way() else {
            return once;
        };
        drop(once);
        self.of.ending.wait_for(&entry, UNLOAD_EVENT).await;
        self.once.lock().await
    }

    /// A stop's `infer.unload` for `offer`, waited for within the session's limit. One that is
    /// refused is logged, and is an error: a retry writes it.
    async fn offer(
        &self,
        mut once: tokio::sync::MutexGuard<'_, Once>,
        offer: Offer,
    ) -> Result<(), LaunchError> {
        let handed = self.hand(&mut once, offer);
        drop(once);
        let Some(handed) = handed else {
            return Ok(());
        };
        let audited = handed.within().await;
        if audited.is_err() {
            self.launcher.unaudited(UNLOAD_EVENT, self.id());
        }
        audited.map(drop)
    }

    /// The engine ended on its own: with `read`, the counters are read once more first, under
    /// the write-once lock, so a stop cannot write between that reading and its entry. The end is
    /// told once its entry is handed over: the session's stop waits for that itself.
    async fn end(&self, read: bool) {
        let mut once = self.once.lock().await;
        let after = if read { self.last_read().await.0 } else { None };
        let seen = self.observed.seen().await;
        let counts = after.as_ref().map(Reading::counts);
        let reason = ended(self.observed.launched(), &seen, counts);
        let handed = self.hand(&mut once, Offer::Ended(reason));
        drop(once);
        self.over.send_replace(true);
        if let Some(reading) = after {
            let by = Reader::Observer;
            reading.settled(by, &self.launcher, self.id()).await;
        }
        // A stop writes a refused one later.
        if let Some(handed) = handed
            && handed.ended().await.is_err()
        {
            self.launcher.unaudited(UNLOAD_EVENT, self.id());
        }
    }

    /// Where the engine is, for a stop that holds the write-once lock.
    async fn look(&self) -> Look {
        // The pidfd first: when it says the init had ended, the reading below comes after
        // that end; when it says running, the stop or the loss wins.
        let init_ended = self.init_ended();
        let (after, gone) = self.last_read().await;
        let seen = self.observed.seen().await;
        let after = match after {
            Some(reading) => {
                let counts = reading.counts().to_vec();
                let by = Reader::Stop;
                reading.settled(by, &self.launcher, self.id()).await;
                Some(counts)
            }
            None => None,
        };
        Look {
            after,
            seen,
            ended: gone || init_ended,
        }
    }

    fn id(&self) -> &str {
        self.of.subject.id().as_str()
    }

    /// Whether the init has ended (its pidfd is readable), without waiting.
    fn init_ended(&self) -> bool {
        has_ended(&self.pidfd)
    }

    fn unreadable(&self, detail: &str) {
        self.launcher.events_unreadable(self.id(), detail);
    }
}

/// A running instance observer. Dropping it stops its task, and its pidfd waiter within one
/// [`POLL_SLICE`].
pub(super) struct InstanceObserver {
    task: tokio::task::AbortHandle,
    /// Ends the pidfd waiter's thread.
    cancel: Arc<AtomicBool>,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for InstanceObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceObserver").finish_non_exhaustive()
    }
}

impl InstanceObserver {
    /// Starts the observer of a started instance: its task, and a blocking thread that waits
    /// on the pidfd. A panic in the task is reported to `crash` as `observer`. Within the
    /// runtime.
    pub(super) fn spawn(
        launcher: &Arc<Launcher>,
        of: Observing,
        watch: InstanceWatch,
        crash: &CrashReporter,
    ) -> Self {
        let pidfd = Arc::new(watch.pidfd);
        let shared = Arc::new(Shared {
            launcher: Arc::clone(launcher),
            of,
            observed: watch.observed,
            pidfd: Arc::clone(&pidfd),
            once: tokio::sync::Mutex::new(Once::default()),
            over: tokio::sync::watch::Sender::new(false),
        });
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancel);
        let waiter = tokio::task::spawn_blocking(move || wait_end(&pidfd, &stop));
        let task = crash.spawn("observer", run(Arc::clone(&shared), waiter));
        Self {
            task,
            cancel,
            shared,
        }
    }

    /// Before a stop removes the container: the counters once more, then `infer.unload`
    /// unless an entry was written: `stopped` for a running engine; for one that had already
    /// ended (its init ended, or its cgroup gone), that end as [`ended`] gives it. It waits for
    /// entries, and for the observer that is writing one, within the session's limit; then the
    /// stop goes on, and what was handed over is written all the same.
    ///
    /// # Errors
    /// [`LaunchError::Audit`] when the entry cannot be written: a retry of the stop writes it.
    pub(super) async fn stopping(&self) -> Result<(), LaunchError> {
        let s = &self.shared;
        let once = s.once_for_stop().await;
        let now = s.look().await;
        let launched = s.observed.launched();
        let offer = at_stop(launched, &now.seen, now.after.as_deref(), now.ended);
        s.offer(once, offer).await
    }

    /// The engine's backend lost it: `infer.unload` unless an entry was written, with the loss's
    /// reason. A loss that may be the engine's own end is given a moment for that end, whose
    /// reason is then the entry's (`unload.rs`, `lost`). The session's stop follows.
    ///
    /// # Errors
    /// As for [`stopping`](Self::stopping).
    pub(super) async fn lost(&self, loss: Loss) -> Result<(), LaunchError> {
        let s = &self.shared;
        let (wait, reason) = lost(loss);
        if wait.is_zero() {
            let once = s.once_for_stop().await;
            return s.offer(once, Offer::Lost(reason)).await;
        }
        // Not under the write-once lock, which the end takes to hand its entry over.
        let _ = tokio::time::timeout(wait, self.over()).await;
        let once = s.once_for_stop().await;
        let now = s.look().await;
        let launched = s.observed.launched();
        let offer = at_loss(reason, launched, &now.seen, now.after.as_deref(), now.ended);
        s.offer(once, offer).await
    }

    /// Resolves once the engine has ended by itself and its entry was handed over.
    pub(super) async fn over(&self) {
        // The sender lives as long as `self`: this ends by the condition only.
        let _ = self.shared.over.subscribe().wait_for(|over| *over).await;
    }
}

/// Where the engine is, read once more.
struct Look {
    /// The counters, unless they could not be read.
    after: Option<Vec<(Resource, u64)>>,
    /// The last counts read while it ran.
    seen: Vec<(Resource, u64)>,
    /// Whether it had ended: its init had, or its cgroup was gone.
    ended: bool,
}

impl Drop for InstanceObserver {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.task.abort();
    }
}

/// How long one `poll` of the pidfd waits before the waiter looks at its cancel flag.
const POLL_SLICE: Timespec = Timespec {
    tv_sec: 1,
    tv_nsec: 0,
};

/// A `poll` that does not wait.
const NO_WAIT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

/// Whether `pidfd`'s process has ended, without waiting; a failed `poll` counts as not ended
/// (the stop then writes `stopped`).
fn has_ended(pidfd: &OwnedFd) -> bool {
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    matches!(rustix::event::poll(&mut fds, Some(&NO_WAIT)), Ok(n) if n > 0)
}

/// Blocking, on its own thread: waits until `pidfd` is readable (its process ended), `Ok(true)`,
/// or `cancel` is set, `Ok(false)`, polling in [`POLL_SLICE`]s.
///
/// # Errors
/// The `poll` error, named.
fn wait_end(pidfd: &OwnedFd, cancel: &AtomicBool) -> Result<bool, String> {
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
        match rustix::event::poll(&mut fds, Some(&POLL_SLICE)) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => return Ok(true),
            Err(e) => return Err(format!("poll of the init's pidfd: {e}")),
        }
    }
}

/// The pidfd waiter's thread: `Ok(true)` once the init ended.
type Waiter = tokio::task::JoinHandle<Result<bool, String>>;

/// Reads the counters every [`EVENTS_POLL`] until the engine ends, then writes its end. A
/// failed or slow read is logged once and the next tick reads again; a pidfd waiter that fails
/// is logged and left, and the end is then seen when the cgroup is gone.
///
/// The next reading waits until the entries of the last one are written, so a log that hangs
/// collects no more of them. The engine's end is seen meanwhile: what waits for it is the stop
/// of the session. (Not when the pidfd waiter has failed too: only a reading sees it then.)
async fn run(s: Arc<Shared>, waiter: Waiter) {
    let mut tick = tokio::time::interval(EVENTS_POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut logged = false;
    let mut waiter = Some(waiter);
    let mut settling = None;
    loop {
        let may_read = settling.is_none();
        let settled = async {
            match settling.as_mut() {
                Some(entries) => entries.await,
                None => std::future::pending().await,
            }
        };
        let exit = async {
            match waiter.as_mut() {
                Some(w) => w.await,
                None => std::future::pending().await,
            }
        };
        let failed = tokio::select! {
            ended = exit => match ended {
                // The init has ended: read at once, before the cgroup goes.
                Ok(Ok(true)) => {
                    // Heard until then: one the log refuses meanwhile is told of here.
                    let last = async {
                        if let Some(entries) = settling.take() {
                            entries.await;
                        }
                    };
                    tokio::join!(s.end(true), last);
                    return;
                }
                // Cancelled: the observer is being dropped.
                Ok(Ok(false)) => return,
                Ok(Err(e)) => Some(e),
                Err(e) => Some(join_text(&e).to_owned()),
            },
            () = settled => {
                settling = None;
                None
            }
            _ = tick.tick(), if may_read => {
                match s.observe().await {
                    Ok(reading) => {
                        let by = Reader::Observer;
                        settling = Some(Box::pin(reading.settled(by, &s.launcher, s.id())));
                    }
                    Err(ReadError::Gone) => return s.end(false).await,
                    Err(ReadError::Failed(detail)) => {
                        if !logged {
                            logged = true;
                            s.unreadable(&detail);
                        }
                    }
                }
                None
            }
        };
        if let Some(e) = failed {
            s.launcher.end_waiter_failed(s.id(), &e);
            waiter = None;
        }
    }
}

#[cfg(test)]
#[path = "observer_tests.rs"]
mod tests;
