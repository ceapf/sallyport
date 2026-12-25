//! The cgroup observer of an inference instance or a harness (#132). It records the container's
//! memory and pids events as they change, not at its end, since the cgroup goes with the container:
//! every [`EVENTS_POLL`] it reads the counters and audits `session.resource_limit` (with the
//! container's role) for each that grew, as the workspace's observer does. It only observes.
//!
//! A pidfd of the container's init, polled on a blocking thread (tokio's fd registration is
//! `unsafe`), wakes it when the init ends; it then reads the counters at once. What an end means is
//! its role's: the engine's is below, the harness's in `harness_observer.rs`.
//!
//! An instance's observer also writes the engine's end, `infer.unload`, once (`unload.rs`). The
//! reason is `oom` when the reading at the end,
//! or the last one before it, counts a memory kill since launch; otherwise `exited`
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
use super::entries::{role_limit_entry, unload_entry};
use super::harness_observer::HarnessObserver;
use super::launch::{LaunchError, Launcher, Subject};
use super::types::Role;
use super::unload::{Offer, Once, UNLOAD_EVENT, UnloadReason, at_loss, at_stop, ended, lost};
use super::watchdog::{EVENTS_POLL, Observed};
use crate::daemon::crash::{CrashReporter, join_text};
use crate::llm::engine::Loss;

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

/// What an observer watches of one container: its counters and its init. What a launch hands it: a
/// pidfd of the init, opened before the container's mount check, and the cgroup's event files,
/// opened after that check.
pub(super) struct Eye {
    pub(super) launcher: Arc<Launcher>,
    pub(super) subject: Subject,
    pub(super) role: Role,
    pub(super) level: AuditLevel,
    pub(super) observed: Observed,
    /// The init's pidfd, also held by the waiter's thread.
    pub(super) pidfd: Arc<OwnedFd>,
}

impl Eye {
    async fn observe(&self) -> Result<Vec<(Resource, u64)>, ReadError> {
        let (subject, role) = (&self.subject, self.role);
        self.observed
            .observe(
                &self.launcher,
                self.level,
                subject.id().as_str(),
                |resource, count| role_limit_entry(subject, role, resource, count),
            )
            .await
    }

    /// The counters read once more: the reading, or `None` when the read failed (a failure
    /// other than a gone cgroup is logged); and whether the cgroup was gone.
    pub(super) async fn last_read(&self) -> (Option<Vec<(Resource, u64)>>, bool) {
        match self.observe().await {
            Ok(now) => (Some(now), false),
            Err(ReadError::Gone) => (None, true),
            Err(ReadError::Failed(detail)) => {
                self.unreadable(&detail);
                (None, false)
            }
        }
    }

    fn unreadable(&self, detail: &str) {
        self.launcher
            .events_unreadable(self.subject.id().as_str(), detail);
    }
}

/// Whether an observer has seen its container end, and noted it.
pub(super) struct Over(tokio::sync::watch::Sender<bool>);

impl Default for Over {
    fn default() -> Self {
        Self(tokio::sync::watch::Sender::new(false))
    }
}

impl Over {
    /// The end was seen and noted.
    pub(super) fn told(&self) {
        self.0.send_replace(true);
    }

    /// Resolves once it was, at once when it was before.
    pub(super) async fn wait(&self) {
        // The sender lives as long as `self`: this ends by the condition only.
        let _ = self.0.subscribe().wait_for(|over| *over).await;
    }
}

/// What a container's end means to its observer.
pub(super) trait Watched: Send + Sync + 'static {
    /// What is watched.
    fn eye(&self) -> &Eye;

    /// The container ended. With `read` its cgroup may still be there: the counters are read once
    /// more first.
    fn end(&self, read: bool) -> impl Future<Output = ()> + Send;
}

/// An observer's task. Dropping it stops that, and its pidfd waiter within one [`POLL_SLICE`].
pub(super) struct Watching {
    task: tokio::task::AbortHandle,
    /// Ends the pidfd waiter's thread.
    cancel: Arc<AtomicBool>,
}

impl Watching {
    /// Starts the observer of a started container: its task, and a blocking thread that waits
    /// on the pidfd. A panic in the task is reported to `crash` as `observer`. Within the
    /// runtime.
    pub(super) fn spawn(watched: Arc<impl Watched>, crash: &CrashReporter) -> Self {
        let pidfd = Arc::clone(&watched.eye().pidfd);
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancel);
        let waiter = tokio::task::spawn_blocking(move || wait_end(&pidfd, &stop));
        let task = crash.spawn("observer", run(watched, waiter));
        Self { task, cancel }
    }
}

impl Drop for Watching {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.task.abort();
    }
}

struct Shared {
    eye: Eye,
    /// Held across the end's reading and its entry, and across a stop's.
    once: tokio::sync::Mutex<Once<UnloadReason>>,
    /// Whether the observer has seen the end and offered it.
    over: Over,
}

impl Shared {
    /// Writes `infer.unload` for `offer` unless one was written; a failed entry is logged and
    /// left for the next offer (a stop's) to write.
    async fn offer(&self, once: &mut Once<UnloadReason>, offer: Offer) -> Result<(), LaunchError> {
        let Some(reason) = once.offer(offer) else {
            return Ok(());
        };
        let eye = &self.eye;
        let written = eye
            .launcher
            .audit(unload_entry(&eye.subject, reason), eye.level)
            .await;
        match written {
            Ok(()) => once.written(),
            Err(_) => eye
                .launcher
                .unaudited(UNLOAD_EVENT, eye.subject.id().as_str()),
        }
        written
    }

    /// Where the engine is, for whoever holds the write-once lock.
    async fn look(&self) -> Look {
        // The pidfd first: when it says the init had ended, the reading below comes after
        // that end; when it says running, the stop or the loss wins.
        let init_ended = has_ended(&self.eye.pidfd);
        let (after, gone) = self.eye.last_read().await;
        Look {
            after,
            seen: self.eye.observed.seen().await,
            ended: gone || init_ended,
        }
    }
}

impl Watched for Shared {
    fn eye(&self) -> &Eye {
        &self.eye
    }

    /// The engine ended on its own: with `read`, the counters are read once more first, under
    /// the write-once lock, so a stop cannot write between that reading and its entry.
    async fn end(&self, read: bool) {
        let eye = &self.eye;
        let mut once = self.once.lock().await;
        let after = if read { eye.last_read().await.0 } else { None };
        let seen = eye.observed.seen().await;
        let reason = ended(eye.observed.launched(), &seen, after.as_deref());
        // A failed entry is logged by `offer`; a stop writes it later.
        let _ = self.offer(&mut once, Offer::Ended(reason)).await;
        self.over.told();
    }
}

/// A running instance observer.
pub(super) struct InstanceObserver {
    shared: Arc<Shared>,
    /// Ends the observer when it is dropped.
    _watching: Watching,
}

impl std::fmt::Debug for InstanceObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceObserver").finish_non_exhaustive()
    }
}

impl InstanceObserver {
    /// Starts the observer of a started instance ([`Watching::spawn`]).
    pub(super) fn spawn(eye: Eye, crash: &CrashReporter) -> Self {
        let shared = Arc::new(Shared {
            eye,
            once: tokio::sync::Mutex::new(Once::default()),
            over: Over::default(),
        });
        let watching = Watching::spawn(Arc::clone(&shared), crash);
        Self {
            shared,
            _watching: watching,
        }
    }

    /// Before a stop removes the container: the counters once more, then `infer.unload`
    /// unless an entry was written: `stopped` for a running engine; for one that had already
    /// ended (its init ended, or its cgroup gone), that end as [`ended`] gives it.
    ///
    /// # Errors
    /// [`LaunchError::Audit`] when the entry cannot be written: a retry of the stop writes it.
    pub(super) async fn stopping(&self) -> Result<(), LaunchError> {
        let s = &self.shared;
        let mut once = s.once.lock().await;
        let now = s.look().await;
        let launched = s.eye.observed.launched();
        let offer = at_stop(launched, &now.seen, now.after.as_deref(), now.ended);
        s.offer(&mut once, offer).await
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
            let mut once = s.once.lock().await;
            return s.offer(&mut once, Offer::Lost(reason)).await;
        }
        // Not under the write-once lock, which the end takes to write its entry.
        let _ = tokio::time::timeout(wait, self.over()).await;
        let mut once = s.once.lock().await;
        let now = s.look().await;
        let launched = s.eye.observed.launched();
        let offer = at_loss(reason, launched, &now.seen, now.after.as_deref(), now.ended);
        s.offer(&mut once, offer).await
    }

    /// Resolves once the engine has ended by itself and its entry was tried.
    pub(super) async fn over(&self) {
        self.shared.over.wait().await;
    }
}

/// The observer of a role's container.
#[derive(Debug)]
pub(super) enum Observer {
    Instance(InstanceObserver),
    Harness(HarnessObserver),
}

impl Observer {
    /// One try at the entry of the container's end, unless it was written: the engine's
    /// (`infer.unload`) or the harness's (`harness.exit`).
    ///
    /// # Errors
    /// [`LaunchError::Audit`] when the entry cannot be written: a retry of the stop writes it.
    pub(super) async fn stopping(&self) -> Result<(), LaunchError> {
        match self {
            Self::Instance(o) => o.stopping().await,
            Self::Harness(o) => o.stopping().await,
        }
    }

    /// A harness's counters one last time, before its container is removed. An instance's were
    /// read with its engine's end.
    pub(super) async fn last_reading(&self) {
        if let Self::Harness(o) = self {
            o.last_reading().await;
        }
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
pub(super) fn has_ended(pidfd: &OwnedFd) -> bool {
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

/// Reads the counters every [`EVENTS_POLL`] until the container ends, then notes its end. A
/// failed or slow read is logged once and the next tick reads again; a pidfd waiter that fails
/// is logged and left, and the end is then seen when the cgroup is gone.
async fn run(watched: Arc<impl Watched>, waiter: Waiter) {
    let mut tick = tokio::time::interval(EVENTS_POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut logged = false;
    let mut waiter = Some(waiter);
    loop {
        let exit = async {
            match waiter.as_mut() {
                Some(w) => w.await,
                None => std::future::pending().await,
            }
        };
        let failed = tokio::select! {
            ended = exit => match ended {
                // The init has ended: read at once, before the cgroup goes.
                Ok(Ok(true)) => return watched.end(true).await,
                // Cancelled: the observer is being dropped.
                Ok(Ok(false)) => return,
                Ok(Err(e)) => Some(e),
                Err(e) => Some(join_text(&e).to_owned()),
            },
            _ = tick.tick() => {
                match watched.eye().observe().await {
                    Ok(_) => {}
                    Err(ReadError::Gone) => return watched.end(false).await,
                    Err(ReadError::Failed(detail)) => {
                        if !logged {
                            logged = true;
                            watched.eye().unreadable(&detail);
                        }
                    }
                }
                None
            }
        };
        if let Some(e) = failed {
            let eye = watched.eye();
            eye.launcher
                .end_waiter_failed(eye.role, eye.subject.id().as_str(), &e);
            waiter = None;
        }
    }
}

#[cfg(test)]
#[path = "observer_tests.rs"]
mod tests;
