//! The cgroup observer of an inference instance (#132). It records the instance's memory and
//! pids events as they change, not at its end, since the cgroup goes with the container: every
//! [`EVENTS_POLL`] it reads the counters and audits `session.resource_limit` (role `inference`)
//! for each that grew, as the workspace's observer does. It only observes.
//!
//! It also writes the engine's end, `infer.unload`, once (`unload.rs`). A pidfd of the
//! container's init, polled on a blocking thread (tokio's fd registration is `unsafe`), wakes
//! it the moment the init ends; it then reads the counters at once, and
//! the reason is `oom` when the memory kill counter is above its launch count, `exited` when
//! not, and `killed` when the cgroup went before the read (PROBE_NOTES: how often the read is in
//! time). A stop writes `stopped` first if nothing has: it takes the write-once lock, reads the
//! counters once more, writes, and only then removes the container, so the observer, woken by
//! that removal, finds the entry written. TODO(#134): a session's stop writes its instance's
//! end before `session.stop` once the session owns its instance.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::event::{PollFd, PollFlags};
use rustix::fd::OwnedFd;
use rustix::io::Errno;
use sally_core::manifest::AuditLevel;

use super::cgroup::ReadError;
use super::entries::{instance_limit_entry, unload_entry};
use super::launch::{LaunchError, Launcher, Subject};
use super::unload::{Offer, Once, at_stop, ended};
use super::watchdog::{EVENTS_POLL, Observed};
use crate::daemon::crash::{CrashReporter, join_text};

/// What an inference launch hands its observer: the cgroup's event files and a pidfd of the
/// container's init, both opened on the init's pid right after its mount check.
#[derive(Debug)]
pub(super) struct InstanceWatch {
    pub observed: Observed,
    pub pidfd: OwnedFd,
}

struct Shared {
    launcher: Arc<Launcher>,
    subject: Subject,
    level: AuditLevel,
    observed: Observed,
    /// Held across the end's reading and its entry, and across a stop's.
    once: tokio::sync::Mutex<Once>,
}

impl Shared {
    async fn observe(&self) -> Result<Vec<(super::cgroup::Resource, u64)>, ReadError> {
        let subject = &self.subject;
        self.observed
            .observe(
                &self.launcher,
                self.level,
                subject.id().as_str(),
                |resource, count| instance_limit_entry(subject, resource, count),
            )
            .await
    }

    /// Writes `infer.unload` for `offer` unless one was written; a failed entry is logged and
    /// left for the next offer (a stop's) to write.
    async fn offer(&self, once: &mut Once, offer: Offer) -> Result<(), LaunchError> {
        let Some(reason) = once.offer(offer) else {
            return Ok(());
        };
        let written = self
            .launcher
            .audit(unload_entry(&self.subject, reason), self.level)
            .await;
        match written {
            Ok(()) => once.written(),
            Err(_) => self
                .launcher
                .unaudited(super::unload::UNLOAD_EVENT, self.subject.id().as_str()),
        }
        written
    }

    /// The engine ended on its own: with `read`, the counters are read once more first, under
    /// the write-once lock, so a stop cannot write between that reading and its entry; a
    /// reading that fails (the cgroup already gone) makes the end `killed`.
    async fn end(&self, read: bool) {
        let mut once = self.once.lock().await;
        let after = if read {
            self.observe().await.ok()
        } else {
            None
        };
        let reason = ended(self.observed.launched(), after.as_deref());
        // A failed entry is logged by `offer`; a stop writes it later.
        let _ = self.offer(&mut once, Offer::Ended(reason)).await;
    }

    fn unreadable(&self, detail: &str) {
        self.launcher
            .events_unreadable(self.subject.id().as_str(), detail);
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
    /// on the pidfd. A panic in the task is reported to `crash` as `watchdog`. Within the
    /// runtime.
    pub(super) fn spawn(
        launcher: &Arc<Launcher>,
        subject: Subject,
        level: AuditLevel,
        watch: InstanceWatch,
        crash: &CrashReporter,
    ) -> Self {
        let shared = Arc::new(Shared {
            launcher: Arc::clone(launcher),
            subject,
            level,
            observed: watch.observed,
            once: tokio::sync::Mutex::new(Once::default()),
        });
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancel);
        let pidfd = watch.pidfd;
        let waiter = tokio::task::spawn_blocking(move || wait_end(&pidfd, &stop));
        let task = crash.spawn("watchdog", run(Arc::clone(&shared), waiter));
        Self {
            task,
            cancel,
            shared,
        }
    }

    /// Before a stop removes the container: the counters once more, then `infer.unload`
    /// `stopped` unless an entry was written (an end the stop's reading finds unread is
    /// `killed`).
    ///
    /// # Errors
    /// [`LaunchError::Audit`] when the entry cannot be written: a retry of the stop writes it.
    pub(super) async fn stopping(&self) -> Result<(), LaunchError> {
        let s = &self.shared;
        let mut once = s.once.lock().await;
        let read = s.observe().await;
        if let Err(ReadError::Failed(detail)) = &read {
            s.unreadable(detail);
        }
        let gone = matches!(read, Err(ReadError::Gone));
        s.offer(&mut once, at_stop(s.observed.launched(), gone))
            .await
    }
}

impl Drop for InstanceObserver {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.task.abort();
    }
}

/// How long one `poll` of the pidfd waits before the waiter looks at its cancel flag.
const POLL_SLICE: rustix::event::Timespec = rustix::event::Timespec {
    tv_sec: 1,
    tv_nsec: 0,
};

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
/// is logged and left, and the end is then seen as the cgroup gone (`killed`).
async fn run(s: Arc<Shared>, waiter: Waiter) {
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
                Ok(Ok(true)) => return s.end(true).await,
                // Cancelled: the observer is being dropped.
                Ok(Ok(false)) => return,
                Ok(Err(e)) => Some(e),
                Err(e) => Some(join_text(&e).to_owned()),
            },
            _ = tick.tick() => {
                match s.observe().await {
                    Ok(_) => {}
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
            s.unreadable(&e);
            waiter = None;
        }
    }
}
