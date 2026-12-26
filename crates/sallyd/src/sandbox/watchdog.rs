//! A session's watchdog, for every session: the cgroup observer, the floor (#14; maintainer
//! design after the 6c-1 reviews; the audit log's filesystem is watched for every session,
//! RT-AG-09), and the stage task when the session has stage areas.
//!
//! - **Observer** (#27): every [`EVENTS_POLL`] it re-reads the container cgroup's
//!   `pids.events` and `memory.events` (`cgroup.rs`) and audits `session.resource_limit` for each
//!   counter that grew (`pids-max`, `oom-kill`, with the counter's new value). It only observes:
//!   the kernel already refused the fork or killed the process, and the session runs on. A kill by
//!   the disk tasks reads the counters once more alongside the kill, and `Launcher::stop` once
//!   more before the removal. A failed or slow read is logged once and the next tick reads
//!   again; the observer ends when the cgroup is gone (`ENODEV`). Known gap: a rise in the last
//!   second before a container ends on its own, or before a disk kill wins the race to its
//!   cgroup, is not audited. `runtime.tmp_size` has no kernel event (a tmpfs returns ENOSPC):
//!   it is contained, not audited.
//!
//! - **Floor** (the hard guarantee, `disk.rs`): every [`FLOOR_POLL`] it reads the free space of
//!   every filesystem the sandbox can write to, and of the audit log's, and kills the session
//!   when one is below the floor.
//!   It never waits for a walk, the walk permit or the exec gate, so another session's slow tree
//!   cannot delay it.
//! - **Stage** (`runtime.stage_size`, a soft limit): it has no periodic walk. The floor task tracks
//!   the state filesystem's used bytes; only when they have grown past the session's remaining
//!   headroom since the last accurate measurement does it wake the stage task. That task takes
//!   the global walk permit and the session's exec gate, freezes the container (`podman pause`),
//!   walks its upper directories with a deadline, and unfreezes it. Over the limit, past the
//!   deadline or unmeasurable: that session only is killed.
//!
//! Freezing is guarded: unless the session is being killed, the container is unpaused on every
//! path, panics included, and a failed unpause kills it. A pause that fails because the container
//! is gone ends the watchdog. A kill audits `session.resource_limit` first (SI-4) and waits for it
//! as long as the session's limit lets it (`limit.rs`, at most 1 s). Then it ends what else writes
//! entries of the session (`end_writers`): its operations close, no instance or harness is launched
//! any more, and a harness is killed through its pidfd. Then it kills and removes the workspace's
//! container until it is confirmed gone, auditing `session.kill_failed` once if the first attempt
//! fails and waiting for that entry in what is left of the same time. The kill happens even when
//! an audit entry cannot be written or the log hangs; a refused entry gets an error line in the
//! oplog, and a late one is written once the log answers and says that it is late.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sally_core::audit::NewEntry;
use sally_core::manifest::{AuditLevel, ByteSize, MountMode, ValidatedManifest};
use serde_json::{Value, json};

use super::cgroup::{Events, ReadError, Resource, cgroup_root, risen};
use super::disk::{DiskFloor, Space, Watched, admits, below, watch};
use super::ending::Ending;
use super::entries::{kill_failed_entry, resource_limit_entry};
use super::launch::{Handed, LaunchError, Launcher};
use super::scan::LaunchScan;
use super::stage::{Area, StageBounds, Verdict, measure};
use super::types::SessionPaths;
use crate::daemon::crash::{CrashReporter, join_text};
use crate::tools::ops::Ops;

/// How often the floor task reads free space.
pub(super) const FLOOR_POLL: Duration = Duration::from_millis(250);
/// A `statfs` that takes longer fails closed (a hung network filesystem under an `rw` mount).
const STATFS_TIMEOUT: Duration = Duration::from_secs(5);
/// The shortest time between two walks of a session; a walk that took longer waits
/// [`WALK_SPACING`] times its own duration. Also the kill retry interval. The shim's connect
/// watchdog counts checks, so each freeze ages a pending connect by one check at most; it would
/// end a healthy relay only if a freeze came before nearly every check of a connect's wait.
const MIN_GAP: Duration = Duration::from_secs(2);
const WALK_SPACING: u32 = 4;
/// How often an observer reads its cgroup's event counters: a workspace's, an inference instance's
/// and a harness's.
pub(super) const EVENTS_POLL: Duration = Duration::from_secs(1);
/// A read of the two event files that takes longer counts as unreadable. A stop's last reading
/// may wait for two of them (the backstop relation test, #92).
pub(crate) const EVENTS_TIMEOUT: Duration = Duration::from_secs(5);

/// Why the floor kills (`session.resource_limit`).
const DISK_FLOOR: &str = "disk-floor";

/// What a session's stage task measures.
#[derive(Debug, Clone)]
pub(super) struct StageWatch {
    areas: Vec<Area>,
    /// `runtime.stage_size` in bytes.
    limit: u64,
}

impl StageWatch {
    /// Every staged upper directory and every `.git` overlay upper directory of the session, in
    /// the order the argv numbers them, or `None` when the sandbox has neither.
    pub(super) fn of(
        v: &ValidatedManifest,
        paths: &SessionPaths,
        scan: &LaunchScan,
    ) -> Option<Self> {
        let mut areas: Vec<Area> = v
            .mounts()
            .iter()
            .enumerate()
            .filter(|(_, m)| m.mode == MountMode::Staged)
            .map(|(i, _)| Area {
                label: format!("filesystem.mounts[{i}]"),
                upper: paths.stage(i).upper,
            })
            .collect();
        let mut scans: Vec<_> = scan.git().iter().collect();
        scans.sort_by_key(|g| g.mount());
        let dirs = scans
            .iter()
            .flat_map(|g| (0..g.dirs().len()).map(move |j| (g.mount(), j)));
        for (k, (mount, j)) in dirs.enumerate() {
            areas.push(Area {
                label: format!("filesystem.mounts[{mount}].git[{j}]"),
                upper: paths.git_overlay(k).upper,
            });
        }
        (!areas.is_empty()).then(|| Self {
            areas,
            limit: v.manifest().runtime.stage_size.bytes(),
        })
    }

    #[cfg(test)]
    fn uppers(&self) -> Vec<(&str, &std::path::Path)> {
        self.areas
            .iter()
            .map(|a| (a.label.as_str(), a.upper.as_path()))
            .collect()
    }
}

/// What the launcher prepared for a session's watchdog.
#[derive(Debug)]
pub(super) struct WatchPlan {
    /// The filesystems the sandbox can write to (`disk::watch`).
    pub watched: Vec<Watched>,
    /// The stage areas, if any, and the state filesystem's used bytes at launch.
    pub stage: Option<(StageWatch, u64)>,
}

/// Prepares the watchdog of a launch, or refuses it: every filesystem the sandbox could write to,
/// and the audit log's (`audit_dir`, for every session, RT-AG-09), must have the floor free,
/// plus `runtime.stage_size` on the state filesystem. Blocking.
///
/// # Errors
/// [`LaunchError::DiskSpace`].
pub(super) fn watch_plan(
    v: &ValidatedManifest,
    paths: &SessionPaths,
    scan: &LaunchScan,
    floor: &DiskFloor,
    audit_dir: &std::path::Path,
) -> Result<WatchPlan, LaunchError> {
    let stage = StageWatch::of(v, paths, scan);
    // `rw` roots are written by the sandbox, `brokered` ones by the broker's file tools: both
    // grow the host folder's filesystem.
    let written: Vec<(usize, &std::path::Path)> = v
        .mounts()
        .iter()
        .enumerate()
        .filter(|(_, m)| matches!(m.mode, MountMode::Rw | MountMode::Brokered))
        .map(|(i, m)| (i, m.host.as_path()))
        .collect();
    let watched = watch(paths.data_root(), stage.is_some(), &written, audit_dir)
        .map_err(LaunchError::DiskSpace)?;
    let mut state_used = 0;
    for w in &watched {
        let space = w
            .space()
            .map_err(|e| LaunchError::DiskSpace(format!("{}: {e}", w.label)))?;
        let extra = match &stage {
            Some(s) if w.state => s.limit,
            _ => 0,
        };
        if !admits(space, floor, extra) {
            let need = floor.bytes(space.total).saturating_add(extra);
            let show = |b| ByteSize::from_bytes(b).to_string();
            return Err(LaunchError::DiskSpace(format!(
                "{}: {} free, the launch needs {} (the floor plus runtime.stage_size)",
                w.label,
                show(space.free),
                show(need)
            )));
        }
        if w.state {
            state_used = space.used;
        }
    }
    Ok(WatchPlan {
        watched,
        stage: stage.map(|s| (s, state_used)),
    })
}

/// The container cgroup's event files and the counts last audited.
#[derive(Debug)]
pub(super) struct Observed {
    events: Arc<Events>,
    /// The first reading, at launch.
    launched: Vec<(Resource, u64)>,
    /// Held across a read, until the entry of each rise is handed over, and not while it is
    /// written: so each rise is audited once, and a log that hangs keeps no reader waiting here.
    last: tokio::sync::Mutex<Vec<(Resource, u64)>>,
}

/// Who waits for the entries of a reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reader {
    /// An observer, or a kill beside its work: however long they take, as it holds up no stop.
    Observer,
    /// A stop, before it removes the container: within the session's limit.
    Stop,
}

/// A reading of the counters whose rises are handed to the session's writer.
pub(super) struct Reading {
    now: Vec<(Resource, u64)>,
    entries: Vec<Handed>,
}

impl Reading {
    pub(super) fn counts(&self) -> &[(Resource, u64)] {
        &self.now
    }

    /// Resolves once the entries are written, or `by` waits for them no longer. One that was
    /// refused is logged under `id`.
    pub(super) async fn settled(self, by: Reader, launcher: &Launcher, id: &str) {
        for entry in self.entries {
            let audited = match by {
                Reader::Observer => entry.ended().await,
                Reader::Stop => entry.within().await.map(drop),
            };
            if audited.is_err() {
                launcher.unaudited("session.resource_limit", id);
            }
        }
    }
}

impl Observed {
    /// Opens the event files of the cgroup the process of `init` (its `/proc/<pid>` directory)
    /// is in and takes the first reading as the baseline. Blocking.
    ///
    /// # Errors
    /// The step that failed, named.
    pub(super) fn at_launch(init: &rustix::fd::OwnedFd) -> Result<Self, String> {
        let root = cgroup_root()?;
        let events = Events::open(init, &root)?;
        let baseline = events.read().map_err(|e| e.to_string())?;
        Ok(Self {
            events: Arc::new(events),
            launched: baseline.clone(),
            last: tokio::sync::Mutex::new(baseline),
        })
    }

    /// The counts at launch.
    pub(super) fn launched(&self) -> &[(Resource, u64)] {
        &self.launched
    }

    /// The counts last read, each counter's as of its last rise (the launch counts until a
    /// counter grows). That rise's entry was handed over before.
    pub(super) async fn seen(&self) -> Vec<(Resource, u64)> {
        self.last.lock().await.clone()
    }

    /// Reads the counters, off the runtime and bounded by [`EVENTS_TIMEOUT`], and hands
    /// `session.resource_limit` (`entry` of the resource and its new count) for each one that
    /// grew to `ending`. Observe only: nothing is killed.
    pub(super) async fn observe(
        &self,
        launcher: &Launcher,
        ending: &Ending,
        level: AuditLevel,
        id: &str,
        entry: impl Fn(Resource, u64) -> NewEntry,
    ) -> Result<Reading, ReadError> {
        let mut last = self.last.lock().await;
        let events = Arc::clone(&self.events);
        let read = tokio::task::spawn_blocking(move || events.read());
        let now = match tokio::time::timeout(EVENTS_TIMEOUT, read).await {
            Ok(Ok(r)) => r?,
            // Never tokio's text: it escapes the panic message before the oplog's mask.
            Ok(Err(e)) => return Err(ReadError::Failed(join_text(&e).into())),
            Err(_) => {
                return Err(ReadError::Failed(format!(
                    "the event files took longer than {} s",
                    EVENTS_TIMEOUT.as_secs()
                )));
            }
        };
        // Nothing is waited for from here to the end: a reader told to end has handed over the
        // entry of each rise, or read nothing.
        let mut entries = Vec::new();
        for (resource, count) in risen(&last, &now) {
            entries.push(launcher.entrust(ending, id, entry(resource, count), level));
            if let Some(slot) = last.iter_mut().find(|(r, _)| *r == resource) {
                slot.1 = count;
            }
        }
        Ok(Reading { now, entries })
    }
}

/// What a launch hands its watchdog.
#[derive(Debug)]
pub(super) struct Watch {
    /// The disk tasks' plan: every session has one, since the audit log's filesystem is
    /// always watched.
    pub plan: WatchPlan,
    /// The cgroup observer's files.
    pub observed: Observed,
}

/// The session a watchdog belongs to.
#[derive(Debug, Clone)]
pub(super) struct Target {
    pub sid: String,
    pub container: String,
    pub level: AuditLevel,
    /// Held around every `podman exec` into the session, and by the stage task while frozen.
    pub exec_gate: Arc<tokio::sync::Mutex<()>>,
    /// The session's writer of the entries its end waits for.
    pub ending: Ending,
    /// The session's operations, which a kill closes.
    pub ops: Ops,
}

/// Bytes accounted at the last accurate measurement.
#[derive(Debug)]
struct Account {
    /// The state filesystem's used bytes then (lowered when it shrinks: conservative).
    baseline: u64,
    /// The session's measured bytes then.
    measured: u64,
}

struct Shared {
    launcher: Arc<Launcher>,
    target: Target,
    /// Set once: the session is being killed, or is gone.
    ended: AtomicBool,
    /// Set when the handle is dropped; stops a walk in progress.
    cancel: Arc<AtomicBool>,
    wake: tokio::sync::Notify,
    stage: Option<(StageWatch, Mutex<Account>)>,
    observed: Observed,
    crash: CrashReporter,
}

impl Shared {
    fn ended(&self) -> bool {
        self.ended.load(Ordering::Relaxed)
    }

    /// Reads the cgroup's counters and audits `session.resource_limit` for each one that grew.
    /// Observe only: nothing is killed.
    async fn observe(&self, by: Reader) -> Result<(), ReadError> {
        let t = &self.target;
        let entry = |resource: Resource, count| {
            let args = json!({"role": "workspace", "resource": resource.name(),
                "reason": resource.reason(), "count": count});
            resource_limit_entry(&t.sid, args, None)
        };
        let reading = self
            .observed
            .observe(&self.launcher, &t.ending, t.level, &t.sid, entry)
            .await?;
        reading.settled(by, &self.launcher, &t.sid).await;
        Ok(())
    }

    /// The floor task saw the state filesystem at `used` bytes: wake the stage task when growth
    /// since the last measurement exceeds the session's headroom.
    fn note_used(&self, used: u64) {
        let Some((watch, account)) = &self.stage else {
            return;
        };
        let mut a = account
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        a.baseline = a.baseline.min(used);
        if used - a.baseline > watch.limit.saturating_sub(a.measured) {
            self.wake.notify_one();
        }
    }

    /// Audits `session.resource_limit` with `args` and, if given, a `detail` declared raw
    /// (it can name what the sandbox wrote: the writer masks it before its cut), then
    /// kills the container for `reason`, the one in `args`: once the entry is written or
    /// refused, or the session's limit is used up. Only the first caller acts.
    async fn enforce(&self, reason: &'static str, args: Value, detail: Option<&str>) {
        if self.ended.swap(true, Ordering::Relaxed) {
            return;
        }
        let (launcher, t) = (&self.launcher, &self.target);
        t.ending.because(reason);
        let entry = resource_limit_entry(&t.sid, args, detail);
        let audited = launcher.audit_stop(&t.ending, &t.sid, entry, t.level);
        if audited.await.is_err() {
            launcher.unaudited("session.resource_limit", &t.sid);
        }
        // The counters one last time, alongside the kill so it is never delayed: a read that
        // loses the race to the cgroup's removal changes nothing.
        let last = self.observe(Reader::Observer);
        let (_, ()) = tokio::join!(last, kill(&self.launcher, &self.target));
    }
}

/// A running watchdog. Dropping it stops every task and any walk in progress.
pub(super) struct Watchdog {
    tasks: Vec<tokio::task::AbortHandle>,
    cancel: Arc<AtomicBool>,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Watchdog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watchdog")
            .field("tasks", &self.tasks.len())
            .finish_non_exhaustive()
    }
}

impl Watchdog {
    /// Starts the watchdog of a started session: the observer and the floor always, the
    /// `stage_size` walk when the plan has stage areas. A panic in any task, or in the unpause a
    /// cut walk leaves behind, is reported to `crash` as `watchdog`.
    pub(super) fn spawn(
        launcher: &Arc<Launcher>,
        target: Target,
        plan: WatchPlan,
        observed: Observed,
        crash: &CrashReporter,
    ) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let WatchPlan { watched, stage } = plan;
        let shared = Arc::new(Shared {
            launcher: Arc::clone(launcher),
            target,
            ended: AtomicBool::new(false),
            cancel: Arc::clone(&cancel),
            wake: tokio::sync::Notify::new(),
            stage: stage.map(|(watch, used)| {
                let account = Account {
                    baseline: used,
                    measured: 0,
                };
                (watch, Mutex::new(account))
            }),
            observed,
            crash: crash.clone(),
        });
        let mut tasks = vec![
            crash.spawn("watchdog", events_task(Arc::clone(&shared))),
            crash.spawn(
                "watchdog",
                floor_task(Arc::clone(&shared), Arc::new(watched)),
            ),
        ];
        if shared.stage.is_some() {
            tasks.push(crash.spawn("watchdog", stage_task(Arc::clone(&shared))));
        }
        Self {
            tasks,
            cancel,
            shared,
        }
    }

    /// The cgroup's counters one last time, before the container is removed.
    pub(super) async fn last_reading(&self) {
        let s = &self.shared;
        // A container that ended on its own has no cgroup left: nothing more to report.
        if let Err(ReadError::Failed(detail)) = s.observe(Reader::Stop).await {
            // Raw: the oplog masks a value before it escapes and caps it.
            s.launcher.events_unreadable(&s.target.sid, &detail);
        }
    }
}

/// Re-reads the cgroup's event counters every [`EVENTS_POLL`] until the session ends or its
/// cgroup is gone. A failed or slow read is logged once and the next tick reads again.
async fn events_task(s: Arc<Shared>) {
    let mut tick = tokio::time::interval(EVENTS_POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut logged = false;
    loop {
        tick.tick().await;
        if s.ended() {
            return;
        }
        match s.observe(Reader::Observer).await {
            Ok(()) => {}
            Err(ReadError::Gone) => return,
            Err(ReadError::Failed(detail)) => {
                if !logged {
                    logged = true;
                    s.launcher.events_unreadable(&s.target.sid, &detail);
                }
            }
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Reads every watched filesystem, off the runtime, with a timeout.
async fn spaces(watched: &Arc<Vec<Watched>>) -> Result<Vec<Space>, String> {
    let w = Arc::clone(watched);
    let read = tokio::task::spawn_blocking(move || {
        w.iter()
            .map(|x| x.space().map_err(|e| format!("{}: {e}", x.label)))
            .collect::<Result<Vec<_>, _>>()
    });
    match tokio::time::timeout(STATFS_TIMEOUT, read).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(join_text(&e).into()),
        Err(_) => Err(format!(
            "statfs took longer than {} s",
            STATFS_TIMEOUT.as_secs()
        )),
    }
}

async fn floor_task(s: Arc<Shared>, watched: Arc<Vec<Watched>>) {
    let floor = s.launcher.disk_floor;
    let mut tick = tokio::time::interval(FLOOR_POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if s.ended() {
            return;
        }
        let read = match spaces(&watched).await {
            Ok(r) => r,
            Err(detail) => {
                let args = json!({"role": "workspace", "resource": "disk",
                    "reason": DISK_FLOOR});
                return s.enforce(DISK_FLOOR, args, Some(&detail)).await;
            }
        };
        for (w, space) in watched.iter().zip(read) {
            if below(space, &floor) {
                let args = json!({"role": "workspace", "resource": "disk",
                    "reason": DISK_FLOOR, "filesystem": w.label, "free": space.free,
                    "floor": floor.bytes(space.total)});
                return s.enforce(DISK_FLOOR, args, None).await;
            }
            if w.state {
                s.note_used(space.used);
            }
        }
    }
}

/// `podman pause`, undone on drop unless [`Paused::keep`] was called.
struct Paused {
    launcher: Arc<Launcher>,
    container: String,
    crash: CrashReporter,
    armed: bool,
}

enum PauseError {
    /// The container no longer exists: the session is over.
    Gone,
    Failed(String),
}

impl Paused {
    async fn pause(s: &Shared) -> Result<Self, PauseError> {
        let (launcher, container) = (&s.launcher, s.target.container.as_str());
        match launcher
            .run("pause", ["pause".into(), container.into()])
            .await
        {
            Ok(_) => Ok(Self {
                launcher: Arc::clone(launcher),
                container: container.to_owned(),
                crash: s.crash.clone(),
                armed: true,
            }),
            Err(e) => match launcher.container_exists(container).await {
                Ok(false) => Err(PauseError::Gone),
                _ => Err(PauseError::Failed(e.to_string())),
            },
        }
    }

    /// Unfreezes the container.
    async fn resume(mut self) -> Result<(), String> {
        self.armed = false;
        let args = ["unpause".into(), self.container.as_str().into()];
        self.launcher
            .run("unpause", args)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Leaves the container frozen: it is about to be killed.
    fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for Paused {
    /// Any other way out (a panic, a cancelled task): unpause in the background, and remove the
    /// container if that fails. A panic in that is reported as the watchdog's.
    fn drop(&mut self) {
        // With no runtime left there is nothing to spawn on.
        if !self.armed || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let (launcher, container) = (Arc::clone(&self.launcher), self.container.clone());
        self.crash.spawn("watchdog", async move {
            let args = ["unpause".into(), container.as_str().into()];
            if launcher.run("unpause", args).await.is_err() {
                let _ = launcher.remove_container(&container).await;
            }
        });
    }
}

async fn stage_task(s: Arc<Shared>) {
    let Some((watch, account)) = &s.stage else {
        return;
    };
    let mut next = Instant::now();
    loop {
        s.wake.notified().await;
        tokio::time::sleep_until(next.into()).await;
        if s.ended() {
            return;
        }
        // The global permit first, then the session's gate (held by an exec only while it
        // starts): a session waiting for other sessions' walks must not block its own execs
        // meanwhile (re-review L2).
        let Ok(permit) = Arc::clone(&s.launcher.walks).acquire_owned().await else {
            return;
        };
        // Released before any kill, so `stop` (which takes the gate) never waits on a kill loop.
        let gate = s.target.exec_gate.lock().await;
        let paused = match Paused::pause(&s).await {
            Ok(p) => p,
            Err(PauseError::Gone) => {
                s.ended.store(true, Ordering::Relaxed);
                return;
            }
            Err(PauseError::Failed(detail)) => {
                drop(gate);
                return s
                    .enforce_stage(watch, "pause-failed", None, None, &detail)
                    .await;
            }
        };
        let started = Instant::now();
        let (areas, limit, cancel) = (watch.areas.clone(), watch.limit, Arc::clone(&s.cancel));
        // The permit moves into the walk, so it is released only when the walk has stopped.
        let verdict = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            measure(&areas, limit, StageBounds::default(), &cancel)
        })
        .await
        .unwrap_or_else(|e| Verdict::Unmeasurable {
            area: "watchdog".into(),
            reason: join_text(&e).into(),
        });
        next = Instant::now() + MIN_GAP.max(started.elapsed().saturating_mul(WALK_SPACING));
        match verdict {
            Verdict::Within { bytes } => {
                let used = s.stage_used().await;
                if let Some(used) = used {
                    let mut a = account
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *a = Account {
                        baseline: used,
                        measured: bytes,
                    };
                }
                if let Err(detail) = paused.resume().await {
                    drop(gate);
                    return s
                        .enforce_stage(watch, "unpause-failed", None, None, &detail)
                        .await;
                }
            }
            Verdict::Cancelled => return,
            Verdict::Over { bytes, largest } => {
                paused.keep();
                drop(gate);
                return s
                    .enforce_stage(watch, "stage-size", Some(bytes), Some(&largest), "")
                    .await;
            }
            Verdict::Unmeasurable { area, reason } => {
                paused.keep();
                drop(gate);
                return s
                    .enforce_stage(watch, "unmeasurable", None, Some(&area), &reason)
                    .await;
            }
        }
    }
}

impl Shared {
    /// The state filesystem's used bytes now (the sandbox is frozen), if readable.
    async fn stage_used(&self) -> Option<u64> {
        // The floor task owns the watched fds; the state filesystem is re-read through the first
        // area's upper directory, which lives on it.
        let (watch, _) = self.stage.as_ref()?;
        let dir = watch.areas.first()?.upper.clone();
        tokio::task::spawn_blocking(move || rustix::fs::statvfs(&dir).ok())
            .await
            .ok()
            .flatten()
            .map(|s| {
                s.f_blocks
                    .saturating_sub(s.f_bfree)
                    .saturating_mul(s.f_frsize)
            })
    }
}

impl Shared {
    /// [`Self::enforce`] of the stage limit: what was `measured`, if anything was, and the
    /// `area` it is about.
    async fn enforce_stage(
        &self,
        watch: &StageWatch,
        reason: &'static str,
        measured: Option<u64>,
        area: Option<&str>,
        detail: &str,
    ) {
        let mut args = json!({
            "role": "workspace",
            "resource": "stage_size",
            "reason": reason,
            "limit": watch.limit,
            "measured": measured,
        });
        if let Some(area) = area {
            args["area"] = json!(area);
        }
        self.enforce(reason, args, Some(detail)).await;
    }
}

/// Ends whoever has entries of the session written besides its workspace, without podman and
/// without waiting: no instance or harness is launched for it from now on, its operations close (a
/// call that reaches the tools is denied `session-stopping`), and the harness is killed, since
/// each call of it that is refused is an entry too. Its container is removed by the session's
/// stop, which the end of the workspace brings. The signal's error, if it could not be sent.
fn end_writers(launcher: &Launcher, t: &Target) -> rustix::io::Result<()> {
    let harness = launcher.shut_harness(&t.sid);
    t.ops.close();
    harness.map_or(Ok(()), |h| h.kill())
}

/// Ends the session's other writers ([`end_writers`]), then kills and removes the workspace's
/// container until it is confirmed gone. Each try does both.
async fn kill(launcher: &Launcher, t: &Target) {
    let (mut reported, mut signal_reported) = (false, false);
    loop {
        if let Err(e) = end_writers(launcher, t)
            && !std::mem::replace(&mut signal_reported, true)
        {
            launcher.harness_not_killed(&t.sid, &e.to_string());
        }
        let signal = [
            "kill".into(),
            "--signal".into(),
            "KILL".into(),
            t.container.as_str().into(),
        ];
        let killed = launcher.run("kill", signal).await;
        let removed = launcher.remove_container(&t.container).await;
        let Err(error) = removed else { return };
        if !reported {
            reported = true;
            let detail = match killed {
                Ok(_) => error.to_string(),
                Err(k) => format!("{k}; {error}"),
            };
            let entry = kill_failed_entry(&t.sid, t.container.as_str(), detail);
            let audited = launcher.audit_stop(&t.ending, &t.sid, entry, t.level);
            if audited.await.is_err() {
                launcher.unaudited("session.kill_failed", &t.sid);
            }
        }
        tokio::time::sleep(MIN_GAP).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Review H2 (6c-1): the `.git` overlays of `rw` mounts are watched too, numbered as the argv
    /// numbers them (by mount, then by directory), and a session with neither gets no stage
    /// watch. Labels never contain a host path (re-review L2).
    #[test]
    fn staged_mounts_and_git_overlays_are_watched() {
        use sally_core::manifest::{HostEnv, load};
        let dir = std::env::current_dir()
            .unwrap()
            .join("../../target/watchdog-unit")
            .join(std::process::id().to_string());
        let _ = std::fs::remove_dir_all(&dir);
        let home = dir.join("home");
        for d in ["a/x/.git", "a/.git", "b", "c/.git", "d"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let home = std::fs::canonicalize(&home).unwrap();
        let env = HostEnv {
            home: home.clone(),
            other_homes: Vec::new(),
            xdg_config_home: None,
            xdg_data_home: None,
            xdg_state_home: None,
            configured_binaries: Vec::new(),
            refused_fs_kinds: Vec::new(),
            xdg_runtime_dir: None,
            podman_storage: Vec::new(),
            env_dirs: Vec::new(),
            nproc: 8,
            mem_bytes: 16 << 30,
        };
        let manifest = |mounts: &str| {
            let body = format!(
                "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n\
                 filesystem:\n  mounts:\n{mounts}"
            );
            load(&body, &env, &std::collections::BTreeSet::new())
                .unwrap()
                .manifest
        };
        let v = manifest(
            "    - {host: \"~/c\", guest: /workspace/c, mode: rw}\n\
             \x20   - {host: \"~/b\", guest: /workspace/b, mode: staged}\n\
             \x20   - {host: \"~/a\", guest: /workspace/a, mode: rw}\n",
        );
        let scan = super::super::scan::scan_mounts(&v, &super::super::scan::ScanLimits::default())
            .unwrap();
        let paths = SessionPaths::new(
            super::super::types::SessionId::parse("s").unwrap(),
            &dir.join("run"),
            &dir.join("data"),
        )
        .unwrap();
        let w = StageWatch::of(&v, &paths, &scan).unwrap();
        let got = w.uppers();
        let want_labels = [
            "filesystem.mounts[1]",
            "filesystem.mounts[0].git[0]",
            "filesystem.mounts[2].git[0]",
            "filesystem.mounts[2].git[1]",
        ];
        assert_eq!(got.iter().map(|(l, _)| *l).collect::<Vec<_>>(), want_labels);
        assert_eq!(got[0].1, paths.stage(1).upper);
        for k in 0..3 {
            assert_eq!(got[k + 1].1, paths.git_overlay(k).upper);
        }
        let plain = manifest("    - {host: \"~/d\", guest: /workspace/d, mode: rw}\n");
        let scan = super::super::scan::scan_mounts(&plain, &Default::default()).unwrap();
        assert!(StageWatch::of(&plain, &paths, &scan).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// RT-AG-09 (security review): the broker writes straight into a `brokered` mount's host
    /// folder, so that folder's filesystem is watched by the floor; a `ro` mount is not, but
    /// the audit log's filesystem is watched for every session, so a ro-only session watches
    /// that one.
    #[test]
    fn brokered_roots_are_watched_and_a_ro_only_session_watches_the_audit_log() {
        use sally_core::manifest::{HostEnv, load};
        let dir = std::env::current_dir()
            .unwrap()
            .join("../../target/watchdog-unit-brokered")
            .join(std::process::id().to_string());
        let _ = std::fs::remove_dir_all(&dir);
        let home = dir.join("home");
        for d in ["a", "b"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let home = std::fs::canonicalize(&home).unwrap();
        let audit = dir.join("audit");
        std::fs::create_dir_all(&audit).unwrap();
        let env = HostEnv {
            home: home.clone(),
            other_homes: Vec::new(),
            xdg_config_home: None,
            xdg_data_home: None,
            xdg_state_home: None,
            configured_binaries: Vec::new(),
            refused_fs_kinds: Vec::new(),
            xdg_runtime_dir: None,
            podman_storage: Vec::new(),
            nproc: 8,
            mem_bytes: 16 << 30,
            env_dirs: Vec::new(),
        };
        let manifest = |mounts: &str| {
            let body = format!(
                "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n\
                 filesystem:\n  mounts:\n{mounts}"
            );
            load(&body, &env, &std::collections::BTreeSet::new())
                .unwrap()
                .manifest
        };
        let paths = SessionPaths::new(
            super::super::types::SessionId::parse("s").unwrap(),
            &dir.join("run"),
            &dir.join("data"),
        )
        .unwrap();
        let none = DiskFloor {
            min_bytes: 0,
            percent: 0,
        };
        let labels =
            |p: &WatchPlan| -> Vec<String> { p.watched.iter().map(|w| w.label.clone()).collect() };
        let plan = |v: &ValidatedManifest| {
            let scan = super::super::scan::scan_mounts(v, &Default::default()).unwrap();
            watch_plan(v, &paths, &scan, &none, &audit).unwrap()
        };
        let brokered = manifest(
            "    - {host: \"~/a\", guest: /workspace/a, mode: ro}\n\
             \x20   - {host: \"~/b\", guest: /workspace/b, mode: brokered}\n",
        );
        let got = plan(&brokered);
        assert_eq!(labels(&got), ["filesystem.mounts[1]"]);
        assert!(got.stage.is_none());
        let ro = manifest("    - {host: \"~/a\", guest: /workspace/a, mode: ro}\n");
        let got = plan(&ro);
        assert_eq!(labels(&got), ["audit"], "a ro mount is not writable");
        assert!(got.stage.is_none());
        // Deny: under a floor no filesystem has free, the brokered mount's refuses the launch,
        // and a ro-only session's audit filesystem refuses it.
        let full = DiskFloor {
            min_bytes: u64::MAX,
            percent: 0,
        };
        let refused = |v: &ValidatedManifest, label: &str| {
            let scan = super::super::scan::scan_mounts(v, &Default::default()).unwrap();
            match watch_plan(v, &paths, &scan, &full, &audit) {
                Err(LaunchError::DiskSpace(msg)) => {
                    // Below the floor, not a missing directory or a failed reading.
                    assert!(msg.starts_with(&format!("{label}: ")), "{msg}");
                    assert!(msg.contains(" free, the launch needs "), "{msg}");
                }
                other => panic!("{:?}", other.map(|p| labels(&p))),
            }
        };
        refused(&brokered, "filesystem.mounts[1]");
        refused(&ro, "audit");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
