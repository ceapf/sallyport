//! Launch and teardown of the sandboxes (Task 6b, #123; ARCHITECTURE §3.5). Every role
//! (workspace, harness, inference) goes through one launch path (`launch/start.rs`):
//! its refusals that need nothing made and its claim, the hermetic podman and
//! runtime re-check, the role's preparation (this file for the workspace, `launch/harness.rs`,
//! `launch/inference.rs`), then the one start path. For the workspace, order matters:
//!
//! 1. reserve the session's mounts against every live session (B4 overlap rule, by path and by
//!    identity);
//! 2. re-check where the host's core dumps go (RT-FS-27), hermetic podman and the runtime; scan
//!    every mount (sockets, `.git` shields, pins);
//! 3. create the 0700 session directories and write the seccomp profiles; build and check the
//!    argv (`create`, never `run`); with `network.mode: proxy`, bind the session's `net.sock`
//!    (0600) in the workspace socket directory and start its egress listener (Task 8;
//!    `none` binds nothing). The listener lives in [`Running`]: `stop` shuts it down after
//!    the container is gone, and a failed launch drops it;
//! 4. to 7. the one start path (`launch/start.rs`): audit `sandbox.launch`, the mount-link probe
//!    (`mount_probe.rs`: a link at or above a mount destination in the image refuses the launch
//!    before the runtime places any of the session container's mounts), `podman create` and its
//!    image id compared with the probe's, the host re-check, `podman init`, the in-container pin
//!    check (`sandbox.mount_mismatch` on a difference), the OCI config verifier (Task 14,
//!    `sandbox.config_mismatch`), `podman start` and the running check.
//!
//! A session whose sandbox can write to the host disk (`staged` mounts, `.git` overlays) gets a
//! watchdog that kills it when those writes exceed `runtime.stage_size` (#14; `watchdog.rs`).
//!
//! The launch runs in its own task: a caller that goes away (a closed connection, an outer
//! timeout) cannot leave a half-built session. A started container always has an owner: a
//! finished launch nobody receives, and a handle dropped without a stop, are stopped by the
//! launcher until confirmed gone, their claims held meanwhile (RT-AG-08b).
//! A failure removes the container by its name (even when `create` printed no id), removes only
//! the directories this launch created, and keeps the session's overlap claims while a container
//! might still exist.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sally_core::audit::{Actor, AuditError, NewEntry, Wait};
use sally_core::manifest::{AuditLevel, MountMode, NetworkMode, ValidatedManifest};
use sally_core::text::Style;
use serde_json::json;

use crate::egress::local::Connector;
use crate::egress::net::{
    Clients, EgressError, EgressHandle, EgressStarter, Left, NET_SOCK, SessionEgress,
};

use super::argv::workspace_build;
use super::budget::session_cost;
use super::card::FindCard;
use super::dirs::{DirError, MadeDirs, SessionDirs, staged_indices};
use super::disk::DiskFloor;
use super::ending::{Ending, Endings, Handing, Heard, Stand};
use super::floor_threads::Floor;
use super::images::Chosen;
use super::look::Looks;
use super::oci::intent::Built;
use super::overlap::{ModelRefusal, RoleWork, Sessions, claims};
use super::podman::Podman;
use super::scan::{LaunchScan, ScanLimits, scan_mounts};
use super::storage::StorageCheck;
use super::types::{
    CheckedRuntime, ImageRef, Installation, ModelLease, Role, SessionPaths, UserIds,
};
use super::watchdog::{Target, WatchPlan, Watchdog, watch_plan};
use crate::daemon::bundled::Bundled;
use crate::daemon::crash::CrashReporter;
use crate::daemon::unaudited::Notes;
use crate::oplog::Oplog;
use crate::session::secrets::{Redactors, SessionRedacted};
use crate::session::types::StopReason;
use crate::tools::ops::Ops;

mod error;
mod harness;
mod inference;
mod parts;
mod recheck;
mod start;
mod teardown;
mod unconfirmed;
mod verify;

use unconfirmed::Unconfirmed;

use error::join_err;
pub use error::{LaunchError, RoleStopError, StopError};
pub(crate) use error::{stderr_text, stdout_text};
pub use harness::HarnessRequest;
pub use inference::InferenceRequest;
pub(crate) use parts::Subject;
pub use parts::{
    CLEANUP_TRIES, CleanupSchedule, LaunchBody, LaunchSpawner, PinError, TokioSpawner,
};
#[cfg(test)]
pub(crate) use parts::{Directories, Made, abandoned_entry, refusal, stop_failed_entry};
use parts::{Ended, EndedSlot, OnDrop, Owner, on_drop};
pub(crate) use parts::{logs_a_failed_round, logs_failed_stop_attempt, role_containers};
use recheck::Recheck;
pub use start::RoleRunning;
use start::{Extra, Launched, Prepared, Request};
pub use teardown::Sweep;

/// Longest free-text value in an audit entry (CONTRIBUTING.md: nothing above 4 KiB is logged).
const AUDIT_TEXT_CAP: usize = 4096;
/// The style of a launch or teardown `detail` in an audit entry: cut at
/// [`AUDIT_TEXT_CAP`] on a character boundary, unescaped, as [`capped`]. Podman's and the
/// kernel's messages can name what the sandbox wrote, so an entry declares its detail raw and
/// the writer masks it whole before the cut. The largest raw detail is a [`LaunchError`]'s
/// text over a failed command's stderr, held whole up to `OUTPUT_CAP` (64 KiB) and withheld
/// whole past it, never cut. The cut is an upper bound: an entry over the args cap has its
/// declared texts cut lower to fit.
pub(crate) const DETAIL_STYLE: Style = Style::Plain {
    max: AUDIT_TEXT_CAP,
};
/// How long after `podman start` the container must still be running. An entry point that
/// cannot run (a missing interpreter, a crash at startup) exits well within it; a later exit is
/// the session's business (Task 12).
pub(crate) const START_GRACE: Duration = Duration::from_millis(250);

/// Where audit entries go. Appends are blocking file I/O; the launcher calls them from
/// `spawn_blocking`.
pub trait AuditSink: Send + Sync {
    /// Appends one entry at the session's audit level.
    ///
    /// # Errors
    /// The writer's error; the launcher then refuses to continue (fail closed).
    fn append(&self, entry: NewEntry, level: AuditLevel) -> Result<(), AuditError>;
}

/// Runs blocking work off the async runtime.
pub(super) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, LaunchError> + Send + 'static,
) -> Result<T, LaunchError> {
    tokio::task::spawn_blocking(f).await.map_err(join_err)?
}

/// Cuts free text at a character boundary, as [`DETAIL_STYLE`]: for text that is not an audit
/// entry's (a control client's error message).
pub(super) fn capped(s: &str) -> String {
    sally_core::text::plain_capped(s, AUDIT_TEXT_CAP)
}

fn mode_str(m: MountMode) -> &'static str {
    match m {
        MountMode::Ro => "ro",
        MountMode::Rw => "rw",
        MountMode::Brokered => "brokered",
        MountMode::Staged => "staged",
    }
}

/// A started workspace container. Only [`Launcher::launch_workspace`] makes one.
/// [`Launcher::stop`] ends it; a handle dropped without a confirmed stop hands its container,
/// watchdog and egress listener to the launcher, which stops it in the background until it is
/// confirmed gone, holding its claims and slot meanwhile (RT-AG-08b).
#[derive(Debug)]
pub struct Running {
    container: String,
    name: String,
    paths: SessionPaths,
    level: AuditLevel,
    /// The watchdog (the cgroup observer, the floor, and the stage task when there are stage
    /// areas), set once the launch returns; stopped on drop.
    watchdog: Option<Watchdog>,
    /// The egress listener (`network.mode: proxy`); aborted on drop.
    egress: Option<EgressHandle>,
    exec_gate: Arc<tokio::sync::Mutex<()>>,
    /// The session's operations ([`Running::ops`]): closed when this handle is stopped or
    /// dropped, and waited for before the session's mounts are released.
    ops: Ops,
    /// The container's init: its pid and its `/proc/<pid>` directory, opened right after the
    /// mount check on that pid. Lookups through the fd fail once that process is gone, even if
    /// the pid is reused.
    init_pid: u32,
    init_dir: Arc<rustix::fd::OwnedFd>,
    /// Just before its `podman init` ([`Running::init_at`]).
    init_at: tokio::time::Instant,
    /// The launcher's free-space floor, which the file tools' own writes are held to.
    disk_floor: DiskFloor,
    /// Its stop's `sandbox.stop` entry: a retry does not write another.
    stop_audited: Stand,
    /// The session's writer of the entries its end waits for, held so that its limit lasts.
    ending: Ending,
    /// Who stops it ([`Owner`]): what a drop does.
    owner: Owner,
    /// The launcher that stops it when it is dropped.
    launcher: Stopper,
}

impl Drop for Running {
    /// RT-AG-08b: a caller's handle dropped without a
    /// confirmed stop (a launch result nobody received, a lost owner) is handed whole, its
    /// watchdog and egress listener still running, to a launcher task that stops it until
    /// confirmed gone; a launcher's stop that is itself dropped is reported, never spawned
    /// again. Either way the session's operations close and those in flight are told to end. The
    /// session's forms are not released here: they stay masked until `sallyd`
    /// exits, as a received session may still have writers (fails safe).
    fn drop(&mut self) {
        // First, and here rather than in the spawned stop: whoever held this handle may be a
        // supervisor that panicked before it closed the session's operations.
        self.ops.stop();
        let runtime = tokio::runtime::Handle::try_current().is_ok();
        let id = self.paths.id().as_str().to_owned();
        let launcher = Arc::clone(&self.launcher.0);
        // TODO(#157): a handle `stop` handed back after removing its container (its scratch
        // removal failed) is still recorded as unconfirmed when dropped with no runtime, and so is
        // one whose stop waits for an operation after the removal: a false unclean exit, never
        // a missed one.
        match on_drop(self.owner, runtime) {
            OnDrop::Nothing => {}
            OnDrop::Stop => {
                let handle = self.hand_over();
                launcher.dropped(Role::Workspace, &id, &handle.name, true);
                let stopper = Arc::clone(&launcher);
                launcher.crash.spawn("sandbox.stop", async move {
                    stopper.stop_unreceived(handle).await;
                });
            }
            OnDrop::Report => launcher.left_running(Role::Workspace, &id, &self.name, true),
        }
    }
}

impl Running {
    /// Everything of this handle, moved into a new one the launcher owns; this one is ended
    /// (documentation only: it is being dropped).
    fn hand_over(&mut self) -> Self {
        self.owner = Owner::Ended;
        Self {
            container: std::mem::take(&mut self.container),
            name: std::mem::take(&mut self.name),
            paths: self.paths.clone(),
            level: self.level,
            watchdog: self.watchdog.take(),
            egress: self.egress.take(),
            exec_gate: Arc::clone(&self.exec_gate),
            ops: self.ops.clone(),
            init_pid: self.init_pid,
            init_dir: Arc::clone(&self.init_dir),
            init_at: self.init_at,
            disk_floor: self.disk_floor,
            stop_audited: self.stop_audited.clone(),
            ending: self.ending.clone(),
            owner: Owner::Launcher,
            launcher: Stopper(Arc::clone(&self.launcher.0)),
        }
    }
}

/// A handle's launcher. Its `Debug` names it only: the launcher's own `Debug` holds podman's
/// configuration text, which has no place in every stop error's `Debug`.
pub(super) struct Stopper(pub(super) Arc<Launcher>);

impl std::fmt::Debug for Stopper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Launcher")
    }
}

impl Running {
    /// The launcher's free-space floor: the one the watchdog kills at, and the one the file
    /// tools' own writes are held to (`tools::exec::session_mounts`).
    #[must_use]
    pub(crate) fn disk_floor(&self) -> DiskFloor {
        self.disk_floor
    }

    /// The container init's host pid.
    #[must_use]
    pub fn init_pid(&self) -> u32 {
        self.init_pid
    }

    /// The container init's `/proc/<pid>` directory (`O_PATH`), for the tools' view of the
    /// workspace (`tools::fs`, `tools::exec`).
    #[must_use]
    pub fn init_dir(&self) -> Arc<rustix::fd::OwnedFd> {
        Arc::clone(&self.init_dir)
    }

    /// Just before the container's `podman init`: its session's `runtime.timeout` counts from
    /// here, and conmon's backstop from the `init` itself, so never earlier.
    #[must_use]
    pub(crate) fn init_at(&self) -> tokio::time::Instant {
        self.init_at
    }

    /// The session's exec gate. The disk watchdog holds it while the container is frozen for a
    /// measurement, so a new `podman exec` never meets a paused container. An exec holds it only
    /// while starting: a running exec process is in the container's cgroup and freezes with it.
    /// `tools::exec` follows that contract (#24; RT-AG-09 in `tests/tools.rs`); the file tools
    /// hold it for a whole write or delete in the workspace's view.
    #[must_use]
    pub fn exec_gate(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.exec_gate)
    }

    /// The session's operations. The run of every tool call (a drive step's included) and every
    /// attached command enters this one tracker, so none starts once the container is being
    /// stopped, and the session's folders are not released to another session while one still
    /// runs. A call's preparation, which only reads, does not enter.
    #[must_use]
    pub fn ops(&self) -> Ops {
        self.ops.clone()
    }

    /// The session proxy's connector for the `fetch` tool: `Some` only for a proxy-mode session
    /// whose listener loaded upstream trust roots ([`EgressHandle::connector`]).
    /// It hands out the connector only; the handle, and its shutdown, stay here (#103).
    #[must_use]
    pub fn fetch_connector(&self) -> Option<Arc<dyn Connector>> {
        self.egress.as_ref().and_then(EgressHandle::connector)
    }

    /// Podman's container id (64 hex digits).
    #[must_use]
    pub fn container(&self) -> &str {
        &self.container
    }

    /// The container name, `sp-ws-<session id>`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The session's directories.
    #[must_use]
    pub fn paths(&self) -> &SessionPaths {
        &self.paths
    }

    /// The session's audit level.
    pub(crate) fn level(&self) -> AuditLevel {
        self.level
    }
}

/// Proof that a workspace's stop succeeded: its container confirmed gone, its tunnels closed,
/// its overlays and profiles removed and its claims released. Only [`Launcher::stop`] makes one,
/// on its Ok path. Its session may still have an instance: [`Launcher::confirm`] says when it has
/// ended.
#[derive(Debug)]
#[must_use = "the session's socket directory is still there, and `Launcher::confirm` needs it"]
pub struct WorkspaceGone {
    paths: SessionPaths,
    level: AuditLevel,
}

impl WorkspaceGone {
    /// The session's id.
    pub(crate) fn id(&self) -> &str {
        self.paths.id().as_str()
    }
}

/// Proof that nothing of a session is left: its workspace confirmed gone ([`WorkspaceGone`]), no
/// inference instance of it, no launch of one and no entry of one still to come, and its socket
/// directory removed. Only [`Launcher::confirm`] makes one, and only [`Launcher::close`] takes
/// it, so a received session's `session.closed` and the release of its forms follow a confirmed
/// stop by construction (#94). No `Clone` and no public constructor.
#[derive(Debug)]
#[must_use = "dropping it skips the session's `session.closed` and the release of its forms"]
pub struct Confirmed {
    id: String,
    level: AuditLevel,
}

/// What a workspace launch needs.
#[derive(Debug, Clone)]
pub struct WorkspaceRequest {
    /// The session's directories.
    pub paths: SessionPaths,
    /// The validated manifest.
    pub manifest: Arc<ValidatedManifest>,
    /// The bundled workspace image (the `workspace` entry of `images.lock`), used when the
    /// manifest names none. `None` with no lock or no such entry: such a launch is refused
    /// `no-default-image` before anything is reserved.
    pub default_image: Option<ImageRef>,
    /// The session's crash reporter: a panic in its disk watchdog, or in the accept loop of its
    /// `net.sock`, is reported here.
    pub crash: CrashReporter,
}

/// Where a launcher's collaborators come from.
pub struct LauncherParts {
    /// Hermetic podman.
    pub podman: Podman,
    /// The checked runtime.
    pub runtime: CheckedRuntime,
    /// What [`crate::sandbox::read_storage`] found for this podman at start (RT-SUP-06): every
    /// launch obeys its verdict, and the verifier holds each container to its roots.
    pub storage: StorageCheck,
    /// The host user.
    pub ids: UserIds,
    /// `$XDG_RUNTIME_DIR`.
    pub xdg_runtime_dir: PathBuf,
    /// The audit log's directory, `Paths::audit()`: its filesystem is watched by the free-space
    /// floor for every workspace launch (RT-AG-09).
    pub audit_dir: PathBuf,
    /// Live sessions.
    pub sessions: Arc<Sessions>,
    /// The audit log.
    pub audit: Arc<dyn AuditSink>,
    /// Scan bounds.
    pub limits: ScanLimits,
    /// The free-space floor (`DiskFloor::default()` unless configured).
    pub disk_floor: DiskFloor,
    /// Starts each proxy-mode session's egress listener ([`crate::session::lookup::SharedEgress`]
    /// in production; tests pass fakes through the same field).
    pub egress: Arc<dyn EgressStarter>,
    /// The live sessions' secrets, for the audit and operational logs' redactors: a session's
    /// forms are registered as soon as its egress has loaded them.
    pub redactors: Arc<Redactors>,
    /// The operational log: an audit entry that cannot be written while the launcher acts
    /// anyway (a kill, a retried stop) gets an error line here.
    pub oplog: Oplog,
    /// This installation's id (`daemon::install`): the label of every container this launcher
    /// creates, and the only one its orphan sweeps remove.
    pub installation: Installation,
    /// What `images.lock` names, the same value the session registry takes its default images
    /// from: an image whose digest is in it must carry this `sallyd`'s contract number; any other
    /// that a manifest names may have none, but no other number.
    pub bundled: Bundled,
    /// The daemon's crash reporter: a failed launch's cleanup retried in its own task, and the
    /// stop of a container whose handle was dropped (task `sandbox.stop`), report a panic
    /// there, which stops the daemon. Not a session's: a refused session has no reporter left.
    pub crash: CrashReporter,
    /// The pauses of a failed launch's cleanup retries, and of the stops that retry until
    /// confirmed (their last pause repeating): `sallyd` passes [`CleanupSchedule::PRODUCTION`].
    pub cleanup: CleanupSchedule,
    /// Runs every launch task: `sallyd` passes [`TokioSpawner`]; tests pass one that can end
    /// a launch task at a chosen step, around the same body.
    pub spawner: Arc<dyn LaunchSpawner>,
    /// Where a stop that did not wait for its entries says so for the next start.
    pub notes: Arc<Notes>,
    /// Where every launch reads what the host does with core dumps (RT-FS-27): `sallyd` passes
    /// [`crate::daemon::startup::CORE_PATTERN`], tests a file of their own, since only root sets
    /// the host's.
    pub core_pattern: PathBuf,
    /// How a launch of an engine on the graphics card finds it: `sallyd` passes
    /// [`super::card::find_card`], tests an answer of their own, since few hosts have a card.
    pub find_card: FindCard,
    /// How long each of such a launch's two looks at the driver's files may take: `sallyd` passes
    /// [`super::card::LOOK_LIMIT`], tests a shorter one.
    pub look_limit: Duration,
}

/// Launches and tears down sandboxes for one `sallyd`. Shared as `Arc<Launcher>`.
pub struct Launcher {
    pub(super) podman: Podman,
    runtime: CheckedRuntime,
    pub(super) storage: StorageCheck,
    ids: UserIds,
    xdg_runtime_dir: PathBuf,
    audit_dir: PathBuf,
    sessions: Arc<Sessions>,
    audit: Arc<dyn AuditSink>,
    limits: ScanLimits,
    pub(super) disk_floor: DiskFloor,
    egress: Arc<dyn EgressStarter>,
    redactors: Arc<Redactors>,
    oplog: Oplog,
    pub(super) installation: Installation,
    pub(super) bundled: Bundled,
    crash: CrashReporter,
    cleanup: CleanupSchedule,
    spawner: Arc<dyn LaunchSpawner>,
    core_pattern: PathBuf,
    find_card: FindCard,
    /// The looks at the graphics driver's files, one at a time and each within its limit.
    looks: Looks,
    /// By role and id (every role's container has its session's id), the containers
    /// this launcher is removing and has not confirmed gone: a failed launch's probe or
    /// container (in before the first cleanup try, out once both are confirmed gone, never at
    /// the cleanup's cap), and a started container nobody holds (a dropped handle, a launch
    /// result nobody received: in before its stop, out once it is confirmed gone). Shutdown
    /// reads it ([`Self::unconfirmed_containers`]) and waits for none.
    unfinished: Unconfirmed,
    /// By session id, the model leases of failed inference launches whose cleanup gave up with a
    /// container maybe left: kept until the session's stop has confirmed it gone
    /// ([`Self::take_over`]), so the library refuses to remove those models.
    kept_leases: Mutex<BTreeMap<String, ModelLease>>,
    /// The writer of each session's ending entries ([`Self::ending`]).
    endings: Endings,
    /// One stage walk at a time across all sessions, so a sandbox with a huge or deep tree
    /// cannot multiply `sallyd`'s open fds or blocking threads (6c-1 review M2/M3).
    pub(super) walks: Arc<tokio::sync::Semaphore>,
}

impl std::fmt::Debug for Launcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Launcher")
            .field("podman", &self.podman)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

/// How far a failed launch got, so cleanup removes exactly what it made.
#[derive(Debug, Default)]
struct Progress {
    /// The directories this launch may create: cleanup refuses to remove any other.
    owned: Vec<PathBuf>,
    /// Directories this launch created (and only those).
    dirs: Vec<PathBuf>,
    /// The mount-link probe's name, recorded before its `create` and cleared once it is
    /// confirmed gone, so a failed launch removes it too.
    probe: Option<String>,
    container: Option<String>,
    /// A workspace's free-space floor, from just before its container starts: it watches while
    /// this progress is held, so through a failed launch's cleanup until the container is gone,
    /// and moves into the handle's watchdog when the launch succeeds.
    floor: Option<Floor>,
    /// The launch's claim was freed: a cleanup run again from its start (handed off by the
    /// launch guard) never frees it a second time, which for a harness or an instance could
    /// free a newer one's claim of the same session.
    unclaimed: bool,
    /// An inference launch's model lease: held while this progress is, so through a failed
    /// launch's cleanup until it ends, and moved into the handle when the launch succeeds.
    lease: Option<ModelLease>,
    /// An inference or a harness launch's work, counted while this progress is held: a failed
    /// launch's cleanup is work until its last entry is written.
    work: Option<RoleWork>,
}

impl Launcher {
    /// A launcher.
    #[must_use]
    pub fn new(p: LauncherParts) -> Arc<Self> {
        Arc::new(Self {
            podman: p.podman,
            runtime: p.runtime,
            storage: p.storage,
            ids: p.ids,
            xdg_runtime_dir: p.xdg_runtime_dir,
            audit_dir: p.audit_dir,
            sessions: p.sessions,
            audit: p.audit,
            limits: p.limits,
            disk_floor: p.disk_floor,
            egress: p.egress,
            redactors: p.redactors,
            endings: Endings::with(p.notes, p.oplog.clone()),
            oplog: p.oplog,
            installation: p.installation,
            bundled: p.bundled,
            crash: p.crash,
            cleanup: p.cleanup,
            spawner: p.spawner,
            core_pattern: p.core_pattern,
            find_card: p.find_card,
            looks: Looks::within(p.look_limit),
            unfinished: Unconfirmed::default(),
            kept_leases: Mutex::new(BTreeMap::new()),
            walks: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }

    /// The ids whose containers this launcher is removing and has not confirmed gone now: a
    /// failed launch's cleanup still retrying or abandoned at its cap, and the stop of a
    /// started container nobody holds. Sorted. Shutdown reports these as not stopped cleanly,
    /// without waiting for any (THREAT_MODEL #239 row; RT-AG-08b).
    #[must_use]
    pub fn unconfirmed_containers(&self) -> Vec<String> {
        self.unfinished.ids()
    }

    /// Whether a session with a model may start now, before anything of it exists: not when its
    /// containers' memory limits, `workspace`, `engine` and the harness's own, are together over the
    /// share of a host with `host` bytes, and not while too many threads are left behind
    /// (RT-NET-15). Its instance's claim looks at those again. A refusal is the caller's to audit.
    ///
    /// # Errors
    /// [`ModelRefusal`].
    pub(crate) fn admits_model(
        &self,
        workspace: u64,
        engine: u64,
        host: u64,
    ) -> Result<(), ModelRefusal> {
        self.sessions.admits_model(workspace, engine, host)
    }

    /// How many threads of ended sessions wait for the kernel now: those of a `net.sock` and of an
    /// `infer.sock` (RT-NET-15), and the readers of their floors. Shutdown says it, and waits for
    /// none. After a second signal, those of sessions still being stopped are not counted.
    #[must_use]
    pub fn threads_left(&self) -> usize {
        self.sessions.threads_left()
    }

    /// Whether a look at the graphics driver's files has not ended: once no launch is left, one
    /// that has outlasted its limit; after a second signal it may be one still within it. Shutdown
    /// says it, and does not wait for it.
    #[must_use]
    pub fn card_look_hangs(&self) -> bool {
        self.looks.hangs()
    }

    /// The launcher begins removing `role`'s container of `id` (a failed launch's cleanup, or
    /// the stop of one nobody holds): it may be left behind. Idempotent.
    fn cleanup_begins(&self, role: Role, id: &str) {
        self.unfinished.begin(role, id);
    }

    /// Keeps the model lease of session `id`'s abandoned instance: its container may be left. One
    /// for each id: the session's claim stays, so no second instance of it is launched.
    fn keep_lease(&self, id: &str, lease: Option<ModelLease>) {
        if let Some(l) = lease {
            lock(&self.kept_leases).insert(id.to_owned(), l);
        }
    }

    /// Drops the lease [`Self::keep_lease`] kept for `id`.
    fn drop_kept_lease(&self, id: &str) {
        lock(&self.kept_leases).remove(id);
    }

    /// `role`'s container of `id` (and a failed launch's probe) is confirmed gone.
    fn cleanup_confirmed(&self, role: Role, id: &str) {
        self.unfinished.confirm(role, id);
    }

    /// A caller's handle of `role`'s container of `id` was dropped without a confirmed stop
    /// (RT-AG-08b): one oplog line, and, while the container `may_exist` (not removed by an
    /// earlier stop), the id joins the unconfirmed containers before the launcher's stop is
    /// spawned.
    fn dropped(&self, role: Role, id: &str, container: &str, may_exist: bool) {
        self.oplog.warn(
            "sandbox",
            "a container's handle was dropped without a stop; the launcher stops it",
            &[
                ("role", role.as_str()),
                ("id", id),
                ("container", container),
            ],
        );
        if may_exist {
            self.cleanup_begins(role, id);
        }
    }

    /// A handle of `role`'s container of `id` was dropped with no stop to come: no runtime to
    /// spawn one on, or the launcher's own stop cut short (a runtime shutting down). One oplog
    /// error line, [`parts::left_line`] (the next start's sweep, for every role's container);
    /// while the container `may_exist`, the id stays among the
    /// unconfirmed containers.
    fn left_running(&self, role: Role, id: &str, container: &str, may_exist: bool) {
        let fields = [
            ("role", role.as_str()),
            ("id", id),
            ("container", container),
        ];
        if may_exist {
            self.oplog.error("sandbox", parts::left_line(role), &fields);
            self.cleanup_begins(role, id);
        } else {
            // An earlier stop removed it: only its entry or directories were left to do.
            self.oplog.warn(
                "sandbox",
                "a removed container's stop left unfinished (entry or directories)",
                &fields,
            );
        }
    }

    /// The pause after failed round `round` of a stop that retries until its container is
    /// confirmed gone: the launcher's cleanup schedule, its last pause repeating (RT-AUD-03).
    #[must_use]
    pub(crate) fn stop_pause(&self, round: u32) -> Duration {
        self.cleanup.stop_pause(round)
    }
}

/// Whether an append left its entry in the log: also when the entry that says how late it is was
/// refused.
pub(crate) fn in_the_log(appended: &Result<(), AuditError>) -> bool {
    matches!(appended, Ok(()) | Err(AuditError::LateUnsaid { .. }))
}

/// What the session's writer gave for an append, as the launcher's own error.
fn written(got: Result<Result<(), AuditError>, String>) -> Result<(), LaunchError> {
    let appended = got.map_err(LaunchError::Internal)?;
    if in_the_log(&appended) {
        return Ok(());
    }
    appended.map_err(LaunchError::Audit)
}

/// An entry of a session's end that the launcher handed over ([`Launcher::entrust`]).
pub(super) struct Handed(Handing<Result<(), AuditError>>);

impl Handed {
    /// Where the entry is from now on.
    pub(super) fn stand(&self) -> Stand {
        Stand::Handed(self.0.entry())
    }

    /// Waits until it is written, however long that takes: for whoever holds up no stop.
    ///
    /// # Errors
    /// It was refused.
    pub(super) async fn ended(self) -> Result<(), LaunchError> {
        written(self.0.ended().await)
    }

    /// Waits as long as the session's limit lets a stop wait (`sandbox/limit.rs`): the stop then
    /// goes on with the entry on its way.
    ///
    /// # Errors
    /// It was refused while the stop waited.
    pub(super) async fn within(self) -> Result<Stand, LaunchError> {
        match self.0.within().await {
            Heard::Ended(got) => written(got).map(|()| Stand::Written),
            Heard::Left(entry) => Ok(Stand::Handed(entry)),
        }
    }
}

/// The two logs, for what writes of a session's end.
#[derive(Clone)]
pub(super) struct Scribe {
    pub(super) audit: Arc<dyn AuditSink>,
    pub(super) oplog: Oplog,
}

impl Scribe {
    /// [`Launcher::entrust`], and `then` hears, on the thread that wrote, whether the entry is in
    /// the log. One whose write never ran, or panicked, tells it nothing.
    pub(super) fn entrust(
        &self,
        ending: &Ending,
        id: &str,
        entry: NewEntry,
        level: AuditLevel,
        then: impl FnOnce(bool) + Send + 'static,
    ) -> Handed {
        let (sink, event) = (Arc::clone(&self.audit), entry.event().to_owned());
        let (scribe, about, id) = (self.clone(), event.clone(), id.to_owned());
        let unheard = move |got| {
            if written(got).is_err() {
                scribe.unaudited(&about, &id);
            }
        };
        let write = move |wait: &Wait| {
            let appended = sink.append(entry.waited_for(wait), level);
            then(in_the_log(&appended));
            appended
        };
        Handed(ending.entrust(&event, write, in_the_log, unheard))
    }

    /// [`Launcher::unaudited`].
    pub(super) fn unaudited(&self, event: &str, sid: &str) {
        self.oplog.error(
            "sandbox",
            "audit entry not written",
            &[("event", event), ("session", sid)],
        );
    }
}

/// What `m` guards, poisoned or not: a panic elsewhere must not hide what is left.
fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Launcher {
    /// The session's last entry, `session.closed {reason}`, written once its teardown has
    /// finished, which `done` proves (#94), and once every entry handed to the session's
    /// [`Ending`] by then has been tried, also one whose asker is gone. Then its secrets leave
    /// the logs' redactors. The registry calls it once per `Running` it received; a
    /// launch the launcher refused or stopped itself gets none. A refused append is an oplog
    /// line naming only the session and the event, and the forms are released anyway: the
    /// stop is done. RT-AUD-03 (`tests/closed.rs`).
    pub async fn close(&self, done: Confirmed, reason: StopReason) {
        let Confirmed { id, level } = done;
        self.ending(&id).ended().await;
        let entry = NewEntry::new(Actor::Sallyd, "session.closed")
            .session(&id)
            .args(json!({"reason": reason.as_str()}));
        if self.audit(entry, level).await.is_err() {
            self.unaudited("session.closed", &id);
        }
        self.release_secrets(&id).await;
    }

    /// Drops session `id`'s secrets from the logs' redactors, once its last entry is written:
    /// after `sandbox.refuse` for a refused launch (after `sandbox.cleaned` or
    /// `sandbox.cleanup_abandoned` when its cleanup was retried), after `session.closed`
    /// ([`Self::close`]) for a session. Safe to call more than once. Off the
    /// runtime: the swap waits for its turn at the audit writer, behind the writes before it.
    async fn release_secrets(&self, id: &str) {
        let redactors = Arc::clone(&self.redactors);
        let owned = id.to_owned();
        if tokio::task::spawn_blocking(move || redactors.unregister(&owned))
            .await
            .is_err()
        {
            // A panic or a runtime shutdown: the values stay redacted (fails safe).
            self.oplog.error(
                "sandbox",
                "a session's secrets release did not finish",
                &[("session", id)],
            );
        }
    }

    /// The oplog line for a session's cgroup event files that stopped being readable, which
    /// they do once the container has ended (the observer stops).
    pub(super) fn events_unreadable(&self, sid: &str, detail: &str) {
        self.oplog.info(
            "sandbox",
            "cgroup events no longer readable",
            &[("session", sid), ("detail", detail)],
        );
    }

    /// The oplog line for the pidfd waiter of an inference instance or a harness that failed: its
    /// observer then sees the container's end only when the cgroup is gone.
    pub(super) fn end_waiter_failed(&self, role: Role, id: &str, detail: &str) {
        self.oplog.error(
            "sandbox",
            "container end waiter failed",
            &[("role", role.as_str()), ("session", id), ("detail", detail)],
        );
    }

    /// The oplog line for a harness the session's watchdog could not signal; the session's stop
    /// still removes it.
    pub(super) fn harness_not_killed(&self, id: &str, detail: &str) {
        self.oplog.error(
            "sandbox",
            "harness not killed",
            &[("session", id), ("detail", detail)],
        );
    }

    /// The oplog line for an audit entry that could not be written while the launcher went on
    /// (the action is still taken: a kill, a stop retry).
    pub(super) fn unaudited(&self, event: &str, sid: &str) {
        self.scribe().unaudited(event, sid);
    }

    /// The oplog lines for what a session's proxy left behind when its stop went on: the entries
    /// that still waited for the audit log (#156), and the thread of its `net.sock`.
    pub(super) fn egress_left(&self, sid: &str, left: Left) {
        if left.entries > 0 {
            self.oplog.error(
                "sandbox",
                "egress entries still wait for the audit log",
                &[("session", sid), ("entries", &left.entries.to_string())],
            );
        }
        if left.thread {
            self.oplog.warn(
                "sandbox",
                "a stopped session's net.sock thread has not ended: it is left behind, and counted",
                &[("session", sid)],
            );
        }
    }

    /// The oplog line for the reader of a stopped session's floor that had not ended when the stop
    /// went on.
    pub(super) fn reader_left(&self, sid: &str) {
        self.oplog.warn(
            "sandbox",
            "a stopped session's reader of the free space has not ended: it is left behind, and \
             counted",
            &[("session", sid)],
        );
    }

    pub(super) async fn audit(
        &self,
        entry: NewEntry,
        level: AuditLevel,
    ) -> Result<(), LaunchError> {
        let sink = Arc::clone(&self.audit);
        tokio::task::spawn_blocking(move || sink.append(entry, level))
            .await
            .map_err(join_err)?
            .map_err(LaunchError::Audit)
    }

    /// The one writer of the entries session `id`'s end waits for (`sandbox/ending.rs`).
    pub(crate) fn ending(&self, id: &str) -> Ending {
        self.endings.of(id)
    }

    /// How many entries session `id`'s end has asked for that are not written yet. Public only
    /// for `tests/`: with one writer a held log shows the first of them alone.
    #[doc(hidden)]
    #[must_use]
    pub fn entries_waiting(&self, id: &str) -> usize {
        self.ending(id).waiting()
    }

    /// Hands an entry of session `id`'s end over to `ending`, the session's writer, before this
    /// returns: it is written after those handed over before it, whether or not anybody waits. A
    /// caller that waits tells of a refused append itself; for one that is gone, the `unaudited`
    /// line is written here.
    pub(super) fn entrust(
        &self,
        ending: &Ending,
        id: &str,
        entry: NewEntry,
        level: AuditLevel,
    ) -> Handed {
        self.scribe().entrust(ending, id, entry, level, |_| ())
    }

    /// What writes of a session without the launcher.
    pub(super) fn scribe(&self) -> Scribe {
        Scribe {
            audit: Arc::clone(&self.audit),
            oplog: self.oplog.clone(),
        }
    }

    /// An entry that a stop of session `id` writes before it ends a container
    /// ([`Self::entrust`], [`Handed::within`]).
    ///
    /// # Errors
    /// The entry was refused while the stop waited: a retry writes it.
    pub(super) async fn audit_stop(
        &self,
        ending: &Ending,
        id: &str,
        entry: NewEntry,
        level: AuditLevel,
    ) -> Result<Stand, LaunchError> {
        self.entrust(ending, id, entry, level).within().await
    }

    /// Runs one launch task through the launcher's spawner: the only way a launch task starts,
    /// for every role. The task reports its result through the channel in its body. `body` is
    /// given the slot in which a watcher of the task's join puts how it ended when the join
    /// failed (its panic message, or cancelled); the slot goes into the launch's guard, so the
    /// cleanup of a lost launch can say why it was lost.
    fn spawn_launch<F>(&self, body: impl FnOnce(EndedSlot) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (tx, slot) = tokio::sync::watch::channel(None);
        let task = self.spawner.spawn(Box::pin(body(slot)));
        tokio::spawn(async move {
            if let Err(e) = task.await {
                tx.send_replace(Some(Ended::of(e)));
            }
        });
    }

    /// Launches the workspace container of a session and starts it once every check passed.
    /// The work runs in its own task: dropping the returned future does not interrupt it, and a
    /// launch that finishes after its caller went away is stopped again.
    ///
    /// # Errors
    /// [`LaunchError`]; what was created is removed and `sandbox.refuse` (or
    /// `sandbox.mount_mismatch`) is audited. The one exception is [`LaunchError::Lost`] (the
    /// launch task ended without a result): its launcher entry is written later, by the
    /// cleanup the task's launch guard hands it to, and may never be (no runtime, a refused
    /// append), so its caller writes one of its own before replying.
    pub async fn launch_workspace(
        self: &Arc<Self>,
        req: WorkspaceRequest,
    ) -> Result<Running, LaunchError> {
        let sid = req.paths.id().clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let this = Arc::clone(self);
        let crash = req.crash.clone();
        self.spawn_launch(move |slot| async move {
            let req = Request::Workspace(req);
            let result = match this.launch_role(&req, &slot, None).await {
                Ok(Launched::Workspace(w)) => {
                    let (mut r, watch) = *w;
                    let target = Target {
                        sid: r.paths.id().as_str().to_owned(),
                        container: r.container.clone(),
                        level: r.level,
                        exec_gate: Arc::clone(&r.exec_gate),
                        ending: r.ending.clone(),
                        ops: r.ops.clone(),
                    };
                    r.watchdog = Some(Watchdog::spawn(&this, target, watch, &crash));
                    Ok(r)
                }
                Ok(Launched::Role(r)) => {
                    this.stop_role_unreceived(r).await;
                    Err(this.wrong_handle(&req, &slot, None).await)
                }
                Err(e) => Err(e),
            };
            if let Err(Ok(orphan)) = tx.send(result) {
                let id = orphan.paths.id().as_str().to_owned();
                this.stop_unreceived(orphan).await;
                // Its watchdog's last entry can name what the sandbox wrote.
                this.ending(&id).ended().await;
                this.release_secrets(&id).await;
            }
        });
        // A result sent but never received is stopped by its handle's drop (RT-AG-08b); its
        // forms stay registered until `sallyd`'s process is gone (fails safe). A task that ends
        // before its handle exists hands what it made to the failed-launch cleanup through its
        // launch guard (`parts::Unwind`, RT-AG-08b): `sandbox.refuse` (`launch-lost`, with the
        // panic message when there was one), then its directories, claim and forms freed as after
        // any failed launch.
        error::received(rx, sid).await
    }

    /// The workspace's step 0 and step 1: the image, before anything is
    /// reserved or created; then the session's mounts and descriptors, reserved.
    async fn admit_workspace(&self, req: &WorkspaceRequest) -> Result<Chosen, LaunchError> {
        let image = req.image()?;
        let v = Arc::clone(&req.manifest);
        let fds = session_cost(req.manifest.manifest().network.max_connections);
        let c = blocking(move || claims(&v).map_err(LaunchError::Claims)).await?;
        self.sessions.reserve(req.paths.id().as_str(), c, fds)?;
        Ok(image)
    }

    /// Audits a refusal; returns the error to report (the original, or both when the audit
    /// entry fails too).
    async fn refused(
        &self,
        subject: &Subject,
        role: Role,
        e: LaunchError,
        level: AuditLevel,
        cleanup: String,
    ) -> LaunchError {
        self.refused_as(subject, role, e, level, None, cleanup)
            .await
    }

    /// [`Self::refused`], with `detail`: for a lost launch, the detail [`parts::lost_detail`]
    /// chose (its panic message, or a literal), shown as a panic message is. A refused append
    /// is the `unaudited` oplog line, as for every teardown entry: a lost launch's caller is
    /// gone, so that line is its only sign (RT-AG-08b).
    async fn refused_as(
        &self,
        subject: &Subject,
        role: Role,
        e: LaunchError,
        level: AuditLevel,
        detail: Option<String>,
        cleanup: String,
    ) -> LaunchError {
        let entry = parts::refusal(subject, role, &e, detail, cleanup);
        match self.audit(entry, level).await {
            Ok(()) => e,
            Err(a) => {
                self.unaudited(e.event(), subject.id().as_str());
                LaunchError::Unaudited {
                    original: Box::new(e),
                    audit: Box::new(a),
                }
            }
        }
    }

    /// Steps 2 and 3 of the workspace (module docs), after the shared re-check of podman and
    /// the runtime.
    async fn prepare_workspace(
        &self,
        req: &WorkspaceRequest,
        image: &Chosen,
        runtime: CheckedRuntime,
        progress: &mut Progress,
    ) -> Result<(Prepared, Extra), LaunchError> {
        let (scan, plan) = self.scan(req).await?;
        let image = self.image_present(image).await?;
        let built = self.dirs_and_argv(req, runtime, &scan, progress).await?;
        let (egress, trust_roots) = self.start_egress(req).await?;
        let mounts: Vec<_> = req
            .manifest
            .mounts()
            .iter()
            .map(|x| json!({"guest": x.guest, "mode": mode_str(x.mode)}))
            .collect();
        let shields: usize = scan
            .git()
            .iter()
            .map(|g| g.dirs().len() + g.files().len())
            .sum();
        let sid = req.paths.id();
        let mut launch_args = vec![
            ("image", image.as_str().into()),
            ("mounts", mounts.into()),
            ("git_shields", shields.into()),
        ];
        // At every audit level; absent when the session loaded none (RT-SEC-16).
        launch_args.extend(trust_roots.map(|roots| ("trust_roots", roots)));
        let prepared = Prepared {
            subject: Subject(sid.clone()),
            level: req.manifest.manifest().audit.level,
            name: format!("sp-ws-{}", sid.as_str()),
            launch_args,
            image,
            built,
            recheck: Recheck::Scan(scan, Arc::clone(&req.manifest)),
            floor: Some((plan, req.crash.clone())),
        };
        let extra = Extra::Workspace {
            egress: egress.map(Box::new),
            paths: req.paths.clone(),
        };
        Ok((prepared, extra))
    }

    /// Step 3a: the session's egress listener on `net.sock`, for `network.mode: proxy` only. A
    /// session with secret grants first gets its session CA and the two CA files (off the
    /// runtime: the trust roots are read from disk), before the container exists. With the
    /// listener comes what the launch entry records of the trust roots the session loaded, if any
    /// ([`SessionEgress::trust_roots`]).
    async fn start_egress(
        &self,
        req: &WorkspaceRequest,
    ) -> Result<(Option<EgressHandle>, Option<serde_json::Value>), LaunchError> {
        if req.manifest.manifest().network.mode != NetworkMode::Proxy {
            return Ok((None, None));
        }
        let dir = req.paths.workspace_sockets();
        let sock = dir.join(NET_SOCK);
        let s = SessionEgress::from_manifest(
            &req.manifest,
            req.paths.id().as_str(),
            Arc::clone(&self.audit),
            req.crash.clone(),
            Clients {
                sessions: Arc::clone(&self.sessions),
                uid: self.ids.uid,
                oplog: self.oplog.clone(),
            },
        );
        let egress = Arc::clone(&self.egress);
        let (redactors, id) = (
            Arc::clone(&self.redactors),
            req.paths.id().as_str().to_owned(),
        );
        // The forms are registered in the same closure that loaded them: no await point between,
        // and before `net.sock` is bound or the container exists. The session's
        // egress entries are redacted with its own forms too, so one that lands after the
        // release is still redacted (RT-SEC-07, post-release clause).
        let s = blocking(move || {
            let mut s = egress.prepare(&dir, s).map_err(LaunchError::Egress)?;
            if let Some(i) = &s.interception {
                let redaction = Arc::clone(i.credentials().redaction());
                redactors.register(&id, Arc::clone(redaction.forms()));
                s.audit = Arc::new(SessionRedacted::over(s.audit, redaction));
            }
            Ok(s)
        })
        .await?;
        let trust_roots = s.trust_roots();
        self.egress
            .start(&sock, s)
            .map(|handle| (Some(handle), trust_roots))
            .map_err(|e| LaunchError::Egress(EgressError::Listener(e)))
    }

    /// Step 2, after the shared re-check of podman and the runtime: the launch scan, then the
    /// free-space check of every filesystem the sandbox could write to and of the audit log's
    /// (`disk.rs`).
    async fn scan(&self, req: &WorkspaceRequest) -> Result<(LaunchScan, WatchPlan), LaunchError> {
        let (limits, floor) = (self.limits, self.disk_floor);
        let (v, paths) = (Arc::clone(&req.manifest), req.paths.clone());
        let audit_dir = self.audit_dir.clone();
        blocking(move || {
            let scan = scan_mounts(&v, &limits)?;
            let plan = watch_plan(&v, &paths, &scan, &floor, &audit_dir)?;
            Ok((scan, plan))
        })
        .await
    }

    /// Step 3. Records in `progress` which directories were created, so a failure removes
    /// them and never a stopped session's kept data.
    async fn dirs_and_argv(
        &self,
        req: &WorkspaceRequest,
        runtime: CheckedRuntime,
        scan: &LaunchScan,
        progress: &mut Progress,
    ) -> Result<Built, LaunchError> {
        let staged = staged_indices(&req.manifest);
        let overlays = scan.git().iter().map(|g| g.dirs().len()).sum();
        let (paths, xdg) = (req.paths.clone(), self.xdg_runtime_dir.clone());
        let dirs = recorded(progress, move |made| {
            SessionDirs::create_recorded(&paths, &xdg, &staged, overlays, made)
        })
        .await?;
        let common = self.common_args(runtime, dirs.profiles().to_owned());
        Ok(workspace_build(
            &common,
            &req.paths,
            &req.manifest,
            scan,
            req.default_image.as_ref(),
        )?)
    }
}

/// Runs `make`, which creates a session's directories, off the async runtime. Every directory
/// it made is then `progress`'s to remove, also when it failed or panicked on the way
/// (RT-AG-08b: a failed launch leaves nothing behind).
async fn recorded<T: Send + 'static>(
    progress: &mut Progress,
    make: impl FnOnce(&MadeDirs) -> Result<T, DirError> + Send + 'static,
) -> Result<T, LaunchError> {
    let made = MadeDirs::default();
    let record = made.clone();
    let done = blocking(move || Ok(make(&record)?)).await;
    progress.dirs = made.list();
    done
}

#[cfg(test)]
mod tests;
