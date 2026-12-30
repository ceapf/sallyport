//! The one start path of every role (#123): each role's launch prepares a
//! [`Prepared`] value, and this file takes it from the `sandbox.launch` entry to a running
//! container:
//!
//! 1. audit `sandbox.launch` (SI-4: before anything is visible);
//! 2. the mount-link probe (RT-FS-02, `sandbox/mount_probe.rs`): a container of the same
//!    image from the checked probe argv (no bind, overlay or GPU device; its name recorded
//!    first), `create` and `init`, its pid and image id read, every mount destination of the
//!    launch walked inside its root filesystem with no link allowed, then removed and confirmed
//!    gone whatever the walk found. Any failure refuses the launch;
//! 3. `podman create` (the container name is recorded first, so a failed launch removes it even
//!    when `create` printed no id), and its image id compared with the probe's;
//! 4. re-check every pin on the host (RT-FS-26), and for an engine on the graphics card its device;
//! 5. `podman init` with Sallyport's empty mounts file ([`Podman::spec_args`]): the runtime builds
//!    the mounts but runs nothing;
//! 6. compare every bind pin inside the container's mount namespace (RT-FS-26), and for an engine
//!    on the card its device and its driver's files, each file hashed again (`sandbox/card.rs`);
//! 7. the OCI config verifier (Task 14, RT-SUP-04), last before start, so the config read is the
//!    one started;
//! 8. for a workspace, its free-space floor starts (RT-AG-09, `sandbox/floor.rs`); `podman start`
//!    with the empty mounts file, then confirm after a short grace that the container runs as the
//!    pid that was checked.
//!
//! `create`, `init`, `start`, [`Podman::spec_args`] and [`Launcher::verify_config`] are called
//! from here only, and every podman command runs through hermetic podman (its private `HOME`),
//! so no role can launch without the private `HOME`, the empty mounts file, the probe or the
//! verifier.
//!
//! [`Podman::spec_args`]: crate::sandbox::Podman::spec_args

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustix::fd::OwnedFd;
use sally_core::manifest::{AuditLevel, ValidatedManifest};
use serde_json::Value;

use super::error::{naming_the_card, running_as};
use super::parts::{
    CleanupTries, Ended, EndedSlot, HandOff, HostPin, Made, OnDrop, Owner, Subject, Unwind,
    Unwound, containers_gone, free_claim_once, lost_detail, made_name, on_drop,
};
use super::{
    HarnessRequest, InferenceRequest, LaunchError, Launcher, Progress, Running, START_GRACE,
    Stopper, WorkspaceRequest, blocking,
};
use crate::daemon::crash::CrashReporter;
use crate::daemon::startup::check_core_pattern;
use crate::egress::net::EgressHandle;
use crate::egress::thread::Kept;
use crate::llm::engine::Loss;
use crate::sandbox::card::Card;
use crate::sandbox::cgroup::cgroup_root;
use crate::sandbox::commands::container_id;
use crate::sandbox::ending::{Ending, Stand};
use crate::sandbox::engine::barred_files;
use crate::sandbox::floor_threads::{Floor, Floored};
use crate::sandbox::freezer::Freezer;
use crate::sandbox::harness_exit::{HarnessEnd, HarnessInit};
use crate::sandbox::harness_observer::HarnessObserver;
use crate::sandbox::harness_output::OutputLink;
use crate::sandbox::images::Chosen;
use crate::sandbox::images::PresentImage;
use crate::sandbox::infer_thread::{self, Way};
use crate::sandbox::inside::{Expect, check_in_container};
use crate::sandbox::mount_probe::{
    IMAGE_FORMAT, PID_IMAGE_FORMAT, WalkError, parse_image, parse_pid_image, walk_in,
};
use crate::sandbox::observer::{Eye, InstanceObserver, Observer, open_pidfd};
use crate::sandbox::oci::intent::Built;
use crate::sandbox::oci::mounts::destinations;
use crate::sandbox::overlap::RoleWork;
use crate::sandbox::scan::LaunchScan;
use crate::sandbox::types::{CheckedRuntime, CommonArgs, ModelLease, Role, SessionPaths};
use crate::sandbox::watchdog::{Observed, Watch, WatchPlan};
use crate::tools::ops::Ops;

/// What a launch pinned: re-checked on the host after `podman create`, and every bind pin
/// compared inside the container after `init`. One list serves both, so no pin can be left out
/// of either, for every role (RT-FS-26: a pin swapped between launch and run).
pub(super) enum Recheck {
    /// The workspace's launch scan (mount roots, `.git` shields and their parents).
    Scan(LaunchScan, Arc<ValidatedManifest>),
    /// The objects a harness or inference launch binds (its socket directory, the model blob).
    Pins(Vec<HostPin>),
    /// The model blob of an engine on the graphics card, and that card. Its device and its driver's
    /// files are no pins: the card compares them itself, with its own refusals.
    Card(HostPin, Box<Card>),
}

impl Recheck {
    /// Every bind pin, as the container must show it after `init`.
    fn expect(&self) -> Vec<Expect> {
        match self {
            Self::Scan(scan, _) => scan.bind_expects(),
            Self::Pins(pins) => pins.iter().map(HostPin::expect).collect(),
            Self::Card(model, _) => vec![model.expect()],
        }
    }

    /// Step 4, blocking: everything pinned is on the host as it was, the card's device too.
    fn on_the_host(&self) -> Result<(), LaunchError> {
        match self {
            Self::Scan(scan, v) => Ok(scan.recheck_host(v)?),
            Self::Pins(pins) => Ok(pins.iter().try_for_each(HostPin::recheck)?),
            Self::Card(model, card) => {
                model.recheck()?;
                Ok(card.recheck_host()?)
            }
        }
    }

    /// Step 6, blocking: the card's device and its driver's files are, in the container whose
    /// `/proc/<pid>` is `init_dir`, the ones that were found, each file with the same content.
    /// Nothing to do without a card.
    fn card_inside(&self, init_dir: &OwnedFd) -> Result<(), LaunchError> {
        match self {
            Self::Scan(..) | Self::Pins(_) => Ok(()),
            Self::Card(_, card) => Ok(card.check_in_container(init_dir)?),
        }
    }
}

/// One role's launch, ready to start.
pub(super) struct Prepared {
    /// Who it is for.
    pub(super) subject: Subject,
    /// The audit level of its entries.
    pub(super) level: AuditLevel,
    /// The container name.
    pub(super) name: String,
    /// The image, as found in local storage; must be the argv's.
    pub(super) image: PresentImage,
    /// The checked argv and its intent.
    pub(super) built: Built,
    /// What the host re-checks after `create`, and the container shows after `init`.
    pub(super) recheck: Recheck,
    /// The role's own args of `sandbox.launch` (the role is added).
    pub(super) launch_args: Vec<(&'static str, Value)>,
    /// What a workspace's free-space floor watches, and who hears of a panic in it.
    pub(super) floor: Option<(WatchPlan, CrashReporter)>,
}

/// A container's init as its observer waits on it: a pidfd, opened before the mount check.
pub(super) enum Init {
    /// The workspace's: its session's supervisor watches the init's `/proc` directory.
    Workspace,
    Inference(rustix::fd::OwnedFd),
    /// Also held with the session's harness claim, for whoever ends the harness without podman.
    Harness(Arc<HarnessInit>),
}

/// A started container.
pub(super) struct Started {
    /// Podman's container id.
    pub(super) container: String,
    /// The container init's host pid.
    pub(super) init_pid: u32,
    /// Its `/proc/<pid>` directory, opened before the mount check, which reads through it.
    pub(super) init_dir: rustix::fd::OwnedFd,
    /// The cgroup event files, opened at launch: the workspace's watchdog reads them, or the
    /// container's observer.
    pub(super) observed: Observed,
    /// What the observer waits on.
    pub(super) init: Init,
    /// Just before its `podman init`, from which conmon counts its `--timeout`.
    pub(super) init_at: tokio::time::Instant,
}

/// A started harness or inference container. Only [`Launcher::launch_harness`] and
/// [`Launcher::launch_inference`] make one. [`Launcher::stop_role`] ends it; a handle dropped
/// without a confirmed stop hands its container to the launcher, which stops it in the
/// background until it is confirmed gone, holding its claim meanwhile (RT-AG-08b).
#[derive(Debug)]
#[must_use = "dropping it stops the container in the background; call Launcher::stop_role to \
              know when it is gone"]
pub struct RoleRunning {
    pub(super) container: String,
    pub(super) name: String,
    pub(super) role: Role,
    pub(super) subject: Subject,
    pub(super) level: AuditLevel,
    /// An inference instance's model, kept in use until the container is confirmed gone: the
    /// library refuses to remove it meanwhile. A harness has none.
    pub(super) lease: Option<ModelLease>,
    /// Its cgroup observer, which writes an instance's engine's end and tells of a harness's.
    pub(super) observer: Arc<Observer>,
    /// An inference instance's thread, which alone connects to its socket, until the container is
    /// confirmed gone. A harness has none.
    pub(super) way: Option<Way>,
    pub(super) init_pid: u32,
    /// Its stop's `sandbox.stop` entry: a retry does not write another.
    pub(super) stop_audited: Stand,
    /// Its session's writer of the entries the session's end waits for, held so that its limit
    /// lasts.
    pub(super) ending: Ending,
    /// A stop confirmed the container gone and freed the claim: a retry touches neither (a new
    /// harness or instance of the session may hold both by then).
    pub(super) removed: bool,
    /// Who stops it ([`Owner`]): what a drop does.
    pub(super) owner: Owner,
    /// The launcher that stops it when it is dropped.
    pub(super) launcher: Stopper,
    /// The work on the role, counted while this handle exists: its session's stop waits for the
    /// handle's end, so for its last entry. The last field: fields drop in order, so the work ends
    /// after the observer was told to end (an entry it has handed over is still written, and
    /// `session.closed` waits for it: `sandbox/ending.rs`).
    pub(super) work: Option<RoleWork>,
}

impl Drop for RoleRunning {
    /// RT-AG-08b: a caller's handle dropped without a
    /// confirmed stop (a launch result nobody received, a lost owner) is handed whole to a
    /// launcher task that stops it until confirmed gone; a launcher's stop that is itself
    /// dropped is reported, never spawned again.
    fn drop(&mut self) {
        let runtime = tokio::runtime::Handle::try_current().is_ok();
        let (role, id) = (self.role, self.subject.id().as_str().to_owned());
        // A container an earlier stop removed is not recorded as unconfirmed: its stop only
        // has an entry left.
        let may_exist = !self.removed;
        let launcher = Arc::clone(&self.launcher.0);
        match on_drop(self.owner, runtime) {
            OnDrop::Nothing => {}
            OnDrop::Stop => {
                let handle = self.hand_over();
                launcher.dropped(role, &id, &handle.name, may_exist);
                let stopper = Arc::clone(&launcher);
                launcher.crash.spawn("sandbox.stop", async move {
                    stopper.stop_role_unreceived(handle).await;
                });
            }
            OnDrop::Report => launcher.left_running(role, &id, &self.name, may_exist),
        }
    }
}

impl RoleRunning {
    /// Everything of this handle, moved into a new one the launcher owns; this one is ended
    /// (documentation only: it is being dropped).
    fn hand_over(&mut self) -> Self {
        self.owner = Owner::Ended;
        Self {
            container: std::mem::take(&mut self.container),
            name: std::mem::take(&mut self.name),
            role: self.role,
            subject: self.subject.clone(),
            level: self.level,
            lease: self.lease.take(),
            work: self.work.take(),
            observer: Arc::clone(&self.observer),
            way: self.way.take(),
            init_pid: self.init_pid,
            stop_audited: self.stop_audited.clone(),
            ending: self.ending.clone(),
            removed: self.removed,
            owner: Owner::Launcher,
            launcher: Stopper(Arc::clone(&self.launcher.0)),
        }
    }
}

impl RoleRunning {
    /// Podman's container id (64 hex digits).
    #[must_use]
    pub fn container(&self) -> &str {
        &self.container
    }

    /// The container name: `sp-h-<session id>` or `sp-infer-<session id>`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The role.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    /// The session id.
    #[must_use]
    pub fn id(&self) -> &str {
        self.subject.id().as_str()
    }

    /// The container init's host pid.
    #[must_use]
    pub fn init_pid(&self) -> u32 {
        self.init_pid
    }

    /// The container's session is ending: the engine's end is written now (`infer.unload`), or
    /// the harness's (`harness.exit`), unless one was; `stopped` for one that still ran. A refused
    /// entry is an oplog line, and [`Launcher::stop_role`] writes it.
    pub(crate) async fn ending(&self) {
        // `stopping` logs a refused entry.
        let _ = self.observer.stopping().await;
    }

    /// How the harness ended, after [`ending`](Self::ending). An instance is none.
    pub(crate) async fn harness_end(&self) -> Option<HarnessEnd> {
        match &*self.observer {
            Observer::Instance(_) => None,
            Observer::Harness(o) => o.told().await,
        }
    }

    /// As [`ending`](Self::ending), for an instance whose session ends since its engine was lost:
    /// the entry has the loss's reason, unless the engine ended by itself. A harness has no loss.
    pub(crate) async fn engine_lost(&self, loss: Loss) {
        match &*self.observer {
            Observer::Instance(o) => {
                let _ = o.lost(loss).await;
            }
            Observer::Harness(_) => {}
        }
    }

    /// Resolves once the container has ended by itself: an instance's engine, its `infer.unload`
    /// handed over, written or not, or a harness, which never does when `sallyd` ended it.
    pub(crate) async fn over(&self) {
        match &*self.observer {
            Observer::Instance(o) => o.over().await,
            Observer::Harness(o) => o.ended_by_itself().await,
        }
    }

    /// Ends the handle of a container confirmed gone whose last entries could not be written:
    /// its drop stops nothing, so no stop writes a late entry of it. A `sandbox.stop` never
    /// written is an oplog line here; each refused `infer.unload` or `harness.exit` was one when it
    /// was refused. A handle whose container may be there is dropped as any other.
    pub(crate) fn give_up_entries(mut self) {
        if !self.removed {
            return;
        }
        if self.stop_audited.is_due() {
            let launcher = &self.launcher.0;
            launcher.unaudited("sandbox.stop", self.subject.id().as_str());
        }
        self.owner = Owner::Ended;
    }
}

/// A launch of any role (an enum over the roles, not a trait).
pub(super) enum Request {
    Workspace(WorkspaceRequest),
    Harness(HarnessRequest),
    Inference(InferenceRequest),
}

/// What a role's preparation hands on to its handle.
pub(super) enum Extra {
    /// The workspace's egress listener, and its session's directories.
    Workspace {
        egress: Option<Box<EgressHandle>>,
        paths: SessionPaths,
    },
    /// A harness, with the reader of its output, or an inference instance: neither has directories
    /// of its own.
    Role(Option<Arc<OutputLink>>),
}

/// A launched container's handle.
pub(super) enum Launched {
    Workspace(Box<(Running, Watch)>),
    Role(RoleRunning),
}

impl Launched {
    /// A role's handle given the model lease its launch held (`None` for a harness) and its share
    /// of the launch's work. A workspace holds neither.
    fn holding(self, lease: Option<ModelLease>, work: Option<RoleWork>) -> Self {
        match self {
            Self::Role(mut r) => {
                r.lease = lease;
                r.work = work;
                Self::Role(r)
            }
            w @ Self::Workspace(_) => w,
        }
    }
}

/// What a failed launch holds until its cleanup ends (its claim; a workspace's forms too), and
/// how its entries name it: owned, so a cleanup retried in its own task outlives the request.
#[derive(Debug, Clone)]
pub(super) struct Held {
    /// Who the launch was for.
    pub(super) subject: Subject,
    /// Its role.
    pub(super) role: Role,
    /// Its session's audit level.
    pub(super) level: AuditLevel,
    /// How its launch task ended, once the watcher of its join has read it: a lost launch's
    /// refusal shows it.
    pub(super) ended: EndedSlot,
}

impl Request {
    fn held(&self, ended: &EndedSlot) -> Held {
        Held {
            subject: self.subject(),
            role: self.role(),
            level: self.level(),
            ended: ended.clone(),
        }
    }

    fn subject(&self) -> Subject {
        match self {
            Self::Workspace(r) => Subject(r.paths.id().clone()),
            Self::Harness(r) => Subject(r.paths.id().clone()),
            Self::Inference(r) => Subject(r.paths.id().clone()),
        }
    }

    fn role(&self) -> Role {
        match self {
            Self::Workspace(_) => Role::Workspace,
            Self::Harness(_) => Role::Harness,
            Self::Inference(_) => Role::Inference,
        }
    }

    fn level(&self) -> AuditLevel {
        match self {
            Self::Workspace(r) => r.manifest.manifest().audit.level,
            Self::Harness(r) => r.manifest.manifest().audit.level,
            Self::Inference(r) => r.level,
        }
    }

    /// The only directories a failed launch may remove: what it can have created.
    fn owned(&self) -> Vec<PathBuf> {
        match self {
            Self::Workspace(r) => r.paths.created_dirs(),
            // The session's directories are the workspace's: never removed here.
            Self::Harness(_) | Self::Inference(_) => Vec::new(),
        }
    }
}

/// The container `p` names, for an oplog line.
fn named(p: &Progress) -> &str {
    made_name(p.container.as_deref(), p.probe.as_deref())
}

/// A launch task that ended before its handle exists (RT-AG-08b): its guard hands the launch
/// here, and the failed-launch cleanup runs in a task of its own on the daemon's crash reporter,
/// with [`LaunchError::Lost`] as its error (the refusal's reason, `launch-lost`) and how the
/// task ended as the refusal's detail.
impl HandOff for Launcher {
    type Key = Held;
    type Progress = Progress;

    fn begins(&self, held: &Held, made: &Progress, how: Unwound) {
        let text = match how {
            Unwound::Panicked => {
                "a launch task panicked before its handle was built; the launcher cleans up"
            }
            Unwound::Dropped => {
                "a launch task was dropped before its handle was built; the launcher cleans up"
            }
        };
        let id = held.subject.id().as_str();
        self.oplog.error(
            "sandbox",
            text,
            &[
                ("role", held.role.as_str()),
                ("id", id),
                ("container", named(made)),
            ],
        );
        // Only while a container may exist: a run that already removed both leaves the role's
        // unconfirmed id (which a newer harness of the session may share) alone.
        if !containers_gone(made.probe.as_deref(), made.container.as_deref()) {
            self.cleanup_begins(held.role, id);
        }
    }

    fn hand_off(this: &Arc<Self>, held: Held, made: Progress, how: Unwound) {
        let launcher = Arc::clone(this);
        let e = LaunchError::Lost(held.subject.id().clone());
        let guard = Unwind::for_cleanup(Arc::clone(this), held, made);
        this.crash.spawn("sandbox.cleanup", async move {
            launcher.failed(guard, e, "", Some(how)).await;
        });
    }

    fn left(&self, held: &Held, made: &Progress) {
        let id = held.subject.id().as_str();
        if !containers_gone(made.probe.as_deref(), made.container.as_deref()) {
            self.left_running(held.role, id, named(made), true);
            return;
        }
        // Its containers were removed: only the cleanup's entry or directories were left.
        self.oplog.warn(
            "sandbox",
            "a failed launch's cleanup was cut short after its containers were removed \
             (entry or directories left)",
            &[
                ("role", held.role.as_str()),
                ("id", id),
                ("container", named(made)),
            ],
        );
    }
}

impl Launcher {
    /// Runs `req` in its own task: dropping the returned future does not interrupt it, and a
    /// launch that finishes after its caller went away is stopped again. `work` counts the
    /// launch; the task holds it to its end, and what the launch makes holds a clone.
    pub(super) async fn spawn_role(
        self: &Arc<Self>,
        req: Request,
        work: RoleWork,
    ) -> Result<RoleRunning, LaunchError> {
        let id = req.subject().id().clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let this = Arc::clone(self);
        self.spawn_launch(move |slot| async move {
            let result = match this.launch_role(&req, &slot, Some(&work)).await {
                Ok(Launched::Role(r)) => Ok(r),
                Ok(Launched::Workspace(w)) => {
                    let (r, _) = *w;
                    this.stop_unreceived(r).await;
                    Err(this.wrong_handle(&req, &slot, Some(work.clone())).await)
                }
                Err(e) => Err(e),
            };
            if let Err(Ok(orphan)) = tx.send(result) {
                this.stop_role_unreceived(orphan).await;
            }
        });
        // A result sent but never received is stopped by its handle's drop (RT-AG-08b). A task
        // that ends before its handle exists hands what it made to the failed-launch cleanup
        // through its launch guard ([`Unwind`]), which writes `sandbox.refuse` (`launch-lost`);
        // its caller gets `Lost`.
        super::error::received(rx, id).await
    }

    /// A launch handed back another role's handle (a bug that `prepare_and_start` already
    /// refuses before `create`): its caller has stopped that handle with the stop that retries
    /// until the container is gone. What the request itself made is then cleaned up as after
    /// any failed launch (its directories, then its claim), and the launch is refused
    /// `internal`. `work`: an instance's or a harness's, held by that cleanup too.
    pub(super) async fn wrong_handle(
        self: &Arc<Self>,
        req: &Request,
        slot: &EndedSlot,
        work: Option<RoleWork>,
    ) -> LaunchError {
        let owned = req.owned();
        let progress = Progress {
            dirs: owned.clone(),
            owned,
            work,
            ..Progress::default()
        };
        let guard = Unwind::arm(Arc::clone(self), req.held(slot), progress);
        let e = LaunchError::Internal("the launch made another role's handle".into());
        self.failed(guard, e, "stopped, ", None).await
    }

    /// The one launch path. Every `Err` it returns went through `refused()`:
    /// audited, or `Unaudited`. `slot` is where this task's end is told
    /// ([`Launcher::spawn_launch`]); the launch's guard carries it. `work`: an instance's
    /// or a harness's.
    pub(super) async fn launch_role(
        self: &Arc<Self>,
        req: &Request,
        slot: &EndedSlot,
        work: Option<&RoleWork>,
    ) -> Result<Launched, LaunchError> {
        let image = match self.admit(req).await {
            Ok(i) => i,
            Err(e) => {
                let (subject, role, level) = (req.subject(), req.role(), req.level());
                return Err(self
                    .refused(&subject, role, e, level, "nothing to clean up".into())
                    .await);
            }
        };
        // Armed with the claim held, before anything is made (RT-AG-08b): a task that ends from
        // here until the handle exists hands what it made to the cleanup.
        let progress = Progress {
            owned: req.owned(),
            work: work.cloned(),
            ..Progress::default()
        };
        let mut guard = Unwind::arm(Arc::clone(self), req.held(slot), progress);
        match self.prepare_and_start(req, &image, guard.made()).await {
            Ok(l) => {
                // No await since `finish` built the handle: its own guard holds it now.
                guard.disarm();
                Ok(l)
            }
            Err(e) => Err(self.failed(guard, e, "", None).await),
        }
    }

    /// A failed launch (or one that made another role's handle): its cleanup, then
    /// `sandbox.refuse` naming the cleanup's outcome after `stopped` (`""`, or `"stopped, "`
    /// when the caller stopped a handle first). When the cleanup removed everything the claim
    /// is freed before the entry and the forms released after it. Otherwise the rest of the
    /// cleanup goes on in its own task on the daemon's crash reporter, backed off and capped
    /// (`finish_failed`): its claim stays held while a container may exist (a workspace's
    /// session stays live; a harness keeps its session's harness claim, an instance the model
    /// slot; ARCHITECTURE §3.5, RT-AG-08b). Its id is among
    /// [`Launcher::unconfirmed_containers`] from before the first try until its probe and
    /// container are confirmed gone. `guard` stays armed until `sandbox.refuse` has returned: a
    /// task that ends before that point hands the cleanup, from its start, to a task of its own.
    /// That task's own refusal then follows this one's, so a launch lost there has two, the
    /// second `launch-lost` (the only entry that says it was lost; the cleanup run again frees
    /// nothing twice).
    ///
    /// `lost` is how the guard of a lost launch was dropped (only the hand-off passes it): after
    /// the cleanup and before the claim is freed, for at most [`ENDED_WAIT`], this run waits for
    /// the watcher of the lost
    /// task's join to say how it ended, and the refusal's detail is chosen from that
    /// ([`lost_detail`]). A watcher that says nothing in time never holds the entry.
    async fn failed(
        self: &Arc<Self>,
        mut guard: Unwind<Self>,
        e: LaunchError,
        stopped: &str,
        lost: Option<Unwound>,
    ) -> LaunchError {
        let held = guard.key().clone();
        let made = Made {
            probe: guard.made().probe.clone(),
            container: guard.made().container.clone(),
        };
        let id = held.subject.id().as_str().to_owned();
        // The role's unconfirmed id is touched only when this run has a container to remove: a
        // run handed off after an earlier one removed both leaves it to whoever holds it now (a
        // newer harness of the session may).
        let named = !containers_gone(made.probe.as_deref(), made.container.as_deref());
        if named {
            self.cleanup_begins(held.role, &id);
        }
        let cleanup = self.clean_failed(guard.made()).await;
        let p = guard.made();
        let gone = containers_gone(p.probe.as_deref(), p.container.as_deref());
        if gone {
            // No engine can hold the model any more.
            p.lease = None;
        }
        if gone && named {
            self.cleanup_confirmed(held.role, &id);
        }
        let outcome = match &cleanup {
            Ok(()) => format!("{stopped}removed"),
            Err(c) => format!("{stopped}incomplete, kept: {c}"),
        };
        Self::floor_heard(guard.made(), gone).await;
        // TODO(#576): with a log that hangs, this and the refusal hold back the cleanup's second
        // try. The container stays watched meanwhile.
        self.floor_written(&held).await;
        // The wait comes before the claim is freed, so the claim is never free for the wait's
        // length before the refusal; it is freed just before the entry, as after any failed
        // launch.
        let detail = match lost {
            Some(how) => Some(lost_detail(ended(held.ended.clone()).await, how)),
            None => None,
        };
        if free_claim_once(cleanup.is_ok(), &mut guard.made().unclaimed) {
            self.unclaim(&held);
        }
        let refused = self
            .refused_as(&held.subject, held.role, e, held.level, detail, outcome)
            .await;
        let progress = guard.disarm();
        match cleanup {
            Ok(()) => self.forget(&held).await,
            Err(first) => {
                let mut tries = CleanupTries::start(self.cleanup);
                // The first try failed, so with nine pauses to come it never ends the cleanup
                // here; `finish_failed` acts on whatever it says.
                let next = tries.record(gone, false);
                // A workspace's task is bounded by the session limit (it keeps its claim), a
                // harness's by one per session, an instance's by the one model slot, and each
                // by its cap.
                // Never aborted: the task ends at its cap, and shutdown waits for none.
                let this = Arc::clone(self);
                self.crash.spawn("sandbox.cleanup", async move {
                    this.finish_failed(held, made, progress, tries, next, first)
                        .await;
                });
            }
        }
        refused
    }

    /// After a refused workspace's last entry (`sandbox.refuse`, or `sandbox.cleaned` or
    /// `sandbox.cleanup_abandoned` after a retried cleanup), its secrets leave the logs'
    /// redactors. A harness and an instance share their session's id, so only a workspace
    /// releases them.
    pub(super) async fn forget(&self, held: &Held) {
        if held.role == Role::Workspace {
            self.release_secrets(held.subject.id().as_str()).await;
        }
    }

    /// Step 0: the refusals that need nothing made, and the role's claim. The image to run.
    async fn admit(&self, req: &Request) -> Result<Chosen, LaunchError> {
        match req {
            Request::Workspace(r) => self.admit_workspace(r).await,
            Request::Harness(r) => self.admit_harness(r).await,
            Request::Inference(r) => self.admit_inference(r).await,
        }
    }

    /// Frees what [`Self::admit`] claimed, once a failed launch's cleanup removed everything.
    pub(super) fn unclaim(&self, held: &Held) {
        let id = held.subject.id().as_str();
        match held.role {
            Role::Workspace => self.sessions.release(id),
            role => self.sessions.free(role, id),
        }
    }

    async fn prepare_and_start(
        self: &Arc<Self>,
        req: &Request,
        image: &Chosen,
        progress: &mut Progress,
    ) -> Result<Launched, LaunchError> {
        let runtime = self.checked_runtime().await?;
        let (prepared, extra) = match req {
            Request::Workspace(r) => self.prepare_workspace(r, image, runtime, progress).await?,
            Request::Harness(r) => self.prepare_harness(r, image, runtime).await?,
            Request::Inference(r) => self.prepare_inference(r, image, runtime, progress).await?,
        };
        let role = prepared.built.intent.role;
        if role != req.role() || !extra.fits(role) {
            // A bug, caught before anything is created: the one cleanup path runs.
            extra.shut_down(self).await;
            return Err(LaunchError::Internal(format!(
                "a {} launch prepared another role's container",
                req.role().as_str()
            )));
        }
        let (subject, level, name) = (
            prepared.subject.clone(),
            prepared.level,
            prepared.name.clone(),
        );
        match self.start_prepared(prepared, progress).await {
            Ok(started) => {
                let named = (name, subject, level, role);
                let floor = progress.floor.take();
                let launched = finish(extra, started, floor, named, self).await?;
                // The model's lease leaves the launch's progress only for the built handle.
                Ok(launched.holding(progress.lease.take(), progress.work.clone()))
            }
            Err(e) => {
                extra.shut_down(self).await;
                Err(e)
            }
        }
    }

    /// The common argv inputs, with the role's profiles directory.
    pub(super) fn common_args(&self, runtime: CheckedRuntime, profiles: PathBuf) -> CommonArgs {
        CommonArgs {
            runtime,
            ids: self.ids,
            profiles,
            hooks_dir: self.podman.hooks_dir(),
            mounts_file: self.podman.mounts_file(),
            installation: self.installation.clone(),
        }
    }

    /// Hermetic podman and the runtime, re-checked: the first step of every
    /// role's preparation, before anything touches the filesystem. A storage root read at
    /// start outside its directory refuses here, for every role (RT-SUP-06), and so does a host
    /// that gives its core dumps to a socket by now (RT-FS-27): before podman holds a harness's
    /// task or conmon a container's output.
    pub(super) async fn checked_runtime(&self) -> Result<CheckedRuntime, LaunchError> {
        self.storage
            .verdict
            .clone()
            .map_err(LaunchError::StorageRoot)?;
        let podman = self.podman.clone();
        let runtime = self.runtime.path().to_owned();
        let core_pattern = self.core_pattern.clone();
        blocking(move || {
            check_core_pattern(std::fs::read(&core_pattern)).map_err(LaunchError::CorePattern)?;
            podman.recheck()?;
            CheckedRuntime::check(&runtime)
                .map_err(|e| LaunchError::Podman(crate::sandbox::podman::PodmanError::Binary(e)))
        })
        .await
    }

    /// Steps 1 to 8 (module docs). Records the probe's name in `progress` before its `create`,
    /// clears it once the probe is confirmed gone, records the container name before `create`, and
    /// leaves a workspace's running floor there.
    pub(super) async fn start_prepared(
        &self,
        p: Prepared,
        progress: &mut Progress,
    ) -> Result<Started, LaunchError> {
        let Prepared {
            subject,
            level,
            name,
            image,
            built,
            recheck,
            launch_args,
            floor,
        } = p;
        image.matches(&built.intent.image)?;
        let role = built.intent.role;
        let expect = recheck.expect();
        self.audit(
            subject
                .entry("sandbox.launch", role, launch_args)
                .decision("allow"),
            level,
        )
        .await?;
        progress.probe = Some(built.probe.name.clone());
        let probe_image = self.probe(&built).await?;
        progress.probe = None;
        progress.container = Some(name);
        let out = self.create(built.argv, built.intent.task.as_ref()).await?;
        let container = container_id(&out)?;
        self.same_image(&container, &probe_image).await?;
        let recheck = blocking(move || recheck.on_the_host().map(|()| recheck)).await?;
        let init_at = tokio::time::Instant::now();
        self.run("init", self.podman.spec_args("init", &container))
            .await?;
        let pid = self.init_pid(&container).await?;
        let id = container.clone();
        let opened = blocking(move || {
            let opened = inside(pid, &id, &expect, role)?;
            recheck.card_inside(&opened.init_dir)?;
            Ok(opened)
        })
        .await?;
        let Inside {
            init_dir,
            observed,
            init,
            freezer,
        } = opened;
        self.verify_config(&container, &built.intent).await?;
        if let Init::Harness(init) = &init {
            // Its claim was taken before the probe and `create`, and the session may be stopping,
            // or killed by its watchdog, since: then nothing of the harness runs (RT-AG-08b).
            // From here on either ends it through `init`.
            self.sessions
                .harness_starts(subject.id().as_str(), Arc::clone(init))?;
        }
        // Before the container runs anything, so its first byte is under the floor.
        progress.floor = match (floor, freezer) {
            (Some(plan), Some(freezer)) => Some(self.start_floor(&subject, level, plan, freezer)?),
            (None, None) => None,
            (Some(_), None) | (None, Some(_)) => {
                let why = "a workspace, and only a workspace, has a free-space floor";
                return Err(LaunchError::Internal(why.into()));
            }
        };
        self.run("start", self.podman.spec_args("start", &container))
            .await?;
        tokio::time::sleep(START_GRACE).await;
        self.confirm_running(&container, pid)
            .await
            .map_err(|e| naming_the_card(e, built.intent.kind))?;
        Ok(Started {
            container,
            init_pid: pid,
            init_dir,
            observed,
            init,
            init_at,
        })
    }

    /// Starts the free-space floor of a workspace whose container is `freezer`'s.
    fn start_floor(
        &self,
        subject: &Subject,
        level: AuditLevel,
        (plan, crash): (WatchPlan, CrashReporter),
        freezer: Freezer,
    ) -> Result<Floor, LaunchError> {
        let sid = subject.id().as_str().to_owned();
        let ending = self.ending(&sid);
        let counted = self.sessions.thread_of(&sid);
        let of = Floored { sid, level, ending };
        let gauge = plan.stage.map(Arc::new);
        let watched = (plan.watched, self.disk_floor);
        Floor::start(self.scribe(), of, watched, gauge, freezer, &crash, counted)
    }

    /// Step 2 (RT-FS-02): the mount-link probe, created, inited, read, walked and then
    /// removed, whatever the walk found; any failure refuses the launch. Returns the image id the
    /// probe ran.
    async fn probe(&self, built: &Built) -> Result<String, LaunchError> {
        let walked = self.probe_walk(built).await;
        let removed = self
            .remove_container(&built.probe.name, None)
            .await
            .map_err(probe_err("rm"));
        let image = walked?;
        removed?;
        Ok(image)
    }

    /// The probe's `create`, `init`, inspect (its pid and image id), the walk of every
    /// destination of the launch, and of every path the role's image may not hold, under its
    /// held `/proc/<pid>` directory, and a second inspect while that directory is held, which
    /// must show the same pid and image.
    async fn probe_walk(&self, built: &Built) -> Result<String, LaunchError> {
        let p = &built.probe;
        self.run("create", p.argv.iter().map(OsString::from))
            .await
            .map_err(probe_err("create"))?;
        self.run("init", self.podman.spec_args("init", &p.name))
            .await
            .map_err(probe_err("init"))?;
        let out = self
            .run("inspect", inspect_args(PID_IMAGE_FORMAT, &p.name))
            .await
            .map_err(probe_err("inspect"))?;
        let (pid, image) = parse_pid_image(&out).ok_or_else(|| LaunchError::Probe {
            step: "inspect",
            msg: format!("unexpected {:?}", out.trim()),
        })?;
        let dests = destinations(&built.intent);
        let barred = barred_files(built.intent.role, built.intent.kind);
        let dir = blocking(move || {
            let dir = open_proc(pid).map_err(|msg| LaunchError::Probe { step: "walk", msg })?;
            walk_in(&dir, &dests, barred).map_err(|e| match e {
                WalkError::Link(r) => LaunchError::MountLink(r),
                WalkError::Barred(r) => LaunchError::EngineConfig(r),
                e @ WalkError::Root(_) => LaunchError::Probe {
                    step: "walk",
                    msg: e.to_string(),
                },
            })?;
            Ok(dir)
        })
        .await?;
        // While the `/proc/<pid>` fd is held, the probe still shows the pid and image it was
        // read with: the walk ran in its root, not in a process that reused the pid in between.
        let again = self
            .run("inspect", inspect_args(PID_IMAGE_FORMAT, &p.name))
            .await
            .map_err(probe_err("inspect"))?;
        drop(dir);
        if parse_pid_image(&again) != Some((pid, image.clone())) {
            return Err(LaunchError::Probe {
                step: "walk",
                msg: format!("the probe is no longer pid {pid}: {:?}", again.trim()),
            });
        }
        Ok(image)
    }

    /// The created container runs the image the probe walked: compared before `init`.
    async fn same_image(&self, container: &str, probe: &str) -> Result<(), LaunchError> {
        let out = self
            .run("inspect", inspect_args(IMAGE_FORMAT, container))
            .await
            .map_err(probe_err("image"))?;
        match parse_image(&out) {
            Some(image) if image == probe => Ok(()),
            got => Err(LaunchError::Probe {
                step: "image",
                msg: format!("the container's image {got:?} is not the probe's {probe}"),
            }),
        }
    }

    /// Step 8: the container still runs, as the process whose mounts were checked. A container
    /// that exited is already gone (`--rm`), so a failed inspect means "not running" too.
    async fn confirm_running(&self, container: &str, pid: u32) -> Result<(), LaunchError> {
        let state = self
            .run(
                "inspect",
                [
                    "inspect".into(),
                    "--format".into(),
                    "{{.State.Running}} {{.State.Pid}}".into(),
                    container.into(),
                ],
            )
            .await
            .map_err(|e| LaunchError::NotRunning(e.to_string()))?;
        running_as(&state, pid)
    }

    async fn init_pid(&self, container: &str) -> Result<u32, LaunchError> {
        let out = self
            .run(
                "inspect",
                [
                    "inspect".into(),
                    "--format".into(),
                    "{{.State.Pid}}".into(),
                    container.into(),
                ],
            )
            .await?;
        match out.trim().parse::<u32>() {
            Ok(pid) if pid > 1 => Ok(pid),
            _ => Err(LaunchError::Command {
                verb: "inspect",
                msg: format!("unexpected pid {:?}", out.trim()),
            }),
        }
    }
}

impl Extra {
    /// Whether this preparation's handle is `role`'s.
    fn fits(&self, role: Role) -> bool {
        match self {
            Self::Workspace { .. } => role == Role::Workspace,
            Self::Role(_) => role != Role::Workspace,
        }
    }

    /// A failed launch's preparation: the egress listener stopped in order (the container may
    /// have run long enough to open a tunnel, so an `egress.allow` gets its `egress.close`, unless
    /// the connection is cut before it asked for it). Its waits come before the failed launch's cleanup.
    async fn shut_down(self, launcher: &Launcher) {
        if let Self::Workspace {
            egress: Some(h),
            paths,
            ..
        } = self
        {
            let left = h.shutdown().await;
            launcher.egress_left(paths.id().as_str(), left);
        }
    }
}

/// The handle of a started container, held by the caller: from here on a drop stops it
/// (RT-AG-08b). An `Err` here comes back through the one cleanup path. A workspace's `Running`
/// carries the launcher's free-space floor for the file tools, and its watchdog the running one.
async fn finish(
    extra: Extra,
    started: Started,
    floor: Option<Floor>,
    (name, subject, level, role): (String, Subject, AuditLevel, Role),
    launcher: &Arc<Launcher>,
) -> Result<Launched, LaunchError> {
    let disk_floor = launcher.disk_floor;
    let ending = launcher.ending(subject.id().as_str());
    let Started {
        container,
        init_pid,
        init_dir,
        observed,
        init,
        init_at,
    } = started;
    match (extra, floor) {
        (Extra::Workspace { egress, paths }, Some(floor)) => Ok(Launched::Workspace(Box::new((
            Running {
                container,
                name,
                paths,
                level,
                watchdog: None,
                egress: egress.map(|e| *e),
                exec_gate: Arc::new(tokio::sync::Mutex::new(())),
                ops: Ops::new(),
                init_pid,
                init_dir: Arc::new(init_dir),
                init_at,
                disk_floor,
                stop_audited: Stand::Due,
                ending,
                owner: Owner::Caller,
                launcher: Stopper(Arc::clone(launcher)),
            },
            Watch { floor, observed },
        )))),
        (extra @ Extra::Workspace { .. }, None) => {
            extra.shut_down(launcher).await;
            Err(LaunchError::Internal(
                "the workspace started without its free-space floor".into(),
            ))
        }
        (Extra::Role(output), _) => {
            let eye = |pidfd| Eye {
                launcher: Arc::clone(launcher),
                subject: subject.clone(),
                role,
                level,
                ending: ending.clone(),
                observed,
                pidfd,
            };
            let observer = observer(init, eye, output, &launcher.crash)?;
            let way = match role {
                Role::Inference => Some(way(init_dir, &subject, launcher)?),
                Role::Workspace | Role::Harness => None,
            };
            Ok(Launched::Role(RoleRunning {
                container,
                name,
                role,
                subject,
                level,
                lease: None,
                work: None,
                way,
                observer: Arc::new(observer),
                init_pid,
                stop_audited: Stand::Due,
                ending,
                removed: false,
                owner: Owner::Caller,
                launcher: Stopper(Arc::clone(launcher)),
            }))
        }
    }
}

/// The thread for `subject`'s instance, whose init's `/proc/<pid>`, opened before its mount check, is
/// `init_dir`: the broker enters the instance's root through it.
///
/// # Errors
/// [`LaunchError::Internal`] when the thread cannot be started.
fn way(
    init_dir: rustix::fd::OwnedFd,
    subject: &Subject,
    launcher: &Launcher,
) -> Result<Way, LaunchError> {
    let session = subject.id().as_str().to_owned();
    let kept = Kept {
        thread: launcher.sessions.thread_of(&session),
        crash: launcher.crash.clone(),
        oplog: launcher.oplog.clone(),
        session,
    };
    infer_thread::start(init_dir, kept)
        .map_err(|e| LaunchError::Internal(format!("the thread of infer.sock: {e}")))
}

/// The observer of an inference instance or a harness, started on what step 6 opened (`eye`, given
/// the init's pidfd); a harness's with the reader of its `output`.
///
/// # Errors
/// [`LaunchError::Internal`] for a workspace, which has its watchdog.
fn observer(
    init: Init,
    eye: impl FnOnce(Arc<rustix::fd::OwnedFd>) -> Eye,
    output: Option<Arc<OutputLink>>,
    crash: &CrashReporter,
) -> Result<Observer, LaunchError> {
    match init {
        Init::Inference(pidfd) => {
            let eye = eye(Arc::new(pidfd));
            Ok(Observer::Instance(InstanceObserver::spawn(eye, crash)))
        }
        Init::Harness(init) => {
            let eye = eye(init.pidfd());
            let observer = HarnessObserver::spawn(eye, init, output, crash);
            Ok(Observer::Harness(observer))
        }
        Init::Workspace => Err(LaunchError::Internal(
            "a workspace started as another role's container".into(),
        )),
    }
}

/// What step 6 opened.
struct Inside {
    /// The init's `/proc/<pid>` directory.
    init_dir: rustix::fd::OwnedFd,
    /// Its cgroup's event files.
    observed: Observed,
    /// For its observer: its pidfd.
    init: Init,
    /// A workspace's scope cgroup, which its floor freezes.
    freezer: Option<Freezer>,
}

/// Step 6, blocking: opens `/proc/<pid>`, and for an inference instance or a harness a pidfd of it
/// (both then name the process whose mounts are checked next), compares every pin inside, and
/// opens the cgroup event files, and the workspace's scope: that of the container `id`, or the
/// launch is refused.
fn inside(pid: u32, id: &str, expect: &[Expect], role: Role) -> Result<Inside, LaunchError> {
    let failed = |msg| LaunchError::Command { verb: "init", msg };
    let dir = open_proc(pid).map_err(failed)?;
    let init = match role {
        Role::Workspace => Init::Workspace,
        Role::Inference => Init::Inference(open_pidfd(pid).map_err(failed)?),
        Role::Harness => {
            let pidfd = open_pidfd(pid).map_err(failed)?;
            Init::Harness(Arc::new(HarnessInit::of(pidfd)))
        }
    };
    check_in_container(&dir, expect).map_err(LaunchError::MountMismatch)?;
    let observed = Observed::at_launch(&dir).map_err(LaunchError::CgroupEvents)?;
    let freezer = match role {
        Role::Workspace => Some(
            cgroup_root()
                .and_then(|root| Freezer::open(&dir, &root, id))
                .map_err(LaunchError::CgroupEvents)?,
        ),
        Role::Inference | Role::Harness => None,
    };
    Ok(Inside {
        init_dir: dir,
        observed,
        init,
        freezer,
    })
}

/// Blocking: opens `/proc/<pid>`, so the fd names that process from then on.
fn open_proc(pid: u32) -> Result<rustix::fd::OwnedFd, String> {
    let p = format!("/proc/{pid}");
    sally_core::fd::open(
        p.as_str(),
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| format!("cannot open {p}: {e}"))
}

/// The longest a lost launch's cleanup waits, after removing what the launch made, for the
/// watcher of the task's join to say how it ended. The task has finished unwinding well before
/// the cleanup's podman commands return, so the wait is a bound, not a pause.
const ENDED_WAIT: Duration = Duration::from_secs(5);

/// How the lost launch task ended, as `slot` says within [`ENDED_WAIT`]; `None` when the
/// watcher said nothing in time, or ended without a word (its task's join did not fail).
async fn ended(mut slot: EndedSlot) -> Option<Ended> {
    match tokio::time::timeout(ENDED_WAIT, slot.wait_for(Option::is_some)).await {
        Ok(Ok(seen)) => seen.clone(),
        Ok(Err(_)) | Err(_) => None,
    }
}

/// `podman inspect --format <format> <container>`.
fn inspect_args(format: &str, container: &str) -> [OsString; 4] {
    [
        "inspect".into(),
        "--format".into(),
        format.into(),
        container.into(),
    ]
}

/// A failed podman step of the mount-link probe, as a probe refusal (podman's text as `run`
/// bounded it).
fn probe_err(step: &'static str) -> impl Fn(LaunchError) -> LaunchError {
    move |e| LaunchError::Probe {
        step,
        msg: e.to_string(),
    }
}
