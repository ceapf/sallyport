//! The pure parts of a role launch (#123): who a launch is for and how its
//! audit entries name it, and the host objects a harness or inference launch pins by identity.
//! Container-free: the launcher's orchestration (`launch/start.rs`, `harness.rs`,
//! `inference.rs`) only calls these.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{Mode, OFlags, ResolveFlags};
use sally_core::audit::{Actor, NewEntry};
use serde_json::{Map, Value};

use super::DETAIL_STYLE;
use crate::daemon::crash;
use crate::sandbox::inside::Expect;
use crate::sandbox::types::{Role, SessionId, VerifiedModel};

/// Who a launch is for. A workspace or harness belongs to a session, whose id is the entry's
/// session; an inference instance is not a session, so its id goes in the entry's args as
/// `instance` (no entry schema change).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Subject {
    /// A session (workspace, harness).
    Session(SessionId),
    /// An inference instance. TODO(#135): an `InstanceId` newtype.
    Instance(SessionId),
}

impl Subject {
    /// The session or instance id.
    #[must_use]
    pub(crate) fn id(&self) -> &SessionId {
        match self {
            Self::Session(id) | Self::Instance(id) => id,
        }
    }

    /// What the id names, as an oplog key: `session` or `instance`.
    #[must_use]
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Session(_) => "session",
            Self::Instance(_) => "instance",
        }
    }

    /// A `sallyd` entry for `event` about this subject's `role` container: `args`, plus `role`
    /// and, for an instance, `instance`.
    #[must_use]
    pub(crate) fn entry(
        &self,
        event: &str,
        role: Role,
        args: impl IntoIterator<Item = (&'static str, Value)>,
    ) -> NewEntry {
        let mut m: Map<String, Value> = args.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
        m.insert("role".into(), role.as_str().into());
        let e = NewEntry::new(Actor::Sallyd, event);
        match self {
            Self::Session(id) => e.session(id.as_str()).args(Value::Object(m)),
            Self::Instance(id) => {
                m.insert("instance".into(), id.as_str().into());
                e.args(Value::Object(m))
            }
        }
    }
}

/// How many more tries a cleanup gets once its containers are confirmed gone, for its
/// directories, a retry pause apart: a failed launch's and a stop nobody received
/// (`stop_role_unreceived`).
pub(crate) const STOP_RETRIES_AFTER_REMOVAL: u32 = 3;

/// How many failed attempts of one stop are each an oplog line; after these, only each doubling
/// of the count is ([`logs_failed_stop_attempt`]).
pub(crate) const STOP_ATTEMPTS_LOGGED: u32 = 10;

/// Whether failed attempt `n` (1-based, counted over all the rounds of one stop that retries
/// until its container is confirmed gone) is an oplog line: each of the first
/// [`STOP_ATTEMPTS_LOGGED`], then one each time the count doubles (20, 40, 80 and so on), each
/// line carrying the count so far. The attempts are never capped (a running container is never
/// given up on); their lines are, at most 38 over the whole `u32` range of the count.
#[must_use]
pub(crate) fn logs_failed_stop_attempt(n: u32) -> bool {
    n <= STOP_ATTEMPTS_LOGGED
        || (n.is_multiple_of(STOP_ATTEMPTS_LOGGED) && (n / STOP_ATTEMPTS_LOGGED).is_power_of_two())
}

/// Whether a round of `attempts` failed attempts, after `before` failed attempts of the same
/// stop, holds one that [`logs_failed_stop_attempt`]: the round's own line is logged only then.
#[must_use]
pub(crate) fn logs_a_failed_round(before: u32, attempts: u32) -> bool {
    (1..=attempts).any(|i| before.checked_add(i).is_some_and(logs_failed_stop_attempt))
}

/// How many tries a failed launch's cleanup gets in all, the first (in the launch) included.
pub const CLEANUP_TRIES: usize = 10;

/// The pauses before a failed launch's cleanup tries 2 to [`CLEANUP_TRIES`], in order: the
/// retries back off and are capped. A stop that retries until its container is confirmed gone
/// takes the same pauses, the last one repeating ([`CleanupSchedule::stop_pause`]). `sallyd`
/// runs [`CleanupSchedule::PRODUCTION`]; a test may pass a shorter one through `LauncherParts`. The cap counts tries, not time: each try's
/// removal is itself up to four `podman rm` attempts, each bounded by podman's command
/// timeout, so a cleanup can outlast the sum of its pauses (its claim held all the while).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupSchedule {
    pauses: [Duration; CLEANUP_TRIES - 1],
}

impl CleanupSchedule {
    /// 2, 4, 8, 16 and 32 s, then 60 s four times: 302 s of pauses in all.
    pub const PRODUCTION: Self = Self {
        pauses: [
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(8),
            Duration::from_secs(16),
            Duration::from_secs(32),
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_secs(60),
        ],
    };

    /// A schedule with these pauses.
    #[must_use]
    pub const fn with_pauses(pauses: [Duration; CLEANUP_TRIES - 1]) -> Self {
        Self { pauses }
    }

    /// The pause after try `attempts` (1-based), or `None` when it was the last try.
    fn pause_after(&self, attempts: u32) -> Option<Duration> {
        let i = usize::try_from(attempts).ok()?.checked_sub(1)?;
        self.pauses.get(i).copied()
    }

    /// The pause after failed round `round` (1-based; 0 counts as 1) of a stop that retries
    /// until its container is confirmed gone: this schedule's pauses in order, the last one
    /// repeating, with no cap on rounds (RT-AUD-03, RT-AG-08b). The
    /// supervisor's stop and the stop of a launch nobody holds both use it.
    #[must_use]
    pub(crate) fn stop_pause(&self, round: u32) -> Duration {
        let i = usize::try_from(round)
            .unwrap_or(usize::MAX)
            .saturating_sub(1);
        self.pauses
            .get(i)
            .or(self.pauses.last())
            .copied()
            .unwrap_or_default()
    }
}

/// Who holds a started container's handle, so who stops it (RT-AG-08b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner {
    /// Its caller: a drop hands the stop to the launcher.
    Caller,
    /// The launcher, stopping it: a drop (a runtime shutting down) leaves the container to the
    /// next start's orphan sweep.
    Launcher,
    /// Stopped and confirmed gone: a drop does nothing.
    Ended,
}

/// What dropping a handle does ([`on_drop`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnDrop {
    /// Hand the whole handle to a launcher task that stops it until confirmed gone.
    Stop,
    /// An oplog error line: the container is left to the next start's orphan sweep.
    Report,
    /// Nothing.
    Nothing,
}

/// What dropping a handle owned by `owner` does, with or without a runtime to spawn the stop
/// on. Only a caller's handle is stopped; a launcher's stop that is itself dropped is never
/// spawned again (no stop chases its own drop).
///
/// The same table decides a launch's [`Unwind`] guard: held by the launch task ([`Owner::Caller`])
/// its drop hands the launch to the cleanup, held by that cleanup ([`Owner::Launcher`]) it only
/// reports, and once disarmed ([`Owner::Ended`]) it does nothing.
#[must_use]
pub(crate) fn on_drop(owner: Owner, runtime: bool) -> OnDrop {
    match owner {
        Owner::Caller if runtime => OnDrop::Stop,
        Owner::Caller | Owner::Launcher => OnDrop::Report,
        Owner::Ended => OnDrop::Nothing,
    }
}

/// How a launch's guard was dropped while armed: only the text of its oplog line differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unwound {
    /// The thread was unwinding: a panic in the launch task (or, rarely, a runtime dropped by
    /// a panicking frame that the task itself did not cause).
    Panicked,
    /// The task was dropped without a panic (aborted, or cut by a runtime shutting down).
    Dropped,
}

impl Unwound {
    /// How the current thread is dropping the guard.
    fn now() -> Self {
        if std::thread::panicking() {
            Self::Panicked
        } else {
            Self::Dropped
        }
    }
}

/// How a lost launch task ended, as the watcher of its join read it: what its refusal shows.
/// Its `Debug` names a panic message's size, never its text: the message reaches the audit
/// log only through the refusal's own redaction and cut.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    /// It panicked: the message as [`crash::payload`] holds it (whole up to
    /// [`crash::MAX_HELD`] bytes, else a literal naming its size), never cut.
    Panicked(String),
    /// It was cancelled (a runtime shutting down).
    Cancelled,
}

impl Ended {
    /// The task whose join failed with `e`.
    pub(crate) fn of(e: tokio::task::JoinError) -> Self {
        match e.try_into_panic() {
            Ok(p) => Self::Panicked(crash::payload(p.as_ref())),
            Err(_) => Self::Cancelled,
        }
    }
}

impl std::fmt::Debug for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Panicked(message) => write!(f, "Panicked(<{} bytes>)", message.len()),
            Self::Cancelled => f.write_str("Cancelled"),
        }
    }
}

/// Where a lost launch's cleanup reads how its task ended: set once by the watcher of the
/// task's join; empty if the task ended without a failed join, or before the watcher could say.
pub(crate) type EndedSlot = tokio::sync::watch::Receiver<Option<Ended>>;

/// The `detail` of a lost launch's `sandbox.refuse`: the panic message when the watcher read
/// one; otherwise a daemon-chosen literal from what the watcher read, or, when it read nothing
/// in time, from how the guard was dropped. The message is declared in
/// [`crash::PAYLOAD_STYLE`] ([`refusal`]), so the writer masks it whole before it cuts it.
#[must_use]
pub(crate) fn lost_detail(ended: Option<Ended>, how: Unwound) -> String {
    match (ended, how) {
        (Some(Ended::Panicked(message)), _) => message,
        (Some(Ended::Cancelled), _) | (None, Unwound::Dropped) => crash::JOIN_CANCELLED.into(),
        (None, Unwound::Panicked) => crash::JOIN_PANICKED.into(),
    }
}

/// A refused launch's entry (`e`'s event and reason, the cleanup's outcome), denied. Its
/// `detail` is `e`'s text in [`DETAIL_STYLE`], or for a lost launch the text [`lost_detail`]
/// chose, in [`crash::PAYLOAD_STYLE`] as every panic message is shown. Either is raw: the
/// writer masks it whole before its cut.
#[must_use]
pub(crate) fn refusal(
    subject: &Subject,
    role: Role,
    e: &super::LaunchError,
    lost: Option<String>,
    cleanup: String,
) -> NewEntry {
    let (detail, style) = match lost {
        Some(text) => (text, crash::PAYLOAD_STYLE),
        None => (e.to_string(), DETAIL_STYLE),
    };
    subject
        .entry(e.event(), role, [("reason", e.reason().into())])
        .text("detail", detail, style)
        .text("cleanup", cleanup, DETAIL_STYLE)
        .decision("deny")
}

/// The container a launch made, for an oplog line: its role's (named before its `create`),
/// else its mount-link probe's, else none.
#[must_use]
pub(crate) fn made_name<'a>(container: Option<&'a str>, probe: Option<&'a str>) -> &'a str {
    container.or(probe).unwrap_or("none")
}

/// Whether a failed launch's cleanup frees its claim now: only when the cleanup removed
/// everything, and only once (`unclaimed` records it). A cleanup run again from its start (handed
/// off by the launch guard after the first run freed the claim) must not free it twice: for a
/// harness, the claim is the session's, and a newer harness of that session may hold it by then.
#[must_use]
pub(crate) fn free_claim_once(removed: bool, unclaimed: &mut bool) -> bool {
    let free = removed && !*unclaimed;
    if free {
        *unclaimed = true;
    }
    free
}

/// Where an [`Unwind`] guard hands an unwound launch: the launcher in production.
pub(super) trait HandOff: Send + Sync + 'static {
    /// Who the launch is for (copied into the hand-off).
    type Key: Clone + Send + 'static;
    /// What the launch has made so far (taken whole into the hand-off).
    type Progress: Default + Send + 'static;

    /// Before the hand-off: one oplog line saying how the launch task ended, and, while a
    /// container may exist, the launch's id among the unconfirmed containers (so a shutdown
    /// before the cleanup's first try still names it).
    fn begins(&self, key: &Self::Key, made: &Self::Progress, how: Unwound);

    /// Spawns the cleanup of what `made` names, on the daemon's crash reporter, holding it in a
    /// guard of its own ([`Unwind::for_cleanup`]) built before the spawn, so a cleanup task cut
    /// before its first poll still reports. `how` the launch's guard was dropped decides its
    /// refusal's detail when the task's own end is not known in time ([`lost_detail`]).
    fn hand_off(this: &Arc<Self>, key: Self::Key, made: Self::Progress, how: Unwound);

    /// No cleanup to come (no runtime to spawn it on, or the cleanup itself cut short): one
    /// oplog line, what `made` names left to the next start's orphan sweep, the id still among
    /// the unconfirmed containers while a container may exist.
    fn left(&self, key: &Self::Key, made: &Self::Progress);
}

/// A launch task's whole body, as the launcher hands it to its [`LaunchSpawner`].
pub type LaunchBody = std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// What runs a launcher's launch tasks: the one place a launch task is spawned, for every role.
/// The launcher is given it once, when it is built ([`super::LauncherParts::spawner`]); a
/// release build has one value, [`TokioSpawner`]. Tests give their own, which runs the same
/// body and may end it at a chosen step (RT-AG-08b): nothing in the body changes, so a test
/// reaches the real launch with no switch inside it.
pub trait LaunchSpawner: Send + Sync {
    /// Starts `body` as a task of its own; its handle tells how it ended.
    fn spawn(&self, body: LaunchBody) -> tokio::task::JoinHandle<()>;
}

/// The production [`LaunchSpawner`]: one `tokio::spawn`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSpawner;

impl LaunchSpawner for TokioSpawner {
    fn spawn(&self, body: LaunchBody) -> tokio::task::JoinHandle<()> {
        tokio::spawn(body)
    }
}

/// RT-AG-08b, what remains of issue 113: a launch's guard, armed once its role's admission
/// (and claim) returns and before anything is created. Dropped while the launch task holds it
/// (a panic, or the task dropped before its handle exists), it hands what the launch made to
/// the failed-launch cleanup; dropped while that cleanup holds it, it reports and never hands
/// off again. It is disarmed at two points only: the launch's handle built (its own guard takes
/// over), and a failed launch's `sandbox.refuse` returned. A drop never panics: it runs while
/// unwinding.
#[must_use = "a guard dropped at once hands its launch to the cleanup"]
pub(super) struct Unwind<H: HandOff> {
    owner: Owner,
    key: H::Key,
    made: H::Progress,
    to: Arc<H>,
}

impl<H: HandOff> Unwind<H> {
    /// Armed by the launch task, over `made`.
    pub(super) fn arm(to: Arc<H>, key: H::Key, made: H::Progress) -> Self {
        Self::held(Owner::Caller, to, key, made)
    }

    /// Held by the cleanup an unwound launch was handed to.
    pub(super) fn for_cleanup(to: Arc<H>, key: H::Key, made: H::Progress) -> Self {
        Self::held(Owner::Launcher, to, key, made)
    }

    fn held(owner: Owner, to: Arc<H>, key: H::Key, made: H::Progress) -> Self {
        Self {
            owner,
            key,
            made,
            to,
        }
    }

    /// Who the launch is for.
    pub(super) fn key(&self) -> &H::Key {
        &self.key
    }

    /// What the launch has made so far, for the launch or its cleanup to record in.
    pub(super) fn made(&mut self) -> &mut H::Progress {
        &mut self.made
    }

    /// Disarmed: what it held, for the caller to finish with.
    pub(super) fn disarm(mut self) -> H::Progress {
        self.owner = Owner::Ended;
        std::mem::take(&mut self.made)
    }
}

impl<H: HandOff> Drop for Unwind<H> {
    fn drop(&mut self) {
        let runtime = tokio::runtime::Handle::try_current().is_ok();
        match on_drop(self.owner, runtime) {
            OnDrop::Nothing => {}
            OnDrop::Stop => {
                let how = Unwound::now();
                self.to.begins(&self.key, &self.made, how);
                let made = std::mem::take(&mut self.made);
                H::hand_off(&self.to, self.key.clone(), made, how);
            }
            OnDrop::Report => self.to.left(&self.key, &self.made),
        }
    }
}

/// `sandbox.stop_failed`: a stop that cannot confirm its container gone, written once per stop
/// whoever began it: the supervisor's, and the launcher's stop of a launch nobody holds
/// (RT-AUD-03). Denied; `attempts` counts the tries so far and
/// `last` is the last try's error, declared raw text as every teardown `detail`.
#[must_use]
pub(crate) fn stop_failed_entry(
    subject: &Subject,
    role: Role,
    container: &str,
    attempts: u32,
    last: String,
) -> NewEntry {
    subject
        .entry(
            "sandbox.stop_failed",
            role,
            [
                ("container", container.into()),
                ("attempts", attempts.into()),
            ],
        )
        .decision("deny")
        .text("detail", last, DETAIL_STYLE)
}

/// What the strict probe (`podman container exists`) says of a container after a failed stop:
/// exit 0 present, exit 1 absent, anything else unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presence {
    /// Still there.
    Present,
    /// Gone.
    Absent,
    /// Neither answer: another exit code, a signal, a timeout.
    Unknown,
}

impl Presence {
    /// The probe's answer: `Ok(true)` present, `Ok(false)` absent, an error unknown.
    #[must_use]
    pub(crate) fn of<E>(probe: &Result<bool, E>) -> Self {
        match probe {
            Ok(true) => Self::Present,
            Ok(false) => Self::Absent,
            Err(_) => Self::Unknown,
        }
    }

    /// Whether a failed stop writes [`stop_failed_entry`]: only while the container may still be
    /// there, so present or unknown; a stop that failed with it gone (at the scratch removal, or
    /// a container that went by itself) writes nothing (RT-AUD-03).
    #[must_use]
    pub(crate) fn audits_a_failed_stop(self) -> bool {
        match self {
            Self::Present | Self::Unknown => true,
            Self::Absent => false,
        }
    }
}

/// What became of a failed launch's directories when its cleanup ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Directories {
    /// All removed.
    Removed,
    /// Given up after [`STOP_RETRIES_AFTER_REMOVAL`] tries past the containers' removal.
    Kept,
}

impl Directories {
    /// The wire name, in `sandbox.cleaned`.
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Removed => "removed",
            Self::Kept => "kept",
        }
    }
}

/// What a failed launch's cleanup does after a try (ARCHITECTURE §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NextTry {
    /// Try again after this pause; the claim stays.
    Again(Duration),
    /// Write `sandbox.cleaned`, free the claim, end.
    Done(Directories),
    /// The last try ended with the probe or the container not confirmed gone: write
    /// `sandbox.cleanup_abandoned` and end, keeping the claim (a workspace's until `sallyd`
    /// exits, a harness's until its session stops; an instance has none; RT-AG-08b). The next
    /// start's orphan sweep removes a session's container and probe, never its directories; an
    /// instance's stay (TODO(#134); [`abandoned_line`]).
    Abandoned,
}

/// The tries of one failed launch's cleanup, the first (in the launch) included: at most
/// [`CLEANUP_TRIES`], backed off as its [`CleanupSchedule`] says; once both containers are
/// confirmed gone, at most [`STOP_RETRIES_AFTER_REMOVAL`] more for the directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CleanupTries {
    schedule: CleanupSchedule,
    attempts: u32,
    /// `attempts` at the try that first confirmed both containers gone.
    gone_at: Option<u32>,
}

impl CleanupTries {
    /// No try recorded yet.
    #[must_use]
    pub(crate) fn start(schedule: CleanupSchedule) -> Self {
        Self {
            schedule,
            attempts: 0,
            gone_at: None,
        }
    }

    /// Records one try: whether its mount-link probe and container are confirmed gone, and
    /// whether everything it set out to remove was removed. Then what comes next.
    #[must_use]
    pub(crate) fn record(&mut self, containers_gone: bool, all_removed: bool) -> NextTry {
        self.attempts = self.attempts.saturating_add(1);
        let pause = self.schedule.pause_after(self.attempts);
        if !containers_gone {
            return pause.map_or(NextTry::Abandoned, NextTry::Again);
        }
        if all_removed {
            return NextTry::Done(Directories::Removed);
        }
        let gone_at = *self.gone_at.get_or_insert(self.attempts);
        match pause {
            Some(p) if self.attempts.saturating_sub(gone_at) < STOP_RETRIES_AFTER_REMOVAL => {
                NextTry::Again(p)
            }
            _ => NextTry::Done(Directories::Kept),
        }
    }

    /// The tries so far, saturating.
    #[must_use]
    pub(crate) fn attempts(&self) -> u32 {
        self.attempts
    }
}

/// Whether a cleanup has confirmed both its containers gone: neither the mount-link probe nor
/// the role's container is still to be removed. Only then may the claim go (ARCHITECTURE §3.5).
#[must_use]
pub(crate) fn containers_gone(probe_left: Option<&str>, container_left: Option<&str>) -> bool {
    probe_left.is_none() && container_left.is_none()
}

/// The containers a failed launch's cleanup set out to remove, by name: its mount-link probe
/// and its container, each if its `create` was attempted and it was not yet confirmed gone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Made {
    /// The mount-link probe.
    pub(crate) probe: Option<String>,
    /// The role's container.
    pub(crate) container: Option<String>,
}

/// `sandbox.cleaned`: a failed launch's cleanup, retried after its first try
/// failed, ended. No decision and no podman text: what it removed, how many tries it took, and
/// whether the directories went.
#[must_use]
pub(crate) fn cleaned_entry(
    subject: &Subject,
    role: Role,
    made: &Made,
    attempts: u32,
    directories: Directories,
) -> NewEntry {
    subject.entry(
        "sandbox.cleaned",
        role,
        [
            ("container", made.container.clone().into()),
            ("probe", made.probe.clone().into()),
            ("attempts", attempts.into()),
            ("directories", directories.as_str().into()),
        ],
    )
}

/// The oplog line of a failed launch's abandoned cleanup. It promises the next start's orphan
/// sweep only for a role whose container and probe names that sweep covers (a session's): no
/// sweep removes an inference instance's (TODO(#134)), so its line says they stay. No line
/// promises the directories: an abandoned launch keeps every one it made, and no sweep removes
/// them.
#[must_use]
pub(crate) const fn abandoned_line(role: Role) -> &'static str {
    match role {
        Role::Workspace | Role::Harness => {
            "a failed launch's cleanup abandoned; the next start's sweep removes its container \
             and probe, not its directories"
        }
        Role::Inference => {
            "a failed launch's cleanup abandoned; an instance is never swept, so its container, \
             probe and directories stay until removed by hand"
        }
    }
}

/// The oplog line of a container handle dropped with no stop to come while the container may
/// still exist. As [`abandoned_line`], it leaves the container to the next start's orphan sweep
/// only for a session's role; an inference instance's is never swept (TODO(#134)).
#[must_use]
pub(crate) const fn left_line(role: Role) -> &'static str {
    match role {
        Role::Workspace | Role::Harness => {
            "container not confirmed gone, left to the next start's sweep"
        }
        Role::Inference => {
            "container not confirmed gone; an instance is never swept, so it stays until removed \
             by hand"
        }
    }
}

/// `sandbox.cleanup_abandoned`: a failed launch's cleanup reached its last try with its
/// mount-link probe or container not confirmed gone. Denied: `left` names only what may still
/// exist; its claim stays held ([`NextTry::Abandoned`]), and the next start's orphan sweep
/// removes a session's container and probe (an instance's stay: [`abandoned_line`]).
/// `last` is the last try's error, declared raw text as every teardown `detail`.
#[must_use]
pub(crate) fn abandoned_entry(
    subject: &Subject,
    role: Role,
    left: &Made,
    attempts: u32,
    directories: Directories,
    last: String,
) -> NewEntry {
    subject
        .entry(
            "sandbox.cleanup_abandoned",
            role,
            [
                ("container", left.container.clone().into()),
                ("probe", left.probe.clone().into()),
                ("attempts", attempts.into()),
                ("directories", directories.as_str().into()),
            ],
        )
        .decision("deny")
        .text("detail", last, DETAIL_STYLE)
}

/// A host object a harness or inference launch binds, pinned by identity: re-checked on the
/// host after `podman create`, then compared inside the container after `podman init`
/// (AMENDMENTS-02 B4, as the workspace's mount pins).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostPin {
    host: PathBuf,
    guest: String,
    dev: u64,
    ino: u64,
}

/// A pinned host object that could not be opened, or is no longer the object pinned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {msg}")]
pub struct PinError {
    /// The host path.
    pub path: String,
    /// What is wrong.
    pub msg: String,
}

/// `stat` of `host`, opened without following a symlink anywhere on its path (a symlink as the
/// last component is opened as itself, never followed).
fn stat(host: &Path) -> Result<rustix::fs::Stat, PinError> {
    let err = |e: rustix::io::Errno| PinError {
        path: host.display().to_string(),
        msg: e.to_string(),
    };
    let fd = sally_core::fd::openat2(
        rustix::fs::CWD,
        host,
        OFlags::PATH | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(err)?;
    rustix::fs::fstat(&fd).map_err(err)
}

fn identity(host: &Path) -> Result<(u64, u64), PinError> {
    stat(host).map(|st| (st.st_dev, st.st_ino))
}

impl HostPin {
    /// Pins the directory `host`, bound at `guest`. Blocking.
    ///
    /// # Errors
    /// [`PinError`] if it cannot be opened without following a symlink, or is not a directory
    /// (a symlink as the last component included).
    pub(crate) fn dir(host: &Path, guest: &str) -> Result<Self, PinError> {
        let st = stat(host)?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Directory {
            return Err(PinError {
                path: host.display().to_string(),
                msg: "not a directory".into(),
            });
        }
        let (dev, ino) = (st.st_dev, st.st_ino);
        Ok(Self {
            host: host.to_owned(),
            guest: guest.to_owned(),
            dev,
            ino,
        })
    }

    /// The model blob, bound at `guest`, with the identity it was pinned with at import.
    #[must_use]
    pub(crate) fn model(m: &VerifiedModel, guest: &str) -> Self {
        let (dev, ino) = m.identity();
        Self {
            host: m.path().to_owned(),
            guest: guest.to_owned(),
            dev,
            ino,
        }
    }

    /// Re-opens the host path and compares identities. Blocking.
    ///
    /// # Errors
    /// [`PinError`] if it cannot be opened, or is another object now.
    pub(crate) fn recheck(&self) -> Result<(), PinError> {
        let now = identity(&self.host)?;
        if now == (self.dev, self.ino) {
            Ok(())
        } else {
            Err(PinError {
                path: self.host.display().to_string(),
                msg: format!(
                    "shows {}:{}, pinned {}:{}",
                    now.0, now.1, self.dev, self.ino
                ),
            })
        }
    }

    /// What the in-container check expects at the guest path.
    #[must_use]
    pub(crate) fn expect(&self) -> Expect {
        Expect {
            guest: self.guest.clone(),
            dev: self.dev,
            ino: self.ino,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::fs::MetadataExt as _;

    use super::*;
    use crate::egress::scratch::Scratch;

    fn sid(s: &str) -> SessionId {
        SessionId::parse(s).unwrap()
    }

    /// A fresh directory under `target/parts-unit`, canonical, and its guard, which removes it
    /// on drop so a failing assertion leaves nothing behind.
    fn scratch(tag: &str) -> (PathBuf, Scratch) {
        let guard = crate::egress::scratch::scratch("parts-unit", tag);
        (std::fs::canonicalize(&*guard).unwrap(), guard)
    }

    /// A session's entry names the session and the role; an instance's names no session and
    /// carries the instance in its args.
    #[test]
    fn a_session_entry_names_the_session_and_an_instance_entry_its_args() {
        let s = Subject::Session(sid("s-1"));
        assert_eq!(s.id().as_str(), "s-1");
        assert_eq!(s.kind(), "session");
        assert_eq!(Subject::Instance(sid("i-0")).kind(), "instance");
        let e = s.entry("sandbox.stop", Role::Harness, [("x", Value::from(1))]);
        assert_eq!(e.event(), "sandbox.stop");
        assert_eq!(
            e.arguments(),
            &serde_json::json!({"role": "harness", "x": 1})
        );
        let line = format!("{e:?}");
        assert!(line.contains("\"s-1\""), "{line}");
        let i = Subject::Instance(sid("i-1"));
        assert_eq!(i.id().as_str(), "i-1");
        let e = i.entry("sandbox.refuse", Role::Inference, []);
        assert_eq!(
            e.arguments(),
            &serde_json::json!({"role": "inference", "instance": "i-1"})
        );
        let line = format!("{e:?}");
        assert!(line.contains("session: None"), "{line}");
    }

    /// The role and instance keys are the launcher's: a caller's same-named arg is replaced.
    #[test]
    fn the_role_and_instance_keys_cannot_be_forged_by_args() {
        let i = Subject::Instance(sid("i-2"));
        let e = i.entry(
            "sandbox.stop",
            Role::Inference,
            [
                ("role", Value::from("workspace")),
                ("instance", Value::from("x")),
            ],
        );
        assert_eq!(
            e.arguments(),
            &serde_json::json!({"role": "inference", "instance": "i-2"})
        );
    }

    /// While a container may exist, a failed launch's cleanup tries again after each pause of
    /// the schedule, then, at the tenth try, is abandoned (keeping its claim).
    #[test]
    fn a_cleanup_whose_container_stays_backs_off_and_is_abandoned_at_the_tenth_try() {
        let mut t = CleanupTries::start(CleanupSchedule::PRODUCTION);
        let mut pauses = Vec::new();
        for n in 1..=9_u32 {
            match t.record(false, false) {
                NextTry::Again(p) => pauses.push(p.as_secs()),
                other => panic!("try {n}: {other:?}"),
            }
            assert_eq!(t.attempts(), n);
        }
        assert_eq!(pauses, [2, 4, 8, 16, 32, 60, 60, 60, 60]);
        // Even with the directories reported removed: the containers decide first.
        assert_eq!(t.record(false, true), NextTry::Abandoned);
        assert_eq!(t.attempts(), 10);
    }

    /// The production schedule, as ruled: ten tries in all, 302 s of pauses.
    #[test]
    fn the_production_schedule_is_ten_tries_over_302_seconds() {
        assert_eq!(CLEANUP_TRIES, 10);
        let p = CleanupSchedule::PRODUCTION;
        let secs: Vec<u64> = (1..=10)
            .map_while(|n| p.pause_after(n))
            .map(|d| d.as_secs())
            .collect();
        assert_eq!(secs, [2, 4, 8, 16, 32, 60, 60, 60, 60]);
        assert_eq!(secs.iter().sum::<u64>(), 302);
        assert_eq!(p.pause_after(0), None, "there is no try 0");
        assert_eq!(p.pause_after(10), None, "try 10 is the last");
        assert_eq!(p.pause_after(u32::MAX), None);
    }

    /// A schedule passed in is the one used, pause for pause.
    #[test]
    fn a_given_schedule_is_followed() {
        let ms = |n: u64| Duration::from_millis(n);
        let s = CleanupSchedule::with_pauses([
            ms(1),
            ms(2),
            ms(3),
            ms(4),
            ms(5),
            ms(6),
            ms(7),
            ms(8),
            ms(9),
        ]);
        let mut t = CleanupTries::start(s);
        for n in 1..=9 {
            assert_eq!(t.record(false, false), NextTry::Again(ms(n)));
        }
        assert_eq!(t.record(false, false), NextTry::Abandoned);
    }

    /// Once both containers are confirmed gone, the directories get at most
    /// `STOP_RETRIES_AFTER_REMOVAL` more tries, then the cleanup ends with them kept.
    #[test]
    fn once_the_containers_are_gone_the_directories_get_a_bounded_number_of_tries() {
        let mut t = CleanupTries::start(CleanupSchedule::PRODUCTION);
        assert_eq!(
            t.record(false, false),
            NextTry::Again(Duration::from_secs(2))
        );
        // Gone at try 2; tries 3, 4 and 5 are the bounded ones.
        for _ in 0..STOP_RETRIES_AFTER_REMOVAL {
            assert!(matches!(t.record(true, false), NextTry::Again(_)));
        }
        assert_eq!(
            t.record(true, false),
            NextTry::Done(Directories::Kept),
            "after {} tries since the containers went",
            STOP_RETRIES_AFTER_REMOVAL
        );
        assert_eq!(t.attempts(), 5);
    }

    /// A first cleanup that removed the containers and failed only on the directories
    /// starts in the bounded phase, counted from that first try.
    #[test]
    fn a_first_try_that_removed_the_containers_starts_in_the_bounded_phase() {
        let mut t = CleanupTries::start(CleanupSchedule::PRODUCTION);
        assert!(matches!(t.record(true, false), NextTry::Again(_)));
        assert!(matches!(t.record(true, false), NextTry::Again(_)));
        assert!(matches!(t.record(true, false), NextTry::Again(_)));
        assert_eq!(t.record(true, false), NextTry::Done(Directories::Kept));
        assert_eq!(t.attempts(), 1 + STOP_RETRIES_AFTER_REMOVAL);
    }

    /// The directories' tries never run past the last try: containers gone at try 9 leave
    /// one more, the tenth, which ends the cleanup with the directories kept.
    #[test]
    fn the_directories_tries_end_at_the_tenth_try() {
        let mut t = CleanupTries::start(CleanupSchedule::PRODUCTION);
        for _ in 1..=8 {
            assert!(matches!(t.record(false, false), NextTry::Again(_)));
        }
        assert_eq!(
            t.record(true, false),
            NextTry::Again(Duration::from_secs(60))
        );
        assert_eq!(t.record(true, false), NextTry::Done(Directories::Kept));
        assert_eq!(t.attempts(), 10);
        // Gone only at the tenth: kept, never abandoned (the claim may go).
        let mut t = CleanupTries::start(CleanupSchedule::PRODUCTION);
        for _ in 1..=9 {
            assert!(matches!(t.record(false, false), NextTry::Again(_)));
        }
        assert_eq!(t.record(true, false), NextTry::Done(Directories::Kept));
    }

    /// The first try that removes everything ends the cleanup, in either phase, the last
    /// try included.
    #[test]
    fn a_try_that_removes_everything_ends_the_cleanup() {
        let mut t = CleanupTries::start(CleanupSchedule::PRODUCTION);
        assert!(matches!(t.record(false, false), NextTry::Again(_)));
        assert_eq!(t.record(true, true), NextTry::Done(Directories::Removed));
        assert_eq!(t.attempts(), 2);
        let mut t = CleanupTries::start(CleanupSchedule::PRODUCTION);
        assert!(matches!(t.record(true, false), NextTry::Again(_)));
        assert!(matches!(t.record(true, false), NextTry::Again(_)));
        assert_eq!(t.record(true, true), NextTry::Done(Directories::Removed));
        assert_eq!(t.attempts(), 3);
        let mut t = CleanupTries::start(CleanupSchedule::PRODUCTION);
        for _ in 1..=9 {
            assert!(matches!(t.record(false, false), NextTry::Again(_)));
        }
        assert_eq!(t.record(true, true), NextTry::Done(Directories::Removed));
    }

    /// The count saturates, never wraps or panics, and a saturated count is past the cap.
    #[test]
    fn the_attempt_count_saturates() {
        let mut t = CleanupTries {
            attempts: u32::MAX,
            ..CleanupTries::start(CleanupSchedule::PRODUCTION)
        };
        assert_eq!(t.record(false, false), NextTry::Abandoned);
        assert_eq!(t.attempts(), u32::MAX);
    }

    /// Both containers must be gone: a probe or a container still to be removed keeps the
    /// cleanup holding the claim.
    #[test]
    fn the_containers_are_gone_only_when_neither_is_left() {
        assert!(containers_gone(None, None));
        assert!(!containers_gone(Some("sp-probe-ws-a"), None));
        assert!(!containers_gone(None, Some("sp-ws-a")));
        assert!(!containers_gone(Some("sp-probe-ws-a"), Some("sp-ws-a")));
    }

    /// `sandbox.cleanup_abandoned` is denied, names only what may still exist, the tries and
    /// the directories, and carries the last error as its detail; an instance's names the
    /// instance.
    #[test]
    fn the_abandoned_entry_is_denied_and_names_what_is_left() {
        let s = Subject::Session(sid("s-4"));
        let left = Made {
            probe: None,
            container: Some("sp-ws-s-4".into()),
        };
        let e = abandoned_entry(
            &s,
            Role::Workspace,
            &left,
            10,
            Directories::Kept,
            "podman rm: refused".into(),
        );
        assert_eq!(e.event(), "sandbox.cleanup_abandoned");
        assert_eq!(e.decision_value(), Some("deny"));
        assert_eq!(
            e.resolved(&sally_core::audit::Redactor::default()),
            serde_json::json!({
                "role": "workspace",
                "container": "sp-ws-s-4",
                "probe": null,
                "attempts": 10,
                "directories": "kept",
                "detail": "podman rm: refused",
            })
        );
        assert!(format!("{e:?}").contains("\"s-4\""));
        let i = Subject::Instance(sid("i-4"));
        let left = Made {
            probe: Some("sp-probe-infer-i-4".into()),
            container: None,
        };
        let e = abandoned_entry(
            &i,
            Role::Inference,
            &left,
            10,
            Directories::Removed,
            "x".into(),
        );
        assert_eq!(
            e.resolved(&sally_core::audit::Redactor::default()),
            serde_json::json!({
                "role": "inference",
                "instance": "i-4",
                "container": null,
                "probe": "sp-probe-infer-i-4",
                "attempts": 10,
                "directories": "removed",
                "detail": "x",
            })
        );
    }

    /// Every role, for the tests that hold a per-role line. A new variant must join it: the
    /// match below stops compiling until someone looks here.
    const ROLES: [Role; 3] = [Role::Workspace, Role::Harness, Role::Inference];

    /// Whether the next start's orphan sweep covers `role`'s container and probe names.
    fn swept(role: Role) -> bool {
        use crate::sandbox::check::container_prefix;
        use crate::sandbox::mount_probe::probe_prefix;
        use crate::sandbox::orphans::SESSION_PREFIXES;
        match role {
            Role::Workspace | Role::Harness | Role::Inference => {}
        }
        [container_prefix(role), probe_prefix(role)]
            .iter()
            .all(|p| SESSION_PREFIXES.contains(p))
    }

    /// The abandon line promises the next start's sweep only for a role whose container and
    /// probe names the sweep covers (an inference instance's are not, TODO(#134)); every role's
    /// line says the cleanup was abandoned and names the directories without promising them
    /// (an abandoned launch keeps them, and no sweep removes them).
    #[test]
    fn the_abandon_line_promises_a_sweep_only_for_a_role_the_sweep_covers() {
        for role in ROLES {
            let line = abandoned_line(role);
            let promised = line.contains("the next start's sweep removes");
            assert_eq!(promised, swept(role), "{role:?}: {line}");
            assert!(
                line.starts_with("a failed launch's cleanup abandoned; "),
                "{role:?}: {line}"
            );
            assert!(
                line.contains("not its directories") || line.contains("directories stay"),
                "{role:?}: {line}"
            );
        }
    }

    /// The line of a handle dropped with its container perhaps left leaves it to the next
    /// start's sweep only for a role whose container and probe names the sweep covers; every
    /// role's line says the container is not confirmed gone.
    #[test]
    fn the_left_line_promises_a_sweep_only_for_a_role_the_sweep_covers() {
        for role in ROLES {
            let line = left_line(role);
            let promised = line.contains("the next start's sweep");
            assert_eq!(promised, swept(role), "{role:?}: {line}");
            assert!(
                line.starts_with("container not confirmed gone"),
                "{role:?}: {line}"
            );
        }
    }

    /// The shared bound is three tries, the one `stop_role_unreceived` already used.
    #[test]
    fn the_bound_after_removal_is_three() {
        assert_eq!(STOP_RETRIES_AFTER_REMOVAL, 3);
    }

    /// A stop's pauses follow the schedule in order, then its last pause repeats with no cap;
    /// round 0 counts as round 1.
    #[test]
    fn a_stops_pauses_follow_the_schedule_then_repeat_the_last() {
        let ms = |n: u64| Duration::from_millis(n);
        let s = CleanupSchedule::with_pauses([1, 2, 3, 4, 5, 6, 7, 8, 9].map(ms));
        assert_eq!(s.stop_pause(0), ms(1));
        for round in 1..=9 {
            assert_eq!(s.stop_pause(round), ms(u64::from(round)), "round {round}");
        }
        for round in [10, 11, 1000, u32::MAX] {
            assert_eq!(s.stop_pause(round), ms(9), "round {round}");
        }
        let p = CleanupSchedule::PRODUCTION;
        assert_eq!(p.stop_pause(1), Duration::from_secs(2));
        assert_eq!(p.stop_pause(u32::MAX), Duration::from_secs(60));
    }

    /// A stop's failed attempts are each logged up to the tenth, then only at each doubling of
    /// the count (20, 40, 80 and so on), however long the stop retries.
    #[test]
    fn a_stops_failed_attempts_are_logged_to_the_tenth_then_at_each_doubling() {
        for n in 1..=10 {
            assert!(logs_failed_stop_attempt(n), "attempt {n}");
        }
        // 10 << 28: the last doubling below `u32::MAX`.
        let doublings = [20, 40, 80, 160, 320, 640, 1280, 10 << 28];
        for n in doublings {
            assert!(logs_failed_stop_attempt(n), "attempt {n}");
        }
        for n in [11, 19, 21, 25, 30, 39, 41, 60, 79, 100, 120, 1000, u32::MAX] {
            assert!(!logs_failed_stop_attempt(n), "attempt {n}");
        }
        let logged = (1..=100_000)
            .filter(|&n| logs_failed_stop_attempt(n))
            .count();
        assert_eq!(logged, 10 + 13, "1..=10, then 20 .. 81920");
        assert_eq!(STOP_ATTEMPTS_LOGGED, 10);
    }

    /// A round of failed attempts is logged when any of its attempts is: its round line goes
    /// with the attempt lines, under the same bound.
    #[test]
    fn a_failed_round_is_logged_when_one_of_its_attempts_is() {
        assert!(logs_a_failed_round(0, 3), "attempts 1-3");
        assert!(logs_a_failed_round(9, 3), "attempts 10-12: the tenth");
        assert!(!logs_a_failed_round(10, 3), "attempts 11-13");
        assert!(!logs_a_failed_round(16, 3), "attempts 17-19");
        assert!(logs_a_failed_round(17, 3), "attempts 18-20: the twentieth");
        assert!(logs_a_failed_round(19, 1), "attempt 20 alone");
        assert!(!logs_a_failed_round(20, 1), "attempt 21 alone");
        assert!(!logs_a_failed_round(9, 0), "a round of no attempts");
        assert!(
            !logs_a_failed_round(u32::MAX, 3),
            "past u32::MAX nothing is logged"
        );
    }

    /// Only a caller's handle is stopped on drop, and only with a runtime; a launcher's stop
    /// that is dropped, or a caller's with no runtime, is reported; an ended one does nothing.
    #[test]
    fn only_a_callers_dropped_handle_is_stopped() {
        assert_eq!(on_drop(Owner::Caller, true), OnDrop::Stop);
        assert_eq!(on_drop(Owner::Caller, false), OnDrop::Report);
        assert_eq!(on_drop(Owner::Launcher, true), OnDrop::Report);
        assert_eq!(on_drop(Owner::Launcher, false), OnDrop::Report);
        assert_eq!(on_drop(Owner::Ended, true), OnDrop::Nothing);
        assert_eq!(on_drop(Owner::Ended, false), OnDrop::Nothing);
    }

    /// A hand-off that records each step it is given, in order. Its `hand_off` stands for the
    /// production spawn.
    #[derive(Default)]
    struct Steps(std::sync::Mutex<Vec<String>>);

    impl Steps {
        fn push(&self, step: String) {
            self.0.lock().unwrap().push(step);
        }

        fn taken(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    impl HandOff for Steps {
        type Key = &'static str;
        type Progress = Option<String>;

        fn begins(&self, key: &&'static str, made: &Option<String>, how: Unwound) {
            self.push(format!("begins {key} {made:?} {how:?}"));
        }

        fn hand_off(this: &Arc<Self>, key: &'static str, made: Option<String>, how: Unwound) {
            this.push(format!("hand_off {key} {made:?} {how:?}"));
        }

        fn left(&self, key: &&'static str, made: &Option<String>) {
            self.push(format!("left {key} {made:?}"));
        }
    }

    const NAME: &str = "sp-ws-s-1";

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// RT-AG-08b (issue 113's remainder): a launch task that records its container's name and
    /// then panics hands that name to the cleanup exactly once, its line and unconfirmed id
    /// (`begins`) before the hand-off.
    #[test]
    fn a_launch_task_that_panics_hands_what_it_made_to_the_cleanup_once() {
        let to = Arc::new(Steps::default());
        let t = Arc::clone(&to);
        let got = rt().block_on(async move {
            tokio::spawn(async move {
                let mut guard = Unwind::arm(t, "s-1", None);
                *guard.made() = Some(NAME.to_owned());
                tokio::task::yield_now().await;
                panic!("the launch task panics");
            })
            .await
        });
        assert!(got.unwrap_err().is_panic());
        assert_eq!(
            to.taken(),
            [
                format!("begins s-1 Some({NAME:?}) Panicked"),
                format!("hand_off s-1 Some({NAME:?}) Panicked"),
            ]
        );
    }

    /// The same for a launch task aborted while it waits, without a panic: only the line says
    /// so.
    #[test]
    fn an_aborted_launch_task_hands_what_it_made_to_the_cleanup_once() {
        let to = Arc::new(Steps::default());
        let t = Arc::clone(&to);
        rt().block_on(async move {
            let (armed, ready) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let mut guard = Unwind::arm(t, "s-1", None);
                *guard.made() = Some(NAME.to_owned());
                let _ = armed.send(());
                std::future::pending::<()>().await;
                drop(guard);
            });
            ready.await.unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        });
        assert_eq!(
            to.taken(),
            [
                format!("begins s-1 Some({NAME:?}) Dropped"),
                format!("hand_off s-1 Some({NAME:?}) Dropped"),
            ]
        );
    }

    /// A lost launch's detail: the panic message the watcher read, whatever the guard saw; a
    /// cancelled join, or nothing read of a task dropped without a panic, is the cancelled
    /// literal; nothing read of a task that panicked is the panicked literal.
    #[test]
    fn a_lost_launch_detail_is_the_panic_message_or_a_literal() {
        let message = || Some(Ended::Panicked("boom".into()));
        assert_eq!(lost_detail(message(), Unwound::Panicked), "boom");
        assert_eq!(lost_detail(message(), Unwound::Dropped), "boom");
        for how in [Unwound::Panicked, Unwound::Dropped] {
            assert_eq!(
                lost_detail(Some(Ended::Cancelled), how),
                crash::JOIN_CANCELLED
            );
        }
        assert_eq!(lost_detail(None, Unwound::Dropped), crash::JOIN_CANCELLED);
        assert_eq!(lost_detail(None, Unwound::Panicked), crash::JOIN_PANICKED);
    }

    /// A lost task's ending, printed for debugging, names a panic message's size, never its
    /// text (the message may carry what only the refusal's redaction should see).
    #[test]
    fn a_lost_task_ending_debug_never_shows_the_message() {
        let shown = format!("{:?}", Ended::Panicked("sp-secret-text".into()));
        assert_eq!(shown, "Panicked(<14 bytes>)");
        assert_eq!(format!("{:?}", Ended::Cancelled), "Cancelled");
    }

    /// The watcher reads a panicked join as its message, held as every panic message is (a
    /// message past `MAX_HELD` is withheld whole, never cut), and a cancelled join as cancelled.
    #[test]
    fn a_joined_launch_task_is_read_as_its_message_or_cancelled() {
        let (panicked, long, cancelled) = rt().block_on(async {
            let p = tokio::spawn(async { panic!("sp-lost-message") }).await;
            let huge = "x".repeat(crash::MAX_HELD + 1);
            let l = tokio::spawn(async move { std::panic::panic_any(huge) }).await;
            let c = tokio::spawn(std::future::pending::<()>());
            c.abort();
            (p, l, c.await)
        });
        assert_eq!(
            Ended::of(panicked.unwrap_err()),
            Ended::Panicked("sp-lost-message".into())
        );
        assert_eq!(
            Ended::of(long.unwrap_err()),
            Ended::Panicked(format!(
                "panic payload of {} bytes withheld",
                crash::MAX_HELD + 1
            ))
        );
        assert_eq!(Ended::of(cancelled.unwrap_err()), Ended::Cancelled);
    }

    /// A lost launch's refusal shows its panic message as `session.crash` shows one: masked whole
    /// first, then cut at `MAX_PAYLOAD` (a form that straddles the cut is never left in part),
    /// with `launch-lost` as its reason. Any other refusal keeps the error's text, cut at the
    /// launch detail's longer cap.
    #[test]
    fn a_lost_launch_refusal_masks_its_message_before_the_payload_cut() {
        let form = "sp-form-straddling-the-cut-0123456789";
        let head = "m".repeat(crash::MAX_PAYLOAD - 10);
        let message = format!("{head}{form}{}", "t".repeat(3000));
        let lost = super::super::LaunchError::Lost(sid("s-6"));
        let subject = Subject::Session(sid("s-6"));
        let entry = refusal(
            &subject,
            Role::Workspace,
            &lost,
            Some(message.clone()),
            "removed".into(),
        );
        let redactor = sally_core::audit::Redactor::new([("TOKEN", form)]);
        let args = entry.resolved(&redactor);
        assert_eq!(args["reason"], "launch-lost");
        assert_eq!(args["cleanup"], "removed");
        let detail = args["detail"].as_str().unwrap();
        // Masked first: what the cut leaves after the head is the placeholder's start, never
        // the form's (a cut first would leave a part of the form no mask matches).
        assert!(detail.starts_with(&format!("{head}[REDACTED")), "{detail}");
        assert!(!detail.contains("sp-form"), "{detail}");
        assert!(
            detail.len() <= crash::MAX_PAYLOAD + '…'.len_utf8(),
            "{detail}"
        );

        let other = super::super::LaunchError::Internal("t".repeat(3000));
        let entry = refusal(&subject, Role::Workspace, &other, None, "removed".into());
        let args = entry.resolved(&sally_core::audit::Redactor::default());
        assert_eq!(args["reason"], "internal");
        assert_eq!(args["detail"], other.to_string());
    }

    /// A guard disarmed, by the launch task or by its cleanup, hands nothing and reports
    /// nothing: the caller gets back what it held.
    #[test]
    fn a_disarmed_guard_hands_nothing() {
        let to = Arc::new(Steps::default());
        rt().block_on(async {
            let mut armed = Unwind::arm(Arc::clone(&to), "s-1", None);
            *armed.made() = Some(NAME.to_owned());
            assert_eq!(armed.key(), &"s-1");
            assert_eq!(armed.disarm(), Some(NAME.to_owned()));
            let cleanup = Unwind::for_cleanup(Arc::clone(&to), "s-2", Some(NAME.to_owned()));
            assert_eq!(cleanup.disarm(), Some(NAME.to_owned()));
        });
        assert!(to.taken().is_empty(), "{:?}", to.taken());
    }

    /// An unwound launch's oplog line names its role's container when its name was recorded,
    /// else its mount-link probe, else none.
    #[test]
    fn an_unwound_launch_names_the_container_it_made() {
        assert_eq!(made_name(Some(NAME), Some("sp-probe-s-1")), NAME);
        assert_eq!(made_name(Some(NAME), None), NAME);
        assert_eq!(made_name(None, Some("sp-probe-s-1")), "sp-probe-s-1");
        assert_eq!(made_name(None, None), "none");
    }

    /// A failed launch's claim is freed once, and only after a cleanup that removed everything:
    /// a cleanup run again after the claim was freed leaves it (a newer harness of the session
    /// may hold it by then), and an incomplete cleanup keeps it.
    #[test]
    fn a_failed_launchs_claim_is_freed_once_and_only_after_a_full_cleanup() {
        let mut unclaimed = false;
        assert!(
            !free_claim_once(false, &mut unclaimed),
            "an incomplete cleanup"
        );
        assert!(!unclaimed);
        assert!(
            free_claim_once(true, &mut unclaimed),
            "the first full cleanup"
        );
        assert!(unclaimed);
        assert!(
            !free_claim_once(true, &mut unclaimed),
            "a cleanup run again"
        );
        assert!(!free_claim_once(false, &mut unclaimed));
        assert!(unclaimed);
    }

    /// A launch task's guard dropped where no runtime runs (a plain thread) reports what is
    /// left and spawns nothing.
    #[test]
    fn a_guard_dropped_with_no_runtime_reports_and_hands_nothing() {
        let to = Arc::new(Steps::default());
        let t = Arc::clone(&to);
        std::thread::spawn(move || drop(Unwind::arm(t, "s-1", Some(NAME.to_owned()))))
            .join()
            .unwrap();
        assert_eq!(to.taken(), [format!("left s-1 Some({NAME:?})")]);
    }

    /// A cleanup's guard dropped with a runtime, by a panic or by an abort, reports what is
    /// left and never hands it off again; whether the thread panics is no input of that
    /// decision.
    #[test]
    fn a_cleanups_guard_dropped_reports_and_never_hands_off_again() {
        let to = Arc::new(Steps::default());
        let t = Arc::clone(&to);
        let got = rt().block_on(async move {
            tokio::spawn(async move {
                let _guard = Unwind::for_cleanup(t, "s-1", Some(NAME.to_owned()));
                tokio::task::yield_now().await;
                panic!("the cleanup panics");
            })
            .await
        });
        assert!(got.unwrap_err().is_panic());
        let t = Arc::clone(&to);
        rt().block_on(async move {
            drop(Unwind::for_cleanup(t, "s-2", None));
        });
        assert_eq!(
            to.taken(),
            [
                format!("left s-1 Some({NAME:?})"),
                "left s-2 None".to_owned()
            ]
        );
    }

    /// The strict probe: exit 0 present, exit 1 absent, an error unknown; a failed stop is
    /// audited when present or unknown, never when absent (RT-AUD-03).
    #[test]
    fn a_failed_stop_is_audited_unless_the_probe_says_gone() {
        assert_eq!(Presence::of(&Ok::<_, ()>(true)), Presence::Present);
        assert_eq!(Presence::of(&Ok::<_, ()>(false)), Presence::Absent);
        assert_eq!(Presence::of(&Err::<bool, _>(())), Presence::Unknown);
        assert!(Presence::Present.audits_a_failed_stop());
        assert!(Presence::Unknown.audits_a_failed_stop());
        assert!(!Presence::Absent.audits_a_failed_stop());
    }

    /// `sandbox.stop_failed` is denied and names the role, the container, the tries and the
    /// last error; an instance's names the instance.
    #[test]
    fn the_stop_failed_entry_is_denied_and_names_the_container() {
        let e = stop_failed_entry(
            &Subject::Session(sid("s-5")),
            Role::Workspace,
            "sp-ws-s-5",
            3,
            "podman rm: refused".into(),
        );
        assert_eq!(e.event(), "sandbox.stop_failed");
        assert_eq!(e.decision_value(), Some("deny"));
        assert_eq!(
            e.resolved(&sally_core::audit::Redactor::default()),
            serde_json::json!({
                "role": "workspace",
                "container": "sp-ws-s-5",
                "attempts": 3,
                "detail": "podman rm: refused",
            })
        );
        assert!(format!("{e:?}").contains("\"s-5\""));
        let e = stop_failed_entry(
            &Subject::Instance(sid("i-5")),
            Role::Inference,
            "sp-infer-i-5",
            1,
            "x".into(),
        );
        assert_eq!(
            e.resolved(&sally_core::audit::Redactor::default()),
            serde_json::json!({
                "role": "inference",
                "instance": "i-5",
                "container": "sp-infer-i-5",
                "attempts": 1,
                "detail": "x",
            })
        );
    }

    /// `sandbox.cleaned` names the role and what the cleanup handled, with no decision
    /// and no podman text; an instance's carries the instance.
    #[test]
    fn the_cleaned_entry_names_what_was_cleaned_and_carries_no_decision() {
        let s = Subject::Session(sid("s-3"));
        let made = Made {
            probe: None,
            container: Some("sp-ws-s-3".into()),
        };
        let e = cleaned_entry(&s, Role::Workspace, &made, 2, Directories::Removed);
        assert_eq!(e.event(), "sandbox.cleaned");
        assert_eq!(e.decision_value(), None);
        assert_eq!(
            e.resolved(&sally_core::audit::Redactor::default()),
            serde_json::json!({
                "role": "workspace",
                "container": "sp-ws-s-3",
                "probe": null,
                "attempts": 2,
                "directories": "removed",
            })
        );
        assert!(format!("{e:?}").contains("\"s-3\""));
        let i = Subject::Instance(sid("i-3"));
        let made = Made {
            probe: Some("sp-probe-infer-i-3".into()),
            container: None,
        };
        let e = cleaned_entry(&i, Role::Inference, &made, 7, Directories::Kept);
        assert_eq!(
            e.resolved(&sally_core::audit::Redactor::default()),
            serde_json::json!({
                "role": "inference",
                "instance": "i-3",
                "container": null,
                "probe": "sp-probe-infer-i-3",
                "attempts": 7,
                "directories": "kept",
            })
        );
    }

    #[test]
    fn a_pin_holds_until_its_object_is_replaced() {
        let (dir, _gone) = scratch("swap");
        let p = dir.join("sock");
        std::fs::create_dir(&p).unwrap();
        let pin = HostPin::dir(&p, "/run/sallyport").unwrap();
        let meta = std::fs::symlink_metadata(&p).unwrap();
        assert_eq!(
            pin.expect(),
            Expect {
                guest: "/run/sallyport".into(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        );
        pin.recheck().unwrap();
        std::fs::rename(&p, dir.join("old")).unwrap();
        std::fs::create_dir(&p).unwrap();
        let e = pin.recheck().unwrap_err();
        assert_eq!(e.path, p.display().to_string());
        assert!(e.msg.starts_with("shows "), "{e}");
        assert!(
            e.msg
                .ends_with(&format!("pinned {}:{}", meta.dev(), meta.ino())),
            "{e}"
        );
        std::fs::remove_dir(&p).unwrap();
        assert!(pin.recheck().is_err(), "gone");
    }

    /// A symlink is refused at the pin and at the re-check, at the end of the path or inside it.
    #[test]
    fn a_symlink_anywhere_on_the_path_is_refused() {
        let (dir, _gone) = scratch("link");
        std::fs::create_dir(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let last = HostPin::dir(&dir.join("link"), "/g").unwrap_err();
        assert_eq!(last.msg, "not a directory");
        std::fs::create_dir(dir.join("real/sub")).unwrap();
        assert!(HostPin::dir(&dir.join("link/sub"), "/g").is_err());
        std::fs::write(dir.join("real/file"), b"").unwrap();
        let file = HostPin::dir(&dir.join("real/file"), "/g").unwrap_err();
        assert_eq!(file.msg, "not a directory");
        let pin = HostPin::dir(&dir.join("real/sub"), "/g").unwrap();
        std::fs::rename(dir.join("real"), dir.join("moved")).unwrap();
        std::os::unix::fs::symlink(dir.join("moved"), dir.join("real")).unwrap();
        assert!(pin.recheck().is_err(), "the same inode through a symlink");
    }

    #[test]
    fn a_model_pin_keeps_the_identity_of_its_import() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, _gone) = scratch("model");
        let digest = "b".repeat(64);
        let blob = dir.join("sha256").join(&digest);
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, b"GGUF").unwrap();
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o444)).unwrap();
        let m = VerifiedModel::pin(&dir, &digest).unwrap();
        let pin = HostPin::model(&m, "/models/model.gguf");
        let (dev, ino) = m.identity();
        assert_eq!(
            pin.expect(),
            Expect {
                guest: "/models/model.gguf".into(),
                dev,
                ino,
            }
        );
        pin.recheck().unwrap();
        // Written before the rename, so both inodes exist at once: never the same number.
        let new = dir.join("new");
        std::fs::write(&new, b"GGUF").unwrap();
        std::fs::rename(&new, &blob).unwrap();
        assert!(pin.recheck().is_err(), "a new file at the same path");
    }
}
