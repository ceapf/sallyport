//! The session registry (Task 12): it starts sessions in a fixed order, supervises
//! each one in its own task ([`super::supervise`]), and ends it exactly once.
//!
//! Start: the session id minted and its paths made → audit what the validation accepted
//! ([`super::accepted`]: one `manifest.acknowledged_risk` per acknowledgement in effect, then
//! `manifest.warn`) → `launch_workspace` (overlap and fd budget reserved, `sandbox.launch`
//! audited) → the init's exit watch → approvals, tools and the agent server built in memory → audit
//! `session.start`, which names the model (`{kind: "none"}` without one) → bind `agent.sock`
//! (0600) in the session's harness socket directory → listen. With a model the session is listed
//! with nothing bound, and `model.rs` goes on: the instance, its engine ready, `agent.sock` and
//! `llm.sock` bound and served together, then the harness if one was asked for. A failed append of
//! what the validation accepted, or one whose task failed, launches nothing: the session's log
//! keeps the entries written before it, with no `sandbox.launch` or `sandbox.refuse` after them,
//! and the caller's error names the session and the entry (the control log's `session.refuse`,
//! `start-failed`). A failed launch is the launcher's `sandbox.refuse` only; a failed
//! `session.start` append binds nothing, writes a best-effort `session.stop` (`start-failed`: the
//! entry may have reached the log) and stops the workspace; any failure after it ends the session
//! with `start-failed`. Every `session.start` gets one `session.stop`, never two (one that the log
//! refuses gets one more try before `session.closed`, but for that best-effort one). A start
//! runs in its own task: a caller that goes away mid-start leaves nothing half-made. Before the
//! launch, after it and after `session.start` it looks whether its client left, `sallyd` stops or
//! the session's time ran out ([`super::cause`]), and then ends the session for that reason.
//!
//! A session is listed closing from its stop's first step until its end, with the containers the
//! stop waits for. A workspace that cannot be confirmed gone, whether its session started or not,
//! keeps its claims and its disk watchdog meanwhile; a later stop request or
//! [`Registry::shutdown`] retries it, and shutdown counts what is still unconfirmed.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use sally_core::audit::{Actor, AuditError, NewEntry};
use sally_core::manifest::{AuditLevel, AuditRecord, ByteSize, Validated, ValidatedManifest};
use sally_proto::{ModelKind, SessionModel};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::accepted;
use super::alone::{Claimed, Claims, NotAlone, beside};
use super::cause::{ClientLeft, ended_by, ends_unstarted};
use super::exit::Exit;
use super::instance::{Message, RoleLeft, in_stop_order};
use super::model::{LLM_SOCK, ModelSession, ModelStart};
use super::rounds::why;
use super::supervise::{EndLeft, StopLeft, Stopping, Supervised, WorkspaceLeft};
use super::taking::NotTaken;
use super::types::{StopReason, fresh_id};
use crate::approvals::Gated;
use crate::approvals::action::{ActionKey, ContentKey};
use crate::approvals::policy::Policy;
use crate::approvals::queue::{self, Approver, Desk, Limits};
use crate::daemon::bundled::Bundled;
use crate::daemon::crash::CrashReporter;
use crate::egress::net::bind;
use crate::llm::engine::{Engine, Loss};
use crate::llm::scripted::Script;
use crate::oplog::Oplog;
use crate::recording::{self, BeginError, Recording};
use crate::rpc::agent::Agent;
use crate::rpc::chat::HostChat;
use crate::rpc::drive::{CallFn, Driver};
use crate::rpc::line::{Line, LineParts};
use crate::rpc::record::Recorder;
use crate::sandbox::budget::HostMemory;
use crate::sandbox::threads::StuckThreads;
use crate::sandbox::{
    ArgvError, AuditSink, EngineKind, InstanceSocket, LaunchError, Launcher, ModelRefusal, Podman,
    Role, Running, SessionPaths, Stand, UserIds, WorkspaceRequest,
};
use crate::tools::exec::PodmanExec;
use crate::tools::ops::Ops;
use crate::tools::{self, FetchParts, Parts, Tools};

/// The session's tool socket in its harness socket directory.
pub const AGENT_SOCK: &str = "agent.sock";
/// Messages (stop requests, the attach of an instance or a harness, its servers) queued per
/// session.
const REQUESTS: usize = 16;
/// The oplog component.
pub(super) const LOG: &str = "session";

/// What the registry is built from.
pub struct RegistryParts {
    /// The sandbox launcher.
    pub launcher: Arc<Launcher>,
    /// The audit log (the launcher's own sink).
    pub audit: Arc<dyn AuditSink>,
    /// Hermetic podman, for the `shell` tool.
    pub podman: Podman,
    /// The host user: the workspace's `--user`, and the only peer `agent.sock` accepts.
    pub ids: UserIds,
    /// `$XDG_RUNTIME_DIR/sallyport`.
    pub sockets: PathBuf,
    /// `~/.local/share/sallyport`.
    pub data: PathBuf,
    /// The bundled images `images.lock` names. A manifest without `runtime.image` gets the
    /// workspace image; with none the launcher refuses it `no-default-image`.
    pub images: Bundled,
    /// The host's total memory: the containers of one session with a model are limited to at
    /// most three quarters of it together, whatever other sessions are live.
    pub host_memory: ByteSize,
    /// The operational log.
    pub oplog: Oplog,
    /// Where every session's prompts go: the daemon's one [`Hub`](crate::approvals::hub::Hub).
    /// With no client attached to it, prompts are denied `no-approver`.
    pub approver: Arc<dyn Approver>,
    /// The daemon's crash reporter: a panic in a supervisor is not a session's, so `sallyd`
    /// stops every session and exits.
    pub crash: CrashReporter,
    /// Prefix of every session id (`<scope>-<hex>`); empty in production. Test fixtures scope
    /// their sessions as they scope `Launcher::remove_orphans`.
    pub scope: String,
}

/// Where a session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Started and not yet stopping.
    Running,
    /// Stopping, from the stop's first step until every container of it is confirmed gone and its
    /// last entry written; a stop request retries what is left at once.
    Closing,
}

/// A live session, as `sessions.list` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// The session id.
    pub id: String,
    /// The manifest's `name`.
    pub manifest: String,
    /// The workspace container's name.
    pub container: String,
    /// Where it is.
    pub state: SessionState,
    /// The containers a closing session's stop has not confirmed gone, in the order it takes
    /// them. Empty while closing: only its last folders or entries are left.
    pub waiting_for: Vec<String>,
    /// Its model.
    pub model: SessionModel,
}

/// Why a session did not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// `sallyd` is shutting down.
    #[error("sallyd is shutting down")]
    ShuttingDown,
    /// The memory limits of the session's containers together are more than the host's share;
    /// nothing of it was made.
    #[error(transparent)]
    HostMemory(HostMemory),
    /// Too many threads of ended sessions are still there for a session with a model; nothing of it
    /// was made.
    #[error(transparent)]
    StuckThreads(StuckThreads),
    /// A recorded session runs alone; nothing of this one was made.
    #[error(transparent)]
    Alone(NotAlone),
    /// The manifest asks for a recording and the start brings no key for one, or the other way
    /// round: a create is refused over that before it gets here. Nothing of the session was made.
    #[error("the manifest's audit.record and the start disagree on a recording")]
    NotAsked,
    /// No session id could be drawn.
    #[error("session id: {0}")]
    Id(#[source] io::Error),
    /// No key for the session's action digests or for its contents could be drawn; nothing of it
    /// was made.
    #[error("session key: {0}")]
    Key(#[source] io::Error),
    /// The session's paths could not be formed.
    #[error("session paths: {0}")]
    Paths(#[source] ArgvError),
    /// The workspace, the instance or the harness was refused (`sandbox.refuse` is audited).
    #[error(transparent)]
    Launch(#[from] LaunchError),
    /// The container ended before the session started.
    #[error("the container ended before the session started: {source}")]
    Exited {
        /// The session the start minted; the refusal names it.
        id: String,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// An entry of the start could not be audited: a record of what the validation accepted
    /// (nothing was launched), or `session.start` (nothing was bound and the workspace was
    /// stopped).
    #[error("audit: {event}: {source}")]
    Audit {
        /// The session the start minted; the refusal names it.
        id: String,
        /// The entry that could not be appended.
        event: String,
        /// Why.
        #[source]
        source: AuditError,
    },
    /// `agent.sock` could not be bound; the session ended `start-failed`.
    #[error("{AGENT_SOCK}: {source}")]
    Socket {
        /// The session the start minted; the refusal names it.
        id: String,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The engine of the session's model never got ready; the session ended `start-failed`, and
    /// its `infer.unload` says why.
    #[error("the model's engine did not get ready: {loss}{}", kind.possible_cause())]
    Engine {
        /// The session the start minted; the refusal names it.
        id: String,
        /// What it was to compute on.
        kind: EngineKind,
        /// Why.
        #[source]
        loss: Loss,
    },
    /// `llm.sock` could not be bound; the session ended `start-failed`.
    #[error("{LLM_SOCK}: {source}")]
    ModelSocket {
        /// The session the start minted; the refusal names it.
        id: String,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The harness has no output channel: its socket could not be bound, or its entry did not open
    /// its three connections as it has to; the session ended `start-failed`.
    #[error("the harness's output: {source}")]
    Output {
        /// The session the start minted; the refusal names it.
        id: String,
        /// Why.
        #[source]
        source: NotTaken,
    },
    /// The file of the session's recording could not be made: the workspace was stopped, and no
    /// `session.start` was written.
    #[error("the session's recording: {source}")]
    Recording {
        /// The session the start minted; the refusal names it.
        id: String,
        /// Why.
        #[source]
        source: BeginError,
    },
    /// The session's end began while it started, for a reason of its own (a stop by id,
    /// `runtime.timeout`, `sallyd`'s stop). Its log names it, and says whether its stop
    /// succeeded; with nothing launched, the operational log does.
    #[error("the session was ended before its start was done; the logs say why")]
    Stopped {
        /// The session the start minted; the refusal names it.
        id: String,
    },
    /// The start's client left before anything was launched.
    #[error("the client left before the session was launched")]
    Unwanted {
        /// The session, once one was minted: its log may hold what the validation accepted, and
        /// nothing of a launch.
        id: Option<String>,
    },
    /// The start's client left after the workspace was launched, and the session's stop was
    /// tried: it ended `disconnect`, unless something else ended it first.
    #[error("the client left while the session started")]
    Left {
        /// The session the start minted.
        id: String,
        /// How its stop ended.
        stop: StopOutcome,
    },
    /// An audit append's task failed: a daemon-chosen text, never tokio's, which quotes the
    /// panic message escaped before any mask.
    #[error("audit task: {event}: {text}")]
    Join {
        /// The session the start minted; the refusal names it.
        id: String,
        /// The entry whose append's task failed.
        event: String,
        /// The fixed text for the failure.
        text: &'static str,
    },
    /// The start's own task ended without an answer (it panicked; `sallyd` is stopping).
    #[error("the start task ended: {0}")]
    Task(#[source] oneshot::error::RecvError),
}

/// How a stop ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopOutcome {
    /// Every container of the session is gone and the session released.
    Stopped,
    /// A container could not be confirmed gone, or operations of the session still run; the
    /// session stays listed as closing.
    Failed(String),
}

pub(super) type Reply = oneshot::Sender<StopOutcome>;

/// The server of a session's tools: what `agent.sock` serves, and a driver's calls go through.
pub(super) type SessionAgent = Agent<Gated<Tools<PodmanExec>>>;

pub(super) struct Live {
    pub(super) info: SessionInfo,
    /// `None` for a workspace whose session never started.
    desk: Option<Desk>,
    crash: Option<CrashReporter>,
    /// The drive handle of a driven session.
    driver: Option<Arc<Driver>>,
    /// Its line mode; `None` for a workspace whose session never started.
    line: Option<Arc<Line<PodmanExec>>>,
    /// Whether it was started with a harness.
    harness: bool,
    /// The host's door to its model, once its engine is served; none beside a harness.
    chat: Option<Arc<HostChat<Engine<InstanceSocket>>>>,
    requests: mpsc::Sender<Message>,
    /// Its place among the sessions, given back once it is not listed any more: nothing of it is
    /// left then, but for a session whose supervisor died (`alone.rs`).
    _claimed: Claimed,
}

/// A stop request on its way: the session id and where its answer comes.
struct Asked {
    id: String,
    done: oneshot::Receiver<StopOutcome>,
}

/// Every live session of one `sallyd`. Shared as `Arc<Registry>`.
pub struct Registry {
    pub(super) p: RegistryParts,
    live: Mutex<HashMap<String, Live>>,
    /// When [`Registry::shutdown`] began, once it has.
    closing: OnceLock<Instant>,
    /// Held shared by every start from before its `closing` check to its insertion, and once
    /// exclusively by [`Registry::shutdown`] after setting `closing`: no start slips past it.
    starts: RwLock<()>,
    /// Who lives beside whom: a recorded session lives alone.
    claims: Claims,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry").finish_non_exhaustive()
    }
}

impl Registry {
    /// A registry with no sessions.
    #[must_use]
    pub fn new(p: RegistryParts) -> Arc<Self> {
        Arc::new(Self {
            p,
            live: Mutex::new(HashMap::new()),
            closing: OnceLock::new(),
            starts: RwLock::new(()),
            claims: Claims::default(),
        })
    }

    pub(super) fn live(&self) -> std::sync::MutexGuard<'_, HashMap<String, Live>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The live sessions, by id.
    #[must_use]
    pub fn list(&self) -> Vec<SessionInfo> {
        let mut all: Vec<_> = self.live().values().map(|l| l.info.clone()).collect();
        all.sort_by(|a, b| a.id.cmp(&b.id));
        all
    }

    /// The approvals desk of session `id`, for control-side clients.
    #[must_use]
    pub fn desk(&self, id: &str) -> Option<Desk> {
        self.live().get(id).and_then(|l| l.desk.clone())
    }

    /// The drive handle of session `id`: only a session declared driven at start has one.
    #[must_use]
    pub fn driver(&self, id: &str) -> Option<Arc<Driver>> {
        self.live().get(id).and_then(|l| l.driver.clone())
    }

    /// Whether session `id` was started with a harness, from when it is listed.
    #[must_use]
    pub fn has_harness(&self, id: &str) -> bool {
        self.live().get(id).is_some_and(|l| l.harness)
    }

    /// The host's door to the model of session `id`: only a session with a model of the library
    /// and no harness has one, from when its engine is served.
    #[must_use]
    pub fn chat(&self, id: &str) -> Option<Arc<HostChat<Engine<InstanceSocket>>>> {
        self.live().get(id).and_then(|l| l.chat.clone())
    }

    /// Gives session `id`, if it is still listed, the host's door to its model.
    pub(super) fn opens_chat(&self, id: &str, chat: Arc<HostChat<Engine<InstanceSocket>>>) {
        if let Some(l) = self.live().get_mut(id) {
            l.chat = Some(chat);
        }
    }

    /// The crash reporter of session `id`, for a session task started after the session: a panic
    /// it reports ends the session `crash`.
    #[must_use]
    pub fn reporter(&self, id: &str) -> Option<CrashReporter> {
        self.live().get(id).and_then(|l| l.crash.clone())
    }

    /// Appends `entry` of session `sid`'s start; a failure names the session and the entry.
    pub(super) async fn audit(
        &self,
        sid: &str,
        entry: NewEntry,
        level: AuditLevel,
    ) -> Result<(), StartError> {
        let event = entry.event().to_owned();
        let sink = Arc::clone(&self.p.audit);
        match tokio::task::spawn_blocking(move || sink.append(entry, level)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(source)) => Err(StartError::Audit {
                id: sid.to_owned(),
                event,
                source,
            }),
            Err(e) => Err(StartError::Join {
                id: sid.to_owned(),
                event,
                text: crate::daemon::crash::join_text(&e),
            }),
        }
    }

    /// Starts a session from the validator's whole verdict `validated` (the manifest with its
    /// warnings, so none can be dropped by omission) and returns it once `agent.sock` is served.
    /// The start runs in a task of its own: dropping this future does not interrupt it.
    ///
    /// # Errors
    /// [`StartError`]. Nothing of the session is left running, except a container that could not
    /// be confirmed gone (listed as closing).
    pub async fn start(
        self: &Arc<Self>,
        validated: Arc<Validated>,
    ) -> Result<SessionInfo, StartError> {
        self.start_with(validated, None).await
    }

    /// [`start`](Self::start) of a session whose chats `source` answers, for a client that may
    /// leave (`left`) before the start is answered. The start then ends the session,
    /// `disconnect`, and is answered [`StartError::Left`] once that stop ended or failed, or
    /// [`StartError::Unwanted`] with nothing launched. It looks at the signal, and at
    /// [`Registry::shutdown`], before the workspace's launch, after it, after `session.start` and
    /// before a harness's launch: a launch under way is not cut, and what it made is removed. A
    /// client that leaves as the start succeeds may still be answered `Ok`: the caller ends that
    /// session.
    ///
    /// # Errors
    /// [`StartError`], as for [`start`](Self::start).
    pub async fn start_watched(
        self: &Arc<Self>,
        validated: Arc<Validated>,
        source: ChatSource,
        left: ClientLeft,
    ) -> Result<SessionInfo, StartError> {
        let this = Arc::clone(self);
        let (tx, rx) = oneshot::channel();
        self.p.crash.spawn("session", async move {
            let _ = tx.send(this.start_owned(validated, source, left).await);
        });
        rx.await.map_err(StartError::Task)?
    }

    /// [`start`](Self::start) of a session whose harness is served `model`: answered once its
    /// engine is ready and `llm.sock` is served too, and its supervisor has the harness, if one was
    /// asked for (`model.rs`). For tests: a create starts one by
    /// [`start_watched`](Self::start_watched), as this does with a client that stays.
    ///
    /// # Errors
    /// [`StartError`], as for [`start`](Self::start); a failure of the model's start is answered
    /// once the session has ended, or its stop has failed.
    pub async fn start_with_model(
        self: &Arc<Self>,
        validated: Arc<Validated>,
        model: ModelStart,
    ) -> Result<SessionInfo, StartError> {
        let source = ChatSource::Model(Box::new(model));
        self.start_watched(validated, source, ClientLeft::default())
            .await
    }

    /// [`start`](Self::start), declared driven when there is a `script`.
    ///
    /// # Errors
    /// [`StartError`], as for [`start`](Self::start).
    pub async fn start_with(
        self: &Arc<Self>,
        validated: Arc<Validated>,
        script: Option<Script>,
    ) -> Result<SessionInfo, StartError> {
        self.start_watched(validated, script.into(), ClientLeft::default())
            .await
    }

    /// Why a start has to end now, if it has to: `deadline` is when its session's time runs out,
    /// once that counts.
    pub(super) fn cause(&self, left: &ClientLeft, deadline: Option<Instant>) -> Option<StopReason> {
        // The clock last: a cause that came first is then never later than it.
        let (left, closing) = (left.at(), self.closing.get().copied());
        ended_by(Instant::now(), left, closing, deadline)
    }

    /// With a script the session is declared driven: it serves no socket of the harness's, its
    /// recorder writes the harness's entries as the driver's, and a [`Driver`] answers
    /// `sessions.drive`.
    async fn start_owned(
        self: Arc<Self>,
        validated: Arc<Validated>,
        source: ChatSource,
        left: ClientLeft,
    ) -> Result<SessionInfo, StartError> {
        let (shown, recorded) = (source.shown(), source.recorded());
        let (script, mut model) = match source {
            ChatSource::None => (None, None),
            ChatSource::Script(s) => (Some(s), None),
            ChatSource::Model(m) => (None, Some(*m)),
        };
        let start = self.starts.read().await;
        if let Some(reason) = self.cause(&left, None) {
            return Err(unlaunched(reason, None));
        }
        let recording = model.as_mut().and_then(|m| m.recording.take());
        let asks = validated.manifest.manifest().audit.record == AuditRecord::Conversation;
        if asks != recording.is_some() {
            return Err(StartError::NotAsked);
        }
        let claimed = self.claims.take(asks).map_err(StartError::Alone)?;
        // A start that failed gave its claim back, and is among these until its containers are gone.
        let unconfirmed = self.p.launcher.unconfirmed_containers();
        beside(&unconfirmed, asks).map_err(StartError::Alone)?;
        // Once, before anything of the session exists. Without a model it has one container, whose
        // memory the validation bounded: a harness comes with a model only (`ModelStart`).
        if let Some(m) = &model {
            let workspace = validated.manifest.manifest().runtime.memory;
            let host = self.p.host_memory.bytes();
            let launcher = &self.p.launcher;
            launcher.admits_model(workspace.bytes(), m.size.memory, host)?;
        }
        let id = fresh_id(&self.p.scope).map_err(StartError::Id)?;
        let sid = id.as_str().to_owned();
        let key = ActionKey::fresh().map_err(StartError::Key)?;
        let contents = ContentKey::fresh().map_err(StartError::Key)?;
        let paths =
            SessionPaths::new(id, &self.p.sockets, &self.p.data).map_err(StartError::Paths)?;
        // What the validation accepted, recorded before anything is launched (SI-4): a failed
        // append refuses the start with nothing launched.
        let level = validated.manifest.manifest().audit.level;
        for entry in accepted::entries(&sid, &validated) {
            self.audit(&sid, entry, level).await?;
        }
        if let Some(reason) = self.cause(&left, None) {
            // The create that would record the refusal may be gone too, at `sallyd`'s stop.
            let fields = [("session", sid.as_str()), ("reason", reason.as_str())];
            self.p.oplog.info(LOG, "session not launched", &fields);
            return Err(unlaunched(reason, Some(sid)));
        }
        // The caller's verdict is usually its last handle: take the manifest without a copy.
        let manifest = Arc::new(
            Arc::try_unwrap(validated)
                .map_or_else(|shared| shared.manifest.clone(), |v| v.manifest),
        );
        let (crash, crashes) = CrashReporter::channel();
        let running = self
            .p
            .launcher
            .launch_workspace(WorkspaceRequest {
                paths,
                manifest: Arc::clone(&manifest),
                default_image: self.p.images.workspace.clone(),
                crash: crash.clone(),
            })
            .await?;
        let v = manifest.manifest();
        let timeout = Duration::from_secs(v.runtime.timeout.as_secs());
        // One clock: the start is inside the session's time, which counts from the instant its
        // workspace's backstop counts from.
        let deadline = running.init_at() + timeout;
        if let Some(reason) = ends_unstarted(self.cause(&left, Some(deadline))) {
            let stop = self.discard(running, &v.name, reason, claimed).await;
            return Err(ended(reason, sid, stop));
        }
        let exit = match Exit::watch(running.init_dir()) {
            Ok(x) => x,
            Err(source) => {
                self.discard(running, &v.name, StopReason::StartFailed, claimed)
                    .await;
                return Err(StartError::Exited { id: sid, source });
            }
        };
        // The file is there, and synced, before `session.start` says that there is a recording.
        let kept = recording::started(recording.as_ref());
        let recording = match recording {
            None => None,
            Some(start) => {
                let folder = running.paths().data_root().to_owned();
                let log = self.p.oplog.clone();
                match Recording::begin(folder, sid.clone(), start, log).await {
                    Ok(begun) => Some(begun),
                    Err(source) => {
                        self.discard(running, &v.name, StopReason::StartFailed, claimed)
                            .await;
                        return Err(StartError::Recording { id: sid, source });
                    }
                }
            }
        };
        let (recording, fault) = recording.unzip();
        // The handle's own tracker, so losing the handle closes what every server below admits.
        let ops = running.ops();
        // The session's one audit handle: its stop seals it with `session.stop`.
        let record = Recorder::of_session(Arc::clone(&self.p.audit), sid.clone(), contents, level)
            .logging(self.p.oplog.clone())
            .ending_in(self.p.launcher.ending(&sid));
        let record = if script.is_some() {
            record.driven()
        } else {
            record
        };
        let (agent, desk) = self.agent(key, &manifest, &running, &record, &ops, &crash);
        // Line mode: the shell tool's runner, its default directory, the session's one audit
        // handle and operations.
        let line = Line::build(LineParts {
            exec: PodmanExec::new(self.p.podman.clone(), &running, ops.clone(), crash.clone()),
            record: record.clone(),
            ops: ops.clone(),
            crash: crash.clone(),
            cwd: tools::default_cwd(&tools::exec::session_mounts(&manifest, &running)),
        });
        let task = model.as_ref().and_then(|m| m.harness.as_ref());
        let task = task.map(|h| &h.task);
        let harness = task.is_some();
        let begun = accepted::started(&record, &v.name, running.name(), &recorded, &kept, task);
        if let Err(e) = self.audit(&sid, begun, level).await {
            self.p
                .oplog
                .error(LOG, "session.start not audited", &[("session", &sid)]);
            // The entry may have reached the log before the error (L6): close it, best effort,
            // through the seal, `session.stop`'s one writer. Nothing of the session runs yet.
            let stop = NewEntry::new(Actor::Sallyd, "session.stop")
                .session(&sid)
                .args(json!({"reason": StopReason::StartFailed.as_str(), "in_flight": 0}));
            record.ends_for(StopReason::StartFailed.as_str());
            let _ = record.seal(stop, Duration::ZERO).await;
            self.discard(running, &v.name, StopReason::StartFailed, claimed)
                .await;
            return Err(e);
        }
        let sock = running.paths().harness_sockets().join(AGENT_SOCK);
        // A driven session binds nothing: the harness has no socket to reach it by.
        let driver = script.map(|s| driver_of(s, &agent, &record, &ops));
        let model = model.map(|m| {
            let session = ModelSession {
                sid: sid.clone(),
                paths: running.paths().clone(),
                manifest: Arc::clone(&manifest),
                level,
                timeout: v.runtime.timeout,
                deadline,
                agent: Arc::clone(&agent),
                record: record.clone(),
                recording: recording.clone().zip(fault),
                ops: ops.clone(),
                crash: crash.clone(),
            };
            (session, m)
        });
        // `first`: the session ends at once, so nothing more of it is made. With a model both
        // sockets come once its engine is ready (`model.rs`).
        let (handle, first, failed) = match self.cause(&left, Some(deadline)) {
            Some(reason) => (None, Some(reason), None),
            None if driver.is_some() || model.is_some() => (None, None, None),
            None => match bind(&sock) {
                Ok(l) => (Some(agent.listen(l, self.p.ids.uid)), None, None),
                Err(e) => (None, Some(StopReason::StartFailed), Some(e)),
            },
        };
        let info = SessionInfo {
            id: sid.clone(),
            manifest: v.name.clone(),
            container: running.name().to_owned(),
            state: SessionState::Running,
            waiting_for: Vec::new(),
            model: shown,
        };
        let (tx, rx) = mpsc::channel(REQUESTS);
        self.live().insert(
            sid.clone(),
            Live {
                info: info.clone(),
                desk: Some(desk.clone()),
                crash: Some(crash),
                driver,
                line: Some(line),
                harness,
                chat: None,
                requests: tx.clone(),
                _claimed: claimed,
            },
        );
        let s = Supervised {
            sid: sid.clone(),
            record,
            recording,
            timeout,
            deadline,
            running,
            agent: handle,
            desk,
            exit,
            crashes,
            requests: rx,
            first,
        };
        let this = Arc::clone(&self);
        self.p
            .crash
            .spawn("session", async move { this.supervise(s).await });
        // The session is listed: a shutdown from now on stops it, and need not wait for the end
        // of this one, or for the model's start, which that stop ends.
        drop((start, tx));
        if let Some(reason) = first {
            let stop = self.stop(&sid, reason).await;
            return Err(match failed {
                Some(source) => StartError::Socket { id: sid, source },
                None => ended(reason, sid, stop.unwrap_or(StopOutcome::Stopped)),
            });
        }
        if let Some((session, model)) = model {
            self.start_model(session, model, &left).await?;
        }
        self.p
            .oplog
            .info(LOG, "session started", &[("session", &sid)]);
        Ok(info)
    }

    /// The session's agent server and approvals desk, built in memory; `key` goes to the
    /// approvals, its one holder.
    fn agent(
        &self,
        key: ActionKey,
        manifest: &Arc<ValidatedManifest>,
        running: &Running,
        rec: &Recorder,
        ops: &Ops,
        crash: &CrashReporter,
    ) -> (Arc<SessionAgent>, Desk) {
        let v = manifest.manifest();
        let sid = running.paths().id().as_str();
        let (gate, desk) = queue::new(
            sid.to_owned(),
            key,
            Policy::from_manifest(manifest),
            Limits::from_manifest(&v.approvals),
            rec.clone(),
            Some(Arc::clone(&self.p.approver)),
            crash.clone(),
        );
        let tools = Tools::new(Parts {
            builtin: v.tools.builtin.clone(),
            mounts: tools::exec::session_mounts(manifest, running),
            record: rec.clone(),
            exec_gate: running.exec_gate(),
            ops: ops.clone(),
            crash: crash.clone(),
            ids: self.p.ids,
            shell: PodmanExec::new(self.p.podman.clone(), running, ops.clone(), crash.clone()),
            // No connector (no proxy, or no trust roots): a granted fetch stays unlisted and
            // `tool_unavailable`. Caps as the session proxy's (#103).
            fetch: running.fetch_connector().map(|connector| FetchParts {
                connector,
                max_request: v.network.max_request_bytes.bytes(),
                max_response: v.network.max_response_bytes.bytes(),
            }),
        });
        (
            Arc::new(Agent::new(
                Gated::new(gate, tools),
                rec.clone(),
                crash.clone(),
            )),
            desk,
        )
    }

    /// Stops a workspace whose session never started (no `session.start`, so no
    /// `session.stop`). One that cannot be confirmed gone writes `sandbox.stop_failed` (none when
    /// the probe finds the container gone) and stays listed as closing, under a supervisor
    /// that retries it by itself, backed off and capped, and at once on a request (RT-AUD-03).
    /// `reason` is its `session.closed`'s. Answers `Stopped` once its workspace is gone, else
    /// `Failed` with that supervisor still at it.
    async fn discard(
        self: &Arc<Self>,
        running: Running,
        manifest: &str,
        reason: StopReason,
        claimed: Claimed,
    ) -> StopOutcome {
        let sid = running.paths().id().as_str().to_owned();
        let container = running.name().to_owned();
        self.p.launcher.ending(&sid).because(reason.as_str());
        // From here on the session gets no instance and no harness. Nobody was told of it, so it
        // has none; one that is there all the same is stopped beside the workspace, by the
        // supervisor below.
        let state = self.p.launcher.shut(&sid);
        let harness = RoleLeft::of(Role::Harness, None, state.harness, &running);
        let instance = RoleLeft::of(Role::Inference, None, state.instance, &running);
        let (left, waiting_for) = if harness.is_some() || instance.is_some() {
            let beside = harness.iter().chain(&instance);
            let names = beside.flat_map(RoleLeft::containers);
            let names = names.chain([container.clone()]).collect();
            (StopLeft::Workspace(WorkspaceLeft::untried(running)), names)
        } else {
            let Some(left) = self.discard_round(running, reason).await else {
                return StopOutcome::Stopped;
            };
            self.p.oplog.error(
                LOG,
                "workspace of a failed start not confirmed gone",
                &[("session", &sid)],
            );
            left
        };
        let failed = StopOutcome::Failed(why(0, &sid, &waiting_for));
        let (tx, rx) = mpsc::channel(REQUESTS);
        self.live().insert(
            sid.clone(),
            Live {
                info: SessionInfo {
                    id: sid.clone(),
                    manifest: manifest.to_owned(),
                    container,
                    state: SessionState::Closing,
                    waiting_for,
                    model: SessionModel::none(),
                },
                desk: None,
                crash: None,
                driver: None,
                line: None,
                harness: false,
                chat: None,
                requests: tx,
                _claimed: claimed,
            },
        );
        let this = Arc::clone(self);
        self.p.crash.spawn("session", async move {
            // Without an instance or a harness, its first round has just failed (and written its
            // entry unless the container is gone or the log refused it): the next one comes at a
            // request or after the first pause.
            this.retry_stop(Stopping {
                sid,
                // It never served a call.
                ops: Ops::new(),
                in_flight: 0,
                left,
                harness,
                instance,
                replies: Vec::new(),
                requests: rx,
                reason,
                record: None,
                crashes: None,
            })
            .await;
        });
        failed
    }

    /// The first round of [`Self::discard`]'s stop, of a session with its workspace alone. `None`:
    /// the workspace is gone and the session closed. Else what is left, and the containers it
    /// waits for.
    async fn discard_round(
        &self,
        running: Running,
        reason: StopReason,
    ) -> Option<(StopLeft, Vec<String>)> {
        let container = running.name().to_owned();
        // No attempt of this stop has failed yet: its count starts here.
        let e = match self.stop_bounded(running, 0).await {
            Ok(gone) => {
                let Some(done) = self.end_bounded(&gone, 0).await else {
                    return Some((StopLeft::End(EndLeft { gone, failed: 1 }), Vec::new()));
                };
                // It is gone: `session.closed`, then its forms leave the redactors (#94).
                self.p.launcher.close(done, reason).await;
                return None;
            }
            Err(e) => e,
        };
        // Before the session is listed; none when the container is gone. This round is the stop's
        // first, so its tries are all the tries so far.
        let tries = super::supervise::STOP_ATTEMPTS;
        let launcher = &self.p.launcher;
        let there = launcher.workspace_may_be_there(&e.running, true).await;
        // A refused append is tried again at the stop's next failed round.
        let reported = if there {
            launcher
                .report_workspace_stop_failed(&e.running, tries, &e.error)
                .await
        } else {
            Stand::Due
        };
        let left = WorkspaceLeft {
            running: Box::new(e.running),
            failed: 1,
            reported,
        };
        let names = there.then_some(container).into_iter().collect();
        Some((StopLeft::Workspace(left), names))
    }

    /// Session `sid` is stopping: it is listed closing from now on, with `containers`, those its
    /// stop waits for in the order it takes them.
    pub(super) fn begins_closing(&self, sid: &str, containers: Vec<String>) {
        if let Some(l) = self.live().get_mut(sid) {
            l.info.state = SessionState::Closing;
            l.info.waiting_for = containers;
        }
    }

    /// `containers` of the closing session `sid` are confirmed gone.
    pub(super) fn containers_gone(&self, sid: &str, containers: &[String]) {
        if let Some(l) = self.live().get_mut(sid) {
            l.info.waiting_for.retain(|c| !containers.contains(c));
        }
    }

    /// The closing session `sid` waits for the probe and the container of its `role` too, listed
    /// in the stops' order: the harness's, the instance's, the workspace's.
    pub(super) fn waits_for(&self, role: Role, sid: &str) {
        if let Some(l) = self.live().get_mut(sid) {
            let rest = std::mem::take(&mut l.info.waiting_for);
            l.info.waiting_for = in_stop_order(role, sid, rest);
        }
    }

    /// The containers session `sid`'s stop waits for.
    pub(super) fn waiting_for(&self, sid: &str) -> Vec<String> {
        self.live()
            .get(sid)
            .map_or_else(Vec::new, |l| l.info.waiting_for.clone())
    }

    /// The channel of session `id`'s supervisor.
    pub(super) fn requests(&self, id: &str) -> Option<mpsc::Sender<Message>> {
        self.live().get(id).map(|l| l.requests.clone())
    }

    /// Sends a stop request to session `id`. `Err`: the outcome is already known (`None`: no
    /// such session).
    async fn ask(&self, id: &str, reason: StopReason) -> Result<Asked, Option<StopOutcome>> {
        let requests = self.requests(id).ok_or(None)?;
        let (reply, done) = oneshot::channel();
        let stop = Message::Stop((reason, Some(reply)));
        if requests.send(stop).await.is_err() {
            return Err(Some(self.supervisor_gone(id)));
        }
        Ok(Asked {
            id: id.to_owned(),
            done,
        })
    }

    /// The answer to a request.
    async fn answer(&self, asked: Asked) -> StopOutcome {
        match asked.done.await {
            Ok(o) => o,
            Err(_) => self.supervisor_gone(&asked.id),
        }
    }

    /// No supervisor answers for `id`. It removed its entry when the session ended (then the
    /// session is stopped); an entry still there means the supervisor died with it.
    fn supervisor_gone(&self, id: &str) -> StopOutcome {
        let outcome = unanswered(&mut self.live(), id);
        if outcome != StopOutcome::Stopped {
            self.p
                .oplog
                .error(LOG, "session supervisor ended", &[("session", id)]);
        }
        outcome
    }

    /// Asks session `id` to stop and waits for the outcome. `None`: no such session.
    pub async fn stop(&self, id: &str, reason: StopReason) -> Option<StopOutcome> {
        match self.ask(id, reason).await {
            Ok(asked) => Some(self.answer(asked).await),
            Err(known) => known,
        }
    }

    /// Stops session `id`, `disconnect`: the connection it was bound to closed, or its create
    /// could not be answered.
    /// No client is told; a failed stop is an oplog line here, and the control socket
    /// writes its `session.refuse`.
    pub async fn stop_disconnected(&self, id: &str) -> Option<StopOutcome> {
        let outcome = self.stop(id, StopReason::Disconnect).await;
        if matches!(outcome, Some(StopOutcome::Failed(_))) {
            self.p.oplog.error(
                LOG,
                "session of a closed connection not stopped",
                &[("session", id)],
            );
        }
        outcome
    }

    /// Session `id`'s line mode.
    #[must_use]
    pub fn line(&self, id: &str) -> Option<Arc<Line<PodmanExec>>> {
        self.live().get(id).and_then(|l| l.line.clone())
    }

    /// Refuses new sessions and stops every live one (`shutdown`), all at once: each session is
    /// asked in a task of its own, so one with a full request queue delays no other (R7). The
    /// ids of sessions whose container could not be confirmed gone; `sallyd` then exits
    /// non-zero.
    pub async fn shutdown(self: &Arc<Self>) -> Vec<String> {
        self.closing.get_or_init(Instant::now);
        // Waits out every start already past its check, which ends at its next look at `closing`
        // or is listed; later ones see `closing`.
        drop(self.starts.write().await);
        let ids: Vec<String> = self.live().keys().cloned().collect();
        let mut asks = tokio::task::JoinSet::new();
        let mut names = HashMap::new();
        for id in ids {
            let this = Arc::clone(self);
            let sid = id.clone();
            let task = asks.spawn(async move { this.stop(&sid, StopReason::Shutdown).await });
            names.insert(task.id(), id);
        }
        let mut unconfirmed = Vec::new();
        while let Some(done) = asks.join_next_with_id().await {
            let (task, confirmed) = match done {
                Ok((task, outcome)) => (task, !matches!(outcome, Some(StopOutcome::Failed(_)))),
                Err(e) => (e.id(), false),
            };
            if !confirmed {
                unconfirmed.extend(names.remove(&task));
            }
        }
        unconfirmed.sort();
        unconfirmed
    }
}

/// The control socket's sessions: pure delegation, proved by the container
/// tests in `tests/control.rs`.
impl crate::rpc::control_methods::SessionSet for Arc<Registry> {
    type Exec = PodmanExec;
    type Model = Engine<InstanceSocket>;

    fn list(&self) -> Vec<SessionInfo> {
        Registry::list(self)
    }

    fn line(&self, id: &str) -> Option<Arc<Line<PodmanExec>>> {
        Registry::line(self, id)
    }

    fn stop_disconnected(
        &self,
        id: &str,
    ) -> impl std::future::Future<Output = Option<StopOutcome>> + Send {
        Registry::stop_disconnected(self, id)
    }

    fn desk(&self, id: &str) -> Option<Desk> {
        Registry::desk(self, id)
    }

    fn driver(&self, id: &str) -> Option<Arc<Driver>> {
        Registry::driver(self, id)
    }

    fn has_harness(&self, id: &str) -> bool {
        Registry::has_harness(self, id)
    }

    fn may_start(&self, recorded: bool) -> Result<(), NotAlone> {
        // As in the start: a start that fails is among the second before it leaves the first.
        self.claims.look(recorded)?;
        beside(&self.p.launcher.unconfirmed_containers(), recorded)
    }

    fn chat(&self, id: &str) -> Option<Arc<HostChat<Engine<InstanceSocket>>>> {
        Registry::chat(self, id)
    }

    fn start(
        &self,
        validated: Arc<Validated>,
        source: ChatSource,
        left: ClientLeft,
    ) -> impl std::future::Future<Output = Result<SessionInfo, StartError>> + Send {
        Registry::start_watched(self, validated, source, left)
    }

    fn stop(&self, id: &str) -> impl std::future::Future<Output = Option<StopOutcome>> + Send {
        Registry::stop(self, id, StopReason::Request)
    }
}

/// What a start that has to end for `reason` before its launch answers; `id`: the session's, once
/// one was minted.
fn unlaunched(reason: StopReason, id: Option<String>) -> StartError {
    match (reason, id) {
        (StopReason::Disconnect, id) => StartError::Unwanted { id },
        (_, Some(id)) => StartError::Stopped { id },
        (_, None) => StartError::ShuttingDown,
    }
}

/// What a start answers whose session `id` ended for `reason`, its stop with `stop`.
pub(super) fn ended(reason: StopReason, id: String, stop: StopOutcome) -> StartError {
    if reason == StopReason::Disconnect {
        StartError::Left { id, stop }
    } else {
        StartError::Stopped { id }
    }
}

/// What answers a session's chats: one of these, so a driven session never has a model too.
#[derive(Debug)]
pub enum ChatSource {
    /// Nothing: no model.
    None,
    /// A script, for the session's driver.
    Script(Script),
    /// An engine with a model of the library, for its harness.
    Model(Box<ModelStart>),
}

impl From<ModelRefusal> for StartError {
    fn from(e: ModelRefusal) -> Self {
        match e {
            ModelRefusal::HostMemory(e) => Self::HostMemory(e),
            ModelRefusal::StuckThreads(e) => Self::StuckThreads(e),
        }
    }
}

impl From<Option<Script>> for ChatSource {
    fn from(script: Option<Script>) -> Self {
        script.map_or(Self::None, Self::Script)
    }
}

impl ChatSource {
    /// As listed, and as the create's reply shows it.
    fn shown(&self) -> SessionModel {
        match self {
            Self::None => SessionModel::none(),
            Self::Script(s) => SessionModel {
                kind: ModelKind::Scripted,
                driven: true,
                sha256: Some(s.sha256.clone()),
                turns: u32::try_from(s.turns.len()).ok(),
                context: None,
            },
            Self::Model(m) => SessionModel {
                kind: ModelKind::Library,
                driven: false,
                sha256: Some(m.model.entry().digest().as_hex().to_owned()),
                turns: None,
                context: Some(m.size.context),
            },
        }
    }

    /// As `session.start` records it: as shown, and for a model of the library the digest of its
    /// chat templates, as its `infer.load` has it, and the limits its engine gets.
    fn recorded(&self) -> Value {
        let mut shown = json!(self.shown());
        if let (Self::Model(m), Some(o)) = (self, shown.as_object_mut()) {
            let templates = m.model.templates_digest().as_hex();
            o.insert("templates".to_owned(), json!(templates));
            o.insert("cpus".to_owned(), json!(m.cpus));
            o.insert("memory".to_owned(), json!(m.size.memory));
        }
        shown
    }
}

/// The drive handle of a driven session: its tool calls go to the session's own agent server,
/// the one gate the harness's calls meet.
fn driver_of(
    script: Script,
    agent: &Arc<SessionAgent>,
    record: &Recorder,
    ops: &Ops,
) -> Arc<Driver> {
    let agent = Arc::clone(agent);
    let call: CallFn = Box::new(move |name, arguments| {
        let agent = Arc::clone(&agent);
        Box::pin(async move { agent.drive_call(name, arguments).await })
    });
    Driver::build(script.turns, call, record.clone(), ops.clone())
}

/// What a stop of `id` answers when no supervisor took or answered the request. A supervisor
/// removes its entry when its session ends, so no entry means stopped; an entry still listed
/// means the supervisor died with the session (rust review M4): it is dropped from the listing
/// and the stop fails, never reported `Stopped`.
fn unanswered(live: &mut HashMap<String, Live>, id: &str) -> StopOutcome {
    if live.remove(id).is_none() {
        return StopOutcome::Stopped;
    }
    StopOutcome::Failed(format!("the supervisor of session {id} ended"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// An audit append's task that panicked is a fixed text, never tokio's
    /// (the panic message escaped, before any mask: `session.refuse` carries this text).
    #[tokio::test]
    async fn a_panicked_audit_task_is_a_fixed_text() {
        let h = tokio::task::spawn_blocking(|| panic!("sp-q\"uote-vvvvvvvvvvvv"));
        let e = StartError::Join {
            id: "s-1".to_owned(),
            event: "manifest.warn".to_owned(),
            text: crate::daemon::crash::join_text(&h.await.unwrap_err()),
        };
        assert_eq!(
            e.to_string(),
            format!(
                "audit task: manifest.warn: {}",
                crate::daemon::crash::JOIN_PANICKED
            )
        );
    }

    #[test]
    fn a_session_whose_supervisor_died_fails_its_stop_once() {
        let (requests, _) = mpsc::channel(1);
        let mut live = HashMap::from([(
            "s-1".to_owned(),
            Live {
                info: SessionInfo {
                    id: "s-1".into(),
                    manifest: "m".into(),
                    container: "c".into(),
                    state: SessionState::Running,
                    waiting_for: Vec::new(),
                    model: SessionModel::none(),
                },
                desk: None,
                crash: None,
                driver: None,
                line: None,
                harness: false,
                chat: None,
                requests,
                _claimed: Claims::default().take(false).unwrap(),
            },
        )]);
        assert_eq!(
            unanswered(&mut live, "s-1"),
            StopOutcome::Failed("the supervisor of session s-1 ended".into())
        );
        assert!(live.is_empty());
        assert_eq!(unanswered(&mut live, "s-1"), StopOutcome::Stopped);
    }
}
