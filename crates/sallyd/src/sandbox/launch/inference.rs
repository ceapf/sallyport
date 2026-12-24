//! The CPU inference launch (#123): GPU inference is refused first (TODO(#116), M3). An
//! instance belongs to a live session and carries that session's id: `sp-infer-<id>`, its
//! mount-link probe `sp-probe-infer-<id>`, and entries that name the session with role
//! `inference`. The request carries the session's directories and no id of its own: the id is
//! theirs, and the launch is refused unless a session with it is live and not stopping. A
//! session's stop ends the instance its supervisor was handed (`Registry::attach_instance`);
//! until then the instance's handle alone does. The stop waits for an instance it was not handed
//! (one still launching, a failed launch's cleanup, a handle someone else holds): all of them are
//! counted (`InstanceWork`) until their last entry.
//!
//! There is one model slot (`Sessions::claim_instance`). The launch claims it at admission,
//! atomically with its session's liveness, and it is freed only once the instance's containers
//! are confirmed gone: by the stop, or by a failed launch's cleanup. A cleanup that gives up
//! keeps it until its session's stop has removed them
//! ([`Launcher::take_over_instance`]). Meanwhile every other inference launch is refused
//! `model-busy`, naming the container it waits for, and the session's id stays live for the
//! instance alone if its workspace stops first, so no orphan sweep takes the instance.
//!
//! An instance makes no host directory. Its seccomp profile is in its session's `profiles/`,
//! which the workspace launch wrote for every role, and its socket directory is a tmpfs inside
//! its container. The model blob is pinned, re-checked on the host after `create` and compared
//! inside the container after `init`.

use std::sync::Arc;

use rustix::fd::OwnedFd;
use sally_core::manifest::{AuditLevel, ByteSize, Cpus};
use tokio::net::UnixStream;

use super::error::cpu_only;
use super::parts::{HostPin, Subject, instance_containers};
use super::start::{Extra, Prepared, Recheck, Request, RoleRunning};
use super::{LaunchError, Launcher, Progress, Stopper, blocking};
use crate::llm::engine::{Dial, DialError};
use crate::sandbox::argv::{INFER_SOCKET, MODEL_GUEST, inference_build};
use crate::sandbox::connect::{Cause, ConnectError, Named, check, connect, instance_root};
use crate::sandbox::dirs::check_instance_dirs;
use crate::sandbox::entries::{REFUSE_EVENT, socket_refused_entry};
use crate::sandbox::types::{
    CheckedRuntime, ImageRef, InferenceSpec, SessionPaths, UserIds, VerifiedModel,
};

/// The audit event of a model handed to an engine, written before anything of its launch is
/// made.
pub const LOAD_EVENT: &str = "infer.load";

/// What an inference launch needs: its session's directories (and with them its id), the
/// engine's settings and the audit level of its entries. Not `Clone`: its model is one
/// hand-off, for one load.
#[derive(Debug)]
pub struct InferenceRequest {
    /// The session's directories: its workspace launch made them. The instance's id is theirs.
    pub paths: SessionPaths,
    /// The model the library handed off for this load (SI-6), mounted read-only.
    pub model: VerifiedModel,
    /// Inference image.
    pub image: ImageRef,
    /// GPU passthrough: refused `gpu-unsupported` until M3 (TODO(#116)).
    pub gpu: bool,
    /// `-ngl`.
    pub gpu_layers: u32,
    /// `-c`.
    pub context: u32,
    /// `--cpus`.
    pub cpus: Cpus,
    /// `--memory`; optional because mmap'd weights count as page cache.
    pub memory: Option<ByteSize>,
    /// The session's audit level.
    pub level: AuditLevel,
}

impl Launcher {
    /// Launches the CPU inference container of a live session and starts it once every check
    /// passed, through the one launch path. The work runs in its own task, like
    /// [`Launcher::launch_workspace`].
    ///
    /// # Errors
    /// [`LaunchError`]: [`LaunchError::GpuUnsupported`] first for a GPU request, then
    /// `no-session` for a session that is not live and `model-busy` while the model slot is
    /// held; otherwise as for the harness.
    pub async fn launch_inference(
        self: &Arc<Self>,
        req: InferenceRequest,
    ) -> Result<RoleRunning, LaunchError> {
        // Counted before the task exists: a stop of the session from here on waits for it.
        let work = self.sessions.instance_work(req.paths.id().as_str());
        self.spawn_role(Request::Inference(req), Some(work)).await
    }

    /// Step 0: CPU only, the session's directories checked, then the model slot claimed (only
    /// while the session is live). The claim comes last, with no await after it, so a launch
    /// task cut short here never holds the slot without the guard that frees it.
    pub(super) async fn admit_inference(
        &self,
        req: &InferenceRequest,
    ) -> Result<ImageRef, LaunchError> {
        cpu_only(req.gpu)?;
        let paths = req.paths.clone();
        blocking(move || check_instance_dirs(&paths).map_err(LaunchError::NoSession)).await?;
        self.sessions.claim_instance(req.paths.id().as_str())?;
        Ok(req.image.clone())
    }

    /// `infer.load` for the model first (SI-4: before anything of the launch is made); then the
    /// image found, the model's bind taken from its hand-off, the argv built. The model's lease
    /// goes with the launch, so the library refuses to remove the model until the container is
    /// gone.
    pub(super) async fn prepare_inference(
        &self,
        req: &InferenceRequest,
        image: &ImageRef,
        runtime: CheckedRuntime,
        progress: &mut Progress,
    ) -> Result<(Prepared, Extra), LaunchError> {
        // Held by the launch's progress from here: through a failed launch's cleanup until it
        // ends, or moved into the handle.
        progress.lease = Some(req.model.lease());
        let sid = req.paths.id();
        let subject = Subject(sid.clone());
        self.audit(
            subject.entry(
                LOAD_EVENT,
                crate::sandbox::types::Role::Inference,
                load_args(&req.model),
            ),
            req.level,
        )
        .await?;
        let present = self.image_present(image).await?;
        let bind = req.model.bind();
        let model_pin = HostPin::model(&bind, MODEL_GUEST);
        let spec = InferenceSpec {
            session: sid.clone(),
            model: bind,
            image: image.clone(),
            // Refused at admission (TODO(#116)): no GPU before M3.
            gpu: false,
            gpu_layers: req.gpu_layers,
            context: req.context,
            cpus: req.cpus,
            memory: req.memory,
        };
        let common = self.common_args(runtime, req.paths.data_root().join("profiles"));
        let built = inference_build(&common, &spec)?;
        let [_, name] = instance_containers(sid.as_str());
        let prepared = Prepared {
            subject,
            level: req.level,
            name,
            launch_args: vec![("image", present.as_str().into())],
            image: present,
            built,
            recheck: Recheck::Pins(vec![model_pin]),
        };
        Ok((prepared, Extra::Role))
    }
}

impl Launcher {
    /// Connects to the engine's socket of instance `r` (`infer.sock` in its tmpfs), entering
    /// through its init's root, checking the socket is owned by `ids` (the user's: the engine
    /// runs under `keep-id`) and that the peer is `ids` (`connect.rs`). The opens run off the
    /// runtime; the connect never waits on the engine (a full queue is [`ConnectError::Busy`]).
    /// Reads and writes on the stream answered are the caller's to bound with a deadline.
    /// A refusal is the caller's to audit: the engine's backend does it ([`InstanceSocket`],
    /// RT-INF-06).
    ///
    /// # Errors
    /// [`ConnectError`]; [`ConnectError::Gone`] for a handle of no instance or one whose init
    /// has ended; [`ConnectError::Busy`] for an engine not accepting;
    /// [`ConnectError::Task`] when the connect task itself fails.
    pub async fn connect_instance(
        &self,
        r: &RoleRunning,
        ids: UserIds,
    ) -> Result<UnixStream, ConnectError> {
        reach(r.proc_dir.clone(), ids).await
    }
}

/// One connection to the socket of the instance whose init's `/proc/<pid>` is `proc_dir`
/// ([`Launcher::connect_instance`]); without one there is no instance.
async fn reach(proc_dir: Option<Arc<OwnedFd>>, ids: UserIds) -> Result<UnixStream, ConnectError> {
    let proc_dir = proc_dir.ok_or(ConnectError::Gone)?;
    let rel = INFER_SOCKET.trim_start_matches('/');
    let s = tokio::task::spawn_blocking(move || {
        let root = instance_root(&proc_dir)?;
        connect(&check(&root, rel, ids)?)
    })
    .await
    .map_err(|e| ConnectError::Task(crate::daemon::crash::join_text(&e).into()))??;
    UnixStream::from_std(s)
        .map_err(|e| ConnectError::Task(format!("the stream could not join the runtime: {e}")))
}

/// How the engine's backend reaches its instance: the connect of
/// [`Launcher::connect_instance`], for as long as the instance runs. It holds nothing of the
/// container: once the init has ended, every connect says so.
#[derive(Debug)]
pub(crate) struct InstanceSocket {
    proc_dir: Option<Arc<OwnedFd>>,
    ids: UserIds,
    subject: Subject,
    level: AuditLevel,
    launcher: Stopper,
    named: Named,
}

impl InstanceSocket {
    /// Names `cause`, of the failed connect `e`: a line in the oplog, with the detail, and for a
    /// check that refused what stands at the name its `infer.refuse` entry (RT-INF-06). The
    /// entry is written in a task of its own, counted as the instance's work: a caller that
    /// gives up does not cut it short, and the session's stop waits for it.
    async fn name(&self, cause: Cause, e: &ConnectError) {
        let launcher = Arc::clone(&self.launcher.0);
        let session = self.subject.id().as_str();
        let detail = e.to_string();
        launcher.socket_refused(session, &detail);
        let Cause::Refused(check) = cause else {
            return;
        };
        let work = launcher.sessions.instance_work(session);
        let entry = socket_refused_entry(&self.subject, check);
        let (level, session) = (self.level, session.to_owned());
        let written = tokio::spawn(async move {
            if launcher.audit(entry, level).await.is_err() {
                launcher.unaudited(REFUSE_EVENT, &session);
            }
            drop(work);
        });
        // The task holds no lock and nothing in it is expected to panic; the connect is refused
        // either way.
        let _ = written.await;
    }
}

impl RoleRunning {
    /// The way to this instance's socket, for a peer with `ids`; a harness's is always gone.
    pub(crate) fn socket(&self, ids: UserIds) -> InstanceSocket {
        InstanceSocket {
            proc_dir: self.proc_dir.clone(),
            ids,
            subject: self.subject.clone(),
            level: self.level,
            launcher: Stopper(Arc::clone(&self.launcher.0)),
            named: Named::default(),
        }
    }
}

impl Dial for InstanceSocket {
    type Stream = UnixStream;

    /// What refused is named before the backend is told ([`InstanceSocket::name`]); the backend
    /// and `infer.unload` say `connect` only, or `deadline` for an engine that never got ready.
    async fn dial(&self) -> Result<UnixStream, DialError> {
        match reach(self.proc_dir.clone(), self.ids).await {
            Ok(s) => {
                self.named.connected();
                Ok(s)
            }
            Err(e) => {
                if let Some(cause) = self.named.first(&e) {
                    self.name(cause, &e).await;
                }
                Err(DialError::from(&e))
            }
        }
    }
}

/// The args of a model's `infer.load` entry: what the hand-off checked.
pub(crate) fn load_args(m: &VerifiedModel) -> [(&'static str, serde_json::Value); 4] {
    let e = m.entry();
    [
        ("digest", e.digest().as_hex().into()),
        ("templates", m.templates_digest().as_hex().into()),
        ("size", e.size().into()),
        ("format", e.format().name().into()),
    ]
}
