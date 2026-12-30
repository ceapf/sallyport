//! The inference launch (#123): one engine, on the processor or on the graphics card. An
//! instance belongs to a live session and carries that session's id: `sp-infer-<id>`, its
//! mount-link probe `sp-probe-infer-<id>`, and entries that name the session with role
//! `inference`. The request carries the session's directories and no id of its own: the id is
//! theirs, and the launch is refused unless a session with it is live and not stopping. A
//! session's stop ends the instance its supervisor was handed (`Registry::attach_instance`);
//! until then the instance's handle alone does. The stop waits for an instance it was not handed
//! (one still launching, a failed launch's cleanup, a handle someone else holds) and for the entry
//! of a refused connect that is being written (`infer_socket.rs`): all of them are counted
//! (`RoleWork`) until their last entry.
//!
//! There is one model slot (`Sessions::claim_instance`). The launch claims it at admission,
//! atomically with its session's liveness, and it is freed only once the instance's containers
//! are confirmed gone: by the stop, or by a failed launch's cleanup. A cleanup that gives up
//! keeps it until its session's stop has removed them
//! ([`Launcher::take_over`]). Meanwhile every other inference launch is refused
//! `model-busy`, naming the container it waits for, and the session's id stays live for the
//! instance alone if its workspace stops first, so no orphan sweep takes the instance.
//!
//! An instance makes no host directory. Its seccomp profile is in its session's `profiles/`,
//! which the workspace launch wrote for every role, and its socket directory is a tmpfs inside
//! its container. The model blob is pinned, re-checked on the host after `create` and compared
//! inside the container after `init`.
//!
//! An engine on the card is given one device and five files of its driver besides (`card.rs`). They
//! are found and checked once the slot is claimed, before `infer.load`, which names the driver; the
//! device is looked at again after `create`, and the device and each file inside the container after
//! `init`. A card that cannot be used refuses the launch: nothing goes on with the processor
//! instead. No session asks for one yet (`session/model.rs`; TODO(#116)).

use std::sync::Arc;

use sally_core::manifest::{AuditLevel, ByteSize, Cpus, Duration};

use super::error::{known_engine, labelled_engine, labelled_kind};
use super::parts::{HostPin, Subject, role_containers};
use super::recheck::Recheck;
use super::start::{Extra, Prepared, Request, RoleRunning};
use super::{LaunchError, Launcher, Progress, blocking};
use crate::daemon::bundled::{EngineCommit, EngineImage};
use crate::egress::pair::ProxyHalf;
use crate::sandbox::argv::{MODEL_GUEST, inference_build};
use crate::sandbox::connect::ConnectError;
use crate::sandbox::dirs::check_instance_dirs;
use crate::sandbox::engine::EngineKind;
use crate::sandbox::images::Chosen;
use crate::sandbox::infer_socket::{InstanceSocket, Refusals, dial};
use crate::sandbox::infer_thread::{Asks, Way};
use crate::sandbox::types::{
    CheckedRuntime, Engine, InferenceSpec, Role, SessionPaths, UserIds, VerifiedModel,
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
    /// The inference image, with the engine commit its lock names.
    pub image: EngineImage,
    /// What the engine computes on; the image must be that kind's.
    pub kind: EngineKind,
    /// `-c`, at least 1.
    pub context: u32,
    /// `--cpus`; the engine's threads follow from it.
    pub cpus: Cpus,
    /// `--memory`: at most three quarters of `host_memory`.
    pub memory: ByteSize,
    /// The host's total memory.
    pub host_memory: ByteSize,
    /// The session's `runtime.timeout`: the instance's conmon backstop follows from it.
    pub timeout: Duration,
    /// The session's audit level.
    pub level: AuditLevel,
}

impl Launcher {
    /// Launches the inference container of a live session and starts it once every check
    /// passed, through the one launch path. The work runs in its own task, like
    /// [`Launcher::launch_workspace`].
    ///
    /// # Errors
    /// [`LaunchError`]: [`LaunchError::EngineMismatch`] for the lock's commit first, then
    /// `no-session` for a session that is not live and `model-busy` while the model slot is held.
    /// After the claim, for an engine on the card, [`LaunchError::Card`] if there is none to use.
    /// After `infer.load` and the image's lookup come the image's own labels:
    /// [`LaunchError::ImageMismatch`] for the contract, then [`LaunchError::EngineMismatch`], then
    /// [`LaunchError::EngineKind`]; otherwise as for the harness, and [`LaunchError::Card`] again
    /// for a card or a driver that is no longer the one that was found.
    pub async fn launch_inference(
        self: &Arc<Self>,
        req: InferenceRequest,
    ) -> Result<RoleRunning, LaunchError> {
        // Counted before the task exists: a stop of the session from here on waits for it.
        let work = self
            .sessions
            .role_work(Role::Inference, req.paths.id().as_str());
        self.spawn_role(Request::Inference(req), work).await
    }

    /// Step 0: an engine the model checks know, the session's directories checked, then the model
    /// slot claimed (only while the session is live). The claim comes last, with no await after it,
    /// so a launch task cut short here never holds the slot without the guard that frees it.
    pub(super) async fn admit_inference(
        &self,
        req: &InferenceRequest,
    ) -> Result<Chosen, LaunchError> {
        known_engine(req.image.commit())?;
        let paths = req.paths.clone();
        blocking(move || check_instance_dirs(&paths).map_err(LaunchError::NoSession)).await?;
        self.sessions.claim_instance(req.paths.id().as_str())?;
        Ok(Chosen::bundled(req.image.image().clone()))
    }

    /// The card found, for an engine on it; then `infer.load` for the model (SI-4: before anything
    /// of the launch is made); then the image found and its own labels checked, the contract's, the
    /// engine's and its kind's, the model's bind taken from its hand-off, the argv built. The
    /// model's lease goes with the launch, so the library refuses to remove the model until the
    /// container is gone.
    pub(super) async fn prepare_inference(
        &self,
        req: &InferenceRequest,
        image: &Chosen,
        runtime: CheckedRuntime,
        progress: &mut Progress,
    ) -> Result<(Prepared, Extra), LaunchError> {
        // Held by the launch's progress from here: through a failed launch's cleanup until it
        // ends, or moved into the handle.
        progress.lease = Some(req.model.lease());
        let sid = req.paths.id();
        let subject = Subject(sid.clone());
        let engine = self.engine(req.kind).await?;
        let mut loaded = load_args(req).to_vec();
        if let Engine::Card(card) = &engine {
            loaded.extend(card.load_args());
        }
        self.audit(
            subject.entry(LOAD_EVENT, Role::Inference, loaded),
            req.level,
        )
        .await?;
        let present = self.image_present(image).await?;
        labelled_engine(present.config())?;
        labelled_kind(present.config(), req.kind)?;
        let bind = req.model.bind();
        let model_pin = HostPin::model(&bind, MODEL_GUEST);
        let spec = InferenceSpec {
            session: sid.clone(),
            model: bind,
            image: image.image().clone(),
            engine,
            context: req.context,
            cpus: req.cpus,
            memory: req.memory,
            host_memory: req.host_memory,
            timeout: req.timeout,
        };
        let common = self.common_args(runtime, req.paths.data_root().join("profiles"));
        let built = inference_build(&common, &spec)?;
        let recheck = match spec.engine {
            Engine::Processor => Recheck::Pins(vec![model_pin]),
            Engine::Card(card) => Recheck::Card(model_pin, card),
        };
        let [_, name] = role_containers(Role::Inference, sid.as_str());
        let prepared = Prepared {
            subject,
            level: req.level,
            name,
            launch_args: vec![("image", present.as_str().into())],
            floor: None,
            image: present,
            built,
            recheck,
        };
        Ok((prepared, Extra::Role(None)))
    }

    /// What an engine of `kind` computes on. The card is looked for and checked anew for each
    /// launch, within the limit of a look at the driver's files (`look.rs`).
    async fn engine(&self, kind: EngineKind) -> Result<Engine, LaunchError> {
        match kind {
            EngineKind::Processor => Ok(Engine::Processor),
            EngineKind::Card => {
                let find = self.find_card;
                let card = self.looks.look(move |looking| Ok(find(looking)?)).await?;
                Ok(Engine::Card(Box::new(card)))
            }
        }
    }
}

impl Launcher {
    /// Connects to the engine's socket of instance `r` (`infer.sock` in its tmpfs), entering
    /// through its init's root, checking the socket is owned by `ids` (the user's: the engine
    /// runs under `keep-id`) and that the peer is `ids` (`connect.rs`). All of it runs on the
    /// instance's own thread, which keeps the stream (`infer_thread.rs`); the connect never waits on
    /// the engine (a full queue is [`ConnectError::Busy`]), but this call does wait while that thread
    /// is held by an earlier close. It, and reads and writes on the half answered, are the caller's to
    /// bound with a deadline. A refusal is the caller's to audit: the engine's backend does it
    /// ([`InstanceSocket`], RT-INF-06).
    ///
    /// # Errors
    /// [`ConnectError`]; [`ConnectError::Gone`] for a handle of no instance or one whose init
    /// has ended; [`ConnectError::Busy`] for an engine not accepting.
    pub async fn connect_instance(
        &self,
        r: &RoleRunning,
        ids: UserIds,
    ) -> Result<ProxyHalf, ConnectError> {
        dial(r.asks().as_ref(), ids).await
    }
}

impl RoleRunning {
    /// How this instance's thread is asked; none for a harness, or once the container is gone.
    fn asks(&self) -> Option<Asks> {
        self.way.as_ref().map(Way::asks)
    }

    /// The way to this instance's socket, for a peer with `ids`; a harness's is always gone.
    pub(crate) fn socket(&self, ids: UserIds) -> InstanceSocket {
        let launcher = &self.launcher.0;
        InstanceSocket {
            asks: self.asks(),
            ids,
            refusals: Refusals::of(
                Arc::clone(&launcher.audit),
                launcher.oplog.clone(),
                Arc::clone(&launcher.sessions),
                self.subject.clone(),
                self.level,
            ),
        }
    }
}

/// The args of a model's `infer.load` entry, but for the card's (`Card::load_args`): what the
/// hand-off checked, the image it is loaded into with the engine commit its lock names, and what the
/// engine is given.
fn load_args(req: &InferenceRequest) -> [(&'static str, serde_json::Value); 9] {
    let e = req.model.entry();
    [
        ("image", req.image.image().as_str().into()),
        (
            "engine_commit",
            req.image.commit().map(EngineCommit::as_str).into(),
        ),
        ("digest", e.digest().as_hex().into()),
        ("templates", req.model.templates_digest().as_hex().into()),
        ("size", e.size().into()),
        ("format", e.format().name().into()),
        ("context", req.context.into()),
        ("cpus", serde_json::json!(req.cpus)),
        ("memory", req.memory.bytes().into()),
    ]
}
