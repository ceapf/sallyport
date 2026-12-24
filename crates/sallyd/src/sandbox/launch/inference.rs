//! The CPU inference launch (#123): GPU inference is refused first
//! (TODO(#116), M3). An instance is not a session: its entries carry `instance` in their args.
//! Its socket directory is a tmpfs inside its container, so it binds no host directory
//! read-write; its one host directory holds its seccomp profiles (`<data>/infer/<id>`), made
//! fresh by this launch, which is also its claim on the id, and removed by its stop. The model
//! blob is pinned, re-checked on the host after `create` and compared inside the container
//! after `init`.
//!
//! The orphan sweeps take `sp-infer-<id>` and `sp-probe-infer-<id>` once no live session has
//! the id. TODO(#134): the id is still the caller's, and the launch claims nothing in
//! `Sessions`. Before any RPC or daemon path reaches this launch, it must claim its session's id
//! (atomic with that session's liveness, with the one model slot) and hold it until its
//! container is confirmed gone, and a session's stop must end its instance before the id stops
//! being live; until then the sweep takes an instance whose id no live session holds, even
//! mid-launch.

use std::sync::Arc;

use sally_core::manifest::{AuditLevel, ByteSize, Cpus};

use super::parts::{HostPin, Subject};
use super::start::{Extra, Prepared, Recheck, Request, RoleRunning};
use super::{LaunchError, Launcher, Progress, blocking};
use crate::sandbox::argv::{INFER_SOCKET, MODEL_GUEST, inference_build};
use crate::sandbox::connect::{ConnectError, check, connect, instance_root};
use crate::sandbox::dirs::InstanceDirs;
use crate::sandbox::types::{
    CheckedRuntime, ImageRef, InferenceSpec, SessionId, VerifiedModel, instance_profiles,
};

/// The audit event of a model handed to an engine, written before anything of its launch is
/// made.
pub const LOAD_EVENT: &str = "infer.load";

/// What an inference launch needs: [`InferenceSpec`], and the audit level of its entries. The
/// launcher derives the instance's profiles directory from its id (`<data>/infer/<id>`).
/// Not `Clone`: its model is one hand-off, for one load.
#[derive(Debug)]
pub struct InferenceRequest {
    /// Instance id; never reused.
    pub instance: SessionId,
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
    /// The audit level of the instance's entries.
    pub level: AuditLevel,
}

impl Launcher {
    /// Launches a CPU inference container and starts it once every check passed, through the
    /// one launch path. The work runs in its own task, like [`Launcher::launch_workspace`].
    ///
    /// # Errors
    /// [`LaunchError`]: [`LaunchError::GpuUnsupported`] first for a GPU request; otherwise as
    /// for the workspace, with the instance's directory removed on a failure.
    pub async fn launch_inference(
        self: &Arc<Self>,
        req: InferenceRequest,
    ) -> Result<RoleRunning, LaunchError> {
        let profiles = instance_profiles(&self.data_dir, &req.instance);
        // TODO(#135): refuse inside the spawned task, so a dropped caller cannot cut the entry.
        match profiles {
            Ok(p) => self.spawn_role(Request::Inference(req, p)).await,
            Err(e) => {
                let subject = Subject::Instance(req.instance.clone());
                Err(self
                    .refused(
                        &subject,
                        crate::sandbox::types::Role::Inference,
                        e.into(),
                        req.level,
                        "nothing to clean up".into(),
                    )
                    .await)
            }
        }
    }

    /// `infer.load` for the model first (SI-4: before anything of the launch is made); then the
    /// image found, the instance's profiles directory made (recorded in `progress`), the
    /// model's bind taken from its hand-off, the argv built. The model's lease goes with the
    /// launch, so the library refuses to remove the model until the container is gone.
    pub(super) async fn prepare_inference(
        &self,
        req: &InferenceRequest,
        profiles: &std::path::Path,
        image: &ImageRef,
        runtime: CheckedRuntime,
        progress: &mut Progress,
    ) -> Result<(Prepared, Extra), LaunchError> {
        // Held by the launch's progress from here: through a failed launch's cleanup until it
        // ends, or moved into the handle.
        progress.lease = Some(req.model.lease());
        let subject = Subject::Instance(req.instance.clone());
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
        let p = profiles.to_owned();
        let created = blocking(move || Ok(InstanceDirs::create(&p))).await?;
        let made = vec![profiles.to_owned()];
        progress.dirs = match &created {
            Ok(_) => made.clone(),
            Err(e) => e.created.clone(),
        };
        let dirs = created?;
        let bind = req.model.bind();
        let model_pin = HostPin::model(&bind, MODEL_GUEST);
        let spec = InferenceSpec {
            instance: req.instance.clone(),
            model: bind,
            image: image.clone(),
            // Refused at admission (TODO(#116)): no GPU before M3.
            gpu: false,
            gpu_layers: req.gpu_layers,
            context: req.context,
            cpus: req.cpus,
            memory: req.memory,
        };
        let common = self.common_args(runtime, dirs.profiles().to_owned());
        let built = inference_build(&common, &spec)?;
        let prepared = Prepared {
            subject,
            level: req.level,
            name: format!("sp-infer-{}", req.instance.as_str()),
            launch_args: vec![("image", present.as_str().into())],
            image: present,
            built,
            recheck: Recheck::Pins(vec![model_pin]),
        };
        Ok((prepared, Extra::Role { dirs: made }))
    }
}

impl Launcher {
    /// Connects to the engine's socket of instance `r` (`infer.sock` in its tmpfs), entering
    /// through its init's root, checking the socket is owned by `ids` (the user's: the engine
    /// runs under `keep-id`) and that the peer is `ids` (`connect.rs`). The opens run off the
    /// runtime; the connect never waits on the engine (a full queue is [`ConnectError::Busy`]).
    /// Reads and writes on the stream answered are the caller's to bound with a deadline.
    /// TODO(#447): a refusal is not audited here; the engine's client writes its entry, naming
    /// the check (RT-INF-06).
    ///
    /// # Errors
    /// [`ConnectError`]; [`ConnectError::Gone`] for a handle of no instance or one whose init
    /// has ended; [`ConnectError::Busy`] for an engine not accepting;
    /// [`ConnectError::Task`] when the connect task itself fails.
    pub async fn connect_instance(
        &self,
        r: &RoleRunning,
        ids: crate::sandbox::types::UserIds,
    ) -> Result<tokio::net::UnixStream, ConnectError> {
        let Some(proc_dir) = r.proc_dir.clone() else {
            return Err(ConnectError::Gone);
        };
        let rel = INFER_SOCKET.trim_start_matches('/');
        let s = tokio::task::spawn_blocking(move || {
            let root = instance_root(&proc_dir)?;
            connect(&check(&root, rel, ids)?)
        })
        .await
        .map_err(|e| ConnectError::Task(crate::daemon::crash::join_text(&e).into()))??;
        tokio::net::UnixStream::from_std(s)
            .map_err(|e| ConnectError::Task(format!("the stream could not join the runtime: {e}")))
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
