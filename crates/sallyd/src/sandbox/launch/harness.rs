//! The harness launch (#123): into a live session only, beside its
//! workspace. The harness binds only its own socket directory, which the session's workspace
//! launch made, and creates nothing; its claim on the session's harness keeps a second launch
//! from creating, or cleaning up, a container of the same name. The claim is held until the
//! harness's containers are confirmed gone, also once the workspace's stop has released the
//! session: its id stays live for the harness alone, so no orphan sweep takes it.
//!
//! The session's stop ends the harness its supervisor was handed (`Registry::attach_harness`) and
//! waits for one it was not: a launch, its cleanup and a handle someone else holds are counted
//! (`RoleWork`) until their last entry. What an abandoned cleanup left, the stop removes by name
//! ([`Launcher::take_over`]). A session that is stopping takes no harness: its claim is refused,
//! and a launch already past that is refused before its `podman start` (one past that look too
//! starts, and is stopped once its handle is refused and dropped). The start of a session that was
//! asked for with one launches it, once the engine is ready and its sockets are bound
//! (`session/model.rs`).
//!
//! Right before that `podman start` the launch hands the session the harness's pidfd, so the
//! disk watchdog's kill finds every harness that may run. From its start an observer
//! (`harness_observer.rs`) records what its limits cost it. One that ends by itself ends its
//! session, and the session's stop writes the end of either, `harness.exit`, once.

use std::sync::Arc;

use sally_core::manifest::ValidatedManifest;

use super::parts::{HostPin, Subject, role_containers};
use super::recheck::Recheck;
use super::start::{Extra, Prepared, Request, RoleRunning};
use super::{LaunchError, Launcher, blocking};
use crate::sandbox::argv::{SOCKETS_GUEST, harness_build};
use crate::sandbox::dirs::check_harness_dirs;
use crate::sandbox::harness_output::OutputLink;
use crate::sandbox::images::Chosen;
use crate::sandbox::task::Task;
use crate::sandbox::types::{CheckedRuntime, ImageRef, Role, SessionPaths};

/// What a harness launch needs.
#[derive(Debug, Clone)]
pub struct HarnessRequest {
    /// The session's directories: its workspace launch made them.
    pub paths: SessionPaths,
    /// The session's validated manifest.
    pub manifest: Arc<ValidatedManifest>,
    /// The bundled harness image, used when the manifest names none. `None` while no bundled
    /// image is installed: such a launch is refused `no-default-image` first (TODO(#88)).
    pub default_image: Option<ImageRef>,
    /// What the harness is to do.
    pub task: Task,
    /// The reader of its output, told of its end. `None`: `harness.exit` says nothing of output.
    pub output: Option<Arc<OutputLink>>,
}

impl Launcher {
    /// Launches the harness container of a live session and starts it once every check passed,
    /// through the one launch path. The work runs in its own task, like
    /// [`Launcher::launch_workspace`].
    ///
    /// # Errors
    /// [`LaunchError`]; the container is removed and `sandbox.refuse` (or a mismatch event) is
    /// audited, as for the workspace. [`LaunchError::Lost`]'s `sandbox.refuse` is written later,
    /// by the cleanup the launch guard hands the launch to, and may never be; a task lost in its
    /// admission has claimed and made nothing, so it has no guard and the launcher writes
    /// nothing. The caller of a lost launch therefore writes an entry of its own.
    pub async fn launch_harness(
        self: &Arc<Self>,
        req: HarnessRequest,
    ) -> Result<RoleRunning, LaunchError> {
        // Counted before the task exists: a stop of the session from here on waits for it.
        let work = self
            .sessions
            .role_work(Role::Harness, req.paths.id().as_str());
        self.spawn_role(Request::Harness(req), work).await
    }

    /// Step 0: the image, the session's directories checked, then the session's harness claimed
    /// (only while it is live and not stopping). The claim comes last, with no await after it, so a
    /// launch task cut short here never holds it without the guard that frees it (RT-AG-08b).
    pub(super) async fn admit_harness(&self, req: &HarnessRequest) -> Result<Chosen, LaunchError> {
        let image = req.image()?;
        let paths = req.paths.clone();
        blocking(move || check_harness_dirs(&paths).map_err(LaunchError::NoSession)).await?;
        self.sessions.claim_harness(req.paths.id().as_str())?;
        Ok(image)
    }

    /// The image found, the socket directory pinned, the argv built.
    pub(super) async fn prepare_harness(
        &self,
        req: &HarnessRequest,
        image: &Chosen,
        runtime: CheckedRuntime,
    ) -> Result<(Prepared, Extra), LaunchError> {
        let present = self.image_present(image).await?;
        let sockets = req.paths.harness_sockets();
        let pin = blocking(move || Ok(HostPin::dir(&sockets, SOCKETS_GUEST)?)).await?;
        let common = self.common_args(runtime, req.paths.data_root().join("profiles"));
        let built = harness_build(&common, &req.paths, &req.manifest, image.image(), &req.task)?;
        let sid = req.paths.id();
        let [_, name] = role_containers(Role::Harness, sid.as_str());
        let prepared = Prepared {
            subject: Subject(sid.clone()),
            level: req.manifest.manifest().audit.level,
            name,
            launch_args: vec![("image", present.as_str().into())],
            floor: None,
            image: present,
            built,
            recheck: Recheck::Pins(vec![pin]),
        };
        Ok((prepared, Extra::Role(req.output.clone())))
    }
}
