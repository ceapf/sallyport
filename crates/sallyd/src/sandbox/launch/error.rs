//! Launch and stop errors, and the reason codes of `sandbox.refuse`.

use sally_core::audit::AuditError;
use sally_core::image_contract::IMAGE_CONTRACT;
use sally_core::model::ENGINE_COMMIT;

use super::parts::PinError;
use super::{RoleRunning, Running};
use crate::daemon::bundled::EngineCommit;
use crate::daemon::startup::StartError;
use crate::egress::inject::CredentialsError;
use crate::egress::net::EgressError;
use crate::sandbox::card::CardError;
use crate::sandbox::dirs::DirError;
use crate::sandbox::engine::{EngineKind, KIND_LABEL};
use crate::sandbox::images::ContractFault;
use crate::sandbox::inside::Mismatch;
use crate::sandbox::mount_probe::Refused;
use crate::sandbox::oci::facts::ImageConfig;
use crate::sandbox::overlap::{HarnessClaimError, InstanceClaimError, ReserveError};
use crate::sandbox::podman::PodmanError;
use crate::sandbox::scan::ScanError;
use crate::sandbox::types::{ArgvError, SessionId};

/// The label an inference image carries with the engine commit it was built from.
pub(super) const ENGINE_LABEL: &str = "sallyport.engine-commit";

/// Which of the two that name an inference image's engine commit is at fault, and how. The image
/// chose its label's text, so a malformed one is never shown.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineFault {
    /// The lock names no engine commit.
    #[error("images.lock: engine_commit is missing")]
    LockMissing,
    /// The lock names another one.
    #[error("images.lock: engine_commit is {}", .0.as_str())]
    LockOther(EngineCommit),
    /// The image has no such label.
    #[error("the inference image's label {ENGINE_LABEL} is missing")]
    LabelMissing,
    /// The label is no commit.
    #[error("the inference image's label {ENGINE_LABEL} is not 40 lowercase hex digits")]
    LabelMalformed,
    /// The label names another one.
    #[error("the inference image's label {ENGINE_LABEL} is {}", .0.as_str())]
    LabelOther(EngineCommit),
}

/// An inference image that is not of the kind its launch asks for, by its label [`KIND_LABEL`]. The
/// image chose the label's text, so it is never shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KindFault {
    /// The processor's engine was asked for, and the image has the label.
    #[error(
        "the inference image has the label {KIND_LABEL}, which the processor's engine image has \
         not: run `make images`, then `make images-install`, then restart sallyd"
    )]
    NotTheProcessors,
    /// The card's engine was asked for, and the label is missing or says something else.
    #[error(
        "the inference image's label {KIND_LABEL} does not say that it is the graphics card's: run \
         `make images-gpu`, then `make images-install`, then restart sallyd"
    )]
    NotTheCards,
}

/// Why a launch failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LaunchError {
    /// The launch scan refused a mount.
    #[error(transparent)]
    Scan(#[from] ScanError),
    /// A mount root's identity chain could not be read.
    #[error("filesystem.mounts: {0}")]
    Claims(#[source] std::io::Error),
    /// The overlap rule refused the session.
    #[error(transparent)]
    Overlap(#[from] ReserveError),
    /// A session directory could not be prepared.
    #[error(transparent)]
    Dirs(#[from] DirError),
    /// The argv could not be built or failed its check.
    #[error(transparent)]
    Argv(#[from] ArgvError),
    /// Hermetic podman or the runtime failed a check.
    #[error(transparent)]
    Podman(#[from] PodmanError),
    /// A storage root hermetic podman reported at start is not inside its directory
    /// (RT-SUP-06): every launch is refused until it is moved and `sallyd` restarted.
    #[error("storage: {0}")]
    StorageRoot(crate::sandbox::storage::Outside),
    /// The host gives core dumps to a socket now, for which the kernel looks at no core limit, or
    /// its setting cannot be read (RT-FS-27): a crash in the container could leave a dump.
    #[error("host: {0}")]
    CorePattern(#[source] StartError),
    /// A mount inside the container is not the pinned object.
    #[error("sandbox.mount_mismatch: {0}")]
    MountMismatch(Mismatch),
    /// The image's root filesystem holds a link at or above a mount destination, or a
    /// destination that is neither a directory nor a regular file (RT-FS-02): found in
    /// the mount-link probe, before the runtime places any mount. Names the guest destination
    /// only.
    #[error("image link at a mount destination: {0}")]
    MountLink(Refused),
    /// The engine's image holds something at a path where the engine or its libraries would read
    /// it, a config file say (RT-SUP-03), or the way there is a link or cannot be walked, so
    /// nothing can be ruled out: found in the same probe. Names the guest path only.
    #[error("the engine's image may hold nothing at this path: {0}")]
    EngineConfig(Refused),
    /// The mount-link probe could not be created, inited, read, walked or removed, or ran
    /// another image than the container: the launch never goes on without it.
    #[error("mount-link probe {step}: {msg}")]
    Probe {
        /// The step that failed (`create`, `init`, `inspect`, `walk`, `rm`, `image`).
        step: &'static str,
        /// Podman's error, or what was found.
        msg: String,
    },
    /// The OCI config podman generated is not what the argv intended (Task 14, RT-SUP-04): the
    /// first differing field, never the config.
    #[error("sandbox.config_mismatch: {0}")]
    ConfigMismatch(crate::sandbox::oci::Mismatch),
    /// The container was not running, with the checked pid, after `podman start`.
    #[error("the container is not running after start: {0}")]
    NotRunning(String),
    /// A filesystem the sandbox could write to lacks the free-space floor (plus
    /// `runtime.stage_size` on the state filesystem).
    #[error("not enough free disk space: {0}")]
    DiskSpace(String),
    /// The container cgroup's `pids.events` or `memory.events` could not be opened or read
    /// (fail closed, the detail names the step).
    #[error("cgroup events: {0}")]
    CgroupEvents(String),
    /// The pinned image is not in local storage (`images.rs`).
    #[error("runtime.image: {0}")]
    ImageMissing(String),
    /// The manifest names no `runtime.image` and no bundled workspace image is installed: no
    /// `images.lock`, or none with a `workspace` entry.
    #[error(
        "runtime.image: no bundled workspace image is installed; the manifest must name a \
         digest-pinned image"
    )]
    NoDefaultImage,
    /// The manifest names no `harness.image` and no bundled harness image is installed.
    /// TODO(#88): the bundled image and its digest source.
    #[error(
        "harness.image: no bundled harness image is installed; the manifest must name a \
         digest-pinned image"
    )]
    NoHarnessImage,
    /// The harness's session is not live, or its harness is already claimed.
    #[error(transparent)]
    Harness(#[from] HarnessClaimError),
    /// The instance's session is not live, or the one model slot is held until another
    /// instance's container is confirmed gone.
    #[error(transparent)]
    Instance(#[from] InstanceClaimError),
    /// A directory the harness's or instance's session should have made is missing or not
    /// private.
    #[error("session directory: {0}")]
    NoSession(#[source] DirError),
    /// The graphics card, or its driver, is not as the engine on it needs it, or is no longer what
    /// was checked. The launch never goes on with the processor instead.
    #[error(transparent)]
    Card(#[from] CardError),
    /// A bundled image was built for another contract than this `sallyd`'s, or does not say which
    /// ([`ContractFault`]).
    #[error(
        "{image}: {fault}, and this sallyd needs contract {IMAGE_CONTRACT}: run `make images`, \
         then `make images-install`, then restart sallyd; a manifest that names this digest must \
         name the new one"
    )]
    ImageMismatch {
        /// The reference.
        image: String,
        /// What its label says instead.
        fault: ContractFault,
    },
    /// `images.lock` or the inference image itself names another engine commit than the one the
    /// model checks were written for, or none.
    #[error(
        "{0}, and this sallyd's model checks are for engine commit {ENGINE_COMMIT}: run `make \
         images`, then `make images-install`, then restart sallyd"
    )]
    EngineMismatch(EngineFault),
    /// The inference image is the engine of another kind than the launch asks for.
    #[error(transparent)]
    EngineKind(#[from] KindFault),
    /// A host object a harness or inference launch pinned changed before `podman init`.
    #[error("pinned path: {0}")]
    Pin(#[from] PinError),
    /// A podman command failed.
    #[error("podman {verb}: {msg}")]
    Command {
        /// The podman verb.
        verb: &'static str,
        /// Exit status and stderr (capped).
        msg: String,
    },
    /// The audit log could not be written; nothing is launched without it (SI-4).
    #[error("audit: {0}")]
    Audit(#[source] AuditError),
    /// The launch failed, and then its refusal could not be audited either.
    #[error("{original} (and the refusal could not be audited: {audit})")]
    Unaudited {
        /// Why the launch failed.
        original: Box<LaunchError>,
        /// Why the audit entry failed.
        audit: Box<LaunchError>,
    },
    /// A background task failed.
    #[error("internal: {0}")]
    Internal(String),
    /// The launch task of this session ended without a result (it panicked, or was cancelled at
    /// shutdown): reason `launch-lost`, so it never reads as an ordinary failed start. Its text
    /// is fixed: the caller and a control client never see the panic message. The launcher's
    /// own `sandbox.refuse` for it is written by the cleanup the task's guard hands it to, with
    /// the panic message as its detail, masked before any cut; its caller writes an entry of
    /// its own too, as that one may never be written.
    #[error("the launch task ended without a result")]
    Lost(SessionId),
    /// The session's egress could not be set up: trust roots, session CA, CA files, or the
    /// `net.sock` listener.
    #[error("network: {0}")]
    Egress(#[source] EgressError),
}

impl LaunchError {
    /// The `detail` of the `sandbox.refuse` entry: the error, capped. A control client is told
    /// exactly this, escaped.
    #[must_use]
    pub(crate) fn detail(&self) -> String {
        super::capped(&self.to_string())
    }

    /// The event of the refusal's audit entry: a mismatch found in the created container has
    /// its own, every other refusal is `sandbox.refuse`.
    #[must_use]
    pub(crate) fn event(&self) -> &'static str {
        match self {
            Self::MountMismatch(_) | Self::Card(CardError::Container(_)) => {
                "sandbox.mount_mismatch"
            }
            Self::ConfigMismatch(_) => "sandbox.config_mismatch",
            Self::Scan(_)
            | Self::Claims(_)
            | Self::Overlap(_)
            | Self::Dirs(_)
            | Self::Argv(_)
            | Self::Podman(_)
            | Self::StorageRoot(_)
            | Self::CorePattern(_)
            | Self::MountLink(_)
            | Self::EngineConfig(_)
            | Self::Probe { .. }
            | Self::NotRunning(_)
            | Self::DiskSpace(_)
            | Self::CgroupEvents(_)
            | Self::ImageMissing(_)
            | Self::NoDefaultImage
            | Self::NoHarnessImage
            | Self::Harness(_)
            | Self::Instance(_)
            | Self::NoSession(_)
            | Self::Card(
                CardError::Unsupported(_)
                | CardError::Driver(_)
                | CardError::Memory(_)
                | CardError::Late(_)
                | CardError::Unended,
            )
            | Self::ImageMismatch { .. }
            | Self::EngineMismatch(_)
            | Self::EngineKind(_)
            | Self::Pin(_)
            | Self::Command { .. }
            | Self::Audit(_)
            | Self::Unaudited { .. }
            | Self::Internal(_)
            | Self::Lost(_)
            | Self::Egress(_) => "sandbox.refuse",
        }
    }

    /// A short reason for the `sandbox.refuse` audit entry, and the control reply's reason.
    #[must_use]
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Scan(ScanError::SocketInMount { .. }) => "socket-in-mount",
            Self::Scan(ScanError::MountBeneath { .. }) => "mount-beneath",
            Self::Scan(ScanError::TooManyShields { .. } | ScanError::Limit { .. }) => "scan-limit",
            Self::Scan(_) | Self::Claims(_) => "mount-changed",
            Self::Overlap(ReserveError::FdBudget(_)) => "fd-budget",
            Self::Overlap(ReserveError::SessionLimit(_)) => "session-limit",
            Self::Overlap(ReserveError::StuckThreads(_)) => "stuck-threads",
            Self::Overlap(_) => "overlap",
            Self::Dirs(_) => "session-dir",
            Self::Argv(_) => "argv",
            Self::Podman(_) => "podman-config",
            Self::StorageRoot(_) => "storage-root",
            Self::CorePattern(_) => "core-pattern",
            Self::MountMismatch(_) => "mount-mismatch",
            Self::MountLink(_) => "mount-link",
            Self::EngineConfig(_) => "engine-config",
            Self::Probe { .. } => "probe",
            Self::ConfigMismatch(_) => "config-mismatch",
            Self::NotRunning(_) => "not-running",
            Self::DiskSpace(_) => "disk-floor",
            Self::CgroupEvents(_) => "cgroup-events",
            Self::ImageMissing(_) => "digest-mismatch",
            Self::NoDefaultImage | Self::NoHarnessImage => "no-default-image",
            Self::Harness(HarnessClaimError::NotLive(_))
            | Self::Instance(InstanceClaimError::NotLive(_))
            | Self::NoSession(_) => "no-session",
            Self::Harness(HarnessClaimError::Claimed(_)) => "overlap",
            Self::Instance(InstanceClaimError::Busy(_)) => "model-busy",
            Self::Instance(InstanceClaimError::StuckThreads(_)) => "stuck-threads",
            Self::Card(e) => e.reason(),
            Self::ImageMismatch { .. } => "image-mismatch",
            Self::EngineMismatch(_) | Self::EngineKind(_) => "engine-mismatch",
            Self::Pin(_) => "mount-changed",
            Self::Command { .. } => "podman",
            Self::Audit(_) | Self::Unaudited { .. } => "audit",
            Self::Internal(_) => "internal",
            Self::Lost(_) => "launch-lost",
            Self::Egress(EgressError::Listener(_)) => "egress-listener",
            Self::Egress(EgressError::Roots(_)) => "trust-roots",
            Self::Egress(EgressError::Ca(_) | EgressError::Files(_)) => "session-ca",
            Self::Egress(EgressError::Store(_)) => "secret-store",
            Self::Egress(EgressError::Credentials(CredentialsError::Missing(_))) => {
                "secret-missing"
            }
            Self::Egress(EgressError::Credentials(CredentialsError::NoFiller)) => "secret-filler",
            Self::Egress(EgressError::Credentials(
                CredentialsError::Format(_)
                | CredentialsError::Duplicate { .. }
                | CredentialsError::Header(_)
                | CredentialsError::TooLong(_),
            )) => "secret-grant",
        }
    }
}

/// [`Launcher::stop`](super::Launcher::stop) could not confirm the container is gone; the session
/// keeps its overlap claims and the caller keeps the handle to retry.
#[derive(Debug, thiserror::Error)]
#[error("stop {}: {error}", running.name)]
pub struct StopError {
    /// The session, still live.
    pub running: Running,
    /// What failed.
    pub error: LaunchError,
}

/// [`Launcher::stop_role`](super::Launcher::stop_role) could not confirm the container is gone,
/// or could not write an entry; the error carries the handle back for a retry.
#[derive(Debug, thiserror::Error)]
#[error("stop {}: {error}", running.name)]
pub struct RoleStopError {
    /// The container's handle.
    pub running: RoleRunning,
    /// What failed.
    pub error: LaunchError,
}

/// Why an engine that computes on `kind` did not start: one on the card that is not running at the
/// end of the launch's grace names the card as a possible cause, since such an engine ends by itself
/// when it cannot use the card, and says why to nobody. One that ends later is not refused here: its
/// session loses it, and that text does not name the card yet (TODO(#116)).
pub(super) fn naming_the_card(e: LaunchError, kind: EngineKind) -> LaunchError {
    match (e, kind) {
        (LaunchError::NotRunning(why), EngineKind::Card) => LaunchError::NotRunning(format!(
            "{why}; the graphics card or its driver may be the cause"
        )),
        (e, EngineKind::Card | EngineKind::Processor) => e,
    }
}

/// The engine of the image a launch was given, by the commit its `images.lock` names, is the one
/// the model checks were written for ([`ENGINE_COMMIT`]): another may read a model file otherwise
/// than the parser that passed it.
pub(super) fn known_engine(commit: Option<&EngineCommit>) -> Result<(), LaunchError> {
    match commit {
        Some(c) if c.as_str() == ENGINE_COMMIT => Ok(()),
        Some(c) => Err(LaunchError::EngineMismatch(EngineFault::LockOther(
            c.clone(),
        ))),
        None => Err(LaunchError::EngineMismatch(EngineFault::LockMissing)),
    }
}

/// The engine of an inference image, by the image's own label ([`ENGINE_LABEL`]), is the one the
/// model checks were written for, as its lock's is ([`known_engine`]): an image and a lock that do
/// not belong together are refused. `config` is the one the contract check read before
/// (`PresentImage::config`), which refuses one that cannot be read. Anything but that commit is
/// the same refusal.
pub(super) fn labelled_engine(config: &ImageConfig) -> Result<(), LaunchError> {
    let label = config.labels.as_ref().and_then(|l| l.get(ENGINE_LABEL));
    let fault = match label.map(|text| EngineCommit::parse(text)) {
        None => EngineFault::LabelMissing,
        Some(None) => EngineFault::LabelMalformed,
        Some(Some(c)) if c.as_str() == ENGINE_COMMIT => return Ok(()),
        Some(Some(c)) => EngineFault::LabelOther(c),
    };
    Err(LaunchError::EngineMismatch(fault))
}

/// The image is the engine of `kind`, by its own label [`KIND_LABEL`]: the card's says so, and the
/// processor's has no such label, whatever it would say. `config` as for [`labelled_engine`].
pub(super) fn labelled_kind(config: &ImageConfig, kind: EngineKind) -> Result<(), KindFault> {
    let label = config.labels.as_ref().and_then(|l| l.get(KIND_LABEL));
    if label.map(String::as_str) == kind.label() {
        return Ok(());
    }
    Err(match kind {
        EngineKind::Processor => KindFault::NotTheProcessors,
        EngineKind::Card => KindFault::NotTheCards,
    })
}

/// `podman inspect` printed `true <pid>` with the pid checked after `init`.
pub(super) fn running_as(state: &str, pid: u32) -> Result<(), LaunchError> {
    if state.trim() == format!("true {pid}") {
        Ok(())
    } else {
        Err(LaunchError::NotRunning(format!(
            "state {:?}, expected running as pid {pid}",
            super::capped(state.trim())
        )))
    }
}

/// A failed podman command's stderr as its error text: whole, trimmed, up to
/// `max` bytes; a longer one withheld whole, never cut. The text can name what a sandbox
/// wrote, and the logs mask it before they cut it: a cut here, before the mask, could leave a
/// partial form that masking the rest brings inside their cut.
pub(crate) fn stderr_text(err: &[u8], max: usize) -> String {
    if err.len() <= max {
        String::from_utf8_lossy(err).trim().to_owned()
    } else {
        format!("stderr withheld: over {max} bytes")
    }
}

/// A successful podman command's stdout, read with `max + 1` bytes kept (#173):
/// whole up to `max` bytes; a longer one is refused with a daemon-chosen text, never cut.
/// Stdout is parsed, so a cut on a line boundary would read as a shorter, well-formed answer
/// (an orphan sweep missing the containers past it), and an in-band literal could be parsed as
/// output.
pub(crate) fn stdout_text(
    verb: &'static str,
    out: &[u8],
    max: usize,
) -> Result<String, LaunchError> {
    if out.len() <= max {
        Ok(String::from_utf8_lossy(out).into_owned())
    } else {
        Err(LaunchError::Command {
            verb,
            msg: format!("stdout refused: over {max} bytes"),
        })
    }
}

/// A launch task that did not finish: `internal`, with a daemon-chosen detail, never tokio's
/// text.
pub(super) fn join_err(e: tokio::task::JoinError) -> LaunchError {
    LaunchError::Internal(crate::daemon::crash::join_text(&e).into())
}

/// The result the launch task of session `sid` sent; [`LaunchError::Lost`] if it sent none.
pub(super) async fn received<T>(
    rx: tokio::sync::oneshot::Receiver<Result<T, LaunchError>>,
    sid: SessionId,
) -> Result<T, LaunchError> {
    rx.await.unwrap_or(Err(LaunchError::Lost(sid)))
}

#[cfg(test)]
#[path = "error_tests.rs"]
mod tests;
