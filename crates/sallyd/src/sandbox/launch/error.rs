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
    /// GPU inference is refused until M3 (TODO(#116)): only CPU inference launches.
    #[error("gpu: GPU inference is not supported yet; only CPU inference launches")]
    GpuUnsupported,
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
            Self::MountMismatch(_) => "sandbox.mount_mismatch",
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
            | Self::GpuUnsupported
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
            Self::GpuUnsupported => "gpu-unsupported",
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

/// GPU inference stays refused until M3 (TODO(#116)): the first check of an
/// inference launch.
pub(super) fn cpu_only(kind: EngineKind) -> Result<(), LaunchError> {
    match kind {
        EngineKind::Processor => Ok(()),
        EngineKind::Card => Err(LaunchError::GpuUnsupported),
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
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;
    use crate::daemon::crash::JOIN_PANICKED;

    /// A failed command's stderr is its error text whole (trimmed) up to the
    /// bound, and withheld whole past it: no byte of it, never a cut that a mask could miss.
    #[test]
    fn stderr_is_whole_up_to_the_bound_and_withheld_past_it() {
        let max = 24;
        assert_eq!(
            stderr_text(b"  no such container\n", max),
            "no such container"
        );
        let at = "z".repeat(max);
        assert_eq!(stderr_text(at.as_bytes(), max), at);
        let over = "z".repeat(max + 1);
        let withheld = stderr_text(over.as_bytes(), max);
        assert_eq!(withheld, "stderr withheld: over 24 bytes");
        assert!(!withheld.contains('z'));
        assert_eq!(stderr_text(&[0xff, b'a'], max), "\u{fffd}a");
    }

    /// #173: a successful command's stdout is parsed, so it is kept
    /// whole and untrimmed up to the bound and refused past it, with a constant text that holds
    /// no byte of it.
    #[test]
    fn stdout_is_whole_up_to_the_bound_and_refused_past_it() {
        let max = 24;
        assert_eq!(stdout_text("ps", b" a\n", max).unwrap(), " a\n");
        let at = "z".repeat(max);
        assert_eq!(stdout_text("ps", at.as_bytes(), max).unwrap(), at);
        let over = "z".repeat(max + 1);
        match stdout_text("ps", over.as_bytes(), max) {
            Err(e @ LaunchError::Command { verb: "ps", .. }) => {
                let text = e.to_string();
                assert_eq!(text, "podman ps: stdout refused: over 24 bytes");
                assert!(!text.contains('z'));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(stdout_text("ps", &[0xff, b'a'], max).unwrap(), "\u{fffd}a");
    }

    fn sid() -> SessionId {
        SessionId::parse("s-1").unwrap()
    }

    /// A launch task that ends without sending is `Lost`, naming its session; a
    /// sent result passes through unchanged.
    #[tokio::test]
    async fn a_launch_that_sent_nothing_is_lost_and_names_its_session() {
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<u8, LaunchError>>();
        drop(tx);
        match received(rx, sid()).await {
            Err(LaunchError::Lost(s)) => assert_eq!(s.as_str(), "s-1"),
            other => panic!("{other:?}"),
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        tx.send(Ok(7u8)).unwrap();
        assert_eq!(received(rx, sid()).await.unwrap(), 7);
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<u8, LaunchError>>();
        tx.send(Err(LaunchError::NoDefaultImage)).unwrap();
        assert!(matches!(
            received(rx, sid()).await,
            Err(LaunchError::NoDefaultImage)
        ));
    }

    #[test]
    fn a_config_mismatch_has_its_own_event_and_reason() {
        let e = LaunchError::ConfigMismatch(crate::sandbox::oci::Mismatch::new(
            "process.capabilities.bounding",
            "not empty",
        ));
        assert_eq!(e.event(), "sandbox.config_mismatch");
        assert_eq!(e.reason(), "config-mismatch");
        assert_eq!(
            e.detail(),
            "sandbox.config_mismatch: process.capabilities.bounding: not empty"
        );
        let m = LaunchError::MountMismatch(crate::sandbox::inside::Mismatch {
            guest: "/w".into(),
            why: "moved".into(),
        });
        assert_eq!(m.event(), "sandbox.mount_mismatch");
        assert_eq!(LaunchError::NoDefaultImage.event(), "sandbox.refuse");
    }

    /// A link found by the mount-link probe, a config file found there and a failed probe step
    /// are three refusals, none a mount mismatch; each names only the guest path or the step.
    #[test]
    fn what_the_mount_link_probe_finds_and_its_own_failure_have_their_own_reasons() {
        let link = LaunchError::MountLink(Refused {
            dest: "/workspace/b/c".into(),
            why: "not reached without a link".into(),
        });
        assert_eq!(link.event(), "sandbox.refuse");
        assert_eq!(link.reason(), "mount-link");
        assert_eq!(
            link.to_string(),
            "image link at a mount destination: /workspace/b/c: not reached without a link"
        );
        let config = LaunchError::EngineConfig(Refused {
            dest: "/etc/x.ini".into(),
            why: "the image holds it".into(),
        });
        assert_eq!(config.event(), "sandbox.refuse");
        assert_eq!(config.reason(), "engine-config");
        assert_eq!(
            config.to_string(),
            "the engine's image may hold nothing at this path: /etc/x.ini: the image holds it"
        );
        let probe = LaunchError::Probe {
            step: "init",
            msg: "podman init: exit 125".into(),
        };
        assert_eq!(probe.event(), "sandbox.refuse");
        assert_eq!(probe.reason(), "probe");
        assert_eq!(
            probe.to_string(),
            "mount-link probe init: podman init: exit 125"
        );
    }

    #[test]
    fn only_running_as_the_checked_pid_counts() {
        assert!(running_as("true 42\n", 42).is_ok());
        for bad in ["false 0", "true 43", "true 42 x", "", "TRUE 42"] {
            let e = running_as(bad, 42).unwrap_err();
            assert!(matches!(e, LaunchError::NotRunning(_)), "{bad:?}");
            assert_eq!(e.reason(), "not-running");
            assert!(e.to_string().contains("expected running as pid 42"), "{e}");
        }
    }

    /// A harness with no image to run names the harness field, with the
    /// workspace's reason.
    #[test]
    fn a_missing_harness_image_names_its_field() {
        let e = LaunchError::NoHarnessImage;
        assert_eq!(e.reason(), "no-default-image");
        assert_eq!(e.event(), "sandbox.refuse");
        assert_eq!(
            e.to_string(),
            "harness.image: no bundled harness image is installed; the manifest must name a \
             digest-pinned image"
        );
    }

    /// A harness or instance outside a live session, or without its
    /// directories, is `no-session`; a second harness is `overlap`; an instance while the model
    /// slot is held is `model-busy`, naming the container; GPU inference and a changed pin each
    /// have their own reason.
    #[test]
    fn role_refusals_have_their_own_reasons() {
        let not_live = LaunchError::from(HarnessClaimError::NotLive("s".into()));
        assert_eq!(not_live.reason(), "no-session");
        assert_eq!(not_live.event(), "sandbox.refuse");
        let claimed = LaunchError::from(HarnessClaimError::Claimed("s".into()));
        assert_eq!(claimed.reason(), "overlap");
        assert_eq!(claimed.detail(), "session s already has a harness (sp-h-s)");
        let not_live = LaunchError::from(InstanceClaimError::NotLive("s".into()));
        assert_eq!(not_live.reason(), "no-session");
        assert_eq!(not_live.event(), "sandbox.refuse");
        let busy = LaunchError::from(InstanceClaimError::Busy("s".into()));
        assert_eq!(busy.reason(), "model-busy");
        assert_eq!(busy.event(), "sandbox.refuse");
        assert!(busy.detail().contains("sp-infer-s"), "{busy}");
        let dirs = LaunchError::NoSession(DirError {
            path: "/d".into(),
            msg: "gone".into(),
            reused: false,
        });
        assert_eq!(dirs.reason(), "no-session");
        assert_eq!(dirs.detail(), "session directory: /d: gone");
        assert!(cpu_only(EngineKind::Processor).is_ok());
        assert!(matches!(
            cpu_only(EngineKind::Card),
            Err(LaunchError::GpuUnsupported)
        ));
        assert_eq!(LaunchError::GpuUnsupported.reason(), "gpu-unsupported");
        assert_eq!(LaunchError::GpuUnsupported.event(), "sandbox.refuse");
        let pin = LaunchError::from(PinError {
            path: "/p".into(),
            msg: "moved".into(),
        });
        assert_eq!(pin.reason(), "mount-changed");
        assert_eq!(pin.event(), "sandbox.refuse");
        assert_eq!(pin.detail(), "pinned path: /p: moved");
    }

    /// The commit in `images.lock` and the one in the image's label `sallyport.engine-commit` are
    /// each held to the model checks' own: another, a missing or a malformed one is
    /// `engine-mismatch`, and the text says which of the two is at fault and how, and what to
    /// run. A malformed label is not shown.
    #[test]
    fn an_engine_of_another_commit_is_refused_naming_the_lock_or_the_label() {
        let lock = |commit: &str| {
            let text = format!("engine_commit={commit}\n");
            let lock = crate::daemon::bundled::parse_lock(text.as_bytes()).unwrap();
            lock.engine_commit.unwrap()
        };
        assert!(known_engine(Some(&lock(ENGINE_COMMIT))).is_ok());
        let other = "0".repeat(40);
        let steps = ": run `make images`, then `make images-install`, then restart sallyd";
        for (bundled, named) in [(Some(lock(&other)), other.as_str()), (None, "missing")] {
            let e = known_engine(bundled.as_ref()).unwrap_err();
            assert_eq!(e.reason(), "engine-mismatch");
            assert_eq!(e.event(), "sandbox.refuse");
            let want = format!("engine_commit is {named}, and");
            assert!(e.detail().contains(&want), "{e}");
            assert!(e.detail().contains(ENGINE_COMMIT), "{e}");
            assert!(e.detail().ends_with(steps), "{e}");
        }
        let labelled = |label: &str| {
            let config = json!({"Labels": {"other": "x", "sallyport.engine-commit": label}});
            labelled_engine(&ImageConfig::parse(config.to_string().as_bytes()).unwrap())
        };
        let says = |what: &str| {
            format!(
                "the inference image's label sallyport.engine-commit is {what}, and this \
                 sallyd's model checks are for engine commit {ENGINE_COMMIT}{steps}"
            )
        };
        assert!(labelled(ENGINE_COMMIT).is_ok());
        let fault = |r: Result<(), LaunchError>| {
            let e = r.unwrap_err();
            assert_eq!(e.reason(), "engine-mismatch");
            assert_eq!(e.event(), "sandbox.refuse");
            let text = e.detail();
            let LaunchError::EngineMismatch(f) = e else {
                panic!("{e:?}")
            };
            (f, text)
        };
        let (f, text) = fault(labelled(&other));
        assert_eq!(f, EngineFault::LabelOther(lock(&other)));
        assert_eq!(text, says(&other));
        for bad in [
            String::new(),
            "1".repeat(39),
            "1".repeat(41),
            ENGINE_COMMIT.to_uppercase(),
            format!("g{}", "1".repeat(39)),
            format!("{ENGINE_COMMIT}\n"),
        ] {
            let (f, text) = fault(labelled(&bad));
            assert_eq!(f, EngineFault::LabelMalformed, "{bad:?}");
            assert_eq!(text, says("not 40 lowercase hex digits"));
        }
        for none in [
            &b"{}"[..],
            br#"{"Labels":null}"#,
            br#"{"Labels":{"a":"b"}}"#,
        ] {
            let (f, text) = fault(labelled_engine(&ImageConfig::parse(none).unwrap()));
            assert_eq!(f, EngineFault::LabelMissing);
            assert_eq!(text, says("missing"));
        }
    }

    /// The card's image says `card` in its label `sallyport.engine-kind`, and the processor's has no
    /// such label: each is `engine-mismatch` in the other's launch, and so is any other text. The
    /// refusal says what to run and does not show the label.
    #[test]
    fn an_image_of_the_other_kind_of_engine_is_refused() {
        let config = |labels: serde_json::Value| {
            ImageConfig::parse(json!({"Labels": labels}).to_string().as_bytes()).unwrap()
        };
        let kind = |text: &str| config(json!({"a": "b", "sallyport.engine-kind": text}));
        let none = [
            config(serde_json::Value::Null),
            config(json!({"a": "card"})),
            ImageConfig::default(),
        ];
        assert_eq!(labelled_kind(&kind("card"), EngineKind::Card), Ok(()));
        for c in &none {
            assert_eq!(labelled_kind(c, EngineKind::Processor), Ok(()));
            assert_eq!(
                labelled_kind(c, EngineKind::Card),
                Err(KindFault::NotTheCards)
            );
        }
        for text in ["card", "", "processor", "Card", "card\n", "\u{1b}[31m"] {
            assert_eq!(
                labelled_kind(&kind(text), EngineKind::Processor),
                Err(KindFault::NotTheProcessors),
                "{text:?}"
            );
            if text != "card" {
                assert_eq!(
                    labelled_kind(&kind(text), EngineKind::Card),
                    Err(KindFault::NotTheCards),
                    "{text:?}"
                );
            }
        }
        let steps = "`, then `make images-install`, then restart sallyd";
        for (fault, run) in [
            (KindFault::NotTheProcessors, "make images"),
            (KindFault::NotTheCards, "make images-gpu"),
        ] {
            let e = LaunchError::from(fault);
            assert_eq!(e.reason(), "engine-mismatch");
            assert_eq!(e.event(), "sandbox.refuse");
            let text = e.detail();
            assert!(text.contains("label sallyport.engine-kind"), "{text}");
            assert!(text.ends_with(&format!(": run `{run}{steps}")), "{text}");
        }
    }

    /// RT-FS-16: a mount point beneath a mount is its own reason, not a changed mount.
    #[test]
    fn a_mount_point_beneath_a_mount_is_mount_beneath() {
        let e = LaunchError::from(ScanError::MountBeneath {
            mount: 0,
            rel: "nested".into(),
        });
        assert_eq!(e.reason(), "mount-beneath");
        assert_eq!(e.event(), "sandbox.refuse");
        assert!(e.detail().contains("\"nested\" is where"), "{}", e.detail());
    }

    /// RT-SUP-06: a storage root outside its directory refuses every launch with its own
    /// reason, naming the root and the directory.
    #[test]
    fn a_storage_root_outside_is_storage_root() {
        let e = LaunchError::StorageRoot(crate::sandbox::storage::Outside {
            root: "graph",
            path: "/srv/store".into(),
            resolved: None,
            within: "/h/share".into(),
            var: "XDG_DATA_HOME",
        });
        assert_eq!(e.reason(), "storage-root");
        assert_eq!(e.event(), "sandbox.refuse");
        assert_eq!(
            e.detail(),
            "storage: podman's graph root /srv/store is not inside /h/share (XDG_DATA_HOME); \
             move it there"
        );
    }

    /// RT-FS-27: a host whose core dumps go to a socket refuses every launch with its own reason,
    /// naming the setting and what to do.
    #[test]
    fn a_core_pattern_with_a_socket_is_core_pattern() {
        let e = LaunchError::CorePattern(StartError::CoreSocket);
        assert_eq!(e.reason(), "core-pattern");
        assert_eq!(e.event(), "sandbox.refuse");
        assert_eq!(
            e.detail(),
            "host: /proc/sys/kernel/core_pattern begins with @: the kernel gives a sandbox's memory \
             to that socket when a program in it crashes, whatever its core limit; set another \
             core_pattern"
        );
    }

    #[test]
    fn a_lost_launch_is_launch_lost_with_a_fixed_detail() {
        let e = LaunchError::Lost(sid());
        assert_eq!(e.reason(), "launch-lost");
        assert_eq!(e.detail(), "the launch task ended without a result");
    }

    /// A launch task that panicked is refused `internal` with a fixed detail,
    /// never tokio's text (the panic message escaped, before the writer's mask).
    #[tokio::test]
    async fn a_panicked_launch_task_is_internal_with_a_fixed_detail() {
        let h = tokio::task::spawn_blocking(|| panic!("sp-q\"uote-vvvvvvvvvvvv"));
        let e = join_err(h.await.unwrap_err());
        assert_eq!(e.reason(), "internal");
        assert_eq!(e.detail(), format!("internal: {JOIN_PANICKED}"));
        assert_eq!(e.to_string(), format!("internal: {JOIN_PANICKED}"));
    }

    /// A launch whose cgroup event files cannot be opened is refused
    /// `cgroup-events`, and the detail names the step that failed.
    #[test]
    fn unopenable_cgroup_events_refuse_naming_the_step() {
        let e = LaunchError::CgroupEvents("memory.events: No such file or directory".into());
        assert_eq!(e.reason(), "cgroup-events");
        assert_eq!(
            e.detail(),
            "cgroup events: memory.events: No such file or directory"
        );
    }
}
