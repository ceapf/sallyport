//! What an argv builder meant: recorded by the same `Argv` methods that push the
//! flags, so the argv and the verifier's expectation come from one place. What every container
//! of a role gets regardless of the manifest (no capabilities, `no_new_privs`, a read-only root,
//! the namespace list, `--init`) is not recorded: the verifier knows it per role.

use std::path::PathBuf;

use crate::sandbox::engine::EngineKind;
use crate::sandbox::task::Task;
use crate::sandbox::types::{Role, UserIds};

/// One mount the argv asked for, as the guest will see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wanted {
    /// `-v host:guest:{ro|rw},nosuid,nodev,bind`.
    Bind {
        /// Host path, as passed.
        host: String,
        /// Guest path.
        guest: String,
        /// `rw` rather than `ro`.
        rw: bool,
    },
    /// `-v host:guest:O,upperdir=…,workdir=…`.
    Overlay {
        /// The lower layer (host path).
        host: String,
        /// Guest path.
        guest: String,
        /// Upper directory.
        upper: String,
        /// Work directory.
        work: String,
    },
    /// `--device /dev/dxg`: the graphics card, for its engine and no other container. A variant of
    /// its own, so that every `-v` keeps `nodev`.
    Device,
}

/// The argv's intent for one container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    /// The role.
    pub role: Role,
    /// `--user`.
    pub ids: UserIds,
    /// The directory of the session's seccomp profiles (the annotation names the role's file).
    pub profiles: PathBuf,
    /// `--tmpfs /tmp`: size in bytes and whether it is `exec`.
    pub tmp: Option<(u64, bool)>,
    /// `--tmpfs /run/sallyport`: the inference role's socket directory inside the container.
    pub sockets_tmpfs: bool,
    /// `--pids-limit`.
    pub pids: Option<u32>,
    /// `--cpus`, in thousandths of a CPU.
    pub cpu_millis: Option<u32>,
    /// `--memory` (and `--memory-swap`, equal).
    pub memory: Option<u64>,
    /// `--hostname`; `None` lets podman use the container id.
    pub hostname: Option<String>,
    /// `--timeout`, in seconds: the conmon backstop (#92). Not in the OCI
    /// config: the verifier compares it with podman's `.Config.Timeout`, and `None` requires 0.
    pub timeout: Option<u64>,
    /// `--env` pairs, in order.
    pub env: Vec<(String, String)>,
    /// The harness's task, whose variable the argv names alone; not in `env`, whose values a
    /// `Debug` shows. A harness has one, no other role does.
    pub task: Option<Task>,
    /// `-v` mounts, and the `--device`, in order.
    pub mounts: Vec<Wanted>,
    /// The image reference.
    pub image: String,
    /// The command after the image.
    pub command: Vec<String>,
    /// What the engine of an inference container computes on, the processor in every other role: no
    /// builder sets the card, and the verifier refuses it (#116).
    pub kind: EngineKind,
}

impl Intent {
    /// An intent with nothing recorded yet.
    #[must_use]
    pub fn begin(role: Role, ids: UserIds, profiles: PathBuf) -> Self {
        Self {
            role,
            ids,
            profiles,
            tmp: None,
            sockets_tmpfs: false,
            pids: None,
            cpu_millis: None,
            memory: None,
            hostname: None,
            timeout: None,
            env: Vec::new(),
            task: None,
            mounts: Vec::new(),
            image: String::new(),
            command: Vec::new(),
            kind: EngineKind::Processor,
        }
    }
}

/// An argv and the intent it was built from.
#[derive(Debug, Clone)]
pub struct Built {
    /// The arguments after the `podman` program name.
    pub argv: Vec<String>,
    /// What the argv asked for.
    pub intent: Intent,
    /// Its mount-link probe (RT-FS-02).
    pub probe: Probe,
}

/// The mount-link probe of a container (RT-FS-02): created and inited before the real
/// container, never started, removed before the real `create`.
#[derive(Debug, Clone)]
pub struct Probe {
    /// The probe's container name (`sp-probe-<role>-<id>`).
    pub name: String,
    /// Its checked `podman create` argv: the real one with no bind or overlay.
    pub argv: Vec<String>,
}
