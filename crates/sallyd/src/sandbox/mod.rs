//! The sandbox driver (ARCHITECTURE §3, AMENDMENTS-01 §2 and §6, AMENDMENTS-02 B2 and B5).
//!
//! The argv builders are pure: they turn a validated manifest and the session's paths into
//! `podman create` argv for each role and check every argv against the hardening rules before
//! returning it. The launcher (Task 6b) adds what the argv cannot see: the launch scan, the
//! session overlap rule, private session directories, hermetic podman and the post-init mount
//! check.

mod argv;
mod audit_log;
pub(crate) mod audit_place;
mod backstop;
mod binaries;
pub mod budget;
pub mod card;
mod cgroup;
mod changes;
mod check;
mod check_card;
mod commands;
mod connect;
mod dirs;
pub(crate) mod disk;
mod ending;
mod engine;
mod entries;
mod floor;
mod floor_threads;
mod freezer;
mod gauge;
mod harness_exit;
mod harness_observer;
pub mod harness_output;
pub mod harness_report;
pub mod hermetic;
mod images;
mod infer_socket;
mod infer_thread;
mod inside;
mod launch;
mod limit;
mod look;
mod mount_probe;
mod observer;
pub mod oci;
pub(crate) mod orphans;
mod overlap;
mod patience;
mod podman;
mod profiles;
mod scan;
mod stage;
pub mod storage;
mod task;
pub(crate) mod threads;
mod types;
mod unload;
mod unwaited;
mod watchdog;

pub use argv::{
    harness_argv, harness_build, inference_argv, inference_build, workspace_argv, workspace_build,
};
pub use audit_log::SharedAudit;
pub use binaries::{
    PodmanSource, ProbeError, ResolvedPodman, VERSION_TIMEOUT, hold_running, outside_system_rule,
    probe_version, resolve_podman, version_error,
};
pub use changes::{Change, ChangeKind, ChangesError, session_changes};
pub use check::{Allowed, Grant, Source, check_argv};
pub use commands::read_storage;
pub use connect::ConnectError;
pub use dirs::{DirError, MadeDirs, SessionDirs, check_runtime_dir, open_sessions, staged_indices};
pub use disk::DiskFloor;
pub(crate) use ending::{Ending, Heard, Stand};
pub use engine::{EngineKind, EnginePolicy};
pub use harness_exit::{HARNESS_EXIT_EVENT, HarnessEnd, HarnessExit};
pub(crate) use infer_socket::InstanceSocket;
pub use inside::Mismatch;
/// Public only for `tests/launch.rs`, which compares identities inside a real container; the
/// launcher is the one production caller (#17).
#[doc(hidden)]
pub use inside::{Expect, check_in_container};
pub use launch::{
    AuditSink, CLEANUP_TRIES, CleanupSchedule, Confirmed, HarnessRequest, InferenceRequest,
    LaunchBody, LaunchError, LaunchSpawner, Launcher, LauncherParts, PinError, RoleRunning,
    RoleStopError, Running, StopError, Sweep, TokioSpawner, WorkspaceGone, WorkspaceRequest,
};
pub(crate) use launch::{
    in_the_log, logs_a_failed_round, logs_failed_stop_attempt, role_containers,
};
#[cfg(test)]
pub(crate) use limit::tests as limit_kit;
pub use overlap::{
    Claim, Conflict, HarnessClaimError, InstanceClaimError, ReserveError, Sessions, claims,
};
pub(crate) use overlap::{ModelRefusal, RoleState, ThreadHeld, ThreadRuns};
pub use podman::{PODMAN_PATH_VAR, Podman, PodmanError, PodmanHost};
pub use profiles::profile;
pub use scan::{GitScan, LaunchScan, Pin, PinKind, ScanError, ScanLimits, scan_mounts};
pub use task::{TASK_VAR, Task};
pub(crate) use types::CORE_LIMIT;
pub use types::{
    ArgvError, CheckedRuntime, CommonArgs, Engine, INSTALLATION_LABEL, ImageRef, InferenceSpec,
    Installation, ModelBind, ModelLease, OverlayDirs, Role, SessionId, SessionPaths, UserIds,
    VerifiedModel,
};
pub use unload::{UNLOAD_EVENT, UnloadReason};
/// For the backstop relation test in `session/supervise.rs` (#92).
#[cfg(test)]
pub(crate) use {
    backstop::{BACKSTOP_GRACE, LONGEST_STOP},
    commands::{PODMAN_TIMEOUT, RM_ATTEMPTS, RM_RETRY},
    floor_threads::READER_GRACE,
    launch::START_GRACE,
    patience::ENTRIES_WAIT,
    stage::WALK_DEADLINE,
    unload::END_WAIT,
    watchdog::EVENTS_TIMEOUT,
};
