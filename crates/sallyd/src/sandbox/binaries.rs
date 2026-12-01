//! How `sallyd` finds the binaries hermetic podman runs, and what it records about them at start.
//! A binary it finds by searching fixed system directories must be root's, with every directory
//! above it; `PATH` is never consulted.
//!
//! - **podman.** `sandbox.podman_path` when set: checked with [`Owner::RootOrUser`], like the
//!   runtime. Otherwise only `<dir>/podman` for each directory of [`PODMAN_PATH_VAR`], in order,
//!   with [`Owner::Root`]. `sallyd`'s own `PATH` is never consulted.
//! - **`conmon`, `catatonit`.** Their fixed candidate lists, with [`Owner::Root`]: they are found
//!   the same way and are never configured.
//! - **A search never falls through.** The first candidate that exists (by `lstat`: a dangling
//!   link or a directory counts) is checked, and a failed check is an error. Only a candidate
//!   that does not exist moves the search on, so a refused binary is never silently replaced by
//!   a later one.
//! - **Recorded at start.** The resolved podman and runtime, each with its `--version` (bounded,
//!   timed, fail-closed: [`probe_version`]). A configured podman that the system search would
//!   not have accepted runs, and the daemon says so ([`outside_system_rule`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use sally_core::config::{ConfigError, Owner, PODMAN_PATH_FIELD, RUNTIME_PATH_FIELD, check_binary};
use sally_core::manifest::HostEnv;

use super::commands::read_capped;
use super::podman::{PODMAN_PATH_VAR, PodmanError};
use super::types::CheckedRuntime;

/// How long a `--version` probe may take before the binary is refused.
pub const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
/// How much of a `--version` probe's stdout and stderr is kept.
const VERSION_CAP: usize = 4096;
/// Longest version token accepted.
const VERSION_TOKEN_MAX: usize = 64;
/// Longest piece of a probe's output an error shows.
const SHOWN_MAX: usize = 80;
/// The field named when podman comes from the system search.
const SYSTEM_FIELD: &str = "podman";
/// The field named when podman comes from the setting.
const CONFIGURED_FIELD: &str = "sandbox.podman_path";

/// Where the podman binary came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PodmanSource {
    /// The system search over [`PODMAN_PATH_VAR`]'s directories: root-owned only.
    System,
    /// `sandbox.podman_path`: root- or user-owned.
    Configured,
}

impl PodmanSource {
    /// The source as the start line names it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Configured => CONFIGURED_FIELD,
        }
    }

    /// Who may own a binary from this source.
    #[must_use]
    pub fn owner(self) -> Owner {
        match self {
            Self::System => Owner::Root,
            Self::Configured => Owner::RootOrUser,
        }
    }

    /// The field an error about a binary from this source names.
    #[must_use]
    pub fn field(self) -> &'static str {
        match self {
            Self::System => SYSTEM_FIELD,
            Self::Configured => CONFIGURED_FIELD,
        }
    }
}

/// A checked podman binary and where it came from. Only [`resolve_podman`] makes one, so its
/// source is the rule it passed; [`Podman::setup`](super::Podman::setup) and every launch
/// re-check it under that rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPodman {
    path: PathBuf,
    source: PodmanSource,
}

impl ResolvedPodman {
    /// The realpath of the binary.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where it came from.
    #[must_use]
    pub fn source(&self) -> PodmanSource {
        self.source
    }
}

/// `<dir>/<name>` for each directory of [`PODMAN_PATH_VAR`], in its order.
fn system_candidates(name: &str) -> Vec<PathBuf> {
    PODMAN_PATH_VAR
        .split(':')
        .map(|d| Path::new(d).join(name))
        .collect()
}

/// Picks the podman binary: `configured` checked as root- or user-owned, else the system search
/// (root-owned only, no fall-through). Performs blocking I/O.
///
/// # Errors
/// - [`PodmanError::Binary`]: a configured binary failed its checks (naming
///   `sandbox.podman_path`);
/// - [`PodmanError::System`] or [`PodmanError::NoSystemPodman`]: the system search found a
///   binary that failed the root-owned checks, or found none (each saying that
///   `sandbox.podman_path` can name another);
/// - [`PodmanError::Io`]: a candidate could not be looked at.
pub fn resolve_podman(configured: Option<&Path>) -> Result<ResolvedPodman, PodmanError> {
    resolve_in(configured, &system_candidates("podman"))
}

/// [`resolve_podman`] over the system candidates `system`.
fn resolve_in(
    configured: Option<&Path>,
    system: &[PathBuf],
) -> Result<ResolvedPodman, PodmanError> {
    let (path, source) = match configured {
        Some(p) => (p.to_owned(), PodmanSource::Configured),
        None => {
            let found = first_existing(SYSTEM_FIELD, system).map_err(|e| match e {
                PodmanError::Missing(_, list) => PodmanError::NoSystemPodman(list),
                other => other,
            })?;
            (found, PodmanSource::System)
        }
    };
    Ok(ResolvedPodman {
        path: check_podman(&path, source)?,
        source,
    })
}

/// The checks of a podman binary from `source`; the realpath.
///
/// # Errors
/// [`PodmanError::Binary`] (configured) or [`PodmanError::System`] (system).
pub(super) fn check_podman(path: &Path, source: PodmanSource) -> Result<PathBuf, PodmanError> {
    check_binary(path, source.field(), source.owner()).map_err(|e| match source {
        PodmanSource::System => PodmanError::System(e),
        PodmanSource::Configured => PodmanError::Binary(e),
    })
}

/// The first of `candidates` that exists, checked as root-owned (a helper search).
///
/// # Errors
/// [`PodmanError::Missing`], [`PodmanError::Io`] or [`PodmanError::Binary`] naming `what`.
pub(super) fn first_root_owned(
    what: &'static str,
    candidates: &[PathBuf],
) -> Result<PathBuf, PodmanError> {
    let found = first_existing(what, candidates)?;
    Ok(check_binary(&found, what, Owner::Root)?)
}

/// The first of `candidates` that `lstat` finds; only "does not exist" moves on.
fn first_existing(what: &'static str, candidates: &[PathBuf]) -> Result<PathBuf, PodmanError> {
    for c in candidates {
        match std::fs::symlink_metadata(c) {
            Ok(_) => return Ok(c.clone()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(PodmanError::Io {
                    path: c.display().to_string(),
                    source,
                });
            }
        }
    }
    Err(PodmanError::Missing(what, candidates.to_vec()))
}

/// RT-FS-05: the host facts every validation the daemon performs, with the runtime and podman
/// held as `sallyd` runs them. `runtime_path` is the path start checked the runtime at (the
/// setting's, or the default under the data home, which then joins the facts as the runtime's
/// binary: [`HostEnv::naming`]); `runtime` and `podman` are the realpaths start resolved and
/// checked, which every launch re-checks and runs ([`HostEnv::holding`]). Repointing a link of
/// either while `sallyd` runs leaves the folder of the file it runs a rule. A podman from the
/// system search holds nothing: it and every folder above it are root's. Performs blocking I/O.
#[must_use]
pub fn hold_running(
    env: HostEnv,
    runtime_path: &Path,
    runtime: &CheckedRuntime,
    podman: &Path,
) -> HostEnv {
    env.naming(RUNTIME_PATH_FIELD, runtime_path)
        .holding(RUNTIME_PATH_FIELD, runtime.path())
        .holding(PODMAN_PATH_FIELD, podman)
}

/// Why a configured podman would not have been accepted by the system search, so it runs only
/// because `sandbox.podman_path` names it; `None` for a system binary, or a configured one that
/// is the root-owned binary of a system candidate. Performs blocking I/O.
#[must_use]
pub fn outside_system_rule(r: &ResolvedPodman) -> Option<&'static str> {
    outside_in(r, &system_candidates("podman"))
}

/// [`outside_system_rule`] over the system candidates `system`.
fn outside_in(r: &ResolvedPodman, system: &[PathBuf]) -> Option<&'static str> {
    if r.source == PodmanSource::System {
        return None;
    }
    let root_owned = check_binary(&r.path, CONFIGURED_FIELD, Owner::Root).is_ok();
    let listed = system
        .iter()
        .filter_map(|c| std::fs::canonicalize(c).ok())
        .any(|c| c == r.path);
    outside_reason(root_owned, listed)
}

/// [`outside_system_rule`]'s decision over its two facts.
fn outside_reason(root_owned: bool, listed: bool) -> Option<&'static str> {
    if !root_owned {
        Some("not owned by root")
    } else if !listed {
        Some("not in a system directory")
    } else {
        None
    }
}

/// Why a `--version` probe refused its binary.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProbeError {
    /// The binary could not be started or waited for.
    #[error("--version could not run: {0}")]
    Spawn(std::io::Error),
    /// It did not finish in time; its process group was killed.
    #[error("--version timed out after {} ms", .0.as_millis())]
    Timeout(Duration),
    /// It exited unsuccessfully.
    #[error("--version failed: {status}: {stderr:?}")]
    Failed {
        /// Its exit status.
        status: std::process::ExitStatus,
        /// The start of its stderr.
        stderr: String,
    },
    /// Its first line was not `<name> version <token>`.
    #[error("--version printed {line:?}, not \"{name} version <version>\"")]
    Format {
        /// The binary's expected name.
        name: String,
        /// The start of the line it printed.
        line: String,
    },
}

/// At most [`SHOWN_MAX`] characters of `bytes`, lossily decoded (the error escapes them).
fn shown(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .take(SHOWN_MAX)
        .collect()
}

/// Runs `cmd --version` in a process group of its own and parses its first line as
/// `<name> version <token>`. `cmd` must already carry its environment; its stdin is null.
/// stdout and stderr are kept up to 4 KiB each and read to their end, so a process (or a
/// process it started) holding a pipe open runs into the timeout, after which the whole group
/// is killed.
///
/// # Errors
/// [`ProbeError`].
pub async fn probe_version(
    mut cmd: tokio::process::Command,
    name: &str,
    timeout: Duration,
) -> Result<String, ProbeError> {
    let mut child = cmd
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(ProbeError::Spawn)?;
    let group = child.id();
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(ProbeError::Spawn(std::io::Error::other("no pipes")));
    };
    let work = async {
        let (out, err) = tokio::join!(read_capped(out, VERSION_CAP), read_capped(err, VERSION_CAP));
        (out, err, child.wait().await)
    };
    let Ok((out, err, status)) = tokio::time::timeout(timeout, work).await else {
        kill_group(group);
        return Err(ProbeError::Timeout(timeout));
    };
    let status = status.map_err(ProbeError::Spawn)?;
    if !status.success() {
        return Err(ProbeError::Failed {
            status,
            stderr: shown(&err),
        });
    }
    parse_version(name, &out)
}

/// Kills the process group led by `leader` (the probe's), if it has one.
fn kill_group(leader: Option<u32>) {
    let pid = leader
        .and_then(|p| i32::try_from(p).ok())
        .and_then(rustix::process::Pid::from_raw);
    if let Some(pid) = pid {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

/// The version token of `<name> version <token>`, the first line of `out`. The token is 1 to
/// 64 bytes of `[0-9A-Za-z.+~-]`.
///
/// # Errors
/// [`ProbeError::Format`], showing the start of the line.
pub fn parse_version(name: &str, out: &[u8]) -> Result<String, ProbeError> {
    let line = out.split(|&b| b == b'\n').next().unwrap_or_default();
    let refused = || ProbeError::Format {
        name: name.to_owned(),
        line: shown(line),
    };
    let token = std::str::from_utf8(line)
        .ok()
        .and_then(|l| l.strip_prefix(name))
        .and_then(|l| l.strip_prefix(" version "))
        .ok_or_else(refused)?;
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b'-');
    if token.is_empty() || token.len() > VERSION_TOKEN_MAX || !token.bytes().all(ok) {
        return Err(refused());
    }
    Ok(token.to_owned())
}

/// A [`ConfigError`] for a version probe that failed, naming `field` and `path`.
#[must_use]
pub fn version_error(field: &'static str, path: &Path, e: &ProbeError) -> ConfigError {
    ConfigError::Binary {
        field,
        path: path.display().to_string(),
        msg: e.to_string(),
    }
}

#[cfg(test)]
#[path = "binaries_tests.rs"]
mod tests;
