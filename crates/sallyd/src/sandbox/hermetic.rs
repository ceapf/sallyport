//! One podman call made outside the daemon under the daemon's hermetic podman: the image build's
//! helper (`examples/build_podman.rs`) runs every podman call of the build through [`call`].
//!
//! The caller sets podman up with the daemon's own setup (`Podman::setup` over the daemon's
//! resolver and config reader), in a state directory of its own: never the daemon's, where a
//! second setup would race the daemon's writes ([`check_state`]). This module holds every
//! decision of the helper (its `daemon::helper` is glue) and little about what the call is: the
//! arguments are the caller's, passed through unchanged, with no verb or image reference here;
//! the one flag named is the mounts-file flag [`Podman::spec_args`] gives, the only one let
//! before the verb. No daemon path calls it.
//!
//! - The helper's own arguments ([`helper_args`]): a state directory, then podman's arguments.
//!   The state is refused when it has a `..` component, or when it is, or lies inside, the
//!   daemon's state directory, compared as given first and then resolved ([`check_state`]).
//! - What precedes podman's verb ([`check_global_args`]): no global option, except exactly
//!   `--default-mounts-file` naming this state's empty mounts file. A global option such as
//!   `--root` would move the store away from the roots judged below. This judges only what
//!   precedes the verb: Podman 4.9.3 also honours a global option written after the verb
//!   (`images --root=<dir>` uses that root; docs/dev/PROBE_NOTES.md), and `unshare` runs any
//!   program. So the helper is not a policy boundary: the build scripts that call it are
//!   trusted code of this checkout, and this check keeps their own calls honest.
//! - Before the call, the state is re-checked ([`Podman::recheck`]), podman's storage roots are
//!   read and judged as the daemon judges them at start (RT-SUP-06), and the state is
//!   re-checked again after that read. A root outside its directory stops the call before
//!   anything is written to the store.
//! - The call itself is [`Podman::command`]: the allowlisted environment, the private state
//!   directory as its working directory, no stdin; its stdout and stderr are the caller's.
//! - After the call, the state is re-checked once more: an entry podman left in `hooks/`,
//!   `config/` or `home/` fails the call, whatever podman's own exit said. Nothing here
//!   cleans it.
//! - The call's exit status becomes the helper's exit byte ([`exit_byte`]).

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use super::commands::read_storage;
use super::launch::LaunchError;
use super::podman::{DEFAULT_MOUNTS_FILE_FLAG, Podman, PodmanError};
use super::storage::Outside;

/// The exit byte of a call that ended without one of its own: killed by a signal, or with a
/// status outside `0..=255`. Also the helper's byte for each [`CallError`].
pub const FAILED: u8 = 1;

/// The helper's arguments.
pub const USAGE: &str = "usage: build_podman <state directory> \
     [--default-mounts-file <state directory>/mounts.conf] <podman verb> <podman argument>...";

/// Why a hermetic call did not run, or ran and left the state changed.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The helper's arguments are not a state directory followed by podman's arguments.
    #[error("{USAGE}")]
    Usage,
    /// The caller's state directory is not one the helper may set up.
    #[error("state directory {path}: {msg}")]
    State {
        /// The directory, as given; when refused once resolved, `X (resolves to Y)`.
        path: String,
        /// Why it is refused.
        msg: &'static str,
    },
    /// An argument before podman's verb that the helper does not let through.
    #[error("podman argument {arg:?} before the verb: {msg}")]
    Global {
        /// The argument refused (empty when the one wanted is missing).
        arg: String,
        /// Why it is refused.
        msg: &'static str,
    },
    /// The state changed before the call (or while the storage roots were read).
    #[error("before the call: {0}")]
    Before(PodmanError),
    /// The storage roots could not be read.
    #[error("reading podman's storage roots: {0}")]
    Storage(LaunchError),
    /// A storage root lies outside the directory podman is given for it.
    #[error("{0}")]
    Outside(Outside),
    /// Podman could not be started or waited for.
    #[error("running {bin}: {source}")]
    Run {
        /// The podman binary run.
        bin: String,
        /// Why it could not be run.
        source: std::io::Error,
    },
    /// The state changed during the call.
    #[error("after the call: {0}")]
    After(PodmanError),
}

/// Refuses a state directory that is not absolute, or that is (or lies inside) the daemon's
/// state directory `daemon_state`, compared by components as given.
///
/// # Errors
/// [`CallError::State`] naming the directory and why.
pub fn check_state(state: &Path, daemon_state: &Path) -> Result<(), CallError> {
    match state_refusal(state, daemon_state) {
        Some(msg) => Err(CallError::State {
            path: state.display().to_string(),
            msg,
        }),
        None => Ok(()),
    }
}

/// Why `state` may not be the helper's state directory beside `daemon_state`, if it may not.
fn state_refusal(state: &Path, daemon_state: &Path) -> Option<&'static str> {
    if !state.is_absolute() {
        return Some("is not absolute");
    }
    if state.starts_with(daemon_state) {
        return Some("is the daemon's state directory or inside it");
    }
    None
}

/// Splits the helper's arguments (`<state directory> <podman argument>...`) for a daemon whose
/// state directory is `daemon_state`, and returns the state directory, as given, and podman's
/// arguments. The state is refused when it has a `..` component; then by [`check_state`] as
/// given; then resolved (itself, else its parent resolved joined with its name; one of the two
/// must resolve) against the daemon's resolved the same way (else as given).
///
/// # Errors
/// [`CallError::Usage`] without a state or podman arguments; [`CallError::State`] naming the
/// directory, as `X (resolves to Y)` when refused once resolved.
pub fn helper_args(
    args: Vec<OsString>,
    daemon_state: &Path,
) -> Result<(PathBuf, Vec<OsString>), CallError> {
    let mut args = args.into_iter();
    let state = PathBuf::from(args.next().ok_or(CallError::Usage)?);
    let rest: Vec<OsString> = args.collect();
    if rest.is_empty() {
        return Err(CallError::Usage);
    }
    let refuse = |path: String, msg| Err(CallError::State { path, msg });
    if state.components().any(|c| c == Component::ParentDir) {
        return refuse(state.display().to_string(), "has a .. component");
    }
    check_state(&state, daemon_state)?;
    let Some(real) = resolved_self_or_parent(&state) else {
        return refuse(
            state.display().to_string(),
            "neither it nor its parent resolves",
        );
    };
    let daemon = resolved_self_or_parent(daemon_state).unwrap_or_else(|| daemon_state.to_owned());
    if let Some(msg) = state_refusal(&real, &daemon) {
        let path = format!("{} (resolves to {})", state.display(), real.display());
        return refuse(path, msg);
    }
    Ok((state, rest))
}

/// `path` resolved; if it does not resolve, its parent resolved joined with its name.
fn resolved_self_or_parent(path: &Path) -> Option<PathBuf> {
    if let Ok(real) = std::fs::canonicalize(path) {
        return Some(real);
    }
    let (parent, name) = (path.parent()?, path.file_name()?);
    std::fs::canonicalize(parent).ok().map(|p| p.join(name))
}

/// Refuses any global option before podman's verb, except exactly `--default-mounts-file`
/// followed by `mounts_file` (byte for byte) and then the verb. The `--flag=value` form is
/// refused. Judges only what precedes the verb (the module doc says why that is not a policy
/// boundary).
///
/// # Errors
/// [`CallError::Usage`] for no arguments; [`CallError::Global`] naming the argument refused.
pub fn check_global_args(args: &[OsString], mounts_file: &Path) -> Result<(), CallError> {
    let refuse = |arg: Option<&OsString>, msg| {
        Err(CallError::Global {
            arg: arg
                .map(|a| a.to_string_lossy().into_owned())
                .unwrap_or_default(),
            msg,
        })
    };
    let Some(first) = args.first() else {
        return Err(CallError::Usage);
    };
    if !is_option(first) {
        return Ok(());
    }
    if first != DEFAULT_MOUNTS_FILE_FLAG {
        return refuse(
            Some(first),
            "only --default-mounts-file may precede the verb",
        );
    }
    let path = args.get(1);
    if path.map(|p| p.as_encoded_bytes()) != Some(mounts_file.as_os_str().as_encoded_bytes()) {
        return refuse(
            path,
            "--default-mounts-file must name this state's mounts file",
        );
    }
    let verb = args.get(2);
    if verb.is_none_or(|v| is_option(v)) {
        return refuse(verb, "the verb must follow --default-mounts-file <file>");
    }
    Ok(())
}

/// Whether `arg` is an option: it begins with `-`.
fn is_option(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

/// The helper's exit byte for a call that exited with `code` (`None`: killed by a signal).
#[must_use]
pub fn exit_byte(code: Option<i32>) -> u8 {
    code.and_then(|c| u8::try_from(c).ok()).unwrap_or(FAILED)
}

/// [`Podman::recheck`] off the runtime (it performs blocking I/O).
async fn recheck(podman: &Podman) -> Result<(), PodmanError> {
    let p = podman.clone();
    // The private state directory: the parent of its hooks directory.
    let hooks = podman.hooks_dir();
    let state = hooks.parent().unwrap_or(&hooks).display().to_string();
    tokio::task::spawn_blocking(move || p.recheck())
        .await
        .map_err(|e| PodmanError::Io {
            path: state,
            source: std::io::Error::other(format!("the state re-check did not finish: {e}")),
        })?
}

/// Runs podman with `args` under `podman`'s hermetic environment, with the checks of the
/// module doc before and after it, and returns its exit byte.
///
/// # Errors
/// [`CallError`]: a check before the call refused (podman was not run with `args`; a refused
/// global option ran nothing at all), podman could not be run, or the state changed during the
/// call.
pub async fn call(podman: &Podman, args: Vec<OsString>) -> Result<u8, CallError> {
    check_global_args(&args, &podman.mounts_file())?;
    recheck(podman).await.map_err(CallError::Before)?;
    let storage = read_storage(podman).await.map_err(CallError::Storage)?;
    recheck(podman).await.map_err(CallError::Before)?;
    storage.verdict.map_err(CallError::Outside)?;
    let status = podman.command().args(args).status().await;
    let after = recheck(podman).await;
    let status = status.map_err(|source| CallError::Run {
        bin: podman.bin().display().to_string(),
        source,
    })?;
    let code = exit_byte(status.code());
    after.map_err(CallError::After)?;
    Ok(code)
}

#[cfg(test)]
#[path = "hermetic_tests.rs"]
mod tests;
