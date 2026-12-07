//! One podman call made outside the daemon under the daemon's hermetic podman: the image build's
//! helper (`examples/build_podman.rs`) runs every podman call of the build through [`call`].
//!
//! The caller sets podman up with the daemon's own setup (`Podman::setup` over the daemon's
//! resolver and config reader), in a state directory of its own: never the daemon's, where a
//! second setup would race the daemon's writes ([`check_state`]). This module then holds the
//! decisions around one call, and nothing about what the call is: the arguments are the
//! caller's, passed through as opaque values, with no verb, flag or image reference of their
//! own here, and no daemon path calls it.
//!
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

use std::ffi::OsString;
use std::path::Path;

use super::commands::read_storage;
use super::launch::LaunchError;
use super::podman::{Podman, PodmanError};
use super::storage::Outside;

/// The exit byte of a call that ended without one of its own: killed by a signal, or with a
/// status outside `0..=255`. Also the helper's byte for each [`CallError`].
pub const FAILED: u8 = 1;

/// Why a hermetic call did not run, or ran and left the state changed.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The caller's state directory is not one the helper may set up.
    #[error("state directory {path}: {msg}")]
    State {
        /// The directory, as given.
        path: String,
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
    let refuse = |msg| {
        Err(CallError::State {
            path: state.display().to_string(),
            msg,
        })
    };
    if !state.is_absolute() {
        return refuse("is not absolute");
    }
    if state.starts_with(daemon_state) {
        return refuse("is the daemon's state directory or inside it");
    }
    Ok(())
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
/// [`CallError`]: a check before the call refused (podman was not run with `args`), podman
/// could not be run, or the state changed during the call.
pub async fn call(podman: &Podman, args: Vec<OsString>) -> Result<u8, CallError> {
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
