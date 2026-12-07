//! The image build's podman helper (`examples/build_podman.rs`): one podman call under the
//! daemon's hermetic podman, set up by the daemon's own steps (its config reader, its podman
//! resolver and `Podman::setup`, through `serve::checked_podman`) in a state directory the
//! caller names, never the daemon's. Glue only: every decision about the arguments, the state
//! directory and the call is in `sandbox::hermetic`, and nothing here names a podman verb, flag
//! or image.

use std::ffi::OsString;
use std::process::ExitCode;

use super::process;
use super::serve::{DaemonError, Dirs, checked_podman, read_config};
use crate::sandbox::hermetic::{CallError, FAILED, call, helper_args};

pub use crate::sandbox::hermetic::USAGE;

/// Why the helper did not run its call, or the call failed a check.
#[derive(Debug, thiserror::Error)]
pub enum HelperError {
    /// The arguments are not the helper's.
    #[error("{USAGE}")]
    Usage,
    /// A step the daemon shares failed: the environment, the config, the binaries or the setup.
    #[error(transparent)]
    Daemon(#[from] DaemonError),
    /// The state directory or the call was refused.
    #[error(transparent)]
    Call(CallError),
}

impl From<CallError> for HelperError {
    fn from(e: CallError) -> Self {
        match e {
            CallError::Usage => Self::Usage,
            e => Self::Call(e),
        }
    }
}

/// The example's `main`: the arguments and directories of this process, one call, and its exit
/// byte; a refusal prints one line on stderr and exits [`FAILED`].
#[must_use]
pub fn main_from_env() -> ExitCode {
    let ran = Dirs::from_env()
        .map_err(HelperError::from)
        .and_then(|dirs| run(&dirs, std::env::args_os().skip(1).collect()));
    match ran {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("build_podman: {e}");
            ExitCode::from(FAILED)
        }
    }
}

/// Runs `args` (the state directory, then podman's arguments) for a process whose
/// directories are `dirs`, and returns the call's exit byte. Blocking: it runs its own
/// runtime.
///
/// # Errors
/// [`HelperError`]: usage, a shared step that failed, or a refused call.
///
/// # Panics
/// When called from inside a tokio runtime (it blocks on its own).
pub fn run(dirs: &Dirs, args: Vec<OsString>) -> Result<u8, HelperError> {
    let (state, rest) = helper_args(args, &dirs.state())?;
    process::check_own_ids().map_err(DaemonError::from)?;
    let config = read_config(&dirs.paths.config_file())?;
    let rt = super::runtime().map_err(|source| DaemonError::Io {
        what: "tokio runtime",
        source,
    })?;
    rt.block_on(async {
        let (podman, _, outside) = checked_podman(dirs, &config, state).await?;
        if let Some(why) = outside {
            eprintln!("build_podman: podman runs only because sandbox.podman_path names it: {why}");
        }
        Ok(call(&podman, rest).await?)
    })
}
