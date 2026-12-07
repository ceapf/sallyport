//! `build_podman`: one podman call under `sallyd`'s hermetic podman, for the image build
//! (`images/`). It sets podman up by the daemon's own steps in the state directory it is given
//! (never `sallyd`'s), re-checks that state before and after the call, reads and judges the
//! storage roots first, and exits with the call's status:
//!
//! ```sh
//! cargo run -q -p sallyd --example build_podman -- <state directory> \
//!     [--default-mounts-file <state directory>/mounts.conf] <podman verb> <podman argument>...
//! ```
//!
//! No other global option may precede the verb. It runs only in the image build and its tests;
//! the decisions are `sallyd::sandbox::hermetic`, wired by `sallyd::daemon::helper`.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    sallyd::daemon::helper::main_from_env()
}
