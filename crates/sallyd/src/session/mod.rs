//! Sessions (Task 12): the registry that owns every live session, and the per-session pieces it
//! assembles around the sandbox driver.

pub mod accepted;
pub mod byte_rate;
pub mod exit;
pub mod lookup;
pub mod output;
pub mod run;
pub mod secrets;
pub mod taking;
pub mod types;

mod alone;
mod cause;
mod channel;
mod instance;
mod model;
mod registry;
mod rounds;
mod supervise;

pub use alone::NotAlone;
pub use cause::ClientLeft;
pub use instance::{AttachError, AttachRefusal};
pub use model::{LLM_SOCK, ModelStart};
pub use registry::{
    AGENT_SOCK, ChatSource, Registry, RegistryParts, SessionInfo, SessionState, StartError,
    StopOutcome,
};
/// The text of a failed stop, for the bound the control socket's tests hold it to.
#[cfg(test)]
pub(crate) use rounds::why as stop_failed_text;
pub use run::{HarnessRun, HarnessStart, RunEnd, RunEvent};
pub use types::StopReason;
/// For the backstop's grace (`sandbox/backstop.rs`).
pub(crate) use {
    instance::INSTANCE_WAIT,
    supervise::{STOP_ATTEMPTS, STOP_RETRY},
};
