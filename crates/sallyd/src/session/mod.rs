//! Sessions (Task 12): the registry that owns every live session, and the per-session pieces it
//! assembles around the sandbox driver.

pub mod accepted;
pub mod exit;
pub mod lookup;
pub mod secrets;
pub mod types;

mod instance;
mod model;
mod registry;
mod rounds;
mod supervise;

pub use instance::{AttachError, AttachRefusal};
pub use model::{LLM_SOCK, ModelStart};
pub use registry::{
    AGENT_SOCK, Registry, RegistryParts, SessionInfo, SessionState, StartError, StopOutcome,
};
/// The text of a failed stop, for the bound the control socket's tests hold it to.
#[cfg(test)]
pub(crate) use rounds::why as stop_failed_text;
pub use types::StopReason;
