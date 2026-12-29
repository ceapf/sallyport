//! The broker's JSON-RPC surface (Task 7): newline-delimited JSON-RPC 2.0 over Unix stream
//! sockets. `agent.sock` serves the MCP subset of ARCHITECTURE §4.2 to the untrusted harness.

pub mod agent;
pub mod attach;
pub mod chat;
pub mod control;
pub(crate) mod control_chat;
mod control_create;
mod control_engine;
pub mod control_line;
pub mod control_methods;
pub mod control_models;
pub mod control_pull;
mod control_recording;
pub(crate) mod control_run;
pub(crate) mod control_wire;
pub mod drive;
pub(crate) mod frame;
pub(crate) mod json;
pub mod line;
pub mod listen;
pub mod mcp;
pub mod message;
pub mod rate;
pub mod record;

#[cfg(test)]
pub(crate) mod testkit;
