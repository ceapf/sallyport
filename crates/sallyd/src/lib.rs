//! The `sallyd` broker: sandbox driver, RPC, egress and token proxy, approvals, brokered tools.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod approvals;
pub mod daemon;
pub mod egress;
pub mod hf;
pub mod llm;
pub mod oplog;
pub mod recording;
pub mod rpc;
pub mod sandbox;
pub mod session;
pub mod tools;
#[cfg(test)]
pub(crate) mod written;
