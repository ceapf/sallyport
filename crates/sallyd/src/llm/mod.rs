//! `llm.sock`: the OpenAI-compatible endpoint the harness talks to (ARCHITECTURE §4.4, Task 7).

pub mod body;
pub(crate) mod chat;
pub mod engine;
pub mod engine_events;
mod engine_recorded;
pub mod engine_reply;
pub(crate) mod engine_wire;
pub mod head;
pub(crate) mod host;
pub(crate) mod io;
pub(crate) mod reply;
pub mod request;
pub mod schema;
pub mod scripted;
pub mod server;

#[cfg(test)]
pub(crate) mod engine_testkit;
#[cfg(test)]
mod probe_tests;
