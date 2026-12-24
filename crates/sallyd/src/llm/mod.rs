//! `llm.sock`: the OpenAI-compatible endpoint the harness talks to (ARCHITECTURE §4.4, Task 7).

pub mod body;
pub mod engine_reply;
pub mod head;
pub(crate) mod io;
pub(crate) mod reply;
pub mod request;
pub mod schema;
pub mod scripted;
pub mod server;

#[cfg(test)]
mod probe_tests;
