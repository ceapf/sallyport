//! A harness's task: the text its session's create gave it, which the harness reads from its
//! environment. It is not a secret, but it is its user's text: records, log lines and errors carry
//! its size and hash alone, so it has this one type from the create's admission to the launch.
//!
//! It is in no argv. The harness's `podman create` names the variable alone, and podman takes the
//! value from its own environment, which gets it for that one command
//! ([`Podman::create_with`](super::podman::Podman::create_with)).

use std::sync::Arc;

use sally_proto::is_task;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use crate::approvals::action::hex;

/// The variable a harness reads its task from.
pub const TASK_VAR: &str = "SALLY_TASK";

/// A task that [`is_task`] takes. Its `Debug` has its size and hash, never its text.
#[derive(Clone, PartialEq, Eq)]
pub struct Task(Arc<str>);

impl Task {
    /// `text` as a task; `None` for one that [`is_task`] refuses.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        is_task(text).then(|| Self(text.into()))
    }

    /// The text, for the harness's environment and the check of its container's.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    /// Its size in bytes.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.0.len()
    }

    /// The SHA-256 of its text, in hex.
    #[must_use]
    pub fn sha256(&self) -> String {
        hex(&Sha256::digest(self.0.as_bytes()))
    }

    /// What `rpc.request` and `session.start` record of a harness: that there is one, and the
    /// size and hash of its task.
    pub fn record(&self, args: &mut Map<String, Value>) {
        args.insert("harness".into(), Value::from(true));
        args.insert("task_bytes".into(), Value::from(self.bytes()));
        args.insert("task_sha256".into(), Value::from(self.sha256()));
    }
}

impl std::fmt::Debug for Task {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Task")
            .field("bytes", &self.bytes())
            .field("sha256", &self.sha256())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a create refuses is no task, and a task is its text, unchanged.
    #[test]
    fn a_task_is_what_a_create_takes() {
        for bad in ["", "a\0b"] {
            assert_eq!(Task::parse(bad), None);
        }
        let text = " two\nlines \u{e9}=";
        assert_eq!(Task::parse(text).unwrap().text(), text);
    }

    /// Its debug output, on its own and in what holds it, is its size and hash.
    #[test]
    fn debug_output_shows_size_and_hash_alone() {
        let shown = format!("{:?}", Some(Task::parse("abc").unwrap()));
        let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(
            shown,
            format!("Some(Task {{ bytes: 3, sha256: \"{sha}\" }})")
        );
    }
}
