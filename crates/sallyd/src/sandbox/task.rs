//! A harness's task: the text its session's create gave it, which the harness reads from its
//! environment. It is not a secret, but it is its user's text: records have its size and, in the
//! session's log, its value under the session's key, log lines and errors its size alone, so it has
//! this one type from the create's admission to the launch.
//!
//! It is in no argv. The harness's `podman create` names the variable alone, and podman takes the
//! value from its own environment, which gets it for that one command
//! ([`Podman::create_with`](super::podman::Podman::create_with)).

use std::sync::Arc;

use sally_proto::is_task;
use serde_json::{Map, Value};

/// The variable a harness reads its task from.
pub const TASK_VAR: &str = "SALLY_TASK";

/// A task that [`is_task`] takes. Its `Debug` has its size, never its text or a hash of it.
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

    /// What `rpc.request` and `session.start` record of a harness: that there is one, and the
    /// size of its task. No hash: a plain one would confirm a guess of the text (RT-SEC-07).
    pub fn record(&self, args: &mut Map<String, Value>) {
        args.insert("harness".into(), Value::from(true));
        args.insert("task_bytes".into(), Value::from(self.bytes()));
    }
}

impl std::fmt::Debug for Task {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Task")
            .field("bytes", &self.bytes())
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

    /// Its debug output, on its own and in what holds it, is its size.
    #[test]
    fn debug_output_shows_its_size_alone() {
        let shown = format!("{:?}", Some(Task::parse("abc").unwrap()));
        assert_eq!(shown, "Some(Task { bytes: 3 })");
    }
}
