//! What is recorded of one chat, on its way to the entry that names it: a slot that travels with
//! the chat, so that no chat's entry can have another one's numbers.

use std::sync::Arc;

use sally_core::recording::{End, Kind};
use serde_json::{Value, json};
use tokio::sync::watch;

use super::Frame;
use crate::approvals::action::hex;

/// The slot of one chat. Clones are the same slot. A chat of a session that is not recorded has one
/// too, which stays empty.
#[derive(Debug, Clone)]
pub struct Recorded(Arc<watch::Sender<Note>>);

#[derive(Debug, Clone, Copy)]
struct Note {
    /// What the chat's end is called if whoever asked drops it.
    cut: End,
    /// Whether its frames are still being written.
    writing: bool,
    /// The frame with its request, and the one with what became of it.
    frames: (Option<Frame>, Option<Frame>),
}

const EMPTY: Note = Note {
    cut: End::PeerGone,
    writing: false,
    frames: (None, None),
};

impl Default for Recorded {
    fn default() -> Self {
        Self::empty()
    }
}

impl Recorded {
    fn empty() -> Self {
        Self(Arc::new(watch::Sender::new(EMPTY)))
    }

    /// Whoever asked is about to drop the chat, for this reason.
    pub(crate) fn cut_by(&self, end: End) {
        self.0.send_modify(|n| n.cut = end);
    }

    /// Why the chat was dropped, once it was.
    pub(crate) fn cut(&self) -> End {
        self.0.borrow().cut
    }

    /// The chat's frames are written from now on, until the [`Writing`] is dropped.
    pub(crate) fn begin(&self) -> Writing {
        self.0.send_modify(|n| n.writing = true);
        Writing(self.clone())
    }

    /// Resolves once nothing more is written of the chat: at once if nothing ever was.
    pub(crate) async fn settled(&self) {
        // The sender is in `self`: this cannot fail.
        let _ = self.0.subscribe().wait_for(|n| !n.writing).await;
    }

    /// What the chat's `llm.response` says of its frames: their numbers, and the chain with the last
    /// of them. `None` when none was written.
    pub(crate) fn told(&self) -> Option<Value> {
        let (request, answer) = self.0.borrow().frames;
        let request = request?;
        let chain = hex(answer.unwrap_or(request).chain.link());
        Some(match answer {
            Some(answer) => {
                json!({"request": request.number, "answer": answer.number, "chain": chain})
            }
            None => json!({"request": request.number, "chain": chain}),
        })
    }
}

/// Held while a chat's frames are written.
#[derive(Debug)]
pub(crate) struct Writing(Recorded);

impl Writing {
    /// The chat's frame of `kind` is in the file.
    pub(crate) fn wrote(&self, kind: Kind, frame: Frame) {
        self.0.0.send_modify(|n| match kind {
            Kind::Request => n.frames.0 = Some(frame),
            Kind::Answer | Kind::End => n.frames.1 = Some(frame),
        });
    }

    /// Why the chat was dropped, once it was.
    pub(crate) fn cut(&self) -> End {
        self.0.cut()
    }
}

impl Drop for Writing {
    fn drop(&mut self) {
        self.0.0.send_modify(|n| n.writing = false);
    }
}

#[cfg(test)]
#[path = "chat_tests.rs"]
mod tests;
