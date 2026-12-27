//! One session's chats from the host (`sessions.chat`): one at a time, each a task of its own.
//! The connection side is `control_chat.rs`; the chat itself is `llm/host.rs`.
//!
//! A chat is started in this order: the session's chat claim (one at a time; freed when the task
//! ends), an operation of the session ([`Ops::enter`], refused `session-stopping` once the stop
//! began), then the task, spawned through the session's crash reporter. So the session's stop
//! waits for the chat's `llm.response`, and the stop of the model's server is what cuts it.

use std::sync::Arc;

use sally_proto::{ChatParams, is_prompt};
use tokio::sync::{Semaphore, mpsc, oneshot};

use super::attach::OUTPUT_QUEUE;
use super::control_methods::NotAdmitted;
use super::record::Recorder;
use crate::approvals::Client;
use crate::daemon::crash::CrashReporter;
use crate::llm::chat::Door;
use crate::llm::host::HostEnd;
use crate::llm::server::{Backend, Llm};
use crate::sandbox::SessionId;
use crate::tools::ops::Ops;

/// The crash reporter's name for a chat's task.
const TASK: &str = "sessions.chat";

/// An admitted `sessions.chat`.
#[derive(Debug)]
pub struct ChatCall {
    /// The session.
    pub id: SessionId,
    /// The one user message.
    pub prompt: String,
}

impl ChatCall {
    /// `p` admitted: its id canonical, its prompt within the bounds of [`is_prompt`].
    ///
    /// # Errors
    /// [`NotAdmitted::InvalidParams`].
    pub fn admit(p: ChatParams) -> Result<Self, NotAdmitted> {
        if !is_prompt(&p.prompt) {
            return Err(NotAdmitted::InvalidParams);
        }
        Ok(Self {
            id: SessionId::parse(&p.id).map_err(|_| NotAdmitted::InvalidParams)?,
            prompt: p.prompt,
        })
    }
}

/// Why a chat did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotChatting {
    /// Another chat of the host's runs in the session.
    Running,
    /// The session's stop began.
    Stopping,
}

impl NotChatting {
    /// The reason its client is told.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Running => "chat-running",
            Self::Stopping => crate::tools::STOPPING,
        }
    }
}

/// The door a session's host chats by: the session's own model server, asked past its socket.
pub struct HostChat<B> {
    llm: Arc<Llm<B>>,
    record: Recorder,
    ops: Ops,
    crash: CrashReporter,
    /// The one place a chat runs in.
    place: Arc<Semaphore>,
}

impl<B> std::fmt::Debug for HostChat<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostChat").finish_non_exhaustive()
    }
}

/// A chat under way, as its connection holds it. Dropped, it ends the chat.
#[derive(Debug)]
pub(crate) struct Chatting {
    /// The reply's text, escaped; ends when the chat does.
    pub(crate) texts: mpsc::Receiver<String>,
    /// How it ended, once its last entry is written; a dropped sender if its task panicked.
    pub(crate) done: oneshot::Receiver<HostEnd>,
}

impl<B: Backend> HostChat<B> {
    /// The host's door to `llm`, the model server of the session with `record`, `ops` and
    /// `crash`. Its entries are the driver's from here on, whatever a request says.
    pub(crate) fn build(
        llm: Arc<Llm<B>>,
        record: Recorder,
        ops: Ops,
        crash: CrashReporter,
    ) -> Arc<Self> {
        Arc::new(Self {
            llm,
            record: record.driven(),
            ops,
            crash,
            place: Arc::new(Semaphore::new(1)),
        })
    }

    /// Starts a chat with `prompt` for `client`.
    ///
    /// # Errors
    /// [`NotChatting`].
    pub(crate) fn start(&self, prompt: String, client: Client) -> Result<Chatting, NotChatting> {
        let place = Arc::clone(&self.place).try_acquire_owned();
        let place = place.map_err(|_| NotChatting::Running)?;
        let op = Arc::new(self.ops.enter().ok_or(NotChatting::Stopping)?);
        let (out, texts) = mpsc::channel(OUTPUT_QUEUE);
        let (tell, done) = oneshot::channel();
        let door = Door::host(self.record.clone(), client).within(Arc::clone(&op));
        let llm = Arc::clone(&self.llm);
        let chat = async move { llm.host_chat(&door, &prompt, out).await };
        // The operation ends only once a panic is reported, as an attached command's does. The
        // place is free before the client is told: it may ask for the next chat then.
        self.crash.spawn_then(TASK, chat, move |end| {
            drop(op);
            drop(place);
            if let Some(end) = end {
                let _ = tell.send(end);
            }
        });
        Ok(Chatting { texts, done })
    }
}

#[cfg(test)]
#[path = "chat_tests.rs"]
mod tests;
