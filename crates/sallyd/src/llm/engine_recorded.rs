//! A chat of a recorded session (`recording/`): its request is in the file before the engine is
//! sent it, and the engine's answer, or how the chat ended, before whoever asked is told.
//!
//! The chat runs in a task of its own, which holds the engine's place: a chat that is dropped is
//! given up at the engine at once, as one that is not recorded, but its end is still written.
//! Whoever dropped it waits for that ([`Recorded::settled`](crate::recording::Recorded)).

use std::sync::Arc;

use hyper::body::Bytes;
use sally_core::recording::{End, Kind};
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use tokio::time::Instant;

use super::body::LeftOut;
use super::engine::{CHAT, Dial, Inner, Loss, Stopped, UNWRITTEN};
use super::server::{BACKEND_ERROR, BackendError, MAX_RESPONSE, Reply};
use super::{engine_reply, engine_wire};
use crate::recording::{RecordFault, Recording, Writing};

/// The task of one chat, as a crash names it.
const CHAT_TASK: &str = "engine.recorded";

/// A reply that the engine may send fits into a frame.
const _: () = assert!(MAX_RESPONSE <= Kind::Answer.most());

/// One recorded chat with the engine's place.
pub(super) struct RecordedChat {
    pub(super) recording: Recording,
    /// Its body as the engine is sent it.
    pub(super) request: Vec<u8>,
    pub(super) left_out: LeftOut,
    /// Where its frames are told.
    pub(super) writing: Writing,
}

/// Why there is no reply.
enum NoReply {
    /// As for a chat that is not recorded.
    Backend(BackendError),
    /// The recording ended, and the session with it.
    Record(RecordFault),
}

impl From<BackendError> for NoReply {
    fn from(e: BackendError) -> Self {
        Self::Backend(e)
    }
}

impl From<RecordFault> for NoReply {
    fn from(fault: RecordFault) -> Self {
        Self::Record(fault)
    }
}

/// How a chat that stopped is recorded.
const fn end_of(stopped: &Stopped) -> End {
    match stopped {
        Stopped::Lost(Loss::Gone | Loss::Connect) => End::Unreachable,
        Stopped::Lost(Loss::EarlyEnd) => End::EarlyEnd,
        Stopped::Lost(Loss::Malformed) => End::Malformed,
        Stopped::Lost(Loss::Deadline) => End::Deadline,
        Stopped::Chat(BackendError::Status(status)) => End::Status(*status),
        Stopped::Chat(BackendError::Busy | BackendError::Failed(_) | BackendError::Lost) => {
            End::Broker
        }
    }
}

impl<D: Dial> Inner<D> {
    /// Asks the engine `chat` and records it. Dropped, the task goes on until the chat's end is
    /// written.
    pub(super) async fn recorded(
        self: &Arc<Self>,
        chat: RecordedChat,
        place: OwnedSemaphorePermit,
    ) -> Result<Reply, BackendError> {
        let (tx, rx) = oneshot::channel();
        let me = Arc::clone(self);
        self.crash.spawn(CHAT_TASK, async move {
            let (mut asker, recording) = (tx, chat.recording.clone());
            let answer = me.ask_recorded(chat, &mut asker).await;
            drop(place);
            let (answer, fault) = match answer {
                Ok(reply) => (Ok(reply), None),
                Err(NoReply::Backend(e)) => (Err(e), None),
                Err(NoReply::Record(f)) => (Err(BackendError::Failed(f.as_str())), Some(f)),
            };
            // Unsent: whoever asked is gone, and the file says so.
            let _ = asker.send(answer);
            // After the answer: the stop that this brings finds the chat answered, so its entry
            // says why.
            if let Some(fault) = fault {
                recording.ended_by(fault);
            }
        });
        // The task panicked: that is reported, and ends the session.
        rx.await.unwrap_or(Err(BackendError::Failed(BACKEND_ERROR)))
    }

    /// The chat's two frames and the reply between them. `asker` is closed once whoever asked is
    /// gone. What the chat has of the slot is given back with the answer, so its entry names both.
    async fn ask_recorded(
        &self,
        chat: RecordedChat,
        asker: &mut oneshot::Sender<Result<Reply, BackendError>>,
    ) -> Result<Reply, NoReply> {
        let RecordedChat {
            recording,
            request,
            left_out,
            writing,
        } = chat;
        let body = Bytes::from(request);
        let post = engine_wire::post(CHAT, body.clone()).map_err(|_| UNWRITTEN)?;
        let frame = recording.frame(Kind::Request, body).await?;
        writing.wrote(Kind::Request, frame);
        let end = Instant::now() + self.limits.total;
        // Whoever is gone by now has nothing dialled for them.
        let raw = tokio::select! {
            biased;
            () = asker.closed() => Err(None),
            raw = self.raw(post, end) => raw.map_err(Some),
        };
        let (kind, text) = match &raw {
            Ok(raw) => (Kind::Answer, raw.clone()),
            Err(stopped) => {
                let end = stopped.as_ref().map_or_else(|| writing.cut(), end_of);
                (Kind::End, Bytes::from(end.text()))
            }
        };
        let written = recording.frame(kind, text).await;
        let written = written.map(|frame| writing.wrote(kind, frame));
        match raw {
            Ok(raw) => {
                written?;
                let whole = engine_reply::whole(&raw, &self.model, &left_out);
                let whole = whole.map_err(|fault| self.stopped(fault.into()))?;
                Ok(Reply::Whole(whole))
            }
            Err(stopped) => {
                // The engine's loss is told also when its frame could not be written.
                let told = stopped.map(|s| self.stopped(s));
                written?;
                // Without one nobody is there to be told.
                Err(told.unwrap_or(BackendError::Failed(BACKEND_ERROR)).into())
            }
        }
    }
}

#[cfg(test)]
#[path = "engine_recorded_tests.rs"]
mod tests;
