//! A chat asked from the host (`sessions.chat`), put to the same model as those of `llm.sock`.
//!
//! `sallyd` writes the body, one streamed user message, and it then goes the way a harness's body
//! goes: the session's rate, the body check, `llm.request`, the engine's one place. The reply is
//! handed out as escaped text while it streams. What a model thinks aside from its reply, and the
//! calls it asks for, are not in it.

use std::pin::pin;

use sally_core::text::StreamEscaper;
use sally_proto::{Chatted, Finish, MAX_REPLY_CHUNK};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::body;
use super::chat::{Asked, Door, Ended, pump};
use super::server::{BACKEND_ERROR, Backend, Llm, Reply, STREAM_BUFFER, StreamItem};

/// How a host's chat ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HostEnd {
    /// The reply is whole.
    Whole(Chatted),
    /// Refused for this reason, with nothing asked.
    Refused(&'static str),
    /// Asked; the reply is not whole, or there is none, for this reason.
    Cut(&'static str),
    /// Nobody reads the reply any more.
    Gone,
    /// An entry could not be written: nothing was asked, or what came of it is not told.
    Unrecorded,
}

impl<B: Backend> Llm<B> {
    /// Asks the model `prompt` for the host, its entries `door`'s; the reply's text goes to `out`
    /// in pieces of at most [`MAX_REPLY_CHUNK`] bytes of source. It ends when `out` is closed, or
    /// the server stops.
    pub(crate) async fn host_chat(
        &self,
        door: &Door,
        prompt: &str,
        out: mpsc::Sender<String>,
    ) -> HostEnd {
        tokio::select! {
            biased;
            reason = self.cut() => return HostEnd::Refused(reason),
            () = out.closed() => return HostEnd::Gone,
            () = self.throttle() => {}
        }
        let bytes = body_of(prompt);
        let chat = match body::check(&bytes, self.settings.context, self.settings.schemas) {
            Ok(c) => c,
            Err(r) => {
                let reason = r.reason.as_str();
                return match door.append(door.deny(reason, &r.field)).await {
                    true => HostEnd::Refused(reason),
                    false => HostEnd::Unrecorded,
                };
            }
        };
        if !door.append(door.request(&chat, &bytes)).await {
            return HostEnd::Unrecorded;
        }
        let door = &door.of(&chat);
        let (end, summary) = match self.ask(chat, out.closed()).await {
            Asked::Answered(Ok(Reply::Stream(rx))) => return self.streamed(rx, door, out).await,
            // Asked for a stream, a backend that answers whole has failed.
            Asked::Answered(Ok(Reply::Whole(_))) => (
                HostEnd::Cut(BACKEND_ERROR),
                json!({"reason": BACKEND_ERROR}),
            ),
            Asked::Answered(Err(e)) => {
                let (_, _, summary) = e.answer();
                (HostEnd::Cut(e.reason()), summary)
            }
            Asked::Gone => (HostEnd::Gone, json!({"peer_gone": true})),
            Asked::Stopped => {
                let reason = self.cut().await;
                (HostEnd::Cut(reason), json!({"reason": reason}))
            }
        };
        match door.append(door.response(None, summary)).await {
            true => end,
            false => HostEnd::Unrecorded,
        }
    }

    /// Hands the text of the stream `rx` to `out` and records its end. What was passed on before
    /// the end, or before a cut of the engine's, still waits for the reader, but not past the
    /// server's stop. The host of a stream that was whole is then told of the stop, since it has
    /// not all of it, while the entry says that the stream was whole; the host of one that was
    /// cut is told why it was cut, as the entry says.
    async fn streamed(
        &self,
        rx: mpsc::Receiver<StreamItem>,
        door: &Door,
        out: mpsc::Sender<String>,
    ) -> HostEnd {
        let (tx, events) = mpsc::channel(STREAM_BUFFER);
        let mut passed = pin!(pump(rx, tx, |event, _| event, None, door, self.cut()));
        let mut handed = pin!(relay(events, door, out));
        let ((ended, recorded), end) = tokio::select! {
            biased;
            end = &mut handed => (passed.await, Some(end)),
            ended = &mut passed => (ended, None),
        };
        if !recorded {
            return HostEnd::Unrecorded;
        }
        let end = match end {
            Some(end) => end,
            None => tokio::select! {
                biased;
                end = handed => end,
                reason = self.cut() => match ended {
                    Ended::Cut(first) => HostEnd::Cut(first),
                    Ended::Done | Ended::PeerGone => return HostEnd::Cut(reason),
                },
            },
        };
        match (ended, end) {
            (Ended::PeerGone, _) | (_, HostEnd::Gone) => HostEnd::Gone,
            (Ended::Cut(reason), _) => HostEnd::Cut(reason),
            (Ended::Done, end) => end,
        }
    }
}

/// The body of a chat of one user message, streamed, its token counts asked for.
fn body_of(prompt: &str) -> Vec<u8> {
    json!({
        "messages": [{"role": "user", "content": prompt}],
        "stream": true,
        "stream_options": {"include_usage": true},
    })
    .to_string()
    .into_bytes()
}

/// Hands the text of `events` to `out`, escaped, until they end or nobody reads it: how the chat
/// ended, for a stream that was whole. `door` is the chat's own.
async fn relay(
    mut events: mpsc::Receiver<Value>,
    door: &Door,
    out: mpsc::Sender<String>,
) -> HostEnd {
    let mut escaper = StreamEscaper::default();
    let mut last = Last::default();
    loop {
        // A reader that is gone is seen while the model is silent too.
        let event = tokio::select! {
            biased;
            () = out.closed() => return HostEnd::Gone,
            event = events.recv() => event,
        };
        let Some(event) = event else { break };
        let content = event.pointer("/choices/0/delta/content");
        let content = content.and_then(Value::as_str).unwrap_or_default();
        for piece in content.as_bytes().chunks(MAX_REPLY_CHUNK) {
            if !hand(&out, escaper.push(piece)).await {
                return HostEnd::Gone;
            }
        }
        last.take(&event);
    }
    if !hand(&out, escaper.finish()).await {
        return HostEnd::Gone;
    }
    // The engine's side ends no stream as whole without a reason.
    last.finish.map_or(HostEnd::Cut(BACKEND_ERROR), |finish| {
        HostEnd::Whole(Chatted {
            finish,
            prompt_tokens: last.prompt,
            completion_tokens: last.completion,
            reasoning_bytes: door.reasoning_bytes(),
        })
    })
}

/// Hands `text` on, unless there is none; whether somebody still reads.
async fn hand(out: &mpsc::Sender<String>, text: String) -> bool {
    text.is_empty() || out.send(text).await.is_ok()
}

/// What a stream's last events say of the whole reply.
#[derive(Debug, Default)]
struct Last {
    finish: Option<Finish>,
    prompt: Option<u64>,
    completion: Option<u64>,
}

impl Last {
    /// Takes what `event` says of it.
    fn take(&mut self, event: &Value) {
        let finish = event.pointer("/choices/0/finish_reason");
        self.finish = match finish.and_then(Value::as_str) {
            Some("stop") => Some(Finish::Stop),
            Some("length") => Some(Finish::Length),
            Some("tool_calls") => Some(Finish::ToolCalls),
            _ => self.finish,
        };
        let count = |name: &str| event.pointer(name).and_then(Value::as_u64);
        self.prompt = count("/usage/prompt_tokens").or(self.prompt);
        self.completion = count("/usage/completion_tokens").or(self.completion);
    }
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
