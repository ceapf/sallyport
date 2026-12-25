//! The control socket's chats: `sessions.chat`, the `session.reply` notifications and the reply
//! the serve loop sends last.
//!
//! A chat is the connection's state, like an attach: the serve loop keeps reading frames while it
//! runs (every method is refused `chatting` then), and between frames it sends the reply's text,
//! and at the end the call's reply, after all text and after `llm.response`. A reply that is not
//! whole is an error with its reason, never a result. The connection's end, a half-close
//! included, a write that fails or times out, and the connection's future being dropped end the
//! chat.

use sally_proto::{ReplyText, method, notification};
use serde_json::json;
use tokio::io::AsyncWrite;

use super::agent::{line, success};
use super::chat::{ChatCall, Chatting};
use super::control::{Conn, Control, refused, write};
use super::control_methods::{Done, SessionSet, refusal, value};
use super::message::Id;
use crate::llm::host::HostEnd;
use crate::sandbox::SessionId;

/// A connection's chat.
#[derive(Debug)]
pub(crate) struct Chat {
    session: SessionId,
    /// The chat's request id: its reply comes when the chat ended.
    reply: Id,
    run: Chatting,
    /// The reply may still bring text.
    open: bool,
}

/// What the serve loop does next for its chat.
#[derive(Debug)]
pub(crate) enum ChatEvent {
    /// Send this text.
    Text(String),
    /// The chat ended; `None`: its task panicked.
    Done(Option<HostEnd>),
}

impl Chat {
    /// The next thing to send; never, until there is one. All text goes before the end.
    /// Cancel-safe: nothing is taken until a branch is chosen.
    pub(crate) async fn next(&mut self) -> ChatEvent {
        if self.open {
            match self.run.texts.recv().await {
                Some(text) => return ChatEvent::Text(text),
                None => self.open = false,
            }
        }
        ChatEvent::Done((&mut self.run.done).await.ok())
    }

    /// Ends the chat, whose client is gone, and waits for its last entry.
    pub(crate) async fn leave(self) {
        let Chatting { texts, done } = self.run;
        drop(texts);
        let _ = done.await;
    }
}

impl<S: SessionSet> Control<S> {
    /// `sessions.chat` on a plain connection (the state gate has passed it).
    pub(crate) async fn chat(&self, c: ChatCall, conn: &mut Conn, id: &Id) -> Done {
        let (client, m) = (conn.client, method::SESSIONS_CHAT);
        let refuse = |why| self.driver_refused(m, Some(&c.id), why, client);
        let Some(l) = self.p.sessions.line(c.id.as_str()) else {
            return refuse("unknown-session").await;
        };
        if l.stopping() {
            return refuse(crate::tools::STOPPING).await;
        }
        // Before the door is looked for: a session that still starts has none yet either.
        if self.p.sessions.has_harness(c.id.as_str()) {
            return refuse("has-harness").await;
        }
        let Some(host) = self.p.sessions.chat(c.id.as_str()) else {
            return refuse("no-model").await;
        };
        match host.start(c.prompt, client) {
            Ok(run) => {
                conn.chat = Some(Chat {
                    session: c.id,
                    reply: id.clone(),
                    run,
                    open: true,
                });
                Done::Deferred
            }
            Err(no) => refuse(no.reason()).await,
        }
    }

    /// Sends what `event` calls for; `false` closes the connection.
    pub(crate) async fn on_chat<W: AsyncWrite + Unpin>(
        &self,
        event: ChatEvent,
        conn: &mut Conn,
        w: &mut W,
    ) -> bool {
        let end = match (event, &conn.chat) {
            (ChatEvent::Text(text), Some(c)) => {
                return write(w, &reply_text(&c.session, text)).await;
            }
            (ChatEvent::Done(end), _) => end,
            (ChatEvent::Text(_), None) => return true,
        };
        let Some(c) = conn.chat.take() else {
            return true;
        };
        let reply = match end {
            // Nobody reads it, its entry failed, or its task did (which its crash report says).
            None | Some(HostEnd::Gone | HostEnd::Unrecorded) => return false,
            Some(HostEnd::Whole(whole)) => success(&c.reply, value(&whole)),
            // `llm.response` has the reason, or says whole when only the last text was not taken
            // before the stop.
            Some(HostEnd::Cut(why)) => refused(&c.reply, &refusal(why, None, Vec::new())),
            Some(HostEnd::Refused(why)) => {
                let m = method::SESSIONS_CHAT;
                match self
                    .driver_refused(m, Some(&c.session), why, conn.client)
                    .await
                {
                    Done::Refused(data) => refused(&c.reply, &data),
                    _ => return false,
                }
            }
        };
        write(w, &reply).await
    }
}

/// The notification of a piece of a reply, as one frame.
fn reply_text(session: &SessionId, text: String) -> Vec<u8> {
    let params = value(&ReplyText {
        id: session.as_str().to_owned(),
        text,
    });
    line(&json!({"jsonrpc": "2.0", "method": notification::SESSION_REPLY, "params": params}))
}

#[cfg(test)]
mod tests {
    use sally_core::text::StreamEscaper;
    use sally_proto::{MAX_FRAME, MAX_REPLY_CHUNK};

    use super::*;

    /// The largest piece of a reply, a whole chunk of bytes that each escape to `\xNN` and then to
    /// JSON, fits the client's frame cap.
    #[test]
    fn the_worst_reply_frame_fits_a_frame() {
        let id = SessionId::parse(&"f".repeat(64)).unwrap_or_else(|_| unreachable!());
        let text = StreamEscaper::default().push(&vec![0x1b; MAX_REPLY_CHUNK]);
        let len = reply_text(&id, text).len();
        assert!(len > 5 * MAX_REPLY_CHUNK && len < MAX_FRAME, "{len}");
    }
}
