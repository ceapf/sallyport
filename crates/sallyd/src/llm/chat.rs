//! A chat with a session's model once it is read, whichever door it came by: its entries, the
//! question put to the backend, and the reply passed on as it streams.
//!
//! A [`Door`] fixes what the entries of its chats say of where they came from. `llm.sock` is one
//! (`server.rs`): its chats are the harness's. `sessions.chat` is the other (`host.rs`): they are
//! what a harness's would be, made from the host, and each entry names the client that asked.

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hyper::body::Bytes;
use sally_core::audit::{Actor, Detail, NewEntry};
use sally_core::recording::End;
use sally_proto::method;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use super::body::{Chat, LeftOut};
use super::reply;
use super::server::{BACKEND_ERROR, Backend, BackendError, Llm, MAX_RESPONSE, Reply, StreamItem};
use crate::approvals::Client;
use crate::approvals::queue::who;
use crate::recording::Recorded;
use crate::rpc::listen::until_true;
use crate::rpc::record::{CONTENT_MAC, Recorder};
use crate::tools::ops::Op;

/// What a stream that the server's stop cuts is recorded as, unless the engine was lost.
pub(super) const SESSION_STOP: &str = "session-stop";

/// Where chats come from, as their entries say it.
#[derive(Debug, Clone)]
pub(crate) struct Door {
    record: Recorder,
    /// What `llm.request` says of it: the path, or the control method.
    asked: (&'static str, &'static str),
    /// Who asked, for a chat from the host: every entry of its chats says so.
    host: Option<Client>,
    /// The session's operation the chat is, if it is one: it says when it only waits for an
    /// entry.
    op: Option<Arc<Op>>,
    /// What the backend leaves out of the reply, for the door of one chat.
    left_out: Option<LeftOut>,
    /// The frames that have that chat in the session's recording.
    recorded: Option<Recorded>,
}

impl Door {
    /// `llm.sock`, whose entries go to `record`.
    pub(super) const fn socket(record: Recorder) -> Self {
        Self {
            record,
            asked: ("path", "/v1/chat/completions"),
            host: None,
            op: None,
            left_out: None,
            recorded: None,
        }
    }

    /// `sessions.chat`, asked by `client`. `record` is the session's as its registry made it for
    /// the host ([`Recorder::driven`]): no request chooses who its entries are written as.
    pub(crate) const fn host(record: Recorder, client: Client) -> Self {
        Self {
            record,
            asked: ("method", method::SESSIONS_CHAT),
            host: Some(client),
            op: None,
            left_out: None,
            recorded: None,
        }
    }

    /// This door for the one chat that is the operation `op`.
    pub(crate) fn within(self, op: Arc<Op>) -> Self {
        Self {
            op: Some(op),
            ..self
        }
    }

    /// This door for `chat` alone: its `llm.response` says how much reasoning its reply lost, and
    /// which frames of the session's recording have it.
    pub(super) fn of(&self, chat: &Chat) -> Self {
        Self {
            left_out: Some(chat.left_out.clone()),
            recorded: Some(chat.recorded.clone()),
            ..self.clone()
        }
    }

    /// Bytes of reasoning that were left out of this door's chat so far, if any were.
    pub(super) fn reasoning_bytes(&self) -> Option<u64> {
        self.left_out.as_ref().and_then(LeftOut::bytes)
    }

    /// `args` with what every entry of this door says.
    fn marked(&self, mut args: Value) -> Value {
        if let (Some(client), Some(o)) = (self.host, args.as_object_mut()) {
            o.insert("driven".into(), Value::from(true));
            o.insert("client".into(), who(client));
        }
        args
    }

    /// Writes `entry`; whether it was written.
    pub(super) async fn append(&self, entry: NewEntry) -> bool {
        let _waits = self.op.as_ref().map(|op| op.recording());
        self.record.append(entry).await
    }

    /// Where its entries go.
    pub(super) const fn record(&self) -> &Recorder {
        &self.record
    }

    /// `llm.request` for `chat`, which was read from `bytes`.
    pub(super) fn request(&self, chat: &Chat, bytes: &[u8]) -> NewEntry {
        let mut args = Map::new();
        args.insert(self.asked.0.into(), Value::from(self.asked.1));
        args.insert("stream".into(), Value::from(chat.stream));
        args.insert("messages".into(), Value::from(chat.messages));
        args.insert("bytes".into(), Value::from(bytes.len()));
        args.insert("max_tokens".into(), Value::from(chat.max_tokens));
        let mut args = Value::Object(args);
        self.record.name_content(&mut args, CONTENT_MAC, bytes);
        self.record
            .entry(Actor::Harness, "llm.request", Some("allow"))
            .args(self.marked(args))
    }

    /// `llm.response` with `summary` (detail: dropped at `audit.level: actions`). No status:
    /// nothing was sent. The host is sent none at all, so its entry has no such member.
    pub(super) fn response(&self, status: Option<u16>, mut summary: Value) -> NewEntry {
        if let (None, Some(o)) = (self.host, summary.as_object_mut()) {
            o.insert("status".into(), Value::from(status));
        }
        if let (Some(bytes), Some(o)) = (self.reasoning_bytes(), summary.as_object_mut()) {
            o.insert("reasoning_bytes".into(), Value::from(bytes));
        }
        let recorded = self.recorded.as_ref().and_then(Recorded::told);
        if let (Some(frames), Some(o)) = (recorded, summary.as_object_mut()) {
            o.insert("recorded".into(), frames);
        }
        self.record
            .entry(Actor::Sallyd, "llm.response", None)
            .args(self.marked(summary))
            .detail(Detail::Full)
    }

    /// `llm.deny` of a body that `sallyd` wrote and its own check refused, at `field`: a name of
    /// this program's choosing.
    pub(super) fn deny(&self, reason: &str, field: &str) -> NewEntry {
        self.record
            .entry(Actor::Sallyd, "llm.deny", Some("deny"))
            .args(self.marked(json!({"reason": reason, "field": field})))
    }
}

/// What came first of a chat that was asked of the backend.
pub(super) enum Asked {
    Answered(Result<Reply, BackendError>),
    /// Its peer is gone.
    Gone,
    /// The server was stopped.
    Stopped,
}

impl<B: Backend> Llm<B> {
    /// Asks the backend, whose work is dropped when the server stops first, or once `gone`
    /// resolves: nobody waits for the answer any more. A server that is stopped already asks
    /// nothing: the stop did not wait for a chat that only waited for its entry.
    ///
    /// A recorded chat whose work is dropped is answered here once its end is recorded, so that its
    /// entry names that frame: the stop waits for it as for an entry of its own, and no longer.
    pub(super) async fn ask(&self, chat: Chat, gone: impl Future<Output = ()>) -> Asked {
        let stopped = *self.stop.borrow();
        let recorded = chat.recorded.clone();
        // Said before the work is dropped, which the drop alone does not tell.
        let gone = async {
            gone.await;
            recorded.cut_by(End::PeerGone);
        };
        let stop = async {
            until_true(self.stop.subscribe()).await;
            // As the chat's entry says it.
            recorded.cut_by(if self.lost.load(Ordering::SeqCst) {
                End::Unreachable
            } else {
                End::Stopped
            });
        };
        let asked = tokio::select! {
            biased;
            () = gone => Asked::Gone,
            () = std::future::ready(()), if stopped => Asked::Stopped,
            // Before the stop: a chat that waited has the backend's word on a loss by then.
            answer = self.backend.complete(chat) => return Asked::Answered(answer),
            () = stop => Asked::Stopped,
        };
        tokio::select! {
            biased;
            () = recorded.settled() => {}
            () = async {
                until_true(self.stop.subscribe()).await;
                let _ = self.door.record().within(recorded.settled()).await;
            } => {}
        }
        asked
    }

    /// Resolves once the server is stopped, with what a stream it cuts then says.
    pub(super) async fn cut(&self) -> &'static str {
        until_true(self.stop.subscribe()).await;
        if self.lost.load(Ordering::SeqCst) {
            BackendError::Lost.reason()
        } else {
            SESSION_STOP
        }
    }
}

/// How a pumped stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    /// Whole.
    Done,
    /// Cut, for this reason.
    Cut(&'static str),
    /// Nobody reads it any more.
    PeerGone,
}

/// Passes a backend's stream on to `tx`, each event as `passed` makes it of the event and of its
/// server-sent form (cut at [`MAX_RESPONSE`] of that form), then records `llm.response`. `done`
/// follows [`StreamItem::End`] alone. `stopped` resolves once the server is stopped, with the
/// reason its stream is then cut for. Answers how it ended, and whether that was recorded.
pub(super) async fn pump<T>(
    mut rx: mpsc::Receiver<StreamItem>,
    tx: mpsc::Sender<T>,
    passed: impl Fn(Value, Bytes) -> T,
    done: Option<T>,
    door: &Door,
    stopped: impl Future<Output = &'static str>,
) -> (Ended, bool) {
    let (mut signing, mut sent, mut events) = (door.record.signing(), 0usize, 0usize);
    let mut stopped = pin!(stopped);
    let ended = loop {
        // A peer that is gone, or the stop, ends the stream at once, not at the backend's next
        // event. What the backend has said comes first.
        let item = tokio::select! {
            biased;
            v = rx.recv() => v,
            reason = &mut stopped => break Ended::Cut(reason),
            () = tx.closed() => break Ended::PeerGone,
        };
        let v = match item {
            Some(StreamItem::Event(v)) => v,
            Some(StreamItem::End) => break Ended::Done,
            Some(StreamItem::Cut(reason)) => break Ended::Cut(reason),
            // The backend's task ended without saying how.
            None => break Ended::Cut(BACKEND_ERROR),
        };
        let e = reply::event(&v);
        if sent.saturating_add(e.len()) > MAX_RESPONSE {
            break Ended::Cut("over-cap");
        }
        // The stop first: neither a backend that always has a next event nor a peer that reads
        // none holds it up.
        tokio::select! {
            biased;
            reason = &mut stopped => break Ended::Cut(reason),
            taken = tx.send(passed(v, e.clone())) => if taken.is_err() {
                break Ended::PeerGone;
            },
        }
        // Only what was passed on.
        if let Some(s) = &mut signing {
            s.update(&e);
        }
        sent = sent.saturating_add(e.len());
        events = events.saturating_add(1);
    };
    let ended = match (ended, done) {
        (Ended::Done, Some(done)) => tokio::select! {
            biased;
            _ = tx.send(done) => Ended::Done,
            reason = &mut stopped => Ended::Cut(reason),
        },
        (other, _) => other,
    };
    drop((tx, rx));
    let mut summary = json!({
        "stream": true, "events": events, "bytes": sent,
        "cut": matches!(ended, Ended::Cut(_)), "peer_gone": ended == Ended::PeerGone,
    });
    if let Some(o) = summary.as_object_mut() {
        if let Some(s) = signing {
            o.insert(CONTENT_MAC.into(), s.finish().as_str().into());
        }
        if let Ended::Cut(reason) = ended {
            o.insert("reason".into(), reason.into());
        }
    }
    let recorded = door.append(door.response(Some(200), summary)).await;
    (ended, recorded)
}
