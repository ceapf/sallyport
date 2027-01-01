//! `control.sock`: the trusted clients' socket (the CLI, the UI bridge; ARCHITECTURE §4.1). Its
//! method table ([`CONTROL_METHODS`]) is separate from the session socket's and never shared
//! with it. The methods are in `control_methods.rs`.
//!
//! Every request is recorded before its effect: one that is never admitted (a frame error, an
//! unknown method, invalid params) as `rpc.deny`; an admitted one as `rpc.request` with the
//! client's uid and pid from `SO_PEERCRED`. An entry that cannot be written
//! closes the connection with no effect and no reply. The one exception:
//! `approvals.decide` answers `audit-failed` when the desk's own entry could not be written;
//! nothing was approved and a `deny_all_session` latch stays (the maintainer's Task 11 rule).
//!
//! A connection that called `approvals.watch` also receives `approval.*` notifications between
//! its replies; the read in progress is kept across them, so none splits a frame. A watching
//! connection should not also create or stop sessions, or pull a model: a watcher that falls
//! `WATCH_QUEUE` notifications behind during a long request is dropped with its connection, and
//! the reply is lost. TODO(#110): the M5 UI bridge watches on a connection of its own.

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use rustix::fd::OwnedFd;
use sally_core::audit::Actor;
use sally_core::config::GpuConfig;
use sally_core::manifest::HostEnv;
use sally_proto::{Closed, Flood, notification};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{Semaphore, watch};
use zeroize::Zeroizing;

use super::agent::{WRITE_TIMEOUT, error_object, failure, line, success};
use super::control_chat::{Chat, ChatEvent};
use super::control_line::{Attachment, Bound, Event};
use super::control_methods::{
    Call, Done, NotAdmitted, READ_BURST, READ_RATE, REFUSED, SessionSet, prompt, value,
};
use super::control_run::Run;
use super::drive::{Driver, Seat};
use super::frame::{self, Frame, Wiping};
use super::listen::{self, Peer, Server, until_true};
use super::message::{self, INVALID_PARAMS, INVALID_REQUEST, Id, METHOD_NOT_FOUND, Message};
use super::rate::Rate;
use super::record::{Recorder, escape};
use crate::approvals::Client;
use crate::approvals::hub::{Hub, Note, Watch};
use crate::approvals::queue::who;
use crate::daemon::bundled::EngineImage;
use crate::daemon::crash::CrashReporter;
use crate::hf::hub::Puller;
use crate::sandbox::ImageRef;
use crate::session::RunEvent;

pub use super::mcp::CONTROL_METHODS;

/// Largest frame accepted (ARCHITECTURE §4: 1 MiB on the control socket).
pub const MAX_FRAME: usize = sally_proto::MAX_FRAME;
/// Control connections at once.
pub const MAX_CONNECTIONS: usize = 16;
/// Pulls at once, over every connection.
pub const MAX_PULLS: usize = 1;
/// Creates at once that hold a thread to wait for the library.
const MAX_HAND_OFFS: usize = 1;

/// What the control socket is built from, once, by the daemon.
pub struct ControlParts<S> {
    /// The control audit handle (its entries carry no session).
    pub record: Recorder,
    /// The live sessions.
    pub sessions: S,
    /// The launcher's sessions, for `sessions.list`: how many it holds a place for, a start's and a
    /// failed one's among them, which `sessions` does not list.
    pub held: Arc<crate::sandbox::Sessions>,
    /// The daemon's one approver: `approvals.watch` attaches to it.
    pub hub: Arc<Hub>,
    /// The open `sessions/` data directory, for `sessions.changes`.
    pub sessions_dir: Arc<OwnedFd>,
    /// The host facts a manifest is validated against, read once at start.
    pub env: Arc<HostEnv>,
    /// `config.toml`. Read again for a create that is to be recorded, for the owner's public key
    /// alone, so that a key made since `sallyd`'s start counts; everything else of it stays as it
    /// was at the start.
    pub config: Arc<PathBuf>,
    /// The secrets store file: the names a manifest may grant are read from it afresh for each
    /// validation (`StoreNames`), and the Hub's token for each pull that asks for it, so a
    /// `sally secrets set|rm` counts from the next `sessions.create` or `models.pull` on.
    pub secrets: Arc<PathBuf>,
    /// The daemon's crash reporter: the stop of a session whose bound connection closed, and
    /// each pull, run in a task of the daemon's.
    pub crash: CrashReporter,
    /// The model library, opened and swept at start: the `models.*` methods use it.
    pub library: crate::hf::SharedLibrary,
    /// What fetches a file of the Hub for `models.pull`.
    pub puller: Arc<dyn Puller>,
    /// The inference image a session's model runs in, as `images.lock` names it with its engine's
    /// commit; without one a create with a model of the library is refused.
    pub engine: Option<EngineImage>,
    /// The same for a session whose model runs on the graphics card.
    pub card_engine: Option<EngineImage>,
    /// The harness image `images.lock` names, for a manifest that names none; without either a
    /// create that asks for a harness is refused.
    pub harness: Option<ImageRef>,
    /// What the user's `config.toml` lets a session have of the graphics card, read once at start:
    /// a model taken off its list counts from the daemon's next start.
    pub gpu: GpuConfig,
}

/// The control socket's server.
pub struct Control<S> {
    pub(super) p: ControlParts<S>,
    /// The daemon-wide read rate.
    rate: Mutex<Rate>,
    /// The one place a pull runs in.
    pub(super) pulls: Arc<Semaphore>,
    /// The one place in which a create waits for the library's lock (`control_engine.rs`).
    pub(super) hand_offs: Arc<Semaphore>,
    pub(super) stop: watch::Sender<bool>,
}

/// One connection's state.
pub(crate) struct Conn {
    /// The peer, as audited and as the deciding client.
    pub(crate) client: Client,
    /// Attached by `approvals.watch`; dropped with the connection.
    pub(crate) watch: Option<Watch>,
    /// The drive seats this connection holds, one per driven session; dropped with the
    /// connection, which makes each seat gone. A connection with a seat is
    /// never an approver.
    pub(crate) seats: Vec<Seat>,
    /// The command it attached, while it runs.
    pub(crate) attach: Option<Attachment>,
    /// The chat it asked for, while it runs.
    pub(crate) chat: Option<Chat>,
    /// The session with a harness that it created, until its end is told.
    pub(crate) run: Option<Run>,
    /// The sessions it created bound to it (`lifetime: "connection"`), stopped when it ends.
    /// Declared last but one: dropped after the attach and the chat.
    pub(crate) bound: Vec<Bound>,
    /// The session, not bound, that the create reply about to be written names: let go once it is
    /// written, stopped if it cannot be.
    pub(crate) unanswered: Option<String>,
}

impl Conn {
    /// Whether this connection holds a drive seat.
    pub(crate) fn drives(&self) -> bool {
        !self.seats.is_empty()
    }

    /// Whether it holds the seat of `driver`.
    pub(crate) fn holds(&self, driver: &Arc<Driver>) -> bool {
        self.seat_of(driver).is_some()
    }

    /// Its seat of `driver`.
    pub(crate) fn seat_of(&self, driver: &Arc<Driver>) -> Option<&Seat> {
        self.seats.iter().find(|s| s.is_of(driver))
    }
}

impl<S: SessionSet> Control<S> {
    /// A server over `p`.
    #[must_use]
    pub fn new(p: ControlParts<S>) -> Self {
        Self {
            p,
            rate: Mutex::new(Rate::new(READ_RATE, READ_BURST)),
            pulls: Arc::new(Semaphore::new(MAX_PULLS)),
            hand_offs: Arc::new(Semaphore::new(MAX_HAND_OFFS)),
            stop: watch::Sender::new(false),
        }
    }

    /// Serves `listener` (`control.sock`) for peers with `uid`; a panicking connection is
    /// reported to the daemon's `crash` reporter (it stops every session).
    pub fn listen(
        self: Arc<Self>,
        listener: tokio::net::UnixListener,
        uid: u32,
        crash: listen::CrashReporter,
    ) -> listen::Handle {
        listen::spawn(listener, self, MAX_CONNECTIONS, uid, "control.sock", crash)
    }

    /// Serves one stream of `peer` to its end. Then a command it attached is killed
    /// (`disconnect`), a chat it asked for is cut, the end of either is awaited, and only then
    /// are the sessions bound to it stopped; a dropped future ends all of it the same way,
    /// unawaited.
    pub async fn serve_stream<T: AsyncRead + AsyncWrite + Send + 'static>(
        self: Arc<Self>,
        stream: T,
        peer: Peer,
    ) {
        let mut conn = Conn {
            client: Client {
                uid: peer.uid,
                pid: peer.pid,
            },
            watch: None,
            seats: Vec::new(),
            attach: None,
            chat: None,
            run: None,
            bound: Vec::new(),
            unanswered: None,
        };
        self.serve_conn(stream, &mut conn).await;
        if let Some(a) = conn.attach.take() {
            a.disconnect().await;
        }
        if let Some(c) = conn.chat.take() {
            c.leave().await;
        }
    }

    async fn serve_conn<T: AsyncRead + AsyncWrite + Send + 'static>(
        &self,
        stream: T,
        conn: &mut Conn,
    ) {
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = Wiping::over(r);
        let stopped = until_true(self.stop.subscribe());
        tokio::pin!(stopped);
        loop {
            // One read per frame, kept across notifications, an attach's or a harness's output and
            // a chat's text: it is not cancel-safe.
            let frame = {
                let read = frame::read(&mut reader, MAX_FRAME);
                tokio::pin!(read);
                loop {
                    tokio::select! {
                        biased;
                        () = &mut stopped => return,
                        f = &mut read => break f,
                        note = next_note(&mut conn.watch) => {
                            // `None`: the hub dropped this watcher as too slow.
                            let Some(note) = note else { return };
                            if !write(&mut w, &notify(&note)).await {
                                return;
                            }
                        }
                        event = next_event(&mut conn.attach) => {
                            if !self.on_event(event, conn, &mut w).await {
                                return;
                            }
                        }
                        event = next_chat(&mut conn.chat) => {
                            if !self.on_chat(event, conn, &mut w).await {
                                return;
                            }
                        }
                        event = next_run(&mut conn.run) => {
                            if !self.on_run(event, conn, &mut w).await {
                                return;
                            }
                        }
                    }
                }
            };
            let reply = match frame {
                Ok(Frame::Line(l)) => match self.handle(l.into(), conn, &mut reader).await {
                    Some(reply) => reply,
                    None => break,
                },
                Ok(Frame::TooLarge) => {
                    if self.deny(None, "frame-too-large").await {
                        let _ = write(
                            &mut w,
                            &failure(None, error_object(INVALID_REQUEST, "frame-too-large")),
                        )
                        .await;
                    }
                    break;
                }
                Ok(Frame::Eof) | Err(_) => break,
            };
            let written = reply.is_empty() || write(&mut w, &reply).await;
            let unanswered = conn.unanswered.take();
            if !written {
                // Nobody was given its id: it ends with the connection.
                conn.bound.extend(unanswered.map(|id| self.bind(&id)));
                break;
            }
        }
    }

    /// The reply to one frame (empty for none); `None` closes the connection. `reader` is the
    /// connection's, only watched while a create or a drive step (for its end) or a pull (for
    /// anything) runs. A create's frame may hold the key of a recording: it is wiped once it is
    /// read, before anything is waited for.
    async fn handle<R: AsyncBufRead + Unpin>(
        &self,
        frame: Zeroizing<Vec<u8>>,
        conn: &mut Conn,
        reader: &mut R,
    ) -> Option<Vec<u8>> {
        let parsed = message::parse(&frame);
        drop(frame);
        let (id, method, params) = match parsed {
            Err(r) => {
                let reply = failure(
                    r.id.as_ref(),
                    error_object(r.reason.code(), r.reason.as_str()),
                );
                return self.deny(None, r.reason.as_str()).await.then_some(reply);
            }
            Ok(Message::Response) => {
                return self.deny(None, "unexpected-response").await.then(Vec::new);
            }
            Ok(Message::Notification { method, .. }) => {
                return self
                    .deny(Some(&method), "method-not-found")
                    .await
                    .then(Vec::new);
            }
            Ok(Message::Request { id, method, params }) => (id, method, params),
        };
        let call = match Call::parse(&method, params) {
            Ok(c) => c,
            Err(no) => {
                let (code, reason) = match no {
                    NotAdmitted::MethodNotFound => (METHOD_NOT_FOUND, "method-not-found"),
                    NotAdmitted::InvalidParams => (INVALID_PARAMS, "invalid-params"),
                };
                let reply = failure(Some(&id), error_object(code, reason));
                return self.deny(Some(&method), reason).await.then_some(reply);
            }
        };
        if call.rated(conn.watch.is_some()) && !self.wait_rate().await {
            return None;
        }
        if !self.request(&call, conn.client).await {
            return None;
        }
        match self.run(call, conn, &id, reader).await {
            Done::Ok(result) => Some(success(&id, result)),
            Done::Refused(data) => Some(refused(&id, &data)),
            Done::Close => None,
            // The serve loop answers it later.
            Done::Deferred => Some(Vec::new()),
        }
    }

    /// Waits for a slot of the read rate; `false` if `sallyd` stopped meanwhile.
    async fn wait_rate(&self) -> bool {
        let stopped = until_true(self.stop.subscribe());
        tokio::pin!(stopped);
        loop {
            let wait = match self
                .rate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                Ok(()) => return true,
                Err(d) => d,
            };
            tokio::select! {
                biased;
                () = &mut stopped => return false,
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// `rpc.request` for an admitted call; whether it was written.
    async fn request(&self, call: &Call, client: Client) -> bool {
        let mut args = Map::new();
        args.insert("socket".into(), Value::from("control"));
        args.insert("method".into(), Value::from(call.method()));
        args.insert("client".into(), who(client));
        args.extend(call.request_args());
        let entry = self
            .p
            .record
            .entry(Actor::User, "rpc.request", None)
            .args(Value::Object(args));
        self.p.record.append(entry).await
    }

    async fn deny(&self, method: Option<&str>, reason: &str) -> bool {
        let mut args = json!({"socket": "control", "reason": reason});
        if let (Some(m), Some(a)) = (method, args.as_object_mut()) {
            a.insert("method".into(), Value::from(escape(m.as_bytes())));
        }
        let entry = self
            .p
            .record
            .entry(Actor::User, "rpc.deny", Some("deny"))
            .args(args);
        self.p.record.append(entry).await
    }
}

impl<S: SessionSet> Server for Control<S> {
    fn serve(self: Arc<Self>, stream: UnixStream, peer: Peer) -> impl Future<Output = ()> + Send {
        self.serve_stream(stream, peer)
    }

    async fn refuse_peer(self: Arc<Self>, uid: Option<u32>) {
        let entry = self
            .p
            .record
            .entry(Actor::Sallyd, "rpc.deny", Some("deny"))
            .args(json!({"socket": "control", "reason": "peer-uid", "uid": uid}));
        let _ = self.p.record.append(entry).await;
    }

    fn stop(&self) {
        self.stop.send_replace(true);
    }
}

/// The next notification for a watching connection; never, for one that is not watching.
async fn next_note(watch: &mut Option<Watch>) -> Option<Note> {
    match watch {
        Some(w) => w.rx.recv().await,
        None => std::future::pending().await,
    }
}

/// What an attached connection sends next; never, for one that is not attached.
async fn next_event(attach: &mut Option<Attachment>) -> Event {
    match attach {
        Some(a) => a.next().await,
        None => std::future::pending().await,
    }
}

/// What a chatting connection sends next; never, for one that is not chatting.
async fn next_chat(chat: &mut Option<Chat>) -> ChatEvent {
    match chat {
        Some(c) => c.next().await,
        None => std::future::pending().await,
    }
}

/// What a connection with a harness's session is sent next; never, for any other.
async fn next_run(run: &mut Option<Run>) -> RunEvent {
    match run {
        Some(r) => r.next().await,
        None => std::future::pending().await,
    }
}

/// Returns when `reader`'s peer closed (end of stream, a half-close included, or a read error);
/// never while bytes wait unread: those are a next request, kept in the buffer for it, and a
/// close behind them is seen at the next frame's read (a prompt the step waits on meanwhile
/// ends at its timeout, a deny). Cancel-safe (`fill_buf`).
pub(super) async fn closed<R: AsyncBufRead + Unpin>(reader: &mut R) {
    match reader.fill_buf().await {
        Ok([]) | Err(_) => {}
        Ok(_) => std::future::pending().await,
    }
}

/// A notification as one frame.
pub(crate) fn notify(note: &Note) -> Vec<u8> {
    let (method, params) = match note {
        Note::Requested(p) => (notification::APPROVAL_REQUESTED, value(&prompt(p))),
        Note::Flood(session) => (
            notification::APPROVAL_FLOOD,
            value(&Flood {
                session: session.clone(),
            }),
        ),
        Note::Closed(id) => (
            notification::APPROVAL_CLOSED,
            value(&Closed { id: id.clone() }),
        ),
    };
    line(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
}

/// A refusal reply, its `data` the shared [`ErrorData`](sally_proto::ErrorData).
pub(crate) fn refused(id: &Id, data: &sally_proto::ErrorData) -> Vec<u8> {
    let data = value(data);
    failure(
        Some(id),
        json!({"code": REFUSED, "message": "Server error", "data": data}),
    )
}

/// Writes one frame within [`WRITE_TIMEOUT`]; whether it was written. A write that fails or
/// times out closes the connection (for an attach: `disconnect`).
pub(crate) async fn write<W: AsyncWrite + Unpin>(w: &mut W, line: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(WRITE_TIMEOUT, w.write_all(line)).await,
        Ok(Ok(()))
    )
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
