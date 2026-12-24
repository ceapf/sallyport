//! The `llm.sock` server (ARCHITECTURE §4.4; Task 7 decisions 1, 2 and 5). HTTP/1.1 through
//! hyper, one request per connection (keep-alive off).
//!
//! Per connection: the broker reads the head itself (at most
//! [`head::MAX_HEAD`], within [`HEAD_TIMEOUT`]), waits for a rate token, checks the route and the
//! body framing, and answers every refusal itself after its `llm.deny` entry. Only a request it
//! accepts goes to hyper, which replays the head ([`io::Io`]); hyper's writes stay gated until
//! the service has written an entry, so a request hyper refuses by itself is closed unanswered
//! and recorded `http-error` (RT-INF-07). Every decision is made on the broker's one parse: a
//! request hyper reads differently ([`agrees`]) is closed unanswered and recorded
//! `head-mismatch`. A chat is served beside its connection: its body is read (at most
//! [`body::MAX_BODY`], within [`BODY_TIMEOUT`]), checked ([`body::check`]) and recorded as
//! `llm.request`, and only then is the backend called. `llm.response`
//! (detail) follows the reply, like `egress.close`. A failed append closes the connection
//! without a reply or a backend call (recorded `audit-failed` when the log takes it). A peer
//! whose stream ends after its request is gone: its chat is cancelled, and recorded so
//! (RT-INF-08).
//!
//! The backend is a constructor argument (Task 7 decision 2). A session started with a model is
//! served its engine's ([`super::engine`], `session/model.rs`); the scripted model
//! ([`super::scripted`]) answers a driven session's driver, never a harness.
// TODO(#53): no control method starts a session with a model.

use std::fmt::Write as _;
use std::future::Future;
use std::ops::ControlFlow::{self, Break, Continue};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use http_body_util::{BodyExt, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use sally_core::audit::{Actor, Detail, NewEntry};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, watch};

use super::body::{self, Chat};
use super::head::{self, Head, Parsed};
use super::io::{Gate, Io};
use super::reply::{self, Out};
use super::schema::SchemaLimits;
use crate::rpc::listen::{self, Peer, Server, until_true};
use crate::rpc::rate::Rate;
use crate::rpc::record::{Recorder, SHORT_STYLE};

/// Connections per session at once.
pub const MAX_CONNECTIONS: usize = 4;
/// Time a client gets to send its request head.
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Time a client gets to send its body.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// Time a write may stay pending before the connection fails.
pub const WRITE_STALL: Duration = Duration::from_secs(10);
/// Requests read per second per session, on average.
pub const RATE: u32 = 5;
/// Requests read back to back per session at most.
pub const BURST: u32 = 10;
/// Bytes of one reply body at most: a longer stream is cut, and a longer whole reply is not sent
/// (`502 backend-error`, `llm.response` reason `over-cap`; RT-INF-08).
pub const MAX_RESPONSE: usize = 16 * 1024 * 1024;
/// Events buffered between the backend and the peer.
const STREAM_BUFFER: usize = 16;
/// Bytes read at a time while the head is incomplete.
const READ_CHUNK: usize = 4096;

/// What answers a checked chat request: the engine of the session's model
/// ([`super::engine::Engine`]), or the scripted model ([`super::scripted::Scripted`]) in tests.
pub trait Backend: Send + Sync + 'static {
    /// Completes `chat`; it must hold `chat.max_tokens`. What the server sends of either reply
    /// is held to [`MAX_RESPONSE`], whatever the backend gives it; a whole reply is already in
    /// memory by then, so a backend bounds its own read of what it relays (the engine's reply).
    fn complete(&self, chat: Chat) -> impl Future<Output = Result<Reply, BackendError>> + Send;
}

/// A backend's answer.
#[derive(Debug)]
pub enum Reply {
    /// One chat-completion object.
    Whole(Value),
    /// A streamed completion. A channel that closes before [`StreamItem::End`] is a cut stream:
    /// a backend that failed or panicked never looks like one that finished.
    Stream(mpsc::Receiver<StreamItem>),
}

/// What a streaming backend sends.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamItem {
    /// A chunk object, sent as a server-sent event.
    Event(Value),
    /// The completion is whole: `[DONE]` is sent.
    End,
    /// The completion ends here without being whole, for this reason, which only the log says:
    /// no `[DONE]` is sent.
    Cut(&'static str),
}

/// The backend gave no answer. The harness is told `busy` (503) or `backend-error` (502); the
/// reason itself is in `llm.response` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    /// The chat waited for the engine's one place until its total limit.
    #[error("the model is busy")]
    Busy,
    /// The engine answered with this status, none of its bytes passed on.
    #[error("the engine answered {0}")]
    Status(u16),
    /// This chat failed, for this reason; the session goes on.
    #[error("the model backend failed: {0}")]
    Failed(&'static str),
    /// The engine is lost, and the session ends.
    #[error("the engine is lost")]
    Lost,
}

/// What the harness is told of any failure but a busy model, and what `llm.response` says when the
/// broker itself failed.
pub(super) const BACKEND_ERROR: &str = "backend-error";
/// What `llm.response` says when the engine gave a chat up, by a status or in its stream.
pub(super) const ENGINE_ERROR: &str = "engine-error";

impl BackendError {
    /// What `llm.response` says, also of a stream that this cut.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Busy => "model-busy-wait",
            Self::Status(_) => ENGINE_ERROR,
            Self::Failed(reason) => reason,
            Self::Lost => "model-lost",
        }
    }

    /// The status and the code the harness is sent, and what `llm.response` says beside them.
    fn answer(self) -> (u16, &'static str, Value) {
        let reason = self.reason();
        match self {
            Self::Busy => (503, "busy", json!({"reason": reason})),
            Self::Status(s) => {
                let summary = json!({"reason": reason, "engine_status": s});
                (502, BACKEND_ERROR, summary)
            }
            Self::Failed(_) | Self::Lost => (502, BACKEND_ERROR, json!({"reason": reason})),
        }
    }
}

/// A session's model settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The model id `GET /v1/models` names.
    pub model: String,
    /// `model.context`: the bound on the token limit.
    pub context: u64,
    /// The bounds on a chat's opaque schemas.
    pub schemas: SchemaLimits,
}

/// The two routes served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Models,
    Chat,
}

/// A chat's body, and where its reply goes: a receiver that is gone means that the peer is.
struct Job {
    body: Incoming,
    reply: oneshot::Sender<Result<hyper::Response<Out>, Closed>>,
}

/// The service closed the connection without a reply, and why: `audit-failed` (an entry could
/// not be written), `head-mismatch` (hyper read another request than the broker checked),
/// `session-stop` (the server stopped) or `http-error` (the chat's task ended without a reply).
#[derive(Debug, Clone, Copy)]
struct Closed(&'static str);

/// An entry could not be written.
const AUDIT_FAILED: Closed = Closed("audit-failed");
/// What `llm.response` says of a chat that was under way when the server stopped.
const SESSION_STOP: &str = "session-stop";

impl std::fmt::Display for Closed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "closed: {}", self.0)
    }
}

impl std::error::Error for Closed {}

/// One session's `llm.sock` server.
pub struct Llm<B> {
    backend: Arc<B>,
    record: Recorder,
    settings: Settings,
    rate: Mutex<Rate>,
    stop: watch::Sender<bool>,
    /// Whether the stop comes since the engine was lost.
    lost: AtomicBool,
}

/// What came first of a chat that was asked of the backend.
enum Asked {
    Answered(Result<Reply, BackendError>),
    /// Its peer is gone.
    Gone,
    /// The server was stopped.
    Stopped,
}

impl<B: Backend> Llm<B> {
    /// A server for one session.
    #[must_use]
    pub fn new(backend: B, record: Recorder, settings: Settings) -> Self {
        Self {
            backend: Arc::new(backend),
            record,
            settings,
            rate: Mutex::new(Rate::new(RATE, BURST)),
            stop: watch::Sender::new(false),
            lost: AtomicBool::new(false),
        }
    }

    /// The session's engine is lost, and the server's stop follows: a chat which that stop cuts
    /// ends for the loss, and not for the session's stop.
    pub fn engine_lost(&self) {
        self.lost.store(true, Ordering::SeqCst);
    }

    /// Serves `listener` (the session's `llm.sock`) for peers with `uid`; a panicking connection
    /// is reported to the session's `crash` reporter.
    pub fn listen(
        self: Arc<Self>,
        listener: tokio::net::UnixListener,
        uid: u32,
        crash: listen::CrashReporter,
    ) -> listen::Handle {
        listen::spawn(listener, self, MAX_CONNECTIONS, uid, "llm.sock", crash)
    }

    /// Serves one connection to its end, or until the server stops. A chat recorded by then has
    /// its `llm.response` too when this returns.
    pub async fn serve_stream<S>(self: Arc<Self>, mut stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let accepted = tokio::select! {
            biased;
            () = until_true(self.stop.subscribe()) => None,
            accepted = self.accept(&mut stream) => accepted,
        };
        if let Some((read, route, h)) = accepted {
            self.hand_to_hyper(stream, read, route, h).await;
        }
    }

    /// Whether the server has been stopped.
    fn stopped(&self) -> bool {
        *self.stop.borrow()
    }

    /// Resolves once the server is stopped, with what a stream it cuts then says.
    async fn cut(&self) -> &'static str {
        until_true(self.stop.subscribe()).await;
        if self.lost.load(Ordering::SeqCst) {
            BackendError::Lost.reason()
        } else {
            SESSION_STOP
        }
    }

    /// Reads a request's head and checks it: what was read, its route and the head. `None` once a
    /// refusal is recorded and answered, or when nothing came.
    async fn accept<S>(&self, stream: &mut S) -> Option<(Vec<u8>, Route, Head)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut buf = Vec::with_capacity(READ_CHUNK);
        let read = tokio::time::timeout(HEAD_TIMEOUT, read_head(stream, &mut buf)).await;
        if matches!(read, Ok(None)) && buf.is_empty() {
            // Closed before a byte: no entry, so no token.
            return None;
        }
        // Every outcome below writes an entry, a refusal included: each takes a token first, so
        // the session's log grows at the rate whatever the peer sends (RT-AUD-02).
        self.throttle().await;
        let (status, reason, head) = match read {
            Err(_) => (None, "head-timeout", None),
            Ok(None) => (None, "incomplete-head", None),
            Ok(Some(Parsed::TooLarge)) => (Some(431), "head-too-large", None),
            Ok(Some(Parsed::Refused(r))) => (Some(400), r, None),
            Ok(Some(Parsed::Complete(h))) => match route(&h) {
                Ok(route) => return Some((buf, route, h)),
                Err((status, reason)) => (Some(status), reason, Some(h)),
            },
            Ok(Some(Parsed::Partial)) => return None,
        };
        self.refuse(stream, status, reason, head.as_ref()).await;
        None
    }

    /// Serves the accepted request through hyper on the replayed stream.
    async fn hand_to_hyper<S>(self: Arc<Self>, stream: S, prefix: Vec<u8>, route: Route, h: Head)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let gate = Gate::default();
        let closed = Arc::new(OnceLock::new());
        let io = Io::new(prefix, stream, gate.clone(), WRITE_STALL);
        let (jobs, mut job) = mpsc::channel(1);
        let (me, g, c) = (Arc::clone(&self), gate.clone(), Arc::clone(&closed));
        let under_way = Arc::new(AtomicBool::new(false));
        let chats = Arc::clone(&under_way);
        let svc = service_fn(move |req| {
            // Here and not in the future: hyper may see the end of the peer's stream, and drop
            // the future, before it is first polled.
            let begun = begin(route, &h, req, &jobs);
            if matches!(begun, Begun::Chat(_)) {
                chats.store(true, Ordering::SeqCst);
            }
            Arc::clone(&me).service(begun, g.clone(), Arc::clone(&c))
        });
        // On the chat route the end of the peer's stream means that the peer is gone: the shim
        // can only pass a client's close on as a half-close, so the two look the same here.
        // hyper then drops the service, and with it the reply's receiver, which is how the chat
        // beside the connection learns of it. The list of models is answered at once, also to a
        // peer that shut its write side. The write-stall limit and the connection cap bound a
        // peer that never reads.
        let connection = http1::Builder::new()
            .keep_alive(false)
            .half_close(route == Route::Models)
            .serve_connection(TokioIo::new(io), svc);
        // A stop drops a connection without a chat. A chat heeds the stop itself: it drops the
        // backend's work and writes its entry, and what it answers is still sent, for as long as
        // the listener's shutdown waits.
        let idle_at_the_stop = async {
            until_true(self.stop.subscribe()).await;
            if under_way.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
        };
        let connection = async {
            tokio::select! {
                biased;
                () = idle_at_the_stop => {}
                _ = connection => {}
            }
        };
        let chat = async {
            // At most one, and none once the connection, which holds the sender, has ended.
            if let Some(job) = job.recv().await
                && let Err(Closed(why)) = self.complete(job, &gate).await
            {
                let _ = closed.set(why);
            }
        };
        tokio::join!(connection, chat);
        // A request the stop cut before its entry is nobody's refusal.
        if !gate.is_open() && !self.stopped() {
            // The service closed it (its reason), or hyper refused the request by itself
            // (`http-error`); any reply hyper wrote was dropped by the gate.
            let reason = closed.get().copied().unwrap_or("http-error");
            let _ = self.deny(reason, None, None, None).await;
        }
    }

    /// hyper's service: the reply of what has `begun`; why there is none goes to `closed`.
    async fn service(
        self: Arc<Self>,
        begun: Begun,
        gate: Gate,
        closed: Arc<OnceLock<&'static str>>,
    ) -> Result<hyper::Response<Out>, Closed> {
        let served = match begun {
            Begun::Mismatch => Err(Closed("head-mismatch")),
            Begun::Models => self.models(gate).await,
            // The chat beside the connection always answers.
            Begun::Chat(answered) => answered.await.unwrap_or(Err(Closed("http-error"))),
        };
        if let Err(Closed(why)) = served {
            let _ = closed.set(why);
        }
        served
    }

    /// Answers `GET /v1/models`.
    async fn models(&self, gate: Gate) -> Result<hyper::Response<Out>, Closed> {
        let entry = self
            .record
            .entry(Actor::Harness, "llm.request", Some("allow"))
            .args(json!({"path": "/v1/models"}));
        self.append(entry).await?;
        gate.open();
        Ok(reply::json_response(
            200,
            reply::models(&self.settings.model),
        ))
    }

    /// Answers a chat, a stream to its end, unless its peer is gone first or the server stops:
    /// then the backend's work is dropped, and `llm.response` says why. `Err` when the connection
    /// closes without a reply and nobody was there to be told.
    async fn complete(&self, job: Job, gate: &Gate) -> Result<(), Closed> {
        let Job { body, mut reply } = job;
        let served = match self.admit(body, gate).await {
            Break(refused) => refused,
            Continue(chat) => match self.ask(chat, &mut reply).await {
                Asked::Answered(Ok(Reply::Stream(rx))) => {
                    let (tx, out) = mpsc::channel(STREAM_BUFFER);
                    // Unsent, `out` is gone with it, and the pump records that.
                    let _ = reply.send(Ok(reply::stream_response(out)));
                    pump(rx, tx, self.record.clone(), self.cut()).await;
                    return Ok(());
                }
                Asked::Answered(Ok(Reply::Whole(v))) => self.answer(Ok(v)).await,
                Asked::Answered(Err(e)) => self.answer(Err(e)).await,
                Asked::Gone => {
                    let summary = json!({"peer_gone": true});
                    return self.append(response(&self.record, None, summary)).await;
                }
                Asked::Stopped if self.lost.load(Ordering::SeqCst) => {
                    self.answer(Err(BackendError::Lost)).await
                }
                Asked::Stopped => {
                    let summary = json!({"reason": SESSION_STOP});
                    let entry = self.append(response(&self.record, None, summary)).await;
                    entry.and(Err(Closed(SESSION_STOP)))
                }
            },
        };
        reply.send(served).or_else(|unsent| unsent.map(drop))
    }

    /// Asks the backend, whose work is dropped when its peer is gone or the server stops first.
    async fn ask(
        &self,
        chat: Chat,
        reply: &mut oneshot::Sender<Result<hyper::Response<Out>, Closed>>,
    ) -> Asked {
        tokio::select! {
            biased;
            () = reply.closed() => Asked::Gone,
            // Before the stop: a chat that waited has the backend's word on a loss by then.
            answer = self.backend.complete(chat) => Asked::Answered(answer),
            () = until_true(self.stop.subscribe()) => Asked::Stopped,
        }
    }

    /// Reads a chat's body, checks it and records the request; `Break` is what to answer instead.
    async fn admit(
        &self,
        body: Incoming,
        gate: &Gate,
    ) -> ControlFlow<Result<hyper::Response<Out>, Closed>, Chat> {
        let collect = Limited::new(body, body::MAX_BODY).collect();
        let collected = tokio::select! {
            biased;
            () = until_true(self.stop.subscribe()) => return Break(Err(Closed(SESSION_STOP))),
            collected = tokio::time::timeout(BODY_TIMEOUT, collect) => collected,
        };
        // The head check already refused a Content-Length over the cap, and hyper reads exactly
        // that many bytes, so the limit is a second bound that a request never reaches: any
        // error here is a body cut short, `body-error`.
        let bytes = match collected {
            Err(_) => return Break(self.refused(gate, 408, "body-timeout", None).await),
            Ok(Err(_)) => return Break(self.refused(gate, 400, "body-error", None).await),
            Ok(Ok(c)) => c.to_bytes(),
        };
        let chat = match body::check(&bytes, self.settings.context, self.settings.schemas) {
            Ok(c) => c,
            Err(r) => {
                // A refused key can be nearly as long as the body, and is copied for the entry and
                // for the reply: never beside the body too. No test fails without this line; what
                // it saves was measured by hand (docs/dev/PROBE_NOTES.md).
                drop(bytes);
                let (reason, field) = (r.reason.as_str(), Some(r.field.as_str()));
                return Break(self.refused(gate, 400, reason, field).await);
            }
        };
        let entry = self
            .record
            .entry(Actor::Harness, "llm.request", Some("allow"))
            .args(json!({
                "path": "/v1/chat/completions",
                "stream": chat.stream,
                "messages": chat.messages,
                "bytes": bytes.len(),
                "sha256": sha256_hex(&bytes),
                "max_tokens": chat.max_tokens,
            }));
        if let Err(closed) = self.append(entry).await {
            return Break(Err(closed));
        }
        gate.open();
        Continue(chat)
    }

    /// The reply for the backend's whole `answer`; `llm.response` records what is returned.
    async fn answer(
        &self,
        answer: Result<Value, BackendError>,
    ) -> Result<hyper::Response<Out>, Closed> {
        match answer {
            Err(e) => {
                let (status, code, summary) = e.answer();
                self.append(response(&self.record, Some(status), summary))
                    .await?;
                Ok(reply::json_response(status, reply::error_body(code, None)))
            }
            Ok(v) => {
                let Some(out) = serialized_within(&v, MAX_RESPONSE) else {
                    drop(v);
                    let summary = json!({"reason": "over-cap", "cap": MAX_RESPONSE});
                    self.append(response(&self.record, Some(502), summary))
                        .await?;
                    return Ok(reply::json_response(
                        502,
                        reply::error_body(BACKEND_ERROR, None),
                    ));
                };
                let summary = json!({"bytes": out.len(), "sha256": sha256_hex(&out)});
                self.append(response(&self.record, Some(200), summary))
                    .await?;
                Ok(reply::json_response(200, out))
            }
        }
    }

    /// Records a refusal of a request hyper read, then answers it.
    async fn refused(
        &self,
        gate: &Gate,
        status: u16,
        reason: &str,
        field: Option<&str>,
    ) -> Result<hyper::Response<Out>, Closed> {
        if !self.deny(reason, Some(status), None, field).await {
            return Err(AUDIT_FAILED);
        }
        gate.open();
        Ok(reply::json_response(
            status,
            reply::error_body(reason, field),
        ))
    }

    /// Records a refusal the broker answers itself (`status`), or closes on (`None`).
    async fn refuse<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        status: Option<u16>,
        reason: &str,
        h: Option<&Head>,
    ) {
        if !self.deny(reason, status, h, None).await {
            return;
        }
        if let Some(status) = status {
            let out = reply::raw(status, &reply::error_body(reason, None));
            let send = async {
                stream.write_all(&out).await?;
                stream.shutdown().await
            };
            let _ = tokio::time::timeout(WRITE_STALL, send).await;
        }
    }

    /// Appends `llm.deny`; whether it was written.
    async fn deny(
        &self,
        reason: &str,
        status: Option<u16>,
        h: Option<&Head>,
        field: Option<&str>,
    ) -> bool {
        let e = self.record.entry(Actor::Sallyd, "llm.deny", Some("deny"));
        let request = h.map(|h| (h.method.as_str(), h.path.as_str()));
        self.record
            .append(deny_entry(e, reason, status, request, field))
            .await
    }

    async fn append(&self, entry: NewEntry) -> Result<(), Closed> {
        if self.record.append(entry).await {
            Ok(())
        } else {
            Err(AUDIT_FAILED)
        }
    }

    /// Waits until the session's rate allows another request.
    async fn throttle(&self) {
        loop {
            let wait = self
                .rate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            match wait {
                Ok(()) => return,
                Err(d) => tokio::time::sleep(d).await,
            }
        }
    }
}

impl<B: Backend> Server for Llm<B> {
    /// The peer passed the uid check; `llm.sock` needs nothing more of it.
    fn serve(self: Arc<Self>, stream: UnixStream, _: Peer) -> impl Future<Output = ()> + Send {
        self.serve_stream(stream)
    }

    async fn refuse_peer(self: Arc<Self>, uid: Option<u32>) {
        let entry = self
            .record
            .entry(Actor::Sallyd, "llm.deny", Some("deny"))
            .args(json!({"reason": "peer-uid", "uid": uid}));
        let _ = self.record.append(entry).await;
    }

    fn stop(&self) {
        self.stop.send_replace(true);
    }
}

/// The route of a checked head, or the status and the reason it is refused with.
fn route(h: &Head) -> Result<Route, (u16, &'static str)> {
    let route = match (h.method.as_str(), h.path.as_str()) {
        ("GET", "/v1/models") => Route::Models,
        ("POST", "/v1/chat/completions") => Route::Chat,
        _ => return Err((404, "not-found")),
    };
    match (route, h.content_length) {
        (Route::Chat, None) => Err((411, "length-required")),
        (Route::Chat, Some(n)) if n > body::MAX_BODY as u64 => Err((413, "body-too-large")),
        (Route::Models, Some(n)) if n > 0 => Err((400, "unexpected-body")),
        _ => Ok(route),
    }
}

/// A request hyper has read, under way.
enum Begun {
    /// Not the request the broker checked.
    Mismatch,
    Models,
    /// Answered by the chat beside the connection.
    Chat(oneshot::Receiver<Result<hyper::Response<Out>, Closed>>),
}

/// Checks that `req` is the request with the head `h`, and hands a chat to `jobs`.
fn begin(route: Route, h: &Head, req: hyper::Request<Incoming>, jobs: &mpsc::Sender<Job>) -> Begun {
    match route {
        _ if !agrees(h, &req) => Begun::Mismatch,
        Route::Models => Begun::Models,
        Route::Chat => {
            let (reply, answered) = oneshot::channel();
            let body = req.into_body();
            // There is room for the one request of a connection. Were it refused, its sender
            // would be gone with it, and the service would close the connection unanswered.
            let _ = jobs.try_send(Job { body, reply });
            Begun::Chat(answered)
        }
    }
}

/// Whether hyper read the request the broker checked: the same method, request-target and
/// version, no `Transfer-Encoding`, and the same body length. Every allow or deny decision is
/// made on the broker's parse ([`head::parse`]); hyper only serves it, so a request it reads any
/// other way is closed unanswered.
pub(super) fn agrees<B: hyper::body::Body>(h: &Head, req: &hyper::Request<B>) -> bool {
    let headers = req.headers();
    let lengths = headers
        .get_all(hyper::header::CONTENT_LENGTH)
        .iter()
        .count();
    let uri = req.uri();
    req.method().as_str() == h.method
        && uri.scheme().is_none()
        && uri.authority().is_none()
        && uri
            .path_and_query()
            .map(hyper::http::uri::PathAndQuery::as_str)
            == Some(h.path.as_str())
        && req.version() == hyper::Version::HTTP_11
        && !headers.contains_key(hyper::header::TRANSFER_ENCODING)
        && lengths == usize::from(h.content_length.is_some())
        && req.body().size_hint().exact() == Some(h.content_length.unwrap_or(0))
}

/// Reads until the head is complete, too large or refused; `None` at end of stream first.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut Vec<u8>) -> Option<Parsed> {
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        match head::parse(buf) {
            Parsed::Partial => {}
            done => return Some(done),
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
}

/// How a pumped stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// Whole: `[DONE]` goes out.
    Done,
    /// Cut, for this reason.
    Cut(&'static str),
    /// Nobody reads it any more.
    PeerGone,
}

/// Forwards a backend stream as server-sent events (cut at [`MAX_RESPONSE`]), then records
/// `llm.response`. `[DONE]` is sent for [`StreamItem::End`] alone. `stopped` resolves once the
/// server is stopped, with the reason its stream is then cut for.
async fn pump(
    mut rx: mpsc::Receiver<StreamItem>,
    tx: mpsc::Sender<Bytes>,
    record: Recorder,
    stopped: impl Future<Output = &'static str>,
) {
    let (mut hash, mut sent, mut events) = (Sha256::new(), 0usize, 0usize);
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
            passed = tx.send(e.clone()) => if passed.is_err() {
                break Ended::PeerGone;
            },
        }
        // Only what was passed on.
        hash.update(&e);
        sent = sent.saturating_add(e.len());
        events = events.saturating_add(1);
    };
    let ended = match ended {
        Ended::Done => tokio::select! {
            biased;
            _ = tx.send(Bytes::from_static(reply::DONE)) => Ended::Done,
            reason = &mut stopped => Ended::Cut(reason),
        },
        other => other,
    };
    drop((tx, rx));
    let mut summary = json!({
        "stream": true, "events": events, "bytes": sent, "sha256": hex(&hash.finalize()),
        "cut": matches!(ended, Ended::Cut(_)), "peer_gone": ended == Ended::PeerGone,
    });
    if let (Ended::Cut(reason), Some(o)) = (ended, summary.as_object_mut()) {
        o.insert("reason".into(), reason.into());
    }
    let _ = record.append(response(&record, Some(200), summary)).await;
}

/// `llm.response` (detail: dropped at `audit.level: actions`). No status: nothing was sent.
fn response(record: &Recorder, status: Option<u16>, mut summary: Value) -> NewEntry {
    if let Some(o) = summary.as_object_mut() {
        o.insert("status".into(), Value::from(status));
    }
    record
        .entry(Actor::Sallyd, "llm.response", None)
        .args(summary)
        .detail(Detail::Full)
}

/// `v` serialized, or `None` when that is more than `cap` bytes: the writer refuses the byte
/// past the cap, so a reply over it is never held whole in its serialized form. The buffer has room
/// for `cap` bytes from the start: one that grows is copied beside itself, which costs a long reply
/// its own length once more (RT-INF-08). What stays unused is given back.
fn serialized_within(v: &Value, cap: usize) -> Option<Vec<u8>> {
    let mut out = Capped {
        buf: Vec::with_capacity(cap),
        cap,
    };
    serde_json::to_writer(&mut out, v).ok()?;
    out.buf.shrink_to_fit();
    Some(out.buf)
}

/// A buffer that refuses a write past `cap` bytes.
struct Capped {
    buf: Vec<u8>,
    cap: usize,
}

impl std::io::Write for Capped {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let room = self.cap.saturating_sub(self.buf.len());
        if data.len() > room {
            return Err(std::io::Error::other("over the cap"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        },
    )
}

/// The `llm.deny` entry. The harness chose the request's method and path and the field:
/// declared raw, so the writer masks them whole before it cuts and escapes them.
fn deny_entry(
    e: NewEntry,
    reason: &str,
    status: Option<u16>,
    request: Option<(&str, &str)>,
    field: Option<&str>,
) -> NewEntry {
    let mut e = e.args(json!({"reason": reason, "status": status}));
    if let Some((method, path)) = request {
        e = e
            .text("method", method, SHORT_STYLE)
            .text("path", path, SHORT_STYLE);
    }
    match field {
        Some(f) => e.text("field", f, SHORT_STYLE),
        None => e,
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
