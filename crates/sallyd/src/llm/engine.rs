//! The backend that asks an inference engine (ARCHITECTURE §4.4). The engine is untrusted: what
//! it is sent is written from the checked chat ([`EngineRequest`]), and what it answers is read
//! as hostile input ([`super::engine_wire`], [`super::engine_events`], [`super::engine_reply`]).
//! No byte of either side reaches the other unparsed (RT-INF-08).
//!
//! One chat at a time is with the engine; the others wait here, each at most the total limit,
//! and the place comes back once the chat's connection is given up. A chat that is dropped, or
//! whose stream nobody reads any more, gives up its connection at once, and the instance's thread
//! closes it (`sandbox/infer_thread.rs`).
//!
//! A chat can fail alone: the engine answered another status, gave up in the middle of a stream,
//! or made a tool call no client could send back; its reply is too long as the broker writes it;
//! or the broker itself could not connect. Anything else that goes wrong loses the engine
//! ([`Loss`]): it is told once, the chats that wait fail at once, and nothing connects again.
//! What a loss means for the instance is not decided here.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use hyper::Request;
use hyper::body::Bytes;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Instant, sleep, timeout_at};

use super::body::{Chat, LeftOut};
use super::engine_events::{Frame, Lines};
use super::engine_recorded::RecordedChat;
use super::engine_reply::{self, Chunks, Event, Fault};
use super::engine_wire::{self, Exchange, MAX_HEAD, WireFault};
use super::request::EngineRequest;
use super::server::{
    BACKEND_ERROR, Backend, BackendError, ENGINE_ERROR, MAX_RESPONSE, Reply, StreamItem,
};
use crate::daemon::crash::CrashReporter;
use crate::recording::Recording;

/// The engine's chat route.
pub(super) const CHAT: &str = "/v1/chat/completions";
/// The engine's readiness route.
// TODO(#53): stand-in: confirm against the bundled engine.
const HEALTH: &str = "/health";
/// Most bytes read of a readiness answer after its head.
const HEALTH_BODY: usize = 4 * 1024;
/// Chunks held between the engine and the server.
const BUFFER: usize = 16;
/// The task that passes a streamed reply on, as a crash names it.
const RELAY_TASK: &str = "engine.reply";

/// The broker's own fault: that chat fails alone.
const OWN_FAULT: BackendError = BackendError::Failed(BACKEND_ERROR);
/// The broker's own fault too, named apart: a chat that passed the check could not be written as
/// a request, so the two disagree.
pub(super) const UNWRITTEN: BackendError = BackendError::Failed("request-not-written");
/// A stream in a recorded session: the check of the body refuses one before it gets here.
const UNRECORDED: BackendError = BackendError::Failed("stream-not-recorded");

/// Opens a checked connection to the engine's socket. Dropping the future gives it up.
pub trait Dial: Send + Sync + 'static {
    /// The connection.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// One attempt.
    fn dial(&self) -> impl Future<Output = Result<Self::Stream, DialError>> + Send;

    /// Told once the engine has answered that it is ready, before anyone is served by it.
    fn ready(&self) {}
}

/// Why there is no connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DialError {
    /// The engine is not accepting now.
    #[error("the engine is not accepting")]
    NotNow,
    /// The socket is not the engine's: another owner or peer, or no socket.
    #[error("the engine's socket was refused")]
    Refused,
    /// The instance has ended.
    #[error("the instance has ended")]
    Gone,
    /// The broker's own fault.
    #[error("the connect failed in the broker")]
    Broker,
}

/// How the engine was lost, as the backend saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Loss {
    /// The instance has ended.
    #[error("the engine has ended")]
    Gone,
    /// No connection within the limit, or a refused socket.
    #[error("the engine could not be reached")]
    Connect,
    /// A connection ended before its reply did.
    #[error("the engine ended a reply in the middle")]
    EarlyEnd,
    /// Bytes no engine of ours sends, or past a bound.
    #[error("the engine sent a malformed reply")]
    Malformed,
    /// A time limit passed.
    #[error("the engine did not answer in time")]
    Deadline,
}

/// The time limits and the reply's bound: settings with defaults, so that a test can shorten
/// them. No session and no manifest names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Until there is a connection, the attempts and their pauses together.
    pub connect: Duration,
    /// Between two attempts, to connect or to find the engine ready.
    pub pause: Duration,
    /// From the connection to a stream's first event.
    pub first: Duration,
    /// Between two events of a stream, counted only while the engine is waited for.
    pub gap: Duration,
    /// The wait for the engine's one place; and then again the whole chat.
    pub total: Duration,
    /// Until the engine is ready, from the first attempt.
    pub ready: Duration,
    /// One attempt to find it ready.
    pub attempt: Duration,
    /// Raw bytes of one reply, whole or streamed.
    pub reply: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            pause: Duration::from_millis(250),
            first: Duration::from_secs(300),
            gap: Duration::from_secs(120),
            total: Duration::from_secs(1800),
            ready: Duration::from_secs(300),
            attempt: Duration::from_secs(5),
            reply: MAX_RESPONSE,
        }
    }
}

/// Why a chat did not go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stopped {
    /// The engine is lost.
    Lost(Loss),
    /// This chat alone.
    Chat(BackendError),
}

impl From<WireFault> for Stopped {
    fn from(f: WireFault) -> Self {
        Self::Lost(match f {
            WireFault::EarlyEnd => Loss::EarlyEnd,
            WireFault::Malformed => Loss::Malformed,
        })
    }
}

impl From<Fault> for Stopped {
    fn from(f: Fault) -> Self {
        match f {
            Fault::Malformed => Self::Lost(Loss::Malformed),
            Fault::BadToolCall => Self::Chat(BackendError::Failed("bad-tool-call")),
        }
    }
}

/// The backend of one instance.
pub struct Engine<D>(Arc<Inner<D>>);

pub(super) struct Inner<D> {
    dial: D,
    pub(super) model: String,
    pub(super) limits: Limits,
    /// The engine's one place; closed once the engine is lost.
    place: Arc<Semaphore>,
    lost: mpsc::Sender<Loss>,
    pub(super) crash: CrashReporter,
    /// The session's recording, if it has one: then no chat reaches the engine past it.
    recording: Option<Recording>,
}

impl<D: Dial> Engine<D> {
    /// A backend whose replies name `model`, and what tells of the engine's loss: at most one
    /// message, ever. A panic while a stream is passed on is reported to `crash`.
    #[must_use]
    pub fn begin(
        dial: D,
        model: String,
        limits: Limits,
        crash: CrashReporter,
    ) -> (Self, mpsc::Receiver<Loss>) {
        Self::begin_recorded(dial, model, limits, crash, None)
    }

    /// [`begin`](Self::begin) of a backend that writes each chat to `recording`, if there is one,
    /// and then answers whole replies only.
    #[must_use]
    pub fn begin_recorded(
        dial: D,
        model: String,
        limits: Limits,
        crash: CrashReporter,
        recording: Option<Recording>,
    ) -> (Self, mpsc::Receiver<Loss>) {
        let (lost, told) = mpsc::channel(1);
        let inner = Inner {
            dial,
            model,
            limits,
            place: Arc::new(Semaphore::new(1)),
            lost,
            crash,
            recording,
        };
        (Self(Arc::new(inner)), told)
    }

    /// Waits until the engine answers its readiness route with 200. Every refusal to connect but
    /// the instance's end is tried again, and so is another status or an attempt that takes too
    /// long: an engine that loads its model does all of these. Dropped, it closes its connection
    /// and tries no more.
    ///
    /// # Errors
    /// The [`Loss`] the start fails with, which is not sent on the channel.
    pub async fn ready(&self) -> Result<(), Loss> {
        let limits = self.0.limits;
        let end = Instant::now() + limits.ready;
        loop {
            let attempt = end.min(Instant::now() + limits.attempt);
            match timeout_at(attempt, self.0.probe()).await {
                Ok(Ok(true)) => {
                    self.0.dial.ready();
                    return Ok(());
                }
                Ok(Err(loss)) => return Err(loss),
                Ok(Ok(false)) | Err(_) => {}
            }
            if timeout_at(end, sleep(limits.pause)).await.is_err() {
                return Err(Loss::Deadline);
            }
        }
    }
}

impl<D: Dial> Backend for Engine<D> {
    async fn complete(&self, chat: Chat) -> Result<Reply, BackendError> {
        let me = &self.0;
        let (streamed, left_out) = (chat.stream, chat.left_out.clone());
        let recorded = chat.recorded.clone();
        if streamed && me.recording.is_some() {
            return Err(UNRECORDED);
        }
        let request = EngineRequest::from_chat(chat).map_err(|_| UNWRITTEN)?;
        let request = serde_json::to_vec(&request).map_err(|_| UNWRITTEN)?;
        if let Some(recording) = &me.recording {
            let place = me.place().await?;
            let chat = RecordedChat {
                recording: recording.clone(),
                request,
                left_out,
                writing: recorded.begin(),
            };
            return me.recorded(chat, place).await;
        }
        let request = engine_wire::post(CHAT, request).map_err(|_| UNWRITTEN)?;
        // Held until a loss has been told, which closes the place for good: nobody who waits for
        // it is let near a lost engine.
        let place = me.place().await?;
        let end = Instant::now() + me.limits.total;
        if !streamed {
            let whole = me.whole(request, end, &left_out).await;
            return whole.map(Reply::Whole).map_err(|s| me.stopped(s));
        }
        let begun = me.begun(request, end, left_out).await;
        let (stream, first) = begun.map_err(|s| me.stopped(s))?;
        let (tx, rx) = mpsc::channel(BUFFER);
        // `open` outlives the relay: whoever reads the stream to its end sees a panic's cut only
        // once the panic is reported.
        let open = tx.clone();
        let relay = Arc::clone(me).relay(place, stream, first, tx);
        me.crash.spawn_then(RELAY_TASK, relay, move |_| drop(open));
        Ok(Reply::Stream(rx))
    }
}

impl<D: Dial> Inner<D> {
    /// The engine's one place, waited for at most the total limit.
    async fn place(&self) -> Result<OwnedSemaphorePermit, BackendError> {
        let end = Instant::now() + self.limits.total;
        match timeout_at(end, Arc::clone(&self.place).acquire_owned()).await {
            Err(_) => Err(BackendError::Busy),
            Ok(Err(_)) => Err(BackendError::Lost),
            Ok(Ok(place)) => Ok(place),
        }
    }

    /// Tells of a loss, the first one only, and lets no chat near the engine again.
    pub(super) fn stopped(&self, s: Stopped) -> BackendError {
        match s {
            Stopped::Chat(e) => e,
            Stopped::Lost(loss) => {
                self.place.close();
                // Full: another loss was told. Closed: nobody listens any more.
                let _ = self.lost.try_send(loss);
                BackendError::Lost
            }
        }
    }

    /// One attempt to find the engine ready.
    async fn probe(&self) -> Result<bool, Loss> {
        let stream = match self.dial.dial().await {
            Ok(stream) => stream,
            Err(DialError::Gone) => return Err(Loss::Gone),
            Err(DialError::NotNow | DialError::Refused | DialError::Broker) => return Ok(false),
        };
        // A constant path: this cannot fail.
        let Ok(request) = engine_wire::get(HEALTH) else {
            return Ok(false);
        };
        match Exchange::begin(stream, request, MAX_HEAD + HEALTH_BODY).await {
            Ok(x) => Ok(x.status() == 200),
            Err(WireFault::EarlyEnd) => Err(Loss::EarlyEnd),
            Err(WireFault::Malformed) => Err(Loss::Malformed),
        }
    }

    /// A connection, tried for until the connect limit, or `end`.
    async fn connect(&self, end: Instant) -> Result<D::Stream, Stopped> {
        let end = end.min(Instant::now() + self.limits.connect);
        let tried = async {
            loop {
                match self.dial.dial().await {
                    Ok(stream) => return Ok(stream),
                    Err(DialError::NotNow) => sleep(self.limits.pause).await,
                    Err(DialError::Refused) => return Err(Stopped::Lost(Loss::Connect)),
                    Err(DialError::Gone) => return Err(Stopped::Lost(Loss::Gone)),
                    Err(DialError::Broker) => return Err(Stopped::Chat(OWN_FAULT)),
                }
            }
        };
        timeout_at(end, tried)
            .await
            .unwrap_or(Err(Stopped::Lost(Loss::Connect)))
    }

    /// Sends `request` and reads the reply's head by `end`; a status other than 200 is that
    /// chat's failure, and nothing more is read.
    async fn exchange(
        &self,
        stream: D::Stream,
        request: Request<http_body_util::Full<Bytes>>,
        end: Instant,
    ) -> Result<Exchange<D::Stream>, Stopped> {
        let x = Exchange::begin(stream, request, self.limits.reply);
        let x = timeout_at(end, x).await.map_err(|_| DEADLINE)??;
        match x.status() {
            200 => Ok(x),
            other => Err(Stopped::Chat(BackendError::Status(other))),
        }
    }

    async fn whole(
        &self,
        request: Request<http_body_util::Full<Bytes>>,
        end: Instant,
        left_out: &LeftOut,
    ) -> Result<Value, Stopped> {
        let raw = self.raw(request, end).await?;
        Ok(engine_reply::whole(&raw, &self.model, left_out)?)
    }

    /// The engine's whole answer to `request`, as it came. Its connection is given up.
    pub(super) async fn raw(
        &self,
        request: Request<http_body_util::Full<Bytes>>,
        end: Instant,
    ) -> Result<Bytes, Stopped> {
        let stream = self.connect(end).await?;
        let mut x = self.exchange(stream, request, end).await?;
        let mut raw = Vec::new();
        while let Some(bytes) = timeout_at(end, x.next()).await.map_err(|_| DEADLINE)?? {
            raw.extend_from_slice(&bytes);
        }
        Ok(raw.into())
    }

    /// A stream whose head has been read.
    async fn stream(
        &self,
        request: Request<http_body_util::Full<Bytes>>,
        end: Instant,
        left_out: LeftOut,
    ) -> Result<Stream<D::Stream>, Stopped> {
        let stream = self.connect(end).await?;
        let first = end.min(Instant::now() + self.limits.first);
        let x = self.exchange(stream, request, first).await?;
        Ok(Stream {
            x,
            lines: Lines::default(),
            input: Bytes::new(),
            chunks: Chunks::begin(self.model.clone()).counting(left_out),
            first: Some(first),
            gap: self.limits.gap,
            end,
        })
    }

    /// A stream and its first chunk: the harness has its 200 only once something was checked for
    /// it.
    async fn begun(
        &self,
        request: Request<http_body_util::Full<Bytes>>,
        end: Instant,
        left_out: LeftOut,
    ) -> Result<(Stream<D::Stream>, Value), Stopped> {
        let mut stream = self.stream(request, end, left_out).await?;
        let first = stream.chunk().await?;
        let first = first.ok_or(Stopped::Lost(Loss::Malformed))?;
        Ok((stream, first))
    }

    /// Passes a stream on, `next` first, until it ends or nobody reads it. The connection is
    /// given up, and the place given back, before the end is told.
    async fn relay(
        self: Arc<Self>,
        place: OwnedSemaphorePermit,
        mut stream: Stream<D::Stream>,
        mut next: Value,
        tx: mpsc::Sender<StreamItem>,
    ) {
        let stopped = loop {
            match timeout_at(stream.end, tx.send(StreamItem::Event(next))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return,
                Err(_) => break Some(DEADLINE),
            }
            let chunk = tokio::select! {
                biased;
                () = tx.closed() => return,
                chunk = stream.chunk() => chunk,
            };
            match chunk {
                Ok(Some(chunk)) => next = chunk,
                Ok(None) => break None,
                Err(s) => break Some(s),
            }
        };
        drop(stream);
        let last = match stopped {
            None => StreamItem::End,
            Some(s) => StreamItem::Cut(self.stopped(s).reason()),
        };
        drop(place);
        let _ = tx.send(last).await;
    }
}

const DEADLINE: Stopped = Stopped::Lost(Loss::Deadline);

/// A streamed reply being read.
struct Stream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    x: Exchange<S>,
    lines: Lines,
    /// Body bytes read and not yet looked at.
    input: Bytes,
    chunks: Chunks,
    /// When the first event is due; `None` once it has come.
    first: Option<Instant>,
    gap: Duration,
    /// When the whole reply is due.
    end: Instant,
}

impl<S> Stream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// The next chunk for the harness; `None` once the engine has said that the stream is whole.
    /// Each event of the engine's starts the gap again, also one with nothing for the harness.
    async fn chunk(&mut self) -> Result<Option<Value>, Stopped> {
        loop {
            let due = self.first.unwrap_or_else(|| Instant::now() + self.gap);
            let frame = timeout_at(due.min(self.end), self.frame()).await;
            let frame = frame.map_err(|_| DEADLINE)??;
            self.first = None;
            let data = match frame {
                Frame::Done if self.chunks.finished() => return Ok(None),
                Frame::Done => return Err(Stopped::Lost(Loss::Malformed)),
                Frame::Data(data) => data,
            };
            match self.chunks.read(&data)? {
                Event::Chunk(chunk) => return Ok(Some(chunk)),
                Event::Nothing => {}
                Event::Error => return Err(Stopped::Chat(BackendError::Failed(ENGINE_ERROR))),
            }
        }
    }

    /// The next event off the connection.
    async fn frame(&mut self) -> Result<Frame, Stopped> {
        loop {
            let (taken, frame) = self.lines.read(&self.input)?;
            // Never more than there is: `taken` counts bytes of `input`.
            drop(self.input.split_to(taken));
            if let Some(frame) = frame {
                return Ok(frame);
            }
            self.input = self.x.next().await?.ok_or(WireFault::EarlyEnd)?;
        }
    }
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "engine_path_tests.rs"]
mod path_tests;
