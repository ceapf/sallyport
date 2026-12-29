//! The `control.sock` client: std, blocking. Before it sends a byte it checks
//! that the socket's owner is this user (a socket someone else bound gets nothing). A reader
//! thread reads every frame under [`MAX_FRAME`](sally_proto::MAX_FRAME); a longer one is fatal.
//! Replies come back to the call that sent the request; notifications wait in a queue.
//!
//! What the client holds unread is bounded. The reader hands frames over
//! through a queue of [`FRAME_QUEUE`] frames and stops reading when it is full, so at most
//! `FRAME_QUEUE + 1` frames (`(FRAME_QUEUE + 1) × MAX_FRAME` bytes) wait in the client. Then
//! the socket fills and sallyd drops a watcher that does not read (its watch channel is full,
//! or a write blocks past its timeout): its prompts end `no-approver` or by timeout, both
//! denials. The notifications a `call` passes on the way to its reply are held under
//! [`NOTES_BYTES`]; more is fatal ([`Error::Behind`]).

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};

use sally_core::paths::Paths;
use sally_proto::{ErrorData, MAX_FRAME};
use serde_json::{Value, json};
use zeroize::{Zeroize as _, Zeroizing};

/// Frames read but not yet taken: the reader waits when this many are queued.
/// TODO(#112): fold requested/closed pairs instead, so a busy session cannot get a reading
/// approver dropped.
pub const FRAME_QUEUE: usize = 8;

/// Bytes of notifications a `call` may hold while it waits for its reply. Thousands of small
/// `approval.closed` frames fit, as do a few full prompts.
pub const NOTES_BYTES: usize = 16 << 20;

/// One frame from the reader: the frame and its length on the wire, or why reading ended.
pub(crate) type Frame = Result<(Value, usize), Error>;

/// Why a call did not get a result.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `$XDG_RUNTIME_DIR` is unset or relative.
    #[error("XDG_RUNTIME_DIR is not set to an absolute path")]
    NoRuntimeDir,
    /// The socket could not be reached.
    #[error("{path}: {source}")]
    Connect {
        /// The socket.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The socket belongs to another user (or its owner could not be read).
    #[error("control.sock is owned by uid {owner:?}, not by this user; nothing was sent")]
    Owner {
        /// The owner's uid, if it could be read.
        owner: Option<u32>,
    },
    /// `sallyd` refused the request.
    #[error("{}", .0.reason)]
    Refused(ErrorData),
    /// The connection ended.
    #[error("sallyd closed the connection")]
    Closed,
    /// More notifications arrived before a reply than the client holds.
    #[error("over {NOTES_BYTES} bytes of notifications arrived before a reply")]
    Behind,
    /// A frame longer than the cap arrived.
    #[error("sallyd sent a frame over {MAX_FRAME} bytes")]
    TooLarge,
    /// A frame that is not what the protocol allows.
    #[error("sallyd sent an unexpected frame")]
    Unexpected,
    /// The request would pass the frame cap; it was not sent.
    #[error("the request is over {MAX_FRAME} bytes; nothing was sent")]
    RequestTooLarge,
    /// Reading or writing the socket failed.
    #[error("control.sock: {0}")]
    Io(#[from] std::io::Error),
}

/// `$XDG_RUNTIME_DIR/sallyport/control.sock`, derived as `sallyd` derives it.
///
/// # Errors
/// [`Error::NoRuntimeDir`].
pub fn socket_path(paths: &Paths) -> Result<PathBuf, Error> {
    paths.control_socket().map_err(|_| Error::NoRuntimeDir)
}

/// What one frame from `sallyd` is.
#[derive(Debug)]
pub enum Decoded {
    /// The reply to request `id`: its result or its refusal.
    Reply {
        /// The request's id.
        id: Value,
        /// The result, or why there is none.
        result: Result<Value, Error>,
    },
    /// A notification.
    Note(Value),
}

/// Splits a frame into a reply or a notification; anything else is [`Error::Unexpected`].
///
/// # Errors
/// [`Error::Unexpected`].
pub fn decode(frame: Value) -> Result<Decoded, Error> {
    match frame.get("id") {
        Some(id) => Ok(Decoded::Reply {
            id: id.clone(),
            result: reply(&frame),
        }),
        None if frame.get("method").is_some() => Ok(Decoded::Note(frame)),
        None => Err(Error::Unexpected),
    }
}

/// One connection to `sallyd`. Dropping it shuts the socket down, which also ends the reader
/// thread, so a dropped watcher stops counting as attached at once.
pub struct Client {
    w: UnixStream,
    /// Held while a frame is written, by this client and its [`Writer`]s: a frame larger than
    /// one `write` is never interleaved with another thread's.
    writing: Arc<Mutex<()>>,
    frames: Receiver<Frame>,
    notes: VecDeque<(Value, usize)>,
    notes_bytes: usize,
    next: i64,
}

impl Client {
    /// Connects to `path` and checks the peer is this user's.
    ///
    /// # Errors
    /// [`Error::Connect`], [`Error::Owner`], or [`Error::Io`].
    pub fn connect(path: &Path) -> Result<Self, Error> {
        Self::connect_as(path, rustix::process::getuid().as_raw())
    }

    /// Connects to `path` and checks the peer's UID is `me` (tests expect another UID than
    /// their own, as no test can listen as another user).
    fn connect_as(path: &Path, me: u32) -> Result<Self, Error> {
        let s = UnixStream::connect(path).map_err(|source| Error::Connect {
            path: path.display().to_string(),
            source,
        })?;
        let owner = rustix::net::sockopt::socket_peercred(&s)
            .ok()
            .map(|c| c.uid.as_raw());
        check_owner(owner, me)?;
        let (tx, rx) = frame_queue();
        spawn_reader(&s, tx)?;
        Ok(Self::from_parts(s, rx))
    }

    /// A client writing to `w` and taking frames from `frames` (tests feed it their own).
    pub(crate) fn from_parts(w: UnixStream, frames: Receiver<Frame>) -> Self {
        Self {
            w,
            writing: Arc::default(),
            frames,
            notes: VecDeque::new(),
            notes_bytes: 0,
            next: 1,
        }
    }

    /// Calls `method` and waits for its reply; notifications that arrive first are queued.
    ///
    /// # Errors
    /// [`Error::Refused`] for an error reply; [`Error::Behind`] when over [`NOTES_BYTES`] of
    /// notifications came first; the others when the connection fails.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, Error> {
        let id = self.send(method, params)?;
        loop {
            let (frame, len) = self.frames.recv().map_err(|_| Error::Closed)??;
            match decode(frame)? {
                Decoded::Note(n) => self.hold(n, len)?,
                Decoded::Reply { id: got, result } if got == json!(id) => return result,
                Decoded::Reply { .. } => return Err(Error::Unexpected),
            }
        }
    }

    /// Sends `method` without waiting for its reply; the request's id.
    ///
    /// # Errors
    /// [`Error::RequestTooLarge`] (nothing sent), [`Error::Closed`], [`Error::Io`].
    pub fn send(&mut self, method: &str, params: Value) -> Result<i64, Error> {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        write_whole(&mut self.w, &self.writing, &request(id, method, params)?)?;
        Ok(id)
    }

    /// The next frame, a held notification first: a reply or a notification.
    ///
    /// # Errors
    /// The connection failed, or a frame that is neither.
    pub fn recv(&mut self) -> Result<Decoded, Error> {
        if let Some(n) = self.held() {
            return Ok(Decoded::Note(n));
        }
        let (frame, _) = self.frames.recv().map_err(|_| Error::Closed)??;
        decode(frame)
    }

    /// A second writer on this connection, for another thread: its request ids start at
    /// `first`, so its replies are told apart from this client's.
    ///
    /// # Errors
    /// [`Error::Io`].
    pub fn writer(&self, first: i64) -> Result<Writer, Error> {
        Ok(Writer {
            w: self.w.try_clone()?,
            writing: Arc::clone(&self.writing),
            next: first,
        })
    }

    fn hold(&mut self, note: Value, len: usize) -> Result<(), Error> {
        let held = self.notes_bytes.saturating_add(len);
        if held > NOTES_BYTES {
            return Err(Error::Behind);
        }
        self.notes_bytes = held;
        self.notes.push_back((note, len));
        Ok(())
    }

    fn held(&mut self) -> Option<Value> {
        let (n, len) = self.notes.pop_front()?;
        self.notes_bytes = self.notes_bytes.saturating_sub(len);
        Some(n)
    }

    /// The next notification, waiting for one.
    ///
    /// # Errors
    /// The connection failed, or a reply arrived that no call asked for.
    pub fn next_note(&mut self) -> Result<Value, Error> {
        if let Some(n) = self.held() {
            return Ok(n);
        }
        let (frame, _) = self.frames.recv().map_err(|_| Error::Closed)??;
        only_note(frame)
    }

    /// The next notification if one has arrived.
    ///
    /// # Errors
    /// As [`Client::next_note`].
    pub fn try_note(&mut self) -> Result<Option<Value>, Error> {
        if let Some(n) = self.held() {
            return Ok(Some(n));
        }
        match self.frames.try_recv() {
            Ok(frame) => only_note(frame?.0).map(Some),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(Error::Closed),
        }
    }
}

/// A request frame, newline included. `sallyd` refuses a longer frame and closes; this says so
/// instead, sending nothing. The frame and the texts of `params` are wiped: a create may hold the
/// key of a recording. What a growing frame leaves behind is not.
fn request(id: i64, method: &str, params: Value) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut req = envelope(id, method, params);
    let line = serde_json::to_vec(&req);
    wipe(&mut req);
    let mut line = Zeroizing::new(line.map_err(|_| Error::Unexpected)?);
    if line.len() > MAX_FRAME {
        return Err(Error::RequestTooLarge);
    }
    line.push(b'\n');
    Ok(line)
}

/// The request with `params` moved into it: inside `json!` they would be copied, and the texts of
/// the first ones dropped as they are.
fn envelope(id: i64, method: &str, params: Value) -> Value {
    let mut req = json!({"jsonrpc": "2.0", "id": id, "method": method});
    if let Some(members) = req.as_object_mut() {
        members.insert("params".to_owned(), params);
    }
    req
}

/// Wipes every text of `v`, the names of its members aside.
fn wipe(v: &mut Value) {
    match v {
        Value::String(text) => text.zeroize(),
        Value::Array(all) => all.iter_mut().for_each(wipe),
        Value::Object(all) => all.values_mut().for_each(wipe),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Writes `frame` whole on `w`, holding `writing` (a poisoned lock still serializes). A broken
/// pipe or a reset is [`Error::Closed`]: on a Unix socket either is the peer's close.
fn write_whole(w: &mut UnixStream, writing: &Mutex<()>, frame: &[u8]) -> Result<(), Error> {
    let _held = writing.lock().unwrap_or_else(PoisonError::into_inner);
    w.write_all(frame).map_err(|e| match e.kind() {
        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset => Error::Closed,
        _ => e.into(),
    })
}

/// A writer of requests on a [`Client`]'s connection, for another thread; the client's reader
/// takes the replies.
#[derive(Debug)]
pub struct Writer {
    w: UnixStream,
    writing: Arc<Mutex<()>>,
    next: i64,
}

impl Writer {
    /// Sends `method`; the request's id.
    ///
    /// # Errors
    /// [`Error::RequestTooLarge`] (nothing sent), [`Error::Closed`], [`Error::Io`].
    pub fn send(&mut self, method: &str, params: Value) -> Result<i64, Error> {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        write_whole(&mut self.w, &self.writing, &request(id, method, params)?)?;
        Ok(id)
    }

    /// Ends the connection both ways: `sallyd` sees it close, and the client's reader ends.
    pub fn close(&self) {
        let _ = self.w.shutdown(Shutdown::Both);
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // The reader thread holds a clone of the socket: closing only this fd would leave the
        // connection open (and a watch attached) until sallyd ends it.
        let _ = self.w.shutdown(Shutdown::Both);
    }
}

/// The queue between a connection's reader and its client: [`FRAME_QUEUE`] frames.
pub(crate) fn frame_queue() -> (SyncSender<Frame>, Receiver<Frame>) {
    mpsc::sync_channel(FRAME_QUEUE)
}

/// Starts the thread that reads `s` into `tx`.
pub(crate) fn spawn_reader(s: &UnixStream, tx: SyncSender<Frame>) -> Result<(), Error> {
    let r = s.try_clone()?;
    std::thread::spawn(move || read_frames(BufReader::new(r), &tx));
    Ok(())
}

/// The socket's owner must be this user.
fn check_owner(owner: Option<u32>, me: u32) -> Result<(), Error> {
    if owner == Some(me) {
        Ok(())
    } else {
        Err(Error::Owner { owner })
    }
}

fn only_note(frame: Value) -> Result<Value, Error> {
    match decode(frame)? {
        Decoded::Note(n) => Ok(n),
        Decoded::Reply { .. } => Err(Error::Unexpected),
    }
}

fn reply(frame: &Value) -> Result<Value, Error> {
    if let Some(result) = frame.get("result") {
        return Ok(result.clone());
    }
    let data = frame
        .get("error")
        .and_then(|e| e.get("data"))
        .cloned()
        .and_then(|d| serde_json::from_value::<ErrorData>(d).ok())
        .ok_or(Error::Unexpected)?;
    Err(Error::Refused(data))
}

/// Reads frames until the stream ends or one fails, waiting while `tx` is full; the last item
/// sent says why reading ended (the end of the stream is [`Error::Closed`]). Returns once the
/// client is gone.
fn read_frames<R: BufRead>(mut r: R, tx: &SyncSender<Frame>) {
    loop {
        let item = match read_frame(&mut r, MAX_FRAME) {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes)
                .map(|v| (v, bytes.len()))
                .map_err(|_| Error::Unexpected),
            Ok(None) => Err(Error::Closed),
            Err(e) => Err(e),
        };
        let last = item.is_err();
        if tx.send(item).is_err() || last {
            return;
        }
    }
}

/// The next frame of at most `max` bytes, without its newline; `None` at the end of the
/// stream. Bytes past the cap are never buffered.
///
/// # Errors
/// [`Error::TooLarge`]; [`Error::Closed`] for a reset, which on a Unix socket is the peer's
/// close with bytes of ours still unread, reported after every byte it sent; or the read
/// error.
pub fn read_frame<R: BufRead>(r: &mut R, max: usize) -> Result<Option<Vec<u8>>, Error> {
    let mut line = Vec::new();
    loop {
        let available = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                return Err(Error::Closed);
            }
            Err(e) => return Err(e.into()),
        };
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(Error::Closed)
            };
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.unwrap_or(available.len());
        if line.len().saturating_add(take) > max {
            return Err(Error::TooLarge);
        }
        line.extend_from_slice(available.get(..take).unwrap_or_default());
        let used = newline.map_or(take, |n| n.saturating_add(1));
        r.consume(used);
        if newline.is_some() {
            return Ok(Some(line));
        }
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
