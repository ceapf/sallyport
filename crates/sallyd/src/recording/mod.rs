//! The recording of a session's conversation (`audit.record: conversation`, ARCHITECTURE §4.4):
//! what a create brings for it, and the one writer of its file. The file's format, and what seals
//! its frames, are [`sally_core::recording`]'s; `sallyd` seals and never opens one.
//!
//! The engine's backend writes the frames (`llm/engine_recorded.rs`), one chat at a time: the
//! body of its request before the engine is sent it, and the engine's answer, or how the chat
//! ended, before whoever asked is told. A frame that is answered for here is synced.
//!
//! A frame that cannot be written ends the recording and, told once, the session
//! (`record-failed`): nothing is tried again, because a number that was used for other bytes would
//! give both texts away. A chat whose largest answer would not fit any more is not begun, and ends
//! the session too (`record-full`); what was recorded before is whole then.

mod chat;
mod file;

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use hyper::body::Bytes;
use rustix::rand::{GetRandomFlags, getrandom};
use sally_core::model::hash::Digest;
use sally_core::recording::seal::{SealError, Sealer};
use sally_core::recording::{Chain, FRAME_OVERHEAD, Header, KEY_BYTES, Kind};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use zeroize::Zeroize as _;

pub use chat::Recorded;
pub(crate) use chat::Writing;
use file::{FileError, RecordFile};

use crate::approvals::action::hex;
use crate::daemon::crash::join_text;
use crate::oplog::Oplog;
use crate::rpc::record::Recorder;

/// The most bytes of a recording.
const MAX_FILE: u64 = 64 * 1024 * 1024;
/// The oplog component.
const LOG: &str = "recording";

/// A session's key as its client sent it. It prints nothing, cannot be cloned, and is wiped when
/// it is dropped.
pub struct SessionKey(Box<[u8; KEY_BYTES]>);

impl SessionKey {
    /// The key that `fill` writes into its place, over zeros; `None` when it says so, and what it
    /// wrote is wiped.
    pub fn written(fill: impl FnOnce(&mut [u8; KEY_BYTES]) -> Option<()>) -> Option<Self> {
        let mut key = Self(Box::new([0; KEY_BYTES]));
        fill(&mut key.0)?;
        Some(key)
    }

    /// Its bytes.
    pub(crate) const fn expose(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey(<redacted>)")
    }
}

/// What a create brings for the recording of its session.
#[derive(Debug)]
pub struct RecordingStart {
    /// The session's key.
    pub key: SessionKey,
    /// That key, locked for the owner of the recordings.
    pub locked: Vec<u8>,
    /// The SHA-256 of the owner's public key as `sallyd` read it from `config.toml` for this
    /// create.
    pub configured: Digest,
}

/// Why a recording could not be begun.
#[derive(Debug, thiserror::Error)]
pub enum BeginError {
    /// The system gave no random bytes.
    #[error("no random bytes for the recording's key: {0}")]
    Random(#[source] std::io::Error),
    /// The header or the cipher.
    #[error(transparent)]
    Seal(#[from] SealError),
    /// The file.
    #[error(transparent)]
    File(#[from] FileError),
    /// The task that made it failed.
    #[error("{0}")]
    Task(&'static str),
}

/// Why a recorded session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordFault {
    /// A frame could not be written, or the file is not as it was written.
    Failed,
    /// The next chat might not fit.
    Full,
}

impl RecordFault {
    /// What the chat's `llm.response` and the session's `session.stop` say.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "record-failed",
            Self::Full => "record-full",
        }
    }
}

/// A frame that is in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Frame {
    /// Its number.
    pub(crate) number: u64,
    /// The chain with it.
    pub(crate) chain: Chain,
}

/// A recording that was closed: how many frames it has, and the chain with all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Closed {
    frames: u64,
    chain: Chain,
}

impl Closed {
    /// What `session.stop` says of it.
    pub(crate) fn told(self) -> Value {
        json!({"frames": self.frames, "chain": hex(self.chain.link())})
    }
}

/// The recording of one session. Clones are the same one.
#[derive(Clone)]
pub struct Recording(Arc<Inner>);

struct Inner {
    session: String,
    /// `None` once a frame failed, or it was closed: nothing is written any more.
    open: Mutex<Option<Open>>,
    /// The session's stop has begun to close it: no new frame begins.
    closing: AtomicBool,
    told: mpsc::Sender<RecordFault>,
    log: Oplog,
}

struct Open {
    sealer: Sealer,
    file: RecordFile,
    frames: u64,
    /// A chat was refused because it might not fit. That ends the session: a shorter one that waits
    /// is not to come in before that.
    full: bool,
}

impl fmt::Debug for Recording {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recording")
            .field("session", &self.0.session)
            .finish_non_exhaustive()
    }
}

/// What `session.start` says of a session's recording.
pub(crate) fn started(start: Option<&RecordingStart>) -> Value {
    match start {
        None => json!({"kind": "none"}),
        Some(s) => json!({
            "kind": "conversation",
            "locked_key_sha256": hex(Chain::begin(&s.locked).link()),
            "configured_key_sha256": s.configured.as_hex(),
        }),
    }
}

impl Recording {
    /// The recording of `session`, whose folder is `folder`: its file is made and synced, with its
    /// header, when this answers. With it comes what tells of the fault that ends it: at most one
    /// message, ever. Why, `log` says.
    ///
    /// # Errors
    /// [`BeginError`].
    pub async fn begin(
        folder: PathBuf,
        session: String,
        start: RecordingStart,
        log: Oplog,
    ) -> Result<(Self, mpsc::Receiver<RecordFault>), BeginError> {
        let made = tokio::task::spawn_blocking(move || {
            let mut random = [0; KEY_BYTES];
            // getrandom(2) fills up to 256 bytes in one call once the pool is ready.
            match getrandom(&mut random, GetRandomFlags::empty()) {
                Ok(KEY_BYTES) => {}
                Ok(_) => {
                    let short = std::io::Error::other("getrandom returned a short read");
                    return Err(BeginError::Random(short));
                }
                Err(e) => return Err(BeginError::Random(e.into())),
            }
            let header = Header {
                id: session,
                locked: start.locked,
                random,
            };
            let (sealer, bytes) = Sealer::begin(&header, start.key.expose())?;
            let file = RecordFile::create(&folder, &bytes)?;
            Ok((header.id, sealer, file))
        });
        let (session, sealer, file) = made
            .await
            .unwrap_or_else(|e| Err(BeginError::Task(join_text(&e))))?;
        let (told, fault) = mpsc::channel(1);
        let inner = Inner {
            session,
            open: Mutex::new(Some(Open {
                sealer,
                file,
                frames: 0,
                full: false,
            })),
            closing: AtomicBool::new(false),
            told,
            log,
        };
        Ok((Self(Arc::new(inner)), fault))
    }

    /// Writes the next frame, of `kind` with `text`, off the runtime. A request's only if the
    /// largest answer still fits behind it. Dropped, the frame is written all the same.
    ///
    /// # Errors
    /// [`RecordFault`]: whoever asked is told, then the session ([`ended_by`](Self::ended_by)).
    pub(crate) async fn frame(&self, kind: Kind, text: Bytes) -> Result<Frame, RecordFault> {
        let inner = Arc::clone(&self.0);
        let written = tokio::task::spawn_blocking(move || inner.write(kind, &text)).await;
        written.unwrap_or_else(|e| Err(self.0.failed(join_text(&e))))
    }

    /// Tells the session of the fault that ends it; the first one counts.
    pub(crate) fn ended_by(&self, fault: RecordFault) {
        // Full: an earlier fault was told. Closed: nobody listens any more.
        let _ = self.0.told.try_send(fault);
    }

    /// Closes the recording, off the runtime: from this call on no frame begins, and one that is
    /// being written is waited for. `None`: it is not whole, because a frame failed or the file is
    /// not as it was written.
    pub(crate) fn close(&self) -> impl Future<Output = Option<Closed>> + Send + use<> {
        self.0.closing.store(true, Ordering::SeqCst);
        let inner = Arc::clone(&self.0);
        async move {
            let of = Arc::clone(&inner);
            let closed = tokio::task::spawn_blocking(move || inner.close()).await;
            closed.unwrap_or_else(|e| {
                of.failed(join_text(&e));
                None
            })
        }
    }

    /// [`close`](Self::close) at the session's stop, in what `record`'s limit leaves that: a disk
    /// that hangs keeps no container running. Late, it goes on by itself and is as one that failed.
    pub(crate) async fn close_at_stop(&self, record: &Recorder) -> Option<Closed> {
        let closed = record.within(self.close()).await;
        closed.unwrap_or_else(|| {
            self.0.failed("it was not closed in the stop's time");
            None
        })
    }
}

impl Inner {
    /// A failure, and why in the oplog.
    fn failed(&self, why: &str) -> RecordFault {
        let fields = [("session", self.session.as_str()), ("error", why)];
        self.log.error(LOG, "the recording ended", &fields);
        RecordFault::Failed
    }

    fn write(&self, kind: Kind, text: &[u8]) -> Result<Frame, RecordFault> {
        // Held over the write: the frames stand in the order of their numbers.
        let Ok(mut state) = self.open.lock() else {
            return Err(self.failed("an earlier write panicked"));
        };
        if self.closing.load(Ordering::SeqCst) {
            return Err(self.failed("a frame came after the session's stop"));
        }
        // Taken: it comes back only with a frame that is whole and synced.
        let Some(mut open) = state.take() else {
            return Err(self.failed("an earlier frame failed"));
        };
        if kind == Kind::Request && (open.full || !fits(open.file.written(), text.len())) {
            if !open.full {
                let fields = [("session", self.session.as_str())];
                self.log.warn(LOG, "the recording is full", &fields);
            }
            open.full = true;
            *state = Some(open);
            return Err(RecordFault::Full);
        }
        let sealed = open
            .sealer
            .seal(kind, text)
            .map_err(|e| self.failed(&e.to_string()))?;
        open.file
            .add(&sealed.bytes)
            .map_err(|e| self.failed(&e.to_string()))?;
        open.frames = sealed.number.saturating_add(1);
        *state = Some(open);
        Ok(Frame {
            number: sealed.number,
            chain: sealed.chain,
        })
    }

    fn close(&self) -> Option<Closed> {
        let open = self.open.lock().ok()?.take()?;
        if let Err(e) = open.file.check() {
            self.failed(&e.to_string());
            return None;
        }
        Some(Closed {
            frames: open.frames,
            chain: open.sealer.chain(),
        })
    }
}

/// Whether a request of `request` bytes and the largest answer still fit in a file of `written`
/// bytes.
fn fits(written: u64, request: usize) -> bool {
    [request, FRAME_OVERHEAD, Kind::Answer.most(), FRAME_OVERHEAD]
        .into_iter()
        .try_fold(written, |all, part| {
            all.checked_add(u64::try_from(part).ok()?)
        })
        .is_some_and(|all| all <= MAX_FILE)
}

#[cfg(test)]
pub(crate) mod testkit;
#[cfg(test)]
mod tests;
