//! The file of a recorded conversation (ARCHITECTURE §4.4): its layout, the key its frames are
//! sealed with, and the chain that the audit log holds of it. Bytes in, bytes out: no file is
//! opened here and no clock is read.
//!
//! `sallyd` seals ([`seal`]) and never opens; `sally` opens ([`open`]) and compares a file with
//! what the log says of it ([`check`]). Both halves stand here, so
//! that they cannot drift apart: a recording that does not open is found only when somebody needs
//! it.
//!
//! Every number is big-endian. The file is a header, then frames:
//!
//! | Header | Bytes |
//! |---|---|
//! | [`MAGIC`] | 20 |
//! | the format's number, [`FORMAT`] | 2 |
//! | the session's id | its length (1), then 1 to 64 |
//! | the session's key, locked for the owner | its length (2), then 1 to 4096 |
//! | `sallyd`'s random bytes | 32 |
//! | SHA-256 of all that | 32 |
//!
//! | Frame | Bytes |
//! |---|---|
//! | its number, from 0 | 8 |
//! | its [`Kind`] | 1 |
//! | the length of its text | 4 |
//! | the text, sealed with ChaCha20-Poly1305 | that length, then a tag of 16 |
//! | SHA-256 of all that | 32 |
//!
//! The sums need no secret, so a reader without the owner's key can name the first frame that was
//! changed. They are no proof against someone who writes them anew: the log's chain is, for as
//! long as the log itself stands.

pub mod check;
pub mod open;
pub mod seal;

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, Salt};
use sha2::{Digest as _, Sha256};

/// The file's name in its session's folder.
pub const FILE_NAME: &str = "record";
/// How the file begins.
pub const MAGIC: &[u8; 20] = b"sallyport recording\n";
/// The most bytes of a whole recording: `sallyd` writes no more, and `sally` reads no more.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;
/// The number of this format.
pub const FORMAT: u16 = 1;
/// The longest session id.
pub const MAX_ID: usize = 64;
/// The longest locked key.
pub const MAX_LOCKED: usize = 4096;
/// The length of a session's key, and of `sallyd`'s random bytes.
pub const KEY_BYTES: usize = 32;
/// The length of a sum and of a link of the chain.
pub const SUM_BYTES: usize = 32;
/// The length of a frame's head.
pub const HEAD_BYTES: usize = 13;
/// The length of a sealed text's tag.
pub const TAG_BYTES: usize = 16;
/// What a frame has beside its text.
pub const FRAME_OVERHEAD: usize = HEAD_BYTES + TAG_BYTES + SUM_BYTES;
/// The longest header.
pub const MAX_HEADER: usize = MAGIC.len() + 2 + 1 + MAX_ID + 2 + MAX_LOCKED + KEY_BYTES + SUM_BYTES;

/// What the text of a frame is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The body of a chat's request, as the engine is sent it.
    Request,
    /// The engine's whole answer, as it came.
    Answer,
    /// How a chat ended without a whole answer: an [`End`].
    End,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 3] = [Self::Request, Self::Answer, Self::End];

    /// Its byte in a frame's head.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Answer => 2,
            Self::End => 3,
        }
    }

    /// The longest text of one. A request is at most 4 MiB as a harness sends it, and grows a
    /// little when it is written anew for the engine.
    #[must_use]
    pub const fn most(self) -> usize {
        match self {
            Self::Request => 5 * 1024 * 1024,
            Self::Answer => 16 * 1024 * 1024,
            Self::End => 64,
        }
    }
}

/// How a chat ended without a whole answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Whoever asked is gone.
    PeerGone,
    /// The session was stopped.
    Stopped,
    /// The engine has ended, or could not be reached.
    Unreachable,
    /// The engine closed in the middle of its answer.
    EarlyEnd,
    /// The engine's answer was not in the form of one, or past its bound.
    Malformed,
    /// The engine did not answer in time.
    Deadline,
    /// The engine refused, with this status.
    Status(u16),
    /// `sallyd` failed.
    Broker,
}

impl End {
    /// Its text in a frame.
    #[must_use]
    pub fn text(self) -> String {
        match self {
            Self::PeerGone => "peer-gone".to_owned(),
            Self::Stopped => "stopped".to_owned(),
            Self::Unreachable => "unreachable".to_owned(),
            Self::EarlyEnd => "early-end".to_owned(),
            Self::Malformed => "malformed".to_owned(),
            Self::Deadline => "deadline".to_owned(),
            Self::Status(status) => format!("status {status}"),
            Self::Broker => "broker".to_owned(),
        }
    }

    /// The end that `text` is.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(text).ok()?;
        let end = match text.strip_prefix("status ") {
            Some(status) => Self::Status(status.parse().ok()?),
            None => [
                Self::PeerGone,
                Self::Stopped,
                Self::Unreachable,
                Self::EarlyEnd,
                Self::Malformed,
                Self::Deadline,
                Self::Broker,
            ]
            .into_iter()
            .find(|e| e.text() == text)?,
        };
        // One spelling: `parse` of a number takes a sign and leading zeros.
        (end.text() == text).then_some(end)
    }
}

/// What the header says of its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The session's id.
    pub id: String,
    /// The session's key, locked for the owner.
    pub locked: Vec<u8>,
    /// `sallyd`'s part of the frames' key.
    pub random: [u8; KEY_BYTES],
}

/// Whether `id` has the form of a session's: a-z, 0-9 and -, the first one no -.
#[must_use]
pub fn is_id(id: &[u8]) -> bool {
    id.len() <= MAX_ID
        && id.first().is_some_and(|b| *b != b'-')
        && id
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// A SHA-256.
pub type Sum = [u8; SUM_BYTES];

fn sum(bytes: &[u8]) -> Sum {
    Sha256::digest(bytes).into()
}

/// The chain over a file, as the audit log has it: `session.start` its beginning, `llm.response`
/// and `session.stop` a later link. It has the locked key first, then the header, then each frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chain(Sum);

impl Chain {
    /// The beginning: the SHA-256 of the locked key.
    #[must_use]
    pub fn begin(locked: &[u8]) -> Self {
        Self(sum(locked))
    }

    /// With the next part of the file, whose sum is `of`.
    #[must_use]
    pub fn then(self, of: &Sum) -> Self {
        let mut hash = Sha256::new();
        hash.update(self.0);
        hash.update(of);
        Self(hash.finalize().into())
    }

    /// The link.
    #[must_use]
    pub const fn link(&self) -> &Sum {
        &self.0
    }
}

/// The head of a frame.
fn head(number: u64, kind: Kind, length: u32) -> [u8; HEAD_BYTES] {
    let mut head = [0; HEAD_BYTES];
    let bytes = number
        .to_be_bytes()
        .into_iter()
        .chain([kind.code()])
        .chain(length.to_be_bytes());
    for (to, from) in head.iter_mut().zip(bytes) {
        *to = from;
    }
    head
}

/// What is authenticated beside a frame's text: the header's sum and the frame's head.
fn beside(header: &Sum, head: &[u8; HEAD_BYTES]) -> Aad<Vec<u8>> {
    Aad::from([&header[..], &head[..]].concat())
}

/// The nonce of the frame `number`. One key seals one file, whose numbers never come twice.
fn nonce(number: u64) -> Nonce {
    let mut nonce = [0; ring::aead::NONCE_LEN];
    for (to, from) in nonce.iter_mut().rev().zip(number.to_le_bytes()) {
        *to = from;
    }
    Nonce::assume_unique_for_key(nonce)
}

/// The key of a file's frames: from the session's key, `sallyd`'s random bytes, the format's number
/// and the session's id. `None`: the library refused, which it does for no input of these lengths.
///
/// It stands once, in a box, where the library keeps it. The library wipes neither it nor its own
/// steps to it.
fn frame_key(session: &[u8; KEY_BYTES], header: &Header) -> Option<Box<LessSafeKey>> {
    let purpose = format!("sallyport recording {FORMAT}\0{}", header.id);
    let purpose = [purpose.as_bytes()];
    let secret = Salt::new(HKDF_SHA256, &header.random).extract(session);
    let key = secret.expand(&purpose, &CHACHA20_POLY1305).ok()?;
    Some(Box::new(LessSafeKey::new(UnboundKey::from(key))))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
