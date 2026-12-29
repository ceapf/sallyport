//! Writing a recording: the header's bytes, then each frame's, in the order they go into the file.

use std::fmt;

use ring::aead::LessSafeKey;

use super::{
    Chain, FORMAT, FRAME_OVERHEAD, HEAD_BYTES, Header, KEY_BYTES, Kind, MAGIC, MAX_HEADER,
    MAX_LOCKED, Sum, beside, frame_key, head, is_id, nonce, sum,
};

/// Why nothing was sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The header's id or locked key has not the form of one.
    #[error("the recording's header has a part that is not in its form")]
    Header,
    /// The text is longer than its kind may be.
    #[error("the text is too long for a frame")]
    TooLong,
    /// An earlier frame failed, or the last number is used.
    #[error("the recording has ended")]
    Ended,
    /// The library failed.
    #[error("the cipher failed")]
    Cipher,
}

/// A sealed frame.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Its number.
    pub number: u64,
    /// Its bytes in the file.
    pub bytes: Vec<u8>,
    /// The chain with it.
    pub chain: Chain,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed")
            .field("number", &self.number)
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Seals the frames of one file, in their order. It is not `Clone`, and nothing makes a second one
/// for the same file: two would use a number twice, which gives both texts away.
pub struct Sealer {
    key: Box<LessSafeKey>,
    header: Sum,
    /// The next frame's number; `None` once a frame failed.
    next: Option<u64>,
    chain: Chain,
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer")
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl Sealer {
    /// The bytes of the header, and what seals the frames after it. `header.random` has to be new
    /// random bytes: with them the key is another one, also for a session's key that was used
    /// before.
    ///
    /// # Errors
    /// [`SealError::Header`], [`SealError::Cipher`].
    pub fn begin(header: &Header, session: &[u8; KEY_BYTES]) -> Result<(Self, Vec<u8>), SealError> {
        let bytes = header_bytes(header)?;
        let (_, header_sum) = bytes.split_last_chunk().ok_or(SealError::Header)?;
        let sealer = Self {
            key: frame_key(session, header).ok_or(SealError::Cipher)?,
            header: *header_sum,
            next: Some(0),
            chain: Chain::begin(&header.locked).then(header_sum),
        };
        Ok((sealer, bytes))
    }

    /// The next frame, with `text`. Its number is used up before anything is sealed. After an error
    /// every later call fails too, and whoever writes the bytes drops this when a write fails: no
    /// number is ever sealed twice.
    ///
    /// # Errors
    /// [`SealError`].
    pub fn seal(&mut self, kind: Kind, text: &[u8]) -> Result<Sealed, SealError> {
        let number = self.next.take().ok_or(SealError::Ended)?;
        if text.len() > kind.most() {
            return Err(SealError::TooLong);
        }
        let length = u32::try_from(text.len()).map_err(|_| SealError::TooLong)?;
        let head = head(number, kind, length);
        let mut bytes = Vec::with_capacity(text.len() + FRAME_OVERHEAD);
        bytes.extend_from_slice(&head);
        bytes.extend_from_slice(text);
        let sealed = bytes.get_mut(HEAD_BYTES..).ok_or(SealError::Cipher)?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce(number), beside(&self.header, &head), sealed)
            .map_err(|_| SealError::Cipher)?;
        bytes.extend_from_slice(tag.as_ref());
        let sum = sum(&bytes);
        bytes.extend_from_slice(&sum);
        self.chain = self.chain.then(&sum);
        self.next = number.checked_add(1);
        Ok(Sealed {
            number,
            bytes,
            chain: self.chain,
        })
    }

    /// The chain with everything sealed so far.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }
}

/// The bytes of `header`, its sum last.
fn header_bytes(header: &Header) -> Result<Vec<u8>, SealError> {
    let (id, locked) = (header.id.as_bytes(), &header.locked);
    if !is_id(id) || !(1..=MAX_LOCKED).contains(&locked.len()) {
        return Err(SealError::Header);
    }
    let id_length = u8::try_from(id.len()).map_err(|_| SealError::Header)?;
    let locked_length = u16::try_from(locked.len()).map_err(|_| SealError::Header)?;
    let mut bytes = Vec::with_capacity(MAX_HEADER);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&FORMAT.to_be_bytes());
    bytes.push(id_length);
    bytes.extend_from_slice(id);
    bytes.extend_from_slice(&locked_length.to_be_bytes());
    bytes.extend_from_slice(locked);
    bytes.extend_from_slice(&header.random);
    let sum = sum(&bytes);
    bytes.extend_from_slice(&sum);
    Ok(bytes)
}
