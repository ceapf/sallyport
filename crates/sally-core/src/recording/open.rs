//! Reading a recording: untrusted bytes. Each length is checked against its bound and against what
//! is there before anything is taken, and nothing is reserved for a length that the file claims.
//! `sallyd` uses nothing of this.
//!
//! [`Recording::parse`] and [`Recording::frames`] need no secret: they check the form, the numbers
//! and the sums, and give the chain to compare with the audit log's. An [`Opener`] has the
//! session's key.
#![deny(clippy::indexing_slicing)]

use std::fmt;

use ring::aead::LessSafeKey;
use zeroize::Zeroizing;

use super::{
    Chain, FORMAT, HEAD_BYTES, Header, KEY_BYTES, Kind, MAGIC, MAX_LOCKED, SUM_BYTES, Sum,
    TAG_BYTES, beside, frame_key, is_id, nonce, sum,
};

/// What is wrong with a recording's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// It does not begin as a recording.
    #[error("this is no recording")]
    Magic,
    /// A format that this version does not read.
    #[error("the recording's format is {0}, and this version reads {FORMAT}")]
    Format(u16),
    /// The session's id is not in its form.
    #[error("the session's id is not in its form")]
    Id,
    /// The locked key's length is not in its bounds.
    #[error("the locked key has a length of {0}")]
    Locked(u16),
    /// The bytes end in the middle.
    #[error("it is cut")]
    Cut,
    /// The sum is not that of the bytes.
    #[error("its bytes were changed")]
    Sum,
    /// Another number than the next one.
    #[error("it has the number {0}")]
    Number(u64),
    /// No kind of frame.
    #[error("it is of the unknown kind {0}")]
    Kind(u8),
    /// Longer than its kind may be.
    #[error("it claims {0} bytes")]
    TooLong(u32),
    /// The key does not open it.
    #[error("the key does not open it")]
    Key,
}

/// The first `N` bytes of `rest`, which then begins after them.
fn take<'a, const N: usize>(rest: &mut &'a [u8]) -> Result<&'a [u8; N], Fault> {
    let (taken, after) = rest.split_first_chunk().ok_or(Fault::Cut)?;
    *rest = after;
    Ok(taken)
}

/// The first `length` bytes of `rest`, which then begins after them.
fn take_bytes<'a>(rest: &mut &'a [u8], length: usize) -> Result<&'a [u8], Fault> {
    let (taken, after) = rest.split_at_checked(length).ok_or(Fault::Cut)?;
    *rest = after;
    Ok(taken)
}

/// `whole` without `rest`, which it ends with.
fn before<'a>(whole: &'a [u8], rest: &[u8]) -> &'a [u8] {
    let length = whole.len().saturating_sub(rest.len());
    whole.get(..length).unwrap_or(whole)
}

/// The sum that comes next in `rest`, if it is that of `whole` up to there.
fn checked_sum(whole: &[u8], rest: &mut &[u8]) -> Result<Sum, Fault> {
    let is = sum(before(whole, rest));
    if *take::<SUM_BYTES>(rest)? == is {
        Ok(is)
    } else {
        Err(Fault::Sum)
    }
}

/// A recording whose header is whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recording<'a> {
    header: Header,
    sum: Sum,
    frames: &'a [u8],
}

impl<'a> Recording<'a> {
    /// The recording that `bytes` are, its header checked.
    ///
    /// # Errors
    /// The header's [`Fault`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Fault> {
        let rest = &mut &*bytes;
        if take(rest).map_err(|_| Fault::Magic)? != MAGIC {
            return Err(Fault::Magic);
        }
        let format = u16::from_be_bytes(*take(rest)?);
        if format != FORMAT {
            return Err(Fault::Format(format));
        }
        let [length] = *take(rest)?;
        let id = take_bytes(rest, length.into())?;
        if !is_id(id) {
            return Err(Fault::Id);
        }
        let length = u16::from_be_bytes(*take(rest)?);
        if length == 0 || usize::from(length) > MAX_LOCKED {
            return Err(Fault::Locked(length));
        }
        let locked = take_bytes(rest, length.into())?;
        let random = *take::<KEY_BYTES>(rest)?;
        let sum = checked_sum(bytes, rest)?;
        Ok(Self {
            header: Header {
                id: String::from_utf8_lossy(id).into_owned(),
                locked: locked.to_vec(),
                random,
            },
            sum,
            frames: rest,
        })
    }

    /// What the header says.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// The chain with the header.
    #[must_use]
    pub fn chain(&self) -> Chain {
        Chain::begin(&self.header.locked).then(&self.sum)
    }

    /// The frames in their order, each checked. The first fault is the last item.
    #[must_use]
    pub fn frames(&self) -> Frames<'a> {
        Frames {
            rest: Some(self.frames),
            next: 0,
            chain: self.chain(),
        }
    }

    /// What opens the frames, with the session's key.
    ///
    /// # Errors
    /// [`Fault::Key`]: the library failed.
    pub fn opener(&self, session: &[u8; KEY_BYTES]) -> Result<Opener, Fault> {
        Ok(Opener {
            key: frame_key(session, &self.header).ok_or(Fault::Key)?,
            header: self.sum,
        })
    }
}

/// A frame whose form, number and sum are right. Its text is still sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Its number.
    pub number: u64,
    /// What its text is.
    pub kind: Kind,
    /// The chain with it.
    pub chain: Chain,
    head: &'a [u8; HEAD_BYTES],
    text: &'a [u8],
    tag: &'a [u8; TAG_BYTES],
}

/// The frames of a [`Recording`].
#[derive(Debug, Clone)]
pub struct Frames<'a> {
    /// What is not read yet; `None` after a fault.
    rest: Option<&'a [u8]>,
    next: u64,
    chain: Chain,
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Frame<'a>, Fault>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut rest = self.rest.take().filter(|r| !r.is_empty())?;
        let read = self.read(&mut rest);
        if let Ok(frame) = &read {
            self.rest = Some(rest);
            self.next = self.next.saturating_add(1);
            self.chain = frame.chain;
        }
        Some(read)
    }
}

impl Frames<'_> {
    /// The frame that `rest` begins with.
    fn read<'a>(&self, rest: &mut &'a [u8]) -> Result<Frame<'a>, Fault> {
        let whole = *rest;
        let head: &[u8; HEAD_BYTES] = take(rest)?;
        let mut fields = &head[..];
        let number = u64::from_be_bytes(*take(&mut fields)?);
        let [code] = *take(&mut fields)?;
        let length = u32::from_be_bytes(*take(&mut fields)?);
        if number != self.next {
            return Err(Fault::Number(number));
        }
        let kind = Kind::ALL.into_iter().find(|k| k.code() == code);
        let kind = kind.ok_or(Fault::Kind(code))?;
        let bytes = usize::try_from(length).map_err(|_| Fault::TooLong(length))?;
        if bytes > kind.most() {
            return Err(Fault::TooLong(length));
        }
        let text = take_bytes(rest, bytes)?;
        let tag = take(rest)?;
        let sum = checked_sum(whole, rest)?;
        Ok(Frame {
            number,
            kind,
            chain: self.chain.then(&sum),
            head,
            text,
            tag,
        })
    }
}

/// Opens the frames of one recording. It has no other `Debug` than its name.
pub struct Opener {
    key: Box<LessSafeKey>,
    header: Sum,
}

impl fmt::Debug for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opener").finish_non_exhaustive()
    }
}

impl Opener {
    /// The text of `frame`, untrusted: what a model was sent or said.
    ///
    /// # Errors
    /// [`Fault::Key`]: this key does not open it, or it is another recording's.
    pub fn open(&self, frame: &Frame<'_>) -> Result<Zeroizing<Vec<u8>>, Fault> {
        // As long as the bytes that are there. The buffer never grows.
        let mut text = Zeroizing::new(frame.text.to_vec());
        let opened = self.key.open_in_place_separate_tag(
            nonce(frame.number),
            beside(&self.header, frame.head),
            (*frame.tag).into(),
            &mut text,
            0..,
        );
        opened.map_err(|_| Fault::Key)?;
        Ok(text)
    }
}
