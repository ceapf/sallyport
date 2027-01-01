//! Whether a recording is as the audit log says: a session's entries are gathered in a [`Logged`],
//! and the file is compared with them. No secret is needed, and `sallyd` uses nothing of this.
//!
//! What it finds is a file that was changed after the log was written. Someone who can write both
//! can make them fit each other.
#![deny(clippy::indexing_slicing)]

use std::collections::BTreeMap;

use serde_json::Value;

use super::open::{Fault, Recording};
use super::{Chain, SUM_BYTES, Sum};
use crate::audit::Entry;

/// Why a recording is not as the log says, or cannot be compared with it. A frame is named by its
/// number, from 0.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Mismatch {
    /// No `session.start` of the session.
    #[error("the audit log has no session of this id")]
    NoSession,
    /// The session was not recorded.
    #[error("the audit log says that this session was not recorded")]
    NotRecorded,
    /// An entry of the session does not say what its kind of entry says of a recording.
    #[error("the audit log's entry {0} is not in the form of one on a recording")]
    Entry(u64),
    /// The file is another session's.
    #[error("the file is the recording of session {0}")]
    Session(String),
    /// The locked key is another one than the log's.
    #[error("its locked key is not the one that the audit log names")]
    LockedKey,
    /// A frame is wrong in itself. The ones before it are right in themselves.
    #[error("frame {number}: {fault}")]
    Frame {
        /// Its number, had it been right.
        number: u64,
        /// What is wrong.
        fault: Fault,
    },
    /// Frames are right in themselves, and not the ones that the log names.
    #[error("frames {first} to {last} are not the ones that the audit log names")]
    Other {
        /// The first that no earlier entry confirms.
        first: u64,
        /// The one that the entry names.
        last: u64,
    },
    /// The header is right in itself, and not the one that the log names.
    #[error("its header is not the one that the audit log names")]
    Header,
    /// The log names frames that the file does not have.
    #[error("frame {first} is missing: the audit log names {named} frames")]
    Missing {
        /// The first of them.
        first: u64,
        /// How many frames the log names.
        named: u64,
    },
    /// The file has more frames than `session.stop` counts.
    #[error("frame {first} is not in the audit log, which counts {first} frames")]
    More {
        /// The first of them.
        first: u64,
    },
}

/// What the log says of how many frames there are. Without a count some can be missing at the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    /// `session.stop` counts them.
    Counted,
    /// `session.stop` is there and does not: a frame could not be recorded, or the recording was
    /// not closed in time.
    Uncounted,
    /// There is no `session.stop`.
    NoStop,
}

/// What a comparison without a [`Mismatch`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checked {
    /// The whole frames in the file.
    pub frames: u64,
    /// The last of them that no entry of the log names: a chat that has no entry yet, or never got
    /// one.
    pub unnamed: u64,
    /// Whether the file ends in the middle of a frame that no entry names and nothing counts. One
    /// that is being written looks like this, and one that a power loss or a full disk cut; so
    /// does one that somebody cut, or whose length somebody changed.
    pub cut: bool,
    /// What the log says of the number of frames.
    pub count: Count,
}

/// What the entries of one session say of its recording.
#[derive(Debug)]
pub struct Logged {
    id: String,
    /// The SHA-256 of the locked key; `None` for a session that was not recorded.
    start: Option<Option<Sum>>,
    /// The chain with each frame that is the last of its chat.
    links: BTreeMap<u64, Sum>,
    /// How many frames there are, and the chain with the last; `Some(None)` for a stop that does not
    /// say it.
    stop: Option<Option<(u64, Sum)>>,
    /// The first entry that is not in its form.
    wrong: Option<u64>,
}

/// The sum that `hex` is, in lowercase digits.
fn sum_of(hex: &Value) -> Option<Sum> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = hex.as_str()?.as_bytes().as_chunks::<2>();
    if pairs.len() != SUM_BYTES || !rest.is_empty() {
        return None;
    }
    let mut sum = [0; SUM_BYTES];
    for (to, [high, low]) in sum.iter_mut().zip(pairs) {
        *to = digit(*high)? * 16 + digit(*low)?;
    }
    Some(sum)
}

impl Logged {
    /// Nothing yet of session `id`.
    #[must_use]
    pub fn of(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            start: None,
            links: BTreeMap::new(),
            stop: None,
            wrong: None,
        }
    }

    /// Takes `entry` into account, if it is one of the session's that speaks of its recording.
    pub fn see(&mut self, entry: &Entry) {
        if entry.session.as_deref() != Some(self.id.as_str()) {
            return;
        }
        let read = match entry.event.as_str() {
            "session.start" => self.started(&entry.args),
            "llm.response" => self.answered(&entry.args),
            "session.stop" => self.stopped(&entry.args),
            _ => return,
        };
        if read.is_none() {
            self.wrong.get_or_insert(entry.seq);
        }
    }

    fn started(&mut self, args: &Value) -> Option<()> {
        // One from before there were recordings has no such member.
        let locked = match args.get("recording") {
            None => None,
            Some(r) if r.get("kind")? == "none" => None,
            Some(r) if r.get("kind")? == "conversation" => {
                Some(sum_of(r.get("locked_key_sha256")?)?)
            }
            Some(_) => return None,
        };
        // An id is given once.
        self.start.replace(locked).is_none().then_some(())
    }

    fn answered(&mut self, args: &Value) -> Option<()> {
        let Some(recorded) = args.get("recorded") else {
            return Some(());
        };
        let last = recorded.get("answer").or_else(|| recorded.get("request"));
        let link = sum_of(recorded.get("chain")?)?;
        self.links
            .insert(last?.as_u64()?, link)
            .is_none()
            .then_some(())
    }

    fn stopped(&mut self, args: &Value) -> Option<()> {
        let stop = match args.get("recorded") {
            None => None,
            Some(recorded) => Some((
                recorded.get("frames")?.as_u64()?,
                sum_of(recorded.get("chain")?)?,
            )),
        };
        // A session stops once.
        self.stop.replace(stop).is_none().then_some(())
    }

    /// How many frames `session.stop` counts, and the chain with the last.
    fn counted(&self) -> Option<(u64, Sum)> {
        self.stop.flatten()
    }

    /// How many frames the log names at least.
    fn named(&self) -> u64 {
        let linked = self.links.last_key_value();
        let linked = linked.map_or(0, |(last, _)| last.saturating_add(1));
        self.counted()
            .map_or(linked, |(frames, _)| frames.max(linked))
    }

    /// Whether the log says that the session was recorded: the SHA-256 of its locked key.
    ///
    /// # Errors
    /// [`Mismatch::Entry`], [`Mismatch::NoSession`] or [`Mismatch::NotRecorded`]: there is nothing
    /// to compare a file with.
    pub fn recorded(&self) -> Result<Sum, Mismatch> {
        if let Some(seq) = self.wrong {
            return Err(Mismatch::Entry(seq));
        }
        let start = self.start.ok_or(Mismatch::NoSession)?;
        start.ok_or(Mismatch::NotRecorded)
    }

    /// Compares `file` with what was seen. Every frame's form, number and sum is checked, and the
    /// chain at each frame that the log names.
    ///
    /// # Errors
    /// The first [`Mismatch`], in the file's order.
    pub fn check(&self, file: &Recording<'_>) -> Result<Checked, Mismatch> {
        let locked = self.recorded()?;
        if file.header().id != self.id {
            return Err(Mismatch::Session(file.header().id.clone()));
        }
        if *Chain::begin(&file.header().locked).link() != locked {
            return Err(Mismatch::LockedKey);
        }
        let (counted, named) = (self.counted(), self.named());
        if let Some((0, chain)) = &counted
            && file.chain().link() != chain
        {
            return Err(Mismatch::Header);
        }
        let (mut frames, mut confirmed, mut cut) = (0u64, 0u64, false);
        for frame in file.frames() {
            let (number, first) = (frames, confirmed);
            let frame = match frame {
                // It is the last item: after a fault there is none.
                Err(Fault::Cut) if counted.is_none() && number >= named => {
                    cut = true;
                    break;
                }
                frame => frame.map_err(|fault| Mismatch::Frame { number, fault })?,
            };
            frames = frames.saturating_add(1);
            if counted.is_some_and(|(counted, _)| frames > counted) {
                return Err(Mismatch::More { first: number });
            }
            let ends = counted.filter(|(counted, _)| *counted == frames);
            let names = [
                self.links.get(&number).copied(),
                ends.map(|(_, chain)| chain),
            ];
            for link in names.into_iter().flatten() {
                if *frame.chain.link() != link {
                    return Err(Mismatch::Other {
                        first,
                        last: number,
                    });
                }
                confirmed = frames;
            }
        }
        if frames < named {
            return Err(Mismatch::Missing {
                first: frames,
                named,
            });
        }
        Ok(Checked {
            frames,
            unnamed: frames.saturating_sub(confirmed),
            cut,
            count: match self.stop {
                Some(Some(_)) => Count::Counted,
                Some(None) => Count::Uncounted,
                None => Count::NoStop,
            },
        })
    }
}

#[cfg(test)]
#[path = "check_tests.rs"]
mod tests;
