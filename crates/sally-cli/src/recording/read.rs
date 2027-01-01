//! `sally recording verify` and `sally recording show`: whether a session's recording is as the
//! audit log says, and what is in it. Only `sally` reads one, never `sallyd`.
//!
//! The first needs no secret. The second opens the recording's key with the owner's private key,
//! which `sally-keys` does ([`program`](super::program)), and only once `sallyd` names no live
//! session: what it holds and shows is not to be there beside a sandbox that runs. That look does
//! not see everything ([`alone`]). A recording is what a model was sent and said: untrusted text,
//! every character of it escaped, on rows of its own behind a mark.

use std::fmt::Display;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use sally_core::audit::{VerifyErrorKind, verify_seeing};
use sally_core::recording::check::{Checked, Count, Logged};
use sally_core::recording::open::{Fault, Opener, Recording};
use sally_core::recording::{FILE_NAME, KEY_BYTES, Kind, MAX_FILE, is_id};
use sally_core::text::escape;
use sally_proto::{Sessions, method};
use serde_json::json;

use super::program::{Program, ProgramError};
use super::{
    AskHidden, KeyFile, OpenError, Stop, Unread, read_regular, stopped, why_no_passphrase,
};
use crate::client::{Client, Error};
use crate::commands::{Out, call};
use crate::marked::{Rows, SizeOf};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED};

/// What a recording that is as the log says shows, and what it does not.
pub const CLAIM: &str = "fits the log, not proven against someone with your account";
/// What is said of one that was given as a file.
const UNCOMPARED: &str =
    "compared with no audit log: a recording made by someone else looks the same";
/// How many bytes of a text are escaped and written at a time. Escaped, one can be four times as
/// long.
const PIECE: usize = 64 * 1024;

/// Where `sallyd` keeps what is compared.
#[derive(Debug, Clone, Copy)]
pub struct Kept<'a> {
    /// Its state directory, with the sessions' folders.
    pub state: &'a Path,
    /// The audit log's directory.
    pub audit: &'a Path,
}

impl Kept<'_> {
    /// The recording of session `id`, which has the form of an id: it is no path.
    fn file(&self, id: &str) -> PathBuf {
        self.state.join("sessions").join(id).join(FILE_NAME)
    }

    /// What the log says of session `id`'s recording. The whole log has to verify.
    fn logged(&self, id: &str) -> Result<Logged, Stop> {
        let mut logged = Logged::of(id);
        match verify_seeing(self.audit, &mut |entry| logged.see(entry)) {
            Ok(_) => Ok(logged),
            Err(e) => Err(Stop {
                code: match e.kind {
                    VerifyErrorKind::Unreadable => EXIT_FAILED,
                    _ => EXIT_REFUSED,
                },
                text: e.to_string(),
            }),
        }
    }
}

/// Which recording is read.
#[derive(Debug, Clone, Copy)]
pub enum Source<'a> {
    /// A session's of this computer, once it is as the log says.
    Session(&'a str, Kept<'a>),
    /// A file, compared with no log: for another computer.
    File(&'a Path),
}

/// A recording's file as it was read, and what it is compared with.
struct Held<'a> {
    path: PathBuf,
    bytes: Vec<u8>,
    /// The session's id, and what the log says of its recording; `None`: compared with no log.
    session: Option<(&'a str, Logged)>,
}

/// A [`Held`] whose bytes were looked at.
struct Looked<'a> {
    recording: Recording<'a>,
    /// How many frames there are to show: the whole ones, or, compared with no log, all that come.
    frames: u64,
    /// What was found, in lines of their own.
    about: String,
}

impl<'a> Held<'a> {
    /// The recording `source`. Of a session's the log is read first: one that still runs adds to
    /// the file before it adds to the log. One that the log does not say was recorded has none.
    fn of(source: Source<'a>) -> Result<Self, Stop> {
        let (path, session) = match source {
            Source::File(path) => (path.to_owned(), None),
            Source::Session(id, kept) => {
                if !is_id(id.as_bytes()) {
                    return Err(Stop::refused(format!("{id}: is not a session's id")));
                }
                let logged = kept.logged(id)?;
                let recorded = logged.recorded();
                recorded.map_err(|e| Stop::refused(format!("{id}: {e}")))?;
                (kept.file(id), Some((id, logged)))
            }
        };
        let most = usize::try_from(MAX_FILE).unwrap_or(usize::MAX);
        match read_regular(&path, most) {
            Ok(bytes) => Ok(Self {
                path,
                bytes,
                session,
            }),
            Err(why) => {
                let named = format!("{}: {why}", path.display());
                // `sallyd` made a regular file, and wrote no more into it than that.
                let replaced = match &why {
                    Unread::Io(e) => e.kind() == ErrorKind::NotFound,
                    Unread::Link | Unread::NotRegular | Unread::TooLarge(_) => true,
                };
                Err(if replaced && session.is_some() {
                    Stop::refused(format!(
                        "{named}, and the audit log says that this session was recorded"
                    ))
                } else {
                    Stop::failed(named)
                })
            }
        }
    }

    /// `why` this recording is not right, or of no use here.
    fn refused(&self, why: &dyn Display) -> Stop {
        Stop::refused(format!("{}: {why}", self.path.display()))
    }

    /// Its header, checked, and all of it if there is a log to compare it with.
    fn look(&self) -> Result<Looked<'_>, Stop> {
        let recording = Recording::parse(&self.bytes).map_err(|e| self.refused(&e))?;
        let (frames, about) = match &self.session {
            None => (u64::MAX, format!("{UNCOMPARED}\n")),
            Some((id, logged)) => {
                let checked = logged.check(&recording).map_err(|e| self.refused(&e))?;
                (checked.frames, format!("{}{CLAIM}\n", found(id, checked)))
            }
        };
        Ok(Looked {
            recording,
            frames,
            about,
        })
    }
}

/// What was found of the recording of session `id`, in lines of their own.
fn found(id: &str, checked: Checked) -> String {
    let Checked {
        frames,
        unnamed,
        cut,
        count,
    } = checked;
    let mut said = match frames {
        1 => format!("session {id}: 1 frame, whole and in its place\n"),
        n => format!("session {id}: {n} frames, each whole and in its place\n"),
    };
    // Without an end in the log the session can still be there.
    let runs = count == Count::NoStop;
    let chat = if runs {
        "still runs, or was cut by a kill or a power loss"
    } else {
        "was cut, or could not be recorded to its end"
    };
    said += &match unnamed {
        0 => String::new(),
        1 => format!("the last of them has no entry in the audit log: its chat {chat}\n"),
        n => format!("the last {n} of them have no entry in the audit log: their chat {chat}\n"),
    };
    if cut {
        let how = if runs {
            "a frame is still being written, or was cut by a kill, a power loss or a full disk"
        } else {
            "a frame could not be written to its end"
        };
        said += &format!(
            "the file ends in bytes that are no whole frame, which were not read and are not in \
             the audit log: {how}, or somebody cut or changed it\n"
        );
    }
    said += match count {
        Count::Counted => "",
        Count::Uncounted => {
            "the session's end in the audit log does not count the frames: one could not be \
             recorded, or the recording was not closed in time, and frames can be missing at the \
             end\n"
        }
        Count::NoStop => {
            "the audit log has no end of this session: it still runs, or its end was cut, and \
             frames can be missing at the end\n"
        }
    };
    said
}

/// The exit code of a command that `ended`; why it did not go to its end is said.
fn code(ended: Result<(), Stop>, err: &mut dyn Write) -> u8 {
    match ended {
        Ok(()) => EXIT_OK,
        Err(stop) => stopped(&stop, err),
    }
}

/// The output takes no more, as `e` says.
fn unwritten(e: std::io::Error) -> Stop {
    Stop::failed(format!("this could not all be shown: {e}"))
}

/// Writes what was found, the last of an output.
fn conclude(about: &str, out: &mut dyn Write) -> Result<(), Stop> {
    let written = out.write_all(about.as_bytes());
    written.and_then(|()| out.flush()).map_err(unwritten)
}

/// `sally recording verify ID`: 0 when the recording is as the log says, 1 when it is not, with
/// where that shows first, and 2 when the log or the recording cannot be read.
pub fn verify(id: &str, kept: Kept<'_>, o: &mut Out<'_>) -> u8 {
    let ended = Held::of(Source::Session(id, kept))
        .and_then(|held| conclude(&held.look()?.about, &mut *o.out));
    code(ended, o.err)
}

/// What [`show`] is given.
pub struct Show<'a> {
    /// The recording.
    pub source: Source<'a>,
    /// The file of the owner's private key.
    pub key_file: &'a Path,
    /// The passphrase's prompt.
    pub ask: AskHidden<'a>,
    /// What opens the recording's key.
    pub program: &'a Program,
    /// Reaches `sallyd`.
    pub connect: &'a mut dyn FnMut() -> Result<Client, Error>,
    /// The size of the terminal that is written to; `None`: it is none.
    pub size: Option<SizeOf<'a>>,
}

/// Why nothing is shown when `sallyd` lists no session but holds one.
const HELD: &str = "a session is starting, or a container of a start that failed could not be \
                    removed: try again, and if this stays, restart sallyd";

/// Whether `sallyd` has no session beside what is shown: it lists none and holds a place for none.
/// It has to say so for a session of this computer. For a file there may be no `sallyd`: a socket
/// that is not there, or that nobody listens at, or no `XDG_RUNTIME_DIR` to look for it in. One
/// that is there and has a session, or does not say, refuses it all the same.
///
/// What this does not see: a session whose start `sallyd` is still checking, one that begins later,
/// and for a file a `sallyd` whose folder that variable does not name, or whose sessions run while
/// nobody listens (TODO(#683): whether a file of this computer is to need its answer).
fn alone(
    source: Source<'_>,
    connect: &mut dyn FnMut() -> Result<Client, Error>,
) -> Result<(), Stop> {
    let listed =
        connect().and_then(|mut c| call::<Sessions>(&mut c, method::SESSIONS_LIST, json!({})));
    let e = match listed {
        Ok(all) => {
            let why = match (all.sessions.is_empty(), all.held) {
                (true, Some(0)) => return Ok(()),
                (true, Some(_)) => HELD,
                (true, None) => {
                    "sallyd does not say how many sessions it holds: restart it, so that the one \
                     that belongs to this sally runs"
                }
                (false, _) => {
                    "a session is there, and a recording is shown only while none is: stop it first"
                }
            };
            return Err(Stop::refused(why.to_owned()));
        }
        Err(e) => e,
    };
    let no_sallyd = match &e {
        Error::NoRuntimeDir => true,
        Error::Connect { source: why, .. } => {
            matches!(
                why.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            )
        }
        _ => false,
    };
    match source {
        Source::File(_) if no_sallyd => Ok(()),
        _ => Err(Stop::failed(format!(
            "a recording is shown only once sallyd says that no session is there: {e}"
        ))),
    }
}

/// `sally recording show ID` and `sally recording show --file FILE`: the text of every frame, 0 when
/// all of them were shown, 1 while a session is there or `sallyd` does not say how many it holds, or
/// for a recording, a private key's file or a passphrase that is of no use, and 2 when the
/// recording, the log or that file cannot be read, `sallyd` cannot be reached or gives an error,
/// `sally-keys` gives no answer, or the output takes no more.
pub fn show(s: Show<'_>, o: &mut Out<'_>) -> u8 {
    code(shown(s, &mut *o.out), o.err)
}

/// The steps of [`show`]: all that can be found wrong without the passphrase comes before it.
fn shown(mut s: Show<'_>, out: &mut dyn Write) -> Result<(), Stop> {
    alone(s.source, s.connect)?;
    let held = Held::of(s.source)?;
    let looked = held.look()?;
    let opener = opened(&mut s, &held, &looked.recording)?;
    frames(&held, &looked, &opener, s.size, out)?;
    conclude(&looked.about, out)
}

/// What opens the frames of `recording`, which `held` has.
fn opened(s: &mut Show<'_>, held: &Held<'_>, recording: &Recording<'_>) -> Result<Opener, Stop> {
    let not_opened = |e: &OpenError| Stop {
        code: e.exit_code(),
        text: e.to_string(),
    };
    s.program
        .checked()
        .map_err(|e| Stop::failed(e.to_string()))?;
    let key_file = KeyFile::read(s.key_file).map_err(|e| not_opened(&e))?;
    let passphrase = (s.ask)("passphrase of the private key (not shown): ").map_err(|e| Stop {
        code: e.exit_code(),
        text: why_no_passphrase(&e),
    })?;
    // Again: one can have started while the passphrase was typed.
    alone(s.source, s.connect)?;
    let key = key_file.open(s.program, &passphrase, &recording.header().locked);
    let key = key.map_err(|e| match e {
        OpenError::Program(ProgramError::Locked) => held.refused(&e),
        e => not_opened(&e),
    })?;
    let bytes: Result<&[u8; KEY_BYTES], _> = key.expose().try_into();
    let bytes = bytes.map_err(|_| held.refused(&Fault::Key))?;
    recording.opener(bytes).map_err(|e| held.refused(&e))
}

/// The first of `text`, at most [`PIECE`] bytes and cut at a character's edge, and what is after it.
/// So the pieces, each escaped by itself, are the text escaped as a whole.
fn piece(text: &[u8]) -> (&[u8], &[u8]) {
    // A byte that is not the first of its character, which has at most three of them.
    let inside = |at: &usize| text.get(*at).is_some_and(|b| b & 0xC0 == 0x80);
    let edge = (PIECE.saturating_sub(3)..=PIECE)
        .rev()
        .find(|at| !inside(at));
    text.split_at_checked(edge.unwrap_or(PIECE))
        .unwrap_or((text, &[]))
}

/// Writes the text of each frame of `looked`: a line of `sally`'s that names it, then the text,
/// escaped, on marked rows.
fn frames(
    held: &Held<'_>,
    looked: &Looked<'_>,
    opener: &Opener,
    size: Option<SizeOf<'_>>,
    out: &mut dyn Write,
) -> Result<(), Stop> {
    for (number, frame) in (0..looked.frames).zip(looked.recording.frames()) {
        let not = |fault: Fault| {
            let rest = "nothing from there on was shown";
            held.refused(&match held.session {
                Some(_) => format!("frame {number}: {fault}; {rest}"),
                None => format!("frame {number}: {fault}; {rest}, and this was {UNCOMPARED}"),
            })
        };
        let frame = frame.map_err(not)?;
        let text = opener.open(&frame).map_err(not)?;
        let kind = match frame.kind {
            Kind::Request => "sent to the model",
            Kind::Answer => "the engine's answer",
            Kind::End => "no whole answer, the chat ended",
        };
        writeln!(out, "frame {number}, {kind}:").map_err(unwritten)?;
        let mut rows = Rows::on(out, size);
        let mut rest = text.as_slice();
        while !rest.is_empty() {
            let (now, later) = piece(rest);
            rows.text(&escape(now)).map_err(unwritten)?;
            rest = later;
        }
        rows.end().map_err(unwritten)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;
