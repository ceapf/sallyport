//! `sally chat --model <name> "<prompt>"`: one prompt to a model of the library, its reply shown
//! as it comes.
//!
//! 1. The model is looked up by the name `sally models list` shows, or by its SHA-256. A name that
//!    is not exactly one model's is refused; so is any name while the list is cut (`pick.rs`).
//! 2. The launch asks for consent as every launch does ([`crate::consent`]), for [`MANIFEST`]: the
//!    same block and the same question, with the model's name, its digest and the digest of its
//!    chat templates among the lines. Without a terminal there is no chat.
//! 3. A session of its own, bound to this connection, is started with that model, by those two
//!    digests, and asked the prompt. When the chat ends the session is stopped. Ctrl-C ends
//!    `sally`, and with its connection the chat and the session.
//!
//! The reply is a model's text on the user's terminal: `sallyd` escaped it, the clean-check runs
//! again here, and every row of it is marked ([`crate::marked`]). `sally`'s own lines go to
//! stderr and none stands between two rows of the reply. A reply that is not whole says so and
//! never exits 0. A terminal that takes nothing for over 10 s ends the chat: `sallyd` drops a
//! connection whose write blocks that long. Standard output that takes no more ends it too, and
//! is no success.

use std::borrow::Cow;
use std::io;

use sally_proto::{
    Chatted, Finish, MAX_PROMPT_BYTES, ReplyText, Session, Stopped, is_prompt, method, notification,
};
use serde_json::{Value, json};

use crate::approve::Tty;
use crate::client::{Client, Decoded, Error};
use crate::commands::{Out, call, failed};
use crate::given::Given;
use crate::local::Files;
use crate::marked::{Rows, SizeOf, check_width};
use crate::pick::{Chosen, STARTING, choose, say_context};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED, clean, consent};

/// The engine's context [`MANIFEST`] asks for, in tokens.
const CONTEXT: u32 = 8192;

/// The manifest of a chat's session. Nothing runs in its workspace, which gets little: no mount,
/// no network, no secret, no tool.
pub const MANIFEST: &str = "\
apiVersion: sallyport/v1
kind: Manifest
name: chat
runtime:
  cpus: 1
  memory: 512MiB
  pids: 64
  timeout: 1h
  tmp_size: 64MiB
model:
  ref: any
  context: 8192
tools:
  shell: deny
";

/// What a chat was asked for, and where it may ask back.
pub struct Ask<'a, 't, 's> {
    /// `--model`, as typed.
    pub model: &'a str,
    /// The prompt.
    pub prompt: &'a str,
    /// What the validation of [`MANIFEST`] reads.
    pub files: Files<'a>,
    /// The terminal the question is asked on.
    pub terminal: &'a mut Tty<'t>,
    /// The size of the terminal that standard output is, if it is one.
    pub size: Option<SizeOf<'s>>,
}

/// Whether `prompt` is one `sallyd` takes; if not, says so on `o`, with the exit code. Looked at
/// before anything else, so a prompt that cannot be sent costs no question.
///
/// # Errors
/// [`EXIT_FAILED`].
pub fn check_prompt(prompt: &str, o: &mut Out<'_>) -> Result<(), u8> {
    if is_prompt(prompt) {
        return Ok(());
    }
    let _ = writeln!(
        o.err,
        "sally: a prompt is 1 to {MAX_PROMPT_BYTES} bytes of UTF-8 text with no NUL"
    );
    Err(EXIT_FAILED)
}

/// The prompt that `given` names, checked as [`check_prompt`] does it.
///
/// # Errors
/// [`EXIT_FAILED`], why printed on `o`.
pub fn prompt<'a>(given: Given<'a>, o: &mut Out<'_>) -> Result<Cow<'a, str>, u8> {
    // A file that holds no text gives an empty one, which is no prompt.
    let text = given.text(MAX_PROMPT_BYTES, o.err)?.unwrap_or_default();
    check_prompt(&text, o).map(|()| text)
}

/// `sally chat`, over `c`: the exit code.
pub fn chat(c: &mut Client, ask: Ask<'_, '_, '_>, o: &mut Out<'_>) -> u8 {
    chatted(c, ask, o).unwrap_or_else(|code| code)
}

/// [`chat`]; `Err` with the exit code of one that got no reply, its reason printed.
fn chatted(c: &mut Client, ask: Ask<'_, '_, '_>, o: &mut Out<'_>) -> Result<u8, u8> {
    check_prompt(ask.prompt, o)?;
    check_width((ask.terminal.size)(), o.err)?;
    if let Some(size) = ask.size {
        check_width(size(), o.err)?;
    }
    let model = choose(c, ask.model, o)?;
    let named = model.lines("Chats with the model");
    consent::own_launch(MANIFEST, &named, ask.files, ask.terminal, o.err)?;
    let session = start(c, &model, o)?;
    let mut shown = Shown::default();
    let mut rows = Rows::on(&mut *o.out, ask.size);
    let end = reply(c, &session.id, ask.prompt, &mut rows, &mut shown);
    let closed = rows.end();
    let end = end.and_then(|whole| closed.map(|()| whole).map_err(NotWhole::Unwritten));
    let code = ended(end, &shown, o).map(|()| stop(c, &session.id, o));
    if shown.dirty {
        let _ = writeln!(
            o.err,
            "sally: some of the reply was not clean; it is shown escaped"
        );
        return Err(EXIT_REFUSED);
    }
    code
}

/// Starts the chat's session with `model`.
fn start(c: &mut Client, model: &Chosen, o: &mut Out<'_>) -> Result<Session, u8> {
    let _ = writeln!(o.err, "{STARTING}");
    let params = json!({
        "manifest": MANIFEST,
        "lifetime": "connection",
        "model": model.params(),
    });
    let session: Session =
        call(c, method::SESSIONS_CREATE, params).map_err(|e| failed(&e, &mut *o.err))?;
    say_context(&session, CONTEXT, o);
    Ok(session)
}

/// What was shown of a reply.
#[derive(Debug, Default)]
struct Shown {
    /// Some of it failed the clean-check.
    dirty: bool,
    /// It held some text.
    any: bool,
}

/// Why a reply is not whole on standard output.
#[derive(Debug)]
enum NotWhole {
    /// The call failed, or the reply was cut.
    Call(Error),
    /// Standard output takes no more of it.
    Unwritten(io::Error),
}

impl From<Error> for NotWhole {
    fn from(e: Error) -> Self {
        Self::Call(e)
    }
}

/// Asks session `id` the prompt and draws its text until the call's reply, or until standard
/// output takes no more: nobody has the rest then, so the model is not left to write it.
fn reply(
    c: &mut Client,
    id: &str,
    prompt: &str,
    rows: &mut Rows<'_, '_>,
    shown: &mut Shown,
) -> Result<Chatted, NotWhole> {
    let sent = c.send(method::SESSIONS_CHAT, json!({"id": id, "prompt": prompt}))?;
    loop {
        match c.recv()? {
            Decoded::Note(n) => {
                let checked = clean::text(&piece(&n, id)?);
                shown.dirty |= !checked.clean;
                shown.any |= !checked.text.is_empty();
                rows.text(&checked.text).map_err(NotWhole::Unwritten)?;
            }
            Decoded::Reply { id: got, result } if got == json!(sent) => {
                return serde_json::from_value(result?).map_err(|_| Error::Unexpected.into());
            }
            Decoded::Reply { .. } => return Err(Error::Unexpected.into()),
        }
    }
}

/// The text of the `session.reply` `note` of session `id`.
fn piece(note: &Value, id: &str) -> Result<String, Error> {
    let named = note.get("method") == Some(&json!(notification::SESSION_REPLY));
    note.get("params")
        .filter(|_| named)
        .and_then(|p| serde_json::from_value::<ReplyText>(p.clone()).ok())
        .filter(|p| p.id == id)
        .map(|p| p.text)
        .ok_or(Error::Unexpected)
}

/// Says how the reply ended when that is not plain from its text; `Err` with the exit code of one
/// that is not whole. Its session is left to the connection's end then: it may be gone already.
fn ended(end: Result<Chatted, NotWhole>, shown: &Shown, o: &mut Out<'_>) -> Result<(), u8> {
    let chatted = end.map_err(|e| {
        let code = match e {
            NotWhole::Call(e) => failed(&e, &mut *o.err),
            NotWhole::Unwritten(e) => {
                let _ = writeln!(o.err, "sally: the reply could not be written out: {e}");
                EXIT_FAILED
            }
        };
        if shown.any {
            let _ = writeln!(o.err, "sally: the reply is not whole");
        }
        code
    })?;
    if !shown.any {
        let _ = writeln!(o.err, "sally: the reply held no text");
    }
    let only_thought = !shown.any && chatted.reasoning_bytes.is_some_and(|n| n > 0);
    let why = match chatted.finish {
        Finish::Stop if only_thought => "the model gave only its thinking, which is not shown",
        Finish::Stop => return Ok(()),
        Finish::Length if only_thought => {
            "the model used its token limit for thinking, which is not shown"
        }
        Finish::Length => "the reply ended at the limit on its tokens",
        Finish::ToolCalls => "the model asked for a tool; its call is not shown and nothing ran",
    };
    let _ = writeln!(o.err, "sally: {why}");
    Ok(())
}

/// Stops session `id`: the exit code of a chat whose reply was whole.
fn stop(c: &mut Client, id: &str, o: &mut Out<'_>) -> u8 {
    match call::<Stopped>(c, method::SESSIONS_STOP, json!({ "id": id })) {
        Ok(_) => EXIT_OK,
        Err(e) => failed(&e, o.err),
    }
}

#[cfg(test)]
#[path = "chat_tests.rs"]
mod tests;
