//! `sally chat --model <name> "<prompt>"`: one prompt to a model of the library, its reply shown
//! as it comes.
//!
//! 1. The model is looked up by the name `sally models list` shows, or by its SHA-256. A name that
//!    is not exactly one model's is refused; so is any name while the list is cut, since what it
//!    leaves out may bear it too.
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

use std::io;

use sally_core::model::hash::Digest;
use sally_proto::{
    Chatted, Finish, Inspection, MAX_PROMPT_BYTES, Models, ReplyText, Session, Stopped, is_prompt,
    method, notification,
};
use serde_json::{Value, json};

use crate::approve::{MIN_COLUMNS, Size, Tty};
use crate::client::{Client, Decoded, Error};
use crate::commands::{Out, call, failed};
use crate::local::Files;
use crate::marked::{Rows, rows_of};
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

/// The model a chat is asked of, as the user is shown it and as the create names it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Chosen {
    /// The name its file was imported or pulled as.
    name: String,
    /// The file's SHA-256.
    digest: String,
    /// The SHA-256 of its chat templates.
    templates: String,
}

impl Chosen {
    /// The lines that name it above a launch's question. Its name is whatever its file was called:
    /// it stands quoted on marked rows of its own ([`rows_of`]), so spaces in it cannot push a
    /// part of it onto a row that reads as the line of a digest. It comes escaped, `"` left as it
    /// is.
    fn lines(&self) -> Vec<String> {
        let name = format!("\"{}\"", self.name.replace('"', "\\x22"));
        let mut lines = vec!["Chats with the model".to_owned()];
        lines.extend(rows_of(&name));
        lines.push(format!("  its SHA-256 is {}", self.digest));
        lines.push(format!(
            "  the SHA-256 of its chat templates is {}",
            self.templates
        ));
        lines
    }
}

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
    pub size: Option<&'s mut dyn FnMut() -> Size>,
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
        "sally: a prompt is 1 to {MAX_PROMPT_BYTES} bytes of text with no NUL"
    );
    Err(EXIT_FAILED)
}

/// Whether a terminal of `size` holds marked rows, those of the model's name above the question or
/// those of the reply: one narrower than a question may be asked on is refused, as it would break
/// them itself, and what it put on the next row had no mark. One whose size is not known is taken
/// for the narrowest that is allowed.
fn check_width(size: Size, o: &mut Out<'_>) -> Result<(), u8> {
    let columns = usize::from(size.columns);
    if columns == 0 || columns >= MIN_COLUMNS {
        return Ok(());
    }
    let _ = writeln!(
        o.err,
        "sally: the terminal is narrower than {MIN_COLUMNS} columns; not started"
    );
    Err(EXIT_REFUSED)
}

/// `sally chat`, over `c`: the exit code.
pub fn chat(c: &mut Client, ask: Ask<'_, '_, '_>, o: &mut Out<'_>) -> u8 {
    chatted(c, ask, o).unwrap_or_else(|code| code)
}

/// [`chat`]; `Err` with the exit code of one that got no reply, its reason printed.
fn chatted(c: &mut Client, mut ask: Ask<'_, '_, '_>, o: &mut Out<'_>) -> Result<u8, u8> {
    check_prompt(ask.prompt, o)?;
    check_width((ask.terminal.size)(), o)?;
    if let Some(size) = ask.size.as_deref_mut() {
        check_width(size(), o)?;
    }
    let model = choose(c, ask.model, o)?;
    consent::own_launch(MANIFEST, &model.lines(), ask.files, ask.terminal, o.err)?;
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

/// The one model that `asked` names.
fn choose(c: &mut Client, asked: &str, o: &mut Out<'_>) -> Result<Chosen, u8> {
    let digest = if Digest::parse(asked).is_ok() {
        asked.to_owned()
    } else {
        named(c, asked, o)?
    };
    let params = json!({ "digest": digest });
    let i: Inspection =
        call(c, method::MODELS_INSPECT, params).map_err(|e| failed(&e, &mut *o.err))?;
    Ok(Chosen {
        name: i.model.source_name,
        digest: i.model.digest,
        templates: i.templates_sha256,
    })
}

/// The digest of the one model listed as `name`. A cut list decides nothing.
fn named(c: &mut Client, name: &str, o: &mut Out<'_>) -> Result<String, u8> {
    let all: Models =
        call(c, method::MODELS_LIST, json!({})).map_err(|e| failed(&e, &mut *o.err))?;
    let shown = clean::line(name).text;
    let same: Vec<&str> = all
        .models
        .iter()
        .filter(|m| m.source_name == name)
        .map(|m| m.digest.as_str())
        .collect();
    let why = match (all.complete, &same[..]) {
        (true, [one]) => return Ok((*one).to_owned()),
        (true, []) => format!("no model is listed as {shown} (see `sally models list`)"),
        (true, _) => format!("more than one model is listed as {shown}; name one by its SHA-256:"),
        (false, _) => format!(
            "the library's list is too long to be sent whole, so which models are listed as \
             {shown} is not known; name the model by its SHA-256"
        ),
    };
    let _ = writeln!(o.err, "sally: {why}");
    for digest in &same {
        let _ = writeln!(o.err, "  {}", clean::line(digest).text);
    }
    Err(EXIT_REFUSED)
}

/// Starts the chat's session with `model`.
fn start(c: &mut Client, model: &Chosen, o: &mut Out<'_>) -> Result<Session, u8> {
    let _ = writeln!(
        o.err,
        "sally: starting the model; this may take minutes. Ctrl-C ends it."
    );
    let params = json!({
        "manifest": MANIFEST,
        "lifetime": "connection",
        "model": {"kind": "library", "digest": model.digest, "templates": model.templates},
    });
    let session: Session =
        call(c, method::SESSIONS_CREATE, params).map_err(|e| failed(&e, &mut *o.err))?;
    if let Some(context) = session.model.context.filter(|n| *n < CONTEXT) {
        let _ = writeln!(
            o.err,
            "sally: the context is {context} tokens, all this model was trained for, not the \
             manifest's {CONTEXT}"
        );
    }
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
