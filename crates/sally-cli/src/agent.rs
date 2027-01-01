//! `sally run --manifest <file> "<task>"`: gives a task to a harness with a model of the library, in
//! a session of its own; and `sally manifest summary --model`, which prints the value that accepts
//! such a run.
//!
//! 1. The flag and the task, typed or in a file ([`crate::given`]), are looked at, then the
//!    manifest is read and checked as every launch does it ([`crate::consent`]). Only then is
//!    `sallyd` asked for the model, by `--model` or by the manifest's own `model.ref` (`pick.rs`).
//! 2. The launch asks for consent as every launch does. The model's name, its digest and the digest
//!    of its chat templates are among the lines, and so is where this session's approvals are
//!    answered and, for a run that is recorded, the start of the SHA-256 of the key that its
//!    recording is locked for. A given `--accept-manifest` covers the manifest's text and both
//!    digests ([`crate::consent::accept_value`]), and not that key.
//! 3. The session is started with those two digests and with the task, bound to this connection:
//!    Ctrl-C ends `sally`, and with its connection the session.
//! 4. What the harness prints is shown as it comes, marked on a terminal as far as
//!    [`crate::streams`] says, until `session.ended`. Then come `sally`'s own lines on standard
//!    error, the first of which says how the harness ended, and the staged changes. Off a terminal
//!    nothing is marked: the exit status and `sally session changes` are what to trust.
//!
//! A reader that takes nothing (a paused pager) can end the run: once the output has backed up to
//! `sallyd`, a write of its that blocks for 10 s drops the connection and stops the session bound to
//! it. A pause is no way to stop a run.
//!
//! Nothing here asks for a decision and nothing is read from standard input once the session is
//! asked for: this connection never watches the approvals, and a notification of one ends the run
//! as out of turn. They are answered in another terminal, with `sally approve`.
//!
//! The exit code is 0 only when the harness reported that it is done, its session ended for that
//! and is gone, and its output and the list of changes were shown whole. It does not say that the
//! task was done well: `done` is the sandbox's own word. A run that ended in any other way is 1,
//! as a refusal is; a call that failed, output that could not be written and a connection that
//! ended with no `session.ended` are 2; text that was not clean is 1 whatever else happened.

use std::io::Write as _;
use std::path::Path;

use sally_core::model::hash::Digest;
use sally_proto::{
    Changes, MAX_TASK_BYTES, RecordingParams, Session, SessionEnded, Source, Stream, is_task,
    method, notification,
};
use serde_json::{Map, Value, json};

use crate::approve::Tty;
use crate::client::{Client, Decoded, Error};
use crate::commands::{Out, Printer, call, change_line, failed};
use crate::consent::{
    Covers, REVIEW_WITH_MODEL, accept_value, block_with, consent, parse_accept, read_checked,
};
use crate::given::Given;
use crate::local::{Files, review, unshowable, validated};
use crate::marked::check_width;
use crate::pick::{Chosen, STARTING, asked_for, choose, say_context};
use crate::recording::keys::PublicKey;
use crate::recording::session::{FindProgram, Locks, key_for, key_line, locks_for};
use crate::streams::{NOT_CLEAN, OwnLines, Shown, Sizes, Streams};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED, clean};

/// The harness's reason of an end that it reported as a finished task.
const DONE: &str = "done";

/// The session's reason of an end that its harness's own end was.
const HARNESS_EXIT: &str = "harness-exit";

/// The line of a run's block that says where its approvals are answered.
const APPROVALS: &str = "Approvals for this session are answered in another terminal, with `sally \
                         approve`; while none runs, each is denied at once.";

/// What a run was asked for, and where it may ask back.
pub struct Ask<'a, 't, 's> {
    /// `--manifest`.
    pub manifest: &'a Path,
    /// `--model`, as typed.
    pub model: Option<&'a str>,
    /// `--accept-manifest`, as typed.
    pub accept: Option<&'a str>,
    /// The task.
    pub task: Given<'a>,
    /// What the validation of the manifest reads.
    pub files: Files<'a>,
    /// What finds `sally-keys`, for a manifest that asks for a recording.
    pub keys: FindProgram<'a>,
    /// The terminal the question is asked on, when stdin is one and `/dev/tty` opened.
    pub terminal: Option<&'a mut Tty<'t>>,
    /// The sizes of `sally`'s two streams.
    pub sizes: Sizes<'s>,
}

/// `sally run`, over the connection that `connect` makes: the exit code.
pub fn run(
    connect: impl FnOnce() -> Result<Client, Error>,
    ask: Ask<'_, '_, '_>,
    o: &mut Out<'_>,
) -> u8 {
    launched(connect, ask, o).unwrap_or_else(|code| code)
}

/// [`run`]; `Err` with the exit code of one that started nothing, its reason printed.
fn launched(
    connect: impl FnOnce() -> Result<Client, Error>,
    mut ask: Ask<'_, '_, '_>,
    o: &mut Out<'_>,
) -> Result<u8, u8> {
    let accept = parse_accept(ask.accept, REVIEW_WITH_MODEL, o.err)?;
    // A file that holds no text gives an empty one, which is no task.
    let task = ask.task.text(MAX_TASK_BYTES, o.err)?.unwrap_or_default();
    check_task(&task, o)?;
    check_widths(&mut ask, accept.is_none(), o)?;
    let read = read_checked(ask.manifest, ask.files, o.err)?;
    let wanted = &read.valid.manifest.manifest().model;
    let asked = asked_for(&wanted.reference, ask.model)
        .map_err(|why| refused(&format!("{why}; not started"), o))?;
    // Before the question: a run that cannot be recorded is not asked about.
    let locks = locks_for(read.valid.manifest.manifest(), ask.files.config, ask.keys)
        .map_err(|why| not_recorded(&why, o))?;
    let mut c = connect().map_err(|e| failed(&e, &mut *o.err))?;
    let model = choose(&mut c, &asked, o)?;
    let covers = Covers::Model {
        model: &model.digest,
        templates: &model.templates,
    };
    consent(
        &read,
        &besides(&model, locks.as_ref().map(|l| &l.public)),
        &covers,
        accept.as_ref(),
        ask.terminal,
        o.err,
    )?;
    let recording = locks.as_ref().map(Locks::member).transpose();
    let recording = recording.map_err(|why| not_recorded(&why, o))?;
    let session = start(&mut c, &read.text, &model, &task, recording, o)?;
    say_context(&session, wanted.context, o);
    Ok(follow(&mut c, &session.id, ask.sizes, o))
}

/// Says `why` on `o`: the exit code of a refusal.
fn refused(why: &str, o: &mut Out<'_>) -> u8 {
    let _ = writeln!(o.err, "sally: {why}");
    EXIT_REFUSED
}

/// Says `why` the run cannot be recorded on `o`: the exit code of a run that failed.
fn not_recorded(why: &str, o: &mut Out<'_>) -> u8 {
    let _ = writeln!(o.err, "sally: {}; not started", clean::line(why).text);
    EXIT_FAILED
}

/// Whether `task` is one that `sallyd` gives a harness; if not, says so on `o`, with the exit code.
fn check_task(task: &str, o: &mut Out<'_>) -> Result<(), u8> {
    if is_task(task) {
        return Ok(());
    }
    let _ = writeln!(
        o.err,
        "sally: a task is 1 to {MAX_TASK_BYTES} bytes of UTF-8 text, not blank and with no NUL"
    );
    Err(EXIT_FAILED)
}

/// Whether every terminal the run draws on holds marked rows, and the one it asks on when it
/// `asks` ([`check_width`]).
fn check_widths(ask: &mut Ask<'_, '_, '_>, asks: bool, o: &mut Out<'_>) -> Result<(), u8> {
    if let Some(terminal) = ask.terminal.as_mut().filter(|_| asks) {
        check_width((terminal.size)(), o.err)?;
    }
    ask.sizes.check(o.err)
}

/// The lines of a run's block that its manifest does not give; `key` is what its recording is
/// locked for, if it is recorded.
fn besides(model: &Chosen, key: Option<&PublicKey>) -> Vec<String> {
    let mut lines = model.lines("Runs with the model");
    lines.extend(key.map(key_line));
    lines.push(APPROVALS.to_owned());
    lines
}

/// Starts the session of the manifest `text` with `model`, and its harness with `task`; with what
/// its `recording` needs, if it is recorded.
fn start(
    c: &mut Client,
    text: &str,
    model: &Chosen,
    task: &str,
    recording: Option<RecordingParams>,
    o: &mut Out<'_>,
) -> Result<Session, u8> {
    let _ = writeln!(o.err, "{STARTING}");
    let mut params = json!({
        "manifest": text,
        "lifetime": "connection",
        "model": model.params(),
        "harness": { "task": task },
    });
    if let Some(r) = recording {
        // Moved, not copied: the request wipes each text of its parameters.
        params["recording"] = Value::Object(Map::from_iter([
            ("key".to_owned(), Value::String(r.key)),
            ("locked".to_owned(), Value::String(r.locked)),
            (
                "public_key_sha256".to_owned(),
                Value::String(r.public_key_sha256),
            ),
        ]));
    }
    call(c, method::SESSIONS_CREATE, params).map_err(|e| failed(&e, &mut *o.err))
}

/// Shows what the harness of session `id` prints until the session's end, then how it ended and
/// what it staged: the exit code.
fn follow(c: &mut Client, id: &str, sizes: Sizes<'_>, o: &mut Out<'_>) -> u8 {
    let mut streams = Streams::on(o, sizes);
    let end = relay(c, id, &mut streams);
    let shown = streams.end();
    let mut code = told(&end, id, &shown, o);
    let mut dirty = shown.dirty;
    if end.is_ok() {
        let listed = staged(c, id, sizes, o);
        code = code.max(listed.code);
        dirty |= listed.dirty;
    }
    if dirty {
        let _ = writeln!(o.err, "{NOT_CLEAN}");
        return EXIT_REFUSED;
    }
    code
}

/// Why a run has no `session.ended`.
#[derive(Debug)]
enum Broken {
    /// The connection failed, or something came out of turn.
    Call(Error),
    /// `sally`'s own output takes no more: nobody has the rest, so it is not waited for.
    Unwritten,
}

/// Draws what the harness of session `id` prints until the session has ended.
fn relay(c: &mut Client, id: &str, streams: &mut Streams<'_, '_>) -> Result<SessionEnded, Broken> {
    loop {
        let note = match c.recv().map_err(Broken::Call)? {
            Decoded::Note(note) => note,
            Decoded::Reply { .. } => return Err(Broken::Call(Error::Unexpected)),
        };
        if note.get("method") == Some(&json!(notification::SESSION_ENDED)) {
            return ended(&note, id).map_err(Broken::Call);
        }
        streams
            .output(&note, id, Source::Harness)
            .map_err(Broken::Call)?;
        if !streams.is_whole() {
            return Err(Broken::Unwritten);
        }
    }
}

/// The `session.ended` `note` of session `id`.
fn ended(note: &Value, id: &str) -> Result<SessionEnded, Error> {
    note.get("params")
        .and_then(|p| serde_json::from_value::<SessionEnded>(p.clone()).ok())
        .filter(|end| end.id == id)
        .ok_or(Error::Unexpected)
}

/// Says on `o` how the run of session `id` ended, after what was `shown` of its output: the exit
/// code that this alone gives.
fn told(end: &Result<SessionEnded, Broken>, id: &str, shown: &Shown, o: &mut Out<'_>) -> u8 {
    let mut own = OwnLines::after(shown, &mut *o.err);
    let mut code = match end {
        Ok(end) => {
            for line in closing(end) {
                let _ = writeln!(own, "sally: {line}");
            }
            verdict(end)
        }
        Err(broken) => {
            let code = match broken {
                Broken::Call(e) => failed(e, &mut own),
                Broken::Unwritten => EXIT_FAILED,
            };
            let id = clean::line(id).text;
            let _ = writeln!(
                own,
                "sally: the run did not finish; what session {id} changed may be partial (see \
                 `sally session changes {id}`)"
            );
            code
        }
    };
    if let Some(e) = &shown.unwritten {
        let _ = writeln!(own, "sally: the output could not be written out: {e}");
        code = EXIT_FAILED;
    }
    code
}

/// What `sally` says of a run that ended as `end` says, the line on the harness first. The
/// harness's own word is told as such.
fn closing(end: &SessionEnded) -> Vec<String> {
    let [id, harness, reason] =
        [&end.id, &end.harness, &end.reason].map(|word| clean::line(word).text);
    let why = if reason == HARNESS_EXIT {
        String::new()
    } else {
        format!(", and the session ended for another reason: {reason}")
    };
    let mut lines = vec![if harness == DONE {
        format!("the harness reported that it is done{why} (session {id})")
    } else {
        format!(
            "the run did not finish and its changes may be partial: the harness's end was \
             {harness}{why} (session {id})"
        )
    }];
    if end.output_cut {
        lines.push("not all of the harness's output was read".to_owned());
    }
    if !end.closed {
        lines.push(
            "sallyd is still ending the session, so the list of its changes may be partial"
                .to_owned(),
        );
    }
    lines
}

/// The exit code of a run that ended as `end` says.
fn verdict(end: &SessionEnded) -> u8 {
    let finished = end.harness == DONE && end.reason == HARNESS_EXIT;
    if finished && end.closed && !end.output_cut {
        EXIT_OK
    } else {
        EXIT_REFUSED
    }
}

/// What became of the list of staged changes.
struct Listed {
    /// [`EXIT_OK`] for a whole list that was written out.
    code: u8,
    /// A path failed the clean-check.
    dirty: bool,
}

/// Lists on standard error what session `id` staged. A path is text that the sandbox chose: on a
/// terminal it is drawn on marked rows, as the output is.
fn staged(c: &mut Client, id: &str, sizes: Sizes<'_>, o: &mut Out<'_>) -> Listed {
    let listed = call::<Changes>(c, method::SESSIONS_CHANGES, json!({ "id": id }));
    let all = match listed.and_then(|all| nothing_else(c).map(|()| all)) {
        Ok(all) => all,
        Err(e) => {
            let code = failed(&e, o.err);
            let id = clean::line(id).text;
            let _ = writeln!(
                o.err,
                "sally: the list of staged changes is missing here; see `sally session changes {id}`"
            );
            return Listed { code, dirty: false };
        }
    };
    // A folder mounted `rw` or `brokered` has its changes already, and none of them is listed here.
    let head = if all.complete && all.changes.is_empty() {
        "no staged changes"
    } else {
        "staged changes:"
    };
    let headed = writeln!(o.err, "sally: {head}");
    let mut streams = Streams::on(o, sizes);
    for change in &all.changes {
        streams.line(Stream::Stderr, &change_line(change));
    }
    let shown = streams.end();
    let mut code = EXIT_OK;
    if !all.complete {
        let rest = all.total.saturating_sub(all.changes.len());
        code = refused(&format!("{rest} staged changes not shown"), o);
    }
    if headed.is_err() || shown.unwritten.is_some() {
        code = EXIT_FAILED;
    }
    Listed {
        code,
        dirty: shown.dirty,
    }
}

/// Whether `sallyd` sent nothing beside its last reply: a frame that came before it and was held is
/// one that nobody has seen, and out of turn as in the run itself. So is one that is there already
/// after the reply; it is not waited for.
fn nothing_else(c: &mut Client) -> Result<(), Error> {
    match c.try_note() {
        Ok(None) | Err(Error::Closed) => Ok(()),
        Ok(Some(_)) => Err(Error::Unexpected),
        Err(e) => Err(e),
    }
}

/// `sally manifest summary <file> --model <name|sha256>`: the manifest's summary, as without the
/// flag, then the lines that a run with that model adds to its block, then, last, `accept <hex>`:
/// what `sally run`'s `--accept-manifest` takes. A block with a line that cannot be shown has no
/// value, and neither has a manifest that asks for a recording while no key for one is configured,
/// nor a review that was not taken whole where it was written ([`Printer::value`]).
pub fn summary(
    connect: impl FnOnce() -> Result<Client, Error>,
    path: &Path,
    model: &str,
    files: Files<'_>,
    o: &mut Out<'_>,
) -> u8 {
    summarized(connect, path, model, files, o).unwrap_or_else(|code| code)
}

/// [`summary`]; `Err` with the exit code of one that shows nothing, its reason printed.
fn summarized(
    connect: impl FnOnce() -> Result<Client, Error>,
    path: &Path,
    model: &str,
    files: Files<'_>,
    o: &mut Out<'_>,
) -> Result<u8, u8> {
    let (text, valid, env) = validated(path, files, o)?;
    let reference = &valid.manifest.manifest().model.reference;
    let asked = asked_for(reference, Some(model)).map_err(|why| refused(why, o))?;
    // As for the run: one with no key for its recording has no value that accepts it.
    let key = key_for(valid.manifest.manifest(), files.config).map_err(|why| {
        let _ = writeln!(o.err, "sally: {}", clean::line(&why).text);
        EXIT_FAILED
    })?;
    let mut c = connect().map_err(|e| failed(&e, &mut *o.err))?;
    let model = choose(&mut c, &asked, o)?;
    let reviewed = review(&valid, &env, o.err);
    let more = besides(&model, key.as_ref());
    let block = block_with(&valid, &more);
    let mut p = Printer::new(o);
    p.own_text(&sally_core::manifest::summary(&valid.manifest));
    for line in &more {
        p.own(&[line]);
    }
    if let Err(dirty) = block {
        return Ok(unshowable(p.o.err, &dirty));
    }
    let value: Digest = accept_value(&text, &model.digest, &model.templates);
    let accept = ["accept ", value.as_hex()];
    let mut lines: Vec<&[&str]> = vec![&[
        "The value below accepts this text, this model and its templates. ",
        "It does not cover the task.",
    ]];
    if key.is_some() {
        lines.push(&["It does not cover the key for the recording."]);
    }
    lines.push(&accept);
    Ok(p.value(&reviewed, &lines))
}

#[cfg(test)]
#[path = "agent_tests.rs"]
mod tests;
