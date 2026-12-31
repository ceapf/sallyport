//! The launch gate of `sally session start`, `sally sandbox run` and `sally run` (SI-5): a launch
//! sends the text it read once, from a place it checked first, after showing what that text grants.
//!
//! 1. A malformed `--accept-manifest` value fails (2) before anything is read.
//! 2. The manifest's place is inspected (`ManifestPlace`) and the file it resolves to is read
//!    once. That text is validated here as `sally manifest validate` does it; a rejected
//!    manifest prints every diagnostic (1). `sallyd` validates the same text again.
//! 3. A manifest kept inside one of its own `rw` or `brokered` mounts is refused (1).
//! 4. The block (the summary, each warning, each acknowledged risk, then the recap line just
//!    above the question) is shown on the terminal the answer is read from when a question
//!    follows, and on stderr otherwise. A block line that fails the clean-check, or holds an
//!    escape of a control, a direction control or a byte that is not UTF-8, or an escape no
//!    escaper writes (RT-MAN-05), refuses the launch (1), naming the first such line, escaped,
//!    and why.
//!    Warnings and acknowledged risks decide only which lines follow the summary. On a terminal a
//!    line that is longer than a row is broken here, and its later rows are marked, so no text of
//!    the manifest begins a row that is not ([`crate::marked`]).
//! 5. Every launch needs consent. A given `--accept-manifest` is the consent, on a terminal too:
//!    it must name the SHA-256 of the text read (1 otherwise, never a question instead), and
//!    every mount host must be written as the folder it resolved to (1 otherwise): the hash
//!    names the text, not the folders. No launch output prints the hash of what was read.
//! 6. With no flag, on a terminal (stdin is one and `/dev/tty` opens) the consent is exactly
//!    `yes` typed after the question. Block and question are drawn with echo and the signal keys
//!    off, and typed-ahead input is discarded (if one of these fails, nothing is read: 1). A
//!    terminal that is narrower than the marked rows need is not asked on (1), and shows no block;
//!    one that does not take the block and the question whole is not read from (1). Off a terminal,
//!    a launch with no flag is refused (1).
//!
//! `sally run` ([`crate::agent`]) starts a model of the library too. Between steps 3 and 4 it asks
//! `sallyd` which model that is; the block names it, and the consent covers it: a given
//! `--accept-manifest` must be [`accept_value`], over the text and the model's two digests, and the
//! text's own SHA-256 is refused.
//!
//! `sally chat` starts a session too, from a manifest of its own ([`own_launch`]): steps 4 and 6,
//! with the model it names among the lines, and only ever on a terminal.
//!
//! TODO(#255): the summary shown comes from this validation, under the CLI's own host facts;
//! `sallyd` launches from its own.

use std::io::{BufRead, Read, Write};
use std::path::Path;

use sally_core::manifest::{HostEnv, ManifestPlace, Validated, recap, summary};
use sally_core::model::hash::{Digest, Hasher};
use sally_core::text;

use crate::approve::Tty;
use crate::commands::read_manifest;
use crate::local::{Files, validated_text};
use crate::marked::{Sink, check_width, own, own_lines, tell};
use crate::{EXIT_FAILED, EXIT_REFUSED, clean};

/// The question asked on a terminal.
pub const QUESTION: &str = "Start a session with this manifest? Type yes to start: ";

/// The command whose last line accepts a launch of a manifest's text.
const REVIEW: &str = "`sally manifest summary`";

/// The command whose last line accepts a launch with a model of the library.
pub(crate) const REVIEW_WITH_MODEL: &str = "`sally manifest summary --model`";

/// The longest answer read, in bytes; a longer line refuses.
pub const MAX_ANSWER: u64 = 64;

/// What a launch was given besides the manifest's name.
pub struct Gate<'a, 't> {
    /// The secrets store whose names the validation reads, and `config.toml`.
    pub files: Files<'a>,
    /// `--accept-manifest`, as typed.
    pub accept: Option<&'a str>,
    /// The terminal, when stdin is one and `/dev/tty` opened.
    pub terminal: Option<&'a mut Tty<'t>>,
}

/// The text to send for the manifest named `manifest`, once every check passed; otherwise the
/// exit code, with its reason already on `err`.
///
/// # Errors
/// The exit code: 2 for a malformed flag or a manifest that cannot be read or inspected, 1 for
/// a refusal.
pub fn launch_text(manifest: &Path, g: Gate<'_, '_>, err: &mut dyn Sink) -> Result<String, u8> {
    let accept = parse_accept(g.accept, REVIEW, err)?;
    let read = read_checked(manifest, g.files, err)?;
    consent(&read, &[], &Covers::Text, accept.as_ref(), g.terminal, err)?;
    Ok(read.text)
}

/// A manifest file as a launch read and checked it.
pub(crate) struct Checked {
    /// Its text, the one to send.
    pub(crate) text: String,
    /// What the text says, valid here.
    pub(crate) valid: Validated,
    /// The host facts it was validated under.
    env: HostEnv,
}

/// What the consent to a launch covers, and so what its `--accept-manifest` names.
pub(crate) enum Covers<'a> {
    /// The manifest's text: the value is its SHA-256.
    Text,
    /// The manifest's text and a model of the library: the value is [`accept_value`].
    Model {
        /// The model's SHA-256.
        model: &'a Digest,
        /// The SHA-256 of its chat templates.
        templates: &'a Digest,
    },
}

impl Covers<'_> {
    /// The value that accepts a launch of `text`.
    fn value(&self, text: &str) -> Digest {
        match self {
            Self::Text => digest(text),
            Self::Model { model, templates } => accept_value(text, model, templates),
        }
    }

    /// Why `given` does not accept a launch of `text`. No value of what was read is in it.
    fn mismatch(&self, given: &Digest, text: &str) -> &'static str {
        match self {
            Self::Text => {
                "the manifest is not the text --accept-manifest names (it changed, or the hash is \
                 another's); review it with `sally manifest summary`"
            }
            Self::Model { .. } if *given == digest(text) => {
                "--accept-manifest names this manifest's text and not the model; it needs the \
                 value `sally manifest summary --model` prints last"
            }
            Self::Model { .. } => {
                "the manifest, the model or its templates are not what --accept-manifest names (one \
                 changed, or the value is another's); review them with `sally manifest summary \
                 --model`"
            }
        }
    }

    /// What the value is called, and the command that prints it.
    const fn review(&self) -> (&'static str, &'static str) {
        match self {
            Self::Text => ("hash", REVIEW),
            Self::Model { .. } => ("value", REVIEW_WITH_MODEL),
        }
    }
}

/// What starts the bytes of [`accept_value`]. It has no colon, so those bytes are no manifest, and
/// no value of the one kind is ever one of the other.
const ACCEPT_TAG: &str = "sallyport run accept v1";

/// The value that accepts a launch of the manifest `text` with the model `model`, whose chat
/// templates' SHA-256 is `templates`: the SHA-256 of four lines, [`ACCEPT_TAG`] and the hex digits
/// of the text's SHA-256, of the model's and of the templates', each ended by a newline.
#[must_use]
pub fn accept_value(text: &str, model: &Digest, templates: &Digest) -> Digest {
    digest(&accept_bytes(text, model, templates))
}

/// The bytes that [`accept_value`] is the SHA-256 of.
fn accept_bytes(text: &str, model: &Digest, templates: &Digest) -> String {
    format!("{ACCEPT_TAG}\n{}\n{model}\n{templates}\n", digest(text))
}

/// Steps 4 to 6 for the manifest `read`: its block, with `besides` among the lines, and the
/// consent to it, which covers `what`; `accept` is the one given, `terminal` where to ask without
/// it.
///
/// # Errors
/// [`EXIT_REFUSED`], its reason on `err`.
pub(crate) fn consent(
    read: &Checked,
    besides: &[String],
    what: &Covers<'_>,
    accept: Option<&Digest>,
    terminal: Option<&mut Tty<'_>>,
    err: &mut dyn Sink,
) -> Result<(), u8> {
    let holds = "the manifest's summary holds text that cannot be shown";
    let lines = block_or_refusal(&read.valid, besides, holds, err)?;
    let matches = accept.map(|given| *given == what.value(&read.text));
    let verdict = decide(terminal.is_some(), matches);
    // The terminal is used only when a question follows: with no flag.
    if let (Verdict::Ask, Some(t)) = (verdict, terminal) {
        return ask(&lines, t, err);
    }
    let size = err.terminal();
    let _ = own_lines(err, size, &lines);
    match verdict {
        // TODO(#255): sallyd resolves the hosts again after this check, `~` follows this
        // process's HOME, a folder replaced at the same path is not seen here, and sallyd reads
        // its own config.toml at its start. HOME is taken as given: where its own path goes
        // through a link, every `~` host is refused here (write the realpath, or answer on a
        // terminal). The host facts are the ones the validation used, read before the block.
        Verdict::ByHash => {
            let hosts = read.valid.manifest.check_hosts_as_written(&read.env.home);
            hosts.map_err(|e| {
                tell(err, &format!("sally: {e}"));
                EXIT_REFUSED
            })
        }
        Verdict::Mismatch => {
            let why = accept.map_or("", |given| what.mismatch(given, &read.text));
            let _ = writeln!(err, "sally: {why}");
            Err(EXIT_REFUSED)
        }
        // Without a terminal nothing can be asked.
        Verdict::NeedsFlag | Verdict::Ask => {
            let (value, review) = what.review();
            let _ = writeln!(
                err,
                "sally: with no terminal to ask on, a launch needs --accept-manifest with the \
                 {value} {review} prints last; not started"
            );
            Err(EXIT_REFUSED)
        }
    }
}

/// The block of a launch of `v` with `besides` among its lines, or the refusal of one that holds
/// a line that cannot be shown, `holds` saying whose it is.
fn block_or_refusal(
    v: &Validated,
    besides: &[String],
    holds: &str,
    err: &mut dyn Sink,
) -> Result<Vec<String>, u8> {
    block_with(v, besides).map_err(|dirty| {
        let _ = own(err, &format!("sally: {holds}, first: {dirty}; not started"));
        EXIT_REFUSED
    })
}

/// Shows the block's `lines` on `terminal` with [`QUESTION`] below them, drawn as one
/// ([`Tty::draw`]), and takes the answer ([`answered_yes`]). A terminal that is too narrow for
/// marked rows would break them itself, just above the question: nothing is shown there, and the
/// launch is refused on `err`. So it is where the terminal could not be set for the drawing or put
/// back after it, or did not take all of it, and where input kept coming: nothing is read then.
fn ask(lines: &[String], terminal: &mut Tty<'_>, err: &mut dyn Write) -> Result<(), u8> {
    let size = (terminal.size)();
    check_width(size, err)?;
    let mut at = Drawn::Nothing;
    let drawn = terminal.draw(|out| {
        at = Drawn::Begun;
        own_lines(out, Some(size), lines)?;
        at = Drawn::Block;
        write!(out, "{QUESTION}")?;
        at = Drawn::Whole;
        Ok(())
    });
    let Err(e) = drawn else {
        return started(answered_yes(terminal), err);
    };
    let what = match at {
        Drawn::Nothing => "could not be set for the question",
        Drawn::Whole => {
            // In one write: what is still typed shows again by now, and would stand in it.
            let said = format!(
                "sally: the terminal could not be made ready for the answer: {e}; not started; \
                 what was typed or pasted may reach the shell\n"
            );
            let _ = err.write_all(said.as_bytes());
            return Err(EXIT_REFUSED);
        }
        Drawn::Begun => "did not take what the launch grants",
        Drawn::Block => return started(false, err),
    };
    let _ = writeln!(err, "sally: the terminal {what}: {e}; not started");
    Err(EXIT_REFUSED)
}

/// How much of a launch's question was drawn when a step of it failed.
enum Drawn {
    /// The terminal could not be set for it.
    Nothing,
    /// A part of the block at most.
    Begun,
    /// The block, without the whole question.
    Block,
    /// All of it: the input could not be discarded to its end, or the terminal not set back.
    Whole,
}

/// `yes`: whether the question was answered so; any other answer is a refusal, and says so.
fn started(yes: bool, err: &mut dyn Write) -> Result<(), u8> {
    if yes {
        return Ok(());
    }
    let _ = writeln!(err, "sally: not started");
    Err(EXIT_REFUSED)
}

/// The consent of a launch of `text`, a manifest of `sally`'s own that is in no file: the same
/// block, with `besides` among its lines, and the same question, on `terminal`. No value is taken
/// in its place: this launch has a typed `yes` as its only consent.
/// Each of `besides` is held to the check by itself, so a third party's text among them that is
/// broken into rows is broken between its escapes ([`crate::marked::rows_of`]).
///
/// # Errors
/// The exit code, its reason on `err`: 1 for any answer but `yes`, and with nothing asked for a line
/// that cannot be shown, a terminal that is too narrow and a block that it does not take whole; as
/// [`validated_text`] for a manifest this host refuses.
pub fn own_launch(
    text: &str,
    besides: &[String],
    files: Files<'_>,
    terminal: &mut Tty<'_>,
    err: &mut dyn Sink,
) -> Result<(), u8> {
    let (v, _) = validated_text(text, files, err)?;
    let holds = "this launch names what cannot be shown";
    let lines = block_or_refusal(&v, besides, holds, err)?;
    ask(&lines, terminal, err)
}

/// What a launch does once its block is shown ([`decide`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The right hash is the consent: send once each mount host is written as the folder it is
    /// (`check_hosts_as_written`), since the hash names the text, not the folders.
    ByHash,
    /// Ask on the terminal: only `yes` sends.
    Ask,
    /// Refuse: the flag names another text.
    Mismatch,
    /// Refuse: off a terminal, consent is the flag, and none was given.
    NeedsFlag,
}

/// The consent rule, pure; every launch needs consent, whatever its warnings. `on_terminal`:
/// whether the question can be asked; `matches`: whether a given `--accept-manifest` names the
/// text read (`None`: not given). A wrong hash refuses and the right one is the consent, on a
/// terminal too; with no hash, a terminal asks and anything else refuses.
#[must_use]
pub fn decide(on_terminal: bool, matches: Option<bool>) -> Verdict {
    match (on_terminal, matches) {
        (_, Some(false)) => Verdict::Mismatch,
        (_, Some(true)) => Verdict::ByHash,
        (true, None) => Verdict::Ask,
        (false, None) => Verdict::NeedsFlag,
    }
}

/// `--accept-manifest`, parsed; a malformed value is a fixed text (never echoed), which names
/// `review`, the command that prints the right one, and 2.
///
/// # Errors
/// [`EXIT_FAILED`].
pub(crate) fn parse_accept(
    accept: Option<&str>,
    review: &str,
    err: &mut dyn Write,
) -> Result<Option<Digest>, u8> {
    match accept.map(Digest::parse) {
        None => Ok(None),
        Some(Ok(d)) => Ok(Some(d)),
        Some(Err(_)) => {
            let _ = writeln!(
                err,
                "sally: --accept-manifest takes the 64 lowercase hex digits that {review} prints last"
            );
            Err(EXIT_FAILED)
        }
    }
}

/// The manifest's place inspected, its file read once, the text validated and its place
/// checked: the text and its verdict, or the exit code with its reason on `err`.
///
/// # Errors
/// The exit code: 2 for what cannot be read, 1 for a refusal.
pub(crate) fn read_checked(
    manifest: &Path,
    files: Files<'_>,
    err: &mut dyn Sink,
) -> Result<Checked, u8> {
    let place = ManifestPlace::inspect(manifest).map_err(|e| {
        tell(err, &format!("sally: {e}"));
        EXIT_FAILED
    })?;
    // TODO(#254): read by path after the inspection; one open by descriptor with a
    // regular-file check and an identity compare comes with the hop-by-hop resolution.
    let text = read_manifest(place.file()).map_err(|e| {
        tell(err, &format!("sally: {}: {e}", place.file().display()));
        EXIT_FAILED
    })?;
    let (valid, env) = validated_text(&text, files, err)?;
    if let Err(e) = valid.manifest.check_place(&place) {
        tell(err, &format!("sally: {e}"));
        return Err(EXIT_REFUSED);
    }
    Ok(Checked { text, valid, env })
}

/// The lines shown after the summary: each warning, then each acknowledged risk.
#[must_use]
pub fn besides_summary(v: &Validated) -> Vec<String> {
    let warned = v.warnings.iter().map(ToString::to_string);
    let acks = v
        .manifest
        .acknowledged_risks()
        .iter()
        .map(|r| format!("acknowledged: {r}"));
    warned.chain(acks).collect()
}

/// The lines shown before a launch of `v`: the summary's, then [`besides_summary`], then the
/// recap ([`recap`]: how many lines are above it and what the manifest grants, in numbers), the
/// last line, just above the question.
///
/// Manifest and host text reaches these lines escaped, so text outside ASCII (letters, marks,
/// symbols, private-use and unassigned code points, invisible characters) is shown escaped and
/// can be consented to. A launch still never shows a control (a tab or a newline included) or a
/// bidirectional embedding, override or isolate control, escaped or not (RT-MAN-05): each line
/// passes the clean-check, then [`text::refused_escape`].
///
/// # Errors
/// The first line that cannot be shown, escaped (printable ASCII), with the reason: not
/// printable ASCII, or the escape it holds of a refused character. Such a manifest starts
/// nothing, and `sally manifest summary` prints no hash for it.
pub fn block(v: &Validated) -> Result<Vec<String>, String> {
    block_with(v, &[])
}

/// [`block`] with the lines `more`, each held to the same check, above its last.
///
/// # Errors
/// As [`block`].
pub(crate) fn block_with(v: &Validated, more: &[String]) -> Result<Vec<String>, String> {
    let s = summary(&v.manifest);
    let mut lines: Vec<String> = s
        .lines()
        .map(ToOwned::to_owned)
        .chain(besides_summary(v))
        .chain(more.iter().cloned())
        .collect();
    lines.push(recap(&v.manifest, lines.len()));
    lines.iter().map(|l| shown(l)).collect()
}

/// `line` as a launch shows it, or why it cannot be shown.
fn shown(line: &str) -> Result<String, String> {
    let c = clean::line(line);
    if !c.clean {
        return Err(format!("{} (not printable ASCII)", c.text));
    }
    match text::refused_escape(&c.text) {
        None => Ok(c.text),
        Some(escape) => Err(format!(
            "{} (it holds {escape}: a control, a direction control, a byte that is not UTF-8 or \
             an escape no escaper writes, which a launch never shows)",
            c.text
        )),
    }
}

/// The SHA-256 of `text`, as `--accept-manifest` names it.
#[must_use]
pub fn digest(text: &str) -> Digest {
    let mut h = Hasher::default();
    h.update(text.as_bytes());
    h.finish()
}

/// Reads the answer to [`QUESTION`], which stands on `t`: `true` only for a line that is exactly
/// `yes` after trimming. The end of input, a failed read and a line over [`MAX_ANSWER`] bytes are
/// `false`. After any answer but `yes`, what has arrived of the input is discarded, so a refused paste
/// does not reach the shell after `sally` exits, but for what is still on its way of a long one.
fn answered_yes(t: &mut Tty<'_>) -> bool {
    let mut line = Vec::new();
    let read = (&mut *t.input)
        .take(MAX_ANSWER.saturating_add(1))
        .read_until(b'\n', &mut line);
    let yes = match read {
        Ok(_) if line.ends_with(b"\n") => String::from_utf8(line).is_ok_and(|s| s.trim() == "yes"),
        _ => false,
    };
    if !yes {
        let _ = (t.flush)();
    }
    yes
}

#[cfg(test)]
#[path = "consent_tests.rs"]
mod tests;
