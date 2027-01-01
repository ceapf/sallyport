//! The commands besides `approve`: one call each, its result printed after the clean-check.
//! Each returns the process's exit code ([`EXIT_OK`](crate::EXIT_OK) and the others).

use std::io::{self, Read as _};
use std::path::Path;

use sally_core::manifest::MAX_MANIFEST_BYTES;
use sally_proto::{
    Change, ChangeKind, Changes, ErrorData, MAX_SCRIPT_BYTES, ModelKind, Prompts, Session,
    SessionState, Sessions, Stopped, method,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::approve::Size;
use crate::clean;
use crate::client::{Client, Error};
use crate::marked::{self, Sink};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_REFUSED};

/// Where a command prints: results to `out`, everything else to `err`.
pub struct Out<'a> {
    /// Standard output.
    pub out: &'a mut dyn Sink,
    /// Standard error.
    pub err: &'a mut dyn Sink,
}

/// Collects what a command printed and whether all of it passed the clean-check.
pub(crate) struct Printer<'a, 'b> {
    pub(crate) o: &'a mut Out<'b>,
    dirty: bool,
    /// Some of what [`Self::own`] and [`Self::own_text`] printed was not taken.
    lost: bool,
}

impl<'a, 'b> Printer<'a, 'b> {
    pub(crate) fn new(o: &'a mut Out<'b>) -> Self {
        Self {
            o,
            dirty: false,
            lost: false,
        }
    }

    /// `parts` put together, each checked by itself.
    fn checked(&mut self, parts: &[&str]) -> String {
        let mut s = String::new();
        for p in parts {
            let c = clean::line(p);
            self.dirty |= !c.clean;
            s.push_str(&c.text);
        }
        s
    }

    /// One line built from `parts`, each checked.
    pub(crate) fn line(&mut self, parts: &[&str]) {
        let s = self.checked(parts);
        let _ = writeln!(self.o.out, "{s}");
    }

    /// [`Self::line`] for a line that can quote a manifest: broken into rows on a terminal
    /// ([`marked::own`]).
    pub(crate) fn own(&mut self, parts: &[&str]) {
        let s = self.checked(parts);
        self.lost |= marked::own(self.o.out, &s).is_err();
    }

    /// The lines of `t`, each as [`Self::own`] prints it, checked: elsewhere than on a terminal what
    /// [`Self::text`] prints, but nothing for an empty text.
    pub(crate) fn own_text(&mut self, t: &str) {
        let c = clean::text(t);
        self.dirty |= !c.clean;
        let lines: Vec<&str> = c.text.lines().collect();
        let size = self.o.out.terminal();
        self.lost |= marked::own_lines(self.o.out, size, &lines).is_err();
    }

    /// Ends the review of a launch with `lines`, the last of which has the value that accepts it:
    /// each as [`Self::own`] prints it, and only if all before it was taken, of what [`Self::own`]
    /// and [`Self::own_text`] printed (no other method may print a part of a review) and of what was
    /// `reviewed` on standard error. What was not shown is not to be accepted unseen. The exit code.
    pub(crate) fn value(&mut self, reviewed: &io::Result<()>, lines: &[&[&str]]) -> u8 {
        self.lost |= reviewed.is_err();
        for line in lines {
            if !self.lost {
                self.own(line);
            }
        }
        if self.lost {
            let why = "sally: this could not all be shown; do not accept a launch by it";
            marked::tell(self.o.err, why);
            return EXIT_FAILED;
        }
        self.code()
    }

    /// One line with a third party's `words` in it, each part of the three checked. On a terminal
    /// the line has what is `before` and `after` them, and they stand on marked rows below it.
    pub(crate) fn quoted(&mut self, before: &[&str], words: &[&str], after: &[&str]) {
        if self.o.out.terminal().is_none() {
            self.line(&[before, words, after].concat());
            return;
        }
        let own = self.checked(before).trim_end().to_owned() + &self.checked(after);
        if !own.is_empty() {
            let _ = writeln!(self.o.out, "{own}");
        }
        let words = self.checked(words);
        let _ = marked::item(self.o.out, &words);
    }

    /// A third party's multi-line text, checked: on marked rows on a terminal.
    pub(crate) fn quoted_text(&mut self, t: &str) {
        if self.o.out.terminal().is_none() {
            self.text(t);
            return;
        }
        let c = clean::text(t);
        self.dirty |= !c.clean;
        for line in c.text.lines() {
            let _ = marked::item(self.o.out, line);
        }
    }

    /// Multi-line text, checked.
    pub(crate) fn text(&mut self, t: &str) {
        let c = clean::text(t);
        self.dirty |= !c.clean;
        let _ = write!(self.o.out, "{}", c.text);
        if !c.text.ends_with('\n') {
            let _ = writeln!(self.o.out);
        }
    }

    /// A laid-out prompt ([`crate::approve::layout`]): its fields were checked there.
    pub(crate) fn laid_out(&mut self, l: &crate::approve::Layout) {
        self.dirty |= l.dirty;
        let _ = write!(self.o.out, "{}", l.shown);
    }

    /// `EXIT_OK`, or `EXIT_REFUSED` when something printed was not clean.
    pub(crate) fn code(&self) -> u8 {
        if self.dirty { EXIT_REFUSED } else { EXIT_OK }
    }
}

/// Prints a failed call to `err`: the reason, its detail and a rejected manifest's errors, each
/// checked. The exit code for it. The detail and the errors can quote a third party: on a terminal
/// each is drawn on marked rows of its own.
pub fn failed(e: &Error, err: &mut dyn Sink) -> u8 {
    match e {
        Error::Refused(data) => {
            print_refusal(data, err);
            EXIT_REFUSED
        }
        other => {
            let msg = clean::line(&other.to_string()).text;
            let _ = writeln!(err, "sally: {msg}");
            EXIT_FAILED
        }
    }
}

fn print_refusal(d: &ErrorData, err: &mut dyn Sink) {
    let reason = clean::line(&d.reason).text;
    if err.terminal().is_some() {
        let said = d.detail.iter().chain(&d.errors).filter(|q| !q.is_empty());
        let mut quoted = said.peekable();
        let colon = if quoted.peek().is_some() { ":" } else { "" };
        let _ = writeln!(err, "sally: refused: {reason}{colon}");
        for q in quoted {
            let _ = marked::item(err, &clean::line(q).text);
        }
        return;
    }
    match &d.detail {
        Some(detail) => {
            let detail = clean::line(detail).text;
            let _ = writeln!(err, "sally: refused: {reason}: {detail}");
        }
        None => {
            let _ = writeln!(err, "sally: refused: {reason}");
        }
    }
    for e in &d.errors {
        let _ = writeln!(err, "  {}", clean::line(e).text);
    }
}

/// Calls `method` and decodes its result as `T`.
pub(crate) fn call<T: DeserializeOwned>(
    c: &mut Client,
    method: &str,
    params: Value,
) -> Result<T, Error> {
    let v = c.call(method, params)?;
    serde_json::from_value(v).map_err(|_| Error::Unexpected)
}

fn session_line(p: &mut Printer<'_, '_>, s: &Session) {
    let state = match s.state {
        SessionState::Running => "running",
        SessionState::Closing => "closing",
    };
    let mut base: Vec<&str> = vec![&s.id, "  ", state, "  ", &s.manifest, "  ", &s.container];
    for (i, name) in s.waiting_for.iter().enumerate() {
        base.extend([if i == 0 { "  waiting for " } else { ", " }, name]);
    }
    match (&s.model.kind, &s.model.sha256) {
        // The hash `sallyd` computed of the script it parsed, with its turns.
        // A scripted session is always driven in M1.
        (ModelKind::Scripted, Some(sha)) => {
            let turns = s.model.turns.unwrap_or_default().to_string();
            let tail = ["  scripted, driven, ", &turns, " turns, sha256 ", sha];
            p.own(&[base.as_slice(), tail.as_slice()].concat());
        }
        // The digest its library stores it under.
        (ModelKind::Library, Some(sha)) => {
            p.own(&[base.as_slice(), &["  model sha256 ", sha]].concat());
        }
        (ModelKind::None | ModelKind::Scripted | ModelKind::Library, _) => p.own(&base),
    }
}

/// `sally session start <manifest> [--script <file>]`: sends `text`, the manifest's text as the
/// launch gate read and checked it ([`crate::consent::launch_text`]), and with a script a
/// scripted model declared driven; prints the session.
pub fn session_start(c: &mut Client, text: &str, script: Option<&Path>, o: &mut Out<'_>) -> u8 {
    let unreadable = |path: &Path, msg: &str, o: &mut Out<'_>| {
        marked::tell(o.err, &format!("sally: {}: {msg}", path.display()));
        EXIT_FAILED
    };
    let mut params = json!({"manifest": text});
    if let Some(path) = script {
        match read_script(path) {
            Ok(s) => {
                params["model"] = json!({"kind": "scripted", "script": s, "driven": true});
            }
            Err(msg) => return unreadable(path, &msg, o),
        }
    }
    match call::<Session>(c, method::SESSIONS_CREATE, params) {
        Ok(s) => {
            let mut p = Printer::new(o);
            session_line(&mut p, &s);
            p.code()
        }
        Err(e) => failed(&e, o.err),
    }
}

/// The manifest's text, at most [`MAX_MANIFEST_BYTES`].
pub(crate) fn read_manifest(path: &Path) -> Result<String, String> {
    read_text(path, MAX_MANIFEST_BYTES)
}

/// The script's text, at most [`MAX_SCRIPT_BYTES`] (`sallyd` checks it again).
pub(crate) fn read_script(path: &Path) -> Result<String, String> {
    read_text(path, MAX_SCRIPT_BYTES)
}

/// The UTF-8 text of `path`, at most `max` bytes: one byte past it is read to tell.
fn read_text(path: &Path, max: usize) -> Result<String, String> {
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let cap = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    f.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > max {
        return Err(format!("larger than {max} bytes"));
    }
    String::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())
}

/// `sally session list`.
pub fn session_list(c: &mut Client, o: &mut Out<'_>) -> u8 {
    match call::<Sessions>(c, method::SESSIONS_LIST, json!({})) {
        Ok(all) => {
            let mut p = Printer::new(o);
            for s in &all.sessions {
                session_line(&mut p, s);
            }
            p.code()
        }
        Err(e) => failed(&e, o.err),
    }
}

/// `sally session stop <id>`.
pub fn session_stop(c: &mut Client, id: &str, o: &mut Out<'_>) -> u8 {
    match call::<Stopped>(c, method::SESSIONS_STOP, json!({"id": id})) {
        Ok(s) => {
            let mut p = Printer::new(o);
            p.line(&["stopped ", &s.id]);
            p.code()
        }
        Err(e) => failed(&e, o.err),
    }
}

/// `<kind> mounts[<n>] <path>`, not checked yet: the path is text that a sandbox chose.
pub(crate) fn change_line(ch: &Change) -> String {
    let kind = match ch.kind {
        ChangeKind::Written => "written",
        ChangeKind::Deleted => "deleted",
        ChangeKind::Replaced => "replaced",
    };
    format!("{kind} mounts[{}] {}", ch.mount, ch.path)
}

/// `sally session changes <id>`: a [`change_line`] per change; a cut
/// list ends with a line naming how many are not shown, and exits non-zero.
pub fn session_changes(c: &mut Client, id: &str, o: &mut Out<'_>) -> u8 {
    let all = match call::<Changes>(c, method::SESSIONS_CHANGES, json!({"id": id})) {
        Ok(all) => all,
        Err(e) => return failed(&e, o.err),
    };
    let mut p = Printer::new(o);
    for ch in &all.changes {
        p.quoted(&[], &[&change_line(ch)], &[]);
    }
    let code = p.code();
    if all.complete {
        return code;
    }
    let rest = all.total.saturating_sub(all.changes.len());
    let _ = writeln!(p.o.out, "{rest} changes not shown");
    EXIT_REFUSED
}

/// `sally approvals`: every waiting prompt, laid out as the approver lays it out
/// ([`crate::approve::layout`]) for a terminal of `size`, or with its guttered rows whole when
/// the output is not a terminal (`None`).
pub fn approvals(c: &mut Client, size: Option<Size>, o: &mut Out<'_>) -> u8 {
    let all = match call::<Prompts>(c, method::APPROVALS_LIST, json!({})) {
        Ok(all) => all,
        Err(e) => return failed(&e, o.err),
    };
    let mut p = Printer::new(o);
    for prompt in &all.prompts {
        p.laid_out(&crate::approve::layout(prompt, size));
    }
    let code = p.code();
    if all.complete {
        return code;
    }
    let rest = all.total.saturating_sub(all.prompts.len());
    let _ = writeln!(
        p.o.out,
        "{rest} more pending not shown; list again after answering these"
    );
    EXIT_REFUSED
}

#[cfg(test)]
#[path = "commands_tests.rs"]
mod tests;
