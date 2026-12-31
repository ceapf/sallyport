//! `sally approve`: watches for prompts and asks a human, one at a time, on the
//! terminal (`/dev/tty`, never stdin or stdout, so nothing piped in can answer).
//!
//! - Answers are whole words: `approve`, `deny`, `deny-all`; anything else asks again.
//! - Echo and the signal keys are off while a screen and its question are drawn ([`Tty::draw`]), and
//!   typed-ahead input is discarded before each read (`quiet` and `flush`).
//! - An answer is bound to the prompt on screen when the read began (its id and digest); if
//!   that prompt closed meanwhile, the line is discarded, never applied to the next one.
//! - A prompt is laid out here ([`layout`], RT-AG-04): the CLI's lines at the left edge, every
//!   row of request text behind [`GUTTER`], wrapped to the terminal's width. A cut prompt shows
//!   its full text before the question; one whose full text could not be sent, or whose text
//!   failed the clean-check, can only be denied.
//! - A prompt taller than the screen is shown in pages ([`Layout::pages`]), a cut one's full text
//!   in the cut action's place. Below each page an empty or blank line goes on, `deny` and
//!   `deny-all` answer, and anything else, `approve` too, shows the page again: `approve` is
//!   offered only after the last page, so every row of the action was on a screen first. When the
//!   terminal's size changed since the screen was printed, nothing but a deny is taken and the
//!   prompt starts again at its first page.
//! - After the last page, and above every question asked again, the start and the end of the
//!   action (a cut prompt's full text) are printed again (`again`), with the count of the rows
//!   left out between them, so both are in the last screen before the question; when fewer than
//!   `MIN_END_ROWS` rows of either end fit, or the terminal's size is not known or under
//!   `MIN_COLUMNS` columns, the prompt can only be denied.
//! - The terminal closing (end of input) or failing, a screen it does not take and typed-ahead
//!   input that cannot be discarded included, denies the prompt on screen, and `sally` exits
//!   non-zero. A deny that was refused is told as not taken (the prompt may still be pending),
//!   never as denied.
//! - The connection ending (sallyd stopped, or dropped this approver for falling behind) is
//!   told in one line, and `sally` exits non-zero: the prompts still pending are denied.

use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::io::{BufRead, Write};

use rustix::termios::{LocalModes, QueueSelector, tcflush};
use sally_proto::{Closed, Flood, Prompt, Prompts, method, notification};
use serde_json::{Value, json};

use crate::client::{Client, Error};
use crate::commands::failed;
use crate::marked::Sink;
use crate::secrets::Quiet;
use crate::{EXIT_FAILED, EXIT_REFUSED, clean};

/// The terminal: where prompts are shown and answers read.
pub struct Tty<'a> {
    /// Answers.
    pub input: &'a mut dyn BufRead,
    /// Prompts and questions.
    pub output: &'a mut dyn Write,
    /// Turns echo and the signal keys off until the next `flush`; called before each question is
    /// drawn ([`Tty::draw`]). When it fails, nothing is drawn.
    pub quiet: &'a mut dyn FnMut() -> std::io::Result<()>,
    /// Discards typed-ahead input, until none has come for a while if `quiet` was called, and then
    /// ends what that did; called before each read. When it fails, nothing is read: the input could
    /// be an answer typed before the question.
    pub flush: &'a mut dyn FnMut() -> std::io::Result<()>,
    /// The terminal's size, read before a prompt's first screen and after every line typed.
    pub size: &'a mut dyn FnMut() -> Size,
}

impl Tty<'_> {
    /// Draws a question and what stands above it with `write`, whole, before its answer is read:
    /// echo and the signal keys off, all of it written, the input discarded, then both as they were.
    /// So no key typed meanwhile is shown among the lines or read as the answer, and a Ctrl-C is
    /// thrown away with the rest, and so is a paste that is still arriving, to its end. A key typed
    /// after the discard is kept unseen, which is safe: the whole question was given to the terminal
    /// by then.
    ///
    /// # Errors
    /// The first step that failed; nothing may be read then. The settings are put back after a
    /// failed write too.
    pub(crate) fn draw(
        &mut self,
        write: impl FnOnce(&mut dyn Write) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        (self.quiet)()?;
        let written = write(self.output).and_then(|()| self.output.flush());
        let back = (self.flush)();
        written.and(back)
    }
}

/// A terminal's size; 0 for either means it is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    /// Columns.
    pub columns: u16,
    /// Rows.
    pub rows: u16,
}

/// What every row of request text is printed behind (RT-AG-04): no row of it starts at the left
/// edge, where the CLI's own lines start, and none of those lines starts with it.
pub const GUTTER: &str = "  | ";
/// Below this many columns a prompt can only be denied: a guttered row must hold
/// [`sally_core::text::LONGEST_UNIT`].
pub(crate) const MIN_COLUMNS: usize = 40;
/// Below this many rows of either end of an action that does not fit above the question, a prompt
/// can only be denied.
pub(crate) const MIN_END_ROWS: usize = 4;
/// The screen a prompt is laid out on when the terminal's size is not known, or narrower than
/// [`MIN_COLUMNS`]; such a prompt can only be denied.
const FALLBACK: (usize, usize) = (80, 24);

/// The columns and rows a prompt is laid out on, and the reason it can only be denied when the
/// size cannot be used: unknown (either is 0), or fewer than [`MIN_COLUMNS`] columns.
fn screen(size: Size) -> ((usize, usize), Option<&'static str>) {
    let (columns, rows) = (usize::from(size.columns), usize::from(size.rows));
    if columns == 0 || rows == 0 {
        return (FALLBACK, Some("the terminal's size is not known"));
    }
    if columns < MIN_COLUMNS {
        return (FALLBACK, Some("the terminal is narrower than 40 columns"));
    }
    ((columns, rows), None)
}

/// A prompt laid out for one terminal ([`layout`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The whole prompt, each line ending in `\n`: what `sally approvals` prints, and what the
    /// approver prints before its first question when there are no `pages`.
    pub shown: String,
    /// The prompt one screen at a time, each page ending with the rows it holds; empty when the
    /// prompt fits the screen, and off a terminal.
    pub pages: Vec<String>,
    /// Only deny can be answered.
    pub deny_only: bool,
    /// A cut prompt's full text is in `shown`, and in `pages` when there are any.
    pub full_shown: bool,
    /// A field failed the clean-check (shown escaped).
    pub dirty: bool,
}

/// Lines being laid out: the CLI's own at the left edge, request text in guttered rows of at
/// most `columns - 1` characters, and the rows they take on the screen.
struct Lines {
    /// Each line without its newline, and the screen rows it takes.
    lines: Vec<(String, usize)>,
    /// The screen rows of all of them.
    rows: usize,
    /// Guttered rows break at this many characters; `None` leaves them whole.
    width: Option<usize>,
    /// Characters a screen row is counted to hold: one fewer than its columns, as a terminal
    /// that wraps eagerly moves to the next row on the last column.
    usable: usize,
    /// A field failed the clean-check.
    dirty: bool,
}

impl Lines {
    /// Lines for a screen of `columns` (`None`: not a terminal, rows left whole). Not named `new`:
    /// it holds logic, and cargo-mutants skips functions named `new` (CONTRIBUTING.md).
    fn on(columns: Option<usize>) -> Self {
        let usable = columns.map(|c| c.saturating_sub(1).max(1));
        Self {
            lines: Vec::new(),
            rows: 0,
            width: usable.map(|u| u.saturating_sub(GUTTER.len())),
            usable: usable.unwrap_or(usize::MAX),
            dirty: false,
        }
    }

    /// The screen rows `len` characters take, at least one.
    fn rows_for(&self, len: usize) -> usize {
        len.div_ceil(self.usable).max(1)
    }

    fn push(&mut self, line: String) {
        let rows = self.rows_for(line.len());
        self.rows = self.rows.saturating_add(rows);
        self.lines.push((line, rows));
    }

    /// One of the CLI's lines, at the left edge; its sallyd-sent parts are checked by the
    /// caller.
    fn own(&mut self, line: &str) {
        self.push(line.to_owned());
    }

    /// The lines as they are printed, each ending in `\n`.
    fn text(&self) -> String {
        printed(&self.lines)
    }

    /// `field` from sallyd, checked: its escaped form when it fails the check.
    fn checked(&mut self, field: &str) -> String {
        let c = clean::line(field);
        self.dirty |= !c.clean;
        c.text
    }

    /// Request text, checked, in guttered rows. Every unit sallyd writes, and every run mark
    /// whatever text it is in, is at most `LONGEST_UNIT`, so at a usable width no row is wider
    /// than the width; each row is still counted as the screen rows it takes.
    fn guttered(&mut self, field: &str) {
        let text = self.checked(field);
        for row in self.rows_of(&text) {
            self.push(format!("{GUTTER}{row}"));
        }
    }

    /// `n` lines of `other` as they are, from line `from`.
    fn rows_from(&mut self, other: &Self, from: usize, n: usize) {
        for (line, _) in other.lines.iter().skip(from).take(n) {
            self.push(line.clone());
        }
    }

    fn rows_of<'t>(&self, text: &'t str) -> Vec<&'t str> {
        let rows = self
            .width
            .map_or_else(|| vec![text], |w| sally_core::text::escaped_rows(text, w));
        if rows.is_empty() { vec![""] } else { rows }
    }
}

/// `lines` as they are printed, each ending in `\n`.
fn printed(lines: &[(String, usize)]) -> String {
    lines.iter().map(|(line, _)| format!("{line}\n")).collect()
}

/// `p` laid out on a terminal of `size` (`None`: not a terminal, rows left whole) (RT-AG-04): the
/// CLI's lines at the left edge; the note, the action and a cut prompt's full text each under a
/// label, every row of them behind [`GUTTER`]; the note before the action. When the prompt is
/// taller than the screen, `shown` ends with `again`'s block, so the action's start and its end
/// are on its last screen, and `pages` holds the prompt one screen at a time: the approver prints
/// those, then the block.
#[must_use]
pub fn layout(p: &Prompt, size: Option<Size>) -> Layout {
    let (screen, refusal) = size.map_or(((usize::MAX, usize::MAX), None), screen);
    let mut l = Lines::on(size.map(|_| screen.0));
    top(&mut l, p, refusal, &p.action);
    if p.truncated {
        l.own("  (cut: the full action must be shown before it can be approved)");
    }
    footer(&mut l, p);
    let mut full_shown = false;
    let mut deny_only = refusal.is_some();
    // RT-AG-20: a cut prompt is approvable only with its full text shown (and clean, below).
    if p.truncated {
        match full(p) {
            Some(full) => {
                l.own("  full action:");
                l.guttered(full);
                full_shown = true;
            }
            None => {
                deny_only = true;
                l.own("  (the full action is too long to show)");
            }
        }
    }
    let mut shown = l.text();
    let mut pages = Vec::new();
    // The question takes one more row.
    if size.is_some() && l.rows.saturating_add(1) > screen.1 {
        let a = again_on(p, screen);
        shown.push_str(&a.shown);
        // The block has no other reason than its rows and text that failed the clean-check.
        let too_short = a.deny_only && !a.dirty;
        deny_only = deny_only || a.deny_only;
        let why = refusal.or(too_short.then_some("the terminal has too few rows"));
        pages = pages_on(p, why, screen);
    }
    Layout {
        full_shown: full_shown && !l.dirty,
        deny_only: deny_only || l.dirty,
        dirty: l.dirty,
        shown,
        pages,
    }
}

/// A prompt's lines down to the last row of `action`: the approval, why it can only be denied
/// (`refusal`), the note, the action. The number of the action's first row, from 1.
fn top(l: &mut Lines, p: &Prompt, refusal: Option<&str>, action: &str) -> usize {
    l.own("");
    header(l, p, "");
    if let Some(why) = refusal {
        l.own(&format!("  ({why}: this prompt can only be denied)"));
    }
    if let Some(n) = &p.note {
        l.own("  from the agent (untrusted, not the action):");
        l.guttered(n);
    }
    l.own("  action:");
    let first = l.rows.saturating_add(1);
    l.guttered(action);
    first
}

/// `p`, a cut one's full text in the cut action's place, in pages of a screen of `columns` and
/// `rows`: each holds as many whole lines as fit above the page's own line and the question. That
/// line names the approval, the rows and the action's first row, so rows of a note that runs over
/// a page's edge are not taken for the action's. A line that does not fit even alone has a page to
/// itself; the again-block has no room for the action on such a screen, so the prompt can only be
/// denied.
fn pages_on(p: &Prompt, refusal: Option<&str>, (columns, rows): (usize, usize)) -> Vec<String> {
    let mut l = Lines::on(Some(columns));
    let action = top(&mut l, p, refusal, full(p).unwrap_or(&p.action));
    tail(&mut l, p);
    let id = l.checked(&p.id);
    let all = l.rows;
    let own = |from: usize, to: usize| {
        format!(
            "  (approval {id}, rows {from} to {to} of {all}, action from row {action}; Enter goes on)"
        )
    };
    // The page's own line is reserved at its longest, so no page is too tall.
    let room = rows
        .saturating_sub(1)
        .saturating_sub(l.rows_for(own(all, all).len()));
    let page = |range: std::ops::Range<usize>, before: usize, held: usize| {
        let lines = printed(l.lines.get(range).unwrap_or_default());
        let line = own(before.saturating_add(1), before.saturating_add(held));
        format!("{lines}{line}\n")
    };
    let mut pages = Vec::new();
    let (mut start, mut held, mut before) = (0, 0_usize, 0_usize);
    for (i, (_, taken)) in l.lines.iter().enumerate() {
        if held > 0 && held.saturating_add(*taken) > room {
            pages.push(page(start..i, before, held));
            (start, before, held) = (i, before.saturating_add(held), 0);
        }
        held = held.saturating_add(*taken);
    }
    pages.push(page(start..l.lines.len(), before, held));
    pages
}

/// The block printed directly above a question asked again, and above the first one after a
/// prompt's pages: the approval, the whole action (a cut prompt's full text) or its first and last
/// rows that fit with the count of those left out between them, the risk and the digest. Deny-only
/// when the action does not fit and fewer than [`MIN_END_ROWS`] rows of either end do, when its
/// text fails the clean-check, or when the size cannot be used.
#[must_use]
pub(crate) fn again(p: &Prompt, size: Size) -> Layout {
    let (screen, refusal) = screen(size);
    let mut a = again_on(p, screen);
    if let Some(why) = refusal {
        a.shown
            .insert_str(0, &format!("  ({why}: this prompt can only be denied)\n"));
        a.deny_only = true;
    }
    a
}

fn again_on(p: &Prompt, (columns, rows): (usize, usize)) -> Layout {
    let mut fixed = Lines::on(Some(columns));
    header(&mut fixed, p, AGAIN);
    tail(&mut fixed, p);
    let mut action = Lines::on(Some(columns));
    action.guttered(full(p).unwrap_or(&p.action));
    // The question takes one more row.
    let room = rows.saturating_sub(fixed.rows).saturating_sub(1);
    let ends = (action.rows > room).then(|| {
        // The line's own rows are reserved at its longest, so the block is never too tall.
        let longest = left_out(action.rows, action.rows).len();
        let room = room.saturating_sub(action.rows_for(longest));
        (room.div_ceil(2), room / 2)
    });
    let mut l = Lines::on(Some(columns));
    header(&mut l, p, AGAIN);
    match ends {
        None => l.rows_from(&action, 0, action.lines.len()),
        Some((start, end)) => {
            let from = action.rows.saturating_sub(end);
            l.rows_from(&action, 0, start);
            l.own(&left_out(from.saturating_sub(start), action.rows));
            l.rows_from(&action, from, end);
        }
    }
    tail(&mut l, p);
    let dirty = l.dirty || action.dirty;
    Layout {
        shown: l.text(),
        pages: Vec::new(),
        deny_only: ends.is_some_and(|(_, end)| end < MIN_END_ROWS) || dirty,
        full_shown: false,
        dirty,
    }
}

/// How the again-block's first line ends.
const AGAIN: &str = ": the start of its action again";

/// The again-block's line between the first and the last rows of an action of `all` rows.
fn left_out(rows: usize, all: usize) -> String {
    format!("  ({rows} of {all} rows left out here, shown above; the end follows)")
}

/// A cut prompt's full text, when it was sent.
fn full(p: &Prompt) -> Option<&str> {
    p.full
        .as_deref()
        .filter(|_| p.truncated && !p.full_unavailable)
}

/// The again-block's lines after the action's rows: that its full text could not be sent, when
/// so, then [`footer`].
fn tail(l: &mut Lines, p: &Prompt) {
    if p.truncated && full(p).is_none() {
        l.own("  (cut: the full action is too long to show)");
    }
    footer(l, p);
}

/// The approval's own line: its id, session and call, then `tail`.
fn header(l: &mut Lines, p: &Prompt, tail: &str) {
    let (id, session) = (l.checked(&p.id), l.checked(&p.session));
    l.own(&format!(
        "approval {id} (session {session}, call {}){tail}",
        p.call
    ));
}

/// The risk line, when there is one, then the digest.
fn footer(l: &mut Lines, p: &Prompt) {
    if !p.risk_tags.is_empty() {
        let tags = l.checked(&p.risk_tags.join(", "));
        l.own(&format!("  risk: {tags}"));
    }
    let digest = l.checked(&p.digest);
    l.own(&format!("  digest: {digest}"));
}

/// A human's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// `approve`.
    Approve,
    /// `deny`.
    Deny,
    /// `deny-all`: this prompt and the rest of its session.
    DenyAll,
}

impl Answer {
    fn wire(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
            Self::DenyAll => "deny_all_session",
        }
    }
}

/// `line` as an answer, when it is one of the words offered.
#[must_use]
pub fn parse_answer(line: &str, deny_only: bool) -> Option<Answer> {
    match line.trim() {
        "approve" if !deny_only => Some(Answer::Approve),
        "deny" => Some(Answer::Deny),
        "deny-all" => Some(Answer::DenyAll),
        _ => None,
    }
}

/// The prompts still to ask about, de-duplicated by id. It holds only live
/// prompts: a closed one leaves `seen` too (sallyd removes a prompt before it tells the close
/// and never reuses an id, so no later list or notification carries it again).
#[derive(Default)]
struct Queue {
    waiting: VecDeque<Prompt>,
    seen: HashSet<String>,
    /// The prompt on screen, and whether it closed while it was asked about.
    on_screen: Option<String>,
    on_screen_closed: bool,
    /// The last list was cut: list again once the queue is empty ...
    cut: bool,
    /// ... and something was answered or closed since, so a new list can differ.
    progress: bool,
}

impl Queue {
    fn add(&mut self, p: Prompt) {
        if self.seen.insert(p.id.clone()) {
            self.waiting.push_back(p);
        }
    }

    fn listed(&mut self, all: Prompts) {
        self.cut = !all.complete;
        self.progress = false;
        for p in all.prompts {
            self.add(p);
        }
    }

    fn closed(&mut self, id: &str) {
        self.seen.remove(id);
        self.waiting.retain(|p| p.id != id);
        self.on_screen_closed |= self.on_screen.as_deref() == Some(id);
        self.progress = true;
    }

    /// Takes in one notification; a flood is told on `out`.
    fn note(&mut self, n: &Value, out: &mut dyn Write) {
        let params = n.get("params").cloned().unwrap_or(Value::Null);
        match n.get("method").and_then(Value::as_str) {
            Some(notification::APPROVAL_REQUESTED) => {
                if let Ok(p) = serde_json::from_value::<Prompt>(params) {
                    self.add(p);
                }
            }
            Some(notification::APPROVAL_CLOSED) => {
                if let Ok(c) = serde_json::from_value::<Closed>(params) {
                    self.closed(&c.id);
                }
            }
            Some(notification::APPROVAL_FLOOD) => {
                let s = serde_json::from_value::<Flood>(params)
                    .map_or_else(|_| String::new(), |f| f.session);
                let s = clean::line(&s).text;
                let _ = writeln!(
                    out,
                    "session {s} is asking too often: its prompts are denied for now"
                );
            }
            _ => {}
        }
    }
}

/// Runs the approver on the terminal `tty` (`/dev/tty`) until it closes or the connection ends
/// ([`asking`]).
pub fn on_terminal(tty: &std::fs::File, c: &mut Client, err: &mut dyn Sink) -> u8 {
    asking(tty, |t| approve(c, t, err)).unwrap_or(EXIT_FAILED)
}

/// `with` given `tty` (`/dev/tty`) to ask on; `None` when it cannot be opened for both ways.
/// Answers are read one byte at a time, so a read never takes input past the answer's newline and
/// nothing typed ahead waits in a buffer that a discard cannot reach. (A terminal in canonical mode
/// hands out at most one line per read anyway; the one-byte reads keep that true in any mode.)
pub fn asking<T>(tty: &std::fs::File, with: impl FnOnce(&mut Tty<'_>) -> T) -> Option<T> {
    let (Ok(r), Ok(mut w)) = (tty.try_clone(), tty.try_clone()) else {
        return None;
    };
    let mut input = std::io::BufReader::with_capacity(1, r);
    // Holds the terminal's own settings while a question is drawn. Let go of on the way out of a
    // panic too, which puts them back.
    let drawing = RefCell::new(None);
    let mut quiet = || {
        if drawing.borrow().is_some() {
            // Quiet already: read now, the settings to put back would be the quiet ones.
            return Ok(());
        }
        let off = LocalModes::ECHO.union(LocalModes::ECHONL.union(LocalModes::ISIG));
        let set = Quiet::set(tty, |modes| modes.local_modes.remove(off))?;
        *drawing.borrow_mut() = Some(set);
        Ok(())
    };
    let mut flush = || match drawing.take() {
        Some(quiet) => quiet.back(),
        None => tcflush(tty, QueueSelector::IFlush).map_err(Into::into),
    };
    let mut size = || terminal_size(tty);
    Some(with(&mut Tty {
        input: &mut input,
        output: &mut w,
        quiet: &mut quiet,
        flush: &mut flush,
        size: &mut size,
    }))
}

/// `fd`'s terminal size; 0 by 0 (not known) when it cannot be read.
pub fn terminal_size(fd: impl rustix::fd::AsFd) -> Size {
    rustix::termios::tcgetwinsize(fd).map_or(
        Size {
            columns: 0,
            rows: 0,
        },
        |w| Size {
            columns: w.ws_col,
            rows: w.ws_row,
        },
    )
}

/// Runs the approver until the terminal closes or the connection ends.
pub fn approve(c: &mut Client, tty: &mut Tty<'_>, err: &mut dyn Sink) -> u8 {
    match run(c, tty) {
        Ok(code) => code,
        Err(Error::Closed | Error::Behind) => {
            let _ = writeln!(
                err,
                "sally: lost sallyd (it stopped, or this approver fell behind); \
                 prompts still pending are denied"
            );
            EXIT_FAILED
        }
        Err(e) => failed(&e, err),
    }
}

fn run(c: &mut Client, tty: &mut Tty<'_>) -> Result<u8, Error> {
    let mut q = Queue::default();
    q.listed(prompts(c.call(method::APPROVALS_WATCH, json!({}))?)?);
    loop {
        while let Some(n) = c.try_note()? {
            q.note(&n, tty.output);
        }
        let Some(p) = q.waiting.pop_front() else {
            if q.cut && q.progress {
                q.listed(prompts(c.call(method::APPROVALS_LIST, json!({}))?)?);
            } else {
                let n = c.next_note()?;
                q.note(&n, tty.output);
            }
            continue;
        };
        if let Some(code) = ask_about(c, tty, &mut q, &p)? {
            return Ok(code);
        }
    }
}

/// How long [`Watcher::ask_until`] waits before it looks for a prompt again.
const LOOKS_EVERY: std::time::Duration = std::time::Duration::from_millis(20);

/// An approver for the prompts of one session, for as long as something else runs (`sally drill`).
/// Every prompt it answers is put to the human as `sally approve` puts it.
pub(crate) struct Watcher {
    c: Client,
    q: Queue,
}

impl Watcher {
    /// Watches on `c` from now on.
    pub(crate) fn attach(mut c: Client) -> Result<Self, Error> {
        let mut q = Queue::default();
        q.listed(prompts(c.call(method::APPROVALS_WATCH, json!({}))?)?);
        Ok(Self { c, q })
    }

    /// Asks on `tty` about each prompt of session `session` until `over`, which is looked at between
    /// questions: one on screen waits for its line, also once its prompt has closed. A prompt of
    /// another session is left as it is, for its own approver. A terminal that gives no answer denies, as
    /// it does for `sally approve`, and the prompts after it are asked all the same.
    pub(crate) fn ask_until(
        &mut self,
        tty: &mut Tty<'_>,
        session: &str,
        over: impl Fn() -> bool,
    ) -> Result<(), Error> {
        let Self { c, q } = self;
        while !over() {
            while let Some(n) = c.try_note()? {
                q.note(&n, tty.output);
            }
            match q.waiting.pop_front() {
                None => std::thread::sleep(LOOKS_EVERY),
                Some(p) if p.session == session => ask_about(c, tty, q, &p).map(drop)?,
                Some(_) => {}
            }
        }
        Ok(())
    }
}

/// Asks about `p`, which is on screen meanwhile; `Some(code)` when the terminal gave no answer.
fn ask_about(
    c: &mut Client,
    tty: &mut Tty<'_>,
    q: &mut Queue,
    p: &Prompt,
) -> Result<Option<u8>, Error> {
    q.on_screen = Some(p.id.clone());
    q.on_screen_closed = false;
    let asked = ask(c, tty, q, p);
    q.on_screen = None;
    q.progress = true;
    asked
}

fn prompts(v: Value) -> Result<Prompts, Error> {
    serde_json::from_value(v).map_err(|_| Error::Unexpected)
}

/// A prompt on a terminal of `size`, and how far through it the human is.
struct Showing {
    size: Size,
    layout: Layout,
    /// The screens gone through: the page on screen, then the question, then the question asked
    /// again.
    past: usize,
}

impl Showing {
    fn from_the_start(p: &Prompt, size: Size) -> Self {
        Self {
            size,
            layout: layout(p, Some(size)),
            past: 0,
        }
    }

    /// Whether a page is on screen, so approve is not offered yet.
    fn on_a_page(&self) -> bool {
        self.past < self.layout.pages.len()
    }

    /// What is printed above the next question: the page; the whole prompt when it fits and was
    /// not asked about yet; else the action's start and end (RT-AG-04). Those are never why a
    /// prompt can only be denied: [`layout`] has judged them for a prompt with pages, and the
    /// whole action stands there for one that fits.
    fn screen(&self, p: &Prompt) -> String {
        match self.layout.pages.get(self.past) {
            Some(page) => page.clone(),
            None if self.past == 0 => self.layout.shown.clone(),
            None => again(p, self.size).shown,
        }
    }

    /// Goes on after `line`, which was no answer: from a page only on an empty or blank line.
    fn go_on(&mut self, line: &str) {
        if !self.on_a_page() || line.trim().is_empty() {
            self.past = self.past.saturating_add(1);
        }
    }
}

/// Shows `p` and asks until it is answered or closed; `Some(code)` when `sally` must exit. A
/// prompt that could only be denied on one of its screens stays so, whatever size the terminal has
/// later.
fn ask(c: &mut Client, tty: &mut Tty<'_>, q: &mut Queue, p: &Prompt) -> Result<Option<u8>, Error> {
    let mut deny_only = false;
    let mut now = Showing::from_the_start(p, (tty.size)());
    loop {
        deny_only = deny_only || now.layout.deny_only;
        let question = if now.on_a_page() {
            "Enter, deny or deny-all? "
        } else if deny_only {
            "deny or deny-all? "
        } else {
            "approve, deny or deny-all? "
        };
        let mut line = String::new();
        let screen = format!("{}{question}", now.screen(p));
        let read = tty
            .draw(|out| out.write_all(screen.as_bytes()))
            .and_then(|()| tty.input.read_line(&mut line));
        // The terminal is gone, could not be set for the screen, did not take it, or holds what may
        // have been typed before the question: the prompt on screen is denied.
        match read {
            Ok(n) if n > 0 => {}
            Ok(_) => return no_input(c, tty, p).map(Some),
            Err(e) => {
                let e = clean::line(&e.to_string()).text;
                // In one write: what is still typed shows again by now, and would stand in it.
                let said =
                    format!("\nthe terminal: {e}; what was typed or pasted may reach the shell\n");
                let _ = tty.output.write_all(said.as_bytes());
                return no_input(c, tty, p).map(Some);
            }
        }
        while let Some(n) = c.try_note()? {
            q.note(&n, tty.output);
        }
        if q.on_screen_closed {
            let _ = writeln!(
                tty.output,
                "that prompt closed meanwhile; the answer was not used"
            );
            return Ok(None);
        }
        let answer = parse_answer(&line, deny_only || now.on_a_page());
        let size = (tty.size)();
        let denies = matches!(answer, Some(Answer::Deny | Answer::DenyAll));
        if size != now.size && !denies {
            // Rows of the last screen may have been off this one.
            let _ = writeln!(
                tty.output,
                "the terminal's size changed: shown again from the start"
            );
            now = Showing::from_the_start(p, size);
            continue;
        }
        let Some(answer) = answer else {
            now.go_on(&line);
            continue;
        };
        return send(c, tty, p, answer, now.layout.full_shown).map(|()| None);
    }
}

/// Sends `answer` for `p` and tells how it went.
fn send(
    c: &mut Client,
    tty: &mut Tty<'_>,
    p: &Prompt,
    answer: Answer,
    full_shown: bool,
) -> Result<(), Error> {
    let id = clean::line(&p.id).text;
    match decide(c, p, answer, full_shown) {
        Ok(()) => {
            let _ = writeln!(tty.output, "{}: {id}", answer.wire());
            Ok(())
        }
        Err(Error::Refused(d)) => {
            let reason = clean::line(&d.reason).text;
            let _ = writeln!(tty.output, "not taken: {reason}");
            Ok(())
        }
        // Sent, perhaps, but no reply: sallyd may have applied it.
        Err(e) => {
            let _ = writeln!(
                tty.output,
                "the {} for {id} may have been taken (see the audit log)",
                answer.wire()
            );
            Err(e)
        }
    }
}

/// Denies `p` when the terminal gave no answer, and tells the deny as it went: a refused deny
/// leaves the prompt pending (another approver can still approve it), so it is never told as a
/// deny; one whose reply never came may have been taken. The exit code, or the connection's
/// error.
fn no_input(c: &mut Client, tty: &mut Tty<'_>, p: &Prompt) -> Result<u8, Error> {
    let id = clean::line(&p.id).text;
    match decide(c, p, Answer::Deny, false) {
        Ok(()) => {
            let _ = writeln!(tty.output, "\nno terminal input: denied {id}");
            Ok(EXIT_REFUSED)
        }
        Err(Error::Refused(d)) => {
            let reason = clean::line(&d.reason).text;
            let _ = writeln!(
                tty.output,
                "\nno terminal input: the deny for {id} was not taken: {reason}"
            );
            Ok(EXIT_FAILED)
        }
        Err(e) => {
            let _ = writeln!(
                tty.output,
                "\nno terminal input: the deny for {id} may have been taken (see the audit log)"
            );
            Err(e)
        }
    }
}

fn decide(c: &mut Client, p: &Prompt, a: Answer, full_shown: bool) -> Result<(), Error> {
    let params = json!({
        "id": p.id, "decision": a.wire(), "digest": p.digest,
        "full_shown": full_shown && a == Answer::Approve,
    });
    c.call(method::APPROVALS_DECIDE, params).map(drop)
}

#[cfg(test)]
#[path = "approve_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "approve_layout_tests.rs"]
mod layout_tests;
