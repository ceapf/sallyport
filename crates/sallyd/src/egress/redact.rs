//! Response redaction inside intercepted tunnels (RT-SEC-12; Task 9a-3; maintainer decisions 2, 3
//! and 7, the last read literally).
//!
//! Every byte covered by an occurrence of any form of any of the session's secrets is replaced
//! by the session's filler byte, and nothing else: the output has the input's length, so framing
//! and `Content-Length` never change (decision 2). A value is found in every spelling of its bytes
//! in a JSON string or a URL ([`sally_core::audit::spelling`]), its base64 and the rendered header
//! values as they are. Occurrences are found in the *original* bytes
//! and their union is replaced, so overlapping forms of two secrets are both removed whole.
//!
//! A response that can be read in more ways than the search keeps ([`TooMany`]) is refused: what
//! the search left unread could hold the value.
//!
//! The filler is the first of [`FILLERS`] that occurs in no form of the session;
//! a session where every candidate occurs is refused ([`RedactionError::NoFiller`]). So no form
//! survives redaction (decision 7, literal): an occurrence in the output that touches a replaced
//! byte holds the filler, which no form holds; one that touches none is the input's own bytes,
//! so it was found and replaced. The domain is one body, or one header line as [`headers`] scans
//! it.
//!
//! [`Stream`] does the same over a body that arrives in pieces: it holds back the last
//! `longest - 1` bytes (decision 3), the most an occurrence that is not yet complete can have
//! arrived of, and at least one, so a body's end always waits for its report; it emits a byte
//! only once no later occurrence can cover it. Its output is the
//! same for every split of the same input ([`Redaction::bytes`] is the one-shot form). Each push
//! reads only the new piece: every search keeps where it stands. The bytes it holds may be part of
//! a secret: they are wiped when the stream drops, and a growing buffer wipes the one it replaces.
//!
//! A stream also counts, per secret, the emitted bytes that any occurrence of that secret's forms
//! covers, and the emitted filler bytes in all ([`Tally`]); the response's `egress.response`
//! entry carries them, names and counts only. Its memory for this is bounded by
//! the bytes it holds, never by the body's length. So is a search's, which keeps how the bytes it
//! may still need were read: next to nothing for an ordinary value, and up to about 6 MiB for one
//! of 8 KiB that itself looks like escaped text (ARCHITECTURE §7).
#![deny(clippy::indexing_slicing)]

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use hyper::body::{Body, Bytes, Frame, SizeHint};
use hyper::http::header::{HeaderMap, HeaderValue};
use sally_core::audit::spelling::{Borders, FAMILIES, Finder, TooMany};
use sally_core::audit::{Form, Redactor, SessionForms};
use zeroize::{Zeroize, Zeroizing};

use super::meter::BoxError;

/// The filler candidates, in the order tried. Each is visible ASCII, so a
/// redacted header value stays a header value; and no encoding the forms use (base64,
/// percent-encoding, JSON escaping, a `{basic}` blob's padded standard base64) produces one
/// unless the raw value holds it.
pub const FILLERS: [u8; 8] = *b"*#~^|!$@";
/// The longest occurrence a redaction accepts: a store value is at most 8 KiB, and its longest
/// spelling (`\u00XX` for each byte) six times that.
pub const MAX_FORM: usize = 48 * 1024;

/// The most text bytes an occurrence of `form` takes.
fn longest_of(form: &Form) -> usize {
    let spelled = FAMILIES.iter().map(|f| f.longest()).max().unwrap_or(1);
    let each = if form.is_value() { spelled } else { 1 };
    form.expose().len().saturating_mul(each)
}

/// A form whose longest spelling is longer than [`MAX_FORM`]; names the secret, never the form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("secret {0}: a form can be spelled in more than {MAX_FORM} bytes")]
pub struct TooLong(pub String);

/// Why a session's forms cannot be redacted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedactionError {
    /// A form's longest spelling is longer than [`MAX_FORM`].
    #[error(transparent)]
    TooLong(#[from] TooLong),
    /// Every filler candidate occurs in some form: no filler could be told from
    /// a secret. Names no secret: it is a property of them all.
    #[error("no redaction filler: every candidate occurs in a secret form")]
    NoFiller,
}

/// The forms of a session's secrets, read in place, and the session's filler.
/// Built once per session; shared by every tunnel's streams.
pub struct Redaction {
    forms: Arc<SessionForms>,
    /// The borders of each secret's forms, in the order of `forms`.
    borders: Vec<Vec<Borders>>,
    /// Every form in lower case, for the names of headers.
    lowered: Vec<Lowered>,
    filler: u8,
    longest: usize,
    /// The same forms as `[REDACTED:NAME]` patterns, carried by the session's audit entries for
    /// the text the sandbox chose.
    audit: Arc<Redactor>,
}

/// A form in lower case; wiped on drop.
struct Lowered {
    text: Zeroizing<Vec<u8>>,
    borders: Borders,
    value: bool,
}

impl Lowered {
    fn of(form: &Form) -> Self {
        let text = Zeroizing::new(form.expose().as_bytes().to_ascii_lowercase());
        Self {
            borders: Borders::of(&text),
            text,
            value: form.is_value(),
        }
    }
}

impl fmt::Debug for Redaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redaction")
            .field("forms", &self.forms)
            .field("filler", &char::from(self.filler))
            .field("longest", &self.longest)
            .field("audit", &self.audit)
            .finish()
    }
}

impl Redaction {
    /// The redaction of `forms`, with the first filler candidate none of them holds.
    ///
    /// # Errors
    /// [`RedactionError::TooLong`] when a form's longest spelling passes [`MAX_FORM`] (checked first);
    /// [`RedactionError::NoFiller`] when every candidate occurs in a form.
    pub fn of(forms: Arc<SessionForms>) -> Result<Self, RedactionError> {
        let mut longest = 0;
        for (name, list) in forms.secrets() {
            for form in list {
                let len = longest_of(form);
                if len > MAX_FORM {
                    return Err(TooLong(name.to_owned()).into());
                }
                longest = longest.max(len);
            }
        }
        let filler = filler_for(&forms).ok_or(RedactionError::NoFiller)?;
        let borders = |f: &Form| Borders::of(f.expose().as_bytes());
        Ok(Self {
            audit: Arc::new(Redactor::from_forms([Arc::clone(&forms)])),
            borders: forms
                .secrets()
                .map(|(_, list)| list.iter().map(borders).collect())
                .collect(),
            lowered: forms
                .secrets()
                .flat_map(|(_, list)| list.iter().map(Lowered::of))
                .collect(),
            forms,
            filler,
            longest,
        })
    }

    /// The forms this redaction reads (the same allocation the session built).
    #[must_use]
    pub const fn forms(&self) -> &Arc<SessionForms> {
        &self.forms
    }

    /// The session's forms as an audit redactor, reading the same allocation: the patterns the
    /// session's egress entries carry ([`sally_core::audit::NewEntry::redacted`]), which the
    /// audit writer masks with in its one pass.
    #[must_use]
    pub const fn audit(&self) -> &Arc<Redactor> {
        &self.audit
    }

    /// The byte every covered byte becomes.
    #[must_use]
    pub const fn filler(&self) -> u8 {
        self.filler
    }

    /// The most bytes an occurrence of a form takes: a stream holds back one byte less (at least
    /// one).
    #[cfg(test)]
    pub(crate) const fn longest(&self) -> usize {
        self.longest
    }

    /// `data` with every covered byte replaced.
    ///
    /// # Errors
    /// [`TooMany`] as for [`Stream::push`].
    pub fn bytes(self: &Arc<Self>, data: &[u8]) -> Result<Vec<u8>, TooMany> {
        self.scan(data).map(|s| s.bytes)
    }

    /// `data` redacted, with the offset of its first covered byte and what was redacted.
    ///
    /// # Errors
    /// [`TooMany`] as for [`Stream::push`].
    pub fn scan(self: &Arc<Self>, data: &[u8]) -> Result<Scan, TooMany> {
        let mut s = self.stream();
        let mut bytes = s.push(data)?;
        bytes.extend(s.finish());
        Ok(Scan {
            bytes,
            first: s.first_covered(),
            tally: s.tally().clone(),
        })
    }

    /// A stream over one body.
    #[must_use]
    pub fn stream(self: &Arc<Self>) -> Stream {
        Stream {
            finders: self
                .forms
                .secrets()
                .map(|(_, list)| list.iter().map(|f| Finder::of(f.is_value())).collect())
                .collect(),
            redaction: Arc::clone(self),
            held: Zeroizing::new(Vec::new()),
            pending: Vec::new(),
            base: 0,
            first: None,
            tally: Tally::default(),
        }
    }

    /// Each secret's name with its count in `tally`, in grant order, the secrets with none left
    /// out.
    #[must_use]
    pub fn named(&self, tally: &Tally) -> Vec<(String, u64)> {
        self.forms
            .secrets()
            .zip(tally.bytes.iter().chain(std::iter::repeat(&0)))
            .filter(|(_, n)| **n > 0)
            .map(|((name, _), n)| (name.to_owned(), *n))
            .collect()
    }
}

/// The first of [`FILLERS`] that no form of `forms` holds.
fn filler_for(forms: &SessionForms) -> Option<u8> {
    FILLERS.iter().copied().find(|c| {
        !forms
            .secrets()
            .flat_map(|(_, list)| list)
            .any(|f| f.expose().as_bytes().contains(c))
    })
}

/// [`Redaction::scan`]'s result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    /// The redacted bytes.
    pub bytes: Vec<u8>,
    /// The offset of the first covered byte.
    pub first: Option<u64>,
    /// What was redacted.
    pub tally: Tally,
}

/// What a stream redacted: per secret (in grant order), the emitted bytes any occurrence of its
/// forms covers, and the emitted filler bytes in all. A byte two secrets cover
/// counts for both, so each secret's count is at most the total and the total at most their sum.
#[derive(Debug, Clone, Default)]
pub struct Tally {
    bytes: Vec<u64>,
    total: u64,
}

/// Equal when every secret's count and the total are: a secret never counted equals one
/// counted zero (re-review L2).
impl PartialEq for Tally {
    fn eq(&self, other: &Self) -> bool {
        let n = self.bytes.len().max(other.bytes.len());
        let at = |t: &Self, i: usize| t.bytes.get(i).copied().unwrap_or(0);
        self.total == other.total && (0..n).all(|i| at(self, i) == at(other, i))
    }
}

impl Eq for Tally {}

impl Tally {
    /// The bytes redacted in all.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// Adds `other`'s counts to these (a response's header lines and its body).
    pub fn add(&mut self, other: &Self) {
        let n = self.bytes.len().max(other.bytes.len());
        self.bytes.resize(n, 0);
        for (mine, theirs) in self.bytes.iter_mut().zip(&other.bytes) {
            *mine = mine.saturating_add(*theirs);
        }
        self.total = self.total.saturating_add(other.total);
    }

    fn count(&mut self, secret: usize, n: u64) {
        if self.bytes.len() <= secret {
            self.bytes.resize(secret.saturating_add(1), 0);
        }
        if let Some(c) = self.bytes.get_mut(secret) {
            *c = c.saturating_add(n);
        }
    }
}

/// One body's redaction, fed in pieces.
pub struct Stream {
    redaction: Arc<Redaction>,
    /// The search for each secret's forms, in the order of the redaction's.
    finders: Vec<Vec<Finder>>,
    /// Bytes not yet emitted, as received; wiped on drop.
    held: Zeroizing<Vec<u8>>,
    /// Per secret: the stream ranges `[start, end)` its occurrences cover and that are not yet
    /// emitted, sorted and merged.
    pending: Vec<Vec<(u64, u64)>>,
    /// The stream offset of `held[0]`.
    base: u64,
    /// The stream offset of the first covered byte emitted.
    first: Option<u64>,
    tally: Tally,
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream")
            .field("held", &self.held.len())
            .field("base", &self.base)
            .field("tally", &self.tally)
            .finish_non_exhaustive()
    }
}

impl Stream {
    /// Takes the next piece; returns the bytes no later occurrence can cover, redacted.
    ///
    /// # Errors
    /// [`TooMany`] when the body can be read in more ways than the search for a value keeps, and
    /// at every later piece. What was held is discarded ([`Self::discard`]), and `piece` with it.
    pub fn push(&mut self, piece: &[u8]) -> Result<Vec<u8>, TooMany> {
        if let Err(e) = self.search(piece) {
            self.discard();
            return Err(e);
        }
        append_wiped(&mut self.held, piece);
        // At least one byte stays back, so a body's end always passes through `finish` and its
        // report, even when the longest form is one byte (re-review L2).
        let keep = self.redaction.longest.saturating_sub(1).max(1);
        Ok(self.emit(self.held.len().saturating_sub(keep)))
    }

    /// The end of the body: everything still held, redacted.
    #[must_use]
    pub fn finish(&mut self) -> Vec<u8> {
        self.emit(self.held.len())
    }

    /// The stream offset of the first covered byte emitted so far.
    #[must_use]
    pub const fn first_covered(&self) -> Option<u64> {
        self.first
    }

    /// What the bytes emitted so far redacted.
    #[must_use]
    pub const fn tally(&self) -> &Tally {
        &self.tally
    }

    /// Bytes held back, not yet emitted.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Drops everything held, wiped and uncounted: the body failed or was cut, so nothing more
    /// is emitted.
    pub fn discard(&mut self) {
        self.held.zeroize();
        self.pending.clear();
    }

    /// Reads `piece` for every form, and keeps the ranges each secret's occurrences cover.
    fn search(&mut self, piece: &[u8]) -> Result<(), TooMany> {
        let redaction = &self.redaction;
        self.pending.resize_with(self.finders.len(), Vec::new);
        for ((finders, ranges), ((_, forms), borders)) in self
            .finders
            .iter_mut()
            .zip(&mut self.pending)
            .zip(redaction.forms.secrets().zip(&redaction.borders))
        {
            for ((finder, form), borders) in finders.iter_mut().zip(forms).zip(borders) {
                finder.push(borders, form.expose().as_bytes(), piece, ranges)?;
            }
            merge(ranges);
        }
        Ok(())
    }

    /// Emits the first `n` held bytes, covered ones as the filler, and counts them.
    fn emit(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        out.extend(self.held.drain(..n));
        let (base, end) = (self.base, self.base.saturating_add(as_u64(n)));
        // The covered part of what goes out, whichever secrets cover it.
        let mut covered = Vec::new();
        for (secret, ranges) in self.pending.iter_mut().enumerate() {
            let mut emitted = 0u64;
            // A range that begins later gives an empty one, left out below.
            ranges.retain_mut(|(s, e)| {
                let (from, to) = ((*s).min(end), (*e).min(end));
                covered.push((from, to));
                emitted = emitted.saturating_add(to.saturating_sub(from));
                *s = (*s).max(end);
                *e > end
            });
            self.tally.count(secret, emitted);
        }
        merge(&mut covered);
        for (s, e) in covered.into_iter().filter(|(s, e)| s != e) {
            self.first.get_or_insert(s);
            self.tally.total = self.tally.total.saturating_add(e.saturating_sub(s));
            if let Some(bytes) = out.get_mut(as_usize(s, base)..as_usize(e, base)) {
                bytes.fill(self.redaction.filler);
            }
        }
        self.base = end;
        out
    }
}

/// Sorts `ranges` and joins those that overlap or touch.
fn merge(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        let joins = next.0 <= last.1;
        if joins {
            last.1 = last.1.max(next.1);
        }
        joins
    });
}

/// The offset of `at` in a buffer that begins at `base`.
fn as_usize(at: u64, base: u64) -> usize {
    usize::try_from(at.saturating_sub(base)).unwrap_or(usize::MAX)
}

fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// How a [`Redacted`] body ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The upstream body ended and everything was emitted.
    Complete,
    /// The body failed or was cut at its cap; what was held is discarded.
    Cut,
    /// The body can be read in more ways than the search for a value keeps ([`TooMany`]); what
    /// was held is discarded.
    TooMany,
    /// The body was dropped before it ended (the client went away, the tunnel timed out or the
    /// session stopped).
    Dropped,
}

/// The work [`OnRedacted::ended`] returns: `true` once it succeeded.
pub type Report = Pin<Box<dyn Future<Output = bool> + Send>>;

/// Told once when a [`Redacted`] body ends or is dropped, with what it redacted (the
/// response's `egress.response` entry).
pub trait OnRedacted: Send + Sync + 'static {
    /// The body ended `how`, having redacted `tally`. For every end but
    /// [`Ending::Dropped`] the returned work finishes before the end reaches the client, and a
    /// `false` turns the end into an error. For [`Ending::Dropped`] there is nobody to wait: the
    /// returned work is dropped, so an implementation spawns what must still happen.
    fn ended(&self, how: Ending, tally: Tally) -> Option<Report>;
}

/// The error a [`Redacted`] body stops with when its end could not be reported.
#[derive(Debug, thiserror::Error)]
#[error("the response's audit entry could not be written")]
pub struct Unreported;

/// What a [`Redacted`] body returns once its end is reported.
enum Tail {
    Data(Bytes),
    End,
    Error(BoxError),
}

/// A response body redacted as it streams. It wraps the capped body, so the cap
/// counts upstream bytes. Data frames pass through the [`Stream`]; any other frame is dropped. A
/// complete end flushes what is held; an error (the body failed or was cut at its cap) discards
/// it, wiped. Either way the end is reported ([`OnRedacted`]) before it reaches the client, and
/// a body dropped before its end reports that too.
pub struct Redacted<B> {
    inner: B,
    stream: Stream,
    /// What the response's header lines redacted.
    seed: Tally,
    on_end: Arc<dyn OnRedacted>,
    reported: bool,
    /// The report in flight and what follows it.
    reporting: Option<(Report, Tail)>,
    /// The final data frame went out; the end follows.
    last: bool,
    done: bool,
}

impl<B> Redacted<B> {
    /// Redacts `inner` with `redaction`; `seed` is what the head's redaction counted.
    pub fn new(
        inner: B,
        redaction: &Arc<Redaction>,
        seed: Tally,
        on_end: Arc<dyn OnRedacted>,
    ) -> Self {
        Self::over(inner, redaction, seed, on_end)
    }

    /// [`Self::new`]'s work, in a function cargo-mutants mutates (it leaves `new` alone; #87).
    fn over(
        inner: B,
        redaction: &Arc<Redaction>,
        seed: Tally,
        on_end: Arc<dyn OnRedacted>,
    ) -> Self {
        Self {
            inner,
            stream: redaction.stream(),
            seed,
            on_end,
            reported: false,
            reporting: None,
            last: false,
            done: false,
        }
    }

    /// The end was reported already (a body known empty at head time, whose entry the head's
    /// handler wrote): nothing more is reported.
    #[must_use]
    pub const fn reported(mut self) -> Self {
        self.reported = true;
        self
    }

    /// Reports `how` (once). With work to wait for, keeps it and `tail` and returns `None`;
    /// otherwise returns what `tail` releases.
    fn report(
        &mut self,
        how: Ending,
        tail: Tail,
    ) -> Option<Option<Result<Frame<Bytes>, BoxError>>> {
        let mut tally = self.seed.clone();
        tally.add(self.stream.tally());
        let work = if self.reported {
            None
        } else {
            self.reported = true;
            self.on_end.ended(how, tally)
        };
        match work {
            Some(w) => {
                self.reporting = Some((w, tail));
                None
            }
            None => Some(self.release(tail)),
        }
    }

    fn release(&mut self, tail: Tail) -> Option<Result<Frame<Bytes>, BoxError>> {
        match tail {
            Tail::Data(b) => {
                self.last = true;
                Some(Ok(Frame::data(b)))
            }
            Tail::End => {
                self.done = true;
                None
            }
            Tail::Error(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl<B> Drop for Redacted<B> {
    fn drop(&mut self) {
        if !self.reported {
            self.reported = true;
            let mut tally = self.seed.clone();
            tally.add(self.stream.tally());
            drop(self.on_end.ended(Ending::Dropped, tally));
        }
    }
}

impl<B> Body for Redacted<B>
where
    B: Body<Data = Bytes, Error = BoxError> + Unpin,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            if let Some((work, _)) = this.reporting.as_mut() {
                let ok = ready!(work.as_mut().poll(cx));
                let Some((_, tail)) = this.reporting.take() else {
                    continue;
                };
                if !ok {
                    this.done = true;
                    return Poll::Ready(Some(Err(Box::new(Unreported))));
                }
                return Poll::Ready(this.release(tail));
            }
            if this.done {
                return Poll::Ready(None);
            }
            if this.last {
                this.done = true;
                return Poll::Ready(None);
            }
            match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    match this.stream.push(&data) {
                        Ok(out) if out.is_empty() => {}
                        Ok(out) => {
                            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                        }
                        Err(e) => {
                            let tail = Tail::Error(Box::new(e));
                            if let Some(now) = this.report(Ending::TooMany, tail) {
                                return Poll::Ready(now);
                            }
                        }
                    }
                }
                Some(Err(e)) => {
                    this.stream.discard();
                    if let Some(now) = this.report(Ending::Cut, Tail::Error(e)) {
                        return Poll::Ready(now);
                    }
                }
                None => {
                    let out = this.stream.finish();
                    let tail = if out.is_empty() {
                        Tail::End
                    } else {
                        Tail::Data(Bytes::from(out))
                    };
                    if let Some(now) = this.report(Ending::Complete, tail) {
                        return Poll::Ready(now);
                    }
                }
            }
        }
    }

    /// Ended, or nothing more can come: the end is reported, the inner body is at its end and
    /// nothing is held (an empty body, such as a 304's, is then known empty before it is
    /// polled, as hyper needs).
    fn is_end_stream(&self) -> bool {
        self.done
            || (self.reported
                && self.reporting.is_none()
                && !self.last
                && self.stream.held() == 0
                && self.inner.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        if self.is_end_stream() {
            return SizeHint::with_exact(0);
        }
        let inner = self.inner.size_hint();
        // Bytes held, or already taken out for the last frame a pending report holds back.
        let last = match &self.reporting {
            Some((_, Tail::Data(b))) => b.len(),
            _ => 0,
        };
        let held = as_u64(self.stream.held().saturating_add(last));
        let mut hint = SizeHint::new();
        hint.set_lower(inner.lower().saturating_add(held));
        if let Some(upper) = inner.upper() {
            hint.set_upper(upper.saturating_add(held));
        }
        hint
    }
}

/// A form of a session secret reaches into a header line's name or its `: ` separator, or the
/// redacted value is no header value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a response header echoes a secret where it cannot be redacted")]
pub struct Echoed;

/// The response headers with every value redacted, and what was redacted. Each header is
/// scanned as the line hyper writes (`name: value`, the name lower-cased), so a form that
/// straddles the name and the value is found; a form is also looked for in the
/// name and separator ignoring ASCII case, since hyper lower-cases what the upstream sent
/// (security review L2).
///
/// # Errors
/// [`Echoed`] when a covered byte lies in a name or its separator, or a redacted value is no
/// header value.
pub fn headers(r: &Arc<Redaction>, headers: &HeaderMap) -> Result<(HeaderMap, Tally), Echoed> {
    let mut out = HeaderMap::with_capacity(headers.len());
    let mut tally = Tally::default();
    for (name, value) in headers {
        let lead = name.as_str().len().saturating_add(2);
        let mut line = Zeroizing::new(Vec::with_capacity(lead.saturating_add(value.len())));
        line.extend_from_slice(name.as_str().as_bytes());
        line.extend_from_slice(b": ");
        line.extend_from_slice(value.as_bytes());
        if in_lead_any_case(r, &line, lead) {
            return Err(Echoed);
        }
        let scan = r.scan(&line).map_err(|TooMany| Echoed)?;
        let v = match scan.first {
            None => value.clone(),
            Some(first) => redacted_value(&scan.bytes, first, lead)?,
        };
        tally.add(&scan.tally);
        out.append(name.clone(), v);
    }
    Ok((out, tally))
}

/// The value of a redacted header `line` whose first covered byte is at `first`: [`Echoed`]
/// when that byte lies in the name or separator (its first `lead` bytes) or what follows them
/// is no header value. [`in_lead_any_case`] refuses such a line first; this check stands on
/// its own.
fn redacted_value(line: &[u8], first: u64, lead: usize) -> Result<HeaderValue, Echoed> {
    if first < as_u64(lead) {
        return Err(Echoed);
    }
    HeaderValue::from_bytes(line.get(lead..).unwrap_or_default()).map_err(|_| Echoed)
}

/// Whether a form occurs in `line`, ignoring ASCII case, starting within its first `lead`
/// bytes (the name and the separator); so does a line that can be read in too many ways. Held
/// through a session by RT-SEC-06's header-name leg.
fn in_lead_any_case(r: &Redaction, line: &[u8], lead: usize) -> bool {
    // No occurrence that starts later matters, and none is longer than the longest.
    let reach = lead.saturating_add(r.longest).min(line.len());
    let line = Zeroizing::new(line.get(..reach).unwrap_or(line).to_ascii_lowercase());
    r.lowered.iter().any(|form| {
        let mut found = Vec::new();
        Finder::folded(form.value)
            .push(&form.borders, &form.text, &line, &mut found)
            .is_err()
            || found.iter().any(|(start, _)| *start < as_u64(lead))
    })
}

/// Appends `piece` to `held`; a buffer too small is replaced by a larger one and the old one is
/// wiped as it drops, so no copy of held bytes is left behind in freed memory.
pub(super) fn append_wiped(held: &mut Zeroizing<Vec<u8>>, piece: &[u8]) {
    let need = held.len().saturating_add(piece.len());
    if need > held.capacity() {
        let mut grown = Zeroizing::new(Vec::with_capacity(
            need.max(held.capacity().saturating_mul(2)),
        ));
        grown.extend_from_slice(held);
        *held = grown;
    }
    held.extend_from_slice(piece);
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
