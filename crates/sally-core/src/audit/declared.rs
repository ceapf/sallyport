//! Texts an audit entry declares beside its args: text a sandbox
//! chose, which must be cut and escaped before it is logged. They are resolved when the entry is
//! prepared, before it asks for the writer, and again by the writer if its redactor is another
//! one by then: each raw text is masked whole with the current redactor and the patterns the entry
//! carries for its session, in one pass, then cut and escaped in its
//! [`Style`], then inserted into the args, and then the whole args are redacted by the same set.
//! So no cut can split a form of a live session's secret and no escape can rewrite one,
//! whichever session's entry holds it. A style's `max` is an upper bound: an entry over the
//! args cap has its texts cut lower to fit (`fit`), from the same masked whole text.
//!
//! A composite text (the approval action text) is a list of [`Piece`]s: daemon-chosen literals
//! pass through; each raw piece is masked whole and escaped with `"` as `\"`; the assembled text
//! is cut once, never inside an escape, and its tail hash is of the masked text.

use std::borrow::Cow;
use std::sync::Arc;

use serde_json::{Map, Value};

use super::fit::FITTED_KEY;
use super::late::{LATE_KEY, WAITED_KEY};
use super::redact::Masks;
use crate::text::{self, Style};

/// One piece of a composite text.
#[derive(Clone)]
pub enum Piece {
    /// Text the daemon chose (fixed words, numbers it counted, digests), passed through as is.
    /// It is meant to be printable ASCII (nothing checks it): it is never escaped. The cut keeps
    /// a stray character outside ASCII whole ([`text::cut_escaped`]) unless a `\` in the literal
    /// runs into it.
    Literal(String),
    /// Text the sandbox chose: masked whole, then escaped with `"` written as `\"`.
    Raw(Arc<str>),
}

/// The shape of one declared text.
#[derive(Clone)]
pub(super) enum Shape {
    /// One raw text in a style; `cut_key`, when set, names a boolean arg that says whether the
    /// masked text was cut.
    Styled {
        raw: Arc<str>,
        style: Style,
        cut_key: Option<&'static str>,
    },
    /// A composite text, cut by [`text::cut_escaped`] at `max` bytes once assembled.
    Pieces { pieces: Vec<Piece>, max: usize },
    /// A list of raw texts, written as a JSON array in order, each masked whole and then styled
    /// on its own. Elements are never joined, so no cut spans two of them; a
    /// value split across two elements is a form in neither, as across two args.
    List { raws: Vec<Arc<str>>, style: Style },
}

/// One declared text: the arg it fills and how.
#[derive(Clone)]
pub(super) struct Declared {
    pub(super) key: &'static str,
    pub(super) shape: Shape,
}

impl Declared {
    /// The args this text fills.
    pub(super) fn keys(&self) -> impl Iterator<Item = &'static str> {
        let cut = match &self.shape {
            Shape::Styled { cut_key, .. } => *cut_key,
            Shape::Pieces { .. } | Shape::List { .. } => None,
        };
        std::iter::once(self.key).chain(cut)
    }

    /// Writes this text into `args`: masked whole, then cut and escaped.
    fn fill(&self, redactor: &Masks<'_>, args: &mut Map<String, Value>) {
        let whole = masked_whole(self, redactor);
        match &self.shape {
            Shape::Styled { style, cut_key, .. } => {
                let masked = whole.first().map_or("", String::as_str);
                let (shown, cut) = text::styled(masked, *style);
                args.insert(self.key.to_owned(), Value::from(shown));
                if let Some(k) = cut_key {
                    args.insert((*k).to_owned(), Value::from(cut));
                }
            }
            Shape::Pieces { max, .. } => {
                let masked = whole.first().map_or("", String::as_str);
                let (shown, _) = text::cut_escaped(masked, *max);
                args.insert(self.key.to_owned(), Value::from(shown));
            }
            Shape::List { style, .. } => {
                let shown: Vec<Value> = whole
                    .iter()
                    .map(|m| Value::from(text::styled(m, *style).0))
                    .collect();
                args.insert(self.key.to_owned(), Value::Array(shown));
            }
        }
    }
}

/// `d`'s text masked whole by `masks`, before any cut or escape: one text for a styled or a
/// composite text (the composite assembled, each raw piece escaped), one per element of a list.
pub(super) fn masked_whole(d: &Declared, masks: &Masks<'_>) -> Vec<String> {
    let mask = |raw: &str| masks.redact_str(raw).into_owned();
    match &d.shape {
        Shape::Styled { raw, .. } => vec![mask(raw)],
        // TODO(#174): stream the escape and the digest past `max`; the mask stays whole.
        Shape::Pieces { pieces, .. } => vec![assemble(pieces, |r| masks.redact_str(r))],
        Shape::List { raws, .. } => raws.iter().map(|r| mask(r)).collect(),
    }
}

/// `pieces` as one text, unmasked and uncut: literals as they are, each raw piece escaped with
/// `"` as `\"`. The approval prompt a human reads is this text; the audit
/// entry declares the same pieces, which the writer masks before it assembles and cuts them.
#[must_use]
pub fn assembled(pieces: &[Piece]) -> String {
    assemble(pieces, Cow::Borrowed)
}

/// `pieces` as one text, each raw piece through `mask` before it is escaped. The whole text is
/// built, bounded by the tool-call frame cap (TODO(#174)).
fn assemble<'a>(pieces: &'a [Piece], mask: impl Fn(&'a str) -> Cow<'a, str>) -> String {
    let mut whole = String::new();
    for p in pieces {
        match p {
            Piece::Literal(l) => whole.push_str(l),
            Piece::Raw(r) => whole.push_str(&text::escape_backslash_quoted(mask(r).as_bytes())),
        }
    }
    whole
}

/// The final args of an entry: `args` with every declared text filled in, then redacted whole.
/// A declared key replaces an arg of the same name (the writer refuses such an entry first, see
/// [`collides`]); args that are not an object are replaced by an object of the texts.
pub(super) fn resolve(args: &Value, texts: &[Declared], redactor: &Masks<'_>) -> Value {
    if texts.is_empty() {
        return redactor.redact_value(args);
    }
    let mut map = match args {
        Value::Object(m) => m.clone(),
        _ => Map::new(),
    };
    for d in texts {
        d.fill(redactor, &mut map);
    }
    redactor.redact_value(&Value::Object(map))
}

/// The keys that only the writer writes.
const WRITERS_KEYS: [&str; 3] = [FITTED_KEY, LATE_KEY, WAITED_KEY];

/// Whether declared texts clash with `args` or with each other: a key used twice, or args that
/// are neither null nor an object while texts are declared; or whether an arg or a declared
/// text uses one of [`WRITERS_KEYS`].
pub(super) fn collides(args: &Value, texts: &[Declared]) -> bool {
    let reserved = WRITERS_KEYS.iter().any(|k| args.get(k).is_some())
        || texts
            .iter()
            .flat_map(Declared::keys)
            .any(|k| WRITERS_KEYS.contains(&k));
    if reserved {
        return true;
    }
    if texts.is_empty() {
        return false;
    }
    let mut seen: Vec<&str> = Vec::new();
    for k in texts.iter().flat_map(Declared::keys) {
        if seen.contains(&k) {
            return true;
        }
        seen.push(k);
    }
    match args {
        Value::Null => false,
        Value::Object(m) => seen.iter().any(|k| m.contains_key(*k)),
        _ => true,
    }
}

#[cfg(test)]
#[path = "declared_tests.rs"]
mod tests;
