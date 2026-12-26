//! Fitting an entry's args under [`MAX_ARGS_BYTES`] (RT-AUD-05). An entry never loses the args
//! the daemon chose because a text the sandbox chose is long: when the resolved args are over the
//! cap, the declared texts are cut lower, each by its own style at a smaller `max` on the same
//! masked whole text, until the args fit. Args at or under the cap are stored exactly as resolved.
//!
//! The split: `F` is the size of the args with every declared text empty and the
//! [`FITTED_KEY`] object present, after the whole-args pass; `B`, the cap less `F`, is shared
//! among the texts (each element of a list on its own), smallest first, each taking at most an
//! equal share of what is left, so what one text does not use passes to the next. When `F`
//! alone is over the cap, the largest undeclared top-level values are replaced, one at a time,
//! by a truncation marker of their own until it fits. The whole args become the marker only
//! when the keys and those markers alone are over the cap, or the args are not an object.
//!
//! A fitted entry carries `"fitted": {"bytes": N, "sha256": H}`, `N` and `H` the size and the
//! SHA-256 of the args it would have stored whole, and its `args_sha256` is the SHA-256 of the
//! args it stores, so the verifier checks a fitted entry as any other. `fitted` is inserted
//! after the whole-args pass, so its hash stays as computed; its numbers are the writer's own
//! (a size a sandbox can steer could spell a numeric value, which tells it nothing it chose not
//! to send). A text cut by the fit says so only through `fitted` when its style has no cut
//! key, and a text with no room left is stored empty.

use serde_json::{Map, Value, json};

use super::declared::{Declared, Shape, masked_whole};
use super::entry::{MAX_ARGS_BYTES, sha256_hex, truncation_marker};
use super::redact::Masks;
use crate::text::{self, Style};

/// The key of the object a fitted entry carries; no builder may use it.
pub const FITTED_KEY: &str = "fitted";

/// The args an entry stores, and the SHA-256 its `args_sha256` carries.
pub(super) struct Stored {
    /// The args as stored.
    pub(super) args: Value,
    /// The SHA-256 of the stored args, or of the whole args when they are the whole-args marker
    /// alone.
    pub(super) sha256: String,
}

/// The args the writer stores for `args` and `texts` under `masks`: as resolved when they fit,
/// fitted when they do not, the truncation marker when they cannot be fitted. `mark` holds the
/// writer's own args of a late entry (`super::late`), empty for any other: they are in the whole
/// args, count toward the cap and are never cut. A marker that carries them is hashed as stored,
/// so the verifier checks it as any other args, and holds the whole args' hash under
/// [`FITTED_KEY`].
pub(super) fn stored(
    args: &Value,
    texts: &[Declared],
    masks: &Masks<'_>,
    mark: &Map<String, Value>,
) -> Stored {
    let whole = with_own(super::declared::resolve(args, texts, masks), mark);
    let line = serialized(&whole);
    let sha256 = sha256_hex(line.as_bytes());
    if line.len() <= MAX_ARGS_BYTES {
        return Stored {
            args: whole,
            sha256,
        };
    }
    let mut own = mark.clone();
    own.insert(
        FITTED_KEY.to_owned(),
        json!({ "bytes": line.len(), "sha256": sha256 }),
    );
    match fit(args, texts, masks, &own) {
        Some(args) => Stored {
            sha256: sha256_hex(serialized(&args).as_bytes()),
            args,
        },
        None if mark.is_empty() => Stored {
            args: truncation_marker(line.len()),
            sha256,
        },
        None => {
            let args = with_own(truncation_marker(line.len()), &own);
            Stored {
                sha256: sha256_hex(serialized(&args).as_bytes()),
                args,
            }
        }
    }
}

/// `args` with the writer's `own` beside them. No args become an object of `own` alone, unless it
/// is empty; args that are not an object stay as they are.
fn with_own(args: Value, own: &Map<String, Value>) -> Value {
    if own.is_empty() {
        return args;
    }
    let mut map = match args {
        Value::Object(m) => m,
        Value::Null => Map::new(),
        other => return other,
    };
    map.extend(own.clone());
    Value::Object(map)
}

/// `v` as the line holds it.
fn serialized(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

/// The bytes `s` adds to a line beyond an empty string.
fn cost(s: &str) -> usize {
    serialized(&Value::from(s)).len().saturating_sub(2)
}

/// Where a declared unit's text goes.
struct Slot {
    key: &'static str,
    /// The element of a list.
    index: Option<usize>,
    /// The boolean that says whether the text was cut.
    cut_key: Option<&'static str>,
}

/// How a unit's masked whole text is cut.
#[derive(Clone, Copy)]
enum Cut {
    /// By its style at a smaller `max`.
    Styled(Style),
    /// By [`text::cut_escaped`] at a smaller `max` (an assembled composite text).
    Escaped(usize),
}

/// One unit of the split: a styled text, a composite text or one element of a list.
struct Unit {
    slot: Slot,
    masked: String,
    cut: Cut,
    /// What the entry would store for it whole.
    full: Shown,
}

/// A unit's text as stored, whether it is not the whole masked text, and what it adds to the
/// stored line after the whole-args pass.
#[derive(Clone)]
struct Shown {
    text: String,
    cut: bool,
    /// Measured on the text as the pass leaves it: escaping can spell a form the masked text
    /// did not hold (a quote shown as `\x22`), and the pass may replace it with a longer marker.
    bytes: usize,
}

impl Shown {
    /// An empty text, `cut` saying whether the unit's text was not empty.
    const fn empty(cut: bool) -> Self {
        Self {
            text: String::new(),
            cut,
            bytes: 0,
        }
    }
}

/// `masked` cut by `cut` at `max`, measured after the whole-args pass under `masks`.
fn show(masked: &str, cut: Cut, max: usize, masks: &Masks<'_>) -> Shown {
    let (text, was_cut) = match cut {
        Cut::Styled(style) => text::styled(masked, with_max(style, max)),
        Cut::Escaped(_) => text::cut_escaped(masked, max),
    };
    Shown {
        bytes: cost(&masks.redact_str(&text)),
        text,
        cut: was_cut,
    }
}

impl Cut {
    /// The `max` the declaration gave.
    const fn max(self) -> usize {
        match self {
            Self::Styled(s) => style_max(s),
            Self::Escaped(m) => m,
        }
    }
}

/// `style`'s `max`.
const fn style_max(style: Style) -> usize {
    match style {
        Style::Hex { max }
        | Style::HexCounted { max }
        | Style::Text { max, .. }
        | Style::Plain { max } => max,
    }
}

/// `style` with `max` in place of its own.
const fn with_max(style: Style, max: usize) -> Style {
    match style {
        Style::Hex { .. } => Style::Hex { max },
        Style::HexCounted { .. } => Style::HexCounted { max },
        Style::Text { quote, .. } => Style::Text { max, quote },
        Style::Plain { .. } => Style::Plain { max },
    }
}

impl Unit {
    fn of(slot: Slot, masked: String, cut: Cut, masks: &Masks<'_>) -> Self {
        let full = show(&masked, cut, cut.max(), masks);
        Self {
            slot,
            masked,
            cut,
            full,
        }
    }

    /// The longest cut of the text that adds at most `share` bytes once stored: the whole when
    /// it fits, else the largest smaller `max` found to fit, else an empty text.
    fn within(&self, share: usize, masks: &Masks<'_>) -> Shown {
        if self.full.bytes <= share {
            return self.full.clone();
        }
        let fits = |max: usize| {
            let s = show(&self.masked, self.cut, max, masks);
            (s.bytes <= share).then_some(s)
        };
        let Some(mut best) = fits(0) else {
            return Shown::empty(true);
        };
        let (mut lo, mut hi) = (0usize, self.cut.max());
        while lo < hi {
            let mid = lo.saturating_add(hi.saturating_sub(lo).div_ceil(2));
            if let Some(s) = fits(mid) {
                best = s;
                lo = mid;
            } else {
                hi = mid.saturating_sub(1);
            }
        }
        best
    }
}

/// Every unit of `texts`, in declaration order, each masked whole once.
fn units(texts: &[Declared], masks: &Masks<'_>) -> Vec<Unit> {
    let mut out = Vec::new();
    for d in texts {
        let slot = |index, cut_key| Slot {
            key: d.key,
            index,
            cut_key,
        };
        match &d.shape {
            Shape::Styled { style, cut_key, .. } => {
                let masked = masked_whole(d, masks)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let cut = Cut::Styled(*style);
                out.push(Unit::of(slot(None, *cut_key), masked, cut, masks));
            }
            Shape::Pieces { max, .. } => {
                let masked = masked_whole(d, masks)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                out.push(Unit::of(
                    slot(None, None),
                    masked,
                    Cut::Escaped(*max),
                    masks,
                ));
            }
            Shape::List { style, .. } => {
                for (i, masked) in masked_whole(d, masks).into_iter().enumerate() {
                    let cut = Cut::Styled(*style);
                    out.push(Unit::of(slot(Some(i), None), masked, cut, masks));
                }
            }
        }
    }
    out
}

/// The args stored with each unit shown as `shown` (in the order of `units`), after the
/// whole-args pass, with the writer's `own` args beside them.
fn assembled(
    base: &Map<String, Value>,
    texts: &[Declared],
    units: &[Unit],
    shown: &[Shown],
    masks: &Masks<'_>,
    own: &Map<String, Value>,
) -> Value {
    let mut map = base.clone();
    for d in texts {
        if let Shape::List { raws, .. } = &d.shape {
            map.insert(
                d.key.to_owned(),
                Value::Array(vec![Value::from(""); raws.len()]),
            );
        }
    }
    for (u, s) in units.iter().zip(shown) {
        let text = Value::from(s.text.as_str());
        match u.slot.index {
            Some(i) => {
                if let Some(e) = map.get_mut(u.slot.key).and_then(|a| a.get_mut(i)) {
                    *e = text;
                }
            }
            None => {
                map.insert(u.slot.key.to_owned(), text);
            }
        }
        if let Some(k) = u.slot.cut_key {
            map.insert(k.to_owned(), Value::from(s.cut));
        }
    }
    with_own(masks.redact_value(&Value::Object(map)), own)
}

/// The args fitted under the cap with the writer's `own` beside them, or `None` when only the
/// whole-args marker fits.
fn fit(
    args: &Value,
    texts: &[Declared],
    masks: &Masks<'_>,
    own: &Map<String, Value>,
) -> Option<Value> {
    let mut base = match args {
        Value::Object(m) => m.clone(),
        Value::Null => Map::new(),
        _ => return None,
    };
    let units = units(texts, masks);
    let declared: Vec<&str> = texts.iter().flat_map(Declared::keys).collect();
    let mut largest: Vec<(String, usize)> = base
        .iter()
        .filter(|(k, _)| !declared.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), serialized(&masks.redact_value(v)).len()))
        .collect();
    largest.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
    let mut largest = largest.into_iter();
    loop {
        if let Some(v) = split(&base, texts, &units, masks, own) {
            return Some(v);
        }
        loop {
            let (key, bytes) = largest.next()?;
            let marker = truncation_marker(bytes);
            if bytes > serialized(&marker).len() {
                base.insert(key, marker);
                break;
            }
        }
    }
}

/// The split of what the cap leaves among the units, or `None` when the args do not fit.
fn split(
    base: &Map<String, Value>,
    texts: &[Declared],
    units: &[Unit],
    masks: &Masks<'_>,
    own: &Map<String, Value>,
) -> Option<Value> {
    let mut shown = vec![Shown::empty(false); units.len()];
    let floor = serialized(&assembled(base, texts, units, &shown, masks, own)).len();
    let mut left = MAX_ARGS_BYTES.checked_sub(floor)?;
    let mut order: Vec<(usize, &Unit)> = units.iter().enumerate().collect();
    order.sort_by_key(|(_, u)| u.full.bytes);
    let count = order.len();
    for (done, (i, u)) in order.into_iter().enumerate() {
        let s = u.within(left / count.saturating_sub(done).max(1), masks);
        left = left.saturating_sub(s.bytes);
        if let Some(slot) = shown.get_mut(i) {
            *slot = s;
        }
    }
    let v = assembled(base, texts, units, &shown, masks, own);
    (serialized(&v).len() <= MAX_ARGS_BYTES).then_some(v)
}

#[cfg(test)]
#[path = "fit_tests.rs"]
mod tests;
