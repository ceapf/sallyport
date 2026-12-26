//! Redaction of secret values in audit arguments (SI-3, SI-4; RT-SEC-07, RT-SEC-15; ARCHITECTURE
//! §7, Redaction).
//!
//! For every secret the redactor finds the value in every spelling of its bytes in a JSON string
//! or a URL, mixed freely ([`super::spelling`]), and its base64 in all three alignments and both
//! alphabets, trimmed to the characters that depend only on the secret and not on neighbouring
//! bytes, so the base64 of *any* string containing the secret is caught. Base64 patterns shorter
//! than [`MIN_BASE64_PATTERN`] characters are skipped as too collision-prone (the store warns when
//! a value is under 16 bytes). Matches are replaced by `[REDACTED:NAME]`. A text that can be read
//! in more ways than the search keeps goes whole.
//!
//! [`SessionForms`] gives the same value and the same patterns to the token proxy's response
//! redaction, so the two cannot drift; the proxy adds the grant-specific ones itself: each
//! injected header value, and for a `{basic}` grant its [`basic_credential`] blob, padded and
//! unpadded.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::spelling::{Borders, FAMILIES, TooMany, occurrences_of};
use crate::secrets::Secret;

/// Base64 patterns shorter than this many characters are not used.
pub const MIN_BASE64_PATTERN: usize = 12;
/// Nesting beyond this is replaced wholesale.
const MAX_DEPTH: usize = 32;
const DEEP_MARKER: &str = "[REDACTED:too-deep]";
/// What a text becomes that can be read in more ways than the search keeps ([`TooMany`]).
const READINGS_MARKER: &str = "[REDACTED:too-many-readings]";

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Where a pattern's text lives: owned by the redactor ([`Redactor::new`]), or read in place
/// from one of the sessions' forms it holds ([`Redactor::from_forms`]; never copied).
enum Needle {
    Owned(Secret<String>),
    Held {
        set: usize,
        secret: usize,
        form: usize,
    },
}

struct Pattern {
    needle: Needle,
    /// Whether the needle is a value, found in every spelling; the other patterns are found as
    /// they are.
    value: bool,
    placeholder: String,
}

/// Whether `patterns` find all that a pattern `needle` would: they hold it, and as a value if it
/// is one.
fn known(patterns: &[Pattern], held: &[Arc<SessionForms>], needle: &str, value: bool) -> bool {
    patterns
        .iter()
        .any(|p| (p.value || !value) && text(held, &p.needle) == Some(needle))
}

/// The text of `needle`: its own, or the form it points at in `held`.
fn text<'r>(held: &'r [Arc<SessionForms>], needle: &'r Needle) -> Option<&'r str> {
    match needle {
        Needle::Owned(s) => Some(s.expose().as_str()),
        Needle::Held { set, secret, form } => held
            .get(*set)
            .and_then(|f| f.secrets.get(*secret))
            .and_then(|(_, list)| list.get(*form))
            .map(|s| s.expose().as_str()),
    }
}

/// The start of every occurrence of `needle` in `s`, overlapping ones included, so a form
/// whose start repeats at its end is found at every place it occurs (RT-SEC-15). A
/// prefix-function (Knuth-Morris-Pratt) search on bytes: the text's length plus the
/// needle's, whatever the needle's period. The table is built for this call only and wiped
/// after it. An empty needle has no occurrence.
///
/// A byte match is a character match: a form is whole UTF-8 and never starts with a
/// continuation byte, so a match in UTF-8 text starts and ends on a character boundary.
fn occurrences(s: &str, needle: &str) -> Vec<usize> {
    let (text, pat) = (s.as_bytes(), needle.as_bytes());
    let mut found = Vec::new();
    if pat.is_empty() {
        return found;
    }
    // fail[i]: the length of the longest proper prefix of pat[..=i] that is also its suffix.
    let mut fail: Zeroizing<Vec<usize>> = Zeroizing::new(vec![0; pat.len()]);
    let mut k = 0usize;
    for i in 1..pat.len() {
        while k > 0 && pat.get(i) != pat.get(k) {
            k = fail.get(k.saturating_sub(1)).copied().unwrap_or(0);
        }
        if pat.get(i) == pat.get(k) {
            k = k.saturating_add(1);
        }
        if let Some(f) = fail.get_mut(i) {
            *f = k;
        }
    }
    let mut k = 0usize;
    for (i, b) in text.iter().enumerate() {
        while k > 0 && pat.get(k) != Some(b) {
            k = fail.get(k.saturating_sub(1)).copied().unwrap_or(0);
        }
        if pat.get(k) == Some(b) {
            k = k.saturating_add(1);
        }
        if k == pat.len() {
            found.push(i.saturating_add(1).saturating_sub(k));
            k = fail.get(k.saturating_sub(1)).copied().unwrap_or(0);
        }
    }
    found
}

/// Replaces secret values (and their encodings) in strings and JSON values.
pub struct Redactor {
    secrets: usize,
    /// Longest first, so a secret that contains another is replaced whole.
    patterns: Vec<Pattern>,
    /// The sessions' forms the [`Needle::Held`] patterns read.
    held: Vec<Arc<SessionForms>>,
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor")
            .field("secrets", &self.secrets)
            .field("patterns", &self.patterns.len())
            .finish()
    }
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new([])
    }
}

impl Redactor {
    /// Builds the pattern set for `(name, value)` pairs. Empty values are ignored.
    pub fn new<'a>(secrets: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self::build(secrets)
    }

    /// [`Self::new`]'s work, in a function cargo-mutants mutates (it leaves `new` alone; #87).
    fn build<'a>(secrets: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut count = 0;
        let mut patterns: Vec<Pattern> = Vec::new();
        for (name, value) in secrets {
            if value.is_empty() {
                continue;
            }
            count += 1;
            let placeholder = format!("[REDACTED:{name}]");
            for form in forms(value) {
                if !known(&patterns, &[], form.expose(), form.is_value()) {
                    patterns.push(Pattern {
                        value: form.is_value(),
                        needle: Needle::Owned(form.text),
                        placeholder: placeholder.clone(),
                    });
                }
            }
        }
        patterns.sort_by_key(|p| std::cmp::Reverse(text(&[], &p.needle).map_or(0, str::len)));
        Self {
            secrets: count,
            patterns,
            held: Vec::new(),
        }
    }

    /// The patterns of every form in `sets`: the live sessions' secrets, as the egress built
    /// them (sally-core's [`secret_forms`] of each value, plus each grant's rendered header value
    /// and `{basic}` blob). Each match becomes `[REDACTED:NAME]`. The redactor holds the
    /// [`Arc`]s and reads the forms in place: no copy is made, and a value stays in memory while
    /// any redactor or session holds its set.
    #[must_use]
    pub fn from_forms(sets: impl IntoIterator<Item = Arc<SessionForms>>) -> Self {
        Self::hold(sets.into_iter().collect())
    }

    /// [`Self::from_forms`]'s work. A form already a pattern (two sessions sharing a secret) is
    /// kept once, under the first name.
    fn hold(held: Vec<Arc<SessionForms>>) -> Self {
        let mut count = 0;
        let mut patterns: Vec<Pattern> = Vec::new();
        for (set, forms) in held.iter().enumerate() {
            for (secret, (name, list)) in forms.secrets.iter().enumerate() {
                if list.is_empty() {
                    continue;
                }
                count += 1;
                let placeholder = format!("[REDACTED:{name}]");
                for (form, f) in list.iter().enumerate() {
                    if !known(&patterns, &held, f.expose(), f.is_value()) {
                        patterns.push(Pattern {
                            needle: Needle::Held { set, secret, form },
                            value: f.is_value(),
                            placeholder: placeholder.clone(),
                        });
                    }
                }
            }
        }
        patterns.sort_by_key(|p| std::cmp::Reverse(text(&held, &p.needle).map_or(0, str::len)));
        Self {
            secrets: count,
            patterns,
            held,
        }
    }

    /// `s` with every known secret form replaced, in one pass (as an entry's masks replace them,
    /// with no patterns of an entry's own).
    #[must_use]
    pub fn redact_str<'s>(&self, s: &'s str) -> Cow<'s, str> {
        self.with_own(&[]).redact_str(s)
    }

    /// `v` with every string, object key and number redacted, in one pass (as an entry's masks
    /// redact it, with no patterns of an entry's own).
    #[must_use]
    pub fn redact_value(&self, v: &Value) -> Value {
        self.with_own(&[]).redact_value(v)
    }

    /// This redactor's patterns together with `own`, the patterns an entry carries for its
    /// session, as one set that masks in one pass.
    #[must_use]
    pub(crate) const fn with_own<'a>(&'a self, own: &'a [Arc<Self>]) -> Masks<'a> {
        Masks { own, writer: self }
    }

    /// Pushes a hit for every occurrence of each of this redactor's patterns in `s`.
    ///
    /// # Errors
    /// [`TooMany`] when `s` can be read in more ways than the search for a value keeps.
    fn push_hits<'p>(
        &'p self,
        s: &str,
        hits: &mut Vec<(usize, usize, &'p str)>,
    ) -> Result<(), TooMany> {
        for p in &self.patterns {
            // No spelling of a needle is shorter than the needle.
            let Some(needle) = text(&self.held, &p.needle).filter(|n| n.len() <= s.len()) else {
                continue;
            };
            if p.value {
                let borders = Borders::of(needle.as_bytes());
                for family in FAMILIES {
                    let found = occurrences_of(family, &borders, needle.as_bytes(), s.as_bytes())?;
                    hits.extend(
                        found
                            .into_iter()
                            .map(|r| (r.start, r.end, p.placeholder.as_str())),
                    );
                }
                continue;
            }
            for start in occurrences(s, needle) {
                hits.push((
                    start,
                    start.saturating_add(needle.len()),
                    p.placeholder.as_str(),
                ));
            }
        }
        Ok(())
    }
}

/// The patterns an entry carries for its session and the writer's, masking as one set
/// ([`Redactor::with_own`]): a session's own patterns never replace text before the writer's.
pub(crate) struct Masks<'a> {
    own: &'a [Arc<Redactor>],
    writer: &'a Redactor,
}

impl Masks<'_> {
    /// `s` with every form of either set replaced. All matches are located in the original
    /// text and overlapping ones merged before replacing, so two secrets that overlap are both
    /// removed whole (replacing one pattern, or one set, at a time would let the first
    /// replacement eat characters of the second and leave part of it in the clear). A match
    /// that overlaps an earlier match of the same form is located too ([`occurrences`];
    /// RT-SEC-15). Where two matches cover the same bytes, the entry's own placeholder is
    /// shown. The work is, per pattern, linear in the text's length plus the form's, and then
    /// a sort of the hits found. A text that can be read in more ways than the search for a value
    /// keeps becomes [`READINGS_MARKER`]: what the search left unread could hold the value.
    #[must_use]
    pub fn redact_str<'s>(&self, s: &'s str) -> Cow<'s, str> {
        let mut hits: Vec<(usize, usize, &str)> = Vec::new();
        for r in self.own.iter().map(|r| &**r).chain([self.writer]) {
            if r.push_hits(s, &mut hits).is_err() {
                return Cow::Owned(READINGS_MARKER.to_owned());
            }
        }
        if hits.is_empty() {
            return Cow::Borrowed(s);
        }
        // Stable: on equal ranges the hit pushed first (the entry's own) keeps its placeholder.
        hits.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut out = String::with_capacity(s.len());
        let mut pos = 0usize;
        let mut open: Option<(usize, usize, &str)> = None;
        for (start, end, placeholder) in hits {
            open = match open {
                Some((os, oe, op)) if start < oe => Some((os, oe.max(end), op)),
                Some((os, oe, op)) => {
                    out.push_str(s.get(pos..os).unwrap_or_default());
                    out.push_str(op);
                    pos = oe;
                    Some((start, end, placeholder))
                }
                None => Some((start, end, placeholder)),
            };
        }
        if let Some((os, oe, op)) = open {
            out.push_str(s.get(pos..os).unwrap_or_default());
            out.push_str(op);
            out.push_str(s.get(oe..).unwrap_or_default());
        }
        Cow::Owned(out)
    }

    /// `v` with every string, object key and number redacted. Numbers that spell a secret
    /// become strings.
    #[must_use]
    pub fn redact_value(&self, v: &Value) -> Value {
        self.value(v, 0)
    }

    fn value(&self, v: &Value, depth: usize) -> Value {
        if depth > MAX_DEPTH {
            return Value::String(DEEP_MARKER.to_owned());
        }
        match v {
            Value::String(s) => Value::String(self.redact_str(s).into_owned()),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.value(x, depth + 1)).collect()),
            Value::Object(o) => {
                let mut out = Map::new();
                for (k, x) in o {
                    let mut key = self.redact_str(k).into_owned();
                    // Two keys can redact to the same text; never drop a value silently.
                    let mut n = 2usize;
                    while out.contains_key(&key) {
                        key = format!("{}#{n}", self.redact_str(k));
                        n = n.saturating_add(1);
                    }
                    out.insert(key, self.value(x, depth + 1));
                }
                Value::Object(out)
            }
            Value::Number(n) => {
                let text = n.to_string();
                match self.redact_str(&text) {
                    Cow::Borrowed(_) => v.clone(),
                    Cow::Owned(r) => Value::String(r),
                }
            }
            Value::Bool(_) | Value::Null => v.clone(),
        }
    }
}

/// The forms of one session's secrets, built once at launch and shared, never copied: the type
/// can only be held through the [`Arc`] [`SessionForms::build`] returns, it has no `Clone`,
/// `Default` or `Serialize`, and every form is a [`Secret`], so the bytes are wiped when the last
/// holder drops. The egress proxy's response redaction reads them in place, and so does the
/// audit and operational logs' [`Redactor::from_forms`], over the sets of every live session.
pub struct SessionForms {
    secrets: Vec<(String, Vec<Form>)>,
}

/// One text a redaction looks for: a secret's value, in every spelling of its bytes, or a text
/// that is looked for as it is.
pub struct Form {
    text: Secret<String>,
    value: bool,
}

impl Form {
    /// The text itself.
    #[must_use]
    pub fn expose(&self) -> &String {
        self.text.expose()
    }

    /// Whether this is a secret's value, to be found in every spelling.
    #[must_use]
    pub const fn is_value(&self) -> bool {
        self.value
    }
}

impl fmt::Debug for SessionForms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<(&str, usize)> = self
            .secrets
            .iter()
            .map(|(n, forms)| (n.as_str(), forms.len()))
            .collect();
        f.debug_struct("SessionForms")
            .field("secrets", &names)
            .finish()
    }
}

impl SessionForms {
    /// The forms of each `(name, value, extra)`: [`secret_forms`] of the value, then the `extra`
    /// forms the caller adds (such as the header value rendered from it). Names keep their first
    /// position; an entry repeating a name adds its forms to that name. Empty forms, and a form
    /// a name already has, are dropped (wiped).
    #[must_use]
    pub fn build<'a>(
        entries: impl IntoIterator<Item = (&'a str, &'a Secret<String>, Vec<Secret<String>>)>,
    ) -> Arc<Self> {
        let mut secrets: Vec<(String, Vec<Form>)> = Vec::new();
        for (name, value, extra) in entries {
            if !secrets.iter().any(|(n, _)| n == name) {
                secrets.push((name.to_owned(), Vec::new()));
            }
            let Some((_, forms)) = secrets.iter_mut().find(|(n, _)| n == name) else {
                continue;
            };
            let extra = extra.into_iter().map(|text| Form { text, value: false });
            for form in self::forms(value.expose()).into_iter().chain(extra) {
                match forms.iter_mut().find(|f| f.expose() == form.expose()) {
                    Some(f) => f.value |= form.value,
                    None if form.expose().is_empty() => {}
                    None => forms.push(form),
                }
            }
        }
        Arc::new(Self { secrets })
    }

    /// Each secret's name and its forms, in the order built.
    pub fn secrets(&self) -> impl Iterator<Item = (&str, &[Form])> {
        self.secrets.iter().map(|(n, f)| (n.as_str(), f.as_slice()))
    }
}

/// Every text the audit redactor looks for to find `value`: the value itself, which it finds in
/// every spelling, and its trimmed base64 in both alphabets at all three alignments (texts
/// shorter than [`MIN_BASE64_PATTERN`] characters left out). Each appears once; an empty value
/// has none.
#[must_use]
pub fn secret_forms(value: &str) -> Vec<Secret<String>> {
    forms(value).into_iter().map(|f| f.text).collect()
}

/// [`secret_forms`], the value marked. Every intermediate that holds the secret or an encoding of
/// it is sized up front (so it never reallocates and leaves a copy behind) and wiped when dropped;
/// a form already in the list is dropped, wiped, too (Task 9a-3 review M1).
fn forms(raw: &str) -> Vec<Form> {
    if raw.is_empty() {
        return Vec::new();
    }
    let bytes = raw.as_bytes();
    let mut out = vec![Form {
        text: Secret::new(raw.to_owned()),
        value: true,
    }];
    for alphabet in [STANDARD, URL_SAFE] {
        for lead in 0..3usize {
            let mut data = Zeroizing::new(Vec::with_capacity(lead.saturating_add(bytes.len())));
            data.resize(lead, 0);
            data.extend_from_slice(bytes);
            let encoded = base64_no_pad(&data, alphabet);
            // Characters wholly inside the secret's bits: from the first char that starts at
            // or after the secret, up to the last char that ends at or before its end.
            let start = (8 * lead).div_ceil(6);
            let end = (8 * (lead + bytes.len())) / 6;
            if let Some(p) = encoded
                .get(start..end)
                .filter(|p| p.len() >= MIN_BASE64_PATTERN)
                && !out.iter().any(|o| o.expose() == p)
            {
                // TODO(#514): one that holds `/` or `+` is not found where that is escaped.
                out.push(Form {
                    text: Secret::new(p.to_owned()),
                    value: false,
                });
            }
        }
    }
    out
}

/// The `{basic}` credential of a grant: RFC 7617's padded standard base64 of
/// `user ":" secret`, the value a `Basic {basic}` header carries. It lives here, beside
/// [`secret_forms`], so the proxy renders it and redacts it with the one base64 encoder of the
/// workspace. Every intermediate is sized up front and wiped on drop.
/// The caller checks `user` (not empty, no `:`; the manifest validator and the proxy's `render`
/// both do): this function encodes whatever it is given.
#[must_use]
pub fn basic_credential(user: &str, secret: &str) -> Secret<String> {
    let mut joined = Zeroizing::new(Vec::with_capacity(
        user.len().saturating_add(1).saturating_add(secret.len()),
    ));
    joined.extend_from_slice(user.as_bytes());
    joined.push(b':');
    joined.extend_from_slice(secret.as_bytes());
    let mut encoded = base64_padded(&joined);
    Secret::new(std::mem::take(&mut *encoded))
}

/// Standard base64 with `=` padding to a multiple of four. The unpadded encoding is sized for
/// the padded length, so the padding never reallocates.
fn base64_padded(data: &[u8]) -> Zeroizing<String> {
    let mut out = base64_no_pad(data, STANDARD);
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// Base64 without padding, in a buffer sized for it and wiped on drop.
fn base64_no_pad(data: &[u8], alphabet: &[u8; 64]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(
        data.len().div_ceil(3).saturating_mul(4),
    ));
    for chunk in data.chunks(3) {
        let byte = |i: usize| chunk.get(i).copied().unwrap_or(0);
        let n = u32::from_be_bytes([0, byte(0), byte(1), byte(2)]);
        // A chunk of k bytes yields k + 1 characters.
        for i in 0..=chunk.len() {
            let idx = usize::try_from((n >> (18 - 6 * i)) & 63).unwrap_or(0);
            out.push(alphabet.get(idx).copied().map_or('=', char::from));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    /// Every start, overlapping ones included; a needle as long as the text, longer than it,
    /// or empty; a multi-byte needle starts on a character boundary.
    #[test]
    fn occurrences_finds_every_start_and_none_of_an_empty_needle() {
        assert_eq!(occurrences("aaaa", "aa"), [0, 1, 2]);
        assert_eq!(occurrences("abcabcabcab", "abcabcab"), [0, 3]);
        assert_eq!(occurrences("xabaabab", "abab"), [4]);
        assert_eq!(occurrences("abab", "abab"), [0]);
        assert!(occurrences("aba", "abab").is_empty());
        assert!(occurrences("abc", "").is_empty());
        assert!(occurrences("", "a").is_empty());
        assert_eq!(occurrences("éaéaé", "éaé"), [0, 3]);
    }

    /// Every needle of up to five of two letters in every text of nine: the places a comparison at
    /// each start finds.
    #[test]
    fn occurrences_are_those_a_plain_comparison_finds() {
        let words = |len: usize| {
            (0..1u32 << len).map(move |bits| {
                (0..len)
                    .map(|i| if bits >> i & 1 == 0 { 'a' } else { 'b' })
                    .collect::<String>()
            })
        };
        for needle in (1..=5).flat_map(words) {
            for text in words(9) {
                let plain = |at: &usize| text[*at..].starts_with(&needle);
                let want: Vec<usize> = (0..text.len()).filter(plain).collect();
                assert_eq!(occurrences(&text, &needle), want, "{needle} in {text}");
            }
        }
    }

    fn s(v: &str) -> Secret<String> {
        Secret::new(v.to_owned())
    }

    fn exposed(f: &SessionForms) -> Vec<(String, Vec<String>)> {
        f.secrets()
            .map(|(n, forms)| {
                let forms = forms.iter().map(|x| x.expose().clone()).collect();
                (n.to_owned(), forms)
            })
            .collect()
    }

    #[test]
    fn the_encode_uri_component_keep_set_leaves_each_of_its_characters_alone() {
        // `encodeURIComponent` (ECMA-262, URI handling) keeps the unreserved characters and
        // `!'()*`; written out by hand, never computed here. The red-team canaries cannot hold
        // `'` (the container searches single-quote) or `*` (the filler), so this holds them.
        let r = Redactor::new([("K", "k'*!()v x")]);
        for text in ["k'*!()v%20x", "k'*!()v+x", "k%27%2A%21%28%29v%20x"] {
            assert_eq!(r.redact_str(text), "[REDACTED:K]", "{text}");
        }
    }

    #[test]
    fn session_forms_hold_each_secrets_forms_then_its_extras_once() {
        let a = s("a value/with space");
        let b = s("b-value");
        let f = SessionForms::build([
            ("A", &a, vec![s("Bearer a value/with space")]),
            ("B", &b, vec![s(""), s("b-value")]),
            ("A", &a, vec![s("Bearer a value/with space"), s("Token x")]),
        ]);
        let got = exposed(&f);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "A");
        let mut want: Vec<String> = secret_forms("a value/with space")
            .iter()
            .map(|x| x.expose().clone())
            .collect();
        want.push("Bearer a value/with space".into());
        want.push("Token x".into());
        assert_eq!(got[0].1, want);
        assert_eq!(got[1], ("B".to_owned(), vec!["b-value".to_owned()]));
    }

    /// Only a value is looked for in every spelling: its base64 and the extras are not, and a text
    /// that is a value of its name in one place and an extra in another is.
    #[test]
    fn session_forms_say_which_text_is_a_value() {
        let (value, other) = (s("a value/with space"), s("Token x"));
        let f = SessionForms::build([
            ("A", &value, vec![s("Token x"), s("a value/with space")]),
            ("A", &other, vec![]),
            ("B", &value, vec![s("Token x")]),
        ]);
        let values: Vec<(&str, Vec<&str>)> = f
            .secrets()
            .map(|(name, forms)| {
                let values = forms.iter().filter(|x| x.is_value());
                (name, values.map(|x| x.expose().as_str()).collect())
            })
            .collect();
        let want = [
            ("A", vec!["a value/with space", "Token x"]),
            ("B", vec!["a value/with space"]),
        ];
        assert_eq!(values, want);
    }

    /// On the same value, `from_forms` replaces everything `new` does (raw,
    /// percent-encoded, JSON-escaped, and the base64 of a string holding it), the same way.
    #[test]
    fn from_forms_redacts_what_new_redacts() {
        let value = format!("sp-redact-{}/ x\"y", "k".repeat(20));
        let v = s(&value);
        let by_value = Redactor::new([("N", value.as_str())]);
        let by_forms = Redactor::from_forms([SessionForms::build([("N", &v, vec![])])]);
        let mut corpus = vec![format!("a {value} b"), format!("{value}{value}")];
        corpus.extend(
            secret_forms(&value)
                .iter()
                .map(|f| format!("<{}>", f.expose())),
        );
        // The value ends in `/ x"y`: as a URL and a JSON string spell it.
        let stem = value.trim_end_matches("/ x\"y");
        for tail in ["%2F%20x%22y", "/+x%22y", "/ x\\\"y", "\\/ x\\u0022y"] {
            corpus.push(format!("<{stem}{tail}>"));
        }
        for lead in ["", "q", "qq"] {
            let joined = format!("{lead}{value}");
            corpus.push(base64_no_pad(joined.as_bytes(), STANDARD).to_string());
        }
        for text in &corpus {
            let want = by_value.redact_str(text);
            assert_ne!(want.as_ref(), text.as_str(), "control: new redacts {text}");
            assert_eq!(by_forms.redact_str(text), want, "{text}");
        }
    }

    /// The forms only the egress knows: a short secret's `{basic}` blob (its own base64 is too
    /// short to be a pattern) and a rendered header value are replaced whole by `from_forms`.
    #[test]
    fn from_forms_also_redacts_the_rendered_values() {
        let short = s("abc");
        let blob = basic_credential("x", "abc");
        let header = format!("Basic {}", blob.expose());
        let unpadded = blob.expose().trim_end_matches('=').to_owned();
        let forms = SessionForms::build([(
            "S",
            &short,
            vec![s(&header), s(&unpadded), s(blob.expose())],
        )]);
        let r = Redactor::from_forms([forms]);
        let text = format!("h={header}; b={}; u={unpadded}.", blob.expose());
        assert_eq!(
            r.redact_str(&text),
            "h=[REDACTED:S]; b=[REDACTED:S]; u=[REDACTED:S]."
        );
        let by_value = Redactor::new([("S", "abc")]);
        assert_eq!(
            by_value.redact_str(blob.expose()),
            blob.expose().as_str(),
            "control: new does not know the blob"
        );
    }

    /// The forms are read in place, never copied; a form two sessions share is
    /// one pattern, under the first name; a secret with no form is not counted.
    #[test]
    fn from_forms_holds_the_sets_and_reads_them_in_place() {
        let (a, b, none) = (s("shared-value-1234"), s("own-value-56789"), s(""));
        let one = SessionForms::build([("A", &a, vec![]), ("E", &none, vec![])]);
        let two = SessionForms::build([("B", &a, vec![]), ("C", &b, vec![])]);
        let r = Redactor::from_forms([Arc::clone(&one), Arc::clone(&two)]);
        assert_eq!(Arc::strong_count(&one), 2);
        let first = one.secrets().next().unwrap().1[0].expose().as_ptr();
        let read: Vec<*const u8> = r
            .patterns
            .iter()
            .filter_map(|p| text(&r.held, &p.needle))
            .map(str::as_ptr)
            .collect();
        assert!(
            read.contains(&first),
            "the raw value is read where it lives"
        );
        assert_eq!(
            r.redact_str("shared-value-1234 own-value-56789"),
            "[REDACTED:A] [REDACTED:C]"
        );
        let forms = |v: &str| secret_forms(v).len();
        assert_eq!(
            format!("{r:?}"),
            format!(
                "Redactor {{ secrets: 3, patterns: {} }}",
                forms("shared-value-1234") + forms("own-value-56789")
            )
        );
        drop(r);
        assert_eq!(Arc::strong_count(&one), 1);
    }

    #[test]
    fn an_empty_value_has_only_its_extras() {
        let e = s("");
        let f = SessionForms::build([("E", &e, vec![s("x")])]);
        assert_eq!(exposed(&f), [("E".to_owned(), vec!["x".to_owned()])]);
    }

    /// RFC 4648 §10: every padding case (none, one `=`, two `=`) against independent vectors.
    #[test]
    fn padded_base64_matches_the_rfc_4648_vectors() {
        for (data, want) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_padded(data.as_bytes()).as_str(), want, "{data}");
        }
    }

    /// RFC 7617 §2's example, and the user/secret split at the first byte of the secret.
    #[test]
    fn a_basic_credential_is_the_padded_base64_of_user_colon_secret() {
        assert_eq!(
            basic_credential("Aladdin", "open sesame").expose(),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        // The user's bytes come first; three, four, five and six bytes in all.
        assert_eq!(basic_credential("f", "o").expose(), "Zjpv");
        assert_eq!(basic_credential("ab", "c").expose(), "YWI6Yw==");
        assert_eq!(basic_credential("ab", "cd").expose(), "YWI6Y2Q=");
        assert_eq!(basic_credential("git", "xy").expose(), "Z2l0Onh5");
    }

    #[test]
    fn session_forms_debug_names_secrets_and_counts_only() {
        let v = s("never-printed-value");
        let text = format!("{:?}", SessionForms::build([("N", &v, vec![])]));
        assert!(text.contains("\"N\""), "{text}");
        assert!(!text.contains("never-printed"), "{text}");
    }
}
