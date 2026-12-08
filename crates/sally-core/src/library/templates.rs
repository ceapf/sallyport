//! The chat templates a model carries, as inspect shows them: every template key
//! (`tokenizer.chat_template` and each named `tokenizer.chat_template.<name>`), each with the
//! SHA-256 of its text, and one digest over all of them. A named template is shown and hashed
//! like the default one, so a file that hides instructions under a named key does not look like
//! the same file without it (RT-MDL-10).

use crate::model::gguf::{GgufHeader, Value, is_template};
use crate::model::hash::{Digest, Hasher};

/// One chat template of a model: its key, its text (whole, as the parser accepted it) and the
/// SHA-256 of that text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template<'a> {
    key: &'a str,
    text: &'a str,
    digest: Digest,
}

impl<'a> Template<'a> {
    /// The key: `tokenizer.chat_template` or `tokenizer.chat_template.<name>`.
    #[must_use]
    pub const fn key(&self) -> &'a str {
        self.key
    }

    /// The template's text, whole. Text the file's author chose: show it as text, never as
    /// markup.
    #[must_use]
    pub const fn text(&self) -> &'a str {
        self.text
    }

    /// The SHA-256 of the text's bytes.
    #[must_use]
    pub const fn digest(&self) -> &Digest {
        &self.digest
    }
}

/// Every chat template of `header`, in key order.
pub(super) fn of(header: &GgufHeader) -> Vec<Template<'_>> {
    let mut out: Vec<Template<'_>> = header
        .metadata()
        .iter()
        .filter(|m| is_template(m.key().as_str()))
        .filter_map(|m| match m.value() {
            Value::String(text) => Some(Template {
                key: m.key().as_str(),
                text: text.as_str(),
                digest: sha(text.as_str().as_bytes()),
            }),
            // Not reached: the parser refuses a template key whose value is not a string (by its
            // type id, before any value byte), so no header holds one.
            _ => None,
        })
        .collect();
    out.sort_by(|a, b| a.key.cmp(b.key));
    out
}

/// One digest over `templates` (in the order given): for each, the key's length and bytes,
/// then the text's length and bytes, lengths as 8 bytes little-endian, so no two different
/// lists hash the same input.
pub(super) fn digest(templates: &[Template<'_>]) -> Digest {
    let mut h = Hasher::default();
    for t in templates {
        for part in [t.key.as_bytes(), t.text.as_bytes()] {
            // A length always fits (the parser bounds keys and strings far below u64::MAX); the
            // fallback only spares a cast.
            h.update(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
            h.update(part);
        }
    }
    h.finish()
}

/// The SHA-256 of `bytes`.
fn sha(bytes: &[u8]) -> Digest {
    let mut h = Hasher::default();
    h.update(bytes);
    h.finish()
}

#[cfg(test)]
#[path = "templates_tests.rs"]
mod tests;
