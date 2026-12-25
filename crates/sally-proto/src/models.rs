//! The model library's control methods (`models.*`): params and results.

use serde::{Deserialize, Serialize};

/// `models.inspect` and `models.remove` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestParams {
    /// The model's SHA-256, 64 lowercase hex digits.
    pub digest: String,
}

/// `models.import` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportParams {
    /// The file to import, an absolute host path; only ever read.
    pub path: String,
    /// The SHA-256 the file must have, when the caller knows it.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// `models.pull` params: one file of one Hugging Face repository, at its default branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullParams {
    /// The repository, `namespace/name`.
    pub repo: String,
    /// The file's exact path in it.
    pub file: String,
    /// Whether this pull carries the token stored as `HF_TOKEN`, for a gated or private
    /// repository. Never the token itself.
    #[serde(default)]
    pub use_token: bool,
}

/// One model of the library, as `models.list`, `models.import` and `models.pull` answer it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    /// Its SHA-256, 64 lowercase hex digits.
    pub digest: String,
    /// Its size in bytes.
    pub size: u64,
    /// Its format (`gguf`).
    pub format: String,
    /// The file name it was imported or pulled as. Text the file's source chose: show it as
    /// text, never as markup.
    pub source_name: String,
    /// When it was stored, RFC 3339, to the second.
    pub imported_at: String,
}

/// `models.list` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Models {
    /// The models listed, in digest order.
    pub models: Vec<Model>,
    /// Whether `models` holds every model; `false` when the reply's byte budget cut it.
    pub complete: bool,
    /// How many models the library has, listed or not.
    pub total: usize,
}

/// One chat template of a model, as `models.inspect` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTemplate {
    /// `tokenizer.chat_template` or `tokenizer.chat_template.<name>`.
    pub key: String,
    /// The template, whole, or `null` when the reply had no room for it (it is never cut). Text
    /// the file's author chose: show it as text, never as markup.
    pub text: Option<String>,
    /// The SHA-256 of the text, sent or not.
    pub sha256: String,
}

/// `models.inspect` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inspection {
    /// The model's row.
    pub model: Model,
    /// Every chat template, the named ones included, in key order.
    pub templates: Vec<ModelTemplate>,
    /// One SHA-256 over every template, keys and texts.
    pub templates_sha256: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The library methods' params are strict; an import's digest is optional.
    #[test]
    fn library_params_are_strict() {
        let p: ImportParams = serde_json::from_str(r#"{"path":"/m.gguf"}"#).unwrap();
        assert_eq!(p.sha256, None);
        assert!(serde_json::from_str::<ImportParams>(r#"{"path":"/m","x":1}"#).is_err());
        assert!(serde_json::from_str::<DigestParams>(r#"{"digest":"a","path":"/m"}"#).is_err());
        let d: DigestParams = serde_json::from_str(r#"{"digest":"ab"}"#).unwrap();
        assert_eq!(d.digest, "ab");
        let l: PullParams = serde_json::from_str(r#"{"repo":"o/m","file":"m.gguf"}"#).unwrap();
        assert_eq!((l.repo.as_str(), l.file.as_str()), ("o/m", "m.gguf"));
        assert!(!l.use_token, "a token is sent only when asked for");
        let l: PullParams =
            serde_json::from_str(r#"{"repo":"o/m","file":"m","use_token":true}"#).unwrap();
        assert!(l.use_token);
        for more in [
            r#"{"repo":"o/m"}"#,
            r#"{"file":"m.gguf"}"#,
            r#"{"repo":"o/m","file":"m.gguf","revision":"main"}"#,
            r#"{"repo":"o/m","file":"m.gguf","use_token":"x"}"#,
        ] {
            assert!(serde_json::from_str::<PullParams>(more).is_err(), "{more}");
        }
    }
}
