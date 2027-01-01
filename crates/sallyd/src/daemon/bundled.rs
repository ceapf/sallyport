//! The bundled images: `images.lock` in `sallyd`'s state directory (`<data home>/sallyport`),
//! written by the image build's install step and read once at start (#88).
//!
//! It is a trusted input beside `config.toml` and is read through the same reader
//! ([`sally_core::trusted::read_trusted`]: no link followed in the path, every folder on the way
//! owned by root or the user and not writable by group or others, the file the user's, not
//! writable by group or others, one hard link, at most [`MAX_LOCK_BYTES`]). The text is strict:
//! `KEY=value` lines, each ending in a newline, no blank line, no space, no comment, each key at
//! most once. The keys:
//!
//! - `workspace`, `harness`, `inference`: `localhost/sallyport-<key>@sha256:<64 lowercase hex>`,
//!   the default image of that role;
//! - `inference-gpu`, in the same form: the engine image for the graphics card;
//! - `engine_commit`: the 40 lowercase hex digits of the engine commit that both engine images
//!   were built from.
//!
//! Anything else refuses `sallyd`'s start with a reason naming the line and the check. A missing
//! file is no bundled image at all, and a missing entry no bundled image of that role: a launch
//! that needs one is refused `no-default-image`, as before. A missing file is never a default.
//!
//! What keeps a sandbox from the lock is the mount rule (the data home's `sallyport` folder is a
//! subtree rule, RT-FS-05), not the reader's checks: a sandbox has the user's uid.

use std::path::Path;

use sally_core::trusted::read_trusted;

use crate::sandbox::ImageRef;

/// The lock's name in the state directory.
pub const IMAGES_LOCK: &str = "images.lock";
/// Largest accepted lock: five lines of at most 120 bytes fit many times over.
pub const MAX_LOCK_BYTES: u64 = 4096;

/// The key of the graphics card's engine image.
const INFERENCE_GPU: &str = "inference-gpu";
/// The key of the engine commit.
const ENGINE_COMMIT: &str = "engine_commit";
/// The digits of an engine commit.
const COMMIT_HEX: usize = 40;
/// The digits of an image digest.
const DIGEST_HEX: usize = 64;

/// An engine commit, as the lock or an inference image's label names it: 40 lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineCommit(String);

impl EngineCommit {
    /// `text` as an engine commit; `None` unless it is exactly 40 digits of `0-9a-f`.
    #[must_use]
    pub(crate) fn parse(text: &str) -> Option<Self> {
        lower_hex(text, COMMIT_HEX).then(|| Self(text.to_owned()))
    }

    /// The digits.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What `images.lock` names; each entry absent when the lock (or its line) is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bundled {
    /// The default workspace image.
    pub workspace: Option<ImageRef>,
    /// The default harness image.
    pub harness: Option<ImageRef>,
    /// The default CPU inference image.
    pub inference: Option<ImageRef>,
    /// The engine image for the graphics card. It is no role's default: a session gets it only when
    /// it asks for the card. Its contract number is compared too ([`names`](Self::names)).
    pub inference_gpu: Option<ImageRef>,
    /// The engine commit the inference images were built from.
    pub engine_commit: Option<EngineCommit>,
}

impl Bundled {
    /// The default CPU inference image with what this lock says of its engine; `None` without
    /// that image.
    #[must_use]
    pub fn engine(&self) -> Option<EngineImage> {
        self.inference.clone().map(|image| EngineImage {
            image,
            commit: self.engine_commit.clone(),
        })
    }

    /// The engine image for the graphics card with what this lock says of its engine; `None` without
    /// that image. [`engine`](Self::engine) never stands in for it, nor it for that one.
    #[must_use]
    pub fn card_engine(&self) -> Option<EngineImage> {
        self.inference_gpu.clone().map(|image| EngineImage {
            image,
            commit: self.engine_commit.clone(),
        })
    }

    /// Whether one of the four image entries has `digest`, whatever its role here: the digest
    /// is the image, the name is only where it was found.
    pub(crate) fn names(&self, digest: &str) -> bool {
        [
            &self.workspace,
            &self.harness,
            &self.inference,
            &self.inference_gpu,
        ]
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.as_str().rsplit_once('@'))
        .any(|(_, d)| d == digest)
    }
}

/// An inference image and the engine commit the same `images.lock` names for it. Only
/// [`Bundled::engine`] and [`Bundled::card_engine`] make one, and outside the tests every
/// [`Bundled`] is read from one lock, so a launch is not given one image and the commit of another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineImage {
    image: ImageRef,
    commit: Option<EngineCommit>,
}

impl EngineImage {
    /// The image.
    #[must_use]
    pub fn image(&self) -> &ImageRef {
        &self.image
    }

    /// The engine commit it was built from; `None` when the lock names none.
    #[must_use]
    pub fn commit(&self) -> Option<&EngineCommit> {
        self.commit.as_ref()
    }
}

/// Why the lock's text was refused. Lines count from 1. A key the lock names wrongly is never
/// echoed: the message names the line instead.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LockError {
    /// Not UTF-8.
    #[error("is not UTF-8 text")]
    NotText,
    /// No line at all.
    #[error("has no entries")]
    Empty,
    /// The text does not end in a newline.
    #[error("the last line does not end in a newline")]
    NoNewline,
    /// A line with nothing on it.
    #[error("line {0}: blank")]
    Blank(usize),
    /// A line with no `=`.
    #[error("line {0}: not KEY=value")]
    NotPair(usize),
    /// A key that is none of the five.
    #[error("line {0}: unknown key")]
    UnknownKey(usize),
    /// A key given before.
    #[error("line {0}: {1} given twice")]
    Twice(usize, &'static str),
    /// An image entry not of its form.
    #[error("line {0}: {1} is not localhost/sallyport-{1}@sha256:<64 lowercase hex>")]
    BadImage(usize, &'static str),
    /// An engine commit not of its form.
    #[error("line {0}: engine_commit is not 40 lowercase hex digits")]
    BadCommit(usize),
}

/// Parses the lock's text.
///
/// # Errors
/// [`LockError`] naming the line and the check.
pub fn parse_lock(bytes: &[u8]) -> Result<Bundled, LockError> {
    let text = std::str::from_utf8(bytes).map_err(|_| LockError::NotText)?;
    let Some(body) = text.strip_suffix('\n') else {
        return Err(if text.is_empty() {
            LockError::Empty
        } else {
            LockError::NoNewline
        });
    };
    let mut out = Bundled::default();
    for (i, line) in body.split('\n').enumerate() {
        let n = i.saturating_add(1);
        if line.is_empty() {
            return Err(LockError::Blank(n));
        }
        let (key, value) = line.split_once('=').ok_or(LockError::NotPair(n))?;
        match key {
            "workspace" => set(
                &mut out.workspace,
                image(n, "workspace", value)?,
                n,
                "workspace",
            )?,
            "harness" => set(&mut out.harness, image(n, "harness", value)?, n, "harness")?,
            "inference" => set(
                &mut out.inference,
                image(n, "inference", value)?,
                n,
                "inference",
            )?,
            INFERENCE_GPU => set(
                &mut out.inference_gpu,
                image(n, INFERENCE_GPU, value)?,
                n,
                INFERENCE_GPU,
            )?,
            ENGINE_COMMIT => set(&mut out.engine_commit, commit(n, value)?, n, ENGINE_COMMIT)?,
            _ => return Err(LockError::UnknownKey(n)),
        }
    }
    Ok(out)
}

/// Fills `slot` once.
fn set<T>(slot: &mut Option<T>, v: T, n: usize, key: &'static str) -> Result<(), LockError> {
    if slot.is_some() {
        return Err(LockError::Twice(n, key));
    }
    *slot = Some(v);
    Ok(())
}

/// `value` as the image of `key`: exactly `localhost/sallyport-<key>@sha256:<64 lowercase hex>`.
fn image(n: usize, key: &'static str, value: &str) -> Result<ImageRef, LockError> {
    let bad = || LockError::BadImage(n, key);
    let digest = value
        .strip_prefix("localhost/sallyport-")
        .and_then(|v| v.strip_prefix(key))
        .and_then(|v| v.strip_prefix("@sha256:"))
        .ok_or_else(bad)?;
    if !lower_hex(digest, DIGEST_HEX) {
        return Err(bad());
    }
    ImageRef::parse(value).map_err(|_| bad())
}

/// `value` as an engine commit.
fn commit(n: usize, value: &str) -> Result<EngineCommit, LockError> {
    EngineCommit::parse(value).ok_or(LockError::BadCommit(n))
}

/// Exactly `len` digits of `0-9a-f`.
fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Why the lock was refused: the file and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {msg}")]
pub struct ReadLockError {
    /// The file.
    pub path: String,
    /// The failed check, or the line and what is wrong with it.
    pub msg: String,
}

/// Reads `<state>/images.lock`: [`Bundled::default`] when it (or a folder on the way) does not
/// exist. Blocking.
///
/// # Errors
/// [`ReadLockError`]: a failed check of the trusted-file reader or a [`LockError`].
pub fn read_lock(state: &Path) -> Result<Bundled, ReadLockError> {
    let path = state.join(IMAGES_LOCK);
    let fail = |msg: String| ReadLockError {
        path: path.display().to_string(),
        msg,
    };
    match read_trusted(&path, MAX_LOCK_BYTES).map_err(|e| fail(e.refusal.to_string()))? {
        None => Ok(Bundled::default()),
        Some(bytes) => parse_lock(&bytes).map_err(|e| fail(e.to_string())),
    }
}

#[cfg(test)]
#[path = "bundled_tests.rs"]
mod tests;
