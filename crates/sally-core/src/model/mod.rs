//! Model files (SI-6): which format a file is ([`detect`]), the strict parser for it ([`gguf`])
//! and its SHA-256 ([`hash`]). A file reaches an engine only after the extension allowlist, the
//! magic, the strict header parse and its SHA-256; the library's import runs all four. [`fit`]
//! estimates the engine's memory for a model and a context. Every table of engine facts here was
//! read at one engine commit, [`ENGINE_COMMIT`].

/// The llama.cpp commit the model-file tables were read at: the stamp, not the pin (the pin
/// lives in the inference image build's pins file).
///
/// The tables that carry it: `UNMODELLED` in `model/fit.rs` (the architectures [`fit`] does not
/// size) and `TYPES` in `model/gguf/types.rs` (the tensor types); each later table adds itself
/// here. Each
/// table's test holds the commit its second writing was read at and fails while this constant
/// differs. Changing it claims every listed table was re-read at the new commit by the bump
/// steps in docs/dev/PROBE_NOTES.md.
// TODO(#182): the inference image build compares its pinned commit with this constant and fails
// on a difference.
pub const ENGINE_COMMIT: &str = "a49db739fba21964e5a05c4d8c35e352b293242e";

pub mod detect;
pub mod fit;
pub mod gguf;
pub mod hash;

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
