//! Model files (SI-6): which format a file is ([`detect`]), the strict parser for it ([`gguf`])
//! and its SHA-256 ([`hash`]). A file reaches an engine only after the extension allowlist, the
//! magic, the strict header parse and its SHA-256; the library's import runs all four. [`fit`]
//! estimates the engine's memory for a model and a context. Every table of engine facts here was
//! read at one engine commit, [`ENGINE_COMMIT`].

/// The llama.cpp commit the model-file tables were read at: the stamp, not the pin. No engine is
/// pinned yet; the pin will live in the inference image build (#182).
///
/// The tables that carry it: `UNMODELLED` in `model/fit.rs` (the architectures [`fit`] does not
/// size), `TYPES` in `model/gguf/types.rs` (the tensor types) and `KEYS` in
/// `model/gguf/keys.rs` (the value type the engine reads each known metadata key as); each later
/// table adds itself here. Each table's test holds its own copy of the commit it was read at
/// (`READ_AT`) and fails while this constant differs. Changing it claims every listed table was re-read at the new
/// commit by the bump steps in docs/dev/PROBE_NOTES.md.
// TODO(#182): the inference image build will compare its pinned commit with this constant and
// fail on a difference. Until it exists, only the table tests check the constant.
pub const ENGINE_COMMIT: &str = "a49db739fba21964e5a05c4d8c35e352b293242e";

pub mod detect;
pub mod fit;
pub mod gguf;
pub mod hash;

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
