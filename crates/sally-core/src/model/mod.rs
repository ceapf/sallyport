//! Model files (SI-6): which format a file is ([`detect`]), the strict parser for it ([`gguf`])
//! and its SHA-256 ([`hash`]). A file reaches an engine only after the extension allowlist, the
//! magic, the strict header parse and its SHA-256; the library's import runs all four. [`fit`]
//! estimates the engine's memory for a model and a context. Every table of engine facts here was
//! read at one engine commit, [`ENGINE_COMMIT`].

/// The llama.cpp commit the model-file tables were read at: the stamp. The pin is the engine's
/// source in `images/pins`, which names the same commit: the image build refuses to compile an
/// engine while the two differ, and a test here compares them, with the commit each snapshot of
/// the engine in `images/engine/` was taken at.
///
/// The tables that carry it: `UNMODELLED` in `model/fit.rs` (the architectures [`fit`] does not
/// size), `TYPES` in `model/gguf/types.rs` (the tensor types) and `KEYS` in
/// `model/gguf/keys.rs` (the value type the engine reads each known metadata key as); each later
/// table adds itself here. Each table's test holds its own copy of the commit it was read at
/// (`READ_AT`) and fails while this constant differs. Changing it claims every listed table was
/// re-read at the new commit by the bump steps in docs/dev/PROBE_NOTES.md: the snapshots hold
/// `TYPES`, the names in `KEYS` and the ids of the metadata value types (`model/gguf/meta.rs`),
/// not `UNMODELLED` nor the value types in `KEYS`.
///
/// `sallyd` compares it at every inference launch with the engine commit `images.lock` names and
/// with the one in the image's own label, and refuses the launch `engine-mismatch` unless all
/// three are the same.
/// The label is the word of whoever built the image; the image build writes it, and the lock's
/// line, from this constant's commit.
pub const ENGINE_COMMIT: &str = "a49db739fba21964e5a05c4d8c35e352b293242e";

pub mod detect;
pub mod fit;
pub mod gguf;
pub mod hash;

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
