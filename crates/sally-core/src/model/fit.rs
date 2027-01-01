//! The engine's memory estimate: what an engine needs to hold a model with a given context.
//! Uncalibrated.
//!
//! `estimate = file_size + cache + MARGIN_BYTES`, where
//! `cache = block_count * cells * head_count_kv * (k + v) * 2 bytes` and `cells` is the context
//! rounded up to a multiple of 256, as the engine pads it (llama.cpp src/llama-context.cpp 409).
//! It assumes one sequence or a unified cache (a cache split over several slots is larger) and
//! an f16 cache, the engine's default (src/llama-context.cpp 4442-4443).
//!
//! It covers only architectures whose engine memory is the plain key-value cache or the plain
//! sliding-window pair over `block_count` layers; [`shape_of`] refuses the others by name
//! (#413).
//!
//! Every llama.cpp line reference here, and the list of refused architectures, was read at
//! [`ENGINE_COMMIT`](super::ENGINE_COMMIT).
//!
//! - The cache term covers the row lengths the model file may state. Each head's key and value
//!   rows are `embedding_length / head_count`, but the engine takes `<arch>.attention.key_length`
//!   and `.value_length` instead when the file states them (src/llama-model.cpp 1626-1630, with
//!   the per-layer rows of src/llama-hparams.cpp 156-166 that src/llama-kv-cache.cpp 209-234
//!   allocates).
//!   Sliding-window layers take their own rows, `<arch>.attention.key_length_swa` and
//!   `.value_length_swa` (src/llama-hparams.cpp 140-154, src/llama-model.cpp 1650-1653, the keys
//!   at src/llama-arch.cpp 295-296 and 325-326). Here `k` and `v` are each the largest of the
//!   stated length, the stated sliding-window length and the head size, charged on every layer
//!   for the whole context (a sliding-window layer's cache is never larger:
//!   src/llama-kv-cache-iswa.cpp 69-80), so the cache is never below what these rows need.
//! - Our own, not the engine's: the head size (`embedding_length / head_count`) is rounded up, the
//!   fixed margin is [`MARGIN_BYTES`], and every refusal is `model-unfit`.
//!
//! The inputs are the model author's numbers, so nothing about them is trusted: the arithmetic
//! is checked throughout, every factor of the cache must be at least 1, and a zero, an overflow
//! or an answer above the caller's bound is the refusal `model-unfit`. The estimate never panics
//! and is never less than the file's size. [`shape_of`] reads the numbers from a parsed GGUF
//! header.
#![deny(clippy::indexing_slicing)]

use std::num::{NonZeroU32, NonZeroU64};

use super::gguf::{GgufHeader, Metadata, Value};

/// The fixed margin every estimate adds: 1 GiB. Uncalibrated.
// TODO(#411): measure what it must cover (compute buffers, logits) at the engine's pinned flags.
pub const MARGIN_BYTES: u64 = 1_073_741_824;

/// Bytes per cache element: an f16 cache.
const ELEMENT_BYTES: u64 = 2;

/// The engine pads the context to a multiple of this many cells (llama.cpp
/// src/llama-context.cpp 409).
const CELL_PAD: u64 = 256;

/// The architectures whose engine memory is not the plain key-value cache or the plain
/// sliding-window pair, which [`shape_of`] refuses: read at
/// [`ENGINE_COMMIT`](super::ENGINE_COMMIT) in `llm_arch_is_recurrent` and `llm_arch_is_hybrid`
/// (src/llama-arch.cpp 1381-1426), the own cases of `create_memory` (src/llama-model.cpp
/// 2975-3282), and the `load_arch_hparams` bodies that raise the cache's layer count above
/// `block_count` (src/models/nanbeige.cpp 19-32, src/models/granite-switch.cpp 61-71). Re-read
/// on every engine bump.
// TODO(#413): model their memory.
const UNMODELLED: [&str; 40] = [
    "mamba",
    "mamba2",
    "rwkv6",
    "rwkv6qwen2",
    "rwkv7",
    "arwkv7",
    "jamba",
    "falcon-h1",
    "plamo2",
    "granitehybrid",
    "lfm2",
    "lfm2moe",
    "lfm3",
    "nemotron_h",
    "nemotron_h_moe",
    "metis16",
    "qwen3next",
    "kimi-linear",
    "bailingmoe3",
    "kimi-k3",
    "kimi-k31",
    "glm5-next",
    "qwen35",
    "qwen35moe",
    "clover_moe",
    "qwen4exp",
    "deepseek4",
    "deepseek41",
    "minimax-01",
    "zonos3",
    "inkling2",
    "minimax-m3",
    "glm-dsa",
    "deepseek32",
    "mistral-large4",
    "hy_v4",
    "dots3note",
    "dflash",
    "nanbeige",
    "graniteswitch",
];

/// The key that names the architecture, the prefix of every other key read.
const ARCH_KEY: &str = "general.architecture";

/// The longest architecture name read, in bytes: a refusal quotes it.
const ARCH_NAME_MAX: usize = 64;

/// The model author's numbers the estimate reads, and the model file's size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelShape {
    /// The model file's size in bytes.
    pub file_size: u64,
    /// Layers (`<arch>.block_count`).
    pub block_count: u32,
    /// The embedding length (`<arch>.embedding_length`).
    pub embedding_length: u32,
    /// Attention heads (`<arch>.attention.head_count`).
    pub head_count: u32,
    /// Key-value heads (`<arch>.attention.head_count_kv`).
    pub head_count_kv: u32,
    /// Each head's key row, when the file states it (`<arch>.attention.key_length`).
    pub key_length: Option<u32>,
    /// Each head's value row, when the file states it (`<arch>.attention.value_length`).
    pub value_length: Option<u32>,
    /// Each head's key row on sliding-window layers, when the file states it
    /// (`<arch>.attention.key_length_swa`).
    pub key_length_swa: Option<u32>,
    /// Each head's value row on sliding-window layers, when the file states it
    /// (`<arch>.attention.value_length_swa`).
    pub value_length_swa: Option<u32>,
}

/// Why a model does not fit: the refusal `model-unfit`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelUnfit {
    /// An input is zero.
    #[error("model-unfit: {0} is zero")]
    Zero(&'static str),
    /// The estimate does not fit in 64 bits.
    #[error("model-unfit: the memory estimate overflows")]
    Overflow,
    /// The estimate is above the caller's bound.
    #[error("model-unfit: the engine needs {estimate} bytes, above the bound of {bound}")]
    AboveBound {
        /// The estimate in bytes.
        estimate: u64,
        /// The caller's bound in bytes.
        bound: u64,
    },
    /// The estimate is above what the user's `config.toml` lets an engine need of the graphics
    /// card's memory.
    #[error(
        "model-unfit: the engine needs {estimate} bytes, above the {bound} of [gpu] memory in \
         config.toml"
    )]
    AboveCard {
        /// The estimate in bytes.
        estimate: u64,
        /// `[gpu] memory` in bytes.
        bound: u64,
    },
    /// The architecture's engine memory is not what the formula covers (#413).
    #[error("model-unfit: the architecture {0} is not modelled")]
    Architecture(String),
    /// A key the estimate reads is missing or not what it must be.
    #[error("model-unfit: {key} {problem}")]
    Key {
        /// The key, in full.
        key: String,
        /// What is wrong with it.
        problem: KeyProblem,
    },
}

impl ModelUnfit {
    /// The refusal's code.
    pub const CODE: &'static str = "model-unfit";
}

/// What is wrong with a key [`shape_of`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyProblem {
    /// The file does not have it.
    #[error("is missing")]
    Missing,
    /// It is an array (a value per layer), whose elements the parser does not keep.
    #[error("is an array")]
    Array,
    /// It has another type than the one it must have.
    #[error("is not a {0}")]
    Type(&'static str),
}

/// The engine's memory in bytes for `shape` with a context of `context` tokens (the module's
/// formula), at most `bound`. The shape is not checked for sense: an odd one (more key-value
/// heads than heads, say) only raises the answer.
///
/// # Errors
/// [`ModelUnfit`]: an input is zero, the product or the sum overflows, or the answer is above
/// `bound`.
pub fn engine_memory(shape: &ModelShape, context: u32, bound: u64) -> Result<u64, ModelUnfit> {
    let file_size = NonZeroU64::new(shape.file_size).ok_or(ModelUnfit::Zero("file_size"))?;
    let block_count = non_zero(shape.block_count, "block_count")?;
    let embedding_length = non_zero(shape.embedding_length, "embedding_length")?;
    let head_count = non_zero(shape.head_count, "head_count")?;
    let head_count_kv = non_zero(shape.head_count_kv, "head_count_kv")?;
    let context = non_zero(context, "context")?;
    let head_size = head_size(embedding_length, head_count);
    let k = row(shape.key_length, "key_length", head_size)?.max(row(
        shape.key_length_swa,
        "key_length_swa",
        head_size,
    )?);
    let v = row(shape.value_length, "value_length", head_size)?.max(row(
        shape.value_length_swa,
        "value_length_swa",
        head_size,
    )?);
    let rows = k.checked_add(v).ok_or(ModelUnfit::Overflow)?;
    // Widened first, so the rounding cannot overflow (u32::MAX gives 2^32).
    let cells = u64::from(context.get()).div_ceil(CELL_PAD) * CELL_PAD;
    let cache = [
        u64::from(block_count.get()),
        cells,
        u64::from(head_count_kv.get()),
        u64::from(rows),
        ELEMENT_BYTES,
    ]
    .into_iter()
    .try_fold(1_u64, u64::checked_mul)
    .ok_or(ModelUnfit::Overflow)?;
    let estimate = file_size
        .get()
        .checked_add(cache)
        .and_then(|s| s.checked_add(MARGIN_BYTES))
        .ok_or(ModelUnfit::Overflow)?;
    if estimate > bound {
        return Err(ModelUnfit::AboveBound { estimate, bound });
    }
    Ok(estimate)
}

/// `value`, refused as a zero naming `name` when it is 0.
fn non_zero(value: u32, name: &'static str) -> Result<NonZeroU32, ModelUnfit> {
    NonZeroU32::new(value).ok_or(ModelUnfit::Zero(name))
}

/// `embedding_length / head_count`, rounded up: at least 1, since both are.
fn head_size(embedding_length: NonZeroU32, head_count: NonZeroU32) -> u32 {
    let e = embedding_length.get();
    e / head_count + u32::from(e % head_count != 0)
}

/// A head's row: the larger of the stated length and the head size, or the head size when the
/// file states none. A stated 0 is refused as a zero naming `name`.
fn row(stated: Option<u32>, name: &'static str, head_size: u32) -> Result<u32, ModelUnfit> {
    match stated {
        None => Ok(head_size),
        Some(l) => Ok(non_zero(l, name)?.get().max(head_size)),
    }
}

/// The estimate's inputs from a parsed GGUF header: `file_size` is the file's length;
/// `<arch>.block_count`, `.embedding_length` and `.attention.head_count` must be u32 values;
/// `.attention.head_count_kv` is `head_count` when missing; `.attention.key_length` and
/// `.value_length`, and their `_swa` forms, are `None` when missing. `<arch>` is
/// `general.architecture`'s string.
///
/// # Errors
/// [`ModelUnfit::Architecture`]: the architecture's engine memory is not what the formula covers
/// (#413), refused before any other key is read. [`ModelUnfit::Key`] naming the key: a required
/// key is missing, any key read is an array (a value per layer: refused, never read as its first
/// element, #412) or has another type.
pub fn shape_of(header: &GgufHeader) -> Result<ModelShape, ModelUnfit> {
    ArchKeys::of(header)?.shape()
}

/// What a model's header says of the engine it needs: its shape, and the context it was trained
/// with. A model has both or is unfit for an engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineNeeds {
    shape: ModelShape,
    /// `<arch>.context_length`, at least 1.
    training_context: u32,
}

/// An engine's size for one model: the context it runs with, and its memory at that context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineSize {
    /// Tokens, at least 1.
    pub context: u32,
    /// Bytes ([`engine_memory`]).
    pub memory: u64,
}

impl EngineSize {
    /// This size for an engine on the graphics card, of whose memory it may need `bound` bytes
    /// (`[gpu] memory`): a second bound on the one estimate, which is not made again (RT-GPU-08).
    ///
    /// # Errors
    /// [`ModelUnfit::AboveCard`]: the estimate is above `bound`.
    pub fn on_card(self, bound: u64) -> Result<Self, ModelUnfit> {
        if self.memory > bound {
            return Err(ModelUnfit::AboveCard {
                estimate: self.memory,
                bound,
            });
        }
        Ok(self)
    }
}

impl EngineNeeds {
    /// Reads them from a parsed header.
    ///
    /// # Errors
    /// As [`shape_of`], and [`ModelUnfit`] for a training context that is missing, zero or no
    /// u32.
    pub fn of(header: &GgufHeader) -> Result<Self, ModelUnfit> {
        let keys = ArchKeys::of(header)?;
        let shape = keys.shape()?;
        let trained = keys.required("context_length")?;
        Ok(Self {
            shape,
            training_context: non_zero(trained, "context_length")?.get(),
        })
    }

    /// The engine for a context of `wanted` tokens, lowered to the training context when that is
    /// smaller, with at most `bound` bytes. It is never lowered further to make it fit.
    ///
    /// # Errors
    /// As [`engine_memory`].
    pub fn size(&self, wanted: u32, bound: u64) -> Result<EngineSize, ModelUnfit> {
        let context = wanted.min(self.training_context);
        Ok(EngineSize {
            context,
            memory: engine_memory(&self.shape, context, bound)?,
        })
    }
}

/// A header's u32 keys under its architecture's name.
struct ArchKeys<'a> {
    header: &'a GgufHeader,
    arch: &'a str,
}

impl<'a> ArchKeys<'a> {
    /// The keys of an architecture whose engine memory the formula covers.
    fn of(header: &'a GgufHeader) -> Result<Self, ModelUnfit> {
        let arch = match find(header, ARCH_KEY) {
            Some(Value::String(a)) => a.as_str(),
            found => return Err(key_error(ARCH_KEY.to_owned(), found, "string")),
        };
        // A key holds only printable ASCII without spaces, so no other name can have keys, and no
        // architecture the engine knows has a long one; refused here so that no such untrusted
        // name reaches a message.
        if arch.len() > ARCH_NAME_MAX || !arch.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ModelUnfit::Key {
                key: ARCH_KEY.to_owned(),
                problem: KeyProblem::Type("printable name"),
            });
        }
        if UNMODELLED.contains(&arch) {
            return Err(ModelUnfit::Architecture(arch.to_owned()));
        }
        Ok(Self { header, arch })
    }

    /// What [`shape_of`] answers.
    fn shape(&self) -> Result<ModelShape, ModelUnfit> {
        let head_count = self.required("attention.head_count")?;
        Ok(ModelShape {
            file_size: self.header.file_len(),
            block_count: self.required("block_count")?,
            embedding_length: self.required("embedding_length")?,
            head_count,
            head_count_kv: self
                .optional("attention.head_count_kv")?
                .unwrap_or(head_count),
            key_length: self.optional("attention.key_length")?,
            value_length: self.optional("attention.value_length")?,
            key_length_swa: self.optional("attention.key_length_swa")?,
            value_length_swa: self.optional("attention.value_length_swa")?,
        })
    }

    /// `<arch>.<suffix>`, `None` when the file does not have it.
    fn optional(&self, suffix: &str) -> Result<Option<u32>, ModelUnfit> {
        let key = format!("{}.{suffix}", self.arch);
        match find(self.header, &key) {
            None => Ok(None),
            Some(Value::U32(v)) => Ok(Some(*v)),
            found => Err(key_error(key, found, "u32")),
        }
    }

    /// `<arch>.<suffix>`, refused when the file does not have it.
    fn required(&self, suffix: &str) -> Result<u32, ModelUnfit> {
        self.optional(suffix)?.ok_or_else(|| ModelUnfit::Key {
            key: format!("{}.{suffix}", self.arch),
            problem: KeyProblem::Missing,
        })
    }
}

/// The value of `key` in `header`.
fn find<'a>(header: &'a GgufHeader, key: &str) -> Option<&'a Value> {
    header
        .metadata()
        .iter()
        .find(|m| m.key().as_str() == key)
        .map(Metadata::value)
}

/// The refusal for `key` found as `found` where a `wanted` value was needed.
fn key_error(key: String, found: Option<&Value>, wanted: &'static str) -> ModelUnfit {
    let problem = match found {
        None => KeyProblem::Missing,
        Some(Value::Array(..)) => KeyProblem::Array,
        Some(_) => KeyProblem::Type(wanted),
    };
    ModelUnfit::Key { key, problem }
}

#[cfg(test)]
#[path = "fit_tests.rs"]
mod tests;
