//! The engine's memory estimate (ARCHITECTURE §7): what an engine needs to hold a model with a
//! given context. The model file's size, plus the key-value cache, plus a fixed margin.
//! Uncalibrated.
//!
//! The inputs are the model author's numbers, so nothing about them is trusted: the arithmetic
//! is checked throughout, every factor must be at least 1, and a zero, an overflow or an answer
//! above the caller's bound is the refusal `model-unfit`. The estimate never panics and is never
//! less than the file's size.
#![deny(clippy::indexing_slicing)]

/// The fixed margin every estimate adds: 1 GiB. Uncalibrated.
pub const MARGIN_BYTES: u64 = 1_073_741_824;

/// Keys and values: two caches per layer.
const CACHES: u64 = 2;

/// Bytes per cache element: an f16 cache.
const ELEMENT_BYTES: u64 = 2;

/// The model author's numbers the estimate reads (GGUF `<arch>.block_count`,
/// `<arch>.embedding_length`, `<arch>.attention.head_count`, `<arch>.attention.head_count_kv`)
/// and the model file's size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelShape {
    /// The model file's size in bytes.
    pub file_size: u64,
    /// Layers (`block_count`).
    pub block_count: u32,
    /// The embedding length.
    pub embedding_length: u32,
    /// Attention heads.
    pub head_count: u32,
    /// Key-value heads.
    pub head_count_kv: u32,
}

/// Why a model does not fit: the refusal `model-unfit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ModelUnfit {
    /// An input, or the head size it gives, is zero.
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
}

impl ModelUnfit {
    /// The refusal's code.
    pub const CODE: &'static str = "model-unfit";
}

/// The engine's memory in bytes for `shape` with a context of `context` tokens:
/// `file_size + 2 * block_count * context * head_count_kv * (embedding_length / head_count) * 2
/// + MARGIN_BYTES`, at most `bound`.
///
/// # Errors
/// [`ModelUnfit`]: an input or the head size is zero, the sum overflows, or it is above `bound`.
pub fn engine_memory(shape: &ModelShape, context: u32, bound: u64) -> Result<u64, ModelUnfit> {
    let inputs = [
        ("file_size", shape.file_size),
        ("block_count", u64::from(shape.block_count)),
        ("embedding_length", u64::from(shape.embedding_length)),
        ("head_count", u64::from(shape.head_count)),
        ("head_count_kv", u64::from(shape.head_count_kv)),
        ("context", u64::from(context)),
    ];
    if let Some((name, _)) = inputs.iter().find(|(_, v)| *v == 0) {
        return Err(ModelUnfit::Zero(name));
    }
    let head_size = shape
        .embedding_length
        .checked_div(shape.head_count)
        .filter(|h| *h != 0)
        .ok_or(ModelUnfit::Zero("embedding_length / head_count"))?;
    let kv = [
        CACHES,
        u64::from(shape.block_count),
        u64::from(context),
        u64::from(shape.head_count_kv),
        u64::from(head_size),
        ELEMENT_BYTES,
    ]
    .into_iter()
    .try_fold(1_u64, u64::checked_mul)
    .ok_or(ModelUnfit::Overflow)?;
    let estimate = shape
        .file_size
        .checked_add(kv)
        .and_then(|s| s.checked_add(MARGIN_BYTES))
        .ok_or(ModelUnfit::Overflow)?;
    if estimate > bound {
        return Err(ModelUnfit::AboveBound { estimate, bound });
    }
    Ok(estimate)
}

#[cfg(test)]
#[path = "fit_tests.rs"]
mod tests;
