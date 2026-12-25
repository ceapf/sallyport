//! The value type the engine reads each known metadata key as, read at
//! [`ENGINE_COMMIT`](crate::model::ENGINE_COMMIT): every key its loader reads with a typed getter
//! (`get_key`, `get_arr`, `get_key_or_arr`, `get_arr_n` in llama-model-loader.cpp) and the
//! tokenizer arrays and precision flags it reads directly. A key that holds another type is
//! refused: the engine would refuse it at load, or, where the read is optional, take its default
//! in the key's place without a word. Keys not in the table pass; keys with their own refusal
//! (`general.alignment`, `split.count`, the chat templates) are not in it. Red-team: RT-MDL-03.
//!
//! How the getters take types (loader lines 134-530): `get_key` the scalar of exactly its type
//! (the pooling enums as a `uint32_t`); `get_arr` an array only, into a vector of 32-bit ints
//! UINT32 or INT32, into a fixed-size array of them also BOOL, `uint64_t` UINT64, `float`
//! FLOAT32, strings STRING; `get_key_or_arr` the scalar or such an array; `get_arr_n` any array.
//!
//! A pattern `{arch}.<suffix>` names the key whose whole text is the file's own
//! `general.architecture` (a kept string), a dot and the suffix, as the engine formats it; with
//! no kept architecture no such entry applies. A key several entries match must fit them all.
//! Where architectures read one pattern in different forms, the entry takes the union of what
//! each reads, so a form one architecture reads is not refused for all.
#![deny(clippy::indexing_slicing)]

use super::error::quote;
use super::{GgufError, Metadata, Value, ValueType};

/// What one key may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    /// A scalar of exactly this type.
    Scalar(ValueType),
    /// An array whose element type is one of these.
    Array(&'static [ValueType]),
    /// The scalar, or an array whose element type is one of these.
    ScalarOrArray(ValueType, &'static [ValueType]),
}

/// The elements a vector of 32-bit ints takes.
const INTS: &[ValueType] = &[ValueType::U32, ValueType::I32];
/// The elements a fixed-size array of 32-bit ints takes.
const FIXED_INTS: &[ValueType] = &[ValueType::Bool, ValueType::U32, ValueType::I32];

const U32: Shape = Shape::Scalar(ValueType::U32);
const I32: Shape = Shape::Scalar(ValueType::I32);
const U16: Shape = Shape::Scalar(ValueType::U16);
const F32: Shape = Shape::Scalar(ValueType::F32);
const BOOL: Shape = Shape::Scalar(ValueType::Bool);
const STRING: Shape = Shape::Scalar(ValueType::String);
const INT_ARRAY: Shape = Shape::Array(INTS);
const FIXED_INT_ARRAY: Shape = Shape::Array(FIXED_INTS);
const U64_ARRAY: Shape = Shape::Array(&[ValueType::U64]);
const F32_ARRAY: Shape = Shape::Array(&[ValueType::F32]);
const STRING_ARRAY: Shape = Shape::Array(&[ValueType::String]);
const I32_ARRAY: Shape = Shape::Array(&[ValueType::I32]);
const BOOL_ARRAY: Shape = Shape::Array(&[ValueType::Bool]);
/// The token scores: FLOAT32 or INT32, both read as written (llama-vocab.cpp:2836-2852).
const SCORES: Shape = Shape::Array(&[ValueType::F32, ValueType::I32]);
const U32_OR_ARRAY: Shape = Shape::ScalarOrArray(ValueType::U32, FIXED_INTS);
const I32_OR_ARRAY: Shape = Shape::ScalarOrArray(ValueType::I32, FIXED_INTS);
const F32_OR_ARRAY: Shape = Shape::ScalarOrArray(ValueType::F32, &[ValueType::F32]);

/// The prefix of a pattern that names the file's own architecture.
const ARCH: &str = "{arch}.";
/// The key that names it.
const ARCH_KEY: &str = "general.architecture";

/// Every key the engine reads with a typed getter, and the three tokenizer arrays and the
/// precision flags it reads directly.
///
/// `{arch}.attention.sliding_window_pattern`, `.compress_ratios`, `.indexer.types` and
/// `.rope_pattern` are read as a scalar or an array by some architectures
/// (llama-model.cpp:4131-4137, qwen4exp.cpp:62, glm-dsa.cpp:66, dflash.cpp:82) and as an array
/// alone by others, which throw on a scalar themselves: the entry is the union. Two architectures
/// read one of them only as an optional array, which drops a scalar without a word, so a literal
/// entry for each narrows the union under that name: `dflash` (llama-arch.cpp:159) reads
/// `compress_ratios` at dspark.cpp:24, `granite_swa` (llama-arch.cpp:118) reads `rope_pattern`
/// at granite-swa.cpp:43. A literal is added only where an architecture's read silently finds
/// nothing in a form the union takes.
pub(super) const KEYS: &[(&str, Shape)] = &[
    ("dflash.attention.compress_ratios", FIXED_INT_ARRAY),
    ("general.architecture", STRING),
    ("general.file_type", U32),
    ("general.name", STRING),
    ("general.tensor_extra.name", STRING_ARRAY),
    ("general.tensor_extra.prec_a4", BOOL_ARRAY),
    ("granite_swa.attention.rope_pattern", FIXED_INT_ARRAY),
    ("lilicorr.candidate_topk", U32),
    ("lilicorr.factor_dim", U32),
    ("lilicorr.hidden_size", U32),
    ("lilicorr.logit_scale", F32),
    ("lilicorr.mlp_hidden_size", U32),
    ("lilicorr.num_heads", U32),
    ("lilicorr.num_layers", U32),
    ("lilicorr.vector_eps", F32),
    ("prism.hadamard.axis", STRING),
    ("prism.hadamard.block_size", U32),
    ("prism.hadamard.gdn_v_grouped", BOOL),
    ("prism.hadamard.inverse_weight_names", STRING_ARRAY),
    ("prism.hadamard.sign_mode", STRING),
    ("prism.hadamard.sign_values", INT_ARRAY),
    ("prism.hadamard.sign_widths", INT_ARRAY),
    ("prism.hadamard.tied_output", BOOL),
    ("prism.hadamard.transform", STRING),
    ("prism.hadamard.version", U32),
    ("prism.hadamard.weight_names", STRING_ARRAY),
    ("split.no", U16),
    ("split.tensors.count", I32),
    ("tokenizer.ggml.add_bos_token", BOOL),
    ("tokenizer.ggml.add_eos_token", BOOL),
    ("tokenizer.ggml.add_sep_token", BOOL),
    ("tokenizer.ggml.add_space_prefix", BOOL),
    ("tokenizer.ggml.bos_token_id", U32),
    ("tokenizer.ggml.clean_spaces", BOOL),
    ("tokenizer.ggml.dna_auto_tags", BOOL),
    ("tokenizer.ggml.eom_token_id", U32),
    ("tokenizer.ggml.eos_token_id", U32),
    ("tokenizer.ggml.eot_token_id", U32),
    ("tokenizer.ggml.fim_mid_token_id", U32),
    ("tokenizer.ggml.fim_pad_token_id", U32),
    ("tokenizer.ggml.fim_pre_token_id", U32),
    ("tokenizer.ggml.fim_rep_token_id", U32),
    ("tokenizer.ggml.fim_sep_token_id", U32),
    ("tokenizer.ggml.fim_suf_token_id", U32),
    ("tokenizer.ggml.mask_token_id", U32),
    ("tokenizer.ggml.metaspace.prepend_scheme", STRING),
    ("tokenizer.ggml.middle_token_id", U32),
    ("tokenizer.ggml.model", STRING),
    ("tokenizer.ggml.normalizer.lowercase", BOOL),
    ("tokenizer.ggml.normalizer.nfc", BOOL),
    ("tokenizer.ggml.normalizer.strip_accents", BOOL),
    ("tokenizer.ggml.padding_token_id", U32),
    ("tokenizer.ggml.pre", STRING),
    ("tokenizer.ggml.prefix_token_id", U32),
    ("tokenizer.ggml.remove_extra_whitespaces", BOOL),
    ("tokenizer.ggml.scores", SCORES),
    ("tokenizer.ggml.seperator_token_id", U32),
    ("tokenizer.ggml.suffix_token_id", U32),
    ("tokenizer.ggml.token_type", I32_ARRAY),
    ("tokenizer.ggml.token_type_count", U32),
    ("tokenizer.ggml.tokens", STRING_ARRAY),
    ("tokenizer.ggml.unknown_token_id", U32),
    ("xielu.alpha_n", F32_OR_ARRAY),
    ("xielu.alpha_p", F32_OR_ARRAY),
    ("xielu.beta", F32_OR_ARRAY),
    ("xielu.eps", F32_OR_ARRAY),
    ("{arch}.activation.situ_beta", F32),
    ("{arch}.activation.situ_linear_beta", F32),
    ("{arch}.adapters.count", U32),
    ("{arch}.adapters.lora_rank", U32),
    ("{arch}.adapters.router_gain", F32),
    ("{arch}.adapters.token_ids_activate", INT_ARRAY),
    ("{arch}.adapters.token_ids_substitute", INT_ARRAY),
    ("{arch}.attention.causal", BOOL),
    ("{arch}.attention.clamp_kqv", F32),
    ("{arch}.attention.compress_ratios", U32_OR_ARRAY),
    ("{arch}.attention.compress_rope_freq_base", F32),
    ("{arch}.attention.decay_lora_rank", U32),
    ("{arch}.attention.gate_lora_rank", U32),
    ("{arch}.attention.group_norm_epsilon", F32),
    ("{arch}.attention.group_norm_groups", U32),
    ("{arch}.attention.head_count", U32_OR_ARRAY),
    ("{arch}.attention.head_count_kv", U32_OR_ARRAY),
    ("{arch}.attention.iclr_lora_rank", U32),
    ("{arch}.attention.indexer.block_size", U32),
    ("{arch}.attention.indexer.candidate_block_size", U32),
    ("{arch}.attention.indexer.candidate_source_layer", I32),
    ("{arch}.attention.indexer.candidate_top_k_blocks", U32),
    ("{arch}.attention.indexer.head_count", U32),
    ("{arch}.attention.indexer.key_length", U32),
    ("{arch}.attention.indexer.kpool", U32),
    ("{arch}.attention.indexer.kpool_select_tail", BOOL),
    ("{arch}.attention.indexer.local_blocks", U32),
    ("{arch}.attention.indexer.source_layers", INT_ARRAY),
    ("{arch}.attention.indexer.top_k", U32),
    ("{arch}.attention.indexer.types", U32_OR_ARRAY),
    ("{arch}.attention.key_length", U32),
    ("{arch}.attention.key_length_mla", U32),
    ("{arch}.attention.key_length_mla_swa", U32),
    ("{arch}.attention.key_length_swa", U32),
    ("{arch}.attention.kv_lora_rank", U32),
    ("{arch}.attention.kv_lora_rank_swa", U32),
    ("{arch}.attention.kv_source_layers", INT_ARRAY),
    ("{arch}.attention.kv_source_map", U32_OR_ARRAY),
    ("{arch}.attention.layer_norm_epsilon", F32),
    ("{arch}.attention.layer_norm_rms_epsilon", F32),
    ("{arch}.attention.log_scale_alpha", F32),
    ("{arch}.attention.log_scale_floor", U32),
    ("{arch}.attention.max_alibi_bias", F32),
    ("{arch}.attention.output_group_count", U32),
    ("{arch}.attention.output_lora_rank", U32),
    ("{arch}.attention.output_scale", F32),
    ("{arch}.attention.pass_lora_rank", U32),
    ("{arch}.attention.q_lora_rank", U32),
    ("{arch}.attention.qk_clip", F32),
    ("{arch}.attention.recurrent_layers", U32_OR_ARRAY),
    ("{arch}.attention.relative_buckets_count", U32),
    ("{arch}.attention.relative_clip", F32),
    ("{arch}.attention.relative_extent", U32),
    ("{arch}.attention.relative_length", U32),
    ("{arch}.attention.rope_pattern", U32_OR_ARRAY),
    ("{arch}.attention.scale", F32),
    ("{arch}.attention.shared_kv_layers", U32),
    ("{arch}.attention.sliding_window", U32),
    ("{arch}.attention.sliding_window_pattern", U32_OR_ARRAY),
    ("{arch}.attention.temperature_length", U32),
    ("{arch}.attention.temperature_scale", F32),
    ("{arch}.attention.value_expert_count", U32),
    ("{arch}.attention.value_expert_used_count", U32),
    ("{arch}.attention.value_length", U32),
    ("{arch}.attention.value_length_mla", U32),
    ("{arch}.attention.value_length_mla_swa", U32),
    ("{arch}.attention.value_length_swa", U32),
    ("{arch}.attention.value_residual_mix_lora_rank", U32),
    ("{arch}.attention.value_scale", F32),
    ("{arch}.attention.xsa_epsilon", F32),
    ("{arch}.attn_logit_softcapping", F32),
    ("{arch}.attn_res.block_size", U32),
    ("{arch}.block_count", U32),
    ("{arch}.block_size", U32),
    ("{arch}.classifier.activation", STRING),
    ("{arch}.classifier.output_labels", STRING_ARRAY),
    ("{arch}.classifier.pooling_type", U32),
    ("{arch}.classifier_free_guidance", BOOL),
    ("{arch}.context_length", U32),
    ("{arch}.conv_group_size", U32),
    ("{arch}.conv_kernel_size", U32),
    ("{arch}.convnext.block_count", U32),
    ("{arch}.convnext.embedding_length", U32),
    ("{arch}.decision.block_count", U32),
    ("{arch}.decision.head_count", U32),
    ("{arch}.decision.labels", STRING_ARRAY),
    ("{arch}.decision.routing_block_count", U32),
    ("{arch}.decoder_block_count", U32),
    ("{arch}.decoder_start_token_id", U32),
    ("{arch}.deepstack_mapping", FIXED_INT_ARRAY),
    ("{arch}.dense_2_feat_in", U32),
    ("{arch}.dense_2_feat_out", U32),
    ("{arch}.dense_3_feat_in", U32),
    ("{arch}.dense_3_feat_out", U32),
    ("{arch}.embedding_length", U32),
    ("{arch}.embedding_length_out", U32),
    ("{arch}.embedding_length_per_layer_input", U32),
    ("{arch}.embedding_scale", F32),
    ("{arch}.engram.pad_token_id", U32),
    ("{arch}.engram.token_map", INT_ARRAY),
    ("{arch}.expert_chunk_feed_forward_length", U32),
    ("{arch}.expert_count", U32),
    ("{arch}.expert_feed_forward_length", U32_OR_ARRAY),
    ("{arch}.expert_gating_func", U32),
    ("{arch}.expert_group_count", U32),
    ("{arch}.expert_group_scale", F32),
    ("{arch}.expert_group_used_count", U32),
    ("{arch}.expert_latent_length", U32),
    ("{arch}.expert_shared_count", U32),
    ("{arch}.expert_shared_feed_forward_length", U32),
    ("{arch}.expert_used_count", U32_OR_ARRAY),
    ("{arch}.expert_weights_norm", BOOL),
    ("{arch}.expert_weights_scale", F32),
    ("{arch}.experts_per_group", U32),
    ("{arch}.features_length", U32),
    ("{arch}.feed_forward_length", U32_OR_ARRAY),
    ("{arch}.final_logit_sigmoid_capping", F32_ARRAY),
    ("{arch}.final_logit_softcapping", F32),
    ("{arch}.full_attention_interval", U32),
    ("{arch}.hash_layer_count", U32),
    ("{arch}.hidden_activation", STRING),
    ("{arch}.hrm.h_cycles", U32),
    ("{arch}.hrm.l_cycles", U32),
    ("{arch}.hrm.layers_per_stack", U32),
    ("{arch}.hrm.prefix_lm", BOOL),
    ("{arch}.hyper_connection.count", U32),
    ("{arch}.hyper_connection.epsilon", F32),
    ("{arch}.hyper_connection.low_rank", U32),
    ("{arch}.hyper_connection.magnitude", F32),
    ("{arch}.hyper_connection.single_pass", BOOL),
    ("{arch}.hyper_connection.sinkhorn_iterations", U32),
    ("{arch}.interleave_moe_layer_step", U32),
    ("{arch}.kda.gate_lower_bound", F32),
    ("{arch}.kda.head_dim", U32),
    ("{arch}.kda.safe_gate", BOOL),
    ("{arch}.leading_dense_block_count", U32),
    ("{arch}.logit_scale", F32),
    ("{arch}.metis.continuation_logit_limit", F32),
    ("{arch}.metis.memory_length", U32),
    ("{arch}.metis.pass_count", U32),
    ("{arch}.metis.route_length", U32),
    ("{arch}.moe_every_n_layers", U32),
    ("{arch}.moe_latent_size", U32),
    ("{arch}.mudd.feed_forward_length", U32),
    ("{arch}.mudd.tap_count", U32),
    ("{arch}.mudd.tap_indices", FIXED_INT_ARRAY),
    ("{arch}.n_deepstack_layers", U32),
    ("{arch}.nextn_predict_layers", U32),
    ("{arch}.norm_before_fc", BOOL),
    ("{arch}.norm_before_residual", BOOL),
    ("{arch}.num_loops", U32),
    ("{arch}.ple.conv_kernel", U32),
    ("{arch}.ple.eos_token_id", U32),
    ("{arch}.ple.head_offsets", U64_ARRAY),
    ("{arch}.ple.head_vocab_sizes", U64_ARRAY),
    ("{arch}.ple.heads_per_ngram", U32),
    ("{arch}.ple.image_token_id", U32),
    ("{arch}.ple.layer_multipliers", U64_ARRAY),
    ("{arch}.ple.layers", INT_ARRAY),
    ("{arch}.ple.ngram_size", U32),
    ("{arch}.pooling_type", U32),
    ("{arch}.posnet.block_count", U32),
    ("{arch}.posnet.embedding_length", U32),
    ("{arch}.post_norm_epsilon", F32),
    ("{arch}.realtime_delay_tokens", U32),
    ("{arch}.rescale_every_n_layers", U32),
    ("{arch}.residual_scale", F32),
    ("{arch}.rope.dimension_count", U32),
    ("{arch}.rope.dimension_count_swa", U32),
    ("{arch}.rope.dimension_sections", I32_OR_ARRAY),
    ("{arch}.rope.freq_base", F32),
    ("{arch}.rope.freq_base_spatial", F32),
    ("{arch}.rope.freq_base_swa", F32),
    ("{arch}.rope.scale_linear", F32),
    ("{arch}.rope.scaling.alpha", F32),
    ("{arch}.rope.scaling.attn_factor", F32),
    ("{arch}.rope.scaling.factor", F32),
    ("{arch}.rope.scaling.finetuned", BOOL),
    ("{arch}.rope.scaling.original_context_length", U32),
    ("{arch}.rope.scaling.type", STRING),
    ("{arch}.rope.scaling.yarn_attn_factor", F32),
    ("{arch}.rope.scaling.yarn_beta_fast", F32),
    ("{arch}.rope.scaling.yarn_beta_slow", F32),
    ("{arch}.rope.scaling.yarn_ext_factor", F32),
    ("{arch}.rope.scaling.yarn_log_multiplier", F32),
    ("{arch}.rope.section_order", STRING),
    ("{arch}.router_logit_softcapping", F32),
    ("{arch}.selector_rank", U32),
    ("{arch}.selector_top_k", U32),
    ("{arch}.shortconv.l_cache", U32),
    ("{arch}.skip_loop_final_norm", BOOL),
    ("{arch}.ssm.conv_kernel", U32),
    ("{arch}.ssm.dt_b_c_rms", BOOL),
    ("{arch}.ssm.group_count", U32),
    ("{arch}.ssm.inner_size", U32),
    ("{arch}.ssm.norm_epsilon", F32),
    ("{arch}.ssm.state_size", U32),
    ("{arch}.ssm.time_step_rank", U32),
    ("{arch}.swiglu_clamp", F32_OR_ARRAY),
    ("{arch}.swiglu_clamp_exp", F32_OR_ARRAY),
    ("{arch}.swiglu_clamp_shexp", F32_OR_ARRAY),
    ("{arch}.swin_norm", BOOL),
    ("{arch}.target_hidden_size", U32),
    ("{arch}.target_layers", INT_ARRAY),
    ("{arch}.time_decay_extra_dim", U32),
    ("{arch}.time_mix_extra_dim", U32),
    ("{arch}.token_shift_count", U32),
    ("{arch}.use_parallel_residual", BOOL),
    ("{arch}.vocab_size", U32),
    ("{arch}.vocab_size_unpadded", U32),
    ("{arch}.wkv.head_size", U32),
];

/// The token list.
const TOKENS: &str = "tokenizer.ggml.tokens";
/// The arrays the vocabulary indexes by token id beside the token list. The engine refuses one
/// shorter than the list and ignores what lies past its end (llama-vocab.cpp:2844-2847,
/// 2862-2865); here each must be exactly as long, and none may come without the list.
const PAIRED: [&str; 2] = ["tokenizer.ggml.scores", "tokenizer.ggml.token_type"];

/// Checks the whole metadata after it was read, so a key may come before the architecture that
/// names it: first the type of every known key, in file order, then the lengths of the token
/// arrays.
pub(super) fn check(entries: &[Metadata]) -> Result<(), GgufError> {
    let arch = find(entries, ARCH_KEY).and_then(|(_, value)| match value {
        Value::String(name) => Some(name.as_str()),
        _ => None,
    });
    for (i, m) in (0u64..).zip(entries) {
        let key = m.key.as_str();
        let wrong = KEYS
            .iter()
            .any(|(pattern, shape)| names(pattern, key, arch) && !holds(*shape, &m.value));
        if wrong {
            return Err(GgufError::WrongKeyType(i, quote(key.as_bytes())));
        }
    }
    let tokens = find(entries, TOKENS).and_then(|(_, value)| array_len(value));
    for key in PAIRED {
        if let Some((i, value)) = find(entries, key) {
            match (tokens, array_len(value)) {
                (Some(want), Some(len)) if len == want => {}
                _ => return Err(GgufError::TokenArrayLength(i)),
            }
        }
    }
    Ok(())
}

/// The entry with this key and its index; keys are unique.
fn find<'a>(entries: &'a [Metadata], key: &str) -> Option<(u64, &'a Value)> {
    (0u64..)
        .zip(entries)
        .find(|(_, m)| m.key.as_str() == key)
        .map(|(i, m)| (i, &m.value))
}

/// An array's length; `None` for a scalar.
const fn array_len(value: &Value) -> Option<u64> {
    match value {
        Value::Array(_, len) => Some(*len),
        _ => None,
    }
}

/// Whether `pattern` names `key` in a file of architecture `arch`.
fn names(pattern: &str, key: &str, arch: Option<&str>) -> bool {
    match pattern.strip_prefix(ARCH) {
        Some(suffix) => {
            arch.and_then(|a| key.strip_prefix(a))
                .and_then(|rest| rest.strip_prefix('.'))
                == Some(suffix)
        }
        None => pattern == key,
    }
}

/// Whether `value` is a form `shape` takes.
fn holds(shape: Shape, value: &Value) -> bool {
    match (shape, value) {
        (Shape::Array(elements) | Shape::ScalarOrArray(_, elements), Value::Array(t, _)) => {
            elements.contains(t)
        }
        (Shape::Scalar(t) | Shape::ScalarOrArray(t, _), _) => scalar_type(value) == Some(t),
        (Shape::Array(_), _) => false,
    }
}

/// The type of a scalar; `None` for an array. A summarised string is a string.
const fn scalar_type(value: &Value) -> Option<ValueType> {
    Some(match value {
        Value::U8(_) => ValueType::U8,
        Value::I8(_) => ValueType::I8,
        Value::U16(_) => ValueType::U16,
        Value::I16(_) => ValueType::I16,
        Value::U32(_) => ValueType::U32,
        Value::I32(_) => ValueType::I32,
        Value::F32(_) => ValueType::F32,
        Value::Bool(_) => ValueType::Bool,
        Value::U64(_) => ValueType::U64,
        Value::I64(_) => ValueType::I64,
        Value::F64(_) => ValueType::F64,
        Value::String(_) | Value::StringSummary(_) => ValueType::String,
        Value::Array(..) => return None,
    })
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
