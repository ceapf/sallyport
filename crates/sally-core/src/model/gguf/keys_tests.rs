//! The key table's second writing: the keys again, one literal list per form the engine reads
//! them in, written from the engine's destination declarations at [`READ_AT`] rather than from
//! the table. The table must equal it both ways, and every key is tried with every value type.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::HashSet;

use super::super::build::{ARRAY, BOOL, Gguf, STRING, array, code, s};
use super::super::error::quote;
use super::super::{F32Bits, F64Bits, FileText, GgufError, Metadata, Value, ValueType};
use super::{KEYS, Shape, check};

/// The llama.cpp commit these lists were read at.
const READ_AT: &str = "a49db739fba21964e5a05c4d8c35e352b293242e";

/// The architecture the `{arch}` keys are tried under; no literal key starts with it.
const ARCH: &str = "llama";

/// `get_key` into a `uint32_t`, and the two pooling-type enums, which it reads as a `uint32_t`
/// (llama-model-loader.cpp, the `llama_pooling_type` specialisation).
const KEY_U32: &[&str] = &[
    "general.file_type",
    "lilicorr.candidate_topk",
    "lilicorr.factor_dim",
    "lilicorr.hidden_size",
    "lilicorr.mlp_hidden_size",
    "lilicorr.num_heads",
    "lilicorr.num_layers",
    "prism.hadamard.block_size",
    "prism.hadamard.version",
    "tokenizer.ggml.bos_token_id",
    "tokenizer.ggml.eom_token_id",
    "tokenizer.ggml.eos_token_id",
    "tokenizer.ggml.eot_token_id",
    "tokenizer.ggml.fim_mid_token_id",
    "tokenizer.ggml.fim_pad_token_id",
    "tokenizer.ggml.fim_pre_token_id",
    "tokenizer.ggml.fim_rep_token_id",
    "tokenizer.ggml.fim_sep_token_id",
    "tokenizer.ggml.fim_suf_token_id",
    "tokenizer.ggml.mask_token_id",
    "tokenizer.ggml.middle_token_id",
    "tokenizer.ggml.padding_token_id",
    "tokenizer.ggml.prefix_token_id",
    "tokenizer.ggml.seperator_token_id",
    "tokenizer.ggml.suffix_token_id",
    "tokenizer.ggml.token_type_count",
    "tokenizer.ggml.unknown_token_id",
    "{arch}.adapters.count",
    "{arch}.adapters.lora_rank",
    "{arch}.attention.decay_lora_rank",
    "{arch}.attention.gate_lora_rank",
    "{arch}.attention.group_norm_groups",
    "{arch}.attention.iclr_lora_rank",
    "{arch}.attention.indexer.block_size",
    "{arch}.attention.indexer.candidate_block_size",
    "{arch}.attention.indexer.candidate_top_k_blocks",
    "{arch}.attention.indexer.head_count",
    "{arch}.attention.indexer.key_length",
    "{arch}.attention.indexer.kpool",
    "{arch}.attention.indexer.local_blocks",
    "{arch}.attention.indexer.top_k",
    "{arch}.attention.key_length",
    "{arch}.attention.key_length_mla",
    "{arch}.attention.key_length_mla_swa",
    "{arch}.attention.key_length_swa",
    "{arch}.attention.kv_lora_rank",
    "{arch}.attention.kv_lora_rank_swa",
    "{arch}.attention.log_scale_floor",
    "{arch}.attention.output_group_count",
    "{arch}.attention.output_lora_rank",
    "{arch}.attention.pass_lora_rank",
    "{arch}.attention.q_lora_rank",
    "{arch}.attention.relative_buckets_count",
    "{arch}.attention.relative_extent",
    "{arch}.attention.relative_length",
    "{arch}.attention.shared_kv_layers",
    "{arch}.attention.sliding_window",
    "{arch}.attention.temperature_length",
    "{arch}.attention.value_expert_count",
    "{arch}.attention.value_expert_used_count",
    "{arch}.attention.value_length",
    "{arch}.attention.value_length_mla",
    "{arch}.attention.value_length_mla_swa",
    "{arch}.attention.value_length_swa",
    "{arch}.attention.value_residual_mix_lora_rank",
    "{arch}.attn_res.block_size",
    "{arch}.block_count",
    "{arch}.block_size",
    "{arch}.classifier.pooling_type",
    "{arch}.context_length",
    "{arch}.conv_group_size",
    "{arch}.conv_kernel_size",
    "{arch}.convnext.block_count",
    "{arch}.convnext.embedding_length",
    "{arch}.decision.block_count",
    "{arch}.decision.head_count",
    "{arch}.decision.routing_block_count",
    "{arch}.decoder_block_count",
    "{arch}.decoder_start_token_id",
    "{arch}.dense_2_feat_in",
    "{arch}.dense_2_feat_out",
    "{arch}.dense_3_feat_in",
    "{arch}.dense_3_feat_out",
    "{arch}.embedding_length",
    "{arch}.embedding_length_out",
    "{arch}.embedding_length_per_layer_input",
    "{arch}.engram.pad_token_id",
    "{arch}.expert_chunk_feed_forward_length",
    "{arch}.expert_count",
    "{arch}.expert_gating_func",
    "{arch}.expert_group_count",
    "{arch}.expert_group_used_count",
    "{arch}.expert_latent_length",
    "{arch}.expert_shared_count",
    "{arch}.expert_shared_feed_forward_length",
    "{arch}.experts_per_group",
    "{arch}.features_length",
    "{arch}.full_attention_interval",
    "{arch}.hash_layer_count",
    "{arch}.hrm.h_cycles",
    "{arch}.hrm.l_cycles",
    "{arch}.hrm.layers_per_stack",
    "{arch}.hyper_connection.count",
    "{arch}.hyper_connection.low_rank",
    "{arch}.hyper_connection.sinkhorn_iterations",
    "{arch}.interleave_moe_layer_step",
    "{arch}.kda.head_dim",
    "{arch}.leading_dense_block_count",
    "{arch}.metis.memory_length",
    "{arch}.metis.pass_count",
    "{arch}.metis.route_length",
    "{arch}.moe_every_n_layers",
    "{arch}.moe_latent_size",
    "{arch}.mudd.feed_forward_length",
    "{arch}.mudd.tap_count",
    "{arch}.n_deepstack_layers",
    "{arch}.nextn_predict_layers",
    "{arch}.num_loops",
    "{arch}.ple.conv_kernel",
    "{arch}.ple.eos_token_id",
    "{arch}.ple.heads_per_ngram",
    "{arch}.ple.image_token_id",
    "{arch}.ple.ngram_size",
    "{arch}.pooling_type",
    "{arch}.posnet.block_count",
    "{arch}.posnet.embedding_length",
    "{arch}.realtime_delay_tokens",
    "{arch}.rescale_every_n_layers",
    "{arch}.rope.dimension_count",
    "{arch}.rope.dimension_count_swa",
    "{arch}.rope.scaling.original_context_length",
    "{arch}.selector_rank",
    "{arch}.selector_top_k",
    "{arch}.shortconv.l_cache",
    "{arch}.ssm.conv_kernel",
    "{arch}.ssm.group_count",
    "{arch}.ssm.inner_size",
    "{arch}.ssm.state_size",
    "{arch}.ssm.time_step_rank",
    "{arch}.target_hidden_size",
    "{arch}.time_decay_extra_dim",
    "{arch}.time_mix_extra_dim",
    "{arch}.token_shift_count",
    "{arch}.vocab_size",
    "{arch}.vocab_size_unpadded",
    "{arch}.wkv.head_size",
];

/// `get_key` into a `float`.
const KEY_F32: &[&str] = &[
    "lilicorr.logit_scale",
    "lilicorr.vector_eps",
    "{arch}.activation.situ_beta",
    "{arch}.activation.situ_linear_beta",
    "{arch}.adapters.router_gain",
    "{arch}.attention.clamp_kqv",
    "{arch}.attention.compress_rope_freq_base",
    "{arch}.attention.group_norm_epsilon",
    "{arch}.attention.layer_norm_epsilon",
    "{arch}.attention.layer_norm_rms_epsilon",
    "{arch}.attention.log_scale_alpha",
    "{arch}.attention.max_alibi_bias",
    "{arch}.attention.output_scale",
    "{arch}.attention.qk_clip",
    "{arch}.attention.relative_clip",
    "{arch}.attention.scale",
    "{arch}.attention.temperature_scale",
    "{arch}.attention.value_scale",
    "{arch}.attention.xsa_epsilon",
    "{arch}.attn_logit_softcapping",
    "{arch}.embedding_scale",
    "{arch}.expert_group_scale",
    "{arch}.expert_weights_scale",
    "{arch}.final_logit_softcapping",
    "{arch}.hyper_connection.epsilon",
    "{arch}.hyper_connection.magnitude",
    "{arch}.kda.gate_lower_bound",
    "{arch}.logit_scale",
    "{arch}.metis.continuation_logit_limit",
    "{arch}.post_norm_epsilon",
    "{arch}.residual_scale",
    "{arch}.rope.freq_base",
    "{arch}.rope.freq_base_spatial",
    "{arch}.rope.freq_base_swa",
    "{arch}.rope.scale_linear",
    "{arch}.rope.scaling.alpha",
    "{arch}.rope.scaling.attn_factor",
    "{arch}.rope.scaling.factor",
    "{arch}.rope.scaling.yarn_attn_factor",
    "{arch}.rope.scaling.yarn_beta_fast",
    "{arch}.rope.scaling.yarn_beta_slow",
    "{arch}.rope.scaling.yarn_ext_factor",
    "{arch}.rope.scaling.yarn_log_multiplier",
    "{arch}.router_logit_softcapping",
    "{arch}.ssm.norm_epsilon",
];

/// `get_key` into a `bool`.
const KEY_BOOL: &[&str] = &[
    "prism.hadamard.gdn_v_grouped",
    "prism.hadamard.tied_output",
    "tokenizer.ggml.add_bos_token",
    "tokenizer.ggml.add_eos_token",
    "tokenizer.ggml.add_sep_token",
    "tokenizer.ggml.add_space_prefix",
    "tokenizer.ggml.clean_spaces",
    "tokenizer.ggml.dna_auto_tags",
    "tokenizer.ggml.normalizer.lowercase",
    "tokenizer.ggml.normalizer.nfc",
    "tokenizer.ggml.normalizer.strip_accents",
    "tokenizer.ggml.remove_extra_whitespaces",
    "{arch}.attention.causal",
    "{arch}.attention.indexer.kpool_select_tail",
    "{arch}.classifier_free_guidance",
    "{arch}.expert_weights_norm",
    "{arch}.hrm.prefix_lm",
    "{arch}.hyper_connection.single_pass",
    "{arch}.kda.safe_gate",
    "{arch}.norm_before_fc",
    "{arch}.norm_before_residual",
    "{arch}.rope.scaling.finetuned",
    "{arch}.skip_loop_final_norm",
    "{arch}.ssm.dt_b_c_rms",
    "{arch}.swin_norm",
    "{arch}.use_parallel_residual",
];

/// `get_key` into a `std::string`.
const KEY_STRING: &[&str] = &[
    "general.architecture",
    "general.name",
    "prism.hadamard.axis",
    "prism.hadamard.sign_mode",
    "prism.hadamard.transform",
    "tokenizer.ggml.metaspace.prepend_scheme",
    "tokenizer.ggml.model",
    "tokenizer.ggml.pre",
    "{arch}.classifier.activation",
    "{arch}.hidden_activation",
    "{arch}.rope.scaling.type",
    "{arch}.rope.section_order",
];

/// `get_key` into an `int` or `int32_t`.
const KEY_I32: &[&str] = &[
    "split.tensors.count",
    "{arch}.attention.indexer.candidate_source_layer",
];

/// `get_key` into a `uint16_t` (`split.count` has its own refusal and is not in the table).
const KEY_U16: &[&str] = &["split.no"];

/// `get_arr` into a `std::vector` of `int32_t`, `uint32_t` or `llama_token`: an array of
/// UINT32 or INT32. `ple.layers` is read so by two architectures, both into a vector of
/// `uint32_t`: deepseek41.cpp:85-86 (optional) and qwen4exp.cpp:90-93 (after a get_arr_n).
const VEC_INT: &[&str] = &[
    "prism.hadamard.sign_values",
    "prism.hadamard.sign_widths",
    "{arch}.adapters.token_ids_activate",
    "{arch}.adapters.token_ids_substitute",
    "{arch}.attention.indexer.source_layers",
    "{arch}.attention.kv_source_layers",
    "{arch}.engram.token_map",
    "{arch}.ple.layers",
    "{arch}.target_layers",
];

/// `get_arr` into a `std::array` of 32-bit ints: an array of BOOL, UINT32 or INT32. The two
/// literal keys narrow an `{arch}` key for the one architecture that reads it only this way, and
/// optionally, so a scalar there would be dropped without a word: `dflash` (models/dspark.cpp:24,
/// `compress_ratios`) and `granite_swa` (models/granite-swa.cpp:43, `rope_pattern`).
const FIXED_INT: &[&str] = &[
    "dflash.attention.compress_ratios",
    "granite_swa.attention.rope_pattern",
    "{arch}.deepstack_mapping",
    "{arch}.mudd.tap_indices",
];

/// `get_arr` into a vector or `std::array` of `uint64_t`.
const ARR_U64: &[&str] = &[
    "{arch}.ple.head_offsets",
    "{arch}.ple.head_vocab_sizes",
    "{arch}.ple.layer_multipliers",
];

/// `get_arr` into a `std::array` of `float`.
const ARR_F32: &[&str] = &["{arch}.final_logit_sigmoid_capping"];

/// `get_arr` into a vector of `std::string`, and the token list, which the vocabulary reads
/// directly and refuses unless it is an array of strings (llama-vocab.cpp:2822-2830).
const ARR_STRING: &[&str] = &[
    "general.tensor_extra.name",
    "prism.hadamard.inverse_weight_names",
    "prism.hadamard.weight_names",
    "tokenizer.ggml.tokens",
    "{arch}.classifier.output_labels",
    "{arch}.decision.labels",
];

/// `get_key_or_arr` into a `std::array` of `uint32_t`: a UINT32, or an array of BOOL, UINT32 or
/// INT32. The last four are read this way by some architectures and as an array alone by others;
/// the table takes the union, since a form one architecture reads is not refused for all
/// (load_swa_pattern, llama-model.cpp:4131-4137; qwen4exp.cpp:62; glm-dsa.cpp:66;
/// mistral-large4.cpp:35). The required array reads elsewhere throw on a scalar themselves.
const KEY_OR_ARR_U32: &[&str] = &[
    "{arch}.attention.head_count",
    "{arch}.attention.head_count_kv",
    "{arch}.attention.kv_source_map",
    "{arch}.attention.recurrent_layers",
    "{arch}.expert_feed_forward_length",
    "{arch}.expert_used_count",
    "{arch}.feed_forward_length",
    "{arch}.attention.sliding_window_pattern",
    "{arch}.attention.compress_ratios",
    "{arch}.attention.indexer.types",
    "{arch}.attention.rope_pattern",
];

/// `get_key_or_arr` into a `std::array<int, 4>`: an INT32, or an array of BOOL, UINT32 or INT32.
const KEY_OR_ARR_I32: &[&str] = &["{arch}.rope.dimension_sections"];

/// `get_key_or_arr` into a `std::array` of `float`: a FLOAT32 or an array of FLOAT32.
const KEY_OR_ARR_F32: &[&str] = &[
    "xielu.alpha_n",
    "xielu.alpha_p",
    "xielu.beta",
    "xielu.eps",
    "{arch}.swiglu_clamp",
    "{arch}.swiglu_clamp_exp",
    "{arch}.swiglu_clamp_shexp",
];

/// Read directly by the vocabulary: an array of FLOAT32 or INT32 (llama-vocab.cpp:2836-2852).
const SCORES: &[&str] = &["tokenizer.ggml.scores"];

/// Read directly by the vocabulary: an array of INT32 (llama-vocab.cpp:2856-2866).
const TOKEN_TYPE: &[&str] = &["tokenizer.ggml.token_type"];

/// Read directly by the precision policy: an array of BOOL (llama-model.cpp:1416-1420).
const PREC_A4: &[&str] = &["general.tensor_extra.prec_a4"];

/// A form the engine reads, as this file writes it.
#[derive(Clone, Copy)]
enum Form {
    Key(ValueType),
    Arr(&'static [ValueType]),
    KeyOrArr(ValueType, &'static [ValueType]),
}

const INTS: &[ValueType] = &[ValueType::U32, ValueType::I32];
const FIXED_INTS: &[ValueType] = &[ValueType::Bool, ValueType::U32, ValueType::I32];

/// Every list with its form.
fn written() -> Vec<(&'static [&'static str], Form)> {
    vec![
        (KEY_U32, Form::Key(ValueType::U32)),
        (KEY_F32, Form::Key(ValueType::F32)),
        (KEY_BOOL, Form::Key(ValueType::Bool)),
        (KEY_STRING, Form::Key(ValueType::String)),
        (KEY_I32, Form::Key(ValueType::I32)),
        (KEY_U16, Form::Key(ValueType::U16)),
        (VEC_INT, Form::Arr(INTS)),
        (FIXED_INT, Form::Arr(FIXED_INTS)),
        (ARR_U64, Form::Arr(&[ValueType::U64])),
        (ARR_F32, Form::Arr(&[ValueType::F32])),
        (ARR_STRING, Form::Arr(&[ValueType::String])),
        (KEY_OR_ARR_U32, Form::KeyOrArr(ValueType::U32, FIXED_INTS)),
        (KEY_OR_ARR_I32, Form::KeyOrArr(ValueType::I32, FIXED_INTS)),
        (
            KEY_OR_ARR_F32,
            Form::KeyOrArr(ValueType::F32, &[ValueType::F32]),
        ),
        (SCORES, Form::Arr(&[ValueType::F32, ValueType::I32])),
        (TOKEN_TYPE, Form::Arr(&[ValueType::I32])),
        (PREC_A4, Form::Arr(&[ValueType::Bool])),
    ]
}

/// The form as the table spells it.
fn shape(form: Form) -> Shape {
    match form {
        Form::Key(t) => Shape::Scalar(t),
        Form::Arr(e) => Shape::Array(e),
        Form::KeyOrArr(t, e) => Shape::ScalarOrArray(t, e),
    }
}

/// Every value type, in id order.
const ALL: [ValueType; 12] = [
    ValueType::U8,
    ValueType::I8,
    ValueType::U16,
    ValueType::I16,
    ValueType::U32,
    ValueType::I32,
    ValueType::F32,
    ValueType::Bool,
    ValueType::String,
    ValueType::U64,
    ValueType::I64,
    ValueType::F64,
];

/// A scalar value of type `t`; strings both kept and summarised.
fn scalars(t: ValueType) -> Vec<Value> {
    match t {
        ValueType::U8 => vec![Value::U8(1)],
        ValueType::I8 => vec![Value::I8(1)],
        ValueType::U16 => vec![Value::U16(1)],
        ValueType::I16 => vec![Value::I16(1)],
        ValueType::U32 => vec![Value::U32(1)],
        ValueType::I32 => vec![Value::I32(1)],
        ValueType::F32 => vec![Value::F32(F32Bits(1))],
        ValueType::Bool => vec![Value::Bool(true)],
        ValueType::String => vec![
            Value::String(FileText("x".to_owned())),
            Value::StringSummary(2_000),
        ],
        ValueType::U64 => vec![Value::U64(1)],
        ValueType::I64 => vec![Value::I64(1)],
        ValueType::F64 => vec![Value::F64(F64Bits(1))],
    }
}

/// Whether the engine reads `value` in `form`, by this file's own reading of the getters.
fn reads(form: Form, value: &Value) -> bool {
    let scalar_type = ALL.iter().find(|t| scalars(**t).contains(value)).copied();
    match (form, value, scalar_type) {
        (Form::Key(t) | Form::KeyOrArr(t, _), _, Some(v)) => t == v,
        (Form::Arr(e) | Form::KeyOrArr(_, e), Value::Array(v, _), None) => e.contains(v),
        _ => false,
    }
}

fn entry(key: &str, value: Value) -> Metadata {
    Metadata {
        key: FileText(key.to_owned()),
        value,
    }
}

fn arch_entry(arch: &str) -> Metadata {
    entry(
        "general.architecture",
        Value::String(FileText(arch.to_owned())),
    )
}

/// `check` over the architecture entry and one more.
fn verdict(arch: &str, key: &str, value: Value) -> &'static str {
    match check(&[arch_entry(arch), entry(key, value)]) {
        Ok(()) => "accepted",
        Err(e) => e.code(),
    }
}

#[test]
fn the_key_table_was_read_at_the_engine_commit() {
    assert_eq!(
        crate::model::ENGINE_COMMIT,
        READ_AT,
        "the engine commit moved: re-read every typed getter call (src/**/*.cpp: get_key, get_arr, \
         get_key_or_arr, get_arr_n) and the vocabulary's direct reads at the new commit, the \
         destination declarations of each, update KEYS and these lists, then move READ_AT"
    );
}

#[test]
fn the_table_equals_the_second_writing_both_ways() {
    let mut test_side = HashSet::new();
    for (list, form) in written() {
        for key in list {
            assert!(test_side.insert(*key), "{key} is written twice");
            let entry = KEYS.iter().find(|(k, _)| k == key);
            assert_eq!(
                entry.map(|(_, s)| takes(*s)),
                Some(takes(shape(form))),
                "{key}"
            );
        }
    }
    let mut table_side = HashSet::new();
    for (key, _) in KEYS {
        assert!(table_side.insert(*key), "{key} is in the table twice");
        assert!(test_side.contains(key), "{key} is in the table only");
    }
    assert_eq!(table_side, test_side);
    assert_eq!(KEYS.len(), 277);
}

/// Entries of the table that are no pattern of the engine's: one architecture's own name in place
/// of `{arch}`, where its read is narrower than the union (the table's doc says why).
const LITERAL: &[&str] = &[
    "dflash.attention.compress_ratios",
    "granite_swa.attention.rope_pattern",
];

/// The engine's key names that no entry covers, in the snapshot's order within each group.
const NOT_IN_THE_TABLE: &[&str] = &[
    // The parser's own refusals.
    "general.alignment",
    "split.count",
    "tokenizer.chat_template",
    // The engine checks these types itself, and throws.
    "tokenizer.ggml.merges",
    "tokenizer.ggml.precompiled_charsmap",
    "tokenizer.ggml.suppress_tokens",
    // Read as text, through the map of every scalar: a file's own sampling defaults.
    "general.sampling.sequence",
    "general.sampling.top_k",
    "general.sampling.top_p",
    "general.sampling.min_p",
    "general.sampling.xtc_probability",
    "general.sampling.xtc_threshold",
    "general.sampling.temp",
    "general.sampling.penalty_last_n",
    "general.sampling.penalty_repeat",
    "general.sampling.mirostat",
    "general.sampling.mirostat_tau",
    "general.sampling.mirostat_eta",
    // Read from an adapter's file only, which no launch passes.
    "general.type",
    "adapter.type",
    "adapter.lora.alpha",
    "adapter.lora.task_name",
    "adapter.lora.prompt_prefix",
    "adapter.alora.invocation_tokens",
    // Named and never read by the loader: descriptions, and names kept for writers.
    "general.quantization_version",
    "general.author",
    "general.version",
    "general.url",
    "general.description",
    "general.license",
    "general.source.url",
    "general.source.huggingface.repository",
    "{arch}.tensor_data_layout",
    "tokenizer.ggml.cls_token_id",
    "tokenizer.huggingface.json",
    "tokenizer.rwkv.world",
];

/// Every key the table names is one the engine names, but for the literal entries, and every name
/// of the engine's is in the table or in [`NOT_IN_THE_TABLE`], never both: a name that comes or
/// goes with another engine fails here. The engine's names are those of its `LLM_KV_NAMES`, in
/// the snapshot the image build compares with what the engine's own source gives; a key it reads
/// by a literal outside that map is in no snapshot.
#[test]
fn the_table_covers_the_engines_own_key_names() {
    let engine: Vec<String> =
        crate::model::tests::snapshot(include_str!("../../../../../images/engine/key-names"))
            .into_iter()
            .map(|name| name.replace("%s", "{arch}"))
            .collect();
    let names: HashSet<&str> = engine.iter().map(String::as_str).collect();
    assert_eq!(names.len(), engine.len(), "a name twice");
    let mut covered = HashSet::new();
    let listed = KEYS.iter().map(|(k, _)| k).filter(|k| !LITERAL.contains(k));
    for key in listed.chain(NOT_IN_THE_TABLE) {
        assert!(names.contains(key), "{key}: the engine names no such key");
        assert!(covered.insert(*key), "{key}: in the table and in the list");
    }
    let mut left: Vec<&str> = names.difference(&covered).copied().collect();
    left.sort_unstable();
    assert!(left.is_empty(), "in no list: {left:?}");
    for key in LITERAL {
        assert!(KEYS.iter().any(|(k, _)| k == key), "{key}");
        assert!(!names.contains(key), "{key}: the engine's own name");
    }
}

#[test]
fn keys_with_their_own_refusal_stay_out_of_the_table() {
    let own = [
        "general.alignment",
        "split.count",
        "tokenizer.chat_template",
    ];
    for key in own {
        assert!(KEYS.iter().all(|(k, _)| *k != key), "{key}");
    }
    assert!(
        KEYS.iter()
            .all(|(k, _)| !k.starts_with("tokenizer.chat_template"))
    );
}

#[test]
fn every_key_takes_exactly_its_forms_and_refuses_the_rest() {
    let mut tried = 0;
    for (list, form) in written() {
        for pattern in list {
            let key = pattern.replace("{arch}", ARCH);
            for t in ALL {
                for value in scalars(t).into_iter().chain([Value::Array(t, 3)]) {
                    let want = if reads(form, &value) {
                        "accepted"
                    } else {
                        "wrong_key_type"
                    };
                    // The arrays paired with the token list come with one as long as themselves.
                    let mut entries = vec![arch_entry(ARCH), entry(&key, value.clone())];
                    if PAIRED.iter().any(|(k, _)| *k == key) {
                        entries.push(entry(TOKENS, Value::Array(ValueType::String, 3)));
                    }
                    let got = check(&entries).map_or_else(|e| e.code(), |()| "accepted");
                    assert_eq!(got, want, "{key} = {value:?}");
                    tried += 1;
                }
            }
        }
    }
    // 277 keys, 12 array types and 13 scalars (a string kept and one summarised).
    assert_eq!(tried, 277 * 25);
}

#[test]
fn an_arch_key_needs_the_files_own_architecture_whole() {
    let wrong = Value::F32(F32Bits(1));
    assert_eq!(
        verdict("llama", "llama.context_length", wrong.clone()),
        "wrong_key_type"
    );
    // Another architecture's key, a longer or shorter name, a longer key: not this file's.
    assert_eq!(
        verdict("llama", "qwen2.context_length", wrong.clone()),
        "accepted"
    );
    assert_eq!(
        verdict("llama", "llamax.context_length", wrong.clone()),
        "accepted"
    );
    assert_eq!(
        verdict("llam", "llama.context_length", wrong.clone()),
        "accepted"
    );
    assert_eq!(
        verdict("llama", "llama.context_length.x", wrong.clone()),
        "accepted"
    );
    assert_eq!(
        verdict("llama", "llama_context_length", wrong.clone()),
        "accepted"
    );
    assert_eq!(
        verdict("llama", "{arch}.context_length", wrong.clone()),
        "accepted"
    );
    // No architecture kept: no `{arch}` entry applies; literal keys still do.
    for arch in [
        None,
        Some(Value::StringSummary(2_000)),
        Some(Value::U32(1)),
        Some(Value::Array(ValueType::String, 1)),
    ] {
        let entries: Vec<Metadata> = arch
            .map(|v| entry("general.architecture", v))
            .into_iter()
            .chain([entry("llama.context_length", wrong.clone())])
            .collect();
        let refused = check(&entries).err().map(|e| e.code());
        let own_type_ok = matches!(
            entries.first().map(Metadata::value),
            Some(Value::StringSummary(_)) | Some(Value::F32(_))
        );
        assert_eq!(refused, (!own_type_ok).then_some("wrong_key_type"));
    }
    assert_eq!(
        check(&[entry("tokenizer.ggml.bos_token_id", wrong)])
            .err()
            .map(|e| e.code()),
        Some("wrong_key_type")
    );
}

/// What a shape takes, whatever order its element types were written in: the scalar, and the
/// array's element types sorted by name.
fn takes(shape: Shape) -> (Option<ValueType>, Option<Vec<String>>) {
    let set = |e: &[ValueType]| {
        let mut names: Vec<String> = e.iter().map(|t| format!("{t:?}")).collect();
        names.sort();
        names
    };
    match shape {
        Shape::Scalar(t) => (Some(t), None),
        Shape::Array(e) => (None, Some(set(e))),
        Shape::ScalarOrArray(t, e) => (Some(t), Some(set(e))),
    }
}

#[test]
fn the_loop_architecture_prefixes_no_literal_key() {
    let prefix = format!("{ARCH}.");
    assert!(KEYS.iter().all(|(k, _)| !k.starts_with(&prefix)));
}

/// A literal key that an `{arch}` entry also names, under the architecture its prefix gives,
/// must take what that entry takes, so the two never leave a key refused in every form. The two
/// narrowing literals are the exception: each takes only the arrays, which the entry takes too.
#[test]
fn a_literal_key_agrees_with_the_arch_entry_that_also_names_it() {
    let narrowing = [
        "dflash.attention.compress_ratios",
        "granite_swa.attention.rope_pattern",
    ];
    let mut overlaps = Vec::new();
    for (literal, literal_shape) in KEYS.iter().filter(|(k, _)| !k.starts_with("{arch}.")) {
        for (pattern, shape) in KEYS {
            let Some(suffix) = pattern.strip_prefix("{arch}.") else {
                continue;
            };
            let names = literal
                .strip_suffix(suffix)
                .and_then(|p| p.strip_suffix('.'))
                .is_some_and(|arch| !arch.is_empty());
            if !names {
                continue;
            }
            overlaps.push(*literal);
            if narrowing.contains(literal) {
                let (_, arrays) = takes(*literal_shape);
                let (_, wider) = takes(*shape);
                let (arrays, wider) = (arrays.unwrap(), wider.unwrap());
                assert!(arrays.iter().all(|t| wider.contains(t)), "{literal}");
                assert_eq!(takes(*literal_shape).0, None, "{literal} takes no scalar");
            } else {
                assert_eq!(
                    takes(*literal_shape),
                    takes(*shape),
                    "{literal} and {pattern}"
                );
            }
        }
    }
    overlaps.sort_unstable();
    assert_eq!(
        overlaps,
        [
            "dflash.attention.compress_ratios",
            "granite_swa.attention.rope_pattern",
            "lilicorr.logit_scale",
            "prism.hadamard.block_size",
        ]
    );
}

#[test]
fn the_patterns_read_in_several_shapes_take_the_union() {
    let arrays = |types: &[ValueType]| {
        types
            .iter()
            .map(|t| Value::Array(*t, 3))
            .collect::<Vec<_>>()
    };
    for suffix in [
        "attention.sliding_window_pattern",
        "attention.compress_ratios",
        "attention.indexer.types",
        "attention.rope_pattern",
    ] {
        let key = format!("{ARCH}.{suffix}");
        assert_eq!(verdict(ARCH, &key, Value::U32(6)), "accepted", "{key}");
        for refused in [Value::I32(6), Value::Bool(true)]
            .into_iter()
            .chain(arrays(&[ValueType::U64, ValueType::F32, ValueType::String]))
        {
            assert_eq!(verdict(ARCH, &key, refused), "wrong_key_type", "{key}");
        }
        for accepted in arrays(FIXED_INTS) {
            assert_eq!(verdict(ARCH, &key, accepted), "accepted", "{key}");
        }
    }
    let key = format!("{ARCH}.ple.layers");
    for accepted in arrays(INTS) {
        assert_eq!(verdict(ARCH, &key, accepted), "accepted");
    }
    for refused in arrays(&[ValueType::Bool])
        .into_iter()
        .chain([Value::U32(1), Value::I32(1)])
    {
        assert_eq!(verdict(ARCH, &key, refused), "wrong_key_type");
    }
    // The real converter case: plamo3's converter writes the pattern as a uint32
    // (conversion/plamo.py:200), which load_swa_pattern reads as written.
    assert_eq!(
        verdict(
            "plamo3",
            "plamo3.attention.sliding_window_pattern",
            Value::U32(8)
        ),
        "accepted"
    );
}

#[test]
fn a_key_two_entries_match_must_fit_both() {
    let scalar = Value::U32(4);
    for (arch, key, other) in [
        (
            "dflash",
            "dflash.attention.compress_ratios",
            "qwen4exp.attention.compress_ratios",
        ),
        (
            "granite_swa",
            "granite_swa.attention.rope_pattern",
            "dflash.attention.rope_pattern",
        ),
    ] {
        assert_eq!(
            verdict(arch, key, scalar.clone()),
            "wrong_key_type",
            "{key}"
        );
        for t in FIXED_INTS {
            assert_eq!(verdict(arch, key, Value::Array(*t, 3)), "accepted", "{key}");
        }
        // The architecture that reads the scalar keeps it.
        let other_arch = other.split('.').next().unwrap();
        assert_eq!(
            verdict(other_arch, other, scalar.clone()),
            "accepted",
            "{other}"
        );
        // A literal is architecture-blind: under another architecture, and with none kept.
        assert_eq!(
            verdict(ARCH, key, scalar.clone()),
            "wrong_key_type",
            "{key}"
        );
        assert_eq!(
            check(&[entry(key, scalar.clone())]).err().map(|e| e.code()),
            Some("wrong_key_type"),
            "{key}"
        );
    }
}

#[test]
fn the_refusal_names_the_first_entry_in_file_order() {
    let entries = [
        entry("llama.block_count", Value::F32(F32Bits(1))),
        entry("llama.context_length", Value::F32(F32Bits(1))),
        arch_entry("llama"),
    ];
    let err = check(&entries).unwrap_err();
    assert_eq!(err, GgufError::WrongKeyType(0, quote(b"llama.block_count")));
    assert_eq!(check(&entries[1..]).unwrap_err().code(), "wrong_key_type");
    assert_eq!(check(&entries[2..]), Ok(()));
}

#[test]
fn parse_refuses_a_known_key_of_another_type_beside_its_twin() {
    let twin = Gguf::valid().kv_u32("llama.context_length", 4_096);
    assert_eq!(
        code(twin.parse()),
        "accepted",
        "control: the u32 is the type the engine reads"
    );
    let refused = Gguf::valid().kv(b"llama.context_length", STRING, &s(b"4096"));
    assert_eq!(
        refused.parse().unwrap_err(),
        GgufError::WrongKeyType(1, quote(b"llama.context_length"))
    );
    let bools = array(BOOL, 2, &[1, 0]);
    let twin = Gguf::valid().kv(b"tokenizer.ggml.tokens", ARRAY, &array(STRING, 1, &s(b"a")));
    assert_eq!(code(twin.parse()), "accepted", "control: a string array");
    let refused = Gguf::valid().kv(b"tokenizer.ggml.tokens", ARRAY, &bools);
    assert_eq!(code(refused.parse()), "wrong_key_type");
    let refused = Gguf::valid().kv_u32("tokenizer.ggml.tokens", 1);
    assert_eq!(code(refused.parse()), "wrong_key_type");
}

#[test]
fn the_type_check_runs_after_every_entry_is_read() {
    // A later read error wins over an earlier wrong type: the check is a pass over the whole
    // metadata, after it was read and before the tensor infos.
    let wrong = Gguf::valid().kv(b"llama.context_length", STRING, &s(b"x"));
    let duplicate = wrong
        .clone()
        .kv_u32("general.file_type", 1)
        .kv_u32("general.file_type", 1);
    assert_eq!(code(duplicate.parse()), "duplicate_key");
    let mut bad_tensor = wrong.clone();
    bad_tensor.tensors[0].ty = 4_000;
    assert_eq!(code(bad_tensor.parse()), "wrong_key_type");
    // The architecture may come after the key it names.
    let mut late_arch = Gguf::empty()
        .kv(b"llama.context_length", STRING, &s(b"x"))
        .kv_str("general.architecture", b"llama");
    late_arch.tensors = Gguf::valid().tensors;
    assert_eq!(code(late_arch.parse()), "wrong_key_type");
}

const TOKENS: &str = "tokenizer.ggml.tokens";
/// The arrays the vocabulary indexes by token id, each with the element types it reads.
const PAIRED: [(&str, &[ValueType]); 2] = [
    ("tokenizer.ggml.scores", &[ValueType::F32, ValueType::I32]),
    ("tokenizer.ggml.token_type", &[ValueType::I32]),
];

/// `check`'s code over these entries.
fn lengths(entries: &[Metadata]) -> &'static str {
    match check(entries) {
        Ok(()) => "accepted",
        Err(e) => e.code(),
    }
}

#[test]
fn a_score_or_type_array_must_be_as_long_as_the_token_list() {
    let tokens = entry(TOKENS, Value::Array(ValueType::String, 5));
    for (key, types) in PAIRED {
        for t in types {
            let equal = entry(key, Value::Array(*t, 5));
            assert_eq!(
                lengths(&[tokens.clone(), equal.clone()]),
                "accepted",
                "control: {key} {t:?} as long as the tokens"
            );
            assert_eq!(lengths(&[equal, tokens.clone()]), "accepted", "{key} first");
            for n in [0, 4, 6] {
                let other = entry(key, Value::Array(*t, n));
                assert_eq!(
                    check(&[tokens.clone(), other.clone()]),
                    Err(GgufError::TokenArrayLength(1)),
                    "{key} {t:?} of {n}"
                );
                assert_eq!(
                    check(&[other, tokens.clone()]),
                    Err(GgufError::TokenArrayLength(0)),
                    "{key} {t:?} of {n}, first"
                );
            }
        }
    }
}

#[test]
fn a_score_or_type_array_without_a_token_list_is_refused() {
    assert_eq!(lengths(&[]), "accepted");
    assert_eq!(
        lengths(&[entry(TOKENS, Value::Array(ValueType::String, 3))]),
        "accepted",
        "a token list alone"
    );
    for (key, types) in PAIRED {
        for t in types {
            assert_eq!(
                check(&[arch_entry(ARCH), entry(key, Value::Array(*t, 3))]),
                Err(GgufError::TokenArrayLength(1)),
                "{key}"
            );
        }
    }
    // Both present, both as long as the tokens; the second checked too.
    let tokens = entry(TOKENS, Value::Array(ValueType::String, 3));
    let scores = entry("tokenizer.ggml.scores", Value::Array(ValueType::F32, 3));
    let short = entry("tokenizer.ggml.token_type", Value::Array(ValueType::I32, 2));
    let types = entry("tokenizer.ggml.token_type", Value::Array(ValueType::I32, 3));
    assert_eq!(
        lengths(&[tokens.clone(), scores.clone(), types]),
        "accepted"
    );
    assert_eq!(
        check(&[tokens, scores, short]),
        Err(GgufError::TokenArrayLength(2))
    );
}

#[test]
fn the_type_check_comes_before_the_length_check() {
    let tokens = entry(TOKENS, Value::Array(ValueType::String, 5));
    let scores = entry("tokenizer.ggml.scores", Value::Array(ValueType::U32, 4));
    assert_eq!(lengths(&[tokens.clone(), scores]), "wrong_key_type");
    // A token list of another type: its pairs are not measured against it.
    let bad_tokens = entry(TOKENS, Value::Array(ValueType::U32, 5));
    let scores = entry("tokenizer.ggml.scores", Value::Array(ValueType::F32, 4));
    assert_eq!(lengths(&[bad_tokens, scores]), "wrong_key_type");
}

/// Value type ids the writer has no name for.
const I32_ID: u32 = 5;
const F32_ID: u32 = 6;

/// A file with `n` tokens and a scores array of `scores` FLOAT32 elements.
fn with_scores(n: u64, scores: u64) -> Gguf {
    let tokens: Vec<u8> = (0..n).flat_map(|_| s(b"t")).collect();
    let floats = vec![0u8; usize::try_from(scores * 4).unwrap()];
    Gguf::valid()
        .kv(TOKENS.as_bytes(), ARRAY, &array(STRING, n, &tokens))
        .kv(
            b"tokenizer.ggml.scores",
            ARRAY,
            &array(F32_ID, scores, &floats),
        )
}

#[test]
fn parse_refuses_unequal_token_arrays_beside_their_twin() {
    assert_eq!(
        code(with_scores(3, 3).parse()),
        "accepted",
        "control: three tokens, three scores"
    );
    assert_eq!(
        with_scores(3, 2).parse().unwrap_err(),
        GgufError::TokenArrayLength(2)
    );
    assert_eq!(code(with_scores(3, 4).parse()), "token_array_length");
    let types = Gguf::valid()
        .kv(TOKENS.as_bytes(), ARRAY, &array(STRING, 1, &s(b"t")))
        .kv(
            b"tokenizer.ggml.token_type",
            ARRAY,
            &array(I32_ID, 2, &[0; 8]),
        );
    assert_eq!(code(types.parse()), "token_array_length");
    // A metadata read error after it still comes first; a tensor error does not.
    let duplicate = with_scores(3, 2)
        .kv_u32("general.file_type", 1)
        .kv_u32("general.file_type", 1);
    assert_eq!(code(duplicate.parse()), "duplicate_key");
    let mut bad_tensor = with_scores(3, 2);
    bad_tensor.tensors[0].ty = 4_000;
    assert_eq!(code(bad_tensor.parse()), "token_array_length");
}
