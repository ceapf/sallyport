#![allow(clippy::unwrap_used)]

use proptest::prelude::*;

use super::*;
use crate::model::gguf::build::{ARRAY, Gguf, U32, array};

/// A model of 8B parameters' shape: 32 layers, 4 096 wide, 32 heads, 8 key-value heads, no
/// stated row lengths (a head size of 128).
const EIGHT_B: ModelShape = ModelShape {
    file_size: 4_920_000_000,
    block_count: 32,
    embedding_length: 4_096,
    head_count: 32,
    head_count_kv: 8,
    key_length: None,
    value_length: None,
    key_length_swa: None,
    value_length_swa: None,
};

/// 64 GiB.
const BOUND: u64 = 68_719_476_736;

/// The estimate's cache term for `shape` at `context` tokens, with no bound.
fn cache(shape: &ModelShape, context: u32) -> u64 {
    engine_memory(shape, context, u64::MAX).unwrap() - shape.file_size - MARGIN_BYTES
}

#[test]
fn the_estimate_is_the_file_plus_the_cache_plus_the_margin() {
    // The cache at 8 192 tokens: 32 * 8 192 * 8 * (128 + 128) * 2 bytes = 1 GiB.
    assert_eq!(
        engine_memory(&EIGHT_B, 8_192, BOUND),
        Ok(4_920_000_000 + 1_073_741_824 + 1_073_741_824)
    );
    assert_eq!(MARGIN_BYTES, 1_073_741_824);
}

#[test]
fn the_cache_grows_with_each_factor() {
    let base = engine_memory(&EIGHT_B, 4_096, BOUND).unwrap();
    let half_gib = cache(&EIGHT_B, 4_096);
    assert_eq!(half_gib, 536_870_912);
    let doubled = [
        ModelShape {
            block_count: 64,
            ..EIGHT_B
        },
        ModelShape {
            head_count_kv: 16,
            ..EIGHT_B
        },
        ModelShape {
            embedding_length: 8_192,
            ..EIGHT_B
        },
    ];
    for shape in doubled {
        assert_eq!(
            engine_memory(&shape, 4_096, BOUND),
            Ok(base + half_gib),
            "{shape:?}"
        );
    }
    assert_eq!(engine_memory(&EIGHT_B, 8_192, BOUND), Ok(base + half_gib));
    let halved = ModelShape {
        head_count: 64,
        ..EIGHT_B
    };
    assert_eq!(
        engine_memory(&halved, 4_096, BOUND),
        Ok(base - half_gib / 2)
    );
    let bigger_file = ModelShape {
        file_size: EIGHT_B.file_size + 1,
        ..EIGHT_B
    };
    assert_eq!(engine_memory(&bigger_file, 4_096, BOUND), Ok(base + 1));
}

#[test]
fn stated_rows_longer_than_the_head_size_are_used() {
    // A 30B-A3B shape: 2 048 wide over 32 heads gives 64, but its rows are 128.
    let shape = ModelShape {
        file_size: 1,
        block_count: 48,
        embedding_length: 2_048,
        head_count: 32,
        head_count_kv: 4,
        key_length: Some(128),
        value_length: Some(128),
        ..EIGHT_B
    };
    // 48 * 32 768 * 4 * (128 + 128) * 2 bytes = 3 GiB, where the head size alone gives 1.5.
    assert_eq!(cache(&shape, 32_768), 3_221_225_472);
    let unstated = ModelShape {
        key_length: None,
        value_length: None,
        ..shape
    };
    assert_eq!(cache(&unstated, 32_768), 1_610_612_736);
    // Keys and values of different lengths: 192 + 128 rows in place of 128 + 128.
    let uneven = ModelShape {
        key_length: Some(192),
        value_length: Some(128),
        ..EIGHT_B
    };
    assert_eq!(cache(&uneven, 8_192), 1_342_177_280);
    let uneven = ModelShape {
        key_length: Some(128),
        value_length: Some(192),
        ..EIGHT_B
    };
    assert_eq!(cache(&uneven, 8_192), 1_342_177_280);
}

#[test]
fn stated_rows_shorter_than_the_head_size_never_lower_the_cache() {
    let shorter = ModelShape {
        key_length: Some(64),
        value_length: Some(1),
        ..EIGHT_B
    };
    assert_eq!(
        engine_memory(&shorter, 8_192, BOUND),
        engine_memory(&EIGHT_B, 8_192, BOUND)
    );
}

#[test]
fn sliding_window_rows_count_where_they_are_longest() {
    // At 8 192 tokens each row unit of 128 + 128 is 1 GiB: 4 MiB per row element.
    let per_element = 4_194_304;
    let base = cache(&EIGHT_B, 8_192);
    let longer_k = ModelShape {
        key_length: Some(128),
        key_length_swa: Some(256),
        ..EIGHT_B
    };
    assert_eq!(cache(&longer_k, 8_192), base + 128 * per_element);
    let longer_v = ModelShape {
        value_length: Some(128),
        value_length_swa: Some(192),
        ..EIGHT_B
    };
    assert_eq!(cache(&longer_v, 8_192), base + 64 * per_element);
    // The full rows longer than the sliding-window ones: the full rows count.
    let full_longer = ModelShape {
        key_length: Some(256),
        key_length_swa: Some(160),
        value_length: Some(192),
        value_length_swa: Some(160),
        ..EIGHT_B
    };
    assert_eq!(cache(&full_longer, 8_192), base + 192 * per_element);
    // Shorter sliding-window rows change nothing.
    let shorter = ModelShape {
        key_length_swa: Some(64),
        value_length_swa: Some(1),
        ..EIGHT_B
    };
    assert_eq!(cache(&shorter, 8_192), base);
    // Sliding-window rows stated alone: the larger of them and the head size.
    let alone = ModelShape {
        key_length_swa: Some(160),
        value_length_swa: Some(144),
        ..EIGHT_B
    };
    assert_eq!(cache(&alone, 8_192), base + 48 * per_element);
}

#[test]
fn the_head_size_rounds_up() {
    // 31 / 32 rounds up to 1: 32 * 8 192 * 8 * (1 + 1) * 2 bytes.
    let narrow = ModelShape {
        embedding_length: 31,
        ..EIGHT_B
    };
    assert_eq!(cache(&narrow, 8_192), 8_388_608);
    // 4 100 / 32 = 128.125 rounds up to 129: 32 * 8 192 * 8 * (129 + 129) * 2 bytes.
    let uneven = ModelShape {
        embedding_length: 4_100,
        ..EIGHT_B
    };
    assert_eq!(cache(&uneven, 8_192), 1_082_130_432);
}

#[test]
fn a_head_count_of_zero_is_refused() {
    let shape = ModelShape {
        head_count: 0,
        ..EIGHT_B
    };
    assert_eq!(
        engine_memory(&shape, 8_192, BOUND),
        Err(ModelUnfit::Zero("head_count"))
    );
}

#[test]
fn layers_and_width_at_the_largest_overflow_and_are_refused() {
    let shape = ModelShape {
        block_count: u32::MAX,
        embedding_length: u32::MAX,
        ..EIGHT_B
    };
    assert_eq!(
        engine_memory(&shape, 8_192, u64::MAX),
        Err(ModelUnfit::Overflow)
    );
}

#[test]
fn rows_whose_sum_overflows_are_refused() {
    let shape = ModelShape {
        key_length: Some(u32::MAX),
        value_length: Some(1),
        ..EIGHT_B
    };
    assert_eq!(
        engine_memory(&shape, 1, u64::MAX),
        Err(ModelUnfit::Overflow)
    );
}

#[test]
fn a_context_of_a_million_tokens_is_above_the_bound() {
    // The cache at 2^20 tokens: 128 GiB.
    assert_eq!(
        engine_memory(&EIGHT_B, 1_048_576, BOUND),
        Err(ModelUnfit::AboveBound {
            estimate: 4_920_000_000 + 137_438_953_472 + 1_073_741_824,
            bound: BOUND,
        })
    );
}

#[test]
fn every_zero_input_is_refused() {
    let zero = |f: fn(&mut ModelShape)| {
        let mut s = EIGHT_B;
        f(&mut s);
        s
    };
    let cases = [
        ("file_size", zero(|s| s.file_size = 0), 8_192),
        ("block_count", zero(|s| s.block_count = 0), 8_192),
        ("embedding_length", zero(|s| s.embedding_length = 0), 8_192),
        ("head_count", zero(|s| s.head_count = 0), 8_192),
        ("head_count_kv", zero(|s| s.head_count_kv = 0), 8_192),
        ("key_length", zero(|s| s.key_length = Some(0)), 8_192),
        ("value_length", zero(|s| s.value_length = Some(0)), 8_192),
        (
            "key_length_swa",
            zero(|s| s.key_length_swa = Some(0)),
            8_192,
        ),
        (
            "value_length_swa",
            zero(|s| s.value_length_swa = Some(0)),
            8_192,
        ),
        ("context", EIGHT_B, 0),
    ];
    for (what, shape, context) in cases {
        assert_eq!(
            engine_memory(&shape, context, BOUND),
            Err(ModelUnfit::Zero(what)),
            "{what}"
        );
    }
}

#[test]
fn the_context_is_charged_in_whole_blocks_of_256_cells() {
    // One cell of the 8B shape: 32 * 8 * (128 + 128) * 2 bytes = 131 072.
    for (context, cells) in [
        (1, 256),
        (255, 256),
        (256, 256),
        (257, 512),
        (u32::MAX, 4_294_967_296),
    ] {
        assert_eq!(
            cache(&EIGHT_B, context),
            cells * 131_072,
            "context {context}"
        );
    }
}

#[test]
fn the_sum_past_the_cache_overflowing_is_refused() {
    // The cache at one token, padded to 256 cells: 32 * 256 * 8 * (128 + 128) * 2 bytes.
    let at_the_top = ModelShape {
        file_size: u64::MAX - MARGIN_BYTES - 33_554_431,
        ..EIGHT_B
    };
    assert_eq!(
        engine_memory(&at_the_top, 1, u64::MAX),
        Err(ModelUnfit::Overflow)
    );
    let fits = ModelShape {
        file_size: u64::MAX - MARGIN_BYTES - 33_554_432,
        ..EIGHT_B
    };
    assert_eq!(engine_memory(&fits, 1, u64::MAX), Ok(u64::MAX));
    let file_alone = ModelShape {
        file_size: u64::MAX,
        ..EIGHT_B
    };
    assert_eq!(
        engine_memory(&file_alone, 1, u64::MAX),
        Err(ModelUnfit::Overflow)
    );
}

#[test]
fn the_bound_is_inclusive() {
    let estimate = engine_memory(&EIGHT_B, 8_192, u64::MAX).unwrap();
    assert_eq!(engine_memory(&EIGHT_B, 8_192, estimate), Ok(estimate));
    assert_eq!(
        engine_memory(&EIGHT_B, 8_192, estimate - 1),
        Err(ModelUnfit::AboveBound {
            estimate,
            bound: estimate - 1
        })
    );
}

/// What an engine needs, read from [`llama`] with a training context of `context`.
fn needs(context: u32) -> EngineNeeds {
    let file = llama().kv_u32("llama.context_length", context);
    EngineNeeds::of(&file.parse().unwrap()).unwrap()
}

/// The context is the wanted one, lowered to the model's own when that is smaller, and the
/// memory is the estimate at that same context.
#[test]
fn an_engine_is_sized_at_the_wanted_context_or_the_models_smaller_one() {
    let n = needs(4_096);
    for (wanted, context) in [
        (1, 1),
        (2_048, 2_048),
        (4_096, 4_096),
        (4_097, 4_096),
        (u32::MAX, 4_096),
    ] {
        let size = n.size(wanted, BOUND).unwrap();
        assert_eq!(size.context, context, "{wanted}");
        assert_eq!(
            Ok(size.memory),
            engine_memory(&n.shape, context, BOUND),
            "{wanted}"
        );
    }
    assert_eq!(n.size(0, BOUND), Err(ModelUnfit::Zero("context")));
}

/// An engine over the bound is refused: its context is never lowered to make it fit.
#[test]
fn an_engine_over_the_bound_is_refused_and_not_made_smaller() {
    let n = needs(4_096);
    let estimate = n.size(4_096, u64::MAX).unwrap().memory;
    assert_eq!(n.size(4_096, estimate).unwrap().context, 4_096);
    let bound = estimate - 1;
    assert_eq!(
        n.size(4_096, bound),
        Err(ModelUnfit::AboveBound { estimate, bound })
    );
    assert!(n.size(256, bound).is_ok(), "control: a smaller one fits");
}

/// The card's bound is held against the same estimate: a size within it, or equal to it, is
/// answered as it is, and one a byte above it is refused with both figures.
#[test]
fn a_size_above_the_cards_bound_is_refused_as_the_cards() {
    let size = needs(4_096).size(4_096, BOUND).unwrap();
    let estimate = size.memory;
    for bound in [u64::MAX, estimate + 1, estimate] {
        assert_eq!(size.on_card(bound), Ok(size), "{bound}");
    }
    for bound in [estimate - 1, 0] {
        assert_eq!(
            size.on_card(bound),
            Err(ModelUnfit::AboveCard { estimate, bound })
        );
    }
}

/// A model that does not say what context it was trained with, or says 0, fits no engine; nor
/// does one whose shape cannot be read.
#[test]
fn a_model_without_a_training_context_or_a_shape_is_unfit() {
    let of = |file: Gguf| EngineNeeds::of(&file.parse().unwrap());
    let missing = |key: &str| ModelUnfit::Key {
        key: key.to_owned(),
        problem: KeyProblem::Missing,
    };
    assert_eq!(of(llama()), Err(missing("llama.context_length")));
    assert_eq!(
        of(llama().kv_u32("llama.context_length", 0)),
        Err(ModelUnfit::Zero("context_length"))
    );
    assert_eq!(
        of(Gguf::valid().kv_u32("llama.context_length", 4_096)),
        Err(missing("llama.attention.head_count"))
    );
}

#[test]
fn the_refusal_is_model_unfit() {
    assert_eq!(ModelUnfit::CODE, "model-unfit");
    let key = |problem| ModelUnfit::Key {
        key: "llama.block_count".to_owned(),
        problem,
    };
    let cases = [
        (ModelUnfit::Zero("head_count"), "head_count is zero"),
        (ModelUnfit::Overflow, "the memory estimate overflows"),
        (
            ModelUnfit::AboveBound {
                estimate: 2,
                bound: 1,
            },
            "the engine needs 2 bytes, above the bound of 1",
        ),
        (
            ModelUnfit::AboveCard {
                estimate: 2,
                bound: 1,
            },
            "the engine needs 2 bytes, above the 1 of [gpu] memory in config.toml",
        ),
        (key(KeyProblem::Missing), "llama.block_count is missing"),
        (key(KeyProblem::Array), "llama.block_count is an array"),
        (
            key(KeyProblem::Type("u32")),
            "llama.block_count is not a u32",
        ),
    ];
    for (e, text) in cases {
        assert_eq!(e.to_string(), format!("model-unfit: {text}"));
    }
}

/// A GGUF file with the llama keys of [`EIGHT_B`], `head_count_kv` left out.
fn llama() -> Gguf {
    Gguf::valid()
        .kv_u32("llama.block_count", 32)
        .kv_u32("llama.embedding_length", 4_096)
        .kv_u32("llama.attention.head_count", 32)
}

#[test]
fn the_shape_is_read_from_the_header() {
    let file = llama()
        .kv_u32("llama.attention.head_count_kv", 8)
        .kv_u32("llama.attention.key_length", 192)
        .kv_u32("llama.attention.value_length", 128)
        .kv_u32("llama.attention.key_length_swa", 256)
        .kv_u32("llama.attention.value_length_swa", 64);
    let header = file.parse().unwrap();
    assert_eq!(
        shape_of(&header),
        Ok(ModelShape {
            file_size: file.bytes().len() as u64,
            key_length: Some(192),
            value_length: Some(128),
            key_length_swa: Some(256),
            value_length_swa: Some(64),
            ..EIGHT_B
        })
    );
    assert_eq!(header.file_len(), file.bytes().len() as u64);
}

#[test]
fn missing_optional_keys_take_their_defaults() {
    let file = llama();
    assert_eq!(
        shape_of(&file.parse().unwrap()),
        Ok(ModelShape {
            file_size: file.bytes().len() as u64,
            head_count_kv: 32,
            ..EIGHT_B
        })
    );
}

#[test]
fn a_key_missing_an_array_or_of_another_type_is_refused_by_name() {
    let refused = |file: Gguf, key: &str, problem| {
        assert_eq!(
            shape_of(&file.parse().unwrap()),
            Err(ModelUnfit::Key {
                key: key.to_owned(),
                problem
            }),
            "{key}"
        );
    };
    // A key of another type than the engine reads it as never reaches here: the parser's key
    // table refuses the file first. What is left here is a key that is missing, and an array
    // where the engine reads either a u32 or a value per layer.
    let parser_refuses = |file: Gguf, key: &str| match file.parse() {
        Err(crate::model::gguf::GgufError::WrongKeyType(_, named)) => assert_eq!(named, key),
        other => panic!("{key}: {other:?}"),
    };
    let two = array(U32, 2, &[8, 0, 0, 0, 4, 0, 0, 0]);
    for key in [
        "llama.block_count",
        "llama.embedding_length",
        "llama.attention.head_count",
    ] {
        let without = [
            "llama.block_count",
            "llama.embedding_length",
            "llama.attention.head_count",
        ]
        .into_iter()
        .filter(|k| *k != key)
        .fold(Gguf::valid(), |g, k| g.kv_u32(k, 32));
        refused(without.clone(), key, KeyProblem::Missing);
        parser_refuses(without.clone().kv_str(key, b"32"), key);
        let array = without.kv(key.as_bytes(), ARRAY, &two);
        if key == "llama.attention.head_count" {
            // The engine reads a head count per layer; this estimate does not.
            refused(array, key, KeyProblem::Array);
        } else {
            parser_refuses(array, key);
        }
    }
    refused(
        llama().kv(b"llama.attention.head_count_kv", ARRAY, &two),
        "llama.attention.head_count_kv",
        KeyProblem::Array,
    );
    for key in [
        "llama.attention.head_count_kv",
        "llama.attention.key_length",
        "llama.attention.value_length",
        "llama.attention.key_length_swa",
        "llama.attention.value_length_swa",
    ] {
        if key != "llama.attention.head_count_kv" {
            parser_refuses(llama().kv(key.as_bytes(), ARRAY, &two), key);
        }
        parser_refuses(llama().kv_str(key, b"8"), key);
    }
}

/// A GGUF file of architecture `arch` with the three required keys under its name.
fn of_arch(arch: &str) -> Gguf {
    Gguf::empty()
        .kv_str("general.architecture", arch.as_bytes())
        .kv_u32(&format!("{arch}.block_count"), 32)
        .kv_u32(&format!("{arch}.embedding_length"), 4_096)
        .kv_u32(&format!("{arch}.attention.head_count"), 32)
        .tensor(crate::model::gguf::build::Tensor::of("w", 0, &[8]))
}

/// The llama.cpp commit the list below (and every line reference in the module doc) was read
/// at.
const READ_AT: &str = "a49db739fba21964e5a05c4d8c35e352b293242e";

#[test]
fn the_unmodelled_list_was_read_at_the_engine_commit() {
    assert_eq!(
        crate::model::ENGINE_COMMIT,
        READ_AT,
        "the engine commit moved: re-read create_memory, llm_arch_is_recurrent, \
         llm_arch_is_hybrid, the src/models/ grep, the row-length and padding lines at the new \
         commit (docs/dev/PROBE_NOTES.md, llama.cpp memory dispatch), update UNMODELLED, the \
         list in architectures_whose_memory_is_not_the_plain_cache_are_refused_by_name and the \
         module doc's line references, then move READ_AT"
    );
}

#[test]
fn architectures_whose_memory_is_not_the_plain_cache_are_refused_by_name() {
    let unmodelled = [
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
    assert_eq!(unmodelled.len(), 40);
    assert_eq!(UNMODELLED, unmodelled);
    for arch in unmodelled {
        assert_eq!(
            shape_of(&of_arch(arch).parse().unwrap()),
            Err(ModelUnfit::Architecture(arch.to_owned())),
            "{arch}"
        );
    }
    // Refused before any key is read: a listed name with no head count says so.
    for arch in ["mamba", "graniteswitch"] {
        let bare = Gguf::empty()
            .kv_str("general.architecture", arch.as_bytes())
            .tensor(crate::model::gguf::build::Tensor::of("w", 0, &[8]));
        assert_eq!(
            shape_of(&bare.parse().unwrap()),
            Err(ModelUnfit::Architecture(arch.to_owned())),
            "{arch}"
        );
    }
    // A looped model is refused by name, whatever its loop count says.
    for loops in [None, Some(1)] {
        let file = of_arch("nanbeige");
        let file = match loops {
            Some(n) => file.kv_u32("nanbeige.num_loops", n),
            None => file,
        };
        assert_eq!(
            shape_of(&file.parse().unwrap()),
            Err(ModelUnfit::Architecture("nanbeige".to_owned())),
            "{loops:?}"
        );
    }
    assert_eq!(
        ModelUnfit::Architecture("mamba".to_owned()).to_string(),
        "model-unfit: the architecture mamba is not modelled"
    );
}

#[test]
fn near_misses_of_a_refused_name_are_read() {
    // A key cannot hold a space or a control character, so such a name is refused as a name,
    // and never shown. A NUL never reaches here: the parser refuses the file.
    assert_eq!(
        Gguf::empty()
            .kv_str("general.architecture", b"mamba\0x")
            .tensor(crate::model::gguf::build::Tensor::of("w", 0, &[8]))
            .parse()
            .map(|_| ()),
        Err(crate::model::gguf::GgufError::StringHasNul(0))
    );
    for (name, problem) in [
        (&b"qwen35 "[..], KeyProblem::Type("printable name")),
        (b"\x1b]0;x\x07", KeyProblem::Type("printable name")),
        (b"mamba\nx", KeyProblem::Type("printable name")),
        // One byte longer than any name a refusal may quote.
        (&[b'a'; 65], KeyProblem::Type("printable name")),
    ] {
        let file = Gguf::empty()
            .kv_str("general.architecture", name)
            .tensor(crate::model::gguf::build::Tensor::of("w", 0, &[8]));
        assert_eq!(
            shape_of(&file.parse().unwrap()),
            Err(ModelUnfit::Key {
                key: "general.architecture".to_owned(),
                problem
            }),
            "{name:?}"
        );
    }
    for arch in [
        "llama",
        "QWEN35",
        "falcon_h1",
        "mamba3",
        "Nanbeige",
        "granite-switch",
        "granite_switch",
        &"a".repeat(64),
    ] {
        let file = of_arch(arch);
        assert_eq!(
            shape_of(&file.parse().unwrap()),
            Ok(ModelShape {
                file_size: file.bytes().len() as u64,
                head_count_kv: 32,
                ..EIGHT_B
            }),
            "{arch:?}"
        );
    }
}

#[test]
fn the_architecture_must_be_a_string() {
    let without = Gguf::empty()
        .kv_u32("llama.block_count", 32)
        .tensor(crate::model::gguf::build::Tensor::of("w", 0, &[8]));
    assert_eq!(
        shape_of(&without.clone().parse().unwrap()),
        Err(ModelUnfit::Key {
            key: "general.architecture".to_owned(),
            problem: KeyProblem::Missing
        })
    );
    // A scalar of another type: the parser's key table refuses the file first.
    assert_eq!(
        without
            .clone()
            .kv_u32("general.architecture", 1)
            .parse()
            .map(|_| ()),
        Err(crate::model::gguf::GgufError::WrongKeyType(
            1,
            "general.architecture".to_owned()
        ))
    );
    // A string the parser does not keep (not UTF-8) is a string to it, and no name here.
    assert_eq!(
        shape_of(
            &without
                .kv_str("general.architecture", b"ll\xffma")
                .parse()
                .unwrap()
        ),
        Err(ModelUnfit::Key {
            key: "general.architecture".to_owned(),
            problem: KeyProblem::Type("string")
        })
    );
}

/// A u32 that is small often enough for an estimate to fit, and any value otherwise.
fn mostly_small() -> impl Strategy<Value = u32> {
    prop_oneof![3 => 1..=512_u32, 1 => any::<u32>()]
}

/// An optional row length, small or any.
fn stated_row() -> impl Strategy<Value = Option<u32>> {
    proptest::option::of(prop_oneof![3 => 0..=512_u32, 1 => any::<u32>()])
}

proptest! {
    /// Any inputs: no panic; an answer is at least the file plus the margin and at most the
    /// bound, and never below the same shape with no stated rows.
    #[test]
    fn any_inputs_never_panic_and_an_answer_holds_the_file(
        file_size in prop_oneof![3 => 1..=1_u64 << 40, 1 => any::<u64>()],
        block_count in mostly_small(),
        embedding_length in prop_oneof![3 => 1..=16_384_u32, 1 => any::<u32>()],
        head_count in mostly_small(),
        head_count_kv in mostly_small(),
        key_length in stated_row(),
        value_length in stated_row(),
        key_length_swa in stated_row(),
        value_length_swa in stated_row(),
        context in prop_oneof![3 => 1..=65_536_u32, 1 => any::<u32>()],
        bound in prop_oneof![3 => Just(u64::MAX), 1 => any::<u64>()],
    ) {
        let shape = ModelShape {
            file_size, block_count, embedding_length, head_count, head_count_kv, key_length,
            value_length, key_length_swa, value_length_swa,
        };
        if let Ok(estimate) = engine_memory(&shape, context, bound) {
            prop_assert!(estimate >= file_size.saturating_add(MARGIN_BYTES));
            prop_assert!(estimate <= bound);
            let no_swa = ModelShape { key_length_swa: None, value_length_swa: None, ..shape };
            let plain = ModelShape { key_length: None, value_length: None, ..no_swa };
            for fewer in [no_swa, plain] {
                prop_assert!(engine_memory(&fewer, context, bound).is_ok_and(|p| p <= estimate));
            }
        }
    }

    /// Small, real-looking inputs: the answer is the formula, computed here on its own.
    #[test]
    fn small_inputs_answer_the_formula(
        file_size in 1..=1_u64 << 40,
        block_count in 1..=256_u32,
        head_count in 1..=128_u32,
        embedding_length in 1..=32_768_u32,
        head_count_kv in 1..=128_u32,
        key_length in proptest::option::of(1..=1_024_u32),
        value_length in proptest::option::of(1..=1_024_u32),
        key_length_swa in proptest::option::of(1..=1_024_u32),
        value_length_swa in proptest::option::of(1..=1_024_u32),
        context in 1..=1_u32 << 20,
    ) {
        let shape = ModelShape {
            file_size, block_count, embedding_length, head_count, head_count_kv, key_length,
            value_length, key_length_swa, value_length_swa,
        };
        let head = embedding_length.div_ceil(head_count);
        let largest = |a: Option<u32>, b: Option<u32>| {
            head.max(a.unwrap_or(0)).max(b.unwrap_or(0))
        };
        let k = largest(key_length, key_length_swa);
        let v = largest(value_length, value_length_swa);
        let cells = u64::from(context).div_ceil(256) * 256;
        let cache = u64::from(block_count) * cells * u64::from(head_count_kv)
            * u64::from(k + v) * 2;
        prop_assert_eq!(
            engine_memory(&shape, context, u64::MAX),
            Ok(file_size + cache + MARGIN_BYTES)
        );
    }
}
