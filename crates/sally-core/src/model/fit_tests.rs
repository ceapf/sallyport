#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use proptest::prelude::*;

use super::*;

/// A model of 8B parameters' shape: 32 layers, 4 096 wide, 32 heads, 8 key-value heads.
const EIGHT_B: ModelShape = ModelShape {
    file_size: 4_920_000_000,
    block_count: 32,
    embedding_length: 4_096,
    head_count: 32,
    head_count_kv: 8,
};

/// 64 GiB.
const BOUND: u64 = 68_719_476_736;

#[test]
fn the_estimate_is_the_file_plus_the_cache_plus_the_margin() {
    // The cache at 8 192 tokens: 2 * 32 * 8 192 * 8 * (4 096 / 32) * 2 bytes = 1 GiB.
    assert_eq!(
        engine_memory(&EIGHT_B, 8_192, BOUND),
        Ok(4_920_000_000 + 1_073_741_824 + 1_073_741_824)
    );
    assert_eq!(MARGIN_BYTES, 1_073_741_824);
}

#[test]
fn the_cache_grows_with_each_factor() {
    let base = engine_memory(&EIGHT_B, 4_096, BOUND).unwrap();
    let cache = base - EIGHT_B.file_size - MARGIN_BYTES;
    assert_eq!(cache, 536_870_912);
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
            Ok(base + cache),
            "{shape:?}"
        );
    }
    assert_eq!(engine_memory(&EIGHT_B, 8_192, BOUND), Ok(base + cache));
    let halved = ModelShape {
        head_count: 64,
        ..EIGHT_B
    };
    assert_eq!(engine_memory(&halved, 4_096, BOUND), Ok(base - cache / 2));
    let bigger_file = ModelShape {
        file_size: EIGHT_B.file_size + 1,
        ..EIGHT_B
    };
    assert_eq!(engine_memory(&bigger_file, 4_096, BOUND), Ok(base + 1));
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
    let cases = [
        (
            "file_size",
            ModelShape {
                file_size: 0,
                ..EIGHT_B
            },
            8_192,
        ),
        (
            "block_count",
            ModelShape {
                block_count: 0,
                ..EIGHT_B
            },
            8_192,
        ),
        (
            "embedding_length",
            ModelShape {
                embedding_length: 0,
                ..EIGHT_B
            },
            8_192,
        ),
        (
            "head_count_kv",
            ModelShape {
                head_count_kv: 0,
                ..EIGHT_B
            },
            8_192,
        ),
        ("context", EIGHT_B, 0),
        (
            "embedding_length / head_count",
            ModelShape {
                embedding_length: 31,
                ..EIGHT_B
            },
            8_192,
        ),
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
fn the_sum_past_the_cache_overflowing_is_refused() {
    let at_the_top = ModelShape {
        file_size: u64::MAX - MARGIN_BYTES,
        ..EIGHT_B
    };
    assert_eq!(
        engine_memory(&at_the_top, 1, u64::MAX),
        Err(ModelUnfit::Overflow)
    );
    let fits = ModelShape {
        file_size: u64::MAX - MARGIN_BYTES - 131_072,
        ..EIGHT_B
    };
    // The cache at one token: 2 * 32 * 1 * 8 * 128 * 2 bytes = 131 072.
    assert_eq!(engine_memory(&fits, 1, u64::MAX), Ok(u64::MAX));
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

#[test]
fn the_refusal_is_model_unfit() {
    assert_eq!(ModelUnfit::CODE, "model-unfit");
    for e in [
        ModelUnfit::Zero("head_count"),
        ModelUnfit::Overflow,
        ModelUnfit::AboveBound {
            estimate: 2,
            bound: 1,
        },
    ] {
        assert!(e.to_string().starts_with("model-unfit: "), "{e}");
    }
    assert_eq!(
        ModelUnfit::AboveBound {
            estimate: 2,
            bound: 1
        }
        .to_string(),
        "model-unfit: the engine needs 2 bytes, above the bound of 1"
    );
}

proptest! {
    /// Any inputs: no panic, and an answer is never less than the file nor more than the bound.
    #[test]
    fn any_inputs_never_panic_and_an_answer_holds_the_file(
        file_size in any::<u64>(),
        block_count in any::<u32>(),
        embedding_length in any::<u32>(),
        head_count in any::<u32>(),
        head_count_kv in any::<u32>(),
        context in any::<u32>(),
        bound in any::<u64>(),
    ) {
        let shape = ModelShape { file_size, block_count, embedding_length, head_count, head_count_kv };
        if let Ok(estimate) = engine_memory(&shape, context, bound) {
            prop_assert!(estimate >= file_size.saturating_add(MARGIN_BYTES));
            prop_assert!(estimate <= bound);
        }
    }

    /// Small, real-looking inputs: the answer is the formula, or above the bound.
    #[test]
    fn small_inputs_answer_the_formula(
        file_size in 1..=1_u64 << 40,
        block_count in 1..=256_u32,
        head_count in 1..=128_u32,
        head_size in 1..=256_u32,
        head_count_kv in 1..=128_u32,
        context in 1..=1_u32 << 20,
    ) {
        let shape = ModelShape {
            file_size,
            block_count,
            embedding_length: head_count * head_size,
            head_count,
            head_count_kv,
        };
        let kv = 4 * u64::from(block_count) * u64::from(context) * u64::from(head_count_kv)
            * u64::from(head_size);
        prop_assert_eq!(
            engine_memory(&shape, context, u64::MAX),
            Ok(file_size + kv + MARGIN_BYTES)
        );
    }
}
