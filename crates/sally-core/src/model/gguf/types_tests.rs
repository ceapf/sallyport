#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

/// Every row written a second way: (id, name, block size, bytes per block as the sum of the
/// block struct's fields in ggml-common.h at the commit the module doc names). `H` is a
/// `ggml_half` (2 bytes), `QK` the 256-element super-block.
const H: u64 = 2;
const QK: u64 = 256;
const UPSTREAM: &[(u32, &str, u64, u64)] = &[
    (0, "F32", 1, 4),
    (1, "F16", 1, H),
    (2, "Q4_0", 32, H + 32 / 2),
    (3, "Q4_1", 32, 2 * H + 32 / 2),
    (6, "Q5_0", 32, H + 4 + 32 / 2),
    (7, "Q5_1", 32, 2 * H + 4 + 32 / 2),
    (8, "Q8_0", 32, H + 32),
    (9, "Q8_1", 32, 2 * H + 32),
    (10, "Q2_K", QK, QK / 16 + QK / 4 + 2 * H),
    (11, "Q3_K", QK, QK / 8 + QK / 4 + 12 + H),
    (12, "Q4_K", QK, 2 * H + 12 + QK / 2),
    (13, "Q5_K", QK, 2 * H + 12 + QK / 8 + QK / 2),
    (14, "Q6_K", QK, QK / 2 + QK / 4 + QK / 16 + H),
    (15, "Q8_K", QK, 4 + QK + QK / 16 * 2),
    (16, "IQ2_XXS", QK, H + QK / 8 * 2),
    (17, "IQ2_XS", QK, H + QK / 8 * 2 + QK / 32),
    (18, "IQ3_XXS", QK, H + 3 * QK / 8),
    (19, "IQ1_S", QK, H + QK / 8 + QK / 32 * 2),
    (20, "IQ4_NL", 32, H + 32 / 2),
    (21, "IQ3_S", QK, H + QK / 4 + QK / 32 + QK / 8 + QK / 64),
    (22, "IQ2_S", QK, H + QK / 4 + QK / 32 + QK / 32),
    (23, "IQ4_XS", QK, H + 2 + QK / 64 + QK / 2),
    (24, "I8", 1, 1),
    (25, "I16", 1, 2),
    (26, "I32", 1, 4),
    (27, "I64", 1, 8),
    (28, "F64", 1, 8),
    (29, "IQ1_M", QK, QK / 8 + QK / 16 + QK / 32),
    (30, "BF16", 1, 2),
    (34, "TQ1_0", QK, (QK - 4 * QK / 64) / 5 + QK / 64 + H),
    (35, "TQ2_0", QK, QK / 4 + H),
    (39, "MXFP4", 32, 1 + 32 / 2),
    (40, "NVFP4", 64, 64 / 16 + 64 / 2),
    (41, "Q1_0", 128, H + 128 / 8),
    (42, "Q2_0", 64, H + 64 / 4),
    (43, "F8_E4M3", 1, 1),
];

/// The llama.cpp commit `UPSTREAM` was read at.
const READ_AT: &str = "a49db739fba21964e5a05c4d8c35e352b293242e";

#[test]
fn the_type_table_was_read_at_the_engine_commit() {
    assert_eq!(
        crate::model::ENGINE_COMMIT,
        READ_AT,
        "the engine commit moved: re-read type_traits (ggml/src/ggml.c) and the block structs \
         (ggml/src/ggml-common.h) at the new commit, update TYPES and UPSTREAM, then move READ_AT"
    );
}

#[test]
fn every_row_matches_the_upstream_struct_sums() {
    assert_eq!(TYPES.len(), UPSTREAM.len());
    for (row, &(id, name, block, bytes)) in TYPES.iter().zip(UPSTREAM) {
        assert_eq!(
            (row.id(), row.name(), row.block_size(), row.block_bytes()),
            (id, name, block, bytes)
        );
        assert_eq!(GgmlType::from_id(id), Some(*row));
    }
    assert_eq!(TYPES.len(), 36);
}

/// The table is the engine's own, both ways: every row of the snapshot the image build compares
/// with the engine it built (id, name, elements per block, bytes per block) is a row here, but
/// for the ids whose support was removed, which hold no element (a block size of 0). The engine
/// prints its names in its own case.
#[test]
fn the_table_equals_the_engines_own() {
    let engine: Vec<(u32, String, u64, u64)> =
        crate::model::tests::snapshot(include_str!("../../../../../images/engine/value-types"))
            .into_iter()
            .filter_map(|line| line.strip_prefix("tensor "))
            .map(|line| {
                // The name comes last: some removed types' names hold spaces.
                let cell: Vec<&str> = line.splitn(4, ' ').collect();
                (
                    cell[0].parse().unwrap(),
                    cell[3].to_uppercase(),
                    cell[1].parse().unwrap(),
                    cell[2].parse().unwrap(),
                )
            })
            .collect();
    let ids: Vec<u32> = engine.iter().map(|r| r.0).collect();
    assert_eq!(ids, (0..44).collect::<Vec<u32>>(), "an id came or went");
    for (id, name, block, _) in &engine {
        assert_eq!(GgmlType::from_id(*id).is_none(), *block == 0, "{id} {name}");
    }
    let live: Vec<_> = engine.into_iter().filter(|r| r.2 != 0).collect();
    let table: Vec<_> = TYPES
        .iter()
        .map(|t| {
            (
                t.id(),
                t.name().to_uppercase(),
                t.block_size(),
                t.block_bytes(),
            )
        })
        .collect();
    assert_eq!(table, live);
}

#[test]
fn ids_are_strictly_ascending() {
    for pair in TYPES.windows(2) {
        assert!(
            pair[0].id() < pair[1].id(),
            "{} then {}",
            pair[0].id(),
            pair[1].id()
        );
    }
}

#[test]
fn removed_and_unknown_ids_are_refused() {
    for id in [4, 5, 31, 32, 33, 36, 37, 38, 44, 45, 1000, u32::MAX] {
        assert!(GgmlType::from_id(id).is_none(), "id {id} must be refused");
    }
}

#[test]
fn bytes_counts_whole_blocks_of_the_first_dimension() {
    let q4_0 = GgmlType::from_id(2).unwrap();
    // 4096 x 32: 128 blocks per row, 18 bytes each, 32 rows.
    assert_eq!(q4_0.bytes(&[4096, 32]), Ok(128 * 18 * 32));
    let f16 = GgmlType::from_id(1).unwrap();
    assert_eq!(f16.bytes(&[3, 5, 7]), Ok(3 * 5 * 7 * 2));
}

#[test]
fn bytes_refuses_a_partial_block() {
    let q4_0 = GgmlType::from_id(2).unwrap();
    assert_eq!(q4_0.bytes(&[33]), Err(SizeError::PartialBlock));
    assert_eq!(q4_0.bytes(&[31]), Err(SizeError::PartialBlock));
    assert_eq!(q4_0.bytes(&[32]), Ok(18));
    assert_eq!(q4_0.bytes(&[64, 3]), Ok(2 * 18 * 3));
}

#[test]
fn bytes_refuses_overflow() {
    let f32_ = GgmlType::from_id(0).unwrap();
    assert_eq!(f32_.bytes(&[u64::MAX, 2]), Err(SizeError::Overflow));
    assert_eq!(f32_.bytes(&[1 << 62]), Err(SizeError::Overflow));
    assert_eq!(f32_.bytes(&[1 << 61]), Ok(1 << 63));
    assert_eq!(f32_.bytes(&[1 << 30, 1 << 31]), Ok(1 << 63));
    assert_eq!(f32_.bytes(&[1 << 30, 1 << 32]), Err(SizeError::Overflow));
}

/// `SizeError` is a library error: it implements `std::error::Error` and says what went wrong.
#[test]
fn size_errors_are_errors_with_their_own_text() {
    fn as_error(e: &SizeError) -> &dyn std::error::Error {
        e
    }
    assert_eq!(
        as_error(&SizeError::PartialBlock).to_string(),
        "the first dimension is not a whole number of blocks"
    );
    assert_eq!(
        as_error(&SizeError::Overflow).to_string(),
        "the size does not fit in a u64"
    );
}

#[test]
fn no_dimensions_is_one_element() {
    let f32_ = GgmlType::from_id(0).unwrap();
    assert_eq!(f32_.bytes(&[]), Ok(4));
}
