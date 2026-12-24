#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;

use super::ENGINE_COMMIT;
use super::detect::DetectError;
use super::gguf::error::tests::every_variant;

/// The lines of a snapshot of the pinned engine (`images/engine/`) after its first one, which
/// names the commit it was taken at: this crate's constant, or the test that reads it fails. The
/// image build compares the same file with what the engine it built says, byte for byte.
pub(super) fn snapshot(text: &'static str) -> Vec<&'static str> {
    let (stamp, body) = text.split_once('\n').unwrap();
    assert_eq!(
        stamp,
        format!("# engine commit {ENGINE_COMMIT}"),
        "the snapshot and the constant name different engines"
    );
    assert!(body.ends_with('\n'), "the snapshot is cut");
    body.lines().collect()
}

/// The engine commit is a full llama.cpp commit id: 40 lowercase hex digits. The image build
/// compares its pinned commit with it by equality, so a short or uppercase id would never match.
#[test]
fn the_engine_commit_is_forty_lowercase_hex_digits() {
    assert_eq!(ENGINE_COMMIT.len(), 40, "{ENGINE_COMMIT}");
    assert!(
        ENGINE_COMMIT
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{ENGINE_COMMIT}"
    );
}

/// A refusal code means one thing across the model module: the only code detect and the GGUF
/// parser share is `magic_mismatch`, which means the same in both (the first bytes are not the
/// format's magic).
#[test]
fn detect_and_gguf_codes_do_not_collide() {
    let detect: BTreeSet<&str> = [DetectError::FormatNotAllowed, DetectError::MagicMismatch]
        .into_iter()
        .map(DetectError::code)
        .collect();
    let gguf: BTreeSet<&str> = every_variant().iter().map(|(e, _)| e.code()).collect();
    let shared: Vec<&str> = detect.intersection(&gguf).copied().collect();
    assert_eq!(shared, ["magic_mismatch"]);
}
