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

/// The image build's copies of the engine's commit are the constant: the address it takes the
/// engine's source from, and the first line of each snapshot of the engine. The build compares
/// them too, but it does not run on every change: here a constant moved alone fails.
#[test]
fn the_pinned_engine_and_its_snapshots_are_at_the_constants_commit() {
    let pins = include_str!("../../../../images/pins");
    let addresses: Vec<&str> = pins
        .lines()
        .filter_map(|line| line.strip_prefix("file engine-source "))
        .map(|rest| rest.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        addresses,
        [format!(
            "https://codeload.github.com/ggml-org/llama.cpp/tar.gz/{ENGINE_COMMIT}"
        )]
    );
    for table in [
        include_str!("../../../../images/engine/flags"),
        include_str!("../../../../images/engine/key-names"),
        include_str!("../../../../images/engine/value-types"),
    ] {
        // Its first line is checked in there; what follows is compared by the build.
        assert!(snapshot(table).len() > 1, "a snapshot without its table");
    }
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
