//! Models for the integration tests: a small valid GGUF imported into the library under a data
//! directory and handed off, as a load takes one. The stand-in `llama-server` never reads it.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sally_core::library::{Entry, Library};
use sallyd::sandbox::VerifiedModel;

/// A small valid GGUF v3 file: two string keys (the second is `tag`), one F32 tensor of 8.
pub fn gguf(tag: &str) -> Vec<u8> {
    fn s(out: &mut Vec<u8>, v: &[u8]) {
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v);
    }
    const STRING: u32 = 8;
    let mut out = b"GGUF".to_vec();
    out.extend_from_slice(&3_u32.to_le_bytes());
    out.extend_from_slice(&1_u64.to_le_bytes());
    out.extend_from_slice(&2_u64.to_le_bytes());
    for (k, v) in [("general.architecture", "llama"), ("general.name", tag)] {
        s(&mut out, k.as_bytes());
        out.extend_from_slice(&STRING.to_le_bytes());
        s(&mut out, v.as_bytes());
    }
    s(&mut out, b"w");
    out.extend_from_slice(&1_u32.to_le_bytes());
    out.extend_from_slice(&8_u64.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u64.to_le_bytes());
    out.resize(out.len().next_multiple_of(32), 0);
    out.extend_from_slice(&[0_u8; 32]);
    out
}

/// A library under `<root>/data-<tag>` with one model, its row, and a hand-off of it from that
/// same library.
#[allow(dead_code)] // Only the tests of a model in use take one.
pub fn library(root: &Path, tag: &str) -> (Library, Entry, VerifiedModel) {
    let data = root.join(format!("data-{tag}"));
    drop(handed(&data, tag));
    let mut lib = Library::open(&data, 0).unwrap();
    let entry = lib.list().unwrap().pop().unwrap();
    let hand = lib.hand_off(entry.digest(), None).unwrap();
    (lib, entry, VerifiedModel::handed(hand))
}

/// Imports `gguf(tag)` into the library under `data_dir` (made 0700 when missing) and hands it
/// off. Its blob is `<data_dir>/library/blobs/sha256/<digest>`.
pub fn handed(data_dir: &Path, tag: &str) -> VerifiedModel {
    if !data_dir.exists() {
        std::fs::create_dir_all(data_dir).unwrap();
        std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut lib = Library::open(data_dir, 0).unwrap();
    let src = data_dir.join(format!("import-{tag}.gguf"));
    std::fs::write(&src, gguf(tag)).unwrap();
    let entry = lib.import_file(&src, None, |_: &Entry| true).unwrap();
    std::fs::remove_file(&src).unwrap();
    VerifiedModel::handed(lib.hand_off(entry.digest(), None).unwrap())
}
