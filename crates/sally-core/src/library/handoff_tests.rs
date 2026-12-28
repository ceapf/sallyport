#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::cell::Cell;
use std::os::unix::fs::MetadataExt;

use super::*;
use crate::library::SourceName;
use crate::library::testkit::{TmpRoot, allow, chmod, gguf, sha, sized};
use crate::model::gguf::build::Gguf;

/// A library under `root` with one imported model of `bytes`.
fn with(root: &TmpRoot, bytes: &[u8]) -> (Library, Entry) {
    let mut lib = Library::open(root.path(), 0).unwrap();
    let source = root.source("m.gguf", bytes);
    let entry = lib.import_file(&source, None, allow).unwrap();
    (lib, entry)
}

fn blob_of(root: &TmpRoot, entry: &Entry) -> std::path::PathBuf {
    root.blobs().join(entry.digest().as_hex())
}

fn identity_of(meta: &std::fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

/// RT-MDL-07: a stored blob with a second name outside `blobs/` is refused, naming its link count
/// and the import that may hold it. Control, first: with its one name it is handed over, and so it
/// is again once the second is gone.
#[test]
fn rt_mdl_07_a_blob_with_a_second_name_outside_blobs_is_refused_and_with_one_it_passes() {
    let root = TmpRoot::new("handoff-linked");
    let (mut lib, entry) = with(&root, &gguf("a"));
    drop(lib.hand_off(entry.digest(), None).expect("control"));
    let second = root.path().join("src").join("second-name");
    std::fs::hard_link(blob_of(&root, &entry), &second).unwrap();
    let e = lib.hand_off(entry.digest(), None).unwrap_err();
    assert!(
        matches!(&e, LibraryError::BlobLinked { digest, links: 2 } if digest == entry.digest()),
        "{e:?}"
    );
    assert_eq!(e.code(), "blob_linked");
    assert!(
        e.to_string()
            .contains("another import of the same bytes may be running"),
        "{e}"
    );
    std::fs::remove_file(&second).unwrap();
    assert!(lib.hand_off(entry.digest(), None).is_ok());
}

/// The hand-off answers the row, the blob's path, and the identity of the very descriptor it
/// checked, which it keeps open; its templates digest is the one inspect gives.
#[test]
fn a_hand_off_pins_the_descriptor_it_checked() {
    let root = TmpRoot::new("handoff-pin");
    let (mut lib, entry) = with(&root, &gguf("a"));
    let h = lib.hand_off(entry.digest(), None).unwrap();
    assert_eq!(h.entry(), &entry);
    assert_eq!(h.path(), blob_of(&root, &entry));
    let by_name = std::fs::symlink_metadata(h.path()).unwrap();
    assert_eq!(h.identity(), identity_of(&by_name));
    assert_eq!(h.identity(), identity_of(&h._file.metadata().unwrap()));
    assert_eq!(
        h.templates_digest(),
        &lib.inspect(entry.digest()).unwrap().templates_digest()
    );
}

/// Given A's descriptor while A's name holds B, the checks run on A's bytes and the identity
/// is A's, never B's; given A's descriptor as B's blob, it is refused.
#[test]
fn a_descriptor_is_never_given_the_identity_of_what_the_name_holds_now() {
    let root = TmpRoot::new("handoff-swap");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let a = lib
        .import_file(&root.source("a.gguf", &gguf("a")), None, allow)
        .unwrap();
    let b = lib
        .import_file(&root.source("b.gguf", &gguf("b")), None, allow)
        .unwrap();
    assert_eq!(a.size(), b.size());
    let mut file_a = std::fs::File::open(blob_of(&root, &a)).unwrap();
    let ident_a = identity_of(&file_a.metadata().unwrap());

    let go_on = AtomicBool::new(false);
    let e = check(&mut file_a, &b, None, &go_on).unwrap_err();
    assert!(
        matches!(&e, LibraryError::BlobHashMismatch(d) if d == b.digest()),
        "{e:?}"
    );

    // A's bytes moved to a name outside blobs/ (still one link), B's put under A's name.
    let moved = root.path().join("src").join("a-moved");
    std::fs::rename(blob_of(&root, &a), &moved).unwrap();
    std::fs::hard_link(blob_of(&root, &b), blob_of(&root, &a)).unwrap();
    std::fs::remove_file(blob_of(&root, &b)).unwrap();
    let ident_name = identity_of(&std::fs::symlink_metadata(blob_of(&root, &a)).unwrap());
    assert_ne!(ident_name, ident_a);
    let c = check(&mut file_a, &a, None, &go_on).unwrap();
    assert_eq!((c.dev, c.ino), ident_a);

    // A's bytes with no name left at all (B renamed over it): refused by the link count.
    std::fs::rename(blob_of(&root, &a), &moved).unwrap();
    let e = check(&mut file_a, &a, None, &go_on).unwrap_err();
    assert!(
        matches!(&e, LibraryError::BlobLinked { links: 0, .. }),
        "{e:?}"
    );
}

/// RT-MDL-07: a blob rewritten in place after its import, at the same size and with its mode
/// restored, is refused by its SHA-256. Control, first: unchanged, it is handed over.
#[test]
fn rt_mdl_07_a_blob_changed_after_its_import_is_refused() {
    let root = TmpRoot::new("handoff-changed");
    let (mut lib, entry) = with(&root, &gguf("a"));
    drop(lib.hand_off(entry.digest(), None).expect("control"));
    let blob = blob_of(&root, &entry);
    chmod(&blob, 0o644);
    std::fs::write(&blob, gguf("b")).unwrap();
    chmod(&blob, 0o444);
    assert_eq!(std::fs::metadata(&blob).unwrap().len(), entry.size());
    let e = lib.hand_off(entry.digest(), None).unwrap_err();
    assert!(
        matches!(&e, LibraryError::BlobHashMismatch(d) if d == entry.digest()),
        "{e:?}"
    );
    assert_eq!(e.code(), "blob_hash_mismatch");
}

/// A row whose blob is gone, or whose name is a symlink to the bytes, is refused.
#[test]
fn a_row_whose_blob_is_gone_or_linked_by_name_is_refused() {
    let root = TmpRoot::new("handoff-gone");
    let (mut lib, entry) = with(&root, &gguf("a"));
    let blob = blob_of(&root, &entry);
    let kept = root.path().join("src").join("kept");
    std::fs::rename(&blob, &kept).unwrap();
    let e = lib.hand_off(entry.digest(), None).unwrap_err();
    assert!(
        matches!(&e, LibraryError::BlobMismatch(d) if d == entry.digest()),
        "{e:?}"
    );
    std::os::unix::fs::symlink(&kept, &blob).unwrap();
    let e = lib.hand_off(entry.digest(), None).unwrap_err();
    assert!(
        matches!(&e, LibraryError::BlobMismatch(d) if d == entry.digest()),
        "{e:?}"
    );
}

/// A blob that fails its mode or size check on the descriptor is refused. (The same check's type
/// and owner: `blob_tests.rs`.)
#[test]
fn a_blob_with_a_write_bit_or_another_size_is_refused() {
    let root = TmpRoot::new("handoff-mode");
    let (mut lib, entry) = with(&root, &gguf("a"));
    let blob = blob_of(&root, &entry);
    chmod(&blob, 0o644);
    let e = lib.hand_off(entry.digest(), None).unwrap_err();
    assert!(matches!(&e, LibraryError::BlobMismatch(_)), "{e:?}");
    std::fs::OpenOptions::new()
        .append(true)
        .open(&blob)
        .unwrap()
        .set_len(entry.size() + 1)
        .unwrap();
    chmod(&blob, 0o444);
    let e = lib.hand_off(entry.digest(), None).unwrap_err();
    assert!(matches!(&e, LibraryError::BlobMismatch(_)), "{e:?}");
}

/// A blob made unreadable (mode 0000) is not the blob the row lists: refused at the open.
#[test]
fn an_unreadable_blob_is_refused_as_a_mismatch() {
    let root = TmpRoot::new("handoff-unreadable");
    let (mut lib, entry) = with(&root, &gguf("a"));
    let blob = blob_of(&root, &entry);
    chmod(&blob, 0o000);
    let e = lib.begin_hand_off(entry.digest()).unwrap_err();
    assert!(
        matches!(&e, LibraryError::BlobMismatch(d) if d == entry.digest()),
        "{e:?}"
    );
    chmod(&blob, 0o444);
}

/// The loan is taken at the begin: remove refuses while the checks are still to run, the
/// checks need no library, and a refused check gives the loan back.
#[test]
fn a_begun_hand_off_holds_the_model_and_its_check_needs_no_library() {
    let root = TmpRoot::new("handoff-begun");
    let (mut lib, entry) = with(&root, &gguf("a"));
    let pending = lib.begin_hand_off(entry.digest()).unwrap();
    let e = lib.remove(entry.digest(), allow).unwrap_err();
    assert!(matches!(&e, LibraryError::InUse(_)), "{e:?}");
    drop(lib);
    let h = pending.check(None).unwrap();
    assert_eq!(h.entry(), &entry);
    drop(h);

    let mut lib = Library::open(root.path(), 0).unwrap();
    let other = sha(b"not these templates");
    let e = lib
        .begin_hand_off(entry.digest())
        .unwrap()
        .check(Some(&other))
        .unwrap_err();
    assert!(matches!(&e, LibraryError::TemplatesMismatch(_)), "{e:?}");
    assert_eq!(lib.remove(entry.digest(), allow).unwrap(), entry);
}

/// A check whose stop is set hands nothing over and gives the loan back: the model can be removed
/// at once. The same check with the stop unset passes.
#[test]
fn a_stopped_check_gives_the_model_back() {
    let root = TmpRoot::new("handoff-stopped");
    let (mut lib, entry) = with(&root, &gguf("a"));
    let stop = AtomicBool::new(false);
    let pending = lib.begin_hand_off(entry.digest()).unwrap();
    drop(pending.check_until(None, &stop).unwrap());
    let pending = lib.begin_hand_off(entry.digest()).unwrap();
    stop.store(true, Ordering::SeqCst);
    let e = pending.check_until(None, &stop).unwrap_err();
    assert!(matches!(e, LibraryError::Stopped), "{e:?}");
    assert_eq!(lib.remove(entry.digest(), allow).unwrap(), entry);
}

/// A stored blob with its row that today's parser refuses is refused by the parse, after its
/// hash matched.
#[test]
fn a_blob_a_tightened_rule_no_longer_accepts_is_refused() {
    let root = TmpRoot::new("handoff-rule");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let mut bytes = gguf("a");
    bytes[4..8].copy_from_slice(&9_u32.to_le_bytes());
    let digest = sha(&bytes);
    let blob = root.blobs().join(digest.as_hex());
    std::fs::write(&blob, &bytes).unwrap();
    chmod(&blob, 0o444);
    let entry = Entry {
        digest: digest.clone(),
        size: u64::try_from(bytes.len()).unwrap(),
        format: Format::Gguf,
        source_name: SourceName::checked("old.gguf").unwrap(),
        imported_at: jiff::Timestamp::now(),
    };
    lib.index.insert(&entry).unwrap();
    let e = lib.hand_off(&digest, None).unwrap_err();
    assert!(matches!(&e, LibraryError::Gguf(_)), "{e:?}");
    assert_eq!(e.code(), "bad_version");
}

/// RT-MDL-07: a model whose templates are not the ones the caller was shown is refused. Control,
/// first: with the digest that was shown it is handed over.
#[test]
fn rt_mdl_07_the_hand_off_refuses_templates_other_than_the_ones_shown() {
    let root = TmpRoot::new("handoff-templates");
    let bytes = sized(Gguf::valid())
        .kv_str("tokenizer.chat_template", b"{{ messages }}")
        .bytes();
    let (mut lib, entry) = with(&root, &bytes);
    let shown = lib.hand_off(entry.digest(), None).unwrap();
    let shown = shown.templates_digest().clone();
    let same = lib.hand_off(entry.digest(), Some(&shown));
    assert!(same.is_ok(), "control: {same:?}");
    let other = sha(b"another template");
    let e = lib.hand_off(entry.digest(), Some(&other)).unwrap_err();
    assert!(
        matches!(&e, LibraryError::TemplatesMismatch(d) if d == entry.digest()),
        "{e:?}"
    );
    assert_eq!(e.code(), "templates_mismatch");
}

/// The hand-off answers what an engine needs, from its own parse of the blob. A model whose
/// header does not say it is imported, and refused here `model-unfit`, with its loan given back.
#[test]
fn a_hand_off_says_what_an_engine_needs_or_is_refused() {
    let root = TmpRoot::new("handoff-needs");
    let bytes = gguf("a");
    let (mut lib, entry) = with(&root, &bytes);
    let h = lib.hand_off(entry.digest(), None).unwrap();
    let header = gguf::parse(&bytes[..], entry.size()).unwrap();
    assert_eq!(h.needs(), &EngineNeeds::of(&header).unwrap());
    assert_eq!(h.needs().size(8_192, u64::MAX).unwrap().context, 4_096);

    let source = root.source("unsized.gguf", &Gguf::valid().bytes());
    let unsized_model = lib.import_file(&source, None, allow).unwrap();
    let e = lib.hand_off(unsized_model.digest(), None).unwrap_err();
    assert!(matches!(&e, LibraryError::Unfit(_)), "{e:?}");
    assert_eq!(e.code(), "model-unfit");
    assert!(lib.remove(unsized_model.digest(), allow).is_ok());
}

/// A digest with no row is not found.
#[test]
fn a_digest_with_no_row_is_not_found() {
    let root = TmpRoot::new("handoff-none");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let d = sha(b"nothing");
    let e = lib.hand_off(&d, None).unwrap_err();
    assert!(matches!(&e, LibraryError::NotFound(x) if *x == d), "{e:?}");
}

/// remove refuses a model while any hand-off of it lives, without asking its gate; once the
/// last is dropped it removes. Another model is not held by it.
#[test]
fn remove_refuses_a_model_in_use_until_its_last_hand_off_is_dropped() {
    let root = TmpRoot::new("handoff-inuse");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let a = lib
        .import_file(&root.source("a.gguf", &gguf("a")), None, allow)
        .unwrap();
    let b = lib
        .import_file(&root.source("b.gguf", &gguf("b")), None, allow)
        .unwrap();
    let first = lib.hand_off(a.digest(), None).unwrap();
    let second = lib.hand_off(a.digest(), None).unwrap();
    let asked = Cell::new(false);
    let refused = |lib: &Library| {
        let e = lib
            .remove(a.digest(), |_: &Entry| {
                asked.set(true);
                true
            })
            .unwrap_err();
        assert!(
            matches!(&e, LibraryError::InUse(d) if d == a.digest()),
            "{e:?}"
        );
        assert_eq!(e.code(), "model_in_use");
        assert!(!asked.get());
        assert!(blob_of(&root, &a).exists());
        assert_eq!(lib.list().unwrap().len(), 2);
    };
    refused(&lib);
    drop(first);
    refused(&lib);
    drop(second);
    assert_eq!(lib.remove(a.digest(), allow).unwrap(), a);
    assert!(!blob_of(&root, &a).exists());
    assert_eq!(lib.remove(b.digest(), allow).unwrap(), b);
}

/// A later hand-off of a model shares the live loan: with the later one dropped first, the
/// earlier one still holds the model.
#[test]
fn a_later_hand_off_shares_the_live_loan() {
    let root = TmpRoot::new("handoff-share");
    let (mut lib, entry) = with(&root, &gguf("a"));
    let earlier = lib.hand_off(entry.digest(), None).unwrap();
    let later = lib.hand_off(entry.digest(), None).unwrap();
    drop(later);
    let e = lib.remove(entry.digest(), allow).unwrap_err();
    assert!(matches!(&e, LibraryError::InUse(_)), "{e:?}");
    drop(earlier);
    assert_eq!(lib.remove(entry.digest(), allow).unwrap(), entry);
}

/// Loans no hand-off holds are dropped at the next begin; a live one is kept.
#[test]
fn dead_loans_are_dropped_at_the_next_begin() {
    let root = TmpRoot::new("handoff-prune");
    let mut lib = Library::open(root.path(), 0).unwrap();
    let a = lib
        .import_file(&root.source("a.gguf", &gguf("a")), None, allow)
        .unwrap();
    let b = lib
        .import_file(&root.source("b.gguf", &gguf("b")), None, allow)
        .unwrap();
    drop(lib.hand_off(a.digest(), None).unwrap());
    let held = lib.hand_off(b.digest(), None).unwrap();
    assert_eq!(lib.loans.keys().collect::<Vec<_>>(), [b.digest()]);
    let _again = lib.hand_off(a.digest(), None).unwrap();
    assert_eq!(lib.loans.len(), 2);
    drop(held);
}
