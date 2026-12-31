#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::io;

use super::*;
use crate::model::detect::DetectError;
use crate::model::gguf::error::tests::every_variant;
use crate::model::hash::Digest;

fn digest() -> Digest {
    Digest::parse(&"a".repeat(64)).unwrap()
}

/// One of each [`LibraryError`] variant with the code it must keep, and every detect and GGUF
/// error wrapped. Written by hand: `every_code_has_a_row` fails when a `code()` gains a code that
/// has no row here.
fn every_library_error() -> Vec<(LibraryError, &'static str)> {
    let mut rows = vec![
        (
            LibraryError::Detect(DetectError::FormatNotAllowed),
            "format_not_allowed",
        ),
        (
            LibraryError::Detect(DetectError::MagicMismatch),
            "magic_mismatch",
        ),
        (LibraryError::SymlinkInImport, "symlink_in_import"),
        (LibraryError::NotRegularFile, "not_regular_file"),
        (
            LibraryError::SourceNameNotAllowed,
            "source_name_not_allowed",
        ),
        (
            LibraryError::InsufficientDisk { size: 7 },
            "insufficient_disk",
        ),
        (LibraryError::SourceChanged, "source_changed"),
        (
            LibraryError::HashMismatch {
                expected: digest(),
                actual: digest(),
            },
            "hash_mismatch",
        ),
        (LibraryError::NotFound(digest()), "not_found"),
        (LibraryError::NotRecorded(digest()), "not_recorded"),
        (
            LibraryError::NotStored(digest(), Box::new(LibraryError::BlobChanged)),
            "blob_changed",
        ),
        (LibraryError::BlobMismatch(digest()), "blob_mismatch"),
        (
            LibraryError::BlobLinked {
                digest: digest(),
                links: 2,
            },
            "blob_linked",
        ),
        (
            LibraryError::BlobHashMismatch(digest()),
            "blob_hash_mismatch",
        ),
        (
            LibraryError::TemplatesMismatch(digest()),
            "templates_mismatch",
        ),
        (LibraryError::Unfit(ModelUnfit::Overflow), "model-unfit"),
        (LibraryError::Stopped, "stopped"),
        (LibraryError::InUse(digest()), "model_in_use"),
        (LibraryError::BlobChanged, "blob_changed"),
        (LibraryError::QuarantineChanged, "quarantine_changed"),
        (LibraryError::QuarantineBusy, "quarantine_busy"),
        (LibraryError::DownloadBusy, "download_busy"),
        (
            LibraryError::DownloadIncomplete { have: 1, size: 2 },
            "download_incomplete",
        ),
        (LibraryError::DownloadTooLong, "download_too_long"),
        (LibraryError::DownloadNotPrivate, "download_not_private"),
        (
            LibraryError::NotPrivate {
                path: "p".to_owned(),
                msg: "m".to_owned(),
            },
            "not_private",
        ),
        (
            LibraryError::IndexNotPrivate {
                path: "p".to_owned(),
            },
            "index_not_private",
        ),
        (
            LibraryError::UnknownIndexVersion(2),
            "unknown_index_version",
        ),
        (LibraryError::IndexCorrupt, "index_corrupt"),
        (
            LibraryError::Index(rusqlite::Error::InvalidQuery),
            "index_error",
        ),
        (
            LibraryError::Io {
                op: "read",
                source: io::Error::other("x"),
            },
            "io_error",
        ),
    ];
    rows.extend(
        every_variant()
            .into_iter()
            .map(|(e, code)| (LibraryError::Gguf(e), code)),
    );
    rows
}

/// Every variant has its own stable code; wrapped errors keep theirs.
#[test]
fn every_variant_has_its_code() {
    for (err, code) in every_library_error() {
        assert_eq!(err.code(), code, "{err}");
    }
}

/// The arms of the first `fn code(` in `source`, up to its closing brace: the codes they give, and
/// the variants that hand on to a wrapped error's own `code()`. An arm has one of these two forms,
/// on one line. Any other fails, since its code would go unread.
fn read_arms(source: &str) -> (Vec<&str>, Vec<&str>) {
    let (mut codes, mut handed_on) = (Vec::new(), Vec::new());
    let body = source
        .lines()
        .skip_while(|line| !line.contains("fn code("))
        .take_while(|line| *line != "    }")
        .map(str::trim)
        .filter(|line| !line.starts_with("//"));
    for (pattern, value) in body.filter_map(|line| line.split_once("=>")) {
        let value = value.trim();
        let literal = value.strip_prefix('"').and_then(|v| v.strip_suffix("\","));
        if let Some(code) = literal {
            codes.push(code);
        } else if value == "e.code()," {
            let variant = pattern.trim().strip_prefix("Self::").unwrap();
            handed_on.push(variant.split('(').next().unwrap());
        } else {
            panic!("an arm gives neither a code nor a wrapped error's: {pattern}=> {value}");
        }
    }
    (codes, handed_on)
}

/// Every code the library's, the detect step's and the GGUF parser's `code()` can answer has a
/// row in `every_library_error`, and every row's code is in one of them. The two sets are equal,
/// so a scan that read nothing fails too. A variant that wraps one more error fails the list of
/// those that hand on: that error's codes need their rows here, and its file is read here then.
#[test]
fn every_code_has_a_row() {
    let (library, handed_on) = read_arms(include_str!("error.rs"));
    assert_eq!(handed_on, ["Detect", "Gguf", "NotStored"]);
    let mut written: BTreeSet<&str> = library.into_iter().collect();
    for wrapped in [
        include_str!("../model/detect.rs"),
        include_str!("../model/gguf/error.rs"),
    ] {
        let (codes, handed_on) = read_arms(wrapped);
        assert!(handed_on.is_empty(), "{handed_on:?}");
        written.extend(codes);
    }
    let rows: BTreeSet<&str> = every_library_error()
        .iter()
        .map(|(_, code)| *code)
        .collect();
    assert_eq!(written, rows);
}

/// Control: the reader finds a planted code and a planted hand-on, and passes over a comment.
#[test]
fn the_reader_finds_codes_and_wrapped_errors() {
    let source = "fn code(&self) {\n// B => \"b\",\nSelf::A(_) => \"a\",\n\
                  Self::W(_, e) => e.code(),\n    }\nC => \"c\",";
    assert_eq!(read_arms(source), (vec!["a"], vec!["W"]));
}

/// Control: a code on a line of its own, in a block, is not passed over.
#[test]
#[should_panic(expected = "an arm gives neither a code nor a wrapped error's: Self::A => {")]
fn the_reader_refuses_an_arm_of_another_form() {
    read_arms("fn code(&self) {\nSelf::A => {\n\"a\"\n}\n    }");
}

/// An import or a promote that failed while its file was stored reads as the error it holds, once:
/// its text is that error's, and it names no source a chain would print again.
#[test]
fn a_failed_store_reads_as_its_reason_once() {
    let e = LibraryError::NotStored(digest(), Box::new(LibraryError::BlobChanged));
    assert_eq!(e.to_string(), LibraryError::BlobChanged.to_string());
    assert!(std::error::Error::source(&e).is_none());
}

/// Messages name the operation or the library path, never file-chosen text.
#[test]
fn messages_say_what_failed() {
    let not_private = LibraryError::NotPrivate {
        path: "/x/library".to_owned(),
        msg: "mode is 0750".to_owned(),
    };
    assert_eq!(not_private.to_string(), "/x/library: mode is 0750");
    let io = LibraryError::Io {
        op: "read the source",
        source: io::Error::from(io::ErrorKind::NotFound),
    };
    assert!(io.to_string().starts_with("read the source: "), "{io}");
    let mismatch = LibraryError::HashMismatch {
        expected: digest(),
        actual: Digest::parse(&"b".repeat(64)).unwrap(),
    };
    let text = mismatch.to_string();
    assert!(
        text.contains(&"a".repeat(64)) && text.contains(&"b".repeat(64)),
        "{text}"
    );
}
