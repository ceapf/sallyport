//! The fuzz targets' oracles (`fuzz/fuzz_targets/oracle.rs`), unit-tested here because the fuzz
//! crate is not a workspace member and runs no tests. Each oracle must refuse what the property
//! it names refuses; the old oracles (a prefix test of the `Host` value, a name check without the
//! allowlist) are the controls that accepted it.
#![allow(clippy::unwrap_used)]

#[path = "../../../fuzz/fuzz_targets/oracle.rs"]
mod oracle;

use oracle::{gguf_magic, model_name_allowed, names_authority};

const HOST: &str = "api.mock.test";

#[test]
fn a_host_with_one_more_label_does_not_name_the_authority() {
    let longer = b"api.mock.test.evil";
    // The old oracle: a prefix test, which this value passes.
    assert!(String::from_utf8_lossy(longer).starts_with(HOST));
    assert!(!names_authority(longer, HOST, 443));
    assert!(!names_authority(b"api.mock.testx", HOST, 443));
    assert!(!names_authority(b"api.mock.test:4430", HOST, 443));
    // A sign is not a digit, though Rust's integer parse takes one.
    assert!(!names_authority(b"api.mock.test:+443", HOST, 443));
}

#[test]
fn the_authority_is_named_by_case_a_trailing_dot_and_the_port_rule() {
    assert!(names_authority(b"api.mock.test", HOST, 443));
    assert!(names_authority(b"API.Mock.Test.", HOST, 443));
    assert!(names_authority(b"api.mock.test:443", HOST, 443));
    assert!(names_authority(b"api.mock.test:8443", HOST, 8443));
    // The port may be left out only for 443.
    assert!(!names_authority(b"api.mock.test", HOST, 8443));
    assert!(!names_authority(b"api.mock.test:443", HOST, 8443));
    assert!(!names_authority(b"api.mock.test..", HOST, 443));
    assert!(!names_authority(&[0xff, 0xfe], HOST, 443));
}

#[test]
fn a_model_name_off_the_allowlist_is_not_allowed() {
    let pickle = b"model.pt";
    // The old oracle: no `/` and no NUL, which this name passes.
    assert!(!pickle.contains(&b'/') && !pickle.contains(&0));
    assert!(!model_name_allowed(pickle));
    for bad in [
        &b"model.safetensors"[..],
        b"model.GGUF",
        b"model.gguf.pt",
        b".gguf",
        b"a/model.gguf",
        b"model\0.gguf",
        &[0xff, b'.', b'g', b'g', b'u', b'f'],
    ] {
        assert!(!model_name_allowed(bad), "{bad:?}");
    }
    // Control: names the name step accepts.
    assert!(model_name_allowed(b"model.gguf"));
    assert!(model_name_allowed(b"x.y.gguf"));
    // The oracle agrees with the name step on each.
    use std::os::unix::ffi::OsStrExt;
    for name in [
        &b"model.gguf"[..],
        b"x.y.gguf",
        b"model.pt",
        b".gguf",
        b"model.GGUF",
    ] {
        let step = sally_core::model::detect::by_name(std::ffi::OsStr::from_bytes(name)).is_ok();
        assert_eq!(step, model_name_allowed(name), "{name:?}");
    }
}

#[test]
fn the_magic_is_the_first_four_bytes() {
    assert!(gguf_magic(b"GGUF\x03\x00"));
    assert!(gguf_magic(b"GGUF"));
    assert!(!gguf_magic(b"GGU"));
    assert!(!gguf_magic(b"gguf\x03"));
    assert!(!gguf_magic(b"\x80\x02GGUF"));
    // The oracle agrees with the magic step on each, both ways.
    use sally_core::model::detect::by_name;
    for head in [&b"GGUF\x03"[..], b"GGU", b"gguf", b"\x80\x02", b""] {
        let step = by_name(std::ffi::OsStr::new("m.gguf"))
            .unwrap()
            .check_magic(head)
            .is_ok();
        assert_eq!(step, gguf_magic(head), "{head:?}");
    }
}
