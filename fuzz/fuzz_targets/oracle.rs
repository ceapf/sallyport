//! Oracles the fuzz targets assert with: each property written out again, apart from the code it
//! checks, so a run compares two readings of the same rule. Plain std. Not a target of its own:
//! `egress_rewrite` and `gguf` include it, `make fuzz-check` builds it with them, and
//! `crates/sally-core/tests/fuzz_oracles.rs` unit-tests it in `make test`.
#![allow(dead_code)] // Each target uses only its own oracles.

/// Whether `value`, a `Host` header inside a tunnel to `host`:`port`, names that authority: lower
/// case and one trailing dot dropped, the same host; the port, when present, digits only and the
/// same; absent, only for 443. Equality, never a prefix.
pub fn names_authority(value: &[u8], host: &str, port: u16) -> bool {
    let Ok(text) = std::str::from_utf8(value) else {
        return false;
    };
    let text = text.to_ascii_lowercase();
    let (name, port_ok) = match text.rsplit_once(':') {
        Some((name, given)) => {
            let digits = given.bytes().all(|b| b.is_ascii_digit());
            (
                name,
                digits && given.parse::<u16>().is_ok_and(|p| p == port),
            )
        }
        None => (text.as_str(), port == 443),
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    port_ok && name == host
}

/// Whether a model file name is one the name step may accept: UTF-8, no `/`, no NUL, and the
/// extension on the allowlist, exactly `.gguf` after a non-empty stem.
pub fn model_name_allowed(name: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(name) else {
        return false;
    };
    let stem = text.strip_suffix(".gguf").unwrap_or_default();
    !text.contains(['/', '\0']) && !stem.is_empty()
}

/// Whether `head` starts with the GGUF magic, the only bytes the magic step may accept.
pub fn gguf_magic(head: &[u8]) -> bool {
    head.starts_with(b"GGUF")
}
