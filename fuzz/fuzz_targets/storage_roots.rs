//! Fuzz target: arbitrary bytes → `storage::parse`, which turns the output of `sallyd`'s start
//! read of podman's storage roots into the graph root and the run root (RT-SUP-06). Both roots
//! join the mount denylist and decide every launch's `storage-root` verdict. The first byte picks
//! stdout: even, none; odd, the next `byte / 2` bytes (cut to what is there). The rest is stderr.
//!
//! Invariants: never panics; any stdout is refused; an accepted root is a clean absolute path
//! with no quote or backslash, checked here on its own terms, not through the parser's helpers,
//! and every line that names a root names the one returned; an accepted stderr padded past
//! `MAX_DEBUG` with empty lines (which name no root) is refused `TooLong`; the same roots with the
//! graph root grown to 4097 bytes are refused `NotClean`. libFuzzer's inputs stay under 4096 bytes
//! here (no `-max_len`), so the two bounds are held by those two derived inputs, not by the
//! direct checks of the accepted input.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sallyd::sandbox::storage::{MAX_DEBUG, ParseError, parse};

/// Every line of `stderr` that holds `msg` ends with `msg`, then `root`, then the closing quote.
fn assert_names(stderr: &[u8], msg: &str, root: &str) {
    let tail = format!("{msg}{root}\"");
    for line in String::from_utf8_lossy(stderr).split('\n') {
        if line.contains(msg) {
            assert!(line.ends_with(&tail), "a line names another root: {line:?}");
        }
    }
}

/// A clean absolute path: `/` then one or more segments, none empty, `.` or `..`; no control
/// character, quote or backslash; at most 4096 bytes.
fn assert_clean(name: &str, p: &str) {
    assert!(p.len() <= 4096, "{name} root over 4096 bytes: {}", p.len());
    assert!(!p.contains('"'), "{name} root holds a quote: {p:?}");
    assert!(!p.contains('\\'), "{name} root holds a backslash: {p:?}");
    assert!(
        !p.chars().any(char::is_control),
        "{name} root holds a control character: {p:?}"
    );
    let rest = p.strip_prefix('/').unwrap_or_default();
    assert!(!rest.is_empty(), "{name} root not absolute: {p:?}");
    for seg in rest.split('/') {
        assert!(
            !seg.is_empty() && seg != "." && seg != "..",
            "{name} root not clean: {p:?}"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let wanted = if pick % 2 == 0 {
        0
    } else {
        usize::from(pick / 2)
    };
    let (stdout, stderr) = rest.split_at(wanted.min(rest.len()));
    let Ok(roots) = parse(stdout, stderr) else {
        return;
    };
    assert!(stdout.is_empty(), "stdout accepted: {} bytes", stdout.len());
    assert!(
        stderr.len() <= MAX_DEBUG,
        "stderr over the bound accepted: {}",
        stderr.len()
    );
    assert_clean("graph", &roots.graph);
    assert_clean("run", &roots.run);
    assert_names(stderr, "Using graph root ", &roots.graph);
    assert_names(stderr, "Using run root ", &roots.run);
    let mut long = stderr.to_vec();
    long.resize(MAX_DEBUG.saturating_add(1), b'\n');
    assert_eq!(
        parse(b"", &long),
        Err(ParseError::TooLong),
        "stderr over the bound accepted after padding"
    );
    // The same two roots, the graph root grown past the bound: nothing else is wrong with it.
    let over = over_long(&roots.graph);
    assert_eq!(over.len(), 4097, "the grown root is not one past the bound");
    let grown = format!(
        "time=\"t\" level=debug msg=\"Using graph root {over}\"\n\
         time=\"t\" level=debug msg=\"Using run root {}\"\n",
        roots.run
    );
    assert_eq!(
        parse(b"", grown.as_bytes()),
        Err(ParseError::NotClean("graph")),
        "a graph root of {} bytes accepted",
        over.len()
    );
});

/// `root` grown by clean segments to 4097 bytes, one past the bound.
fn over_long(root: &str) -> String {
    let mut p = root.to_owned();
    while p.len() < 4097 {
        p.push_str("/a");
    }
    p.truncate(4097);
    if p.ends_with('/') {
        p.pop();
        p.push_str("bb");
        p.truncate(4097);
    }
    p
}
