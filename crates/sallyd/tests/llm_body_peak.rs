//! The memory a chat body's check adds (`sallyd::llm::body::check`, ARCHITECTURE §4.4): a body
//! at the size limit made of the shortest elements, inside one tool's opaque `parameters`, is
//! checked within 4 × `MAX_BODY` of memory above a control that only builds the same bytes. A
//! tree of such a body costs many times its bytes, so the check must refuse it before parsing.
//! Each is measured in a child process of its own (`common::peak`, sally-core's), by its peak
//! resident memory: no allocator, no `unsafe`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../sally-core/tests/common/peak.rs"]
mod peak;

use sallyd::llm::body::{MAX_BODY, check};

/// The measuring child's entry: its own test, never the one that asserts.
const CHILD: &str = "peak_child_of_the_chat_body_check";
/// The test that measures, run again with the child variable preset.
const TEST: &str = "a_body_of_the_shortest_elements_is_checked_in_bounded_memory";

/// A body of exactly [`MAX_BODY`] bytes: one user message, and one tool whose `parameters` holds
/// one array of single-digit numbers filling the rest.
fn numbers_body() -> Vec<u8> {
    let head = br#"{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"a":["#;
    let tail = b"]}}}]}";
    let room = MAX_BODY - head.len() - tail.len();
    let mut b = Vec::with_capacity(MAX_BODY);
    b.extend_from_slice(head);
    for i in 0..room / 2 {
        b.extend_from_slice(if i == 0 { b"1" } else { b",1" });
    }
    b.extend_from_slice(tail);
    b.resize(MAX_BODY, b' ');
    b
}

/// With [`peak::CHILD`] set: builds the body, checks it in the `check` batch, and reports its
/// peaks; otherwise nothing.
#[test]
fn peak_child_of_the_chat_body_check() {
    let Some(batch) = peak::batch() else {
        return;
    };
    let body = numbers_body();
    if batch == "check" {
        let answer = check(&body, 4096).map(|c| c.messages);
        std::hint::black_box(&answer);
    }
    std::hint::black_box(&body);
    peak::report();
}

#[test]
fn a_body_of_the_shortest_elements_is_checked_in_bounded_memory() {
    let built = peak::measure(CHILD, "build");
    let checked = peak::measure(CHILD, "check");
    let added = checked.saturating_sub(built);
    let bound = u64::try_from(4 * MAX_BODY / 1024).unwrap();
    assert!(
        added <= bound,
        "the check added {added} KiB over the build's {built} KiB; the bound is {bound} KiB"
    );
}

/// With the child variable already set to a batch the child accepts, the memory test still
/// measures as the parent.
#[test]
fn the_memory_test_still_measures_with_the_child_variable_preset() {
    peak::assert_preset_child_still_measures(TEST, "build");
}
