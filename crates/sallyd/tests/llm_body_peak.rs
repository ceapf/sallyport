//! The memory a chat body's check adds (`sallyd::llm::body::check`, ARCHITECTURE §4.4): within
//! 4 × `MAX_BODY` above a control that only builds the same bytes, for the shapes whose tree
//! costs most per byte. A body of the shortest elements (single-digit numbers) and one of
//! one-key objects nested as deep as allowed must each be refused before the parse; a body at the
//! size, node and object limits at once is accepted and still within the bound. Each is
//! measured in a child process of its own (`common::peak`, sally-core's), by its peak resident
//! memory: no allocator, no `unsafe`. Each child asserts how its check ended, so a body refused
//! earlier for another reason cannot pass for a bounded parse.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../sally-core/tests/common/peak.rs"]
mod peak;

use sallyd::llm::body::{MAX_BODY, MAX_DEPTH, MAX_NODES, MAX_OBJECTS, Reason, check, count};

/// The measuring child's entry: its own test, never the one that asserts.
const CHILD: &str = "peak_child_of_the_chat_body_check";
/// The test that measures, run again with the child variable preset.
const TEST: &str = "each_costly_body_is_checked_in_bounded_memory";

/// One user message and one tool whose `parameters` holds `o` (an array), `n` (an array of
/// numbers) and `s` (a string): the three given as raw JSON text.
fn body(o: &[u8], n: &[u8], s: &[u8]) -> Vec<u8> {
    let mut b = br#"{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"o":["#.to_vec();
    b.extend_from_slice(o);
    b.extend_from_slice(br#"],"n":["#);
    b.extend_from_slice(n);
    b.extend_from_slice(br#"],"s":""#);
    b.extend_from_slice(s);
    b.extend_from_slice(br#""}}}]}"#);
    b
}

/// `k` copies of `item`, comma-separated.
fn list(item: &[u8], k: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(item.len().saturating_add(1).saturating_mul(k));
    for i in 0..k {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(item);
    }
    out
}

/// `s` padded so the body is exactly [`MAX_BODY`] bytes.
fn padded(o: &[u8], n: &[u8]) -> Vec<u8> {
    let room = MAX_BODY - body(o, n, b"").len();
    body(o, n, &vec![b'x'; room])
}

/// Single-digit numbers filling the size limit: over the node limit.
fn numbers() -> Vec<u8> {
    let room = MAX_BODY - body(b"", b"", b"").len();
    let mut b = body(b"", &list(b"1", room / 2), b"");
    b.resize(MAX_BODY, b' ');
    b
}

/// One-key objects nested as deep as allowed (the array `o` is at depth 6), as many chains as
/// the node limit takes: under the node and depth limits, far over the object limit.
fn chains() -> Vec<u8> {
    let deep = MAX_DEPTH - 6;
    let chain = [b"{\"\":".repeat(deep), b"0".to_vec(), b"}".repeat(deep)].concat();
    let per = count(&chain).nodes.saturating_add(1);
    let k = (MAX_NODES - count(&body(b"", b"", b"")).nodes) / per;
    padded(&list(&chain, k), b"")
}

/// The size, node and object limits at once: one-key objects up to the object limit, numbers up
/// to the node limit, and a string up to the size limit.
fn at_the_limits() -> Vec<u8> {
    let fixed = count(&body(b"", b"", b""));
    let k = MAX_OBJECTS - fixed.objects;
    let o = list(b"{\"\":0}", k);
    let m = MAX_NODES - count(&body(&o, b"1", b"")).nodes + 1;
    let b = padded(&o, &list(b"1", m));
    let c = count(&b);
    assert_eq!(
        (b.len(), c.nodes, c.objects),
        (MAX_BODY, MAX_NODES, MAX_OBJECTS)
    );
    b
}

/// With [`peak::CHILD`] set: builds the batch's body, checks it unless the batch is a control,
/// asserts how the check ended, and reports its peaks; otherwise nothing.
#[test]
fn peak_child_of_the_chat_body_check() {
    let Some(batch) = peak::batch() else {
        return;
    };
    let (shape, checked) = batch.split_once('-').unwrap_or((batch.as_str(), ""));
    let bytes = match shape {
        "numbers" => numbers(),
        "chains" => chains(),
        "limits" => at_the_limits(),
        other => panic!("unknown batch {other}"),
    };
    if checked == "check" {
        let answer = check(&bytes, 4096).map(|c| c.messages);
        match shape {
            "limits" => assert!(answer.is_ok(), "{answer:?}"),
            _ => assert!(
                matches!(&answer, Err(r) if r.reason == Reason::TooMany),
                "{answer:?}"
            ),
        }
        std::hint::black_box(&answer);
    }
    std::hint::black_box(&bytes);
    peak::report();
}

#[test]
fn each_costly_body_is_checked_in_bounded_memory() {
    let bound = u64::try_from(4 * MAX_BODY / 1024).unwrap();
    for shape in ["numbers", "chains", "limits"] {
        let built = peak::measure(CHILD, &format!("{shape}-build"));
        let checked = peak::measure(CHILD, &format!("{shape}-check"));
        let added = checked.saturating_sub(built);
        assert!(
            added <= bound,
            "{shape}: the check added {added} KiB over the build's {built} KiB; the bound is \
             {bound} KiB"
        );
    }
}

/// With the child variable already set to a batch the child accepts, the memory test still
/// measures as the parent.
#[test]
fn the_memory_test_still_measures_with_the_child_variable_preset() {
    peak::assert_preset_child_still_measures(TEST, "numbers-build");
}
