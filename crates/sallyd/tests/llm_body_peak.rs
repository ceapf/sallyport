//! The memory a chat body's check adds (`sallyd::llm::body::check`, ARCHITECTURE §4.4) above a
//! control that only builds the same bytes, for the shapes whose tree costs most per byte. A
//! body of the shortest elements (single-digit numbers) and one of one-key objects nested as
//! deep as allowed must each be refused before the parse, within 4 × `MAX_BODY`. A body at the
//! size, node and object limits at once, and one of wide objects (map entries packed densely)
//! under all limits, are accepted, within 5 × `MAX_BODY`. Each is measured in a child process of
//! its own (`common::peak`, sally-core's), by its peak resident memory: no allocator, no
//! `unsafe`. The body is written once into one buffer, so the control holds nothing the check
//! could reuse. Each child asserts how its check ended, so a body refused earlier for another
//! reason cannot pass for a bounded parse.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../sally-core/tests/common/peak.rs"]
mod peak;

use sallyd::llm::body::{MAX_BODY, MAX_DEPTH, MAX_NODES, MAX_OBJECTS, Reason, check, count};
use sallyd::llm::schema::SchemaLimits;

/// The measuring child's entry: its own test, never the one that asserts.
const CHILD: &str = "peak_child_of_the_chat_body_check";
/// The test that measures, run again with the child variable preset.
const TEST: &str = "each_costly_body_is_checked_in_bounded_memory";

/// A body written in place, in one buffer of [`MAX_BODY`] bytes, so the control child holds the
/// body once and nothing else: one user message and one tool whose `parameters` members the
/// caller writes (each ending with a comma), then a string member `s` padding the body to
/// exactly [`MAX_BODY`].
struct Body(Vec<u8>);

impl Body {
    fn open() -> Self {
        let mut b = Vec::with_capacity(MAX_BODY);
        b.extend_from_slice(br#"{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"#);
        Self(b)
    }

    fn push(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// `k` copies of `item` as an array member `name`.
    fn list(&mut self, name: &str, item: &[u8], k: usize) {
        self.push(format!("\"{name}\":[").as_bytes());
        for i in 0..k {
            if i > 0 {
                self.push(b",");
            }
            self.push(item);
        }
        self.push(b"],");
    }

    fn close(mut self) -> Vec<u8> {
        let (open, tail) = (br#""s":""#, br#""}}}]}"#);
        self.push(open);
        let pad = MAX_BODY - self.0.len() - tail.len();
        let len = self.0.len() + pad;
        self.0.resize(len, b'x');
        self.push(tail);
        assert_eq!(self.0.len(), MAX_BODY);
        assert_eq!(self.0.capacity(), MAX_BODY, "the body grew past one buffer");
        self.0
    }

    fn counts(&self) -> sallyd::llm::body::Counts {
        count(&self.0)
    }
}

/// Single-digit numbers filling the size limit: over the node limit.
fn numbers() -> Vec<u8> {
    let mut b = Body::open();
    let k = (MAX_BODY - b.0.len() - 64) / 2;
    b.list("n", b"1", k);
    b.close()
}

/// One-key objects nested as deep as allowed (the array `o` is at depth 6), as many chains as
/// the node limit takes: under the node and depth limits, far over the object limit.
fn chains() -> Vec<u8> {
    let deep = MAX_DEPTH - 6;
    let chain = [b"{\"\":".repeat(deep), b"0".to_vec(), b"}".repeat(deep)].concat();
    let mut b = Body::open();
    let per = count(&chain).nodes + 1;
    let k = (MAX_NODES - b.counts().nodes - 2) / per;
    b.list("o", &chain, k);
    b.close()
}

/// The size, node and object limits at once: one-key objects up to the object limit, numbers up
/// to the node limit, and a string up to the size limit.
fn at_the_limits() -> Vec<u8> {
    let mut b = Body::open();
    b.list("o", b"{\"\":0}", MAX_OBJECTS - b.counts().objects);
    // A list of `m` adds `m + 1` nodes: its `[`, its commas and the one after it.
    let m = MAX_NODES - b.counts().nodes - 1;
    b.list("n", b"1", m);
    let body = b.close();
    let c = count(&body);
    assert_eq!((c.nodes, c.objects), (MAX_NODES, MAX_OBJECTS));
    body
}

/// Objects of about a thousand short distinct keys each (map entries pack densely), whose
/// values are one-key objects while the object limit lasts, then one-byte strings, up to the
/// node limit; then the string up to the size limit.
fn wide() -> Vec<u8> {
    const ENTRIES: usize = 1000;
    const LARGE: usize = 80;
    let mut b = Body::open();
    let start = b.counts();
    let mut objects_left = MAX_OBJECTS - start.objects - LARGE;
    // `[` and the comma after the list, and each large object's `{` and the comma before it.
    let mut nodes_left = MAX_NODES - start.nodes - 2 - 2 * LARGE;
    b.push(b"\"w\":[");
    let mut large = 0;
    'fill: while large < LARGE {
        b.push(if large == 0 { b"{" } else { b",{" });
        large += 1;
        for i in 0..ENTRIES {
            let cost = usize::from(i > 0) + usize::from(objects_left > 0);
            if cost > nodes_left {
                b.push(b"}");
                break 'fill;
            }
            nodes_left -= cost;
            let comma = if i > 0 { "," } else { "" };
            if objects_left > 0 {
                objects_left -= 1;
                b.push(format!("{comma}\"k{i}\":{{\"k\":\"v\"}}").as_bytes());
            } else {
                b.push(format!("{comma}\"k{i}\":\"x\"").as_bytes());
            }
        }
        b.push(b"}");
    }
    b.push(b"],");
    let body = b.close();
    let c = count(&body);
    assert!(c.nodes <= MAX_NODES && c.objects <= MAX_OBJECTS, "{c:?}");
    assert!(
        c.nodes + 2 * LARGE >= MAX_NODES,
        "{c:?}: the nodes were not filled"
    );
    body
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
        "wide" => wide(),
        other => panic!("unknown batch {other}"),
    };
    if checked == "check" {
        // No schema bounds: the bulk of each body lies in one schema, and what is measured is
        // the most a body under the raw bounds alone can cost. The schema bounds refuse after
        // the parse, so with them the same body costs no more.
        let none = SchemaLimits {
            bytes: usize::MAX,
            levels: usize::MAX,
            nodes: usize::MAX,
            total: usize::MAX,
        };
        let answer = check(&bytes, 4096, none).map(|c| c.messages);
        match shape {
            "limits" | "wide" => assert!(answer.is_ok(), "{answer:?}"),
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
    // A body refused before the parse adds nothing to speak of; the brief bound for it is
    // 4 x MAX_BODY. A body accepted under all limits builds its tree: measured at most about
    // 17 MiB (the wide shape), held to 5 x MAX_BODY.
    for (shape, times) in [("numbers", 4), ("chains", 4), ("limits", 5), ("wide", 5)] {
        let bound = u64::try_from(times * MAX_BODY / 1024).unwrap();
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
