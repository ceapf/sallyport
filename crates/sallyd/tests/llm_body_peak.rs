//! The memory a chat body's check adds (`sallyd::llm::body::check`, ARCHITECTURE §4.4) above a
//! control that only builds the same bytes, for the shapes whose tree costs most per byte. A
//! body of the shortest elements (single-digit numbers) and one of one-key objects nested as
//! deep as allowed must each be refused before the parse, within 4 × `MAX_BODY`. Every body that
//! reaches the parse is held to 5 × `MAX_BODY`: accepted ones at the size, node and object limits
//! at once, of wide objects (map entries packed densely), the same with an escape in the long
//! string (the parser copies it once more), and of objects of twelve keys (three map nodes for
//! one); and the last with that string as a refused key, which the refusal's path holds beside the
//! tree. Each is measured in a child process of its own (`common::peak`, sally-core's), by its
//! peak resident memory: no allocator, no `unsafe`. The body is written once into one buffer, so the control holds nothing the check
//! could reuse. Each child asserts how its check ended, so a body refused earlier for another
//! reason cannot pass for a bounded parse.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../sally-core/tests/common/peak.rs"]
mod peak;

use sallyd::llm::body::{MAX_BODY, MAX_DEPTH, MAX_NODES, MAX_OBJECTS, Reason, check, count};

/// The measuring child's entry: its own test, never the one that asserts.
const CHILD: &str = "peak_child_of_the_chat_body_check";
/// The test that measures, run again with the child variable preset.
const TEST: &str = "each_costly_body_is_checked_in_bounded_memory";

/// A body written in place, in one buffer of [`MAX_BODY`] bytes, so the control child holds the
/// body once and nothing else: one user message and one tool whose `parameters` members the
/// caller writes (each ending with a comma), then a string member `s` padding the body to
/// exactly [`MAX_BODY`].
struct Body(Vec<u8>);

/// The start of a body, up to the members of the tool's `parameters`.
const PARAMETERS_LAST: &[u8] = br#"{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"#;
/// What stands around the long string of a body: a member of the tool's `parameters`.
const PLAIN: (&[u8], &[u8]) = (br#""s":""#, br#""}}}]}"#);
/// The same, with an escape at the string's start: the parser unescapes such a string into a
/// buffer of its own, beside the string it builds.
const ESCAPED: (&[u8], &[u8]) = (br#""s":"\n"#, br#""}}}]}"#);
/// The start of a body whose message comes last, and what stands around a long string that is a
/// key of that message, which no message may have.
const TOOLS_FIRST: &[u8] = br#"{"tools":[{"type":"function","function":{"name":"f","parameters":{"#;
const LATE_KEY: (&[u8], &[u8]) = (
    br#""s":0}}}],"messages":[{"role":"user","content":"hi","\n"#,
    br#"":0}]}"#,
);

impl Body {
    fn open() -> Self {
        Self::begin(PARAMETERS_LAST)
    }

    fn begin(head: &[u8]) -> Self {
        let mut b = Vec::with_capacity(MAX_BODY);
        b.extend_from_slice(head);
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

    fn close(self) -> Vec<u8> {
        self.close_around(PLAIN)
    }

    /// Closes the body with one long string between the two parts of `around`.
    fn close_around(mut self, (open, tail): (&[u8], &[u8])) -> Vec<u8> {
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
fn wide(around: (&[u8], &[u8])) -> Vec<u8> {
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
    let body = b.close_around(around);
    let c = count(&body);
    assert!(c.nodes <= MAX_NODES && c.objects <= MAX_OBJECTS, "{c:?}");
    assert!(
        c.nodes + 2 * LARGE >= MAX_NODES,
        "{c:?}: the nodes were not filled"
    );
    body
}

/// The object limit met by the values of one wide object: as many of twelve keys as the node
/// limit takes (a map node holds eleven entries, so each costs three), the others of one key;
/// then the long string between the two parts of `around`.
fn twelve(head: &[u8], around: (&[u8], &[u8])) -> Vec<u8> {
    const KEYS: usize = 12;
    let twelve: Vec<String> = ('a'..='l').map(|k| format!("\"{k}\":\"v\"")).collect();
    assert_eq!(twelve.len(), KEYS);
    let twelve = format!("{{{}}}", twelve.join(","));
    let mut b = Body::begin(head);
    let (start, rest) = (b.counts(), count(&[around.0, around.1].concat()));
    // The wide object itself: its `{` and the comma after it.
    let objects = MAX_OBJECTS - start.objects - rest.objects - 1;
    let nodes = MAX_NODES - start.nodes - rest.nodes - 2;
    // Each value takes its `{` and all but the first the comma before it.
    let large = (nodes + 1 - 2 * objects) / (KEYS - 1);
    b.push(b"\"w\":{");
    for i in 0..objects {
        let comma = if i > 0 { "," } else { "" };
        let value = if i < large { &twelve } else { r#"{"k":"v"}"# };
        b.push(format!("{comma}\"k{i}\":{value}").as_bytes());
    }
    b.push(b"},");
    let body = b.close_around(around);
    let c = count(&body);
    assert_eq!(c.objects, MAX_OBJECTS);
    assert!(
        c.nodes <= MAX_NODES && c.nodes + KEYS > MAX_NODES,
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
        "wide" => wide(PLAIN),
        "escaped" => wide(ESCAPED),
        "twelve" => twelve(PARAMETERS_LAST, ESCAPED),
        "late" => twelve(TOOLS_FIRST, LATE_KEY),
        other => panic!("unknown batch {other}"),
    };
    if checked == "check" {
        let answer = check(&bytes, 4096).map(|c| c.messages);
        // A refused key is not printed: it is as long as the body.
        let refused = answer.as_ref().err().map(|r| r.reason);
        let expected = match shape {
            "limits" | "wide" | "escaped" | "twelve" => None,
            "late" => Some(Reason::UnknownField),
            _ => Some(Reason::TooMany),
        };
        assert_eq!(refused, expected, "{shape}");
        std::hint::black_box(&answer);
    }
    std::hint::black_box(&bytes);
    peak::report();
}

#[test]
fn each_costly_body_is_checked_in_bounded_memory() {
    // A body refused by its counts, before the parse, adds nothing to speak of; it is held to
    // 4 x MAX_BODY. A body under both counts builds its tree, accepted or refused after it:
    // measured at most about 18 MiB (twelve keys an object), held to 5 x MAX_BODY.
    for (shape, times) in [
        ("numbers", 4),
        ("chains", 4),
        ("limits", 5),
        ("wide", 5),
        ("escaped", 5),
        ("twelve", 5),
        ("late", 5),
    ] {
        let bound = u64::try_from(times * MAX_BODY / 1024).unwrap();
        let built = peak::measure(CHILD, &format!("{shape}-build"));
        let checked = peak::measure(CHILD, &format!("{shape}-check"));
        let added = checked.saturating_sub(built);
        println!("{shape}: added {added} KiB of {bound} KiB");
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
