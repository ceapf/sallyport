//! The memory a chat body's check adds (`sallyd::llm::body::check`, ARCHITECTURE §4.4) above a
//! control that only builds the same bytes, for the shapes whose tree costs most per byte. A
//! body of the shortest elements (single-digit numbers) and one of one-key objects nested as
//! deep as allowed must each be refused before the parse, within 4 × `MAX_BODY`. Every body that
//! reaches the parse is held to 5 × `MAX_BODY`. The bounds of the schemas refuse these after the
//! parse, with the whole tree built: bodies at the size, node and object limits at once, of wide
//! objects (map entries packed densely), the same with an escape in the long string (the parser
//! copies it once more), and of objects of twelve keys (three map nodes for one). The last is also
//! sent with that string as a key that is refused, in the body itself, in a message and in a tool
//! call. Each is measured in child processes of its own (`common::peak`, sally-core's), by their
//! peak resident memory: no allocator, no `unsafe`. One child is fresh; one has checked a body of
//! `MAX_BODY` bytes before that was refused before the parse, so it built no tree. After other
//! bodies the bound does not hold yet: one shorter body that is no JSON can be enough (#473). The
//! body is written once into one buffer, so the control holds nothing the check could reuse. Each
//! child asserts how its check ended, so a body refused earlier for another reason cannot pass for
//! a bounded parse. A last child checks fifty bodies one after another and must not grow.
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

/// The member that holds the bulk of every body. In each that reaches the parse it exceeds its own
/// bound of 4 096 values, and is what the check names unless a key is refused before it.
const SCHEMA: &str = "tools[0].function.parameters";
/// The start of a body, up to the members of the tool's `parameters`.
const PARAMETERS_LAST: &[u8] = br#"{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"#;
/// What stands around the long string of a body: a member of the tool's `parameters`.
const PLAIN: (&[u8], &[u8]) = (br#""s":""#, br#""}}}]}"#);
/// The same, with an escape at the string's start: the parser unescapes such a string into a
/// buffer of its own, beside the string it builds.
const ESCAPED: (&[u8], &[u8]) = (br#""s":"\n"#, br#""}}}]}"#);
/// The start of a body whose tool comes first, and what stands around a long string that is a key
/// nothing allows: of the body itself, of its message, and of the function of a tool call. The
/// body's own key has no path to grow by and is found while its object is taken apart, so `top` is
/// a figure only; `late` and `call` are the shapes that fail when a key is copied beside the tree.
const TOOLS_FIRST: &[u8] = br#"{"tools":[{"type":"function","function":{"name":"f","parameters":{"#;
const TOP_KEY: (&[u8], &[u8]) = (br#""s":0}}}],"\n"#, br#"":0}"#);
const CALL_KEY: (&[u8], &[u8]) = (
    br#""s":0}}}],"messages":[{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"","\n"#,
    br#"":0}}]}]}"#,
);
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

/// The body of a shape.
fn body(shape: &str) -> Vec<u8> {
    match shape {
        "numbers" => numbers(),
        "chains" => chains(),
        "limits" => at_the_limits(),
        "wide" => wide(PLAIN),
        "escaped" => wide(ESCAPED),
        "twelve" => twelve(PARAMETERS_LAST, ESCAPED),
        "top" => twelve(TOOLS_FIRST, TOP_KEY),
        "late" => twelve(TOOLS_FIRST, LATE_KEY),
        "call" => twelve(TOOLS_FIRST, CALL_KEY),
        other => panic!("unknown batch {other}"),
    }
}

/// Checks the body of a shape and asserts how the check ended.
fn check_body(shape: &str, bytes: &[u8]) {
    // Only the start of the path: a refused key is nearly as long as the body.
    const SHOWN: usize = 48;
    let key_in = |at: &str| {
        let path = format!("{at}{}", "x".repeat(SHOWN));
        (Reason::UnknownField, path.chars().take(SHOWN).collect())
    };
    let answer = check(bytes, 4096, SchemaLimits::default()).map(|c| c.messages);
    let refusal = answer.as_ref().expect_err("every shape is refused");
    let path: String = refusal.field.chars().take(SHOWN).collect();
    let expected = match shape {
        // Before the parse: the counts name no member.
        "numbers" | "chains" => (Reason::TooMany, String::new()),
        // After it: the body's own keys first, and messages before tools.
        "top" => key_in("\n"),
        "late" => key_in("messages[0].\n"),
        "call" => key_in("messages[0].tool_calls[0].function.\n"),
        _ => (Reason::TooMany, SCHEMA.to_owned()),
    };
    assert_eq!((refusal.reason, path), expected, "{shape}");
    std::hint::black_box(&answer);
}

/// With [`peak::CHILD`] set: builds the batch's body, checks it unless the batch is a control,
/// asserts how the check ended, and reports its peaks; otherwise nothing. A `used` batch has
/// checked and dropped another body of [`MAX_BODY`] bytes before, refused before the parse, so no
/// tree was built: the allocator already places large strings differently then.
#[test]
fn peak_child_of_the_chat_body_check() {
    let Some(batch) = peak::batch() else {
        return;
    };
    let (shape, how) = batch.split_once('-').unwrap_or((batch.as_str(), ""));
    match how {
        "build" | "check" => {}
        // Refused before the parse, so it adds nothing of its own.
        "used" => check_body("numbers", &numbers()),
        other => panic!("unknown batch {other}"),
    }
    let bytes = body(shape);
    if how != "build" {
        check_body(shape, &bytes);
    }
    std::hint::black_box(&bytes);
    peak::report();
}

#[test]
fn each_costly_body_is_checked_in_bounded_memory() {
    // A body refused by its counts, before the parse, adds nothing to speak of; it is held to
    // 4 x MAX_BODY. A body under both counts builds its tree, accepted or refused after it, and
    // is held to 5 x MAX_BODY, in a fresh process and in one that has refused a body before its
    // parse. Both are compared with the fresh control, so what that body left behind counts too.
    for (shape, times) in [
        ("numbers", 4),
        ("chains", 4),
        ("limits", 5),
        ("wide", 5),
        ("escaped", 5),
        ("twelve", 5),
        ("top", 5),
        ("late", 5),
        ("call", 5),
    ] {
        let bound = u64::try_from(times * MAX_BODY / 1024).unwrap();
        let built = peak::measure(CHILD, &format!("{shape}-build"));
        for how in ["check", "used"] {
            let checked = peak::measure(CHILD, &format!("{shape}-{how}"));
            let added = checked.saturating_sub(built);
            println!("{shape}, {how}: added {added} KiB of {bound} KiB");
            assert!(
                added <= bound,
                "{shape}, {how}: the check added {added} KiB over the build's {built} KiB; the \
                 bound is {bound} KiB"
            );
        }
    }
}

/// The growing child's entry.
const GROWTH_CHILD: &str = "growth_child_of_the_chat_body_check";

/// With [`peak::CHILD`] set: checks fifty bodies of about [`MAX_BODY`] bytes one after another,
/// each refused after its whole tree was built, with its key in the refusal's path, and asserts
/// that the fiftieth leaves the process no larger than the tenth did, give or take 1 MiB.
#[test]
fn growth_child_of_the_chat_body_check() {
    if peak::batch().is_none() {
        return;
    }
    const CHATS: usize = 50;
    const SETTLED: usize = 10;
    const SLACK_KIB: u64 = 1024;
    let mut settled = 0;
    let bytes = body("late");
    for chat in 1..=CHATS {
        check_body("late", &bytes.clone());
        if chat == SETTLED {
            settled = peak::resident_kib();
        }
    }
    let end = peak::resident_kib();
    println!("resident after {SETTLED} chats {settled} KiB, after {CHATS} {end} KiB");
    assert!(
        end <= settled + SLACK_KIB,
        "{CHATS} chats left {end} KiB resident, {SETTLED} left {settled} KiB"
    );
    peak::report();
}

#[test]
fn fifty_chats_leave_the_process_no_larger_than_ten() {
    peak::measure(GROWTH_CHILD, "late-often");
}

/// With the child variable already set to a batch the child accepts, the memory test still
/// measures as the parent.
#[test]
fn the_memory_test_still_measures_with_the_child_variable_preset() {
    peak::assert_preset_child_still_measures(TEST, "numbers-build");
}
