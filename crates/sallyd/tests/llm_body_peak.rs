//! The memory a chat body's check adds (`sallyd::llm::body::check`, ARCHITECTURE §4.4) above a
//! control that only builds the same bytes, for the shapes whose tree costs most per byte. A
//! body of the shortest elements (single-digit numbers) and one of one-key objects nested as
//! deep as allowed must each be refused before the parse, within 4 × `MAX_BODY`. Every body that
//! reaches the parse is held to 5 × `MAX_BODY`. The bounds of the schemas refuse these after the
//! parse, with the whole tree built: bodies at the size, node and object limits at once, of wide
//! objects (map entries packed densely), the same with an escape in the long string (the parser
//! copies it once more), and of objects of twelve keys (three map nodes for one). The last is also
//! sent with that string as a key that is refused, in the body itself, in a message and in a tool
//! call, and with the escape near the string's end. Each is measured in child processes of its own
//! (`common::peak`, sally-core's), by their peak resident memory: no allocator, no `unsafe`. They
//! run with `sallyd`'s own allocator setting (`daemon::startup::MMAP_THRESHOLD`), without which
//! the bound does not hold: glibc then keeps what earlier bodies left. One child is fresh; the
//! others have checked bodies before, as a daemon that serves chats has: one of the cap's size, or
//! three whose tree was built. The body is written once into one buffer, so the control holds
//! nothing the check could reuse. Each child asserts how its check ended, so a body refused earlier
//! for another reason cannot pass for a bounded parse. Another child checks fifty bodies of mixed
//! shapes, each within the bound, and goes over it when that setting is left out. A last one checks
//! bodies round after round, and must not grow; it alone runs without glibc's per-thread cache too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../sally-core/tests/common/peak.rs"]
mod peak;

use sallyd::daemon::startup::MMAP_THRESHOLD;
use sallyd::llm::body::{
    Counts, MAX_BODY, MAX_DEPTH, MAX_NODES, MAX_OBJECTS, Reason, check, count,
};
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
/// [`LATE_KEY`] without its escape.
const PLAIN_LATE_KEY: (&[u8], &[u8]) = (
    br#""s":0}}}],"messages":[{"role":"user","content":"hi",""#,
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

    fn counts(&self) -> Counts {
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
        "tail" => escaped_near_its_end(twelve(PARAMETERS_LAST, PLAIN)),
        "latetail" => escaped_near_its_end(twelve(TOOLS_FIRST, PLAIN_LATE_KEY)),
        // No JSON, and shorter than the cap.
        "malformed" => vec![b'x'; MAX_BODY / 8 * 7],
        other => panic!("unknown batch {other}"),
    }
}

/// `body` with an escape in its long string, 300 KiB before the end: the parser finds it only
/// after most of the string, and copies that much at once.
fn escaped_near_its_end(mut body: Vec<u8>) -> Vec<u8> {
    let at = body.len() - 300 * 1024;
    body[at..at + 2].copy_from_slice(br"\n");
    body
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
        "malformed" => (Reason::Malformed, String::new()),
        // After it: the body's own keys first, and messages before tools.
        "top" => key_in("\n"),
        "late" => key_in("messages[0].\n"),
        "latetail" => key_in("messages[0]."),
        "call" => key_in("messages[0].tool_calls[0].function.\n"),
        _ => (Reason::TooMany, SCHEMA.to_owned()),
    };
    assert_eq!((refusal.reason, path), expected, "{shape}");
    std::hint::black_box(&answer);
}

/// With [`peak::CHILD`] set: builds the batch's body, checks it unless the batch is a control,
/// asserts how the check ended, and reports its peaks; otherwise nothing. A batch with a history
/// has checked and dropped other bodies before, as a daemon that serves chats has: `used`, one of
/// [`MAX_BODY`] bytes refused before the parse, so that it adds nothing of its own; `chats`, three
/// whose tree was built; `short`, a smaller one that is no JSON. The peak is the highest of the
/// process's life, so with `chats` it is that of the history's own checks where these are higher.
#[test]
fn peak_child_of_the_chat_body_check() {
    let Some(batch) = peak::batch() else {
        return;
    };
    let (shape, how) = batch.split_once('-').unwrap_or((batch.as_str(), ""));
    let before: &[&str] = match how {
        "build" | "check" => &[],
        "used" => &["numbers"],
        "chats" => &["late"; 3],
        "short" => &["malformed"],
        other => panic!("unknown batch {other}"),
    };
    for shape in before {
        check_body(shape, &body(shape));
    }
    let bytes = body(shape);
    if how != "build" {
        check_body(shape, &bytes);
    }
    std::hint::black_box(&bytes);
    peak::report();
}

/// A child's allocator settings: `sallyd`'s own, and one arena, since the daemon checks a body on
/// its first thread and a test's thread would get an arena of its own.
const SETTINGS: [(&str, &str); 2] = [MMAP_THRESHOLD, ("MALLOC_ARENA_MAX", "1")];

/// The peak of a child for `batch`.
fn measure(batch: &str) -> u64 {
    peak::measure_with(CHILD, batch, &SETTINGS)
}

#[test]
fn each_costly_body_is_checked_in_bounded_memory() {
    // A body refused by its counts, before the parse, adds nothing to speak of; it is held to
    // 4 x MAX_BODY. A body under both counts builds its tree, accepted or refused after it, and
    // is held to 5 x MAX_BODY, in a fresh process and in one that has checked bodies before. All
    // are compared with the fresh control, so what an earlier body left behind counts too.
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
        ("tail", 5),
        ("latetail", 5),
    ] {
        let bound = u64::try_from(times * MAX_BODY / 1024).unwrap();
        let built = measure(&format!("{shape}-build"));
        let histories: &[&str] = match (shape, times) {
            ("tail", _) => &["check", "used", "chats", "short"],
            (_, 5) => &["check", "used", "chats"],
            _ => &["check", "used"],
        };
        for how in histories {
            let checked = measure(&format!("{shape}-{how}"));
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

/// The bodies of one round of chats: a key refused after its whole tree was built, a string that
/// is copied late, a shorter body that is no JSON, and a tree that costs most per byte.
const ROUND: [&str; 4] = ["late", "tail", "malformed", "twelve"];

/// With [`peak::CHILD`] set to a number of rounds: checks the bodies of [`ROUND`] one after
/// another, each a copy of one built before, and asserts that the last round leaves the process no
/// larger than the round before it that left least, give or take 200 KiB: every mark follows the
/// same body.
///
/// The lowest mark, since the heap can shrink by several MiB once, after the first round in every
/// series measured, when something small is kept: the last mark against the first then hides what
/// each round keeps. 64 KiB kept a round is 384 KiB over the [`ROUNDS`] after such a step; a step
/// later than the fourth round could still hide it.
///
/// It runs with [`GROWTH_SETTINGS`], without glibc's per-thread cache. That cache can keep one
/// tree's worth of heap, once, in the first or in the second round, by how the heap is laid out.
/// `sallyd` does run with it; its bound under its own settings is held by
/// [`fifty_mixed_chats_stay_in_the_bound_only_with_the_setting`].
#[test]
fn growth_child_of_the_chat_body_check() {
    const SLACK_KIB: u64 = 200;
    let Some(batch) = peak::batch() else {
        return;
    };
    let rounds: usize = batch.parse().expect("a number of rounds");
    let bodies = ROUND.map(|shape| (shape, body(shape)));
    // Its room is taken before the first round, so the list itself moves no mark.
    let mut marks = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        for (shape, bytes) in &bodies {
            check_body(shape, &bytes.clone());
        }
        marks.push(peak::resident_kib());
    }
    println!("resident after each round, KiB: {marks:?}");
    let (last, earlier) = marks.split_last().expect("a round");
    let lowest = earlier.iter().min().expect("two rounds");
    assert!(
        *last <= lowest + SLACK_KIB,
        "the rounds left {marks:?} KiB resident"
    );
    peak::report();
}

/// How many rounds the growing child runs: 32 chats, 24 of them after the second round.
const ROUNDS: usize = 8;
/// The growing child's settings: [`SETTINGS`], and glibc's per-thread cache off.
const GROWTH_SETTINGS: [(&str, &str); 3] = [
    SETTINGS[0],
    SETTINGS[1],
    ("GLIBC_TUNABLES", "glibc.malloc.tcache_count=0"),
];

#[test]
fn eight_rounds_of_chats_leave_the_process_no_larger_than_any_earlier_round() {
    peak::measure_with(GROWTH_CHILD, &ROUNDS.to_string(), &GROWTH_SETTINGS);
}

/// The entry of the child that serves many chats.
const MIXED_CHILD: &str = "peak_child_of_fifty_mixed_chats";
/// The shapes held to 5 x [`MAX_BODY`], one after another in one process.
const MIXED: [&str; 9] = [
    "limits", "wide", "escaped", "twelve", "top", "late", "call", "tail", "latetail",
];
/// How many chats that child serves.
const CHATS: usize = 50;
/// How long it may run: 50 checks take about 3 s, and several times that on a loaded machine.
const MIXED_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The shape of chat `i`: every shape once in each nine, each nine in an order of its own, so that
/// most shapes come after different ones.
fn mixed(i: usize) -> &'static str {
    const STEPS: [usize; 6] = [1, 2, 4, 5, 7, 8];
    let n = MIXED.len();
    MIXED[(i % n * STEPS[i / n]) % n]
}

/// With [`peak::CHILD`] set: builds each body of [`MIXED`] once, then copies one for each of
/// [`CHATS`] chats and checks it, unless the batch is the control, and reports its peaks. It prints
/// the peak after each chat: the first that is too high is the chat that went over.
#[test]
fn peak_child_of_fifty_mixed_chats() {
    let Some(batch) = peak::batch() else {
        return;
    };
    let checks = match batch.as_str() {
        "copied" | "copied-unset" => false,
        "checked" | "checked-unset" => true,
        other => panic!("unknown batch {other}"),
    };
    let bodies = MIXED.map(|shape| (shape, body(shape)));
    for chat in 0..CHATS {
        let shape = mixed(chat);
        let (_, bytes) = bodies.iter().find(|(s, _)| *s == shape).expect("a body");
        let bytes = bytes.clone();
        if checks {
            check_body(shape, &bytes);
        }
        std::hint::black_box(&bytes);
        println!("chat {chat}, {shape}: peak {} KiB", peak::peak_kib());
    }
    peak::report();
}

/// Fifty chats of nine shapes, each at the limits, are each checked within 5 x [`MAX_BODY`] in one
/// process that has `sallyd`'s allocator settings: the peak is the highest of the process's life.
/// The same process without the setting goes over, so the bound rests on it (#473). Each is compared
/// with a process of the same settings that only copies the bodies.
#[test]
fn fifty_mixed_chats_stay_in_the_bound_only_with_the_setting() {
    let bound = u64::try_from(5 * MAX_BODY / 1024).unwrap();
    let measure =
        |batch: &str, env: &[(&str, &str)]| peak::measure_for(MIXED_CHILD, batch, env, MIXED_WAIT);
    let copied = measure("copied", &SETTINGS);
    let with = measure("checked", &SETTINGS).saturating_sub(copied);
    let unset = &SETTINGS[1..];
    let copied = measure("copied-unset", unset);
    let without = measure("checked-unset", unset).saturating_sub(copied);
    println!("fifty chats: added {with} KiB with the setting, {without} without, of {bound} KiB");
    assert!(
        with <= bound,
        "a check added {with} KiB with the setting; the bound is {bound} KiB"
    );
    assert!(
        without > bound,
        "without the setting the checks added {without} KiB, within the bound of {bound} KiB: this \
         glibc keeps it by itself, so look again at whether sallyd's restart is needed (#473)"
    );
}

/// With the child variable already set to a batch the child accepts, the memory test still
/// measures as the parent.
#[test]
fn the_memory_test_still_measures_with_the_child_variable_preset() {
    peak::assert_preset_child_still_measures(TEST, "numbers-build");
}
