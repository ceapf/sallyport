//! Fuzz target: arbitrary bytes → the reader of an inference engine's reply, as one whole reply
//! and, line by line, as the events of a stream (CONTRIBUTING.md: every parser of untrusted bytes
//! has one).
//!
//! Invariants: never panics; what is written holds only the members named for the harness, with
//! the broker's own `object` and `model`; a whole reply's message is one the request check takes
//! back; a stream begins at most 128 tool calls, each delta placed in one of them, and gives no
//! choice after its finish reason. As a raw event stream the bytes give the same events however
//! they are cut, none past its bound.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sallyd::llm::body::{self, LeftOut, MAX_BODY, MAX_TOOLS};
use sallyd::llm::engine_events::{Frame, Lines};
use sallyd::llm::engine_reply::{Chunks, Event, MAX_EVENT, whole};
use sallyd::llm::schema::SchemaLimits;
use serde_json::{Value, json};

const MODEL: &str = "m";
const TOP: [&str; 6] = ["id", "object", "created", "model", "choices", "usage"];

/// Asserts that `v` holds only members of `allowed`.
fn only(v: &Value, allowed: &[&str]) {
    let o = v.as_object().expect("an object");
    assert!(o.keys().all(|k| allowed.contains(&k.as_str())), "member off the list");
    assert!(o.values().all(|v| !v.is_null() || allowed.contains(&"finish_reason")), "a null");
}

/// Asserts the members of an answer, and gives its choices.
fn choices<'a>(v: &'a Value, object: &str, inner: &str) -> &'a [Value] {
    only(v, &TOP);
    assert_eq!(v["object"], object);
    assert_eq!(v["model"], MODEL);
    let choices = v["choices"].as_array().expect("a list");
    assert!(choices.len() <= 1, "more than one choice");
    for c in choices {
        only(c, &["index", inner, "finish_reason"]);
        only(&c[inner], &["role", "content", "tool_calls"]);
    }
    choices
}

/// The events read from `data` in pieces of `piece` bytes, up to the first refusal, and whether
/// there was one.
fn frames(data: &[u8], piece: usize) -> (Vec<Frame>, bool) {
    let mut lines = Lines::default();
    let mut out = Vec::new();
    for mut rest in data.chunks(piece) {
        while !rest.is_empty() {
            let Ok((taken, frame)) = lines.read(rest) else {
                return (out, true);
            };
            assert!(taken > 0, "no progress");
            assert!(frame.is_some() || taken == rest.len(), "bytes left unread");
            out.extend(frame);
            rest = &rest[taken..];
        }
    }
    (out, false)
}

fuzz_target!(|data: &[u8]| {
    let whole_read = frames(data, data.len().max(1));
    for f in &whole_read.0 {
        assert!(!matches!(f, Frame::Data(d) if d.len() > MAX_EVENT), "an event past its bound");
    }
    assert_eq!(frames(data, 1), whole_read, "the events depend on how the bytes were cut");
    let left_out = LeftOut::default();
    let read = whole(data, MODEL, &left_out);
    assert!(left_out.bytes() <= Some(data.len() as u64), "more reasoning than bytes");
    if let Ok(v) = read {
        let [choice] = choices(&v, "chat.completion", "message") else {
            panic!("a whole reply has one choice");
        };
        let chat = json!({"messages": [choice["message"]]}).to_string();
        // Escapes may grow a text past the largest body.
        let back = body::check(chat.as_bytes(), 1, SchemaLimits::default());
        assert!(back.is_ok() || chat.len() > MAX_BODY, "a message that cannot come back");
    }
    let left_out = LeftOut::default();
    let mut chunks = Chunks::begin(MODEL.to_owned()).counting(left_out.clone());
    for event in data.split(|b| *b == b'\n') {
        let finished = chunks.finished();
        match chunks.read(event) {
            Ok(Event::Chunk(v)) => {
                for c in choices(&v, "chat.completion.chunk", "delta") {
                    assert!(!finished, "a choice after the finish reason");
                    for call in c["delta"]["tool_calls"].as_array().into_iter().flatten() {
                        let index = call["index"].as_u64().expect("an index");
                        assert!(index < MAX_TOOLS as u64, "too many calls");
                    }
                }
            }
            Ok(Event::Nothing | Event::Error) => {}
            Err(_) => break,
        }
    }
    assert!(left_out.bytes() <= Some(data.len() as u64), "more reasoning than bytes");
});
